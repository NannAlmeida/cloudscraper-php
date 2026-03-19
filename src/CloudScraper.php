<?php

declare(strict_types=1);

namespace CloudScraper;

use CloudScraper\Captcha\CaptchaSolverFactory;
use CloudScraper\Captcha\CaptchaSolverInterface;
use CloudScraper\Challenge\ChallengeHandlerInterface;
use CloudScraper\Challenge\CloudflareV1Handler;
use CloudScraper\Challenge\CloudflareV2Handler;
use CloudScraper\Challenge\CloudflareV3Handler;
use CloudScraper\Challenge\TurnstileHandler;
use CloudScraper\Exception\CloudflareLoopProtectionException;
use CloudScraper\Interpreter\InterpreterFactory;
use CloudScraper\Interpreter\JavaScriptInterpreterInterface;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\HandlerStack;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * CloudScraper — Main class for bypassing Cloudflare anti-bot protection.
 *
 * Wraps a GuzzleHttp\Client with automatic detection and resolution
 * of Cloudflare challenges (V1, V2, V3, Turnstile).
 *
 * @example
 * $scraper = CloudScraper::create();
 * $response = $scraper->get('https://protected-site.com');
 * echo $response->getBody();
 */
class CloudScraper
{
    private Client $httpClient;
    private CookieJar $cookieJar;
    private UserAgentManager $userAgentManager;
    private CipherSuiteConfigurator $cipherSuiteConfigurator;
    private StealthMode $stealthMode;
    private ?ProxyManager $proxyManager;
    private SessionHealthMonitor $sessionHealthMonitor;
    private ?CaptchaSolverInterface $captchaSolver;
    private JavaScriptInterpreterInterface $interpreter;
    private LoggerInterface $logger;

    /** @var list<ChallengeHandlerInterface> Challenge handlers in priority order */
    private array $challengeHandlers = [];

    private bool $debug;
    private int $solveDepth;
    private int $solveDepthCnt = 0;
    private bool $doubleDown;
    private ?float $delay;

    /** @var array<string, mixed> Original options for serialization */
    private array $options;

    /**
     * @param array<string, mixed> $options Configuration options.
     */
    private function __construct(array $options = [])
    {
        $this->options = $options;
        $this->debug = (bool) ($options['debug'] ?? false);
        $this->solveDepth = (int) ($options['solveDepth'] ?? 3);
        $this->doubleDown = (bool) ($options['doubleDown'] ?? true);
        $this->delay = isset($options['delay']) ? (float) $options['delay'] : null;
        $this->logger = $options['logger'] ?? new NullLogger();

        // Initialize UserAgent Manager
        $browserConfig = $options['browser'] ?? [];
        if (!is_array($browserConfig)) {
            $browserConfig = [];
        }
        $this->userAgentManager = new UserAgentManager($browserConfig, $this->logger);

        // Initialize Cipher Suite Configurator
        $customCiphers = isset($options['cipherSuite']) ? (array) $options['cipherSuite'] : null;
        $ecdhCurve = (string) ($options['ecdhCurve'] ?? 'prime256v1');
        $rotateCiphers = (bool) ($options['rotate_tls_ciphers'] ?? true);
        $this->cipherSuiteConfigurator = new CipherSuiteConfigurator(
            $this->userAgentManager,
            $customCiphers,
            $ecdhCurve,
            $rotateCiphers,
            $this->logger,
        );

        // Initialize Stealth Mode
        $enableStealth = (bool) ($options['enable_stealth'] ?? true);
        $stealthOptions = is_array($options['stealth_options'] ?? null) ? $options['stealth_options'] : [];
        $this->stealthMode = new StealthMode(
            $enableStealth,
            $this->userAgentManager->getBrowser(),
            $stealthOptions,
            $this->logger,
        );

        // Initialize Proxy Manager
        $rotatingProxies = $options['rotating_proxies'] ?? null;
        $proxyOptions = is_array($options['proxy_options'] ?? null) ? $options['proxy_options'] : [];
        $this->proxyManager = null;
        if (is_array($rotatingProxies) && !empty($rotatingProxies)) {
            $this->proxyManager = new ProxyManager($rotatingProxies, $proxyOptions, $this->logger);
        }

        // Initialize Session Health Monitor
        $this->sessionHealthMonitor = new SessionHealthMonitor(
            sessionRefreshInterval: (int) ($options['session_refresh_interval'] ?? 3600),
            autoRefreshOn403: (bool) ($options['auto_refresh_on_403'] ?? true),
            max403Retries: (int) ($options['max_403_retries'] ?? 3),
            minRequestInterval: (float) ($options['min_request_interval'] ?? 1.0),
            maxConcurrentRequests: (int) ($options['max_concurrent_requests'] ?? 1),
            logger: $this->logger,
        );

        // Initialize CAPTCHA Solver
        $this->captchaSolver = null;
        $captchaConfig = $options['captcha'] ?? [];
        if (is_array($captchaConfig) && !empty($captchaConfig['provider'] ?? '')) {
            $this->captchaSolver = CaptchaSolverFactory::create($captchaConfig);
        }

        // Initialize JavaScript Interpreter
        $interpreterName = (string) ($options['interpreter'] ?? 'nodejs');
        $this->interpreter = InterpreterFactory::create($interpreterName);

        // Initialize Cookie Jar
        $this->cookieJar = new CookieJar();

        // Initialize HTTP Client
        $this->httpClient = $this->buildHttpClient($options);

        // Initialize Challenge Handlers (priority order: Turnstile → V3 → V2 → V1)
        $this->initializeChallengeHandlers($options);
    }

    /**
     * Factory method to create a new CloudScraper instance.
     *
     * @param array<string, mixed> $options Configuration options.
     */
    public static function create(array $options = []): self
    {
        return new self($options);
    }

    /**
     * Perform a GET request with automatic Cloudflare bypass.
     *
     * @param array<string, mixed> $options Guzzle request options.
     */
    public function get(string $url, array $options = []): ResponseInterface
    {
        return $this->request('GET', $url, $options);
    }

    /**
     * Perform a POST request with automatic Cloudflare bypass.
     *
     * @param array<string, mixed> $options Guzzle request options.
     */
    public function post(string $url, array $options = []): ResponseInterface
    {
        return $this->request('POST', $url, $options);
    }

    /**
     * Perform an HTTP request with automatic Cloudflare challenge detection and resolution.
     *
     * @param array<string, mixed> $options Guzzle request options.
     */
    public function request(string $method, string $url, array $options = []): ResponseInterface
    {
        // 1. Apply request throttling
        $this->sessionHealthMonitor->applyThrottling();

        // 2. Rotate TLS cipher suites
        $curlOptions = $this->cipherSuiteConfigurator->getCurlOptions();
        $options['curl'] = array_replace($options['curl'] ?? [], $curlOptions);

        // 3. Check if session should be refreshed
        if ($this->sessionHealthMonitor->shouldRefreshSession()) {
            $this->sessionHealthMonitor->refreshSession($this->cookieJar, $this->userAgentManager);
        }

        // 4. Proxy rotation
        if ($this->proxyManager !== null && $this->proxyManager->hasProxies()) {
            $proxy = $this->proxyManager->getProxy();
            if ($proxy !== null) {
                $options['proxy'] = $proxy;
            }
        }

        // 5. Apply stealth headers
        $headers = $this->userAgentManager->getHeaders();
        $headers = $this->stealthMode->applyStealthHeaders($headers);
        $options['headers'] = array_merge($headers, $options['headers'] ?? []);

        // 6. Apply stealth delay
        $this->stealthMode->applyDelay();

        // 7. Pre-request hook
        $preHook = $this->options['requestPreHook'] ?? null;
        if (is_callable($preHook)) {
            $options = $preHook($method, $url, $options) ?? $options;
        }

        // 8. Execute the actual request
        $options['cookies'] = $this->cookieJar;
        $options['http_errors'] = false;

        $response = $this->httpClient->request($method, $url, $options);

        // 9. Debug logging
        if ($this->debug) {
            $this->debugRequest($method, $url, $response);
        }

        // 10. Post-request hook
        $postHook = $this->options['requestPostHook'] ?? null;
        if (is_callable($postHook)) {
            $response = $postHook($response) ?? $response;
        }

        // 11. Report proxy success/failure
        if ($this->proxyManager !== null && isset($options['proxy'])) {
            $status = $response->getStatusCode();
            if ($status >= 500) {
                $this->proxyManager->reportFailure($options['proxy']);
            } else {
                $this->proxyManager->reportSuccess($options['proxy']);
            }
        }

        // 12. Challenge detection and resolution (priority order)
        $response = $this->detectAndSolveChallenge($response, $url, $options);

        // 13. Auto-refresh on 403
        if ($response->getStatusCode() === 403) {
            $body = (string) $response->getBody();
            $response->getBody()->rewind();

            // Only retry if it looks like a Cloudflare 403
            if (stripos($response->getHeaderLine('Server'), 'cloudflare') !== false) {
                if ($this->sessionHealthMonitor->handle403Retry()) {
                    $this->sessionHealthMonitor->refreshSession($this->cookieJar, $this->userAgentManager);
                    return $this->request($method, $url, $options);
                }
            }
        }

        // Reset 403 counter on success
        $status = $response->getStatusCode();
        if ($status < 400) {
            $this->sessionHealthMonitor->reset403Counter();
            $this->solveDepthCnt = 0;
        }

        return $response;
    }

    /**
     * Get Cloudflare clearance tokens (cookies) for a URL.
     *
     * @param array<string, mixed> $options CloudScraper options.
     * @return array{0: array<string, string>, 1: string} [cookies, userAgent]
     */
    public static function getTokens(string $url, array $options = []): array
    {
        $scraper = self::create($options);
        $scraper->get($url);

        $cookies = [];
        foreach ($scraper->getCookieJar() as $cookie) {
            $cookies[$cookie->getName()] = $cookie->getValue() ?? '';
        }

        return [$cookies, $scraper->userAgentManager->getUserAgent()];
    }

    /**
     * Get a cookie header string ready for use in other HTTP clients.
     *
     * @param array<string, mixed> $options CloudScraper options.
     * @return array{0: string, 1: string} [cookieString, userAgent]
     */
    public static function getCookieString(string $url, array $options = []): array
    {
        [$cookies, $userAgent] = self::getTokens($url, $options);

        $parts = [];
        foreach ($cookies as $name => $value) {
            $parts[] = $name . '=' . $value;
        }

        return [implode('; ', $parts), $userAgent];
    }

    /**
     * Get the underlying Guzzle HTTP client.
     */
    public function getGuzzleClient(): Client
    {
        return $this->httpClient;
    }

    /**
     * Get the cookie jar.
     */
    public function getCookieJar(): CookieJar
    {
        return $this->cookieJar;
    }

    /**
     * Detect and solve Cloudflare challenges in the response.
     *
     * @param array<string, mixed> $requestOptions
     */
    private function detectAndSolveChallenge(
        ResponseInterface $response,
        string $url,
        array $requestOptions,
    ): ResponseInterface {
        foreach ($this->challengeHandlers as $handler) {
            try {
                if ($handler->isChallenge($response)) {
                    // Loop protection
                    $this->solveDepthCnt++;
                    if ($this->solveDepthCnt > $this->solveDepth) {
                        throw new CloudflareLoopProtectionException(
                            "Maximum solve depth ({$this->solveDepth}) reached. "
                            . 'The challenge could not be resolved.'
                        );
                    }

                    $this->logger->info('CloudScraper: Challenge detected', [
                        'handler' => $handler::class,
                        'attempt' => $this->solveDepthCnt,
                    ]);

                    $solvedResponse = $handler->handle($response, $url, $requestOptions);

                    // Recursively check if the solved response also contains a challenge
                    return $this->detectAndSolveChallenge($solvedResponse, $url, $requestOptions);
                }
            } catch (CloudflareLoopProtectionException $e) {
                throw $e;
            }
        }

        return $response;
    }

    /**
     * Initialize challenge handlers in priority order.
     *
     * @param array<string, mixed> $options
     */
    private function initializeChallengeHandlers(array $options): void
    {
        $disableTurnstile = (bool) ($options['disableTurnstile'] ?? false);
        $disableV3 = (bool) ($options['disableCloudflareV3'] ?? false);
        $disableV2 = (bool) ($options['disableCloudflareV2'] ?? false);
        $disableV1 = (bool) ($options['disableCloudflareV1'] ?? false);

        // Priority order: Turnstile → V3 → V2 → V1
        if (!$disableTurnstile) {
            $this->challengeHandlers[] = new TurnstileHandler(
                $this->httpClient,
                $this->cookieJar,
                $this->captchaSolver,
                $this->logger,
            );
        }

        if (!$disableV3) {
            $this->challengeHandlers[] = new CloudflareV3Handler(
                $this->httpClient,
                $this->cookieJar,
                $this->interpreter,
                $this->delay,
                $this->logger,
            );
        }

        if (!$disableV2) {
            $this->challengeHandlers[] = new CloudflareV2Handler(
                $this->httpClient,
                $this->cookieJar,
                $this->captchaSolver,
                $this->delay,
                $this->logger,
            );
        }

        if (!$disableV1) {
            $this->challengeHandlers[] = new CloudflareV1Handler(
                $this->httpClient,
                $this->cookieJar,
                $this->interpreter,
                $this->captchaSolver,
                $this->doubleDown,
                $this->delay,
                $this->logger,
            );
        }
    }

    /**
     * Build the Guzzle HTTP client with TLS fingerprint configuration.
     *
     * @param array<string, mixed> $options
     */
    private function buildHttpClient(array $options): Client
    {
        $clientConfig = [
            'cookies' => $this->cookieJar,
            'http_errors' => false,
            'headers' => $this->userAgentManager->getHeaders(),
            'curl' => $this->cipherSuiteConfigurator->getCurlOptions(),
            'timeout' => 30,
            'connect_timeout' => 15,
        ];

        // Allow Brotli if supported
        $allowBrotli = $options['allow_brotli'] ?? extension_loaded('brotli');
        if ($allowBrotli) {
            $clientConfig['decode_content'] = true;
        }

        return new Client($clientConfig);
    }

    /**
     * Log debug information about a request/response.
     */
    private function debugRequest(string $method, string $url, ResponseInterface $response): void
    {
        $this->logger->debug('CloudScraper: Request completed', [
            'method' => $method,
            'url' => $url,
            'status' => $response->getStatusCode(),
            'server' => $response->getHeaderLine('Server'),
            'content_length' => $response->getHeaderLine('Content-Length'),
        ]);
    }

    /**
     * Serialize the scraper state for persistence.
     *
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        $cookies = [];
        foreach ($this->cookieJar as $cookie) {
            $cookies[] = $cookie->toArray();
        }

        return [
            'options' => $this->options,
            'cookies' => $cookies,
        ];
    }

    /**
     * Restore scraper state from serialized data.
     *
     * @param array<string, mixed> $data
     */
    public function __unserialize(array $data): void
    {
        $options = $data['options'] ?? [];
        $this->__construct($options);

        // Restore cookies
        if (isset($data['cookies']) && is_array($data['cookies'])) {
            foreach ($data['cookies'] as $cookieData) {
                $this->cookieJar->setCookie(
                    new \GuzzleHttp\Cookie\SetCookie($cookieData)
                );
            }
        }
    }
}
