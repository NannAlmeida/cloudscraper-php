<?php

declare(strict_types=1);

namespace CloudScraper\Challenge;

use CloudScraper\Captcha\CaptchaSolverInterface;
use CloudScraper\Exception\CloudflareCaptchaException;
use CloudScraper\Exception\CloudflareChallengeException;
use CloudScraper\Exception\CloudflareCode1020Exception;
use CloudScraper\Exception\CloudflareSolveException;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Handles Cloudflare V2 (challenge-platform orchestrate) challenges.
 *
 * Detects the challenge-platform orchestrate/jsch/v1 challenge and
 * extracts window._cf_chl_opt to build the solution payload.
 */
class CloudflareV2Handler implements ChallengeHandlerInterface
{
    private Client $httpClient;
    private CookieJar $cookieJar;
    private ?CaptchaSolverInterface $captchaSolver;
    private ?float $delay;
    private LoggerInterface $logger;

    public function __construct(
        Client $httpClient,
        CookieJar $cookieJar,
        ?CaptchaSolverInterface $captchaSolver = null,
        ?float $delay = null,
        ?LoggerInterface $logger = null,
    ) {
        $this->httpClient = $httpClient;
        $this->cookieJar = $cookieJar;
        $this->captchaSolver = $captchaSolver;
        $this->delay = $delay;
        $this->logger = $logger ?? new NullLogger();
    }

    /**
     * {@inheritdoc}
     */
    public function isChallenge(ResponseInterface $response): bool
    {
        $server = $response->getHeaderLine('Server');
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        $response->getBody()->rewind();

        if (stripos($server, 'cloudflare') === false) {
            return false;
        }

        if (!in_array($status, [403, 429, 503], true)) {
            return false;
        }

        // Check for error 1020
        if (str_contains($body, '<span class="cf-error-code">1020</span>')) {
            throw new CloudflareCode1020Exception('Cloudflare firewall block (error 1020). Your IP is banned.');
        }

        // V2 JS challenge detection
        return (bool) preg_match('/cpo\.src\s*=.*?orchestrate\/jsch\/v1/', $body);
    }

    /**
     * Detect if the response is a V2 CAPTCHA/managed challenge.
     */
    public function isCaptchaChallenge(ResponseInterface $response): bool
    {
        $server = $response->getHeaderLine('Server');
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        $response->getBody()->rewind();

        if (stripos($server, 'cloudflare') === false) {
            return false;
        }

        if (!in_array($status, [403, 429, 503], true)) {
            return false;
        }

        return (bool) preg_match('/orchestrate\/(captcha|managed)\/v1/', $body);
    }

    /**
     * {@inheritdoc}
     */
    public function handle(ResponseInterface $response, string $url, array $requestOptions): ResponseInterface
    {
        $body = (string) $response->getBody();
        $response->getBody()->rewind();

        // Check if it's a CAPTCHA variant
        if ($this->isCaptchaChallenge($response)) {
            return $this->handleCaptchaChallenge($body, $url, $requestOptions);
        }

        return $this->handleJsChallenge($body, $url, $requestOptions);
    }

    private function handleJsChallenge(string $body, string $url, array $requestOptions): ResponseInterface
    {
        $this->logger->info('CloudflareV2Handler: Handling V2 JS challenge', ['url' => $url]);

        $parsed = parse_url($url);
        $domain = $parsed['host'] ?? '';
        $scheme = $parsed['scheme'] ?? 'https';
        $origin = $scheme . '://' . $domain;

        // Extract window._cf_chl_opt
        $cfChlOpt = $this->extractCfChlOpt($body);

        // Extract form action
        $formAction = $this->extractFormAction($body, $origin);

        // Extract hidden fields
        $hiddenFields = $this->extractHiddenFields($body);

        // Extract r token
        $rToken = $this->extractRToken($body);

        // Build payload
        $payload = array_merge($hiddenFields, [
            'r' => $rToken,
        ]);

        if (isset($cfChlOpt['vc'])) {
            $payload['vc'] = $cfChlOpt['vc'];
        }

        // Apply delay
        $challengeDelay = $this->delay ?? (mt_rand(10, 50) / 10.0); // 1.0-5.0s random
        $this->logger->debug('CloudflareV2Handler: Waiting before submission', ['delay' => $challengeDelay]);
        usleep((int) ($challengeDelay * 1_000_000));

        // Submit solution
        return $this->httpClient->request('POST', $formAction, [
            'cookies' => $this->cookieJar,
            'form_params' => $payload,
            'headers' => [
                'Origin' => $origin,
                'Referer' => $url,
                'Content-Type' => 'application/x-www-form-urlencoded',
            ],
            'allow_redirects' => [
                'max' => 5,
                'track_redirects' => true,
            ],
            'http_errors' => false,
        ]);
    }

    private function handleCaptchaChallenge(string $body, string $url, array $requestOptions): ResponseInterface
    {
        if ($this->captchaSolver === null) {
            throw new CloudflareCaptchaException(
                'Cloudflare V2 CAPTCHA challenge detected but no CAPTCHA provider is configured.'
            );
        }

        $this->logger->info('CloudflareV2Handler: Handling V2 CAPTCHA challenge', ['url' => $url]);

        $parsed = parse_url($url);
        $domain = $parsed['host'] ?? '';
        $scheme = $parsed['scheme'] ?? 'https';
        $origin = $scheme . '://' . $domain;

        // Extract site key
        if (!preg_match('/data-sitekey="([^"]+)"/', $body, $siteKeyMatch)) {
            throw new CloudflareCaptchaException('Could not extract data-sitekey from V2 CAPTCHA challenge');
        }
        $siteKey = $siteKeyMatch[1];

        // Determine captcha type
        $captchaType = str_contains($body, 'hcaptcha') ? 'hcaptcha' : 'recaptcha';

        $token = $this->captchaSolver->solve($captchaType, $url, $siteKey);

        $formAction = $this->extractFormAction($body, $origin);
        $hiddenFields = $this->extractHiddenFields($body);

        $responseField = $captchaType === 'hcaptcha' ? 'h-captcha-response' : 'g-recaptcha-response';
        $payload = array_merge($hiddenFields, [
            $responseField => $token,
        ]);

        return $this->httpClient->request('POST', $formAction, [
            'cookies' => $this->cookieJar,
            'form_params' => $payload,
            'headers' => [
                'Origin' => $origin,
                'Referer' => $url,
                'Content-Type' => 'application/x-www-form-urlencoded',
            ],
            'allow_redirects' => [
                'max' => 5,
                'track_redirects' => true,
            ],
            'http_errors' => false,
        ]);
    }

    /**
     * Extract window._cf_chl_opt from the challenge page.
     *
     * @return array<string, mixed>
     */
    private function extractCfChlOpt(string $body): array
    {
        if (!preg_match('/window\._cf_chl_opt\s*=\s*(\{.*?\});/s', $body, $match)) {
            $this->logger->warning('CloudflareV2Handler: Could not extract _cf_chl_opt');
            return [];
        }

        $data = json_decode($match[1], true);
        if (!is_array($data)) {
            // Try to extract as JavaScript object (not valid JSON)
            $this->logger->debug('CloudflareV2Handler: _cf_chl_opt is not valid JSON, attempting manual parse');
            return $this->parseJsObject($match[1]);
        }

        return $data;
    }

    private function extractFormAction(string $body, string $origin): string
    {
        if (preg_match('/action="([^"]+)"/', $body, $match)) {
            $action = htmlspecialchars_decode($match[1]);
            if (str_starts_with($action, '/')) {
                return $origin . $action;
            }
            return $action;
        }

        throw new CloudflareSolveException('Could not extract form action from V2 challenge');
    }

    private function extractRToken(string $body): string
    {
        // Look for r value in hidden inputs
        if (preg_match('/name=["\']r["\'][^>]*value=["\']([^"\']*)["\']/', $body, $match)) {
            return $match[1];
        }

        // Try reverse order
        if (preg_match('/value=["\']([^"\']*)["\'][^>]*name=["\']r["\']/', $body, $match)) {
            return $match[1];
        }

        return '';
    }

    /**
     * @return array<string, string>
     */
    private function extractHiddenFields(string $body): array
    {
        $fields = [];

        // Match: type="hidden" ... name="X" ... value="Y"
        if (preg_match_all(
            '/<input[^>]+type=["\']hidden["\'][^>]*name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)["\'][^>]*>/i',
            $body,
            $matches,
            PREG_SET_ORDER
        )) {
            foreach ($matches as $match) {
                $fields[$match[1]] = $match[2];
            }
        }

        // Match: type="hidden" ... value="Y" ... name="X"
        if (preg_match_all(
            '/<input[^>]+type=["\']hidden["\'][^>]*value=["\']([^"\']*)["\'][^>]*name=["\']([^"\']+)["\'][^>]*>/i',
            $body,
            $matches,
            PREG_SET_ORDER
        )) {
            foreach ($matches as $match) {
                $fields[$match[2]] = $match[1];
            }
        }

        return $fields;
    }

    /**
     * Attempt to parse a JavaScript object literal into an array.
     *
     * @return array<string, mixed>
     */
    private function parseJsObject(string $js): array
    {
        // Basic extraction of key-value pairs from JS object
        $result = [];
        if (preg_match_all("/['\"]?(\w+)['\"]?\s*:\s*['\"]([^'\"]*)['\"]/" , $js, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                $result[$match[1]] = $match[2];
            }
        }
        return $result;
    }
}
