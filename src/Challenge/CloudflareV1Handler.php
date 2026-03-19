<?php

declare(strict_types=1);

namespace CloudScraper\Challenge;

use CloudScraper\Captcha\CaptchaSolverFactory;
use CloudScraper\Captcha\CaptchaSolverInterface;
use CloudScraper\Exception\CloudflareCaptchaException;
use CloudScraper\Exception\CloudflareCode1020Exception;
use CloudScraper\Exception\CloudflareIUAMException;
use CloudScraper\Exception\CloudflareSolveException;
use CloudScraper\Interpreter\InterpreterFactory;
use CloudScraper\Interpreter\JavaScriptInterpreterInterface;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Handles Cloudflare V1 (IUAM classic) challenges.
 *
 * Detects the classic "checking your browser" JavaScript challenge,
 * extracts and executes the JavaScript, then submits the solution.
 */
class CloudflareV1Handler implements ChallengeHandlerInterface
{
    private Client $httpClient;
    private CookieJar $cookieJar;
    private JavaScriptInterpreterInterface $interpreter;
    private ?CaptchaSolverInterface $captchaSolver;
    private bool $doubleDown;
    private ?float $delay;
    private LoggerInterface $logger;

    public function __construct(
        Client $httpClient,
        CookieJar $cookieJar,
        ?JavaScriptInterpreterInterface $interpreter = null,
        ?CaptchaSolverInterface $captchaSolver = null,
        bool $doubleDown = true,
        ?float $delay = null,
        ?LoggerInterface $logger = null,
    ) {
        $this->httpClient = $httpClient;
        $this->cookieJar = $cookieJar;
        $this->interpreter = $interpreter ?? InterpreterFactory::create('nodejs');
        $this->captchaSolver = $captchaSolver;
        $this->doubleDown = $doubleDown;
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

        if (!in_array($status, [429, 503], true)) {
            return false;
        }

        // Check for error 1020 (firewall block)
        if (str_contains($body, '<span class="cf-error-code">1020</span>')) {
            throw new CloudflareCode1020Exception('Cloudflare firewall block (error 1020). Your IP is banned.');
        }

        // V1 detection: challenge-form with __cf_chl_f_tk and trace/jsch
        if (str_contains($body, '/cdn-cgi/images/trace/jsch/')
            && preg_match('/challenge-form.*__cf_chl_f_tk=/s', $body)) {
            return true;
        }

        return false;
    }

    /**
     * Detect if the response is a V1 CAPTCHA challenge (not JS challenge).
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

        if ($status !== 403) {
            return false;
        }

        return (bool) preg_match('/cdn-cgi\/images\/trace\/(captcha|managed)\//', $body);
    }

    /**
     * {@inheritdoc}
     */
    public function handle(ResponseInterface $response, string $url, array $requestOptions): ResponseInterface
    {
        $body = (string) $response->getBody();
        $response->getBody()->rewind();

        $this->logger->info('CloudflareV1Handler: Handling IUAM challenge', ['url' => $url]);

        // Double down: re-request to see if challenge is still present
        if ($this->doubleDown) {
            $this->logger->debug('CloudflareV1Handler: Double down attempt');
            $retryResponse = $this->httpClient->request('GET', $url, array_merge($requestOptions, [
                'cookies' => $this->cookieJar,
                'http_errors' => false,
            ]));

            if (!$this->isChallenge($retryResponse) && !$this->isCaptchaChallenge($retryResponse)) {
                return $retryResponse;
            }

            $body = (string) $retryResponse->getBody();
            $retryResponse->getBody()->rewind();
        }

        // Check if it's actually a CAPTCHA challenge
        if ($this->isCaptchaChallenge($response)) {
            return $this->handleCaptcha($body, $url, $requestOptions);
        }

        return $this->solveJsChallenge($body, $url, $requestOptions);
    }

    private function solveJsChallenge(string $body, string $url, array $requestOptions): ResponseInterface
    {
        $parsed = parse_url($url);
        $domain = $parsed['host'] ?? '';
        $scheme = $parsed['scheme'] ?? 'https';
        $origin = $scheme . '://' . $domain;

        // Extract form action
        if (!preg_match('/action="([^"]+)"/', $body, $actionMatch)) {
            throw new CloudflareIUAMException('Could not extract form action from V1 challenge');
        }
        $formAction = $actionMatch[1];
        if (str_starts_with($formAction, '/')) {
            $formAction = $origin . $formAction;
        }

        // Extract hidden fields
        $hiddenFields = $this->extractHiddenFields($body);

        // Extract and execute JavaScript challenge
        $jsCode = $this->extractJavaScript($body, $domain);
        $jschlAnswer = $this->interpreter->eval($jsCode, $domain);

        // Extract delay from HTML
        $challengeDelay = $this->extractDelay($body);

        $this->logger->debug('CloudflareV1Handler: JS challenge solved', [
            'answer' => $jschlAnswer,
            'delay' => $challengeDelay,
        ]);

        // Wait the delay
        $actualDelay = $this->delay ?? $challengeDelay;
        if ($actualDelay > 0) {
            usleep((int) ($actualDelay * 1_000_000));
        }

        // Build payload
        $payload = array_merge($hiddenFields, [
            'jschl_answer' => $jschlAnswer,
        ]);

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

    private function handleCaptcha(string $body, string $url, array $requestOptions): ResponseInterface
    {
        if ($this->captchaSolver === null) {
            throw new CloudflareCaptchaException(
                'Cloudflare CAPTCHA challenge detected but no CAPTCHA provider is configured.'
            );
        }

        $parsed = parse_url($url);
        $domain = $parsed['host'] ?? '';
        $scheme = $parsed['scheme'] ?? 'https';
        $origin = $scheme . '://' . $domain;

        // Extract site key
        if (!preg_match('/data-sitekey="([^"]+)"/', $body, $siteKeyMatch)) {
            throw new CloudflareCaptchaException('Could not extract data-sitekey from CAPTCHA challenge');
        }
        $siteKey = $siteKeyMatch[1];

        // Determine captcha type
        $captchaType = str_contains($body, 'hcaptcha') ? 'hcaptcha' : 'recaptcha';

        $this->logger->info('CloudflareV1Handler: Solving CAPTCHA', [
            'type' => $captchaType,
            'siteKey' => $siteKey,
        ]);

        $token = $this->captchaSolver->solve($captchaType, $url, $siteKey);

        // Extract form action
        $formAction = $url;
        if (preg_match('/action="([^"]+)"/', $body, $actionMatch)) {
            $formAction = $actionMatch[1];
            if (str_starts_with($formAction, '/')) {
                $formAction = $origin . $formAction;
            }
        }

        // Extract hidden fields and add captcha response
        $payload = $this->extractHiddenFields($body);
        $responseField = $captchaType === 'hcaptcha' ? 'h-captcha-response' : 'g-recaptcha-response';
        $payload[$responseField] = $token;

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
     * Extract the JavaScript challenge code and prepare it for execution.
     */
    private function extractJavaScript(string $body, string $domain): string
    {
        // Extract the calculation code
        if (!preg_match(
            '/setTimeout\(function\(\)\{\s*(var\s+.*?a\.value\s*=\s*\S+\.toFixed\(10\);)/s',
            $body,
            $calcMatch
        )) {
            throw new CloudflareIUAMException('Could not extract JavaScript calculation from V1 challenge');
        }

        $jsCalc = $calcMatch[1];

        // Extract challenge ID for div lookups
        $divValues = '';
        if (preg_match_all('/<div[^>]+id="([^"]+)"[^>]*>([^<]*)<\/div>/', $body, $divMatches, PREG_SET_ORDER)) {
            foreach ($divMatches as $div) {
                $divId = $div[1];
                $divValue = $div[2];
                $divValues .= "document.getElementById = function(id) { "
                    . "if (id === '{$divId}') return {innerHTML: '{$divValue}'}; "
                    . "return {innerHTML: ''}; };\n";
            }
        }

        // Build environment
        $domainLength = strlen($domain);
        $js = <<<JS
var document = {
    createElement: function() { return {firstChild: {href: 'https://{$domain}/'}}; },
    getElementById: function(id) { return {innerHTML: ''}; }
};
{$divValues}
String.prototype.italics = function() { return '<i>' + this + '</i>'; };
var a = {value: 0};
var t = '{$domain}';
{$jsCalc}
a.value;
JS;

        return $js;
    }

    /**
     * Extract delay from the challenge HTML (in seconds).
     */
    private function extractDelay(string $body): float
    {
        if (preg_match('/submit\(\);\s*\}\s*,\s*(\d+)\)/', $body, $match)) {
            return ((float) $match[1]) / 1000.0;
        }
        return 4.0; // Default delay
    }

    /**
     * Extract hidden form fields from HTML.
     *
     * @return array<string, string>
     */
    private function extractHiddenFields(string $body): array
    {
        $fields = [];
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

        // Also try reversed order (value before name)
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
}
