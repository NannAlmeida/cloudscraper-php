<?php

declare(strict_types=1);

namespace CloudScraper\Challenge;

use CloudScraper\Captcha\CaptchaSolverInterface;
use CloudScraper\Exception\CloudflareCaptchaException;
use CloudScraper\Exception\CloudflareCode1020Exception;
use CloudScraper\Exception\CloudflareTurnstileException;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Handles Cloudflare Turnstile CAPTCHA challenges.
 *
 * Detects Turnstile widgets in the page, extracts the site key,
 * solves via an external CAPTCHA provider, and submits the token.
 */
class TurnstileHandler implements ChallengeHandlerInterface
{
    private Client $httpClient;
    private CookieJar $cookieJar;
    private ?CaptchaSolverInterface $captchaSolver;
    private LoggerInterface $logger;

    public function __construct(
        Client $httpClient,
        CookieJar $cookieJar,
        ?CaptchaSolverInterface $captchaSolver = null,
        ?LoggerInterface $logger = null,
    ) {
        $this->httpClient = $httpClient;
        $this->cookieJar = $cookieJar;
        $this->captchaSolver = $captchaSolver;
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

        // Turnstile detection
        if (str_contains($body, 'class="cf-turnstile"')) {
            return true;
        }

        if (str_contains($body, 'challenges.cloudflare.com/turnstile')) {
            return true;
        }

        // data-sitekey with 40-char pattern (Turnstile keys)
        if (preg_match('/data-sitekey="[a-zA-Z0-9_-]{20,}"/', $body)
            && str_contains($body, 'turnstile')) {
            return true;
        }

        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function handle(ResponseInterface $response, string $url, array $requestOptions): ResponseInterface
    {
        $body = (string) $response->getBody();
        $response->getBody()->rewind();

        if ($this->captchaSolver === null) {
            throw new CloudflareCaptchaException(
                'Cloudflare Turnstile challenge detected but no CAPTCHA provider is configured.'
            );
        }

        $this->logger->info('TurnstileHandler: Handling Turnstile challenge', ['url' => $url]);

        $parsed = parse_url($url);
        $domain = $parsed['host'] ?? '';
        $scheme = $parsed['scheme'] ?? 'https';
        $origin = $scheme . '://' . $domain;

        // Extract site key
        $siteKey = $this->extractSiteKey($body);
        if ($siteKey === '') {
            throw new CloudflareTurnstileException('Could not extract Turnstile site key');
        }

        $this->logger->info('TurnstileHandler: Solving Turnstile', ['siteKey' => $siteKey]);

        // Solve via external provider
        $token = $this->captchaSolver->solve('turnstile', $url, $siteKey);

        // Extract form action
        $formAction = $this->extractFormAction($body, $origin, $url);

        // Extract hidden fields
        $hiddenFields = $this->extractHiddenFields($body);

        // Build payload with Turnstile response
        $payload = array_merge($hiddenFields, [
            'cf-turnstile-response' => $token,
        ]);

        $this->logger->debug('TurnstileHandler: Submitting Turnstile solution', [
            'formAction' => $formAction,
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

    /**
     * Extract the Turnstile site key from the page HTML.
     */
    private function extractSiteKey(string $body): string
    {
        // Try cf-turnstile div with data-sitekey
        if (preg_match('/class="cf-turnstile"[^>]*data-sitekey="([^"]+)"/', $body, $match)) {
            return $match[1];
        }

        // Try generic data-sitekey near turnstile context
        if (preg_match('/data-sitekey="([a-zA-Z0-9_-]{20,})"/', $body, $match)) {
            return $match[1];
        }

        // Try turnstile.render call
        if (preg_match('/turnstile\.render\s*\([^)]*sitekey\s*:\s*["\']([^"\']+)/', $body, $match)) {
            return $match[1];
        }

        return '';
    }

    /**
     * Extract form action, falling back to the current URL.
     */
    private function extractFormAction(string $body, string $origin, string $fallbackUrl): string
    {
        if (preg_match('/action="([^"]+)"/', $body, $match)) {
            $action = htmlspecialchars_decode($match[1]);
            if (str_starts_with($action, '/')) {
                return $origin . $action;
            }
            return $action;
        }

        return $fallbackUrl;
    }

    /**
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
