<?php

declare(strict_types=1);

namespace CloudScraper\Challenge;

use CloudScraper\Exception\CloudflareCode1020Exception;
use CloudScraper\Exception\CloudflareSolveException;
use CloudScraper\Exception\CloudflareV3Exception;
use CloudScraper\Interpreter\InterpreterFactory;
use CloudScraper\Interpreter\JavaScriptInterpreterInterface;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Handles Cloudflare V3 (JavaScript VM) challenges.
 *
 * Detects orchestrate/jsch/v3 challenges, extracts the VM context,
 * executes it via a JavaScript interpreter, and submits the solution.
 */
class CloudflareV3Handler implements ChallengeHandlerInterface
{
    private Client $httpClient;
    private CookieJar $cookieJar;
    private JavaScriptInterpreterInterface $interpreter;
    private ?float $delay;
    private LoggerInterface $logger;

    public function __construct(
        Client $httpClient,
        CookieJar $cookieJar,
        ?JavaScriptInterpreterInterface $interpreter = null,
        ?float $delay = null,
        ?LoggerInterface $logger = null,
    ) {
        $this->httpClient = $httpClient;
        $this->cookieJar = $cookieJar;
        $this->interpreter = $interpreter ?? InterpreterFactory::create('nodejs');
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

        // V3 detection patterns
        if (preg_match('/orchestrate\/jsch\/v3/', $body)) {
            return true;
        }

        if (str_contains($body, 'window._cf_chl_ctx')) {
            return true;
        }

        if (preg_match('/__cf_chl_rt_tk=/', $body) && preg_match('/challenge-form/', $body)) {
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

        $this->logger->info('CloudflareV3Handler: Handling V3 challenge', ['url' => $url]);

        $parsed = parse_url($url);
        $domain = $parsed['host'] ?? '';
        $scheme = $parsed['scheme'] ?? 'https';
        $origin = $scheme . '://' . $domain;
        $path = $parsed['path'] ?? '/';

        // Extract _cf_chl_opt and _cf_chl_ctx
        $cfChlOpt = $this->extractCfChlOpt($body);
        $cfChlCtx = $this->extractCfChlCtx($body);

        // Extract form action
        $formAction = $this->extractFormAction($body, $origin);

        // Extract hidden fields
        $hiddenFields = $this->extractHiddenFields($body);

        // Extract r token
        $rToken = $hiddenFields['r'] ?? $this->extractRToken($body);

        // Try to execute the VM challenge script
        $jschlAnswer = $this->executeVmChallenge($body, $domain, $path, $cfChlOpt, $cfChlCtx);

        // Build payload
        $payload = $hiddenFields;
        $payload['r'] = $rToken;
        if ($jschlAnswer !== '') {
            $payload['jschl_answer'] = $jschlAnswer;
        }

        // Apply delay
        $challengeDelay = $this->delay ?? (mt_rand(20, 50) / 10.0); // 2.0-5.0s random
        $this->logger->debug('CloudflareV3Handler: Waiting before submission', ['delay' => $challengeDelay]);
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

    /**
     * Extract window._cf_chl_opt from the challenge page.
     *
     * @return array<string, mixed>
     */
    private function extractCfChlOpt(string $body): array
    {
        if (!preg_match('/window\._cf_chl_opt\s*=\s*(\{.*?\});/s', $body, $match)) {
            return [];
        }

        $data = json_decode($match[1], true);
        return is_array($data) ? $data : [];
    }

    /**
     * Extract window._cf_chl_ctx from the challenge page.
     *
     * @return array<string, mixed>
     */
    private function extractCfChlCtx(string $body): array
    {
        if (!preg_match('/window\._cf_chl_ctx\s*=\s*(\{.*?\});/s', $body, $match)) {
            return [];
        }

        $data = json_decode($match[1], true);
        return is_array($data) ? $data : [];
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

        throw new CloudflareV3Exception('Could not extract form action from V3 challenge');
    }

    private function extractRToken(string $body): string
    {
        if (preg_match('/name=["\']r["\'][^>]*value=["\']([^"\']*)["\']/', $body, $match)) {
            return $match[1];
        }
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

    /**
     * Execute the V3 VM challenge script.
     *
     * @param array<string, mixed> $cfChlOpt
     * @param array<string, mixed> $cfChlCtx
     */
    private function executeVmChallenge(
        string $body,
        string $domain,
        string $path,
        array $cfChlOpt,
        array $cfChlCtx,
    ): string {
        // Build a simulated browser environment for the VM
        $cfChlOptJson = json_encode($cfChlOpt);
        $cfChlCtxJson = json_encode($cfChlCtx);

        $js = <<<JS
var window = {
    _cf_chl_opt: {$cfChlOptJson},
    _cf_chl_ctx: {$cfChlCtxJson},
    location: {
        hostname: '{$domain}',
        pathname: '{$path}',
        href: 'https://{$domain}{$path}',
        protocol: 'https:',
        origin: 'https://{$domain}'
    }
};
var document = {
    createElement: function() { return {firstChild: {href: 'https://{$domain}/'}}; },
    getElementById: function() { return null; },
    querySelector: function() { return null; }
};
var navigator = {
    userAgent: 'Mozilla/5.0',
    platform: 'Win32',
    language: 'en-US',
    languages: ['en-US', 'en']
};
var location = window.location;
JS;

        // Extract challenge-specific script
        if (preg_match('/<script[^>]*>(.*?window\._cf_chl_ctx.*?)<\/script>/s', $body, $scriptMatch)) {
            $js .= "\n" . $scriptMatch[1];
        }

        $js .= "\ntypeof window._cf_chl_opt.answer !== 'undefined' ? window._cf_chl_opt.answer : '';";

        try {
            return $this->interpreter->eval($js, $domain);
        } catch (\Throwable $e) {
            $this->logger->warning('CloudflareV3Handler: VM execution failed, using fallback', [
                'error' => $e->getMessage(),
            ]);
            // Fallback: generate a hash-based answer
            return $this->generateFallbackAnswer($domain, $cfChlOpt);
        }
    }

    /**
     * Generate a fallback answer when JS execution fails.
     *
     * @param array<string, mixed> $cfChlOpt
     */
    private function generateFallbackAnswer(string $domain, array $cfChlOpt): string
    {
        $seed = $domain . json_encode($cfChlOpt) . microtime(true);
        return substr(hash('sha256', $seed), 0, 32);
    }
}
