<?php

declare(strict_types=1);

namespace CloudScraper;

use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Manages User-Agent strings, browser headers, and cipher suites.
 *
 * Loads data from browsers.json and provides random selection filtered
 * by browser, platform, and device type (desktop/mobile).
 */
class UserAgentManager
{
    /** @var array<string, mixed> */
    private array $browsersData;

    private string $browser;
    private string $platform;
    private bool $desktop;
    private string $userAgent;
    /** @var array<string, string> */
    private array $headers;
    /** @var list<string> */
    private array $cipherSuites;
    private LoggerInterface $logger;

    /** @var array<string, string> Fallback User-Agents when browsers.json is unavailable */
    private const FALLBACK_USER_AGENTS = [
        'chrome' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
        'firefox' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0',
    ];

    /** @var array<string, list<string>> Fallback cipher suites */
    private const FALLBACK_CIPHERS = [
        'chrome' => [
            'TLS_AES_128_GCM_SHA256',
            'TLS_AES_256_GCM_SHA384',
            'TLS_CHACHA20_POLY1305_SHA256',
            'ECDHE-ECDSA-AES128-GCM-SHA256',
            'ECDHE-RSA-AES128-GCM-SHA256',
            'ECDHE-ECDSA-AES256-GCM-SHA384',
            'ECDHE-RSA-AES256-GCM-SHA384',
        ],
        'firefox' => [
            'TLS_AES_128_GCM_SHA256',
            'TLS_CHACHA20_POLY1305_SHA256',
            'TLS_AES_256_GCM_SHA384',
            'ECDHE-ECDSA-AES128-GCM-SHA256',
            'ECDHE-RSA-AES128-GCM-SHA256',
            'ECDHE-ECDSA-CHACHA20-POLY1305',
            'ECDHE-RSA-CHACHA20-POLY1305',
        ],
    ];

    /**
     * @param array<string, mixed> $browserConfig Configuration: browser, platform, desktop, custom_user_agent
     */
    public function __construct(array $browserConfig = [], ?LoggerInterface $logger = null)
    {
        $this->logger = $logger ?? new NullLogger();
        $this->browsersData = $this->loadBrowsersData();

        $this->browser = strtolower($browserConfig['browser'] ?? 'chrome');
        $this->platform = strtolower($browserConfig['platform'] ?? 'windows');
        $this->desktop = (bool) ($browserConfig['desktop'] ?? true);

        if (!in_array($this->browser, ['chrome', 'firefox'], true)) {
            $this->browser = 'chrome';
        }

        $customUserAgent = $browserConfig['custom_user_agent'] ?? null;
        if (is_string($customUserAgent) && $customUserAgent !== '') {
            $this->userAgent = $customUserAgent;
            $this->browser = $this->detectBrowserFromUA($customUserAgent);
        } else {
            $this->userAgent = $this->selectRandomUserAgent();
        }

        $this->headers = $this->buildHeaders();
        $this->cipherSuites = $this->loadCipherSuites();
    }

    public function getUserAgent(): string
    {
        return $this->userAgent;
    }

    /**
     * @return array<string, string>
     */
    public function getHeaders(): array
    {
        return $this->headers;
    }

    /**
     * @return list<string>
     */
    public function getCipherSuites(): array
    {
        return $this->cipherSuites;
    }

    public function getBrowser(): string
    {
        return $this->browser;
    }

    /**
     * Regenerate User-Agent and headers (used during session refresh).
     */
    public function regenerate(): void
    {
        $this->userAgent = $this->selectRandomUserAgent();
        $this->headers = $this->buildHeaders();
        $this->cipherSuites = $this->loadCipherSuites();
        $this->logger->debug('UserAgentManager: Regenerated UA and headers', [
            'user_agent' => $this->userAgent,
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    private function loadBrowsersData(): array
    {
        $jsonPath = __DIR__ . '/Data/browsers.json';
        if (!file_exists($jsonPath)) {
            $this->logger->warning('browsers.json not found, using fallback data');
            return [];
        }

        $contents = file_get_contents($jsonPath);
        if ($contents === false) {
            $this->logger->warning('Failed to read browsers.json, using fallback data');
            return [];
        }

        $data = json_decode($contents, true);
        if (!is_array($data)) {
            $this->logger->warning('Invalid browsers.json format, using fallback data');
            return [];
        }

        return $data;
    }

    private function selectRandomUserAgent(): string
    {
        $type = $this->desktop ? 'desktop' : 'mobile';
        $agents = $this->browsersData['user_agents'][$type][$this->platform][$this->browser] ?? [];

        if (is_array($agents) && count($agents) > 0) {
            return $agents[array_rand($agents)];
        }

        // Fallback: try any platform for the browser
        $allPlatforms = $this->browsersData['user_agents'][$type] ?? [];
        if (is_array($allPlatforms)) {
            foreach ($allPlatforms as $platformAgents) {
                if (is_array($platformAgents) && isset($platformAgents[$this->browser])) {
                    $browserAgents = $platformAgents[$this->browser];
                    if (is_array($browserAgents) && count($browserAgents) > 0) {
                        return $browserAgents[array_rand($browserAgents)];
                    }
                }
            }
        }

        $this->logger->debug('Using fallback User-Agent for browser: ' . $this->browser);
        return self::FALLBACK_USER_AGENTS[$this->browser] ?? self::FALLBACK_USER_AGENTS['chrome'];
    }

    /**
     * @return array<string, string>
     */
    private function buildHeaders(): array
    {
        $templateHeaders = $this->browsersData['headers'][$this->browser] ?? [];
        if (!is_array($templateHeaders)) {
            $templateHeaders = [];
        }

        $headers = [];
        foreach ($templateHeaders as $key => $value) {
            if ($key === 'User-Agent' || $value === null) {
                $headers[$key] = $this->userAgent;
            } else {
                $headers[$key] = (string) $value;
            }
        }

        if (empty($headers)) {
            // Fallback headers
            $headers = [
                'User-Agent' => $this->userAgent,
                'Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
                'Accept-Language' => 'en-US,en;q=0.5',
                'Accept-Encoding' => 'gzip, deflate, br',
                'Connection' => 'keep-alive',
                'Upgrade-Insecure-Requests' => '1',
            ];
        }

        return $headers;
    }

    /**
     * @return list<string>
     */
    private function loadCipherSuites(): array
    {
        $ciphers = $this->browsersData['cipherSuite'][$this->browser] ?? [];
        if (is_array($ciphers) && count($ciphers) > 0) {
            /** @var list<string> */
            return array_values($ciphers);
        }

        return self::FALLBACK_CIPHERS[$this->browser] ?? self::FALLBACK_CIPHERS['chrome'];
    }

    private function detectBrowserFromUA(string $userAgent): string
    {
        if (stripos($userAgent, 'Firefox') !== false) {
            return 'firefox';
        }

        return 'chrome';
    }
}
