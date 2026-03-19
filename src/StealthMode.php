<?php

declare(strict_types=1);

namespace CloudScraper;

use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Anti-fingerprinting stealth mode with human-like behavior simulation.
 *
 * Applies random delays, header randomization, browser-specific quirks,
 * and correct header ordering to evade bot detection.
 */
class StealthMode
{
    private bool $enabled;
    private float $minDelay;
    private float $maxDelay;
    private bool $humanLikeDelays;
    private bool $randomizeHeaders;
    private bool $browserQuirks;
    private string $browser;
    private LoggerInterface $logger;

    /** @var list<string> Accept header variations */
    private const ACCEPT_VARIATIONS = [
        'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
        'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
        'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8',
    ];

    /** @var list<string> Accept-Language header variations */
    private const LANGUAGE_VARIATIONS = [
        'en-US,en;q=0.9',
        'en-US,en;q=0.9,es;q=0.8',
        'en-US,en;q=0.9,fr;q=0.8',
        'en-US,en;q=0.9,de;q=0.8',
        'en-US,en;q=0.5',
        'en-GB,en;q=0.9,en-US;q=0.8',
        'en-US,en;q=0.9,pt;q=0.8',
    ];

    /** @var list<string> Chrome sec-ch-ua variations */
    private const CHROME_SEC_CH_UA = [
        '"Chromium";v="122", "Not(A:Brand";v="24", "Google Chrome";v="122"',
        '"Chromium";v="124", "Not(A:Brand";v="24", "Google Chrome";v="124"',
        '"Chromium";v="125", "Not A;Brand";v="99", "Google Chrome";v="125"',
        '"Chromium";v="126", "Not/A)Brand";v="8", "Google Chrome";v="126"',
        '"Chromium";v="127", "Not)A;Brand";v="99", "Google Chrome";v="127"',
    ];

    /**
     * @param array<string, mixed> $options Stealth options.
     */
    public function __construct(
        bool $enabled = true,
        string $browser = 'chrome',
        array $options = [],
        ?LoggerInterface $logger = null,
    ) {
        $this->enabled = $enabled;
        $this->browser = $browser;
        $this->minDelay = (float) ($options['min_delay'] ?? 0.5);
        $this->maxDelay = (float) ($options['max_delay'] ?? 2.0);
        $this->humanLikeDelays = (bool) ($options['human_like_delays'] ?? true);
        $this->randomizeHeaders = (bool) ($options['randomize_headers'] ?? true);
        $this->browserQuirks = (bool) ($options['browser_quirks'] ?? true);
        $this->logger = $logger ?? new NullLogger();
    }

    /**
     * Apply stealth techniques to request headers.
     *
     * @param array<string, string> $headers Current request headers.
     * @return array<string, string> Modified headers with stealth applied.
     */
    public function applyStealthHeaders(array $headers): array
    {
        if (!$this->enabled) {
            return $headers;
        }

        if ($this->randomizeHeaders) {
            $headers = $this->randomizeRequestHeaders($headers);
        }

        if ($this->browserQuirks) {
            $headers = $this->applyBrowserQuirks($headers);
        }

        return $this->orderHeaders($headers);
    }

    /**
     * Apply human-like delay between requests.
     */
    public function applyDelay(): void
    {
        if (!$this->enabled || !$this->humanLikeDelays) {
            return;
        }

        $delay = $this->minDelay + (mt_rand() / mt_getrandmax()) * ($this->maxDelay - $this->minDelay);

        // 10% chance of a longer pause (1.5x)
        if (mt_rand(1, 10) === 1) {
            $delay *= 1.5;
        }

        // Cap at 10 seconds
        $delay = min($delay, 10.0);

        $this->logger->debug('StealthMode: Applying delay', ['delay_seconds' => round($delay, 3)]);
        usleep((int) ($delay * 1_000_000));
    }

    /**
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    private function randomizeRequestHeaders(array $headers): array
    {
        $headers['Accept'] = self::ACCEPT_VARIATIONS[array_rand(self::ACCEPT_VARIATIONS)];
        $headers['Accept-Language'] = self::LANGUAGE_VARIATIONS[array_rand(self::LANGUAGE_VARIATIONS)];

        // Randomly toggle DNT
        if (mt_rand(0, 1) === 1) {
            $headers['DNT'] = '1';
        } else {
            unset($headers['DNT']);
        }

        return $headers;
    }

    /**
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    private function applyBrowserQuirks(array $headers): array
    {
        if ($this->browser === 'chrome') {
            $headers['sec-ch-ua'] = self::CHROME_SEC_CH_UA[array_rand(self::CHROME_SEC_CH_UA)];
            $headers['sec-ch-ua-mobile'] = '?0';
            $headers['sec-ch-ua-platform'] = '"Windows"';
            $headers['Sec-Fetch-Site'] = 'none';
            $headers['Sec-Fetch-Mode'] = 'navigate';
            $headers['Sec-Fetch-User'] = '?1';
            $headers['Sec-Fetch-Dest'] = 'document';
        } elseif ($this->browser === 'firefox') {
            $headers['Upgrade-Insecure-Requests'] = '1';
            $headers['Connection'] = 'keep-alive';
            unset($headers['sec-ch-ua'], $headers['sec-ch-ua-mobile'], $headers['sec-ch-ua-platform']);
        }

        return $headers;
    }

    /**
     * Order headers to match real browser ordering.
     *
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    private function orderHeaders(array $headers): array
    {
        if ($this->browser === 'chrome') {
            $order = [
                'Host', 'Connection', 'sec-ch-ua', 'sec-ch-ua-mobile',
                'sec-ch-ua-platform', 'Upgrade-Insecure-Requests', 'User-Agent',
                'Accept', 'Sec-Fetch-Site', 'Sec-Fetch-Mode', 'Sec-Fetch-User',
                'Sec-Fetch-Dest', 'Accept-Encoding', 'Accept-Language',
                'DNT', 'Cookie',
            ];
        } else {
            $order = [
                'Host', 'User-Agent', 'Accept', 'Accept-Language',
                'Accept-Encoding', 'DNT', 'Connection',
                'Upgrade-Insecure-Requests', 'Sec-Fetch-Dest',
                'Sec-Fetch-Mode', 'Sec-Fetch-Site', 'Sec-Fetch-User',
                'Cookie',
            ];
        }

        $ordered = [];
        foreach ($order as $key) {
            if (isset($headers[$key])) {
                $ordered[$key] = $headers[$key];
            }
        }

        // Append any remaining headers not in the order list
        foreach ($headers as $key => $value) {
            if (!isset($ordered[$key])) {
                $ordered[$key] = $value;
            }
        }

        return $ordered;
    }
}
