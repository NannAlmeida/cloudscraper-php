<?php

declare(strict_types=1);

namespace CloudScraper;

use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Cookie\SetCookie;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Monitors session health and manages session lifecycle.
 *
 * Handles session refresh intervals, request throttling, 403 auto-retry,
 * and Cloudflare cookie cleanup.
 */
class SessionHealthMonitor
{
    private float $sessionStartTime;
    private float $lastRequestTime = 0.0;
    private int $sessionRefreshInterval;
    private bool $autoRefreshOn403;
    private int $max403Retries;
    private float $minRequestInterval;
    private int $maxConcurrentRequests;
    private int $current403Retries = 0;
    private LoggerInterface $logger;

    /** @var list<string> Cloudflare cookies to clear on session refresh */
    private const CF_COOKIES = [
        'cf_clearance',
        'cf_chl_2',
        'cf_chl_prog',
        'cf_chl_rc_ni',
        'cf_turnstile',
        '__cf_bm',
    ];

    public function __construct(
        int $sessionRefreshInterval = 3600,
        bool $autoRefreshOn403 = true,
        int $max403Retries = 3,
        float $minRequestInterval = 1.0,
        int $maxConcurrentRequests = 1,
        ?LoggerInterface $logger = null,
    ) {
        $this->sessionRefreshInterval = $sessionRefreshInterval;
        $this->autoRefreshOn403 = $autoRefreshOn403;
        $this->max403Retries = $max403Retries;
        $this->minRequestInterval = $minRequestInterval;
        $this->maxConcurrentRequests = $maxConcurrentRequests;
        $this->sessionStartTime = microtime(true);
        $this->logger = $logger ?? new NullLogger();
    }

    /**
     * Check if the session should be refreshed based on age or recent 403s.
     */
    public function shouldRefreshSession(): bool
    {
        $age = microtime(true) - $this->sessionStartTime;
        return $age >= $this->sessionRefreshInterval;
    }

    /**
     * Apply throttling delay between requests to respect minimum interval.
     */
    public function applyThrottling(): void
    {
        if ($this->lastRequestTime > 0) {
            $elapsed = microtime(true) - $this->lastRequestTime;
            $remaining = $this->minRequestInterval - $elapsed;

            if ($remaining > 0) {
                $this->logger->debug('SessionHealthMonitor: Throttling request', [
                    'delay_seconds' => round($remaining, 3),
                ]);
                usleep((int) ($remaining * 1_000_000));
            }
        }

        $this->lastRequestTime = microtime(true);
    }

    /**
     * Handle 403 retry logic. Returns true if a retry should be attempted.
     */
    public function handle403Retry(): bool
    {
        if (!$this->autoRefreshOn403) {
            return false;
        }

        $this->current403Retries++;

        if ($this->current403Retries > $this->max403Retries) {
            $this->logger->warning('SessionHealthMonitor: Max 403 retries exceeded', [
                'max_retries' => $this->max403Retries,
            ]);
            return false;
        }

        $this->logger->info('SessionHealthMonitor: Attempting 403 retry', [
            'attempt' => $this->current403Retries,
            'max' => $this->max403Retries,
        ]);

        return true;
    }

    /**
     * Reset the 403 retry counter (called after successful request).
     */
    public function reset403Counter(): void
    {
        $this->current403Retries = 0;
    }

    /**
     * Refresh the session: clear CF cookies and reset timers.
     */
    public function refreshSession(CookieJar $cookieJar, UserAgentManager $userAgentManager): void
    {
        $this->clearCloudflareCookies($cookieJar);
        $userAgentManager->regenerate();
        $this->sessionStartTime = microtime(true);
        $this->current403Retries = 0;
        $this->logger->info('SessionHealthMonitor: Session refreshed');
    }

    /**
     * Clear Cloudflare-specific cookies from the cookie jar.
     */
    public function clearCloudflareCookies(CookieJar $cookieJar): void
    {
        // CookieJar doesn't have a direct remove method, so we rebuild it
        $remaining = [];
        foreach ($cookieJar as $cookie) {
            /** @var SetCookie $cookie */
            if (!in_array($cookie->getName(), self::CF_COOKIES, true)) {
                $remaining[] = $cookie;
            }
        }

        $cookieJar->clear();
        foreach ($remaining as $cookie) {
            $cookieJar->setCookie($cookie);
        }
    }

    /**
     * Record that a request was made (update timing).
     */
    public function recordRequest(): void
    {
        $this->lastRequestTime = microtime(true);
    }
}
