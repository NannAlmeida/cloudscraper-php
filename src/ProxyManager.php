<?php

declare(strict_types=1);

namespace CloudScraper;

use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Manages proxy rotation with sequential, random, and smart strategies.
 *
 * Tracks success/failure rates per proxy, auto-bans failing proxies,
 * and recovers when all proxies are banned.
 */
class ProxyManager
{
    /** @var list<string> */
    private array $proxies = [];

    /** @var array<string, array{success: int, failure: int, last_used: float, banned_until: float}> */
    private array $stats = [];

    private string $strategy;
    private int $banTime;
    private int $currentIndex = 0;
    private LoggerInterface $logger;

    /**
     * @param list<string>|array{http: string, https: string}|null $proxies Proxy list or proxy dict.
     * @param array<string, mixed> $options Rotation options: rotation_strategy, ban_time.
     */
    public function __construct(array|null $proxies = null, array $options = [], ?LoggerInterface $logger = null)
    {
        $this->logger = $logger ?? new NullLogger();
        $this->strategy = (string) ($options['rotation_strategy'] ?? 'sequential');
        $this->banTime = (int) ($options['ban_time'] ?? 300);

        if ($proxies !== null) {
            $this->setProxies($proxies);
        }
    }

    /**
     * Get the next proxy to use based on the configured strategy.
     *
     * @return array{http: string, https: string}|null Proxy dict or null if no proxies configured.
     */
    public function getProxy(): ?array
    {
        if (empty($this->proxies)) {
            return null;
        }

        $available = $this->getAvailableProxies();

        // If all proxies are banned, use the one banned least recently
        if (empty($available)) {
            $available = $this->getLeastRecentlyBanned();
            if ($available === null) {
                return null;
            }
            $selected = $available;
        } else {
            $selected = match ($this->strategy) {
                'random' => $this->selectRandom($available),
                'smart' => $this->selectSmart($available),
                default => $this->selectSequential($available),
            };
        }

        $this->stats[$selected]['last_used'] = microtime(true);
        $this->logger->debug('ProxyManager: Selected proxy', ['proxy' => $selected, 'strategy' => $this->strategy]);

        return $this->formatProxy($selected);
    }

    /**
     * Report a successful request through a proxy.
     */
    public function reportSuccess(array|string $proxy): void
    {
        $key = $this->normalizeProxy($proxy);
        if (isset($this->stats[$key])) {
            $this->stats[$key]['success']++;
            $this->stats[$key]['banned_until'] = 0.0;
        }
    }

    /**
     * Report a failed request through a proxy. May trigger auto-ban.
     */
    public function reportFailure(array|string $proxy): void
    {
        $key = $this->normalizeProxy($proxy);
        if (isset($this->stats[$key])) {
            $this->stats[$key]['failure']++;
            $this->stats[$key]['banned_until'] = microtime(true) + $this->banTime;
            $this->logger->info('ProxyManager: Proxy banned', [
                'proxy' => $key,
                'ban_seconds' => $this->banTime,
            ]);
        }
    }

    /**
     * Add a proxy to the pool.
     */
    public function addProxy(string $proxy): void
    {
        if (!in_array($proxy, $this->proxies, true)) {
            $this->proxies[] = $proxy;
            $this->initStats($proxy);
        }
    }

    /**
     * Remove a proxy from the pool.
     */
    public function removeProxy(string $proxy): void
    {
        $index = array_search($proxy, $this->proxies, true);
        if ($index !== false) {
            array_splice($this->proxies, (int) $index, 1);
            unset($this->stats[$proxy]);
        }
    }

    /**
     * Get statistics for all proxies.
     *
     * @return array<string, array{success: int, failure: int, last_used: float, banned_until: float}>
     */
    public function getStats(): array
    {
        return $this->stats;
    }

    /**
     * Check if proxies are configured.
     */
    public function hasProxies(): bool
    {
        return !empty($this->proxies);
    }

    /**
     * @param list<string>|array{http: string, https: string} $proxies
     */
    private function setProxies(array $proxies): void
    {
        // Handle dict format {http: ..., https: ...}
        if (isset($proxies['http']) || isset($proxies['https'])) {
            $proxy = $proxies['https'] ?? $proxies['http'] ?? '';
            if ($proxy !== '') {
                $this->proxies = [(string) $proxy];
                $this->initStats((string) $proxy);
            }
            return;
        }

        // Handle list of proxy strings
        foreach ($proxies as $proxy) {
            if (is_string($proxy) && $proxy !== '') {
                $this->proxies[] = $proxy;
                $this->initStats($proxy);
            }
        }
    }

    private function initStats(string $proxy): void
    {
        $this->stats[$proxy] = [
            'success' => 0,
            'failure' => 0,
            'last_used' => 0.0,
            'banned_until' => 0.0,
        ];
    }

    /**
     * @return list<string>
     */
    private function getAvailableProxies(): array
    {
        $now = microtime(true);
        $available = [];

        foreach ($this->proxies as $proxy) {
            if ($this->stats[$proxy]['banned_until'] <= $now) {
                $available[] = $proxy;
            }
        }

        return $available;
    }

    private function getLeastRecentlyBanned(): ?string
    {
        $earliest = null;
        $earliestTime = PHP_FLOAT_MAX;

        foreach ($this->proxies as $proxy) {
            $bannedUntil = $this->stats[$proxy]['banned_until'];
            if ($bannedUntil < $earliestTime) {
                $earliestTime = $bannedUntil;
                $earliest = $proxy;
            }
        }

        if ($earliest !== null) {
            $this->logger->warning('ProxyManager: All proxies banned, using least recently banned', [
                'proxy' => $earliest,
            ]);
        }

        return $earliest;
    }

    /**
     * @param list<string> $available
     */
    private function selectSequential(array $available): string
    {
        $this->currentIndex = $this->currentIndex % count($available);
        $selected = $available[$this->currentIndex];
        $this->currentIndex++;
        return $selected;
    }

    /**
     * @param list<string> $available
     */
    private function selectRandom(array $available): string
    {
        return $available[array_rand($available)];
    }

    /**
     * @param list<string> $available
     */
    private function selectSmart(array $available): string
    {
        $bestProxy = $available[0];
        $bestRate = -1.0;

        foreach ($available as $proxy) {
            $stats = $this->stats[$proxy];
            $total = $stats['success'] + $stats['failure'];
            $rate = $total > 0 ? $stats['success'] / $total : 0.5; // Unknown proxies get 50%
            if ($rate > $bestRate) {
                $bestRate = $rate;
                $bestProxy = $proxy;
            }
        }

        return $bestProxy;
    }

    /**
     * @return array{http: string, https: string}
     */
    private function formatProxy(string $proxy): array
    {
        return [
            'http' => $proxy,
            'https' => $proxy,
        ];
    }

    private function normalizeProxy(array|string $proxy): string
    {
        if (is_array($proxy)) {
            return (string) ($proxy['https'] ?? $proxy['http'] ?? '');
        }
        return $proxy;
    }
}
