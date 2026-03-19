<?php

declare(strict_types=1);

namespace CloudScraper\Tests;

use CloudScraper\ProxyManager;
use PHPUnit\Framework\TestCase;

class ProxyManagerTest extends TestCase
{
    public function testGetProxyReturnsNullWhenEmpty(): void
    {
        $manager = new ProxyManager();
        $this->assertNull($manager->getProxy());
    }

    public function testSequentialRotation(): void
    {
        $proxies = ['http://proxy1:8080', 'http://proxy2:8080', 'http://proxy3:8080'];
        $manager = new ProxyManager($proxies, ['rotation_strategy' => 'sequential']);

        $first = $manager->getProxy();
        $second = $manager->getProxy();
        $third = $manager->getProxy();
        $fourth = $manager->getProxy(); // Should wrap around

        $this->assertSame('http://proxy1:8080', $first['http']);
        $this->assertSame('http://proxy2:8080', $second['http']);
        $this->assertSame('http://proxy3:8080', $third['http']);
        $this->assertSame('http://proxy1:8080', $fourth['http']);
    }

    public function testRandomRotation(): void
    {
        $proxies = ['http://proxy1:8080', 'http://proxy2:8080', 'http://proxy3:8080'];
        $manager = new ProxyManager($proxies, ['rotation_strategy' => 'random']);

        $proxy = $manager->getProxy();
        $this->assertNotNull($proxy);
        $this->assertContains($proxy['http'], $proxies);
    }

    public function testSmartRotation(): void
    {
        $proxies = ['http://proxy1:8080', 'http://proxy2:8080'];
        $manager = new ProxyManager($proxies, ['rotation_strategy' => 'smart']);

        // Report proxy1 as failing and proxy2 as succeeding
        $manager->reportSuccess('http://proxy2:8080');
        $manager->reportFailure('http://proxy1:8080');

        // Smart should prefer proxy2 even though proxy1 is now banned
        $proxy = $manager->getProxy();
        $this->assertSame('http://proxy2:8080', $proxy['http']);
    }

    public function testBanAndRecovery(): void
    {
        $proxies = ['http://proxy1:8080'];
        $manager = new ProxyManager($proxies, ['ban_time' => 1]); // 1 second ban

        $manager->reportFailure('http://proxy1:8080');

        // Should still return the proxy (least recently banned recovery)
        $proxy = $manager->getProxy();
        $this->assertNotNull($proxy);
    }

    public function testAddAndRemoveProxy(): void
    {
        $manager = new ProxyManager();

        $manager->addProxy('http://new-proxy:8080');
        $this->assertTrue($manager->hasProxies());

        $proxy = $manager->getProxy();
        $this->assertSame('http://new-proxy:8080', $proxy['http']);

        $manager->removeProxy('http://new-proxy:8080');
        $this->assertFalse($manager->hasProxies());
    }

    public function testProxyStats(): void
    {
        $manager = new ProxyManager(['http://proxy1:8080']);

        $manager->reportSuccess('http://proxy1:8080');
        $manager->reportSuccess('http://proxy1:8080');
        $manager->reportFailure('http://proxy1:8080');

        $stats = $manager->getStats();
        $this->assertSame(2, $stats['http://proxy1:8080']['success']);
        $this->assertSame(1, $stats['http://proxy1:8080']['failure']);
    }

    public function testDictFormatProxies(): void
    {
        $manager = new ProxyManager(['http' => 'http://proxy:8080', 'https' => 'https://proxy:8443']);
        $this->assertTrue($manager->hasProxies());
    }

    public function testProxyReturnsFormattedDict(): void
    {
        $manager = new ProxyManager(['http://proxy1:8080']);
        $proxy = $manager->getProxy();

        $this->assertArrayHasKey('http', $proxy);
        $this->assertArrayHasKey('https', $proxy);
    }
}
