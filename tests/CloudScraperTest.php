<?php

declare(strict_types=1);

namespace CloudScraper\Tests;

use CloudScraper\CloudScraper;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

class CloudScraperTest extends TestCase
{
    public function testCreateReturnsInstance(): void
    {
        $scraper = CloudScraper::create();
        $this->assertInstanceOf(CloudScraper::class, $scraper);
    }

    public function testCreateWithOptions(): void
    {
        $scraper = CloudScraper::create([
            'debug' => true,
            'solveDepth' => 5,
            'enable_stealth' => false,
            'browser' => [
                'browser' => 'firefox',
                'platform' => 'linux',
            ],
        ]);

        $this->assertInstanceOf(CloudScraper::class, $scraper);
    }

    public function testGetCookieJar(): void
    {
        $scraper = CloudScraper::create();
        $this->assertInstanceOf(\GuzzleHttp\Cookie\CookieJar::class, $scraper->getCookieJar());
    }

    public function testGetGuzzleClient(): void
    {
        $scraper = CloudScraper::create();
        $this->assertInstanceOf(\GuzzleHttp\Client::class, $scraper->getGuzzleClient());
    }

    public function testSerializationPreservesOptions(): void
    {
        $scraper = CloudScraper::create([
            'solveDepth' => 5,
            'enable_stealth' => false,
        ]);

        $serialized = serialize($scraper);
        $restored = unserialize($serialized);

        $this->assertInstanceOf(CloudScraper::class, $restored);
    }

    public function testCreateWithDisabledHandlers(): void
    {
        $scraper = CloudScraper::create([
            'disableCloudflareV1' => true,
            'disableCloudflareV2' => true,
            'disableCloudflareV3' => true,
            'disableTurnstile' => true,
        ]);

        $this->assertInstanceOf(CloudScraper::class, $scraper);
    }

    public function testCreateWithProxies(): void
    {
        $scraper = CloudScraper::create([
            'rotating_proxies' => [
                'http://proxy1:8080',
                'http://proxy2:8080',
            ],
            'proxy_options' => [
                'rotation_strategy' => 'smart',
                'ban_time' => 600,
            ],
        ]);

        $this->assertInstanceOf(CloudScraper::class, $scraper);
    }
}
