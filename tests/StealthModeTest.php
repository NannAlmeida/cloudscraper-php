<?php

declare(strict_types=1);

namespace CloudScraper\Tests;

use CloudScraper\StealthMode;
use PHPUnit\Framework\TestCase;

class StealthModeTest extends TestCase
{
    public function testApplyStealthHeadersWhenDisabled(): void
    {
        $stealth = new StealthMode(enabled: false);
        $headers = ['User-Agent' => 'Test/1.0'];

        $result = $stealth->applyStealthHeaders($headers);
        $this->assertSame($headers, $result);
    }

    public function testApplyStealthHeadersAddsChromQuirks(): void
    {
        $stealth = new StealthMode(
            enabled: true,
            browser: 'chrome',
            options: ['randomize_headers' => false, 'browser_quirks' => true],
        );

        $headers = ['User-Agent' => 'Chrome/125'];
        $result = $stealth->applyStealthHeaders($headers);

        $this->assertArrayHasKey('sec-ch-ua', $result);
        $this->assertArrayHasKey('sec-ch-ua-mobile', $result);
        $this->assertArrayHasKey('Sec-Fetch-Site', $result);
        $this->assertSame('none', $result['Sec-Fetch-Site']);
    }

    public function testApplyStealthHeadersAddsFirefoxQuirks(): void
    {
        $stealth = new StealthMode(
            enabled: true,
            browser: 'firefox',
            options: ['randomize_headers' => false, 'browser_quirks' => true],
        );

        $headers = ['User-Agent' => 'Firefox/126'];
        $result = $stealth->applyStealthHeaders($headers);

        $this->assertArrayHasKey('Upgrade-Insecure-Requests', $result);
        $this->assertArrayHasKey('Connection', $result);
        $this->assertArrayNotHasKey('sec-ch-ua', $result);
    }

    public function testHeaderRandomization(): void
    {
        $stealth = new StealthMode(
            enabled: true,
            browser: 'chrome',
            options: ['randomize_headers' => true, 'browser_quirks' => false],
        );

        $headers = ['User-Agent' => 'Test'];
        $result = $stealth->applyStealthHeaders($headers);

        $this->assertArrayHasKey('Accept', $result);
        $this->assertArrayHasKey('Accept-Language', $result);
    }

    public function testHeaderOrdering(): void
    {
        $stealth = new StealthMode(
            enabled: true,
            browser: 'chrome',
            options: ['randomize_headers' => false, 'browser_quirks' => true],
        );

        $headers = [
            'Accept' => 'text/html',
            'User-Agent' => 'Chrome',
            'Connection' => 'keep-alive',
        ];

        $result = $stealth->applyStealthHeaders($headers);
        $keys = array_keys($result);

        // Connection should come before User-Agent in Chrome ordering
        $connPos = array_search('Connection', $keys, true);
        $uaPos = array_search('User-Agent', $keys, true);
        $this->assertNotFalse($connPos);
        $this->assertNotFalse($uaPos);
        $this->assertLessThan($uaPos, $connPos);
    }
}
