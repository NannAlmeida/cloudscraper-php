<?php

declare(strict_types=1);

namespace CloudScraper\Tests\Challenge;

use CloudScraper\Challenge\CloudflareV3Handler;
use CloudScraper\Exception\CloudflareCode1020Exception;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

class CloudflareV3HandlerTest extends TestCase
{
    private function loadFixture(string $name): string
    {
        return file_get_contents(__DIR__ . '/../fixtures/' . $name) ?: '';
    }

    private function createHandler(): CloudflareV3Handler
    {
        $cookieJar = new CookieJar();
        $mock = new MockHandler([new Response(200, [], 'OK')]);
        $httpClient = new Client(['handler' => HandlerStack::create($mock)]);

        return new CloudflareV3Handler($httpClient, $cookieJar);
    }

    public function testDetectsV3ChallengeViaOrchestrate(): void
    {
        $handler = $this->createHandler();
        $body = $this->loadFixture('v3_challenge.html');
        $response = new Response(403, ['Server' => 'cloudflare'], $body);

        $this->assertTrue($handler->isChallenge($response));
    }

    public function testDetectsV3ChallengeViaCfChlCtx(): void
    {
        $handler = $this->createHandler();
        $body = '<html><script>window._cf_chl_ctx = {"test": true};</script></html>';
        $response = new Response(403, ['Server' => 'cloudflare'], $body);

        $this->assertTrue($handler->isChallenge($response));
    }

    public function testDetectsV3ChallengeViaRtTk(): void
    {
        $handler = $this->createHandler();
        $body = '<html><form class="challenge-form"><input name="__cf_chl_rt_tk=" /></form></html>';
        $response = new Response(503, ['Server' => 'cloudflare'], $body);

        $this->assertTrue($handler->isChallenge($response));
    }

    public function testDoesNotDetectNormalPage(): void
    {
        $handler = $this->createHandler();
        $response = new Response(200, ['Server' => 'cloudflare'], '<html>Normal</html>');

        $this->assertFalse($handler->isChallenge($response));
    }

    public function testDetectsError1020(): void
    {
        $handler = $this->createHandler();
        $body = '<html><span class="cf-error-code">1020</span></html>';
        $response = new Response(403, ['Server' => 'cloudflare'], $body);

        $this->expectException(CloudflareCode1020Exception::class);
        $handler->isChallenge($response);
    }
}
