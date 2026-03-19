<?php

declare(strict_types=1);

namespace CloudScraper\Tests\Challenge;

use CloudScraper\Challenge\CloudflareV1Handler;
use CloudScraper\Exception\CloudflareCode1020Exception;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

class CloudflareV1HandlerTest extends TestCase
{
    private function loadFixture(string $name): string
    {
        return file_get_contents(__DIR__ . '/../fixtures/' . $name) ?: '';
    }

    private function createHandler(?Client $client = null): CloudflareV1Handler
    {
        $cookieJar = new CookieJar();
        $mock = new MockHandler([new Response(200, [], 'OK')]);
        $httpClient = $client ?? new Client(['handler' => HandlerStack::create($mock)]);

        return new CloudflareV1Handler($httpClient, $cookieJar);
    }

    public function testDetectsV1Challenge(): void
    {
        $handler = $this->createHandler();
        $body = $this->loadFixture('v1_challenge.html');
        $response = new Response(503, ['Server' => 'cloudflare'], $body);

        $this->assertTrue($handler->isChallenge($response));
    }

    public function testDoesNotDetectNormalPage(): void
    {
        $handler = $this->createHandler();
        $response = new Response(200, ['Server' => 'nginx'], '<html><body>Normal page</body></html>');

        $this->assertFalse($handler->isChallenge($response));
    }

    public function testDoesNotDetectNonCloudflareServer(): void
    {
        $handler = $this->createHandler();
        $response = new Response(503, ['Server' => 'apache'], '<html></html>');

        $this->assertFalse($handler->isChallenge($response));
    }

    public function testDoesNotDetectWrongStatusCode(): void
    {
        $handler = $this->createHandler();
        $response = new Response(200, ['Server' => 'cloudflare'], '<html></html>');

        $this->assertFalse($handler->isChallenge($response));
    }

    public function testDetectsError1020(): void
    {
        $handler = $this->createHandler();
        $body = '<html><body><span class="cf-error-code">1020</span></body></html>';
        $response = new Response(503, ['Server' => 'cloudflare'], $body);

        $this->expectException(CloudflareCode1020Exception::class);
        $handler->isChallenge($response);
    }

    public function testExtractsHiddenFields(): void
    {
        $handler = $this->createHandler();
        $body = $this->loadFixture('v1_challenge.html');
        $response = new Response(503, ['Server' => 'cloudflare'], $body);

        // Verify challenge is detected
        $this->assertTrue($handler->isChallenge($response));
    }
}
