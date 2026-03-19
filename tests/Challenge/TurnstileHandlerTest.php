<?php

declare(strict_types=1);

namespace CloudScraper\Tests\Challenge;

use CloudScraper\Challenge\TurnstileHandler;
use CloudScraper\Exception\CloudflareCaptchaException;
use CloudScraper\Exception\CloudflareCode1020Exception;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

class TurnstileHandlerTest extends TestCase
{
    private function loadFixture(string $name): string
    {
        return file_get_contents(__DIR__ . '/../fixtures/' . $name) ?: '';
    }

    private function createHandler(): TurnstileHandler
    {
        $cookieJar = new CookieJar();
        $mock = new MockHandler([new Response(200, [], 'OK')]);
        $httpClient = new Client(['handler' => HandlerStack::create($mock)]);

        return new TurnstileHandler($httpClient, $cookieJar);
    }

    public function testDetectsTurnstileChallenge(): void
    {
        $handler = $this->createHandler();
        $body = $this->loadFixture('turnstile_challenge.html');
        $response = new Response(403, ['Server' => 'cloudflare'], $body);

        $this->assertTrue($handler->isChallenge($response));
    }

    public function testDetectsTurnstileViaScript(): void
    {
        $handler = $this->createHandler();
        $body = '<html><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></html>';
        $response = new Response(403, ['Server' => 'cloudflare'], $body);

        $this->assertTrue($handler->isChallenge($response));
    }

    public function testDoesNotDetectNormalPage(): void
    {
        $handler = $this->createHandler();
        $response = new Response(200, ['Server' => 'cloudflare'], '<html>Normal</html>');

        $this->assertFalse($handler->isChallenge($response));
    }

    public function testDoesNotDetectNonCloudflare(): void
    {
        $handler = $this->createHandler();
        $body = '<html><div class="cf-turnstile" data-sitekey="testkey"></div></html>';
        $response = new Response(403, ['Server' => 'nginx'], $body);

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

    public function testHandleThrowsWithoutCaptchaProvider(): void
    {
        $handler = $this->createHandler();
        $body = $this->loadFixture('turnstile_challenge.html');
        $response = new Response(403, ['Server' => 'cloudflare'], $body);

        $this->expectException(CloudflareCaptchaException::class);
        $handler->handle($response, 'https://example.com', []);
    }
}
