<?php

declare(strict_types=1);

namespace CloudScraper\Tests\Challenge;

use CloudScraper\Challenge\CloudflareV2Handler;
use CloudScraper\Exception\CloudflareCode1020Exception;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

class CloudflareV2HandlerTest extends TestCase
{
    private function loadFixture(string $name): string
    {
        return file_get_contents(__DIR__ . '/../fixtures/' . $name) ?: '';
    }

    private function createHandler(): CloudflareV2Handler
    {
        $cookieJar = new CookieJar();
        $mock = new MockHandler([new Response(200, [], 'OK')]);
        $httpClient = new Client(['handler' => HandlerStack::create($mock)]);

        return new CloudflareV2Handler($httpClient, $cookieJar);
    }

    public function testDetectsV2Challenge(): void
    {
        $handler = $this->createHandler();
        $body = $this->loadFixture('v2_challenge.html');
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
        $response = new Response(403, ['Server' => 'nginx'], '<html></html>');

        $this->assertFalse($handler->isChallenge($response));
    }

    public function testDetectsError1020(): void
    {
        $handler = $this->createHandler();
        $body = '<html><body><span class="cf-error-code">1020</span></body></html>';
        $response = new Response(403, ['Server' => 'cloudflare'], $body);

        $this->expectException(CloudflareCode1020Exception::class);
        $handler->isChallenge($response);
    }

    public function testDetectsV2CaptchaChallenge(): void
    {
        $handler = $this->createHandler();
        $body = '<html><script>orchestrate/captcha/v1</script></html>';
        $response = new Response(403, ['Server' => 'cloudflare'], $body);

        $this->assertTrue($handler->isCaptchaChallenge($response));
    }

    public function testDoesNotDetectV2CaptchaOnNormalPage(): void
    {
        $handler = $this->createHandler();
        $response = new Response(200, ['Server' => 'cloudflare'], '<html>Normal</html>');

        $this->assertFalse($handler->isCaptchaChallenge($response));
    }
}
