<?php

declare(strict_types=1);

namespace CloudScraper\Captcha;

use CloudScraper\Exception\CaptchaApiException;
use CloudScraper\Exception\CaptchaServiceException;
use GuzzleHttp\Client;

/**
 * CAPTCHA solver using the Anti-Captcha service.
 */
class AntiCaptchaSolver implements CaptchaSolverInterface
{
    private const BASE_URL = 'https://api.anti-captcha.com';
    private const POLL_INTERVAL = 5;
    private const TIMEOUT = 180;

    private string $apiKey;
    private Client $httpClient;

    public function __construct(string $apiKey)
    {
        $this->apiKey = $apiKey;
        $this->httpClient = new Client(['timeout' => 30]);
    }

    /**
     * {@inheritdoc}
     */
    public function solve(string $captchaType, string $url, string $siteKey, array $params = []): string
    {
        $taskType = match ($captchaType) {
            'recaptcha', 'reCaptcha' => 'RecaptchaV2TaskProxyless',
            'hcaptcha', 'hCaptcha' => 'HCaptchaTaskProxyless',
            'turnstile' => 'TurnstileTaskProxyless',
            default => throw new CaptchaApiException("Unsupported captcha type: {$captchaType}"),
        };

        $taskId = $this->createTask($taskType, $url, $siteKey);
        return $this->pollResult($taskId);
    }

    /**
     * {@inheritdoc}
     */
    public function getName(): string
    {
        return 'anticaptcha';
    }

    private function createTask(string $taskType, string $url, string $siteKey): int
    {
        $response = $this->httpClient->post(self::BASE_URL . '/createTask', [
            'json' => [
                'clientKey' => $this->apiKey,
                'task' => [
                    'type' => $taskType,
                    'websiteURL' => $url,
                    'websiteKey' => $siteKey,
                ],
            ],
        ]);

        $body = json_decode((string) $response->getBody(), true);

        if (!is_array($body) || ($body['errorId'] ?? 1) !== 0) {
            $error = $body['errorDescription'] ?? 'Unknown error';
            throw new CaptchaApiException("AntiCaptcha task creation failed: {$error}");
        }

        return (int) $body['taskId'];
    }

    private function pollResult(int $taskId): string
    {
        $startTime = time();

        sleep(10);

        while ((time() - $startTime) < self::TIMEOUT) {
            $response = $this->httpClient->post(self::BASE_URL . '/getTaskResult', [
                'json' => [
                    'clientKey' => $this->apiKey,
                    'taskId' => $taskId,
                ],
            ]);

            $body = json_decode((string) $response->getBody(), true);

            if (!is_array($body)) {
                throw new CaptchaServiceException('Invalid response from AntiCaptcha');
            }

            if (($body['errorId'] ?? 1) !== 0) {
                $error = $body['errorDescription'] ?? 'Unknown error';
                throw new CaptchaApiException("AntiCaptcha error: {$error}");
            }

            $status = $body['status'] ?? '';
            if ($status === 'ready') {
                return (string) ($body['solution']['gRecaptchaResponse']
                    ?? $body['solution']['token']
                    ?? '');
            }

            sleep(self::POLL_INTERVAL);
        }

        throw new CaptchaServiceException('AntiCaptcha solving timeout exceeded');
    }
}
