<?php

declare(strict_types=1);

namespace CloudScraper\Captcha;

use CloudScraper\Exception\CaptchaApiException;
use CloudScraper\Exception\CaptchaServiceException;
use GuzzleHttp\Client;

/**
 * CAPTCHA solver using the CapMonster Cloud service.
 */
class CapMonsterSolver implements CaptchaSolverInterface
{
    private const BASE_URL = 'https://api.capmonster.cloud';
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
            'recaptcha', 'reCaptcha' => 'NoCaptchaTaskProxyless',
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
        return 'capmonster';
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
            throw new CaptchaApiException("CapMonster task creation failed: {$error}");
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
                throw new CaptchaServiceException('Invalid response from CapMonster');
            }

            if (($body['errorId'] ?? 1) !== 0) {
                $error = $body['errorDescription'] ?? 'Unknown error';
                throw new CaptchaApiException("CapMonster error: {$error}");
            }

            $status = $body['status'] ?? '';
            if ($status === 'ready') {
                return (string) ($body['solution']['gRecaptchaResponse']
                    ?? $body['solution']['token']
                    ?? '');
            }

            sleep(self::POLL_INTERVAL);
        }

        throw new CaptchaServiceException('CapMonster solving timeout exceeded');
    }
}
