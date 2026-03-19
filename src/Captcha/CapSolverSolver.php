<?php

declare(strict_types=1);

namespace CloudScraper\Captcha;

use CloudScraper\Exception\CaptchaApiException;
use CloudScraper\Exception\CaptchaServiceException;
use GuzzleHttp\Client;

/**
 * CAPTCHA solver using the CapSolver service.
 *
 * Uses AntiCloudflareTask for Turnstile challenges.
 */
class CapSolverSolver implements CaptchaSolverInterface
{
    private const BASE_URL = 'https://api.capsolver.com';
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
            'recaptcha', 'reCaptcha' => 'ReCaptchaV2TaskProxyLess',
            'hcaptcha', 'hCaptcha' => 'HCaptchaTaskProxyLess',
            'turnstile' => 'AntiCloudflareTask',
            default => throw new CaptchaApiException("Unsupported captcha type: {$captchaType}"),
        };

        $taskId = $this->createTask($taskType, $url, $siteKey, $params);
        return $this->pollResult($taskId);
    }

    /**
     * {@inheritdoc}
     */
    public function getName(): string
    {
        return 'capsolver';
    }

    /**
     * @param array<string, mixed> $params
     */
    private function createTask(string $taskType, string $url, string $siteKey, array $params): string
    {
        $task = [
            'type' => $taskType,
            'websiteURL' => $url,
            'websiteKey' => $siteKey,
        ];

        if (isset($params['metadata'])) {
            $task['metadata'] = $params['metadata'];
        }

        $response = $this->httpClient->post(self::BASE_URL . '/createTask', [
            'json' => [
                'clientKey' => $this->apiKey,
                'task' => $task,
            ],
        ]);

        $body = json_decode((string) $response->getBody(), true);

        if (!is_array($body) || ($body['errorId'] ?? 1) !== 0) {
            $error = $body['errorDescription'] ?? 'Unknown error';
            throw new CaptchaApiException("CapSolver task creation failed: {$error}");
        }

        return (string) $body['taskId'];
    }

    private function pollResult(string $taskId): string
    {
        $startTime = time();

        sleep(5);

        while ((time() - $startTime) < self::TIMEOUT) {
            $response = $this->httpClient->post(self::BASE_URL . '/getTaskResult', [
                'json' => [
                    'clientKey' => $this->apiKey,
                    'taskId' => $taskId,
                ],
            ]);

            $body = json_decode((string) $response->getBody(), true);

            if (!is_array($body)) {
                throw new CaptchaServiceException('Invalid response from CapSolver');
            }

            if (($body['errorId'] ?? 1) !== 0) {
                $error = $body['errorDescription'] ?? 'Unknown error';
                throw new CaptchaApiException("CapSolver error: {$error}");
            }

            $status = $body['status'] ?? '';
            if ($status === 'ready') {
                return (string) ($body['solution']['gRecaptchaResponse']
                    ?? $body['solution']['token']
                    ?? '');
            }

            sleep(self::POLL_INTERVAL);
        }

        throw new CaptchaServiceException('CapSolver solving timeout exceeded');
    }
}
