<?php

declare(strict_types=1);

namespace CloudScraper\Captcha;

use CloudScraper\Exception\CaptchaApiException;
use CloudScraper\Exception\CaptchaServiceException;
use GuzzleHttp\Client;

/**
 * CAPTCHA solver using the 2Captcha service.
 *
 * Supports reCaptcha, hCaptcha, and Turnstile challenge types.
 * Uses polling to check for the solution.
 */
class TwoCaptchaSolver implements CaptchaSolverInterface
{
    private const BASE_URL = 'https://2captcha.com';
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
        $method = match ($captchaType) {
            'recaptcha', 'reCaptcha' => 'userrecaptcha',
            'hcaptcha', 'hCaptcha' => 'hcaptcha',
            'turnstile' => 'turnstile',
            default => throw new CaptchaApiException("Unsupported captcha type: {$captchaType}"),
        };

        $taskId = $this->submitTask($method, $url, $siteKey, $params);
        return $this->pollResult($taskId);
    }

    /**
     * {@inheritdoc}
     */
    public function getName(): string
    {
        return '2captcha';
    }

    private function submitTask(string $method, string $url, string $siteKey, array $params): string
    {
        $formParams = [
            'key' => $this->apiKey,
            'method' => $method,
            'googlekey' => $siteKey,
            'pageurl' => $url,
            'json' => 1,
        ];

        if (isset($params['action'])) {
            $formParams['action'] = $params['action'];
        }

        $response = $this->httpClient->post(self::BASE_URL . '/in.php', [
            'form_params' => $formParams,
        ]);

        $body = json_decode((string) $response->getBody(), true);

        if (!is_array($body) || ($body['status'] ?? 0) !== 1) {
            $error = $body['request'] ?? 'Unknown error';
            throw new CaptchaApiException("2Captcha submission failed: {$error}");
        }

        return (string) $body['request'];
    }

    private function pollResult(string $taskId): string
    {
        $startTime = time();

        // Initial wait before first poll
        sleep(10);

        while ((time() - $startTime) < self::TIMEOUT) {
            $response = $this->httpClient->get(self::BASE_URL . '/res.php', [
                'query' => [
                    'key' => $this->apiKey,
                    'action' => 'get',
                    'id' => $taskId,
                    'json' => 1,
                ],
            ]);

            $body = json_decode((string) $response->getBody(), true);

            if (!is_array($body)) {
                throw new CaptchaServiceException('Invalid response from 2Captcha');
            }

            if (($body['status'] ?? 0) === 1) {
                return (string) $body['request'];
            }

            $request = $body['request'] ?? '';
            if ($request === 'CAPCHA_NOT_READY') {
                sleep(self::POLL_INTERVAL);
                continue;
            }

            throw new CaptchaApiException("2Captcha error: {$request}");
        }

        throw new CaptchaServiceException('2Captcha solving timeout exceeded');
    }
}
