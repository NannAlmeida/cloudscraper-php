<?php

declare(strict_types=1);

namespace CloudScraper\Captcha;

use CloudScraper\Exception\CloudflareCaptchaException;

/**
 * Factory for creating CAPTCHA solver instances based on provider name.
 */
class CaptchaSolverFactory
{
    /** @var array<string, class-string<CaptchaSolverInterface>> */
    private const PROVIDER_MAP = [
        '2captcha' => TwoCaptchaSolver::class,
        'anticaptcha' => AntiCaptchaSolver::class,
        'capsolver' => CapSolverSolver::class,
        'capmonster' => CapMonsterSolver::class,
    ];

    /**
     * Create a CAPTCHA solver for the specified provider.
     *
     * @param array<string, mixed> $config Provider configuration with 'provider' and 'api_key'.
     * @return CaptchaSolverInterface
     * @throws CloudflareCaptchaException If provider is unknown or not configured.
     */
    public static function create(array $config): CaptchaSolverInterface
    {
        $provider = strtolower($config['provider'] ?? '');
        $apiKey = $config['api_key'] ?? '';

        if ($provider === '' || $apiKey === '') {
            throw new CloudflareCaptchaException(
                'CAPTCHA provider configuration requires "provider" and "api_key".'
            );
        }

        $class = self::PROVIDER_MAP[$provider] ?? null;
        if ($class === null) {
            throw new CloudflareCaptchaException(
                "Unknown CAPTCHA provider: {$provider}. Available: " . implode(', ', array_keys(self::PROVIDER_MAP))
            );
        }

        return new $class((string) $apiKey);
    }

    /**
     * Check if a provider is supported.
     */
    public static function isSupported(string $provider): bool
    {
        return isset(self::PROVIDER_MAP[strtolower($provider)]);
    }
}
