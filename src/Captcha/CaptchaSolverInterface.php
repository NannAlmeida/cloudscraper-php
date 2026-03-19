<?php

declare(strict_types=1);

namespace CloudScraper\Captcha;

/**
 * Interface for external CAPTCHA solving providers.
 */
interface CaptchaSolverInterface
{
    /**
     * Solve a CAPTCHA challenge via an external service.
     *
     * @param string $captchaType Type of captcha (recaptcha, hcaptcha, turnstile).
     * @param string $url The page URL where the captcha appears.
     * @param string $siteKey The site key extracted from the page.
     * @param array<string, mixed> $params Additional parameters for the solver.
     * @return string The solved captcha token.
     */
    public function solve(string $captchaType, string $url, string $siteKey, array $params = []): string;

    /**
     * Get the provider name.
     */
    public function getName(): string;
}
