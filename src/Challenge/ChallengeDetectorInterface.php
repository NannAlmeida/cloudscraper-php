<?php

declare(strict_types=1);

namespace CloudScraper\Challenge;

use Psr\Http\Message\ResponseInterface;

/**
 * Interface for detecting Cloudflare challenges in HTTP responses.
 */
interface ChallengeDetectorInterface
{
    /**
     * Determine if the response contains a Cloudflare challenge.
     */
    public function isChallenge(ResponseInterface $response): bool;
}
