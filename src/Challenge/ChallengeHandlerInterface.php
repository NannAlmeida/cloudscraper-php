<?php

declare(strict_types=1);

namespace CloudScraper\Challenge;

use Psr\Http\Message\ResponseInterface;

/**
 * Interface for handling Cloudflare challenges.
 */
interface ChallengeHandlerInterface extends ChallengeDetectorInterface
{
    /**
     * Handle and resolve a Cloudflare challenge.
     *
     * @param ResponseInterface $response The response containing the challenge.
     * @param string $url The original request URL.
     * @param array<string, mixed> $requestOptions The original request options.
     * @return ResponseInterface The resolved response after bypassing the challenge.
     */
    public function handle(ResponseInterface $response, string $url, array $requestOptions): ResponseInterface;
}
