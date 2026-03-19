<?php

/**
 * Basic usage example: Bypass Cloudflare protection automatically.
 */

require __DIR__ . '/../vendor/autoload.php';

use CloudScraper\CloudScraper;

// Simple usage — creates a scraper with default settings
$scraper = CloudScraper::create();

// GET request with automatic Cloudflare bypass
$response = $scraper->get('https://example.com');

echo "Status: " . $response->getStatusCode() . PHP_EOL;
echo "Body length: " . strlen((string) $response->getBody()) . PHP_EOL;
echo PHP_EOL;

// POST request
$response = $scraper->post('https://example.com/api/data', [
    'json' => ['key' => 'value'],
]);

echo "POST Status: " . $response->getStatusCode() . PHP_EOL;

// Access cookies
foreach ($scraper->getCookieJar() as $cookie) {
    echo "Cookie: {$cookie->getName()} = {$cookie->getValue()}" . PHP_EOL;
}
