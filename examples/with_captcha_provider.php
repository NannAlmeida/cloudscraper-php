<?php

/**
 * Example: Using an external CAPTCHA solving provider.
 */

require __DIR__ . '/../vendor/autoload.php';

use CloudScraper\CloudScraper;

$scraper = CloudScraper::create([
    'captcha' => [
        'provider' => '2captcha',        // or: anticaptcha, capsolver, capmonster
        'api_key' => 'YOUR_API_KEY_HERE',
    ],
    'browser' => [
        'browser' => 'chrome',
        'platform' => 'windows',
        'desktop' => true,
    ],
    'interpreter' => 'nodejs',
    'debug' => true,
]);

// If the site presents a Turnstile or CAPTCHA challenge,
// it will be automatically solved via the configured provider.
$response = $scraper->get('https://protected-site.com');

echo "Status: " . $response->getStatusCode() . PHP_EOL;
echo (string) $response->getBody() . PHP_EOL;
