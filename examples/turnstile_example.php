<?php

/**
 * Example: Handling Turnstile challenges with external tokens.
 */

require __DIR__ . '/../vendor/autoload.php';

use CloudScraper\CloudScraper;

// Method 1: Automatic Turnstile solving with CAPTCHA provider
$scraper = CloudScraper::create([
    'captcha' => [
        'provider' => 'capsolver',
        'api_key' => 'YOUR_CAPSOLVER_KEY',
    ],
]);

$response = $scraper->get('https://turnstile-protected-site.com');
echo "Status: " . $response->getStatusCode() . PHP_EOL;

// Method 2: Get clearance tokens for use in other HTTP clients
[$cookies, $userAgent] = CloudScraper::getTokens('https://turnstile-protected-site.com', [
    'captcha' => [
        'provider' => 'capsolver',
        'api_key' => 'YOUR_CAPSOLVER_KEY',
    ],
]);

echo "Cookies obtained:" . PHP_EOL;
foreach ($cookies as $name => $value) {
    echo "  {$name} = {$value}" . PHP_EOL;
}
echo "User-Agent: {$userAgent}" . PHP_EOL;

// Method 3: Get cookie string ready for cURL or other clients
[$cookieString, $userAgent] = CloudScraper::getCookieString('https://turnstile-protected-site.com', [
    'captcha' => [
        'provider' => 'capsolver',
        'api_key' => 'YOUR_CAPSOLVER_KEY',
    ],
]);

echo "Cookie header: {$cookieString}" . PHP_EOL;
