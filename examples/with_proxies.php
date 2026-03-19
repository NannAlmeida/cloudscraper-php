<?php

/**
 * Example: Using rotating proxies with smart selection strategy.
 */

require __DIR__ . '/../vendor/autoload.php';

use CloudScraper\CloudScraper;

$scraper = CloudScraper::create([
    'rotating_proxies' => [
        'http://user:pass@proxy1.example.com:8080',
        'http://user:pass@proxy2.example.com:8080',
        'http://user:pass@proxy3.example.com:8080',
    ],
    'proxy_options' => [
        'rotation_strategy' => 'smart', // Options: sequential, random, smart
        'ban_time' => 300,              // Ban failing proxies for 5 minutes
    ],
    'enable_stealth' => true,
    'stealth_options' => [
        'min_delay' => 1.0,
        'max_delay' => 3.0,
        'human_like_delays' => true,
        'randomize_headers' => true,
        'browser_quirks' => true,
    ],
    'session_refresh_interval' => 1800, // Refresh session every 30 minutes
]);

// Make multiple requests — proxies will rotate automatically
$urls = [
    'https://example.com/page1',
    'https://example.com/page2',
    'https://example.com/page3',
];

foreach ($urls as $url) {
    $response = $scraper->get($url);
    echo "[{$response->getStatusCode()}] {$url}" . PHP_EOL;
}
