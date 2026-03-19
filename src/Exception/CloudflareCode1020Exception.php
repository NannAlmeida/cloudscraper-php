<?php

declare(strict_types=1);

namespace CloudScraper\Exception;

/**
 * Thrown when Cloudflare firewall blocks the request (error code 1020).
 */
class CloudflareCode1020Exception extends CloudflareException
{
}
