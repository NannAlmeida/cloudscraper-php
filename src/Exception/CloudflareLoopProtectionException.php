<?php

declare(strict_types=1);

namespace CloudScraper\Exception;

/**
 * Thrown when maximum solve depth is reached (loop protection).
 */
class CloudflareLoopProtectionException extends CloudflareException
{
}
