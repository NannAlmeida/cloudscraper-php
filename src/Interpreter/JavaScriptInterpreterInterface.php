<?php

declare(strict_types=1);

namespace CloudScraper\Interpreter;

/**
 * Interface for JavaScript interpreters used to solve Cloudflare challenges.
 */
interface JavaScriptInterpreterInterface
{
    /**
     * Evaluate JavaScript code and return the result.
     *
     * @param string $jsCode The JavaScript code to execute.
     * @param string $domain The domain for context (used in challenge calculations).
     * @return string The result of the JavaScript evaluation.
     */
    public function eval(string $jsCode, string $domain): string;

    /**
     * Get the interpreter name.
     */
    public function getName(): string;
}
