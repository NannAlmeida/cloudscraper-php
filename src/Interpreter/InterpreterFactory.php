<?php

declare(strict_types=1);

namespace CloudScraper\Interpreter;

use CloudScraper\Exception\CloudflareSolveException;

/**
 * Factory for creating JavaScript interpreter instances.
 */
class InterpreterFactory
{
    /**
     * Create a JavaScript interpreter by name.
     *
     * @param string $name Interpreter name: 'nodejs' or 'v8js'.
     * @return JavaScriptInterpreterInterface
     * @throws CloudflareSolveException If the requested interpreter is not available.
     */
    public static function create(string $name = 'nodejs'): JavaScriptInterpreterInterface
    {
        return match (strtolower($name)) {
            'nodejs', 'node' => new NodeJsInterpreter(),
            'v8js', 'v8' => new V8JsInterpreter(),
            default => throw new CloudflareSolveException(
                "Unknown JavaScript interpreter: {$name}. Available: nodejs, v8js"
            ),
        };
    }
}
