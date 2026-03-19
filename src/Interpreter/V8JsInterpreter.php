<?php

declare(strict_types=1);

namespace CloudScraper\Interpreter;

use CloudScraper\Exception\CloudflareSolveException;

/**
 * JavaScript interpreter using the V8Js PHP extension.
 *
 * Provides high-performance JavaScript execution when the V8Js
 * extension is compiled and installed.
 */
class V8JsInterpreter implements JavaScriptInterpreterInterface
{
    /**
     * {@inheritdoc}
     */
    public function eval(string $jsCode, string $domain): string
    {
        if (!$this->isAvailable()) {
            throw new CloudflareSolveException(
                'V8Js extension is not available. Install the V8Js PHP extension or use the "nodejs" interpreter.'
            );
        }

        /** @var \V8Js $v8 */
        $v8 = new \V8Js();

        try {
            $result = $v8->executeString($jsCode, 'challenge.js', \V8Js::FLAG_NONE, 4000);
            return (string) $result;
        } catch (\V8JsException $e) {
            throw new CloudflareSolveException('V8Js execution failed: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * {@inheritdoc}
     */
    public function getName(): string
    {
        return 'v8js';
    }

    /**
     * Check if the V8Js extension is available.
     */
    public function isAvailable(): bool
    {
        return class_exists(\V8Js::class);
    }
}
