<?php

declare(strict_types=1);

namespace CloudScraper\Interpreter;

use CloudScraper\Exception\CloudflareSolveException;

/**
 * JavaScript interpreter using Node.js via proc_open.
 *
 * Executes JavaScript in a sandboxed Node.js vm.runInNewContext
 * with a 4-second timeout for security.
 */
class NodeJsInterpreter implements JavaScriptInterpreterInterface
{
    private string $nodePath;

    public function __construct(string $nodePath = 'node')
    {
        $this->nodePath = $nodePath;
    }

    /**
     * {@inheritdoc}
     */
    public function eval(string $jsCode, string $domain): string
    {
        if (!$this->isAvailable()) {
            throw new CloudflareSolveException(
                'Node.js is not available. Ensure "node" is in the system PATH.'
            );
        }

        // Encode JS to base64 to avoid shell escaping issues
        $encoded = base64_encode($jsCode);

        // Build a safe Node.js script using vm.runInNewContext for sandboxing
        $nodeScript = sprintf(
            'const vm = require("vm");'
            . 'try {'
            . '  const code = Buffer.from("%s", "base64").toString("utf-8");'
            . '  const sandbox = {};'
            . '  const result = vm.runInNewContext(code, sandbox, {timeout: 4000});'
            . '  process.stdout.write(String(result));'
            . '} catch(e) {'
            . '  process.stderr.write(e.message);'
            . '  process.exit(1);'
            . '}',
            $encoded
        );

        $descriptors = [
            0 => ['pipe', 'r'], // stdin
            1 => ['pipe', 'w'], // stdout
            2 => ['pipe', 'w'], // stderr
        ];

        $process = proc_open(
            [$this->nodePath, '-e', $nodeScript],
            $descriptors,
            $pipes,
        );

        if (!is_resource($process)) {
            throw new CloudflareSolveException('Failed to start Node.js process');
        }

        fclose($pipes[0]);

        $stdout = stream_get_contents($pipes[1]);
        fclose($pipes[1]);

        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[2]);

        $exitCode = proc_close($process);

        if ($exitCode !== 0) {
            throw new CloudflareSolveException(
                "Node.js execution failed (exit code {$exitCode}): " . ($stderr ?: 'Unknown error')
            );
        }

        return $stdout !== false ? trim($stdout) : '';
    }

    /**
     * {@inheritdoc}
     */
    public function getName(): string
    {
        return 'nodejs';
    }

    /**
     * Check if Node.js is available on the system.
     */
    public function isAvailable(): bool
    {
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];

        $process = proc_open(
            [$this->nodePath, '--version'],
            $descriptors,
            $pipes,
        );

        if (!is_resource($process)) {
            return false;
        }

        fclose($pipes[0]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        return proc_close($process) === 0;
    }
}
