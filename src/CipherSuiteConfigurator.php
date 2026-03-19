<?php

declare(strict_types=1);

namespace CloudScraper;

use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Configures TLS/SSL cipher suites for cURL to simulate browser TLS fingerprints.
 *
 * Provides CURLOPT_* options that can be passed to Guzzle's 'curl' option key
 * to control cipher suites, TLS version, and ECDH curves.
 */
class CipherSuiteConfigurator
{
    private UserAgentManager $userAgentManager;
    private string $ecdhCurve;
    /** @var list<string>|null */
    private ?array $customCipherSuites;
    private bool $rotateCiphers;
    private int $requestCount = 0;
    private LoggerInterface $logger;

    /**
     * @param list<string>|null $customCipherSuites Override cipher suites (null = use browser default).
     */
    public function __construct(
        UserAgentManager $userAgentManager,
        ?array $customCipherSuites = null,
        string $ecdhCurve = 'prime256v1',
        bool $rotateCiphers = true,
        ?LoggerInterface $logger = null,
    ) {
        $this->userAgentManager = $userAgentManager;
        $this->customCipherSuites = $customCipherSuites;
        $this->ecdhCurve = $ecdhCurve;
        $this->rotateCiphers = $rotateCiphers;
        $this->logger = $logger ?? new NullLogger();
    }

    /**
     * Get cURL options for TLS fingerprinting.
     *
     * @return array<int, mixed> Array of CURLOPT_* => value pairs.
     */
    public function getCurlOptions(): array
    {
        $ciphers = $this->getActiveCipherSuites();
        $cipherString = implode(':', $ciphers);

        $options = [
            CURLOPT_SSL_CIPHER_LIST => $cipherString,
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
        ];

        if (defined('CURLOPT_SSL_EC_CURVES')) {
            $options[CURLOPT_SSL_EC_CURVES] = $this->ecdhCurve;
        }

        $this->requestCount++;

        return $options;
    }

    /**
     * Rotate cipher suites to avoid static fingerprinting.
     * Returns a shuffled subset of the cipher suites.
     *
     * @return list<string>
     */
    public function getActiveCipherSuites(): array
    {
        $baseCiphers = $this->customCipherSuites ?? $this->userAgentManager->getCipherSuites();

        if (!$this->rotateCiphers || count($baseCiphers) <= 3) {
            return $baseCiphers;
        }

        // Keep TLS 1.3 ciphers (TLS_*) always at the top, rotate TLS 1.2 ciphers
        $tls13 = [];
        $tls12 = [];

        foreach ($baseCiphers as $cipher) {
            if (str_starts_with($cipher, 'TLS_')) {
                $tls13[] = $cipher;
            } else {
                $tls12[] = $cipher;
            }
        }

        // Rotate TLS 1.2 ciphers: use a sliding window based on request count
        if ($this->rotateCiphers && count($tls12) > 4) {
            $offset = $this->requestCount % count($tls12);
            $rotated = array_merge(
                array_slice($tls12, $offset),
                array_slice($tls12, 0, $offset)
            );
            $tls12 = $rotated;
        }

        return array_values(array_merge($tls13, $tls12));
    }

    /**
     * Reset the rotation counter.
     */
    public function reset(): void
    {
        $this->requestCount = 0;
    }
}
