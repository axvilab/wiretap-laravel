<?php

namespace Axvi\Wiretap\Drivers;

use Axvi\Wiretap\Contracts\DriverInterface;
use Illuminate\Support\Facades\Log;

class HttpDriver implements DriverInterface
{
    /** One handle per process, so the connection to the server is kept open between payloads. */
    private static ?\CurlHandle $handle = null;

    /** When a failure was last logged; failures are logged at most every five minutes. */
    private static ?float $warnedAt = null;

    public function __construct(
        protected string $endpoint,
        protected int $timeoutMs = 50,
    ) {}

    public function send(string $payload): void
    {
        $headers = [
            'Content-Type: application/json',
            'Content-Encoding: gzip',
        ];

        $ingestKey = (string) config('wiretap.ingest_key', '');
        if ($ingestKey !== '') {
            $headers[] = 'X-Wiretap-Key: ' . $ingestKey;
        }

        $ch = self::$handle ??= curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL => $this->endpoint,
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => gzencode($payload, 6),
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT_MS => $this->timeoutMs,
            CURLOPT_CONNECTTIMEOUT_MS => $this->timeoutMs,
            CURLOPT_NOSIGNAL => 1,
        ]);

        @curl_exec($ch);
        $errno = curl_errno($ch);
        $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);

        if ($errno === 0 && $httpCode < 400) {
            return;
        }

        // A handle that failed may hold a broken connection: start the next one afresh.
        self::$handle = null;

        $now = microtime(true);
        if (self::$warnedAt === null || $now - self::$warnedAt > 300) {
            self::$warnedAt = $now;
            $error = $errno !== 0 ? curl_strerror($errno) : "HTTP {$httpCode}";
            Log::warning("[Wiretap] Cannot reach server at {$this->endpoint}: {$error}");
        }
    }
}
