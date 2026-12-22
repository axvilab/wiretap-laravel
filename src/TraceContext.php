<?php

namespace Axvi\Wiretap;

/**
 * W3C trace ids: a trace id of 32 hex digits and a span id of 16.
 */
final class TraceContext
{
    public function __construct(
        public readonly string $traceId,
        public readonly string $spanId,
    ) {}

    /**
     * Reads a `traceparent` header (`00-<trace id>-<span id>-<flags>`); null when it isn't one.
     */
    public static function parse(mixed $header): ?self
    {
        if (! is_string($header)) {
            return null;
        }
        if (! preg_match('/^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/', strtolower(trim($header)), $m)) {
            return null;
        }
        if ($m[1] === str_repeat('0', 32) || $m[2] === str_repeat('0', 16)) {
            return null;
        }

        return new self($m[1], $m[2]);
    }

    /**
     * The `traceparent` value for this trace and span.
     */
    public function header(): string
    {
        return "00-{$this->traceId}-{$this->spanId}-01";
    }

    public static function newTraceId(): string
    {
        return bin2hex(random_bytes(16));
    }

    public static function newSpanId(): string
    {
        return bin2hex(random_bytes(8));
    }
}
