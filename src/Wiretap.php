<?php

namespace Axvi\Wiretap;

use Axvi\Wiretap\Contracts\DriverInterface;

class Wiretap
{
    /** Events kept past the `max_events` cap: how a frame ends, what failed and what it queued. */
    private const ALWAYS_KEPT = [
        'request.end', 'job.end', 'command.end', 'schedule.end', 'schedule.failed', 'exception', 'job.queued',
    ];

    /**
     * The requests, jobs, commands and tasks being recorded, innermost last. A job run on the
     * sync queue inside a request, or a command called from a job, is a frame of its own on top
     * of the one it runs in, and the outer one goes on when it ends.
     *
     * @var list<Frame>
     */
    protected static array $stack = [];

    /**
     * Starts recording a request, job, command or scheduled task. With a parent it continues that
     * trace, such as the one of the request that queued a job; without one it sits under the
     * current frame, or starts a trace of its own.
     */
    public static function start(string $kind = 'request', ?TraceContext $parent = null, string $key = '', ?float $startedAt = null): Frame
    {
        $outer = static::current();
        if ($parent === null && $outer !== null) {
            $parent = new TraceContext($outer->traceId, $outer->spanId);
        }

        $frame = new Frame(
            kind: $kind,
            traceId: $parent?->traceId ?? TraceContext::newTraceId(),
            spanId: TraceContext::newSpanId(),
            parentSpanId: $parent?->spanId,
            startedAt: $startedAt ?? microtime(true),
        );
        $frame->key = $key;
        // The peak from here on is this frame's; the outer one keeps what it reached so far.
        $outer?->reachedMemory(memory_get_peak_usage());
        memory_reset_peak_usage();
        static::$stack[] = $frame;

        return $frame;
    }

    public static function active(): bool
    {
        return static::$stack !== [];
    }

    public static function current(): ?Frame
    {
        return static::$stack === [] ? null : static::$stack[count(static::$stack) - 1];
    }

    /**
     * The innermost open frame of this kind, and with this key when given.
     */
    public static function find(string $kind, ?string $key = null): ?Frame
    {
        for ($i = count(static::$stack) - 1; $i >= 0; $i--) {
            $frame = static::$stack[$i];
            if ($frame->kind === $kind && ($key === null || $frame->key === $key)) {
                return $frame;
            }
        }

        return null;
    }

    /**
     * A new span id in the current trace, for something that continues it elsewhere: a queued
     * job or an outgoing call. Null when nothing is being recorded.
     */
    public static function childContext(): ?TraceContext
    {
        $frame = static::current();

        return $frame === null ? null : new TraceContext($frame->traceId, TraceContext::newSpanId());
    }

    /**
     * The events recorded so far in the current frame.
     */
    public static function events(): array
    {
        return static::current()?->events ?? [];
    }

    /**
     * Records an event in the current frame, with its secrets masked.
     */
    public static function send(string $type, array $data): void
    {
        $frame = static::current();
        if ($frame === null) {
            return;
        }

        if (count($frame->events) >= static::limit('max_events', 2000) && ! in_array($type, self::ALWAYS_KEPT, true)) {
            $frame->dropped[$type] = ($frame->dropped[$type] ?? 0) + 1;

            return;
        }

        $frame->events[] = [
            'type' => $type,
            'ts' => microtime(true) - $frame->startedAt,
            'data' => static::truncate(static::redactor()->redact(SqlError::redact($data)), static::limit('max_string_bytes', 65536)),
        ];
    }

    /**
     * Strings longer than the limit cut to it, at any depth, with a marker saying how much went.
     */
    public static function truncate(array $data, int $maxBytes): array
    {
        foreach ($data as $key => $value) {
            if (is_string($value) && strlen($value) > $maxBytes) {
                $data[$key] = mb_strcut($value, 0, $maxBytes, 'UTF-8') . '… [' . (strlen($value) - $maxBytes) . ' more bytes]';
            } elseif (is_array($value)) {
                $data[$key] = static::truncate($value, $maxBytes);
            }
        }

        return $data;
    }

    protected static function limit(string $key, int $default): int
    {
        try {
            $value = (int) config("wiretap.{$key}", $default);
        } catch (\Throwable) {
            $value = $default;
        }

        return $value > 0 ? $value : $default;
    }

    /**
     * The redactor for the `mask_fields` patterns of the config.
     */
    public static function redactor(): Redactor
    {
        static $patterns = null, $redactor = null;

        try {
            $current = (array) config('wiretap.mask_fields', []);
        } catch (\Throwable) {
            $current = [];
        }
        if ($redactor === null || $current !== $patterns) {
            $patterns = $current;
            $redactor = new Redactor($current);
        }

        return $redactor;
    }

    /**
     * Ends a frame (the current one when none is given) and sends it. Frames still open inside it
     * end first, so nothing they recorded is lost.
     */
    public static function finish(?Frame $frame = null): void
    {
        $frame ??= static::current();
        if ($frame === null || ! in_array($frame, static::$stack, true)) {
            return;
        }

        do {
            $top = array_pop(static::$stack);
            $top->reachedMemory(memory_get_peak_usage());
            static::current()?->reachedMemory($top->peakMemory);
            static::deliver($top);
        } while ($top !== $frame);
    }

    protected static function deliver(Frame $frame): void
    {
        try {
            $meta = match ($frame->kind) {
                'request' => static::buildRequestMeta($frame),
                'job' => static::buildJobMeta($frame),
                'command' => static::buildCommandMeta($frame),
                'schedule' => static::buildScheduleMeta($frame),
                default => static::buildGenericMeta($frame),
            };
            if ($frame->aborted !== null) {
                $meta['aborted'] = $frame->aborted;
            }
            if ($frame->dropped !== []) {
                $meta['dropped_events'] = $frame->dropped;
            }

            app(DriverInterface::class)->send(static::encode($frame, $meta));
        } catch (\Throwable) {
            // never break the app
        }
    }

    /**
     * The frame as JSON. Text that isn't UTF-8 becomes U+FFFD and values JSON can't hold become
     * null, so one odd value never costs the whole trace. When it still can't be encoded, or is
     * larger than allowed, the trace goes without its events and says why.
     */
    public static function encode(Frame $frame, array $meta): string
    {
        $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR;

        $encoded = json_encode(static::payload($frame, $meta), $flags);
        $maxSize = (int) config('wiretap.max_payload_bytes', 50 * 1024 * 1024);
        if ($encoded !== false && strlen($encoded) <= $maxSize) {
            return $encoded;
        }

        $meta['wiretap_error'] = $encoded === false
            ? 'events left out: ' . json_last_error_msg()
            : 'events left out: ' . strlen($encoded) . ' bytes is over ' . $maxSize;
        $frame->events = [];

        return (string) json_encode(static::payload($frame, $meta), $flags);
    }

    protected static function payload(Frame $frame, array $meta): array
    {
        return (int) config('wiretap.format', 2) === 1
            ? Payload::v1($frame, $meta)
            : Payload::v2($frame, $meta, (string) config('app.name', 'laravel'));
    }

    /**
     * Query values ready for JSON: binary strings (such as BINARY(16) uuids) as hex, dates as text.
     */
    public static function bindings(array $bindings): array
    {
        foreach ($bindings as $key => $value) {
            if (is_string($value) && ! mb_check_encoding($value, 'UTF-8')) {
                $bindings[$key] = '0x' . bin2hex(substr($value, 0, 64)) . (strlen($value) > 64 ? '…' : '');
            } elseif ($value instanceof \DateTimeInterface) {
                $bindings[$key] = $value->format('Y-m-d H:i:s.u');
            }
        }

        return $bindings;
    }

    /**
     * The SQL as it is sent: with `queries.bindings` set to 'none', without the values written into it.
     */
    public static function sql(string $sql): string
    {
        return config('wiretap.queries.bindings', 'all') === 'none' ? SqlValues::strip($sql) : $sql;
    }

    /**
     * Sends what is still open when the process stops before the end events: dd(), exit or a
     * fatal error in a request, job or command.
     */
    public static function shutdown(): void
    {
        if (static::$stack === []) {
            return;
        }

        $error = error_get_last();
        $fatal = $error !== null && in_array($error['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR], true);
        $reason = $fatal ? "{$error['message']} in {$error['file']}:{$error['line']}" : 'the process ended before it did';

        if ($fatal) {
            static::send('exception', [
                'class' => 'FatalError',
                'message' => $error['message'],
                'file' => $error['file'],
                'line' => $error['line'],
            ]);
        }

        foreach (static::$stack as $frame) {
            $frame->aborted = SqlError::text($reason);
            if ($frame->kind === 'request' && $frame->status === null) {
                $code = http_response_code();
                $frame->status = $fatal ? 500 : (is_int($code) ? $code : null);
            }
        }

        static::finish(static::$stack[0]);
    }

    public static function registerShutdown(): void
    {
        static $registered = false;
        if (! $registered) {
            $registered = true;
            register_shutdown_function([static::class, 'shutdown']);
        }
    }

    public static function reset(): void
    {
        static::$stack = [];
    }

    protected static function duration(Frame $frame): float
    {
        return round((microtime(true) - $frame->startedAt) * 1000, 2);
    }

    /**
     * The most memory PHP held while the frame was open, with what runs inside it.
     */
    protected static function memory(Frame $frame): float
    {
        return round($frame->peakMemory / 1024 / 1024, 2);
    }

    protected static function buildRequestMeta(Frame $frame): array
    {
        $request = request();
        $route = $request->route();

        $meta = [
            'method' => $request->method(),
            'uri' => $request->path(),
            'status' => $frame->status ?? 200,
            'duration_ms' => static::duration($frame),
            'memory_mb' => static::memory($frame),
            'ip' => $request->ip(),
        ];

        if ($route instanceof \Illuminate\Routing\Route) {
            $meta['route'] = $route->uri();
            if ($route->getName() !== null) {
                $meta['route_name'] = $route->getName();
            }
        }

        return $meta;
    }

    protected static function buildJobMeta(Frame $frame): array
    {
        $start = $frame->first('job.start');
        $end = $frame->last('job.end');

        $meta = [
            'job_class' => $start['job_class'] ?? '',
            'job_uuid' => $start['job_uuid'] ?? '',
            'queue' => $start['queue'] ?? '',
            'status' => $end['status'] ?? 'completed',
            'attempt' => $end['attempt'] ?? $start['attempt'] ?? 1,
            'duration_ms' => static::duration($frame),
            'memory_mb' => static::memory($frame),
        ];
        if (isset($start['job_payload'])) {
            $meta['job_payload'] = $start['job_payload'];
        }
        if (isset($end['error'])) {
            $meta['error'] = $end['error'];
        }

        return $meta;
    }

    protected static function buildCommandMeta(Frame $frame): array
    {
        $start = $frame->first('command.start');

        return [
            'command' => $start['command'] ?? '',
            'input' => $start['input'] ?? '',
            'exit_code' => $frame->last('command.end')['exit_code'] ?? 0,
            'duration_ms' => static::duration($frame),
            'memory_mb' => static::memory($frame),
        ];
    }

    protected static function buildScheduleMeta(Frame $frame): array
    {
        $start = $frame->first('schedule.start');
        $meta = [
            'expression' => $start['expression'] ?? '',
            'command' => $start['command'] ?? '',
            'duration_ms' => static::duration($frame),
            'memory_mb' => static::memory($frame),
        ];
        $failed = $frame->last('schedule.failed');
        if (isset($failed['error'])) {
            $meta['error'] = $failed['error'];
        }

        return $meta;
    }

    protected static function buildGenericMeta(Frame $frame): array
    {
        return [
            'duration_ms' => static::duration($frame),
            'memory_mb' => static::memory($frame),
        ];
    }

    public static function shouldIgnore(string $group, string $value): bool
    {
        $patterns = config("wiretap.{$group}.ignore", []);
        return static::matchesIgnorePatterns($value, $patterns);
    }

    /**
     * Check if a value matches any of the given ignore patterns.
     * Pure function — no Laravel dependencies.
     */
    public static function matchesIgnorePatterns(string $value, array $patterns): bool
    {
        foreach ($patterns as $pattern) {
            if ($pattern === $value) {
                return true;
            }
            if (str_contains($pattern, '*') && fnmatch($pattern, $value)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Filter data based on per-type config.
     *
     * @param  string      $type       Config section ('views', 'requests', 'jobs', etc.)
     * @param  array       $data       The raw data to filter
     * @param  string      $subKey     Config key within the section ('data', 'body', 'payload', 'context')
     * @param  string|null $identifier Optional identifier for per-item overrides (e.g. view name)
     * @return array|null  Filtered data, array of keys, or null ('none')
     */
    public static function filterData(string $type, array $data, string $subKey, ?string $identifier = null): ?array
    {
        $filter = config("wiretap.{$type}.{$subKey}", 'all');
        $overrides = config("wiretap.{$type}.overrides", []);

        return static::applyDataFilter($data, $filter, $overrides, $identifier);
    }

    /**
     * Apply a data filter to an array.
     * Pure function — no Laravel dependencies.
     *
     * @param  array       $data       The raw data to filter
     * @param  mixed       $filter     'all', 'none', 'keys', or ['field1', 'field2']
     * @param  array       $overrides  Per-identifier overrides (e.g. ['dashboard' => 'all'])
     * @param  string|null $identifier Optional identifier for override matching
     * @return array|null  Filtered data, array of keys, or null ('none')
     */
    public static function applyDataFilter(array $data, mixed $filter, array $overrides = [], ?string $identifier = null): ?array
    {
        if ($identifier !== null) {
            foreach ($overrides as $pattern => $override) {
                if ($pattern === $identifier || (str_contains($pattern, '*') && fnmatch($pattern, $identifier))) {
                    $filter = $override;
                    break;
                }
            }
        }

        if ($filter === 'none') {
            return null;
        }

        if ($filter === 'keys') {
            return array_keys($data);
        }

        if (is_array($filter)) {
            return array_intersect_key($data, array_flip($filter));
        }

        return $data;
    }

    public static function extractJobProperties(object $job): array
    {
        $reflection = new \ReflectionClass($job);
        $properties = [];

        foreach ($reflection->getProperties(\ReflectionProperty::IS_PUBLIC) as $prop) {
            if ($prop->isInitialized($job)) {
                $value = $prop->getValue($job);
                $properties[$prop->getName()] = is_scalar($value) || is_null($value) || is_array($value)
                    ? $value
                    : (string) $value;
            }
        }

        return $properties;
    }

    public static function maskSensitive(array $data): array
    {
        return static::redactor()->redact($data);
    }

    /**
     * Masks the values of keys that match the patterns, at any depth.
     * Pure function — no Laravel dependencies.
     */
    public static function maskFields(array $data, array $fields): array
    {
        return (new Redactor($fields))->redact($data);
    }
}
