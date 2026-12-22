<?php

namespace Axvi\Wiretap;

/**
 * Turns a finished frame into what the server takes: format v2 (traces and spans with W3C ids),
 * or format v1 (one trace with its events) for servers that only read that.
 */
final class Payload
{
    /** Events that describe the trace itself rather than something inside it. */
    private const TRACE_EVENTS = [
        'request.start', 'request.end', 'job.start', 'job.end', 'command.start', 'command.end',
        'schedule.start', 'schedule.end', 'schedule.failed', 'mail.sending', 'notification.sending',
    ];

    public static function v1(Frame $frame, array $meta): array
    {
        return [
            'v' => 1,
            'pid' => getmypid(),
            'rid' => 'r_' . $frame->spanId,
            'ts_start' => $frame->startedAt,
            'ts_end' => microtime(true),
            'type' => $frame->kind,
            'meta' => $meta,
            'events' => $frame->events,
        ];
    }

    public static function v2(Frame $frame, array $meta, string $service): array
    {
        $spans = [];
        $mails = [];
        $httpStarts = [];
        $error = $meta['error'] ?? null;
        $userId = null;

        foreach ($frame->events as $event) {
            $type = $event['type'];
            $data = $event['data'];
            $at = $frame->startedAt + max(0.0, (float) $event['ts']);

            if (in_array($type, self::TRACE_EVENTS, true)) {
                continue;
            }

            switch ($type) {
                case 'query':
                    $took = (float) ($data['time_ms'] ?? 0);
                    $spans[] = self::span($frame, 'query', (string) ($data['sql'] ?? ''), $at - $took / 1000, $data, ['bindings', 'connection'], $took);
                    break;

                case 'transaction':
                    $spans[] = self::span($frame, 'transaction', (string) ($data['action'] ?? ''), $at, $data, ['connection']);
                    break;

                case 'exception':
                    $class = (string) ($data['class'] ?? 'Exception');
                    $error ??= $class . ': ' . ($data['message'] ?? '');
                    $span = self::span($frame, 'exception', $class, $at, $data, ['message', 'trace']);
                    $span['status'] = 'error';
                    $spans[] = $span;
                    break;

                case 'validation':
                    $spans[] = self::span($frame, 'validation', 'validation', $at, $data, ['errors']);
                    break;

                case 'job.queued':
                    $span = self::span($frame, 'job', (string) ($data['job_class'] ?? ''), $at, $data, ['job_uuid', 'queue', 'connection']);
                    if (! empty($data['span_id'])) {
                        $span['span_id'] = $data['span_id'];
                    }
                    $spans[] = $span;
                    break;

                case 'cache':
                case 'cache.write':
                case 'cache.forget':
                    $span = self::span($frame, 'cache', (string) ($data['key'] ?? ''), $at, $data, ['hit', 'ttl']);
                    $span['attributes']['operation'] = match ($type) {
                        'cache' => 'get',
                        'cache.write' => 'put',
                        default => 'forget',
                    };
                    $spans[] = $span;
                    break;

                case 'mail.sent':
                    $subject = (string) ($data['subject'] ?? '');
                    $mails[] = [
                        'trace_id' => $frame->traceId,
                        'from' => (string) ($data['from'] ?? ''),
                        'to' => array_values((array) ($data['to'] ?? [])),
                        'cc' => array_values((array) ($data['cc'] ?? [])),
                        'subject' => $subject,
                        'html' => $data['html'] ?? null,
                        'text' => $data['text'] ?? null,
                        'attachments' => array_values(array_map(fn ($a) => [
                            'name' => (string) ($a['name'] ?? ''),
                            'content_type' => (string) ($a['content_type'] ?? ''),
                            'size' => (int) ($a['size'] ?? 0),
                        ], (array) ($data['attachments'] ?? []))),
                        'message_id' => isset($data['message_id']) ? (string) $data['message_id'] : null,
                        'sent_at' => $at,
                    ];
                    $spans[] = self::span($frame, 'mail', $subject, $at, $data, ['to', 'cc', 'from']);
                    break;

                case 'notification.sent':
                    $spans[] = self::span($frame, 'notification', (string) ($data['class'] ?? ''), $at, $data, ['channel', 'notifiable', 'data']);
                    break;

                case 'http.out.start':
                    $httpStarts[$data['span_id'] ?? count($httpStarts)] = ['at' => $at, 'data' => $data];
                    break;

                case 'http.out.end':
                    $key = $data['span_id'] ?? array_key_first($httpStarts);
                    $start = $key !== null ? ($httpStarts[$key] ?? null) : null;
                    unset($httpStarts[$key]);
                    $request = $start['data'] ?? [];
                    $began = $start['at'] ?? $at;
                    $name = trim(($request['method'] ?? 'HTTP') . ' ' . ($request['url'] ?? ''));
                    $span = self::span($frame, 'http', $name, $began, $request, ['method', 'url', 'headers', 'body'], ($at - $began) * 1000);
                    if (! empty($data['span_id'])) {
                        $span['span_id'] = $data['span_id'];
                    }
                    foreach (['status', 'response_headers', 'response_body', 'response_size', 'response_truncated', 'error'] as $field) {
                        if (array_key_exists($field, $data)) {
                            $span['attributes'][$field] = $data[$field];
                        }
                    }
                    $status = $data['status'] ?? null;
                    if (! is_int($status) || $status >= 500) {
                        $span['status'] = 'error';
                    }
                    $spans[] = $span;
                    break;

                case 'auth.login':
                case 'auth.logout':
                case 'auth.failed':
                    if ($type === 'auth.login' && isset($data['user_id'])) {
                        $userId = (string) $data['user_id'];
                    }
                    $spans[] = self::span($frame, 'auth', substr($type, 5), $at, $data, array_keys($data));
                    break;

                case 'gate':
                    $spans[] = self::span($frame, 'gate', (string) ($data['ability'] ?? ''), $at, $data, ['result', 'user_id']);
                    break;

                case 'dump':
                case 'wiretap':
                    $spans[] = self::span($frame, 'dump', (string) ($data['label'] ?? $type), $at, $data, ['value']);
                    break;

                case 'broadcast':
                    $spans[] = self::span($frame, 'broadcast', (string) ($data['event'] ?? ''), $at, $data, ['channels', 'payload']);
                    break;

                case 'log':
                    $span = self::span($frame, 'log', (string) ($data['message'] ?? ''), $at, $data, ['level', 'context']);
                    if (in_array($data['level'] ?? '', ['error', 'critical', 'alert', 'emergency'], true)) {
                        $span['status'] = 'error';
                    }
                    $spans[] = $span;
                    break;

                case 'model':
                    $spans[] = self::span($frame, 'model', trim(($data['action'] ?? '') . ' ' . ($data['model'] ?? '')), $at, $data, ['key']);
                    break;

                case 'view':
                    $spans[] = self::span($frame, 'view', (string) ($data['name'] ?? ''), $at, $data, ['path', 'data']);
                    break;
            }
        }

        // A call that never got an answer still happened.
        foreach ($httpStarts as $start) {
            $request = $start['data'];
            $span = self::span($frame, 'http', trim(($request['method'] ?? 'HTTP') . ' ' . ($request['url'] ?? '')), $start['at'], $request, ['method', 'url', 'headers', 'body']);
            if (! empty($request['span_id'])) {
                $span['span_id'] = $request['span_id'];
            }
            $span['status'] = 'error';
            $spans[] = $span;
        }

        $trace = self::trace($frame, $meta);
        if ($error !== null && $error !== '') {
            $trace['error'] = (string) $error;
        }
        if ($userId !== null) {
            $trace['user_id'] = $userId;
        }

        // The server reads attributes as a JSON object, and an empty PHP array is a JSON list.
        $trace['attributes'] = self::object($trace['attributes']);
        foreach ($spans as &$span) {
            $span['attributes'] = self::object($span['attributes']);
        }
        unset($span);

        return [
            'v' => 2,
            'resource' => ['service' => $service, 'language' => 'php'],
            'traces' => [$trace],
            'spans' => $spans,
            'mails' => $mails,
        ];
    }

    private static function trace(Frame $frame, array $meta): array
    {
        $trace = [
            'trace_id' => $frame->traceId,
            'span_id' => $frame->spanId,
            'kind' => $frame->kind,
            'name' => '',
            'started_at' => $frame->startedAt,
            'duration_ms' => (float) ($meta['duration_ms'] ?? 0),
        ];
        if ($frame->parentSpanId !== null) {
            $trace['parent_span_id'] = $frame->parentSpanId;
        }

        $attributes = $meta;
        unset($attributes['duration_ms'], $attributes['error']);

        switch ($frame->kind) {
            case 'request':
                $path = '/' . ltrim((string) ($meta['uri'] ?? ''), '/');
                $method = (string) ($meta['method'] ?? 'GET');
                $route = $meta['route'] ?? null;
                $trace['name'] = $method . ' ' . ($route !== null ? '/' . ltrim((string) $route, '/') : $path);
                $trace['method'] = $method;
                $trace['path'] = $path;
                if (isset($meta['status'])) {
                    $trace['status'] = (int) $meta['status'];
                }
                $request = $frame->first('request.start');
                unset($request['method'], $request['uri']);
                if ($request !== []) {
                    $attributes['request'] = $request;
                }
                unset($attributes['method'], $attributes['uri'], $attributes['status'], $attributes['route']);
                break;

            case 'job':
                $trace['name'] = (string) ($meta['job_class'] ?? '');
                $attributes['job_status'] = $meta['status'] ?? 'completed';
                unset($attributes['job_class'], $attributes['status']);
                break;

            case 'command':
                $trace['name'] = (string) ($meta['command'] ?? '');
                $trace['status'] = (int) ($meta['exit_code'] ?? 0);
                unset($attributes['command'], $attributes['exit_code']);
                break;

            case 'schedule':
                $trace['name'] = (string) (($meta['command'] ?? '') !== '' ? $meta['command'] : ($meta['expression'] ?? ''));
                unset($attributes['command']);
                break;
        }

        $attributes['pid'] = getmypid();
        $trace['attributes'] = $attributes;

        return $trace;
    }

    private static function object(array $attributes): array|\stdClass
    {
        return $attributes === [] ? new \stdClass : $attributes;
    }

    private static function span(Frame $frame, string $kind, string $name, float $at, array $data, array $keep, float $durationMs = 0.0): array
    {
        $span = [
            'trace_id' => $frame->traceId,
            'span_id' => TraceContext::newSpanId(),
            'parent_span_id' => $frame->spanId,
            'kind' => $kind,
            'name' => $name,
            'started_at' => $at,
            'duration_ms' => max(0.0, $durationMs),
            'attributes' => array_intersect_key($data, array_flip($keep)),
        ];

        $location = $data['location'] ?? null;
        if ($location === null && ! empty($data['file'])) {
            $location = $data['file'] . (isset($data['line']) ? ':' . $data['line'] : '');
        }
        if ($location !== null) {
            $span['location'] = (string) $location;
        }

        return $span;
    }
}
