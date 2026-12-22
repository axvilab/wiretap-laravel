<?php

namespace Axvi\Wiretap;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class WiretapMiddleware
{
    public function handle(Request $request, Closure $next): Response
    {
        if (! config('wiretap.enabled', false)) {
            return $next($request);
        }

        if (! config('wiretap.requests.enabled', true)) {
            return $next($request);
        }

        if (Wiretap::shouldIgnore('requests', $request->path())) {
            return $next($request);
        }

        // A caller that sends `traceparent` gets this request in its own trace.
        Wiretap::start('request', TraceContext::parse($request->header('traceparent')), '', static::startedAt($request));

        $data = [
            'method' => $request->method(),
            'uri' => $request->path(),
            'ip' => $request->ip(),
        ];

        $bodyFilter = config('wiretap.requests.body', 'all');
        if ($bodyFilter !== 'none') {
            // Secret headers (cookie, authorization, tokens) are masked when the event is recorded.
            $data['headers'] = collect($request->headers->all())
                ->map(fn ($v) => $v[0] ?? '')
                ->toArray();

            $input = $request->all();
            if (! empty($input)) {
                $filtered = Wiretap::filterData('requests', Wiretap::maskSensitive($input), 'body');
                if ($filtered !== null) {
                    $data['body'] = $filtered;
                }
            }
        }

        Wiretap::send('request.start', $data);

        return $next($request);
    }

    public function terminate(Request $request, Response $response): void
    {
        $frame = Wiretap::find('request');
        if ($frame === null) {
            return;
        }

        $frame->status = $response->getStatusCode();
        Wiretap::send('request.end', [
            'status' => $response->getStatusCode(),
            'duration_ms' => round((microtime(true) - $frame->startedAt) * 1000, 2),
            'memory_mb' => round(memory_get_usage(true) / 1024 / 1024, 2),
        ]);

        Wiretap::finish($frame);
    }

    /**
     * When the request came in: the server's time for it, or when Laravel started. Under Octane
     * LARAVEL_START is when the worker started, so it is used only outside Octane, and a time
     * older than a minute belongs to something else.
     */
    protected static function startedAt(Request $request): ?float
    {
        $now = microtime(true);
        $times = [$request->server('REQUEST_TIME_FLOAT')];
        if (! isset($_SERVER['LARAVEL_OCTANE']) && defined('LARAVEL_START')) {
            $times[] = LARAVEL_START;
        }

        foreach ($times as $time) {
            if (is_numeric($time) && $time <= $now && $now - $time < 60) {
                return (float) $time;
            }
        }

        return null;
    }
}
