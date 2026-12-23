<?php

namespace Axvi\Wiretap;

use Axvi\Wiretap\Contracts\DriverInterface;
use Axvi\Wiretap\Drivers\HttpDriver;
use Axvi\Wiretap\Drivers\RedisDriver;
use Illuminate\Cache\Events\CacheHit;
use Illuminate\Cache\Events\CacheMissed;
use Illuminate\Cache\Events\KeyForgotten;
use Illuminate\Cache\Events\KeyWritten;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\Events\TransactionBeginning;
use Illuminate\Database\Events\TransactionCommitted;
use Illuminate\Database\Events\TransactionRolledBack;
use Illuminate\Mail\Events\MessageSending;
use Illuminate\Mail\Events\MessageSent;
use Illuminate\Notifications\Events\NotificationSending;
use Illuminate\Notifications\Events\NotificationSent;
use Illuminate\Contracts\Queue\Job;
use Illuminate\Queue\Events\JobExceptionOccurred;
use Illuminate\Queue\Events\JobFailed;
use Illuminate\Queue\Events\JobProcessed;
use Illuminate\Queue\Events\JobProcessing;
use Illuminate\Queue\Events\JobReleasedAfterException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use GuzzleHttp\Promise\Create;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;

class WiretapServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/wiretap.php', 'wiretap');

        $this->app->singleton(DriverInterface::class, function ($app) {
            $driver = config('wiretap.driver', 'http');

            return match ($driver) {
                'http' => new HttpDriver(
                    endpoint: config('wiretap.drivers.http.endpoint', 'http://localhost:9090/ingest'),
                    timeoutMs: (int) config('wiretap.drivers.http.timeout_ms', 50),
                ),
                'redis' => new RedisDriver(
                    connection: config('wiretap.drivers.redis.connection', 'default'),
                    queue: config('wiretap.drivers.redis.queue', 'wiretap:events'),
                    maxLength: (int) config('wiretap.drivers.redis.max_length', 10000),
                ),
                default => new HttpDriver(config('wiretap.drivers.http.endpoint')),
            };
        });
    }

    public function boot(): void
    {
        // Publishing and setup commands work before Wiretap is switched on.
        $this->publishes([
            __DIR__ . '/../config/wiretap.php' => config_path('wiretap.php'),
        ], 'wiretap-config');

        if ($this->app->runningInConsole()) {
            $this->commands([GenerateReplaySecretCommand::class]);
        }

        if (! config('wiretap.enabled', false)) {
            return;
        }

        Wiretap::registerShutdown();

        // Octane keeps the process between requests: whatever a request left open is not the
        // next one's.
        Event::listen('Laravel\\Octane\\Events\\RequestReceived', fn () => Wiretap::reset());
        Event::listen('Laravel\\Octane\\Events\\TaskReceived', fn () => Wiretap::reset());
        Event::listen('Laravel\\Octane\\Events\\TickReceived', fn () => Wiretap::reset());

        /** @var \Illuminate\Foundation\Http\Kernel $kernel */
        $kernel = $this->app->make(Kernel::class);
        // First, so the time and the queries of the other middleware are in the trace.
        $kernel->prependMiddleware(WiretapMiddleware::class);

        $this->registerQueryListener();
        $this->registerExceptionHandler();
        $this->registerJobListeners();
        $this->registerCacheListeners();
        $this->registerMailListeners();
        $this->registerNotificationListeners();
        $this->registerHttpClientListeners();
        $this->registerTransactionListeners();
        $this->registerAuthListeners();
        $this->registerArtisanListeners();
        $this->registerScheduleListeners();
        $this->registerGateListener();
        $this->registerVarDumper();
        $this->registerValidationListener();
        $this->registerBroadcastListener();
        $this->registerLogListener();
        $this->registerModelListener();
        $this->registerViewListener();
        $this->registerReplayRoutes();
    }

    protected function registerQueryListener(): void
    {
        if (! config('wiretap.queries.enabled', true)) {
            return;
        }

        DB::listen(function (QueryExecuted $query) {
            if (! Wiretap::active()) {
                return;
            }
            if (Wiretap::shouldIgnore('queries', $query->sql)) {
                return;
            }
            $data = [
                'sql' => Wiretap::sql($query->sql),
                'time_ms' => $query->time,
                'connection' => $query->connectionName,
            ];
            // Left out rather than empty: the server then counts each query of a loop as different.
            if (config('wiretap.queries.bindings', 'all') !== 'none') {
                $data['bindings'] = Wiretap::redactor()->bindings($query->sql, Wiretap::bindings($query->bindings));
            }
            Wiretap::send('query', $data);
        });
    }

    protected function registerExceptionHandler(): void
    {
        if (! config('wiretap.exceptions.enabled', true)) {
            return;
        }

        $this->app->make(\Illuminate\Contracts\Debug\ExceptionHandler::class)
            ->reportable(function (\Throwable $e) {
                static::recordException($e);
            });
    }

    protected static function recordException(\Throwable $e): void
    {
        if (! Wiretap::active() || ! config('wiretap.exceptions.enabled', true)) {
            return;
        }
        if (Wiretap::shouldIgnore('exceptions', get_class($e))) {
            return;
        }
        Wiretap::send('exception', [
            'class' => get_class($e),
            'message' => SqlError::text($e->getMessage(), $e),
            'file' => $e->getFile(),
            'line' => $e->getLine(),
            // Without the arguments of each call: they can hold the password given to Hash::check.
            'trace' => array_map(
                fn (array $frame) => array_diff_key($frame, ['args' => true]),
                array_slice($e->getTrace(), 0, 10),
            ),
        ]);
    }

    protected function registerJobListeners(): void
    {
        if (! config('wiretap.jobs.enabled', true)) {
            return;
        }

        // Every job carries the trace that queued it, in the same `trace` field Laravel Rust and
        // Laravel Go use, so its worker (PHP or not) continues that trace.
        \Illuminate\Queue\Queue::createPayloadUsing(
            fn ($connection, $queue, array $payload) => static::tracePayload($connection, $queue, $payload)
        );

        Queue::before(function (JobProcessing $event) {
            if (Wiretap::shouldIgnore('jobs', $event->job->resolveName())) {
                return;
            }

            $payload = $event->job->payload();
            Wiretap::start('job', TraceContext::parse($payload['trace']['traceparent'] ?? null), (string) $event->job->uuid());

            $jobData = [
                'job_uuid' => $event->job->uuid(),
                'job_class' => $event->job->resolveName(),
                'queue' => $event->job->getQueue(),
                'attempt' => $event->job->attempts(),
            ];

            // The job's public properties
            try {
                $serialized = $payload['data']['command'] ?? '';
                if (is_string($serialized) && $serialized !== '') {
                    $jobObject = unserialize($serialized);
                    $properties = Wiretap::extractJobProperties($jobObject);
                    $properties = Wiretap::maskSensitive($properties);

                    $filtered = Wiretap::filterData('jobs', $properties, 'payload');
                    if ($filtered !== null) {
                        $jobData['job_payload'] = $filtered;
                    }
                    $jobData['payload_size'] = strlen($serialized);
                }
            } catch (\Throwable) {
                // Can't extract payload — skip silently
            }

            Wiretap::send('job.start', $jobData);
        });

        // Each attempt is sent when it ends, however it ends: a job released for another try
        // is as visible as one that failed for good.
        Queue::after(fn (JobProcessed $event) => static::endJob($event->job, 'completed'));
        Queue::failing(fn (JobFailed $event) => static::endJob($event->job, 'failed', $event->exception));
        Queue::exceptionOccurred(fn (JobExceptionOccurred $event) => static::endJob(
            $event->job, $event->job->hasFailed() ? 'failed' : 'released', $event->exception
        ));
        Event::listen(JobReleasedAfterException::class, fn ($event) => static::endJob($event->job, 'released'));
        if (class_exists(\Illuminate\Queue\Events\JobTimedOut::class)) {
            Event::listen(\Illuminate\Queue\Events\JobTimedOut::class, fn ($event) => static::endJob($event->job, 'timed_out'));
        }
    }

    /**
     * Sends the frame of a job attempt, with the exception that ended it.
     */
    protected static function endJob(Job $job, string $status, ?\Throwable $exception = null): void
    {
        $frame = Wiretap::find('job', (string) $job->uuid());
        if ($frame === null) {
            return;
        }

        if ($exception !== null) {
            static::recordException($exception);
        }

        $data = [
            'job_uuid' => $job->uuid(),
            'job_class' => $job->resolveName(),
            'status' => $status,
            'queue' => $job->getQueue(),
            'attempt' => $job->attempts(),
        ];
        if ($exception !== null) {
            $data['error'] = SqlError::text($exception->getMessage(), $exception);
        }
        Wiretap::send('job.end', $data);
        Wiretap::finish($frame);
    }

    /**
     * Records the job being queued and gives its payload the trace context of that span.
     */
    public static function tracePayload(?string $connection, ?string $queue, array $payload): array
    {
        $context = Wiretap::childContext();
        if ($context === null) {
            return [];
        }

        $class = $payload['displayName'] ?? '';
        if (! Wiretap::shouldIgnore('jobs', (string) $class)) {
            Wiretap::send('job.queued', [
                'span_id' => $context->spanId,
                'job_uuid' => $payload['uuid'] ?? '',
                'job_class' => $class,
                'queue' => $queue ?? 'default',
                'connection' => $connection,
            ]);
        }

        return ['trace' => ['traceparent' => $context->header(), 'tracestate' => '']];
    }

    protected function registerCacheListeners(): void
    {
        if (! config('wiretap.cache.enabled', true)) {
            return;
        }

        Event::listen(CacheHit::class, function (CacheHit $event) {
            if (! Wiretap::active()) return;
            if (Wiretap::shouldIgnore('cache', $event->key)) return;
            Wiretap::send('cache', ['key' => $event->key, 'hit' => true]);
        });

        Event::listen(CacheMissed::class, function (CacheMissed $event) {
            if (! Wiretap::active()) return;
            if (Wiretap::shouldIgnore('cache', $event->key)) return;
            Wiretap::send('cache', ['key' => $event->key, 'hit' => false]);
        });

        Event::listen(KeyWritten::class, function (KeyWritten $event) {
            if (! Wiretap::active()) return;
            if (Wiretap::shouldIgnore('cache', $event->key)) return;
            Wiretap::send('cache.write', ['key' => $event->key, 'ttl' => $event->seconds]);
        });

        Event::listen(KeyForgotten::class, function (KeyForgotten $event) {
            if (! Wiretap::active()) return;
            if (Wiretap::shouldIgnore('cache', $event->key)) return;
            Wiretap::send('cache.forget', ['key' => $event->key]);
        });
    }

    protected function registerMailListeners(): void
    {
        if (! config('wiretap.mail.enabled', true)) {
            return;
        }

        Event::listen(MessageSending::class, function (MessageSending $event) {
            if (! Wiretap::active()) return;
            $msg = $event->message;
            // Links the mail to this trace when Wiretap's SMTP port catches it
            $frame = Wiretap::current();
            if ($frame !== null && ! $msg->getHeaders()->has('X-Wiretap-Trace') && MailTraceHeader::wanted($event->data['mailer'] ?? null)) {
                $msg->getHeaders()->addTextHeader('X-Wiretap-Trace', $frame->traceId);
            }
            Wiretap::send('mail.sending', [
                'to' => array_map(fn ($a) => $a->getAddress(), $msg->getTo()),
                'subject' => $msg->getSubject(),
            ]);
        });

        Event::listen(MessageSent::class, function (MessageSent $event) {
            if (! Wiretap::active()) return;
            $msg = $event->message;

            $mailable = $event->data['__laravel_notification'] ?? null;
            if ($mailable !== null && Wiretap::shouldIgnore('mail', is_object($mailable) ? get_class($mailable) : (string) $mailable)) return;

            // Extract full email content for Wiretap mail viewer
            $html = '';
            $text = '';
            if ($msg->getBody() instanceof \Symfony\Component\Mime\Part\AbstractMultipartPart) {
                foreach ($msg->getBody()->getParts() as $part) {
                    if ($part instanceof \Symfony\Component\Mime\Part\TextPart) {
                        if ($part->getMediaSubtype() === 'html') {
                            $html = $part->getBody();
                        } else {
                            $text = $part->getBody();
                        }
                    }
                }
            } elseif ($msg->getBody() instanceof \Symfony\Component\Mime\Part\TextPart) {
                $body = $msg->getBody();
                if ($body->getMediaSubtype() === 'html') {
                    $html = $body->getBody();
                } else {
                    $text = $body->getBody();
                }
            }

            // Extract attachments metadata
            $attachments = [];
            if (method_exists($msg, 'getAttachments')) {
                foreach ($msg->getAttachments() as $i => $att) {
                    $attachments[] = [
                        'index' => $i,
                        'name' => $att->getFilename() ?? 'attachment',
                        'content_type' => $att->getContentType(),
                        'size' => strlen($att->getBody()),
                        'content_base64' => base64_encode($att->getBody()),
                    ];
                }
            }

            Wiretap::send('mail.sent', [
                'to' => array_map(fn ($a) => $a->getAddress(), $msg->getTo()),
                'cc' => array_map(fn ($a) => $a->getAddress(), $msg->getCc()),
                'from' => $msg->getFrom()[0]?->getAddress() ?? '',
                'subject' => $msg->getSubject(),
                // The id the mailer reported: Wiretap's own when its SMTP port caught the mail
                'message_id' => $event->sent->getMessageId(),
                'html' => $html,
                'text' => $text,
                'attachments' => $attachments,
            ]);
        });
    }

    protected function registerNotificationListeners(): void
    {
        if (! config('wiretap.notifications.enabled', true)) {
            return;
        }

        Event::listen(NotificationSending::class, function (NotificationSending $event) {
            if (! Wiretap::active()) return;
            if (Wiretap::shouldIgnore('notifications', get_class($event->notification))) return;
            Wiretap::send('notification.sending', [
                'channel' => $event->channel,
                'class' => get_class($event->notification),
                'notifiable' => is_object($event->notifiable) ? get_class($event->notifiable) : (string) $event->notifiable,
            ]);
        });

        Event::listen(NotificationSent::class, function (NotificationSent $event) {
            if (! Wiretap::active()) return;
            if (Wiretap::shouldIgnore('notifications', get_class($event->notification))) return;

            $data = [
                'channel' => $event->channel,
                'class' => get_class($event->notification),
                'notifiable' => is_object($event->notifiable) ? get_class($event->notifiable) : (string) $event->notifiable,
            ];

            // Capture notification properties (constructor args)
            try {
                $properties = Wiretap::extractJobProperties($event->notification);
                $properties = Wiretap::maskSensitive($properties);
                $filtered = Wiretap::filterData('notifications', $properties, 'data');
                if ($filtered !== null && ! empty($filtered)) {
                    $data['data'] = $filtered;
                }
            } catch (\Throwable) {}

            Wiretap::send('notification.sent', $data);
        });
    }

    protected function registerHttpClientListeners(): void
    {
        if (! config('wiretap.http_client.enabled', true)) {
            return;
        }

        try {
            Http::globalMiddleware(fn (callable $handler) => static::outgoing($handler));
        } catch (\Throwable) {
            // Http client macros may not be available
        }
    }

    /**
     * A Guzzle middleware: gives each outgoing call a `traceparent` header and records the call
     * with its answer as one span.
     */
    public static function outgoing(callable $handler): callable
    {
        return function (RequestInterface $request, array $options) use ($handler) {
            $context = Wiretap::childContext();
            if ($context === null) {
                return $handler($request, $options);
            }

            $request = $request->withHeader('traceparent', $context->header());
            $url = (string) $request->getUri();
            if (Wiretap::shouldIgnore('http_client', $url)) {
                return $handler($request, $options);
            }

            Wiretap::send('http.out.start', static::outgoingRequest($request, $context->spanId));

            return $handler($request, $options)->then(
                function (ResponseInterface $response) use ($context) {
                    Wiretap::send('http.out.end', static::outgoingResponse($response, $context->spanId));

                    return $response;
                },
                function ($reason) use ($context) {
                    Wiretap::send('http.out.end', [
                        'span_id' => $context->spanId,
                        'error' => $reason instanceof \Throwable ? $reason->getMessage() : 'request failed',
                    ]);

                    return Create::rejectionFor($reason);
                },
            );
        };
    }

    protected static function outgoingRequest(RequestInterface $request, string $spanId): array
    {
        $headers = [];
        foreach ($request->getHeaders() as $name => $values) {
            $headers[$name] = implode(', ', $values);
        }

        $data = [
            'span_id' => $spanId,
            'method' => $request->getMethod(),
            'url' => Wiretap::redactor()->url((string) $request->getUri()),
            'headers' => $headers,
        ];

        $body = static::readBody($request->getBody());
        if ($body !== null && $body !== '') {
            $data['body'] = Wiretap::redactor()->body($body, $request->getHeaderLine('Content-Type'));
        }

        return $data;
    }

    protected static function outgoingResponse(ResponseInterface $response, string $spanId): array
    {
        $headers = [];
        foreach ($response->getHeaders() as $name => $values) {
            $headers[$name] = implode(', ', $values);
        }

        $data = [
            'span_id' => $spanId,
            'status' => $response->getStatusCode(),
            'response_headers' => $headers,
        ];

        if (config('wiretap.http_client.response_body', 'all') === 'none') {
            return $data;
        }

        $contentType = strtolower($response->getHeaderLine('Content-Type'));
        foreach (['image/', 'video/', 'audio/', 'application/pdf', 'application/zip', 'application/gzip', 'application/octet-stream'] as $binary) {
            if (str_contains($contentType, $binary)) {
                $data['response_body_skipped'] = 'binary content: ' . $contentType;
                $data['response_size'] = (int) $response->getHeaderLine('Content-Length');

                return $data;
            }
        }

        $stream = $response->getBody();
        $body = static::readBody($stream);
        if ($body === null) {
            $data['response_body_skipped'] = 'stream';
        } else {
            $data['response_body'] = Wiretap::redactor()->body($body, $contentType);
            $data['response_size'] = $stream->getSize() ?? strlen($body);
            if ($data['response_size'] > strlen($body)) {
                $data['response_truncated'] = true;
            }
        }

        return $data;
    }

    /**
     * Up to 512 KB of a body that can be read again; null for a stream the app still has to read.
     */
    protected static function readBody(StreamInterface $stream): ?string
    {
        if (! $stream->isSeekable()) {
            return null;
        }

        $position = $stream->tell();
        try {
            $stream->rewind();
            $body = $stream->read(512 * 1024);
        } finally {
            $stream->seek($position);
        }

        return $body;
    }

    protected function registerTransactionListeners(): void
    {
        if (! config('wiretap.transactions.enabled', true)) {
            return;
        }

        Event::listen(TransactionBeginning::class, function (TransactionBeginning $event) {
            if (! Wiretap::active()) return;
            Wiretap::send('transaction', ['action' => 'begin', 'connection' => $event->connectionName]);
        });

        Event::listen(TransactionCommitted::class, function (TransactionCommitted $event) {
            if (! Wiretap::active()) return;
            Wiretap::send('transaction', ['action' => 'commit', 'connection' => $event->connectionName]);
        });

        Event::listen(TransactionRolledBack::class, function (TransactionRolledBack $event) {
            if (! Wiretap::active()) return;
            Wiretap::send('transaction', ['action' => 'rollback', 'connection' => $event->connectionName]);
        });
    }

    protected function registerAuthListeners(): void
    {
        if (! config('wiretap.auth.enabled', true)) {
            return;
        }

        Event::listen(\Illuminate\Auth\Events\Login::class, function ($event) {
            if (! Wiretap::active()) return;
            Wiretap::send('auth.login', [
                'user_id' => $event->user->getAuthIdentifier(),
                'guard' => $event->guard ?? 'web',
            ]);
        });

        Event::listen(\Illuminate\Auth\Events\Logout::class, function ($event) {
            if (! Wiretap::active()) return;
            Wiretap::send('auth.logout', [
                'user_id' => $event->user?->getAuthIdentifier(),
                'guard' => $event->guard ?? 'web',
            ]);
        });

        Event::listen(\Illuminate\Auth\Events\Failed::class, function ($event) {
            if (! Wiretap::active()) return;
            Wiretap::send('auth.failed', [
                'guard' => $event->guard ?? 'web',
                'credentials' => array_keys($event->credentials ?? []),
            ]);
        });
    }

    protected function registerArtisanListeners(): void
    {
        if (! config('wiretap.commands.enabled', true)) {
            return;
        }

        Event::listen(\Illuminate\Console\Events\CommandStarting::class, function ($event) {
            if (Wiretap::shouldIgnore('commands', $event->command ?? '')) {
                return;
            }
            // A command started by another traced process continues its trace, as Laravel Rust does.
            $parent = Wiretap::active() ? null : TraceContext::parse(getenv('TRACEPARENT') ?: null);
            Wiretap::start('command', $parent, (string) $event->command);
            Wiretap::send('command.start', [
                'command' => $event->command,
                'input' => (string) $event->input,
            ]);
        });

        Event::listen(\Illuminate\Console\Events\CommandFinished::class, function ($event) {
            $frame = Wiretap::find('command', (string) $event->command);
            if ($frame === null) {
                return;
            }
            Wiretap::send('command.end', [
                'command' => $event->command,
                'exit_code' => $event->exitCode,
            ]);
            Wiretap::finish($frame);
        });
    }

    protected function registerScheduleListeners(): void
    {
        if (! config('wiretap.schedule.enabled', true)) {
            return;
        }

        Event::listen(\Illuminate\Console\Events\ScheduledTaskStarting::class, function ($event) {
            $command = $event->task->command ?? $event->task->description;
            if (Wiretap::shouldIgnore('schedule', $command)) return;
            Wiretap::start('schedule', null, (string) spl_object_id($event->task));
            Wiretap::send('schedule.start', [
                'expression' => $event->task->expression,
                'command' => $command,
            ]);
        });

        Event::listen(\Illuminate\Console\Events\ScheduledTaskFinished::class, function ($event) {
            $frame = Wiretap::find('schedule', (string) spl_object_id($event->task));
            if ($frame === null) return;
            Wiretap::send('schedule.end', [
                'expression' => $event->task->expression,
                'command' => $event->task->command ?? $event->task->description,
            ]);
            Wiretap::finish($frame);
        });

        if (class_exists(\Illuminate\Console\Events\ScheduledTaskFailed::class)) {
            Event::listen(\Illuminate\Console\Events\ScheduledTaskFailed::class, function ($event) {
                $frame = Wiretap::find('schedule', (string) spl_object_id($event->task));
                if ($frame === null) return;
                Wiretap::send('schedule.failed', [
                    'expression' => $event->task->expression,
                    'error' => SqlError::text($event->exception->getMessage(), $event->exception),
                ]);
                Wiretap::finish($frame);
            });
        }
    }

    protected function registerGateListener(): void
    {
        if (! config('wiretap.gate.enabled', true)) {
            return;
        }

        if (! class_exists(\Illuminate\Auth\Events\GateEvaluated::class)) {
            return;
        }

        Event::listen(\Illuminate\Auth\Events\GateEvaluated::class, function ($event) {
            if (! Wiretap::active()) return;
            if (Wiretap::shouldIgnore('gate', $event->ability)) return;
            Wiretap::send('gate', [
                'ability' => $event->ability,
                'result' => $event->result,
                'user_id' => $event->user?->getAuthIdentifier(),
            ]);
        });
    }

    protected function registerVarDumper(): void
    {
        if (! config('wiretap.dumps.enabled', true)) {
            return;
        }

        if (! class_exists(\Symfony\Component\VarDumper\VarDumper::class)) {
            return;
        }

        $originalHandler = \Symfony\Component\VarDumper\VarDumper::setHandler(function ($var) use (&$originalHandler) {
            if (Wiretap::active()) {
                $trace = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 5);
                $caller = $trace[1] ?? $trace[0];
                Wiretap::send('dump', [
                    'value' => print_r($var, true),
                    'file' => $caller['file'] ?? '',
                    'line' => $caller['line'] ?? 0,
                ]);
            }

            if ($originalHandler) {
                $originalHandler($var);
            }
        });
    }

    protected function registerValidationListener(): void
    {
        if (! config('wiretap.validation.enabled', true)) {
            return;
        }

        // Hook into exception rendering to catch ValidationException
        $this->app->make(\Illuminate\Contracts\Debug\ExceptionHandler::class)
            ->renderable(function (\Illuminate\Validation\ValidationException $e) {
                if (Wiretap::active()) {
                    Wiretap::send('validation', [
                        'errors' => $e->errors(),
                        'rules' => [],
                    ]);
                }
                return null; // let Laravel handle rendering as usual
            });
    }

    protected function registerBroadcastListener(): void
    {
        if (! config('wiretap.broadcasts.enabled', true)) {
            return;
        }

        Event::listen('*', function (string $eventName, array $data) {
            if (! Wiretap::active()) return;

            $event = $data[0] ?? null;
            if (! is_object($event)) return;
            if (! $event instanceof \Illuminate\Contracts\Broadcasting\ShouldBroadcast) return;
            if (Wiretap::shouldIgnore('broadcasts', get_class($event))) return;

            $rawChannels = method_exists($event, 'broadcastOn')
                ? (is_array($event->broadcastOn()) ? $event->broadcastOn() : [$event->broadcastOn()])
                : [];

            $channels = [];
            foreach ($rawChannels as $ch) {
                if (is_string($ch)) {
                    $channels[] = ['name' => $ch, 'type' => 'public'];
                } elseif ($ch instanceof \Illuminate\Broadcasting\PresenceChannel) {
                    $channels[] = ['name' => $ch->name, 'type' => 'presence'];
                } elseif ($ch instanceof \Illuminate\Broadcasting\PrivateChannel) {
                    $channels[] = ['name' => $ch->name, 'type' => 'private'];
                } elseif ($ch instanceof \Illuminate\Broadcasting\Channel) {
                    $channels[] = ['name' => $ch->name, 'type' => 'public'];
                }
            }

            Wiretap::send('broadcast', [
                'event' => get_class($event),
                'channels' => $channels,
                'payload' => method_exists($event, 'broadcastWith') ? $event->broadcastWith() : [],
            ]);
        });
    }

    protected function registerLogListener(): void
    {
        if (! config('wiretap.logs.enabled', true)) {
            return;
        }

        Event::listen(\Illuminate\Log\Events\MessageLogged::class, function ($event) {
            if (! Wiretap::active()) return;

            // Don't capture our own warnings
            if (str_starts_with($event->message, '[Wiretap]')) return;

            if (Wiretap::shouldIgnore('logs', $event->level)) return;

            $context = !empty($event->context) ? $event->context : [];
            if (! empty($context)) {
                $filtered = Wiretap::filterData('logs', $context, 'context');
                $context = $filtered ?? [];
            }

            $exception = $event->context['exception'] ?? null;
            Wiretap::send('log', [
                'level' => $event->level,
                'message' => SqlError::text($event->message, $exception instanceof \Throwable ? $exception : null),
                'context' => $context,
            ]);
        });
    }

    protected function registerModelListener(): void
    {
        if (! config('wiretap.models.enabled', true)) {
            return;
        }

        $events = ['eloquent.created: *', 'eloquent.updated: *', 'eloquent.deleted: *'];
        foreach ($events as $pattern) {
            Event::listen($pattern, function (string $eventName, array $data) {
                if (! Wiretap::active()) return;

                $model = $data[0] ?? null;
                if (! is_object($model)) return;

                // Extract action from event name: "eloquent.created: App\Models\User" → "created"
                $action = explode('.', explode(': ', $eventName)[0])[1] ?? 'unknown';
                $class = get_class($model);
                $key = $model->getKey();

                if (Wiretap::shouldIgnore('models', $class)) return;

                Wiretap::send('model', [
                    'action' => $action,
                    'model' => $class,
                    'key' => $key,
                ]);
            });
        }
    }

    protected function registerViewListener(): void
    {
        if (! config('wiretap.views.enabled', true)) {
            return;
        }

        $this->app['view']->composer('*', function ($view) {
            if (! Wiretap::active()) return;

            $name = $view->getName();

            if (Wiretap::shouldIgnore('views', $name)) return;

            $eventData = [
                'name' => $name,
                'path' => $view->getPath(),
            ];

            // Capture view data based on config
            $rawData = $view->getData();
            // Remove framework internals
            unset($rawData['__env'], $rawData['app'], $rawData['errors']);
            if (! empty($rawData)) {
                $viewData = Wiretap::filterData('views', $rawData, 'data', $name);
                if ($viewData !== null) {
                    // Convert non-scalar values to strings for safe transport
                    $safe = [];
                    foreach ($viewData as $key => $value) {
                        if (is_scalar($value) || is_null($value) || is_array($value)) {
                            $safe[$key] = $value;
                        } elseif ($value instanceof \Illuminate\Contracts\Support\Arrayable) {
                            // A model as it serializes, so its hidden attributes stay hidden.
                            $safe[$key] = $value->toArray();
                        } else {
                            $safe[$key] = print_r($value, true);
                        }
                    }
                    $eventData['data'] = $safe;
                }
            }

            Wiretap::send('view', $eventData);
        });
    }

    protected function registerReplayRoutes(): void
    {
        if (! ReplayController::allowed()) {
            return;
        }

        Route::post('_wiretap/retry-job', [ReplayController::class, 'retryJob'])
            ->middleware(\Illuminate\Routing\Middleware\ThrottleRequests::class . ':30,1');
    }
}
