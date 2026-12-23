<?php

return [
    'enabled' => env('WIRETAP_ENABLED', false),

    'driver' => env('WIRETAP_DRIVER', 'http'),

    'ingest_key' => env('WIRETAP_INGEST_KEY', ''),

    // At most this many events per request, job or command; past it they are only counted, so a
    // long command doesn't keep everything in memory. Its end, exceptions and jobs are always kept.
    'max_events' => env('WIRETAP_MAX_EVENTS', 2000),

    // Longer text (SQL, bodies, values) is cut to this many bytes, with a marker saying how much.
    'max_string_bytes' => env('WIRETAP_MAX_STRING_BYTES', 65536),

    // What is sent: 2 is traces and spans with W3C trace ids; 1 is the format of older servers.
    'format' => (int) env('WIRETAP_FORMAT', 2),

    // Max payload size in bytes before gzip (default 50MB). Oversized payloads are dropped.
    'max_payload_bytes' => env('WIRETAP_MAX_PAYLOAD_BYTES', 50 * 1024 * 1024),

    'drivers' => [
        'http' => [
            'endpoint' => env('WIRETAP_URL', 'http://localhost:9090/ingest'),
            'timeout_ms' => env('WIRETAP_TIMEOUT_MS', 50),
        ],
        'redis' => [
            'connection' => env('WIRETAP_REDIS_CONNECTION', 'default'),
            'queue' => env('WIRETAP_REDIS_QUEUE', 'wiretap:events'),
            // The most payloads the list holds; past that the oldest are dropped.
            'max_length' => env('WIRETAP_REDIS_MAX_LENGTH', 10000),
        ],
    ],

    // Lets the server retry a failed job (queue:retry by id). On in the local environment unless
    // set to false; anywhere else only when set to true.
    'replay' => [
        'enabled' => env('WIRETAP_REPLAY_ENABLED'),
        'secret' => env('WIRETAP_REPLAY_SECRET', ''),
    ],

    // Secret keys: their values become *** before anything leaves the app, at any depth, in
    // headers, bodies, query values, outgoing calls, log context, view data, job and notification
    // data and broadcasts. `*` stands for anything; case and `-`/`_` don't matter.
    'mask_fields' => [
        '*password*',
        '*token*',
        '*secret*',
        '*api_key*',
        '*apikey*',
        'authorization',
        'proxy-authorization',
        'cookie',
        'set-cookie',
        'php-auth-pw',
        '*credit_card*',
        '*card_number*',
        'cvv',
        'cvc',
    ],

    // --- Per-type configuration ---
    // 'enabled' — whether to collect this event type
    // 'ignore'  — wildcard patterns to skip (fnmatch)
    // Data filters accept: 'all', 'none', 'keys', or ['field1', 'field2']

    'requests' => [
        'enabled' => true,
        'ignore' => ['_wiretap/*', '_wiretap_test/*', '_test/*', '_debugbar/*', 'telescope/*', 'horizon/*'],
        'body' => 'all',
    ],

    'queries' => [
        'enabled' => true,
        'ignore' => [],
        // 'none' sends the SQL without its values, those written into the SQL included.
        'bindings' => 'all',
    ],

    'exceptions' => [
        'enabled' => true,
        'ignore' => [],
    ],

    'jobs' => [
        'enabled' => true,
        'ignore' => [],
        'payload' => 'all',
    ],

    'mail' => [
        'enabled' => true,
        'ignore' => [],
        // Adds an X-Wiretap-Trace header with the trace id, so Wiretap's SMTP port links a caught
        // mail to its trace: 'auto' only when the mailer sends to that port, 'always', or 'never'.
        'trace_header' => env('WIRETAP_MAIL_TRACE_HEADER', 'auto'),
        // Wiretap's SMTP port; the host defaults to the one of WIRETAP_URL.
        'smtp_host' => env('WIRETAP_SMTP_HOST'),
        'smtp_port' => (int) env('WIRETAP_SMTP_PORT', 1025),
    ],

    'cache' => [
        'enabled' => true,
        'ignore' => [],
    ],

    'notifications' => [
        'enabled' => true,
        'ignore' => [],
        'data' => 'all',
    ],

    'http_client' => [
        'enabled' => true,
        'ignore' => [],
        'response_body' => 'all',
    ],

    'auth' => [
        'enabled' => true,
    ],

    'gate' => [
        'enabled' => true,
        'ignore' => [],
    ],

    'dumps' => [
        'enabled' => true,
    ],

    'validation' => [
        'enabled' => true,
    ],

    'transactions' => [
        'enabled' => true,
    ],

    'commands' => [
        'enabled' => true,
        'ignore' => [
            'schedule:run', 'schedule:finish', 'queue:work', 'queue:listen', 'queue:restart',
            'horizon:*', 'config:*', 'route:*', 'cache:*', 'view:*',
            'package:discover', 'tinker', 'list', 'help', 'env',
        ],
    ],

    'schedule' => [
        'enabled' => true,
        'ignore' => [],
    ],

    'logs' => [
        'enabled' => true,
        'ignore' => [],
        'context' => 'all',
    ],

    'models' => [
        'enabled' => true,
        'ignore' => [],
    ],

    'views' => [
        'enabled' => true,
        'ignore' => [],
        'data' => 'none',
        'overrides' => [
            // 'dashboard' => 'all',
            // 'welcome' => ['user', 'locale'],
            // 'emails.*' => 'none',
        ],
    ],

    'broadcasts' => [
        'enabled' => true,
        'ignore' => [],
    ],
];
