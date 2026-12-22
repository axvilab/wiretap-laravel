<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\Tests\FeatureTestCase;
use Axvi\Wiretap\Tests\Fixtures\QueryJob;
use Axvi\Wiretap\TraceContext;
use Illuminate\Foundation\Testing\WithConsoleEvents;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;

class TraceContextTest extends FeatureTestCase
{
    use WithConsoleEvents;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('queue.default', 'database');
        $app['config']->set('queue.connections.database', [
            'driver' => 'database', 'table' => 'jobs', 'queue' => 'default', 'retry_after' => 90,
        ]);
    }

    public function test_traceparent_parses_and_formats(): void
    {
        $context = TraceContext::parse('00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01');

        $this->assertSame('4bf92f3577b34da6a3ce929d0e0e4736', $context->traceId);
        $this->assertSame('00f067aa0ba902b7', $context->spanId);
        $this->assertSame('00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01', $context->header());
        $this->assertNull(TraceContext::parse('garbage'));
        $this->assertNull(TraceContext::parse('00-' . str_repeat('0', 32) . '-00f067aa0ba902b7-01'));
        $this->assertNull(TraceContext::parse(null));
    }

    public function test_a_request_continues_the_callers_trace(): void
    {
        Route::get('/traced', fn () => 'ok');

        $this->get('/traced', ['traceparent' => '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'])->assertOk();

        $trace = $this->traces('request')[0];
        $this->assertSame('4bf92f3577b34da6a3ce929d0e0e4736', $trace['trace_id']);
        $this->assertSame('00f067aa0ba902b7', $trace['parent_span_id']);
    }

    public function test_a_request_without_one_starts_a_trace(): void
    {
        Route::get('/fresh', fn () => 'ok');

        $this->get('/fresh')->assertOk();

        $trace = $this->traces('request')[0];
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $trace['trace_id']);
        $this->assertArrayNotHasKey('parent_span_id', $trace);
    }

    public function test_a_queued_job_and_its_worker_share_the_requests_trace(): void
    {
        $this->createQueueTables();
        Route::get('/order', function () {
            QueryJob::dispatch('from-request');

            return 'queued';
        });

        $this->get('/order')->assertOk();

        $payload = json_decode(DB::table('jobs')->value('payload'), true);
        $context = TraceContext::parse($payload['trace']['traceparent']);
        $this->assertSame('', $payload['trace']['tracestate']);

        $request = $this->traces('request')[0];
        $queued = $this->spans('job')[0];
        $this->assertSame($request['trace_id'], $context->traceId);
        $this->assertSame($queued['span_id'], $context->spanId);
        $this->assertSame(QueryJob::class, $queued['name']);

        Artisan::call('queue:work', ['--once' => true, '--stop-when-empty' => true]);

        $job = $this->traces('job')[0];
        $this->assertSame($request['trace_id'], $job['trace_id']);
        $this->assertSame($queued['span_id'], $job['parent_span_id']);
        $this->assertSame(QueryJob::class, $job['name']);
        $queries = array_filter($this->spans('query'), fn ($span) => $span['trace_id'] === $job['trace_id'] && $span['parent_span_id'] === $job['span_id']);
        $this->assertNotEmpty($queries);
    }

    public function test_outgoing_calls_carry_traceparent(): void
    {
        Http::fake(['example.com/*' => Http::response('ok')]);
        Route::get('/call', fn () => Http::get('https://example.com/a')->body());

        $this->get('/call')->assertOk();

        $request = $this->traces('request')[0];
        $http = $this->spans('http')[0];
        Http::assertSent(function (Request $sent) use ($request, $http) {
            return $sent->header('traceparent')[0] === "00-{$request['trace_id']}-{$http['span_id']}-01";
        });
        $this->assertSame('GET https://example.com/a', $http['name']);
        $this->assertSame(200, $http['attributes']['status']);
    }

    public function test_a_command_continues_traceparent_from_the_environment(): void
    {
        putenv('TRACEPARENT=00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01');
        try {
            Artisan::command('wiretap-test:hello', fn () => 0);
            Artisan::call('wiretap-test:hello');
        } finally {
            putenv('TRACEPARENT');
        }

        $command = $this->traces('command')[0];
        $this->assertSame('4bf92f3577b34da6a3ce929d0e0e4736', $command['trace_id']);
        $this->assertSame('00f067aa0ba902b7', $command['parent_span_id']);
    }
}
