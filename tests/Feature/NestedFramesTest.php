<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\Tests\FeatureTestCase;
use Axvi\Wiretap\Tests\Fixtures\QueryJob;
use Axvi\Wiretap\Wiretap;
use Illuminate\Foundation\Testing\WithConsoleEvents;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

class NestedFramesTest extends FeatureTestCase
{
    use WithConsoleEvents;

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('queue.default', 'sync');
    }

    public function test_a_sync_job_inside_a_request_keeps_the_outer_trace(): void
    {
        Route::get('/sync', function () {
            DB::select("select 'before' as at");
            QueryJob::dispatch('inside');
            DB::select("select 'after' as at");

            return 'ok';
        });

        $this->get('/sync')->assertOk();

        $request = $this->traces('request')[0];
        $job = $this->traces('job')[0];
        $this->assertSame($request['trace_id'], $job['trace_id']);
        $queued = $this->spans('job')[0];
        $this->assertSame($queued['span_id'], $job['parent_span_id']);
        $this->assertSame($request['span_id'], $queued['parent_span_id']);

        $parents = [];
        foreach ($this->spans('query') as $query) {
            $parents[$query['attributes']['bindings'][0] ?? $query['name']] = $query['parent_span_id'];
        }
        $this->assertSame($job['span_id'], $parents['inside']);
        $this->assertSame($request['span_id'], $parents["select 'before' as at"]);
        $this->assertSame($request['span_id'], $parents["select 'after' as at"]);
        $this->assertSame(200, $request['status']);
        $this->assertFalse(Wiretap::active());
    }

    public function test_artisan_call_inside_a_command_is_a_child(): void
    {
        Artisan::command('wiretap-test:inner', function () {
            DB::select("select 'inner' as at");
        });
        Artisan::command('wiretap-test:outer', function () {
            Artisan::call('wiretap-test:inner');
            DB::select("select 'outer' as at");
        });

        Artisan::call('wiretap-test:outer');

        $commands = [];
        foreach ($this->traces('command') as $trace) {
            $commands[$trace['name']] = $trace;
        }
        $this->assertSame($commands['wiretap-test:outer']['trace_id'], $commands['wiretap-test:inner']['trace_id']);
        $this->assertSame($commands['wiretap-test:outer']['span_id'], $commands['wiretap-test:inner']['parent_span_id']);
        $outerQueries = array_filter($this->spans('query'), fn ($s) => $s['parent_span_id'] === $commands['wiretap-test:outer']['span_id']);
        $this->assertCount(1, $outerQueries);
    }

    public function test_finishing_an_outer_frame_sends_the_inner_ones_too(): void
    {
        $outer = Wiretap::start('request');
        Wiretap::start('job');

        Wiretap::finish($outer);

        $this->assertFalse(Wiretap::active());
        $this->assertCount(2, $this->driver->payloads);
    }
}
