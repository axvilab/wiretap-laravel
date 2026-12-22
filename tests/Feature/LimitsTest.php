<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\Drivers\HttpDriver;
use Axvi\Wiretap\Drivers\RedisDriver;
use Axvi\Wiretap\Tests\FeatureTestCase;
use Axvi\Wiretap\Wiretap;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Facades\Route;
use Mockery;

class LimitsTest extends FeatureTestCase
{
    public function test_events_past_the_cap_are_counted_not_kept(): void
    {
        config()->set('wiretap.max_events', 5);
        Route::get('/long', function () {
            foreach (range(1, 20) as $i) {
                DB::select('select ?', [$i]);
            }
            report(new \RuntimeException('still kept'));

            return 'ok';
        });

        $this->get('/long')->assertOk();

        $trace = $this->traces('request')[0];
        $this->assertSame(16, $trace['attributes']['dropped_events']['query']);
        $this->assertCount(4, $this->spans('query'));
        $this->assertCount(1, $this->spans('exception'));
        $this->assertSame(200, $trace['status']);
    }

    public function test_long_strings_are_cut_with_a_marker(): void
    {
        config()->set('wiretap.max_string_bytes', 10);
        Route::get('/wordy', function () {
            Log::info('short', ['note' => 'ж' . str_repeat('a', 30)]);

            return 'ok';
        });

        $this->get('/wordy')->assertOk();

        $this->assertSame('жaaaaaaaa… [22 more bytes]', $this->spans('log')[0]['attributes']['context']['note']);
    }

    public function test_octane_requests_start_clean(): void
    {
        Wiretap::start('request');

        Event::dispatch('Laravel\Octane\Events\RequestReceived');

        $this->assertFalse(Wiretap::active());
    }

    public function test_the_redis_list_is_capped(): void
    {
        $connection = Mockery::mock();
        $connection->shouldReceive('client')->andReturn(new \stdClass());
        $connection->shouldReceive('rpush')->once()->with('wiretap:events', Mockery::type('string'))->andReturn(4);
        $connection->shouldReceive('ltrim')->once()->with('wiretap:events', -3, -1);
        Redis::shouldReceive('connection')->with('default')->andReturn($connection);

        (new RedisDriver('default', 'wiretap:events', 3))->send('{"v":2}');
    }

    public function test_an_unreachable_server_does_not_break_the_app(): void
    {
        Log::spy();

        (new HttpDriver('http://127.0.0.1:1/ingest', 50))->send('{"v":2}');
        (new HttpDriver('http://127.0.0.1:1/ingest', 50))->send('{"v":2}');

        Log::shouldHaveReceived('warning')->atMost()->once();
    }
}
