<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\Tests\FeatureTestCase;
use Axvi\Wiretap\WiretapMiddleware;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Support\Facades\Route;

class RequestTest extends FeatureTestCase
{
    public function test_the_middleware_runs_first(): void
    {
        $this->assertSame(WiretapMiddleware::class, $this->app->make(Kernel::class)->getGlobalMiddleware()[0]);
    }

    public function test_the_status_comes_from_the_response(): void
    {
        http_response_code(200);
        Route::get('/teapot', fn () => response('short and stout', 418));
        Route::get('/down', fn () => abort(503));

        $this->get('/teapot')->assertStatus(418);
        $this->getJson('/down')->assertStatus(503);

        $this->assertSame([418, 503], array_column($this->traces('request'), 'status'));
    }

    public function test_timing_starts_when_the_request_came_in(): void
    {
        Route::get('/timed', fn () => 'ok');
        $cameIn = microtime(true) - 0.25;

        $this->call('GET', '/timed', server: ['REQUEST_TIME_FLOAT' => $cameIn])->assertOk();

        $trace = $this->traces('request')[0];
        $this->assertEqualsWithDelta($cameIn, $trace['started_at'], 0.001);
        $this->assertGreaterThanOrEqual(250, $trace['duration_ms']);
    }

    public function test_the_route_template_names_the_trace(): void
    {
        Route::get('/orders/{order}', fn ($order) => $order)->name('orders.show');

        $this->get('/orders/42')->assertOk();

        $trace = $this->traces('request')[0];
        $this->assertSame('GET /orders/{order}', $trace['name']);
        $this->assertSame('/orders/42', $trace['path']);
        $this->assertSame('orders.show', $trace['attributes']['route_name']);
    }
}
