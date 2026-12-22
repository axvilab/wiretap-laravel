<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\Tests\FeatureTestCase;
use Axvi\Wiretap\Tests\Fixtures\FailingJob;
use Axvi\Wiretap\WiretapServiceProvider;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;

class ReplayTest extends FeatureTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['env'] = 'local';
        $app['config']->set('wiretap.replay.secret', 'wt_test_secret');
        $app['config']->set('queue.default', 'database');
        $app['config']->set('queue.connections.database', [
            'driver' => 'database', 'table' => 'jobs', 'queue' => 'default', 'retry_after' => 90,
        ]);
        $app['config']->set('queue.failed.driver', 'database-uuids');
        $app['config']->set('queue.failed.database', 'testing');
        $app['config']->set('queue.failed.table', 'failed_jobs');
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->createQueueTables();
    }

    private function routes(): array
    {
        return collect(app('router')->getRoutes())->map(fn ($route) => $route->uri)
            ->filter(fn ($uri) => str_starts_with($uri, '_wiretap/'))->values()->all();
    }

    public function test_only_retry_is_there_and_nothing_runs_commands_or_unserializes(): void
    {
        $this->assertSame(['_wiretap/retry-job'], $this->routes());

        $secret = ['X-Wiretap-Secret' => 'wt_test_secret'];
        $this->postJson('/_wiretap/dispatch-job', ['job_serialized' => base64_encode('O:8:"stdClass":0:{}')], $secret)->assertNotFound();
        $this->postJson('/_wiretap/replay-command', ['command' => 'env'], $secret)->assertNotFound();
        $this->postJson('/_wiretap/replay-broadcast', ['event' => 'x', 'channels' => ['a']], $secret)->assertNotFound();
    }

    public function test_a_failed_job_is_retried_by_its_id(): void
    {
        FailingJob::dispatch();
        Artisan::call('queue:work', ['--once' => true]);
        Artisan::call('queue:work', ['--once' => true]);
        $uuid = DB::table('failed_jobs')->value('uuid');
        $this->assertNotNull($uuid);

        $this->postJson('/_wiretap/retry-job', ['id' => $uuid], ['X-Wiretap-Secret' => 'wt_test_secret'])
            ->assertOk()
            ->assertJson(['success' => true]);

        $this->assertSame(0, DB::table('failed_jobs')->count());
        $this->assertSame(1, DB::table('jobs')->count());
    }

    public function test_the_secret_is_required_and_compared(): void
    {
        $this->postJson('/_wiretap/retry-job', ['id' => 'x'])->assertForbidden();
        $this->postJson('/_wiretap/retry-job', ['id' => 'x'], ['X-Wiretap-Secret' => 'wt_test_secreT'])->assertForbidden();

        config()->set('wiretap.replay.secret', '');
        $this->postJson('/_wiretap/retry-job', ['id' => 'x'], ['X-Wiretap-Secret' => ''])
            ->assertForbidden()
            ->assertJson(['error' => 'replay secret not configured']);
    }

    public function test_an_id_that_is_not_one_is_refused(): void
    {
        $this->postJson('/_wiretap/retry-job', ['id' => '42'], ['X-Wiretap-Secret' => 'wt_test_secret'])->assertOk();
        $this->postJson('/_wiretap/retry-job', ['id' => 'all'], ['X-Wiretap-Secret' => 'wt_test_secret'])->assertStatus(400);
        $this->postJson('/_wiretap/retry-job', ['id' => '--queue=x'], ['X-Wiretap-Secret' => 'wt_test_secret'])->assertStatus(400);
        $this->postJson('/_wiretap/retry-job', ['id' => ['a', 'b']], ['X-Wiretap-Secret' => 'wt_test_secret'])->assertStatus(400);
    }

    public function test_off_outside_local_unless_turned_on(): void
    {
        $this->app['env'] = 'production';
        $this->postJson('/_wiretap/retry-job', ['id' => 'x'], ['X-Wiretap-Secret' => 'wt_test_secret'])
            ->assertForbidden()
            ->assertJson(['error' => 'replay is off']);

        config()->set('wiretap.replay.enabled', true);
        $this->postJson('/_wiretap/retry-job', ['id' => '42'], ['X-Wiretap-Secret' => 'wt_test_secret'])->assertOk();

        config()->set('wiretap.replay.enabled', false);
        $this->app['env'] = 'local';
        $this->postJson('/_wiretap/retry-job', ['id' => 'x'], ['X-Wiretap-Secret' => 'wt_test_secret'])->assertForbidden();
    }
}
