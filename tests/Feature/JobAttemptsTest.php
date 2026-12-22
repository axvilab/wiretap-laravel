<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\Tests\FeatureTestCase;
use Axvi\Wiretap\Tests\Fixtures\FailingJob;
use Axvi\Wiretap\Tests\Fixtures\QueryJob;
use Illuminate\Support\Facades\Artisan;

class JobAttemptsTest extends FeatureTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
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

    public function test_every_attempt_is_sent(): void
    {
        FailingJob::dispatch();

        Artisan::call('queue:work', ['--once' => true]);
        Artisan::call('queue:work', ['--once' => true]);

        $jobs = $this->traces('job');
        $this->assertCount(2, $jobs);
        $this->assertSame('released', $jobs[0]['attributes']['job_status']);
        $this->assertSame(1, $jobs[0]['attributes']['attempt']);
        $this->assertSame('attempt 1 failed', $jobs[0]['error']);
        $this->assertSame('failed', $jobs[1]['attributes']['job_status']);
        $this->assertSame(2, $jobs[1]['attributes']['attempt']);
        $this->assertSame('attempt 2 failed', $jobs[1]['error']);

        $exceptions = $this->spans('exception');
        $this->assertSame([$jobs[0]['span_id'], $jobs[1]['span_id']], array_column($exceptions, 'parent_span_id'));
    }

    public function test_a_job_that_succeeds_is_sent_once(): void
    {
        QueryJob::dispatch();

        Artisan::call('queue:work', ['--once' => true]);

        $jobs = $this->traces('job');
        $this->assertCount(1, $jobs);
        $this->assertSame('completed', $jobs[0]['attributes']['job_status']);
        $this->assertArrayNotHasKey('error', $jobs[0]);
    }
}
