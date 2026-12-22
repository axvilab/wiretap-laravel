<?php

namespace Axvi\Wiretap\Tests;

use Axvi\Wiretap\Contracts\DriverInterface;
use Axvi\Wiretap\Wiretap;
use Axvi\Wiretap\WiretapServiceProvider;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase as BaseTestCase;

/**
 * A Laravel app with Wiretap on, whose payloads are kept in memory instead of being sent.
 */
abstract class FeatureTestCase extends BaseTestCase
{
    protected RecordingDriver $driver;

    protected function getPackageProviders($app): array
    {
        return [WiretapServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.name', 'shop');
        $app['config']->set('app.key', 'base64:' . base64_encode(random_bytes(32)));
        $app['config']->set('wiretap.enabled', true);
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', ['driver' => 'sqlite', 'database' => ':memory:']);
        $app['config']->set('cache.default', 'array');
    }

    protected function setUp(): void
    {
        Wiretap::reset();
        parent::setUp();

        $this->driver = new RecordingDriver();
        $this->app->instance(DriverInterface::class, $this->driver);
    }

    protected function tearDown(): void
    {
        Wiretap::reset();
        parent::tearDown();
    }

    protected function createQueueTables(): void
    {
        Schema::create('jobs', function (Blueprint $table) {
            $table->id();
            $table->string('queue')->index();
            $table->longText('payload');
            $table->unsignedTinyInteger('attempts');
            $table->unsignedInteger('reserved_at')->nullable();
            $table->unsignedInteger('available_at');
            $table->unsignedInteger('created_at');
        });
        Schema::create('failed_jobs', function (Blueprint $table) {
            $table->id();
            $table->string('uuid')->unique();
            $table->text('connection');
            $table->text('queue');
            $table->longText('payload');
            $table->longText('exception');
            $table->timestamp('failed_at')->useCurrent();
        });
    }

    /**
     * The v2 trace rows sent so far, of one kind when given.
     */
    protected function traces(?string $kind = null): array
    {
        $traces = [];
        foreach ($this->driver->payloads as $payload) {
            foreach ($payload['traces'] ?? [] as $trace) {
                if ($kind === null || $trace['kind'] === $kind) {
                    $traces[] = $trace;
                }
            }
        }

        return $traces;
    }

    /**
     * The v2 spans sent so far, of one kind when given.
     */
    protected function spans(?string $kind = null): array
    {
        $spans = [];
        foreach ($this->driver->payloads as $payload) {
            foreach ($payload['spans'] ?? [] as $span) {
                if ($kind === null || $span['kind'] === $kind) {
                    $spans[] = $span;
                }
            }
        }

        return $spans;
    }
}
