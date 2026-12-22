<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\Tests\FeatureTestCase;
use Axvi\Wiretap\Wiretap;

class ShutdownTest extends FeatureTestCase
{
    public function test_what_is_open_at_shutdown_is_sent(): void
    {
        Wiretap::start('request');
        Wiretap::send('dump', ['value' => 'from dd()', 'file' => '/app/routes/web.php', 'line' => 3]);
        Wiretap::start('job', null, 'uuid-1');
        Wiretap::send('log', ['level' => 'info', 'message' => 'inside the job']);

        Wiretap::shutdown();

        $this->assertFalse(Wiretap::active());
        $this->assertCount(2, $this->driver->payloads);
        $request = $this->traces('request')[0];
        $job = $this->traces('job')[0];
        $this->assertSame('the process ended before it did', $request['attributes']['aborted']);
        $this->assertSame($request['span_id'], $job['parent_span_id']);
        $this->assertSame('from dd()', $this->spans('dump')[0]['attributes']['value']);
        $this->assertSame('inside the job', $this->spans('log')[0]['name']);
    }

    public function test_nothing_is_sent_when_nothing_is_open(): void
    {
        Wiretap::shutdown();

        $this->assertSame([], $this->driver->payloads);
    }
}
