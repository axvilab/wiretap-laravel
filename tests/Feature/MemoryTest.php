<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\Tests\FeatureTestCase;
use Axvi\Wiretap\Wiretap;

class MemoryTest extends FeatureTestCase
{
    public function test_a_trace_says_the_most_memory_it_held(): void
    {
        $before = memory_get_usage() / 1024 / 1024;

        $outer = Wiretap::start('request');
        $this->hold(40);
        $inner = Wiretap::start('job');
        $this->hold(10);
        Wiretap::finish($inner);
        Wiretap::finish($outer);
        Wiretap::finish(Wiretap::start('command'));

        $memory = fn (string $kind) => $this->traces($kind)[0]['attributes']['memory_mb'] - $before;
        $this->assertEqualsWithDelta(40, $memory('request'), 3, 'the peak before the job ran');
        $this->assertEqualsWithDelta(10, $memory('job'), 3);
        $this->assertEqualsWithDelta(0, $memory('command'), 3);
    }

    public function test_the_peak_of_what_runs_inside_is_the_outer_ones_too(): void
    {
        $before = memory_get_usage() / 1024 / 1024;

        $outer = Wiretap::start('request');
        $inner = Wiretap::start('job');
        $this->hold(40);
        Wiretap::finish($inner);
        Wiretap::finish(Wiretap::start('command'));
        Wiretap::finish($outer);

        $this->assertEqualsWithDelta(40, $this->traces('request')[0]['attributes']['memory_mb'] - $before, 3);
    }

    private function hold(int $megabytes): void
    {
        $held = str_repeat('x', $megabytes * 1024 * 1024);
        unset($held);
    }
}
