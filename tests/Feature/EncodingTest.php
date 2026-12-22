<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\Tests\FeatureTestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;

class EncodingTest extends FeatureTestCase
{
    public function test_text_that_is_not_utf8_does_not_lose_the_trace(): void
    {
        Route::get('/latin1', function () {
            Log::info("caf\xe9 au lait");
            DB::select('select ? as id', ["\x00\xff\xfe\x10binary"]);

            return 'ok';
        });

        $this->get('/latin1')->assertOk();

        $this->assertCount(1, $this->traces('request'));
        $this->assertSame("caf\u{FFFD} au lait", $this->spans('log')[0]['name']);
        $this->assertSame(['0x00fffe1062696e617279'], $this->spans('query')[0]['attributes']['bindings']);
    }

    public function test_a_payload_over_the_limit_is_sent_without_its_events(): void
    {
        config()->set('wiretap.max_payload_bytes', 2000);
        Route::get('/big', function () {
            foreach (range(1, 50) as $i) {
                Log::info(str_repeat('x', 100));
            }

            return 'ok';
        });

        $this->get('/big')->assertOk();

        $trace = $this->traces('request')[0];
        $this->assertStringContainsString('events left out', $trace['attributes']['wiretap_error']);
        $this->assertSame([], $this->spans());
        $this->assertSame('/big', $trace['path']);
    }
}
