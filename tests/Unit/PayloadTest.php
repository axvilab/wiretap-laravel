<?php

namespace Axvi\Wiretap\Tests\Unit;

use Axvi\Wiretap\Frame;
use Axvi\Wiretap\Payload;
use Axvi\Wiretap\Tests\TestCase;

class PayloadTest extends TestCase
{
    private function frame(string $kind = 'request', ?string $parent = null): Frame
    {
        return new Frame($kind, str_repeat('a', 32), str_repeat('b', 16), $parent, 1_734_700_000.0, 0);
    }

    public function test_v2_has_a_trace_and_spans_under_it(): void
    {
        $frame = $this->frame();
        $frame->events = [
            ['type' => 'request.start', 'ts' => 0.0, 'data' => ['method' => 'GET', 'uri' => 'orders/42', 'headers' => ['accept' => '*/*']]],
            ['type' => 'query', 'ts' => 0.01, 'data' => ['sql' => 'select * from orders where id = ?', 'bindings' => [42], 'time_ms' => 2.0, 'connection' => 'mysql']],
            ['type' => 'exception', 'ts' => 0.02, 'data' => ['class' => 'RuntimeException', 'message' => 'boom', 'file' => '/app/x.php', 'line' => 3]],
        ];

        $payload = Payload::v2($frame, ['method' => 'GET', 'uri' => 'orders/42', 'route' => 'orders/{order}', 'status' => 500, 'duration_ms' => 30.0], 'shop');

        $this->assertSame(2, $payload['v']);
        $this->assertSame(['service' => 'shop', 'language' => 'php'], $payload['resource']);

        $trace = $payload['traces'][0];
        $this->assertSame(str_repeat('a', 32), $trace['trace_id']);
        $this->assertSame(str_repeat('b', 16), $trace['span_id']);
        $this->assertArrayNotHasKey('parent_span_id', $trace);
        $this->assertSame('GET /orders/{order}', $trace['name']);
        $this->assertSame('/orders/42', $trace['path']);
        $this->assertSame(500, $trace['status']);
        $this->assertSame('RuntimeException: boom', $trace['error']);
        $this->assertSame(['accept' => '*/*'], $trace['attributes']['request']['headers']);

        $this->assertCount(2, $payload['spans']);
        [$query, $exception] = $payload['spans'];
        $this->assertSame('query', $query['kind']);
        $this->assertSame(str_repeat('b', 16), $query['parent_span_id']);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{16}$/', $query['span_id']);
        $this->assertSame([42], $query['attributes']['bindings']);
        $this->assertEqualsWithDelta(1_734_700_000.008, $query['started_at'], 0.0001);
        $this->assertSame('error', $exception['status']);
        $this->assertSame('/app/x.php:3', $exception['location']);
    }

    public function test_v2_empty_attributes_are_a_json_object(): void
    {
        $frame = $this->frame('job', str_repeat('c', 16));
        $frame->events = [['type' => 'transaction', 'ts' => 0.0, 'data' => ['action' => 'begin']]];

        $json = json_encode(Payload::v2($frame, ['job_class' => 'App\Jobs\X'], 'shop'));

        $this->assertStringContainsString('"attributes":{}', $json);
        $this->assertStringContainsString('"parent_span_id":"' . str_repeat('c', 16) . '"', $json);
    }

    public function test_v2_pairs_outgoing_calls_by_span_id(): void
    {
        $frame = $this->frame();
        $frame->events = [
            ['type' => 'http.out.start', 'ts' => 0.0, 'data' => ['span_id' => 's1', 'method' => 'GET', 'url' => 'https://a.test']],
            ['type' => 'http.out.start', 'ts' => 0.0, 'data' => ['span_id' => 's2', 'method' => 'GET', 'url' => 'https://b.test']],
            ['type' => 'http.out.end', 'ts' => 0.02, 'data' => ['span_id' => 's2', 'status' => 200]],
            ['type' => 'http.out.end', 'ts' => 0.05, 'data' => ['span_id' => 's1', 'status' => 503]],
        ];

        $spans = Payload::v2($frame, [], 'shop')['spans'];

        $this->assertSame(['s2', 's1'], array_column($spans, 'span_id'));
        $this->assertSame('GET https://b.test', $spans[0]['name']);
        $this->assertEqualsWithDelta(20.0, $spans[0]['duration_ms'], 0.01);
        $this->assertSame('error', $spans[1]['status']);
    }

    public function test_v2_mails_keep_no_attachment_content(): void
    {
        $frame = $this->frame();
        $frame->events = [['type' => 'mail.sent', 'ts' => 0.0, 'data' => [
            'from' => 'a@x.test', 'to' => ['b@x.test'], 'subject' => 'Hi', 'html' => '<p>Hi</p>', 'text' => '',
            'attachments' => [['name' => 'a.pdf', 'content_type' => 'application/pdf', 'size' => 3, 'content_base64' => 'AAA']],
        ]]];

        $mail = Payload::v2($frame, [], 'shop')['mails'][0];

        $this->assertSame([['name' => 'a.pdf', 'content_type' => 'application/pdf', 'size' => 3]], $mail['attachments']);
        $this->assertSame(str_repeat('a', 32), $mail['trace_id']);
    }

    public function test_v1_keeps_the_old_shape(): void
    {
        $frame = $this->frame('command');
        $frame->events = [['type' => 'command.start', 'ts' => 0.0, 'data' => ['command' => 'inspire']]];

        $payload = Payload::v1($frame, ['command' => 'inspire']);

        $this->assertSame(1, $payload['v']);
        $this->assertSame('command', $payload['type']);
        $this->assertSame('r_' . str_repeat('b', 16), $payload['rid']);
        $this->assertSame($frame->events, $payload['events']);
    }
}
