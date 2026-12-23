<?php

namespace Axvi\Wiretap;

/**
 * One request, job, command or scheduled task being recorded: its ids and the events inside it.
 */
final class Frame
{
    /** @var list<array{type: string, ts: float, data: array}> */
    public array $events = [];

    /** How many events of each type were left out past the `max_events` cap. */
    public array $dropped = [];

    /** The HTTP status of a request or the exit code of a command, once known. */
    public ?int $status = null;

    /** Why it ended before its end event, when the process stopped first (dd(), exit, a fatal error). */
    public ?string $aborted = null;

    /** What its end event names it by: a job's uuid, a command's name. */
    public string $key = '';

    /** The most memory held while it was open, in bytes. */
    public int $peakMemory = 0;

    public function __construct(
        public readonly string $kind,
        public readonly string $traceId,
        public readonly string $spanId,
        public readonly ?string $parentSpanId,
        public readonly float $startedAt,
    ) {}

    public function reachedMemory(int $bytes): void
    {
        $this->peakMemory = max($this->peakMemory, $bytes);
    }

    /**
     * The data of the first event of this type, or an empty array.
     */
    public function first(string $type): array
    {
        foreach ($this->events as $event) {
            if ($event['type'] === $type) {
                return $event['data'];
            }
        }

        return [];
    }

    /**
     * The data of the last event of this type, or an empty array.
     */
    public function last(string $type): array
    {
        for ($i = count($this->events) - 1; $i >= 0; $i--) {
            if ($this->events[$i]['type'] === $type) {
                return $this->events[$i]['data'];
            }
        }

        return [];
    }
}
