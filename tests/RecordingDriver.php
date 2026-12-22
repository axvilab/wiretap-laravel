<?php

namespace Axvi\Wiretap\Tests;

use Axvi\Wiretap\Contracts\DriverInterface;

class RecordingDriver implements DriverInterface
{
    /** @var list<array> */
    public array $payloads = [];

    /** @var list<string> */
    public array $raw = [];

    public function send(string $payload): void
    {
        $this->raw[] = $payload;
        $this->payloads[] = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
    }
}
