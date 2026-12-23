<?php

namespace Axvi\Wiretap\Tests\Fixtures;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Support\Facades\DB;

class DuplicateUserJob implements ShouldQueue
{
    use Dispatchable;

    public function __construct(private string $email) {}

    public function handle(): void
    {
        DB::table('people')->insert(['name' => 'Bob', 'email' => $this->email]);
    }
}
