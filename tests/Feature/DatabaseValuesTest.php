<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\Tests\FeatureTestCase;
use Axvi\Wiretap\Tests\Fixtures\DuplicateUserJob;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;

/**
 * No value of a secret column leaves the app: in a query, an error, a log line or a job. Runs on
 * SQLite, and on another database with WIRETAP_TEST_DB=pgsql (or mysql) and WIRETAP_TEST_DB_HOST.
 */
class DatabaseValuesTest extends FeatureTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $driver = getenv('WIRETAP_TEST_DB') ?: 'sqlite';
        if ($driver !== 'sqlite') {
            $app['config']->set('database.connections.testing', [
                'driver' => $driver,
                'host' => getenv('WIRETAP_TEST_DB_HOST') ?: '127.0.0.1',
                'database' => getenv('WIRETAP_TEST_DB_DATABASE') ?: 'shop',
                'username' => getenv('WIRETAP_TEST_DB_USERNAME') ?: 'postgres',
                'password' => getenv('WIRETAP_TEST_DB_PASSWORD') ?: '',
                'charset' => $driver === 'mysql' ? 'utf8mb4' : 'utf8',
            ]);
        }
        $app['config']->set('wiretap.mask_fields', ['*email*', '*phone*', '*password*']);
        $app['config']->set('queue.default', 'sync');
        $app['config']->set('logging.default', 'null');
    }

    protected function setUp(): void
    {
        parent::setUp();
        Schema::dropIfExists('people');
        Schema::create('people', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
            $table->string('phone')->nullable();
            $table->integer('age')->nullable();
            $table->json('data')->nullable();
        });
        DB::table('people')->insert(['name' => 'Ann', 'email' => 'taken@x.test']);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('people');
        parent::tearDown();
    }

    private function visit(\Closure $action): string
    {
        Route::get('/visit', function () use ($action) {
            $action();

            return 'ok';
        });
        $this->get('/visit');

        return implode("\n", $this->driver->raw);
    }

    public function test_queries_send_no_value_of_a_secret_column(): void
    {
        $sent = $this->visit(function () {
            $people = fn () => DB::table('people');
            $people()->where('email', 'secret-01')->get();
            $people()->where('email', 'like', 'secret-02%')->get();
            $people()->whereLike('email', 'secret-03%')->whereNotLike('email', 'secret-04')->get();
            $people()->whereRaw('lower(email) = ?', ['secret-05'])->get();
            $people()->whereRaw('? = email', ['secret-06'])->get();
            $people()->whereBetween('email', ['secret-07', 'secret-08'])->get();
            $people()->whereNotBetween('phone', ['secret-09', 'secret-10'])->get();
            $people()->where('data->email', 'secret-11')->where('data->contact->phone', 'secret-12')->get();
            $people()->whereIn('email', ['secret-13', 'secret-14'])->get();
            $people()->whereIn('id', fn ($q) => $q->select('id')->from('people')->where('phone', 'secret-15'))->get();
            $people()->join('people as p', fn ($join) => $join->on('p.id', '=', 'people.id')->where('p.email', 'secret-16'))->get();
            DB::query()->fromSub($people()->selectRaw('lower(email) as contact'), 't')->where('contact', 'secret-17')->get();
            $people()->insert([['name' => 'Bob', 'email' => 'secret-18', 'data' => null], ['name' => 'Eve', 'email' => 'secret-19', 'data' => '{"email":"secret-20"}']]);
            $people()->upsert([['name' => 'Bob', 'email' => 'secret-18', 'phone' => 'secret-21']], ['email'], ['phone', 'email']);
            $people()->where('name', 'Bob')->update(['email' => 'secret-22', 'data->phone' => 'secret-23']);
            $people()->updateOrInsert(['email' => 'secret-24'], ['name' => 'Kim']);
            if (DB::getDriverName() === 'pgsql') {
                $people()->where('email', 'ilike', '%secret-25%')->where('email', 'not ilike', 'secret-26')->get();
                $people()->whereRaw('email = any(?)', ['{secret-27}'])->get();
                $people()->whereRaw('email is distinct from ?', ['secret-28'])->get();
                $people()->whereJsonContains('data', ['email' => 'secret-29'])->get();
                $people()->whereJsonContains('data->phone', 'secret-30')->get();
                $people()->whereFullText('email', 'secret-31')->get();
                DB::select('select * from people where email = :who', ['who' => 'secret-32']);
                $people()->whereAny(['name', 'email'], 'ilike', '%secret-33%')->get();
                DB::select('select p.* from people p join (values (?, 1)) as t(mail, n) on t.mail = p.email', ['secret-34']);
                $people()->where('name', 'ilike', 'ann')->get();
            }
            $people()->where('name', 'like', 'Ann%')->get();
        });

        $this->assertStringNotContainsString('secret-', $sent);
        $this->assertSame([], $this->spans('exception'));

        $bindings = array_merge(...array_column(array_column($this->spans('query'), 'attributes'), 'bindings'));
        $this->assertContains('Ann%', $bindings);
        $this->assertContains('Bob', $bindings);
        if (DB::getDriverName() === 'pgsql') {
            $this->assertContains('ann', $bindings);
        }
    }

    public function test_an_sql_error_sends_no_value_anywhere(): void
    {
        $insert = fn () => DB::table('people')->insert(['name' => 'Bob', 'email' => 'taken@x.test', 'phone' => 'secret-phone']);
        $sent = $this->visit(function () use ($insert) {
            // Reported, wrapped in another exception, and only as text
            try {
                $insert();
            } catch (QueryException $e) {
                report($e);
                report(new \RuntimeException('Not saved: ' . $e->getMessage(), 0, $e));
                Log::error('Import: ' . $e->getMessage(), ['error' => $e->getPrevious()->getMessage(), 'nested' => ['e' => $e], 'all' => (string) $e]);
            }
            // The whole row in DETAIL
            try {
                DB::table('people')->insert(['name' => null, 'email' => 'secret-email', 'phone' => 'secret-phone']);
            } catch (QueryException $e) {
                report($e);
            }
            // A value of the wrong type
            try {
                if (DB::getDriverName() !== 'sqlite') {
                    DB::table('people')->insert(['name' => 'Bob', 'email' => 'secret-email', 'age' => 'secret-age']);
                }
                DB::table('people')->whereRaw('nothing = ?', ['secret-age'])->get();
            } catch (QueryException $e) {
                report($e);
            }
            try {
                DuplicateUserJob::dispatch('taken@x.test');
            } catch (QueryException) {
            }
            // Not caught: the trace's own error
            $insert();
        });

        $this->assertStringNotContainsString('taken@x.test', $sent);
        $this->assertStringNotContainsString('secret-', $sent);

        $request = $this->traces('request')[0];
        $errors = array_values(array_filter($this->spans('exception'), fn ($span) => $span['parent_span_id'] === $request['span_id']));
        $message = $errors[0]['attributes']['message'];
        $this->assertStringContainsString('SQLSTATE[23', $message);
        $this->assertMatchesRegularExpression('/people(_|\.)email/', $message);
        $this->assertMatchesRegularExpression('/SQL without values: insert into .people. \(.*\) values \(\?, \?, \?\)\)$/', $message);
        $this->assertStringStartsWith('Not saved: SQLSTATE[23', $errors[1]['attributes']['message']);
        $this->assertStringContainsString('SQL without values: ', $request['error']);

        $this->assertStringContainsString('SQL without values: ', $this->traces('job')[0]['error']);

        $logged = array_values(array_filter($this->spans('log'), fn ($log) => str_starts_with($log['name'], 'Import: ')))[0];
        $this->assertSame(\Illuminate\Database\UniqueConstraintViolationException::class, $logged['attributes']['context']['nested']['e']['class']);
    }

    public function test_without_bindings_no_value_leaves_the_app(): void
    {
        config(['wiretap.queries.bindings' => 'none', 'wiretap.mask_fields' => []]);

        $sent = $this->visit(function () {
            foreach (range(1, 5) as $id) {
                DB::table('people')->where('name', "secret-$id")->get();
            }
            DB::table('people')->whereRaw("name = 'secret-raw' and id = 987654")->get();
            DB::insert("insert into people (name, email) values ('secret-raw', ?)", ['taken@x.test']);
        });

        $this->assertStringNotContainsString('secret-', $sent);
        $this->assertStringNotContainsString('987654', $sent);
        $this->assertStringNotContainsString('taken@x.test', $sent);
        // The server counts each query of a loop as different only when there are no values at all.
        foreach ($this->spans('query') as $query) {
            $this->assertArrayNotHasKey('bindings', $query['attributes']);
        }
        $this->assertCount(6, $this->spans('query'));
        $this->assertStringContainsString('values (?, ?))', $this->spans('exception')[0]['attributes']['message']);
    }
}
