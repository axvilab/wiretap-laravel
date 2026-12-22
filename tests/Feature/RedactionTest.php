<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\Tests\FeatureTestCase;
use Axvi\Wiretap\Tests\Fixtures\SecretJob;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;

class RedactionTest extends FeatureTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('queue.default', 'sync');
    }

    public function test_no_secret_leaves_the_app(): void
    {
        DB::statement('create table users (id integer primary key, email text, password text, remember_token text)');
        Http::fake(['auth.test/*' => Http::response(['access_token' => 'resp-token-1', 'expires_in' => 60], 200, ['Set-Cookie' => 'sid=resp-cookie-1'])]);

        Route::post('/login', function () {
            DB::insert('insert into users (email, password, remember_token) values (?, ?, ?)', ['a@x.test', 'hash-password-1', 'remember-token-1']);
            DB::select('select * from users where remember_token = ?', ['remember-token-1']);
            Log::info('signed in', ['email' => 'a@x.test', 'api_token' => 'log-token-1']);
            Http::withToken('out-bearer-1')->post('https://auth.test/oauth/token?client_secret=query-secret-1', ['client_secret' => 'body-secret-1']);
            SecretJob::dispatch('a@x.test', 'job-token-1');
            try {
                (fn (string $password) => throw new \RuntimeException('bad login'))('arg-password-1');
            } catch (\RuntimeException $e) {
                report($e);
            }

            return response('ok')->cookie('session', 'app-cookie-1');
        });

        $this->withHeaders([
            'Authorization' => 'Bearer in-bearer-1',
            'Cookie' => 'laravel_session=in-cookie-1',
            'X-Api-Key' => 'in-api-key-1',
        ])->post('/login', ['email' => 'a@x.test', 'password' => 'body-password-1', 'new_password' => 'body-password-2'])->assertOk();

        $sent = implode("\n", $this->driver->raw);
        foreach ([
            'in-bearer-1', 'in-cookie-1', 'in-api-key-1', 'body-password-1', 'body-password-2', 'hash-password-1',
            'remember-token-1', 'log-token-1', 'out-bearer-1', 'query-secret-1', 'body-secret-1', 'resp-token-1',
            'resp-cookie-1', 'job-token-1', 'arg-password-1',
        ] as $secret) {
            $this->assertStringNotContainsString($secret, $sent, "$secret was sent");
        }

        // What isn't secret is still there, and what was hidden says so.
        $request = $this->traces('request')[0]['attributes']['request'];
        $this->assertSame('***', $request['headers']['authorization']);
        $this->assertSame('a@x.test', $request['body']['email']);
        $this->assertStringContainsString('a@x.test', $sent);
        $this->assertSame(['a@x.test', '***', '***'], $this->spans('query')[0]['attributes']['bindings']);
    }
}
