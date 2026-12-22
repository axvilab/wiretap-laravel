<?php

namespace Axvi\Wiretap\Tests\Unit;

use Axvi\Wiretap\Redactor;
use Axvi\Wiretap\Tests\TestCase;

class RedactorTest extends TestCase
{
    private function redactor(): Redactor
    {
        return new Redactor(['*password*', '*token*', '*secret*', '*api_key*', 'authorization', 'cookie', 'set-cookie']);
    }

    public function test_patterns_match_by_part_and_ignore_case(): void
    {
        $r = $this->redactor();

        foreach (['password', 'current_password', 'PASSWORD_confirmation', 'api_token', 'remember_token', 'X-CSRF-TOKEN', 'X-Api-Key', 'Authorization', 'Cookie', 'Set-Cookie', 'client_secret'] as $key) {
            $this->assertTrue($r->sensitive($key), $key);
        }
        foreach (['name', 'email', 'cookies_accepted', 0] as $key) {
            $this->assertFalse($r->sensitive($key), (string) $key);
        }
    }

    public function test_a_secret_key_masks_its_whole_value_at_any_depth(): void
    {
        $data = ['user' => ['name' => 'Ann', 'Password' => 'x', 'tokens' => ['a', 'b']], 'list' => [['api_token' => 't']]];

        $this->assertSame(
            ['user' => ['name' => 'Ann', 'Password' => '***', 'tokens' => '***'], 'list' => [['api_token' => '***']]],
            $this->redactor()->redact($data),
        );
    }

    public function test_bodies_are_masked_by_field(): void
    {
        $r = $this->redactor();

        $this->assertSame('{"email":"a@x.test","password":"***"}', $r->body('{"email":"a@x.test","password":"p"}'));
        $this->assertSame('email=a%40x.test&password=%2A%2A%2A', $r->body('email=a%40x.test&password=p', 'application/x-www-form-urlencoded'));
        $this->assertSame('{"access_token":"***","name":"cut sh', $r->body('{"access_token":"abc","name":"cut sh'));
        $this->assertSame('plain text', $r->body('plain text'));
    }

    public function test_urls_lose_passwords_and_secret_query_values(): void
    {
        $r = $this->redactor();

        $this->assertSame('https://user:***@api.test/x?api_key=%2A%2A%2A&page=2', $r->url('https://user:pw@api.test/x?api_key=k&page=2'));
        $this->assertSame('https://api.test/x?page=2', $r->url('https://api.test/x?page=2'));
    }

    public function test_query_values_of_secret_columns_are_masked(): void
    {
        $r = $this->redactor();

        $this->assertSame(
            ['a@x.test', '***', '***'],
            $r->bindings('insert into "users" ("email", "password", "remember_token") values (?, ?, ?)', ['a@x.test', 'hash', 'tok']),
        );
        $this->assertSame(
            ['***', 'Ann', 7],
            $r->bindings('update `users` set `password` = ?, `name` = ? where `id` = ?', ['hash', 'Ann', 7]),
        );
        $this->assertSame(
            [1, 2, '***'],
            $r->bindings('select * from users where id in (?, ?) and "users"."api_token" = ? limit 1', [1, 2, 'tok']),
        );
        $this->assertSame(['token' => '***'], $r->bindings('select * from t where token = :token', ['token' => 'x']));
    }
}
