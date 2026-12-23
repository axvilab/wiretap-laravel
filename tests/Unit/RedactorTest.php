<?php

namespace Axvi\Wiretap\Tests\Unit;

use Axvi\Wiretap\Redactor;
use Axvi\Wiretap\SqlValues;
use Axvi\Wiretap\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class RedactorTest extends TestCase
{
    private function redactor(): Redactor
    {
        return new Redactor(['*password*', '*token*', '*secret*', '*api_key*', 'authorization', 'cookie', 'set-cookie']);
    }

    public function test_objects_are_masked_as_what_they_are_sent_as(): void
    {
        $user = new class implements \JsonSerializable
        {
            public function jsonSerialize(): array
            {
                return ['name' => 'Ann', 'email' => 'ann@x.test', 'phones' => [(object) ['phone' => '123', 'kind' => 'home']]];
            }
        };
        $broken = new class implements \JsonSerializable
        {
            public function jsonSerialize(): never
            {
                throw new \LogicException('ann@x.test');
            }
        };

        $sent = (new Redactor(['*email*', '*phone']))->redact(['user' => $user, 'list' => [$user], 'broken' => $broken]);

        $masked = ['name' => 'Ann', 'email' => '***', 'phones' => [['phone' => '***', 'kind' => 'home']]];
        $this->assertSame($masked, $sent['user']);
        $this->assertSame([$masked], $sent['list']);
        $this->assertSame(get_class($broken), $sent['broken']);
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

    #[DataProvider('statements')]
    public function test_a_value_is_masked_wherever_the_secret_column_is(string $sql, string $masked): void
    {
        $values = $expected = [];
        foreach (str_split($masked) as $i => $mark) {
            $values[] = "value-$i";
            $expected[] = $mark === 'x' ? '***' : "value-$i";
        }

        $this->assertSame($expected, (new Redactor(['*email*', '*phone*']))->bindings($sql, $values));
    }

    /**
     * Each SQL with a mark for each value: `x` is masked, `o` is sent.
     */
    public static function statements(): array
    {
        return [
            'ilike with a cast' => ['select * from "users" where "email"::text ilike ? and "name"::text ilike ?', 'xo'],
            'not ilike' => ['select * from "users" where "email"::text not ilike ? or "name" not ilike ?', 'xo'],
            'like with a cast' => ['select * from "users" where "email"::text like ?', 'x'],
            'function' => ['select * from users where lower(email) = ? and lower(name) = ?', 'xo'],
            'nested functions' => ['select * from users where lower(trim(both from coalesce(u.email, ?))) = lower(?)', 'xx'],
            'between' => ['select * from users where email between ? and ? and id between ? and ?', 'xxoo'],
            'not between' => ['select * from users where phone not between ? and ? and id = ?', 'xxo'],
            'json' => ['select * from users where "data"->>\'email\' = ? and "data"->>\'city\' = ?', 'xo'],
            'json path' => ['select * from users where json_unquote(json_extract(`data`, \'$."contact"."email"\')) = ? and json_extract(`data`, \'$."city"\') = ?', 'xo'],
            'json array path' => ['select * from users where data #>> \'{contact,email}\' = ? and id = ?', 'xo'],
            'json operator' => ['select * from users where data ?? \'city\' and email = ? and id = ?', 'xo'],
            'value first' => ['select * from users where ? = email and ? = id', 'xo'],
            'is distinct from' => ['select * from users where email is distinct from ? and id is distinct from ?', 'xo'],
            'in' => ['select * from users where email in (?, ?) and id in (?, ?)', 'xxoo'],
            'any' => ['select * from users where email = any(?) and id = any(?::int[])', 'xo'],
            'array' => ['select * from users where email = any(array[?, ?]) and id = ?', 'xxo'],
            'row' => ['select * from users where (id, email) = (?, ?) and name = ?', 'xxo'],
            'groups' => ['select * from users where ((id = ? or email = ?) and (name = ?)) and not (phone = ?)', 'oxox'],
            'full text' => ['select * from users where (to_tsvector(\'english\', "email")) @@ plainto_tsquery(\'english\', ?) and id = ?', 'xo'],
            'mysql full text' => ['select * from users where match (`email`) against (? in boolean mode) and id = ?', 'xo'],
            'join' => ['select * from "a" inner join "users" as "u" on "u"."id" = "a"."user_id" and "u"."email" = ? where "a"."id" = ?', 'xo'],
            'subquery' => ['select * from users where id in (select user_id from logins where phone = ? and ip = ?) and name = ?', 'xoo'],
            'subquery compared' => ['select * from users where (select email from logins where id = ? limit 1) = ? and name = ?', 'oxo'],
            'secret subquery' => ['select * from users where email in (select contact from logins where ip = ?)', 'o'],
            'alias' => ['select * from (select lower(email) as contact, name from users) as t where contact = ? and name = ?', 'xo'],
            'alias in having' => ['select phone as p, count(*) as c from users group by phone having p = ? and c > ?', 'xo'],
            'insert rows' => ['insert into "users" ("name", "email") values (?, ?), (?, ?)', 'oxox'],
            'insert expressions' => ['insert into users (id, email, name) values (default, lower(?), ?), (coalesce(?, ?), ?, now())', 'xooox'],
            'insert set' => ['insert into users set email = lower(?), name = ?', 'xo'],
            'insert select' => ['insert into users (name, email) select ?, ? from logins where id = ?', 'oxo'],
            'insert without columns' => ['insert into users values (?, ?)', 'oo'],
            'upsert' => ['insert into "users" ("email", "name") values (?, ?) on conflict ("email") do update set "name" = ?, "email" = ?', 'xoox'],
            'mysql upsert' => ['insert into `users` (`email`, `name`) values (?, ?) on duplicate key update `name` = values(`name`), `email` = ?', 'xox'],
            'update' => ['update "users" set "email" = ?, "name" = ? where "id" = ?', 'xoo'],
            'update case' => ['update users set email = case when id = ? and name = ? then ? else ? end, name = ? where id = ?', 'xxxxoo'],
            'update from values' => ['update users set email = v.email from (values (?, ?)) as v(id, email) where users.id = v.id and users.name = ?', 'xxo'],
            'nothing near' => ['select ?, email from users where id = ? limit ?', 'xoo'],
            'quotes and comments' => ["select * from users /* why? */ where note = 'what? ''email?''' and email = ? -- ok?\n and id = ?", 'xo'],
            'secret table' => ['select * from "email_logs" where "email_logs"."id" = ?', 'o'],
            'read wrong' => ["select * from users where note = 'it\\'s' and email = ? and id = ?", 'xx'],
        ];
    }

    public function test_named_values_are_masked_by_name_and_by_column(): void
    {
        $this->assertSame(
            ['e' => '***', ':email' => '***', 'n' => 'Ann'],
            (new Redactor(['*email*']))->bindings(
                'select * from users where lower(email) = :e and x::text = :email and name = :n',
                ['e' => 'a@x.test', ':email' => 'b@x.test', 'n' => 'Ann'],
            ),
        );
    }

    public function test_secret_keys_of_a_json_value_are_masked(): void
    {
        $this->assertSame(
            ['{"email":"***","city":"Lviv"}', '{"city": "Lviv"}', '[1, 2]'],
            (new Redactor(['*email*']))->bindings('update users set a = ?, b = ?, c = ?', ['{"email":"a@x.test","city":"Lviv"}', '{"city": "Lviv"}', '[1, 2]']),
        );
    }

    public function test_values_written_into_the_sql_are_stripped(): void
    {
        $this->assertSame(
            'select "a1", `b2` from t1 where "data"->>\'email\' = ? and note = ? and id in (?, ?) and price > ? and x = $1 and y = ? and "z" = ?',
            SqlValues::strip('select "a1", `b2` from t1 where "data"->>\'email\' = \'a@x.test\' and note = \'it\'\'s\' and id in (1, 22) and price > 1.5 and x = $1 and y = $$a@x.test$$ and "z" = ?'),
        );
    }
}
