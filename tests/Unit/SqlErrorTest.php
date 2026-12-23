<?php

namespace Axvi\Wiretap\Tests\Unit;

use Axvi\Wiretap\SqlError;
use Axvi\Wiretap\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class SqlErrorTest extends TestCase
{
    #[DataProvider('errors')]
    public function test_values_leave_the_text_and_names_stay(string $text, string $expected): void
    {
        $this->assertSame($expected, SqlError::text($text));
        $this->assertSame($expected, SqlError::text($expected), 'cleaning twice changes nothing');
    }

    public static function errors(): array
    {
        return [
            'postgres unique' => [
                "SQLSTATE[23505]: Unique violation: 7 ERROR:  duplicate key value violates unique constraint \"users_email_unique\"\nDETAIL:  Key (lower(email::text), name)=(a@x.test, An)n) already exists. (Connection: pgsql, SQL: insert into \"users\" (\"email\") values (a@x.test))",
                "SQLSTATE[23505]: Unique violation: 7 ERROR:  duplicate key value violates unique constraint \"users_email_unique\"\nDETAIL:  Key (lower(email::text), name)=(***) already exists. (Connection: pgsql, SQL: ***)",
            ],
            'postgres foreign key' => [
                "SQLSTATE[23503]: Foreign key violation: 7 ERROR:  insert or update on table \"orders\" violates foreign key constraint \"orders_email_fk\"\nDETAIL:  Key (email)=(a@x.test) is not present in table \"users\".",
                "SQLSTATE[23503]: Foreign key violation: 7 ERROR:  insert or update on table \"orders\" violates foreign key constraint \"orders_email_fk\"\nDETAIL:  Key (email)=(***) is not present in table \"users\".",
            ],
            'postgres not null' => [
                "SQLSTATE[23502]: Not null violation: 7 ERROR:  null value in column \"name\" of relation \"users\" violates not-null constraint\nDETAIL:  Failing row contains (1, a@x.test, null).",
                "SQLSTATE[23502]: Not null violation: 7 ERROR:  null value in column \"name\" of relation \"users\" violates not-null constraint\nDETAIL:  ***",
            ],
            'postgres bad value' => [
                "SQLSTATE[22P02]: Invalid text representation: 7 ERROR:  invalid input syntax for type integer: \"a\"b\nc@x.test\"\nLINE 1: select 'a@x.test'\n               ^\nCONTEXT:  unnamed portal parameter $1 = 'a@x.test'",
                "SQLSTATE[22P02]: Invalid text representation: 7 ERROR:  invalid input syntax for type integer: \"***\"",
            ],
            'postgres hint' => [
                "SQLSTATE[42703]: Undefined column: 7 ERROR:  column \"emial\" does not exist\nLINE 1: select emial\nHINT:  Perhaps you meant to reference the column \"users.email\".",
                "SQLSTATE[42703]: Undefined column: 7 ERROR:  column \"emial\" does not exist\nHINT:  Perhaps you meant to reference the column \"users.email\".",
            ],
            'postgres syntax' => ['SQLSTATE[42601]: Syntax error: 7 ERROR:  syntax error at or near "form"', 'SQLSTATE[42601]: Syntax error: 7 ERROR:  syntax error at or near "form"'],
            'postgres syntax at a value' => ["SQLSTATE[42601]: Syntax error: 7 ERROR:  syntax error at or near \"'a@x.test'\"", 'SQLSTATE[42601]: Syntax error: 7 ERROR:  syntax error at or near "***"'],
            'postgres in another language' => ["SQLSTATE[23505]: Unique violation: 7 ПОМИЛКА:  повторювані значення порушують \"users_email_unique\"\nДЕТАЛІ:  Ключ (email)=(a@x.test) вже існує.", "SQLSTATE[23505]: Unique violation: 7 ПОМИЛКА:  повторювані значення порушують \"users_email_unique\""],
            'mysql unique' => ["SQLSTATE[23000]: Integrity constraint violation: 1062 Duplicate entry 'o'brien@x.test' for key 'users.email'", "SQLSTATE[23000]: Integrity constraint violation: 1062 Duplicate entry '***' for key 'users.email'"],
            'mysql bad value' => ["SQLSTATE[HY000]: General error: 1366 Incorrect integer value: 'a@x.test' for column 'age' at row 1", "SQLSTATE[HY000]: General error: 1366 Incorrect integer value: '***' for column 'age' at row 1"],
            'mysql truncated' => ["SQLSTATE[22007]: Invalid datetime format: 1292 Truncated incorrect DOUBLE value: 'a@x.test'", "SQLSTATE[22007]: Invalid datetime format: 1292 Truncated incorrect DOUBLE value: '***'"],
            'mysql syntax' => ["SQLSTATE[42000]: Syntax error or access violation: 1064 near 'form users where email = 'a@x.test'' at line 1", "SQLSTATE[42000]: Syntax error or access violation: 1064 near 'form users where email = ***' at line 1"],
            'mysql foreign key' => ['SQLSTATE[23000]: 1452 a foreign key constraint fails (`shop`.`orders`, CONSTRAINT `o_u` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`))', 'SQLSTATE[23000]: 1452 a foreign key constraint fails (`shop`.`orders`, CONSTRAINT `o_u` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`))'],
            'sqlite' => ['SQLSTATE[23000]: Integrity constraint violation: 19 UNIQUE constraint failed: users.email (Connection: sqlite, Database: :memory:, SQL: insert into users values (a@x.test)) while saving a@x.test', 'SQLSTATE[23000]: Integrity constraint violation: 19 UNIQUE constraint failed: users.email (Connection: sqlite, Database: :memory:, SQL: ***)'],
            'with a stack trace' => ["Saving failed: SQLSTATE[42P01]: Undefined table: 7 ERROR:  relation \"x\" does not exist in /a.php:1\nStack trace:\n#0 a.php(1): save('a@x.test')", 'Saving failed: SQLSTATE[42P01]: Undefined table: 7 ERROR:  relation "x" does not exist in /a.php:1'],
            'something else' => ["Mail to a@x.test failed\nDETAIL: 'x'", "Mail to a@x.test failed\nDETAIL: 'x'"],
        ];
    }
}
