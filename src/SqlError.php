<?php

namespace Axvi\Wiretap;

use Illuminate\Database\QueryException;

/**
 * Takes the values out of the text of a database error. Laravel writes them into the SQL of the
 * message, and the database repeats them: `Key (email)=(ann@example.com) already exists`,
 * `Duplicate entry 'ann@example.com' for key 'users.email'`. The SQLSTATE and the names of tables,
 * columns and constraints stay.
 */
final class SqlError
{
    /**
     * The text of an error, or any text that may repeat it, such as a log line. With the exception,
     * the SQL stays, with its placeholders.
     */
    public static function text(string $text, ?\Throwable $e = null): string
    {
        for (; $e !== null; $e = $e->getPrevious()) {
            if ($e instanceof QueryException) {
                $text = str_replace($e->getMessage(), static::describe($e), $text);
            }
        }

        return static::clean($text);
    }

    /**
     * The data with the text of every database error in it cleaned, at any depth. An exception
     * becomes its class, message and place.
     */
    public static function redact(array $data): array
    {
        foreach ($data as $key => $value) {
            if (is_string($value)) {
                $data[$key] = static::clean($value);
            } elseif (is_array($value)) {
                $data[$key] = static::redact($value);
            } elseif ($value instanceof \Throwable) {
                $data[$key] = [
                    'class' => get_class($value),
                    'message' => static::text($value->getMessage(), $value),
                    'file' => $value->getFile(),
                    'line' => $value->getLine(),
                ];
            }
        }

        return $data;
    }

    private static function describe(QueryException $e): string
    {
        $error = $e->getPrevious()?->getMessage() ?? '';
        // " (Connection: pgsql, Host: db, Port: 5432, Database: shop, SQL: select ...)"
        $details = strstr(substr($e->getMessage(), strlen($error)), ', SQL: ', true);
        if ($details === false) {
            $details = ' (Connection: ' . $e->getConnectionName();
        }

        return static::withoutBindings(static::server($error), $e)
            . $details . ', SQL without values: ' . Wiretap::sql($e->getSql()) . ')';
    }

    private static function clean(string $text): string
    {
        $start = strpos($text, 'SQLSTATE[');
        if ($start === false && ! str_contains($text, ', SQL: ')) {
            return $text;
        }

        // The calls in a stack trace show the start of their arguments.
        $text = explode("\nStack trace:\n", $text, 2)[0];

        $details = strpos($text, ' (Connection: ', $start ?: 0);
        $rest = $details === false ? '' : substr($text, $details);
        $text = $details === false ? $text : substr($text, 0, $details);
        if ($start !== false) {
            $text = substr($text, 0, $start) . static::server(substr($text, $start));
        }

        // Where the SQL ends can't be told: a value may hold anything.
        $sql = strpos($rest, ', SQL: ');

        return $text . ($sql === false ? $rest : substr($rest, 0, $sql) . ', SQL: ***)');
    }

    /**
     * What the database answered: its first line, and of the lines that follow, the key of DETAIL
     * and HINT. The others quote the query and its values.
     */
    private static function server(string $error): string
    {
        $parts = preg_split('/\n(?=[^\s:]+(?: \d+)?:)/', $error) ?: [''];

        $text = (string) preg_replace_callback_array([
            // MySQL
            "/(Duplicate entry )'.*'(?= for key )/s" => fn ($m) => "{$m[1]}'***'",
            "/(value:? )'.*'(?= for column )/s" => fn ($m) => "{$m[1]}'***'",
            "/(value:? )'(?!.*' for column ).*'/s" => fn ($m) => "{$m[1]}'***'",
            "/( near )'(.*)'(?= at line )/s" => fn ($m) => "{$m[1]}'" . preg_replace('/[\'"\d].*/s', '***', $m[2]) . "'",
            // PostgreSQL and SQLite: a value is quoted once more here, a word of the SQL isn't.
            '/( near )"(.*)"/s' => fn ($m) => $m[1] . (preg_match('/^(?:\w+|\W)$/', $m[2]) ? "\"{$m[2]}\"" : '"***"'),
            '/: ".*"/s' => fn () => ': "***"',
            '/(value )".*"(?= (?:is|for) )/s' => fn ($m) => "{$m[1]}\"***\"",
            // SQL Server
            '/(duplicate key value is )\(.*\)/s' => fn ($m) => "{$m[1]}(***)",
        ], array_shift($parts));

        foreach ($parts as $part) {
            if (str_starts_with($part, 'HINT:')) {
                $text .= "\n" . $part;
            } elseif (preg_match('/^(DETAIL:\s+Key \([^=]*\)=)\(.*\)( already exists\.| is not present in table "[^"]*"\.| is still referenced from table "[^"]*"\.)$/s', $part, $m)) {
                $text .= "\n{$m[1]}(***){$m[2]}";
            } elseif (str_starts_with($part, 'DETAIL:')) {
                $text .= "\nDETAIL:  ***";
            }
        }

        return $text;
    }

    /**
     * Values the database repeated in words of its own, such as those of a trigger.
     */
    private static function withoutBindings(string $error, QueryException $e): string
    {
        foreach ($e->getBindings() as $value) {
            if (! is_string($value) && ! is_int($value) && ! is_float($value)) {
                continue;
            }
            $value = (string) $value;
            if (strlen($value) >= 3 && str_contains($error, $value) && ! str_contains($e->getSql(), $value)) {
                $error = (string) preg_replace('/(?<!\w)' . preg_quote($value, '/') . '(?!\w)/', '***', $error);
            }
        }

        return $error;
    }
}
