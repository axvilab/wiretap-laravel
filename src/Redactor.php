<?php

namespace Axvi\Wiretap;

/**
 * Hides secrets before anything leaves the app. A key is secret when it matches one of the
 * patterns (`*token*`, `authorization`): `*` stands for anything, letters of any case match, and
 * `-` and `_` are the same, so `*api_key*` also covers the `X-Api-Key` header. The whole value of a
 * secret key becomes `***`, whatever it holds.
 */
final class Redactor
{
    public const MASK = '***';

    /** @var list<string> */
    private array $patterns;

    public function __construct(array $patterns)
    {
        $this->patterns = array_values(array_map(fn ($pattern) => static::normalize((string) $pattern), $patterns));
    }

    public function sensitive(string|int $key): bool
    {
        if (is_int($key) || $this->patterns === []) {
            return false;
        }

        $key = static::normalize($key);
        foreach ($this->patterns as $pattern) {
            if ($pattern === $key || (str_contains($pattern, '*') && fnmatch($pattern, $key))) {
                return true;
            }
        }

        return false;
    }

    /**
     * The data with the value of every secret key masked, at any depth.
     */
    public function redact(array $data): array
    {
        foreach ($data as $key => $value) {
            if ($this->sensitive($key)) {
                $data[$key] = self::MASK;
            } elseif (is_array($value)) {
                $data[$key] = $this->redact($value);
            }
        }

        return $data;
    }

    /**
     * A request or response body: JSON and form fields are masked by name.
     */
    public function body(string $body, string $contentType = ''): string
    {
        $start = ltrim($body)[0] ?? '';
        if ($start === '{' || $start === '[') {
            $decoded = json_decode($body, true);
            if (is_array($decoded)) {
                return (string) json_encode($this->redact($decoded), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            }

            // Cut short or broken: mask the "key": value pairs that can still be read.
            return (string) preg_replace_callback(
                '/"((?:[^"\\\\]|\\\\.){1,200})"(\s*:\s*)("(?:[^"\\\\]|\\\\.)*"?|[-0-9.eE+]+|true|false|null)/',
                fn ($m) => $this->sensitive($m[1]) ? "\"{$m[1]}\"{$m[2]}\"" . self::MASK . '"' : $m[0],
                $body,
            );
        }

        if (str_contains(strtolower($contentType), 'application/x-www-form-urlencoded')) {
            parse_str($body, $fields);
            if ($this->redact($fields) !== $fields) {
                return http_build_query($this->redact($fields));
            }
        }

        return $body;
    }

    /**
     * A URL without the password in it and with secret query values masked.
     */
    public function url(string $url): string
    {
        $url = (string) preg_replace('#^([a-z][a-z0-9+.-]*://[^/@:]*):[^/@]*@#i', '$1:' . self::MASK . '@', $url);

        $query = parse_url($url, PHP_URL_QUERY);
        if (! is_string($query) || $query === '') {
            return $url;
        }
        parse_str($query, $params);
        $masked = $this->redact($params);
        if ($masked === $params) {
            return $url;
        }

        return str_replace('?' . $query, '?' . http_build_query($masked), $url);
    }

    /**
     * Query values: a value is masked when the SQL compares or inserts it into a secret column,
     * such as `where "remember_token" = ?` or `insert into users (email, password) values (?, ?)`.
     */
    public function bindings(string $sql, array $bindings): array
    {
        if (! array_is_list($bindings)) {
            return $this->redact($bindings);
        }

        $columns = static::placeholderColumns($sql);
        foreach ($bindings as $i => $value) {
            $column = $columns[$i] ?? null;
            if ($column !== null && $this->sensitive($column)) {
                $bindings[$i] = self::MASK;
            }
        }

        return $bindings;
    }

    /**
     * The column each `?` of the SQL stands for, where it can be told.
     *
     * @return list<string|null>
     */
    public static function placeholderColumns(string $sql): array
    {
        $segments = explode('?', $sql);
        $count = count($segments) - 1;
        $identifier = '[`"\[]?([A-Za-z_][A-Za-z0-9_]*)[`"\]]?';

        if (preg_match('/^\s*insert\s+(?:ignore\s+)?into\s+\S+\s*\(([^)]*)\)\s*values\s*\(/i', $sql, $m)) {
            $names = array_map(fn ($name) => trim($name, " \t\n\r`\"[]"), explode(',', $m[1]));
            $columns = [];
            for ($i = 0; $i < $count; $i++) {
                $columns[] = $names[$i % count($names)] ?? null;
            }

            return $columns;
        }

        $columns = [];
        $previous = null;
        for ($i = 0; $i < $count; $i++) {
            $before = $segments[$i];
            if (preg_match('/' . $identifier . '\s*(?:=|!=|<>|<=|>=|<|>|\s+like|\s+not\s+like|\s+in\s*\()\s*$/i', $before, $m)) {
                $previous = $m[1];
            } elseif (! preg_match('/^\s*,\s*$/', $before)) {
                // Not the next value of an `in (?, ?)` list either.
                $previous = null;
            }
            $columns[] = $previous;
        }

        return $columns;
    }

    private static function normalize(string $key): string
    {
        return str_replace('-', '_', strtolower($key));
    }
}
