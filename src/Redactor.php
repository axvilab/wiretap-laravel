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

    private string $mention;

    public function __construct(array $patterns)
    {
        $this->patterns = array_values(array_map(fn ($pattern) => static::normalize((string) $pattern), $patterns));
        $this->mention = static::mention($this->patterns);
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
     * The data with the value of every secret key masked, at any depth, those of an object too.
     */
    public function redact(array $data): array
    {
        foreach ($data as $key => $value) {
            if ($this->sensitive($key)) {
                $data[$key] = self::MASK;

                continue;
            }
            if (is_object($value)) {
                $data[$key] = $value = static::plain($value);
            }
            if (is_array($value)) {
                $data[$key] = $this->redact($value);
            }
        }

        return $data;
    }

    /**
     * What an object, such as a model in a log's context, is sent as: what it turns into as JSON.
     */
    private static function plain(object $value): mixed
    {
        try {
            $json = json_encode($value, JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);

            return is_string($json) ? json_decode($json, true) : get_class($value);
        } catch (\Throwable) {
            return get_class($value);
        }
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
     * Query values: a value is masked when the SQL compares it with a secret column or writes it
     * there, such as `where lower("email") = ?` or `insert into users (email, password) values (?, ?)`,
     * and so are the secret keys of a JSON value.
     * The same text elsewhere in the statement is masked with it.
     */
    public function bindings(string $sql, array $bindings): array
    {
        $mentioned = $this->mentioned($sql);
        $secret = $mentioned ? SqlValues::secret($sql, $this) : [];
        // A statement that wasn't read right: which value is whose can't be told.
        $misread = $mentioned && array_is_list($bindings) && count($secret) !== count($bindings);

        // A search over a name and an email gives both the same text: it is secret in both places.
        $values = [];
        foreach ($bindings as $key => $value) {
            if (is_string($value) && $value !== '' && ($secret[is_string($key) ? ltrim($key, ':') : $key] ?? false)) {
                $values[$value] = true;
            }
        }

        foreach ($bindings as $key => $value) {
            $name = is_string($key) ? ltrim($key, ':') : $key;
            if ($misread || ($secret[$name] ?? false) || $this->sensitive($name) || (is_string($value) && isset($values[$value]))) {
                $bindings[$key] = self::MASK;
            } elseif (is_string($value) && in_array($value[0] ?? '', ['{', '['], true) && $this->mentioned($value)) {
                $bindings[$key] = $this->body($value);
            }
        }

        return $bindings;
    }

    /**
     * Whether the text may hold a secret name: a quick look that spares reading most statements.
     */
    private function mentioned(string $text): bool
    {
        return $this->patterns !== [] && preg_match($this->mention, $text) === 1;
    }

    /**
     * Matches text with the longest plain part of any pattern, such as `api_key` of `*api_key*`.
     */
    private static function mention(array $patterns): string
    {
        $parts = array_map(function (string $pattern) {
            $plain = str_contains($pattern, '[') || str_contains($pattern, '\\') ? [''] : preg_split('/[*?]/', $pattern);
            usort($plain, fn ($a, $b) => strlen($b) <=> strlen($a));

            return str_replace('_', '[-_]', preg_quote($plain[0], '/'));
        }, $patterns);

        return '/' . implode('|', $parts) . '/i';
    }

    private static function normalize(string $key): string
    {
        return str_replace('-', '_', strtolower($key));
    }
}
