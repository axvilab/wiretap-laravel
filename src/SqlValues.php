<?php

namespace Axvi\Wiretap;

/**
 * Tells which values of an SQL statement belong to a secret column.
 *
 * The statement is read as conditions (`"email"::text ilike ?`), assignments and rows. A value is
 * secret when a secret name is anywhere in its condition: in a function, under a cast, as a JSON
 * key, on either side. A value with no name near it is secret when the statement has a secret name
 * at all.
 */
final class SqlValues
{
    private const TOKENS = <<<'REGEX'
        ~'[^']*(?:''[^']*)*+'?
        |\$(\w*)\$.*?\$\1\$
        |--[^\n]*
        |/\*.*?\*/
        |"[^"]*"|`[^`]*`|\[[a-z_][\w\ ]*\]
        |::\s*[\w."]+
        |:[a-z_]\w*
        |[a-z_\x80-\xff][\w\x80-\xff$]*
        |\d[\w.]*
        |\?\?|[?(),.;]~xis
        REGEX;

    /** Words that start another part of a statement or subquery. */
    private const PARTS = [
        'from' => 1, 'where' => 1, 'on' => 1, 'having' => 1, 'set' => 1, 'group' => 1, 'order' => 1, 'join' => 1,
        'union' => 1, 'intersect' => 1, 'except' => 1, 'returning' => 1, 'using' => 1, 'update' => 1,
        'limit' => 1, 'offset' => 1, 'fetch' => 1,
    ];

    /** Words that are no column's name. */
    private const WORDS = [
        'like' => 1, 'ilike' => 1, 'rlike' => 1, 'regexp' => 1, 'similar' => 1, 'to' => 1, 'in' => 1, 'is' => 1, 'not' => 1,
        'null' => 1, 'any' => 1, 'all' => 1, 'some' => 1, 'exists' => 1, 'distinct' => 1, 'as' => 1, 'by' => 1,
        'asc' => 1, 'desc' => 1, 'true' => 1, 'false' => 1, 'when' => 1, 'then' => 1, 'else' => 1, 'interval' => 1,
        'escape' => 1, 'binary' => 1, 'array' => 1, 'row' => 1, 'default' => 1, 'with' => 1, 'delete' => 1,
        'left' => 1, 'right' => 1, 'inner' => 1, 'outer' => 1, 'cross' => 1, 'lateral' => 1,
    ];

    /** @var list<array> The open parentheses, outermost first; the first is the statement itself. */
    private array $scopes = [];

    /** @var array<int|string, bool> Each value by its position or name: whether it is secret. */
    private array $secret = [];

    /** @var array<string, bool> The names seen, and those given to a secret column with `as`. */
    private array $names = [];

    /** @var list<int|string> Values with no name near them. */
    private array $nameless = [];

    private bool $hasSecretName = false;

    private function __construct(private readonly Redactor $redactor) {}

    /**
     * Whether each value is secret, by its position, or by its name for `:name`.
     *
     * @return array<int|string, bool>
     */
    public static function secret(string $sql, Redactor $redactor): array
    {
        return (new self($redactor))->read($sql);
    }

    /**
     * The SQL with the strings and numbers written into it replaced by `?`. JSON keys stay.
     */
    public static function strip(string $sql): string
    {
        return (string) preg_replace_callback(
            '~(?:->>?|\#>>?)\s*\'[^\']*\'|\'\$[.\[][^\']*\'|\'[^\']*(?:\'\'[^\']*)*+\'?|\$(\w*)\$.*?\$\1\$|"[^"]*"|`[^`]*`|[a-z_\x80-\xff][\w\x80-\xff$]*|\$\d+|\d[\w.]*~is',
            function (array $m) {
                $isValue = $m[0][0] === "'" && ! preg_match('/^\'\$[.\[]/', $m[0]);
                $isValue = $isValue || ctype_digit($m[0][0]) || isset($m[1]);

                return $isValue ? '?' : $m[0];
            },
            $sql,
        );
    }

    private function read(string $sql): array
    {
        preg_match_all(self::TOKENS, $sql, $matches);
        $tokens = $matches[0];

        $this->open(statement: true);
        $previous = '';
        $position = 0;
        foreach ($tokens as $i => $token) {
            $next = $tokens[$i + 1] ?? '';
            switch ($token[0]) {
                case '?':
                    if ($token === '?') {
                        $this->value($position++);
                    }
                    break;
                case ':':
                    if ($token[1] !== ':') {
                        $this->value(substr($token, 1));
                    }
                    break;
                case '(':
                    $this->open();
                    break;
                case ')':
                    $this->close();
                    break;
                case ',':
                    $this->comma();
                    break;
                case ';':
                    $this->end();
                    break;
                case "'":
                    $this->text($token);
                    break;
                case '"':
                case '`':
                case '[':
                    if ($next !== '.') {
                        $this->name(substr($token, 1, -1));
                    }
                    break;
                case '.':
                case '-':
                case '/':
                case '$':
                    break;
                default:
                    if (! ctype_digit($token[0]) && $next !== '.') {
                        $this->word(strtolower($token), $previous, $next);
                    }
            }
            $previous = $token;
        }
        while ($this->scopes !== []) {
            $this->close();
        }

        if ($this->hasSecretName) {
            foreach ($this->nameless as $key) {
                $this->secret[$key] = true;
            }
        }

        return $this->secret;
    }

    private function word(string $word, string $previous, string $next): void
    {
        $scope = &$this->scopes[count($this->scopes) - 1];

        if ($previous === '.') {
            $this->name($word);
        } elseif ($word === 'case') {
            $this->open(case: true);
        } elseif ($word === 'end' && $scope['case']) {
            $this->close();
        } elseif ($word === 'between') {
            $scope['between'] = true;
        } elseif ($word === 'and' && $scope['between']) {
            $scope['between'] = false;
        } elseif ($word === 'and' || $word === 'or' || $word === 'xor') {
            if (! $scope['case']) {
                $scope['split'] = true;
                $this->end();
            }
        } elseif ($word === 'select') {
            $this->end();
            $scope['takesColumns'] = false;
            $scope['statement'] = true;
            $scope['list'] = true;
            // `insert into users (name, email) select ?, ?`
            $scope['row'] = $scope['columns'] !== null;
            $scope['column'] = 0;
            $this->begin();
        } elseif ($word === 'insert' || $word === 'into') {
            $scope['takesColumns'] = true;
        } elseif ($word === 'values' && ($scope['statement'] || $previous === '(')) {
            $this->end();
            // `join (values (?, ?)) as t(mail, n)` is a statement too.
            $scope['statement'] = true;
            $scope['takesColumns'] = false;
            $scope['rows'] = true;
        } elseif (isset(self::PARTS[$word]) && $scope['statement'] && ! ($word === 'from' && strtolower($previous) === 'distinct')) {
            $this->end();
            $scope['list'] = $scope['row'] = $scope['rows'] = $scope['takesColumns'] = false;
            if ($word === 'on') {
                $scope['columns'] = null;
            }
            $this->begin();
            $scope['named'] = $word === 'limit' || $word === 'offset' || $word === 'fetch';
        } elseif ($next !== '(' && ! isset(self::WORDS[$word]) && ! isset(self::PARTS[$word])) {
            $this->name($word);
        }
    }

    private function name(string $name): void
    {
        $scope = &$this->scopes[count($this->scopes) - 1];
        $secret = $this->isSecret($name);
        if ($scope['isColumns']) {
            $scope['columns'][] = $secret;

            return;
        }
        $scope['secret'] = $scope['secret'] || $secret;
        $scope['named'] = true;
        $scope['last'] = $name;
    }

    /**
     * A string in the SQL: it may be a JSON key (`"data"->>'email'`) or path (`'$."email"'`).
     */
    private function text(string $text): void
    {
        if (strlen($text) > 200 || ! preg_match_all('/[a-z_][\w-]*/i', $text, $matches)) {
            return;
        }
        foreach ($matches[0] as $key) {
            if ($this->isSecret($key)) {
                $this->scopes[count($this->scopes) - 1]['secret'] = true;
            }
        }
    }

    private function isSecret(string $name): bool
    {
        $name = strtolower($name);
        $secret = $this->names[$name] ??= $this->redactor->sensitive($name);
        $this->hasSecretName = $this->hasSecretName || $secret;

        return $secret;
    }

    private function value(int|string $key): void
    {
        $this->secret[$key] ??= false;
        $this->scopes[count($this->scopes) - 1]['values'][$key] = false;
    }

    private function open(bool $statement = false, bool $case = false): void
    {
        $outer = $this->scopes === [] ? null : $this->scopes[count($this->scopes) - 1];
        $isColumns = ! $case && ($outer['takesColumns'] ?? false);
        $isRow = ! $case && ($outer['rows'] ?? false);
        if ($isColumns) {
            $this->scopes[count($this->scopes) - 1]['takesColumns'] = false;
        }

        $this->scopes[] = [
            'statement' => $statement,
            'case' => $case,
            // The columns of an insert, as whether each is secret, and where they are listed.
            'columns' => $isColumns || ($outer['row'] ?? false) || $case ? null : ($outer['columns'] ?? null),
            'isColumns' => $isColumns,
            'takesColumns' => false,
            'rows' => false,
            'row' => $isRow,
            'column' => 0,
            // In the list between `select` and `from`.
            'list' => false,
            'listSecret' => false,
            'between' => false,
            'split' => false,
            // Values of conditions that ended, with whether they had a name.
            'ended' => [],
            // The current condition.
            'secret' => false,
            'named' => false,
            'last' => null,
            'values' => [],
        ];
        $this->begin();
    }

    /**
     * Starts a condition; the one of a row belongs to the column at its position.
     */
    private function begin(): void
    {
        $scope = &$this->scopes[count($this->scopes) - 1];
        $column = $scope['row'] ? ($scope['columns'][$scope['column']] ?? null) : null;
        $scope['secret'] = $column === true;
        $scope['named'] = $column !== null;
        $scope['last'] = null;
        $scope['values'] = [];
        $scope['between'] = false;
    }

    /**
     * Ends the current condition and starts the next one.
     */
    private function end(): void
    {
        $scope = &$this->scopes[count($this->scopes) - 1];
        foreach ($scope['values'] as $key => $named) {
            if ($scope['secret']) {
                $this->secret[$key] = true;
            } else {
                $scope['ended'][$key] = $named || $scope['named'];
            }
        }
        if ($scope['list'] && $scope['secret']) {
            $scope['listSecret'] = true;
            // `select lower(email) as contact`: contact is as secret as email.
            if ($scope['last'] !== null) {
                $this->names[strtolower($scope['last'])] = true;
            }
        }
        $this->begin();
    }

    private function comma(): void
    {
        $scope = &$this->scopes[count($this->scopes) - 1];
        if ($scope['row']) {
            $this->end();
            $scope['column']++;
            $this->begin();
        } elseif ($scope['statement']) {
            $this->end();
        }
    }

    private function close(): void
    {
        $secret = $this->scopes[count($this->scopes) - 1]['secret'];
        $named = $this->scopes[count($this->scopes) - 1]['named'];
        $this->end();
        $inner = array_pop($this->scopes);

        if ($this->scopes === [] || $inner['statement'] || $inner['row']) {
            foreach ($inner['ended'] as $key => $hasName) {
                if (! $hasName) {
                    $this->nameless[] = $key;
                }
            }
        }
        if ($this->scopes === []) {
            return;
        }

        $outer = &$this->scopes[count($this->scopes) - 1];
        if ($inner['isColumns']) {
            $outer['columns'] = $inner['columns'] ?? [];
        } elseif ($inner['statement']) {
            // `(select email from users limit 1) = ?`
            $outer['secret'] = $outer['secret'] || $inner['listSecret'];
            $outer['named'] = true;
        } elseif (! $inner['row']) {
            // A function, a list or a group: its values belong to the outer condition too.
            $outer['values'] += $inner['ended'];
            if (! $inner['split']) {
                $outer['secret'] = $outer['secret'] || $secret;
                $outer['named'] = $outer['named'] || $named;
            }
        }
    }
}
