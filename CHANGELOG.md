# Changelog

Wiretap's server has [its own](https://github.com/axvilab/wiretap/blob/master/CHANGELOG.md).

## 0.2.2 - 2026-12-22

- The package has its own repository, `axvilab/wiretap-laravel`, and its files are at the root. Nothing changes in how it is installed or works.

## 0.2.1 - 2026-12-22

No changes in the package.

## 0.2.0 - 2026-12-22

- Format v2: traces and spans with W3C trace ids; a `traceparent` header, a queued job and a command started with `TRACEPARENT`
  continue their trace.
- Mail sent to Wiretap's SMTP port carries the trace id, so the caught mail is linked to its trace.
- `WIRETAP_MAX_EVENTS` and `WIRETAP_MAX_STRING_BYTES` bound what one trace keeps in memory; a trace over
  `WIRETAP_MAX_PAYLOAD_BYTES` is sent without its events, saying so.
- Secrets are masked at any depth, in outgoing calls and query values too.

### Breaking
- The package is now `axvilab/wiretap-laravel` and replaces `axvi/wiretap-laravel`. The namespace `Axvi\Wiretap` is unchanged.
- It sends format v2 by default, which a 0.1 server can't read; `WIRETAP_FORMAT=1` sends the old format.
- `Wiretap::$rid`, `$buffer`, `$startTime`, `$startMemory`, `flush()` and `flushAs()` are gone; use `Wiretap::active()`,
  `current()`, `events()` and `finish()`.
- Retrying a failed job is on in the `local` environment without `WIRETAP_REPLAY_ENABLED`. `/_wiretap/dispatch-job`,
  `/_wiretap/replay-broadcast` and `/_wiretap/replay-command` are gone.

See [Upgrading from 0.1](https://github.com/axvilab/wiretap/blob/master/docs/further/upgrading.md).

## 0.1.2 - 2026-12-17

No change in how it works. The README names the right command, `php artisan wiretap:replay-secret`.

## 0.1.1 - 2026-12-07

No changes in the package.

## 0.1.0 - 2026-11-15

- Zero-config collector for Laravel 12 and 13 (PHP 8.2+), sent over HTTP or Redis with gzip.
- 18 listeners, each with its own switch, ignore list and data filter.
- `wiretap()` helper to send values to Wiretap without printing anything.
- Sensitive fields are masked before they leave the app.
- `vendor:publish --tag=wiretap-config` works before Wiretap is enabled.
