# Wiretap for Laravel

[![Latest Version on Packagist](https://img.shields.io/packagist/v/axvilab/wiretap-laravel.svg)](https://packagist.org/packages/axvilab/wiretap-laravel)
[![License](https://img.shields.io/packagist/l/axvilab/wiretap-laravel.svg)](https://packagist.org/packages/axvilab/wiretap-laravel)

Sends what your Laravel application does to [Wiretap](https://github.com/axvilab/wiretap), a server of your own that shows it: requests with their queries,
jobs, emails and errors.

## Installation

You need PHP 8.2, Laravel 12 or 13 and a [running Wiretap server](https://github.com/axvilab/wiretap/blob/master/docs/start/installation.md).

```bash
composer require axvilab/wiretap-laravel
```

```env
WIRETAP_ENABLED=true
WIRETAP_URL=http://localhost:9090/ingest
```

There is nothing else to set up.

## The helper

```php
wiretap($order->total, 'order total');
$user = wiretap(User::find(1));
```

The value appears in Wiretap, and the page stays as it was.

## Documentation

- [What is collected](https://github.com/axvilab/wiretap/blob/master/docs/guide/collecting.md): turn kinds off, leave out the noise, hide private fields
- [Settings](https://github.com/axvilab/wiretap/blob/master/docs/reference/configuration.md#php)
- [Upgrading from 0.1](https://github.com/axvilab/wiretap/blob/master/docs/further/upgrading.md)
- [Changes](CHANGELOG.md)
- [Every page](https://github.com/axvilab/wiretap/blob/master/docs/index.md)

## Testing

```bash
composer update && composer test
```

`tests/compatibility` runs the package inside a Laravel 12 or 13 application.

## License

MIT. See [LICENSE](LICENSE).
