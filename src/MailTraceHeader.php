<?php

namespace Axvi\Wiretap;

/**
 * Whether a mail gets the X-Wiretap-Trace header: with `wiretap.mail.trace_header` set to 'auto',
 * only when its mailer sends over SMTP to Wiretap's own SMTP port, so mail to real recipients
 * carries nothing of Wiretap.
 */
final class MailTraceHeader
{
    public static function wanted(?string $mailer): bool
    {
        return match ((string) config('wiretap.mail.trace_header', 'auto')) {
            'always' => true,
            'never' => false,
            default => self::sendsToWiretap($mailer ?? (string) config('mail.default')),
        };
    }

    private static function sendsToWiretap(string $mailer): bool
    {
        $settings = (array) config("mail.mailers.{$mailer}", []);
        if (($settings['transport'] ?? null) !== 'smtp') {
            return false;
        }

        $host = $settings['host'] ?? null;
        $port = $settings['port'] ?? null;
        if (! empty($settings['url'])) {
            $url = parse_url((string) $settings['url']);
            $host = $url['host'] ?? $host;
            $port = $url['port'] ?? $port;
        }

        $wiretapHost = config('wiretap.mail.smtp_host')
            ?: parse_url((string) config('wiretap.drivers.http.endpoint', ''), PHP_URL_HOST);

        return is_string($host) && is_string($wiretapHost)
            && strcasecmp($host, $wiretapHost) === 0
            && (int) $port === (int) config('wiretap.mail.smtp_port', 1025);
    }
}
