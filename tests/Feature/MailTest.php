<?php

namespace Axvi\Wiretap\Tests\Feature;

use Axvi\Wiretap\MailTraceHeader;
use Axvi\Wiretap\Tests\FeatureTestCase;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Route;

class MailTest extends FeatureTestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('mail.default', 'array');
        $app['config']->set('wiretap.drivers.http.endpoint', 'http://wiretap:9090/ingest');
        $app['config']->set('mail.mailers.smtp', ['transport' => 'smtp', 'host' => 'wiretap', 'port' => 1025]);
        $app['config']->set('mail.mailers.postmark', ['transport' => 'smtp', 'host' => 'smtp.postmarkapp.com', 'port' => 1025]);
    }

    private function sendInARequest(): void
    {
        Route::get('/welcome', function () {
            Mail::raw('Welcome!', fn ($message) => $message->to('ann@example.com')->cc('bob@example.com')->subject('Hi'));

            return 'sent';
        });

        $this->get('/welcome')->assertOk();
    }

    private function sent(): \Symfony\Component\Mailer\SentMessage
    {
        return Mail::mailer('array')->getSymfonyTransport()->messages()->first();
    }

    public function test_a_mail_carries_the_trace_when_asked_always(): void
    {
        config(['wiretap.mail.trace_header' => 'always']);

        $this->sendInARequest();

        $traceId = $this->traces('request')[0]['trace_id'];
        $this->assertSame($traceId, $this->sent()->getOriginalMessage()->getHeaders()->get('X-Wiretap-Trace')->getBodyAsString());

        $mail = $this->driver->payloads[0]['mails'][0];
        $this->assertSame($traceId, $mail['trace_id']);
        $this->assertSame(['bob@example.com'], $mail['cc']);
        $this->assertSame($this->sent()->getMessageId(), $mail['message_id']);
    }

    public function test_by_default_mail_to_anywhere_but_wiretap_carries_no_header(): void
    {
        $this->sendInARequest();

        $this->assertFalse($this->sent()->getOriginalMessage()->getHeaders()->has('X-Wiretap-Trace'));
    }

    public function test_auto_adds_the_header_only_for_smtp_to_wiretaps_port(): void
    {
        $this->assertTrue(MailTraceHeader::wanted('smtp'));
        $this->assertFalse(MailTraceHeader::wanted('postmark'), 'another SMTP host');
        $this->assertFalse(MailTraceHeader::wanted('array'), 'not SMTP');
        $this->assertFalse(MailTraceHeader::wanted(null), 'the default mailer, array');

        config(['mail.mailers.smtp.port' => 2525]);
        $this->assertFalse(MailTraceHeader::wanted('smtp'), 'another port');

        config(['mail.mailers.smtp.url' => 'smtp://user:pass@WIRETAP:1025']);
        $this->assertTrue(MailTraceHeader::wanted('smtp'), 'MAIL_URL wins over host and port');

        config(['wiretap.mail.smtp_host' => 'catcher', 'wiretap.mail.smtp_port' => 2526]);
        config(['mail.mailers.smtp' => ['transport' => 'smtp', 'host' => 'catcher', 'port' => 2526]]);
        $this->assertTrue(MailTraceHeader::wanted('smtp'), 'WIRETAP_SMTP_HOST and WIRETAP_SMTP_PORT');
    }

    public function test_always_and_never_ignore_the_mailer(): void
    {
        config(['wiretap.mail.trace_header' => 'always']);
        $this->assertTrue(MailTraceHeader::wanted('postmark'));

        config(['wiretap.mail.trace_header' => 'never']);
        $this->assertFalse(MailTraceHeader::wanted('smtp'));
    }
}
