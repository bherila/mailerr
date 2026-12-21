<?php

namespace Bherila\MailerrLaravel;

use Illuminate\Mail\MailManager;
use Illuminate\Support\ServiceProvider;

final class MailerrServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->callAfterResolving('mail.manager', static function (MailManager $mail): void {
            $mail->extend('mailerr', static fn (array $config): MailerrTransport => MailerrTransport::fromConfig($config));
        });
    }
}
