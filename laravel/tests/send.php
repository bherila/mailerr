<?php

// Sends one message with a Laravel application, for e2e.py. The input is JSON.

use Bherila\MailerrLaravel\MailerrServiceProvider;
use Illuminate\Mail\Message;
use Illuminate\Support\Facades\Mail;
use Orchestra\Testbench\Foundation\Application;

require __DIR__.'/../../vendor/autoload.php';

/** @var array{endpoint: string, key: string, from: string, to: string, bcc: string, message_id: string} $input */
$input = json_decode((string) stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);

Application::create(options: ['extra' => ['providers' => [MailerrServiceProvider::class]]]);
config([
    'mail.default' => 'mailerr',
    'mail.mailers.mailerr' => ['transport' => 'mailerr', 'endpoint' => $input['endpoint'], 'key' => $input['key']],
    'mail.from' => ['address' => $input['from'], 'name' => 'Größe, "Shop"'],
]);

try {
    $sent = Mail::html('<p>Grüße</p>', function (Message $message) use ($input): void {
        $message->to($input['to'], 'Ann')->bcc($input['bcc'])->subject('Grüße')
            ->attachData("a\0b", 'data.bin', ['mime' => 'application/octet-stream']);
        $message->getSymfonyMessage()->getHeaders()->addIdHeader('Message-ID', $input['message_id']);
    });
    echo json_encode(['id' => $sent?->getMessageId()], JSON_THROW_ON_ERROR);
} catch (Throwable $exception) {
    echo json_encode(['error' => $exception::class.': '.$exception->getMessage()], JSON_THROW_ON_ERROR);
}
