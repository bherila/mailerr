<?php

namespace Bherila\MailerrLaravel\Tests;

use Bherila\MailerrLaravel\MailerrServiceProvider;
use Bherila\MailerrLaravel\MailerrTransport;
use Illuminate\Mail\Message;
use Illuminate\Mail\SentMessage;
use Illuminate\Support\Facades\Mail;
use InvalidArgumentException;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Mailer\Exception\TransportException;

final class MailerrTransportTest extends TestCase
{
    /** @var list<array{url: string, options: array<string, mixed>, headers: list<string>, body: array<string, mixed>}> */
    private array $requests = [];

    protected function getPackageProviders($app): array
    {
        return [MailerrServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        config([
            'mail.mailers.mailerr' => ['transport' => 'mailerr', 'endpoint' => 'https://mail.example.test/', 'key' => 'test-key'],
            'mail.from.address' => 'hello@example.test',
        ]);
    }

    public function test_it_hands_over_the_finished_message(): void
    {
        $this->fakeMailerr(202);

        $sent = Mail::mailer('mailerr')->raw('Hello', fn (Message $message) => $message
            ->to('a@example.test')->cc('c@example.test')->bcc('hidden@example.test')
            ->returnPath('bounces@example.test')->subject('Hi'));

        $this->assertCount(1, $this->requests);
        $request = $this->requests[0];
        $this->assertSame('https://mail.example.test/v1/messages', $request['url']);
        $this->assertContains('Authorization: Bearer test-key', $request['headers']);
        $this->assertSame(0, $request['options']['max_redirects'], 'the key stays with this server');
        $body = $request['body'];
        $this->assertSame('hello@example.test', $body['from'], 'the author, not the return path');
        $this->assertSame(['a@example.test', 'c@example.test', 'hidden@example.test'], $body['to']);
        $this->assertIsString($body['raw']);
        $raw = (string) base64_decode($body['raw'], true);
        $this->assertStringContainsString('Subject: Hi', $raw);
        $this->assertStringNotContainsString('hidden@example.test', $raw);
        $this->assertInstanceOf(SentMessage::class, $sent);
        $this->assertSame('msg_1', $sent->getMessageId());
    }

    public function test_a_lost_answer_is_asked_for_again_with_the_same_key(): void
    {
        $this->fakeMailerr(new MockResponse('', ['error' => 'connection reset']), 202);

        $this->send('a@example.test');

        $this->assertCount(2, $this->requests);
        $this->assertSame($this->key(0), $this->key(1));
    }

    public function test_one_message_id_for_several_people_is_several_messages(): void
    {
        $this->fakeMailerr(202, 202, 202);

        $this->send('a@example.test');
        $this->send('b@example.test');
        $this->send('a@example.test');

        $this->assertNotSame($this->key(0), $this->key(1));
        $this->assertSame($this->key(0), $this->key(2));
    }

    #[DataProvider('refusals')]
    public function test_a_refusal_is_not_repeated_and_names_the_reason_only(int $status, string $code): void
    {
        $this->fakeMailerr(new MockResponse('{"error":{"code":"'.$code.'","message":"details"}}', ['http_code' => $status]));

        try {
            $this->send('a@example.test');
            $this->fail('The refusal went unnoticed.');
        } catch (TransportException $exception) {
            $this->assertSame("mailerr did not accept the message: {$status} {$code}", $exception->getMessage());
        }
        $this->assertCount(1, $this->requests);
    }

    /** @return list<array{int, string}> */
    public static function refusals(): array
    {
        return [[403, 'sender_not_allowed'], [429, 'queue_full']];
    }

    public function test_an_outage_is_reported_after_the_second_attempt(): void
    {
        $this->fakeMailerr(503, new MockResponse('<html>', ['http_code' => 502]));

        $this->expectExceptionObject(new TransportException('mailerr did not accept the message: 502 without a reason'));
        try {
            $this->send('a@example.test');
        } finally {
            $this->assertCount(2, $this->requests);
        }
    }

    public function test_the_mailer_comes_from_the_configuration(): void
    {
        $transport = Mail::mailer('mailerr')->getSymfonyTransport();

        $this->assertInstanceOf(MailerrTransport::class, $transport);
        $this->assertSame('mailerr+api://mail.example.test', (string) $transport);
    }

    /** @param  array<string, mixed>  $config */
    #[DataProvider('settings')]
    public function test_it_starts_only_with_safe_settings(array $config, bool $works): void
    {
        if (! $works) {
            $this->expectException(InvalidArgumentException::class);
        }

        $this->assertInstanceOf(MailerrTransport::class, MailerrTransport::fromConfig($config));
    }

    /** @return array<string, array{array<string, mixed>, bool}> */
    public static function settings(): array
    {
        $endpoint = static fn (string $endpoint, bool $works): array => [['endpoint' => $endpoint, 'key' => 'k'], $works];
        $https = 'https://mail.example.test';

        return [
            'https' => $endpoint($https, true),
            'https with a port and path' => $endpoint('https://mail.example.test:8443/mail', true),
            'this machine' => $endpoint('http://127.0.0.1:8025', true),
            'no endpoint' => [['key' => 'k'], false],
            'no key' => [['endpoint' => $https, 'key' => null], false],
            'empty key' => [['endpoint' => $https, 'key' => ''], false],
            'timeout from the environment' => [['endpoint' => $https, 'key' => 'k', 'timeout' => '5'], true],
            'no time' => [['endpoint' => $https, 'key' => 'k', 'timeout' => 0], false],
            'http elsewhere' => $endpoint('http://mail.example.test', false),
            'http elsewhere, disguised' => $endpoint('http://127.0.0.1.example.test', false),
            'http elsewhere, as a user' => $endpoint('http://localhost:80@example.test', false),
        ];
    }

    private function send(string $to): void
    {
        Mail::mailer('mailerr')->raw('Hello', function (Message $message) use ($to): void {
            $message->to($to)->subject('Hi');
            $message->getSymfonyMessage()->getHeaders()->addIdHeader('Message-ID', 'm.7@example.test');
        });
    }

    private function key(int $request): string
    {
        $keys = preg_grep('/^Idempotency-Key: [0-9a-f]{64}$/', $this->requests[$request]['headers']);
        $this->assertNotFalse($keys);
        $this->assertCount(1, $keys);

        return (string) reset($keys);
    }

    private function fakeMailerr(int|MockResponse ...$answers): void
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options) use (&$answers): MockResponse {
            $this->assertSame('POST', $method);
            /** @var array{headers: list<string>, body: string} $options */
            /** @var array<string, mixed> $body */
            $body = json_decode($options['body'], true, flags: JSON_THROW_ON_ERROR);
            $this->requests[] = ['url' => $url, 'options' => $options, 'headers' => $options['headers'], 'body' => $body];
            $answer = array_shift($answers) ?? 202;

            return $answer instanceof MockResponse ? $answer : new MockResponse('{"id":"msg_1"}', ['http_code' => $answer]);
        });
        Mail::extend('mailerr', fn (array $config): MailerrTransport => MailerrTransport::fromConfig($config, $client));
    }
}
