<?php

namespace Bherila\MailerrLaravel;

use InvalidArgumentException;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\Mailer\Exception\TransportException;
use Symfony\Component\Mailer\SentMessage;
use Symfony\Component\Mailer\Transport\AbstractTransport;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\Email;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Sends through the HTTP API of a mailerr server.
 *
 * The message goes over as finished MIME, so what the application built is what is sent.
 * mailerr answers once the message is in its queue on disk, and retries delivery itself.
 */
final class MailerrTransport extends AbstractTransport
{
    /** A lost answer is asked for again; the idempotency key keeps it to one message. */
    private const int ATTEMPTS = 2;

    private const float TIMEOUT = 15;

    private readonly HttpClientInterface $client;

    /**
     * @param  string  $endpoint  The server's address, without /v1.
     * @param  float  $timeout  Seconds that one attempt may take in total.
     */
    public function __construct(
        private readonly string $endpoint,
        #[\SensitiveParameter] private readonly string $key,
        private readonly float $timeout = self::TIMEOUT,
        ?HttpClientInterface $client = null,
    ) {
        // Without TLS, anyone on the way could read the key and the mail.
        if (preg_match('~^(https://[^/@\\\\]+|http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?)(/|$)~D', $endpoint) !== 1) {
            throw new InvalidArgumentException('The endpoint of the mailerr mailer must start with https://, except for a server on this machine.');
        }
        if ($key === '') {
            throw new InvalidArgumentException('The mailerr mailer needs a key.');
        }
        $this->client = $client ?? HttpClient::create();

        parent::__construct();
    }

    /**
     * The setting is not called url, because Laravel takes that for a DSN that replaces the transport.
     *
     * @param  array<array-key, mixed>  $config  The mailer's entry in config/mail.php.
     */
    public static function fromConfig(#[\SensitiveParameter] array $config, ?HttpClientInterface $client = null): self
    {
        $endpoint = $config['endpoint'] ?? null;
        $key = $config['key'] ?? null;
        $timeout = $config['timeout'] ?? self::TIMEOUT;
        if (! is_string($endpoint) || $endpoint === '' || ! is_string($key) || $key === '') {
            throw new InvalidArgumentException('The mailerr mailer needs an endpoint and a key in config/mail.php.');
        }
        if (! is_numeric($timeout) || $timeout <= 0) {
            throw new InvalidArgumentException('The timeout of the mailerr mailer must be a number of seconds.');
        }

        return new self($endpoint, $key, (float) $timeout, $client);
    }

    public function __toString(): string
    {
        return 'mailerr+api://'.parse_url($this->endpoint, PHP_URL_HOST);
    }

    protected function doSend(SentMessage $message): void
    {
        $recipients = array_map(static fn (Address $to): string => $to->getAddress(), $message->getEnvelope()->getRecipients());
        $options = [
            'auth_bearer' => $this->key,
            'headers' => ['Idempotency-Key' => self::idempotencyKey($message->getMessageId(), $recipients)],
            'json' => [
                'from' => self::author($message),
                'to' => $recipients,
                'raw' => base64_encode($message->toString()),
            ],
            'max_duration' => $this->timeout,
            'max_redirects' => 0,
            'timeout' => $this->timeout,
        ];

        for ($attempt = 1; ; $attempt++) {
            $previous = null;
            try {
                $response = $this->client->request('POST', rtrim($this->endpoint, '/').'/v1/messages', $options);
                $status = $response->getStatusCode();
                $body = json_decode($response->getContent(false), true);
                $body = is_array($body) ? $body : [];
                if ($status === 202) {
                    // The one that mailerr's API and webhooks use.
                    if (is_string($body['id'] ?? null)) {
                        $message->setMessageId($body['id']);
                    }

                    return;
                }
                $problem = "{$status} ".self::reason($body);
                $again = $status >= 500;
            } catch (ExceptionInterface $previous) {
                $problem = $previous->getMessage();
                $again = true;
            }

            if (! $again || $attempt >= self::ATTEMPTS) {
                throw new TransportException("mailerr did not accept the message: {$problem}", previous: $previous);
            }
        }
    }

    /** mailerr compares this with the From header. The envelope's sender can be another address. */
    private static function author(SentMessage $message): string
    {
        $original = $message->getOriginalMessage();
        $from = $original instanceof Email ? $original->getFrom() : [];

        return ($from[0] ?? $message->getEnvelope()->getSender())->getAddress();
    }

    /**
     * Includes the recipients, because an application can send one Message-ID to several people.
     *
     * @param  array<int, string>  $recipients
     */
    private static function idempotencyKey(string $messageId, array $recipients): string
    {
        sort($recipients);

        return hash('sha256', implode("\n", [$messageId, ...$recipients]));
    }

    /**
     * Only the code: the text can contain addresses, and exceptions end up in logs.
     *
     * @param  array<array-key, mixed>  $body
     */
    private static function reason(array $body): string
    {
        $error = $body['error'] ?? null;
        $code = is_array($error) ? ($error['code'] ?? null) : null;

        return is_string($code) ? $code : 'without a reason';
    }
}
