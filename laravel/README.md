# mailerr for Laravel

A mail transport for [mailerr](../README.md). Mailables, notifications and `Mail::` calls stay as they
are; their mail is handed to mailerr's HTTP API.

Needs PHP 8.3 or later and Laravel 12 or 13.

## Setup

```sh
composer require bherila/mailerr-laravel
```

Add a mailer to `config/mail.php`:

```php
'mailers' => [
    'mailerr' => [
        'transport' => 'mailerr',
        'endpoint' => env('MAILERR_ENDPOINT'),
        'key' => env('MAILERR_API_KEY'),
        // 'timeout' => 15, // seconds for one attempt
    ],
```

and choose it in `.env`:

```dotenv
MAIL_MAILER=mailerr
MAILERR_ENDPOINT=https://mail.example.test
MAILERR_API_KEY=mk_...
```

- **`endpoint`** must start with `https://`, because the key and the mail travel over it. Only a server on
  the same machine may use `http://127.0.0.1:8025`. The setting cannot be called `url`: Laravel takes
  that for a connection string that replaces the transport.
- **`key`** comes from `mailerr generate-key`. Its hash goes into mailerr's configuration.
- **`MAIL_FROM_ADDRESS`** must be in one of the app's `from_domains` there.

## What to expect

- **Sent means that mailerr has the message on disk.** It delivers and retries from then on. Ask the
  [API](../docs/api.md#get-the-status) for the result, or receive [webhooks](../docs/webhooks.md).
  `SentMessage::getMessageId()` returns the `msg_…` ID that both of them use.
- **A failure throws `TransportException`,** as with every Laravel transport, so queued mail is tried again
  and a `failover` mailer moves on. The exception names mailerr's error code, but no addresses.
- **If an answer gets lost, the request is repeated once** without creating a second message. That also
  holds when a queued job runs again, but only if your code sets the `Message-ID` header itself:
  otherwise each run makes a new one.
- **One sender address:** mailerr refuses a message with several `From` addresses.

The package only sends. For webhooks, any [Standard Webhooks](https://www.standardwebhooks.com) library can
check the signature.
