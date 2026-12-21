# mailerr

A small self-hosted service for sending an application's email. One binary, one YAML file, and a
queue that survives crashes.

- An HTTP API that accepts a message as JSON fields or as complete MIME
- A `202` answer means that the message is on disk, and will be sent even after a power cut
- Retries with growing delays, so greylisting and temporary failures sort themselves out
- Signed webhooks that report what happened to each recipient
- Optionally receives mail: replies go to the app, with SPF, DKIM and DMARC results, and bounces
  are matched to the message they are about
- An API key per application, limited to its own sending domains

**Status:** early. mailerr hands mail to an existing mail server (a relay). Delivering directly to
recipients is [designed](docs/design.md) but not built yet.

It is for transactional mail. It has no templates, contact lists or open tracking.

## Quick start

```sh
cargo build --release
cp mailerr.example.yaml mailerr.yaml            # then edit it
./target/release/mailerr generate-key           # for each app
./target/release/mailerr generate-webhook-secret
./target/release/mailerr check
./target/release/mailerr
```

```sh
curl http://127.0.0.1:8025/v1/messages \
  -H "Authorization: Bearer $MAILERR_KEY" \
  -H "Idempotency-Key: order-42-receipt" \
  --json '{"from": "shop@example.test", "to": ["ann@example.test"],
           "subject": "Your receipt", "text": "Thank you!"}'
```

## Laravel

```sh
composer require bherila/mailerr-laravel
```

adds a `mailerr` mail transport, so an application's mail goes through mailerr without other changes.
See [Laravel](laravel/README.md).

## Documentation

| Document | Covers |
|---|---|
| [API](docs/api.md) | Sending, status, received mail and errors |
| [Webhooks](docs/webhooks.md) | Events, signatures and retries |
| [Laravel](laravel/README.md) | The mail transport for Laravel applications |
| [Design](docs/design.md) | The queue, recovery, retries, and what comes next |
| [Operations](docs/operations.md) | Installation, receiving mail, reverse proxy, backups and commands |
| [Development](docs/development.md) | Building, testing, CI and releases |

Every setting is explained in [mailerr.example.yaml](mailerr.example.yaml).

## License

[MIT](LICENSE)
