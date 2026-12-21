# mailerr

A small self-hosted service for sending an application's email. One binary, one YAML file, and a
queue that survives crashes.

- An HTTP API that accepts a message as JSON fields or as complete MIME
- A `202` answer means that the message is on disk, and will be sent even after a power cut
- Retries with growing delays, so greylisting and temporary failures sort themselves out
- Signed webhooks that report what happened to each recipient
- An API key per application, limited to its own sending domains

**Status:** early. mailerr hands mail to an existing mail server (a relay). Delivering directly to
recipients, receiving mail, and handling bounces that arrive by email are
[designed](docs/design.md) but not built yet.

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

## Documentation

| Document | Covers |
|---|---|
| [API](docs/api.md) | Sending, status and errors |
| [Webhooks](docs/webhooks.md) | Events, signatures and retries |
| [Design](docs/design.md) | The queue, recovery, retries, and what comes next |
| [Operations](docs/operations.md) | Installation, reverse proxy, backups and commands |
| [Development](docs/development.md) | Building, testing, CI and releases |

Every setting is explained in [mailerr.example.yaml](mailerr.example.yaml).

## License

[MIT](LICENSE)
