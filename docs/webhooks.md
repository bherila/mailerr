# Webhooks

mailerr sends each event as a `POST` to the app's `webhook.url`:

```json
{
  "id": "evt_01…",
  "type": "message.deferred",
  "occurred_at": "2026-01-01T12:00:00Z",
  "data": {
    "id": "msg_01…",
    "message_id": "<01…@example.test>",
    "metadata": {"order": "42"},
    "recipient": "ann@example.test",
    "attempts": 1,
    "response": {"code": 451, "enhanced_code": "4.7.1", "text": "Greylisted, try again later"}
  }
}
```

| Type | Meaning |
|---|---|
| `message.relayed` | The relay accepted the message for this recipient |
| `message.deferred` | The first attempt that failed for now. Sent once per recipient; the retries go on |
| `message.failed` | Refused for good |
| `message.expired` | Not sent before its expiry time |
| `message.suppressed` | Not attempted: the address is known not to exist |
| `message.bounced` | A bounce arrived after `message.relayed`. `bounce.type` says how final it is |
| `message.received` | Mail arrived at one of the app's addresses |

Ignore types you do not know: more will be added.

## Bounces

`data.bounce.type` is one of:

| Type | Meaning |
|---|---|
| `hard` | Will fail again. Further mail is suppressed only if the address does not exist |
| `soft` | The other server gave up on a temporary problem, such as a full mailbox |
| `unknown` | Looks like a bounce, but has no standard report, so it may only be a warning |

## Received mail

```json
{
  "id": "evt_01…",
  "type": "message.received",
  "occurred_at": "2026-01-01T12:00:00Z",
  "data": {
    "id": "in_01…",
    "recipients": ["reply-42@in.example.test"],
    "return_path": "ann@example.test",
    "from": {"email": "ann@example.test", "name": "Ann"},
    "reply_to": [], "to": [{"email": "reply-42@in.example.test", "name": null}], "cc": [],
    "subject": "Re: Your order",
    "message_id": "<reply@example.test>",
    "in_reply_to": ["<01…@example.test>"], "references": [],
    "date": "2026-01-01T12:00:00Z",
    "text": "Thanks!", "html": null, "truncated": false,
    "attachments": [
      {"index": 0, "filename": "a.png", "content_type": "image/png", "content_id": null, "size": 512}
    ],
    "automatic": false,
    "authentication": {
      "dmarc": "pass", "from_domain": "example.test", "spf": "pass",
      "dkim": [{"domain": "example.test", "result": "pass"}]
    },
    "client": {"ip": "192.0.2.1", "helo": "mx.example.test", "tls": true},
    "size": 2048
  }
}
```

- **Anyone can write any sender address.** Trust `from` only if `authentication.dmarc` is `pass`.
  `from` is null if the message has several authors, or none that is clear.
  mailerr reports these results and does not refuse mail over them.
- **`recipients` is where the mail was really sent.** `to` and `cc` are only what the message says.
- **Do not answer mail with `automatic: true`,** such as out-of-office replies. Two programs that
  answer each other never stop.
- `text` and `html` are cut after 256 KB each, which `truncated` shows. Lists end after 100 addresses
  or 200 attachments, and other values after 1000 characters. The [original](api.md#received-mail) has everything.
- If an address carries a meaning, such as `reply-<order>@`, put a signature or random part in it.
  Others can guess the rest.

## Checking the signature

Signatures follow [Standard Webhooks](https://www.standardwebhooks.com), which has libraries for
most languages. To check one yourself:

1. Remove `whsec_` from the secret and decode the rest as base64.
2. Compute HMAC-SHA256 over `<webhook-id>.<webhook-timestamp>.<body>`, with the exact bytes of the
   body, and encode it as base64.
3. Compare it, in constant time, with the `webhook-signature` header after `v1,`.
4. Refuse a `webhook-timestamp` more than five minutes from now.

## Delivery

Any `2xx` answer within 15 seconds counts as received. Anything else, redirects included, is
retried after 5 seconds, 30 seconds, 2 minutes, 10 minutes, 30 minutes, 1 hour, 2 hours, and then
every 4 hours, for three days. After that an operator can send it again with
`mailerr replay-events`.

- **Reports about sent mail go first.** Events about received mail wait behind them.
- **An event can arrive more than once,** always with the same `id`. Remember the IDs you have
  processed.
- **Events can arrive out of order.** `relayed`, `failed` and `expired` end the
  attempts, so do not let a late `deferred` replace them. `bounced` replaces `relayed`, whichever
  comes first.
