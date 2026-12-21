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

Ignore types you do not know: more will be added.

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

- **An event can arrive more than once,** always with the same `id`. Remember the IDs you have
  processed.
- **Events can arrive out of order.** `relayed`, `failed` and `expired` are final for a recipient,
  so do not let a late `deferred` replace them.
