# API

Requests and responses are JSON. Send the app's key with every request:
`Authorization: Bearer <key>`.

## Send a message

`POST /v1/messages`

| Field | Meaning |
|---|---|
| `from` | Required. Its domain must be in the app's `from_domains` |
| `to`, `cc`, `bcc` | Lists of recipients. At least one in total. Each one gets a separate copy, and is retried and reported separately |
| `reply_to` | List of addresses |
| `subject`, `text`, `html` | At least one of `text` and `html` |
| `headers` | Extra headers, such as `In-Reply-To`, `List-Unsubscribe` or your own `Message-ID`. Headers with a field of their own cannot be set here |
| `attachments` | List of `filename`, `content_type`, `content` (base64) and, for an image used in the HTML as `cid:<id>`, `content_id` |
| `raw` | A complete MIME message in base64, instead of the content fields. Its `From` must hold only the address in `from`, and is written again in a standard form. `Bcc`, `Sender` and headers that only servers may set are removed |
| `metadata` | Text values that come back in the status and in every event. At most 4 KB |
| `expires_in_seconds` | Give up after this long. Use it for sign-in codes. At most, and by default, `queue.expire_after_hours` |

An address is either `"ann@example.test"` or `{"email": "ann@example.test", "name": "Ann"}`.
Addresses with non-ASCII characters are not supported.

The answer is `202`:

```json
{"id": "msg_01…", "message_id": "<01…@example.test>", "repeated": false}
```

The message is then on disk. `id` identifies it in this API. `message_id` is the header that the
recipient's reply will quote.

### Retrying safely

Send an `Idempotency-Key` header, up to 255 characters, that is unique for each message. If the
connection fails or the answer is a `5xx`, repeat the request with the same key: the message is
never queued twice. `"repeated": true` marks an answer about an earlier request.

Only the sender and recipients have to match the earlier request, because many mail libraries build
slightly different content each time. Keys are remembered as long as the message, which is at least
`queue.retention_days`.

## Get the status

`GET /v1/messages/{id}` returns the message without its content, and for each recipient:

```json
{
  "email": "ann@example.test",
  "status": "queued",
  "attempts": 1,
  "next_attempt_at": "2026-01-01T12:01:00Z",
  "response": {"code": 451, "enhanced_code": "4.7.1", "text": "Greylisted, try again later"},
  "updated_at": "2026-01-01T12:00:00Z"
}
```

| Status | Meaning |
|---|---|
| `queued` | Waiting for the first attempt or the next one |
| `sending` | An attempt is running |
| `relayed` | The relay accepted the message. This does not mean that it reached a mailbox |
| `failed` | The relay refused the message for good. `response` says why |
| `expired` | Every attempt until the expiry time failed |
| `cancelled` | An operator cancelled it |
| `bounced` | A bounce arrived after the relay had accepted the message |
| `suppressed` | Not attempted, because an earlier message showed that the address does not exist |

`response.code` is null when there was no answer, for example because the relay was unreachable.

## Received mail

A `message.received` [event](webhooks.md) has the parsed message. The rest can be fetched for
`smtp.keep_days`, 7 by default, or shorter if more than `smtp.max_stored_mb` arrives:

| Request | Returns |
|---|---|
| `GET /v1/inbound/{id}` | The same data as the event |
| `GET /v1/inbound/{id}/raw` | The original message, below the headers that mailerr adds |
| `GET /v1/inbound/{id}/attachments/{index}` | The content of one attachment |

The headers added are `Return-Path`, `Delivered-To`, `Authentication-Results` and `Received`.
The first three are removed from the message as it came in, whoever they claim to be from, so the one
`Authentication-Results` header is mailerr's. Line breaks in the body are made uniform. Apart from
that the message is unchanged.

Content is always sent as `application/octet-stream`. Names, types and content come from strangers:
do not show them to a browser, or use them as file names, without checks.

## Suppressed addresses

Mail to an address that does not exist harms the sender's reputation. After a refusal or bounce that
says so, the app's further mail to that address ends as `suppressed`.

| Request | Does |
|---|---|
| `GET /v1/suppressions` | Lists the app's suppressed addresses, newest first, at most 10,000 |
| `DELETE /v1/suppressions/{address}` | Allows mail to the address again. Returns `204` |

## Errors

```json
{"error": {"code": "sender_not_allowed", "message": "this key may not send from example.test"}}
```

| HTTP status | Meaning | Retry? |
|---|---|---|
| 400, 413, 422 | The request is wrong. The message says how | No |
| 401, 403 | The key is wrong, or may not send from this domain | No |
| 404 | No such message or address for this app | No |
| 409 | The idempotency key was used for a different sender or recipients | No |
| 408 | The request took more than a minute to arrive | Yes, with the same key |
| 429 | Too much of this app's mail is waiting (`limits.max_queued_per_app`, `max_queued_mb_per_app`) | Yes, later, with the same key |
| 503 | The server is low on disk space, or its queue is not available | Yes, with the same key |

## Health

`GET /healthz` needs no key. It returns `200` when mail is flowing, and `503` with a reason when
sending is paused, disk space is low, or the queue is not available.
