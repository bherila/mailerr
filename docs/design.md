# Design

"Must" marks behavior that the tests check or the code enforces. The code and these documents
change together.

## Shape

One process, four kinds of tasks, and one SQLite database between them:

```
app ── HTTP ──> API ──> queue ──> delivery workers ──> relay
                          │
                          └────> webhook workers ──> app
```

- **SQLite instead of a queue server.** It is one thing less to run, and a message, its recipients
  and its events change together in one transaction. It is not the limit on speed: the servers that
  receive mail are.
- **One row, one attempt and one result per recipient.** A recipient that is slow or wrong never
  holds up the others on the same message.
- **Static configuration.** Everything that changes who may send, and how, is in a file that can be
  reviewed.
- **No TLS on the API.** A reverse proxy does that better. mailerr relies on no particular one.

## What an accepted message is worth

The database uses a write-ahead log with `synchronous = FULL`. An answer of `202` must mean that
the message is on disk.

| Stopped while | What happens at the next start |
|---|---|
| Accepting a message | The app got no `202`, and repeats the request with the same idempotency key |
| Waiting to send | Sending goes on when it is due |
| Sending | The attempt is repeated, with the same `Message-ID` |
| Reporting an event | The event is sent again, with the same ID |

**A message can arrive twice in one case:** the receiving server accepted it, and mailerr stopped
before noting that. SMTP has no way to ask. mailerr prefers a rare duplicate to a lost message. If
the database refuses the note, for example because the disk is full, the worker keeps trying to
write it and does not send the message again.

Only one server can use a data directory. A damaged database must stop the server; it must never be
replaced with an empty one. A restored backup starts paused, because it can list mail as waiting
that has been sent since.

Message content is deleted, and overwritten in the database, as soon as no recipient is waiting for
it. Logs name the recipient's domain, never the address.

## Retries

| Result of an attempt | Treated as |
|---|---|
| `4xx` at any step, greylisting included | Temporary |
| No connection, a timeout, a dropped connection, a TLS problem | Temporary |
| The relay refuses the login, or its greeting is an error | Temporary: the operator can fix it, and mail must not be lost to it |
| `5xx` about the sender, the recipient or the content | Final |

The first retry comes after `first_retry_seconds`, one minute by default. Each delay is twice the
one before, up to four hours, give or take 20% so that retries spread out. After
`expire_after_hours`, or the message's own expiry time, mailerr gives up and reports
`message.expired`.

A connection is kept for ten seconds for the next message. If the relay closed it in the meantime,
the message goes over a new one at once, and that does not count as a failure.

Waiting for the answer to the content takes up to ten minutes, as RFC 5321 asks. Giving up earlier
is a common cause of duplicates.

## Next: receiving, and bounces by email

An SMTP listener on port 25 accepts mail for configured addresses only. Everything else must be
refused at `RCPT`, so that the server is never an open relay and never sends bounces to forged
senders. Mail is on disk before it is acknowledged.

- **Replies** go to the app that owns the address, as a `message.received` event with the parsed
  content, the SPF, DKIM and DMARC results, and a link to the original.
- **Return address.** Each recipient's copy gets a return address of its own, with a signed token,
  on a bounce domain. A bounce identifies its recipient by that address, never by its text.
  The token must be the same on every attempt: greylisting servers remember the combination of
  client address, sender and recipient, and a new sender would start the wait again.
- **Delivery reports** (RFC 3464) are read for `Action` and `Status`. `failed` with `5.x.x` is a
  hard bounce, and `failed` with `4.x.x` a soft one. `delayed` changes nothing. A bounce that
  arrives after `relayed` or `delivered` adds a `message.bounced` event.
- **Not a bounce:** automatic replies, and anything to a token that is unknown or too old.
- **Suppression.** A hard bounce that says the mailbox does not exist (`5.1.1` and its relatives)
  or a complaint stops further mail to that address. Refusals over content or reputation (`5.7.x`)
  do not: those are about the sender. Suppressed mail is reported at once and not attempted.
- **Complaints** arrive as ARF reports from the mailbox providers that offer them. Not all do.

Bounces of mail sent through a relay normally go to that relay. mailerr sees only its immediate
answer.

## Next: direct delivery

A domain can use `direct` instead of a relay. Differences from today's delivery:

- **Finding the server:** MX records in order of preference, falling back to the address record. A
  null MX (RFC 7505) or a domain that does not exist is final. A DNS failure is temporary.
- **Limits per destination:** connections are limited for each receiving provider. When a whole
  destination fails, or answers `421`, the destination waits, not only the message.
- **Greylisting:** the retry must come from the same address with the same sender and recipient.
  The usual wait is 5 to 15 minutes, so the default delays pass it on the third to fifth retry.
- **TLS:** used whenever offered, and required where MTA-STS says so.
- **DKIM** signatures on everything, for the domain in `From`.
- **`mailerr check`** compares SPF, DKIM, DMARC and reverse DNS with the configuration, and the API
  refuses mail for a direct domain that is not set up.
- **`message.delivered`** replaces `message.relayed`: the recipient's own server accepted the
  message. It can still end up in a spam folder.

Domains move from a relay to direct delivery one at a time, and can move back.
