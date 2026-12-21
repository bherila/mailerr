# Design

"Must" marks behavior that the tests check or the code enforces. The code and these documents
change together.

## Shape

One process with a few kinds of tasks, and one SQLite database between them:

```
app ── HTTP ──> API ──> queue ──> delivery workers ──> relay
                          │
other mail servers ──> SMTP listener
                          │
                          └────> webhook workers ──> app
```

- **SQLite instead of a queue server.** It is one thing less to run, and a message, its recipients
  and its events change together in one transaction. It is not the limit on speed: the servers that
  receive mail are.
- **One row, one attempt and one result per recipient.** A recipient that is slow or wrong never
  holds up the others on the same message.
- **Apps take turns.** However much mail one app has waiting, the next message comes from the app that
  was served longest ago. Each app's share of the queue is limited.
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
write it and does not send the message again. No error in one task may stop the others at once.

Only one server can use a data directory. A damaged database must stop the server; it must never be
replaced with an empty one. A restored backup starts paused, because it can list mail as waiting
that has been sent since.

Message content is deleted, and overwritten in the database, as soon as no recipient is waiting for
it. It leaves the write-ahead log within about ten seconds. Logs name the recipient's domain, never the address.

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

## Receiving

With an `smtp` section, mailerr listens on port 25. Anyone on the internet can connect to it, so:

| Risk | Answer |
|---|---|
| Use as an open relay | Received mail only ever goes to an app or is matched to an earlier message. No code path sends it on, there is no login, and every other address must be refused at `RCPT` |
| Sending bounces to forged senders | mailerr never writes a bounce. It refuses during the session, or accepts |
| Two messages where other servers see one (SMTP smuggling) | Only `CRLF.CRLF` ends a message |
| Commands injected before encryption | A session that sends anything along with `STARTTLS` is ended |
| Filling the disk | `max_stored_mb` limits what is kept, with everything made from it, and `min_free_disk_mb` applies too. Above it, the oldest mail that the app knows about is deleted early, and senders are told to try again. Bounces and sending go on |
| Using up memory or connections | Limits on connections in total and per address, on messages per minute, on message and header size, on the memory for all messages being received, on how many are taken apart at once, and on time. Sessions that deliver nothing end after two minutes. Someone with many addresses can still keep others from delivering; their servers try again, and sending is not affected |
| Small messages that grow when parsed | Every list and value in an event is limited |
| Headers that programs read differently | A header with a lone CR or LF is refused. A message has an author only if it has exactly one, and that is the one that was checked |
| Burying an app's reports under received mail | Reports about sent mail go first |
| Forged results | mailerr adds its own `Authentication-Results` and removes all others. The header contains only fixed words and valid domain names |
| Invented bounces | A return address holds an 80-bit signature that only this server can make |

A message must be on disk before the `250`. If the sender does not see that answer, it sends the
message again. The same content from the same sender to the same recipients is stored and reported
once.

SPF, DKIM and DMARC are checked while the sender waits, for at most 10 seconds. A check without an
answer from DNS is a `temperror`, and never a `pass`.

## Bounces by email

A sending domain with a `bounce_domain` gets bounces back here. Without one, the return address is
the sender, and bounces go wherever that domain's mail goes.

- **Return address.** Each recipient's copy gets an address of its own:
  `b-<recipient>-<signature>@<bounce domain>`. A bounce identifies its recipient by that address,
  never by its text. The address must be the same on every attempt: greylisting servers remember
  the combination of client address, sender and recipient, and a new sender would start the wait
  again.
- **Delivery reports** (RFC 3464) are read for `Action` and `Status`. `failed` with `5.x.x` is a
  hard bounce, and `failed` with `4.x.x` a soft one. Reports of a delay change nothing.
- **Not a bounce:** automatic replies, and mail from people. Both are accepted and ignored. So is a
  bounce of mail that is not out yet, or that has already failed.
- **Suppression.** A refusal or hard bounce that says the mailbox does not exist (`5.1.1` and its
  relatives) stops the app's further mail to that address. Refusals over content or reputation
  (`5.7.x`) do not: those are about the sender. Whoever received a message can report it as bounced,
  but that only affects their own address.

Not every relay keeps the return address. Some use their own and report bounces in their own way,
and mailerr then sees only their immediate answer.

Not built yet: complaints, which some mailbox providers send as ARF reports.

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
