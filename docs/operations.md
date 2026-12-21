# Operations

## Installation

Linux on x86-64 or ARM64, with systemd. Release binaries are static and have no dependencies.

mailerr runs under its own account, which needs no login, no `sudo`, and no access to other
services:

```sh
sudo install -m 755 mailerr /usr/local/bin/
sudo useradd --system --shell /usr/sbin/nologin mailerr
sudo install -d -m 750 -o root -g mailerr /etc/mailerr /etc/mailerr/secrets
sudo install -m 640 -o root -g mailerr mailerr.yaml /etc/mailerr/
sudo install -m 644 deploy/mailerr.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mailerr
```

Each file in `/etc/mailerr/secrets` holds one line, and needs mode 640 and group `mailerr` too. The
configuration itself holds no secrets.

systemd starts the server at boot, restarts it when it stops for any reason, and replaces it when
it hangs.

## Receiving mail

Replies and bounces need the `smtp` section of the configuration, and:

1. An address record for `hostname`, and reverse DNS for the server's address that matches it.
2. An MX record that points to `hostname`, for each domain in `routes` and each `bounce_domain`.
   Use subdomains, so that the MX record of your main domain stays as it is.
3. Port 25 open for incoming connections. A reverse proxy for HTTP cannot stand in between.
4. An SPF record for each `bounce_domain` that allows the relay, because receivers check SPF for the
   return address.
5. For TLS, a certificate for `hostname` that the service user can read. Restart mailerr after each
   renewal. For example, as a deploy hook of your ACME client:

   ```sh
   install -m 640 -g mailerr fullchain.pem privkey.pem /etc/mailerr/ && systemctl restart mailerr
   ```

Try it with a reply from an outside mailbox, and with a message to an address that does not exist.

Some relays refuse or replace a return address that they do not know. If mail from a domain starts
to fail after you add its `bounce_domain`, check that first.

To stop receiving at once, remove the `smtp` section and every `bounce_domain`, and restart. Other
mail servers keep trying for some days.

## Reverse proxy

Apps on the same machine can use `http://127.0.0.1:8025` directly. For other machines, any reverse
proxy that adds TLS works. Allow bodies of about 14 MB (more if you raise `max_message_bytes`),
pass the `Authorization` header on, and limit access to the machines that need it. With nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8025;
    client_max_body_size 15m;
    allow 203.0.113.20;
    deny all;
}
```

mailerr closes connections that are idle for ten seconds. If your proxy keeps connections to it open,
set a shorter time there, for example `keepalive_timeout 8s` in an nginx `upstream` block.

## Changing the configuration

```sh
sudo -u mailerr mailerr --config /etc/mailerr/mailerr.yaml check
sudo systemctl restart mailerr
```

A restart is safe at any time. Running deliveries get 20 seconds to finish, and the rest resume.

To replace an API key, add the new hash next to the old one, restart, move the app to the new key,
then remove the old hash.

If you remove a domain while its mail is waiting, that mail stays in the queue until the domain
returns or the mail expires.

## Commands

Run these as the service user, like `check` above. They work while the server runs.

| Command | Does |
|---|---|
| `status` | Shows whether sending is paused, and counts by status |
| `queue` | Lists unsent mail, with the last error |
| `pause`, `resume` | Stops and restarts sending. New mail is accepted meanwhile. The server notices within five seconds |
| `cancel <message>` | Cancels the unsent part of a message |
| `suppressions` | Lists addresses that get no more mail because they do not exist |
| `unsuppress <app> <address>` | Allows an app's mail to an address again |
| `replay-events [<event>]` | Sends an event again, or all that were given up on |
| `backup <file>` | Writes a consistent copy of the queue |
| `restore <file>` | Puts a backup into an empty data directory, paused |

## Backups

Copy `/etc/mailerr`, and the output of `mailerr backup`. Do not copy the database file itself while
the server runs. A backup holds addresses, unsent mail and received mail, so protect it like the
original.

After a restart or crash nothing needs restoring. After losing the disk:

1. Stop the server, and move anything left in `/var/lib/mailerr` elsewhere.
2. Run `mailerr restore <file>`, then start the server. It accepts mail but sends none.
3. Look through `mailerr queue`. Mail sent after the backup was made is listed as unsent: cancel it.
4. Run `mailerr resume`. Until then nothing expires, and no webhooks are sent.

## Monitoring

Watch `GET /healthz`. Logs go to `journalctl -u mailerr`. They hold message IDs, recipient
domains and the network addresses of servers that connect, but no email addresses or content.
