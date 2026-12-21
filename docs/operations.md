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
| `replay-events [<event>]` | Sends an event again, or all that were given up on |
| `backup <file>` | Writes a consistent copy of the queue |
| `restore <file>` | Puts a backup into an empty data directory, paused |

## Backups

Copy `/etc/mailerr`, and the output of `mailerr backup`. Do not copy the database file itself while
the server runs. A backup holds recipients' addresses and unsent mail, so protect it like the
original.

After a restart or crash nothing needs restoring. After losing the disk:

1. Stop the server, and move anything left in `/var/lib/mailerr` elsewhere.
2. Run `mailerr restore <file>`, then start the server. It accepts mail but sends none.
3. Look through `mailerr queue`. Mail sent after the backup was made is listed as unsent: cancel it.
4. Run `mailerr resume`.

## Monitoring

Watch `GET /healthz`. Logs go to `journalctl -u mailerr`. They hold message IDs and recipient
domains, but no addresses or content.
