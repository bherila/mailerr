#!/bin/bash
# Installs mailerr like docs/operations.md says, and checks that it works under systemd.
# Changes the machine, so it is for CI: tests/service.sh <binary>
set -euo pipefail
[ -n "${CI:-}" ] || { echo "only for CI machines"; exit 1; }

trap 'sudo journalctl -u mailerr --no-pager -n 40' ERR

sudo install -m 755 "$1" /usr/local/bin/mailerr
sudo useradd --system --shell /usr/sbin/nologin mailerr
sudo install -d -m 750 -o root -g mailerr /etc/mailerr /etc/mailerr/secrets
key=$(mailerr generate-key)
cat > mailerr.yaml <<YAML
listen: 127.0.0.1:8025
hostname: mail.example.test
data_dir: /var/lib/mailerr
relays:
  main: {host: 127.0.0.1, port: 9, tls: none}
domains:
  example.test: {relay: main, bounce_domain: bounces.example.test}
apps:
  shop:
    api_key_sha256: [$(grep -oE '\b[0-9a-f]{64}\b' <<<"$key")]
    from_domains: [example.test]
smtp:
  listen: 0.0.0.0:25
YAML
sudo install -m 640 -o root -g mailerr mailerr.yaml /etc/mailerr/
sudo install -m 644 deploy/mailerr.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mailerr

pid() { systemctl show -p MainPID --value mailerr; }
send() {
    curl -sf http://127.0.0.1:8025/v1/messages -H "Idempotency-Key: $1" \
        -H "Authorization: Bearer $(grep -oE 'mk_\S+' <<<"$key")" \
        --json '{"from": "a@example.test", "to": ["b@example.test"], "text": "Hi"}' >/dev/null
}
count() { sudo -u mailerr mailerr --config /etc/mailerr/mailerr.yaml queue | grep -c 'b@example.test'; }

curl -sf http://127.0.0.1:8025/healthz
[ "$(ps -o user= -p "$(pid)")" = mailerr ]
[ "$(sudo stat -c '%a %U' /var/lib/mailerr)" = "700 mailerr" ]
exec 3<>/dev/tcp/127.0.0.1/25
read -r greeting <&3
[[ $greeting == "220 mail.example.test"* ]]
send one

# Comes back after a crash, with its queue.
before=$(pid)
sudo kill -9 "$before"
for _ in $(seq 30); do curl -sf http://127.0.0.1:8025/healthz && break; sleep 1; done
after=$(pid)
[ "$after" != "$before" ]
send two
[ "$(count)" = 2 ]

# Reports to the watchdog, which would restart it otherwise.
watchdog() { systemctl show -p WatchdogTimestampMonotonic --value mailerr; }
seen=$(watchdog)
sleep 12
[ "$(watchdog)" -gt "$seen" ]
[ "$(pid)" = "$after" ]

sudo systemctl stop mailerr
[ "$(systemctl show -p Result --value mailerr)" = success ]
systemd-analyze security mailerr --no-pager | tail -1
echo "the service works"
