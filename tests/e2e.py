#!/usr/bin/env python3
"""End-to-end tests: the real binary, with a scripted relay, webhook receiver and DNS server.

Every scenario has its own server, ports and directory, so they run at the same time.
"""

import argparse
import base64
import collections
import concurrent.futures
import hashlib
import hmac
import http.client
import http.server
import json
import os
import pathlib
import random
import re
import resource
import signal
import smtplib
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

BINARY = None
SCENARIOS = []


def scenario(function):
    SCENARIOS.append(function)
    return function


def wait_until(check, what, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.03)
    raise AssertionError(f"timed out waiting for {what}")


class Relay:
    """An SMTP server. `script(stage, address, attempt)` returns a reply, "drop", "stall" or None.

    The stages are login, mail, rcpt, data and content (once the message has been received).
    """

    def __init__(self, script=None, tls=None, context=None, idle=None, port=0):
        self.script = script or (lambda stage, address, attempt: None)
        self.tls, self.context, self.idle = tls, context, idle
        self.messages, self.stalled, self.connections, self.open = [], [], 0, 0
        self.logins = []
        self.attempts = collections.Counter()
        self.lock = threading.Lock()
        self.socket = socket.create_server(("127.0.0.1", port))
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                client, _ = self.socket.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.serve, args=(client,), daemon=True).start()

    def close(self):
        # Unlike close(), this also wakes the thread that waits in accept().
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.socket.close()

    def serve(self, client):
        with self.lock:
            self.open += 1
        try:
            if self.tls == "implicit":
                client = self.context.wrap_socket(client, server_side=True)
            self.session(client)
        except (OSError, ssl.SSLError):
            pass
        finally:
            client.close()
            with self.lock:
                self.open -= 1

    def step(self, client, stage, address, attempt, default):
        """Answers one command. Returns whether it was accepted."""
        action = self.script(stage, address, attempt) or default
        if action == "stall":
            with self.lock:
                self.stalled.append(address)
            time.sleep(60)
            action = "drop"
        if action == "drop":
            raise OSError("scripted")
        client.sendall(action.encode() + b"\r\n")
        if action.startswith("421"):
            raise OSError("scripted")
        return action[0] in "23"

    def session(self, client):
        lines = client.makefile("rb")
        client.sendall(b"220 relay.example.test ESMTP\r\n")
        sender = recipient = None
        attempt = 0
        while True:
            client.settimeout(self.idle)
            line = lines.readline().decode().rstrip("\r\n")
            client.settimeout(None)
            verb = line.split(" ")[0].upper()
            if verb == "":
                return
            elif verb == "EHLO":
                extra = ["STARTTLS"] if self.tls == "starttls" else ["AUTH PLAIN"]
                reply = ["relay.example.test", "8BITMIME", *extra]
                client.sendall("".join(
                    f"250{' ' if i == len(reply) - 1 else '-'}{r}\r\n" for i, r in enumerate(reply)
                ).encode())
            elif verb == "STARTTLS":
                client.sendall(b"220 go\r\n")
                client = self.context.wrap_socket(client, server_side=True)
                self.tls_now = True
                lines = client.makefile("rb")
                # Offer login now, and no second STARTTLS.
                line = lines.readline()
                client.sendall(b"250-relay.example.test\r\n250 AUTH PLAIN\r\n")
            elif verb == "AUTH":
                with self.lock:
                    self.logins.append(base64.b64decode(line.split(" ")[2]).split(b"\0")[1:])
                    count = len(self.logins)
                self.step(client, "login", None, count, "235 ok")
            elif verb == "MAIL":
                sender = re.search("<(.*)>", line)[1]
                self.step(client, "mail", sender, 0, "250 ok")
            elif verb == "RCPT":
                recipient = re.search("<(.*)>", line)[1]
                with self.lock:
                    self.attempts[recipient] += 1
                    attempt = self.attempts[recipient]
                self.step(client, "rcpt", recipient, attempt, "250 ok")
            elif verb == "DATA":
                if not self.step(client, "data", recipient, attempt, "354 go"):
                    continue
                content = bytearray()
                while (line := lines.readline()) != b".\r\n":
                    if not line:
                        return
                    content += line[1:] if line.startswith(b".") else line
                if self.step(client, "content", recipient, attempt, "250 2.0.0 queued"):
                    with self.lock:
                        self.messages.append((sender, recipient, bytes(content)))
            elif verb == "RSET":
                client.sendall(b"250 ok\r\n")
            elif verb == "QUIT":
                client.sendall(b"221 bye\r\n")
                return
            else:
                client.sendall(b"500 what\r\n")

    def recipients(self):
        with self.lock:
            return [recipient for _, recipient, _ in self.messages]


class Receiver:
    """Receives webhooks. `script(event, attempt)` returns a status, or seconds to stall."""

    def __init__(self, secret, script=None):
        self.events, self.requests = [], collections.Counter()
        self.bad_signatures = 0
        receiver = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["content-length"]))
                event = json.loads(body)
                id, at = self.headers["webhook-id"], self.headers["webhook-timestamp"]
                signed = hmac.new(secret, f"{id}.{at}.".encode() + body, hashlib.sha256).digest()
                expected = "v1," + base64.b64encode(signed).decode()
                if self.headers["webhook-signature"] != expected or event["id"] != id:
                    receiver.bad_signatures += 1
                receiver.requests[id] += 1
                action = script(event, receiver.requests[id]) if script else 200
                if isinstance(action, float):
                    time.sleep(action)
                    return
                if action == 200:
                    receiver.events.append(event)
                self.send_response(action)
                self.end_headers()

            def log_message(self, *args):
                pass

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, *args):
                pass

        server = Server(("127.0.0.1", 0), Handler)
        self.port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def kinds(self, recipient):
        found = [e for e in list(self.events) if e["data"].get("recipient") == recipient]
        return sorted((e["type"].removeprefix("message.") for e in found))


class Dns:
    """Answers TXT questions from a dictionary. Names that are not in it do not exist."""

    def __init__(self, records):
        self.records = records
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            packet, client = self.socket.recvfrom(4096)
            at, labels = 12, []
            while packet[at]:
                labels.append(packet[at + 1:at + 1 + packet[at]].decode().lower())
                at += 1 + packet[at]
            question = packet[12:at + 5]
            kind = struct.unpack("!H", packet[at + 1:at + 3])[0]
            text = self.records.get(".".join(labels))
            if text == "silence":
                continue
            answer = b""
            if text is not None and kind == 16:
                parts = [text[i:i + 255].encode() for i in range(0, len(text), 255)]
                data = b"".join(bytes([len(part)]) + part for part in parts)
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(data)) + data
            flags = 0x8180 if text is not None else 0x8183
            header = packet[:2] + struct.pack("!HHHHH", flags, 1, bool(answer), 0, 0)
            self.socket.sendto(header + question + answer, client)


class Server:
    """With `smtp`, more settings of that section or "", it also receives mail."""

    def __init__(self, directory, relay, webhook=None, tls="none", login=False, extra="", env=None,
                 smtp=None, dns=None):
        self.dir = pathlib.Path(directory)
        self.env = {**os.environ, **(env or {})}
        (self.dir / "data").mkdir()
        self.port, self.smtp_port = free_port(), free_port()
        self.keys = {}
        apps = ""
        for app in ("shop", "other"):
            output = run_binary("generate-key").stdout
            self.keys[app] = re.search("mk_\\S+", output)[0]
            digest = re.search("[0-9a-f]{64}", output)[0]
            apps += f"  {app}:\n    api_key_sha256: [{digest}]\n    from_domains: [{app}.test]\n"
            if app == "shop" and webhook:
                apps += (f"    webhook:\n      url: http://127.0.0.1:{webhook.port}/hook\n"
                         "      secret_file: webhook-secret\n")
        (self.dir / "webhook-secret").write_text(WEBHOOK_SECRET + "\n")
        (self.dir / "password").write_text("pass word\n")
        credentials = "    username: user\n    password_file: password\n" if login else ""
        bounces = ""
        if smtp is not None:
            bounces = ", bounce_domain: bounces.shop.test"
            extra += (f"smtp:\n  listen: 127.0.0.1:{self.smtp_port}\n"
                      f"  dns_server: 127.0.0.1:{(dns or Dns({})).port}\n"
                      "  routes:\n    - {address: reply-*@in.shop.test, app: shop}\n" + smtp)
        self.config = self.dir / "mailerr.yaml"
        self.config.write_text(
            f"listen: 127.0.0.1:{self.port}\nhostname: mail.example.test\ndata_dir: data\n"
            f"relays:\n  main:\n    host: localhost\n    port: {relay.port}\n    tls: {tls}\n{credentials}"
            f"domains:\n  shop.test: {{relay: main{bounces}}}\n  other.test: {{relay: main}}\n"
            f"apps:\n{apps}queue:\n  first_retry_seconds: 1\n{extra}"
        )
        self.command("check")
        self.log = open(self.dir / "log", "ab")
        self.process = None
        self.start()

    def start(self):
        self.process = subprocess.Popen(
            [BINARY, "--config", self.config], stderr=self.log, stdout=self.log, env=self.env
        )
        wait_until(self.listening, "the server to start")

    def listening(self):
        assert self.process.poll() is None, "the server exited:\n" + self.logs()
        try:
            socket.create_connection(("127.0.0.1", self.port), 1).close()
            return True
        except OSError:
            return False

    def logs(self):
        return (self.dir / "log").read_text()

    def kill(self):
        self.process.kill()
        self.process.wait()

    def terminate(self):
        self.process.send_signal(signal.SIGTERM)
        assert self.process.wait(30) == 0, "a clean stop returns 0"

    def command(self, *args, ok=True):
        result = run_binary("--config", str(self.config), *args)
        assert (result.returncode == 0) == ok, f"{args}: {result.stdout}{result.stderr}"
        return result.stdout + result.stderr

    def request(self, method, path, body=None, key="shop", headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        headers = {"authorization": f"Bearer {self.keys.get(key, key)}", **(headers or {})}
        connection.request(method, path, json.dumps(body) if body is not None else None, headers)
        response = connection.getresponse()
        content = response.read()
        if response.getheader("content-type") == "application/json":
            content = json.loads(content)
        result = response.status, content
        connection.close()
        return result

    def send(self, *to, idempotency=None, **fields):
        headers = {"idempotency-key": idempotency} if idempotency else {}
        body = {"from": "news@shop.test", "to": to, "subject": "Hi", "text": "Hello", **fields}
        status, result = self.request("POST", "/v1/messages", body, headers=headers)
        assert status == 202, result
        return result

    def deliver(self, sender, to, content, **options):
        """Hands over mail as another mail server would."""
        with smtplib.SMTP("127.0.0.1", self.smtp_port, "mx.example.test", 40, **options) as client:
            client.sendmail(sender, to, content)

    def recipient(self, id, index=0):
        return self.request("GET", f"/v1/messages/{id}")[1]["recipients"][index]

    def wait_for(self, id, status, index=0, timeout=20):
        return wait_until(
            lambda: (r := self.recipient(id, index))["status"] == status and r, status, timeout
        )


SECRET = os.urandom(32)
WEBHOOK_SECRET = "whsec_" + base64.b64encode(SECRET).decode()


def run_binary(*args):
    return subprocess.run([BINARY, *args], capture_output=True, text=True, timeout=30)


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        return listener.getsockname()[1]


@scenario
def sends_and_reports(directory):
    relay, hook = Relay(), Receiver(SECRET)
    server = Server(directory, relay, hook, login=True)
    text = "Line one\n.\n.two\n" + "é" * 200
    sent = server.send(
        "a@example.test", cc=[{"email": "c@example.test", "name": "C"}], bcc=["h@example.test"],
        text=text, metadata={"order": "42"},
    )
    for index in range(3):
        result = server.wait_for(sent["id"], "relayed", index)
        assert result["attempts"] == 1 and result["response"]["code"] == 250, result
    assert sorted(relay.recipients()) == ["a@example.test", "c@example.test", "h@example.test"]
    assert relay.logins[0] == [b"user", b"pass word"], relay.logins
    import email
    import email.policy
    for sender, _, content in relay.messages:
        assert sender == "news@shop.test"
        message = email.message_from_bytes(content, policy=email.policy.default)
        assert message["message-id"] == sent["message_id"]
        assert "h@example.test" not in str(message)
        assert message.get_content().replace("\r\n", "\n").rstrip("\n") == text, message.get_content()
    wait_until(lambda: len(hook.events) == 3, "three events")
    data = hook.events[0]["data"]
    assert data["id"] == sent["id"] and data["metadata"] == {"order": "42"}, data
    assert hook.bad_signatures == 0

    raw = "From: news@shop.test\nBcc: x@example.test\nMessage-ID: <r@shop.test>\n\nbody\n"
    status, result = server.request("POST", "/v1/messages", {
        "from": "news@shop.test", "to": ["raw@example.test"],
        "raw": base64.b64encode(raw.encode()).decode(),
    })
    assert status == 202 and result["message_id"] == "<r@shop.test>", result
    server.wait_for(result["id"], "relayed")
    assert b"x@example.test" not in relay.messages[-1][2]
    server.terminate()


@scenario
def api_refuses_mistakes(directory):
    relay = Relay()
    server = Server(directory, relay, extra="limits:\n  max_message_bytes: 100000\n")
    good = {"from": "a@shop.test", "to": ["b@example.test"], "subject": "s", "text": "t"}

    def refused(status, code, body=good, **options):
        result = server.request("POST", "/v1/messages", body, **options)
        assert result[0] == status and result[1]["error"]["code"] == code, result

    refused(401, "unauthorized", key="mk_wrong")
    refused(403, "sender_not_allowed", key="other")
    refused(400, "invalid_json", {**good, "tpyo": 1})
    refused(422, "invalid_message", {**good, "to": []})
    refused(422, "invalid_message", {**good, "expires_in_seconds": 0})
    refused(413, "too_large", {**good, "text": "x" * 110_000})
    refused(413, "too_large", {**good, "text": "x" * 900_000})
    refused(401, "unauthorized", {**good, "text": "x" * 900_000}, key="mk_wrong")
    refused(400, "invalid_idempotency_key", headers={"idempotency-key": "x" * 256})

    first = server.send("b@example.test", idempotency="k")
    again = server.send("b@example.test", idempotency="k", subject="changed")
    assert first["id"] == again["id"] and first["message_id"] == again["message_id"]
    assert again["repeated"] and not first["repeated"]
    refused(409, "idempotency_conflict", {**good, "to": ["z@example.test"]},
            headers={"idempotency-key": "k"})
    assert server.request("GET", f"/v1/messages/{first['id']}", key="other")[0] == 404
    assert server.request("GET", "/healthz", key="none") == (200, {"status": "ok"})
    server.wait_for(first["id"], "relayed")
    assert relay.recipients() == ["b@example.test"], "only one message was accepted"


@scenario
def greylisting_and_temporary_failures(directory):
    replies = {
        ("rcpt", "grey@example.test", 1): "451 4.7.1 Greylisted, try again later",
        ("rcpt", "grey@example.test", 2): "450 4.2.0 Greylisted",
        ("data", "late@example.test", 1): "451 4.7.1 Greylisted",
        ("content", "full@example.test", 1): "452 4.3.1 Insufficient storage",
        ("content", "cut@example.test", 1): "drop",
        ("rcpt", "busy@example.test", 1): "421 4.3.2 Shutting down",
    }
    relay, hook = Relay(lambda *step: replies.get(step)), Receiver(SECRET)
    server = Server(directory, relay, hook)
    names = ["grey", "late", "full", "cut", "busy", "fine"]
    sent = server.send(*[f"{name}@example.test" for name in names])
    started = time.monotonic()
    server.wait_for(sent["id"], "relayed", names.index("fine"), timeout=0.9)
    waiting = wait_until(lambda: (r := server.recipient(sent["id"]))["status"] == "queued"
                         and r["response"] and r, "a deferral")
    assert waiting["response"]["code"] == 451 and waiting["next_attempt_at"], waiting
    for index, name in enumerate(names):
        result = server.wait_for(sent["id"], "relayed", index)
        assert result["attempts"] == {"grey": 3, "fine": 1}.get(name, 2), (name, result)
    assert time.monotonic() - started >= 0.8 + 1.6, "the second delay is longer than the first"
    assert sorted(relay.recipients()) == sorted(f"{name}@example.test" for name in names)
    wait_until(lambda: len(hook.events) == 11, "events")
    # One report per recipient, however many retries it takes.
    assert hook.kinds("grey@example.test") == ["deferred", "relayed"]
    assert hook.kinds("fine@example.test") == ["relayed"]


@scenario
def rejections_are_final(directory):
    replies = {
        ("rcpt", "gone@example.test"): "550 5.1.1 No such user",
        ("content", "spam@example.test"): "554 5.7.1 Refused",
    }
    relay = Relay(lambda stage, address, _: replies.get((stage, address)))
    hook = Receiver(SECRET)
    server = Server(directory, relay, hook)
    sent = server.send("gone@example.test", "spam@example.test", "fine@example.test")
    gone = server.wait_for(sent["id"], "failed", 0)
    assert gone["response"] == {"code": 550, "enhanced_code": "5.1.1", "text": "No such user"}, gone
    server.wait_for(sent["id"], "failed", 1)
    server.wait_for(sent["id"], "relayed", 2)
    time.sleep(1.5)
    assert relay.attempts["gone@example.test"] == relay.attempts["spam@example.test"] == 1
    wait_until(lambda: len(hook.events) == 3, "events")
    assert hook.kinds("gone@example.test") == ["failed"]
    assert "gone@" not in server.logs(), "no addresses in the log"


@scenario
def relay_problems_do_not_fail_mail(directory):
    """A wrong password or a relay that is down is the operator's problem, not the message's."""
    relay = Relay(lambda stage, _, count: "535 5.7.8 Bad login" if stage == "login" and count == 1 else None)
    server = Server(directory, relay, login=True)
    sent = server.send("a@example.test")
    assert server.wait_for(sent["id"], "relayed")["attempts"] == 2
    server.terminate()

    relay.close()
    server.start()
    sent = server.send("b@example.test")
    down = wait_until(lambda: (r := server.recipient(sent["id"]))["response"] and r, "a deferral")
    assert down["status"] in ("queued", "sending") and down["response"]["code"] is None, down
    relay = Relay(port=relay.port)
    server.wait_for(sent["id"], "relayed")


@scenario
def closed_idle_connections_cost_nothing(directory):
    relay = Relay(idle=0.3)
    server = Server(directory, relay)
    for number in range(3):
        sent = server.send(f"{number}@example.test")
        assert server.wait_for(sent["id"], "relayed")["attempts"] == 1
        time.sleep(0.5)
    assert len(relay.messages) == 3


@scenario
def unused_connections_are_closed(directory):
    relay = Relay()
    server = Server(directory, relay)
    server.wait_for(server.send("a@example.test")["id"], "relayed")
    assert relay.open == 1, "kept for the next message"
    wait_until(lambda: relay.open == 0, "the connection to close", 13)


@scenario
def mail_expires(directory):
    relay, hook = Relay(lambda stage, *_: "451 later" if stage == "rcpt" else None), Receiver(SECRET)
    server = Server(directory, relay, hook)
    sent = server.send("a@example.test", expires_in_seconds=2)
    server.wait_for(sent["id"], "expired")
    wait_until(lambda: hook.kinds("a@example.test") == ["deferred", "expired"], "events")
    assert not relay.messages


@scenario
def killed_while_sending(directory):
    """The one case that may send twice: the relay took the message, but nobody noted it."""
    relay = Relay(lambda stage, _, attempt: "stall" if (stage, attempt) == ("content", 1) else None)
    server = Server(directory, relay)
    sent = server.send("a@example.test")
    wait_until(lambda: relay.stalled, "the relay to have the message")
    server.kill()
    server.start()
    assert server.wait_for(sent["id"], "relayed")["attempts"] == 2
    assert "resuming work" in server.logs()
    assert sent["message_id"].encode() in relay.messages[0][2], "the same Message-ID"


@scenario
def killed_while_reporting(directory):
    relay = Relay()
    hook = Receiver(SECRET, lambda _, attempt: {1: 500, 2: 60.0}.get(attempt, 200))
    server = Server(directory, relay, hook)
    sent = server.send("a@example.test")
    server.wait_for(sent["id"], "relayed")
    # The first try fails, the retry follows after five seconds and hangs.
    wait_until(lambda: 2 in hook.requests.values(), "the retry")
    server.kill()
    server.start()
    wait_until(lambda: hook.events, "the event")
    assert list(hook.requests.values()) == [3], "always the same event ID"
    time.sleep(0.5)
    assert len(relay.messages) == 1, "the mail itself is not sent again"


@scenario
def killed_at_random(directory):
    """Whatever the API accepted is delivered, across repeated crashes."""
    seed = random.randrange(10**6)
    chance = random.Random(seed)
    relay = Relay()
    server = Server(directory, relay)
    accepted, done, kills = {}, threading.Event(), 0

    def submit(worker):
        for number in range(60):
            address = f"w{worker}n{number}@example.test"
            while True:
                try:
                    # A client that got no answer asks again with the same key.
                    accepted[address] = server.send(address, idempotency=address)["id"]
                    break
                except (OSError, http.client.HTTPException, ValueError):
                    time.sleep(0.02)

    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        workers = [pool.submit(submit, number) for number in range(6)]
        while not all(worker.done() for worker in workers) or kills < 3:
            time.sleep(chance.uniform(0.05, 0.4))
            server.kill()
            kills += 1
            server.start()
        for worker in workers:
            worker.result()
    assert len(accepted) == len(set(accepted.values())) == 360
    wait_until(lambda: set(relay.recipients()) == set(accepted), f"all mail (seed {seed})", 40)
    wait_until(lambda: json.loads(server.command("status"))["recipients"] == {"relayed": 360},
               f"the queue to empty (seed {seed})")
    extra = len(relay.messages) - 360
    # At most the messages in flight on the four connections at each kill.
    assert extra <= 4 * kills, f"{extra} duplicates after {kills} kills (seed {seed})"
    print(f"    {kills} kills, {extra} duplicates")


@scenario
def stops_cleanly(directory):
    relay = Relay(lambda stage, *_: time.sleep(1) if stage == "content" else None)
    server = Server(directory, relay)
    sent = server.send("a@example.test")
    wait_until(lambda: relay.attempts, "sending to start")
    server.terminate()
    assert len(relay.messages) == 1, "a running delivery finishes"
    server.start()
    assert server.recipient(sent["id"])["status"] == "relayed"
    assert len(relay.messages) == 1


@scenario
def operator_commands(directory):
    relay = Relay()
    server = Server(directory, relay)
    server.command("pause")
    kept, dropped = server.send("keep@example.test"), server.send("drop@example.test")
    assert server.request("GET", "/healthz")[1] == {"status": "paused"}
    backup = str(server.dir / "backup")
    server.command("backup", backup)
    assert os.stat(backup).st_mode & 0o777 == 0o600, "it holds mail"
    assert "drop@example.test" in server.command("queue")
    server.command("cancel", dropped["id"])
    server.command("resume")
    server.wait_for(kept["id"], "relayed", timeout=8)
    assert server.recipient(dropped["id"])["status"] == "cancelled"
    server.command("restore", backup, ok=False)
    server.kill()
    (server.dir / "data").rename(server.dir / "lost")
    (server.dir / "data").mkdir()
    server.command("resume", ok=False)
    server.command("restore", backup)
    server.start()
    time.sleep(1)
    assert json.loads(server.command("status"))["paused"]
    assert relay.recipients() == ["keep@example.test"], "a restored queue waits for review"


def certificates(directory):
    """Makes a certificate authority, and a certificate from it for localhost."""
    (directory / "extensions").write_text(
        "subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\n"
        "extendedKeyUsage=serverAuth\n"
    )
    new_key = ["-newkey", "rsa:2048", "-nodes"]
    for arguments in (
        ["req", "-x509", *new_key, "-days", "30", "-subj", "/CN=Test CA",
         "-keyout", "ca-key.pem", "-out", "ca.pem"],
        ["req", *new_key, "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "request.pem"],
        ["x509", "-req", "-in", "request.pem", "-CA", "ca.pem", "-CAkey", "ca-key.pem",
         "-CAcreateserial", "-days", "30", "-extfile", "extensions", "-out", "cert.pem"],
        ["verify", "-CAfile", "ca.pem", "cert.pem"],
    ):
        subprocess.run(["openssl", *arguments], cwd=directory, check=True, capture_output=True)


@scenario
def tls_is_verified(directory):
    base = pathlib.Path(directory)
    certificates(base)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(base / "cert.pem", base / "key.pem")
    trusted = {"SSL_CERT_FILE": str(base / "ca.pem")}
    for tls in ("starttls", "implicit"):
        # macOS only trusts certificates in the keychain, so there is no trusted case there.
        for env in (None, trusted) if sys.platform == "linux" else (None,):
            relay = Relay(tls=tls, context=context)
            place = base / f"{tls}-{bool(env)}"
            place.mkdir()
            server = Server(place, relay, tls=tls, login=True, env=env)
            sent = server.send("a@example.test")
            if env:
                server.wait_for(sent["id"], "relayed")
                assert relay.logins
            else:
                wait_until(lambda: (r := server.recipient(sent["id"]))["response"] and r, "a refusal")
                assert not relay.logins and not relay.messages, "nothing goes to an unknown server"
                if sys.platform == "linux":
                    assert "UnknownIssuer" in server.logs(), server.logs()
            server.kill()
    # A relay without STARTTLS must not get the password in plain text.
    relay = Relay()
    place = base / "stripped"
    place.mkdir()
    server = Server(place, relay, tls="starttls", login=True)
    sent = server.send("a@example.test")
    wait_until(lambda: server.recipient(sent["id"])["response"], "a refusal")
    assert not relay.logins and not relay.messages
    server.kill()


REPLY = b"""From: Ann <ann@example.test>\r
To: reply-7@in.shop.test\r
Subject: Re: Hi\r
Message-ID: <reply@example.test>\r
In-Reply-To: <1@shop.test>\r
Content-Type: multipart/mixed; boundary=x\r
\r
--x\r
Content-Type: text/plain; charset=utf-8\r
\r
Thanks!\r
.\r
..two\r
--x\r
Content-Type: text/html\r
Content-Disposition: attachment; filename="page.html"\r
\r
<script>\r
--x--\r
"""


def received(hook):
    return [e["data"] for e in list(hook.events) if e["type"] == "message.received"]


def signed(directory, content):
    """Adds a DKIM signature (simple/simple) by example.test, and returns the DNS record too."""
    key = pathlib.Path(directory) / "dkim.pem"
    subprocess.run(["openssl", "genrsa", "-out", key, "2048"], check=True, capture_output=True)
    public = subprocess.run(["openssl", "rsa", "-in", key, "-pubout", "-outform", "DER"],
                            check=True, capture_output=True).stdout
    head, body = content.split(b"\r\n\r\n", 1)
    line = next(l for l in head.split(b"\r\n") if l.startswith(b"From:"))
    digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
    signature = (f"DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=example.test; s=k; "
                 f"h=From; bh={digest}; b=").encode()
    value = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key],
                           input=line + b"\r\n" + signature, check=True, capture_output=True).stdout
    record = "v=DKIM1; k=rsa; p=" + base64.b64encode(public).decode()
    return signature + base64.b64encode(value) + b"\r\n" + content, record


@scenario
def receives_replies(directory):
    hook, dns = Receiver(SECRET), Dns({"_dmarc.example.test": "v=DMARC1; p=reject"})
    server = Server(directory, Relay(), hook, smtp="", dns=dns)
    content, dns.records["k._domainkey.example.test"] = signed(directory, REPLY)
    forged = b"Authentication-Results: mail.example.test; dmarc=pass header.from=forged.test\r\n"
    # The sender's server repeats itself, because it did not get our answer the first time.
    for _ in range(2):
        server.deliver("bounce@list.test", ["Reply-7@IN.shop.test"], forged + content)
    # A copy that somebody changed on the way.
    server.deliver("bounce@list.test", ["reply-7@in.shop.test"], content.replace(b"Thanks", b"Spanks"))
    wait_until(lambda: len(received(hook)) == 2, "two events")
    first, changed = received(hook)
    assert first["authentication"] == {
        "dmarc": "pass", "from_domain": "example.test", "spf": "none",
        "dkim": [{"domain": "example.test", "result": "pass"}],
    }, first
    assert changed["authentication"]["dmarc"] == "fail", changed
    assert first["from"] == {"email": "ann@example.test", "name": "Ann"}
    assert first["recipients"] == ["Reply-7@IN.shop.test"] and first["subject"] == "Re: Hi"
    assert first["text"].splitlines()[:3] == ["Thanks!", ".", "..two"], first["text"]
    assert first["html"] is None and first["automatic"] is False
    assert first["in_reply_to"] == ["<1@shop.test>"]
    assert [a["filename"] for a in first["attachments"]] == ["page.html"]

    path = f"/v1/inbound/{first['id']}"
    assert server.request("GET", path) == (200, first)
    status, raw = server.request("GET", path + "/raw")
    assert status == 200 and raw.endswith(content), raw
    assert b"forged.test" not in raw and raw.count(b"Authentication-Results:") == 1
    assert b"dmarc=pass header.from=example.test" in raw
    assert server.request("GET", path + "/attachments/0") == (200, b"<script>")
    assert server.request("GET", path + "/attachments/1")[0] == 404
    for suffix in ("", "/raw", "/attachments/0"):
        assert server.request("GET", path + suffix, key="other")[0] == 404
        assert server.request("GET", path + suffix, key="mk_wrong")[0] == 401
    assert "ann@" not in server.logs(), "no addresses in the log"


@scenario
def senders_are_checked(directory):
    hook = Receiver(SECRET)
    strict = "v=DMARC1; p=reject"
    dns = Dns({
        "good.test": "v=spf1 ip4:127.0.0.1 -all", "_dmarc.good.test": strict,
        "bad.test": "v=spf1 -all", "_dmarc.bad.test": strict,
        "slow.test": "silence", "_dmarc.slow.test": "silence",
    })
    server = Server(directory, Relay(), hook, smtp="", dns=dns)

    def check(sender, author):
        content = f"From: <{author}>\r\nSubject: {sender} {author}\r\n\r\nHi\r\n".encode()
        server.deliver(sender, ["reply-1@in.shop.test"], content)
        found = wait_until(lambda: [m for m in received(hook)
                                    if m["subject"] == f"{sender} {author}"], "the event", 45)
        return found[0]["authentication"]["spf"], found[0]["authentication"]["dmarc"]

    cases = {
        ("a@good.test", "a@good.test"): ("pass", "pass"),
        ("a@bad.test", "a@bad.test"): ("fail", "fail"),
        # Passes for a domain that is not the one people see.
        ("a@good.test", "a@bad.test"): ("pass", "fail"),
        ("a@none.test", "a@none.test"): ("none", "none"),
        # Without an answer from DNS, mail comes in, but never as genuine.
        ("a@slow.test", "a@slow.test"): ("temperror", "temperror"),
    }
    with concurrent.futures.ThreadPoolExecutor(len(cases)) as pool:
        results = dict(zip(cases, pool.map(lambda case: check(*case), cases)))
    assert results == cases, results


class Raw:
    """Speaks SMTP without the good manners of a library."""

    def __init__(self, server):
        self.socket = socket.create_connection(("127.0.0.1", server.smtp_port), 15)
        self.lines = self.socket.makefile("rb")
        self.greeting = self.answer()

    # The server may hang up while a command is on its way. The system then resets the connection,
    # which is as much an end to it as a clean close: both read as an empty answer.
    def answer(self):
        try:
            while (line := self.lines.readline().decode()) and line[3] == "-":
                pass
        except ConnectionResetError:
            return ""
        return line.strip()

    def say(self, *commands):
        try:
            self.socket.sendall("".join(f"{command}\r\n" for command in commands).encode())
        except (BrokenPipeError, ConnectionResetError):
            return ""
        return [self.answer() for _ in commands][-1]

    def start(self, to="reply-1@in.shop.test"):
        return self.say("EHLO x.test", "MAIL FROM:<a@example.test>", f"RCPT TO:<{to}>")


@scenario
def strangers_cannot_misuse_it(directory):
    hook = Receiver(SECRET)
    server = Server(directory, Relay(), hook,
                    smtp="  max_message_bytes: 600000\n  max_connections_per_address: 3\n")
    # Not a way to send mail elsewhere, whoever asks.
    client = Raw(server)
    client.say("EHLO mail.example.test", "MAIL FROM:<news@shop.test>")
    for to in ("victim@example.test", "news@shop.test", "x@in.shop.test", "victim%example.test@shop.test",
               "reply-1@in.shop.test@example.test", "b-1-00000000000000000000@bounces.shop.test"):
        assert client.say(f"RCPT TO:<{to}>")[0] == "5", to
    assert client.say("DATA").startswith("503"), "nobody to send to"
    assert client.say("AUTH PLAIN AHgAeA==")[0] == "5", "there is no login"
    # That was eight errors, and the tenth ends it. Nothing may be sent after that, or the system
    # could reset the connection before the last answer is read.
    assert client.say("NONSENSE", "NONSENSE").startswith("500")
    assert client.answer().startswith("421") and not client.answer()

    # A second message hidden behind line breaks that some servers take for the end.
    client = Raw(server)
    client.start()
    assert client.say("DATA").startswith("354")
    hidden = b"\r\nMAIL FROM:<ceo@example.test>\r\nRCPT TO:<reply-2@in.shop.test>\r\nDATA\r\nBoo\r\n"
    client.socket.sendall(b"Subject: one\r\n\r\nHi\n.\n" + hidden + b"\n.\r\n" + hidden
                          + b"\r.\r\n" + hidden + b"\r\n.\r\n")
    assert client.answer().startswith("250")
    assert client.say("NOOP").startswith("250 2.0.0"), "nothing else was read as a command"
    wait_until(lambda: received(hook), "the message")

    for content, answer in (
        # Some programs would see a second author here.
        (b"X-A: b\rFrom: ceo@example.test\r\nFrom: a@example.test\r\n\r\nHi", "554"),
        (b"X-A: b\nFrom: ceo@example.test\r\n\r\nHi", "554"),
        (b"no header at all", "554"),
    ):
        client.start()
        client.say("DATA")
        client.socket.sendall(content + b"\r\n.\r\n")
        assert client.answer().startswith(answer), content

    # Size, by announcement, by content, by one long line and by headers.
    assert client.say("MAIL FROM:<a@example.test> SIZE=700000").startswith("552")
    for content in (b"a" * 78 + b"\r\n") * 9000, b"a" * 700_000, b"X: " + b"a" * 150_000 + b"\r\n\r\nHi":
        client.start()
        client.say("DATA")
        client.socket.sendall(content + b"\r\n.\r\n")
        assert client.answer().startswith("552")
    client.start()
    for _ in range(99):
        client.say("RCPT TO:<reply-1@in.shop.test>")
    for number in range(2, 101):
        assert client.say(f"RCPT TO:<reply-{number}@in.shop.test>").startswith("250")
    assert client.say("RCPT TO:<reply-101@in.shop.test>").startswith("452")

    others = [Raw(server), Raw(server)]
    assert Raw(server).greeting.startswith("421"), "three connections at most"
    assert client.say("QUIT").startswith("221")
    others.append(wait_until(lambda: (c := Raw(server)).greeting.startswith("220") and c, "room"))
    time.sleep(0.5)
    assert len(received(hook)) == 1, received(hook)


@scenario
def floods_stay_small(directory):
    """Small messages that become large when they are taken apart."""
    hook = Receiver(SECRET)
    server = Server(directory, Relay(), hook, smtp="  max_messages_per_minute_per_address: 40\n")
    content = b"From: a@example.test\r\nSubject: %d\r\nTo: " + b"a," * 60_000 + b"\r\n\r\nHi\r\n"
    memory = []

    def attack(number):
        client = Raw(server)
        for part in range(4):
            assert client.start().startswith("250")
            client.say("DATA")
            client.socket.sendall(content % (number * 10 + part) + b".\r\n")
            assert client.answer().startswith("250")
            used = subprocess.run(["ps", "-o", "rss=", "-p", str(server.process.pid)],
                                  capture_output=True, text=True, check=True).stdout
            memory.append(int(used) // 1024)
        client.say("QUIT")

    with concurrent.futures.ThreadPoolExecutor(10) as pool:
        list(pool.map(attack, range(10)))
    disk = sum(file.stat().st_size for file in (server.dir / "data").iterdir()) // 1024**2
    print(f"    {max(memory)} MB of memory, {disk} MB on disk for {40 * len(content) // 1024**2} MB of mail")
    assert max(memory) < 300 and disk < 20
    client = Raw(server)
    client.say("EHLO x.test")
    assert client.say("MAIL FROM:<a@example.test>").startswith("451"), "that was enough for a minute"
    # Sending is not affected.
    server.wait_for(server.send("a@example.test")["id"], "relayed")


@scenario
def idle_api_clients_make_room(directory):
    server = Server(directory, Relay())
    clients = [socket.create_connection(("127.0.0.1", server.port), 5) for _ in range(1100)]
    for client in clients[:1000]:
        client.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: x\r\n")
    server.wait_for(server.send("a@example.test")["id"], "relayed")
    for client in clients:
        client.close()


@scenario
def a_locked_database_causes_no_duplicates(directory):
    """A delivery whose result cannot be recorded for now is not sent again, or cut off."""
    relay = Relay(lambda stage, *_: time.sleep(2) if stage == "content" else None)
    server = Server(directory, relay)
    sent = server.send("a@example.test")
    wait_until(lambda: relay.attempts, "sending to start")
    other = sqlite3.connect(server.dir / "data" / "mailerr.sqlite", isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    # Longer than anything waits for the lock.
    time.sleep(13)
    other.execute("ROLLBACK")
    assert server.wait_for(sent["id"], "relayed")["attempts"] == 1
    assert server.process.poll() is None and "locked" in server.logs()
    assert len(relay.messages) == 1


@scenario
def one_app_cannot_fill_the_queue(directory):
    server = Server(directory, Relay(), extra="limits:\n  max_queued_per_app: 2\n")
    server.command("pause")
    server.send("a@example.test", "b@example.test")
    body = {"from": "a@shop.test", "to": ["c@example.test"], "text": "t"}
    status, result = server.request("POST", "/v1/messages", body)
    assert status == 429 and result["error"]["code"] == "queue_full", result
    body["from"] = "a@other.test"
    assert server.request("POST", "/v1/messages", body, key="other")[0] == 202


@scenario
def storage_is_limited(directory):
    hook = Receiver(SECRET)
    relay = Relay()
    server = Server(directory, relay, hook, smtp="  max_stored_mb: 1\n")
    server.deliver("a@example.test", ["reply-1@in.shop.test"], b"Subject: x\r\n\r\n" + b"a\r\n" * 400_000)
    client = Raw(server)
    client.say("EHLO x.test")
    client.say("MAIL FROM:<>")
    assert client.say("RCPT TO:<reply-1@in.shop.test>").startswith("452"), "full, but only for now"
    # Bounces are not kept, so they still get in.
    server.wait_for(server.send("gone@example.test")["id"], "relayed")
    assert client.say(f"RCPT TO:<{relay.messages[-1][0]}>").startswith("250")
    # The app knows about the old message, so that one makes room.
    wait_until(lambda: client.say("RCPT TO:<reply-1@in.shop.test>").startswith("250"), "room", 15)
    # Sending goes on.
    server.wait_for(server.send("a@example.test")["id"], "relayed")


def report(action, status, text):
    return (f"From: MAILER-DAEMON@example.test\r\nSubject: Undelivered\r\nAuto-Submitted: auto-replied\r\n"
            f"Content-Type: multipart/report; report-type=delivery-status; boundary=x\r\n\r\n"
            f"--x\r\n\r\nSorry\r\n--x\r\nContent-Type: message/delivery-status\r\n\r\n"
            f"Reporting-MTA: dns; mx.example.test\r\n\r\nFinal-Recipient: rfc822; x@example.test\r\n"
            f"Action: {action}\r\nStatus: {status}\r\nDiagnostic-Code: smtp; {text}\r\n--x--\r\n").encode()


@scenario
def bounces(directory):
    relay = Relay(lambda *step: "451 Greylisted" if step == ("rcpt", "gone@example.test", 1) else None)
    senders = []
    script = relay.script
    relay.script = lambda stage, address, attempt: (
        senders.append(address) if stage == "mail" else script(stage, address, attempt))
    hook = Receiver(SECRET)
    server = Server(directory, relay, hook, smtp="")
    names = ["gone", "full", "odd", "away", "late"]
    sent = server.send(*[f"{name}@example.test" for name in names])
    for index in range(len(names)):
        server.wait_for(sent["id"], "relayed", index)
    paths = {to.split("@")[0]: sender for sender, to, _ in relay.messages}
    assert len(set(paths.values())) == 5 and senders.count(paths["gone"]) == 2, senders
    assert all(path.endswith("@bounces.shop.test") for path in paths.values()), paths
    assert b"From: <news@shop.test>" in relay.messages[0][2]

    server.deliver("", [paths["late"]], report("delayed", "4.4.1", "still trying"))
    server.deliver("", [paths["away"]], b"Subject: Away\r\nAuto-Submitted: auto-replied\r\n\r\nHi\r\n")
    server.deliver("", [paths["odd"]], b"Subject: Returned mail\r\n\r\nNope\r\n")
    server.deliver("", [paths["full"]], report("failed", "4.2.2", "452 4.2.2 Mailbox full"))
    for _ in range(2):
        server.deliver("", [paths["gone"].upper()], report("failed", "5.0.0", "550 5.1.1 No such user"))
    bounced = wait_until(lambda: len(f := [e["data"] for e in list(hook.events)
                                          if e["type"] == "message.bounced"]) == 3 and f, "bounces")
    kinds = {data["recipient"].split("@")[0]: data["bounce"]["type"] for data in bounced}
    assert kinds == {"gone": "hard", "full": "soft", "odd": "unknown"}, kinds
    status = server.recipient(sent["id"])
    assert status["status"] == "bounced" and status["response"]["enhanced_code"] == "5.1.1", status
    for name in ("away", "late"):
        assert server.recipient(sent["id"], names.index(name))["status"] == "relayed"

    # Only the address that does not exist gets no more mail, and only from this app.
    again = server.send("Gone@example.test", "full@example.test")
    assert server.recipient(again["id"])["status"] == "suppressed"
    server.wait_for(again["id"], "relayed", 1)
    wait_until(lambda: "suppressed" in hook.kinds("Gone@example.test"), "the event")
    listed = server.request("GET", "/v1/suppressions")[1]["suppressions"]
    assert [entry["email"] for entry in listed] == ["gone@example.test"], listed
    assert server.request("GET", "/v1/suppressions", key="other")[1] == {"suppressions": []}
    assert server.request("DELETE", "/v1/suppressions/gone@example.test", key="other")[0] == 404
    assert server.request("DELETE", "/v1/suppressions/gone%40example.test") == (204, b"")
    server.wait_for(server.send("gone@example.test")["id"], "relayed")
    assert "gone@" not in server.command("suppressions")

    # Return addresses still work after a restart, and only the real ones.
    server.kill()
    server.start()
    path = next(s for s, to, _ in relay.messages[::-1] if to == "gone@example.test")
    local, domain = path.split("@")
    changed = local[:-1] + ("0" if local[-1] != "0" else "1")
    for wrong in (f"{changed}@{domain}", f"{local[:-4]}@{domain}"):
        try:
            server.deliver("", [wrong], report("failed", "5.1.1", "550 5.1.1 No"))
            raise AssertionError(f"{wrong} was accepted")
        except smtplib.SMTPRecipientsRefused:
            pass
    server.deliver("", [path], report("failed", "5.1.1", "550 5.1.1 No"))
    assert "gone@example.test" in server.command("suppressions")
    server.command("unsuppress", "shop", "gone@example.test")
    server.command("unsuppress", "shop", "gone@example.test", ok=False)


@scenario
def killed_while_receiving(directory):
    """What was acknowledged is kept, and what was not is refused, so that the sender repeats it."""
    hook = Receiver(SECRET, lambda *_: 200 if ready.is_set() else 500)
    ready = threading.Event()
    server = Server(directory, Relay(), hook, smtp="")
    server.deliver("a@example.test", ["reply-1@in.shop.test"], b"Subject: one\r\n\r\nHi\r\n")
    client = Raw(server)
    client.start()
    client.say("DATA")
    client.socket.sendall(b"Subject: two\r\n\r\nHi\r\n")
    server.kill()
    try:
        assert not client.answer()
    except OSError:
        pass
    ready.set()
    server.start()
    wait_until(lambda: received(hook), "the event")
    time.sleep(0.5)
    assert [data["subject"] for data in received(hook)] == ["one"]
    # A stop does not wait for clients that are idle, and tells them.
    client = Raw(server)
    started = time.monotonic()
    server.terminate()
    assert client.answer().startswith("421") and time.monotonic() - started < 5


@scenario
def receives_over_tls(directory):
    base, hook = pathlib.Path(directory), Receiver(SECRET)
    certificates(base)
    server = Server(directory, Relay(), hook,
                    smtp="  certificate_file: cert.pem\n  private_key_file: key.pem\n")
    context = ssl.create_default_context(cafile=str(base / "ca.pem"))
    # Newer versions of Python want more from a certificate than the test one has.
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    with smtplib.SMTP("localhost", server.smtp_port, "mx.example.test", 15) as client:
        client.starttls(context=context)
        client.ehlo()
        assert not client.has_extn("starttls")
        client.sendmail("a@example.test", ["reply-1@in.shop.test"], b"Subject: x\r\n\r\nHi\r\n")
    data = wait_until(lambda: received(hook), "the event")[0]
    assert data["client"]["tls"] is True
    assert b" with ESMTPS;" in server.request("GET", f"/v1/inbound/{data['id']}/raw")[1]

    # Commands sent before encryption must not count after it.
    client = Raw(server)
    client.say("EHLO x.test")
    client.socket.sendall(b"STARTTLS\r\nMAIL FROM:<evil@example.test>\r\n")
    assert client.answer().startswith("501") and not client.answer()


def run(function):
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="mailerr-e2e-") as directory:
        try:
            function(directory)
            problem = None
        except Exception:
            problem = traceback.format_exc()
            for log in pathlib.Path(directory).rglob("log"):
                problem += f"\n--- {log}\n" + "\n".join(log.read_text().splitlines()[-25:])
        finally:
            subprocess.run(["pkill", "-9", "-f", directory], check=False)
    print(f"{'FAIL' if problem else 'ok  '} {function.__name__} ({time.monotonic() - started:.1f}s)")
    return function.__name__, problem


def main():
    global BINARY
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="target/debug/mailerr")
    parser.add_argument("only", nargs="*", help="names of scenarios to run")
    options = parser.parse_args()
    BINARY = str(pathlib.Path(options.binary).resolve())
    # Some scenarios open many connections, on both sides.
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (4096, hard))
    chosen = [s for s in SCENARIOS if not options.only or s.__name__ in options.only]
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        failures = [(name, problem) for name, problem in pool.map(run, chosen) if problem]
    for name, problem in failures:
        print(f"\n=== {name}\n{problem}")
    print(f"\n{len(chosen) - len(failures)} of {len(chosen)} scenarios passed")
    sys.exit(bool(failures) or not chosen)


if __name__ == "__main__":
    main()
