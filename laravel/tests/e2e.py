#!/usr/bin/env python3
"""Sends mail from a Laravel application through the real mailerr binary to a scripted relay."""

import email
import email.policy
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))

import e2e  # noqa: E402


def laravel(server, **changes):
    message = {"endpoint": f"http://127.0.0.1:{server.port}", "key": server.keys["shop"],
               "from": "news@shop.test", "to": "ann@example.test", "bcc": "hidden@example.test",
               "message_id": "order.42@shop.test", **changes}
    result = subprocess.run(["php", ROOT / "laravel/tests/send.php"], input=json.dumps(message),
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)


def laravel_sends(directory):
    relay = e2e.Relay()
    server = e2e.Server(directory, relay)
    sent = laravel(server)
    assert sent.get("id", "").startswith("msg_"), sent
    for index in range(2):
        server.wait_for(sent["id"], "relayed", index)
    assert sorted(to for _, to, _ in relay.messages) == ["ann@example.test", "hidden@example.test"]
    for _, _, content in relay.messages:
        content = content if isinstance(content, bytes) else content.encode()
        assert b"hidden@" not in content
        message = email.message_from_bytes(content, policy=email.policy.default)
        assert message["from"].addresses[0].addr_spec == "news@shop.test"
        assert message["from"].addresses[0].display_name == 'Größe, "Shop"'
        assert message["subject"] == "Grüße" and message["message-id"] == "<order.42@shop.test>"
        assert "Grüße" in message.get_body().get_content()
        assert [part.get_content() for part in message.iter_attachments()] == [b"a\0b"]

    # The same message again, as a queue would do after a crash.
    assert laravel(server) == sent
    assert "sender_not_allowed" in laravel(server, **{"from": "ceo@other.test"})["error"]
    assert "401" in laravel(server, key="mk_wrong")["error"]
    assert len(relay.messages) == 2


if __name__ == "__main__":
    e2e.SCENARIOS[:] = [laravel_sends]
    e2e.main()
