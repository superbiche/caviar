# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Transport unit peers only; the real service/installed campaign remains mandatory."""
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest import mock

from caviar_redact import Client, CaviarError, max_value_bytes
from caviar_redact import socket_client as transport

IDENTITY = {"release": "0.5.1", "rules": "redact-v8", "source": "a" * 40, "corpus": "b" * 64}
RULE_PROFILE = {"name": "full-1", "digest": "c" * 64}
MANIFEST = {"rule_profiles": {"full-1": RULE_PROFILE["digest"]}}


def read(peer):
    def exact(n):
        result = b""
        while len(result) < n:
            chunk = peer.recv(n - len(result))
            if not chunk:
                raise EOFError
            result += chunk
        return result
    size = struct.unpack(">Q", exact(8))[0]
    if size > 2 << 20:
        raise ValueError("test peer cap")
    return json.loads(exact(size))


def write(peer, value):
    raw = json.dumps(value).encode()
    peer.sendall(struct.pack(">Q", len(raw)) + raw)


def socket_directory():
    """A private scratch directory for test sockets: /tmp, whatever TMPDIR says.

    The commit gate points TMPDIR inside the checkout, and Linux limits a socket
    path to 107 bytes, so the checkout's path must not reach these sockets.
    """
    return tempfile.TemporaryDirectory(prefix="caviar-sock-", dir="/tmp")


class Peer:
    def __init__(self, action=None):
        self.tmp = socket_directory()
        self.path = str(Path(self.tmp.name) / "egress.sock")
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        os.chmod(self.path, 0o600)
        self.listener.listen(1)
        self.listener.settimeout(1)
        self.action = action
        self.seen = []
        self.errors = []
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        try:
            with self.listener.accept()[0] as peer:
                peer.settimeout(1)
                init = read(peer)
                self.seen.append(init)
                ready = dict(kind="ready", profile=transport.PROFILE, connection=init["connection"],
                             generation="d" * 32, identity=IDENTITY, rule_profile=RULE_PROFILE,
                             key_scope={"domain": "test", "epoch": "one"})
                if self.action == "identity":
                    ready["identity"] = dict(IDENTITY, source="e" * 40)
                write(peer, ready)
                if self.action == "identity":
                    return
                while True:
                    request = read(peer)
                    self.seen.append(request)
                    base = {k: request[k] for k in ("connection", "generation", "id")}
                    if self.action == "drop":
                        return
                    if self.action == "slow":
                        time.sleep(.15)
                        return
                    if self.action == "busy":
                        write(peer, dict(base, kind="error", code="busy"))
                        return
                    if request["kind"] == "health":
                        reply = dict(base, kind="health", status="ready", identity=IDENTITY,
                                     rule_profile=RULE_PROFILE, key_scope=ready["key_scope"], live_workers=2, workers=2)
                        if self.action == "health_profile":
                            reply["rule_profile"] = dict(RULE_PROFILE, digest="f" * 64)
                        if self.action == "health_zero":
                            reply.update(status="degraded", live_workers=0)
                        if self.action == "health_partial":
                            reply.update(status="degraded", live_workers=1)
                        if self.action == "health_count":
                            reply["live_workers"] = True
                        if self.action == "health_status":
                            reply.update(live_workers=1)
                    else:
                        reply = dict(base, kind="result", result=request[request["mode"]],
                                     hits=[], findings=[], findings_omitted=0)
                    write(peer, reply)
        except (EOFError, BrokenPipeError, ConnectionResetError):
            pass
        except Exception as error:
            self.errors.append(type(error).__name__)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.thread.join(2)
        self.listener.close()
        self.tmp.cleanup()
        if self.thread.is_alive() or self.errors:
            raise AssertionError("test peer did not settle cleanly")


class SocketClientTests(unittest.TestCase):
    def setUp(self):
        self.patches = [mock.patch.object(transport, "_manifest", return_value=MANIFEST),
                        mock.patch.object(transport, "expected_identity", return_value=IDENTITY)]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)

    def code(self, expected, action):
        with self.assertRaises(CaviarError) as raised:
            action()
        self.assertEqual(raised.exception.code, expected)
        self.assertEqual(str(raised.exception), expected)

    def test_one_connection_and_no_key_fields(self):
        with Peer() as peer, Client.from_socket(peer.path) as client:
            self.assertEqual(client.health(), IDENTITY)
            self.assertEqual(client.string("ordinary sentence"), ("ordinary sentence", []))
            value = {"n": 2**150, "a": [True, None, "é"]}
            self.assertEqual(client.value(value), (value, []))
            self.assertEqual([v["id"] for v in peer.seen[1:]], ["1", "2", "3"])
            self.assertEqual(set(peer.seen[0]), {"kind", "profile", "connection", "identity", "rule_profile"})
            with self.assertRaises(TypeError):
                client.identity["rules"] = "other"

    def test_identity_refusal_happens_before_filter(self):
        with Peer("identity") as peer, Client.from_socket(peer.path) as client:
            self.code("rules_mismatch", lambda: client.string("ordinary"))
            self.assertEqual(len(peer.seen), 1)

    def test_disconnection_after_submission_is_not_retryable(self):
        with Peer("drop") as peer, Client.from_socket(peer.path) as client:
            self.code("worker_failure", lambda: client.string("ordinary"))
            self.assertEqual(len(peer.seen), 2)

    def test_explicit_busy_does_not_replay(self):
        with Peer("busy") as peer, Client.from_socket(peer.path) as client:
            self.code("busy", lambda: client.string("ordinary"))
            self.assertEqual(len(peer.seen), 2)

    def test_absolute_call_deadline_clips_reused_client_timeout(self):
        with Peer("slow") as peer, Client.from_socket(peer.path, timeout=8) as client:
            client_deadline = time.monotonic() + .08
            self.code("deadline", lambda: client.string("ordinary", deadline=client_deadline))
            self.assertLess(time.monotonic() - client_deadline, .08)

    def test_health_validates_profile(self):
        with Peer("health_profile") as peer, Client.from_socket(peer.path) as client:
            self.code("protocol", client.health)

    def test_health_exposes_total_loss_without_gating_init(self):
        with Peer("health_zero") as peer, Client.from_socket(peer.path) as client:
            self.code("unavailable", client.health)
            self.assertEqual([v["kind"] for v in peer.seen], ["init", "health"])
        with Peer("health_partial") as peer, Client.from_socket(peer.path) as client:
            self.assertEqual(client.health(), IDENTITY)
        for action in ("health_count", "health_status"):
            with self.subTest(action=action), Peer(action) as peer, Client.from_socket(peer.path) as client:
                self.code("protocol", client.health)

    def test_missing_endpoint_fast_and_closed(self):
        with socket_directory() as directory:
            client = Client.from_socket(str(Path(directory) / "missing.sock"))
            start = time.monotonic()
            self.code("unavailable", lambda: client.string("ordinary"))
            self.assertLess(time.monotonic() - start, .2)
            client.close()
            self.code("closed", lambda: client.string("ordinary"))

    def test_expired_and_invalid_deadlines_never_submit(self):
        client = Client.from_socket("/not-present.sock")
        for value in (float("nan"), "tomorrow", True):
            self.code("invalid_deadline", lambda: client.string("ordinary", deadline=value))
        self.code("deadline", lambda: client.string("ordinary", deadline=time.monotonic() - 1))

    def test_unsafe_permissions_refuse_before_connect(self):
        with socket_directory() as directory:
            path = str(Path(directory) / "unsafe.sock")
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(path)
                os.chmod(path, 0o666)
                client = Client.from_socket(path)
                self.code("invalid_socket_path", lambda: client.string("ordinary"))
                client.close()

    def test_sockets_bind_outside_a_long_tmpdir(self):
        # The commit gate points TMPDIR inside the checkout. A checkout path over
        # 60 characters put these sockets past Linux's 107-byte limit (#2549).
        with tempfile.TemporaryDirectory(dir="/tmp") as base:
            deep = Path(base) / ("d" * 110)
            deep.mkdir()
            with mock.patch.object(tempfile, "tempdir", str(deep)):
                with Peer() as peer, Client.from_socket(peer.path) as client:
                    self.assertEqual(client.health(), IDENTITY)
                self.test_missing_endpoint_fast_and_closed()
                self.test_unsafe_permissions_refuse_before_connect()

    def test_sizing_matches_worst_envelope(self):
        n = max_value_bytes()
        # A JSON string of n encoded bytes occupies exactly that advertised budget.
        value = "a" * (n - 2)
        envelope = dict(kind="filter", connection="0" * 32, generation="0" * 32,
                        id="9" * 20, budget_ms=7500, mode="value", value=value)
        self.assertEqual(len(transport._encode(envelope)), (2 << 20) + 8)
        envelope["value"] += "a"
        self.code("request_too_large", lambda: transport._encode(envelope))


if __name__ == "__main__":
    unittest.main()
