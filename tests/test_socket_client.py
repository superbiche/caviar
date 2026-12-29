# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""Transport unit peers only; the real service/installed campaign remains mandatory."""
import gc
import json
import os
from pathlib import Path
import selectors
import signal
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from caviar_redact import Client, CaviarError, max_value_bytes
from caviar_redact import socket_client as transport

IDENTITY = {"release": "0.7.0", "rules": "redact-v13", "source": "a" * 40, "corpus": "b" * 64}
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
    peer.sendall(struct.pack(">Q", len(raw)) + raw, socket.MSG_NOSIGNAL)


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


class Service:
    """Accepts any number of connections, one after the other. On each it answers
    init and `answers` requests, sends `tail`, then stays connected without
    reading or writing until the test ends: only close() or a deadline can end
    the next call."""

    def __init__(self, answers=0, tail=b""):
        self.answers, self.tail = answers, tail
        self.tmp = socket_directory()
        self.path = str(Path(self.tmp.name) / "egress.sock")
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        os.chmod(self.path, 0o600)
        self.listener.listen(8)
        self.peers = []
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        while True:
            try:
                peer = self.listener.accept()[0]
            except OSError:
                return  # The test ended.
            self.peers.append(peer)
            try:
                init = read(peer)
                write(peer, dict(kind="ready", profile=transport.PROFILE, connection=init["connection"],
                                 generation="d" * 32, identity=IDENTITY, rule_profile=RULE_PROFILE,
                                 key_scope={"domain": "test", "epoch": "one"}))
                for _ in range(self.answers):
                    request = read(peer)
                    write(peer, dict({k: request[k] for k in ("connection", "generation", "id")},
                                     kind="result", result=request[request["mode"]],
                                     hits=[], findings=[], findings_omitted=0))
                # The client may be gone. Its SIGPIPE, which even an empty send
                # raises, would pass for one of the client's in this process.
                peer.sendall(self.tail, socket.MSG_NOSIGNAL)
            except (EOFError, OSError):
                pass  # The client closed first.

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.listener.shutdown(socket.SHUT_RDWR)
        self.thread.join(GUARD)
        self.listener.close()
        for peer in self.peers:
            peer.close()
        self.tmp.cleanup()
        if self.thread.is_alive():
            raise AssertionError("test service did not settle")


# The longest timeout the client accepts. No test measures it: `Waits` records
# how each wait ended, and a call that close() failed to wake ends by timeout.
CALL = 8
GUARD = 30  # Hang guard only.
READ, WRITE = selectors.EVENT_READ, selectors.EVENT_WRITE
LARGE = "ordinary sentence " * 60000  # More than the socket buffers hold.


class Waits:
    """Patches the client's selector: records what each wait returned ([] is a
    timeout) and runs `action` once, inside the call, at one step of the wait for
    `event`: before it registers, before it waits, or once the wait is over."""

    def __init__(self, step=None, event=None, action=None):
        self.step, self.event, self.action = step, event, action
        self.ended = []

    def at(self, step, event):
        if (step, event) == (self.step, self.event) and self.action is not None:
            action, self.action = self.action, None
            action()

    def patch(self):
        waits = self

        class Selector(selectors.DefaultSelector):
            def register(self, fileobj, events, data=None):
                waits.at("register", events)
                return super().register(fileobj, events, data)

            def select(self, timeout=None):
                (key,) = self.get_map().values()
                waits.at("select", key.events)
                ready = super().select(timeout)
                waits.ended.append(ready)
                waits.at("selected", key.events)
                return ready

        return mock.patch.object(transport.selectors, "DefaultSelector", Selector)


def elsewhere(action):
    """Run action to its end in another thread."""
    thread = threading.Thread(target=action, daemon=True)
    thread.start()
    thread.join(GUARD)
    if thread.is_alive():
        raise AssertionError("the other thread is stuck")


def outcome(action):
    try:
        return action()
    except CaviarError as error:
        return error.code


def descriptors():
    gc.collect()
    return len(os.listdir("/proc/self/fd"))


def blocked_in_epoll(thread):
    """Whether the kernel has the thread inside epoll_wait, on x86-64."""
    try:
        call = Path(f"/proc/self/task/{thread.native_id}/syscall").read_text().split()[0]
    except OSError:
        return False
    return call in ("232", "281")  # epoll_wait, epoll_pwait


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

    def test_close_wakes_a_call_at_every_step_of_its_wait(self):
        # close() runs to its end in another thread while the call is held at the
        # step, so its wake-up comes before the wait it must end (#3701).
        for step in ("register", "select", "selected"):
            for event, text in ((WRITE, LARGE), (READ, "ordinary sentence")):
                for started in (True, False):
                    if (step, event, started) == ("selected", READ, False):
                        continue  # Needs a reply to init: the wait would not be for close.
                    with self.subTest(step=step, event=event, started=started):
                        # Two bytes of a frame header end one wait and need the next one.
                        tail = b"\0\0" if step == "selected" else b""
                        with Service(answers=1, tail=tail) as service:
                            client = Client.from_socket(service.path, timeout=CALL)
                            if started:
                                client.string("ordinary sentence")
                            held = []
                            def close():
                                sock = client._sock
                                elsewhere(client.close)
                                held.append((sock, sock.fileno()))
                            waits = Waits(step, event, close)
                            with waits.patch():
                                self.code("closed", lambda: client.string(text))
                            self.assertIsNone(waits.action, "the call never reached the step")
                            self.assertTrue(all(waits.ended), "a wait ended by timeout")
                            ((sock, number),) = held
                            self.assertNotEqual(number, -1, "closed under the active call")
                            self.assertEqual(sock.fileno(), -1, "descriptor leaked")
                            self.assertIsNone(client._sock)
                            self.code("closed", lambda: client.string("ordinary sentence"))

    def test_close_wakes_a_call_blocked_in_the_kernel(self):
        for event, text in ((WRITE, LARGE), (READ, "ordinary sentence")):
            with self.subTest(event=event), Service(answers=1) as service:
                client = Client.from_socket(service.path, timeout=CALL)
                client.string("ordinary sentence")
                waits, results = Waits(), []
                with waits.patch():
                    thread = threading.Thread(
                        target=lambda: results.append(outcome(lambda: client.string(text))), daemon=True)
                    thread.start()
                    while thread.is_alive() and not blocked_in_epoll(thread):
                        time.sleep(.001)
                    client.close()
                    thread.join(GUARD)
                self.assertEqual(results, ["closed"])
                self.assertTrue(all(waits.ended), "a wait ended by timeout")
                self.assertIsNone(client._sock)

    def test_close_while_a_call_connects(self):
        # Before the call has a socket, before it connects and once it has.
        check, real = transport._check_endpoint, socket.socket
        for step in ("socket", "connect", "connected"):
            with self.subTest(step=step), Service() as service:
                client = Client.from_socket(service.path, timeout=CALL)
                made = []
                class Socket(real):
                    def connect(self, address):
                        made.append(self)
                        if step == "connect":
                            elsewhere(client.close)
                        super().connect(address)
                        if step == "connected":
                            elsewhere(client.close)
                def endpoint(path):
                    check(path)
                    if step == "socket":
                        elsewhere(client.close)
                waits = Waits()
                with waits.patch(), mock.patch.object(transport, "_check_endpoint", endpoint), \
                        mock.patch.object(transport.socket, "socket", Socket):
                    self.code("closed", lambda: client.string("ordinary sentence"))
                self.assertEqual(waits.ended, [], "a closed client used its connection")
                self.assertEqual(len(made), step != "socket")
                self.assertTrue(all(sock.fileno() == -1 for sock in made))
                self.assertIsNone(client._sock)

    def test_close_as_a_call_returns_disposes_of_its_socket(self):
        # The call has its result and still holds the lock: too late to cancel
        # it, and close() leaves the socket to it.
        with Service(answers=2) as service:
            client = Client.from_socket(service.path, timeout=CALL)
            client.string("ordinary sentence")
            sock, lock = client._sock, client._lock
            class ClosedBeforeRelease:
                acquire = staticmethod(lock.acquire)
                @staticmethod
                def release():
                    client._lock = lock
                    elsewhere(client.close)
                    lock.release()
            client._lock = ClosedBeforeRelease()
            self.assertEqual(client.string("ordinary sentence"), ("ordinary sentence", []))
            self.assertEqual(sock.fileno(), -1)
            self.assertIsNone(client._sock)

    def test_close_during_a_write_never_raises_sigpipe(self):
        # A command-line consumer may have restored SIGPIPE's default: death.
        received = []
        previous = signal.signal(signal.SIGPIPE, lambda *_: received.append("SIGPIPE"))
        try:
            with Service(answers=1) as service:
                client = Client.from_socket(service.path, timeout=CALL)
                client.string("ordinary sentence")
                with Waits("selected", WRITE, lambda: elsewhere(client.close)).patch():
                    self.code("closed", lambda: client.string("ordinary sentence"))
        finally:
            signal.signal(signal.SIGPIPE, previous)
        self.assertEqual(received, [])

    def test_only_close_reports_closed(self):
        # A deadline, a lost peer and an interruption keep their own error, drop
        # the socket and leave a client that connects again.
        def interrupt():
            raise KeyboardInterrupt
        def lose(service):
            service.peers[-1].shutdown(socket.SHUT_RDWR)
        with Service(answers=1) as service, Client.from_socket(service.path, timeout=CALL) as client:
            for error in ("deadline", "worker_failure", "interrupted"):
                with self.subTest(error=error):
                    self.assertEqual(client.string("ordinary sentence"), ("ordinary sentence", []))
                    sock = client._sock
                    if error == "deadline":
                        self.code(error, lambda: client.string("ordinary", deadline=time.monotonic() + .05))
                    elif error == "worker_failure":
                        with Waits("select", READ, lambda: lose(service)).patch():
                            self.code(error, lambda: client.string("ordinary"))
                    else:
                        with Waits("select", READ, interrupt).patch(), self.assertRaises(KeyboardInterrupt):
                            client.string("ordinary")
                    self.assertEqual(sock.fileno(), -1)
                    self.assertIsNone(client._sock)
            self.assertEqual(client.string("ordinary sentence"), ("ordinary sentence", []))

    def test_repeated_concurrent_close_under_load(self):
        # Nothing holds the threads: eight pairs race close() against a call, the
        # interpreter switches threads as often as it can, and each cycle has a
        # new client, a reused one or one that must reconnect.
        before = descriptors()
        waits, results, failures = Waits(), [], []
        def cycles():
            try:
                with Service(answers=1) as service:
                    for cycle in range(25):
                        client = Client.from_socket(service.path, timeout=CALL)
                        if cycle % 3:
                            client.string("ordinary sentence")
                        if cycle % 3 == 2:
                            service.peers[-1].shutdown(socket.SHUT_RDWR)
                            outcome(lambda: client.string("ordinary sentence"))
                        start = threading.Barrier(3)
                        def close():
                            start.wait(GUARD)
                            client.close()
                        closers = [threading.Thread(target=close, daemon=True) for _ in range(2)]
                        for closer in closers:
                            closer.start()
                        start.wait(GUARD)
                        # The service answers once per connection: a call can win once.
                        result = None
                        while result != "closed" and len(results) < 10000:
                            result = outcome(lambda: client.string("ordinary sentence"))
                            results.append(result)
                        for closer in closers:
                            closer.join(GUARD)
                        if client._sock is not None:
                            failures.append("descriptor kept")
            except BaseException as error:
                failures.append(repr(error))
        interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        try:
            with waits.patch():
                threads = [threading.Thread(target=cycles, daemon=True) for _ in range(8)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(GUARD * 4)
        finally:
            sys.setswitchinterval(interval)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(failures, [])
        self.assertEqual(results.count("closed"), 200)
        self.assertEqual([r for r in results if r not in ("closed", ("ordinary sentence", []))], [])
        self.assertTrue(all(waits.ended), "a wait ended by timeout")
        self.assertEqual(descriptors(), before)


if __name__ == "__main__":
    unittest.main()
