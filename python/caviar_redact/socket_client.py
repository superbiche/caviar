# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""Keyless, deadline-bounded Unix socket transport; no automatic replay."""
import hashlib
import math
import os
from pathlib import Path
import re
import selectors
import socket
import stat
import struct
import threading
import time
from types import MappingProxyType
import uuid

from .client import (CaviarError, REQUEST_CAP, RESPONSE_CAP, _decode, _domain,
                     _encode, _manifest_identity, _remaining)

PROFILE = "egress-socket-1"
CODES = frozenset(("key_missing", "key_invalid", "unavailable", "artifact",
                   "rules_mismatch", "busy", "deadline", "worker_failure",
                   "core_failure", "protocol", "request_too_large",
                   "response_too_large", "closed", "invalid_timeout",
                   "invalid_deadline", "invalid_socket_path", "unsupported_value",
                   "forked_client", "invalid_size", "invalid_acquire_timeout"))

REMOTE_CODES = frozenset(("key_missing", "key_invalid", "unavailable", "artifact",
                          "rules_mismatch", "busy", "deadline", "worker_failure",
                          "core_failure", "protocol", "request_too_large",
                          "response_too_large", "unsupported_value"))


def _manifest():
    try:
        path = Path(__file__).resolve().parent / "_bin" / "manifest.json"
        if path.is_symlink() or not 0 < path.stat().st_size <= 16384:
            raise CaviarError("artifact")
        manifest = _decode(path.read_bytes())
        _manifest_identity(manifest)
        return manifest
    except (OSError, TypeError, ValueError, CaviarError):
        raise CaviarError("artifact") from None


def expected_identity():
    """Read-only packaged socket identity, independent of a running service."""
    identity = _manifest()["identity"]
    return MappingProxyType({k: identity[k] for k in ("release", "rules", "source", "corpus")})


def expected_rule_profile(name="full-1"):
    """Read-only profile digest for verdict-cache binding, not key/generation binding."""
    manifest = _manifest()
    if type(name) is not str or name not in manifest.get("rule_profiles", {}):
        raise CaviarError("rules_mismatch")
    digest = manifest["rule_profiles"][name]
    if type(digest) is not str or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise CaviarError("artifact")
    return MappingProxyType({"name": name, "digest": digest})


def server_binary():
    """Verify the packaged executable before returning its absolute test-server path."""
    manifest = _manifest()
    path = Path(__file__).resolve().parent / "_bin" / "caviar-redact-worker"
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111
                or info.st_size != manifest["size"] or not 0 < info.st_size <= 32 << 20):
            raise CaviarError("artifact")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            while part := stream.read(65536):
                digest.update(part)
        if digest.hexdigest() != manifest["sha256"]:
            raise CaviarError("artifact")
    except (OSError, KeyError, TypeError, ValueError):
        raise CaviarError("artifact") from None
    return str(path)


def max_value_bytes():
    """Maximum canonical UTF-8 JSON value bytes inside a socket filter envelope."""
    envelope = {"kind": "filter", "connection": "0" * 32, "generation": "0" * 32,
                "id": "9" * 20, "budget_ms": 7500, "mode": "value", "value": None}
    return REQUEST_CAP - (len(_encode(envelope)) - 8 - len(b"null"))


def _timeout(value):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 8:
        raise CaviarError("invalid_timeout")
    return float(value)


def _path(path):
    if path is None:
        runtime = os.environ.get("XDG_RUNTIME_DIR")
        if runtime is None:
            runtime = f"/run/user/{os.geteuid()}"
        path = str(Path(runtime) / "caviar" / "egress.sock") if runtime else ""
    if type(path) is not str or not path or not os.path.isabs(path) or "\x00" in path or any(p in (".", "..") for p in path.split("/")):
        raise CaviarError("invalid_socket_path")
    # Linux sockaddr_un.sun_path includes the terminating zero.
    try:
        if len(path.encode("utf-8", "strict")) >= 108:
            raise CaviarError("invalid_socket_path")
    except UnicodeError:
        raise CaviarError("invalid_socket_path") from None
    return path


def _check_endpoint(path):
    try:
        current = Path("/")
        for part in Path(path).parts[1:]:
            if part in (".", ".."):
                raise CaviarError("invalid_socket_path")
            current /= part
            if current.is_symlink():
                raise CaviarError("invalid_socket_path")
        parent, endpoint = Path(path).parent.stat(), Path(path).lstat()
        if (parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700
                or endpoint.st_uid != os.geteuid() or not stat.S_ISSOCK(endpoint.st_mode)
                or stat.S_IMODE(endpoint.st_mode) != 0o600):
            raise CaviarError("invalid_socket_path")
    except OSError:
        raise CaviarError("unavailable") from None


def _exact(value, names):
    return type(value) is dict and set(value) == set(names)


class SocketClient:
    """One serial connection; calling close cancels a call, never the service."""

    def __init__(self, path=None, *, timeout=8.0, rule_profile="full-1"):
        self._path = _path(path)
        self._timeout = _timeout(timeout)
        if rule_profile not in ("full-1", "fast-1"):
            raise CaviarError("rules_mismatch")
        self._profile_name = rule_profile
        self._pid = os.getpid()
        self._closed = False
        self._lock = threading.Lock()  # Held by a call for as long as it uses the socket.
        # Held only to shut the descriptor down or to close it, so that a shutdown
        # never reaches a reused number. Reentrant: a signal handler may close().
        self._guard = threading.RLock()
        self._sock = None
        self._identity = self._generation = self._key_scope = None
        self._seq = 0
        self._rule_profile = None

    @property
    def identity(self):
        return None if self._identity is None else MappingProxyType(dict(self._identity))

    @property
    def generation(self):
        return self._generation

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _shutdown(self):
        """End both directions of the socket and keep its descriptor open.

        The hang-up is a level, not an event: a selector reports it whether the
        call registers or waits before or after it, for reading and for writing.
        """
        with self._guard:
            if self._sock is not None:
                try:
                    self._sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def _drop(self):
        with self._guard:
            self._shutdown()
            sock, self._sock = self._sock, None
            if sock is not None:
                sock.close()
        self._identity = self._generation = self._key_scope = None

    def close(self):
        self._closed = True
        # shutdown would also affect the parent's shared socket after fork.
        if self._pid != os.getpid():
            if self._sock is not None:
                self._sock.close()
                self._sock = None
            return
        self._shutdown()
        self._drop_idle()

    def _drop_idle(self):
        """Drop the socket of a closed client, unless a call still uses it.

        A descriptor closed under a selector leaves it silently: the hang-up is
        lost and the call sleeps until its deadline. So an active call keeps the
        descriptor and comes back here once it has released the lock.
        """
        if self._lock.acquire(blocking=False):
            try:
                self._drop()
            finally:
                self._lock.release()

    def _wait(self, sock, event, deadline):
        with selectors.DefaultSelector() as selector:
            selector.register(sock, event)
            if not selector.select(_remaining(deadline)):
                raise CaviarError("deadline")

    def _exchange(self, message, deadline, cap=RESPONSE_CAP, *, encoded=None):
        sock = self._sock
        frame = memoryview(_encode(message, deadline) if encoded is None else encoded)
        while frame:
            self._wait(sock, selectors.EVENT_WRITE, deadline)
            try:
                # close() may have shut the socket down: an error, never SIGPIPE.
                n = sock.send(frame, socket.MSG_NOSIGNAL)
            except BlockingIOError:
                continue
            if n <= 0:
                raise CaviarError("worker_failure")
            frame = frame[n:]
        def read(n):
            result = bytearray()
            while len(result) < n:
                self._wait(sock, selectors.EVENT_READ, deadline)
                try:
                    part = sock.recv(n - len(result))
                except BlockingIOError:
                    continue
                if not part:
                    raise CaviarError("worker_failure")
                result.extend(part)
            return bytes(result)
        size = struct.unpack(">Q", read(8))[0]
        if size == 0:
            raise CaviarError("protocol")
        if size > cap:
            raise CaviarError("response_too_large")
        return _decode(read(size), deadline)

    def _start(self, deadline):
        manifest = _manifest()
        expected = dict(expected_identity())
        try:
            profiles = manifest["rule_profiles"]
            if self._profile_name not in profiles:
                raise CaviarError("rules_mismatch")
            selected = {"name": self._profile_name, "digest": profiles[self._profile_name]}
            if re.fullmatch(r"[0-9a-f]{64}", selected["digest"]) is None:
                raise CaviarError("artifact")
        except (KeyError, TypeError):
            raise CaviarError("artifact") from None
        _check_endpoint(self._path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock = sock
        # close() marks the client closed, then shuts down the socket it finds. One
        # that ran before the line above found none; one that ran before connect
        # shut down a socket without a peer. The two checks see them.
        if self._closed:
            raise CaviarError("closed")
        sock.settimeout(_remaining(deadline))
        sock.connect(self._path)
        if self._closed:
            raise CaviarError("closed")
        peer = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if peer[1] != os.geteuid():
            raise CaviarError("unavailable")
        sock.setblocking(False)
        self._connection = uuid.uuid4().hex
        reply = self._exchange({"kind": "init", "profile": PROFILE,
                                "connection": self._connection, "identity": expected,
                                "rule_profile": selected}, deadline, 16384)
        if _exact(reply, ("kind", "profile", "connection", "code")) and reply["kind"] == "error":
            if reply["profile"] != PROFILE or reply["connection"] != self._connection:
                raise CaviarError("protocol")
            raise CaviarError(reply["code"] if type(reply["code"]) is str and reply["code"] in REMOTE_CODES else "protocol")
        if (not _exact(reply, ("kind", "profile", "connection", "generation", "identity", "rule_profile", "key_scope"))
                or reply["kind"] != "ready" or reply["profile"] != PROFILE
                or reply["connection"] != self._connection
                or type(reply["generation"]) is not str
                or re.fullmatch(r"[0-9a-f]{32}", reply["generation"]) is None):
            raise CaviarError("protocol")
        if reply["identity"] != expected or reply["rule_profile"] != selected:
            raise CaviarError("rules_mismatch")
        scope = reply["key_scope"]
        if (not _exact(scope, ("domain", "epoch")) or any(type(v) is not str
                or re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", v) is None for v in scope.values())):
            raise CaviarError("protocol")
        self._identity, self._generation, self._key_scope = expected, reply["generation"], scope
        self._rule_profile = selected
        self._seq = 0

    def _call(self, mode, value=None, deadline=None, *, details=False):
        started = time.monotonic()
        if self._pid != os.getpid():
            raise CaviarError("forked_client")
        if self._closed:
            raise CaviarError("closed")
        if deadline is not None and (type(deadline) not in (int, float) or not math.isfinite(deadline)):
            raise CaviarError("invalid_deadline")
        cutoff = min(started + (min(self._timeout, 3) if mode == "health" else self._timeout),
                     deadline if deadline is not None else float("inf"))
        _remaining(cutoff)
        if not self._lock.acquire(blocking=False):
            raise CaviarError("closed" if self._closed else "busy")
        submitted = False
        initialized = self._sock is not None
        try:
            if self._closed:
                raise CaviarError("closed")
            if mode == "text" and type(value) is not str:
                raise CaviarError("unsupported_value")
            if mode != "health":
                _domain(value, deadline=cutoff)
            if self._sock is None:
                self._start(cutoff)
            initialized = True
            if self._closed:
                raise CaviarError("closed")
            self._seq += 1
            if self._seq >= 10**20:
                raise CaviarError("protocol")
            base = {"connection": self._connection, "generation": self._generation, "id": str(self._seq)}
            request = dict(base, kind="health" if mode == "health" else "filter",
                           budget_ms=min(7500, int(_remaining(cutoff) * 1000)))
            if request["budget_ms"] < 1:
                raise CaviarError("deadline")
            if mode != "health":
                request.update(mode=mode, **{mode: value})
            frame = _encode(request, cutoff)  # Snapshot once; refuse before any possible submission.
            submitted = mode != "health"
            reply = self._exchange(request, cutoff, 16384 if mode == "health" else RESPONSE_CAP, encoded=frame)
            if type(reply) is not dict or any(reply.get(k) != v for k, v in base.items()):
                raise CaviarError("protocol")
            if _exact(reply, (*base, "kind", "code")) and reply["kind"] == "error":
                code = reply["code"]
                raise CaviarError(code if type(code) is str and code in REMOTE_CODES else "protocol")
            if mode == "health":
                live, configured = reply.get("live_workers"), reply.get("workers")
                if (not _exact(reply, (*base, "kind", "status", "identity", "rule_profile", "key_scope", "live_workers", "workers"))
                        or type(live) is not int or type(configured) is not int
                        or not 1 <= configured <= 32 or not 0 <= live <= configured
                        or reply["kind"] != "health" or reply["status"] != ("ready" if live == configured else "degraded")
                        or reply["identity"] != self._identity or reply["key_scope"] != self._key_scope
                        or reply["rule_profile"] != self._rule_profile):
                    raise CaviarError("protocol")
                if live == 0:
                    raise CaviarError("unavailable")
                _remaining(cutoff)
                if self._closed:
                    raise CaviarError("closed")
                return self.identity
            if (not _exact(reply, (*base, "kind", "result", "hits", "findings", "findings_omitted"))
                    or reply["kind"] != "result" or (mode == "text" and type(reply["result"]) is not str)
                    or type(reply["hits"]) is not list or type(reply["findings"]) is not list
                    or type(reply["findings_omitted"]) is not int or reply["findings_omitted"] < 0):
                raise CaviarError("protocol")
            # _decode validated the complete response domain, including result, once.
            counts = {}
            for hit in reply["hits"]:
                _remaining(cutoff)
                if (not _exact(hit, ("rule", "count")) or type(hit["rule"]) is not str
                        or re.fullmatch(r"[a-z0-9-]{1,80}", hit["rule"]) is None
                        or type(hit["count"]) is not int or not 1 <= hit["count"] <= REQUEST_CAP
                        or hit["rule"] in counts):
                    raise CaviarError("protocol")
                counts[hit["rule"]] = hit["count"]
            if len(reply["findings"]) > 1024 or len(_encode({"findings": reply["findings"]}, cutoff)) - 8 > 65536:
                raise CaviarError("protocol")
            seen = set()
            reported = 0
            per_rule = {}
            for finding in reply["findings"]:
                _remaining(cutoff)
                if (not _exact(finding, ("rule", "fingerprint", "count"))
                        or type(finding["rule"]) is not str or re.fullmatch(r"[a-z0-9-]{1,80}", finding["rule"]) is None
                        or type(finding["fingerprint"]) is not str
                        or re.fullmatch(r"hmac-sha256:v1:[0-9a-f]{64}", finding["fingerprint"]) is None
                        or type(finding["count"]) is not int or finding["count"] < 1
                        or finding["rule"] not in counts
                        or (finding["rule"], finding["fingerprint"]) in seen):
                    raise CaviarError("protocol")
                seen.add((finding["rule"], finding["fingerprint"]))
                reported += finding["count"]
                per_rule[finding["rule"]] = per_rule.get(finding["rule"], 0) + finding["count"]
                if per_rule[finding["rule"]] > counts[finding["rule"]]:
                    raise CaviarError("protocol")
            if reported + reply["findings_omitted"] != sum(counts.values()):
                raise CaviarError("protocol")
            _remaining(cutoff)
            if self._closed:
                raise CaviarError("closed")
            if details:
                return reply["result"], reply["hits"], {"identity": dict(self._identity),
                        "rule_profile": dict(self._rule_profile), "key_scope": dict(self._key_scope),
                        "findings": reply["findings"], "findings_omitted": reply["findings_omitted"]}
            return reply["result"], reply["hits"]
        except CaviarError as error:
            self._drop()
            if self._closed:
                raise CaviarError("closed") from None
            if not initialized and error.code in ("deadline", "worker_failure"):
                raise CaviarError("unavailable") from None
            raise
        except (OSError, ValueError, TypeError):
            self._drop()
            raise CaviarError("closed" if self._closed else "worker_failure" if submitted else "unavailable") from None
        except BaseException:
            # An interrupted exchange leaves a partial frame: never reuse it.
            self._drop()
            raise
        finally:
            self._lock.release()
            # A close() during this call left the socket to it.
            if self._closed:
                self._drop_idle()

    def string(self, text, *, deadline=None):
        return self._call("text", text, deadline)

    def value(self, value, *, deadline=None):
        return self._call("value", value, deadline)

    def health(self, *, deadline=None):
        return self._call("health", deadline=deadline)

    def filter_or_original(self, value, *, mode="text", writer=None, store_source=None,
                           subject=None, deadline=None, exposure="unknown"):
        from .policy import filter_or_original
        return filter_or_original(self, value, mode=mode, writer=writer,
                                  store_source=store_source, subject=subject,
                                  deadline=deadline, exposure=exposure)
