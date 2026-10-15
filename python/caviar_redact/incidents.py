# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Metadata-only, keyless CloudEvents spool; enqueue never waits for disk/network."""
from .socket_client import CODES
from . import spool
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import queue

import re
import threading
import time
import uuid

_QUEUE_EVENTS = 64

_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
_FINGERPRINT = re.compile(r"hmac-sha256:v1:[0-9a-f]{64}\Z")
_SIGNALS = frozenset(("sweep_none", "owner_missing", "subject_missing", "targeted_unavailable",
                      "job_failed", "distribution_unavailable", "registry_invalid", "retry_exhausted", "delivery_failed", "findings_omitted"))
_CONTEXT = frozenset(("tool", "hook", "session", "job", "target", "registry_digest"))


@dataclass(frozen=True)
class Delivery:
    event_id: str | None
    status: str


class IncidentWriter:
    """A bounded producer of shared segments; queued is not a durability receipt."""
    def __init__(self, *, consumer, instance, trust_domain, directory=None):
        if any(type(v) is not str or _TOKEN.fullmatch(v) is None
               for v in (consumer, instance, trust_domain)):
            raise ValueError("invalid incident configuration")
        self.consumer, self.instance, self.trust_domain = consumer, instance, trust_domain
        base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
        self.directory = Path(directory) if directory is not None else base / "caviar/incidents"
        if not self.directory.is_absolute():
            raise ValueError("invalid incident directory")
        self._pid = os.getpid()
        self._queue = queue.Queue(maxsize=_QUEUE_EVENTS)
        self._mutex = threading.Lock()
        self._bytes = 0
        self._closed = False
        self._thread = None
        self._failed = 0
        self._written = 0
        self._blocked_until = 0.0

    @property
    def health(self):
        # Counts do not identify caller data or imply hub acknowledgement.
        return {"written": self._written, "failed": self._failed}

    def emit(self, *, kind, failure_class, priority, store_source=None, subject=None,
             code=None, rule=None, fingerprint=None, count=1, identity=None,
             rule_profile=None, key_epoch=None, exposure="unknown", context=None,
             pass_number=1, findings_omitted=0, signal=None, observed_domain=None):
        """Only explicitly allowed metadata is inspected; payload values are never accepted."""
        if self._pid != os.getpid() or self._closed or time.monotonic() < self._blocked_until:
            return Delivery(None, "failed")
        try:
            if (type(kind) is not str or kind not in ("secret_observed", "redaction_failed", "boundary_unrewritable",
                             "incident_delivery_failed", "metadata_incomplete", "sweep_signal")
                    or (failure_class is not None and (type(failure_class) is not int or failure_class not in (1, 2, 3)))
                    or type(priority) is not int or priority not in (1, 2)
                    or type(pass_number) is not int or pass_number not in (1, 2)
                    or type(count) is not int or count < 1
                    or type(findings_omitted) is not int or findings_omitted < 0
                    or exposure not in ("local_only", "storage_seen", "unknown")):
                raise ValueError
            for token in (store_source, subject, code, rule, key_epoch, signal):
                if token is not None and (type(token) is not str or _TOKEN.fullmatch(token) is None):
                    raise ValueError
            if (code is not None and code not in CODES) or (signal is not None and signal not in _SIGNALS):
                raise ValueError
            if fingerprint is not None and (type(fingerprint) is not str or _FINGERPRINT.fullmatch(fingerprint) is None):
                raise ValueError
            safe_context = {}
            if observed_domain is not None and (type(observed_domain) is not str
                    or _TOKEN.fullmatch(observed_domain) is None):
                raise ValueError
            if context is not None:
                if type(context) is not dict or set(context) - _CONTEXT:
                    raise ValueError
                for k, v in context.items():
                    if type(v) is not str or _TOKEN.fullmatch(v) is None:
                        raise ValueError
                    safe_context[k] = v
            safe_identity = None
            if identity is not None:
                if type(identity) is not dict or set(identity) != {"release", "rules", "source", "corpus"}:
                    raise ValueError
                if any(type(v) is not str or _TOKEN.fullmatch(v) is None for v in identity.values()):
                    raise ValueError
                safe_identity = dict(identity)
            safe_profile = None
            if rule_profile is not None:
                if (type(rule_profile) is not dict or set(rule_profile) != {"name", "digest"}
                        or rule_profile["name"] not in ("full-1", "fast-1")
                        or type(rule_profile["digest"]) is not str
                        or re.fullmatch(r"[0-9a-f]{64}", rule_profile["digest"]) is None):
                    raise ValueError
                safe_profile = dict(rule_profile)
            event_id = str(uuid.uuid4())
            now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            event = {"specversion": "1.0", "id": event_id,
                     "source": "urn:caviar:instance:" + self.instance,
                     "type": "me.superbiche.caviar.incident.v1", "time": now,
                     "datacontenttype": "application/json", "subject": subject,
                     "data": {"schema": "caviar-incident/1", "kind": kind, "class": failure_class,
                              "prio": priority, "pass": pass_number, "consumer": self.consumer,
                              "instance": self.instance, "store_source": store_source,
                              "trust_domain": observed_domain if observed_domain is not None else self.trust_domain, "key_epoch": key_epoch,
                              "identity": safe_identity, "rule_profile": safe_profile,
                              "rule": rule, "fingerprint": fingerprint, "count": count,
                              "code": code, "signal": signal, "exposure": exposure,
                              "context": safe_context, "occurred_at": None,
                              "observed_at": now, "findings_omitted": findings_omitted}}
            data = (json.dumps(event, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n").encode()
            if len(data) > 8192:
                raise ValueError
            with self._mutex:
                if self._closed or self._bytes + len(data) > 256 << 10:
                    return Delivery(event_id, "failed")
                # Thread startup is lazy; no long-lived thread when nothing was emitted.
                if self._thread is None:
                    self._thread = threading.Thread(target=self._run, name="caviar-incidents", daemon=True)
                    self._thread.start()
                self._bytes += len(data)
                try:
                    self._queue.put_nowait(data)
                except queue.Full:
                    self._bytes -= len(data)
                    self._failed += 1
                    return Delivery(event_id, "failed")
            return Delivery(event_id, "queued")
        except Exception:
            # No exception repr, user-supplied metadata or value reaches output.
            self._failed += 1
            return Delivery(None, "failed")

    def _directory_fd(self):
        return spool.directory_fd(self.directory)

    def _run(self):
        directory = None
        try:
            while not self._closed or not self._queue.empty():
                try:
                    data = self._queue.get(timeout=.02)
                except queue.Empty:
                    continue
                try:
                    while True:
                        try:
                            if time.monotonic() < self._blocked_until:
                                raise spool.Persistent("spool retry deferred")
                            if directory is None:
                                directory = self._directory_fd()
                            spool.append(directory, data)
                            self._written += 1
                            break
                        except spool.Retryable:
                            # Still the same bounded in-flight queue item; no bytes written.
                            time.sleep(.005)
                        except (OSError, AttributeError) as error:
                            self._failed += 1
                            if time.monotonic() >= self._blocked_until:
                                try:
                                    os.write(2, b"caviar: incident_delivery_failed\n")
                                except OSError:
                                    pass
                            if spool.is_persistent(error):
                                self._blocked_until = max(self._blocked_until, time.monotonic()+60)
                            break
                finally:
                    with self._mutex:
                        self._bytes -= len(data)
                    self._queue.task_done()
        finally:
            if directory is not None:
                os.close(directory)

    def close(self):
        if self._pid != os.getpid():
            self._closed = True
            return
        with self._mutex:
            self._closed = True
            thread = self._thread
        if thread is not None:
            thread.join(.05)
        # Returning never implies the queue drained or the hub received anything.

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
