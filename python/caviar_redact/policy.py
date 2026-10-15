# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Explicit availability-preserving policy over strict low-level clients."""
from dataclasses import dataclass
import atexit
import os
import threading
import uuid

from .client import CaviarError
from .incidents import Delivery, IncidentWriter, _QUEUE_EVENTS
from .socket_client import CODES

_OUTSIDE = frozenset(("request_too_large", "response_too_large", "unsupported_value", "protocol"))
_default = None
_default_pid = os.getpid()
_default_lock = threading.Lock()


@dataclass(frozen=True)
class FilterOutcome:
    content: object
    status: str
    hits: list
    error: str | None
    incidents: tuple


def default_writer():
    global _default, _default_pid, _default_lock
    # Never acquire a lock inherited in an unknown state from another process.
    pid = os.getpid()
    if _default_pid != pid:
        _default_lock = threading.Lock()
    with _default_lock:
        if _default is None or _default_pid != pid:
            _default = IncidentWriter(consumer="caviar-python", instance=str(uuid.uuid4()),
                                      trust_domain="unknown")
            atexit.register(_default.close)
            _default_pid = pid
    return _default


def filter_or_original(client, value, *, mode="text", writer=None, store_source=None,
                       subject=None, deadline=None, exposure="unknown"):
    """Original object is returned on error; the writer never receives that object."""
    original = value
    deliveries = []
    metadata = {}
    def emit(**data):
        try:
            sink = writer if writer is not None else default_writer()
            receipt = sink.emit(store_source=store_source, subject=subject,
                                exposure=exposure, **data)
            return receipt if type(receipt) is Delivery else Delivery(None, "failed")
        except Exception:
            return Delivery(None, "failed")
    try:
        if mode not in ("text", "value"):
            raise CaviarError("unsupported_value")
        content, hits, metadata = client._call(mode, value, deadline, details=True)
    except CaviarError as error:
        code = error.code if error.code in CODES else "worker_failure"
        deliveries.append(emit(kind="redaction_failed", failure_class=2 if code in _OUTSIDE else 1,
                               priority=1, code=code))
        return FilterOutcome(original, "unprocessed", [], code, tuple(deliveries))
    except Exception:
        # Unexpected transport failures are not evidence that content was processed.
        deliveries.append(emit(kind="redaction_failed", failure_class=1, priority=1, code="worker_failure"))
        return FilterOutcome(original, "unprocessed", [], "worker_failure", tuple(deliveries))
    findings = metadata["findings"][:_QUEUE_EVENTS - 1]
    omitted = metadata["findings_omitted"] + len(metadata["findings"]) - len(findings)
    if omitted:
        deliveries.append(emit(kind="metadata_incomplete", failure_class=None, priority=1,
                               count=omitted, findings_omitted=omitted, signal="findings_omitted"))
    for finding in findings:
        deliveries.append(emit(kind="secret_observed", failure_class=None,
                               priority=1 if exposure == "storage_seen" else 2,
                               rule=finding["rule"], fingerprint=finding["fingerprint"], count=finding["count"],
                               identity=metadata["identity"], rule_profile=metadata["rule_profile"],
                               key_epoch=metadata["key_scope"]["epoch"],
                               observed_domain=metadata["key_scope"]["domain"]))
    return FilterOutcome(content, "redacted" if hits else "unchanged", hits, None, tuple(deliveries))
