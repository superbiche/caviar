# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Linux shared append primitive; no network, key or consumer-flow decision."""
import ctypes
import errno
import fcntl
import os
import re
import stat
import time
import uuid

RECORD_CAP = 8192
SEGMENT_CAP = 8 << 20
BUDGET = 256 << 20
ACTIVE = "events.open.jsonl"
LOCK = ".append.lock"
MAX_FILES = 4098
_SEALED = re.compile(r"segment-[0-9a-f]{32}\.jsonl\Z")


class Retryable(OSError):
    """Known pre-write contention; safe to retain and retry the same record."""

class Persistent(OSError):
    """Unsafe layout/configuration or exhausted durable storage."""

def is_persistent(error):
    return isinstance(error, Persistent) or getattr(error, "errno", None) in (
        errno.EACCES, errno.EPERM, errno.EROFS, errno.ENOSPC, errno.EDQUOT, errno.ELOOP)


def directory_fd(path):
    path = os.fspath(path)
    if (not os.path.isabs(path) or os.path.normpath(path) != path
            or len(os.fsencode(path)) > 4096 or path == "/"):
        raise Persistent("incident_delivery_failed")
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.split("/")[1:]:
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=descriptor)
            except FileNotFoundError:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=descriptor)
                except FileExistsError:
                    pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        info = os.fstat(descriptor)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise Persistent("incident_delivery_failed")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _open(directory, name, flags):
    descriptor = os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise Persistent("incident_delivery_failed")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _total(directory):
    # Bound enumeration even if a same-UID process plants many unexpected files.
    os.lseek(directory, 0, os.SEEK_SET)
    names = []
    with os.scandir(directory) as entries:
        for entry in entries:
            names.append(entry.name)
            if len(names) > MAX_FILES:
                raise Persistent("incident_delivery_failed")
    total = 0
    for name in names:
        if name not in (LOCK, ACTIVE) and _SEALED.fullmatch(name) is None:
            raise Persistent("incident_delivery_failed")
        descriptor = _open(directory, name, os.O_RDONLY | os.O_NONBLOCK)
        try:
            size = os.fstat(descriptor).st_size
            if name == LOCK:
                if size != 0:
                    raise Persistent("incident_delivery_failed")
            else:
                if size > SEGMENT_CAP:
                    raise Persistent("incident_delivery_failed")
                total += size
                if total > BUDGET:
                    raise Persistent("incident_delivery_failed")
        finally:
            os.close(descriptor)
    return total


def _rotate(directory):
    # renameat2(RENAME_NOREPLACE) is available on the qualified Linux/glibc target.
    # It refuses an existing destination atomically; no copy/truncate fallback.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    target = ("segment-" + uuid.uuid4().hex + ".jsonl").encode("ascii")
    if rename(directory, ACTIVE.encode("ascii"), directory, target, 1) != 0:
        raise OSError(ctypes.get_errno(), "incident_delivery_failed")
    os.fsync(directory)


def append(directory, data, deadline=None):
    """One O_APPEND write under the shared quota/rotation lock; bounded admission.

    Caller owns directory fd. Disk I/O must run outside the consumer thread;
    the 50 ms lock budget does not promise a bound on kernel disk latency.
    """
    if type(data) is not bytes or not 0 < len(data) <= RECORD_CAP or not data.endswith(b"\n") or data.count(b"\n") != 1:
        raise Persistent("incident_delivery_failed")
    cutoff = min(time.monotonic() + .05, deadline if deadline is not None else float("inf"))
    mutex = _open(directory, LOCK, os.O_RDWR | os.O_CREAT | os.O_NONBLOCK)
    locked = False
    descriptor = None
    try:
        while time.monotonic() < cutoff:
            try:
                fcntl.flock(mutex, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError as error:
                if error.errno not in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EINTR):
                    raise
                time.sleep(min(.001, max(0, cutoff-time.monotonic())))
        if not locked:
            raise Retryable("incident_retry")
        if _total(directory) + len(data) > BUDGET:
            raise Persistent("incident_delivery_failed")
        descriptor = _open(directory, ACTIVE, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK)
        size = os.fstat(descriptor).st_size
        damaged = size > 0 and os.pread(descriptor, 1, size - 1) != b"\n"
        if size + len(data) > SEGMENT_CAP or damaged:
            os.fsync(descriptor)
            _rotate(directory)
            os.close(descriptor)
            descriptor = None
            descriptor = _open(directory, ACTIVE, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NONBLOCK)
        if time.monotonic() >= cutoff:
            raise Retryable("incident_retry")
        # No retry on a short write: the next owner seals the damaged tail.
        if os.write(descriptor, data) != len(data):
            raise OSError("incident_delivery_failed")
        fcntl.flock(mutex, fcntl.LOCK_UN)
        locked = False
        os.fdatasync(descriptor)
        os.fsync(directory)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if locked:
            fcntl.flock(mutex, fcntl.LOCK_UN)
        os.close(mutex)
