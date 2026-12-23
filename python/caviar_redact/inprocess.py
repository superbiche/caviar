# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas

"""The engine in the calling process, through the packaged shared library."""
import ctypes
import json
import os
import struct
import threading
import weakref

from .client import (CaviarError, REQUEST_CAP, _artifact_directory, _check_file, _check_hits,
                     _check_key, _check_target, _decode, _domain, _json, _read_manifest)

_UNCHANGED, _REDACTED = 0, 1
_FAILURES = {2: "core_failure", 3: "response_too_large", 4: "protocol"}


class _Engine:
    """The library of this process. It holds the Go runtime, whose threads a
    fork does not copy: a forked child can neither use it nor load it again."""

    def __init__(self):
        self.lock = threading.Lock()
        self.pid = None  # the process that loads the library, from before the load
        self.calls = None

    def load(self):
        if self.pid not in (None, os.getpid()):
            raise CaviarError("forked_client")
        with self.lock:
            if self.calls is None:
                self.calls = self._open()
            return self.calls

    def _open(self):
        _check_target()
        try:
            directory = _artifact_directory()
            manifest, identity = _read_manifest(directory)
            path = directory / "libcaviar-redact.so"
            _check_file(path, manifest["library"])
        except CaviarError:
            raise
        except (OSError, KeyError, TypeError, AttributeError):
            raise CaviarError("artifact") from None
        self.pid = os.getpid()
        try:
            calls = ctypes.CDLL(str(path))
        except OSError:  # no glibc, or one that is too old
            self.pid = None
            raise CaviarError("unsupported_target") from None
        size, buffer = ctypes.c_size_t, ctypes.c_void_p
        for name, result, arguments in (
                ("forked", ctypes.c_int32, ()),
                ("identity", buffer, ()),
                ("open", ctypes.c_uint64, (ctypes.c_char_p, size, ctypes.c_char_p)),
                ("close", None, (ctypes.c_uint64,)),
                ("text", ctypes.c_int32, (ctypes.c_uint64, ctypes.c_char_p, size, ctypes.POINTER(buffer), ctypes.POINTER(size))),
                ("value", ctypes.c_int32, (ctypes.c_uint64, ctypes.c_char_p, size, ctypes.POINTER(buffer), ctypes.POINTER(size))),
                ("free", None, (buffer,))):
            try:
                function = getattr(calls, "caviar_" + name)
            except AttributeError:
                raise CaviarError("artifact") from None
            function.restype, function.argtypes = result, arguments
        # Another interpreter of the parent may have loaded it. This one does
        # not know, and the library does.
        if calls.caviar_forked():
            raise CaviarError("forked_client")
        address = None
        try:
            address = calls.caviar_identity()
            loaded = json.loads(ctypes.string_at(address))
        finally:
            if address:
                calls.caviar_free(address)
        if loaded != identity:
            raise CaviarError("identity")
        return calls


_engine = _Engine()


def _after_fork():
    # Another thread may have held the lock. The process id stays: it says that
    # the parent loaded the library, or was loading it.
    _engine.lock = threading.Lock()


os.register_at_fork(after_in_child=_after_fork)


def _release(calls, handle, pid):
    if os.getpid() == pid:
        calls.caviar_close(handle)


class InProcessClient:
    """The engine of `Client` without a worker: a call takes microseconds.

    `string(text)` / `value(json_value)` return (result, list of {rule,count}),
    byte for byte what `Client` returns. Calls from several threads run at the
    same time and release the GIL.

    What a worker gives and this class does not: a deadline (a call on the
    largest input takes tens of milliseconds and cannot be interrupted), a
    separate process for the key and the text, and use after a fork, which
    fails with `forked_client`.
    """

    def __init__(self, key, *, allow_plain=False, rule_profile="full-1"):
        _check_key(key, allow_plain)
        if rule_profile not in ("full-1", "fast-1"):
            raise CaviarError("rules_mismatch")
        self._closed = False
        self._pid = os.getpid()
        self._calls = _engine.load()
        self._handle = self._calls.caviar_open(key, len(key or b""), rule_profile.encode("ascii"))
        if self._handle == 0:
            raise CaviarError("core_failure")
        self._finalizer = weakref.finalize(self, _release, self._calls, self._handle, self._pid)
        self._finalizer.atexit = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        """Forget the key. A call that runs in another thread fails with `closed`."""
        self._closed = True
        self._finalizer()

    def string(self, text):
        if type(text) is not str:
            raise CaviarError("unsupported_value")
        if len(text) > REQUEST_CAP:
            raise CaviarError("request_too_large")
        try:
            data = text.encode("utf-8", "strict")
        except UnicodeError:
            raise CaviarError("unsupported_value") from None
        if len(data) > REQUEST_CAP:
            raise CaviarError("request_too_large")
        result, hits = self._call(self._calls.caviar_text, data)
        return (text if result is None else result.decode("utf-8", "strict")), hits

    def value(self, value):
        _domain(value)
        data = _json(value, sort_keys=True)  # the engine sorts them, and a worker always answers so
        result, hits = self._call(self._calls.caviar_value, data)
        # A new object, changed or not, as a worker gives.
        return _decode(data if result is None else result), hits

    def _call(self, function, data):
        if os.getpid() != self._pid:
            raise CaviarError("forked_client")
        if self._closed:
            raise CaviarError("closed")
        address, size = ctypes.c_void_p(), ctypes.c_size_t()
        try:  # a signal handler can raise as soon as the engine returns
            status = function(self._handle, data, len(data), ctypes.byref(address), ctypes.byref(size))
            if status == _REDACTED:
                reply = ctypes.string_at(address, size.value)
        finally:
            if address:
                self._calls.caviar_free(address)
        if self._closed:
            raise CaviarError("closed")
        if status == _UNCHANGED:
            return None, []
        if status != _REDACTED:
            raise CaviarError(_FAILURES.get(status, "core_failure"))
        start = 4 + struct.unpack_from("<I", reply)[0]
        hits = json.loads(reply[4:start])
        _check_hits(hits)
        return reply[start:], hits
