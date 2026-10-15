# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Bounded concurrent connections to a shared service, never client-owned workers."""
from collections import deque
import math
import os
import threading
import time

from .client import CaviarError, _remaining
from .pool import Pool
from .socket_client import SocketClient, _timeout


class SocketPool(Pool):
    def __init__(self, path=None, *, size=2, acquire_timeout=.25, timeout=8., rule_profile="full-1"):
        if type(size) is not int or not 1 <= size <= 32:
            raise CaviarError("invalid_size")
        if type(acquire_timeout) not in (float, int) or not 0 <= acquire_timeout <= .25:
            raise CaviarError("invalid_acquire_timeout")
        self._timeout = _timeout(timeout)
        self._clients = [SocketClient(path, timeout=timeout, rule_profile=rule_profile) for _ in range(size)]
        self._free = deque(self._clients)
        self._cond = threading.Condition()
        self._closed = False
        self._acquire_timeout = float(acquire_timeout)
        self._owner_pid = os.getpid()
        self._waiting = 0

    def _call(self, mode, value=None, deadline=None, *, details=False):
        if self._owner_pid != os.getpid():
            raise CaviarError("forked_client")
        if deadline is not None and (type(deadline) not in (float, int) or not math.isfinite(deadline)):
            raise CaviarError("invalid_deadline")
        cutoff = min(time.monotonic() + self._timeout, deadline if deadline is not None else math.inf)
        _remaining(cutoff)
        with self._cond:
            if self._closed:
                raise CaviarError("closed")
            if not self._free and self._waiting >= 32:
                raise CaviarError("busy")
            wait_until = min(cutoff, time.monotonic() + self._acquire_timeout)
            self._waiting += 1
            try:
                while not self._free and not self._closed:
                    left = wait_until - time.monotonic()
                    if left <= 0:
                        raise CaviarError("deadline" if time.monotonic() >= cutoff else "busy")
                    self._cond.wait(left)
                if self._closed:
                    raise CaviarError("closed")
                client = self._free.popleft()
            finally:
                self._waiting -= 1
        try:
            result = client._call(mode, value, cutoff, details=details)
            with self._cond:
                if self._closed:
                    raise CaviarError("closed")
            return result
        finally:
            with self._cond:
                if not self._closed:
                    self._free.append(client)
                self._cond.notify_all()

    def string(self, text, *, deadline=None):
        return self._call("text", text, deadline)

    def value(self, value, *, deadline=None):
        return self._call("value", value, deadline)

    def health(self, *, deadline=None):
        return self._call("health", deadline=deadline)

    def filter_or_original(self, value, **options):
        from .policy import filter_or_original
        return filter_or_original(self, value, **options)
