#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Scratch-only real socket activation, verified packaged binary, synthetic credential."""
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile
import time

from .socket_client import server_binary


class ServeHarness:
    def __init__(self, *, binary=None, workers=2, root=None, key=None):
        self.binary = server_binary() if binary is None else binary
        if type(workers) is not int or not 1 <= workers <= 32:
            raise ValueError("invalid harness worker count")
        if key is not None and (type(key) is not bytes or not 16 <= len(key) <= 65536):
            raise ValueError("invalid synthetic test key")
        self.key = os.urandom(32) if key is None else key
        self.workers = workers
        self.root = "/tmp" if root is None else root
        self.process = None
        self.temporary = None

    def __enter__(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="caviar-serve-", dir=self.root)
        directory = Path(self.temporary.name)
        directory.chmod(0o700)
        credentials = directory / "credentials"
        credentials.mkdir(mode=0o700)
        key = credentials / "LIAISON_EGRESS_REDACT_KEY"
        # Throwaway test credential; no production key or ambient environment read.
        descriptor = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(self.key.hex().encode("ascii"))
        self.socket_path = str(directory / "egress.sock")
        command = ["/usr/bin/systemd-socket-activate", "--listen="+self.socket_path,
                   "--fdname=caviar-egress", "--setenv=CREDENTIALS_DIRECTORY="+str(credentials),
                   self.binary, "serve", "--workers="+str(self.workers),
                   "--domain=scratch", "--key-epoch=synthetic"]
        try:
            self.process = subprocess.Popen(command, env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},
                                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL, start_new_session=True, umask=0o077)
            cutoff = time.monotonic()+3
            while not Path(self.socket_path).exists():
                if self.process.poll() is not None or time.monotonic() >= cutoff:
                    raise RuntimeError("scratch activation unavailable")
                time.sleep(.005)
            endpoint=Path(self.socket_path)
            info=endpoint.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.geteuid():
                raise RuntimeError("unsafe scratch socket")
            # systemd-socket-activate creates 0644 here independently of umask.
            # Restrict only our own scratch endpoint before any client connects.
            endpoint.chmod(0o600)
            return self
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def __exit__(self, *_):
        if self.process is not None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
                self.process.wait(timeout=7)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass
            finally:
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.process.wait()
        if self.temporary is not None:
            self.temporary.cleanup()
