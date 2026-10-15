# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Owned scratch runtime caps/drain tests; no live unit, store or key."""
import fcntl
import os
from pathlib import Path
import signal
import struct
import termios
import threading
import time
import unittest

from caviar_redact import Client,CaviarError
from caviar_redact.incidents import Delivery
from caviar_redact.testing import ServeHarness


class RuntimeLimits(unittest.TestCase):
    def test_connection_limit(self):
        clients=[]
        with ServeHarness() as service:
            try:
                for _ in range(64):
                    client=Client.from_socket(service.socket_path,timeout=1)
                    client.health()
                    clients.append(client)
                with Client.from_socket(service.socket_path,timeout=1) as refused:
                    with self.assertRaises(CaviarError) as caught:
                        refused.health()
                    self.assertEqual(caught.exception.code,'unavailable')
            finally:
                for client in clients:client.close()

    def test_cold_ready_worker_range(self):
        for count in (1,32):
            with ServeHarness(workers=count) as service,Client.from_socket(service.socket_path,timeout=3) as client:
                started=time.monotonic()
                client.health()
                self.assertLess(time.monotonic()-started,2)

    def test_generation_shutdown_reaps_stalled_workers(self):
        class Capture:
            def emit(self,**metadata):return Delivery('scratch','queued')
        with ServeHarness() as service,Client.from_socket(service.socket_path,timeout=8) as client:
            client.health()
            parent=service.process.pid
            pids=set()
            for path in Path(f'/proc/{parent}/task').glob('*/children'):
                try:pids.update(int(value) for value in path.read_text().split())
                except FileNotFoundError:pass
            self.assertEqual(len(pids),2)
            handles=[]
            thread=None
            try:
                for pid in pids:
                    self.assertEqual(os.readlink(f'/proc/{pid}/exe'),service.binary)
                    handle=os.pidfd_open(pid);handles.append(handle)
                    signal.pidfd_send_signal(handle,signal.SIGSTOP)
                results=[]
                thread=threading.Thread(target=lambda:results.append(client.filter_or_original('ordinary retained content',writer=Capture())))
                thread.start()
                deadline=time.monotonic()+1
                pending=False
                while time.monotonic()<deadline and not pending:
                    for pid in pids:
                        fd=os.open(f'/proc/{pid}/fd/0',os.O_RDONLY|os.O_NONBLOCK)
                        try:
                            # Query pipe occupancy only; never read the private payload/key pipe.
                            size=struct.unpack('I',fcntl.ioctl(fd,termios.FIONREAD,struct.pack('I',0)))[0]
                            pending |= size>0
                        finally:os.close(fd)
                    if not pending:time.sleep(.005)
                self.assertTrue(pending,'scratch job was not submitted before drain')
                began=time.monotonic()
                service.process.send_signal(signal.SIGTERM)
                self.assertEqual(service.process.wait(timeout=6),0)
                self.assertLess(time.monotonic()-began,6)
                thread.join(1)
                self.assertFalse(thread.is_alive())
                self.assertEqual(len(results),1)
                self.assertEqual(results[0].content,'ordinary retained content')
                self.assertEqual(results[0].status,'unprocessed')
                self.assertIn(results[0].error,('deadline','worker_failure'))
                for pid in pids:
                    self.assertFalse(Path(f'/proc/{pid}').exists(),'scratch child was not reaped')
            finally:
                for handle in handles:
                    try:signal.pidfd_send_signal(handle,signal.SIGCONT)
                    except ProcessLookupError:pass
                    os.close(handle)
                if thread is not None:thread.join(2)

if __name__=='__main__':unittest.main()
