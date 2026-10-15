# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Metadata spool fault tests; never uses a managed key or production sink."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from caviar_redact.incidents import IncidentWriter


class IncidentTests(unittest.TestCase):
    def writer(self, path):
        return IncidentWriter(consumer="test", instance="scratch", trust_domain="test", directory=path)

    def emit(self, writer, **extra):
        return writer.emit(kind="redaction_failed", failure_class=1, priority=1,
                           code="unavailable", store_source="scratch", **extra)

    def test_offline_metadata_segment_and_permissions(self):
        with tempfile.TemporaryDirectory() as root:
            sink = Path(root) / "sink"
            with self.writer(sink) as writer:
                result = self.emit(writer, subject="record-one")
                self.assertEqual(result.status, "queued")
                cutoff = time.monotonic() + 1
                while writer.health["written"] != 1 and time.monotonic() < cutoff:
                    time.sleep(.005)
            self.assertEqual(writer.health, {"written": 1, "failed": 0})
            files = list(sink.rglob("*.jsonl"))
            self.assertEqual(len(files), 1)
            event = json.loads(files[0].read_bytes())
            self.assertEqual(event["id"], result.event_id)
            self.assertIsNone(event["data"]["fingerprint"])
            self.assertIsNone(event["data"]["rule"])
            self.assertNotIn("value", event["data"])
            self.assertEqual(files[0].stat().st_mode & 0o777, 0o600)
            self.assertEqual(sink.stat().st_mode & 0o777, 0o700)

    def test_context_rejects_arbitrary_payload_and_never_opens_file(self):
        with tempfile.TemporaryDirectory() as root, self.writer(Path(root)/"sink") as writer:
            result = self.emit(writer, context={"value": "synthetic-disallowed-content"})
            self.assertEqual(result.status, "failed")
            self.assertFalse((Path(root)/"sink").exists())

    def test_blocked_disk_never_blocks_close_or_enqueue(self):
        with tempfile.TemporaryDirectory() as root:
            writer = self.writer(Path(root)/"sink")
            import threading
            release = threading.Event()
            original = writer._directory_fd
            def delayed():
                release.wait(1)
                return original()
            with mock.patch.object(writer, "_directory_fd", side_effect=delayed):
                start = time.monotonic()
                self.assertEqual(self.emit(writer).status, "queued")
                writer.close()
                self.assertLess(time.monotonic()-start, .15)
                release.set()
                writer._thread.join(1)
            self.assertFalse(writer._thread.is_alive())

    def test_permission_refusal_is_not_success(self):
        with tempfile.TemporaryDirectory() as root:
            sink = Path(root)/"sink"
            sink.mkdir(mode=0o755)
            with self.writer(sink) as writer:
                self.assertEqual(self.emit(writer).status, "queued")
                cutoff = time.monotonic()+1
                while not writer.health["failed"] and time.monotonic()<cutoff:
                    time.sleep(.005)
            self.assertEqual(writer.health["written"], 0)
            self.assertEqual(writer.health["failed"], 1)
            self.assertEqual(list(sink.iterdir()), [])

    def test_closed_and_forked_writer_fail_without_locks(self):
        with tempfile.TemporaryDirectory() as root:
            writer = self.writer(Path(root)/"sink")
            writer._pid = -1
            self.assertEqual(self.emit(writer).status, "failed")
            writer.close()
            self.assertIsNone(writer._thread)

    def test_shared_byte_quota_refuses_without_deleting_evidence(self):
        from caviar_redact import spool
        with tempfile.TemporaryDirectory() as root:
            sink=Path(root)/"sink"
            sink.mkdir(mode=0o700)
            for index in range(32):
                path=sink/("segment-"+f"{index:032x}"+".jsonl")
                descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                os.ftruncate(descriptor,spool.SEGMENT_CAP)
                os.close(descriptor)
            with self.writer(sink) as writer:
                result=self.emit(writer)
                self.assertEqual(result.status,"queued")
                cutoff=time.monotonic()+1
                while writer.health["failed"]==0 and time.monotonic()<cutoff:
                    time.sleep(.005)
            self.assertEqual(writer.health["written"],0)
            self.assertEqual(writer.health["failed"],1)
            self.assertEqual(len(list(sink.glob("segment-*"))),32)

    def test_three_hundred_short_writers_do_not_reserve_slots(self):
        with tempfile.TemporaryDirectory() as root:
            sink=Path(root)/"sink"
            for _ in range(300):
                with self.writer(sink) as writer:
                    self.assertEqual(self.emit(writer).status,"queued")
                    cutoff=time.monotonic()+1
                    while writer.health["written"]==0 and not writer.health["failed"] and time.monotonic()<cutoff:
                        time.sleep(.001)
                self.assertEqual(writer.health,{"written":1,"failed":0})
            records=(sink/"events.open.jsonl").read_bytes().splitlines()
            self.assertEqual(len(records),300)
            self.assertEqual(len({json.loads(line)["id"] for line in records}),300)
            self.assertEqual({file.name for file in sink.iterdir()},{".append.lock","events.open.jsonl"})

    def test_contention_retains_accepted_records_without_backoff(self):
        import fcntl
        from caviar_redact import spool
        with tempfile.TemporaryDirectory() as root:
            sink=Path(root)/'sink';sink.mkdir(mode=0o700)
            fd=os.open(sink/spool.LOCK,os.O_RDWR|os.O_CREAT,0o600)
            fcntl.flock(fd,fcntl.LOCK_EX)
            writer=self.writer(sink)
            try:
                for _ in range(2):self.assertEqual(self.emit(writer).status,'queued')
                time.sleep(.13) # more than two admission windows
                self.assertEqual(writer.health,{'written':0,'failed':0})
                self.assertEqual(writer._blocked_until,0)
                fcntl.flock(fd,fcntl.LOCK_UN)
                cutoff=time.monotonic()+3
                while writer.health['written']<2 and time.monotonic()<cutoff:time.sleep(.005)
                self.assertEqual(writer.health,{'written':2,'failed':0})
                self.assertEqual(self.emit(writer).status,'queued')
                cutoff=time.monotonic()+3
                while writer.health['written']<3 and time.monotonic()<cutoff:time.sleep(.005)
                self.assertEqual(writer.health,{'written':3,'failed':0})
            finally:
                fcntl.flock(fd,fcntl.LOCK_UN);os.close(fd);writer.close()
            rows=[json.loads(line) for line in (sink/spool.ACTIVE).read_bytes().splitlines()]
            self.assertEqual(len({r['id'] for r in rows}),3)

    def test_isolated_io_failure_does_not_poison_later_queue(self):
        import errno
        from caviar_redact import spool
        with tempfile.TemporaryDirectory() as root:
            writer=self.writer(Path(root)/'sink');append=spool.append;calls=[]
            def one_failure(*args,**kwargs):
                calls.append(1)
                if len(calls)==1:raise OSError(errno.EIO,'synthetic io failure')
                return append(*args,**kwargs)
            try:
                with mock.patch.object(spool,'append',side_effect=one_failure):
                    for _ in range(2):self.assertEqual(self.emit(writer).status,'queued')
                    cutoff=time.monotonic()+3
                    while sum(writer.health.values())<2 and time.monotonic()<cutoff:time.sleep(.005)
                self.assertEqual(writer.health,{'written':1,'failed':1})
                self.assertEqual(writer._blocked_until,0)
            finally:writer.close()
