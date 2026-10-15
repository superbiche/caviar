# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""Shared spool vectors: scratch only; sparse quota files never materialize GBs."""
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from caviar_redact import spool


class SharedSpoolTests(unittest.TestCase):
    def append(self, path, data):
        descriptor=spool.directory_fd(path)
        try: spool.append(descriptor,data)
        finally: os.close(descriptor)

    def sparse(self,path,size):
        descriptor=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600)
        try:
            os.ftruncate(descriptor,size)
            if size: os.pwrite(descriptor,b"\n",size-1)
        finally: os.close(descriptor)

    def test_quota_exact_edge_and_repeated_scan(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root);record=b'{"edge":1}\n'
            for index in range(32):
                self.sparse(path/f"segment-{index:032x}.jsonl",spool.SEGMENT_CAP-(len(record) if index==31 else 0))
            descriptor=spool.directory_fd(path)
            try:
                spool.append(descriptor,record)
                with self.assertRaises(OSError): spool.append(descriptor,record)
                self.assertEqual((path/spool.ACTIVE).read_bytes(),record)
            finally:os.close(descriptor)

    def test_crash_releases_flock_and_contention_is_bounded(self):
        with tempfile.TemporaryDirectory() as root:
            mutex=Path(root)/spool.LOCK
            child=subprocess.Popen([sys.executable,'-c',
                'import fcntl,os,sys,time; fd=os.open(sys.argv[1],os.O_RDWR|os.O_CREAT,0o600); fcntl.flock(fd,fcntl.LOCK_EX); print("ready",flush=True); time.sleep(10)',str(mutex)],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            try:
                self.assertEqual(child.stdout.readline(),b'ready\n')
                before=time.monotonic()
                with self.assertRaises(OSError):self.append(root,b'{}\n')
                self.assertLess(time.monotonic()-before,.15)
            finally:
                child.kill();child.wait(timeout=2);child.stdout.close()
            self.append(root,b'{}\n')
            self.assertEqual((Path(root)/spool.ACTIVE).read_bytes(),b'{}\n')

    def test_concurrent_short_processes_share_one_tail(self):
        with tempfile.TemporaryDirectory() as root:
            code='''from caviar_redact import spool
import json,os,sys
fd=spool.directory_fd(sys.argv[1]);accepted=[];refused=[]
try:
 for index in range(8):
  try:
   spool.append(fd,('{"writer":'+sys.argv[2]+',"index":'+str(index)+'}\\n').encode());accepted.append(index)
  except OSError: refused.append(index)
finally: os.close(fd)
print(json.dumps({'accepted':accepted,'refused':refused}))
'''
            def call(index):
                run=subprocess.run([sys.executable,'-c',code,root,str(index)],capture_output=True,timeout=5)
                self.assertEqual(run.returncode,0,'scratch child failed')
                return index,json.loads(run.stdout)
            with ThreadPoolExecutor(max_workers=4) as pool:
                outcomes=list(pool.map(call,range(8)))
            accepted={(writer,i) for writer,result in outcomes for i in result['accepted']}
            refused={(writer,i) for writer,result in outcomes for i in result['refused']}
            self.assertEqual(len(accepted)+len(refused),64)
            self.assertGreater(len(accepted),0)
            self.assertFalse(accepted & refused)
            records=[json.loads(line) for line in (Path(root)/spool.ACTIVE).read_bytes().splitlines()]
            self.assertEqual(len(records),len(accepted))
            self.assertEqual({(row['writer'],row['index']) for row in records},accepted)

    def test_rotation_under_contention_and_immutable_seal(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root);initial=spool.SEGMENT_CAP-1
            self.sparse(path/spool.ACTIVE,initial)
            records=[json.dumps({'writer':i},separators=(',',':')).encode()+b'\n' for i in range(16)]
            def call(record):
                try:
                    self.append(root,record)
                    return record,True
                except OSError:
                    return record,False
            with ThreadPoolExecutor(max_workers=4) as pool:
                outcomes=list(pool.map(call,records))
            self.assertTrue(any(accepted for _,accepted in outcomes))
            sealed=list(path.glob('segment-*'))
            self.assertEqual(len(sealed),1)
            self.assertLessEqual(sealed[0].stat().st_size,spool.SEGMENT_CAP)
            before=sealed[0].read_bytes()
            self.append(root,b'{"tail":1}\n')
            self.assertEqual(sealed[0].read_bytes(),before)
            combined=before+(path/spool.ACTIVE).read_bytes()
            for record,accepted in outcomes:self.assertEqual(combined.count(record),int(accepted))

    def test_partial_tail_is_sealed_never_retried_or_rewritten(self):
        with tempfile.TemporaryDirectory() as root:
            descriptor=spool.directory_fd(root);write=os.write;calls=[]
            def short(fd,data):
                calls.append(len(data));return write(fd,data[:3])
            try:
                with mock.patch.object(spool.os,'write',side_effect=short):
                    with self.assertRaises(OSError):spool.append(descriptor,b'{"first":1}\n')
                self.assertEqual(calls,[len(b'{"first":1}\n')])
                spool.append(descriptor,b'{"second":2}\n')
                sealed=list(Path(root).glob('segment-*'))
                self.assertEqual(len(sealed),1)
                self.assertEqual(sealed[0].read_bytes(),b'{"f')
                self.assertEqual((Path(root)/spool.ACTIVE).read_bytes(),b'{"second":2}\n')
            finally:os.close(descriptor)

    def test_symlink_ancestor_never_creates_a_child(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root);(path/'target').mkdir();(path/'link').symlink_to(path/'target')
            with self.assertRaises(OSError):self.append(path/'link'/'must-not-create',b'{}\n')
            self.assertFalse((path/'target'/'must-not-create').exists())
