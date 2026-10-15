# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
import time
import unittest
from caviar_redact import Pool, CaviarError

class SocketPoolTests(unittest.TestCase):
    def test_deadline_includes_admission_without_socket_io(self):
        pool=Pool.from_socket('/tmp/caviar-absent-test',size=1)
        pool._free.clear()  # Hold the only slot, without a worker or endpoint.
        started=time.monotonic()
        with self.assertRaises(CaviarError) as caught:
            pool.string('ordinary',deadline=started+.02)
        self.assertEqual(caught.exception.code,'deadline')
        self.assertLess(time.monotonic()-started,.15)
        pool.close()

    def test_forked_close_does_not_take_inherited_condition(self):
        pool=Pool.from_socket('/tmp/caviar-absent-test')
        pool._owner_pid=-1
        pool._cond.acquire()
        try:
            pool.close()
            with self.assertRaises(CaviarError) as caught:
                pool.string('ordinary')
            self.assertEqual(caught.exception.code,'forked_client')
        finally:
            pool._cond.release()
