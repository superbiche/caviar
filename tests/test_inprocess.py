# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""The in-process client: same results as a worker, and a safe guest in its host."""
import gc
import hashlib
import importlib
import json
import os
from pathlib import Path
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import caviar_redact
from caviar_redact import CaviarError, Client, InProcessClient
from caviar_redact import inprocess
from caviar_redact.client import REQUEST_CAP

KEY = bytes(range(32))
PACKAGE = Path(caviar_redact.__file__).resolve().parent
TOKEN = "FAKE" + "aB3dE6gH9" * 4
SECRET = "API_TOKEN=" + TOKEN


def code(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except CaviarError as error:
        return error.code
    return None


def script(source, *args, timeout=60):
    """Run a host process of its own."""
    environment = dict(os.environ, PYTHONPATH=str(PACKAGE.parent))
    return subprocess.run([sys.executable, "-c", source, *args], env=environment, timeout=timeout,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


class ParityTests(unittest.TestCase):
    TEXTS = ("", "plain text", SECRET, "é" + SECRET + "\n" + SECRET, "nul \0 " + SECRET, "\U0001f511 " + SECRET,
             '{"password": "' + TOKEN + '"}', "Authorization: Bearer " + TOKEN, "a\u2028b\u2029" + SECRET)
    VALUES = (None, True, 0, -1.5, 1e300, 12345678901234567890123, "x", SECRET, [], {}, {"token": TOKEN, "n": 12345678901234},
              {"b": 1, "a": {"d": [], "c": "é"}, "é": 0, "\uffff": 1, "\U0001f511": 2},
              {"client": {"secret": "0b7c1f7e-9f0d-4a55-9d43-0a1b2c3d4e5f"}}, {SECRET: [SECRET, {"é<&>\u2028": None}]})

    def test_results_are_those_of_a_worker(self):
        for key in (KEY, None):
            with Client(key, allow_plain=True) as worker, InProcessClient(key, allow_plain=True) as local:
                for text in self.TEXTS:
                    self.assertEqual(local.string(text), worker.string(text))
                for value in self.VALUES:
                    expected, actual = worker.value(value), local.value(value)
                    self.assertEqual(actual, expected)
                    self.assertEqual(json.dumps(actual), json.dumps(expected))  # types and order too

    def test_corpus_results_are_those_of_a_worker(self):
        root = Path(__file__).resolve().parents[1]
        corpus = root / json.loads((root / "docs/UPSTREAM.json").read_text())["corpus_fixture"]
        if not corpus.exists():
            self.skipTest("run scripts/prepare.py")
        with Client(KEY) as worker, InProcessClient(KEY) as local:
            different = []
            for line in corpus.read_text().splitlines():
                seed = json.loads(line)
                if "input" not in seed:
                    continue
                if local.string(seed["input"]) != worker.string(seed["input"]):
                    different.append(seed["id"])
                if seed["structured"]:
                    value = json.loads(seed["input"])
                    if local.value(value) != worker.value(value):
                        different.append(seed["id"] + " value")
            self.assertEqual(different, [])

    def test_fast_profile(self):
        with InProcessClient(KEY, rule_profile="fast-1") as fast, InProcessClient(KEY) as full:
            header = "Authorization: Bearer " + TOKEN
            self.assertEqual(fast.string(header), (header, []))
            self.assertNotEqual(full.string(header)[0], header)
            self.assertEqual(fast.string(SECRET), full.string(SECRET))

    def test_an_unchanged_text_is_the_same_object_and_a_value_never_is(self):
        with InProcessClient(KEY) as local:
            text, value = "a plain text", {"a": ["b"]}
            self.assertIs(local.string(text)[0], text)
            result = local.value(value)[0]
            self.assertEqual(result, value)
            self.assertIsNot(result, value)
            self.assertIsNot(result["a"], value["a"])


class RefusalTests(unittest.TestCase):
    def test_constructor(self):
        self.assertEqual(code(InProcessClient, None), "key_required")
        self.assertEqual(code(InProcessClient, b"short"), "invalid_key")
        self.assertEqual(code(InProcessClient, "k" * 32), "invalid_key")
        self.assertEqual(code(InProcessClient, KEY, rule_profile="full-2"), "rules_mismatch")

    def test_inputs(self):
        deep = []
        for _ in range(501):
            deep = [deep]
        with InProcessClient(KEY) as local:
            for text in (b"bytes", None, 3, "\ud800"):
                self.assertEqual(code(local.string, text), "unsupported_value")
            for value in ((), {1: 2}, float("nan"), object(), deep, "\udfff"):
                self.assertEqual(code(local.value, value), "unsupported_value")
            # The limit counts the bytes of the text, or of the JSON with its quotes.
            full = "a" * REQUEST_CAP
            self.assertEqual(local.string(full)[1], [])
            self.assertEqual(local.value(full[2:])[1], [])
            for call, text in ((local.string, full + "a"), (local.string, "é" + full[1:]),
                               (local.value, full[1:]), (local.value, "é" + full[3:])):
                self.assertEqual(code(call, text), "request_too_large")

    def test_a_reply_over_the_cap_is_refused(self):
        with InProcessClient(KEY) as local:
            text = "a://b:c@ " * (REQUEST_CAP // 9 - 1)
            self.assertEqual(code(local.string, text), "response_too_large")
            self.assertEqual(local.string(text[:len(text) // 2 // 9 * 9])[1][0]["count"], len(text) // 2 // 9)

    def test_closed(self):
        local = InProcessClient(KEY)
        other = InProcessClient(KEY)
        local.close()
        local.close()
        self.assertEqual(code(local.string, "text"), "closed")
        self.assertEqual(code(local.value, {}), "closed")
        self.assertEqual(other.string(SECRET)[1], [{"rule": "env-secret-assignment", "count": 1}])
        other.close()

    def test_a_failure_of_the_engine_has_a_stable_code(self):
        with InProcessClient(KEY) as local:
            nested = '{"secret":' * 513 + "{}" + "}" * 513  # deeper than the engine goes in a text
            self.assertEqual(code(local.string, nested), "core_failure")
            local._handle += 10**6  # no such redactor
            self.assertEqual(code(local.string, "text"), "protocol")


class ArtifactTests(unittest.TestCase):
    """Each case has a package of its own in a process of its own."""

    def altered(self, change, client="InProcessClient"):
        with tempfile.TemporaryDirectory() as work:
            package = Path(work) / "caviar_redact"
            shutil.copytree(PACKAGE, package, ignore=shutil.ignore_patterns("__pycache__"))
            for info in list(PACKAGE.parent.glob("caviar_redact*.egg-info")) + list(PACKAGE.parent.glob("caviar_redact*.dist-info")):
                shutil.copytree(info, Path(work) / info.name)
            change(package / "_bin")
            done = subprocess.run([sys.executable, "-c",
                                   "import caviar_redact as c\n"
                                   "try: c." + client + "(b'k'*32).string('x'); print('loaded')\n"
                                   "except c.CaviarError as e: print(e.code)"],
                                  env=dict(os.environ, PYTHONPATH=work), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
            self.assertEqual(done.stderr, "")
            return done.stdout.strip()

    def manifest(self, directory, **library):
        path = directory / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["library"].update(library)
        path.write_text(json.dumps(manifest))

    def test_unchanged_package_loads(self):
        self.assertEqual(self.altered(lambda directory: None), "loaded")

    def test_altered_library_is_not_loaded(self):
        def flip(directory):
            path = directory / "libcaviar-redact.so"
            data = bytearray(path.read_bytes())
            data[-1] ^= 1
            path.write_bytes(data)
        self.assertEqual(self.altered(flip), "artifact")

    def test_missing_or_linked_library(self):
        def link(directory):
            path = directory / "libcaviar-redact.so"
            path.rename(directory / "other.so")
            path.symlink_to("other.so")
        self.assertEqual(self.altered(lambda d: (d / "libcaviar-redact.so").unlink()), "artifact")
        self.assertEqual(self.altered(link), "artifact")

    def test_linked_manifest(self):
        def link(directory):
            path = directory / "manifest.json"
            path.rename(directory / "other.json")
            path.symlink_to("other.json")
        for client in ("InProcessClient", "Client"):
            self.assertEqual(self.altered(link, client), "artifact")

    def test_library_without_the_engine(self):
        def other(directory):
            data = Path(importlib.import_module("_ctypes").__file__).read_bytes()
            (directory / "libcaviar-redact.so").write_bytes(data)
            self.manifest(directory, size=len(data), sha256=hashlib.sha256(data).hexdigest())
        self.assertEqual(self.altered(other), "artifact")

    def test_library_that_the_system_refuses(self):
        def text(directory):
            path = directory / "libcaviar-redact.so"
            path.write_bytes(b"not a library")
            self.manifest(directory, size=13, sha256=hashlib.sha256(b"not a library").hexdigest())
        self.assertEqual(self.altered(text), "unsupported_target")

    def test_library_of_another_build(self):
        def identity(directory):
            path = directory / "manifest.json"
            manifest = json.loads(path.read_text())
            manifest["identity"]["source"] = manifest["upstream"]["source"] = "0" * 40
            path.write_text(json.dumps(manifest))
        self.assertEqual(self.altered(identity), "identity")

    def test_other_system(self):
        with mock.patch.object(inprocess, "_engine", inprocess._Engine()), \
                mock.patch("caviar_redact.client.platform.machine", return_value="aarch64"):
            self.assertEqual(code(InProcessClient, KEY), "unsupported_target")


class ThreadTests(unittest.TestCase):
    def test_parallel_calls_agree_and_release_the_gil(self):
        text = (SECRET + " and ordinary words around it\n") * 3000
        with InProcessClient(KEY) as local:
            expected = local.string(text)
            results, ticks, done = [], 0, threading.Event()

            def work():
                for _ in range(5):
                    results.append(local.string(text) == expected)

            threads = [threading.Thread(target=work) for _ in range(8)]
            for thread in threads:
                thread.start()
            while any(thread.is_alive() for thread in threads):
                ticks += 1
                done.wait(0.001)
            self.assertEqual(results, [True] * 40)
            self.assertGreater(ticks, 1)

    def test_close_during_calls(self):
        text = "x = 1; " * 100_000
        for _ in range(5):
            local, codes = InProcessClient(KEY), []

            def work():
                while (result := code(local.string, text)) is None:
                    pass
                codes.append(result)

            threads = [threading.Thread(target=work) for _ in range(4)]
            for thread in threads:
                thread.start()
            time.sleep(0.02)
            local.close()
            for thread in threads:
                thread.join(30)
            self.assertEqual(codes, ["closed"] * 4)

    def test_first_load_in_parallel(self):
        done = script("import threading, caviar_redact as c\n"
                      "out = []\n"
                      "ts = [threading.Thread(target=lambda: out.append(c.InProcessClient(b'k'*32).string('TOKEN=a1b2c3d4e5')[1])) for _ in range(16)]\n"
                      "[t.start() for t in ts]; [t.join() for t in ts]\n"
                      "print(len(out), all(out))")
        self.assertEqual((done.stdout.strip(), done.stderr), ("16 True", ""))


class ForkTests(unittest.TestCase):
    def child(self, body):
        """The exit status of a forked child that runs body and then ends normally."""
        done = script("import os, sys, warnings; warnings.simplefilter('ignore')\n"
                      "import caviar_redact as c\n"
                      "def code(f, *a):\n"
                      "    try: f(*a)\n"
                      "    except c.CaviarError as e: return e.code\n" + body, timeout=30)
        self.assertEqual(done.stderr, "")
        return done.stdout.strip()

    def test_child_of_a_loaded_parent_refuses_and_ends(self):
        self.assertEqual(self.child(
            "local = c.InProcessClient(b'k'*32); pid = os.fork()\n"
            "if pid == 0:\n"
            "    print(code(local.string, 'x'), code(c.InProcessClient, b'k'*32), flush=True)\n"
            "    local.close(); del local; sys.exit(7)\n"
            "print(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), local.string('x')[0])"),
            "forked_client forked_client\n7 x")

    def test_worker_client_works_in_that_child(self):
        self.assertEqual(self.child(
            "local = c.InProcessClient(b'k'*32); pid = os.fork()\n"
            "if pid == 0:\n"
            "    with c.Client(b'k'*32) as worker: print(worker.string('TOKEN=a1b2c3d4e5')[1][0]['count'], flush=True)\n"
            "    os._exit(0)\n"
            "print(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))"), "1\n0")

    def test_child_loads_what_its_parent_did_not(self):
        self.assertEqual(self.child(
            "pid = os.fork()\n"
            "if pid == 0:\n"
            "    print(c.InProcessClient(b'k'*32).string('x')[0], flush=True); os._exit(0)\n"
            "print(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))"), "x\n0")

    @unittest.skipIf(sys.version_info < (3, 14), "concurrent.interpreters is new in 3.14")
    def test_child_of_a_parent_where_another_interpreter_loaded_it(self):
        self.assertEqual(self.child(
            "from concurrent import interpreters\n"
            "other = interpreters.create()\n"
            "other.exec(\"import caviar_redact as c; c.InProcessClient(b'k'*32).string('x')\"); other.close()\n"
            "pid = os.fork()\n"
            "if pid == 0:\n"
            "    print(code(c.InProcessClient, b'k'*32), flush=True); os._exit(0)\n"
            "print(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), c.InProcessClient(b'k'*32).string('x')[0])"),
            "forked_client\n0 x")

    def test_subprocess_still_works_beside_the_library(self):
        with InProcessClient(KEY) as local:
            local.string(SECRET)
            self.assertEqual(subprocess.run(["true"]).returncode, 0)
            self.assertEqual(os.waitstatus_to_exitcode(os.system("exit 3")), 3)


class SignalTests(unittest.TestCase):
    LOAD = "import caviar_redact as c; local = c.InProcessClient(b'k'*32); local.string('TOKEN=a1b2c3d4e5')\n"
    # A background job of a shell starts with SIGINT ignored, and Python then installs no handler of its own.
    INTERRUPT = "import signal; signal.signal(signal.SIGINT, signal.default_int_handler)\n"

    def test_python_handlers_survive(self):
        done = script(self.INTERRUPT + "import os, signal, time\n"
                      "seen = []\n"
                      "signal.signal(signal.SIGUSR1, lambda *_: seen.append('before'))\n" + self.LOAD +
                      "signal.signal(signal.SIGUSR2, lambda *_: seen.append('after'))\n"
                      "for number in (signal.SIGUSR1, signal.SIGUSR2): os.kill(os.getpid(), number); time.sleep(0.01)\n"
                      "try:\n"
                      "    os.kill(os.getpid(), signal.SIGINT); time.sleep(5)\n"
                      "except KeyboardInterrupt: seen.append('interrupt')\n"
                      "r, w = os.pipe(); os.close(r)\n"
                      "try: os.write(w, b'x')\n"
                      "except BrokenPipeError: seen.append('pipe')\n"
                      "local.string('x'); print(*seen)")
        self.assertEqual((done.stdout.strip(), done.stderr, done.returncode), ("before after interrupt pipe", "", 0))

    def test_interrupt_during_a_call(self):
        done = script(self.INTERRUPT + "import os, signal, threading, time\n" + self.LOAD +
                      "text = 'pass ' * 400_000\n"
                      "threading.Timer(0.2, os.kill, (os.getpid(), signal.SIGINT)).start()\n"
                      "try:\n"
                      "    while True: local.string(text)\n"
                      "except KeyboardInterrupt: print('interrupt', local.string('x')[0])")
        self.assertEqual((done.stdout.strip(), done.stderr), ("interrupt x", ""))

    def test_a_crash_of_the_host_is_still_its_own(self):
        crash = "import ctypes; ctypes.string_at(0)\n"
        for enable in ("import faulthandler; faulthandler.enable()\n" + self.LOAD, self.LOAD + "import faulthandler; faulthandler.enable()\n"):
            done = script(enable + crash)
            self.assertEqual(done.returncode, -signal.SIGSEGV)
            self.assertIn("Fatal Python error: Segmentation fault", done.stderr)
            self.assertNotIn("goroutine", done.stderr)
        self.assertEqual(script(self.LOAD + "import os, signal; os.kill(os.getpid(), signal.SIGTERM)").returncode, -signal.SIGTERM)


class MemoryTests(unittest.TestCase):
    def rss(self):
        return int(Path("/proc/self/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")

    def test_memory_does_not_grow(self):
        texts = [(SECRET + str(i) + " word " * 200) * 20 for i in range(50)]
        with InProcessClient(KEY) as local:
            def rounds(n):
                for _ in range(n):
                    for text in texts:
                        local.string(text)
                    InProcessClient(KEY).string(SECRET)  # a client nobody closes
                gc.collect()
            rounds(40)
            before = self.rss()
            rounds(120)
            self.assertLess(self.rss() - before, 24 << 20)

    def test_a_signal_does_not_lose_the_result_of_the_engine(self):
        """The handler raises as soon as the engine returns, before Python has its result."""
        done = script("import os, signal\n" + SignalTests.LOAD +
                      "def rss(): return int(open('/proc/self/statm').read().split()[1]) * os.sysconf('SC_PAGE_SIZE')\n"
                      "class Alarm(Exception): pass\n"
                      "def ring(*_): raise Alarm\n"
                      "signal.signal(signal.SIGALRM, ring)\n"
                      "text = 'TOKEN=a1b2c3d4e5 ' + 'word ' * 400_000\n"
                      "def rounds(n):\n"
                      "    seen = 0\n"
                      "    for _ in range(n):\n"
                      "        try:\n"
                      "            signal.setitimer(signal.ITIMER_REAL, 0.0007); local.string(text)\n"
                      "            signal.setitimer(signal.ITIMER_REAL, 0)\n"
                      "        except Alarm: seen += 1\n"
                      "    return seen\n"
                      "rounds(20); before = rss(); seen = rounds(100)\n"
                      "print(seen, (rss() - before) >> 20)")
        self.assertEqual(done.stderr, "")
        seen, growth = map(int, done.stdout.split())
        self.assertGreater(seen, 50)
        self.assertLess(growth, 24)  # 2 MiB for each lost result

    def test_a_client_that_is_gone_frees_its_handle(self):
        with mock.patch.object(inprocess, "_release") as release:
            InProcessClient(KEY)
            gc.collect()
        self.assertEqual(release.call_count, 1)


class FuzzTests(unittest.TestCase):
    def test_random_unicode_agrees_with_a_worker(self):
        rng = random.Random(20261223)
        alphabet = "ab1=:\"'\\{}[] \n\t\0é\u2028\U0001f511" + "".join(map(chr, range(1, 32)))
        with Client(KEY) as worker, InProcessClient(KEY) as local:
            for _ in range(400):
                text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(80))) + rng.choice(("", SECRET, "password: " + TOKEN)) + rng.choice(alphabet)
                self.assertEqual(local.string(text), worker.string(text))
                self.assertEqual(local.value({text: [text]}), worker.value({text: [text]}))


def load_tests(loader, tests, pattern):
    """In a run of the whole directory, these tests have a process of their own.
    The library starts threads, and other modules fork."""
    if pattern is None:
        return tests

    def run():
        done = subprocess.run([sys.executable, "-m", "unittest", "test_inprocess"], timeout=600,
                              env=dict(os.environ, PYTHONPATH=os.pathsep.join((str(Path(__file__).parent), str(PACKAGE.parent)))),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if done.returncode:
            raise AssertionError(done.stdout)
        print(done.stdout.splitlines()[-3], file=sys.stderr)  # Ran n tests
    return unittest.TestSuite([unittest.FunctionTestCase(run, description="tests of the in-process client")])


if __name__ == "__main__":
    unittest.main()
