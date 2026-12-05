# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""`make test` binding selection: the caller's PYTHONPATH, else the built source tree."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
# Inputs a parent make (this suite runs under `make test`) or the caller could
# pass to the make under test.
MAKE_INPUTS = ("PYTHONPATH", "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKEOVERRIDES", "MAKELEVEL")


@unittest.skipUnless(shutil.which("make") and shutil.which("sh"), "make or sh is not installed")
class MakeTestBindingPath(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        # Stands in for the interpreter: reports the PYTHONPATH it was given.
        self.stub = Path(scratch.name) / "python-stub"
        self.stub.write_text('#!/bin/sh\nprintf "%s" "$PYTHONPATH"\n')
        self.stub.chmod(0o755)

    def dry_run(self, env, root=ROOT):
        return subprocess.run(["make", "--dry-run", "--no-print-directory", "test", f"PYTHON={self.stub}"],
                              cwd=root, env=env, capture_output=True, text=True, check=True).stdout.splitlines()

    def environment(self, **overrides):
        env = {k: v for k, v in os.environ.items() if k not in MAKE_INPUTS}
        env.update(overrides)
        return env

    def unittest_pythonpath(self, root=ROOT, **overrides):
        """The PYTHONPATH the recipe's unittest command runs with."""
        env = self.environment(**overrides)
        line = next(line for line in self.dry_run(env, root) if "-m unittest discover" in line)
        return subprocess.run(["sh", "-c", line], cwd=root, env=env, capture_output=True, text=True,
                              check=True).stdout

    def test_checkout_path_is_kept_as_data(self):
        with tempfile.TemporaryDirectory() as scratch:
            checkout = Path(scratch) / 'check$out "dir"'
            checkout.mkdir()
            shutil.copyfile(ROOT / "Makefile", checkout / "Makefile")
            self.assertEqual(self.unittest_pythonpath(root=checkout), str(checkout.resolve() / "python"))
            installed = "/srv/qualification/installed/compat-050"
            self.assertEqual(self.unittest_pythonpath(root=checkout, PYTHONPATH=installed), installed)

    def test_source_tree_without_a_caller_path(self):
        self.assertEqual(self.unittest_pythonpath(), str(ROOT / "python"))

    def test_source_tree_for_an_empty_caller_path(self):
        self.assertEqual(self.unittest_pythonpath(PYTHONPATH=""), str(ROOT / "python"))

    def test_caller_path_is_kept_as_data(self):
        for installed in ("/srv/qualification/installed/compat-050", '/srv/wheel$build/"quoted" path', " "):
            with self.subTest(installed=installed):
                self.assertEqual(self.unittest_pythonpath(PYTHONPATH=installed), installed)

    def test_source_tree_is_built_before_its_tests(self):
        commands = self.dry_run(self.environment())

        def first(marker):
            found = [i for i, line in enumerate(commands) if marker in line]
            self.assertTrue(found, f"make test does not run {marker}")
            return found[0]

        # The source tests run the worker that the wheel and Node builds place.
        self.assertLess(first("scripts/build.py"), first("scripts/build_node.py"))
        self.assertLess(first("scripts/build_node.py"), first("-m unittest discover"))

    def test_caller_binding_builds_nothing(self):
        # A blank but non-empty path is still the caller's choice: kept, nothing built.
        for installed in ("/srv/qualification/installed/compat-050", " "):
            with self.subTest(installed=installed):
                commands = self.dry_run(self.environment(PYTHONPATH=installed))
                self.assertFalse([line for line in commands if "scripts/build" in line])


if __name__ == "__main__":
    unittest.main()
