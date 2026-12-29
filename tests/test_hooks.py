# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas

"""Clone bootstrap and effective Git overrides must fail closed."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts.check_hooks import verify_hook_wiring


class HookWiringTests(unittest.TestCase):
    def test_clone_bootstrap_and_refusals(self):
        # Match the F5 provenance fixture: disposable Git must not inherit the
        # real hook's repository or absolute index, including linked worktrees.
        with patch.dict(os.environ):
            for key in ("GIT_INDEX_FILE", "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE",
                        "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
                os.environ.pop(key, None)
            self._clone_bootstrap_and_refusals()

    def _clone_bootstrap_and_refusals(self):
        work = Path(__file__).resolve().parents[1] / "tmp/delivery-work/test-hooks"
        work.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work) as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            hook = root / "hooks/pre-commit"
            hook.parent.mkdir()
            hook.write_text("#!/bin/sh\nexit 0\n")
            hook.chmod(0o755)
            for value in (None, "other-hooks"):
                if value is not None:
                    subprocess.run(["git", "-C", str(root), "config", "--local",
                                    "core.hooksPath", value], check=True)
                with self.assertRaisesRegex(RuntimeError, "Required hooks path"):
                    verify_hook_wiring(root)
            subprocess.run(["git", "-C", str(root), "config", "--local",
                            "core.hooksPath", "hooks"], check=True)
            verify_hook_wiring(root)
            with patch.dict(os.environ, {"GIT_CONFIG_COUNT": "1",
                                         "GIT_CONFIG_KEY_0": "core.hooksPath",
                                         "GIT_CONFIG_VALUE_0": "other-hooks"}):
                with self.assertRaisesRegex(RuntimeError, "Required hooks path"):
                    verify_hook_wiring(root)
            hook.chmod(0o644)
            with self.assertRaisesRegex(RuntimeError, "not executable"):
                verify_hook_wiring(root)

    def test_clone_fixture_isolated_from_foreign_linked_worktree(self):
        work = Path(__file__).resolve().parents[1] / "tmp/delivery-work/test-hooks"
        work.mkdir(parents=True, exist_ok=True)
        environment = dict(os.environ)
        for key in ("GIT_INDEX_FILE", "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE",
                    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
            environment.pop(key, None)
        with tempfile.TemporaryDirectory(dir=work) as temporary:
            root = Path(temporary).resolve()
            outer, linked = root / "outer", root / "linked"
            subprocess.run(["git", "init", "-q", str(outer)], env=environment, check=True)
            subprocess.run(["git", "-C", str(outer), "-c", "user.name=Synthetic",
                            "-c", "user.email=fixture@example.invalid",
                            "-c", "commit.gpgsign=false", "commit", "-q",
                            "--allow-empty", "-m", "Synthetic linked-worktree fixture"],
                           env=environment, check=True)
            subprocess.run(["git", "-C", str(outer), "worktree", "add", "-q",
                            "--detach", str(linked)], env=environment, check=True)
            subprocess.run(["git", "-C", str(outer), "config", "--local",
                            "core.hooksPath", "hooks"], env=environment, check=True)
            gitdir = Path(subprocess.check_output(
                ["git", "-C", str(linked), "rev-parse", "--absolute-git-dir"],
                env=environment, text=True).strip())
            config = outer / ".git/config"
            index = gitdir / "index"
            before_config, before_index = config.read_bytes(), index.read_bytes()
            with patch.dict(os.environ, {"GIT_DIR": str(gitdir),
                                         "GIT_COMMON_DIR": str(outer / ".git"),
                                         "GIT_WORK_TREE": str(linked),
                                         "GIT_INDEX_FILE": str(index)}):
                self.test_clone_bootstrap_and_refusals()
            self.assertEqual(config.read_bytes(), before_config)
            self.assertEqual(index.read_bytes(), before_index)
