# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""The root README's examples run, print what it shows, and install the qualified wheel."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text()


def examples(language):
    """(code, shown output) for each fenced `language` block followed by a `text` block."""
    return re.findall(r"^```" + language + r"\n(.*?)^```\n+```text\n(.*?)^```$", README, re.MULTILINE | re.DOTALL)


class ReadmeTests(unittest.TestCase):
    def test_python_examples(self):
        found = examples("python")
        self.assertEqual(len(found), README.count("```python\n"), "a Python example shows no output")
        self.assertTrue(found)
        for code, shown in found:
            with self.subTest(code=code.splitlines()[0]):
                done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
                self.assertEqual((done.returncode, done.stdout), (0, shown), done.stderr)

    def test_go_examples(self):
        found = examples("go")
        self.assertEqual(len(found), README.count("```go\n"), "a Go example shows no output")
        self.assertTrue(found)
        # Inside the module, so the example compiles against this source tree.
        scratch = ROOT / "tmp"
        scratch.mkdir(exist_ok=True)
        for code, shown in found:
            with tempfile.TemporaryDirectory(dir=scratch) as directory:
                (Path(directory) / "main.go").write_text(code)
                done = subprocess.run(["go", "run", "./" + str(Path(directory).relative_to(ROOT))], cwd=ROOT,
                                      env=dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local"),
                                      capture_output=True, text=True, timeout=300)
                self.assertEqual((done.returncode, done.stdout), (0, shown), done.stderr[-2000:])

    def test_install_commands_name_the_qualified_release(self):
        version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
        wheel = json.loads((ROOT / "docs/qualification-results.json").read_text())["wheel_sha256"]
        self.assertIn("go get github.com/superbiche/caviar@v" + version + "\n", README)
        self.assertIn('pip install "https://github.com/superbiche/caviar/releases/download/v' + version
                      + "/caviar_redact-" + version + "-py3-none-linux_x86_64.whl#sha256=" + wheel + '"\n', README)
        # The marker in the introduction is the one the examples print.
        self.assertEqual(len(set(re.findall(r"\[REDACTED:env-secret-assignment:[0-9a-f]{8}\]", README))), 1)

    def test_local_links_resolve(self):
        pages = [ROOT / "README.md", ROOT / "CHANGELOG.md", ROOT / "python/README.md", ROOT / "node/README.md",
                 *sorted((ROOT / "docs").glob("*.md"))]
        for page in pages:
            prose = re.sub(r"```.*?```|`[^`\n]*`", "", page.read_text(), flags=re.DOTALL)
            for target in re.findall(r"\]\((?!https?:|#)([^)#]+)(?:#[^)]*)?\)", prose):
                self.assertTrue((page.parent / target).exists(), f"{page.relative_to(ROOT)}: {target}")


if __name__ == "__main__":
    unittest.main()
