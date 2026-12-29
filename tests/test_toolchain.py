# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""The repository selects the compilers of its build (#2193) and the tool versions
its Node lifecycle test asserts (#2513)."""
import ast
import importlib.util
import json
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

import caviar_redact

ROOT = Path(__file__).resolve().parents[1]


def asserted_pins():
    """Each assert in scripts/test_node.py that requires both `node` and
    `compiler` to equal a version (`==` joined by `and`), read from its syntax
    tree, so a comment, a string or an `or` cannot stand for it."""
    found = []
    for node in ast.walk(ast.parse((ROOT / "scripts/test_node.py").read_text())):
        if isinstance(node, ast.Assert) and isinstance(node.test, ast.BoolOp) and isinstance(node.test.op, ast.And):
            equalities = [(compare.left.id, compare.comparators[0].value) for compare in node.test.values
                          if isinstance(compare, ast.Compare) and isinstance(compare.left, ast.Name)
                          and len(compare.ops) == 1 and isinstance(compare.ops[0], ast.Eq)
                          and isinstance(compare.comparators[0], ast.Constant)]
            names = [name for name, _ in equalities]
            if names.count("node") == 1 and names.count("compiler") == 1:
                found.append(dict(equalities))
    return found


def builder():
    """scripts/build.py as a module; its imports are its neighbours."""
    spec = importlib.util.spec_from_file_location("caviar_build", ROOT / "scripts/build.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.object(sys, "path", [str(ROOT / "scripts"), *sys.path]):
        spec.loader.exec_module(module)
    return module


class ToolchainTests(unittest.TestCase):
    def test_build_takes_its_compilers_from_mise(self):
        tools = tomllib.loads((ROOT / "mise.toml").read_text())["tools"]
        for name in ("go", "zig"):
            self.assertRegex(tools.get(name, ""), r"\A[0-9]+\.[0-9]+\.[0-9]+\Z", name + " needs one exact version")
        self.assertEqual(builder().compilers(), {"go": f"go version go{tools['go']} linux/amd64", "zig": tools["zig"]})

    def test_build_refuses_a_compiler_that_is_not_the_pinned_one(self):
        build = builder()
        pinned = build.compilers()["go"]
        with tempfile.TemporaryDirectory(prefix="caviar-toolchain-") as directory:
            def answer():
                return build.installed(["go", "version"], pinned, directory, {"PATH": directory})
            with self.assertRaisesRegex(SystemExit, "missing.*mise.toml pins"):
                answer()
            compiler = Path(directory) / "go"
            for version, accepted in ((pinned, True), (pinned.replace(" linux", "-X:nodwarf5 linux"), False), ("", False)):
                compiler.write_text(f"#!/bin/sh\necho '{version}'\n")
                compiler.chmod(0o755)
                with self.subTest(version=version):
                    if accepted:
                        self.assertEqual(answer(), pinned)
                    else:
                        with self.assertRaisesRegex(SystemExit, "mise.toml pins"):
                            answer()

    def test_artifacts_record_the_pinned_compilers(self):
        build = builder()
        pinned = build.compilers()
        manifest = json.loads((Path(caviar_redact.__file__).parent / "_bin/manifest.json").read_text())
        self.assertEqual((manifest["compiler"], manifest["library"]["linker"]),
                         (pinned["go"], f"zig {pinned['zig']} {build.LIBRARY_TARGET}"))

    def test_mise_selects_the_versions_test_node_asserts(self):
        pins = asserted_pins()
        self.assertEqual(len(pins), 1, "scripts/test_node.py must assert the node and tsc versions exactly once")
        node, compiler = pins[0]["node"], pins[0]["compiler"]
        self.assertTrue(node.startswith("v") and compiler.startswith("Version "), pins[0])
        config = ROOT / "mise.toml"
        self.assertTrue(config.is_file(), "no mise.toml selects the tools scripts/test_node.py asserts")
        tools = tomllib.loads(config.read_text()).get("tools", {})
        self.assertEqual({name: tools.get(name) for name in ("node", "npm:typescript")},
                         {"node": node.removeprefix("v"), "npm:typescript": compiler.removeprefix("Version ")})


if __name__ == "__main__":
    unittest.main()
