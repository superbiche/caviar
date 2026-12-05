# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas
"""The repository selects the tool versions its Node lifecycle test asserts (#2513)."""
import ast
import tomllib
import unittest
from pathlib import Path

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


class ToolchainTests(unittest.TestCase):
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
