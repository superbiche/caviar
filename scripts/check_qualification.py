#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas

"""Bind retained installed-route results to the exact rebuilt client/worker."""
from binding_artifacts import FILES, verify_rows
import hashlib
import json
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
evidence = json.loads((ROOT / "docs/qualification-results.json").read_text())
pins = json.loads((ROOT / "docs/UPSTREAM.json").read_text())
assert evidence["cases"] == pins["corpus_counts"]["parity_cases"] and not evidence["mismatches"], "binding parity failed"
verify_rows(evidence, pins["corpus_counts"]["p4_rows"])
assert Path(evidence["binding_path"]).parts[:3] == ("tmp", "delivery-work", "installed") and not Path(evidence["binding_path"]).is_absolute() and ".." not in Path(evidence["binding_path"]).parts
assert set(evidence["artifact_hashes"]) == set(FILES), "binding was not installed"
for name, expected in evidence["artifact_hashes"].items():
    path = ROOT / "python/caviar_redact" / name
    assert hashlib.sha256(path.read_bytes()).hexdigest() == expected, "qualified artifact mismatch"
release = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
assert evidence["identity"] == {"protocol": 1, "release": release, "rules": pins["rules"], "source": pins["source"], "corpus": pins["corpus_sha256"]}, "qualification identity mismatch"
assert evidence["reference_sha256"] == pins["reference_sha256"], "qualification reference mismatch"
wheel = ROOT / "dist" / ("caviar_redact-" + release + "-py3-none-linux_x86_64.whl")
assert hashlib.sha256(wheel.read_bytes()).hexdigest() == evidence["wheel_sha256"], "wheel changed after qualification"
print("Exact installed-wheel full corpus/P4 evidence binding: PASS")
