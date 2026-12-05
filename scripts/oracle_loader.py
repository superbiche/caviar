# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas

"""Load the redact-v8 oracle: the hash-pinned published public reference (redact-v8-reference-public-20261204.py)."""
import hashlib
import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "tmp/fixtures/redact-v8-reference.py"


def load(pins, name, reference=None):
    reference = Path(reference) if reference else REFERENCE
    assert hashlib.sha256(reference.read_bytes()).hexdigest() == pins["reference_sha256"], "reference mismatch"
    spec = importlib.util.spec_from_file_location(name, reference)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module
