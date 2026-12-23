# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas

"""Load the oracle: the hash-pinned Python reference of the rules version."""
import hashlib
import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def load(pins, name, reference=None):
    reference = Path(reference) if reference else ROOT / pins["reference_fixture"]
    assert hashlib.sha256(reference.read_bytes()).hexdigest() == pins["reference_sha256"], "reference mismatch"
    spec = importlib.util.spec_from_file_location(name, reference)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module
