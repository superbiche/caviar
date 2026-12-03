# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Michel Tomas

"""Load the redact-v8 oracle: the hash-pinned public reference plus the hash-pinned v8 overlay."""
import hashlib
import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "tmp/fixtures/redact-v7-reference.py"
OVERLAY = ROOT / "scripts/redact_v8_oracle.py"


def load(pins, name, reference=None):
    reference = Path(reference) if reference else REFERENCE
    assert hashlib.sha256(reference.read_bytes()).hexdigest() == pins["reference_sha256"], "reference mismatch"
    assert hashlib.sha256(OVERLAY.read_bytes()).hexdigest() == pins["oracle_overlay_sha256"], "oracle overlay mismatch"
    spec = importlib.util.spec_from_file_location(name, reference)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    sys.path.insert(0, str(ROOT / "scripts"))
    from redact_v8_oracle import v8_reference
    return v8_reference(module)
