# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""The fast-1 oracle of the pinned Python reference.

The reference states the rows of the profile (`FAST_1_RULES`) and its structured
walk on its own. docs/RULE-PROFILES.json states them for the packages: the two
must agree.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check_fast_rows(reference, profiles):
    """The rows of fast-1 are those of the reference: some of full-1, in its order, then `jwt`."""
    full, fast = (profiles[name]['ordered_rules'] for name in ('full-1', 'fast-1'))
    if not fast or fast != list(reference.FAST_1_RULES):
        raise ValueError('the reference and docs/RULE-PROFILES.json differ on fast-1')
    if fast != sorted((row for row in full if row in fast), key='jwt'.__eq__):  # stable: only jwt moves
        raise ValueError('fast-1 is not an ordered subset of full-1')


def fast_oracle(reference, key=None):
    check_fast_rows(reference, json.loads((ROOT / 'docs/RULE-PROFILES.json').read_text())['profiles'])
    return reference.Fast1Redactor(key=key)
