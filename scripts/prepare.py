# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""Verify and materialize pinned public conformance inputs, offline."""
import json
from pathlib import Path
try:
    from .fixtures import materialize, verify, bounded_read
except ImportError:
    from fixtures import materialize, verify, bounded_read
ROOT = Path(__file__).resolve().parents[1]

def prepare():
    pins = json.loads((ROOT / 'docs/UPSTREAM.json').read_text())
    rules = pins['rules']
    inputs = [(f'{rules}.corpus', f'{rules}-corpus.jsonl', pins['corpus_sha256']),
              (f'{rules}.reference', f'{rules}-reference.py', pins['reference_sha256']),
              ('profile-uri', 'profile-uri.txt', None)]
    for name, output, published_pin in inputs:
        artifact = ROOT / f'fixtures/{name}.b85'
        metadata = json.loads((ROOT / f'fixtures/{name}.manifest.json').read_text())
        raw = verify(artifact, metadata)
        if published_pin is not None and metadata['decoded_sha256'] != published_pin:
            raise ValueError('published input pin mismatch')
        destination = ROOT / 'tmp/fixtures' / output
        for parent in (ROOT / 'tmp', ROOT / 'tmp/fixtures'):
            if parent.is_symlink():
                raise ValueError('fixture output symlink')
        if destination.exists() or destination.is_symlink():
            if destination.is_symlink() or bounded_read(destination) != raw:
                raise ValueError('existing materialized input mismatch')
        else:
            materialize(ROOT, artifact, metadata, destination)
    print('Verified fixtures materialized; no input values printed')

if __name__ == '__main__':
    prepare()
