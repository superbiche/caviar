#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""Write the pins of a release from the tree. The gates then check them.

`--corpus` and `--reference` also encode new plaintext inputs as fixtures of the
rules version of redact/redact.go. The rows of docs/RULE-PROFILES.json stay as a
person wrote them: only their rules version and source change here. No fixture
value is printed.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import tomllib
from fixtures import digest, encode, verify as verify_fixture
from provenance import source_tree

ROOT = Path(__file__).resolve().parents[1]


def write_fixture(name, raw):
    encoded = encode(gzip.compress(raw, 9, mtime=0))
    metadata = {'schema': 1, 'encoding': 'gzip-base85-v1', 'encoded_sha256': digest(encoded),
                'decoded_sha256': digest(raw), 'decoded_bytes': len(raw), 'seeds': len(raw.splitlines())}
    (ROOT / f'fixtures/{name}.b85').write_bytes(encoded)
    (ROOT / f'fixtures/{name}.manifest.json').write_text(json.dumps(metadata, indent=2) + '\n')


def read_fixture(name):
    metadata = json.loads((ROOT / f'fixtures/{name}.manifest.json').read_text())
    return verify_fixture(ROOT / f'fixtures/{name}.b85', metadata)


def counts(corpus):
    rows = [json.loads(line) for line in corpus.splitlines() if line]
    comparisons = [2 * (2 if row.get('structured') else 1) for row in rows]  # keyed and plain, text and value
    return {'seeds': len(rows), 'parity_cases': sum(comparisons),
            'p4_rows': sum(n for n, row in zip(comparisons, rows) if row['tier'] == 'perf')}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def pin(corpus=None, reference=None):
    rules = re.search(r'const RulesVersion = "([^"\n]+)"', (ROOT / 'redact/redact.go').read_text()).group(1)
    for name, path in (('corpus', corpus), ('reference', reference)):
        if path is not None:
            write_fixture(f'{rules}.{name}', path.read_bytes())
    corpus, reference = read_fixture(f'{rules}.corpus'), read_fixture(f'{rules}.reference')
    runtime = sorted(p for p in (ROOT / 'redact').glob('*.go') if not p.name.endswith('_test.go'))
    pins = json.loads((ROOT / 'docs/UPSTREAM.json').read_text())
    pins.update({
        'source': source_tree(ROOT / 'redact'),
        'runtime_files': {p.name: digest(p.read_bytes()) for p in runtime},
        'license_sha256': digest((ROOT / 'LICENSE').read_bytes()),
        'rules': rules,
        'spec': 'docs/RULES.md',
        'spec_sha256': digest((ROOT / 'docs/RULES.md').read_bytes()),
        'reference_sha256': digest(reference),
        'reference_fixture': f'tmp/fixtures/{rules}-reference.py',
        'corpus_sha256': digest(corpus),
        'corpus_fixture': f'tmp/fixtures/{rules}-corpus.jsonl',
        'corpus_counts': counts(corpus),
        'public_inputs': {name: f'fixtures/{rules}.{name}.b85' for name in ('corpus', 'reference')},
    })
    write_json(ROOT / 'docs/UPSTREAM.json', pins)
    profiles = json.loads((ROOT / 'docs/RULE-PROFILES.json').read_text())
    for profile in profiles['profiles'].values():
        profile.update(rules=rules, source=pins['source'])
    write_json(ROOT / 'docs/RULE-PROFILES.json', profiles)
    release = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']['version']
    identity = ROOT / 'egress/identity.go'
    values = ', '.join(json.dumps(v) for v in (release, rules, pins['source'], pins['corpus_sha256']))
    identity.write_text(re.sub(r'Identity\{.*\}', lambda _: 'Identity{' + values + '}', identity.read_text()))
    print(json.dumps({'release': release, 'rules': rules, 'source': pins['source'], **pins['corpus_counts']}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', type=Path)
    parser.add_argument('--reference', type=Path)
    args = parser.parse_args()
    pin(args.corpus, args.reference)
