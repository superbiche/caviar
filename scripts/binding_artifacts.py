# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""Exact installed Python payload surface shared by producers and receipt gates."""
FILES = ("__init__.py", "client.py", "inprocess.py", "pool.py", "socket_client.py", "socket_pool.py",
         "incidents.py", "spool.py", "policy.py", "testing.py", "_bin/caviar-redact-worker", "_bin/libcaviar-redact.so",
         "_bin/manifest.json")

# The two Python clients that every qualification compares to the oracle. The
# timed rows of each client have their own key in a receipt.
ROWS = {'worker': 'p4_rows', 'inprocess': 'inprocess_p4_rows'}


def open_clients(key):
    """The clients of ROWS: `key` is bytes, or None for plain markers."""
    from caviar_redact import Client, InProcessClient
    plain = {} if key else {'allow_plain': True}
    return {'worker': Client(key, **plain), 'inprocess': InProcessClient(key, **plain)}


def over_budget(result):
    return [{'client': name, **{k: r[k] for k in ('id', 'mode', 'keyed', 'ratio')}}
            for name, rows in ROWS.items() for r in result[rows] if r['ratio'] > 1]


def worst_ratio(result):
    return {name: max((r['ratio'] for r in result[rows]), default=None) for name, rows in ROWS.items()}


def verify_rows(result, count):
    """The timed rows of both clients are complete, true to their samples and
    within budget, and cover the same cases."""
    import statistics
    assert result['samples_per_row'] == 30 and result['warmups'] == 1 and not result['p4_over_budget']
    covered = []
    for name in ROWS.values():
        rows = result[name]
        assert len(rows) == count, 'incomplete P4'
        covered.append({(r['id'], r['mode'], r['keyed'], r['bytes'], r['max_ms']) for r in rows})
        assert len({(r['id'], r['mode'], r['keyed']) for r in rows}) == count, 'duplicate P4 rows'
        for r in rows:
            assert len(r['samples_ms']) == 30 and r['median_ms'] == statistics.median(r['samples_ms'])
            assert 0 <= r['median_ms'] <= r['max_ms'] and r['ratio'] == r['median_ms'] / r['max_ms']
    assert covered[0] == covered[1], 'the clients were timed on different cases'


def write_receipt(path, result):
    """JSON with one line for a value and one line for a timed row."""
    import json
    lines = []
    for key, value in result.items():
        if key in ROWS.values() and value:
            text = '[\n    ' + ',\n    '.join(json.dumps(row) for row in value) + '\n  ]'
        else:
            text = json.dumps(value)
        lines.append('  ' + json.dumps(key) + ': ' + text)
    path.write_text('{\n' + ',\n'.join(lines) + '\n}\n')
