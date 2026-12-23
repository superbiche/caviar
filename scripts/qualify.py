#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas

"""Installed-binding oracle and P4 gate; evidence contains metadata only."""
from binding_artifacts import FILES, ROWS, open_clients, over_budget, worst_ratio, write_receipt
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import statistics
import sys
import time

from caviar_redact.client import _manifest_identity

ROOT = Path(__file__).resolve().parents[1]


from campaign_inputs import materialize


def run(args):
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 14):
        raise ValueError("direct reference gate requires canonical CPython 3.14; use qualify_compat for targets")
    provenance = json.loads((ROOT / "docs/UPSTREAM.json").read_text())
    counts = provenance["corpus_counts"]
    package_dir = Path(sys.modules["caviar_redact"].__file__).resolve().parent
    identity = _manifest_identity(json.loads((package_dir / "_bin/manifest.json").read_text()))
    reference_path = Path(args.reference) if args.reference else ROOT / provenance["reference_fixture"]
    if hashlib.sha256(reference_path.read_bytes()).hexdigest() != provenance["reference_sha256"]:
        raise SystemExit("Reference hash mismatch")
    corpus_path = Path(args.corpus) if args.corpus else ROOT / provenance["corpus_fixture"]
    raw = corpus_path.read_bytes()
    if corpus_path.suffix == ".gz":
        raw = gzip.decompress(raw)
    if hashlib.sha256(raw).hexdigest() != identity["corpus"]:
        raise SystemExit("Corpus hash mismatch")
    seeds = [json.loads(line) for line in raw.splitlines() if line]
    if len(seeds) != counts["seeds"]:
        raise SystemExit("Corpus count mismatch")
    from oracle_loader import load
    module = load(provenance, "caviar_qualification_reference", reference_path)
    # Synthetic qualification key shared with Caviar's native corpus gate.
    key = bytes(range(32))
    references = {False: module.Redactor(), True: module.Redactor(key=key)}
    clients = {False: open_clients(None), True: open_clients(key)}
    artifacts = {name: hashlib.sha256((package_dir / name).read_bytes()).hexdigest()
                 for name in FILES}
    wheel = ROOT / "dist" / ("caviar_redact-" + identity["release"] + "-py3-none-linux_x86_64.whl")
    result = {"artifact_hashes": artifacts,
              "wheel_sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
              "identity": identity, "reference_sha256": provenance["reference_sha256"],
              "python": platform.python_version(), "platform": platform.platform(),
              "binding_path": str(package_dir.relative_to(ROOT)),
              "samples_per_row": args.samples, "warmups": 1, "cases": 0,
              "mismatches": [], **{rows: [] for rows in ROWS.values()}, "load_before": list(os.getloadavg())}
    try:
        for seed in seeds:
            text = materialize(seed)
            modes = [("text", text)]
            if seed.get("structured"):
                modes.append(("value", json.loads(text)))
            for keyed in (False, True):
                for mode, value in modes:
                    reference = references[keyed]
                    expected = reference.string(value) if mode == "text" else reference.json_value(value)
                    result["cases"] += 1
                    for name, client in clients[keyed].items():
                        call = client.string if mode == "text" else client.value
                        actual = call(value)
                        label = {"id": seed["id"], "mode": mode, "keyed": keyed}
                        if actual != expected:
                            result["mismatches"].append(dict(label, client=name))
                        # Existing P4 condition, measured on the full Python call.
                        if seed["tier"] == "perf" and args.samples:
                            durations = []
                            call(value)
                            for _ in range(args.samples):
                                start = time.perf_counter_ns()
                                output = call(value)
                                durations.append((time.perf_counter_ns() - start) / 1e6)
                                if output != expected:
                                    result["mismatches"].append(dict(label, client=name, timed=True))
                            median = statistics.median(durations)
                            result[ROWS[name]].append(dict(label, bytes=len(text.encode()),
                                max_ms=seed["max_ms"], samples_ms=durations,
                                median_ms=median, ratio=median / seed["max_ms"]))
            if result["cases"] % 50 < 4:
                print(f"Binding cases: {result['cases']}/{counts['parity_cases']}", flush=True)
    finally:
        for pair in clients.values():
            for client in pair.values():
                client.close()
    result["load_after"] = list(os.getloadavg())
    result["p4_over_budget"] = over_budget(result)
    result["worst_ratio"] = worst_ratio(result)
    write_receipt(Path(args.output), result)
    print(json.dumps({k: result[k] for k in ("cases", "mismatches", "worst_ratio", "p4_over_budget")}))
    if result["cases"] != counts["parity_cases"] or result["mismatches"] or result["p4_over_budget"]:
        raise SystemExit(1)
    if args.samples and any(len(result[rows]) != counts["p4_rows"] for rows in ROWS.values()):
        raise SystemExit("P4 row count mismatch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference", default=None)
    parser.add_argument("--corpus", default=None)
    parser.add_argument("--output", default=str(ROOT / "tmp/delivery-work/qualification.json"))
    parser.add_argument("--samples", type=int, choices=(0, 15, 30), default=30)
    run(parser.parse_args())
