#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas

"""Offline local wheel build with the compilers that mise.toml pins."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import tomllib
import subprocess
import sys
import shutil
from archives import build_wheel, metadata
from fast_profile_oracle import check_fast_rows
from oracle_loader import load
from provenance import verify

ROOT = Path(__file__).resolve().parents[1]
# The oldest C library the shared library runs on. zig brings its own copy of the
# interface, so the one of the build machine changes nothing in the artifact.
LIBRARY_TARGET = "x86_64-linux-gnu.2.28"


def compilers():
    """The Go and zig versions that mise.toml pins: the only place that names them."""
    tools = tomllib.loads((ROOT / "mise.toml").read_text())["tools"]
    return {"go": f"go version go{tools['go']} linux/amd64", "zig": tools["zig"]}


def installed(command, expected, cwd, environment):
    """What `command` prints, which must be the pinned compiler. The packages of the
    distribution have no part in it: `dnf upgrade` cannot change what is built (#2193)."""
    try:
        found = subprocess.run(command, cwd=cwd, env=environment, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True).stdout.strip()
    except FileNotFoundError:
        found = ""
    if found != expected:
        raise SystemExit(f"{command[0]} on PATH is {found or 'missing'!r}; mise.toml pins {expected!r}. "
                         "Install that version and put the mise shims first on PATH; no fetch attempted")
    return found


def build():
    os.chdir(ROOT)
    os.environ.setdefault("SOURCE_DATE_EPOCH", "1791576000")
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise SystemExit("Only qualified Linux/amd64 builds are supported")
    from prepare import prepare
    prepare()
    provenance = verify()
    for name, expected in provenance["runtime_files"].items():
        if hashlib.sha256((ROOT / "redact" / name).read_bytes()).hexdigest() != expected:
            raise SystemExit("Upstream runtime hash mismatch")
    declared_rules = re.search(r'const RulesVersion = "([^"\n]+)"', (ROOT / "redact/redact.go").read_text())
    if declared_rules is None or declared_rules.group(1) != provenance["rules"]:
        raise SystemExit("RulesVersion does not match the pinned input")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    identity = {"protocol": 1, "release": project["version"], "rules": provenance["rules"],
                "source": provenance["source"], "corpus": provenance["corpus_sha256"]}
    work = ROOT / "tmp/delivery-work"
    for name in ("cache", "temp", "pycache"):
        (work / name).mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ, GOCACHE=str(work / "cache"), GOTMPDIR=str(work / "temp"),
                       GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local", MISE_OFFLINE="1",
                       ZIG_GLOBAL_CACHE_DIR=str(work / "cache/zig"), ZIG_LOCAL_CACHE_DIR=str(work / "cache/zig"),
                       CGO_ENABLED="0", GOOS="linux", GOARCH="amd64", GOAMD64="v1")
    # Safe audits the current module tree. Keep historical experiments/caches
    # outside the actual build input; the gate is unchanged and still runs.
    build_source = work / "worker-build-source"
    if build_source.exists():
        shutil.rmtree(build_source)
    build_source.mkdir()
    shutil.copyfile(ROOT / "go.mod", build_source / "go.mod")
    shutil.copyfile(ROOT / "go.sum", build_source / "go.sum")
    for name in ("cmd", "internal", "egress"):
        shutil.copytree(ROOT / name, build_source / name)
    (build_source / "redact").mkdir()
    for name in provenance["runtime_files"]:
        shutil.copyfile(ROOT / "redact" / name, build_source / "redact" / name)
    pinned = compilers()
    compiler = installed(["go", "version"], pinned["go"], build_source, environment)
    zig = installed(["zig", "version"], pinned["zig"], build_source, environment)
    destination = ROOT / "python/caviar_redact/_bin"
    destination.mkdir(parents=True, exist_ok=True)
    worker = destination / "caviar-redact-worker"
    flags = ["-trimpath", "-buildvcs=false", "-ldflags=-s -w -X main.release=" + identity["release"] +
             " -X main.source=" + identity["source"] + " -X main.corpus=" + identity["corpus"]]
    subprocess.run(["go", "build", *flags, "-o", str(worker), "./cmd/redact-worker"],
                   cwd=build_source, env=environment, check=True)
    worker.chmod(0o755)
    # The library of the in-process client needs a C toolchain and links libc: zig
    # is both, at one pinned version. The worker stays static.
    library = destination / "libcaviar-redact.so"
    linker = f"zig {zig} {LIBRARY_TARGET}"
    subprocess.run(["go", "build", "-buildmode=c-shared", *flags, "-o", str(library), "./cmd/redact-library"],
                   cwd=build_source, env=dict(environment, CGO_ENABLED="1", CC=f"zig cc -target {LIBRARY_TARGET}"), check=True)
    library.with_suffix(".h").unlink()
    library.chmod(0o644)
    manifest = {"identity": identity, "target": "linux/amd64", "goamd64": "v1",
                "compiler": compiler, "cgo": False, "size": worker.stat().st_size,
                "sha256": hashlib.sha256(worker.read_bytes()).hexdigest(),
                "library": {"name": library.name, "cgo": True, "linker": linker, "size": library.stat().st_size,
                            "sha256": hashlib.sha256(library.read_bytes()).hexdigest()},
                "upstream": provenance}
    definitions = json.loads((ROOT / "docs/RULE-PROFILES.json").read_text())
    assert definitions["schema"] == "caviar-rule-profiles/1"
    assert set(definitions["profiles"]) == {"full-1", "fast-1"}, "unqualified profile"
    descriptor=definitions["profiles"]["full-1"]
    assert set(descriptor)=={"name","rules","source","ordered_rules"}
    assert descriptor["name"]=="full-1" and descriptor["rules"]==provenance["rules"] and descriptor["source"]==provenance["source"], "profile/source skew"
    fast=definitions["profiles"]["fast-1"]
    assert set(fast)==set(descriptor) and fast["name"]=="fast-1" and fast["rules"]==provenance["rules"] and fast["source"]==provenance["source"], "fast profile/source skew"
    check_fast_rows(load(provenance, "caviar_build_reference"), definitions["profiles"])
    manifest["rule_profiles"] = {name: hashlib.sha256(json.dumps(profile,sort_keys=True,separators=(",", ":")).encode()).hexdigest()
                                for name,profile in definitions["profiles"].items()}
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    result = build_wheel(ROOT / "dist")
    # The clients refuse a manifest whose release is not the version of their package.
    # An installed wheel states it; this states it for the source tree, which the tests import.
    stated = ROOT / "python/caviar_redact.egg-info"
    stated.mkdir(exist_ok=True)
    (stated / "PKG-INFO").write_bytes(metadata(project))
    wheel = ROOT / "dist" / result
    print(json.dumps({"wheel": str(wheel), "sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
                      "worker_sha256": manifest["sha256"], "library_sha256": manifest["library"]["sha256"]}))


if __name__ == "__main__":
    build()
