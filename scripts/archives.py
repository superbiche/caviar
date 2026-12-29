# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""The archives of a release, written with the standard library alone (#2193).

The commit gate builds the release again and compares its bytes with the qualified
ones, so nothing that a system upgrade replaces may shape them. Two versions of zlib
compress one input to different bytes, so the members are stored, not compressed. A
build backend writes its own version into the wheel, so this module is the backend:
pyproject.toml names it for `pip wheel .`, which packs what scripts/build.py built.
"""
import base64
import hashlib
import os
from pathlib import Path
import struct
import time
import tomllib
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "caviar_redact"
WORKER = "_bin/caviar-redact-worker"
BINARIES = (WORKER, "_bin/libcaviar-redact.so", "_bin/manifest.json")
TAG = "py3-none-linux_x86_64"


def metadata(project):
    """The METADATA file. A field of pyproject.toml that it cannot state is refused."""
    unstated = set(project) - {"name", "version", "description", "requires-python", "license",
                               "license-files", "readme", "dependencies"}
    if unstated or project["dependencies"]:
        raise SystemExit(f"scripts/archives.py does not write {sorted(unstated) or 'dependencies'}")
    lines = ["Metadata-Version: 2.4", "Name: " + project["name"], "Version: " + project["version"],
             "Summary: " + project["description"], "License-Expression: " + project["license"],
             *("License-File: " + name for name in project["license-files"]),
             "Requires-Python: " + project["requires-python"], "Description-Content-Type: text/markdown"]
    return ("\n".join(lines) + "\n\n" + (ROOT / project["readme"]).read_text()).encode()


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    """Write the wheel into wheel_directory and return its name (PEP 517)."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    release = PACKAGE + "-" + project["version"]
    package, info = release + ".data/purelib/" + PACKAGE + "/", release + ".dist-info/"
    source = ROOT / "python" / PACKAGE
    members = {package + path.name: path.read_bytes() for path in sorted(source.glob("*.py"))}
    members.update({package + name: (source / name).read_bytes() for name in BINARIES})
    members.update({info + "licenses/" + name: (ROOT / name).read_bytes() for name in project["license-files"]})
    members[info + "METADATA"] = metadata(project)
    members[info + "WHEEL"] = ("Wheel-Version: 1.0\nGenerator: caviar scripts/archives.py\n"
                               f"Root-Is-Purelib: false\nTag: {TAG}\n").encode()
    record = [f"{name},sha256={base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()},{len(data)}\n"
              for name, data in members.items()]
    members[info + "RECORD"] = "".join([*record, info + "RECORD,,\n"]).encode()
    date = time.gmtime(int(os.environ.get("SOURCE_DATE_EPOCH", "1791576000")))[:6]
    wheel = Path(wheel_directory) / f"{release}-{TAG}.whl"
    wheel.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(wheel, "w", zipfile.ZIP_STORED) as archive:
        for name, data in members.items():
            member = zipfile.ZipInfo(name, date)
            member.create_system = 3  # Unix: the mode below holds
            member.external_attr = (0o100755 if name == package + WORKER else 0o100644) << 16
            archive.writestr(member, data)
    return wheel.name


def gzip_stored(data):
    """data as a gzip file (RFC 1952) of stored blocks (RFC 1951, 3.2.4)."""
    blocks = [data[at:at + 0xFFFF] for at in range(0, len(data), 0xFFFF)] or [b""]
    body = b"".join(struct.pack("<BHH", number == len(blocks), len(block), len(block) ^ 0xFFFF) + block
                    for number, block in enumerate(blocks, 1))
    return b"\x1f\x8b\x08" + bytes(6) + b"\xff" + body + struct.pack("<II", zlib.crc32(data), len(data) & 0xFFFFFFFF)
