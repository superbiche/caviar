# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Michel Tomas
"""The packages of the system do not shape the archives of a release (#2193)."""
import base64
import gzip
import hashlib
import importlib.metadata
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tempfile
import tomllib
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        """scripts/archives.py on a copy of its inputs, with small binaries, and on a
        system without setuptools whose zlib refuses to compress."""
        spec = importlib.util.spec_from_file_location("caviar_archives", ROOT / "scripts/archives.py")
        self.archives = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.archives)
        directory = tempfile.TemporaryDirectory(prefix="caviar-archives-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
        for name in ("pyproject.toml", self.project["readme"], *self.project["license-files"]):
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, self.root / name)
        self.package = self.root / "python/caviar_redact"
        (self.package / "_bin").mkdir(parents=True)
        for source in (ROOT / "python/caviar_redact").glob("*.py"):
            shutil.copyfile(source, self.package / source.name)
        for name in self.archives.BINARIES:
            (self.package / name).write_bytes(name.encode() * 40)
        for patch in (mock.patch.object(self.archives, "ROOT", self.root),
                      mock.patch.dict(sys.modules, {"setuptools": None}),
                      mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": "1791576000"}),
                      mock.patch("zlib.compressobj", side_effect=AssertionError("compressed by the zlib of the system")),
                      mock.patch("zlib.compress", side_effect=AssertionError("compressed by the zlib of the system"))):
            patch.start()
            self.addCleanup(patch.stop)

    def wheel(self):
        return self.root / "dist" / self.archives.build_wheel(self.root / "dist")

    def test_wheel_is_complete_and_installable(self):
        wheel = self.wheel()
        release = "caviar_redact-" + self.project["version"]
        self.assertEqual(wheel.name, release + "-py3-none-linux_x86_64.whl")
        with zipfile.ZipFile(wheel) as archive:
            members = {member.filename: archive.read(member) for member in archive.infolist()}
            modes = {member.filename: member.external_attr >> 16 for member in archive.infolist()}
            self.assertEqual({member.compress_type for member in archive.infolist()}, {zipfile.ZIP_STORED})
            archive.extractall(self.root / "installed")
        prefix = release + ".data/purelib/caviar_redact/"
        files = {str(path.relative_to(self.package)): path.read_bytes()
                 for path in self.package.rglob("*") if path.is_file()}
        self.assertEqual({name.removeprefix(prefix): data for name, data in members.items() if name.startswith(prefix)}, files)
        self.assertEqual({name for name, mode in modes.items() if mode != 0o100644}, {prefix + self.archives.WORKER})
        record = release + ".dist-info/RECORD"
        self.assertEqual(members[record].decode().splitlines(),
                         [f"{name},sha256={base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')},{len(data)}"
                          for name, data in members.items() if name != record] + [record + ",,"])
        described = importlib.metadata.PathDistribution(self.root / "installed" / (release + ".dist-info"))
        self.assertEqual((described.name, described.version), ("caviar-redact", self.project["version"]))
        self.assertFalse(described.requires)
        stated = described.metadata
        self.assertEqual((stated["Requires-Python"], stated["License-Expression"], stated["Summary"]),
                         (self.project["requires-python"], self.project["license"], self.project["description"]))
        self.assertEqual(stated.get_all("License-File"), self.project["license-files"])
        self.assertEqual(stated.get_payload(), (ROOT / self.project["readme"]).read_text())
        for name in self.project["license-files"]:
            self.assertEqual(members[release + ".dist-info/licenses/" + name], (ROOT / name).read_bytes())

    def test_same_sources_give_the_same_wheel(self):
        first = self.wheel().read_bytes()
        for path in self.package.rglob("*"):
            os.utime(path, (1, 1))
            path.chmod(0o700)
        self.assertEqual(self.wheel().read_bytes(), first)

    def test_wheel_refuses_what_it_would_leave_out(self):
        pyproject = self.root / "pyproject.toml"
        text = pyproject.read_text()
        for name, changed in (("dependencies", text.replace("dependencies = []", 'dependencies = ["other"]')),
                              ("keywords", text.replace("dependencies = []", 'dependencies = []\nkeywords = ["other"]'))):
            pyproject.write_text(changed)
            with self.subTest(name), self.assertRaisesRegex(SystemExit, name):
                self.wheel()
        pyproject.write_text(text)
        (self.package / self.archives.WORKER).unlink()
        with self.assertRaises(FileNotFoundError):
            self.wheel()

    def test_stored_gzip_reads_back(self):
        for size in (0, 1, 0xFFFF, 0x10000, 3 * 0xFFFF, 200_000):
            data = bytes(at * 7 % 251 for at in range(size))
            with self.subTest(size=size):
                self.assertEqual(gzip.decompress(self.archives.gzip_stored(data)), data)


if __name__ == "__main__":
    unittest.main()
