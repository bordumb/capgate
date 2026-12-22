#!/usr/bin/env python3
"""Offline compatibility checks using synthetic commits and registry archives."""

import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parent


class DcoTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Example Author")
        self.git("config", "user.email", "author@example.org")
        self.git("config", "commit.gpgsign", "false")
        self.git("commit", "--allow-empty", "-m", "Pre-policy history")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

    def check(self, base):
        return subprocess.run(
            [sys.executable, SCRIPTS / "check_dco.py", "--base", base],
            cwd=self.root,
            text=True,
            capture_output=True,
        )

    def test_entire_range_and_trailers(self):
        self.git("commit", "--allow-empty", "-s", "-m", "Signed")
        self.assertEqual(self.check("HEAD~1").returncode, 0)
        self.git("commit", "--allow-empty", "-m", "Missing")
        self.git("commit", "--allow-empty", "-s", "-m", "Signed tip")
        result = self.check("HEAD~3")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stderr.count("missing Signed-off-by"), 1)
        self.assertNotEqual(self.check("nonexistent").returncode, 0)

    def test_author_must_sign_in_final_trailers(self):
        other = "Signed-off-by: Someone Else <other@example.org>"
        author = "Signed-off-by: Example Author <author@example.org>"
        for trailer in (other, author + "\n\nMore body text"):
            self.git("commit", "--allow-empty", "-m", "Subject", "-m", trailer)
            self.assertNotEqual(self.check("HEAD~1").returncode, 0)
        self.git(
            "commit", "--allow-empty", "-m", "Subject", "-m", other + "\n" + author
        )
        self.assertEqual(self.check("HEAD~1").returncode, 0)


class LicenseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "scripts/compliance").mkdir(parents=True)
        shutil.copy(SCRIPTS / "check_licenses.py", self.root / "scripts/compliance")
        shutil.copy(SCRIPTS.parents[1] / "LICENSE", self.root)
        (self.root / "Cargo.toml").write_text(
            '[workspace.package]\nlicense = "Apache-2.0"\n'
        )
        self.cache = self.root / "registry/cache/index.crates.io-test"
        self.cache.mkdir(parents=True)
        self.report = self.root / "compliance/cargo-licenses.csv"

    def dependency(self, license_line):
        archive = self.cache / "example-1.0.0.crate"
        data = (
            '[package]\nname = "example"\nversion = "1.0.0"\n' + license_line
        ).encode()
        with tarfile.open(archive, "w:gz") as out:
            member = tarfile.TarInfo("example-1.0.0/Cargo.toml")
            member.size = len(data)
            out.addfile(member, io.BytesIO(data))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        local = "".join(
            f'[[package]]\nname = "capgate-{n}"\n'
            for n in ("cli", "connector", "crypto", "files", "protocol", "runtime", "sdk")
        )
        (self.root / "Cargo.lock").write_text(
            local + '[[package]]\nname = "example"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum = "{digest}"\n'
        )
        return archive

    def check(self, *args):
        return subprocess.run(
            [sys.executable, "scripts/compliance/check_licenses.py", "--offline", *args],
            cwd=self.root,
            env={**os.environ, "CARGO_HOME": str(self.root)},
            text=True,
            capture_output=True,
        )

    def test_inventory_and_integrity(self):
        archive = self.dependency('license = "(MIT OR Apache-2.0) AND Unicode-3.0"')
        self.assertEqual(self.check("--write").returncode, 0)
        self.assertIn(",MIT AND Unicode-3.0,", self.report.read_text())
        self.assertEqual(self.check().returncode, 0)
        self.report.write_text("stale")
        self.assertIn("Stale license inventory", self.check().stderr)
        archive.write_bytes(b"changed")
        self.assertIn("differs from Cargo.lock", self.check("--write").stderr)

    def test_new_or_incomplete_license_requires_review(self):
        for line in (
            "",
            'license-file = "COPYING"',
            'license = "MIT AND GPL-3.0-only"',
        ):
            self.dependency(line)
            result = self.check("--write")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("license review required", result.stderr)
        self.assertFalse(self.report.exists())

    def test_new_sources_and_root_license_changes_fail(self):
        self.dependency('license = "MIT"')
        lock = self.root / "Cargo.lock"
        lock.write_text(lock.read_text().replace("registry+", "git+"))
        self.assertIn("unreviewed dependency source", self.check("--write").stderr)
        self.dependency('license = "MIT"')
        (self.root / "LICENSE").write_text("different terms")
        self.assertIn("root LICENSE differs", self.check("--write").stderr)
        self.assertFalse(self.report.exists())


if __name__ == "__main__":
    unittest.main()
