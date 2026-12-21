#!/usr/bin/env python3
"""Unit tests for automated release bundle verification and manifest synchronization."""

import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prepare_release
import verify_release_bundle as vrb


class ReleaseAutomationTests(unittest.TestCase):
    def test_manifests_are_synchronized(self):
        version = prepare_release.check_sync()
        self.assertRegex(version, r"^[0-9]+\.[0-9]+\.[0-9]+")

    def test_leak_scanner_rejects_private_docs_keys_and_tokens(self):
        cases = [
            ("pkg/docs/private/vision.md", b"confidential"),
            ("pkg/caller.key", b"raw-key-bytes"),
            ("pkg/state.db", b"sqlite"),
            ("pkg/README.md", b"token ghp_" + b"a" * 36),
            ("pkg/cert.txt", b"-----BEGIN PRIVATE KEY-----\nabc"),
        ]
        for member_name, payload in cases:
            with self.subTest(member=member_name), tempfile.TemporaryDirectory() as tmp:
                archive = Path(tmp) / "bad.tar.gz"
                with tarfile.open(archive, "w:gz") as tf:
                    info = tarfile.TarInfo(member_name)
                    info.size = len(payload)
                    tf.addfile(info, io.BytesIO(payload))
                with self.assertRaises(ValueError):
                    vrb.scan_archive_for_leaks(archive)

    def test_leak_scanner_accepts_clean_regular_files_including_private_rs_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "clean.tar.gz"
            payload = b"pub fn serve_private() {}\n"
            with tarfile.open(archive, "w:gz") as tf:
                info = tarfile.TarInfo("capgate-0.1.0/src/mount/private.rs")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            self.assertEqual(vrb.scan_archive_for_leaks(archive), 1)

    def test_checksum_manifest_rejects_unlisted_or_tampered_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            f = d / "artifact.tar.gz"
            f.write_bytes(b"clean-bytes")
            sha = hashlib.sha256(b"clean-bytes").hexdigest()
            (d / "SHA256SUMS").write_text(f"{sha}  artifact.tar.gz\n")
            self.assertEqual(
                vrb.verify_checksum_manifest(d), {"artifact.tar.gz": sha}
            )
            (d / "extra.tgz").write_bytes(b"unlisted")
            with self.assertRaises(ValueError):
                vrb.verify_checksum_manifest(d)
            (d / "extra.tgz").unlink()
            f.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                vrb.verify_checksum_manifest(d)


if __name__ == "__main__":
    unittest.main()
