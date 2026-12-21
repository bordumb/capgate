#!/usr/bin/env python3
"""Negative-control unit tests for Enterprise Edition manifest, license, and copyleft isolation."""

import hashlib
import io
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_ee_compliance as cec

REPO_ROOT = Path(__file__).resolve().parents[2]


def make_synthetic_crate_bytes(name: str, version: str, license_expr: str) -> bytes:
    buf = io.BytesIO()
    manifest = (
        f'[package]\nname = "{name}"\nversion = "{version}"\n'
        f'edition = "2024"\nlicense = "{license_expr}"\n'
    ).encode()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(f"{name}-{version}/Cargo.toml")
        info.size = len(manifest)
        tf.addfile(info, io.BytesIO(manifest))
    return buf.getvalue()


class EeComplianceNegativeTests(unittest.TestCase):
    def _stage_minimal_repo(self, root: Path) -> Path:
        root.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / "LICENSE", root / "LICENSE")
        shutil.copyfile(REPO_ROOT / "NOTICE", root / "NOTICE")
        shutil.copyfile(REPO_ROOT / "Cargo.toml", root / "Cargo.toml")
        ee = root / "ee"
        ee.mkdir()
        shutil.copyfile(REPO_ROOT / "ee/LICENSE", ee / "LICENSE")
        shutil.copyfile(REPO_ROOT / "ee/Cargo.toml", ee / "Cargo.toml")
        shutil.copyfile(REPO_ROOT / "ee/Cargo.lock", ee / "Cargo.lock")
        for crate_toml in (REPO_ROOT / "ee/crates").glob("*/Cargo.toml"):
            dst = ee / "crates" / crate_toml.parent.name
            dst.mkdir(parents=True)
            shutil.copyfile(crate_toml, dst / "Cargo.toml")
        return root

    def test_live_ee_workspace_passes_boundary_and_offline_inventory(self):
        report = cec.build_ee_inventory(REPO_ROOT, offline=False)
        self.assertIn("postgres,", report)
        self.assertEqual((REPO_ROOT / "ee/compliance/cargo-licenses.csv").read_text(), report)

    def test_rejects_publish_true_in_ee_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._stage_minimal_repo(Path(tmp))
            m = root / "ee/crates/capgate-ee-postgres/Cargo.toml"
            m.write_text(m.read_text().replace("publish = false", "publish = true"))
            with self.assertRaisesRegex(ValueError, "publish must be explicitly false"):
                cec.check_boundary_and_manifests(root)

    def test_rejects_apache2_or_mit_license_field_in_ee_manifest(self):
        for forbidden in ("Apache-2.0", "MIT"):
            with self.subTest(spdx=forbidden), tempfile.TemporaryDirectory() as tmp:
                root = self._stage_minimal_repo(Path(tmp))
                m = root / "ee/crates/capgate-ee-broker/Cargo.toml"
                m.write_text(
                    m.read_text().replace("publish = false", f'publish = false\nlicense = "{forbidden}"')
                )
                with self.assertRaisesRegex(ValueError, "forbidden SPDX license field"):
                    cec.check_boundary_and_manifests(root)

    def test_rejects_wrong_license_file_target_in_ee_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._stage_minimal_repo(Path(tmp))
            m = root / "ee/crates/capgate-ee-cli/Cargo.toml"
            m.write_text(
                m.read_text().replace('license-file = "../../LICENSE"', 'license-file = "../../../LICENSE"')
            )
            with self.assertRaisesRegex(ValueError, "license-file resolves to"):
                cec.check_boundary_and_manifests(root)

    def test_rejects_gpl_copyleft_dependency_in_ee_lockfile(self):
        for expr in ("GPL-3.0-only", "LGPL-3.0-only", "MPL-2.0"):
            with self.subTest(license=expr), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                self._stage_minimal_repo(base / "repo")
                cache = base / "cache"
                cache.mkdir()
                raw = make_synthetic_crate_bytes("tainted-copyleft", "0.1.0", expr)
                sha = hashlib.sha256(raw).hexdigest()
                (cache / "tainted-copyleft-0.1.0.crate").write_bytes(raw)
                pkg = {
                    "name": "tainted-copyleft",
                    "version": "0.1.0",
                    "source": cec.REGISTRY,
                    "checksum": sha,
                }
                with self.assertRaisesRegex(ValueError, "forbidden copyleft license"):
                    cec.inspect_registry_package(pkg, offline=True, cache_dir=cache)

    def test_rejects_root_cargo_referencing_ee_or_missing_notice(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._stage_minimal_repo(Path(tmp))
            cargo = root / "Cargo.toml"
            cargo.write_text(
                cargo.read_text().replace(
                    '"crates/capgate-cli",',
                    '"crates/capgate-cli", "ee/crates/capgate-ee-cli",',
                )
            )
            with self.assertRaisesRegex(ValueError, "must not include ee/ members"):
                cec.check_boundary_and_manifests(root)


if __name__ == "__main__":
    unittest.main()
