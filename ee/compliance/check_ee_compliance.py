#!/usr/bin/env python3
"""Verify Enterprise Edition licensing, manifest isolation, and locked dependency compliance."""

import argparse
import csv
import hashlib
import io
import os
from pathlib import Path
import re
import sys
import tarfile
import tomllib
from urllib.request import urlopen

EE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = EE_ROOT.parent
REPORT = EE_ROOT / "compliance/cargo-licenses.csv"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CACHE = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
ROOT_APACHE_SHA256 = "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2"

LOCAL_OSS = {"capgate-" + n for n in ("crypto", "files", "protocol", "runtime", "sdk")}
LOCAL_EE = {"capgate-ee-" + n for n in ("broker", "cli", "postgres", "sessions", "siem", "witness")}

# Permissive non-copyleft expressions approved for proprietary Enterprise Edition linking.
APPROVED_CHOICES = {
    "0BSD OR MIT OR Apache-2.0": "MIT",
    "Apache-2.0": "Apache-2.0",
    "Apache-2.0 AND ISC": "Apache-2.0 AND ISC",
    "Apache-2.0 OR BSL-1.0": "Apache-2.0",
    "Apache-2.0 OR BSL-1.0 OR MIT": "MIT",
    "Apache-2.0 OR ISC OR MIT": "MIT",
    "Apache-2.0 OR MIT": "MIT",
    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT": "MIT",
    "BSD-2-Clause OR Apache-2.0 OR MIT": "MIT",
    "BSD-3-Clause": "BSD-3-Clause",
    "ISC": "ISC",
    "MIT": "MIT",
    "MIT OR Apache-2.0": "MIT",
    "MIT OR Apache-2.0 OR BSD-1-Clause": "MIT",
    "MIT OR Apache-2.0 OR LGPL-2.1-or-later": "MIT",
    "MIT OR Apache-2.0 OR Zlib": "MIT",
    "MIT OR Zlib OR Apache-2.0": "MIT",
    "MIT/Apache-2.0": "MIT",
    "Unicode-3.0": "Unicode-3.0",
    "Unicode-DFS-2016": "Unicode-DFS-2016",
    "Unlicense OR MIT": "MIT",
    "Zlib OR Apache-2.0 OR MIT": "MIT",
    "(MIT OR Apache-2.0) AND Unicode-3.0": "MIT AND Unicode-3.0",
    "(MIT OR Apache-2.0) AND Unicode-DFS-2016": "MIT AND Unicode-DFS-2016",
}

FORBIDDEN_COPYLEFT_TOKENS = ("AGPL", "GPL", "LGPL", "MPL", "SSPL", "EUPL", "CC-BY-SA")


def load_crate_archive(name: str, version: str, offline: bool, cache_dir: Path = CACHE) -> bytes:
    filename = f"{name}-{version}.crate"
    cached = next(cache_dir.glob("index.crates.io-*/" + filename), None)
    if cached is None and (cache_dir / filename).is_file():
        cached = cache_dir / filename
    if cached:
        return cached.read_bytes()
    if offline:
        raise ValueError(f"missing cached {filename} in offline mode")
    url = f"https://static.crates.io/crates/{name}/{filename}"
    with urlopen(url, timeout=30) as response:
        return response.read()


def inspect_registry_package(
    package: dict, offline: bool, cache_dir: Path = CACHE
) -> tuple[str, str, str, str, str]:
    name, version = package["name"], package["version"]
    if package.get("source") != REGISTRY:
        raise ValueError(f"{name}: unreviewed dependency source {package.get('source')!r}")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or not re.fullmatch(
        r"[0-9][A-Za-z0-9.+-]*", version
    ):
        raise ValueError(f"invalid dependency identity: {name} {version}")
    data = load_crate_archive(name, version, offline, cache_dir=cache_dir)
    digest = hashlib.sha256(data).hexdigest()
    if digest != package.get("checksum"):
        raise ValueError(f"{name} {version}: archive checksum differs from ee/Cargo.lock")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as crate:
        member = crate.getmember(f"{name}-{version}/Cargo.toml")
        if not member.isfile():
            raise ValueError(f"{name}: expected regular Cargo.toml in crate archive")
        with crate.extractfile(member) as manifest:
            metadata = tomllib.load(manifest)["package"]
    if (metadata.get("name"), metadata.get("version")) != (name, version):
        raise ValueError(f"{name} {version}: crate manifest identity mismatch")
    declared = metadata.get("license")
    if not isinstance(declared, str) or "license-file" in metadata:
        raise ValueError(f"{name} {version}: manual license review required for {declared!r}")
    if declared not in APPROVED_CHOICES:
        for tok in FORBIDDEN_COPYLEFT_TOKENS:
            if tok in declared.upper():
                raise ValueError(
                    f"{name} {version}: forbidden copyleft license {declared!r} in ee/Cargo.lock"
                )
        raise ValueError(f"{name} {version}: unapproved license expression {declared!r}")
    return name, version, declared, APPROVED_CHOICES[declared], digest


def check_boundary_and_manifests(repo_root: Path = REPO_ROOT) -> None:
    ee_root = repo_root / "ee"
    root_license = repo_root / "LICENSE"
    if (
        not root_license.is_file()
        or hashlib.sha256(root_license.read_text().encode()).hexdigest() != ROOT_APACHE_SHA256
    ):
        raise ValueError("root LICENSE differs from unmodified Apache-2.0 text")

    notice = repo_root / "NOTICE"
    if not notice.is_file():
        raise ValueError("missing root NOTICE carving out ee/")
    notice_text = notice.read_text()
    if "ee/" not in notice_text or "ee/LICENSE" not in notice_text:
        raise ValueError("root NOTICE must state that ee/ is governed by ee/LICENSE")

    root_cargo = tomllib.loads((repo_root / "Cargo.toml").read_text())
    members = root_cargo.get("workspace", {}).get("members", [])
    if any("ee" in str(m).split("/") for m in members):
        raise ValueError("root Apache-2.0 Cargo.toml must not include ee/ members")

    ee_license = (ee_root / "LICENSE").resolve()
    if not ee_license.is_file():
        raise ValueError("missing ee/LICENSE")
    ee_license_text = ee_license.read_text()
    if "Capgate Enterprise Edition License" not in ee_license_text:
        raise ValueError("ee/LICENSE missing Capgate Enterprise Edition License header")
    if "Licensed under the Apache License" in ee_license_text:
        raise ValueError("ee/LICENSE must not grant Apache-2.0 terms")

    ws_manifest = tomllib.loads((ee_root / "Cargo.toml").read_text())
    ws_pkg = ws_manifest.get("workspace", {}).get("package", {})
    if ws_pkg.get("publish") is not False:
        raise ValueError("ee/Cargo.toml [workspace.package] must set publish = false")
    if "license" in ws_pkg:
        raise ValueError("ee/Cargo.toml [workspace.package] must not set SPDX license")

    crate_manifests = sorted((ee_root / "crates").glob("*/Cargo.toml"))
    if not crate_manifests:
        raise ValueError("no crate manifests found under ee/crates/")
    for manifest_path in crate_manifests:
        rel = manifest_path.relative_to(repo_root)
        data = tomllib.loads(manifest_path.read_text())
        pkg = data.get("package", {})
        if pkg.get("publish") is not False:
            raise ValueError(f"{rel}: publish must be explicitly false")
        if "license" in pkg:
            raise ValueError(
                f"{rel}: forbidden SPDX license field {pkg.get('license')!r}; use license-file -> ee/LICENSE"
            )
        lic_file = pkg.get("license-file")
        if not isinstance(lic_file, str):
            raise ValueError(f"{rel}: missing license-file pointing to ee/LICENSE")
        resolved = (manifest_path.parent / lic_file).resolve()
        if resolved != ee_license:
            raise ValueError(f"{rel}: license-file resolves to {resolved}, expected {ee_license}")


def build_ee_inventory(
    repo_root: Path = REPO_ROOT, offline: bool = False, cache_dir: Path = CACHE
) -> str:
    check_boundary_and_manifests(repo_root)
    lock_path = repo_root / "ee/Cargo.lock"
    if not lock_path.is_file():
        raise ValueError("missing ee/Cargo.lock")
    lock = tomllib.loads(lock_path.read_text())
    local = {p["name"] for p in lock.get("package", []) if "source" not in p}
    expected_local = LOCAL_OSS | LOCAL_EE
    if not local.issubset(expected_local) or not LOCAL_EE.issubset(local):
        raise ValueError(
            f"unexpected local package set in ee/Cargo.lock: {sorted(local)} vs {sorted(expected_local)}"
        )
    rows = [
        inspect_registry_package(p, offline, cache_dir=cache_dir)
        for p in lock.get("package", [])
        if "source" in p
    ]
    if not rows:
        raise ValueError("expected locked registry dependencies in ee/Cargo.lock")
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("name", "version", "declared", "selected", "sha256"))
    writer.writerows(sorted(rows))
    return output.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="require cached crate archives")
    parser.add_argument("--write", action="store_true", help="refresh ee/compliance/cargo-licenses.csv")
    args = parser.parse_args()
    try:
        report = build_ee_inventory(REPO_ROOT, offline=args.offline)
        if args.write:
            REPORT.parent.mkdir(parents=True, exist_ok=True)
            REPORT.write_text(report)
        elif not REPORT.is_file() or REPORT.read_text() != report:
            sys.exit(
                "Stale EE license inventory. Run: python3 ee/compliance/check_ee_compliance.py --write"
            )
        count = len(report.splitlines()) - 1
        print(f"Checked EE proprietary manifests and {count} locked non-copyleft dependencies.")
        return 0
    except (KeyError, OSError, ValueError, tarfile.TarError, tomllib.TOMLDecodeError) as err:
        sys.exit(f"EE compliance check failed: {err}")


if __name__ == "__main__":
    sys.exit(main())
