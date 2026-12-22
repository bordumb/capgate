#!/usr/bin/env python3
"""Check the root license and inventory locked dependencies without running Cargo."""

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


ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "compliance/cargo-licenses.csv"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CACHE = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
LICENSE_SHA256 = "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2"
LOCAL = {
    "capgate-" + name
    for name in ("cli", "connector", "crypto", "files", "protocol", "runtime", "sdk")
}

# Approve complete published expressions. A new combination requires review,
# even when it contains a familiar identifier. Keep every AND obligation.
CHOICES = {
    "Apache-2.0": "Apache-2.0",
    "Apache-2.0 AND ISC": "Apache-2.0 AND ISC",
    "Apache-2.0 OR ISC OR MIT": "MIT",
    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT": "MIT",
    "BSD-3-Clause": "BSD-3-Clause",
    "ISC": "ISC",
    "MIT": "MIT",
    "Apache-2.0 OR MIT": "MIT",
    "BSD-2-Clause OR Apache-2.0 OR MIT": "MIT",
    "MIT OR Apache-2.0": "MIT",
    "MIT/Apache-2.0": "MIT",
    "MIT OR Apache-2.0 OR BSD-1-Clause": "MIT",
    "Unlicense OR MIT": "MIT",
    "MIT OR Apache-2.0 OR LGPL-2.1-or-later": "MIT",
    "(MIT OR Apache-2.0) AND Unicode-3.0": "MIT AND Unicode-3.0",
}


def archive(name, version, offline):
    filename = f"{name}-{version}.crate"
    cached = next(CACHE.glob("index.crates.io-*/" + filename), None)
    if cached:
        return cached.read_bytes()
    if offline:
        raise ValueError(f"missing cached {filename} in offline mode")
    url = f"https://static.crates.io/crates/{name}/{filename}"
    with urlopen(url, timeout=30) as response:
        return response.read()


def inspect_archive(package, offline):
    name, version = package["name"], package["version"]
    if package["source"] != REGISTRY:
        raise ValueError(f"{name}: unreviewed dependency source")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or not re.fullmatch(
        r"[0-9][A-Za-z0-9.+-]*", version
    ):
        raise ValueError("invalid dependency name or version")
    data = archive(name, version, offline)
    digest = hashlib.sha256(data).hexdigest()
    if digest != package["checksum"]:
        raise ValueError(f"{name} {version}: archive differs from Cargo.lock")
    # Read only the published manifest. Never unpack files or run build scripts.
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as crate:
        member = crate.getmember(f"{name}-{version}/Cargo.toml")
        if not member.isfile():
            raise ValueError(f"{name}: expected a regular manifest")
        with crate.extractfile(member) as manifest:
            metadata = tomllib.load(manifest)["package"]
    if (metadata["name"], metadata["version"]) != (name, version):
        raise ValueError(f"{name} {version}: manifest identity mismatch")
    declared = metadata.get("license")
    if not isinstance(declared, str) or "license-file" in metadata:
        raise ValueError(f"{name} {version}: license review required for {declared!r}")
    return name, version, declared, digest


def review(package, offline):
    name, version, declared, digest = inspect_archive(package, offline)
    if declared not in CHOICES:
        raise ValueError(f"{name} {version}: license review required for {declared!r}")
    return name, version, declared, CHOICES[declared], digest


def inventory(offline):
    root = tomllib.loads((ROOT / "Cargo.toml").read_text())
    if root["workspace"]["package"]["license"] != "Apache-2.0":
        raise ValueError("workspace license must be Apache-2.0")
    if (
        hashlib.sha256((ROOT / "LICENSE").read_text().encode()).hexdigest()
        != LICENSE_SHA256
    ):
        raise ValueError("root LICENSE differs from the reviewed Apache-2.0 text")
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text())
    local = [p["name"] for p in lock["package"] if "source" not in p]
    if sorted(local) != sorted(LOCAL):
        raise ValueError(
            "local package set changed, review provenance before updating LOCAL"
        )
    rows = [review(p, offline) for p in lock["package"] if "source" in p]
    if not rows:
        raise ValueError("expected locked registry dependencies")
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("name", "version", "declared", "selected", "sha256"))
    writer.writerows(sorted(rows))
    return output.getvalue()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--offline", action="store_true", help="require cached archives"
    )
    parser.add_argument(
        "--write", action="store_true", help="refresh the inventory for review"
    )
    args = parser.parse_args()
    try:
        report = inventory(args.offline)
        if args.write:
            REPORT.parent.mkdir(exist_ok=True)
            REPORT.write_text(report)
        elif REPORT.read_text() != report:
            sys.exit(
                "Stale license inventory. Review the change and run python3 scripts/compliance/check_licenses.py --write."
            )
        print(
            f"Checked Apache-2.0 and {len(report.splitlines()) - 1} locked dependencies."
        )
    except (KeyError, OSError, ValueError, tarfile.TarError) as error:
        sys.exit(f"License check failed: {error}")
