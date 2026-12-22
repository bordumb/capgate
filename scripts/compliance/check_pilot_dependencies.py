"""Inventory extra dependencies in experimental workspaces without approving a release."""

import argparse
import csv
import io
import tomllib
from pathlib import Path
from check_licenses import CHOICES, REGISTRY, ROOT, inspect_archive

REPORT = ROOT / "compliance/pilot-dependencies.csv"


def packages(lock: Path):
    return tomllib.loads(lock.read_text())["package"]


def inventory(offline):
    # The main inventory already covers exact registry archives. A pilot
    # cannot silently substitute a different checksum for the same version.
    known = {(p["name"], p["version"]): p["checksum"]
             for p in packages(ROOT / "Cargo.lock") if "source" in p}
    extra = {}
    for folder in ("sessions", "broker", "capgate-wasm", "cua"):
        workspace = ROOT / "integrations" / folder
        if folder in ("capgate-wasm", "cua") and not (workspace / "Cargo.toml").is_file():
            continue
        manifest = tomllib.loads((workspace / "Cargo.toml").read_text())["package"]
        if manifest.get("publish") is not False or manifest["license"] != "Apache-2.0":
            raise ValueError(f"{folder} must remain a non-publishable Apache-2.0 pilot")
        for pkg in packages(workspace / "Cargo.lock"):
            if "source" not in pkg:
                continue
            identity = (pkg["name"], pkg["version"])
            if pkg["source"] != REGISTRY:
                raise ValueError(f"unexpected source for {identity}")
            if identity in known:
                if known[identity] != pkg["checksum"]:
                    raise ValueError(f"checksum conflict for {identity}")
                continue
            name, version, declared, digest = inspect_archive(pkg, offline)
            extra[identity] = (name, version, declared, CHOICES.get(declared, "PENDING REVIEW"), digest)
            known[identity] = digest
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("name", "version", "declared", "root_policy", "sha256"))
    writer.writerows(sorted(extra.values()))
    return output.getvalue()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--require-approved", action="store_true")
    parser.add_argument("--write", action="store_true")
    options = parser.parse_args()
    actual = inventory(options.offline)
    if options.write:
        REPORT.write_text(actual)
    elif REPORT.read_text() != actual:
        raise SystemExit("Pilot inventory changed. Review new dependencies before updating the report.")
    pending = actual.count("PENDING REVIEW")
    if options.require_approved and pending:
        raise SystemExit(f"Pilot inventory has {pending} unreviewed license expression(s).")
    print(f"Pilot-only dependencies: {len(actual.splitlines()) - 1}. "
          f"Pending maintainer review: {pending}.")
