#!/usr/bin/env python3
"""One-time helper to initialize the 5 @capgate/* npm package namespaces so OIDC Trusted Publishing can be enabled."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = (
    ("@capgate/cli-darwin-arm64", "Prebuilt native capgate CLI binary for darwin arm64."),
    ("@capgate/cli-linux-arm64", "Prebuilt native capgate CLI binary for linux arm64."),
    ("@capgate/cli-linux-x64", "Prebuilt native capgate CLI binary for linux x64."),
    ("@capgate/mcp", "Drop-in Node wrapper launching capgate mcp-proxy over stdio."),
    ("@capgate/verifier-wasm", "Zero-import WebAssembly offline evidence and grant verifier for Capgate."),
)


def is_published(name: str) -> bool:
    res = subprocess.run(
        ["npm", "view", name, "version"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return res.returncode == 0


def select_packages(selected: list[str] | None) -> list[tuple[str, str]]:
    if not selected:
        return list(PACKAGES)
    known = dict(PACKAGES)
    unknown = [pkg for pkg in selected if pkg not in known]
    if unknown:
        raise ValueError(f"unknown @capgate package(s): {', '.join(unknown)}")
    return [(pkg, known[pkg]) for pkg in selected]


def bootstrap(dry_run: bool, selected: list[str] | None = None) -> None:
    targets = select_packages(selected)
    license_bytes = (ROOT / "LICENSE").read_bytes()
    bootstrapped: list[str] = []
    for name, description in targets:
        if not dry_run and is_published(name):
            print(f"Skipping {name} (already published on registry.npmjs.org).")
            continue
        with tempfile.TemporaryDirectory(prefix="capgate-npm-init-") as tmp:
            pkg_dir = Path(tmp)
            (pkg_dir / "LICENSE").write_bytes(license_bytes)
            (pkg_dir / "README.md").write_text(
                f"# {name}\n\nBootstrap placeholder for GitHub Actions OIDC Trusted Publishing (`bordumb/capgate`).\n"
            )
            manifest = {
                "name": name,
                "version": "0.0.0-oidc.0",
                "license": "Apache-2.0",
                "description": description,
                "repository": {
                    "type": "git",
                    "url": "git+https://github.com/bordumb/capgate.git",
                },
                "files": ["LICENSE", "README.md"],
            }
            (pkg_dir / "package.json").write_text(json.dumps(manifest, indent=2) + "\n")
            cmd = ["npm", "publish", "--access", "public", "--tag", "bootstrap"]
            if dry_run:
                cmd.append("--dry-run")
            subprocess.run(cmd, cwd=pkg_dir, check=True)
            bootstrapped.append(name)

    url_targets = bootstrapped or [name for name, _ in targets]
    print("\nConfigure GitHub OIDC Trusted Publisher once on each URL below:")
    print("  Owner: bordumb | Repository: capgate | Workflow: release.yml | Environment: release")
    for name in url_targets:
        print(f"  https://www.npmjs.com/package/{name}/access")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run `npm publish --dry-run` without writing to registry.npmjs.org.",
    )
    parser.add_argument(
        "--package",
        action="append",
        dest="packages",
        help="Limit bootstrap to specific @capgate/* package name(s) (repeatable).",
    )
    args = parser.parse_args()
    try:
        bootstrap(args.dry_run, args.packages)
    except ValueError as exc:
        sys.exit(f"error: {exc}")
