#!/usr/bin/env python3
"""Synchronize workspace Cargo.toml, crate manifests, and @capgate/mcp versions in lockstep."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")


def current_version() -> str:
    data = tomllib.loads((ROOT / "Cargo.toml").read_text())
    return data["workspace"]["package"]["version"]


def check_sync(expected: str | None = None) -> str:
    version = current_version()
    if expected is not None and version != expected:
        raise ValueError(f"Cargo.toml version {version!r} != expected {expected!r}")
    for manifest_path in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        text = manifest_path.read_text()
        for dep_ver in re.findall(
            r'capgate-[a-z-]+\s*=\s*\{\s*version\s*=\s*"([^"]+)"', text
        ):
            if dep_ver != version:
                raise ValueError(
                    f"{manifest_path.relative_to(ROOT)}: internal dependency version {dep_ver!r} != {version!r}"
                )
    mcp_path = ROOT / "packages/mcp-proxy/package.json"
    mcp = json.loads(mcp_path.read_text())
    if mcp.get("version") != version:
        raise ValueError(
            f"packages/mcp-proxy/package.json version {mcp.get('version')!r} != {version!r}"
        )
    for pkg, pkg_ver in mcp.get("optionalDependencies", {}).items():
        if pkg_ver != version:
            raise ValueError(
                f"packages/mcp-proxy/package.json optionalDependency {pkg} {pkg_ver!r} != {version!r}"
            )
    return version


def set_version(new_version: str) -> None:
    if not SEMVER_RE.fullmatch(new_version):
        raise ValueError(f"invalid semver version: {new_version!r}")
    old_version = current_version()
    root_toml = ROOT / "Cargo.toml"
    root_toml.write_text(
        re.sub(
            r'(^version\s*=\s*)"[^"]+"',
            rf'\1"{new_version}"',
            root_toml.read_text(),
            count=1,
            flags=re.M,
        )
    )
    for manifest_path in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        manifest_path.write_text(
            re.sub(
                r'(capgate-[a-z-]+\s*=\s*\{\s*version\s*=\s*)"[^"]+"',
                rf'\1"{new_version}"',
                manifest_path.read_text(),
            )
        )
    mcp_path = ROOT / "packages/mcp-proxy/package.json"
    mcp = json.loads(mcp_path.read_text())
    mcp["version"] = new_version
    if "optionalDependencies" in mcp:
        mcp["optionalDependencies"] = {
            k: new_version for k in mcp["optionalDependencies"]
        }
    mcp_path.write_text(json.dumps(mcp, indent=2) + "\n")
    if new_version != old_version:
        subprocess.run(
            ["cargo", "check", "--workspace", "--offline"], cwd=ROOT, check=True
        )
    check_sync(new_version)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--check",
        nargs="?",
        const="",
        metavar="TAG_OR_VERSION",
        help="Verify all manifests match (and optionally equal TAG_OR_VERSION, stripping leading 'v').",
    )
    group.add_argument(
        "--set-version",
        metavar="VERSION",
        help="Update workspace Cargo.toml, crate dependencies, Cargo.lock, and @capgate/mcp to VERSION.",
    )
    args = parser.parse_args()
    try:
        if args.set_version is not None:
            set_version(args.set_version.removeprefix("v"))
            print(f"Synchronized all release manifests to {current_version()}.")
        else:
            expected = args.check.removeprefix("v") if args.check else None
            ver = check_sync(expected)
            print(f"Verified synchronized release manifests at version {ver}.")
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Release manifest check failed: {exc}")


if __name__ == "__main__":
    main()
