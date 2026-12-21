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


WORKSPACE_LOCKFILES = (
    Path("Cargo.lock"),
    Path("integrations/sessions/Cargo.lock"),
    Path("integrations/broker/Cargo.lock"),
)


def current_version() -> str:
    data = tomllib.loads((ROOT / "Cargo.toml").read_text())
    return data["workspace"]["package"]["version"]


def check_lockfile_versions(lock_rel: Path, version: str) -> None:
    lock_data = tomllib.loads((ROOT / lock_rel).read_text())
    for pkg in lock_data.get("package", []):
        name = pkg.get("name", "")
        if name.startswith("capgate-") and "source" not in pkg:
            if pkg.get("version") != version:
                raise ValueError(
                    f"{lock_rel}: local package {name} version {pkg.get('version')!r} != {version!r}"
                )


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
    for manifest_path in sorted((ROOT / "integrations").glob("*/Cargo.toml")):
        pkg_ver = (
            tomllib.loads(manifest_path.read_text()).get("package", {}).get("version")
        )
        if pkg_ver != version:
            raise ValueError(
                f"{manifest_path.relative_to(ROOT)}: package version {pkg_ver!r} != {version!r}"
            )
    for lock_rel in WORKSPACE_LOCKFILES:
        check_lockfile_versions(lock_rel, version)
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
    sdk_path = ROOT / "packages/sdk/package.json"
    sdk = json.loads(sdk_path.read_text())
    if sdk.get("version") != version:
        raise ValueError(
            f"packages/sdk/package.json version {sdk.get('version')!r} != {version!r}"
        )
    return version


def set_version(new_version: str) -> None:
    if not SEMVER_RE.fullmatch(new_version):
        raise ValueError(f"invalid semver version: {new_version!r}")
    for manifest_path in [
        ROOT / "Cargo.toml",
        *sorted((ROOT / "integrations").glob("*/Cargo.toml")),
    ]:
        manifest_path.write_text(
            re.sub(
                r'(^version\s*=\s*)"[^"]+"',
                rf'\1"{new_version}"',
                manifest_path.read_text(),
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
    for pkg_json_rel in ("packages/mcp-proxy/package.json", "packages/sdk/package.json"):
        pkg_path = ROOT / pkg_json_rel
        pkg_data = json.loads(pkg_path.read_text())
        pkg_data["version"] = new_version
        if "optionalDependencies" in pkg_data:
            pkg_data["optionalDependencies"] = {
                k: new_version for k in pkg_data["optionalDependencies"]
            }
        pkg_path.write_text(json.dumps(pkg_data, indent=2) + "\n")
    for lock_rel in WORKSPACE_LOCKFILES:
        subprocess.run(
            ["cargo", "update", "-w", "--offline"],
            cwd=(ROOT / lock_rel).parent,
            check=True,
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
