#!/usr/bin/env python3
"""Automate maintainer BOM, linkage, notice, and leak verification for packaged bundles."""

import argparse
import csv
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
LICENSE_SHA256 = "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2"
MAX_WASM_BINARY_BYTES = 1_572_864
WASM_HEADER = b"\x00asm\x01\x00\x00\x00"

FORBIDDEN_PATH_PARTS = {
    ".env",
    ".git",
    "credentials",
    "ee",
    "private",
    "witness",
}
FORBIDDEN_SUFFIXES = (
    ".db",
    ".key",
    ".p12",
    ".pem",
    ".pfx",
    ".sqlite",
    ".sqlite3",
)
SECRET_PATTERNS = (
    re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(rb"\bghp_[A-Za-z0-9]{36}\b"),
    re.compile(rb"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(rb"\bnpm_[A-Za-z0-9]{36}\b"),
    re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
)

MACOS_ALLOWED_DYLIBS = {
    "/usr/lib/libSystem.B.dylib",
    "/usr/lib/libiconv.2.dylib",
    # Apple system frameworks linked by rustls-native-certs for OS root trust store lookup.
    "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
    "/System/Library/Frameworks/Security.framework/Versions/A/Security",
}
LINUX_ALLOWED_SOLIBS = {
    "ld-linux-aarch64.so.1",
    "ld-linux-x86-64.so.2",
    "libc.so.6",
    "libdl.so.2",
    "libgcc_s.so.1",
    "libm.so.6",
    "libpthread.so.0",
    "librt.so.1",
}


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def sha512_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha512").hexdigest()


def verify_checksum_manifest(preview_dir: Path) -> dict[str, str]:
    sums_path = preview_dir / "SHA256SUMS"
    if not sums_path.is_file():
        raise ValueError(f"missing {sums_path}")
    recorded: dict[str, str] = {}
    for lineno, line in enumerate(sums_path.read_text().splitlines(), 1):
        parts = line.split("  ")
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            raise ValueError(f"malformed SHA256SUMS line {lineno}: {line!r}")
        digest, name = parts
        if "/" in name or name in recorded or name == "SHA256SUMS":
            raise ValueError(f"invalid or duplicate filename in SHA256SUMS: {name!r}")
        recorded[name] = digest
    actual_files = {
        p.name
        for p in preview_dir.iterdir()
        if p.is_file()
        and p.name != "SHA256SUMS"
        and not p.name.startswith("release-dossier")
        and not p.name.startswith("sbom")
    }
    if set(recorded.keys()) != actual_files:
        raise ValueError(
            f"SHA256SUMS file set mismatch: manifest={sorted(recorded)} vs dir={sorted(actual_files)}"
        )
    for name, expected in sorted(recorded.items()):
        actual = sha256_file(preview_dir / name)
        if actual != expected:
            raise ValueError(
                f"checksum mismatch for {name}: expected {expected}, got {actual}"
            )
    return recorded


def scan_archive_for_leaks(archive_path: Path) -> int:
    member_count = 0
    with tarfile.open(archive_path, "r:gz") as tf:
        for member in tf:
            member_count += 1
            rel = PurePosixPath(member.name)
            if rel.is_absolute() or ".." in rel.parts:
                raise ValueError(f"{archive_path.name}: unsafe path {member.name!r}")
            if not (member.isfile() or member.isdir()):
                raise ValueError(
                    f"{archive_path.name}: non-regular archive entry {member.name!r}"
                )
            lowered_parts = {part.lower() for part in rel.parts}
            # Allow `crates/.../src/mount/private.rs` style module names only if not `docs/private`
            if ("docs" in lowered_parts and "private" in lowered_parts) or (
                lowered_parts & (FORBIDDEN_PATH_PARTS - {"private"})
            ):
                raise ValueError(
                    f"{archive_path.name}: forbidden path component in {member.name!r}"
                )
            lower_name = rel.name.lower()
            if lower_name.endswith(FORBIDDEN_SUFFIXES) or lower_name in (
                "id_rsa",
                "id_ed25519",
            ):
                raise ValueError(
                    f"{archive_path.name}: forbidden credential/state file {member.name!r}"
                )
            if member.isfile() and rel.name != "capgate":
                data = tf.extractfile(member).read()
                for pattern in SECRET_PATTERNS:
                    if pattern.search(data):
                        raise ValueError(
                            f"{archive_path.name}: secret token pattern detected in {member.name!r}"
                        )
    if member_count == 0:
        raise ValueError(f"{archive_path.name}: empty archive")
    return member_count


def inspect_binary_linkage(binary_path: Path, target: str) -> list[str]:
    if "apple-darwin" in target:
        if sys.platform != "darwin" or not shutil.which("otool"):
            return []
        out = subprocess.check_output(["otool", "-L", str(binary_path)], text=True)
        libs = [
            line.strip().split(" (", 1)[0]
            for line in out.splitlines()[1:]
            if line.strip()
        ]
        unexpected = sorted(set(libs) - MACOS_ALLOWED_DYLIBS)
        if unexpected:
            raise ValueError(f"unreviewed macOS dynamic libraries: {unexpected}")
        return sorted(set(libs))
    if "linux" in target:
        if sys.platform != "linux" or not shutil.which("readelf"):
            return []
        out = subprocess.check_output(["readelf", "-d", str(binary_path)], text=True)
        libs = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", out)
        if target.endswith("-musl") and libs:
            raise ValueError(f"expected static musl binary, found NEEDED {libs}")
        unexpected = sorted(set(libs) - LINUX_ALLOWED_SOLIBS)
        if unexpected:
            raise ValueError(f"unreviewed Linux shared libraries: {unexpected}")
        return sorted(set(libs))
    return []


def verify_cli_tarball(
    tarball: Path,
    approved_inventory: dict[tuple[str, str], dict[str, str]],
    require_clean: bool,
    expected_revision: str | None,
) -> tuple[dict, list[dict[str, str]], dict[str, str], list[str]]:
    with tempfile.TemporaryDirectory(prefix="capgate-verify-") as tmp:
        unpacked = Path(tmp)
        with tarfile.open(tarball, "r:gz") as tf:
            tf.extractall(unpacked, filter="data")
        roots = list(unpacked.iterdir())
        if len(roots) != 1 or not roots[0].is_dir():
            raise ValueError(f"{tarball.name}: expected single root directory")
        bundle = roots[0]

        license_path = bundle / "LICENSE"
        if (
            not license_path.is_file()
            or hashlib.sha256(license_path.read_text().encode()).hexdigest()
            != LICENSE_SHA256
        ):
            raise ValueError(f"{tarball.name}: root Apache-2.0 LICENSE mismatch")
        if (ROOT / "NOTICE").is_file():
            notice_path = bundle / "NOTICE"
            if not notice_path.is_file() or notice_path.read_bytes() != (
                ROOT / "NOTICE"
            ).read_bytes():
                raise ValueError(f"{tarball.name}: root Apache-2.0 NOTICE mismatch")

        build_info = json.loads((bundle / "build.json").read_text())
        if require_clean and build_info.get("modified"):
            raise ValueError(f"{tarball.name}: build.json marks dirty working tree")
        if expected_revision and build_info.get("revision") != expected_revision:
            raise ValueError(
                f"{tarball.name}: revision {build_info.get('revision')} != {expected_revision}"
            )

        binary = bundle / "capgate"
        if not binary.is_file() or sha256_file(binary) != build_info["binary_sha256"]:
            raise ValueError(f"{tarball.name}: binary digest disagrees with build.json")
        dyn_libs = inspect_binary_linkage(binary, build_info["target"])

        notices_dir = bundle / "notices"
        if not (notices_dir / "COPYRIGHT-library.html").is_file() or not (
            notices_dir / "licenses"
        ).is_dir():
            raise ValueError(f"{tarball.name}: missing Rust standard library notices")

        deps_csv = bundle / "dependencies.csv"
        with deps_csv.open() as f:
            bundled_deps = list(csv.DictReader(f))
        if not bundled_deps:
            raise ValueError(f"{tarball.name}: empty dependencies.csv")

        sqlite_info: dict[str, str] = {}
        for row in bundled_deps:
            if row["name"].startswith("capgate-ee"):
                raise ValueError(
                    f"{tarball.name}: forbidden Enterprise Edition crate {row['name']!r} in Apache-2.0 bundle"
                )
            key = (row["name"], row["version"])
            if approved_inventory.get(key) != row:
                raise ValueError(
                    f"{tarball.name}: dependency {key} does not match compliance/cargo-licenses.csv"
                )
            stem = f"{row['name']}-{row['version']}"
            dep_notice_dir = notices_dir / stem
            if not dep_notice_dir.is_dir() or not any(dep_notice_dir.iterdir()):
                raise ValueError(f"{tarball.name}: missing notices for {stem}")
            if row["name"] == "libsqlite3-sys":
                sqlite_txt = (dep_notice_dir / "SQLite.txt").read_text()
                m_ver = re.search(r"^SQLite ([0-9.]+)$", sqlite_txt, re.M)
                m_sha = re.search(r"sqlite3\.c SHA-256 ([0-9a-f]{64})$", sqlite_txt, re.M)
                if (
                    not m_ver
                    or not m_sha
                    or "The author disclaims copyright" not in sqlite_txt
                ):
                    raise ValueError(
                        f"{tarball.name}: incomplete bundled SQLite attribution"
                    )
                sqlite_info = {
                    "version": m_ver[1],
                    "sqlite3_c_sha256": m_sha[1],
                }
        if not sqlite_info:
            raise ValueError(
                f"{tarball.name}: missing libsqlite3-sys SQLite.txt attribution"
            )

        return build_info, bundled_deps, sqlite_info, dyn_libs


def build_cyclonedx_sbom(
    build_info: dict,
    bundled_deps: list[dict[str, str]],
    sqlite_info: dict[str, str],
) -> dict:
    components = [
        {
            "type": "library",
            "name": "sqlite",
            "version": sqlite_info["version"],
            "hashes": [{"alg": "SHA-256", "content": sqlite_info["sqlite3_c_sha256"]}],
            "licenses": [{"license": {"name": "Public Domain (SQLite Blessing)"}}],
        }
    ]
    for row in bundled_deps:
        if row["name"].startswith("capgate-ee"):
            raise ValueError(
                f"forbidden Enterprise Edition component {row['name']!r} in Apache-2.0 SBOM"
            )
        components.append(
            {
                "type": "library",
                "name": row["name"],
                "version": row["version"],
                "purl": f"pkg:cargo/{row['name']}@{row['version']}",
                "hashes": [{"alg": "SHA-256", "content": row["sha256"]}],
                "licenses": [{"expression": row["selected"]}],
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "capgate",
                "version": build_info["version"],
                "hashes": [
                    {"alg": "SHA-256", "content": build_info["binary_sha256"]}
                ],
                "licenses": [{"expression": "Apache-2.0"}],
            }
        },
        "components": components,
    }


def _read_leb128_u32(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise ValueError("truncated LEB128 u32 in WebAssembly binary")
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError("overlong LEB128 u32 in WebAssembly binary")


def inspect_wasm_binary(wasm_bytes: bytes, label: str = "capgate_wasm.wasm") -> dict:
    if len(wasm_bytes) < 8 or wasm_bytes[:8] != WASM_HEADER:
        raise ValueError(f"{label}: invalid WebAssembly magic or version header")
    if len(wasm_bytes) > MAX_WASM_BINARY_BYTES:
        raise ValueError(
            f"{label}: size {len(wasm_bytes)} exceeds 1.5 MiB ceiling ({MAX_WASM_BINARY_BYTES})"
        )
    pos = 8
    imports = 0
    while pos < len(wasm_bytes):
        section_id = wasm_bytes[pos]
        pos += 1
        sec_len, pos = _read_leb128_u32(wasm_bytes, pos)
        sec_end = pos + sec_len
        if sec_end > len(wasm_bytes):
            raise ValueError(f"{label}: truncated WebAssembly section {section_id}")
        if section_id == 2:
            count, inner = _read_leb128_u32(wasm_bytes, pos)
            if inner > sec_end:
                raise ValueError(f"{label}: truncated WebAssembly import section")
            imports += count
        pos = sec_end
    if imports != 0:
        raise ValueError(f"{label}: expected 0 WASM host imports, found {imports}")
    return {
        "size_bytes": len(wasm_bytes),
        "sha256": hashlib.sha256(wasm_bytes).hexdigest(),
        "imports": 0,
    }


def verify_wasm_artifacts(
    preview_dir: Path, workspace_version: str, channel: str
) -> dict | None:
    standalone = preview_dir / f"capgate-verifier-{workspace_version}.wasm"
    npm_tgz = preview_dir / f"capgate-verifier-wasm-{workspace_version}.tgz"
    present = [p for p in (standalone, npm_tgz) if p.is_file()]
    if not present:
        if channel == "release":
            raise ValueError(
                f"release channel missing required WASM artifacts ({standalone.name} and {npm_tgz.name})"
            )
        return None
    if len(present) != 2:
        raise ValueError(
            f"incomplete WASM artifacts in {preview_dir}: expected both {standalone.name} and {npm_tgz.name}"
        )
    standalone_bytes = standalone.read_bytes()
    info = inspect_wasm_binary(standalone_bytes, standalone.name)
    with tarfile.open(npm_tgz, "r:gz") as tf:
        wasm_member = tf.getmember("package/capgate_wasm.wasm")
        pkg_wasm_bytes = tf.extractfile(wasm_member).read()
        lic = tf.extractfile(tf.getmember("package/LICENSE")).read()
        if hashlib.sha256(lic).hexdigest() != LICENSE_SHA256:
            raise ValueError(f"{npm_tgz.name}: Apache-2.0 LICENSE mismatch")
        if (ROOT / "NOTICE").is_file():
            notice = tf.extractfile(tf.getmember("package/NOTICE")).read()
            if notice != (ROOT / "NOTICE").read_bytes():
                raise ValueError(f"{npm_tgz.name}: Apache-2.0 NOTICE mismatch")
    pkg_info = inspect_wasm_binary(pkg_wasm_bytes, f"{npm_tgz.name}:package/capgate_wasm.wasm")
    if pkg_info["sha256"] != info["sha256"]:
        raise ValueError(
            f"standalone {standalone.name} SHA-256 differs from {npm_tgz.name} package/capgate_wasm.wasm"
        )
    return {
        "standalone_name": standalone.name,
        "npm_tarball": npm_tgz.name,
        **info,
    }


def verify_bundle(
    preview_dir: Path,
    require_clean: bool = False,
    expected_revision: str | None = None,
) -> tuple[dict, dict]:
    recorded = verify_checksum_manifest(preview_dir)
    workspace_version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"][
        "package"
    ]["version"]

    with (ROOT / "compliance/cargo-licenses.csv").open() as f:
        approved = {(r["name"], r["version"]): r for r in csv.DictReader(f)}

    archives = sorted(
        p
        for p in preview_dir.iterdir()
        if p.is_file() and p.name.endswith((".crate", ".tgz", ".tar.gz"))
    )
    if not archives:
        raise ValueError(f"no release archives found in {preview_dir}")
    for archive in archives:
        scan_archive_for_leaks(archive)

    cli_tarballs = [
        p
        for p in archives
        if p.name.startswith(f"capgate-{workspace_version}-")
        and p.name.endswith(".tar.gz")
    ]
    if len(cli_tarballs) != 1:
        raise ValueError(
            f"expected exactly one CLI tarball in {preview_dir}, found {[p.name for p in cli_tarballs]}"
        )
    build_info, bundled_deps, sqlite_info, dyn_libs = verify_cli_tarball(
        cli_tarballs[0], approved, require_clean, expected_revision
    )
    if build_info["version"] != workspace_version:
        raise ValueError(
            f"bundle version {build_info['version']} != workspace {workspace_version}"
        )
    wasm_info = verify_wasm_artifacts(
        preview_dir, workspace_version, build_info["channel"]
    )

    artifacts = []
    for name, sha256 in sorted(recorded.items()):
        path = preview_dir / name
        artifacts.append(
            {
                "name": name,
                "size_bytes": path.stat().st_size,
                "sha256": sha256,
                "sha512": sha512_file(path),
            }
        )

    dossier = {
        "schema": "capgate-release-dossier/v1",
        "version": build_info["version"],
        "target": build_info["target"],
        "channel": build_info["channel"],
        "revision": build_info["revision"],
        "modified": build_info["modified"],
        "compiler": build_info["compiler"],
        "cargo_lock_sha256": build_info["cargo_lock_sha256"],
        "cargo_licenses_csv_sha256": sha256_file(
            ROOT / "compliance/cargo-licenses.csv"
        ),
        "bundled_sqlite": sqlite_info,
        "dynamic_libraries": dyn_libs,
        "dependency_count": len(bundled_deps),
        "wasm_verifier": wasm_info,
        "artifacts": artifacts,
    }
    sbom = build_cyclonedx_sbom(build_info, bundled_deps, sqlite_info)
    return dossier, sbom


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--preview-dir",
        required=True,
        help="Directory generated by scripts/release/package_preview.py.",
    )
    parser.add_argument(
        "--require-clean",
        action="store_true",
        help="Reject bundles built from a modified git tree.",
    )
    parser.add_argument(
        "--expected-revision",
        default=None,
        help="Optional full 40-char git commit SHA expected in build.json.",
    )
    parser.add_argument(
        "--out-dossier",
        default=None,
        help="Optional path to write the verified release-dossier.json.",
    )
    parser.add_argument(
        "--out-sbom",
        default=None,
        help="Optional path to write the CycloneDX 1.5 SBOM JSON.",
    )
    args = parser.parse_args()
    preview_dir = Path(args.preview_dir).resolve(strict=True)
    dossier, sbom = verify_bundle(
        preview_dir,
        require_clean=args.require_clean,
        expected_revision=args.expected_revision,
    )
    if args.out_dossier:
        out_path = Path(args.out_dossier)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(dossier, indent=2) + "\n")
    if args.out_sbom:
        sbom_path = Path(args.out_sbom)
        sbom_path.parent.mkdir(parents=True, exist_ok=True)
        sbom_path.write_text(json.dumps(sbom, indent=2) + "\n")
    print(
        f"Verified {len(dossier['artifacts'])} artifacts, {dossier['dependency_count']} dependencies, "
        f"SQLite {dossier['bundled_sqlite']['version']} for {dossier['target']} ({dossier['revision'][:12]})."
    )


if __name__ == "__main__":
    main()
