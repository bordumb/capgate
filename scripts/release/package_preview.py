"""Build local or release preview artifacts. No publishing, tagging, credentials or registry writes."""

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
CACHE = Path(os.getenv("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"][
    "version"
]
LOCKED = ["--locked", "--offline"]

# Map Rust target triples to npm platform binary subpackages consumed by `@capgate/mcp`.
NPM_PLATFORMS = {
    "aarch64-apple-darwin": ("darwin", "arm64"),
    "aarch64-unknown-linux-gnu": ("linux", "arm64"),
    "x86_64-unknown-linux-gnu": ("linux", "x64"),
}


def output(*args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def check_license(archive, root, require_notice=False):
    # The manifest license field alone doesn't put a copy in a Cargo or npm archive.
    with tarfile.open(archive) as package:
        path = f"{root}/LICENSE"
        entries = [entry for entry in package if entry.name == path]
        if len(entries) != 1 or not entries[0].isfile():
            raise ValueError(f"{archive.name} must contain one regular {path}")
        if package.extractfile(entries[0]).read() != (ROOT / "LICENSE").read_bytes():
            raise ValueError(f"incorrect project license in {archive.name}")
        if require_notice and (ROOT / "NOTICE").is_file():
            npath = f"{root}/NOTICE"
            nentries = [entry for entry in package if entry.name == npath]
            if len(nentries) != 1 or not nentries[0].isfile():
                raise ValueError(f"{archive.name} must contain one regular {npath}")
            if package.extractfile(nentries[0]).read() != (ROOT / "NOTICE").read_bytes():
                raise ValueError(f"incorrect project NOTICE in {archive.name}")


def sqlite_notice(crate, stem, folder):
    # The crate's LICENSE covers the bindings. Record the bundled C source
    # separately, directly from the checksum-verified crate used for the build.
    name = f"{stem}/sqlite3/sqlite3.c"
    source = crate.extractfile(name).read()
    version = re.search(rb'^#define SQLITE_VERSION +"([^"\n]+)"', source, re.M)
    source_id = re.search(rb'^#define SQLITE_SOURCE_ID +"([^"\n]+)"', source, re.M)
    notice = re.search(
        rb"\*\* The author disclaims copyright.*?(?=\n\*{6,})", source[:4096], re.S
    )
    if not (version and source_id and notice):
        raise ValueError(f"review SQLite attribution in {stem}")
    (folder / "SQLite.txt").write_text(
        f"SQLite {version[1].decode()}\nSource ID {source_id[1].decode()}\n"
        f"{name} SHA-256 {hashlib.sha256(source).hexdigest()}\n\n"
        f"{notice[0].decode()}\n"
    )


def inventory(bundle, target, manifest_path=None, package_name="capgate-cli"):
    # Include build dependencies as a conservative inventory. Native code and
    # toolchain output require a separate review of the finished binary.
    cmd = [
        "cargo",
        "tree",
        *LOCKED,
        "--target",
        target,
        "-p",
        package_name,
        "--prefix",
        "none",
        "--edges",
        "normal,build",
        "--format",
        "{p}",
    ]
    if manifest_path is not None:
        cmd.extend(["--manifest-path", str(manifest_path)])
    tree = output(*cmd)
    packages = {
        tuple(line.split()[:2])
        for line in tree.splitlines()
        if not line.startswith("capgate-")
    }
    with (ROOT / "compliance/cargo-licenses.csv").open() as f:
        rows = list(csv.DictReader(f))
    notices = bundle / "notices"
    notices.mkdir()
    with (bundle / "dependencies.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        for row in rows:
            identity = (row["name"], "v" + row["version"])
            if identity not in packages:
                continue
            packages.remove(identity)
            stem = row["name"] + "-" + row["version"]
            archive = next(CACHE.glob("index.crates.io-*/" + stem + ".crate"))
            if digest(archive) != row["sha256"]:
                raise ValueError(f"archive checksum mismatch for {stem}")
            folder = notices / stem
            folder.mkdir()
            with tarfile.open(archive) as crate:
                for item in crate:
                    item_path = Path(item.name)
                    name = item_path.name
                    if item.isfile() and name.upper().startswith(
                        ("LICENSE", "COPYING", "COPYRIGHT", "NOTICE")
                    ):
                        rel_parts = item_path.parts[1:] if len(item_path.parts) > 1 else (name,)
                        dest_name = "__".join(rel_parts)
                        if (folder / dest_name).exists():
                            raise ValueError(f"duplicate notice in {stem}: {dest_name}")
                        (folder / dest_name).write_bytes(crate.extractfile(item).read())
            if not any(folder.iterdir()):
                raise ValueError(f"review missing license text for {stem}")
            if row["name"] == "libsqlite3-sys":
                with tarfile.open(archive) as crate:
                    sqlite_notice(crate, stem, folder)
            writer.writerow(row)
    if packages:
        raise ValueError(f"unreviewed dependencies: {packages}")
    rust = Path(output("rustc", "--print", "sysroot")) / "share/doc/rust"
    shutil.copy(rust / "COPYRIGHT-library.html", notices)
    shutil.copytree(rust / "licenses", notices / "licenses")
    if target.endswith("-musl"):
        shutil.copy(os.environ["MUSL_COPYRIGHT"], notices / "musl-COPYRIGHT")


def verify_mcp_manifest():
    manifest = json.loads((ROOT / "packages/mcp-proxy/package.json").read_text())
    if manifest.get("version") != VERSION:
        raise ValueError(
            f"@capgate/mcp version {manifest.get('version')!r} differs from workspace {VERSION!r}"
        )
    opt = manifest.get("optionalDependencies", {})
    expected = {
        f"@capgate/cli-{npm_os}-{npm_cpu}": VERSION
        for npm_os, npm_cpu in NPM_PLATFORMS.values()
    }
    if opt != expected:
        raise ValueError(
            f"@capgate/mcp optionalDependencies {opt!r} must match {expected!r}"
        )


def pack_npm_platform(work, out, bundle, target):
    platform = NPM_PLATFORMS.get(target)
    if not platform:
        return None
    npm_os, npm_cpu = platform
    pkg_dir = work / f"npm-cli-{npm_os}-{npm_cpu}"
    bin_dir = pkg_dir / "bin"
    bin_dir.mkdir(parents=True)
    shutil.copy(bundle / "capgate", bin_dir / "capgate")
    (bin_dir / "capgate").chmod(0o755)
    for item in ("LICENSE", "README.md", "dependencies.csv", "build.json"):
        shutil.copy(bundle / item, pkg_dir / item)
    pkg_files = [
        "bin/capgate",
        "LICENSE",
        "README.md",
        "dependencies.csv",
        "build.json",
        "notices",
    ]
    if (bundle / "NOTICE").is_file():
        shutil.copy(bundle / "NOTICE", pkg_dir / "NOTICE")
        pkg_files.insert(2, "NOTICE")
    shutil.copytree(bundle / "notices", pkg_dir / "notices")
    pkg_json = {
        "name": f"@capgate/cli-{npm_os}-{npm_cpu}",
        "version": VERSION,
        "license": "Apache-2.0",
        "description": f"Prebuilt native capgate CLI binary for {npm_os} {npm_cpu}.",
        "os": [npm_os],
        "cpu": [npm_cpu],
        "repository": {
            "type": "git",
            "url": "git+https://github.com/bordumb/capgate.git",
        },
        "publishConfig": {
            "access": "public",
            "provenance": True,
        },
        "files": pkg_files,
        "bin": {
            "capgate": "./bin/capgate",
        },
    }
    (pkg_dir / "package.json").write_text(json.dumps(pkg_json, indent=2) + "\n")
    filename = output(
        "npm",
        "pack",
        "--ignore-scripts",
        "--offline",
        "--silent",
        "--pack-destination",
        str(out),
        cwd=pkg_dir,
    )
    archive = out / filename
    check_license(archive, "package", require_notice=True)
    return archive


def pack_wasm_verifier(work, out, channel):
    wasm_manifest = ROOT / "integrations/capgate-wasm/Cargo.toml"
    wasm_pkg_dir = ROOT / "packages/verifier-wasm"
    if not wasm_manifest.is_file() or not (wasm_pkg_dir / "package.json").is_file():
        if channel == "release":
            raise ValueError(
                "release channel requires integrations/capgate-wasm and packages/verifier-wasm"
            )
        return None, None
    pkg_meta = json.loads((wasm_pkg_dir / "package.json").read_text())
    if pkg_meta.get("version") != VERSION:
        raise ValueError(
            f"@capgate/verifier-wasm version {pkg_meta.get('version')!r} differs from workspace {VERSION!r}"
        )
    env = dict(
        os.environ,
        CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='--cfg getrandom_backend="unsupported"',
    )
    subprocess.run(
        [
            "cargo",
            "build",
            "--manifest-path",
            str(wasm_manifest),
            "--target",
            "wasm32-unknown-unknown",
            "--release",
            *LOCKED,
        ],
        cwd=ROOT,
        env=env,
        check=True,
    )
    wasm_built = (
        ROOT
        / "integrations/capgate-wasm/target/wasm32-unknown-unknown/release/capgate_wasm.wasm"
    )
    standalone_wasm = out / f"capgate-verifier-{VERSION}.wasm"
    shutil.copy(wasm_built, standalone_wasm)

    stage = work / "npm-verifier-wasm"
    stage.mkdir(parents=True)
    for rel in ("package.json", "index.mjs", "index.d.ts", "README.md"):
        shutil.copy(wasm_pkg_dir / rel, stage / rel)
    shutil.copy(standalone_wasm, stage / "capgate_wasm.wasm")
    shutil.copy(ROOT / "LICENSE", stage / "LICENSE")
    if (ROOT / "NOTICE").is_file():
        shutil.copy(ROOT / "NOTICE", stage / "NOTICE")
    inventory(
        stage,
        "wasm32-unknown-unknown",
        manifest_path=wasm_manifest,
        package_name="capgate-wasm",
    )
    filename = output(
        "npm",
        "pack",
        "--ignore-scripts",
        "--offline",
        "--silent",
        "--pack-destination",
        str(out),
        cwd=stage,
    )
    wasm_tgz = out / filename
    check_license(wasm_tgz, "package", require_notice=True)
    return standalone_wasm, wasm_tgz


def smoke(work, release, packed, adapter, platform_pkg, wasm_pkg=None):
    # No checkout-relative paths or inherited adapter overrides.
    clean = work / "smoke"
    clean.mkdir()
    shutil.copy(ROOT / "scripts/cli/demo.py", clean)
    tarballs = [str(adapter)]
    if platform_pkg is not None:
        tarballs.insert(0, str(platform_pkg))
    if wasm_pkg is not None:
        tarballs.append(str(wasm_pkg))
    subprocess.run(
        [
            "npm",
            "install",
            "--offline",
            "--omit=optional",
            "--no-audit",
            "--no-fund",
            "--ignore-scripts",
            *tarballs,
        ],
        cwd=clean,
        check=True,
    )
    adapter_cli = str(clean / "node_modules/@capgate/mcp/src/cli.mjs")
    binaries = [packed, release]
    if platform_pkg is not None:
        npm_os, npm_cpu = next(
            pair
            for pair in NPM_PLATFORMS.values()
            if f"cli-{pair[0]}-{pair[1]}-" in platform_pkg.name
        )
        bundled_bin = (
            clean / f"node_modules/@capgate/cli-{npm_os}-{npm_cpu}/bin/capgate"
        )
        if output(bundled_bin, "--version", cwd=clean) != "capgate " + VERSION:
            raise ValueError("unexpected bundled npm CLI version")
        # Prove @capgate/mcp resolves the bundled @capgate/cli-* binary even when an
        # ambient CAPGATE_BIN points elsewhere and no `capgate` binary is on PATH.
        node_dir = str(Path(shutil.which("node")).resolve().parent)
        probe = subprocess.run(
            ["node", adapter_cli, "--unknown-flag"],
            cwd=clean,
            env={
                "PATH": node_dir,
                "HOME": str(clean),
                "CAPGATE_BIN": "/nonexistent/ambient-capgate-should-be-ignored",
            },
            capture_output=True,
            text=True,
            timeout=15,
        )
        if (
            probe.returncode != 2
            or "unknown or unexpected argument: --unknown-flag" not in probe.stderr
        ):
            raise ValueError(
                f"bundled @capgate/mcp failed to resolve native binary: rc={probe.returncode} stderr={probe.stderr!r}"
            )
        binaries.insert(0, bundled_bin)
    for binary in binaries:
        env = dict(
            PATH=os.environ["PATH"],
            HOME=str(clean),
            CAPGATE_BIN=str(binary),
            CAPGATE_MCP_BIN=str(binary),
            CAPGATE_ADAPTER=adapter_cli,
        )
        if output(binary, "--version", cwd=clean) != "capgate " + VERSION:
            raise ValueError("unexpected CLI version")
        subprocess.run(
            [sys.executable, "demo.py"], cwd=clean, env=env, check=True, timeout=90
        )
    if wasm_pkg is not None:
        smoke_wasm(clean, release)


def smoke_wasm(clean, binary):
    demo_dir = clean / "wasm-demo"
    demo_out = subprocess.run(
        [str(binary), "demo", "--keep", str(demo_dir), "--json"],
        cwd=clean,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    demo_meta = json.loads(demo_out.stdout)
    expected_head = demo_meta["offline_verification"]["head"]
    probe_js = clean / "smoke_wasm.mjs"
    probe_js.write_text(
        """import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { loadVerifier, parseWasmImportCount } from "@capgate/verifier-wasm";

const [demoDir, expectedHead] = process.argv.slice(2);
const wasmPath = path.resolve("node_modules/@capgate/verifier-wasm/capgate_wasm.wasm");
const wasmBytes = fs.readFileSync(wasmPath);
assert.equal(parseWasmImportCount(wasmBytes), 0, "packaged WASM must have 0 imports");
const verifier = await loadVerifier(wasmBytes);
const depParts = fs.readFileSync(path.join(demoDir, "trust/deployment"), "utf8").trim().split(/\\s+/);
const res = verifier.verifyBundle({
  audience: depParts[0],
  workspaceHex: depParts[1],
  jsonl: fs.readFileSync(path.join(demoDir, "audit/records.jsonl")),
  sidecar: fs.readFileSync(path.join(demoDir, "audit/sidecar.bin")),
  trustedHistory: fs.readFileSync(path.join(demoDir, "trust/history.bin")),
  effectiveIntervals: fs.readFileSync(path.join(demoDir, "trust/intervals.txt")),
  anchor: fs.readFileSync(path.join(demoDir, "trust/anchor")),
  requireAnchor: true,
  requireFinalAnchor: true,
});
assert.equal(res.ok, true, `WASM smoke verify failed: ${res.error}`);
assert.equal(res.report.verified, true);
assert.equal(res.report.anchored, true);
assert.equal(res.report.quota_completeness_certified, true);
assert.equal(res.report.head, expectedHead);
"""
    )
    subprocess.run(
        ["node", str(probe_js), str(demo_dir), expected_head],
        cwd=clean,
        check=True,
        timeout=30,
    )


def package(work, target, native, channel, out_dir):
    verify_mcp_manifest()
    out = work / "artifacts"
    out.mkdir()
    metadata = json.loads(
        output("cargo", "metadata", *LOCKED, "--no-deps", "--format-version", "1")
    )
    # Cargo may otherwise reuse same-version artifacts in target/package.
    cargo_dir = None
    adapter = None
    if native:
        cargo_dir = work / "cargo"
        subprocess.run(
            ["cargo", "package", "--workspace", *LOCKED, "--allow-dirty"],
            cwd=ROOT,
            env=dict(os.environ, CARGO_TARGET_DIR=str(cargo_dir)),
            check=True,
        )
        crates = list((cargo_dir / "package").glob("*.crate"))
        expected = {f"{p['name']}-{p['version']}.crate" for p in metadata["packages"]}
        actual = {path.name for path in crates}
        if actual != expected:
            raise ValueError(f"workspace package mismatch: {sorted(expected ^ actual)}")
        for path in crates:
            check_license(path, path.stem)
            shutil.copy(path, out)
        node = work / "node"
        (node / "src").mkdir(parents=True)
        for path in ("package.json", "src/cli.mjs"):
            shutil.copy(ROOT / "packages/mcp-proxy" / path, node / path)
        shutil.copy(ROOT / "LICENSE", node)
        if (ROOT / "NOTICE").is_file():
            shutil.copy(ROOT / "NOTICE", node)
        filename = output(
            "npm",
            "pack",
            "--ignore-scripts",
            "--offline",
            "--silent",
            "--pack-destination",
            str(out),
            cwd=node,
        )
        adapter = out / filename
        check_license(adapter, "package", require_notice=True)

    build = ["cargo", "build", *LOCKED, "--release", "-p", "capgate-cli"]
    if not native:
        build += ["--target", target]
    subprocess.run(build, check=True, cwd=ROOT)
    cargo_target = Path(metadata["target_directory"])
    binary = cargo_target / ("" if native else target) / "release/capgate"
    bundle = work / f"capgate-{VERSION}-{target}"
    bundle.mkdir()
    shutil.copy(binary, bundle / "capgate")
    (bundle / "capgate").chmod(0o755)
    shutil.copy(ROOT / "LICENSE", bundle)
    if (ROOT / "NOTICE").is_file():
        shutil.copy(ROOT / "NOTICE", bundle)
    revision = output("git", "rev-parse", "HEAD")
    guide = (ROOT / "docs/operations.md").read_text()
    (bundle / "README.md").write_text(
        guide.replace("](../", f"](https://github.com/bordumb/capgate/blob/{revision}/")
    )
    inventory(bundle, target)
    info = dict(
        version=VERSION,
        target=target,
        compiler=output("rustc", "-Vv"),
        revision=revision,
        modified=bool(output("git", "status", "--porcelain")),
        cargo_lock_sha256=digest(ROOT / "Cargo.lock"),
        binary_sha256=digest(binary),
        channel=channel,
    )
    (bundle / "build.json").write_text(json.dumps(info, indent=2) + "\n")
    tarball = out / (bundle.name + ".tar.gz")
    with tarfile.open(tarball, "w:gz") as archive:
        archive.add(bundle, arcname=bundle.name)
    check_license(tarball, bundle.name, require_notice=True)
    platform_pkg = pack_npm_platform(work, out, bundle, target)
    with tarfile.open(tarball) as archive:
        archive.extractall(work / "unpacked", filter="data")
    extracted = work / "unpacked" / bundle.name / "capgate"
    if digest(extracted) != info["binary_sha256"]:
        raise ValueError("binary changed during packaging")
    wasm_pkg = None
    if native:
        _, wasm_pkg = pack_wasm_verifier(work, out, channel)
        smoke(work, extracted, cargo_dir / "debug/capgate", adapter, platform_pkg, wasm_pkg)
    hashes = "".join(f"{digest(f)}  {f.name}\n" for f in sorted(out.iterdir()))
    (out / "SHA256SUMS").write_text(hashes)
    if out_dir is not None:
        destination = Path(out_dir).resolve()
        destination.mkdir(parents=True, exist_ok=True)
    else:
        parent = ROOT / "target/preview"
        parent.mkdir(parents=True, exist_ok=True)
        destination = Path(tempfile.mkdtemp(prefix=target + "-", dir=parent))
    shutil.copytree(out, destination, dirs_exist_ok=True)
    print(destination)


if __name__ == "__main__":
    host = next(
        line.split()[1]
        for line in output("rustc", "-Vv").splitlines()
        if line.startswith("host:")
    )
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target",
        default=host,
        help="Cross builds package the CLI only. Test on the target separately.",
    )
    parser.add_argument(
        "--channel",
        default="local-preview",
        choices=("local-preview", "release"),
        help="Build channel label recorded in build.json.",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Optional explicit directory for packaged artifacts.",
    )
    args = parser.parse_args()
    subprocess.run(
        [sys.executable, ROOT / "scripts/compliance/check_licenses.py", "--offline"],
        check=True,
    )
    with tempfile.TemporaryDirectory(prefix="capgate-package-") as tmp:
        package(Path(tmp), args.target, host == args.target, args.channel, args.out_dir)
