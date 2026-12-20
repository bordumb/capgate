"""Build local preview artifacts. No publishing, tagging, credentials or registry writes."""

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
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


def output(*args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def inventory(bundle, target):
    # Include build dependencies as a conservative inventory. Native code and
    # toolchain output require a separate review of the finished binary.
    tree = output(
        "cargo",
        "tree",
        *LOCKED,
        "--target",
        target,
        "-p",
        "capgate-cli",
        "--prefix",
        "none",
        "--edges",
        "normal,build",
        "--format",
        "{p}",
    )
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
                    name = Path(item.name).name
                    if item.isfile() and name.upper().startswith(
                        ("LICENSE", "COPYING", "COPYRIGHT", "NOTICE")
                    ):
                        if (folder / name).exists():
                            raise ValueError(f"duplicate notice in {stem}")
                        (folder / name).write_bytes(crate.extractfile(item).read())
            if not any(folder.iterdir()):
                raise ValueError(f"review missing license text for {stem}")
            writer.writerow(row)
    if packages:
        raise ValueError(f"unreviewed dependencies: {packages}")
    rust = Path(output("rustc", "--print", "sysroot")) / "share/doc/rust"
    shutil.copy(rust / "COPYRIGHT-library.html", notices)
    shutil.copytree(rust / "licenses", notices / "licenses")
    if target.endswith("-musl"):
        shutil.copy(os.environ["MUSL_COPYRIGHT"], notices / "musl-COPYRIGHT")


def smoke(work, release, packed, adapter):
    # No checkout-relative paths or inherited adapter overrides.
    clean = work / "smoke"
    clean.mkdir()
    shutil.copy(ROOT / "scripts/cli/demo.py", clean)
    subprocess.run(
        [
            "npm",
            "install",
            "--offline",
            "--no-audit",
            "--no-fund",
            "--ignore-scripts",
            adapter,
        ],
        cwd=clean,
        check=True,
    )
    for binary in (packed, release):
        env = dict(
            PATH=os.environ["PATH"],
            HOME=str(clean),
            CAPGATE_BIN=str(binary),
            CAPGATE_ADAPTER=str(clean / "node_modules/@capgate/mcp/src/cli.mjs"),
        )
        if output(binary, "--version", cwd=clean) != "capgate " + VERSION:
            raise ValueError("unexpected CLI version")
        subprocess.run(
            [sys.executable, "demo.py"], cwd=clean, env=env, check=True, timeout=90
        )


def package(work, target, native):
    out = work / "artifacts"
    out.mkdir()
    # Cargo may otherwise reuse same-version artifacts in target/package.
    if native:
        cargo_dir = work / "cargo"
        subprocess.run(
            ["cargo", "package", "--workspace", *LOCKED, "--allow-dirty"],
            cwd=ROOT,
            env=dict(os.environ, CARGO_TARGET_DIR=str(cargo_dir)),
            check=True,
        )
        crates = list((cargo_dir / "package").glob("*.crate"))
        if len(crates) != 5:
            raise ValueError("expected all five workspace packages")
        for path in crates:
            shutil.copy(path, out)
        node = work / "node"
        (node / "src").mkdir(parents=True)
        for path in ("package.json", "src/cli.mjs"):
            shutil.copy(ROOT / "packages/mcp-proxy" / path, node / path)
        shutil.copy(ROOT / "LICENSE", node)
        filename = output(
            "npm",
            "pack",
            "--ignore-scripts",
            "--offline",
            "--silent",
            "--pack-destination",
            out,
            cwd=node,
        )
        adapter = out / filename

    build = ["cargo", "build", *LOCKED, "--release", "-p", "capgate-cli"]
    if not native:
        build += ["--target", target]
    subprocess.run(build, check=True, cwd=ROOT)
    cargo_target = Path(
        json.loads(
            output("cargo", "metadata", *LOCKED, "--no-deps", "--format-version", "1")
        )["target_directory"]
    )
    binary = cargo_target / ("" if native else target) / "release/capgate"
    bundle = work / f"capgate-{VERSION}-{target}"
    bundle.mkdir()
    shutil.copy(binary, bundle / "capgate")
    shutil.copy(ROOT / "LICENSE", bundle)
    shutil.copy(ROOT / "docs/operations.md", bundle / "README.md")
    inventory(bundle, target)
    info = dict(
        version=VERSION,
        target=target,
        compiler=output("rustc", "-Vv"),
        revision=output("git", "rev-parse", "HEAD"),
        modified=bool(output("git", "status", "--porcelain")),
        cargo_lock_sha256=digest(ROOT / "Cargo.lock"),
        binary_sha256=digest(binary),
        channel="local-preview",
    )
    (bundle / "build.json").write_text(json.dumps(info, indent=2) + "\n")
    tarball = out / (bundle.name + ".tar.gz")
    with tarfile.open(tarball, "w:gz") as archive:
        archive.add(bundle, arcname=bundle.name)
    with tarfile.open(tarball) as archive:
        archive.extractall(work / "unpacked", filter="data")
    extracted = work / "unpacked" / bundle.name / "capgate"
    if digest(extracted) != info["binary_sha256"]:
        raise ValueError("binary changed during packaging")
    if native:
        smoke(work, extracted, cargo_dir / "debug/capgate", adapter)
    hashes = "".join(f"{digest(f)}  {f.name}\n" for f in sorted(out.iterdir()))
    (out / "SHA256SUMS").write_text(hashes)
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
    args = parser.parse_args()
    subprocess.run(
        [sys.executable, ROOT / "scripts/compliance/check_licenses.py", "--offline"], check=True
    )
    with tempfile.TemporaryDirectory(prefix="capgate-package-") as tmp:
        package(Path(tmp), args.target, host == args.target)
