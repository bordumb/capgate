#!/usr/bin/env python3
"""Check the exact sibling checkout layout used by MODULE.bazel and the auditor."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def git(path, *args):
    return subprocess.check_output(["git", "-C", path, *args], text=True).strip()


def check():
    pins = json.loads((ROOT / "toolchain.lock.json").read_text())
    for name in ("rattle", "rattle-kit"):
        path = ROOT.parent / name
        pin = pins[name]
        if Path(git(path, "rev-parse", "--show-toplevel")) != path.resolve():
            sys.exit(f"{path} must be a repository root")
        if git(path, "rev-parse", "HEAD") != pin["commit"]:
            sys.exit(f"{name} differs from {pin['commit']}")
        if git(path, "status", "--porcelain", "--untracked-files=all"):
            sys.exit(f"{name} has local changes")
        for folder, tree in pin.get("trees", {}).items():
            if git(path, "rev-parse", f"HEAD:{folder}") != tree:
                sys.exit(f"{name}/{folder} tree mismatch")
        print(f"{name} {pin['commit']}")
    for directory in (ROOT, ROOT.parent / "rattle/rattle"):
        if (directory / ".bazelversion").read_text().strip() != pins["bazel"]:
            sys.exit(f"Bazel version mismatch in {directory}")


if __name__ == "__main__":
    try:
        check()
    except (OSError, subprocess.CalledProcessError, KeyError, ValueError) as error:
        sys.exit(str(error))
