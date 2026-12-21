"""Collect operator-controlled v1 inputs in a new private directory, or check the deadline."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time

FILES = ("deployment", "history.bin", "intervals.txt", "anchor")


def open_input(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("expected independently retained regular custody input")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def fingerprint(path, destination=None):
    sha = hashlib.sha512()
    with open_input(path) as source:
        while block := source.read(65536):
            sha.update(block)
            if destination is not None:
                destination.write(block)
    return sha.hexdigest()


def sync_dir(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def collect(source, destination, evidence, label, period, binary):
    """Use a fresh destination under a directory owned by the independent collector."""
    if period <= 0 or not label.strip() or len(label) > 1024:
        raise ValueError("expected positive collection period and source label")
    evidence = evidence.resolve(strict=True)
    source = source.resolve(strict=True)
    destination = destination.resolve()
    for root in (source, destination):
        if root.is_relative_to(evidence) or evidence.is_relative_to(root):
            raise ValueError("supply disjoint custody and evidence directories")
    destination.mkdir(mode=0o700)
    digests = {}
    for name in FILES:
        with (destination / name).open("xb") as output:
            os.fchmod(output.fileno(), 0o600)
            digests[name] = fingerprint(source / name, output)
            output.flush()
            os.fsync(output.fileno())
    # An incomplete collection never has the final receipt. Never derive a
    # trust anchor from the supplied journal or overwrite the last good copy.
    subprocess.run([binary, "audit", "explain", evidence, "--trust", destination,
                    "--require-final-anchor"], check=True, stdout=subprocess.DEVNULL)
    now = int(time.time())
    receipt = dict(format=1, source=label, collected=now, due=now + period, sha512=digests)
    with (destination / "collection.json").open("x") as out:
        os.fchmod(out.fileno(), 0o600)
        json.dump(receipt, out, sort_keys=True)
        out.flush()
        os.fsync(out.fileno())
    sync_dir(destination)
    sync_dir(destination.parent)
    return receipt


def check(directory, now):
    with open_input(directory / "collection.json") as source:
        raw = source.read(65537)
    if len(raw) > 65536:
        raise ValueError("oversized collection receipt")
    receipt = json.loads(raw)
    if receipt["format"] != 1 or receipt["collected"] > now or receipt["due"] <= now:
        raise ValueError("missed custody deadline, invalid format or clock rollback")
    if receipt["sha512"] != {k: fingerprint(directory / k) for k in FILES}:
        raise ValueError("custody file changed since collection")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    save = modes.add_parser("collect")
    for name in ("source", "out", "evidence"):
        save.add_argument("--" + name, type=Path, required=True)
    save.add_argument("--label", required=True)
    save.add_argument("--period-seconds", type=int, required=True)
    save.add_argument("--binary", default="capgate")
    modes.add_parser("check").add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.mode == "collect":
        result = collect(args.source, args.out, args.evidence, args.label,
                         args.period_seconds, args.binary)
    else:
        result = check(args.directory, int(time.time()))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"custody alert: {error}") from error
