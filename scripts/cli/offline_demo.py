"""Generate a synthetic operator drill and run offline audit and policy review."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from demo import Grant, ROOT, provision
from retain_custody import collect, check


def generate(directory, binary):
    incident = directory / "incident"
    custody = directory / "custody"
    incident.mkdir(mode=0o700)
    leaves = []
    with tempfile.TemporaryDirectory(dir=directory) as work:
        gateway = Path(work)
        server, _, _, verify = provision(
            gateway, binary, grants=(Grant("src"), Grant("src")), on_leaf=leaves.append)
        options = server[:server.index("--socket")]
        (gateway / "ws/src/auth/config.rs").write_text("pub fn config() {}\n")
        (gateway / "ws/src/shared").mkdir()
        (gateway / "ws/src/shared/cookies.rs").write_text("pub fn cookies() {}\n")
        # Two task variants and a held-out recovery. A one-shot submit
        # creates auth, dispatch, outcome and a shutdown checkpoint.
        paths = ["src/auth/login.rs", "src/auth/config.rs", "src/shared/cookies.rs"]
        for seq, path in enumerate(paths, start=1):
            request = f"{seq}.sub"
            subprocess.run([binary, "sign-action", "--chain", "leaf.cap", "--leaf-key",
                            "leaf.key", "--policy", "policy", "--seq", str(seq), "--tool",
                            "read_file", "--path", path, "--out", request], cwd=gateway, check=True)
            result = subprocess.check_output([binary, "submit", *options, "--submission", request],
                                             cwd=gateway, text=True)
            if "outcome=Some(Succeeded)" not in result:
                raise RuntimeError("expected successful read")
        verify()
        for src, dst in [("audit.jsonl", "audit.jsonl"), ("audit.sidecar", "sidecar.bin")]:
            shutil.copyfile(gateway / src, incident / dst)
        operator = gateway / "operator"
        operator.mkdir()
        for src, dst in [("intervals", "intervals.txt"), ("history", "history.bin"), ("anchor", "anchor")]:
            shutil.copyfile(gateway / src, operator / dst)
        (operator / "deployment").write_text(f"demo {options[3]}\n")
        receipt = collect(operator, custody, incident, "synthetic-operator", 86400, binary)
        check(custody, int(time.time()))
        collection = custody / "collection.json"
        retained = custody / "retained.json"
        collection.rename(retained)
        collection.symlink_to(retained)
        try:
            check(custody, int(time.time()))
        except OSError:
            pass
        else:
            raise RuntimeError("followed a symlinked collection receipt")
        collection.unlink()
        retained.rename(collection)
        try:
            check(custody, receipt["due"])
        except ValueError as exc:
            if "missed custody deadline" not in str(exc):
                raise
        else:
            raise RuntimeError("missed collection deadline went undetected")
        start, end = (custody / "intervals.txt").read_text().split()[2:]
        with (custody / "tasks.txt").open("x") as out:
            print(hashlib.sha512((incident / "audit.jsonl").read_bytes()).hexdigest(), file=out)
            for i, variant in enumerate(("login", "config", "recovery")):
                sample = "training" if i < 2 else "held-out"
                print("login-reviewer", f"s{i+1}", variant, leaves[0], i*4+1, i*4+4,
                      start, end, "passed", sample, file=out)
        extras = [f"src/auth/module{i}.rs" for i in range(9)]
        (directory / "inventory").write_text("".join(f"{p}\n" for p in sorted(paths + extras)))


def review(directory, binary):
    def run(*args):
        return subprocess.check_output([binary, *args], cwd=directory, text=True)

    print(run("audit", "explain", "incident", "--trust", "custody", "--path",
              "src/auth/login.rs", "--require-final-anchor"))
    common = ("--trust", "custody", "--evidence", "incident", "--show-paths")
    proposal = json.loads(run("policy", "suggest", *common, "--subject", "login-reviewer",
                              "--out", "proposal.toml", "--inventory", "inventory"))["suggestion"]
    sim = json.loads(run("policy", "simulate", *common, "--candidate", "proposal.toml"))["simulation"]
    if (proposal["additional_objects"], sim["new_deny"], sim["first_divergence"]) != (9, 1, 9):
        raise RuntimeError("unexpected policy review")
    print(f"Suggested {proposal['candidate_scope']} with 9 extra files and future descendants")
    print("First changed decision", sim["decisions"][0])
    print("Task completion unknown. No live policy changed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare", type=Path, help="create a new private drill directory and stop before review")
    args = parser.parse_args()
    cli = Path(os.environ.get("CAPGATE_BIN", ROOT / "target/debug/capgate")).resolve()
    if args.prepare:
        args.prepare.mkdir(mode=0o700)
        generate(args.prepare, cli)
    else:
        with tempfile.TemporaryDirectory() as temp:
            generate(Path(temp), cli)
            review(Path(temp), cli)
