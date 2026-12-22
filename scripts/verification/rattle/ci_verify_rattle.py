#!/usr/bin/env python3
"""Automated CI and release-qualification driver for the Capgate Rattle evaluator (Spec 0028 §3.3).

Runs unconditionally:
- toolchain.lock.json schema/pin verification
- Stage 1 + Stage 2 (>= 2,000 exchanges) + NIST CAVP/RFC 6234 SHA-512/384 differential parity
- --strict-verdict negative controls across capgate-crypto and capgate-cli

Runs whenever pinned sibling ../rattle + ../rattle-kit and antt are available
(or fails closed under --require-rattle-toolchain):
- check_toolchain.py pin/cleanliness check
- check_grammar.py reference grammar parse across Stage 1 and Stage 2 .rt sources
- check_logic.py standalone proofs + 20 negative mutation controls (and --both on Linux when antt-core is present)
- qualify_stage1_linux.sh in --require-rattle-toolchain release qualification mode (never faked)
"""

import argparse
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LOCKFILE = ROOT / "toolchain.lock.json"


def check_lockfile():
    if not LOCKFILE.is_file():
        raise SystemExit(f"missing {LOCKFILE}")
    data = json.loads(LOCKFILE.read_text())
    for key in ("bazel", "rattle", "rattle-kit"):
        if key not in data:
            raise SystemExit(f"toolchain.lock.json missing required key `{key}`")
    for repo in ("rattle", "rattle-kit"):
        entry = data[repo]
        commit = entry.get("commit", "")
        if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
            raise SystemExit(f"toolchain.lock.json `{repo}.commit` must be a 40-char lowercase SHA")
    print(
        f"toolchain.lock.json valid (bazel={data['bazel']}, rattle={data['rattle']['commit'][:12]}, rattle-kit={data['rattle-kit']['commit'][:12]})"
    )


def run_step(label, cmd):
    print(f"==> {label}")
    subprocess.run(cmd, cwd=ROOT, check=True)


def run_antt_checks(antt, antt_core, require_toolchain):
    rattle_dir = ROOT.parent / "rattle"
    kit_dir = ROOT.parent / "rattle-kit"
    have_siblings = rattle_dir.is_dir() and kit_dir.is_dir()
    antt_bin = antt or shutil.which("antt")
    antt_core_bin = antt_core or shutil.which("antt-core")

    if not have_siblings or not antt_bin:
        msg = (
            "Pinned sibling ../rattle + ../rattle-kit or `antt` binary not present; "
            "skipping AnTT grammar/logic proof checks (not claiming executable ELF qualification)."
        )
        if require_toolchain:
            raise SystemExit(f"error (--require-rattle-toolchain): {msg}")
        print(f"NOTE: {msg}")
        return

    run_step("Verify locked ../rattle and ../rattle-kit revisions", [sys.executable, str(ROOT / "scripts/verification/check_toolchain.py")])
    run_step("Parse Stage 1 and Stage 2 .rt sources with Rattle reference grammar", [sys.executable, str(HERE / "check_grammar.py"), "--antt", str(antt_bin)])

    logic_cmd = [sys.executable, str(HERE / "check_logic.py"), "--antt", str(antt_bin)]
    if platform.system() == "Linux" and antt_core_bin:
        logic_cmd.extend(["--both", str(antt_core_bin)])
    elif require_toolchain and platform.system() == "Linux" and not antt_core_bin:
        raise SystemExit(
            "error (--require-rattle-toolchain): Linux dual-kernel verification requires --antt-core"
        )
    run_step("Verify Stage 1 and Stage 2 AnTT proofs and 22 mutation controls", logic_cmd)


def run_strict_verdict_controls():
    run_step(
        "Verify capgate-crypto --strict-verdict negative controls (forged ELF, wrong kinds, untrusted publisher, ReferenceRust)",
        [
            "cargo",
            "test",
            "--locked",
            "-p",
            "capgate-crypto",
            "--test",
            "stage2_and_manifest",
            "strict_verdict",
        ],
    )
    run_step(
        "Verify capgate-cli --strict-verdict negative controls (verify-receipt + audit explain)",
        [
            "cargo",
            "test",
            "--locked",
            "-p",
            "capgate-cli",
            "--test",
            "scaffold",
            "strict_verdict",
        ],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--antt", type=Path, help="path to pinned `antt` binary")
    parser.add_argument("--antt-core", type=Path, help="path to pinned `antt-core` binary (Linux dual-kernel)")
    parser.add_argument(
        "--require-rattle-toolchain",
        action="store_true",
        help="fail closed unless pinned ../rattle, ../rattle-kit, AnTT, and Linux x86-64 qualification succeed",
    )
    parser.add_argument(
        "--skip-strict-verdict",
        action="store_true",
        help="skip cargo strict-verdict test invocations",
    )
    parser.add_argument(
        "--skip-stage2-cargo-test",
        action="store_true",
        help="skip cargo stage2_differential test when already executed by workspace test job",
    )
    args = parser.parse_args()

    check_lockfile()
    run_antt_checks(args.antt, args.antt_core, args.require_rattle_toolchain)
    diff_cmd = [sys.executable, str(HERE / "differential.py")]
    if args.skip_stage2_cargo_test:
        diff_cmd.append("--skip-stage2-cargo-test")
    run_step(
        "Run Stage 1 + Stage 2 (>= 2,000 exchanges) + NIST CAVP SHA-512/384 differential parity",
        diff_cmd,
    )
    if not args.skip_strict_verdict:
        run_strict_verdict_controls()
    if args.require_rattle_toolchain:
        run_step(
            "Run fail-closed Linux x86-64 executable qualification",
            ["bash", str(HERE / "qualify_stage1_linux.sh")],
        )
    print("Rattle CI verification checks passed.")


if __name__ == "__main__":
    main()
