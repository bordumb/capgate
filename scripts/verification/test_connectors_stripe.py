#!/usr/bin/env python3
"""Stripe test-mode verification harness for `examples/connectors/stripe-refunds/`.

Safety rule: strictly refuses live Stripe keys (`sk_live_...`, `rk_live_...`) before any
network call. Run `--self-test` offline to verify fail-closed live-key rejection, or set
`CAPGATE_STRIPE_TEST_KEY=sk_test_...` to execute against Stripe's live test-mode API.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CAPGATE_BIN = REPO_ROOT / "target" / "debug" / "capgate"
STRIPE_TOML = REPO_ROOT / "examples/connectors/stripe-refunds/stripe-refunds.toml"


def validate_stripe_test_key(key: str) -> str:
    trimmed = key.strip()
    if not trimmed:
        raise ValueError("CAPGATE_STRIPE_TEST_KEY is empty")
    if trimmed.startswith(("sk_live_", "rk_live_", "pk_live_")):
        raise ValueError("REFUSED: live Stripe key detected; only test-mode keys (sk_test_/rk_test_) are permitted")
    if not trimmed.startswith(("sk_test_", "rk_test_")):
        raise ValueError("REFUSED: unrecognized Stripe key prefix; expected sk_test_ or rk_test_")
    return trimmed


def run_self_test() -> None:
    for bad in ("sk_live_51FakeLiveKey000", "rk_live_51FakeRestrictedLive000", "pk_live_123", "not_a_key", ""):
        try:
            validate_stripe_test_key(bad)
        except ValueError:
            continue
        raise AssertionError(f"expected refusal for key {bad!r}")
    assert validate_stripe_test_key("sk_test_51ValidTestPrefix000") == "sk_test_51ValidTestPrefix000"
    print("PASS: Stripe live-key guard self-test rejected live/malformed keys fail-closed.")


def run_cmd(cmd, *, env=None, check=True):
    proc = subprocess.run(cmd, text=True, capture_output=True, env=env)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(map(str, cmd))}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return proc


def create_test_charge(api_key: str) -> str:
    body = urllib.parse.urlencode({
        "amount": "5000",
        "currency": "usd",
        "source": "tok_visa",
        "description": "capgate connector test-mode charge",
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://api.stripe.com/v1/charges",
        data=body,
        headers={"Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["id"]


def run_live_stripe_test(api_key: str) -> None:
    if not CAPGATE_BIN.is_file():
        raise RuntimeError(f"build {CAPGATE_BIN} first")
    charge_id = create_test_charge(api_key)
    tmp = Path(tempfile.mkdtemp(prefix="cg-stripe-test-"))
    try:
        ws = tmp / "ws"
        home = tmp / "home"
        ws.mkdir()
        env = dict(os.environ, CAPGATE_STRIPE_TEST_KEY=api_key)
        run_cmd([str(CAPGATE_BIN), "init", "--home", str(home), "--workspace-dir", str(ws), "--mode", "cooperative"])
        run_cmd([
            str(CAPGATE_BIN), "connector", "add", str(STRIPE_TOML),
            "--home", str(home),
            "--credential", "stripe=env:CAPGATE_STRIPE_TEST_KEY",
            "--yes",
        ], env=env)
        leaf_key, leaf_pub, chain = tmp / "leaf.key", tmp / "leaf.pub", tmp / "leaf.cap"
        run_cmd([str(CAPGATE_BIN), "keygen", "--suite", "hybrid", "--out-key", str(leaf_key), "--out-pub", str(leaf_pub)])
        run_cmd([
            str(CAPGATE_BIN), "grant",
            "--home", str(home),
            "--child-pub", str(leaf_pub),
            "--namespace", "10",
            "--scope", "stripe-refunds",
            "--match", "prefix",
            "--mask", "1",
            "--quota", "0:1:10",
            "--quota", "1:5000:10000",
            "--ttl", "15m",
            "--out", str(chain),
        ])
        jsonl, sidecar, anchor = tmp / "audit.jsonl", tmp / "sidecar.bin", tmp / "anchor"

        # 1. Partial refund ($10.00 = 1000 cents) succeeds.
        ok = run_cmd([
            str(CAPGATE_BIN), "call",
            "--home", str(home), "--chain", str(chain), "--leaf-key", str(leaf_key),
            "--connector", str(STRIPE_TOML), "--op", "refund",
            "--field", f"charge={charge_id}", "--field", "amount=1000", "--field", "reason=requested_by_customer",
            "--export-jsonl", str(jsonl), "--export-sidecar", str(sidecar), "--json",
        ])
        assert json.loads(ok.stdout.strip())["outcome"] == "Succeeded"

        # 2. Non-existent charge refused without effect (HTTP 404 -> Failed, budget released).
        bad = run_cmd([
            str(CAPGATE_BIN), "call",
            "--home", str(home), "--chain", str(chain), "--leaf-key", str(leaf_key),
            "--connector", str(STRIPE_TOML), "--op", "refund",
            "--field", "charge=ch_nonexistent_capgate_0", "--field", "amount=500", "--field", "reason=duplicate",
            "--export-jsonl", str(jsonl), "--export-sidecar", str(sidecar), "--allow-denied-receipt", "--json",
        ], check=False)
        assert json.loads(bad.stdout.strip())["outcome"] == "Failed"

        # 3. Checkpoint and code-free offline verify-receipt --connector.
        run_cmd([
            str(CAPGATE_BIN), "checkpoint",
            "--home", str(home),
            "--export-jsonl", str(jsonl), "--export-sidecar", str(sidecar), "--out-anchor", str(anchor),
        ])
        custody = home / "custody"
        dep_txt = (custody / "deployment").read_text().strip().split()
        verify = run_cmd([
            str(CAPGATE_BIN), "verify-receipt",
            "--audience", dep_txt[0], "--workspace", dep_txt[1],
            "--jsonl", str(jsonl), "--sidecar", str(sidecar),
            "--trusted-history", str(custody / "history.bin"),
            "--effective-intervals", str(custody / "intervals.txt"),
            "--anchor", str(anchor), "--require-final-anchor",
            "--connector", str(STRIPE_TOML),
        ])
        assert "VERIFIED" in verify.stdout
        print("PASS: Stripe test-mode partial refund, 404 refusal, and offline cost audit VERIFIED.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Stripe test-mode connector verification harness")
    parser.add_argument("--self-test", action="store_true", help="Verify offline live-key refusal without network access")
    args = parser.parse_args()
    if args.self_test:
        run_self_test()
        return 0
    key = validate_stripe_test_key(os.environ.get("CAPGATE_STRIPE_TEST_KEY", ""))
    run_live_stripe_test(key)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        sys.exit(2)
