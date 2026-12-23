#!/usr/bin/env python3
"""Stripe test-mode verification harness for `examples/connectors/stripe-refunds/` (`Spec 0034 §7.10`).

Safety rule: strictly refuses live Stripe keys (`sk_live_...`, `rk_live_...`, `pk_live_...`)
before any network call. Run `--self-test` offline to verify fail-closed live-key rejection, or
set `CAPGATE_STRIPE_TEST_KEY=sk_test_...` to execute the full live test-mode matrix against
`https://api.stripe.com`:
  1. Partial refund ($10.00 = 1000 cents on a $50.00 USD charge) succeeds.
  2. Non-USD (`eur`) charge refused by `[operation.refund.check]` without sending POST /v1/refunds.
  3. Non-existent charge (HTTP 404) and over-charge refund (HTTP 400) refused without effect; budget released.
  4. Over-budget request refused pre-dispatch (`QuotaExceeded`) before contacting Stripe.
  5. Code-free offline `capgate verify-receipt --connector stripe-refunds.toml --require-final-anchor`.
  6. Live lost-reply fault injection & multi-refund lookup reconciliation (`[operation.refund.find]`):
     - reply lost AFTER Stripe created a second refund on the same charge -> budget held, then
       `reconcile_attempt` against `GET /v1/refunds?charge=...` settles `Unknown -> Succeeded`;
     - reply lost BEFORE POST reached Stripe -> `reconcile_attempt` keeps `StillUncertain` & budget held;
     - zero credential leakage across `audit.jsonl`, `sidecar.bin`, and `state.db`.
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
        raise ValueError(
            "REFUSED: live Stripe key detected; only test-mode keys (sk_test_/rk_test_) are permitted"
        )
    if not trimmed.startswith(("sk_test_", "rk_test_")):
        raise ValueError("REFUSED: unrecognized Stripe key prefix; expected sk_test_ or rk_test_")
    return trimmed


def run_self_test() -> None:
    for bad in (
        "sk_live_51FakeLiveKey000",
        "rk_live_51FakeRestrictedLive000",
        "pk_live_123",
        "not_a_key",
        "",
    ):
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


def create_test_charge(api_key: str, *, amount_minor: int = 5000, currency: str = "usd") -> str:
    body = urllib.parse.urlencode(
        {
            "amount": str(amount_minor),
            "currency": currency,
            "source": "tok_visa",
            "description": f"capgate connector test-mode charge ({currency})",
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        "https://api.stripe.com/v1/charges",
        data=body,
        headers={"Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["id"]


def list_stripe_refunds(api_key: str, charge_id: str) -> list:
    query = urllib.parse.urlencode({"charge": charge_id, "limit": "100"})
    req = urllib.request.Request(
        f"https://api.stripe.com/v1/refunds?{query}",
        headers={"Authorization": f"Bearer {api_key}"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data.get("data", [])


def run_cli_stripe_scenarios(api_key: str) -> None:
    if not CAPGATE_BIN.is_file():
        raise RuntimeError(f"build {CAPGATE_BIN} first")
    usd_charge = create_test_charge(api_key, amount_minor=5000, currency="usd")
    eur_charge = create_test_charge(api_key, amount_minor=5000, currency="eur")
    small_usd_charge = create_test_charge(api_key, amount_minor=1500, currency="usd")
    tmp = Path(tempfile.mkdtemp(prefix="cg-stripe-test-"))
    try:
        ws = tmp / "ws"
        home = tmp / "home"
        ws.mkdir()
        env = dict(os.environ, CAPGATE_STRIPE_TEST_KEY=api_key)
        run_cmd(
            [
                str(CAPGATE_BIN),
                "init",
                "--home",
                str(home),
                "--workspace-dir",
                str(ws),
                "--mode",
                "cooperative",
            ]
        )
        run_cmd(
            [
                str(CAPGATE_BIN),
                "connector",
                "add",
                str(STRIPE_TOML),
                "--home",
                str(home),
                "--credential",
                "stripe=env:CAPGATE_STRIPE_TEST_KEY",
                "--yes",
            ],
            env=env,
        )
        leaf_key, leaf_pub, chain = tmp / "leaf.key", tmp / "leaf.pub", tmp / "leaf.cap"
        run_cmd(
            [
                str(CAPGATE_BIN),
                "keygen",
                "--suite",
                "hybrid",
                "--out-key",
                str(leaf_key),
                "--out-pub",
                str(leaf_pub),
            ]
        )
        run_cmd(
            [
                str(CAPGATE_BIN),
                "grant",
                "--home",
                str(home),
                "--child-pub",
                str(leaf_pub),
                "--namespace",
                "10",
                "--scope",
                "stripe-refunds",
                "--match",
                "prefix",
                "--mask",
                "1",
                "--quota",
                "0:1:10",
                "--quota",
                "1:5000:5000",
                "--ttl",
                "15m",
                "--out",
                str(chain),
            ]
        )
        jsonl, sidecar, anchor = tmp / "audit.jsonl", tmp / "sidecar.bin", tmp / "anchor"

        def call_refund(charge: str, amount: int, reason: str, *, allow_denied: bool = False):
            cmd = [
                str(CAPGATE_BIN),
                "call",
                "--home",
                str(home),
                "--chain",
                str(chain),
                "--leaf-key",
                str(leaf_key),
                "--connector",
                str(STRIPE_TOML),
                "--op",
                "refund",
                "--field",
                f"charge={charge}",
                "--field",
                f"amount={amount}",
                "--field",
                f"reason={reason}",
                "--export-jsonl",
                str(jsonl),
                "--export-sidecar",
                str(sidecar),
                "--json",
            ]
            if allow_denied:
                cmd.append("--allow-denied-receipt")
            return run_cmd(cmd, check=not allow_denied)

        # 1. Partial refund ($10.00 = 1000 cents) succeeds (4000 cents remain in 5000 ceiling).
        ok = call_refund(usd_charge, 1000, "requested_by_customer")
        assert json.loads(ok.stdout.strip())["outcome"] == "Succeeded"
        assert [r["amount"] for r in list_stripe_refunds(api_key, usd_charge)] == [1000]
        print("  [PASS] Stripe CLI: $10.00 partial refund succeeded on $50.00 USD charge")

        # 2. Non-USD (`eur`) charge refused by `[operation.refund.check]` without sending POST.
        eur_bad = call_refund(eur_charge, 500, "duplicate", allow_denied=True)
        assert json.loads(eur_bad.stdout.strip())["outcome"] == "Failed"
        assert list_stripe_refunds(api_key, eur_charge) == []
        print("  [PASS] Stripe CLI: EUR charge refused by pre-send currency check; zero refund created")

        # 3. HTTP 404 non-existent charge & HTTP 400 over-charge refund refused without effect (budget released).
        not_found = call_refund("ch_nonexistent_capgate_0", 500, "duplicate", allow_denied=True)
        assert json.loads(not_found.stdout.strip())["outcome"] == "Failed"
        over_charge = call_refund(small_usd_charge, 2000, "duplicate", allow_denied=True)
        assert json.loads(over_charge.stdout.strip())["outcome"] == "Failed"
        assert list_stripe_refunds(api_key, small_usd_charge) == []
        print("  [PASS] Stripe CLI: HTTP 404 and HTTP 400 validation errors refused without effect; budget released")

        # 4. Over-budget request (4500 > 4000 remaining ceiling) refused pre-dispatch before Stripe hears of it.
        over_quota = call_refund(usd_charge, 4500, "requested_by_customer", allow_denied=True)
        over_json = json.loads(over_quota.stdout.strip())
        assert over_json["decision"] == "Deny" and over_json["reason"] == "QuotaExceeded"
        assert [r["amount"] for r in list_stripe_refunds(api_key, usd_charge)] == [1000]
        print("  [PASS] Stripe CLI: over-budget refund denied (QuotaExceeded) before contacting Stripe")

        # 5. Proof that previous Failed checks released their budgets: 1500 cents (1000 + 1500 <= 5000) succeeds!
        ok2 = call_refund(usd_charge, 1500, "duplicate")
        assert json.loads(ok2.stdout.strip())["outcome"] == "Succeeded"
        assert sorted(r["amount"] for r in list_stripe_refunds(api_key, usd_charge)) == [1000, 1500]
        print("  [PASS] Stripe CLI: second partial refund on same charge succeeded after no-effect releases")

        # 6. Checkpoint and code-free offline verify-receipt --connector.
        run_cmd(
            [
                str(CAPGATE_BIN),
                "checkpoint",
                "--home",
                str(home),
                "--export-jsonl",
                str(jsonl),
                "--export-sidecar",
                str(sidecar),
                "--out-anchor",
                str(anchor),
            ]
        )
        custody = home / "custody"
        dep_txt = (custody / "deployment").read_text().strip().split()
        verify = run_cmd(
            [
                str(CAPGATE_BIN),
                "verify-receipt",
                "--audience",
                dep_txt[0],
                "--workspace",
                dep_txt[1],
                "--jsonl",
                str(jsonl),
                "--sidecar",
                str(sidecar),
                "--trusted-history",
                str(custody / "history.bin"),
                "--effective-intervals",
                str(custody / "intervals.txt"),
                "--anchor",
                str(anchor),
                "--require-final-anchor",
                "--connector",
                str(STRIPE_TOML),
            ]
        )
        assert "VERIFIED" in verify.stdout
        print("  [PASS] Stripe CLI: code-free offline verify-receipt --connector VERIFIED")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_lost_reply_reconciliation_suite(api_key: str) -> None:
    reconcile_charge = create_test_charge(api_key, amount_minor=5000, currency="usd")
    env = dict(
        os.environ,
        CAPGATE_STRIPE_TEST_KEY=api_key,
        CAPGATE_STRIPE_TEST_CHARGE=reconcile_charge,
    )
    cargo_res = run_cmd(
        [
            "cargo",
            "test",
            "-p",
            "capgate-connector",
            "--locked",
            "--test",
            "integration",
            "live_stripe::live_stripe_test_mode_lost_reply_and_multi_refund_reconciliation",
            "--",
            "--ignored",
            "--exact",
        ],
        env=env,
    )
    assert "1 passed" in cargo_res.stdout, f"expected 1 test to run, got:\n{cargo_res.stdout}"
    refunds = list_stripe_refunds(api_key, reconcile_charge)
    amounts = sorted(r["amount"] for r in refunds)
    assert amounts == [700, 1200], f"expected exact [700, 1200] refunds on Stripe, got {amounts}"
    assert all(len(r.get("metadata", {}).get("capgate", "")) == 64 for r in refunds)
    print(
        "  [PASS] Stripe lost-reply reconciliation: applied-loss reconciled Succeeded, "
        "pre-send-loss kept StillUncertain with budget held, and offline cost audit VERIFIED"
    )


def run_live_stripe_test(api_key: str) -> None:
    run_cli_stripe_scenarios(api_key)
    run_lost_reply_reconciliation_suite(api_key)
    print("PASS: All live Stripe test-mode connector, lost-reply, and offline audit checks VERIFIED.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Stripe test-mode connector verification harness")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Verify offline live-key refusal without network access",
    )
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
