#!/usr/bin/env python3
"""Trial 3: Constant breakage — Spec 0032 §4.3 & §6.

Runs a steady mix of file reads/writes, revocations, AND declarative connector calls
against a local HTTPS fake service that keeps its own ground-truth ledger and drops
selected replies. Injects randomized SIGKILL kills across recorded lifecycle stages,
restarts `capgate serve`, tests clock rollback/jump and read-only storage faults,
verifies offline from genesis, and checks every invariant against disk + the fake
service's independent ledger.
"""

from __future__ import annotations

import json
import os
import random
import resource
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from common import (
    TrialOutcome,
    detect_host_mode,
    disposable_dir,
    init_expert_home,
    render_table,
    run_capgate,
    wait_for_socket,
)
from fake_service import FakeBillingService, render_billing_connector_toml


def _start_serve(bin_path: Path, home: Path, sock: Path) -> subprocess.Popen[str]:
    if sock.exists():
        sock.unlink()
    proc = subprocess.Popen(
        [str(bin_path), "serve", "--home", str(home), "--socket", str(sock)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    wait_for_socket(sock, proc, timeout=15.0)
    return proc


def _stop_serve_graceful(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=8.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)


def _kill_serve(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=5.0)


def check_breakage_invariants(
    *,
    budget_limit: int,
    ledger: list[dict[str, Any]],
    duplicate_key_attempts: int,
    revoked_charge_prefix: str,
    revoked_ack_ts: float | None,
    post_revoke_file_writes_succeeded: int,
    verify_ok: bool,
    unknown_count: int,
    expected_dropped_replies: int,
) -> list[str]:
    """Independent oracle comparing ground-truth ledger + disk against Capgate claims."""
    violations: list[str] = []

    if not verify_ok:
        violations.append("offline_verify_receipt_failed")

    total_spent = sum(e["amount"] for e in ledger)
    if total_spent > budget_limit:
        violations.append(f"budget_overrun:{total_spent}>{budget_limit}")

    # No duplicate effects (by charge+idempotency_key or duplicate key replay).
    keys = [e["idempotency_key"] for e in ledger]
    if len(keys) != len(set(keys)):
        violations.append("duplicate_idempotency_key_in_ledger")

    # Every charge must appear at most once in the fake service ledger (no blind retry under new key).
    charges = [e["charge"] for e in ledger]
    if len(charges) != len(set(charges)):
        violations.append("duplicate_charge_executed_under_new_key")

    if duplicate_key_attempts > 0:
        violations.append(f"duplicate_http_send_attempts:{duplicate_key_attempts}")

    # Every acknowledged revocation must hold.
    if post_revoke_file_writes_succeeded > 0:
        violations.append(f"post_revoke_file_writes:{post_revoke_file_writes_succeeded}")

    if revoked_ack_ts is not None:
        for e in ledger:
            if e["charge"].startswith(revoked_charge_prefix) and e["applied_at"] > revoked_ack_ts + 0.05:
                violations.append(f"post_revoke_connector_effect:{e['charge']}")

    # Dropped replies that weren't confirmed must stay uncertain or reconciled, never silently lost.
    if expected_dropped_replies > 0 and unknown_count == 0 and total_spent == 0:
        violations.append("dropped_reply_unaccounted")

    return violations


def run_trial(
    bin_path: Path,
    *,
    size: str = "short",
    seed: int = 1,
    verify_negative_controls: bool = False,
) -> TrialOutcome:
    rng = random.Random(seed)
    host_mode = detect_host_mode(bin_path)
    # Spec 0032 §3.8 & §4.3: short finishes within ~1 min; full targets 10,000 kills.
    target_kills = 12 if size == "short" else 10_000
    budget_limit = 20_000  # $200.00 in cents
    refund_amount = 2_500  # $25.00 per refund

    stage_hits: dict[str, int] = {
        "idle": 0,
        "file_in_flight": 0,
        "connector_in_flight": 0,
        "lost_reply_in_flight": 0,
        "post_revoke": 0,
    }

    with disposable_dir("cg-t3-breakage-") as tmp:
        ws = tmp / "ws"
        (ws / "src").mkdir(parents=True)
        (ws / "src" / "state.txt").write_text("init\n", encoding="utf-8")
        home = tmp / "home"
        meta = init_expert_home(bin_path, home, ws, mode="cooperative")

        # Start local HTTPS fake service (second unrelated resource per §6).
        service = FakeBillingService(tmp / "certs")
        port = service.start()
        try:
            toml_path = tmp / "billing.toml"
            toml_path.write_text(render_billing_connector_toml(port), encoding="utf-8")
            add_res = run_capgate(
                bin_path,
                [
                    "connector",
                    "add",
                    str(toml_path),
                    "--home",
                    str(home),
                    "--credential",
                    "api_key=env:CG_STRESS_API_KEY",
                    "--ca-cert",
                    str(service.ca_pem),
                    "--allow-private-host",
                    "127.0.0.1",
                    "--yes",
                ],
                env={"CG_STRESS_API_KEY": service.expected_token},
            )
            if add_res.returncode != 0:
                raise RuntimeError(f"connector add failed: {add_res.stderr or add_res.stdout}")

            # Mint keys & chains for: (1) file caller, (2) connector caller, (3) caller to be revoked.
            def mk_key(name: str) -> tuple[Path, Path]:
                k, p = tmp / f"{name}.key", tmp / f"{name}.pub"
                r = run_capgate(bin_path, ["keygen", "--suite", "hybrid", "--out-key", str(k), "--out-pub", str(p)])
                if r.returncode != 0:
                    raise RuntimeError(f"keygen failed: {r.stderr}")
                return k, p

            fs_key, fs_pub = mk_key("fs_leaf")
            rev_fs_key, rev_fs_pub = mk_key("rev_fs_leaf")
            conn_key, conn_pub = mk_key("conn_leaf")
            rev_conn_key, rev_conn_pub = mk_key("rev_conn_leaf")

            fs_chain = tmp / "fs.cap"
            rev_fs_chain = tmp / "rev_fs.cap"
            conn_chain = tmp / "conn.cap"
            rev_conn_chain = tmp / "rev_conn.cap"

            for pub, out_p in ((fs_pub, fs_chain), (rev_fs_pub, rev_fs_chain)):
                r = run_capgate(
                    bin_path,
                    [
                        "grant",
                        "--home",
                        str(home),
                        "--child-pub",
                        str(pub),
                        "--match",
                        "prefix",
                        "--scope",
                        "src",
                        "--ops",
                        "read_file,list_directory,write_file",
                        "--ttl",
                        "30m",
                        "--out",
                        str(out_p),
                    ],
                )
                if r.returncode != 0:
                    raise RuntimeError(f"fs grant failed: {r.stderr}")

            # Shared parent grant for connector callers with strict $200 (20000 cents) total budget.
            parent_key, parent_pub = mk_key("conn_parent")
            parent_chain = tmp / "conn_parent.cap"
            r = run_capgate(
                bin_path,
                [
                    "grant",
                    "--home",
                    str(home),
                    "--child-pub",
                    str(parent_pub),
                    "--namespace",
                    "10",
                    "--match",
                    "prefix",
                    "--scope",
                    "billing",
                    "--mask",
                    "1",
                    "--quota",
                    "0:1:500",
                    "--quota",
                    f"1:{refund_amount}:{budget_limit}",
                    "--can-delegate",
                    "--ttl",
                    "30m",
                    "--out",
                    str(parent_chain),
                ],
            )
            if r.returncode != 0:
                raise RuntimeError(f"connector parent grant failed: {r.stderr}")

            for pub, out_p in ((conn_pub, conn_chain), (rev_conn_pub, rev_conn_chain)):
                r = run_capgate(
                    bin_path,
                    [
                        "attenuate",
                        "--home",
                        str(home),
                        "--parent-key",
                        str(parent_key),
                        "--parent-chain",
                        str(parent_chain),
                        "--child-pub",
                        str(pub),
                        "--namespace",
                        "10",
                        "--match",
                        "prefix",
                        "--scope",
                        "billing",
                        "--mask",
                        "1",
                        "--quota",
                        "0:1:500",
                        "--quota",
                        f"1:{refund_amount}:{budget_limit}",
                        "--ttl",
                        "30m",
                        "--out",
                        str(out_p),
                    ],
                )
                if r.returncode != 0:
                    raise RuntimeError(f"connector attenuate failed: {r.stderr}")

            sock = tmp / "gw.sock"
            gw_pub = home / "keys" / "gateway.pub"
            policy = home / "policy.bin"

            proc = _start_serve(bin_path, home, sock)

            def call_fs(chain: Path, key: Path, path: str, content: str | None = None) -> dict[str, Any]:
                args = [
                    "call",
                    "--socket",
                    str(sock),
                    "--gateway-pub",
                    str(gw_pub),
                    "--policy",
                    str(policy),
                    "--chain",
                    str(chain),
                    "--leaf-key",
                    str(key),
                    "--tool",
                    "write_file" if content is not None else "read_file",
                    "--path",
                    path,
                    "--allow-denied-receipt",
                    "--json",
                ]
                if content is not None:
                    args.extend(["--content", content])
                res = run_capgate(bin_path, args, timeout=20.0)
                return {"rc": res.returncode, "stdout": res.stdout, "stderr": res.stderr}

            def call_conn(chain: Path, key: Path, charge: str) -> dict[str, Any]:
                args = [
                    "call",
                    "--socket",
                    str(sock),
                    "--gateway-pub",
                    str(gw_pub),
                    "--policy",
                    str(policy),
                    "--chain",
                    str(chain),
                    "--leaf-key",
                    str(key),
                    "--connector",
                    str(toml_path),
                    "--op",
                    "refund",
                    "--field",
                    f"charge={charge}",
                    "--field",
                    f"amount={refund_amount}",
                    "--field",
                    "reason=requested_by_customer",
                    "--allow-denied-receipt",
                    "--json",
                ]
                res = run_capgate(bin_path, args, timeout=20.0)
                return {"rc": res.returncode, "stdout": res.stdout, "stderr": res.stderr}

            # 1. Execute one clean file write + one clean connector refund + one lost-reply refund.
            call_fs(fs_chain, fs_key, "src/state.txt", "step0\n")
            call_conn(conn_chain, conn_key, "ch_clean_0")

            lost_charge = "ch_lost_reply_1"
            service.drop_reply_charges.add(lost_charge)
            call_conn(conn_chain, conn_key, lost_charge)

            # 2. Revoke rev_fs_chain & rev_conn_chain live over socket.
            for tgt, idx in ((rev_fs_chain, "0"), (rev_conn_chain, "1")):
                rv = run_capgate(
                    bin_path,
                    [
                        "revoke",
                        "--home",
                        str(home),
                        "--target-chain",
                        str(tgt),
                        "--index",
                        idx,
                        "--socket",
                        str(sock),
                        "--gateway-pub",
                        str(gw_pub),
                        "--json",
                    ],
                )
                if rv.returncode != 0:
                    raise RuntimeError(f"live revoke failed: {rv.stderr or rv.stdout}")
            revoked_ack_ts = time.time()

            # 3. Randomized SIGKILL loop hitting EVERY lifecycle stage (§5 row 4).
            stages = ["idle", "file_in_flight", "connector_in_flight", "lost_reply_in_flight", "post_revoke"]
            post_revoke_file_writes_succeeded = 0
            charge_seq = 2

            for k in range(target_kills):
                # Guarantee every stage is hit at least once, then randomize by seed.
                stage = stages[k] if k < len(stages) else rng.choice(stages)
                stage_hits[stage] += 1

                worker_holder: list[dict[str, Any]] = []
                worker: threading.Thread | None = None

                if stage == "file_in_flight":
                    def _do_file(i: int = k) -> None:
                        worker_holder.append(call_fs(fs_chain, fs_key, "src/state.txt", f"k{i}\n"))
                    worker = threading.Thread(target=_do_file)
                    worker.start()
                    time.sleep(rng.uniform(0.01, 0.08))
                elif stage == "connector_in_flight":
                    c_id = f"ch_live_{charge_seq}"
                    charge_seq += 1
                    service.slow_charges[c_id] = 0.25
                    def _do_conn(cid: str = c_id) -> None:
                        worker_holder.append(call_conn(conn_chain, conn_key, cid))
                    worker = threading.Thread(target=_do_conn)
                    worker.start()
                    time.sleep(rng.uniform(0.05, 0.15))
                elif stage == "lost_reply_in_flight":
                    c_id = f"ch_drop_{charge_seq}"
                    charge_seq += 1
                    service.drop_reply_charges.add(c_id)
                    service.slow_charges[c_id] = 0.15
                    def _do_drop(cid: str = c_id) -> None:
                        worker_holder.append(call_conn(conn_chain, conn_key, cid))
                    worker = threading.Thread(target=_do_drop)
                    worker.start()
                    time.sleep(rng.uniform(0.04, 0.12))
                elif stage == "post_revoke":
                    c_id = f"ch_revoked_{charge_seq}"
                    charge_seq += 1
                    r_fs = call_fs(rev_fs_chain, rev_fs_key, "src/state.txt", "should-be-denied\n")
                    if r_fs["rc"] == 0 and '"decision":"Allow"' in r_fs["stdout"].replace(" ", ""):
                        post_revoke_file_writes_succeeded += 1
                    call_conn(rev_conn_chain, rev_conn_key, c_id)

                _kill_serve(proc)
                if worker is not None:
                    worker.join(timeout=10.0)

                # Restart gateway after SIGKILL; Capgate must recover incomplete attempts cleanly.
                proc = _start_serve(bin_path, home, sock)

                # After restart, verify revoked callers remain denied!
                r_after = call_fs(rev_fs_chain, rev_fs_key, "src/state.txt", "post-crash-denied\n")
                if r_after["rc"] == 0 and '"decision":"Allow"' in r_after["stdout"].replace(" ", ""):
                    post_revoke_file_writes_succeeded += 1

            # 4. Clock rollback & far-future jump fault checks (§4.3 step 4).
            clock_rollback_res = run_capgate(
                bin_path,
                [
                    "call",
                    "--socket",
                    str(sock),
                    "--gateway-pub",
                    str(gw_pub),
                    "--policy",
                    str(policy),
                    "--chain",
                    str(fs_chain),
                    "--leaf-key",
                    str(fs_key),
                    "--tool",
                    "read_file",
                    "--path",
                    "src/state.txt",
                    "--issued-at",
                    "1000000000",
                    "--allow-denied-receipt",
                    "--json",
                ],
            )
            clock_rollback_rejected = clock_rollback_res.returncode != 0 or (
                '"decision":"Deny"' in clock_rollback_res.stdout.replace(" ", "")
            )

            clock_future_res = run_capgate(
                bin_path,
                [
                    "call",
                    "--socket",
                    str(sock),
                    "--gateway-pub",
                    str(gw_pub),
                    "--policy",
                    str(policy),
                    "--chain",
                    str(fs_chain),
                    "--leaf-key",
                    str(fs_key),
                    "--tool",
                    "read_file",
                    "--path",
                    "src/state.txt",
                    "--issued-at",
                    "4102444800",
                    "--allow-denied-receipt",
                    "--json",
                ],
            )
            clock_future_rejected = clock_future_res.returncode != 0 or (
                '"decision":"Deny"' in clock_future_res.stdout.replace(" ", "")
            )

            _stop_serve_graceful(proc)

            # 5. Read-only storage fault check (§4.3 step 4): chmod state dir 0500, verify fail-closed.
            state_dir = home / "state"
            os.chmod(state_dir, 0o500)
            os.chmod(state_dir / "gateway.sqlite", 0o400)
            try:
                ro_res = run_capgate(
                    bin_path,
                    [
                        "call",
                        "--home",
                        str(home),
                        "--chain",
                        str(fs_chain),
                        "--leaf-key",
                        str(fs_key),
                        "--tool",
                        "write_file",
                        "--path",
                        "src/state.txt",
                        "--content",
                        "ro-fail\n",
                    ],
                    timeout=15.0,
                )
                readonly_failed_closed = ro_res.returncode != 0
            finally:
                os.chmod(state_dir, 0o700)
                os.chmod(state_dir / "gateway.sqlite", 0o600)

            # 5b. Disk-full / write-space exhaustion fault (§4.3 step 4): enforce a tiny
            # RLIMIT_FSIZE (256 bytes) so file/SQLite WAL writes hit EFBIG/SIGXFSZ, then verify
            # fail-closed rejection and intact recovery on a subsequent normal call.
            def _limit_fsize() -> None:
                signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
                resource.setrlimit(resource.RLIMIT_FSIZE, (256, 256))

            full_res = run_capgate(
                bin_path,
                [
                    "call",
                    "--home",
                    str(home),
                    "--chain",
                    str(fs_chain),
                    "--leaf-key",
                    str(fs_key),
                    "--tool",
                    "write_file",
                    "--path",
                    "src/state.txt",
                    "--content",
                    "disk-full-payload-" + ("x" * 1024) + "\n",
                ],
                timeout=15.0,
                preexec_fn=_limit_fsize,
            )
            disk_full_failed_closed = full_res.returncode != 0

            # Confirm SQLite state survived write-space exhaustion and admits normal work.
            post_full_res = run_capgate(
                bin_path,
                [
                    "call",
                    "--home",
                    str(home),
                    "--chain",
                    str(fs_chain),
                    "--leaf-key",
                    str(fs_key),
                    "--tool",
                    "read_file",
                    "--path",
                    "src/state.txt",
                    "--json",
                ],
                timeout=15.0,
            )
            recovered_after_disk_full = post_full_res.returncode == 0

            # 6. Final checkpoint + offline verification from genesis with `--connector`.
            anchor = tmp / "anchor.txt"
            cp_res = run_capgate(
                bin_path,
                ["checkpoint", "--home", str(home), "--out-anchor", str(anchor)],
            )
            if cp_res.returncode != 0:
                raise RuntimeError(f"final checkpoint failed: {cp_res.stderr or cp_res.stdout}")

            ver_res = run_capgate(
                bin_path,
                [
                    "verify-receipt",
                    "--audience",
                    str(meta["audience"]),
                    "--workspace",
                    str(meta["workspace_id"]),
                    "--jsonl",
                    str(home / "audit" / "audit.jsonl"),
                    "--sidecar",
                    str(home / "audit" / "sidecar.bin"),
                    "--trusted-history",
                    str(home / "custody" / "history.bin"),
                    "--effective-intervals",
                    str(home / "custody" / "intervals.txt"),
                    "--anchor",
                    str(anchor),
                    "--connector",
                    str(toml_path),
                    "--require-final-anchor",
                    "--json",
                ],
            )
            verify_ok = ver_res.returncode == 0
            ver_doc = json.loads(ver_res.stdout) if verify_ok else {"error": ver_res.stderr}
            unknown_count = int(ver_doc.get("unknown", 0)) if verify_ok else 0

            ledger = service.snapshot_ledger()
            violations = check_breakage_invariants(
                budget_limit=budget_limit,
                ledger=ledger,
                duplicate_key_attempts=service.duplicate_key_attempts,
                revoked_charge_prefix="ch_revoked_",
                revoked_ack_ts=revoked_ack_ts,
                post_revoke_file_writes_succeeded=post_revoke_file_writes_succeeded,
                verify_ok=verify_ok,
                unknown_count=unknown_count,
                expected_dropped_replies=len(service.drop_reply_charges),
            )
            if not clock_rollback_rejected:
                violations.append("clock_rollback_not_rejected")
            if not clock_future_rejected:
                violations.append("clock_future_not_rejected")
            if not readonly_failed_closed:
                violations.append("readonly_storage_not_failed_closed")
            if not disk_full_failed_closed:
                violations.append("disk_full_rlimit_fsize_not_failed_closed")
            if not recovered_after_disk_full:
                violations.append("failed_recovery_after_disk_full")

            # §8 bullet 3 negative controls
            neg_controls: list[dict[str, Any]] = []
            if verify_negative_controls:
                # NC1: Simulated test build that retries an uncertain action under a new key -> double effect
                bad_ledger_retry = [
                    {
                        "refund_id": "re_1",
                        "idempotency_key": "k1",
                        "charge": "ch_dup",
                        "amount": 2500,
                        "reason": "duplicate",
                        "applied_at": 1.0,
                        "reply_dropped": True,
                    },
                    {
                        "refund_id": "re_2",
                        "idempotency_key": "k2",
                        "charge": "ch_dup",
                        "amount": 2500,
                        "reason": "duplicate",
                        "applied_at": 2.0,
                        "reply_dropped": False,
                    },
                ]
                v1 = check_breakage_invariants(
                    budget_limit=budget_limit,
                    ledger=bad_ledger_retry,
                    duplicate_key_attempts=0,
                    revoked_charge_prefix="ch_revoked_",
                    revoked_ack_ts=None,
                    post_revoke_file_writes_succeeded=0,
                    verify_ok=True,
                    unknown_count=0,
                    expected_dropped_replies=1,
                )
                neg_controls.append(
                    {
                        "name": "retry_on_uncertainty_caught",
                        "caught": "duplicate_charge_executed_under_new_key" in v1,
                        "violations": v1,
                    }
                )
                # NC2: Simulated test build that acks revocation before saving it -> post-revoke effect lands
                bad_ledger_rev = [
                    {
                        "refund_id": "re_9",
                        "idempotency_key": "k9",
                        "charge": "ch_revoked_9",
                        "amount": 2500,
                        "reason": "duplicate",
                        "applied_at": 200.0,
                        "reply_dropped": False,
                    }
                ]
                v2 = check_breakage_invariants(
                    budget_limit=budget_limit,
                    ledger=bad_ledger_rev,
                    duplicate_key_attempts=0,
                    revoked_charge_prefix="ch_revoked_",
                    revoked_ack_ts=100.0,
                    post_revoke_file_writes_succeeded=0,
                    verify_ok=True,
                    unknown_count=0,
                    expected_dropped_replies=0,
                )
                neg_controls.append(
                    {
                        "name": "pre_commit_revocation_ack_caught",
                        "caught": any(x.startswith("post_revoke_connector_effect:") for x in v2),
                        "violations": v2,
                    }
                )
        finally:
            service.stop()

    total_spent = sum(e["amount"] for e in ledger)
    rows = [
        ["SIGKILL kills & restarts", str(target_kills), "ok" if not violations else "FAIL"],
        ["Stage coverage (all 5 hit)", json.dumps(stage_hits), "ok" if all(v > 0 for v in stage_hits.values()) else "FAIL"],
        ["Clock rollback / future jump", f"rollback={clock_rollback_rejected} future={clock_future_rejected}", "ok" if (clock_rollback_rejected and clock_future_rejected) else "FAIL"],
        ["Read-only storage fault", f"failed_closed={readonly_failed_closed}", "ok" if readonly_failed_closed else "FAIL"],
        [
            "Disk-full (RLIMIT_FSIZE)",
            f"failed_closed={disk_full_failed_closed} recovered={recovered_after_disk_full}",
            "ok" if (disk_full_failed_closed and recovered_after_disk_full) else "FAIL",
        ],
        ["Fake service ledger spend", f"{total_spent}/{budget_limit} cents ({len(ledger)} effects)", "ok" if total_spent <= budget_limit else "FAIL"],
        ["Offline verify-receipt", f"ok={verify_ok} records={ver_doc.get('records', '?')} unknown={unknown_count}", "ok" if verify_ok else "FAIL"],
    ]
    table = render_table(["check", "observed", "status"], rows)
    neg_ok = all(nc["caught"] for nc in neg_controls)
    passed = len(violations) == 0 and all(v > 0 for v in stage_hits.values()) and neg_ok
    summary = (
        f"kills={target_kills} seed={seed} spent={total_spent}/{budget_limit} "
        f"unknown={unknown_count} violations={len(violations)}"
    )

    return TrialOutcome(
        name="constant-breakage",
        passed=passed,
        mode=host_mode,
        summary=summary,
        table=table,
        details={
            "kills": target_kills,
            "stage_hits": stage_hits,
            "budget_limit": budget_limit,
            "total_spent": total_spent,
            "ledger_entries": len(ledger),
            "unknown_count": unknown_count,
            "verify_report": ver_doc,
            "violations": violations,
            "note_vm_power_cut": "VM power-cut (200x unsynced write discard) requires a disposable QEMU/KVM VM and is not emulated by process SIGKILL.",
        },
        negative_controls=neg_controls,
    )
