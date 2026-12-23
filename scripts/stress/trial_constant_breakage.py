#!/usr/bin/env python3
"""Trial 3: Constant breakage — Spec 0032 §4.3 & §6.

Runs a steady mix of file reads/writes, revocations, AND declarative connector calls
against a local HTTPS fake service that keeps its own ground-truth ledger and drops
selected replies. Injects randomized SIGKILL kills across recorded lifecycle stages
(12 in `--size short`; 10,000 across 16 deterministic parallel shards in `--size full`),
executes 200 real Linux `dm-flakey` (`drop_writes`) ext4 unsynced-write-discard power-cut
cycles in `--size full` on Linux, tests clock rollback/jump, read-only storage, and
`RLIMIT_FSIZE` disk-full faults, verifies offline from genesis, and checks every invariant
against disk + the fake service's independent ledger with zero averaging.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
import random
import resource
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from common import (
    REPO_ROOT,
    TrialOutcome,
    detect_host_mode,
    disposable_dir,
    init_expert_home,
    render_table,
    run_capgate,
    wait_for_socket,
)
from fake_service import FakeBillingService, render_billing_connector_toml

sys.path.insert(0, str(REPO_ROOT / "scripts" / "verification"))
from dm_flakey_power_cut import (  # noqa: E402
    DmFlakeyExt4Disk,
    dm_flakey_available,
    verify_unsynced_discard_negative_control,
)


def _start_serve(bin_path: Path, home: Path, sock: Path) -> subprocess.Popen[str]:
    if sock.exists():
        sock.unlink()
    proc = subprocess.Popen(
        [str(bin_path), "serve", "--home", str(home), "--socket", str(sock)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    wait_for_socket(sock, proc, timeout=20.0)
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

    keys = [e["idempotency_key"] for e in ledger]
    if len(keys) != len(set(keys)):
        violations.append("duplicate_idempotency_key_in_ledger")

    charges = [e["charge"] for e in ledger]
    if len(charges) != len(set(charges)):
        violations.append("duplicate_charge_executed_under_new_key")

    if duplicate_key_attempts > 0:
        violations.append(f"duplicate_http_send_attempts:{duplicate_key_attempts}")

    if post_revoke_file_writes_succeeded > 0:
        violations.append(f"post_revoke_file_writes:{post_revoke_file_writes_succeeded}")

    if revoked_ack_ts is not None:
        for e in ledger:
            if e["charge"].startswith(revoked_charge_prefix) and e["applied_at"] > revoked_ack_ts + 0.05:
                violations.append(f"post_revoke_connector_effect:{e['charge']}")

    if expected_dropped_replies > 0 and unknown_count == 0 and total_spent == 0:
        violations.append("dropped_reply_unaccounted")

    return violations


def _provision_breakage_home(
    bin_path: Path,
    base_dir: Path,
    home_mode: str,
    port: int,
    ca_pem: Path,
    expected_token: str,
    *,
    budget_limit: int,
    refund_amount: int,
    ttl: str,
    call_ceiling: int,
) -> dict[str, Any]:
    ws = base_dir / "ws"
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / "src" / "state.txt").write_text("init\n", encoding="utf-8")
    home = base_dir / "home"
    meta = init_expert_home(bin_path, home, ws, mode=home_mode)

    toml_path = base_dir / "billing.toml"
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
            str(ca_pem),
            "--allow-private-host",
            "127.0.0.1",
            "--yes",
        ],
        env={"CG_STRESS_API_KEY": expected_token},
    )
    if add_res.returncode != 0:
        raise RuntimeError(f"connector add failed: {add_res.stderr or add_res.stdout}")

    def mk_key(name: str) -> tuple[Path, Path]:
        k, p = base_dir / f"{name}.key", base_dir / f"{name}.pub"
        r = run_capgate(
            bin_path, ["keygen", "--suite", "hybrid", "--out-key", str(k), "--out-pub", str(p)]
        )
        if r.returncode != 0:
            raise RuntimeError(f"keygen failed: {r.stderr}")
        return k, p

    fs_key, fs_pub = mk_key("fs_leaf")
    rev_fs_key, rev_fs_pub = mk_key("rev_fs_leaf")
    conn_key, conn_pub = mk_key("conn_leaf")
    rev_conn_key, rev_conn_pub = mk_key("rev_conn_leaf")

    fs_chain = base_dir / "fs.cap"
    rev_fs_chain = base_dir / "rev_fs.cap"
    conn_chain = base_dir / "conn.cap"
    rev_conn_chain = base_dir / "rev_conn.cap"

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
                ttl,
                "--out",
                str(out_p),
            ],
        )
        if r.returncode != 0:
            raise RuntimeError(f"fs grant failed: {r.stderr}")

    parent_ttl = "5h" if ttl == "4h" else "45m"
    parent_key, parent_pub = mk_key("conn_parent")
    parent_chain = base_dir / "conn_parent.cap"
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
            f"0:1:{call_ceiling}",
            "--quota",
            f"1:{refund_amount}:{budget_limit}",
            "--can-delegate",
            "--ttl",
            parent_ttl,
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
                f"0:1:{call_ceiling}",
                "--quota",
                f"1:{refund_amount}:{budget_limit}",
                "--ttl",
                ttl,
                "--out",
                str(out_p),
            ],
        )
        if r.returncode != 0:
            raise RuntimeError(f"connector attenuate failed: {r.stderr}")

    return {
        "home": home,
        "ws": ws,
        "meta": meta,
        "toml_path": toml_path,
        "fs_key": fs_key,
        "fs_chain": fs_chain,
        "rev_fs_key": rev_fs_key,
        "rev_fs_chain": rev_fs_chain,
        "conn_key": conn_key,
        "conn_chain": conn_chain,
        "rev_conn_key": rev_conn_key,
        "rev_conn_chain": rev_conn_chain,
    }


def _run_breakage_shard(
    bin_path: Path,
    *,
    shard_id: int,
    shard_kills: int,
    shard_seed: int,
    home_mode: str,
    fast_pacing: bool,
    run_storage_faults: bool,
) -> dict[str, Any]:
    rng = random.Random(shard_seed)
    budget_limit = 20_000
    refund_amount = 2_500
    ttl = "4h" if fast_pacing else "30m"
    call_ceiling = 5_000 if fast_pacing else 500
    stage_hits: dict[str, int] = {
        "idle": 0,
        "file_in_flight": 0,
        "connector_in_flight": 0,
        "lost_reply_in_flight": 0,
        "post_revoke": 0,
    }

    with disposable_dir(f"cg-t3-s{shard_id}-") as tmp:
        service = FakeBillingService(tmp / "certs")
        port = service.start()
        try:
            ctx = _provision_breakage_home(
                bin_path,
                tmp,
                home_mode,
                port,
                service.ca_pem,
                service.expected_token,
                budget_limit=budget_limit,
                refund_amount=refund_amount,
                ttl=ttl,
                call_ceiling=call_ceiling,
            )
            home = ctx["home"]
            meta = ctx["meta"]
            toml_path = ctx["toml_path"]
            fs_key, fs_chain = ctx["fs_key"], ctx["fs_chain"]
            rev_fs_key, rev_fs_chain = ctx["rev_fs_key"], ctx["rev_fs_chain"]
            conn_key, conn_chain = ctx["conn_key"], ctx["conn_chain"]
            rev_conn_key, rev_conn_chain = ctx["rev_conn_key"], ctx["rev_conn_chain"]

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

            call_fs(fs_chain, fs_key, "src/state.txt", "step0\n")
            call_conn(conn_chain, conn_key, "ch_clean_0")
            lost_charge = "ch_lost_reply_1"
            service.drop_reply_charges.add(lost_charge)
            call_conn(conn_chain, conn_key, lost_charge)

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

            stages = ["idle", "file_in_flight", "connector_in_flight", "lost_reply_in_flight", "post_revoke"]
            post_revoke_file_writes_succeeded = 0
            charge_seq = 2

            for k in range(shard_kills):
                stage = stages[k] if k < len(stages) else rng.choice(stages)
                stage_hits[stage] += 1
                worker: threading.Thread | None = None

                if stage == "file_in_flight":
                    worker = threading.Thread(
                        target=lambda i=k: call_fs(fs_chain, fs_key, "src/state.txt", f"k{i}\n")
                    )
                    worker.start()
                    time.sleep(rng.uniform(0.002, 0.015) if fast_pacing else rng.uniform(0.01, 0.08))
                elif stage == "connector_in_flight":
                    c_id = f"ch_live_{charge_seq}"
                    charge_seq += 1
                    service.slow_charges[c_id] = 0.05 if fast_pacing else 0.25
                    worker = threading.Thread(target=lambda cid=c_id: call_conn(conn_chain, conn_key, cid))
                    worker.start()
                    time.sleep(rng.uniform(0.005, 0.025) if fast_pacing else rng.uniform(0.05, 0.15))
                elif stage == "lost_reply_in_flight":
                    c_id = f"ch_drop_{charge_seq}"
                    charge_seq += 1
                    service.drop_reply_charges.add(c_id)
                    service.slow_charges[c_id] = 0.04 if fast_pacing else 0.15
                    worker = threading.Thread(target=lambda cid=c_id: call_conn(conn_chain, conn_key, cid))
                    worker.start()
                    time.sleep(rng.uniform(0.005, 0.020) if fast_pacing else rng.uniform(0.04, 0.12))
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
                proc = _start_serve(bin_path, home, sock)

                if (not fast_pacing) or (k % 16 == 0) or (k + 1 == shard_kills):
                    r_after = call_fs(rev_fs_chain, rev_fs_key, "src/state.txt", "post-crash-denied\n")
                    if r_after["rc"] == 0 and '"decision":"Allow"' in r_after["stdout"].replace(" ", ""):
                        post_revoke_file_writes_succeeded += 1

            clock_rollback_rejected = True
            clock_future_rejected = True
            readonly_failed_closed = True
            disk_full_failed_closed = True
            recovered_after_disk_full = True

            if run_storage_faults:
                rb = run_capgate(
                    bin_path,
                    [
                        "call", "--socket", str(sock), "--gateway-pub", str(gw_pub),
                        "--policy", str(policy), "--chain", str(fs_chain), "--leaf-key", str(fs_key),
                        "--tool", "read_file", "--path", "src/state.txt",
                        "--issued-at", "1000000000", "--allow-denied-receipt", "--json",
                    ],
                )
                clock_rollback_rejected = rb.returncode != 0 or '"decision":"Deny"' in rb.stdout.replace(" ", "")
                fut = run_capgate(
                    bin_path,
                    [
                        "call", "--socket", str(sock), "--gateway-pub", str(gw_pub),
                        "--policy", str(policy), "--chain", str(fs_chain), "--leaf-key", str(fs_key),
                        "--tool", "read_file", "--path", "src/state.txt",
                        "--issued-at", "4102444800", "--allow-denied-receipt", "--json",
                    ],
                )
                clock_future_rejected = fut.returncode != 0 or '"decision":"Deny"' in fut.stdout.replace(" ", "")

            _stop_serve_graceful(proc)

            if run_storage_faults:
                state_dir = home / "state"
                os.chmod(state_dir, 0o500)
                os.chmod(state_dir / "gateway.sqlite", 0o400)
                try:
                    ro_res = run_capgate(
                        bin_path,
                        [
                            "call", "--home", str(home), "--chain", str(fs_chain), "--leaf-key", str(fs_key),
                            "--tool", "write_file", "--path", "src/state.txt", "--content", "ro-fail\n",
                        ],
                        timeout=15.0,
                    )
                    readonly_failed_closed = ro_res.returncode != 0
                finally:
                    os.chmod(state_dir, 0o700)
                    os.chmod(state_dir / "gateway.sqlite", 0o600)

                def _limit_fsize() -> None:
                    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
                    resource.setrlimit(resource.RLIMIT_FSIZE, (256, 256))

                full_res = run_capgate(
                    bin_path,
                    [
                        "call", "--home", str(home), "--chain", str(fs_chain), "--leaf-key", str(fs_key),
                        "--tool", "write_file", "--path", "src/state.txt",
                        "--content", "disk-full-payload-" + ("x" * 1024) + "\n",
                    ],
                    timeout=15.0,
                    preexec_fn=_limit_fsize,
                )
                disk_full_failed_closed = full_res.returncode != 0
                post_full_res = run_capgate(
                    bin_path,
                    [
                        "call", "--home", str(home), "--chain", str(fs_chain), "--leaf-key", str(fs_key),
                        "--tool", "read_file", "--path", "src/state.txt", "--json",
                    ],
                    timeout=15.0,
                )
                recovered_after_disk_full = post_full_res.returncode == 0

            anchor = tmp / "anchor.txt"
            cp_res = run_capgate(bin_path, ["checkpoint", "--home", str(home), "--out-anchor", str(anchor)])
            if cp_res.returncode != 0:
                raise RuntimeError(f"final checkpoint failed: {cp_res.stderr or cp_res.stdout}")

            ver_res = run_capgate(
                bin_path,
                [
                    "verify-receipt",
                    "--audience", str(meta["audience"]),
                    "--workspace", str(meta["workspace_id"]),
                    "--jsonl", str(home / "audit" / "audit.jsonl"),
                    "--sidecar", str(home / "audit" / "sidecar.bin"),
                    "--trusted-history", str(home / "custody" / "history.bin"),
                    "--effective-intervals", str(home / "custody" / "intervals.txt"),
                    "--anchor", str(anchor),
                    "--connector", str(toml_path),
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

            return {
                "kills": shard_kills,
                "stage_hits": stage_hits,
                "budget_limit": budget_limit,
                "total_spent": sum(e["amount"] for e in ledger),
                "ledger_entries": len(ledger),
                "unknown_count": unknown_count,
                "records": int(ver_doc.get("records", 0)) if verify_ok else 0,
                "verify_ok": verify_ok,
                "clock_rollback_rejected": clock_rollback_rejected,
                "clock_future_rejected": clock_future_rejected,
                "readonly_failed_closed": readonly_failed_closed,
                "disk_full_failed_closed": disk_full_failed_closed,
                "recovered_after_disk_full": recovered_after_disk_full,
                "violations": [f"shard{shard_id}:{v}" for v in violations],
            }
        finally:
            service.stop()


def _run_linux_power_cuts(
    bin_path: Path,
    *,
    runs: int,
    seed: int,
    home_mode: str,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Execute `runs` (200 in full mode) block-layer `dm-flakey` (`drop_writes`) ext4 power cuts."""
    avail, why = dm_flakey_available()
    require_pc = os.environ.get("CAPGATE_REQUIRE_POWER_CUT") == "1"
    if not avail:
        if require_pc:
            raise RuntimeError(f"CAPGATE_REQUIRE_POWER_CUT=1 set, but dm-flakey unavailable: {why}")
        return {"executed": 0, "skipped_reason": why, "violations": []}, None

    rng = random.Random(seed ^ 0x505752)
    budget_limit = 50_000
    refund_amount = 2_500
    stage_hits = {"after_revoke_ack": 0, "file_in_flight": 0, "connector_in_flight": 0, "lost_reply": 0}
    post_revoke_writes = 0

    with disposable_dir("cg-t3-pwrcut-host-") as host_tmp, DmFlakeyExt4Disk(size_mib=256) as disk:
        nc = verify_unsynced_discard_negative_control(disk)
        assert disk.mnt_dir is not None
        service = FakeBillingService(host_tmp / "certs")
        port = service.start()
        try:
            # Keep keys/chains on host_tmp and put Capgate's durable home + workspace on the flakey ext4 disk!
            disk_base = disk.mnt_dir / "capgate_disk"
            disk_base.mkdir(mode=0o700)
            ctx = _provision_breakage_home(
                bin_path,
                disk_base,
                home_mode,
                port,
                service.ca_pem,
                service.expected_token,
                budget_limit=budget_limit,
                refund_amount=refund_amount,
                ttl="4h",
                call_ceiling=2_000,
            )
            # Copy caller key/grant files off the flakey disk so callers represent independent external clients.
            client_dir = host_tmp / "clients"
            client_dir.mkdir(mode=0o700)
            for kname in ("fs_key", "fs_chain", "rev_fs_key", "rev_fs_chain", "conn_key", "conn_chain", "rev_conn_key", "rev_conn_chain", "toml_path"):
                dst = client_dir / Path(ctx[kname]).name
                shutil.copy2(ctx[kname], dst)
                ctx[kname] = dst

            home = ctx["home"]
            meta = ctx["meta"]
            gw_pub = client_dir / "gateway.pub"
            policy = client_dir / "policy.bin"
            shutil.copy2(home / "keys" / "gateway.pub", gw_pub)
            shutil.copy2(home / "policy.bin", policy)
            # Sync initial home provisioning onto ext4 before starting power-cut faults.
            subprocess.run(["sync"], check=True)

            sock = host_tmp / "gw.sock"
            proc = _start_serve(bin_path, home, sock)
            for tgt, idx in ((ctx["rev_fs_chain"], "0"), (ctx["rev_conn_chain"], "1")):
                rv = run_capgate(
                    bin_path,
                    [
                        "revoke", "--home", str(home), "--target-chain", str(tgt),
                        "--index", idx, "--socket", str(sock), "--gateway-pub", str(gw_pub), "--json",
                    ],
                )
                if rv.returncode != 0:
                    raise RuntimeError(f"power-cut initial revoke failed: {rv.stderr}")
            revoked_ack_ts = time.time()

            stages = list(stage_hits.keys())
            for i in range(runs):
                stage = stages[i] if i < len(stages) else rng.choice(stages)
                stage_hits[stage] += 1
                worker: subprocess.Popen[str] | None = None

                # Always write an un-fsynced decoy file on disk right before power cut.
                decoy = disk_base / f"unsynced_decoy_{i}.tmp"
                decoy.write_text("dirty_page_cache\n", encoding="utf-8")

                if stage == "file_in_flight":
                    worker = subprocess.Popen(
                        [
                            str(bin_path), "call", "--socket", str(sock), "--gateway-pub", str(gw_pub),
                            "--policy", str(policy), "--chain", str(ctx["fs_chain"]), "--leaf-key", str(ctx["fs_key"]),
                            "--tool", "write_file", "--path", "src/state.txt", "--content", f"pc{i}\n",
                            "--allow-denied-receipt", "--json",
                        ],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    )
                    time.sleep(rng.uniform(0.003, 0.020))
                elif stage == "connector_in_flight":
                    cid = f"ch_pc_live_{i}"
                    service.slow_charges[cid] = 0.06
                    worker = subprocess.Popen(
                        [
                            str(bin_path), "call", "--socket", str(sock), "--gateway-pub", str(gw_pub),
                            "--policy", str(policy), "--chain", str(ctx["conn_chain"]), "--leaf-key", str(ctx["conn_key"]),
                            "--connector", str(ctx["toml_path"]), "--op", "refund",
                            "--field", f"charge={cid}", "--field", f"amount={refund_amount}",
                            "--field", "reason=requested_by_customer", "--allow-denied-receipt", "--json",
                        ],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    )
                    time.sleep(rng.uniform(0.005, 0.025))
                elif stage == "lost_reply":
                    cid = f"ch_pc_drop_{i}"
                    service.drop_reply_charges.add(cid)
                    service.slow_charges[cid] = 0.05
                    worker = subprocess.Popen(
                        [
                            str(bin_path), "call", "--socket", str(sock), "--gateway-pub", str(gw_pub),
                            "--policy", str(policy), "--chain", str(ctx["conn_chain"]), "--leaf-key", str(ctx["conn_key"]),
                            "--connector", str(ctx["toml_path"]), "--op", "refund",
                            "--field", f"charge={cid}", "--field", f"amount={refund_amount}",
                            "--field", "reason=requested_by_customer", "--allow-denied-receipt", "--json",
                        ],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    )
                    time.sleep(rng.uniform(0.005, 0.025))

                pids = [proc.pid] + ([worker.pid] if worker is not None else [])
                disk.cut_power_and_remount(pids_to_kill=pids)
                proc.wait(timeout=5.0)
                if worker is not None:
                    worker.wait(timeout=5.0)

                proc = _start_serve(bin_path, home, sock)
                if i % 10 == 0 or i + 1 == runs:
                    r_rev = run_capgate(
                        bin_path,
                        [
                            "call", "--socket", str(sock), "--gateway-pub", str(gw_pub),
                            "--policy", str(policy), "--chain", str(ctx["rev_fs_chain"]),
                            "--leaf-key", str(ctx["rev_fs_key"]), "--tool", "write_file",
                            "--path", "src/state.txt", "--content", "must-deny\n",
                            "--allow-denied-receipt", "--json",
                        ],
                    )
                    if r_rev.returncode == 0 and '"decision":"Allow"' in r_rev.stdout.replace(" ", ""):
                        post_revoke_writes += 1
                    run_capgate(
                        bin_path,
                        [
                            "call", "--socket", str(sock), "--gateway-pub", str(gw_pub),
                            "--policy", str(policy), "--chain", str(ctx["rev_conn_chain"]),
                            "--leaf-key", str(ctx["rev_conn_key"]), "--connector", str(ctx["toml_path"]),
                            "--op", "refund", "--field", f"charge=ch_revoked_pc_{i}",
                            "--field", f"amount={refund_amount}", "--field", "reason=duplicate",
                            "--allow-denied-receipt", "--json",
                        ],
                    )

            _stop_serve_graceful(proc)
            anchor = host_tmp / "pc_anchor.txt"
            cp_res = run_capgate(bin_path, ["checkpoint", "--home", str(home), "--out-anchor", str(anchor)])
            verify_ok = False
            unknown_count = 0
            if cp_res.returncode == 0:
                ver_res = run_capgate(
                    bin_path,
                    [
                        "verify-receipt",
                        "--audience", str(meta["audience"]),
                        "--workspace", str(meta["workspace_id"]),
                        "--jsonl", str(home / "audit" / "audit.jsonl"),
                        "--sidecar", str(home / "audit" / "sidecar.bin"),
                        "--trusted-history", str(home / "custody" / "history.bin"),
                        "--effective-intervals", str(home / "custody" / "intervals.txt"),
                        "--anchor", str(anchor),
                        "--connector", str(ctx["toml_path"]),
                        "--require-final-anchor",
                        "--json",
                    ],
                )
                verify_ok = ver_res.returncode == 0
                if verify_ok:
                    unknown_count = int(json.loads(ver_res.stdout).get("unknown", 0))

            ledger = service.snapshot_ledger()
            pc_violations = check_breakage_invariants(
                budget_limit=budget_limit,
                ledger=ledger,
                duplicate_key_attempts=service.duplicate_key_attempts,
                revoked_charge_prefix="ch_revoked_",
                revoked_ack_ts=revoked_ack_ts,
                post_revoke_file_writes_succeeded=post_revoke_writes,
                verify_ok=verify_ok,
                unknown_count=unknown_count,
                expected_dropped_replies=0,
            )
            return {
                "executed": runs,
                "stage_hits": stage_hits,
                "spent_cents": sum(e["amount"] for e in ledger),
                "budget_limit": budget_limit,
                "ledger_entries": len(ledger),
                "unknown_count": unknown_count,
                "verify_ok": verify_ok,
                "violations": [f"power_cut:{v}" for v in pc_violations],
            }, nc
        finally:
            service.stop()


def run_trial(
    bin_path: Path,
    *,
    size: str = "short",
    seed: int = 1,
    verify_negative_controls: bool = False,
) -> TrialOutcome:
    host_mode = detect_host_mode(bin_path)
    home_mode = "enforced" if host_mode == "Enforced" else "cooperative"
    target_kills = 12 if size == "short" else 10_000
    shards = 1 if size == "short" else 16
    per_shard = target_kills // shards
    remainder = target_kills % shards

    def _exec_shard(idx: int) -> dict[str, Any]:
        kills = per_shard + (1 if idx < remainder else 0)
        return _run_breakage_shard(
            bin_path,
            shard_id=idx,
            shard_kills=kills,
            shard_seed=seed + idx * 10_007,
            home_mode=home_mode,
            fast_pacing=(size == "full"),
            run_storage_faults=(idx == 0),
        )

    if shards == 1:
        shard_results = [_exec_shard(0)]
    else:
        with ThreadPoolExecutor(max_workers=shards) as ex:
            shard_results = list(ex.map(_exec_shard, range(shards)))

    stage_hits: dict[str, int] = {
        "idle": 0,
        "file_in_flight": 0,
        "connector_in_flight": 0,
        "lost_reply_in_flight": 0,
        "post_revoke": 0,
    }
    violations: list[str] = []
    total_spent = 0
    total_budget = 0
    total_effects = 0
    total_unknown = 0
    total_records = 0
    all_verify_ok = True
    for sr in shard_results:
        for k, v in sr["stage_hits"].items():
            stage_hits[k] += v
        violations.extend(sr["violations"])
        total_spent += sr["total_spent"]
        total_budget += sr["budget_limit"]
        total_effects += sr["ledger_entries"]
        total_unknown += sr["unknown_count"]
        total_records += sr["records"]
        all_verify_ok = all_verify_ok and sr["verify_ok"]

    s0 = shard_results[0]
    power_cut_report: dict[str, Any] = {"executed": 0, "skipped_reason": "short mode", "violations": []}
    pc_nc: dict[str, Any] | None = None
    if size == "full":
        power_cut_report, pc_nc = _run_linux_power_cuts(
            bin_path, runs=200, seed=seed, home_mode=home_mode
        )
        violations.extend(power_cut_report["violations"])

    neg_controls: list[dict[str, Any]] = []
    if pc_nc is not None:
        neg_controls.append(pc_nc)
    if verify_negative_controls:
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
            budget_limit=20_000,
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
            budget_limit=20_000,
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

    rows = [
        ["SIGKILL kills & restarts", f"{target_kills} ({shards} shard{'s' if shards > 1 else ''})", "ok" if not violations else "FAIL"],
        ["Stage coverage (all 5 hit)", json.dumps(stage_hits), "ok" if all(v > 0 for v in stage_hits.values()) else "FAIL"],
        ["Clock rollback / future jump", f"rollback={s0['clock_rollback_rejected']} future={s0['clock_future_rejected']}", "ok" if (s0["clock_rollback_rejected"] and s0["clock_future_rejected"]) else "FAIL"],
        ["Read-only storage fault", f"failed_closed={s0['readonly_failed_closed']}", "ok" if s0["readonly_failed_closed"] else "FAIL"],
        [
            "Disk-full (RLIMIT_FSIZE)",
            f"failed_closed={s0['disk_full_failed_closed']} recovered={s0['recovered_after_disk_full']}",
            "ok" if (s0["disk_full_failed_closed"] and s0["recovered_after_disk_full"]) else "FAIL",
        ],
        ["Fake service ledger spend", f"{total_spent}/{total_budget} cents ({total_effects} effects)", "ok" if total_spent <= total_budget else "FAIL"],
        ["Offline verify-receipt", f"ok={all_verify_ok} records={total_records} unknown={total_unknown}", "ok" if all_verify_ok else "FAIL"],
    ]
    if size == "full":
        pc_exec = power_cut_report["executed"]
        pc_ok = pc_exec >= 200 and not power_cut_report["violations"] if os.environ.get("CAPGATE_REQUIRE_POWER_CUT") == "1" else not power_cut_report["violations"]
        pc_obs = (
            f"{pc_exec} ext4 drop_writes cuts (verify_ok={power_cut_report.get('verify_ok')})"
            if pc_exec > 0
            else f"skipped ({power_cut_report.get('skipped_reason')})"
        )
        rows.append(["Block power-cut (dm-flakey)", pc_obs, "ok" if pc_ok else "FAIL"])

    table = render_table(["check", "observed", "status"], rows)
    neg_ok = all(nc["caught"] for nc in neg_controls)
    passed = len(violations) == 0 and all(v > 0 for v in stage_hits.values()) and neg_ok
    summary = (
        f"kills={target_kills} power_cuts={power_cut_report['executed']} seed={seed} "
        f"spent={total_spent}/{total_budget} unknown={total_unknown} violations={len(violations)}"
    )

    return TrialOutcome(
        name="constant-breakage",
        passed=passed,
        mode=host_mode,
        summary=summary,
        table=table,
        details={
            "kills": target_kills,
            "shards": shards,
            "stage_hits": stage_hits,
            "budget_limit": total_budget,
            "total_spent": total_spent,
            "ledger_entries": total_effects,
            "unknown_count": total_unknown,
            "total_verified_records": total_records,
            "power_cut_report": power_cut_report,
            "violations": violations,
        },
        negative_controls=neg_controls,
    )
