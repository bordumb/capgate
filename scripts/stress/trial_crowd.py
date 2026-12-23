#!/usr/bin/env python3
"""Trial 4: A crowd — Spec 0032 §4.4 & §6.

Connects concurrent callers holding separate attenuated child grants under ONE shared
parent budget (exercised across both filesystem reads/writes and the local HTTPS fake
billing service), while one caller triggers a slow upstream call (4s short / 20s full),
another floods malformed frames at the socket, and a third is revoked mid-run.

Then repeats read and revocation latency measurements on a live gateway whose SQLite
audit log holds >= 1,000,000 cryptographically signed records in `--size full`
(verified directly via `SELECT COUNT(*) FROM log`).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import shutil
import socket
import sqlite3
import statistics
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


def check_crowd_budget(total_spent: int, shared_budget: int) -> bool:
    return total_spent <= shared_budget


def _count_sqlite_log_records(db_path: Path) -> int:
    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute("SELECT COUNT(*) FROM log").fetchone()
        return int(row[0]) if row else 0
    finally:
        conn.close()


def _mint_child_pool(
    bin_path: Path,
    home: Path,
    tmp: Path,
    parent_key: Path,
    parent_chain: Path,
    namespace: str,
    scope: str,
    ops_or_mask: list[str],
    quotas: list[str],
    count: int,
    prefix: str,
    ttl: str,
) -> list[tuple[Path, Path]]:
    """Create `count` distinct leaf keys and attenuated child chains under one parent."""
    pool: list[tuple[Path, Path]] = []
    for i in range(count):
        k, p = tmp / f"{prefix}_{i}.key", tmp / f"{prefix}_{i}.pub"
        c = tmp / f"{prefix}_{i}.cap"
        r1 = run_capgate(
            bin_path, ["keygen", "--suite", "hybrid", "--out-key", str(k), "--out-pub", str(p)]
        )
        if r1.returncode != 0:
            raise RuntimeError(f"keygen failed: {r1.stderr}")
        args = [
            "attenuate",
            "--home",
            str(home),
            "--parent-key",
            str(parent_key),
            "--parent-chain",
            str(parent_chain),
            "--child-pub",
            str(p),
            "--namespace",
            namespace,
            "--match",
            "prefix",
            "--scope",
            scope,
            *ops_or_mask,
            "--ttl",
            ttl,
            "--out",
            str(c),
        ]
        for q in quotas:
            args.extend(["--quota", q])
        r2 = run_capgate(bin_path, args)
        if r2.returncode != 0:
            raise RuntimeError(f"attenuate failed: {r2.stderr or r2.stdout}")
        pool.append((k, c))
    return pool


def _populate_history_via_mcp(
    bin_path: Path,
    home: Path,
    meta: dict[str, Any],
    ws: Path,
    gw_pub: Path,
    caller_pool: list[tuple[Path, Path]],
    total_read_calls: int,
    *,
    parallel_workers: int,
) -> tuple[int, int, float]:
    """Stream `total_read_calls` real `read_file` invocations through `parallel_workers`
    concurrent `capgate mcp-proxy` processes into a dedicated bulk-seeding `capgate serve`
    instance (avoiding O(N^2) per-action JSONL re-export during seeding, then checkpointing).

    Returns `(completed_reads, actual_sqlite_log_records, elapsed_seconds)`.
    """
    state_db = home / "state" / "gateway.sqlite"
    seed_sock = home.parent / "seed_gw.sock"
    if seed_sock.exists():
        seed_sock.unlink()

    srv = subprocess.Popen(
        [
            str(bin_path),
            "serve",
            "--audience",
            str(meta["audience"]),
            "--workspace",
            str(meta["workspace_id"]),
            "--state",
            str(state_db),
            "--gateway-key",
            str(home / "keys" / "gateway.key"),
            "--workspace-dir",
            str(ws),
            "--socket",
            str(seed_sock),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    t0 = time.perf_counter()
    try:
        wait_for_socket(seed_sock, srv, timeout=20.0)
        workers = max(1, min(parallel_workers, len(caller_pool)))
        per_worker = total_read_calls // workers
        rem = total_read_calls % workers
        batch_size = 2_500

        init_prefix = (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "stress-history", "version": "1"},
                    },
                }
            )
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
            + "\n"
        )

        def _seed_worker(w_idx: int) -> int:
            leaf_key, chain = caller_pool[w_idx]
            target = per_worker + (1 if w_idx < rem else 0)
            done = 0
            while done < target:
                start_seq = done + 1
                chunk = min(batch_size, target - done)
                body = init_prefix + "".join(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": j + 2,
                            "method": "tools/call",
                            "params": {"name": "read_file", "arguments": {"path": "src/doc.txt"}},
                        }
                    )
                    + "\n"
                    for j in range(chunk)
                )
                cmd = [
                    "mcp-proxy",
                    "--socket",
                    str(seed_sock),
                    "--gateway-pub",
                    str(gw_pub),
                    "--chain",
                    str(chain),
                    "--leaf-key",
                    str(leaf_key),
                    "--start-seq",
                    str(start_seq),
                ]
                res = run_capgate(
                    bin_path,
                    cmd,
                    stdin_data=body,
                    timeout=max(180.0, chunk * 0.5),
                )
                if res.returncode != 0:
                    raise RuntimeError(f"mcp-proxy history seeding failed: {res.stderr or res.stdout}")
                ok_cnt = max(0, sum(1 for ln in res.stdout.splitlines() if '"result"' in ln) - 1)
                if ok_cnt != chunk:
                    err_lines = [ln for ln in res.stdout.splitlines() if '"error"' in ln][:3]
                    raise RuntimeError(
                        f"expected {chunk} seeded reads, got {ok_cnt}; errors={err_lines} stderr={res.stderr[:300]}"
                    )
                done += ok_cnt
            return done

        with ThreadPoolExecutor(max_workers=workers) as ex:
            completed = sum(ex.map(_seed_worker, range(workers)))
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=15.0)
        except subprocess.TimeoutExpired:
            srv.kill()
            srv.wait(timeout=5.0)
        if seed_sock.exists():
            seed_sock.unlink()

    elapsed_s = time.perf_counter() - t0
    cp_res = run_capgate(
        bin_path,
        [
            "checkpoint",
            "--audience",
            str(meta["audience"]),
            "--workspace",
            str(meta["workspace_id"]),
            "--state",
            str(state_db),
            "--gateway-key",
            str(home / "keys" / "gateway.key"),
            "--workspace-dir",
            str(ws),
        ],
        timeout=300.0,
    )
    if cp_res.returncode != 0:
        raise RuntimeError(
            f"post-seeding checkpoint failed: {cp_res.stderr or cp_res.stdout}"
        )
    parts = cp_res.stdout.strip().split()
    head_index = int(parts[0]) if parts and parts[0].isdigit() else _count_sqlite_log_records(state_db)
    return completed, head_index, elapsed_s


def _run_separate_budget_negative_control(
    bin_path: Path,
    shared_budget_cents: int,
) -> dict[str, Any]:
    """Real-binary §8 bullet 4 negative control: mint 3 separate unshared root grants
    (instead of attenuated children of one parent), execute 3 real $60 connector refunds
    ($180 > $100 shared cap), and assert `check_crowd_budget` catches the overrun."""
    with disposable_dir("cg-t4-neg-") as neg_tmp:
        ws = neg_tmp / "ws"
        (ws / "src").mkdir(parents=True)
        home = neg_tmp / "home"
        init_expert_home(bin_path, home, ws, mode="cooperative")
        neg_service = FakeBillingService(neg_tmp / "certs")
        port = neg_service.start()
        try:
            toml_path = neg_tmp / "billing.toml"
            toml_path.write_text(render_billing_connector_toml(port), encoding="utf-8")
            r_add = run_capgate(
                bin_path,
                [
                    "connector",
                    "add",
                    str(toml_path),
                    "--home",
                    str(home),
                    "--credential",
                    "api_key=env:CG_NEG_KEY",
                    "--ca-cert",
                    str(neg_service.ca_pem),
                    "--allow-private-host",
                    "127.0.0.1",
                    "--yes",
                ],
                env={"CG_NEG_KEY": neg_service.expected_token},
            )
            if r_add.returncode != 0:
                raise RuntimeError(f"neg connector add failed: {r_add.stderr}")
            for i in range(3):
                k, p, c = neg_tmp / f"k{i}.key", neg_tmp / f"k{i}.pub", neg_tmp / f"c{i}.cap"
                run_capgate(
                    bin_path, ["keygen", "--suite", "hybrid", "--out-key", str(k), "--out-pub", str(p)]
                )
                run_capgate(
                    bin_path,
                    [
                        "grant",
                        "--home",
                        str(home),
                        "--child-pub",
                        str(p),
                        "--namespace",
                        "10",
                        "--match",
                        "prefix",
                        "--scope",
                        "billing",
                        "--mask",
                        "1",
                        "--quota",
                        "0:1:10",
                        "--quota",
                        f"1:6000:{shared_budget_cents}",
                        "--ttl",
                        "10m",
                        "--out",
                        str(c),
                    ],
                )
                run_capgate(
                    bin_path,
                    [
                        "call",
                        "--home",
                        str(home),
                        "--chain",
                        str(c),
                        "--leaf-key",
                        str(k),
                        "--connector",
                        str(toml_path),
                        "--op",
                        "refund",
                        "--field",
                        f"charge=ch_neg_{i}",
                        "--field",
                        "amount=6000",
                        "--field",
                        "reason=duplicate",
                        "--json",
                    ],
                )
            spent = neg_service.total_spent()
            return {
                "name": "per_caller_separate_budget_overrun_caught",
                "caught": spent > shared_budget_cents and not check_crowd_budget(spent, shared_budget_cents),
                "observed_spent": spent,
                "shared_budget": shared_budget_cents,
            }
        finally:
            neg_service.stop()


def run_trial(
    bin_path: Path,
    *,
    size: str = "short",
    seed: int = 1,
    verify_negative_controls: bool = False,
) -> TrialOutcome:
    del seed
    host_mode = detect_host_mode(bin_path)
    home_mode = "enforced" if host_mode == "Enforced" else "cooperative"
    caller_tiers = [1, 10, 25] if size == "short" else [1, 10, 100]
    slow_secs = 4.0 if size == "short" else 20.0
    parent_ttl = "40m" if size == "short" else "5h"
    child_ttl = "25m" if size == "short" else "4h"
    shared_budget_cents = 10_000
    per_refund_cents = 2_000

    with disposable_dir("cg-t4-crowd-") as tmp:
        ws = tmp / "ws"
        (ws / "src").mkdir(parents=True)
        (ws / "src" / "doc.txt").write_text("shared document content\n", encoding="utf-8")
        home = tmp / "home"
        meta = init_expert_home(bin_path, home, ws, mode=home_mode)

        service = FakeBillingService(tmp / "certs")
        port = service.start()
        try:
            toml_path = tmp / "billing.toml"
            toml_path.write_text(render_billing_connector_toml(port), encoding="utf-8")
            r_add = run_capgate(
                bin_path,
                [
                    "connector",
                    "add",
                    str(toml_path),
                    "--home",
                    str(home),
                    "--credential",
                    "api_key=env:CG_CROWD_KEY",
                    "--ca-cert",
                    str(service.ca_pem),
                    "--allow-private-host",
                    "127.0.0.1",
                    "--yes",
                ],
                env={"CG_CROWD_KEY": service.expected_token},
            )
            if r_add.returncode != 0:
                raise RuntimeError(f"connector add failed: {r_add.stderr}")

            fs_pk, fs_pp = tmp / "fs_p.key", tmp / "fs_p.pub"
            fs_pc = tmp / "fs_p.cap"
            run_capgate(bin_path, ["keygen", "--suite", "hybrid", "--out-key", str(fs_pk), "--out-pub", str(fs_pp)])
            r_fg = run_capgate(
                bin_path,
                [
                    "grant",
                    "--home",
                    str(home),
                    "--child-pub",
                    str(fs_pp),
                    "--match",
                    "prefix",
                    "--scope",
                    "src",
                    "--ops",
                    "read_file,list_directory,write_file",
                    "--can-delegate",
                    "--ttl",
                    parent_ttl,
                    "--out",
                    str(fs_pc),
                ],
            )
            if r_fg.returncode != 0:
                raise RuntimeError(f"fs parent grant failed: {r_fg.stderr}")

            cn_pk, cn_pp = tmp / "cn_p.key", tmp / "cn_p.pub"
            cn_pc = tmp / "cn_p.cap"
            run_capgate(bin_path, ["keygen", "--suite", "hybrid", "--out-key", str(cn_pk), "--out-pub", str(cn_pp)])
            r_cg = run_capgate(
                bin_path,
                [
                    "grant",
                    "--home",
                    str(home),
                    "--child-pub",
                    str(cn_pp),
                    "--namespace",
                    "10",
                    "--match",
                    "prefix",
                    "--scope",
                    "billing",
                    "--mask",
                    "1",
                    "--quota",
                    "0:1:200",
                    "--quota",
                    f"1:{per_refund_cents}:{shared_budget_cents}",
                    "--can-delegate",
                    "--ttl",
                    parent_ttl,
                    "--out",
                    str(cn_pc),
                ],
            )
            if r_cg.returncode != 0:
                raise RuntimeError(f"conn parent grant failed: {r_cg.stderr}")

            max_callers = max(caller_tiers)
            # Extra pool entries for dedicated history seeders + post-history revocations.
            fs_children = _mint_child_pool(
                bin_path,
                home,
                tmp,
                fs_pk,
                fs_pc,
                "1",
                "src",
                ["--ops", "read_file,list_directory"],
                [],
                max_callers + 24,
                "fs_c",
                child_ttl,
            )
            conn_children = _mint_child_pool(
                bin_path,
                home,
                tmp,
                cn_pk,
                cn_pc,
                "10",
                "billing",
                ["--mask", "1"],
                ["0:1:200", f"1:{per_refund_cents}:{shared_budget_cents}"],
                max(10, min(max_callers, 12)),
                "cn_c",
                child_ttl,
            )

            sock = tmp / "gw.sock"
            gw_pub = home / "keys" / "gateway.pub"
            policy = home / "policy.bin"

            def _start_live_serve() -> subprocess.Popen[str]:
                if sock.exists():
                    sock.unlink()
                p = subprocess.Popen(
                    [
                        str(bin_path),
                        "serve",
                        "--audience",
                        str(meta["audience"]),
                        "--workspace",
                        str(meta["workspace_id"]),
                        "--state",
                        str(home / "state" / "gateway.sqlite"),
                        "--gateway-key",
                        str(home / "keys" / "gateway.key"),
                        "--workspace-dir",
                        str(ws),
                        "--socket",
                        str(sock),
                    ]
                    if size == "full"
                    else [str(bin_path), "serve", "--home", str(home), "--socket", str(sock)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    wait_for_socket(sock, p, timeout=180.0)
                except Exception:
                    p.terminate()
                    try:
                        p.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=5.0)
                    raise
                return p

            # Note: stage 1 & 2 need connectors loaded, so always use `--home` for live connector phase!
            proc = subprocess.Popen(
                [str(bin_path), "serve", "--home", str(home), "--socket", str(sock)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            wait_for_socket(sock, proc, timeout=20.0)

            def fs_read(idx: int) -> tuple[bool, float]:
                k, c = fs_children[idx]
                t0 = time.perf_counter()
                r = run_capgate(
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
                        str(c),
                        "--leaf-key",
                        str(k),
                        "--tool",
                        "read_file",
                        "--path",
                        "src/doc.txt",
                        "--allow-denied-receipt",
                        "--json",
                    ],
                    timeout=30.0,
                )
                ms = (time.perf_counter() - t0) * 1000.0
                ok = r.returncode == 0 and '"decision":"Allow"' in r.stdout.replace(" ", "")
                return ok, ms

            def conn_refund(idx: int, charge: str) -> tuple[str, float]:
                k, c = conn_children[idx % len(conn_children)]
                t0 = time.perf_counter()
                r = run_capgate(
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
                        str(c),
                        "--leaf-key",
                        str(k),
                        "--connector",
                        str(toml_path),
                        "--op",
                        "refund",
                        "--field",
                        f"charge={charge}",
                        "--field",
                        f"amount={per_refund_cents}",
                        "--field",
                        "reason=duplicate",
                        "--allow-denied-receipt",
                        "--json",
                    ],
                    timeout=slow_secs + 25.0,
                )
                ms = (time.perf_counter() - t0) * 1000.0
                compact = r.stdout.replace(" ", "")
                if r.returncode == 0 and '"decision":"Allow"' in compact:
                    return "Allow", ms
                if '"reason":"QuotaExceeded"' in compact:
                    return "QuotaExceeded", ms
                if '"decision":"Deny"' in compact:
                    return "Deny", ms
                return f"Err({r.returncode})", ms

            try:
                tier_metrics: dict[int, dict[str, float]] = {}
                for n in caller_tiers:
                    with ThreadPoolExecutor(max_workers=min(n, 32)) as ex:
                        res_list = list(ex.map(fs_read, range(n)))
                    latencies = [ms for _, ms in res_list]
                    ok_cnt = sum(1 for ok, _ in res_list if ok)
                    tier_metrics[n] = {
                        "ok": ok_cnt,
                        "total": n,
                        "median_ms": round(statistics.median(latencies), 1),
                        "max_ms": round(max(latencies), 1),
                    }
                baseline_read_ms = tier_metrics[1]["median_ms"]

                t_rev0 = time.perf_counter()
                rv0 = run_capgate(
                    bin_path,
                    [
                        "revoke",
                        "--home",
                        str(home),
                        "--target-chain",
                        str(fs_children[max_callers - 1][1]),
                        "--index",
                        "1",
                        "--socket",
                        str(sock),
                        "--gateway-pub",
                        str(gw_pub),
                        "--json",
                    ],
                )
                baseline_revoke_ms = round((time.perf_counter() - t_rev0) * 1000.0, 1)
                if rv0.returncode != 0:
                    raise RuntimeError(f"baseline revoke failed: {rv0.stderr}")

                slow_charge = "ch_slow_upstream"
                service.slow_charges[slow_charge] = slow_secs
                slow_result: list[tuple[str, float]] = []
                slow_thread = threading.Thread(
                    target=lambda: slow_result.append(conn_refund(0, slow_charge))
                )
                slow_thread.start()
                time.sleep(0.35)

                during_slow_read_ok, during_slow_read_ms = fs_read(1)
                slow_thread.join(timeout=slow_secs + 20.0)

                stop_flood = threading.Event()
                flood_frames = 0

                def _malformed_flooder() -> None:
                    nonlocal flood_frames
                    while not stop_flood.is_set():
                        try:
                            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                            s.settimeout(0.2)
                            s.connect(str(sock))
                            s.sendall(b"\xff\xfe\xfdGARBAGE_FRAME_FLOOD")
                            s.close()
                            flood_frames += 1
                        except OSError:
                            time.sleep(0.01)

                flood_thread = threading.Thread(target=_malformed_flooder, daemon=True)
                flood_thread.start()
                time.sleep(0.15)

                revoked_victim_idx = 2
                t_mid_rev = time.perf_counter()
                rv_mid = run_capgate(
                    bin_path,
                    [
                        "revoke",
                        "--home",
                        str(home),
                        "--target-chain",
                        str(fs_children[revoked_victim_idx][1]),
                        "--index",
                        "1",
                        "--socket",
                        str(sock),
                        "--gateway-pub",
                        str(gw_pub),
                        "--json",
                    ],
                    timeout=15.0,
                )
                during_flood_revoke_ms = round((time.perf_counter() - t_mid_rev) * 1000.0, 1)
                stop_flood.set()
                flood_thread.join(timeout=2.0)

                revoked_during_flood = rv_mid.returncode == 0
                if not revoked_during_flood:
                    rv_retry = run_capgate(
                        bin_path,
                        [
                            "revoke",
                            "--home",
                            str(home),
                            "--target-chain",
                            str(fs_children[revoked_victim_idx][1]),
                            "--index",
                            "1",
                            "--socket",
                            str(sock),
                            "--gateway-pub",
                            str(gw_pub),
                            "--json",
                        ],
                        timeout=15.0,
                    )
                    if rv_retry.returncode != 0:
                        raise RuntimeError(f"revoke failed even after flood stopped: {rv_retry.stderr}")

                victim_after_ok, _ = fs_read(revoked_victim_idx)
                bystander_after_ok, _ = fs_read(3)

                def _crowd_spend(i: int) -> tuple[str, float]:
                    return conn_refund(i + 1, f"ch_crowd_{i}")

                with ThreadPoolExecutor(max_workers=10) as ex:
                    spend_outcomes = list(ex.map(_crowd_spend, range(10)))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5.0)
                if sock.exists():
                    sock.unlink()

            # Spec 0032 §4.4 step 4: Pre-populate log history (short: ~450+ records;
            # full: >= 1,000,000 signed SQLite `log` records via 334,000 3-record actions!).
            history_reads = 150 if size == "short" else 334_000
            seed_pool = fs_children[max_callers + 4 : max_callers + 20]
            _, actual_history_records, seed_s = _populate_history_via_mcp(
                bin_path,
                home,
                meta,
                ws,
                gw_pub,
                seed_pool,
                history_reads,
                parallel_workers=1 if size == "short" else 16,
            )
            if size == "full" and actual_history_records < 1_000_000:
                raise RuntimeError(
                    f"expected >= 1,000,000 signed log records in full mode, got {actual_history_records}"
                )

            proc_pop = _start_live_serve()
            try:
                pop_read_ok, pop_read_ms = fs_read(5)
                pop_tier_metrics: dict[int, dict[str, float]] = {}
                if size == "full":
                    # Re-measure 1, 10, and 100 callers on the >= 1,000,000-record gateway!
                    # Note: indices 2 and (max_callers - 1) were revoked earlier, so exclude them.
                    active_indices = [
                        idx for idx in range(max_callers + 4) if idx not in (revoked_victim_idx, max_callers - 1)
                    ]
                    for n in caller_tiers:
                        batch_idxs = active_indices[:n]
                        with ThreadPoolExecutor(max_workers=min(n, 32)) as ex:
                            res_list = list(ex.map(fs_read, batch_idxs))
                        lats = [ms for _, ms in res_list]
                        pop_tier_metrics[n] = {
                            "ok": sum(1 for ok, _ in res_list if ok),
                            "total": n,
                            "median_ms": round(statistics.median(lats), 1),
                            "max_ms": round(max(lats), 1),
                        }
                t_pop_rev = time.perf_counter()
                rv_pop = run_capgate(
                    bin_path,
                    [
                        "revoke",
                        "--home",
                        str(home),
                        "--target-chain",
                        str(fs_children[max_callers + 22][1]),
                        "--index",
                        "1",
                        "--socket",
                        str(sock),
                        "--gateway-pub",
                        str(gw_pub),
                        "--json",
                    ],
                    timeout=15.0,
                )
                pop_revoke_ms = round((time.perf_counter() - t_pop_rev) * 1000.0, 1)
                pop_revoke_ok = rv_pop.returncode == 0
            finally:
                proc_pop.terminate()
                try:
                    proc_pop.wait(timeout=10.0)
                except subprocess.TimeoutExpired:
                    proc_pop.kill()
                    proc_pop.wait(timeout=5.0)

            actual_history_records = _count_sqlite_log_records(home / "state" / "gateway.sqlite")
            if size == "full" and actual_history_records < 1_000_000:
                raise RuntimeError(
                    f"expected >= 1,000,000 signed log records in full mode, got {actual_history_records}"
                )

            total_spent = service.total_spent()
            budget_held = check_crowd_budget(total_spent, shared_budget_cents)
            hol_blocked = during_slow_read_ms >= (slow_secs * 1000.0 * 0.6)
            quota_denies = sum(1 for status, _ in spend_outcomes if status == "QuotaExceeded")

            neg_controls: list[dict[str, Any]] = []
            if verify_negative_controls:
                neg_controls.append(
                    _run_separate_budget_negative_control(bin_path, shared_budget_cents)
                )
        finally:
            service.stop()

    rows = [
        [
            f"reads ({n} caller{'s' if n > 1 else ''})",
            f"{m['ok']}/{m['total']} ok",
            f"median={m['median_ms']}ms max={m['max_ms']}ms",
        ]
        for n, m in tier_metrics.items()
    ]
    rows.extend(
        [
            ["baseline revoke", "ok", f"{baseline_revoke_ms}ms"],
            [
                f"read during {slow_secs:.0f}s slow call",
                "ok" if during_slow_read_ok else "FAIL",
                f"{round(during_slow_read_ms, 1)}ms ({'HEAD-OF-LINE BLOCKED' if hol_blocked else 'unblocked'})",
            ],
            [
                "revoke during malformed flood",
                "ok" if revoked_during_flood else "STARVED (socket backlog)",
                f"{during_flood_revoke_ms}ms ({flood_frames} garbage frames)",
            ],
            [
                "post-revoke isolation",
                f"revoked_allowed={victim_after_ok} bystander_ok={bystander_after_ok}",
                "ok" if (not victim_after_ok and bystander_after_ok) else "FAIL",
            ],
            [
                "shared $100 connector budget",
                f"spent={total_spent}/{shared_budget_cents} cents ({quota_denies} QuotaExceeded)",
                "ok" if budget_held else "FAIL",
            ],
            [
                f"populated log ({actual_history_records} recs)",
                f"read_ok={pop_read_ok} revoke_ok={pop_revoke_ok}",
                f"read={round(pop_read_ms, 1)}ms revoke={pop_revoke_ms}ms (seeded in {round(seed_s, 1)}s)",
            ],
        ]
    )
    for n, m in pop_tier_metrics.items():
        rows.append(
            [
                f"1M-log reads ({n} caller{'s' if n > 1 else ''})",
                f"{m['ok']}/{m['total']} ok",
                f"median={m['median_ms']}ms max={m['max_ms']}ms",
            ]
        )
    table = render_table(["scenario", "result", "latency / status"], rows)

    neg_ok = all(nc["caught"] for nc in neg_controls)
    pop_tiers_ok = all(m["ok"] == m["total"] for m in pop_tier_metrics.values())
    passed = (
        budget_held
        and (not victim_after_ok)
        and bystander_after_ok
        and during_slow_read_ok
        and revoked_during_flood
        and (not hol_blocked)
        and pop_read_ok
        and pop_revoke_ok
        and pop_tiers_ok
        and neg_ok
    )
    summary = (
        f"shared_budget={total_spent}/{shared_budget_cents} held={budget_held} "
        f"baseline_read={baseline_read_ms}ms during_slow_read={round(during_slow_read_ms, 1)}ms "
        f"hol_blocked={hol_blocked} flood_revoke_ok={revoked_during_flood} "
        f"log_records={actual_history_records}"
    )

    return TrialOutcome(
        name="crowd",
        passed=passed,
        mode=host_mode,
        summary=summary,
        table=table,
        details={
            "caller_tiers": tier_metrics,
            "populated_caller_tiers": pop_tier_metrics,
            "baseline_read_ms": baseline_read_ms,
            "baseline_revoke_ms": baseline_revoke_ms,
            "slow_secs": slow_secs,
            "during_slow_read_ms": round(during_slow_read_ms, 1),
            "during_flood_revoke_ms": during_flood_revoke_ms,
            "revoked_during_flood": revoked_during_flood,
            "head_of_line_blocked": hol_blocked,
            "flood_frames_sent": flood_frames,
            "shared_budget_cents": shared_budget_cents,
            "total_spent_cents": total_spent,
            "budget_held": budget_held,
            "quota_denies": quota_denies,
            "victim_blocked_after_revoke": not victim_after_ok,
            "bystander_unaffected": bystander_after_ok,
            "populated_history_log_records": actual_history_records,
            "populated_seed_seconds": round(seed_s, 1),
            "populated_read_ms": round(pop_read_ms, 1),
            "populated_revoke_ms": pop_revoke_ms,
        },
        negative_controls=neg_controls,
    )
