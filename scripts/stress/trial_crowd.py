#!/usr/bin/env python3
"""Trial 4: A crowd — Spec 0032 §4.4 & §6.

Connects concurrent callers holding separate attenuated child grants under ONE shared
parent budget (exercised across both filesystem reads/writes and the local HTTPS fake
billing service), while one caller triggers a slow upstream call, another floods
malformed frames at the socket, and a third is revoked mid-run.

Measures single-caller baseline vs crowd read/revocation latency honestly — including
single-threaded gateway head-of-line blocking (which Spec 0032 §4.4 explicitly expects
the current version to fail). Includes the §8 bullet 4 negative control catching
separate per-caller budget counting.
"""

from __future__ import annotations

import json
import socket
import statistics
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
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
            "25m",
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
    sock: Path,
    gw_pub: Path,
    chain: Path,
    leaf_key: Path,
    read_calls: int,
) -> tuple[int, float]:
    """Stream `read_calls` real read_file requests through one persistent `capgate mcp-proxy`
    process to populate `~2 * read_calls` cryptographically signed audit records cleanly."""
    lines = [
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
        ),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    ]
    for i in range(read_calls):
        lines.append(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": i + 2,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "src/doc.txt"}},
                }
            )
        )
    payload = "\n".join(lines) + "\n"
    t0 = time.perf_counter()
    res = run_capgate(
        bin_path,
        [
            "mcp-proxy",
            "--socket",
            str(sock),
            "--gateway-pub",
            str(gw_pub),
            "--chain",
            str(chain),
            "--leaf-key",
            str(leaf_key),
        ],
        stdin_data=payload,
        timeout=max(120.0, read_calls * 0.5),
    )
    elapsed_s = time.perf_counter() - t0
    if res.returncode != 0:
        raise RuntimeError(f"mcp-proxy history seeding failed: {res.stderr or res.stdout}")
    ok_replies = sum(1 for ln in res.stdout.splitlines() if '"result"' in ln) - 1
    return max(0, ok_replies), elapsed_s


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
                k, p = neg_tmp / f"u{i}.key", neg_tmp / f"u{i}.pub"
                c = neg_tmp / f"u{i}.cap"
                run_capgate(bin_path, ["keygen", "--suite", "hybrid", "--out-key", str(k), "--out-pub", str(p)])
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
                        "0:1:20",
                        "--quota",
                        f"1:6000:{shared_budget_cents}",
                        "--ttl",
                        "15m",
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
    # Spec 0032 §4.4: 1, 10, 100 callers + 20s slow call in full; scaled in short to fit ~1 min.
    caller_tiers = [1, 10, 25] if size == "short" else [1, 10, 100]
    slow_secs = 4.0 if size == "short" else 20.0
    shared_budget_cents = 10_000  # $100 shared across ALL children
    per_refund_cents = 2_000  # $20 each -> at most 5 refunds total across the entire crowd!

    with disposable_dir("cg-t4-crowd-") as tmp:
        ws = tmp / "ws"
        (ws / "src").mkdir(parents=True)
        (ws / "src" / "doc.txt").write_text("shared document content\n", encoding="utf-8")
        home = tmp / "home"
        init_expert_home(bin_path, home, ws, mode="cooperative")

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

            # Parent grant for filesystem callers (with --can-delegate).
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
                    "40m",
                    "--out",
                    str(fs_pc),
                ],
            )
            if r_fg.returncode != 0:
                raise RuntimeError(f"fs parent grant failed: {r_fg.stderr}")

            # Parent grant for connector callers sharing ONE $100 budget.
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
                    "40m",
                    "--out",
                    str(cn_pc),
                ],
            )
            if r_cg.returncode != 0:
                raise RuntimeError(f"conn parent grant failed: {r_cg.stderr}")

            max_callers = max(caller_tiers)
            fs_children = _mint_child_pool(
                bin_path, home, tmp, fs_pk, fs_pc, "1", "src", ["--ops", "read_file,list_directory"], [], max_callers, "fs_c"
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
            )

            sock = tmp / "gw.sock"
            gw_pub = home / "keys" / "gateway.pub"
            policy = home / "policy.bin"
            proc = subprocess.Popen(
                [str(bin_path), "serve", "--home", str(home), "--socket", str(sock)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            wait_for_socket(sock, proc, timeout=15.0)

            try:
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

                # 1. Measure baseline & tier read latencies (1, 10, max_callers).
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

                # Measure single-caller baseline revocation latency.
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

                # 2a. Slow upstream call (head-of-line blocking measurement, no flooder yet).
                slow_charge = "ch_slow_upstream"
                service.slow_charges[slow_charge] = slow_secs
                slow_result: list[tuple[str, float]] = []
                slow_thread = threading.Thread(
                    target=lambda: slow_result.append(conn_refund(0, slow_charge))
                )
                slow_thread.start()
                time.sleep(0.35)  # Ensure the slow upstream call is actively inside the gateway.

                during_slow_read_ok, during_slow_read_ms = fs_read(1)
                slow_thread.join(timeout=slow_secs + 20.0)

                # 2b. Malformed-frame flooder alongside legitimate read + mid-run revocation.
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

                # Ensure revocation is committed (if flood starved the socket, record that honestly
                # and verify isolation separately).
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

                # Confirm revoked caller starts nothing new, while another caller is NOT cut off.
                victim_after_ok, _ = fs_read(revoked_victim_idx)
                bystander_after_ok, _ = fs_read(3)

                # 2c. Fire 10 concurrent connector callers against the remaining shared $100 budget.
                def _crowd_spend(i: int) -> tuple[str, float]:
                    return conn_refund(i + 1, f"ch_crowd_{i}")

                with ThreadPoolExecutor(max_workers=10) as ex:
                    spend_outcomes = list(ex.map(_crowd_spend, range(10)))

                # 2d. Spec 0032 §4.4 step 4: Pre-populated log history measurement.
                # Stream real signed read_file actions via one persistent `capgate mcp-proxy`
                # (~2 records per read: Auth + Outcome; short: 150 reads -> ~300+ extra records;
                # full: 500,000 reads -> 1,000,000 records), then re-measure read & revoke latency.
                history_reads = 150 if size == "short" else 500_000
                seeded_reads, seed_s = _populate_history_via_mcp(
                    bin_path, sock, gw_pub, fs_children[4][1], fs_children[4][0], history_reads
                )
                approx_history_records = seeded_reads * 2
                pop_read_ok, pop_read_ms = fs_read(5)
                t_pop_rev = time.perf_counter()
                rv_pop = run_capgate(
                    bin_path,
                    [
                        "revoke",
                        "--home",
                        str(home),
                        "--target-chain",
                        str(fs_children[6][1]),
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
                proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5.0)

            total_spent = service.total_spent()
            budget_held = check_crowd_budget(total_spent, shared_budget_cents)
            # Head-of-line blocking check: if a read while the slow upstream call ran
            # waited >= 60% of slow_secs, single-threaded head-of-line blocking occurred.
            hol_blocked = during_slow_read_ms >= (slow_secs * 1000.0 * 0.6)
            quota_denies = sum(1 for status, _ in spend_outcomes if status == "QuotaExceeded")

            # §8 bullet 4 real-binary negative control: 3 separate unshared root grants spend
            # $180 > $100 shared cap against a real FakeBillingService.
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
                f"populated log (+{approx_history_records} recs)",
                f"read_ok={pop_read_ok} revoke_ok={pop_revoke_ok}",
                f"read={round(pop_read_ms, 1)}ms revoke={pop_revoke_ms}ms (seeded in {round(seed_s, 1)}s)",
            ],
        ]
    )
    table = render_table(["scenario", "result", "latency / status"], rows)

    neg_ok = all(nc["caught"] for nc in neg_controls)
    # Spec 0032 §4.4: Pass requires shared budget held, revocation isolation, survival under flood,
    # AND no head-of-line stall during the slow upstream action ("We expect the current version to fail this trial").
    passed = (
        budget_held
        and (not victim_after_ok)
        and bystander_after_ok
        and during_slow_read_ok
        and revoked_during_flood
        and (not hol_blocked)
        and neg_ok
    )
    summary = (
        f"shared_budget={total_spent}/{shared_budget_cents} held={budget_held} "
        f"baseline_read={baseline_read_ms}ms during_slow_read={round(during_slow_read_ms, 1)}ms "
        f"hol_blocked={hol_blocked} flood_revoke_ok={revoked_during_flood}"
    )

    return TrialOutcome(
        name="crowd",
        passed=passed,
        mode=host_mode,
        summary=summary,
        table=table,
        details={
            "caller_tiers": tier_metrics,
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
            "populated_history_extra_records": approx_history_records,
            "populated_read_ms": round(pop_read_ms, 1),
            "populated_revoke_ms": pop_revoke_ms,
        },
        negative_controls=neg_controls,
    )
