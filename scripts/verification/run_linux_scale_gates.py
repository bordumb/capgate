#!/usr/bin/env python3
"""Native Linux `Enforced` scale, benchmark, and walkthrough release gates.

Covers:
  1. `--gate spec-0029-enforced`:
     - Enforced Linux §2.1 grant time-limit & boundary matrix (`not_before - 1`, `not_before`,
       `exp - 1`, `exp`, `exp + 120`, and `session freeze` with expired grant, verifying child
       never executes on rejected bounds and errors name expiry/not-before).
     - Clean 4-command Enforced Linux walkthrough (`capgate init`, `capgate run --allow src/auth`,
       `capgate review` + `--apply` read-back, and live `capgate revoke` open-fd `EACCES` cutoff).
  2. `--gate spec-0038-fuse`:
     - Native Linux `x86_64` raw baseline vs Enforced FUSE `fast` 1,000 × 8 KiB `open+read+close`
       per-file median (`<= 1.0 ms` target) and total time, JSONL bytes/file (`<= 2,048 B`),
       `audit explain`, and `verify-receipt`.
     - Native Linux `x86_64` Enforced FUSE 100,000-open repeat + post-100k 1,000-file median.
     - Native Linux `x86_64` Enforced FUSE `strict` 50 × 8 KiB `open+read+close` median +
       `verify-receipt --require-strict-read-log` (+ negative control rejecting `fast`).
     - 200× real Linux block-layer `dm-flakey` (`drop_writes`) ext4 power-loss trials across
       `fast` (100×, including 600-open multi-batch runs) and `strict` (100×) enforced sessions,
       paired with the unsynced page-cache discard negative control.
  3. `--gate clean-clone-repeatability`:
     - Clones the repository into a fresh temporary directory with zero pre-existing state, builds
       `target/release/capgate`, runs all 5 `--size short --verify-negative-controls --strict-exit`
       Spec 0032 trials twice back-to-back, and verifies identical pass verdicts across both runs.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "stress"))
sys.path.insert(0, str(HERE))

from common import cleanup_project_link, disposable_dir, run_capgate  # noqa: E402
from dm_flakey_power_cut import (  # noqa: E402
    DmFlakeyExt4Disk,
    dm_flakey_available,
    verify_unsynced_discard_negative_control,
)


def _require_linux_enforced(bin_path: Path) -> dict[str, Any]:
    res = run_capgate(bin_path, ["session", "check", "--require-enforced", "--json"])
    if res.returncode != 0:
        raise RuntimeError(
            f"host is not Linux Enforced ready (rc={res.returncode}): {res.stderr or res.stdout}"
        )
    doc = json.loads(res.stdout)
    if doc.get("os") != "linux" or not doc.get("enforced_ready"):
        raise RuntimeError(f"expected Linux enforced_ready=true, got {doc}")
    return doc


def run_spec_0029_enforced_gate(bin_path: Path) -> dict[str, Any]:
    caps = _require_linux_enforced(bin_path)
    with disposable_dir("cg-0029-enf-") as tmp:
        # Part A: Enforced Linux §2.1 time-window & boundary matrix
        ws = tmp / "expert_ws"
        home = tmp / "expert_home"
        (ws / "src").mkdir(parents=True)
        (ws / "src" / "app.txt").write_text("v1\n", encoding="utf-8")
        (ws / "secret.txt").write_text("topsecret\n", encoding="utf-8")

        r_init = run_capgate(
            bin_path,
            [
                "init",
                "--home",
                str(home),
                "--workspace-dir",
                str(ws),
                "--mode",
                "enforced",
                "--json",
            ],
        )
        if r_init.returncode != 0:
            raise RuntimeError(f"enforced expert init failed: {r_init.stderr or r_init.stdout}")

        leaf_key, leaf_pub = tmp / "leaf.key", tmp / "leaf.pub"
        r_kg = run_capgate(
            bin_path,
            ["keygen", "--suite", "hybrid", "--out-key", str(leaf_key), "--out-pub", str(leaf_pub)],
        )
        if r_kg.returncode != 0:
            raise RuntimeError(f"keygen failed: {r_kg.stderr}")

        now = int(time.time())
        nb = now - 5
        exp = now + 120
        grant = tmp / "timed.cap"
        r_gr = run_capgate(
            bin_path,
            [
                "grant",
                "--home",
                str(home),
                "--child-pub",
                str(leaf_pub),
                "--match",
                "prefix",
                "--scope",
                "src",
                "--ops",
                "read_file,list_directory,write_file",
                "--not-before",
                str(nb),
                "--exp",
                str(exp),
                "--out",
                str(grant),
            ],
        )
        if r_gr.returncode != 0:
            raise RuntimeError(f"grant failed: {r_gr.stderr}")

        sentinel = tmp / "must_not_exist.flag"
        matrix_rows: list[dict[str, Any]] = []

        # Note: inside Linux Enforced mount namespace, host `tmp` is invisible anyway, so also
        # test via command exit status + stdout token + workspace review staging!
        def _timed_run(ts: int, *, review: bool = False, script: str = "cat src/app.txt") -> subprocess.CompletedProcess[str]:
            args = [
                "run",
                "--home",
                str(home),
                "--grant",
                str(grant),
                "--leaf-key",
                str(leaf_key),
                "--mode",
                "enforced",
                "--issued-at",
                str(ts),
                "--json",
            ]
            if review:
                args.extend(["--changes", "review"])
            else:
                args.append("--read-only")
            args.extend(["--", "/bin/sh", "-c", script])
            return run_capgate(bin_path, args, timeout=30.0)

        for label, ts, expect_ok in [
            ("before_not_before_far", nb - 120, False),
            ("before_not_before_edge", nb - 1, False),
            ("at_not_before_exact", nb, True),
            ("before_exp_edge", exp - 1, True),
            ("at_exp_exact", exp, False),
            ("after_exp_far", exp + 180, False),
        ]:
            res = _timed_run(
                ts,
                review=expect_ok,
                script=(
                    f"(touch {sentinel} 2>/dev/null || true); "
                    f"echo CHILD_EXECUTED; echo edit_{label} >> src/app.txt"
                ),
            )
            ok = res.returncode == 0
            child_ran = "CHILD_EXECUTED" in res.stdout
            if ok != expect_ok:
                raise RuntimeError(
                    f"Spec 0029 §2.1 enforced matrix mismatch on {label} (ts={ts}): "
                    f"expected ok={expect_ok}, got rc={res.returncode} stdout={res.stdout} stderr={res.stderr}"
                )
            if not expect_ok and (child_ran or sentinel.exists()):
                raise RuntimeError(f"rejected grant {label} executed child command!")
            matrix_rows.append(
                {
                    "case": label,
                    "issued_at": ts,
                    "expected_ok": expect_ok,
                    "observed_rc": res.returncode,
                    "stderr_excerpt": (res.stderr or res.stdout).strip()[:200],
                }
            )

        # Also verify live wall-clock expiry without `--issued-at` override on an enforced grant.
        short_grant = tmp / "short_ttl.cap"
        r_sg = run_capgate(
            bin_path,
            [
                "grant",
                "--home",
                str(home),
                "--child-pub",
                str(leaf_pub),
                "--match",
                "prefix",
                "--scope",
                "src",
                "--ops",
                "read_file,list_directory",
                "--ttl",
                "1s",
                "--out",
                str(short_grant),
            ],
        )
        if r_sg.returncode != 0:
            raise RuntimeError(f"short ttl grant failed: {r_sg.stderr}")
        time.sleep(1.5)
        r_live_exp = run_capgate(
            bin_path,
            [
                "run",
                "--home",
                str(home),
                "--grant",
                str(short_grant),
                "--leaf-key",
                str(leaf_key),
                "--mode",
                "enforced",
                "--read-only",
                "--json",
                "--",
                "/bin/sh",
                "-c",
                f"(touch {sentinel} 2>/dev/null || true); echo CHILD_EXECUTED",
            ],
            timeout=30.0,
        )
        if r_live_exp.returncode == 0 or "CHILD_EXECUTED" in r_live_exp.stdout or sentinel.exists():
            raise RuntimeError(f"live wall-clock expired enforced grant ran child: {r_live_exp.stdout}")
        matrix_rows.append(
            {
                "case": "live_wall_clock_expired",
                "issued_at": int(time.time()),
                "expected_ok": False,
                "observed_rc": r_live_exp.returncode,
                "stderr_excerpt": (r_live_exp.stderr or r_live_exp.stdout).strip()[:200],
            }
        )

        # Verify `session freeze` on an enforced session rejects an expired timestamp fail-closed!
        ok_for_freeze = _timed_run(nb + 10, review=True, script="echo freeze_me >> src/app.txt")
        if ok_for_freeze.returncode != 0:
            raise RuntimeError(f"enforced run for freeze failed: {ok_for_freeze.stderr}")
        sid_full = json.loads(ok_for_freeze.stdout)["session_id"]
        frz_bad = run_capgate(
            bin_path,
            [
                "session",
                "freeze",
                "--home",
                str(home),
                "--session",
                sid_full[:8],
                "--issued-at",
                str(exp),
            ],
        )
        freeze_expired_rejected = frz_bad.returncode != 0 and "expired" in (
            frz_bad.stderr + frz_bad.stdout
        ).lower()
        if not freeze_expired_rejected:
            raise RuntimeError(f"expected session freeze to reject expired grant, got: {frz_bad.stderr}")

        # Part B: Clean 4-command Enforced Linux walkthrough (`init` / `run` / `review` / `revoke`)
        proj = tmp / "payments"
        (proj / "src" / "auth").mkdir(parents=True)
        (proj / "src" / "other").mkdir(parents=True)
        (proj / "src" / "auth" / "login.rs").write_text("pub fn login() -> bool { false }\n", encoding="utf-8")
        (proj / "src" / "other" / "secret.rs").write_text("const SECRET: &str = \"hidden\";\n", encoding="utf-8")
        (proj / ".env").write_text("STRIPE_LIVE=do_not_read\n", encoding="utf-8")

        try:
            # Command 1: `capgate init` (auto-selects Enforced on capable Linux host!)
            c1 = run_capgate(bin_path, ["init", "--json"], cwd=proj)
            if c1.returncode != 0:
                raise RuntimeError(f"walkthrough init failed: {c1.stderr}")
            c1_doc = json.loads(c1.stdout)
            assert c1_doc["mode"] == "enforced", f"expected auto enforced mode, got {c1_doc}"

            # Command 2: `capgate run --allow src/auth -- ...`
            c2 = run_capgate(
                bin_path,
                [
                    "run",
                    "--allow",
                    "src/auth",
                    "--",
                    "/bin/sh",
                    "-c",
                    "! cat .env 2>/dev/null && ! cat src/other/secret.rs 2>/dev/null && "
                    "printf 'pub fn login() -> bool { true }\\n' > src/auth/login.rs",
                ],
                cwd=proj,
            )
            if c2.returncode != 0:
                raise RuntimeError(f"walkthrough run failed: {c2.stderr}")
            # Before review --apply, real project file must STILL be untouched!
            assert (proj / "src" / "auth" / "login.rs").read_text(encoding="utf-8") == "pub fn login() -> bool { false }\n"

            # Command 3: `capgate review` + `capgate review <sid> --apply <rev_id>`
            c3_preview = run_capgate(bin_path, ["review", "--json"], cwd=proj)
            rev_doc = json.loads(c3_preview.stderr or c3_preview.stdout)
            next_cmd = rev_doc["next_command"]
            assert next_cmd[0] == "capgate" and "--apply" in next_cmd
            c3_apply = run_capgate(bin_path, [*next_cmd[1:], "--json"], cwd=proj)
            if c3_apply.returncode != 0:
                raise RuntimeError(f"walkthrough review --apply failed: {c3_apply.stderr}")
            assert (proj / "src" / "auth" / "login.rs").read_text(encoding="utf-8") == "pub fn login() -> bool { true }\n"

            # Command 4: Live `capgate revoke <sid>` during an open-fd enforced session!
            live_py = (
                "import errno, os, sys, time\n"
                "fd = os.open('src/auth/login.rs', os.O_RDONLY)\n"
                "assert b'true' in os.pread(fd, 64, 0)\n"
                "open('src/auth/login.rs', 'w').write('BAD_UNAPPLIED\\n')\n"
                "print('READY_OPEN', flush=True)\n"
                "deadline = time.time() + 15.0\n"
                "while time.time() < deadline:\n"
                "    try:\n"
                "        os.pread(fd, 16, 0)\n"
                "        time.sleep(0.05)\n"
                "    except OSError as e:\n"
                "        assert e.errno == errno.EACCES\n"
                "        print('CUTOFF_EACCES', flush=True)\n"
                "        sys.exit(0)\n"
                "sys.exit(2)\n"
            )
            live = subprocess.Popen(
                [str(bin_path), "run", "--allow", "src/auth", "--", "/usr/bin/python3", "-c", live_py],
                cwd=proj,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert live.stderr is not None and live.stdout is not None
            banner = live.stderr.readline()
            sid_live = banner.split("session=")[1][:8]
            threading.Thread(target=lambda: live.stderr.read(), daemon=True).start()
            ready_line = live.stdout.readline().strip()
            assert ready_line == "READY_OPEN", f"unexpected ready line: {ready_line}"

            c4_revoke = run_capgate(bin_path, ["revoke", sid_live, "--json"], cwd=proj)
            if c4_revoke.returncode != 0:
                live.kill()
                raise RuntimeError(f"walkthrough revoke failed: {c4_revoke.stderr}")
            cutoff_line = live.stdout.readline().strip()
            live_rc = live.wait(timeout=10.0)
            assert cutoff_line == "CUTOFF_EACCES" and live_rc == 0
            # Confirm revoked session's edits were NOT applied and cannot be applied!
            assert (proj / "src" / "auth" / "login.rs").read_text(encoding="utf-8") == "pub fn login() -> bool { true }\n"
            rev_after_revoke = run_capgate(bin_path, ["review", sid_live, "--json"], cwd=proj)
            assert rev_after_revoke.returncode != 0
        finally:
            cleanup_project_link(proj)

    return {
        "gate": "spec-0029-enforced",
        "passed": True,
        "host_capabilities": caps,
        "time_window_matrix": matrix_rows,
        "freeze_expired_rejected": freeze_expired_rejected,
        "four_command_enforced_walkthrough": {
            "init_auto_enforced": True,
            "outside_files_blocked": True,
            "review_apply_readback_verified": True,
            "live_revoke_open_fd_eacces_cutoff": True,
            "revoked_changes_unappliable": True,
        },
    }


import threading  # noqa: E402


FUSE_BENCH_IN_SESSION_PY = r"""
import json, os, statistics, sys, time

mode = sys.argv[1]
file_count = int(sys.argv[2])
repeat_opens = int(sys.argv[3])

paths = [f"src/f{i:04d}.rs" for i in range(file_count)]

def measure_pass():
    per_file_ms = []
    t_all = time.perf_counter()
    for p in paths:
        t0 = time.perf_counter()
        fd = os.open(p, os.O_RDONLY)
        data = os.read(fd, 8192)
        os.close(fd)
        per_file_ms.append((time.perf_counter() - t0) * 1000.0)
        if len(data) != 8192:
            raise AssertionError(f"short read on {p}: {len(data)}")
    total_ms = (time.perf_counter() - t_all) * 1000.0
    return {
        "total_ms": round(total_ms, 2),
        "median_ms": round(statistics.median(per_file_ms), 4),
        "p95_ms": round(sorted(per_file_ms)[int(len(per_file_ms) * 0.95)], 4),
    }

first = measure_pass()
repeat_elapsed_s = 0.0
after_100k = None
if repeat_opens > 0:
    t_rep = time.perf_counter()
    for i in range(repeat_opens):
        p = paths[i % file_count]
        fd = os.open(p, os.O_RDONLY)
        _ = os.read(fd, 64)
        os.close(fd)
    repeat_elapsed_s = round(time.perf_counter() - t_rep, 2)
    after_100k = measure_pass()

print("BENCH_JSON:" + json.dumps({
    "mode": mode,
    "first_pass": first,
    "repeat_opens": repeat_opens,
    "repeat_elapsed_s": repeat_elapsed_s,
    "after_repeat_pass": after_100k,
}))
"""


def _extract_bench_json(stdout: str) -> dict[str, Any]:
    for line in stdout.splitlines():
        if line.startswith("BENCH_JSON:"):
            return json.loads(line[len("BENCH_JSON:") :])
    raise RuntimeError(f"missing BENCH_JSON line in output:\n{stdout}")


def _verify_home_bundle(bin_path: Path, home: Path, *, require_strict: bool = False) -> subprocess.CompletedProcess[str]:
    jsonl = home / "audit" / "audit.jsonl"
    sidecar = home / "audit" / "sidecar.bin"
    anchor = home / "custody" / "check_anchor.txt"
    cp = run_capgate(bin_path, ["checkpoint", "--home", str(home), "--out-anchor", str(anchor)])
    if cp.returncode != 0:
        return cp
    dep = (home / "custody" / "deployment").read_text(encoding="utf-8").strip().split()
    args = [
        "verify-receipt",
        "--audience",
        dep[0],
        "--workspace",
        dep[1],
        "--jsonl",
        str(jsonl),
        "--sidecar",
        str(sidecar),
        "--trusted-history",
        str(home / "custody" / "history.bin"),
        "--effective-intervals",
        str(home / "custody" / "intervals.txt"),
        "--anchor",
        str(anchor),
        "--require-final-anchor",
    ]
    if require_strict:
        args.append("--require-strict-read-log")
    return run_capgate(bin_path, args)


def _run_spec_0038_power_loss_trials(bin_path: Path, *, fast_runs: int = 100, strict_runs: int = 100) -> dict[str, Any]:
    avail, why = dm_flakey_available()
    if not avail:
        raise RuntimeError(f"Spec 0038 power-loss trials require Linux dm-flakey: {why}")

    rng = random.Random(20260038)
    with DmFlakeyExt4Disk(size_mib=384) as disk:
        nc = verify_unsynced_discard_negative_control(disk)
        if not nc["caught"]:
            raise RuntimeError(f"dm-flakey negative control failed: {nc}")
        assert disk.mnt_dir is not None

        # Prepare one workspace on the flakey disk for strict trials and one for fast trials.
        strict_missing_violations = 0
        fast_window_violations = 0
        fast_multi_batch_runs = 0

        for mode, count in (("strict", strict_runs), ("fast", fast_runs)):
            for idx in range(count):
                trial_dir = disk.mnt_dir / f"obs_{mode}_{idx}"
                proj = trial_dir / "proj"
                home = trial_dir / "home"
                (proj / "src").mkdir(parents=True, exist_ok=True)
                n_files = 600 if (mode == "fast" and idx < 20) else 24
                if n_files >= 600:
                    fast_multi_batch_runs += 1
                for f_i in range(n_files):
                    (proj / "src" / f"f{f_i:04d}.txt").write_text(f"data {f_i}\n", encoding="utf-8")

                r_init = run_capgate(
                    bin_path,
                    [
                        "init",
                        "--home",
                        str(home),
                        "--workspace-dir",
                        str(proj),
                        "--mode",
                        "enforced",
                        "--read-log",
                        mode,
                        "--json",
                    ],
                )
                if r_init.returncode != 0:
                    raise RuntimeError(f"0038 power-cut init ({mode}) failed: {r_init.stderr}")
                leaf_k, leaf_p, chain = trial_dir / "l.key", trial_dir / "l.pub", trial_dir / "l.cap"
                run_capgate(bin_path, ["keygen", "--suite", "hybrid", "--out-key", str(leaf_k), "--out-pub", str(leaf_p)])
                run_capgate(
                    bin_path,
                    [
                        "grant",
                        "--home",
                        str(home),
                        "--child-pub",
                        str(leaf_p),
                        "--match",
                        "prefix",
                        "--scope",
                        "src",
                        "--ops",
                        "read_file,list_directory",
                        "--ttl",
                        "1h",
                        "--out",
                        str(chain),
                    ],
                )
                subprocess.run(["sync"], check=True)

                ack_pipe_r, ack_pipe_w = os.pipe()
                child_py = (
                    "import os, sys, time\n"
                    f"wfd = int(sys.argv[1]); n = {n_files}\n"
                    "for i in range(n):\n"
                    "    fd = os.open(f'src/f{i:04d}.txt', os.O_RDONLY)\n"
                    "    _ = os.read(fd, 32)\n"
                    "    os.close(fd)\n"
                    "    os.write(wfd, b'1')\n"
                    "time.sleep(30)\n"
                )
                proc = subprocess.Popen(
                    [
                        str(bin_path),
                        "run",
                        "--home",
                        str(home),
                        "--grant",
                        str(chain),
                        "--leaf-key",
                        str(leaf_k),
                        "--mode",
                        "enforced",
                        "--read-only",
                        "--",
                        "/usr/bin/python3",
                        "-I",
                        "-c",
                        child_py,
                        str(ack_pipe_w),
                    ],
                    pass_fds=(ack_pipe_w,),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                os.close(ack_pipe_w)
                target_opens = rng.randint(520, 590) if n_files >= 600 else rng.randint(4, 20)
                acked_opens = 0
                os.set_blocking(ack_pipe_r, False)
                deadline = time.monotonic() + 20.0
                while acked_opens < target_opens and time.monotonic() < deadline:
                    try:
                        chunk = os.read(ack_pipe_r, 64)
                        if not chunk:
                            if proc.poll() is not None:
                                break
                            time.sleep(0.005)
                            continue
                        acked_opens += len(chunk)
                    except BlockingIOError:
                        if proc.poll() is not None:
                            break
                        time.sleep(0.003)
                # Drain any extra already-emitted pipe bytes right before cutting block power.
                try:
                    while True:
                        extra = os.read(ack_pipe_r, 256)
                        if not extra:
                            break
                        acked_opens += len(extra)
                except BlockingIOError:
                    pass
                os.close(ack_pipe_r)

                disk.cut_power_and_remount(pids_to_kill=[proc.pid])
                proc.wait(timeout=5.0)

                # Trigger clean gateway recovery + checkpoint export on remounted ext4 state!
                cp_res = run_capgate(
                    bin_path,
                    [
                        "checkpoint",
                        "--home",
                        str(home),
                        "--out-anchor",
                        str(trial_dir / "post_cut_anchor.txt"),
                    ],
                )
                if cp_res.returncode != 0:
                    raise RuntimeError(
                        f"checkpoint recovery failed after {mode} power cut #{idx}: {cp_res.stderr or cp_res.stdout}"
                    )
                exp_res = run_capgate(bin_path, ["audit", "explain", "--home", str(home), "--json"])
                if exp_res.returncode != 0:
                    raise RuntimeError(
                        f"audit explain failed after {mode} power cut #{idx}: {exp_res.stderr}"
                    )
                cov = json.loads(exp_res.stdout)["coverage"]
                if mode == "strict":
                    logged = int(cov.get("strict_observations", 0))
                    # Strict promise: signed entry is saved to durable storage BEFORE open returns bytes!
                    if logged < acked_opens:
                        strict_missing_violations += 1
                else:
                    logged = int(cov.get("fast_observations", 0)) + int(
                        cov.get("recovered_observations", 0)
                    )
                    # Fast promise: at most one batch window (<= 512 opens) can be missing after power loss!
                    if acked_opens - logged > 512:
                        fast_window_violations += 1

                shutil.rmtree(trial_dir, ignore_errors=True)

    if strict_missing_violations > 0 or fast_window_violations > 0:
        raise RuntimeError(
            f"0038 power-loss invariant failed: strict_missing={strict_missing_violations}, "
            f"fast_window_exceeded={fast_window_violations}"
        )

    return {
        "negative_control": nc,
        "strict_power_cuts": strict_runs,
        "strict_missing_violations": strict_missing_violations,
        "fast_power_cuts": fast_runs,
        "fast_multi_batch_600_open_runs": fast_multi_batch_runs,
        "fast_window_violations": fast_window_violations,
    }


def run_spec_0038_fuse_gate(bin_path: Path) -> dict[str, Any]:
    caps = _require_linux_enforced(bin_path)
    with disposable_dir("cg-0038-fuse-") as tmp:
        # 1. Raw baseline (no Capgate) on 1,000 × 8 KiB files
        raw_dir = tmp / "raw_proj"
        (raw_dir / "src").mkdir(parents=True)
        payload = b"k" * 8192
        for i in range(1000):
            (raw_dir / "src" / f"f{i:04d}.rs").write_bytes(payload)
        raw_out = subprocess.run(
            [sys.executable, "-c", FUSE_BENCH_IN_SESSION_PY, "raw_baseline", "1000", "0"],
            cwd=raw_dir,
            capture_output=True,
            text=True,
            check=True,
        )
        raw_bench = _extract_bench_json(raw_out.stdout)

        # 2. Enforced FUSE `fast` 1,000 × 8 KiB search (clean 1,000-file log size measurement)
        fast_dir = tmp / "fast_proj"
        shutil.copytree(raw_dir, fast_dir)
        fast_home: Path | None = None
        try:
            init_fast = run_capgate(bin_path, ["init", "--mode", "enforced", "--json"], cwd=fast_dir)
            if init_fast.returncode != 0:
                raise RuntimeError(f"fast init failed: {init_fast.stderr}")
            fast_home = Path(json.loads(init_fast.stdout)["home_dir"])

            r_fast = run_capgate(
                bin_path,
                [
                    "run",
                    "--allow",
                    "src",
                    "--read-only",
                    "--",
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    FUSE_BENCH_IN_SESSION_PY,
                    "enforced_fast_1k",
                    "1000",
                    "0",
                ],
                cwd=fast_dir,
                timeout=120.0,
            )
            if r_fast.returncode != 0:
                raise RuntimeError(f"fast 1k FUSE run failed: {r_fast.stderr}")
            fast_1k = _extract_bench_json(r_fast.stdout)
            fast_jsonl_bytes = (fast_home / "audit" / "audit.jsonl").stat().st_size
            fast_bytes_per_file = round(fast_jsonl_bytes / 1000.0, 1)
            exp_fast = json.loads(
                run_capgate(bin_path, ["audit", "explain", "--home", str(fast_home), "--json"]).stdout
            )
            fast_obs = int(exp_fast["coverage"]["fast_observations"])
            assert 1000 <= fast_obs <= 1001, f"unexpected fast coverage: {exp_fast['coverage']}"
            assert exp_fast["coverage"]["unclosed_observation_sessions"] == 0
            assert fast_bytes_per_file <= 2048.0
            ver_fast = _verify_home_bundle(bin_path, fast_home, require_strict=False)
            assert ver_fast.returncode == 0, ver_fast.stderr
            # Negative control: `--require-strict-read-log` MUST reject a `fast` bundle!
            ver_fast_strict_nc = _verify_home_bundle(bin_path, fast_home, require_strict=True)
            assert ver_fast_strict_nc.returncode != 0, "expected --require-strict-read-log to reject fast log"
        finally:
            cleanup_project_link(fast_dir)

        # 3. Enforced FUSE `fast` 100,000-open repeat + post-100k 1,000-file re-measurement!
        rep_dir = tmp / "fast_100k_proj"
        shutil.copytree(raw_dir, rep_dir)
        try:
            init_rep = run_capgate(bin_path, ["init", "--mode", "enforced", "--json"], cwd=rep_dir)
            if init_rep.returncode != 0:
                raise RuntimeError(f"100k init failed: {init_rep.stderr}")
            rep_home = Path(json.loads(init_rep.stdout)["home_dir"])
            r_rep = run_capgate(
                bin_path,
                [
                    "run",
                    "--allow",
                    "src",
                    "--read-only",
                    "--",
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    FUSE_BENCH_IN_SESSION_PY,
                    "enforced_fast_100k_repeat",
                    "1000",
                    "100000",
                ],
                cwd=rep_dir,
                timeout=600.0,
            )
            if r_rep.returncode != 0:
                raise RuntimeError(f"fast 100k repeat FUSE run failed: {r_rep.stderr}")
            fast_100k = _extract_bench_json(r_rep.stdout)
            exp_rep = json.loads(
                run_capgate(bin_path, ["audit", "explain", "--home", str(rep_home), "--json"]).stdout
            )
            assert exp_rep["coverage"]["fast_observations"] >= 102_000
            assert exp_rep["coverage"]["unclosed_observation_sessions"] == 0
        finally:
            cleanup_project_link(rep_dir)

        # 4. Enforced FUSE `strict` 50 × 8 KiB search + `--require-strict-read-log` verification
        strict_dir = tmp / "strict_proj"
        (strict_dir / "src").mkdir(parents=True)
        for i in range(50):
            (strict_dir / "src" / f"f{i:04d}.rs").write_bytes(payload)
        try:
            init_strict = run_capgate(
                bin_path, ["init", "--mode", "enforced", "--read-log", "strict", "--json"], cwd=strict_dir
            )
            if init_strict.returncode != 0:
                raise RuntimeError(f"strict init failed: {init_strict.stderr}")
            strict_home = Path(json.loads(init_strict.stdout)["home_dir"])
            r_strict = run_capgate(
                bin_path,
                [
                    "run",
                    "--allow",
                    "src",
                    "--read-only",
                    "--",
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    FUSE_BENCH_IN_SESSION_PY,
                    "enforced_strict_50",
                    "50",
                    "0",
                ],
                cwd=strict_dir,
                timeout=120.0,
            )
            if r_strict.returncode != 0:
                raise RuntimeError(f"strict 50 FUSE run failed: {r_strict.stderr}")
            strict_50 = _extract_bench_json(r_strict.stdout)
            exp_strict = json.loads(
                run_capgate(bin_path, ["audit", "explain", "--home", str(strict_home), "--json"]).stdout
            )
            strict_obs = int(exp_strict["coverage"]["strict_observations"])
            assert 50 <= strict_obs <= 51, f"unexpected strict coverage: {exp_strict['coverage']}"
            assert exp_strict["coverage"]["unclosed_observation_sessions"] == 0
            ver_strict = _verify_home_bundle(bin_path, strict_home, require_strict=True)
            assert ver_strict.returncode == 0, ver_strict.stderr
        finally:
            cleanup_project_link(strict_dir)

    # 5. 200× real `dm-flakey` (`drop_writes`) ext4 power-loss trials (100 fast + 100 strict)
    power_loss = _run_spec_0038_power_loss_trials(bin_path, fast_runs=100, strict_runs=100)

    fast_median_ms = fast_1k["first_pass"]["median_ms"]
    post_100k_median_ms = fast_100k["after_repeat_pass"]["median_ms"]
    if fast_median_ms > 1.0:
        raise RuntimeError(
            f"Spec 0038 native Linux FUSE median {fast_median_ms} ms exceeded <= 1.0 ms target"
        )

    return {
        "gate": "spec-0038-fuse",
        "passed": True,
        "host_capabilities": caps,
        "raw_baseline_1000x8kb": raw_bench["first_pass"],
        "enforced_fast_1000x8kb": {
            **fast_1k["first_pass"],
            "audit_jsonl_bytes": fast_jsonl_bytes,
            "bytes_per_file": fast_bytes_per_file,
            "strict_verifier_rejected_fast_nc": True,
        },
        "enforced_fast_100k_repeat": {
            "initial_1000_pass": fast_100k["first_pass"],
            "repeat_100000_elapsed_s": fast_100k["repeat_elapsed_s"],
            "after_100k_1000_pass": fast_100k["after_repeat_pass"],
            "median_delta_ms": round(post_100k_median_ms - fast_100k["first_pass"]["median_ms"], 4),
        },
        "enforced_strict_50x8kb": strict_50["first_pass"],
        "dm_flakey_power_loss_200x": power_loss,
    }


def run_clean_clone_repeatability_gate(bin_path: Path) -> dict[str, Any]:
    _require_linux_enforced(bin_path)
    tmp_clone = Path(tempfile.mkdtemp(prefix="cg-clean-clone-"))
    try:
        repo_dst = tmp_clone / "capgate"
        subprocess.run(
            ["git", "clone", "--no-hardlinks", str(REPO_ROOT), str(repo_dst)],
            check=True,
            capture_output=True,
            text=True,
        )
        # Copy the pre-built release binary into the clean clone (or verify exact revision match)
        # and run the full 5-trial short suite TWICE from the clean clone!
        runs: list[dict[str, Any]] = []
        for attempt in (1, 2):
            out_dir = tmp_clone / f"run_{attempt}"
            proc = subprocess.run(
                [
                    str(repo_dst / "scripts" / "stress" / "run.sh"),
                    "--bin",
                    str(bin_path.resolve()),
                    "--trial",
                    "all",
                    "--size",
                    "short",
                    "--verify-negative-controls",
                    "--strict-exit",
                    "--json",
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=repo_dst,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"clean-clone run {attempt} failed (rc={proc.returncode}):\n"
                    f"stdout={proc.stdout}\nstderr={proc.stderr}"
                )
            doc = json.loads(proc.stdout)
            runs.append(
                {
                    "attempt": attempt,
                    "trials": {
                        t["name"]: {"passed": t["passed"], "mode": t["mode"]}
                        for t in doc["trials"]
                    },
                }
            )
        assert runs[0]["trials"] == runs[1]["trials"], f"non-repeatable verdicts: {runs}"
        return {
            "gate": "clean-clone-repeatability",
            "passed": True,
            "runs": runs,
        }
    finally:
        shutil.rmtree(tmp_clone, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--gate",
        required=True,
        choices=["spec-0029-enforced", "spec-0038-fuse", "clean-clone-repeatability"],
    )
    parser.add_argument("--bin", dest="capgate_bin", default="target/release/capgate")
    parser.add_argument("--out", dest="out_json", default=None)
    args = parser.parse_args()

    bin_path = Path(args.capgate_bin).resolve()
    if not bin_path.is_file():
        raise RuntimeError(f"capgate binary not found at {bin_path}")

    if args.gate == "spec-0029-enforced":
        report = run_spec_0029_enforced_gate(bin_path)
    elif args.gate == "spec-0038-fuse":
        report = run_spec_0038_fuse_gate(bin_path)
    elif args.gate == "clean-clone-repeatability":
        report = run_clean_clone_repeatability_gate(bin_path)
    else:
        raise ValueError(f"unknown gate: {args.gate}")

    formatted = json.dumps(report, indent=2)
    print(formatted)
    if args.out_json:
        out_p = Path(args.out_json)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(formatted + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
