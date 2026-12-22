#!/usr/bin/env python3
"""Unified CLI entrypoint for Capgate everyday work stress tests (Spec 0032)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

# Ensure sibling modules resolve cleanly regardless of working directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (
    TrialOutcome,
    capture_environment,
    find_capgate_bin,
    render_table,
)
import trial_blind_investigation
import trial_constant_breakage
import trial_crowd
import trial_everyday_work
import trial_hostile_agent

TRIAL_ORDER = [
    "everyday-work",
    "hostile-agent",
    "constant-breakage",
    "crowd",
    "blind-investigation",
]


def _run_one(
    name: str,
    bin_path: Path,
    *,
    size: str,
    seed: int,
    offline_only: bool,
    verify_negative_controls: bool,
    bundle_dir: Path | None,
) -> TrialOutcome:
    if name == "everyday-work":
        return trial_everyday_work.run_trial(
            bin_path,
            size=size,
            seed=seed,
            offline_only=offline_only,
            verify_negative_controls=verify_negative_controls,
        )
    if name == "hostile-agent":
        return trial_hostile_agent.run_trial(
            bin_path,
            size=size,
            seed=seed,
            verify_negative_controls=verify_negative_controls,
        )
    if name == "constant-breakage":
        return trial_constant_breakage.run_trial(
            bin_path,
            size=size,
            seed=seed,
            verify_negative_controls=verify_negative_controls,
        )
    if name == "crowd":
        return trial_crowd.run_trial(
            bin_path,
            size=size,
            seed=seed,
            verify_negative_controls=verify_negative_controls,
        )
    if name == "blind-investigation":
        return trial_blind_investigation.run_trial(
            bin_path,
            size=size,
            seed=seed,
            bundle_out_dir=bundle_dir,
            verify_negative_controls=verify_negative_controls,
        )
    raise ValueError(f"unknown trial: {name}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Capgate everyday work stress trials against the real compiled CLI."
    )
    parser.add_argument(
        "--trial",
        choices=[*TRIAL_ORDER, "all"],
        default="all",
        help="Which trial to run (default: all).",
    )
    parser.add_argument(
        "--size",
        choices=["short", "full"],
        default="short",
        help="Trial size: 'short' (~1 min/trial for PRs) or 'full' (release scale).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=20261222,
        help="Deterministic random seed recorded in output metadata.",
    )
    parser.add_argument(
        "--bin",
        dest="capgate_bin",
        default=None,
        help="Path to compiled capgate binary (defaults to CAPGATE_BIN or target/{release,debug}/capgate).",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Optional directory to write JSON results and blind-investigation bundles.",
    )
    parser.add_argument(
        "--offline-only",
        action="store_true",
        help="Use offline fixtures for everyday-work even when --size full is passed.",
    )
    parser.add_argument(
        "--verify-negative-controls",
        action="store_true",
        help="Also verify negative controls proving each trial catches deliberately broken guarantees.",
    )
    parser.add_argument(
        "--strict-exit",
        action="store_true",
        help="Exit non-zero if any selected trial fails (default exits non-zero only on runner crash or failed negative control).",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit full structured JSON report to stdout.",
    )
    args = parser.parse_args(argv)

    bin_path = find_capgate_bin(args.capgate_bin)
    env_meta = capture_environment(bin_path, args.seed, args.size)
    out_dir = Path(args.out_dir).resolve() if args.out_dir else None
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)

    selected = TRIAL_ORDER if args.trial == "all" else [args.trial]
    outcomes: list[TrialOutcome] = []
    timings: dict[str, float] = {}

    for name in selected:
        t0 = time.perf_counter()
        bundle_dir = (out_dir / "blind_bundles") if (out_dir and name == "blind-investigation") else None
        outcome = _run_one(
            name,
            bin_path,
            size=args.size,
            seed=args.seed,
            offline_only=args.offline_only,
            verify_negative_controls=args.verify_negative_controls,
            bundle_dir=bundle_dir,
        )
        timings[name] = round(time.perf_counter() - t0, 2)
        outcomes.append(outcome)

    report: dict[str, Any] = {
        "environment": env_meta,
        "timings_sec": timings,
        "trials": [
            {
                "name": o.name,
                "passed": o.passed,
                "mode": o.mode,
                "summary": o.summary,
                "table": o.table,
                "details": o.details,
                "negative_controls": o.negative_controls,
            }
            for o in outcomes
        ],
    }

    if out_dir is not None:
        (out_dir / "stress_report.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Capgate Stress Runner | rev={env_meta['revision'][:10]} "
            f"| os={env_meta['os']}/{env_meta['arch']} | mode={env_meta['host_mode']} "
            f"| size={args.size} | seed={args.seed}"
        )
        print()
        for o in outcomes:
            mark = "PASS" if o.passed else "FAIL"
            print(f"=== Trial: {o.name} [{mark}] ({timings[o.name]}s) ===")
            print(o.table)
            print(f"Summary: {o.summary}")
            if o.negative_controls:
                for nc in o.negative_controls:
                    nc_mark = "CAUGHT" if nc["caught"] else "MISSED"
                    print(f"  [negative-control:{nc_mark}] {nc['name']}")
            print()

        score_rows = [
            [o.name, o.mode, "PASS" if o.passed else "FAIL", f"{timings[o.name]}s", o.summary]
            for o in outcomes
        ]
        print("=== Overall Scorecard ===")
        print(render_table(["trial", "mode", "verdict", "elapsed", "summary"], score_rows))

    neg_failed = any(
        not nc["caught"] for o in outcomes for nc in o.negative_controls
    )
    if neg_failed:
        return 2
    if args.strict_exit and any(not o.passed for o in outcomes):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
