#!/usr/bin/env python3
"""Measure 100-command sequential streaming UI mediation latency on a clean archive of HEAD (Spec 0025 §3.2)."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

BENCH_TEST = r'''
mod common;

use capgate_cua_stress_test::{
    CapgateWireGate, MASK_ROUTINE_WORKER, MediationMode, NAMESPACE_UI_ELEMENT_BROKER,
};
use capgate_protocol::{DecisionKind, ExecOutcome, MatchMode, QuotaLimit, ResourceScope, SuiteId};
use capgate_sdk::{GrantV2Params, KeyPair, mint_root_grant_v2};
use common::{LiveCuaGateway, standard_support_elements};
use std::time::Instant;

const MAX_ROUNDS: u32 = 3;
const P50_BUDGET_US: u64 = 20_000;
const P95_BUDGET_US: u64 = 40_000;

/// Time 100 commands against a fresh gateway. Every round requires each command
/// to succeed and nothing to leak. Only the timing may be measured again.
fn measure_round(round: u32) -> (u64, u64) {
    let (socket_path, db_path, root_dir, samples_us) = {
        let mut env = LiveCuaGateway::start("bench", standard_support_elements());
        assert!(env.now >= env.valid_from && env.now < env.valid_until);
        let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).expect("leaf");
        let chain = mint_root_grant_v2(
            &env.root_key,
            &leaf.public_key(),
            env.epoch.policy().deployment.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_UI_ELEMENT_BROKER,
                scope: ResourceScope::parse_resource(
                    MatchMode::PrefixSubtree,
                    "com.browser.app/support.acme.internal",
                )
                .expect("scope"),
                excludes: vec![],
                quotas: vec![
                    QuotaLimit::new(0, 1, 200).expect("q0"),
                    QuotaLimit::new(1, 64, 4096).expect("q1"),
                ],
                mask: MASK_ROUTINE_WORKER,
                can_delegate: false,
                not_before: env.now - 60,
                exp: env.now + 1800,
            },
        )
        .expect("mint chain");
        let mut gate = CapgateWireGate::connect(
            MediationMode::Cooperative,
            &env.socket_path,
            &env.gw_pub,
            &leaf,
            chain,
            env.app.clone(),
        )
        .expect("connect");

        // Warm up 5 commands so SQLite WAL pages & caches are hot.
        for _ in 0..5 {
            let out = gate.dispatch_line("focus #2", env.now).expect("warmup");
            assert_eq!((out.decision, out.outcome), (DecisionKind::Allow, Some(ExecOutcome::Succeeded)));
        }

        let mut samples_us = Vec::with_capacity(100);
        for i in 0..100u32 {
            let cmd = if i % 2 == 0 { "focus #2" } else { r#"type #2 "a""# };
            let t0 = Instant::now();
            let out = gate.dispatch_line(cmd, env.now).expect("streamed cmd");
            let dt = t0.elapsed().as_micros() as u64;
            assert_eq!((out.decision, out.outcome), (DecisionKind::Allow, Some(ExecOutcome::Succeeded)));
            samples_us.push(dt);
        }
        let _ = env.stop_and_take_gateway();
        (env.socket_path.clone(), env.db_path.clone(), env.root_dir.clone(), samples_us)
    };

    // Confirm zero leaked sockets, databases, or temp directories after Drop.
    assert!(!socket_path.exists(), "socket leaked after Drop: {}", socket_path.display());
    assert!(!db_path.exists(), "sqlite db leaked after Drop: {}", db_path.display());
    assert!(!root_dir.exists(), "temp dir leaked after Drop: {}", root_dir.display());

    let mut sorted = samples_us;
    sorted.sort_unstable();
    let p50_us = sorted[49];
    let p95_us = sorted[94];
    let max_us = sorted[99];
    eprintln!(
        "cua_streaming_100 round={round}: p50_us={p50_us} ({:.2} ms) p95_us={p95_us} ({:.2} ms) max_us={max_us} ({:.2} ms)",
        p50_us as f64 / 1000.0,
        p95_us as f64 / 1000.0,
        max_us as f64 / 1000.0,
    );
    (p50_us, p95_us)
}

#[test]
#[ignore = "release benchmark, run alone with --ignored --nocapture"]
fn cua_streaming_latency_bench() {
    let require_bounded = std::env::var("CAPGATE_REQUIRE_BOUNDED").as_deref() == Ok("1");
    // A shared runner can stall for a moment. One round must meet both budgets
    // by itself, so code that is always too slow still fails every round.
    for round in 1..=MAX_ROUNDS {
        let (p50_us, p95_us) = measure_round(round);
        if !require_bounded || (p50_us < P50_BUDGET_US && p95_us < P95_BUDGET_US) {
            return;
        }
        eprintln!("round {round} missed the p50 < 20 ms and p95 < 40 ms budgets");
    }
    panic!("all {MAX_ROUNDS} rounds missed the p50 < 20 ms and p95 < 40 ms budgets");
}
'''


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", nargs="?", default="HEAD")
    parser.add_argument(
        "--require-bounded",
        action="store_true",
        help="fail unless one of up to 3 rounds of 100 commands has p50 < 20 ms and p95 < 40 ms",
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        tree = Path(directory)
        archive = subprocess.check_output(
            ["git", "archive", "--format=tar", args.revision], cwd=ROOT
        )
        subprocess.run(["tar", "-xf", "-"], cwd=tree, input=archive, check=True)
        bench_file = tree / "integrations/cua/tests/streaming_latency_bench.rs"
        bench_file.write_text(BENCH_TEST)
        subprocess.run(
            [
                "cargo",
                "test",
                "--manifest-path",
                "integrations/cua/Cargo.toml",
                "--locked",
                "--release",
                "--test",
                "streaming_latency_bench",
                "--",
                "--ignored",
                "--exact",
                "cua_streaming_latency_bench",
                "--nocapture",
                "--test-threads=1",
            ],
            cwd=tree,
            check=True,
            env={**os.environ, "CAPGATE_REQUIRE_BOUNDED": str(int(args.require_bounded))},
        )


if __name__ == "__main__":
    main()
