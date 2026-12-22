"""Measure O(tail) checkpoint-snapshot SQLite reopen scaling on 1,000 vs 10,000 records."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

BENCH_TEST = r'''
#[test]
#[ignore = "release benchmark, run alone with --ignored --nocapture"]
fn checkpoint_snapshot_reopen_bench() {
    use capgate_crypto::KeyPair;
    use capgate_protocol::{
        CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, EnforcementMode,
        MatchMode, NAMESPACE_FILESYSTEM, ObjectId, ProfileId, QuotaLimit, ResourceScope,
        SCHEMA_VERSION_V2, SuiteId, TypedToolCall,
    };
    use capgate_runtime::{
        AnchoredClock, EvaluatorBackend, Gateway, StateStore, WorkspaceExecutor,
    };
    use capgate_sdk::{GrantV2Params, Provisioning, mint_root_grant_v2, sign_typed_action};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    let require_bounded = std::env::var("CAPGATE_REQUIRE_BOUNDED").as_deref() == Ok("1");
    let mut results = Vec::new();
    for total_target in [1_000u64, 10_000u64] {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let dir = std::env::temp_dir().join(format!(
            "cg-cp-bench-{total_target}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/f.txt"), b"x").unwrap();

        let dep = Deployment {
            audience: CanonicalName::parse("bench-cp").unwrap(),
            workspace: ObjectId::from_bytes([0x5a; 16]).unwrap(),
        };
        let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let gw_key = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let epoch = Provisioning {
            deployment: dep.clone(),
            profile: ProfileId::Ed25519Compat,
            mode: EnforcementMode::Cooperative,
            epoch: 1,
            ttl_limit: 7200,
            skew: 30,
            root: root.public_key(),
            gateway: gw_key.public_key(),
            valid_from: now - 300,
            valid_until: now + 7200,
        }
        .build_with_schema(SCHEMA_VERSION_V2)
        .unwrap();

        let db = dir.join("state.db");
        let store = StateStore::provision_with_window(&db, &epoch, &ws, now - 300, now + 7200)
            .unwrap();
        let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gw_key,
            exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let chain_bytes = mint_root_grant_v2(
            &root,
            &leaf.public_key(),
            dep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
                excludes: vec![],
                quotas: vec![QuotaLimit::new(0, 10, 100_000).unwrap()],
                mask: 7,
                can_delegate: false,
                not_before: now - 60,
                exp: now + 6000,
            },
        )
        .unwrap();
        let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();
        let target_scope = ResourceScope::parse_fs(MatchMode::Exact, "src/f.txt").unwrap();

        let pre_cp_target = total_target - 50;
        let mut seq = 0u64;
        while gw.store().current_log_index().unwrap() + 1 < pre_cp_target {
            seq += 1;
            let call_now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            let sub = sign_typed_action(
                &chain,
                &leaf,
                epoch.policy(),
                seq,
                call_now,
                TypedToolCall::new_with_schema(
                    SCHEMA_VERSION_V2,
                    CallOperation::ReadFile,
                    target_scope,
                    None,
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(gw.submit_action(&sub).unwrap().decision.decision, DecisionKind::Allow);
        }
        let (cp_idx, _) = gw.append_checkpoint().unwrap();
        // Append an exact 50-record uncheckpointed tail (16 Allow * 3 = 48 + 2 Deny = 50).
        for _ in 0..16 {
            seq += 1;
            let call_now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            let sub = sign_typed_action(
                &chain,
                &leaf,
                epoch.policy(),
                seq,
                call_now,
                TypedToolCall::new_with_schema(
                    SCHEMA_VERSION_V2,
                    CallOperation::ReadFile,
                    target_scope,
                    None,
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(gw.submit_action(&sub).unwrap().decision.decision, DecisionKind::Allow);
        }
        let out_scope = ResourceScope::parse_fs(MatchMode::Exact, "other/x").unwrap();
        for _ in 0..2 {
            let call_now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            let deny_sub = sign_typed_action(
                &chain,
                &leaf,
                epoch.policy(),
                seq + 1,
                call_now,
                TypedToolCall::new_with_schema(
                    SCHEMA_VERSION_V2,
                    CallOperation::ReadFile,
                    out_scope,
                    None,
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(gw.submit_action(&deny_sub).unwrap().decision.decision, DecisionKind::Deny);
        }
        let total_records = gw.store().current_log_index().unwrap();
        assert_eq!(total_records - cp_idx, 50);
        drop(gw);

        let t_snap = Instant::now();
        let s_snap = StateStore::open_existing(&db, &dep).unwrap();
        let snap_us = t_snap.elapsed().as_micros();
        let snap_replayed = s_snap.last_open_replayed_records();
        let snap_head = s_snap.current_log_index().unwrap();
        let snap_seq = s_snap.next_seq_for_stream(&chain_bytes, &capgate_crypto::key_id(&leaf.public_key())).unwrap();
        drop(s_snap);

        let t_gen = Instant::now();
        let s_gen = StateStore::open_full_genesis(&db, &dep).unwrap();
        let gen_us = t_gen.elapsed().as_micros();
        let gen_replayed = s_gen.last_open_replayed_records();
        let gen_head = s_gen.current_log_index().unwrap();
        let gen_seq = s_gen.next_seq_for_stream(&chain_bytes, &capgate_crypto::key_id(&leaf.public_key())).unwrap();
        drop(s_gen);

        assert_eq!(snap_head, gen_head);
        assert_eq!(snap_seq, gen_seq);
        assert_eq!(snap_replayed, 50);
        assert_eq!(gen_replayed, total_records);
        eprintln!(
            "total_records={total_records} checkpoint_idx={cp_idx} tail=50 \
             snap_reopen_us={snap_us} snap_replayed={snap_replayed} \
             genesis_reopen_us={gen_us} genesis_replayed={gen_replayed}"
        );
        results.push((total_records, snap_us, gen_us, snap_replayed));
        let _ = std::fs::remove_dir_all(&dir);
    }

    if require_bounded {
        let (_, snap_1k, _, rep_1k) = results[0];
        let (_, snap_10k, gen_10k, rep_10k) = results[1];
        assert_eq!((rep_1k, rep_10k), (50, 50), "tail replay must stay O(tail)");
        assert!(
            snap_10k * 4 < gen_10k,
            "snapshot reopen at 10k ({snap_10k}us) must be >4x faster than full genesis ({gen_10k}us)"
        );
        assert!(
            snap_10k <= snap_1k.max(1000) * 5,
            "snapshot reopen must stay bounded between 1k ({snap_1k}us) and 10k ({snap_10k}us)"
        );
    }
}
'''


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", nargs="?", default="HEAD")
    parser.add_argument(
        "--require-bounded",
        action="store_true",
        help="fail if snapshot reopen work or latency scales linearly with total history",
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        tree = Path(directory)
        archive = subprocess.check_output(
            ["git", "archive", "--format=tar", args.revision], cwd=ROOT
        )
        subprocess.run(["tar", "-xf", "-"], cwd=tree, input=archive, check=True)
        bench_file = tree / "crates/capgate-cli/tests/checkpoint_reopen_bench.rs"
        bench_file.write_text(BENCH_TEST)
        subprocess.run(
            [
                "cargo",
                "test",
                "--locked",
                "--release",
                "-p",
                "capgate-cli",
                "--test",
                "checkpoint_reopen_bench",
                "--",
                "--ignored",
                "--exact",
                "checkpoint_snapshot_reopen_bench",
                "--nocapture",
                "--test-threads=1",
            ],
            cwd=tree,
            check=True,
            env={**os.environ, "CAPGATE_REQUIRE_BOUNDED": str(int(args.require_bounded))},
        )


if __name__ == "__main__":
    main()
