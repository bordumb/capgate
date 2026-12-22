//! Reopening from a signed snapshot gives the same state as a full replay.

use super::*;

fn sqlite_exec(db: &Path, sql: &str) {
    let script = r#"
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.executescript(sys.argv[2])
conn.commit()
conn.close()
"#;
    let out = run(Command::new("python3").args(["-c", script, db.to_str().unwrap(), sql])).unwrap();
    assert!(
        out.status.success(),
        "sqlite_exec failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn gate3_checkpoint_snapshot_reopen_parity_and_corruption_rejection() {
    let tmp = TempDir::new("gate3");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/item.txt"), b"snapshot-parity-bytes").unwrap();

    let deployment = make_deployment("snap-parity", 0x29);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_rev = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_api = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();

    let store = open_state(|| {
        StateStore::provision_with_window(&db_path, &epoch, &ws, now - 300, now + 7200)
    })
    .unwrap();
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        load_secret_key(&gw_key_path).unwrap(),
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    gw.register_adapter(Arc::new(MockMeteredAdapter::new(true)))
        .unwrap();

    let chain_bytes = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![],
            quotas: vec![QuotaLimit::new(0, 10, 5000).unwrap()],
            mask: 7,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 3000,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();
    let rev_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_rev.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 7,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 3000,
        },
    )
    .unwrap();
    let rev_chain = DelegationChain::decode_exact(&rev_chain_bytes).unwrap();
    let api_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_api.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NS_CUSTOM,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/jobs").unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 5, 50).unwrap(),
                QuotaLimit::new(1, 500, 5000).unwrap(),
            ],
            mask: 1,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 3000,
        },
    )
    .unwrap();
    let api_chain = DelegationChain::decode_exact(&api_chain_bytes).unwrap();

    // Seed pre-checkpoint history: 15 allows (45 records) + 1 Unknown attempt (3 records) + 1 revoke (1 record).
    let mut seq = 0u64;
    let mut first_sub_bytes = Vec::new();
    for _ in 0..15 {
        seq += 1;
        let sub = sign_typed_action(
            &chain,
            &leaf,
            epoch.policy(),
            seq,
            now,
            TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/item.txt").unwrap(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        if seq == 1 {
            first_sub_bytes = sub.clone();
        }
        assert_eq!(
            gw.submit_action(&sub).unwrap().decision.decision,
            DecisionKind::Allow
        );
    }
    let api_body = b"job-payload-before-cp";
    let api_dig = capgate_crypto::digest_slot(
        leaf_api.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        api_body,
    )
    .into_bytes();
    let api_sub = sign_typed_action(
        &api_chain,
        &leaf_api,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NS_CUSTOM,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "svc/jobs/1").unwrap(),
                None,
                api_dig,
                api_body.to_vec(),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let unknown_res = gw.submit_action(&api_sub).unwrap();
    assert_eq!(unknown_res.outcome, Some(ExecOutcome::Unknown));

    let rev_sub = sign_revoke_submission(&rev_chain_bytes, 0, &root, epoch.policy(), now).unwrap();
    assert_eq!(
        gw.submit_revoke(&rev_sub).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );

    // Explicit checkpoint persists signed snapshot!
    let (cp_idx, _) = gw.append_checkpoint().unwrap();

    // Append an uncheckpointed tail (1 Reconcile + 16 Allow * 3 + 1 Deny = 50 tail records!).
    let rec = gw.reconcile_attempt(unknown_res.auth_receipt_id).unwrap();
    assert!(matches!(rec, AdapterReconcileOutcome::Succeeded { .. }));
    for _ in 0..16 {
        seq += 1;
        let sub = sign_typed_action(
            &chain,
            &leaf,
            epoch.policy(),
            seq,
            now,
            TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/item.txt").unwrap(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            gw.submit_action(&sub).unwrap().decision.decision,
            DecisionKind::Allow
        );
    }
    let deny_sub = sign_typed_action(
        &rev_chain,
        &leaf_rev,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/item.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw.submit_action(&deny_sub).unwrap().decision.decision,
        DecisionKind::Deny
    );
    drop(gw);

    // Copy DB into two identical copies to compare `open_existing` vs `open_full_genesis`.
    let db_snap = tmp.path().join("snap.db");
    let db_gen = tmp.path().join("gen.db");
    fs::copy(&db_path, &db_snap).unwrap();
    fs::copy(&db_path, &db_gen).unwrap();

    let s_snap = open_state(|| StateStore::open_existing(&db_snap, &deployment)).unwrap();
    let s_gen = open_state(|| StateStore::open_full_genesis(&db_gen, &deployment)).unwrap();
    assert_eq!(
        s_snap.last_open_replayed_records(),
        50,
        "snapshot-accelerated open MUST replay only the 50 tail records"
    );
    assert_eq!(
        s_gen.last_open_replayed_records(),
        cp_idx + 50,
        "open_full_genesis MUST replay all records from genesis"
    );
    assert_eq!(
        s_snap.current_log_index().unwrap(),
        s_gen.current_log_index().unwrap()
    );
    assert_eq!(
        s_snap.clock_high_water().unwrap(),
        s_gen.clock_high_water().unwrap()
    );
    let leaf_kid = key_id(&leaf.public_key());
    assert_eq!(
        s_snap.next_seq_for_stream(&chain_bytes, &leaf_kid).unwrap(),
        s_gen.next_seq_for_stream(&chain_bytes, &leaf_kid).unwrap()
    );
    let root_kid = key_id(&root.public_key());
    let tk_fs =
        capgate_crypto::TombstoneKey::from_hop(&deployment, root_kid, chain.hops()[0].body());
    let tk_api =
        capgate_crypto::TombstoneKey::from_hop(&deployment, root_kid, api_chain.hops()[0].body());
    assert_eq!(
        s_snap.quota_usage(&tk_fs).unwrap(),
        s_gen.quota_usage(&tk_fs).unwrap()
    );
    assert_eq!(
        s_snap.quota_usage(&tk_api).unwrap(),
        s_gen.quota_usage(&tk_api).unwrap()
    );
    assert_eq!(
        s_snap.quota_usage(&tk_api).unwrap().settled,
        [1, api_body.len() as u64]
    );
    assert_eq!(s_snap.quota_usage(&tk_api).unwrap().reserved, [0, 0]);
    drop(s_snap);
    drop(s_gen);

    // Verify pre-checkpoint idempotent action retry resolves identically on snapshot-reopened gateway!
    {
        let cfg = GatewayConfig {
            state: &db_snap,
            workspace: &ws,
            deployment: deployment.clone(),
            gateway_key: &gw_key_path,
            exports: None,
        };
        let mut gw_s = open_state(|| cfg.open(load_secret_key)).unwrap();
        gw_s.finalize_checkpoint_or_halt().unwrap();
        let replay_res = gw_s.submit_action(&first_sub_bytes).unwrap();
        assert!(replay_res.replayed);
        assert_eq!(replay_res.outcome, Some(ExecOutcome::Succeeded));
    }

    // Verify CLI `--verify-from-genesis` on `capgate checkpoint` succeeds cleanly.
    let ws_hex = to_hex(deployment.workspace.as_bytes());
    let (ok, cp_out, cp_err) = run_cli(&[
        "checkpoint",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--state",
        db_gen.to_str().unwrap(),
        "--gateway-key",
        gw_key_path.to_str().unwrap(),
        "--workspace-dir",
        ws.to_str().unwrap(),
        "--verify-from-genesis",
    ]);
    assert!(
        ok,
        "checkpoint --verify-from-genesis failed: {cp_out} {cp_err}"
    );

    // Negative controls: 1-byte mutation of checkpoint_snapshots MUST fail StateStore::open_existing closed!
    let mutate_and_assert_rejected = |label: &str, sql: &str| {
        let bad_db = tmp.path().join(format!("bad-{label}.db"));
        fs::copy(&db_path, &bad_db).unwrap();
        sqlite_exec(&bad_db, sql);
        assert!(
            open_state(|| StateStore::open_existing(&bad_db, &deployment)).is_err(),
            "mutation '{label}' MUST fail StateStore::open_existing closed"
        );
    };

    mutate_and_assert_rejected(
        "snapshot-bytes-flip",
        "UPDATE checkpoint_snapshots SET snapshot_bytes = CAST((CASE WHEN hex(substr(snapshot_bytes, 1, 1)) = 'FF' THEN X'00' ELSE X'ff' END) || substr(snapshot_bytes, 2) AS BLOB);",
    );
    mutate_and_assert_rejected(
        "signature-flip",
        "UPDATE checkpoint_snapshots SET signature = CAST((CASE WHEN hex(substr(signature, 1, 1)) = 'FF' THEN X'00' ELSE X'ff' END) || substr(signature, 2) AS BLOB);",
    );
    mutate_and_assert_rejected(
        "head-hash-flip",
        "UPDATE checkpoint_snapshots SET head_record_hash = zeroblob(64);",
    );
    mutate_and_assert_rejected(
        "duplicate-row",
        "INSERT INTO checkpoint_snapshots SELECT checkpoint_log_index + 1, head_record_hash, policy_digest, snapshot_bytes, snapshot_sha512, signer_kid, signature FROM checkpoint_snapshots;",
    );
    mutate_and_assert_rejected("delete-tombstone", "DELETE FROM tombstones;");
    mutate_and_assert_rejected("decrement-stream", "UPDATE streams SET seq = 0;");
    mutate_and_assert_rejected(
        "tail-record-flip",
        "UPDATE log SET record_bytes = CAST(substr(record_bytes, 1, length(record_bytes) - 1) || (CASE WHEN hex(substr(record_bytes, length(record_bytes), 1)) = 'FF' THEN X'00' ELSE X'ff' END) AS BLOB) WHERE log_index = (SELECT MAX(log_index) FROM log);",
    );
}

#[test]
fn round2_pre_checkpoint_action_order_and_reconcile_rollback_tamper_rejected() {
    let tmp = TempDir::new("r2-tamper");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/a.txt"), b"hello-a").unwrap();

    let deployment = make_deployment("r2-tamper", 0x51);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_rev = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_api = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();
    open_state(|| StateStore::provision_with_window(&db_path, &epoch, &ws, now - 60, now + 3600))
        .unwrap();

    let chain_bytes = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 7,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 3000,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();
    let rev_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_rev.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 1,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 3000,
        },
    )
    .unwrap();
    let api_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_api.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NS_CUSTOM,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/jobs").unwrap(),
            excludes: vec![],
            quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
            mask: 1,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 3000,
        },
    )
    .unwrap();
    let api_chain = DelegationChain::decode_exact(&api_chain_bytes).unwrap();

    let first_sub = sign_typed_action(
        &chain,
        &leaf,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let rev_sub = sign_revoke_submission(&rev_chain_bytes, 0, &root, epoch.policy(), now).unwrap();
    let api_body = b"job-payload-1";
    let api_dig = capgate_crypto::digest_slot(
        leaf_api.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        api_body,
    )
    .into_bytes();
    let rec_sub = sign_typed_action(
        &api_chain,
        &leaf_api,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NS_CUSTOM,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "svc/jobs/1").unwrap(),
                None,
                api_dig,
                api_body.to_vec(),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();

    let mut gw = open_gw_with_custom_adapter(&db_path, &ws, &deployment, &gw_key_path, true);
    assert_eq!(
        gw.submit_action(&first_sub).unwrap().decision.decision,
        DecisionKind::Allow
    );
    assert_eq!(
        gw.submit_revoke(&rev_sub).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );
    let rec_res = gw.submit_action(&rec_sub).unwrap();
    assert_eq!(rec_res.outcome, Some(ExecOutcome::Unknown));
    let reconciled = gw.reconcile_attempt(rec_res.auth_receipt_id).unwrap();
    assert!(matches!(
        reconciled,
        AdapterReconcileOutcome::Succeeded { .. }
    ));
    gw.shutdown().unwrap();

    // (a) Tampered pre-checkpoint action_ids.auth_record MUST fail closed on duplicate retry!
    let db_a = tmp.path().join("tamper-action.db");
    fs::copy(&db_path, &db_a).unwrap();
    sqlite_exec(
        &db_a,
        "UPDATE action_ids SET auth_record = CAST(substr(auth_record, 1, length(auth_record) - 1) || (CASE WHEN hex(substr(auth_record, length(auth_record), 1)) = 'FF' THEN X'00' ELSE X'ff' END) AS BLOB);",
    );
    let mut gw_a = open_gw_with_custom_adapter(&db_a, &ws, &deployment, &gw_key_path, false);
    assert!(
        gw_a.submit_action(&first_sub).is_err(),
        "tampered pre-checkpoint action_ids.auth_record MUST fail closed"
    );

    // (b) Tampered pre-checkpoint order_ids.auth_record MUST fail closed on duplicate revoke retry!
    let db_b = tmp.path().join("tamper-order.db");
    fs::copy(&db_path, &db_b).unwrap();
    sqlite_exec(
        &db_b,
        "UPDATE order_ids SET auth_record = CAST(substr(order_ids.auth_record, 1, length(order_ids.auth_record) - 1) || (CASE WHEN hex(substr(order_ids.auth_record, length(order_ids.auth_record), 1)) = 'FF' THEN X'00' ELSE X'ff' END) AS BLOB);",
    );
    let mut gw_b = open_gw_with_custom_adapter(&db_b, &ws, &deployment, &gw_key_path, false);
    assert!(
        gw_b.submit_revoke(&rev_sub).is_err(),
        "tampered pre-checkpoint order_ids.auth_record MUST fail closed"
    );

    // (c) Reconcile rollback (`UPDATE attempt_log_refs SET reconcile_log_index = NULL`) MUST fail closed!
    let db_c = tmp.path().join("tamper-reconcile.db");
    fs::copy(&db_path, &db_c).unwrap();
    sqlite_exec(
        &db_c,
        "UPDATE attempt_log_refs SET reconcile_log_index = NULL;",
    );
    let mut gw_c = open_gw_with_custom_adapter(&db_c, &ws, &deployment, &gw_key_path, false);
    assert!(
        gw_c.submit_action(&rec_sub).is_err(),
        "reconcile rollback via NULL reconcile_log_index MUST fail closed"
    );
}

#[test]
fn round2_snapshot_reopen_evaluates_active_attempt_at_recorded_at_within_skew() {
    let tmp = TempDir::new("r2-skew");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();

    let deployment = make_deployment("r2-skew", 0x52);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();
    open_state(|| StateStore::provision_with_window(&db_path, &epoch, &ws, now - 60, now + 3600))
        .unwrap();

    // `not_before = now - 1`, `issued_at = not_before - 2 = now - 3` (within `policy.skew = 30`),
    // while `Auth.common.recorded_at >= now > hop.not_before`!
    let hop_not_before = now - 1;
    let chain_bytes = mint_root_grant_v2(
        &root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NS_CUSTOM,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/skew").unwrap(),
            excludes: vec![],
            quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
            mask: 1,
            can_delegate: false,
            not_before: hop_not_before,
            exp: now + 3000,
        },
    )
    .unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();
    let body = b"skew-check";
    let dig = capgate_crypto::digest_slot(
        leaf.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        body,
    )
    .into_bytes();
    let sub = sign_typed_action(
        &chain,
        &leaf,
        epoch.policy(),
        1,
        hop_not_before - 2,
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NS_CUSTOM,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "svc/skew/item").unwrap(),
                None,
                dig,
                body.to_vec(),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();

    // Leave attempt unresolved (`Unknown`) across checkpoint so it is captured in `snapshot.active_attempts`!
    let mut gw = open_gw_with_custom_adapter(&db_path, &ws, &deployment, &gw_key_path, true);
    let res = gw.submit_action(&sub).unwrap();
    assert_eq!(res.outcome, Some(ExecOutcome::Unknown));
    gw.shutdown().unwrap();

    // Both snapshot reopen (`open_existing`) and `open_full_genesis` MUST succeed identically!
    let s_snap = open_state(|| StateStore::open_existing(&db_path, &deployment)).unwrap();
    assert_eq!(s_snap.last_open_replayed_records(), 0);
    drop(s_snap);
    let s_gen = open_state(|| StateStore::open_full_genesis(&db_path, &deployment)).unwrap();
    assert!(s_gen.last_open_replayed_records() >= 4);
}
