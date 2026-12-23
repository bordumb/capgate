//! Evidence with parts removed still verifies, and shows what is missing.

use super::*;

#[test]
fn gate1_redacted_bundle_verification_and_tamper_negative_controls() {
    let tmp = TempDir::new("gate1");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/public.txt"), b"public-readme").unwrap();

    let deployment = make_deployment("redact-demo", 0x27);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_fs = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_api = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let store = open_state(|| {
        StateStore::provision_with_window(&db_path, &epoch, &ws, now - 300, now + 7200)
    })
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
    gw.register_adapter(Arc::new(MockMeteredAdapter::new(false)))
        .unwrap();

    // 1. Disclosed read_file + sensitive write_file (namespace 1) + sensitive AdapterCallV2 (namespace 7).
    let fs_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_fs.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![],
            quotas: vec![QuotaLimit::new(0, 10, 100).unwrap()],
            mask: 7,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();
    let fs_chain = DelegationChain::decode_exact(&fs_chain_bytes).unwrap();

    let api_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_api.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NS_CUSTOM,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/ledger").unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 5, 50).unwrap(),
                QuotaLimit::new(1, 500, 5000).unwrap(),
            ],
            mask: 1,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();
    let api_chain = DelegationChain::decode_exact(&api_chain_bytes).unwrap();

    let secret_write = b"SYNTHETIC_SECRET_WRITE_PAYLOAD_987654321";
    let secret_api = b"SYNTHETIC_SECRET_API_BODY_TOKEN_XYZ_777";

    // seq 1: public read_file
    let read_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
        None,
    )
    .unwrap();
    let read_sub =
        sign_typed_action(&fs_chain, &leaf_fs, epoch.policy(), 1, now, read_call).unwrap();
    let read_res = gw.submit_action(&read_sub).unwrap();
    assert_eq!(read_res.decision.decision, DecisionKind::Allow);

    // seq 2: sensitive write_file
    let write_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::WriteFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/secret.txt").unwrap(),
        Some(String::from_utf8(secret_write.to_vec()).unwrap()),
    )
    .unwrap();
    let write_sub =
        sign_typed_action(&fs_chain, &leaf_fs, epoch.policy(), 2, now, write_call).unwrap();
    let write_res = gw.submit_action(&write_sub).unwrap();
    assert_eq!(write_res.decision.decision, DecisionKind::Allow);

    // seq 1 on api_chain: sensitive AdapterCallV2
    let api_args_digest = capgate_crypto::digest_slot(
        leaf_api.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        secret_api,
    )
    .into_bytes();
    let api_call = TypedToolCall::new_adapter_v2(
        AdapterCallV2::new(
            NS_CUSTOM,
            0,
            ResourceScope::parse_resource(MatchMode::Exact, "svc/ledger/charge").unwrap(),
            None,
            api_args_digest,
            secret_api.to_vec(),
        )
        .unwrap(),
    )
    .unwrap();
    let api_sub =
        sign_typed_action(&api_chain, &leaf_api, epoch.policy(), 1, now, api_call).unwrap();
    let api_res = gw.submit_action(&api_sub).unwrap();
    assert_eq!(api_res.decision.decision, DecisionKind::Allow);

    // seq 3 on fs_chain: another public read AFTER the withheld write to prove stream continuity!
    let read2_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
        None,
    )
    .unwrap();
    let read2_sub =
        sign_typed_action(&fs_chain, &leaf_fs, epoch.policy(), 3, now, read2_call).unwrap();
    let read2_res = gw.submit_action(&read2_sub).unwrap();
    assert_eq!(read2_res.decision.decision, DecisionKind::Allow);

    // Revoke api_chain (must NEVER be withheld!).
    let rev_sub = sign_revoke_submission(&api_chain_bytes, 0, &root, epoch.policy(), now).unwrap();
    let rev_res = gw.submit_revoke(&rev_sub).unwrap();
    assert_eq!(rev_res.decision.decision, DecisionKind::RevokedAck);

    let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();

    // Export source incident bundle + independent custody directory.
    let src_dir = tmp.path().join("src_incident");
    fs::create_dir_all(&src_dir).unwrap();
    gw.export_bundle(&src_dir.join("audit.jsonl"), &src_dir.join("sidecar.bin"))
        .unwrap();
    gw.shutdown().unwrap();

    let anchor_file = tmp.path().join("anchor.txt");
    fs::write(&anchor_file, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    let custody_dir = tmp.path().join("custody");
    init_custody_dir(
        &deployment,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 7200,
        }],
        Some(&anchor_file),
        &custody_dir,
    )
    .unwrap();

    // Confirm raw source bundle DOES contain the secrets (sanity check for our test scanner!).
    assert!(dir_contains_secret(&src_dir, secret_write));
    assert!(dir_contains_secret(&src_dir, secret_api));

    // 2. Run `capgate audit redact --withhold-all-payloads --json`.
    let dst_dir = tmp.path().join("redacted_out");
    let (ok, stdout, stderr) = run_cli(&[
        "audit",
        "redact",
        "--evidence",
        src_dir.to_str().unwrap(),
        "--trust",
        custody_dir.to_str().unwrap(),
        "--out",
        dst_dir.to_str().unwrap(),
        "--withhold-all-payloads",
        "--json",
    ]);
    assert!(ok, "audit redact failed: stdout={stdout} stderr={stderr}");
    let redact_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(redact_json["derived_redacted_report"], true);
    assert_eq!(redact_json["disclosed_actions_replayed"], 2);
    assert_eq!(redact_json["withheld_actions_commitment_checked"], 2);

    // 3. Assert ZERO secret bytes (raw OR lowercase hex) exist anywhere in <DST_DIR>!
    assert!(
        !dir_contains_secret(&dst_dir, secret_write),
        "write secret leaked into redacted bundle"
    );
    assert!(
        !dir_contains_secret(&dst_dir, secret_api),
        "adapter secret leaked into redacted bundle"
    );
    assert!(
        !dir_contains_secret(&dst_dir, b"src/secret.txt"),
        "withheld write path leaked into redacted bundle"
    );
    assert!(
        !dir_contains_secret(&dst_dir, b"svc/ledger/charge"),
        "withheld adapter path leaked into redacted bundle"
    );

    // 4. Verify <DST_DIR> with `capgate verify-receipt --redacted --require-final-anchor` (JSON + text).
    let ws_hex = to_hex(deployment.workspace.as_bytes());
    let (ok, v_json_out, v_err) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dst_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--anchor",
        custody_dir.join("anchor").to_str().unwrap(),
        "--require-final-anchor",
        "--redacted",
        "--json",
    ]);
    assert!(ok, "verify-receipt --redacted failed: {v_err}");
    let vj: Value = serde_json::from_str(&v_json_out).unwrap();
    assert_eq!(vj["verified"], true);
    assert_eq!(vj["derived_redacted_report"], true);
    assert_eq!(vj["disclosed_actions_replayed"], 2);
    assert_eq!(vj["withheld_actions_commitment_checked"], 2);
    assert_eq!(vj["anchored"], true);
    assert_eq!(vj["unanchored_suffix"], 0);
    assert_eq!(vj["revoked"], 1);
    assert_eq!(vj["withheld_verifications"].as_array().unwrap().len(), 2);

    let (ok, v_text_out, v_text_err) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dst_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--anchor",
        custody_dir.join("anchor").to_str().unwrap(),
        "--require-final-anchor",
        "--redacted",
    ]);
    assert!(ok, "verify-receipt --redacted text failed: {v_text_err}");
    assert!(v_text_out.contains("DERIVED REDACTED REPORT"));

    // 5. Verify `capgate audit explain <DST_DIR> --trust <CUSTODY> --require-final-anchor`.
    let (ok, exp_json, exp_err) = run_cli(&[
        "audit",
        "explain",
        dst_dir.to_str().unwrap(),
        "--trust",
        custody_dir.to_str().unwrap(),
        "--require-final-anchor",
        "--json",
    ]);
    assert!(ok, "audit explain redacted failed: {exp_err}");
    let ej: Value = serde_json::from_str(&exp_json).unwrap();
    assert_eq!(ej["derived_redacted_report"], true);
    assert_eq!(ej["disclosed_actions_replayed"], 2);
    assert_eq!(ej["withheld_actions_commitment_checked"], 2);

    let (ok, exp_text, _) = run_cli(&[
        "audit",
        "explain",
        dst_dir.to_str().unwrap(),
        "--trust",
        custody_dir.to_str().unwrap(),
        "--require-final-anchor",
    ]);
    assert!(ok);
    assert!(exp_text.contains("DERIVED REDACTED REPORT"));

    // 6. Negative Control (a): Full unredacted `verify-receipt` (without `--redacted`) MUST fail closed!
    let (ok, _, _) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dst_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--anchor",
        custody_dir.join("anchor").to_str().unwrap(),
        "--require-final-anchor",
    ]);
    assert!(
        !ok,
        "unredacted verify-receipt MUST reject a redacted bundle"
    );

    // 7. Negative Control (b): Delete one OmissionEntry OR mutate action_digest -> MUST fail closed!
    let orig_manifest = fs::read_to_string(dst_dir.join("omission-manifest.json")).unwrap();
    let mut parsed_m: Value = serde_json::from_str(&orig_manifest).unwrap();
    parsed_m["omissions"].as_array_mut().unwrap().pop();
    let deleted_manifest_path = tmp.path().join("deleted-manifest.json");
    fs::write(&deleted_manifest_path, parsed_m.to_string()).unwrap();
    let (ok, _, _) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dst_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--redacted",
        "--omission-manifest",
        deleted_manifest_path.to_str().unwrap(),
    ]);
    assert!(!ok, "deleted OmissionEntry MUST fail closed");

    let mut mutated_m: Value = serde_json::from_str(&orig_manifest).unwrap();
    mutated_m["omissions"][0]["action_digest"] = Value::String("00".repeat(64));
    let mutated_manifest_path = tmp.path().join("mutated-manifest.json");
    fs::write(&mutated_manifest_path, mutated_m.to_string()).unwrap();
    let (ok, _, _) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dst_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--redacted",
        "--omission-manifest",
        mutated_manifest_path.to_str().unwrap(),
    ]);
    assert!(!ok, "mutated OmissionEntry action_digest MUST fail closed");

    // 8. Negative Control (c): Omit one Record row in records.jsonl -> MUST fail closed!
    let orig_lines: Vec<String> = fs::read_to_string(dst_dir.join("records.jsonl"))
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    let mut dropped = orig_lines.clone();
    dropped.remove(0);
    let dropped_jsonl = tmp.path().join("dropped-records.jsonl");
    fs::write(&dropped_jsonl, format!("{}\n", dropped.join("\n"))).unwrap();
    let (ok, _, _) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        dropped_jsonl.to_str().unwrap(),
        "--sidecar",
        dst_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody_dir.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody_dir.join("intervals.txt").to_str().unwrap(),
        "--redacted",
        "--omission-manifest",
        dst_dir.join("omission-manifest.json").to_str().unwrap(),
    ]);
    assert!(
        !ok,
        "omitting a Record row in records.jsonl MUST fail closed"
    );

    // 9. Negative Control (d): Withholding a Revoke decision in OmissionEntry is forbidden.
    let bad_rev_entry = OmissionEntry::new(OmissionEntryFields {
        log_index: 1,
        record_hash: [0x11; 64],
        receipt_id: ObjectId::from_bytes([0x22; 16]).unwrap(),
        kind: OmissionKind::ActionSubmission,
        action_digest: [0x33; 64],
        chain_digest: [0x44; 64],
        omitted_byte_len: 10,
        reason: "attempt_hide_revoke".into(),
        decision: DecisionKind::RevokedAck,
        reason_code: ReasonCode::Ok,
        backend: BackendId::ReferenceRust,
        host_flags: 0,
        stream_key_bytes: None,
        stream_seq_after: None,
        reserved_quotas: vec![],
        omitted_positions: vec![],
    });
    assert!(
        bad_rev_entry.is_err(),
        "OmissionEntry MUST forbid DecisionKind::RevokedAck"
    );
}

#[test]
fn round2_policy_suggest_and_simulate_reject_redacted_bundles() {
    let tmp = TempDir::new("r2-pol-red");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/a.txt"), b"alpha").unwrap();
    fs::write(ws.join("src/b.txt"), b"beta").unwrap();

    let deployment = make_deployment("r2-pol-red", 0x53);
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
    let inc_dir = tmp.path().join("incident");
    fs::create_dir_all(&inc_dir).unwrap();
    let anchor_path = tmp.path().join("anchor");
    let cfg = GatewayConfig {
        state: &db_path,
        workspace: &ws,
        deployment: deployment.clone(),
        gateway_key: &gw_key_path,
        exports: None,
    };
    let mut gw = open_state(|| cfg.open(load_secret_key)).unwrap();
    for (seq, path) in [(1u64, "src/a.txt"), (2u64, "src/b.txt")] {
        let sub = sign_typed_action(
            &chain,
            &leaf,
            epoch.policy(),
            seq,
            now,
            TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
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
    let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();
    fs::write(&anchor_path, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    gw.export_bundle(&inc_dir.join("audit.jsonl"), &inc_dir.join("sidecar.bin"))
        .unwrap();
    gw.shutdown().unwrap();

    let custody = tmp.path().join("custody");
    init_custody_dir(
        &deployment,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 60,
            valid_until: now + 3600,
        }],
        Some(&anchor_path),
        &custody,
    )
    .unwrap();

    // First generate a valid candidate proposal from the unredacted bundle.
    let full_sha = to_hex(&capgate_crypto::raw_sha512(
        &fs::read(inc_dir.join("audit.jsonl")).unwrap(),
    ));
    let leaf_hex = to_hex(&leaf.kid());
    fs::write(
        custody.join("tasks.txt"),
        format!(
            "{full_sha}\n\
             worker s1 t1 {leaf_hex} 1 3 {} {} passed training\n\
             worker s2 t2 {leaf_hex} 4 6 {} {} passed held-out\n",
            now - 60,
            now + 3600,
            now - 60,
            now + 3600
        ),
    )
    .unwrap();
    let prop_path = tmp.path().join("proposal.toml");
    let (ok, out, err) = run_cli(&[
        "policy",
        "suggest",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--subject",
        "worker",
        "--out",
        prop_path.to_str().unwrap(),
    ]);
    assert!(ok, "unredacted policy suggest failed: {out} {err}");

    // Now redact the bundle and point `tasks.txt` at the redacted `records.jsonl`.
    let red_dir = tmp.path().join("redacted");
    let (ok, _, err) = run_cli(&[
        "audit",
        "redact",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--out",
        red_dir.to_str().unwrap(),
        "--keep-path",
        "src/a.txt",
        "--require-final-anchor",
    ]);
    assert!(ok, "audit redact failed: {err}");
    let red_sha = to_hex(&capgate_crypto::raw_sha512(
        &fs::read(red_dir.join("records.jsonl")).unwrap(),
    ));
    fs::write(
        custody.join("tasks.txt"),
        format!(
            "{red_sha}\n\
             worker s1 t1 {leaf_hex} 1 3 {} {} passed training\n\
             worker s2 t2 {leaf_hex} 4 6 {} {} passed held-out\n",
            now - 60,
            now + 3600,
            now - 60,
            now + 3600
        ),
    )
    .unwrap();

    let (ok_sug, _, _) = run_cli(&[
        "policy",
        "suggest",
        "--evidence",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--subject",
        "worker",
        "--out",
        tmp.path().join("bad_prop.toml").to_str().unwrap(),
    ]);
    assert!(
        !ok_sug,
        "policy suggest MUST fail closed on redacted bundle"
    );
    let (ok_sim, _, _) = run_cli(&[
        "policy",
        "simulate",
        "--evidence",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--candidate",
        prop_path.to_str().unwrap(),
    ]);
    assert!(
        !ok_sim,
        "policy simulate MUST fail closed on redacted bundle"
    );
}

#[test]
fn round2_redacted_effect_verification_exec_reconcile_and_strict_verdict_rejection() {
    let tmp = TempDir::new("r2-effects");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();

    let deployment = make_deployment("r2-effects", 0x54);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_fs = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_api = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let now = unix_now();
    let epoch = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION_V2, now);

    let db_path = tmp.path().join("state.db");
    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();
    open_state(|| StateStore::provision_with_window(&db_path, &epoch, &ws, now - 60, now + 3600))
        .unwrap();

    let fs_chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            &root,
            &leaf_fs.public_key(),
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
        .unwrap(),
    )
    .unwrap();
    let api_chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            &root,
            &leaf_api.public_key(),
            deployment.clone(),
            GrantV2Params {
                namespace_id: NS_CUSTOM,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/ledger")
                    .unwrap(),
                excludes: vec![],
                quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
                mask: 1,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 3000,
            },
        )
        .unwrap(),
    )
    .unwrap();

    let inc_dir = tmp.path().join("incident");
    fs::create_dir_all(&inc_dir).unwrap();
    let anchor_path = tmp.path().join("anchor");
    let mut gw = open_gw_with_custom_adapter(&db_path, &ws, &deployment, &gw_key_path, true);

    // 1. Direct WriteFile -> Exec with effect_digest (withheld by --withhold-all-payloads).
    let write_body = "SECRET_WRITE_CONTENT_99";
    let w_sub = sign_typed_action(
        &fs_chain,
        &leaf_fs,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::WriteFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/w.txt").unwrap(),
            Some(write_body.to_owned()),
        )
        .unwrap(),
    )
    .unwrap();
    let w_res = gw.submit_action(&w_sub).unwrap();
    assert_eq!(w_res.outcome, Some(ExecOutcome::Succeeded));

    // 2. Custom adapter -> Exec(Unknown) -> Reconcile(Succeeded) with output + effect_digest.
    let api_body = b"SECRET_LEDGER_BODY";
    let api_dig = capgate_crypto::digest_slot(
        leaf_api.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        api_body,
    )
    .into_bytes();
    let a_sub = sign_typed_action(
        &api_chain,
        &leaf_api,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NS_CUSTOM,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "svc/ledger/tx1").unwrap(),
                None,
                api_dig,
                api_body.to_vec(),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let a_res = gw.submit_action(&a_sub).unwrap();
    assert_eq!(a_res.outcome, Some(ExecOutcome::Unknown));
    let a_rec = gw.reconcile_attempt(a_res.auth_receipt_id).unwrap();
    assert!(matches!(a_rec, AdapterReconcileOutcome::Succeeded { .. }));

    let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();
    fs::write(&anchor_path, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    gw.export_bundle(&inc_dir.join("audit.jsonl"), &inc_dir.join("sidecar.bin"))
        .unwrap();
    gw.shutdown().unwrap();

    let custody = tmp.path().join("custody");
    init_custody_dir(
        &deployment,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 60,
            valid_until: now + 3600,
        }],
        Some(&anchor_path),
        &custody,
    )
    .unwrap();

    let red_dir = tmp.path().join("redacted");
    let (ok, _, err) = run_cli(&[
        "audit",
        "redact",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--out",
        red_dir.to_str().unwrap(),
        "--withhold-all-payloads",
        "--require-final-anchor",
    ]);
    assert!(ok, "audit redact failed: {err}");

    // Verify withheld WriteFile --effect-for succeeds on exact bytes and fails on 1-byte tamper!
    let w_eff_good = tmp.path().join("w_eff_good");
    let w_eff_bad = tmp.path().join("w_eff_bad");
    fs::write(&w_eff_good, write_body.as_bytes()).unwrap();
    fs::write(&w_eff_bad, b"SECRET_WRITE_CONTENT_98").unwrap();
    let w_rid = to_hex(w_res.auth_receipt_id.as_bytes());
    let (ok, out, err) = run_cli(&[
        "audit",
        "explain",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--effect-for",
        &w_rid,
        "--effect",
        w_eff_good.to_str().unwrap(),
        "--require-final-anchor",
        "--json",
    ]);
    assert!(ok, "redacted Exec --effect-for failed: {out} {err}");
    let vj: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(vj["coverage"]["effects_verified"], 1);
    let (ok_bad, _, _) = run_cli(&[
        "audit",
        "explain",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--effect-for",
        &w_rid,
        "--effect",
        w_eff_bad.to_str().unwrap(),
    ]);
    assert!(
        !ok_bad,
        "1-byte tampered --effect on withheld Exec MUST fail closed"
    );

    // Verify withheld Reconcile --output-for + --effect-for succeed on exact bytes & fail on tamper!
    let a_rid = to_hex(a_res.auth_receipt_id.as_bytes());
    let r_out_good = tmp.path().join("r_out_good");
    let r_out_bad = tmp.path().join("r_out_bad");
    let r_eff_good = tmp.path().join("r_eff_good");
    let r_eff_bad = tmp.path().join("r_eff_bad");
    fs::write(&r_out_good, b"reconciled-ns7").unwrap();
    fs::write(&r_out_bad, b"reconciled-ns8").unwrap();
    fs::write(&r_eff_good, api_body).unwrap();
    fs::write(&r_eff_bad, b"SECRET_LEDGER_BODZ").unwrap();
    let (ok, out, err) = run_cli(&[
        "audit",
        "explain",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--output-for",
        &a_rid,
        "--output",
        r_out_good.to_str().unwrap(),
        "--effect-for",
        &a_rid,
        "--effect",
        r_eff_good.to_str().unwrap(),
        "--require-final-anchor",
        "--json",
    ]);
    assert!(
        ok,
        "redacted Reconcile --output-for/--effect-for failed: {out} {err}"
    );
    let rj: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rj["coverage"]["outputs_verified"], 1);
    assert_eq!(rj["coverage"]["effects_verified"], 1);
    let (ok_bad_eff, _, _) = run_cli(&[
        "audit",
        "explain",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--effect-for",
        &a_rid,
        "--effect",
        r_eff_bad.to_str().unwrap(),
    ]);
    assert!(
        !ok_bad_eff,
        "tampered --effect on withheld Reconcile MUST fail closed"
    );
    let (ok_bad_out, _, _) = run_cli(&[
        "audit",
        "explain",
        red_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--output-for",
        &a_rid,
        "--output",
        r_out_bad.to_str().unwrap(),
    ]);
    assert!(
        !ok_bad_out,
        "tampered --output on withheld Reconcile MUST fail closed"
    );

    // verify-receipt --redacted --strict-verdict MUST fail closed when actions are withheld!
    let ws_hex = to_hex(deployment.workspace.as_bytes());
    let (ok_strict, _, _) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        red_dir.join("records.jsonl").to_str().unwrap(),
        "--sidecar",
        red_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody.join("intervals.txt").to_str().unwrap(),
        "--redacted",
        "--strict-verdict",
    ]);
    assert!(
        !ok_strict,
        "verify-receipt --redacted --strict-verdict MUST fail closed when actions are withheld"
    );
}

#[test]
fn round2_keep_path_discloses_non_filesystem_resource_path_and_withholds_outside() {
    let tmp = TempDir::new("r2-keep-res");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let deployment = make_deployment("r2-keep-res", 0x55);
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

    let chain = DelegationChain::decode_exact(
        &mint_root_grant_v2(
            &root,
            &leaf.public_key(),
            deployment.clone(),
            GrantV2Params {
                namespace_id: NS_CUSTOM,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc").unwrap(),
                excludes: vec![],
                quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
                mask: 1,
                can_delegate: false,
                not_before: now - 30,
                exp: now + 3000,
            },
        )
        .unwrap(),
    )
    .unwrap();

    let inc_dir = tmp.path().join("incident");
    fs::create_dir_all(&inc_dir).unwrap();
    let anchor_path = tmp.path().join("anchor");
    let mut gw = open_gw_with_custom_adapter(&db_path, &ws, &deployment, &gw_key_path, false);

    let empty_dig = capgate_crypto::digest_slot(
        leaf.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        b"",
    )
    .into_bytes();
    for (seq, path) in [(1u64, "svc/ledger/tx1"), (2u64, "svc/payroll/run1")] {
        let sub = sign_typed_action(
            &chain,
            &leaf,
            epoch.policy(),
            seq,
            now,
            TypedToolCall::new_adapter_v2(
                AdapterCallV2::new(
                    NS_CUSTOM,
                    0,
                    ResourceScope::parse_resource(MatchMode::Exact, path).unwrap(),
                    None,
                    empty_dig,
                    vec![],
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            gw.submit_action(&sub).unwrap().decision.decision,
            DecisionKind::Allow
        );
    }
    let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();
    fs::write(&anchor_path, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    gw.export_bundle(&inc_dir.join("audit.jsonl"), &inc_dir.join("sidecar.bin"))
        .unwrap();
    gw.shutdown().unwrap();

    let custody = tmp.path().join("custody");
    init_custody_dir(
        &deployment,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 60,
            valid_until: now + 3600,
        }],
        Some(&anchor_path),
        &custody,
    )
    .unwrap();

    // Bare `--keep-path svc/ledger` MUST match non-filesystem ResourcePath `svc/ledger/tx1`
    // and withhold `svc/payroll/run1`!
    let red_dir = tmp.path().join("redacted");
    let (ok, out, err) = run_cli(&[
        "audit",
        "redact",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--out",
        red_dir.to_str().unwrap(),
        "--keep-path",
        "svc/ledger",
        "--require-final-anchor",
        "--json",
    ]);
    assert!(
        ok,
        "audit redact --keep-path svc/ledger failed: {out} {err}"
    );
    let rj: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rj["disclosed_actions_replayed"], 1);
    assert_eq!(rj["withheld_actions_commitment_checked"], 1);
    assert!(!dir_contains_secret(&red_dir, b"svc/payroll/run1"));

    // Sibling `audit explain --path svc/ledger/tx1` MUST also match the ResourcePath action!
    let (ok, exp_out, exp_err) = run_cli(&[
        "audit",
        "explain",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--path",
        "svc/ledger/tx1",
        "--show-paths",
        "--require-final-anchor",
        "--json",
    ]);
    assert!(
        ok,
        "audit explain --path svc/ledger/tx1 failed: {exp_out} {exp_err}"
    );
    let ej: Value = serde_json::from_str(&exp_out).unwrap();
    let auth_rows: Vec<_> = ej["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["kind"] == "authorization")
        .collect();
    assert_eq!(auth_rows.len(), 1);
    assert_eq!(auth_rows[0]["path"], "svc/ledger/tx1");
}
