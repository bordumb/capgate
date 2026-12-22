//! A live move from schema 1 to schema 2 keeps order and revocations.

use super::*;

#[test]
fn gate2_live_schema_v1_to_v2_epoch_rotation_and_tombstone_carryover() {
    let tmp = TempDir::new("gate2");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src/auth")).unwrap();
    fs::write(ws.join("src/public.txt"), b"hello-v1").unwrap();
    fs::write(ws.join("src/auth/secret.key"), b"excluded-secret").unwrap();

    let deployment = make_deployment("rotate-v1-v2", 0x28);
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let lead = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_revoked = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_active = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_v2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_dep = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_api = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let t0 = unix_now();
    let ep1_from = t0 - 300;
    let ep1_until = t0 + 7200;
    let epoch1 = make_epoch(&deployment, &root, &gw_key, 1, SCHEMA_VERSION, t0);

    let gw_key_path = tmp.path().join("gw.key");
    save_secret_key(&gw_key_path, &gw_key).unwrap();
    let db_path = tmp.path().join("state.db");
    let store = open_state(|| {
        StateStore::provision_with_window(&db_path, &epoch1, &ws, ep1_from, ep1_until)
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

    // Mint two v1 grants in Epoch 1: one to revoke before rotation, one to carry across rotation.
    let v1_rev_bytes = mint_root_grant(
        &root,
        &leaf_revoked.public_key(),
        deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            mask: 7,
            can_delegate: false,
            not_before: t0 - 60,
            exp: t0 + 1800,
        },
    )
    .unwrap();
    let v1_rev_chain = DelegationChain::decode_exact(&v1_rev_bytes).unwrap();
    let v1_active_bytes = mint_root_grant(
        &root,
        &leaf_active.public_key(),
        deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            mask: 7,
            can_delegate: false,
            not_before: t0 - 60,
            exp: t0 + 1800,
        },
    )
    .unwrap();
    let v1_active_chain = DelegationChain::decode_exact(&v1_active_bytes).unwrap();

    // Epoch 1 negative control: Hop.version = 2 MUST fail closed under schema = 1!
    let v2_hop_bytes = mint_root_grant_v2(
        &root,
        &leaf_v2.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap()],
            quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
            mask: 7,
            can_delegate: true,
            not_before: t0 - 60,
            exp: t0 + 1800,
        },
    )
    .unwrap();
    let v2_hop_chain = DelegationChain::decode_exact(&v2_hop_bytes).unwrap();
    let bad_v2_in_ep1 = sign_typed_action(
        &v2_hop_chain,
        &leaf_v2,
        epoch1.policy(),
        1,
        t0,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        gw.submit_action(&bad_v2_in_ep1).is_err(),
        "Hop.version >= 2 MUST be rejected under Epoch 1 (schema = 1)"
    );

    // Execute v1 write on active chain + read then revoke on revoked chain during Epoch 1.
    let r1 = sign_typed_action(
        &v1_active_chain,
        &leaf_active,
        epoch1.policy(),
        1,
        t0,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION,
            CallOperation::WriteFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/v1_note.txt").unwrap(),
            Some("V1_SECRET_NOTE_ALPHA".to_owned()),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw.submit_action(&r1).unwrap().decision.decision,
        DecisionKind::Allow
    );

    let r_rev_ok = sign_typed_action(
        &v1_rev_chain,
        &leaf_revoked,
        epoch1.policy(),
        1,
        t0,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw.submit_action(&r_rev_ok).unwrap().decision.decision,
        DecisionKind::Allow
    );

    let rev_ep1 = sign_revoke_submission(&v1_rev_bytes, 0, &root, epoch1.policy(), t0).unwrap();
    assert_eq!(
        gw.submit_revoke(&rev_ep1).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );
    gw.shutdown().unwrap();

    // Advance cleanly past the Epoch 1 recorded second before rotating to Epoch 2 (schema = 2).
    let last_hwm = {
        let s = open_state(|| StateStore::open_existing(&db_path, &deployment)).unwrap();
        s.clock_high_water().unwrap()
    };
    let mut t_rot = unix_now();
    while t_rot <= last_hwm {
        std::thread::sleep(Duration::from_millis(120));
        t_rot = unix_now();
    }
    let epoch2 = make_epoch(&deployment, &root, &gw_key, 2, SCHEMA_VERSION_V2, t_rot);
    let ep2_from = t_rot;
    let ep2_until = t_rot + 7200;
    {
        let mut s = open_state(|| StateStore::open_existing(&db_path, &deployment)).unwrap();
        s.activate_epoch(
            &epoch2,
            epoch2.policy_digest().as_bytes(),
            ep2_from,
            ep2_until,
        )
        .unwrap();
        // Negative control: schema downgrade 2 -> 1 MUST fail closed with EpochError::SchemaDowngrade!
        let bad_downgrade = make_epoch(&deployment, &root, &gw_key, 3, SCHEMA_VERSION, t_rot);
        let err = s
            .activate_epoch(
                &bad_downgrade,
                bad_downgrade.policy_digest().as_bytes(),
                t_rot + 1,
                t_rot + 7200,
            )
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::Epoch(EpochError::SchemaDowngrade)),
            "expected SchemaDowngrade, got {err:?}"
        );
    }

    // Reopen Gateway in Epoch 2 (schema = 2) with a custom namespace-7 adapter (fail-unknown-once -> Reconcile!).
    let store2 = open_state(|| StateStore::open_existing(&db_path, &deployment)).unwrap();
    let exec2 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw2 = Gateway::new(
        store2,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec2,
        AnchoredClock::from_system_checked(last_hwm).unwrap(),
    )
    .unwrap();
    gw2.register_adapter(Arc::new(MockMeteredAdapter::new(true)))
        .unwrap();

    // (a) Epoch-1-revoked v1 branch MUST STILL DENY (Revoked) in Epoch 2!
    let rev_branch_in_ep2 = sign_typed_action(
        &v1_rev_chain,
        &leaf_revoked,
        epoch2.policy(),
        2,
        t_rot,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let res_rev = gw2.submit_action(&rev_branch_in_ep2).unwrap();
    assert_eq!(res_rev.decision.decision, DecisionKind::Deny);
    assert_eq!(res_rev.decision.reason, ReasonCode::Revoked);

    // (b) Epoch-1 active v1 branch continues seamlessly at seq = 2 in Epoch 2!
    let active_v1_in_ep2 = sign_typed_action(
        &v1_active_chain,
        &leaf_active,
        epoch2.policy(),
        2,
        t_rot,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw2.submit_action(&active_v1_in_ep2)
            .unwrap()
            .decision
            .decision,
        DecisionKind::Allow
    );

    // (c) Hop.version = 2 carve-out denies src/auth/secret.key and Hop.version = 3 dependency works!
    let v2_att_bytes = attenuate_grant_v2(
        &leaf_v2,
        &v2_hop_bytes,
        &lead.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap()],
            quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
            mask: 7,
            can_delegate: true,
            not_before: t_rot - 30,
            exp: t_rot + 1200,
        },
    )
    .unwrap();
    let v3_dep_bytes = attenuate_grant_v3(
        &lead,
        &v2_att_bytes,
        &leaf_dep.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            excludes: vec![ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap()],
            quotas: vec![QuotaLimit::new(0, 5, 50).unwrap()],
            mask: 7,
            can_delegate: false,
            not_before: t_rot - 20,
            exp: t_rot + 900,
        },
        vec![TombstoneDependency::from_chain_hop(&v1_active_chain, 0).unwrap()],
    )
    .unwrap();
    let v3_dep_chain = DelegationChain::decode_exact(&v3_dep_bytes).unwrap();
    let denied_carve = sign_typed_action(
        &v3_dep_chain,
        &leaf_dep,
        epoch2.policy(),
        1,
        t_rot,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/auth/secret.key").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let res_carve = gw2.submit_action(&denied_carve).unwrap();
    assert_eq!(res_carve.decision.decision, DecisionKind::Deny);
    assert_eq!(res_carve.decision.reason, ReasonCode::ResourceDenied);

    let ok_v3_start = gw2.store().current_log_index().unwrap() + 1;
    let ok_v3 = sign_typed_action(
        &v3_dep_chain,
        &leaf_dep,
        epoch2.policy(),
        1,
        t_rot,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/public.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw2.submit_action(&ok_v3).unwrap().decision.decision,
        DecisionKind::Allow
    );
    let ok_v3_end = gw2.store().current_log_index().unwrap();

    let ok_v3_b_start = ok_v3_end + 1;
    let ok_v3_b = sign_typed_action(
        &v3_dep_chain,
        &leaf_dep,
        epoch2.policy(),
        2,
        t_rot,
        TypedToolCall::new_with_schema(
            SCHEMA_VERSION_V2,
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/v1_note.txt").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        gw2.submit_action(&ok_v3_b).unwrap().decision.decision,
        DecisionKind::Allow
    );
    let ok_v3_b_end = gw2.store().current_log_index().unwrap();

    // (d) Namespace-7 ResourcePath AdapterCallV2 -> Unknown -> RecordDomain::Reconcile(Succeeded)!
    let api_chain_bytes = mint_root_grant_v2(
        &root,
        &leaf_api.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NS_CUSTOM,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "svc/treasury").unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 5, 50).unwrap(),
                QuotaLimit::new(1, 500, 5000).unwrap(),
            ],
            mask: 1,
            can_delegate: false,
            not_before: t_rot - 30,
            exp: t_rot + 1200,
        },
    )
    .unwrap();
    let api_chain = DelegationChain::decode_exact(&api_chain_bytes).unwrap();
    let payload_v2 = b"V2_SENSITIVE_TREASURY_TRANSFER";
    let args_dig = capgate_crypto::digest_slot(
        leaf_api.public_key().suite,
        capgate_protocol::DomainId::CallArgs,
        payload_v2,
    )
    .into_bytes();
    let api_sub = sign_typed_action(
        &api_chain,
        &leaf_api,
        epoch2.policy(),
        1,
        t_rot,
        TypedToolCall::new_adapter_v2(
            AdapterCallV2::new(
                NS_CUSTOM,
                0,
                ResourceScope::parse_resource(MatchMode::Exact, "svc/treasury/payout").unwrap(),
                None,
                args_dig,
                payload_v2.to_vec(),
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let uncertain = gw2.submit_action(&api_sub).unwrap();
    assert_eq!(uncertain.outcome, Some(ExecOutcome::Unknown));
    let reconciled = gw2.reconcile_attempt(uncertain.auth_receipt_id).unwrap();
    assert!(matches!(
        reconciled,
        AdapterReconcileOutcome::Succeeded { .. }
    ));

    let (cp_idx, cp_hash) = gw2.append_checkpoint().unwrap();
    let inc_dir = tmp.path().join("mixed_incident");
    fs::create_dir_all(&inc_dir).unwrap();
    gw2.export_bundle(&inc_dir.join("audit.jsonl"), &inc_dir.join("sidecar.bin"))
        .unwrap();
    gw2.shutdown().unwrap();

    // Independent custody with BOTH Epoch 1 (shortened to [ep1_from, ep2_from)) and Epoch 2!
    let anchor_file = tmp.path().join("mixed.anchor");
    fs::write(&anchor_file, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    let custody = tmp.path().join("mixed_custody");
    init_custody_dir(
        &deployment,
        &[
            CustodyEpochInput {
                policy_bytes: epoch1.policy_bytes(),
                trust_bytes: epoch1.trust_bytes(),
                valid_from: ep1_from,
                valid_until: ep2_from,
            },
            CustodyEpochInput {
                policy_bytes: epoch2.policy_bytes(),
                trust_bytes: epoch2.trust_bytes(),
                valid_from: ep2_from,
                valid_until: ep2_until,
            },
        ],
        Some(&anchor_file),
        &custody,
    )
    .unwrap();

    let ws_hex = to_hex(deployment.workspace.as_bytes());
    // Full genesis verify-receipt on unified schema 1 + schema 2 log!
    let (ok, out, err) = run_cli(&[
        "verify-receipt",
        "--audience",
        deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--jsonl",
        inc_dir.join("audit.jsonl").to_str().unwrap(),
        "--sidecar",
        inc_dir.join("sidecar.bin").to_str().unwrap(),
        "--trusted-history",
        custody.join("history.bin").to_str().unwrap(),
        "--effective-intervals",
        custody.join("intervals.txt").to_str().unwrap(),
        "--anchor",
        custody.join("anchor").to_str().unwrap(),
        "--require-final-anchor",
        "--json",
    ]);
    assert!(ok, "mixed schema 1->2 verify-receipt failed: {out} {err}");
    let vj: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(vj["verified"], true);
    assert_eq!(vj["reconciled"], 1);
    assert_eq!(vj["revoked"], 1);
    assert_eq!(vj["denied"], 2);

    // audit explain on unified mixed log!
    let (ok, exp_out, exp_err) = run_cli(&[
        "audit",
        "explain",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--require-final-anchor",
        "--json",
    ]);
    assert!(
        ok,
        "mixed schema 1->2 audit explain failed: {exp_out} {exp_err}"
    );

    // audit redact + verify-receipt --redacted on unified mixed log!
    let red_dir = tmp.path().join("mixed_redacted");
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
    ]);
    assert!(ok, "mixed audit redact failed: {err}");
    assert!(!dir_contains_secret(&red_dir, b"V1_SECRET_NOTE_ALPHA"));
    assert!(!dir_contains_secret(&red_dir, payload_v2));
    let (ok, _, err) = run_cli(&[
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
        "--anchor",
        custody.join("anchor").to_str().unwrap(),
        "--require-final-anchor",
        "--redacted",
    ]);
    assert!(ok, "mixed verify-receipt --redacted failed: {err}");

    // policy suggest + policy simulate on unified mixed schema 1 + schema 2 log!
    let journal_sha = to_hex(&capgate_crypto::raw_sha512(
        &fs::read(inc_dir.join("audit.jsonl")).unwrap(),
    ));
    let leaf_dep_hex = to_hex(&leaf_dep.kid());
    fs::write(
        custody.join("tasks.txt"),
        format!(
            "{journal_sha}\n\
             mixed-worker s1 ep2-train {leaf_dep_hex} {ok_v3_start} {ok_v3_end} {ep1_from} {ep2_until} passed training\n\
             mixed-worker s2 ep2-eval {leaf_dep_hex} {ok_v3_b_start} {ok_v3_b_end} {ep1_from} {ep2_until} passed held-out\n"
        ),
    )
    .unwrap();
    let prop_path = tmp.path().join("mixed_proposal.toml");
    let (ok, ps_out, ps_err) = run_cli(&[
        "policy",
        "suggest",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--subject",
        "mixed-worker",
        "--out",
        prop_path.to_str().unwrap(),
        "--show-paths",
    ]);
    assert!(ok, "mixed policy suggest failed: {ps_out} {ps_err}");
    let (ok, sim_out, sim_err) = run_cli(&[
        "policy",
        "simulate",
        "--evidence",
        inc_dir.to_str().unwrap(),
        "--trust",
        custody.to_str().unwrap(),
        "--candidate",
        prop_path.to_str().unwrap(),
        "--show-paths",
    ]);
    assert!(ok, "mixed policy simulate failed: {sim_out} {sim_err}");
}
