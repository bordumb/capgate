//! Actions sent straight to the gateway, around a session.

use super::*;

#[test]
fn direct_gateway_submit_sockpuppet_retroactive_root_cutoff_and_mission_grant_narrowing_guards() {
    let tmp = TempDir::new("direct-gw-and-mission");
    let dir = tmp.path();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Part 1: Direct `Gateway::submit_action` bypass checks + retroactive `epoch 2` root cutoff!
    let worker_root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let reviewer_root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_sec = gw_kp.to_secret_bytes();
    let worker_rev = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_cut = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let sockpuppet = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let reviewer = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let dep = Deployment {
        audience: CanonicalName::parse("spec-0023-direct-gw").unwrap(),
        workspace: random_object_id().unwrap(),
    };
    let make_two_root_epoch =
        |ep_num: u64, worker_root_revoked_at: u64, (vf, vu): (u64, u64)| -> ValidatedEpoch {
            let gw_pub = KeyPair::from_secret_bytes(&gw_sec).unwrap().public_key();
            let mut entries = vec![
                TrustEntry {
                    role: TrustRole::Root,
                    key: worker_root.public_key(),
                    valid_from: now - 300,
                    valid_until: now + 7200,
                    revoked_at: worker_root_revoked_at,
                },
                TrustEntry {
                    role: TrustRole::Root,
                    key: reviewer_root.public_key(),
                    valid_from: now - 300,
                    valid_until: now + 7200,
                    revoked_at: 0,
                },
                TrustEntry {
                    role: TrustRole::ReceiptSigner,
                    key: gw_pub,
                    valid_from: now - 300,
                    valid_until: now + 7200,
                    revoked_at: 0,
                },
            ];
            entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
            let _ = (vf, vu);
            let trust = TrustBundle {
                epoch: ep_num,
                entries,
            };
            let policy = PolicyRecord {
                deployment: dep.clone(),
                epoch: ep_num,
                profile: ProfileId::Default,
                mode: EnforcementMode::Cooperative,
                ttl_limit: 3600,
                skew: 30,
                schema: SCHEMA_VERSION_V2,
                trust_digest: trust_digest(ProfileId::Default.commitment_suite(), &trust),
                observation: None,
            };
            ValidatedEpoch::validate(policy, trust).unwrap()
        };

    let ep1_from = now - 300;
    let ep1_until = now + 3600;
    let ep1 = make_two_root_epoch(1, 0, (ep1_from, ep1_until));
    let gw_ws = dir.join("gw_ws");
    fs::create_dir_all(&gw_ws).unwrap();
    let db_path = dir.join("state.sqlite");
    let state_store = open_state(|| {
        StateStore::provision_with_window(&db_path, &ep1, &gw_ws, ep1_from, ep1_until)
    })
    .unwrap();

    let src = dir.join("checkout");
    fs::create_dir_all(src.join("src/auth")).unwrap();
    fs::write(src.join("src/auth/login.rs"), "pub fn v1() {}\n").unwrap();
    let sstore = LocalSessionStore::open_or_init(&dir.join("sstore")).unwrap();
    let ws_name = CanonicalName::parse("payments").unwrap();
    let head1 = sstore
        .init_workspace(&ws_name, &src, ProfileId::Default)
        .unwrap();

    let chain_rev = mint_root_grant_v2(
        &worker_root,
        &worker_rev.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 0x07,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();
    let chain_cut = mint_root_grant_v2(
        &worker_root,
        &worker_cut.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 0x07,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();

    let allowlist = ScrubbedEnvAllowlist::default();
    let host_caps = HostContainmentCapabilities::probe();
    let edit_cmd = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        "printf 'pub fn patched() {}\\n' > src/auth/login.rs".to_owned(),
    ];
    let v_rev = run_bounded_subprocess_session(
        &sstore,
        SessionRunParams {
            workspace_name: ws_name.clone(),
            requested_mode: Some(EnforcementMode::Cooperative),
            changes: SessionChangesMode::Review,
            session_id: None,
            worker_chain_bytes: &chain_rev,
            epoch: &ep1,
            live_state: Some(&state_store),
            host_caps: &host_caps,
            env_allowlist: &allowlist,
            now,
            command: &edit_cmd,
        },
    )
    .unwrap();
    let v_cut = run_bounded_subprocess_session(
        &sstore,
        SessionRunParams {
            workspace_name: ws_name.clone(),
            requested_mode: Some(EnforcementMode::Cooperative),
            changes: SessionChangesMode::Review,
            session_id: None,
            worker_chain_bytes: &chain_cut,
            epoch: &ep1,
            live_state: Some(&state_store),
            host_caps: &host_caps,
            env_allowlist: &allowlist,
            now,
            command: &edit_cmd,
        },
    )
    .unwrap();
    let (_, m_rev, _) = sstore
        .freeze_or_diff_session(
            v_rev.session_id(),
            Some(&ep1),
            Some(&state_store),
            Some(now),
        )
        .unwrap();
    let (_, m_cut, _) = sstore
        .freeze_or_diff_session(
            v_cut.session_id(),
            Some(&ep1),
            Some(&state_store),
            Some(now),
        )
        .unwrap();

    let exec = WorkspaceExecutor::open(&gw_ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw = Gateway::new(
        state_store,
        EvaluatorBackend::ReferenceRust,
        gw_kp,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    gw.register_adapter(Arc::new(LocalWorkspaceRevisionAdapter::with_sqlite_state(
        sstore.clone(),
        db_path,
    )))
    .unwrap();

    // Direct `Gateway::submit_action` with sockpuppet chain `reviewer_root -> worker_rev -> sockpuppet`
    // MUST be rejected inside `LocalWorkspaceRevisionAdapter::execute` (`ExecOutcome::Failed`)!
    let worker_rev_ns4 = mint_root_grant_v2(
        &reviewer_root,
        &worker_rev.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_LOCAL_WORKSPACE_REVISION,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "workspaces/payments").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 0x03,
            can_delegate: true,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();
    let sock_ns4_raw = attenuate_grant_v2(
        &worker_rev,
        &worker_rev_ns4,
        &sockpuppet.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_LOCAL_WORKSPACE_REVISION,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "workspaces/payments").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 0x01,
            can_delegate: false,
            not_before: now - 50,
            exp: now + 1700,
        },
    )
    .unwrap();
    let sock_ns4 = DelegationChain::decode_exact(&sock_ns4_raw).unwrap();
    let call_for = |sid: ObjectId, m: &FrozenCandidateManifest| {
        let p = WorkspaceRevisionCallPayload::from_spec(WorkspaceRevisionCallSpec {
            op_bit: OP_BIT_WORKSPACE_APPLY,
            workspace_name: ws_name.clone(),
            session_id: sid,
            review_id: m.review_id(),
            base_revision: 1,
            candidate_sha512: *m.candidate_sha512(),
            changed_paths: m.changes().len() as u32,
            changed_bytes: m.changed_bytes(),
        });
        build_adapter_call_v2(
            SuiteId::HybridEd25519MlDsa65,
            NAMESPACE_LOCAL_WORKSPACE_REVISION,
            OP_BIT_WORKSPACE_APPLY,
            ResourceScope::parse_resource(MatchMode::Exact, "workspaces/payments").unwrap(),
            Some(*head1.effect_digest()),
            p.to_bytes(),
        )
        .unwrap()
    };
    let sock_sub = sign_typed_action(
        &sock_ns4,
        &sockpuppet,
        ep1.policy(),
        1,
        now,
        call_for(v_rev.session_id(), &m_rev),
    )
    .unwrap();
    let sock_res = gw.submit_action(&sock_sub).unwrap();
    assert_eq!(sock_res.outcome, Some(ExecOutcome::Failed));
    assert_eq!(
        sstore
            .load_workspace_head(&ws_name, ProfileId::Default)
            .unwrap()
            .0
            .revision(),
        1
    );

    // Tombstone-revoke `chain_rev`, then submit directly via `Gateway::submit_action` using disjoint `reviewer` -> MUST fail!
    let rev_sub = sign_revoke_submission(&chain_rev, 0, &worker_root, ep1.policy(), now).unwrap();
    let _ = gw.submit_revoke(&rev_sub).unwrap();

    let reviewer_ns4_raw = mint_root_grant_v2(
        &reviewer_root,
        &reviewer.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_LOCAL_WORKSPACE_REVISION,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "workspaces/payments").unwrap(),
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 0x03,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 1800,
        },
    )
    .unwrap();
    let reviewer_ns4 = DelegationChain::decode_exact(&reviewer_ns4_raw).unwrap();
    let direct_revoked_sub = sign_typed_action(
        &reviewer_ns4,
        &reviewer,
        ep1.policy(),
        1,
        now,
        call_for(v_rev.session_id(), &m_rev),
    )
    .unwrap();
    assert_eq!(
        gw.submit_action(&direct_revoked_sub).unwrap().outcome,
        Some(ExecOutcome::Failed)
    );

    // Rotate `epoch 1 -> epoch 2` setting `revoked_at = now2` on `worker_root`:
    // `v_cut` (whose worker grant was NOT tombstone-revoked, only its `worker_root` was retroactively cut off in `epoch 2`!)
    // MUST fail closed on `submit_reviewed_session_decision` AND direct `Gateway::submit_action`!
    std::thread::sleep(std::time::Duration::from_millis(1200));
    let now2 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ep2 = make_two_root_epoch(2, now2, (now2, now2 + 3600));
    gw.store_mut()
        .activate_epoch(&ep2, ep2.policy_digest().as_bytes(), now2, now2 + 3600)
        .unwrap();
    assert!(
        capgate_runtime::local_session::submit_reviewed_session_decision(
            &sstore,
            &mut gw,
            capgate_runtime::local_session::SessionDecisionParams {
                session_id: v_cut.session_id(),
                expected_review_id: Some(m_cut.review_id()),
                op_bit: OP_BIT_WORKSPACE_APPLY,
                reviewer_chain_bytes: &reviewer_ns4_raw,
                reviewer_key: &reviewer,
                now: now2,
            },
        )
        .is_err()
    );
    let direct_cut_sub = sign_typed_action(
        &reviewer_ns4,
        &reviewer,
        ep2.policy(),
        2,
        now2,
        call_for(v_cut.session_id(), &m_cut),
    )
    .unwrap();
    assert_eq!(
        gw.submit_action(&direct_cut_sub).unwrap().outcome,
        Some(ExecOutcome::Failed)
    );
    assert_eq!(
        sstore
            .load_workspace_head(&ws_name, ProfileId::Default)
            .unwrap()
            .0
            .revision(),
        1
    );

    // Part 2: Defect 3a (`MissionGrantConstraintViolation`) across scope, excludes, mask, exp, and max_per_call!
    let mission_root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let mission_delegator = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let m_nb = now2 - 60;
    let m_exp = now2 + 1200;
    let mission_grant = mint_root_grant_v2(
        &mission_root,
        &mission_delegator.public_key(),
        Deployment {
            audience: CanonicalName::parse("mission-hq").unwrap(),
            workspace: random_object_id().unwrap(),
        },
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "intel").unwrap(),
            excludes: vec![
                ResourceScope::parse_fs(MatchMode::PrefixSubtree, "intel/classified").unwrap(),
            ],
            quotas: vec![
                QuotaLimit::new(0, 10, 50).unwrap(),
                QuotaLimit::new(1, 40, 200).unwrap(),
            ],
            mask: 0x03,
            can_delegate: true,
            not_before: m_nb,
            exp: m_exp,
        },
    )
    .unwrap();
    let mission_auth =
        MissionAuthority::from_mission_grant(vec![mission_root.public_key()], &mission_grant)
            .unwrap();

    let run_bad_enclave = |tag: &str,
                           scope_str: &str,
                           read_target: &str,
                           keep_exclude: bool,
                           mask: u64,
                           exp: u64,
                           per_call_slot1: u64|
     -> Result<_, SdkError> {
        let ed = dir.join(format!("bad_enc_{tag}"));
        let ws = ed.join("ws");
        let ev = ed.join("ev");
        let cu = ed.join("cu");
        fs::create_dir_all(ws.join("intel")).unwrap();
        fs::create_dir_all(ws.join("other")).unwrap();
        fs::write(ws.join("intel/map.bin"), vec![b'X'; 64]).unwrap();
        fs::write(ws.join("other/map.bin"), vec![b'Y'; 64]).unwrap();
        fs::create_dir_all(&ev).unwrap();

        let edep = Deployment {
            audience: CanonicalName::parse(&format!("bad-{tag}")).unwrap(),
            workspace: random_object_id().unwrap(),
        };
        let egw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let eep = build_epoch(
            edep.clone(),
            1,
            ProfileId::Default,
            EnforcementMode::Cooperative,
            mission_delegator.public_key(),
            egw_kp.public_key(),
            (now2 - 300, now2 + 3600),
        );
        let est = open_state(|| {
            StateStore::provision_with_window(
                &ed.join("state.sqlite"),
                &eep,
                &ws,
                now2 - 300,
                now2 + 3600,
            )
        })
        .unwrap();
        let eex = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut egw = Gateway::new(
            est,
            EvaluatorBackend::ReferenceRust,
            egw_kp,
            eex,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let eleaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let excludes = if keep_exclude {
            vec![ResourceScope::parse_fs(MatchMode::PrefixSubtree, "intel/classified").unwrap()]
        } else {
            Vec::new()
        };
        let echain_raw = mint_root_grant_v2(
            &mission_delegator,
            &eleaf.public_key(),
            edep.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, scope_str).unwrap(),
                excludes,
                quotas: vec![
                    QuotaLimit::new(0, 10, 20).unwrap(),
                    QuotaLimit::new(1, per_call_slot1, 80).unwrap(),
                ],
                mask,
                can_delegate: false,
                not_before: m_nb,
                exp,
            },
        )
        .unwrap();
        let echain = DelegationChain::decode_exact(&echain_raw).unwrap();
        let call = TypedToolCall::new_read_slice(
            ResourceScope::parse_fs(MatchMode::Exact, read_target).unwrap(),
            ReadSlice::new(0, 16).unwrap(),
        )
        .unwrap();
        let sub = sign_typed_action(&echain, &eleaf, eep.policy(), 1, now2, call).unwrap();
        assert_eq!(
            egw.submit_action(&sub).unwrap().outcome,
            Some(ExecOutcome::Succeeded)
        );
        let (cp_i, cp_h) = egw.append_checkpoint().unwrap();
        egw.export_bundle(&ev.join("audit.jsonl"), &ev.join("sidecar.bin"))
            .unwrap();
        let anc = ed.join("anc");
        fs::write(&anc, format!("{cp_i} {}\n", to_hex(&cp_h))).unwrap();
        init_custody_dir(
            &edep,
            &[CustodyEpochInput {
                policy_bytes: eep.policy_bytes(),
                trust_bytes: eep.trust_bytes(),
                valid_from: now2 - 300,
                valid_until: now2 + 3600,
            }],
            Some(&anc),
            &cu,
        )
        .unwrap();
        verify_and_merge_enclaves(
            &mission_auth,
            &[EnclaveBundleInput {
                label: CanonicalName::parse("unit").unwrap(),
                deployment: edep,
                bundle: ReceiptBundle {
                    jsonl: &ev.join("audit.jsonl"),
                    sidecar: &ev.join("sidecar.bin"),
                    trusted_history: &cu.join("history.bin"),
                    effective_intervals: &cu.join("intervals.txt"),
                    anchor: Some(&cu.join("anchor")),
                },
            }],
            VerificationRequirements {
                strict_verdict: false,
                require_anchor: true,
                require_final_anchor: true,
                require_strict_read_log: false,
            },
            Default::default(),
        )
    };

    // Baseline compliant enclave minted by `mission_delegator` succeeds!
    assert!(run_bad_enclave("valid", "intel", "intel/map.bin", true, 0x03, m_exp, 40).is_ok());
    // 1) Widened scope (`"other"` outside `"intel"`):
    assert!(matches!(
        run_bad_enclave("scope", "other", "other/map.bin", false, 0x03, m_exp, 40),
        Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::MissionGrantConstraintViolation { .. }
        ))
    ));
    // 2) Dropped carve-out exclude (`intel/classified` omitted):
    assert!(matches!(
        run_bad_enclave("drop-exc", "intel", "intel/map.bin", false, 0x03, m_exp, 40),
        Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::MissionGrantConstraintViolation { .. }
        ))
    ));
    // 3) Widened capability mask (`0x07` write bit vs `0x03` read+list):
    assert!(matches!(
        run_bad_enclave("mask", "intel", "intel/map.bin", true, 0x07, m_exp, 40),
        Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::MissionGrantConstraintViolation { .. }
        ))
    ));
    // 4) Exceeded `exp` (`m_exp + 60 > m_exp`):
    assert!(matches!(
        run_bad_enclave("exp", "intel", "intel/map.bin", true, 0x03, m_exp + 60, 40),
        Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::MissionGrantConstraintViolation { .. }
        ))
    ));
    // 5) Exceeded `max_per_call` (`60 > 40` on slot 1):
    assert!(matches!(
        run_bad_enclave("per-call", "intel", "intel/map.bin", true, 0x03, m_exp, 60),
        Err(SdkError::MergeVerificationFailed(
            MergeVerificationError::MissionGrantConstraintViolation { .. }
        ))
    ));
}
