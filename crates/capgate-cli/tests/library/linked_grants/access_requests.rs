//! Asking for more access, and approving it.

use super::*;

#[test]
fn two_domain_dynamic_elevation_cli_threshold_and_keyring_routing() {
    let (m1, m2, m3) = (
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
    );
    let th_pub =
        build_threshold_public_key(2, vec![m1.public_key(), m2.public_key(), m3.public_key()])
            .unwrap();
    let env = V3Env::new(ProfileId::Default, SuiteId::HybridEd25519MlDsa65);
    let (lead, leaf) = (
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
    );
    save_keypair_exclusive(&env.dir.join("leaf.key"), &env.dir.join("leaf.pub"), &leaf).unwrap();
    save_keypair_exclusive(&env.dir.join("m1.key"), &env.dir.join("m1.pub"), &m1).unwrap();
    save_keypair_exclusive(&env.dir.join("m2.key"), &env.dir.join("m2.pub"), &m2).unwrap();
    save_public_key(&env.dir.join("th.pub"), &th_pub).unwrap();

    let sess_a = mint_two_hop_session(
        &env.auth_root,
        &lead,
        &leaf,
        &env.deployment,
        env.now,
        vec![],
    );
    let sess_a_path = env.dir.join("sess_a.cap");
    fs::write(&sess_a_path, sess_a.raw()).unwrap();

    // Delegate warehouse namespace 2 from pay_root to 2-of-3 ThresholdV1 custodian `th_pub`.
    let wh_deleg = mint_root_grant_v2(
        &env.pay_root,
        &th_pub,
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: 2,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "warehouse/analytics")
                .unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 1,
            can_delegate: true,
            not_before: env.now - 30,
            exp: env.now + 900,
        },
    )
    .unwrap();
    let wh_deleg_path = env.dir.join("wh_deleg.cap");
    fs::write(&wh_deleg_path, &wh_deleg).unwrap();

    let store_dir = env.dir.join("access_store");
    let fs_supp = exercise_cli_fs_access_elevation(&env, &store_dir, &sess_a_path);
    let wh_supp =
        exercise_cli_threshold_warehouse_elevation(&env, &store_dir, &sess_a_path, &wh_deleg_path);
    exercise_access_negative_controls(&env, &sess_a, &leaf);
    exercise_keyring_routing_and_live_execution(&env, &leaf, sess_a, fs_supp, wh_supp);
}

fn exercise_cli_fs_access_elevation(
    env: &V3Env,
    store_dir: &Path,
    sess_a_path: &Path,
) -> DelegationChain {
    let now_s = env.now.to_string();
    let req1 = run_cli_ok(&[
        "access",
        "request",
        "--store",
        store_dir.to_str().unwrap(),
        "--policy",
        env.policy_path.to_str().unwrap(),
        "--trust",
        env.trust_path.to_str().unwrap(),
        "--session-chain",
        sess_a_path.to_str().unwrap(),
        "--leaf-key",
        env.dir.join("leaf.key").to_str().unwrap(),
        "--ops",
        "read_file",
        "--scope",
        "src/payments/stripe.rs",
        "--duration",
        "20m",
        "--reason",
        "Compare callback\x1b[31m!",
        "--issued-at",
        &now_s,
        "--json",
    ]);
    let j1: serde_json::Value = serde_json::from_str(&req1).unwrap();
    assert_eq!(j1["coalesced"], false);
    assert_eq!(j1["stage"], "Pending");
    // Session A expires at `now + 600`, so a `20m` (`1200s`) request MUST clamp to `now + 600`!
    assert_eq!(j1["deadline_ceiling"], env.now + 600);
    // ANSI escape sequence MUST have control characters stripped!
    let sanitized_reason = j1["untrusted_requester_reason"].as_str().unwrap();
    assert!(!sanitized_reason.contains('\x1b'));
    assert_eq!(sanitized_reason, "Compare callback [31m!");
    let req_id = j1["request_id"].as_str().unwrap().to_string();

    // Duplicate pending request coalesces deterministically (`"coalesced": true`, same `request_id`).
    let req2 = run_cli_ok(&[
        "access",
        "request",
        "--store",
        store_dir.to_str().unwrap(),
        "--policy",
        env.policy_path.to_str().unwrap(),
        "--trust",
        env.trust_path.to_str().unwrap(),
        "--session-chain",
        sess_a_path.to_str().unwrap(),
        "--leaf-key",
        env.dir.join("leaf.key").to_str().unwrap(),
        "--ops",
        "read_file",
        "--scope",
        "src/payments/stripe.rs",
        "--duration",
        "20m",
        "--issued-at",
        &now_s,
        "--json",
    ]);
    let j2: serde_json::Value = serde_json::from_str(&req2).unwrap();
    assert_eq!(j2["coalesced"], true);
    assert_eq!(j2["request_id"], req_id);

    let insp = run_cli_ok(&[
        "access",
        "inspect",
        "--store",
        store_dir.to_str().unwrap(),
        "--request",
        &req_id,
        "--issued-at",
        &now_s,
        "--json",
    ]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&insp).unwrap()["stage"],
        "Pending"
    );

    let fs_cap_out = env.dir.join("fs_supp.cap");
    let app = run_cli_ok(&[
        "access",
        "approve",
        "--store",
        store_dir.to_str().unwrap(),
        "--request",
        &req_id,
        "--policy",
        env.policy_path.to_str().unwrap(),
        "--trust",
        env.trust_path.to_str().unwrap(),
        "--issuer-key",
        env.dir.join("pay_root.key").to_str().unwrap(),
        "--duration",
        "5m",
        "--issued-at",
        &now_s,
        "--json",
    ]);
    let j_app: serde_json::Value = serde_json::from_str(&app).unwrap();
    assert_eq!(j_app["stage"], "ApprovedIssued");
    assert_eq!(j_app["approved_exp"], env.now + 300);

    let inst = run_cli_ok(&[
        "access",
        "install",
        "--store",
        store_dir.to_str().unwrap(),
        "--request",
        &req_id,
        "--leaf-key",
        env.dir.join("leaf.key").to_str().unwrap(),
        "--out",
        fs_cap_out.to_str().unwrap(),
        "--issued-at",
        &now_s,
        "--json",
    ]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&inst).unwrap()["stage"],
        "Installed"
    );
    let chain = DelegationChain::decode_exact(&read_input(&fs_cap_out).unwrap()).unwrap();
    assert!(chain.hops()[0].is_v3());
    assert!(!chain.hops()[0].body().can_delegate);
    chain
}

fn exercise_cli_threshold_warehouse_elevation(
    env: &V3Env,
    store_dir: &Path,
    sess_a_path: &Path,
    wh_deleg_path: &Path,
) -> DelegationChain {
    let now_s = env.now.to_string();
    let req = run_cli_ok(&[
        "access",
        "request",
        "--store",
        store_dir.to_str().unwrap(),
        "--policy",
        env.policy_path.to_str().unwrap(),
        "--trust",
        env.trust_path.to_str().unwrap(),
        "--session-chain",
        sess_a_path.to_str().unwrap(),
        "--leaf-key",
        env.dir.join("leaf.key").to_str().unwrap(),
        "--namespace",
        "2",
        "--mask",
        "1",
        "--scope",
        "warehouse/analytics/refunds",
        "--duration",
        "5m",
        "--issued-at",
        &now_s,
        "--json",
    ]);
    let req_id = serde_json::from_str::<serde_json::Value>(&req).unwrap()["request_id"]
        .as_str()
        .unwrap()
        .to_string();
    let intent_path = env.dir.join("wh_approve.intent");
    run_cli_ok(&[
        "access",
        "prepare-approve",
        "--store",
        store_dir.to_str().unwrap(),
        "--request",
        &req_id,
        "--policy",
        env.policy_path.to_str().unwrap(),
        "--trust",
        env.trust_path.to_str().unwrap(),
        "--threshold-pub",
        env.dir.join("th.pub").to_str().unwrap(),
        "--issuer-chain",
        wh_deleg_path.to_str().unwrap(),
        "--duration",
        "5m",
        "--issued-at",
        &now_s,
        "--out",
        intent_path.to_str().unwrap(),
    ]);
    let (s1, s2) = (env.dir.join("s1.share"), env.dir.join("s2.share"));
    for (k, out) in [("m1.key", &s1), ("m2.key", &s2)] {
        run_cli_ok(&[
            "cosign",
            "sign-share",
            "--intent",
            intent_path.to_str().unwrap(),
            "--signer-key",
            env.dir.join(k).to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ]);
    }
    let wh_out = env.dir.join("wh_supp.cap");
    // Negative control: preparing a wider/different threshold intent (for `warehouse/analytics/other`)
    // signed by `m1` + `m2` MUST be rejected fail-closed when passed as `--intent` for `req_id`!
    let (bad_deps, _) = extract_chain_dependencies(
        &[(&read_input(sess_a_path).unwrap(), None)],
        &env.deployment,
    )
    .unwrap();
    let forged_intent = capgate_sdk::prepare_threshold_attenuation_v3(
        &capgate_sdk::load_public_key(&env.dir.join("th.pub")).unwrap(),
        &read_input(wh_deleg_path).unwrap(),
        &capgate_sdk::load_public_key(&env.dir.join("leaf.pub")).unwrap(),
        GrantV2Params {
            namespace_id: 2,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "warehouse/analytics/other")
                .unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 1,
            can_delegate: false,
            not_before: env.now,
            exp: env.now + 300,
        },
        bad_deps,
    )
    .unwrap();
    let forged_intent_path = env.dir.join("forged.intent");
    fs::write(&forged_intent_path, &forged_intent).unwrap();
    let (fs1, fs2) = (env.dir.join("fs1.share"), env.dir.join("fs2.share"));
    for (k, out) in [("m1.key", &fs1), ("m2.key", &fs2)] {
        run_cli_ok(&[
            "cosign",
            "sign-share",
            "--intent",
            forged_intent_path.to_str().unwrap(),
            "--signer-key",
            env.dir.join(k).to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ]);
    }
    assert!(
        !run_cli(&[
            "access",
            "approve",
            "--store",
            store_dir.to_str().unwrap(),
            "--request",
            &req_id,
            "--policy",
            env.policy_path.to_str().unwrap(),
            "--trust",
            env.trust_path.to_str().unwrap(),
            "--threshold-pub",
            env.dir.join("th.pub").to_str().unwrap(),
            "--issuer-chain",
            wh_deleg_path.to_str().unwrap(),
            "--intent",
            forged_intent_path.to_str().unwrap(),
            "--share",
            fs1.to_str().unwrap(),
            "--share",
            fs2.to_str().unwrap(),
            "--duration",
            "5m",
            "--issued-at",
            &now_s,
            "--out",
            wh_out.to_str().unwrap(),
        ])
        .status
        .success()
    );

    run_cli_ok(&[
        "access",
        "approve",
        "--store",
        store_dir.to_str().unwrap(),
        "--request",
        &req_id,
        "--policy",
        env.policy_path.to_str().unwrap(),
        "--trust",
        env.trust_path.to_str().unwrap(),
        "--threshold-pub",
        env.dir.join("th.pub").to_str().unwrap(),
        "--issuer-chain",
        wh_deleg_path.to_str().unwrap(),
        "--intent",
        intent_path.to_str().unwrap(),
        "--share",
        s1.to_str().unwrap(),
        "--share",
        s2.to_str().unwrap(),
        "--duration",
        "5m",
        "--issued-at",
        &now_s,
        "--out",
        wh_out.to_str().unwrap(),
    ]);
    let chain = DelegationChain::decode_exact(&read_input(&wh_out).unwrap()).unwrap();
    assert_eq!(chain.hops().len(), 2);
    assert!(chain.hops()[1].is_v3());
    chain
}

fn exercise_access_negative_controls(env: &V3Env, sess_a: &DelegationChain, leaf: &KeyPair) {
    let store = AccessStore::open_or_init(&env.dir.join("neg_access_store")).unwrap();
    // 1. PrefixSubtree request is rejected (`Exact` required per Spec 0021 §3.2.2).
    assert!(matches!(
        store.submit_request(
            &env.epoch,
            AccessRequestSubmission {
                session_chain_bytes: sess_a.raw(),
                leaf_key: leaf,
                namespace_id: 1,
                op_mask: 1,
                target_scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/payments")
                    .unwrap(),
                requested_duration_s: 60,
                reason: "broad",
                now: env.now,
            },
        ),
        Err(SdkError::InvalidInput(_))
    ));

    // 2. Self-approval rejected when requester leaf tries to approve its own request!
    let (v_self, _) = store
        .submit_request(
            &env.epoch,
            AccessRequestSubmission {
                session_chain_bytes: sess_a.raw(),
                leaf_key: leaf,
                namespace_id: 1,
                op_mask: 1,
                target_scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs")
                    .unwrap(),
                requested_duration_s: 60,
                reason: "self",
                now: env.now,
            },
        )
        .unwrap();
    assert!(matches!(
        store.approve_request(
            &env.epoch,
            v_self.request_id(),
            ApprovalAuthority::SingleKey {
                issuer_key: leaf,
                issuer_chain_bytes: None,
            },
            ApprovalTerms {
                approved_duration_s: Some(60),
                quotas: vec![],
                now: env.now,
            },
        ),
        Err(SdkError::InvalidInput(_))
    ));
    let cancelled = store
        .cancel_request(v_self.request_id(), leaf, env.now)
        .unwrap();
    assert_eq!(cancelled.stage(), AccessRequestStage::Cancelled);

    // 3. Rate-limit flood rejects > 8 distinct pending requests per leaf.
    for idx in 0..8u8 {
        store
            .submit_request(
                &env.epoch,
                AccessRequestSubmission {
                    session_chain_bytes: sess_a.raw(),
                    leaf_key: leaf,
                    namespace_id: 1,
                    op_mask: 1,
                    target_scope: ResourceScope::parse_fs(
                        MatchMode::Exact,
                        &format!("src/payments/f{idx}.rs"),
                    )
                    .unwrap(),
                    requested_duration_s: 60,
                    reason: "scan",
                    now: env.now,
                },
            )
            .unwrap();
    }
    assert!(matches!(
        store.submit_request(
            &env.epoch,
            AccessRequestSubmission {
                session_chain_bytes: sess_a.raw(),
                leaf_key: leaf,
                namespace_id: 1,
                op_mask: 1,
                target_scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/f9.rs")
                    .unwrap(),
                requested_duration_s: 60,
                reason: "flood",
                now: env.now,
            },
        ),
        Err(SdkError::InvalidInput(_))
    ));
}

fn exercise_keyring_routing_and_live_execution(
    env: &V3Env,
    leaf: &KeyPair,
    sess_a: DelegationChain,
    fs_supp: DelegationChain,
    wh_supp: DelegationChain,
) {
    let mut keyring = CapabilityKeyring::new(leaf, vec![(sess_a, 1)], vec![]).unwrap();
    assert_eq!(keyring.install_chain(leaf, fs_supp, 1).unwrap(), 1);
    assert_eq!(keyring.install_chain(leaf, wh_supp, 1).unwrap(), 2);

    let mut gw = env.open_gateway();
    for (expected_idx, call) in [
        (
            0usize,
            TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/auth/login.rs").unwrap(),
                None,
            )
            .unwrap(),
        ),
        (
            1usize,
            TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
                None,
            )
            .unwrap(),
        ),
        (
            2usize,
            make_warehouse_call(
                leaf.suite(),
                ResourceScope::parse_resource(MatchMode::Exact, "warehouse/analytics/refunds")
                    .unwrap(),
                5,
            ),
        ),
    ] {
        let (idx, sub) = keyring
            .sign_call(env.epoch.policy(), env.now, call)
            .unwrap();
        assert_eq!(idx, expected_idx);
        let res = gw.submit_action(&sub).unwrap();
        assert_eq!(res.decision.decision, DecisionKind::Allow);
        assert_eq!(res.outcome, Some(ExecOutcome::Succeeded));
        keyring.observe_decision(idx, &res.decision);
    }
    let sib_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/payments/ledger.rs").unwrap(),
        None,
    )
    .unwrap();
    assert!(matches!(
        keyring.sign_call(env.epoch.policy(), env.now, sib_call),
        Err(SdkError::Keyring(KeyringError::NoMatchingChain))
    ));
    drop(gw);
    env.checkpoint_and_verify()
        .verify(
            &env.deployment,
            VerificationRequirements {
                require_anchor: true,
                require_final_anchor: true,
                ..Default::default()
            },
        )
        .unwrap();

    assert_keyring_mask_non_union_expiry_and_ambiguous_tie(env, leaf);
}

fn assert_keyring_mask_non_union_expiry_and_ambiguous_tie(env: &V3Env, leaf: &KeyPair) {
    let mk_fs = |mode: MatchMode, path: &str, mask: u64, nb: u64, exp: u64| {
        let raw = mint_root_grant_v2(
            &env.auth_root,
            &leaf.public_key(),
            env.deployment.clone(),
            GrantV2Params {
                namespace_id: 1,
                scope: ResourceScope::parse_fs(mode, path).unwrap(),
                excludes: vec![],
                quotas: vec![],
                mask,
                can_delegate: false,
                not_before: nb,
                exp,
            },
        )
        .unwrap();
        DelegationChain::decode_exact(&raw).unwrap()
    };
    let read_m = CallOperation::ReadFile.required_mask();
    let write_m = CallOperation::WriteFile.required_mask();

    // 1. Never union masks across chains (`READ` on c_r + `WRITE` on c_w cannot satisfy `READ | WRITE`).
    let c_r = mk_fs(
        MatchMode::Exact,
        "src/auth/login.rs",
        read_m,
        env.now - 30,
        env.now + 300,
    );
    let c_w = mk_fs(
        MatchMode::Exact,
        "src/auth/login.rs",
        write_m,
        env.now - 30,
        env.now + 300,
    );
    let target = ResourceScope::parse_fs(MatchMode::Exact, "src/auth/login.rs").unwrap();
    assert_eq!(
        capgate_sdk::select_unambiguous_chain_at(
            &[c_r.clone(), c_w],
            &[],
            1,
            read_m | write_m,
            &target,
            Some(env.now),
        ),
        Err(KeyringError::NoMatchingChain)
    );

    // 2. Expired exact chain is ignored when a fresh exact chain is active at `now`.
    let c_expired = mk_fs(
        MatchMode::Exact,
        "src/auth/login.rs",
        read_m,
        env.now - 200,
        env.now - 10,
    );
    assert_eq!(
        capgate_sdk::select_unambiguous_chain_at(
            &[c_expired, c_r.clone()],
            &[],
            1,
            read_m,
            &target,
            Some(env.now),
        ),
        Ok(1)
    );

    // 3. Deeper prefix beats shallower prefix, and equal-specificity active chains fail closed
    //    with `KeyringError::AmbiguousChainRoute`!
    let c_shallow = mk_fs(
        MatchMode::PrefixSubtree,
        "src/auth",
        read_m,
        env.now - 30,
        env.now + 300,
    );
    let c_deep = mk_fs(
        MatchMode::PrefixSubtree,
        "src/auth/oauth",
        read_m,
        env.now - 30,
        env.now + 300,
    );
    let deep_target = ResourceScope::parse_fs(MatchMode::Exact, "src/auth/oauth/cb.rs").unwrap();
    assert_eq!(
        capgate_sdk::select_unambiguous_chain_at(
            &[c_shallow, c_deep],
            &[],
            1,
            read_m,
            &deep_target,
            Some(env.now),
        ),
        Ok(1)
    );
    let c_r_tie = mk_fs(
        MatchMode::Exact,
        "src/auth/login.rs",
        read_m,
        env.now - 30,
        env.now + 300,
    );
    assert_eq!(
        capgate_sdk::select_unambiguous_chain_at(
            &[c_r, c_r_tie],
            &[],
            1,
            read_m,
            &target,
            Some(env.now),
        ),
        Err(KeyringError::AmbiguousChainRoute)
    );
}

#[test]
fn cli_depends_on_grant_attenuate_and_cosign_clamp_and_verify() {
    let env = V3Env::new(ProfileId::Default, SuiteId::HybridEd25519MlDsa65);
    let (lead, mid, leaf) = (
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
    );
    save_keypair_exclusive(&env.dir.join("mid.key"), &env.dir.join("mid.pub"), &mid).unwrap();
    save_keypair_exclusive(&env.dir.join("leaf.key"), &env.dir.join("leaf.pub"), &leaf).unwrap();
    let sess_a = mint_two_hop_session(
        &env.auth_root,
        &lead,
        &leaf,
        &env.deployment,
        env.now,
        vec![],
    );
    let sess_a_path = env.dir.join("sess_a_cli.cap");
    fs::write(&sess_a_path, sess_a.raw()).unwrap();

    let ws_hex = to_hex(env.deployment.workspace.as_bytes());
    let nb_s = (env.now - 30).to_string();
    let over_exp_s = (env.now + 1800).to_string();
    let p_cap = env.dir.join("cli_v3_parent.cap");
    run_cli_ok(&[
        "grant",
        "--root-key",
        env.dir.join("pay_root.key").to_str().unwrap(),
        "--child-pub",
        env.dir.join("mid.pub").to_str().unwrap(),
        "--audience",
        env.deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--match",
        "prefix",
        "--scope",
        "src/payments",
        "--ops",
        "read_file",
        "--can-delegate",
        "--not-before",
        &nb_s,
        "--exp",
        &over_exp_s,
        "--depends-on",
        &format!("{}:0", sess_a_path.display()),
        "--out",
        p_cap.to_str().unwrap(),
    ]);
    let c_cap = env.dir.join("cli_v3_child.cap");
    run_cli_ok(&[
        "attenuate",
        "--parent-key",
        env.dir.join("mid.key").to_str().unwrap(),
        "--parent-chain",
        p_cap.to_str().unwrap(),
        "--child-pub",
        env.dir.join("leaf.pub").to_str().unwrap(),
        "--match",
        "exact",
        "--scope",
        "src/payments/stripe.rs",
        "--ops",
        "read_file",
        "--not-before",
        &nb_s,
        "--exp",
        &over_exp_s,
        "--depends-on",
        sess_a_path.to_str().unwrap(),
        "--out",
        c_cap.to_str().unwrap(),
    ]);
    let decoded = DelegationChain::decode_exact(&read_input(&c_cap).unwrap()).unwrap();
    assert_eq!(decoded.hops()[1].body().exp, env.now + 600);
    assert_eq!(decoded.hops()[1].dependencies().len(), 2);
    verify_chain(&decoded, &env.epoch, env.now).unwrap();

    // Item 1 check: attenuating a `Hop.version = 3` parent WITHOUT `--depends-on`, `--namespace`,
    // `--quota`, or `--exclude-*` lifts pure v1 CLI flags cleanly into `Hop.version = 3`!
    let lifted_cap = env.dir.join("cli_v3_lifted.cap");
    run_cli_ok(&[
        "attenuate",
        "--parent-key",
        env.dir.join("mid.key").to_str().unwrap(),
        "--parent-chain",
        p_cap.to_str().unwrap(),
        "--child-pub",
        env.dir.join("leaf.pub").to_str().unwrap(),
        "--match",
        "exact",
        "--scope",
        "src/payments/stripe.rs",
        "--ops",
        "read_file",
        "--not-before",
        &nb_s,
        "--exp",
        &(env.now + 300).to_string(),
        "--out",
        lifted_cap.to_str().unwrap(),
    ]);
    let lifted = DelegationChain::decode_exact(&read_input(&lifted_cap).unwrap()).unwrap();
    assert!(lifted.hops()[1].is_v3());
    assert_eq!(lifted.hops()[1].dependencies().len(), 1);
    verify_chain(&lifted, &env.epoch, env.now).unwrap();
}

#[test]
fn round_one_audit_access_store_authorization_and_poisoning_defenses() {
    let (m1, m2, m3) = (
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
    );
    let th_pub =
        build_threshold_public_key(2, vec![m1.public_key(), m2.public_key(), m3.public_key()])
            .unwrap();
    let env = V3Env::new(ProfileId::Default, SuiteId::HybridEd25519MlDsa65);
    let (lead, leaf, intruder) = (
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
    );
    let sess_a = mint_two_hop_session(
        &env.auth_root,
        &lead,
        &leaf,
        &env.deployment,
        env.now,
        vec![],
    );
    let store = AccessStore::open_or_init(&env.dir.join("r1_access_store")).unwrap();

    // Item 5a & 5b: Submit pending request, prove `inspect_request(..., u64::MAX)` reports
    // `Expired` in memory WITHOUT poisoning disk, and prove random untrusted `intruder` CANNOT
    // `deny_request`!
    let (pending, _) = store
        .submit_request(
            &env.epoch,
            AccessRequestSubmission {
                session_chain_bytes: sess_a.raw(),
                leaf_key: &leaf,
                namespace_id: 1,
                op_mask: 1,
                target_scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs")
                    .unwrap(),
                requested_duration_s: 300,
                reason: "audit",
                now: env.now,
            },
        )
        .unwrap();
    let future_view = store
        .inspect_request(pending.request_id(), u64::MAX)
        .unwrap();
    assert_eq!(future_view.stage(), AccessRequestStage::Expired);
    assert!(
        store
            .deny_request(&env.epoch, pending.request_id(), &intruder, None, env.now)
            .is_err()
    );
    // Real `approve_request` at `env.now` STILL SUCCEEDS because `inspect_request` did not mutate disk!
    let (approved, _) = store
        .approve_request(
            &env.epoch,
            pending.request_id(),
            ApprovalAuthority::SingleKey {
                issuer_key: &env.pay_root,
                issuer_chain_bytes: None,
            },
            ApprovalTerms {
                approved_duration_s: Some(180),
                quotas: vec![],
                now: env.now + 5,
            },
        )
        .unwrap();
    assert_eq!(approved.stage(), AccessRequestStage::ApprovedIssued);

    // Item 5c: `intruder` cannot install OR expire-poison (`u64::MAX`) `approved`, clock rollback
    // (`env.now + 4 < decided_at`) is rejected, and real `leaf` installs cleanly!
    assert!(
        store
            .record_installed(pending.request_id(), &intruder, env.now + 6)
            .is_err()
    );
    assert!(
        store
            .record_installed(pending.request_id(), &intruder, u64::MAX)
            .is_err()
    );
    assert!(
        store
            .record_installed(pending.request_id(), &leaf, env.now + 4)
            .is_err()
    );
    let (installed, _) = store
        .record_installed(pending.request_id(), &leaf, env.now + 6)
        .unwrap();
    assert_eq!(installed.stage(), AccessRequestStage::Installed);

    // Authorized `deny_request` via a delegated `--issuer-chain` succeeds!
    assert_delegated_denial_extra_dep_smuggling_and_five_hop_reject(
        &env, &store, &sess_a, &leaf, &th_pub, &m1, &m2,
    );
}

fn assert_delegated_denial_extra_dep_smuggling_and_five_hop_reject(
    env: &V3Env,
    store: &AccessStore,
    sess_a: &DelegationChain,
    leaf: &KeyPair,
    th_pub: &capgate_protocol::EncodedKey,
    m1: &KeyPair,
    m2: &KeyPair,
) {
    let pay_delegate = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let pay_deleg_chain = mint_root_grant_v2(
        &env.pay_root,
        &pay_delegate.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: 1,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/payments").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 1,
            can_delegate: true,
            not_before: env.now - 30,
            exp: env.now + 600,
        },
    )
    .unwrap();
    let (p2, _) = store
        .submit_request(
            &env.epoch,
            AccessRequestSubmission {
                session_chain_bytes: sess_a.raw(),
                leaf_key: leaf,
                namespace_id: 1,
                op_mask: 1,
                target_scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/ledger.rs")
                    .unwrap(),
                requested_duration_s: 120,
                reason: "ledger",
                now: env.now,
            },
        )
        .unwrap();
    let denied = store
        .deny_request(
            &env.epoch,
            p2.request_id(),
            &pay_delegate,
            Some(&pay_deleg_chain),
            env.now + 1,
        )
        .unwrap();
    assert_eq!(denied.stage(), AccessRequestStage::Denied);

    // Item 5d (part 1): Smuggling an EXTRA unapproved TombstoneDependency into a ThresholdIntent!
    let th_deleg = mint_root_grant_v2(
        &env.pay_root,
        th_pub,
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: 2,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, "warehouse/analytics")
                .unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 1,
            can_delegate: true,
            not_before: env.now - 30,
            exp: env.now + 600,
        },
    )
    .unwrap();
    let (p_th, _) = store
        .submit_request(
            &env.epoch,
            AccessRequestSubmission {
                session_chain_bytes: sess_a.raw(),
                leaf_key: leaf,
                namespace_id: 2,
                op_mask: 1,
                target_scope: ResourceScope::parse_resource(
                    MatchMode::Exact,
                    "warehouse/analytics/refunds",
                )
                .unwrap(),
                requested_duration_s: 120,
                reason: "th",
                now: env.now,
            },
        )
        .unwrap();
    let (mut smuggled_deps, _) =
        extract_chain_dependencies(&[(sess_a.raw(), None)], &env.deployment).unwrap();
    let extra_chain = DelegationChain::decode_exact(&pay_deleg_chain).unwrap();
    smuggled_deps.push(TombstoneDependency::from_chain_hop(&extra_chain, 0).unwrap());
    let smuggled_intent = capgate_sdk::prepare_threshold_attenuation_v3(
        th_pub,
        &th_deleg,
        &leaf.public_key(),
        GrantV2Params {
            namespace_id: 2,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "warehouse/analytics/refunds")
                .unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: 1,
            can_delegate: false,
            not_before: env.now,
            exp: env.now + 120,
        },
        smuggled_deps,
    )
    .unwrap();
    let sh1 = capgate_sdk::sign_threshold_intent_share(&smuggled_intent, m1).unwrap();
    let sh2 = capgate_sdk::sign_threshold_intent_share(&smuggled_intent, m2).unwrap();
    assert!(
        store
            .approve_request(
                &env.epoch,
                p_th.request_id(),
                ApprovalAuthority::ThresholdQuorum {
                    threshold_pub: th_pub,
                    issuer_chain_bytes: Some(&th_deleg),
                    intent_bytes: &smuggled_intent,
                    share_blobs: &[sh1, sh2],
                },
                ApprovalTerms {
                    approved_duration_s: Some(120),
                    quotas: vec![],
                    now: env.now,
                },
            )
            .is_err()
    );

    // Item 5d (part 2): 5-hop session chain exceeds `MAX_HOP_DEPENDENCIES = 4` and is rejected upfront!
    let five_hop_leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let five_hop_raw = mint_five_hop_session(env, &five_hop_leaf);
    assert!(
        store
            .submit_request(
                &env.epoch,
                AccessRequestSubmission {
                    session_chain_bytes: &five_hop_raw,
                    leaf_key: &five_hop_leaf,
                    namespace_id: 1,
                    op_mask: 1,
                    target_scope: ResourceScope::parse_fs(
                        MatchMode::Exact,
                        "src/payments/stripe.rs",
                    )
                    .unwrap(),
                    requested_duration_s: 60,
                    reason: "5hop",
                    now: env.now,
                },
            )
            .is_err()
    );
}

fn mint_five_hop_session(env: &V3Env, final_leaf: &KeyPair) -> Vec<u8> {
    let k1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let k2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let k3 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let k4 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let mk_p = |can_delegate: bool, exp_off: u64| GrantV2Params {
        namespace_id: 1,
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
        excludes: vec![],
        quotas: vec![],
        mask: 1,
        can_delegate,
        not_before: env.now - 30,
        exp: env.now + exp_off,
    };
    let h0 = mint_root_grant_v2(
        &env.auth_root,
        &k1.public_key(),
        env.deployment.clone(),
        mk_p(true, 900),
    )
    .unwrap();
    let h1 = attenuate_grant_v2(&k1, &h0, &k2.public_key(), mk_p(true, 850)).unwrap();
    let h2 = attenuate_grant_v2(&k2, &h1, &k3.public_key(), mk_p(true, 800)).unwrap();
    let h3 = attenuate_grant_v2(&k3, &h2, &k4.public_key(), mk_p(true, 750)).unwrap();
    attenuate_grant_v2(&k4, &h3, &final_leaf.public_key(), mk_p(false, 700)).unwrap()
}
