//! Grants and revocations that need several signers.

use super::*;

#[cfg(unix)]
#[test]
fn sdk_threshold_root_and_socket_quorum_revocation_verify_offline_from_genesis() {
    let dir = std::env::temp_dir().join(format!(
        "cg-th-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws/src")).unwrap();
    fs::write(dir.join("ws/src/data"), "quorum-protected").unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let r1 = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let r2 = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let r3 = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let outsider = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    capgate_sdk::save_secret_key(&dir.join("gw.key"), &gw_kp).unwrap();

    // Provision a deployment whose Root Trust Anchor IS a 2-of-3 ThresholdV1 public key!
    let threshold_root = capgate_sdk::build_threshold_public_key(
        2,
        vec![r1.public_key(), r2.public_key(), r3.public_key()],
    )
    .unwrap();
    let deployment = Deployment {
        audience: CanonicalName::parse("quorum.root").unwrap(),
        workspace: ObjectId::from_bytes([0x5a; 16]).unwrap(),
    };
    let epoch = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: threshold_root.clone(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build()
    .unwrap();

    let state = dir.join("state.db");
    let pol_path = dir.join("policy.bin");
    let trust_path = dir.join("trust.bin");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    let custody = dir.join("custody");
    let sock = PathBuf::from(format!(
        "/tmp/cgq-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..10]
    ));
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&sock)
            .unwrap();
    }
    let sock_file = sock.join("s.sock");

    {
        let _guard = opening();
        capgate_runtime::ProvisionFiles {
            policy: Some(&pol_path),
            trust: Some(&trust_path),
            ..Default::default()
        }
        .provision(&state, &dir.join("ws"), &epoch, now - 300, now + 3600)
        .unwrap();
    }

    // Co-sign root grant with `r1` and `r3`.
    let grant_intent = capgate_sdk::prepare_threshold_root_grant(
        &threshold_root,
        &leaf.public_key(),
        deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
            mask: 1,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
    )
    .unwrap();
    let gs1 = capgate_sdk::sign_threshold_intent_share(&grant_intent, &r1).unwrap();
    let gs3 = capgate_sdk::sign_threshold_intent_share(&grant_intent, &r3).unwrap();
    let chain_bytes = capgate_sdk::assemble_threshold_intent(&grant_intent, &[gs1, gs3]).unwrap();

    // Co-sign root revocation order with `r2` and `r3`.
    let rev_intent = capgate_sdk::prepare_threshold_revocation(
        &threshold_root,
        &chain_bytes,
        0,
        epoch.policy(),
        now,
    )
    .unwrap();
    let rs2 = capgate_sdk::sign_threshold_intent_share(&rev_intent, &r2).unwrap();
    let rs3 = capgate_sdk::sign_threshold_intent_share(&rev_intent, &r3).unwrap();
    let rev_bytes = capgate_sdk::assemble_threshold_intent(&rev_intent, &[rs2, rs3]).unwrap();

    let mut gw = {
        let _guard = opening();
        GatewayConfig {
            deployment: deployment.clone(),
            state: &state,
            gateway_key: &dir.join("gw.key"),
            workspace: &dir.join("ws"),
            exports: None,
        }
        .open(load_secret_key)
        .unwrap()
    };
    let server = capgate_runtime::GatewayServer::bind(&gw, &sock_file, 0o600, None).unwrap();
    let srv_thread = std::thread::spawn(move || server.serve(&mut gw, Some(3)).unwrap());

    let gw_pub = gw_kp.public_key();
    let mut leaf_client = capgate_sdk::CallerClient::connect(&sock_file, &gw_pub, &leaf).unwrap();
    let chain = capgate_protocol::DelegationChain::decode_exact(&chain_bytes).unwrap();
    let sub = sign_typed_action(
        &chain,
        &leaf,
        epoch.policy(),
        1,
        now,
        TypedToolCall::new(
            CallOperation::ReadFile,
            ResourceScope::parse_fs(MatchMode::Exact, "src/data").unwrap(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let act_res = leaf_client.submit_action(&sub).unwrap();
    assert_eq!(act_res.decision.decision, DecisionKind::Allow);
    assert_eq!(act_res.output.as_deref(), Some(&b"quorum-protected"[..]));

    // An outsider NOT in the 2-of-3 quorum is rejected with WrongPrincipal when attempting to
    // deliver the quorum revocation over IPC!
    let mut outsider_client =
        capgate_sdk::CallerClient::connect(&sock_file, &gw_pub, &outsider).unwrap();
    assert!(outsider_client.submit_revoke(&rev_bytes).is_err());

    // Any genuine quorum member (even `r1`, who didn't sign `rs2`/`rs3`!) can deliver the
    // assembled `2-of-3` revocation over IPC!
    let mut r1_client = capgate_sdk::CallerClient::connect(&sock_file, &gw_pub, &r1).unwrap();
    let rev_res = r1_client.submit_revoke(&rev_bytes).unwrap();
    assert_eq!(rev_res.decision.decision, DecisionKind::RevokedAck);
    assert_eq!(srv_thread.join().unwrap(), 3);

    {
        let _guard = opening();
        GatewayConfig {
            deployment: deployment.clone(),
            state: &state,
            gateway_key: &dir.join("gw.key"),
            workspace: &dir.join("ws"),
            exports: Some(ExportPaths {
                jsonl: &jsonl,
                sidecar: &sidecar,
            }),
        }
        .checkpoint(Some(&anchor), load_secret_key)
        .unwrap();
    }
    let pol_bytes = fs::read(&pol_path).unwrap();
    let trust_bytes = fs::read(&trust_path).unwrap();
    capgate_sdk::init_custody_dir(
        &deployment,
        &[capgate_sdk::CustodyEpochInput {
            policy_bytes: &pol_bytes,
            trust_bytes: &trust_bytes,
            valid_from: now - 300,
            valid_until: now + 3600,
        }],
        Some(&anchor),
        &custody,
    )
    .unwrap();

    let report = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    }
    .verify(
        &deployment,
        VerificationRequirements {
            require_anchor: true,
            require_final_anchor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.allowed_count, 1);
    assert_eq!(report.revoked_count, 1);
    let _ = fs::remove_dir_all(&sock);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn threshold_root_rotation_and_shared_intermediate_cosigner_verify_across_epochs() {
    let dir = std::env::temp_dir().join(format!(
        "cg-th-rot-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws/src/auth")).unwrap();
    fs::create_dir_all(dir.join("ws/src/pay")).unwrap();
    fs::write(dir.join("ws/src/auth/token.txt"), "auth-ok").unwrap();
    fs::write(dir.join("ws/src/pay/ledger.txt"), "pay-ok").unwrap();

    let t0 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Hybrid PQ composite custodians (`SuiteId::HybridEd25519MlDsa65`) to prove RFC 10073 §9.3
    // component ownership tracks `kid(base_member_key)` across epochs and sibling quorums!
    let root_a = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_b = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_c = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_d = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    capgate_sdk::save_secret_key(&dir.join("gw.key"), &gw_kp).unwrap();

    let analyzer = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let auth_lead = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let pay_lead = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_auth = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let worker_pay = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    // Epoch 1: 2-of-3 root quorum (A, B, C).
    let root_q1 = capgate_sdk::build_threshold_public_key(
        2,
        vec![
            root_a.public_key(),
            root_b.public_key(),
            root_c.public_key(),
        ],
    )
    .unwrap();
    let deployment = Deployment {
        audience: CanonicalName::parse("quorum.rotate").unwrap(),
        workspace: ObjectId::from_bytes([0x6b; 16]).unwrap(),
    };
    let epoch1 = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root_q1.clone(),
        gateway: gw_kp.public_key(),
        valid_from: t0 - 300,
        valid_until: t0 + 3600,
    }
    .build()
    .unwrap();

    let state = dir.join("state.db");
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    let custody = dir.join("custody");

    let guard = opening();
    capgate_runtime::ProvisionFiles::default()
        .provision(&state, &dir.join("ws"), &epoch1, t0 - 300, t0 + 3600)
        .unwrap();

    // Negative check: smuggling root custodian `root_a` into a delegated intermediate quorum MUST fail!
    let bad_intermediate = capgate_sdk::build_threshold_public_key(
        2,
        vec![root_a.public_key(), auth_lead.public_key()],
    )
    .unwrap();
    let bad_root_intent = capgate_sdk::prepare_threshold_root_grant(
        &root_q1,
        &bad_intermediate,
        deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
            mask: 1,
            can_delegate: true,
            not_before: t0 - 20,
            exp: t0 + 300,
        },
    )
    .unwrap();
    let b1 = capgate_sdk::sign_threshold_intent_share(&bad_root_intent, &root_a).unwrap();
    let b2 = capgate_sdk::sign_threshold_intent_share(&bad_root_intent, &root_c).unwrap();
    let bad_chain_raw =
        capgate_sdk::assemble_threshold_intent(&bad_root_intent, &[b1, b2]).unwrap();
    let bad_chain = capgate_protocol::DelegationChain::decode_exact(&bad_chain_raw).unwrap();
    assert!(capgate_crypto::verify_chain(&bad_chain, &epoch1, t0).is_err());

    // Execute an action under Epoch 1 rooted at (A, B, C).
    let ep1_intent = capgate_sdk::prepare_threshold_root_grant(
        &root_q1,
        &worker_auth.public_key(),
        deployment.clone(),
        GrantParams {
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/auth/token.txt").unwrap(),
            mask: 1,
            can_delegate: false,
            not_before: t0 - 20,
            exp: t0 + 300,
        },
    )
    .unwrap();
    let e1_s1 = capgate_sdk::sign_threshold_intent_share(&ep1_intent, &root_a).unwrap();
    let e1_s2 = capgate_sdk::sign_threshold_intent_share(&ep1_intent, &root_c).unwrap();
    let ep1_chain_raw =
        capgate_sdk::assemble_threshold_intent(&ep1_intent, &[e1_s1, e1_s2]).unwrap();
    let ep1_chain = capgate_protocol::DelegationChain::decode_exact(&ep1_chain_raw).unwrap();

    let cfg = GatewayConfig {
        deployment: deployment.clone(),
        state: &state,
        gateway_key: &dir.join("gw.key"),
        workspace: &dir.join("ws"),
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    {
        let mut gw = cfg.open(load_secret_key).unwrap();
        let sub1 = sign_typed_action(
            &ep1_chain,
            &worker_auth,
            epoch1.policy(),
            1,
            t0,
            TypedToolCall::new(
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/auth/token.txt").unwrap(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        let res1 = gw.submit_action(&sub1).unwrap();
        assert_eq!(res1.decision.decision, DecisionKind::Allow);
        gw.finalize_checkpoint_or_halt().unwrap();
    }

    // Advance wall clock by >= 1s so Epoch 2's half-open `[t_rot, t_rot + 3600)` strictly follows Epoch 1's event.
    let prev_hwm = StateStore::open_existing(&state, &deployment)
        .unwrap()
        .clock_high_water()
        .unwrap();
    let t_rot = loop {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if now_s > prev_hwm {
            break now_s;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };

    // Rotate to Epoch 2: 2-of-3 root quorum (A, B, D), retiring C while retaining A and B!
    let root_q2 = capgate_sdk::build_threshold_public_key(
        2,
        vec![
            root_a.public_key(),
            root_b.public_key(),
            root_d.public_key(),
        ],
    )
    .unwrap();
    let epoch2 = capgate_sdk::Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 2,
        ttl_limit: 86_400,
        skew: 30,
        root: root_q2.clone(),
        gateway: gw_kp.public_key(),
        valid_from: t_rot - 60,
        valid_until: t_rot + 3600,
    }
    .build()
    .unwrap();
    {
        let mut store = StateStore::open_existing(&state, &deployment).unwrap();
        store
            .activate_epoch(
                &epoch2,
                epoch2.policy_digest().as_bytes(),
                t_rot,
                t_rot + 3600,
            )
            .unwrap();
    }

    // Under Epoch 2, create TWO sibling 2-of-2 intermediate quorums sharing `analyzer`:
    //   Branch 1: (A, B, D) -> (analyzer, auth_lead) -> worker_auth
    //   Branch 2: (A, B, D) -> (analyzer, pay_lead)  -> worker_pay
    let q_auth = capgate_sdk::build_threshold_public_key(
        2,
        vec![analyzer.public_key(), auth_lead.public_key()],
    )
    .unwrap();
    let q_pay = capgate_sdk::build_threshold_public_key(
        2,
        vec![analyzer.public_key(), pay_lead.public_key()],
    )
    .unwrap();

    let mint_branch = |inter_q: &capgate_protocol::EncodedKey,
                       lead: &KeyPair,
                       worker: &KeyPair,
                       subtree: &str,
                       file: &str| {
        let r_int = capgate_sdk::prepare_threshold_root_grant(
            &root_q2,
            inter_q,
            deployment.clone(),
            GrantParams {
                scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, subtree).unwrap(),
                mask: 1,
                can_delegate: true,
                not_before: t_rot - 10,
                exp: t_rot + 600,
            },
        )
        .unwrap();
        let rs_a = capgate_sdk::sign_threshold_intent_share(&r_int, &root_a).unwrap();
        let rs_d = capgate_sdk::sign_threshold_intent_share(&r_int, &root_d).unwrap();
        let hop0_chain = capgate_sdk::assemble_threshold_intent(&r_int, &[rs_a, rs_d]).unwrap();

        let a_int = capgate_sdk::prepare_threshold_attenuation(
            inter_q,
            &hop0_chain,
            &worker.public_key(),
            GrantParams {
                scope: ResourceScope::parse_fs(MatchMode::Exact, file).unwrap(),
                mask: 1,
                can_delegate: false,
                not_before: t_rot - 5,
                exp: t_rot + 300,
            },
        )
        .unwrap();
        let as_an = capgate_sdk::sign_threshold_intent_share(&a_int, &analyzer).unwrap();
        let as_ld = capgate_sdk::sign_threshold_intent_share(&a_int, lead).unwrap();
        let full_raw = capgate_sdk::assemble_threshold_intent(&a_int, &[as_an, as_ld]).unwrap();
        capgate_protocol::DelegationChain::decode_exact(&full_raw).unwrap()
    };

    let auth_chain = mint_branch(
        &q_auth,
        &auth_lead,
        &worker_auth,
        "src/auth",
        "src/auth/token.txt",
    );
    let pay_chain = mint_branch(
        &q_pay,
        &pay_lead,
        &worker_pay,
        "src/pay",
        "src/pay/ledger.txt",
    );

    {
        let mut gw = cfg.open(load_secret_key).unwrap();
        for (chain, worker, path) in [
            (&auth_chain, &worker_auth, "src/auth/token.txt"),
            (&pay_chain, &worker_pay, "src/pay/ledger.txt"),
        ] {
            let sub = sign_typed_action(
                chain,
                worker,
                epoch2.policy(),
                1,
                t_rot,
                TypedToolCall::new(
                    CallOperation::ReadFile,
                    ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
                    None,
                )
                .unwrap(),
            )
            .unwrap();
            let res = gw.submit_action(&sub).unwrap();
            assert_eq!(res.decision.decision, DecisionKind::Allow);
            assert_eq!(res.outcome, Some(ExecOutcome::Succeeded));
        }
    }

    // Reopen SQLite (running full `verify_log_consistency` + `ownership::rebuild`) and checkpoint!
    cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    let intervals = StateStore::open_existing(&state, &deployment)
        .unwrap()
        .epoch_intervals()
        .unwrap();
    assert_eq!(intervals.len(), 2);
    drop(guard);

    // Offline verification from genesis across both epochs MUST succeed!
    capgate_sdk::init_custody_dir(
        &deployment,
        &[
            capgate_sdk::CustodyEpochInput {
                policy_bytes: epoch1.policy_bytes(),
                trust_bytes: epoch1.trust_bytes(),
                valid_from: intervals[0].valid_from,
                valid_until: intervals[0].valid_until,
            },
            capgate_sdk::CustodyEpochInput {
                policy_bytes: epoch2.policy_bytes(),
                trust_bytes: epoch2.trust_bytes(),
                valid_from: intervals[1].valid_from,
                valid_until: intervals[1].valid_until,
            },
        ],
        Some(&anchor),
        &custody,
    )
    .unwrap();

    let report = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    }
    .verify(
        &deployment,
        VerificationRequirements {
            require_anchor: true,
            require_final_anchor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.allowed_count, 3);
    assert_eq!(report.succeeded_count, 3);
    let _ = fs::remove_dir_all(&dir);
}
