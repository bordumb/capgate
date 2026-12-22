//! A linked grant ends with the grant it depends on, and never the reverse.

use super::*;

fn mint_supplemental_v3(
    pay_root: &KeyPair,
    leaf: &KeyPair,
    session_a: &DelegationChain,
    deployment: &Deployment,
    now: u64,
    quotas: Vec<QuotaLimit>,
) -> DelegationChain {
    let (deps, _) = extract_chain_dependencies(&[(session_a.raw(), None)], deployment).unwrap();
    let raw = mint_root_grant_v3(
        pay_root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
            excludes: vec![],
            quotas,
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 30,
            exp: now + 600,
        },
        deps,
    )
    .unwrap();
    DelegationChain::decode_exact(&raw).unwrap()
}

fn sign_fs_read(
    chain: &DelegationChain,
    leaf: &KeyPair,
    env: &V3Env,
    seq: u64,
    path: &str,
) -> Vec<u8> {
    let call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, path).unwrap(),
        None,
    )
    .unwrap();
    sign_typed_action(chain, leaf, env.epoch.policy(), seq, env.now, call).unwrap()
}

fn stage2_req_env(
    policy_bytes: &[u8],
    anchor: capgate_protocol::EncodedKey,
    now: u64,
    submission_bytes: &[u8],
) -> Vec<u8> {
    EvaluateRawChainV2::new(EvaluateRawChainV2Params {
        nonce: [0x21; 32],
        policy_bytes: policy_bytes.to_vec(),
        anchor,
        now,
        leaf_seq: 0,
        revoked: false,
        req_cost: [0; MAX_QUOTA_SLOTS],
        hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        submission_bytes: submission_bytes.to_vec(),
    })
    .unwrap()
    .encode_envelope()
    .unwrap()
}

#[test]
fn asymmetric_cross_branch_fate_sharing_live_tx1_tx2_and_offline_replay() {
    let env = V3Env::new(ProfileId::Default, SuiteId::HybridEd25519MlDsa65);
    let mut gw = env.open_gateway();

    // Case 1: Revoking supplemental B kills B while primary session A keeps succeeding.
    let (lead1, leaf1) = (
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
    );
    let a1 = mint_two_hop_session(
        &env.auth_root,
        &lead1,
        &leaf1,
        &env.deployment,
        env.now,
        vec![],
    );
    let b1 = mint_supplemental_v3(&env.pay_root, &leaf1, &a1, &env.deployment, env.now, vec![]);
    assert_eq!(
        gw.submit_action(&sign_fs_read(&a1, &leaf1, &env, 1, "src/auth/login.rs"))
            .unwrap()
            .decision
            .decision,
        DecisionKind::Allow
    );
    assert_eq!(
        gw.submit_action(&sign_fs_read(
            &b1,
            &leaf1,
            &env,
            1,
            "src/payments/stripe.rs"
        ))
        .unwrap()
        .decision
        .decision,
        DecisionKind::Allow
    );
    let rev_b1 =
        sign_revoke_submission(b1.raw(), 0, &env.pay_root, env.epoch.policy(), env.now).unwrap();
    assert_eq!(
        gw.submit_revoke(&rev_b1).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );
    let b1_after = gw
        .submit_action(&sign_fs_read(
            &b1,
            &leaf1,
            &env,
            2,
            "src/payments/stripe.rs",
        ))
        .unwrap();
    assert_eq!(b1_after.decision.decision, DecisionKind::Deny);
    assert_eq!(b1_after.decision.reason, ReasonCode::Revoked);
    assert_eq!(
        gw.submit_action(&sign_fs_read(&a1, &leaf1, &env, 2, "src/auth/login.rs"))
            .unwrap()
            .decision
            .decision,
        DecisionKind::Allow
    );

    // Cases 2 & 3: Revoking A2 at ROOT hop (index = 0) and A3 at LEAF hop (index = 1, between Tx1 & Tx2).
    exercise_root_and_leaf_revocation_and_tx2(&env, &mut gw);
    drop(gw);

    let bundle = env.checkpoint_and_verify();
    let rep = bundle
        .verify(
            &env.deployment,
            VerificationRequirements {
                require_anchor: true,
                require_final_anchor: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(rep.not_executed_count, 1);
    assert!(rep.revoked_count >= 3);
    verify_cli_audit_explain_on_bundle(&env);
}

fn exercise_root_and_leaf_revocation_and_tx2(env: &V3Env, gw: &mut Gateway) {
    let (lead2, leaf2) = (
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
    );
    let a2 = mint_two_hop_session(
        &env.auth_root,
        &lead2,
        &leaf2,
        &env.deployment,
        env.now,
        vec![],
    );
    let b2 = mint_supplemental_v3(&env.pay_root, &leaf2, &a2, &env.deployment, env.now, vec![]);
    assert_eq!(
        gw.submit_action(&sign_fs_read(&b2, &leaf2, env, 1, "src/payments/stripe.rs"))
            .unwrap()
            .decision
            .decision,
        DecisionKind::Allow
    );
    let rev_a2_root =
        sign_revoke_submission(a2.raw(), 0, &env.auth_root, env.epoch.policy(), env.now).unwrap();
    assert_eq!(
        gw.submit_revoke(&rev_a2_root).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );
    let b2_denied = gw
        .submit_action(&sign_fs_read(&b2, &leaf2, env, 2, "src/payments/stripe.rs"))
        .unwrap();
    assert_eq!(b2_denied.decision.decision, DecisionKind::Deny);
    assert_eq!(b2_denied.decision.reason, ReasonCode::Revoked);

    // Case 3: Tx1 authorizes B3 (`Allow`), then lead3 revokes A3 at LEAF hop (index = 1) BEFORE
    // Tx2 `claim_dispatch_action_tx`; Tx2 aborts with `NotExecuted` and subsequent Tx1 is `Revoked`.
    let (lead3, leaf3) = (
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
    );
    let a3 = mint_two_hop_session(
        &env.auth_root,
        &lead3,
        &leaf3,
        &env.deployment,
        env.now,
        vec![],
    );
    let b3 = mint_supplemental_v3(&env.pay_root, &leaf3, &a3, &env.deployment, env.now, vec![]);
    let b3_sub1 = sign_fs_read(&b3, &leaf3, env, 1, "src/payments/stripe.rs");
    let (receipt_id, dec, replayed) = gw.authorize_action_tx(&b3_sub1).unwrap();
    assert!(!replayed);
    assert_eq!(dec.decision, DecisionKind::Allow);
    let rev_a3_leaf =
        sign_revoke_submission(a3.raw(), 1, &lead3, env.epoch.policy(), env.now).unwrap();
    assert_eq!(
        gw.authorize_revoke_tx(&rev_a3_leaf)
            .unwrap()
            .decision
            .decision,
        DecisionKind::RevokedAck
    );
    assert!(
        gw.claim_dispatch_action_tx(receipt_id, &b3_sub1)
            .unwrap()
            .is_none()
    );
    let b3_after = gw
        .submit_action(&sign_fs_read(&b3, &leaf3, env, 2, "src/payments/stripe.rs"))
        .unwrap();
    assert_eq!(b3_after.decision.decision, DecisionKind::Deny);
    assert_eq!(b3_after.decision.reason, ReasonCode::Revoked);
}

fn verify_cli_audit_explain_on_bundle(env: &V3Env) {
    let ws_hex = to_hex(env.deployment.workspace.as_bytes());
    let verify_out = run_cli_ok(&[
        "verify-receipt",
        "--jsonl",
        env.jsonl.to_str().unwrap(),
        "--sidecar",
        env.sidecar.to_str().unwrap(),
        "--trusted-history",
        env.custody_history.to_str().unwrap(),
        "--effective-intervals",
        env.custody_intervals.to_str().unwrap(),
        "--anchor",
        env.custody_anchor.to_str().unwrap(),
        "--audience",
        env.deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--require-final-anchor",
        "--json",
    ]);
    let v: serde_json::Value = serde_json::from_str(&verify_out).unwrap();
    assert_eq!(v["not_executed"], 1);

    let explain_out = run_cli_ok(&[
        "audit",
        "explain",
        env.incident.to_str().unwrap(),
        "--trust",
        env.custody.to_str().unwrap(),
        "--path",
        "src/payments/stripe.rs",
        "--require-final-anchor",
        "--json",
    ]);
    let exp: serde_json::Value = serde_json::from_str(&explain_out).unwrap();
    assert!(exp["timeline"].as_array().unwrap().iter().any(|row| {
        row["related_revocations"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    }));
}

#[test]
fn monotonic_inheritance_and_canonical_encoding_negative_controls() {
    let env = V3Env::new(ProfileId::Ed25519Compat, SuiteId::Ed25519Compat);
    let (lead, mid, leaf) = (
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
    );
    let sess_a = mint_two_hop_session(
        &env.auth_root,
        &lead,
        &leaf,
        &env.deployment,
        env.now,
        vec![],
    );
    let dep0 = TombstoneDependency::from_chain_hop(&sess_a, 0).unwrap();
    let dep1 = TombstoneDependency::from_chain_hop(&sess_a, 1).unwrap();

    // Positive 2-hop v3 chain where child inherits parent's dep0 and adds dep1 (`dep_parent ⊂ dep_child`),
    // verified by both `verify_chain` and `derive_stage2_obligations` + `verify_stage2_obligations`.
    let p_raw = mint_root_grant_v3(
        &env.pay_root,
        &mid.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/payments").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: true,
            not_before: env.now - 30,
            exp: env.now + 600,
        },
        vec![dep0],
    )
    .unwrap();
    let c_raw = attenuate_grant_v3(
        &mid,
        &p_raw,
        &leaf.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: env.now - 30,
            exp: env.now + 300,
        },
        vec![dep1],
    )
    .unwrap();
    let c_chain = DelegationChain::decode_exact(&c_raw).unwrap();
    assert_eq!(c_chain.hops()[1].dependencies().len(), 2);
    verify_chain(&c_chain, &env.epoch, env.now).unwrap();
    let sub = sign_fs_read(&c_chain, &leaf, &env, 1, "src/payments/stripe.rs");
    let req_env = stage2_req_env(
        env.epoch.policy_bytes(),
        env.pay_root.public_key(),
        env.now,
        &sub,
    );
    let resp_env = derive_stage2_obligations(&req_env).unwrap();
    verify_stage2_obligations(&req_env, &resp_env, &env.epoch).unwrap();

    // SDK refuses v2 attenuation on a v3 parent (`parent.deps` cannot be dropped).
    assert!(
        attenuate_grant_v2(
            &mid,
            &p_raw,
            &leaf.public_key(),
            GrantV2Params {
                namespace_id: NAMESPACE_FILESYSTEM,
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
                excludes: vec![],
                quotas: vec![],
                mask: CallOperation::ReadFile.required_mask(),
                can_delegate: false,
                not_before: env.now - 30,
                exp: env.now + 300,
            },
        )
        .is_err()
    );

    assert_wire_v3_encoding_faults(&env, &p_raw, &mid, &leaf, dep0, dep1);
}

fn assert_wire_v3_encoding_faults(
    env: &V3Env,
    p_raw: &[u8],
    mid: &KeyPair,
    leaf: &KeyPair,
    dep0: TombstoneDependency,
    dep1: TombstoneDependency,
) {
    let p_chain = DelegationChain::decode_exact(p_raw).unwrap();
    let base_body = p_chain.hops()[0].body().clone();
    let v2_ext = p_chain.hops()[0].v2_ext().unwrap().clone();

    // 1. Zero root_kid or parent_kid rejected.
    assert!(matches!(
        TombstoneDependency::new(
            [0u8; 32],
            dep0.chain_id(),
            *dep0.parent_kid(),
            *dep0.previous(),
            dep0.revocation_id()
        ),
        Err(ProtocolError::ZeroId)
    ));
    assert!(matches!(
        TombstoneDependency::new(
            *dep0.root_kid(),
            dep0.chain_id(),
            [0u8; 32],
            *dep0.previous(),
            dep0.revocation_id()
        ),
        Err(ProtocolError::ZeroId)
    ));

    // 2. Raw wire Hop.version = 3 with dep_count = 0, dep_count = 5, duplicate, unsorted, and self-lineage.
    let v2_prefix = base_body.to_v2_bytes(&v2_ext).unwrap();
    for raw_deps in [
        vec![],
        vec![dep0, dep0],
        {
            let mut pair = vec![dep0, dep1];
            pair.sort_by_key(|b| std::cmp::Reverse(b.to_bytes()));
            pair
        },
        vec![
            TombstoneDependency::new(
                *dep0.root_kid(),
                base_body.chain_id,
                *dep0.parent_kid(),
                *dep0.previous(),
                dep0.revocation_id(),
            )
            .unwrap(),
        ],
        (0..5u8)
            .map(|k| {
                TombstoneDependency::new(
                    *dep0.root_kid(),
                    ObjectId::from_bytes([k + 1; 16]).unwrap(),
                    *dep0.parent_kid(),
                    *dep0.previous(),
                    ObjectId::from_bytes([k + 11; 16]).unwrap(),
                )
                .unwrap()
            })
            .collect(),
    ] {
        let mut raw = v2_prefix.clone();
        raw[0..2].copy_from_slice(&HOP_VERSION_V3.to_le_bytes());
        raw.push(raw_deps.len() as u8);
        for d in &raw_deps {
            raw.extend_from_slice(&d.to_bytes());
        }
        assert!(HopBody::decode_full_exact(&raw).is_err());
    }

    assert_dropped_dependency_and_untrusted_root_rejected(env, &p_chain, mid, leaf, dep0);
}

fn assert_dropped_dependency_and_untrusted_root_rejected(
    env: &V3Env,
    p_chain: &DelegationChain,
    mid: &KeyPair,
    leaf: &KeyPair,
    dep0: TombstoneDependency,
) {
    // 3. Hand-signed child hop that drops parent's dependency (`v3 -> v2`) rejected in BOTH
    //    `verify_chain` and `derive_stage2_obligations`!
    let p_hop = &p_chain.hops()[0];
    let prev = digest_slot(
        env.pay_root.suite(),
        DomainId::HopDigest,
        p_hop.raw_signed(),
    )
    .into_bytes();
    let child_body = HopBody {
        chain_id: p_hop.body().chain_id,
        index: 1,
        revocation_id: random_object_id().unwrap(),
        parent_kid: mid.kid(),
        parent_suite: mid.suite(),
        child: leaf.public_key(),
        deployment: env.deployment.clone(),
        scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
        mask: CallOperation::ReadFile.required_mask(),
        can_delegate: false,
        not_before: env.now - 30,
        exp: env.now + 300,
        previous: prev,
    };
    let child_v2_bytes = child_body
        .to_v2_bytes(
            &HopV2Ext::new(&child_body.scope, NAMESPACE_FILESYSTEM, vec![], vec![]).unwrap(),
        )
        .unwrap();
    let sig = mid
        .sign_domain(DomainId::DelegationHop, &child_v2_bytes)
        .unwrap();
    let child_signed_bytes = SignedObject {
        body: child_v2_bytes,
        signature: sig,
    }
    .to_bytes();
    let forged_raw =
        DelegationChain::encode_from_signed(&[p_hop.raw_signed().to_vec(), child_signed_bytes])
            .unwrap();
    let forged = DelegationChain::decode_exact(&forged_raw).unwrap();
    assert!(matches!(
        verify_chain(&forged, &env.epoch, env.now),
        Err(CryptoError::InvalidDelegation(_))
    ));
    let forged_sub = sign_fs_read(&forged, leaf, env, 1, "src/payments/stripe.rs");
    let forged_req = stage2_req_env(
        env.epoch.policy_bytes(),
        env.pay_root.public_key(),
        env.now,
        &forged_sub,
    );
    assert!(matches!(
        derive_stage2_obligations(&forged_req),
        Err(CryptoError::InvalidDelegation(_))
    ));

    // 4. Policy.schema = 1 rejects Hop.version = 3 in both `verify_chain` and Stage 2 `EvaluateRawChainV2`.
    let mut v1_policy = env.epoch.policy().clone();
    v1_policy.schema = SCHEMA_VERSION;
    let v1_epoch = ValidatedEpoch::validate(v1_policy, env.epoch.trust().clone()).unwrap();
    assert!(matches!(
        verify_chain(p_chain, &v1_epoch, env.now),
        Err(CryptoError::PolicyMismatch(_))
    ));
    let p_sub = sign_fs_read(p_chain, mid, env, 1, "src/payments/stripe.rs");
    assert!(
        EvaluateRawChainV2::new(EvaluateRawChainV2Params {
            nonce: [0x21; 32],
            policy_bytes: v1_epoch.policy_bytes().to_vec(),
            anchor: env.pay_root.public_key(),
            now: env.now,
            leaf_seq: 0,
            revoked: false,
            req_cost: [0; MAX_QUOTA_SLOTS],
            hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
            submission_bytes: p_sub,
        })
        .is_err()
    );

    // 5. Untrusted `dep.root_kid` (gateway ReceiptSigner kid) rejected fail-closed in `verify_chain`
    //    and `verify_stage2_obligations`!
    let bad_dep = TombstoneDependency::new(
        env.gw_key.kid(),
        dep0.chain_id(),
        *dep0.parent_kid(),
        *dep0.previous(),
        dep0.revocation_id(),
    )
    .unwrap();
    let bad_raw = mint_root_grant_v3(
        &env.pay_root,
        &leaf.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: env.now - 30,
            exp: env.now + 300,
        },
        vec![bad_dep],
    )
    .unwrap();
    let bad_chain = DelegationChain::decode_exact(&bad_raw).unwrap();
    assert!(matches!(
        verify_chain(&bad_chain, &env.epoch, env.now),
        Err(CryptoError::KeyRoleMismatch)
    ));
    let bad_sub = sign_fs_read(&bad_chain, leaf, env, 1, "src/payments/stripe.rs");
    let bad_req = stage2_req_env(
        env.epoch.policy_bytes(),
        env.pay_root.public_key(),
        env.now,
        &bad_sub,
    );
    let bad_resp = derive_stage2_obligations(&bad_req).unwrap();
    assert!(matches!(
        verify_stage2_obligations(&bad_req, &bad_resp, &env.epoch),
        Err(CryptoError::KeyRoleMismatch)
    ));
}

#[test]
fn quota_isolation_across_tethered_branches() {
    let env = V3Env::new(ProfileId::Ed25519Compat, SuiteId::Ed25519Compat);
    let (lead, leaf) = (
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
    );
    let a_quotas = vec![
        QuotaLimit::new(0, 1, 10).unwrap(),
        QuotaLimit::new(1, 100, 300).unwrap(),
    ];
    let b_quotas = vec![QuotaLimit::new(0, 1, 2).unwrap()];
    let chain_a = mint_two_hop_session(
        &env.auth_root,
        &lead,
        &leaf,
        &env.deployment,
        env.now,
        a_quotas,
    );
    let chain_b = mint_supplemental_v3(
        &env.pay_root,
        &leaf,
        &chain_a,
        &env.deployment,
        env.now,
        b_quotas,
    );

    let verified_b = verify_chain(&chain_b, &env.epoch, env.now).unwrap();
    assert_eq!(verified_b.tombstones.len(), 1);
    assert_eq!(verified_b.dependency_tombstones().len(), 2);
    assert_eq!(verified_b.revocation_tombstones().len(), 3);

    let mut gw = env.open_gateway();
    // 1 filesystem read on A (`cost = [1, 18]` bytes or `[1, 0]`): record A's baseline settled counts!
    assert_eq!(
        gw.submit_action(&sign_fs_read(&chain_a, &leaf, &env, 1, "src/auth/login.rs"))
            .unwrap()
            .decision
            .decision,
        DecisionKind::Allow
    );
    let tk_a0 = TombstoneKey::from_hop(
        &env.deployment,
        env.auth_root.kid(),
        chain_a.hops()[0].body(),
    );
    let tk_a1 = TombstoneKey::from_hop(
        &env.deployment,
        env.auth_root.kid(),
        chain_a.hops()[1].body(),
    );
    let a0_before = StateBackend::quota_usage(gw.store(), &tk_a0)
        .unwrap()
        .settled;
    let a1_before = StateBackend::quota_usage(gw.store(), &tk_a1)
        .unwrap()
        .settled;

    // Execute warehouse queries on a metered v3 warehouse chain `B_wh` (`slot 0: total=3, slot 1: per_call=50, total=80`)!
    let (wh_deps, _) =
        extract_chain_dependencies(&[(chain_a.raw(), None)], &env.deployment).unwrap();
    let wh_raw = mint_root_grant_v3(
        &env.pay_root,
        &leaf.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: 2,
            scope: ResourceScope::parse_resource(MatchMode::Exact, "warehouse/analytics/refunds")
                .unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 1, 3).unwrap(),
                QuotaLimit::new(1, 50, 80).unwrap(),
            ],
            mask: 1,
            can_delegate: false,
            not_before: env.now - 30,
            exp: env.now + 600,
        },
        wh_deps,
    )
    .unwrap();
    let chain_wh = DelegationChain::decode_exact(&wh_raw).unwrap();
    let mk_wh = |seq: u64, rows: u64| {
        let call = make_warehouse_call(
            leaf.suite(),
            ResourceScope::parse_resource(MatchMode::Exact, "warehouse/analytics/refunds").unwrap(),
            rows,
        );
        sign_typed_action(&chain_wh, &leaf, env.epoch.policy(), seq, env.now, call).unwrap()
    };
    assert_eq!(
        gw.submit_action(&mk_wh(1, 45)).unwrap().decision.decision,
        DecisionKind::Allow
    );
    // Second 45-row query exceeds B_wh's `max_total = 80` (`45 + 45 = 90 > 80`)!
    let over = gw.submit_action(&mk_wh(2, 45)).unwrap();
    assert_eq!(over.decision.decision, DecisionKind::Deny);
    assert_eq!(over.decision.reason, ReasonCode::QuotaExceeded);
    // Meanwhile B (fs) runs once, and A's per-hop quota pools were NEVER shifted or debited by B or B_wh!
    assert_eq!(
        gw.submit_action(&sign_fs_read(
            &chain_b,
            &leaf,
            &env,
            1,
            "src/payments/stripe.rs"
        ))
        .unwrap()
        .decision
        .decision,
        DecisionKind::Allow
    );

    let tk_wh = TombstoneKey::from_hop(
        &env.deployment,
        env.pay_root.kid(),
        chain_wh.hops()[0].body(),
    );
    assert_eq!(
        StateBackend::quota_usage(gw.store(), &tk_a0)
            .unwrap()
            .settled,
        a0_before
    );
    assert_eq!(
        StateBackend::quota_usage(gw.store(), &tk_a1)
            .unwrap()
            .settled,
        a1_before
    );
    assert_eq!(
        StateBackend::quota_usage(gw.store(), &tk_wh)
            .unwrap()
            .settled,
        [1, 45]
    );
    drop(gw);

    let _bundle = env.checkpoint_and_verify();
    assert_cli_quota_pools_json(&env, &tk_a0, &tk_a1, &tk_wh, a0_before);
}

fn assert_cli_quota_pools_json(
    env: &V3Env,
    tk_a0: &TombstoneKey,
    tk_a1: &TombstoneKey,
    tk_wh: &TombstoneKey,
    expected_a: [u64; 2],
) {
    let ws_hex = to_hex(env.deployment.workspace.as_bytes());
    let out = run_cli_ok(&[
        "verify-receipt",
        "--jsonl",
        env.jsonl.to_str().unwrap(),
        "--sidecar",
        env.sidecar.to_str().unwrap(),
        "--trusted-history",
        env.custody_history.to_str().unwrap(),
        "--effective-intervals",
        env.custody_intervals.to_str().unwrap(),
        "--anchor",
        env.custody_anchor.to_str().unwrap(),
        "--audience",
        env.deployment.audience.as_str(),
        "--workspace",
        &ws_hex,
        "--require-final-anchor",
        "--json",
    ]);
    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    let pools = parsed["quota_pools"].as_array().unwrap();
    let by_gid: BTreeMap<String, &serde_json::Value> = pools
        .iter()
        .map(|p| (p["grant"].as_str().unwrap().to_string(), p))
        .collect();
    assert_eq!(
        by_gid[&to_hex(&tk_a0.grant_id())]["settled"],
        serde_json::json!(expected_a)
    );
    assert_eq!(
        by_gid[&to_hex(&tk_a1.grant_id())]["settled"],
        serde_json::json!(expected_a)
    );
    assert_eq!(
        by_gid[&to_hex(&tk_wh.grant_id())]["settled"],
        serde_json::json!([1, 45])
    );
}

#[test]
fn round_one_audit_revoker_and_stage2_root_validity_negative_controls() {
    let env = V3Env::new(ProfileId::Ed25519Compat, SuiteId::Ed25519Compat);
    let (lead, mid, leaf) = (
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
    );
    let sess_a = mint_two_hop_session(
        &env.auth_root,
        &lead,
        &leaf,
        &env.deployment,
        env.now,
        vec![],
    );
    let (deps_a, _) = extract_chain_dependencies(&[(sess_a.raw(), None)], &env.deployment).unwrap();

    // 2-hop v3 chain: pay_root -> mid (v3, depends on sess_a) -> leaf (v3, depends on sess_a).
    let b_hop0 = mint_root_grant_v3(
        &env.pay_root,
        &mid.public_key(),
        env.deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/payments").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: true,
            not_before: env.now - 30,
            exp: env.now + 600,
        },
        deps_a,
    )
    .unwrap();
    let b_full_raw = attenuate_grant_v3(
        &mid,
        &b_hop0,
        &leaf.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: env.now - 30,
            exp: env.now + 300,
        },
        vec![],
    )
    .unwrap();
    let b_full = DelegationChain::decode_exact(&b_full_raw).unwrap();

    // Item 2a: Revoke `sess_a`, then intermediate v3 delegator `mid` MUST be rejected (`KeyRevoked`)
    // when attempting to revoke child hop 1 (`index = 1`)!
    let mut gw = env.open_gateway();
    let rev_a =
        sign_revoke_submission(sess_a.raw(), 0, &env.auth_root, env.epoch.policy(), env.now)
            .unwrap();
    assert_eq!(
        gw.submit_revoke(&rev_a).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );
    let mid_rev_child =
        sign_revoke_submission(&b_full_raw, 1, &mid, env.epoch.policy(), env.now).unwrap();
    assert!(matches!(
        gw.submit_revoke(&mid_rev_child),
        Err(RuntimeError::Crypto(CryptoError::KeyRevoked { .. }))
    ));
    drop(gw);

    // Items 2b & 3: Build epochs where `auth_root` is (i) cut off via `revoked_at <= now` and
    // (ii) expired via `valid_until <= now`. Prove BOTH `verify_chain` AND `verify_stage2_obligations`
    // reject actions on `b_full` fail-closed, while `pay_root` CAN STILL revoke `b_full` (`index = 0`)!
    assert_cut_off_and_expired_dep_root_parity_and_root_revoke(&env, &b_full, &leaf);
}

fn assert_cut_off_and_expired_dep_root_parity_and_root_revoke(
    env: &V3Env,
    b_full: &DelegationChain,
    leaf: &KeyPair,
) {
    for (revoked_at, valid_until) in [(env.now - 1, env.now + 3600), (0, env.now)] {
        let mut entries = env.epoch.trust().entries.clone();
        for e in &mut entries {
            if e.role == TrustRole::Root && public_key_id(&e.key) == env.auth_root.kid() {
                e.revoked_at = revoked_at;
                e.valid_until = valid_until;
            }
        }
        let trust = TrustBundle { epoch: 1, entries };
        let mut pol = env.epoch.policy().clone();
        pol.trust_digest = capgate_crypto::trust_digest(pol.profile.commitment_suite(), &trust);
        let cut_epoch = ValidatedEpoch::validate(pol, trust).unwrap();

        // Item 3: BOTH Stage 1 (`verify_chain`) and Stage 2 (`verify_stage2_obligations`) reject!
        let err1 = verify_chain(b_full, &cut_epoch, env.now).unwrap_err();
        assert!(matches!(
            err1,
            CryptoError::KeyRevoked { .. } | CryptoError::KeyNotValidAt { .. }
        ));
        let sub_bytes = {
            let call = TypedToolCall::new_with_schema(
                SCHEMA_VERSION_V2,
                CallOperation::ReadFile,
                ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
                None,
            )
            .unwrap();
            sign_typed_action(b_full, leaf, cut_epoch.policy(), 1, env.now, call).unwrap()
        };
        let req_env = stage2_req_env(
            cut_epoch.policy_bytes(),
            env.pay_root.public_key(),
            env.now,
            &sub_bytes,
        );
        let resp_env = derive_stage2_obligations(&req_env).unwrap();
        let err2 = verify_stage2_obligations(&req_env, &resp_env, &cut_epoch).unwrap_err();
        assert!(matches!(
            err2,
            CryptoError::KeyRevoked { .. } | CryptoError::KeyNotValidAt { .. }
        ));

        // Item 2b: Still-authorized `pay_root` CAN revoke `b_full` (`index = 0`) even after
        // `auth_root` expired or was cut off, and offline replay accepts the log!
        assert_root_can_revoke_inactive_dep_target_and_replay(env, &cut_epoch, b_full);
    }
}

fn assert_root_can_revoke_inactive_dep_target_and_replay(
    env: &V3Env,
    cut_epoch: &ValidatedEpoch,
    b_full: &DelegationChain,
) {
    let sub_dir = env.dir.join(format!(
        "sub-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..8]
    ));
    let ws = sub_dir.join("ws");
    let inc = sub_dir.join("inc");
    let cust = sub_dir.join("cust");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&inc).unwrap();
    let state = sub_dir.join("state.db");
    let jsonl = inc.join("audit.jsonl");
    let sidecar = inc.join("sidecar.bin");
    let anchor = sub_dir.join("anchor");
    {
        let _g = opening();
        ProvisionFiles::default()
            .provision(&state, &ws, cut_epoch, env.now - 300, env.now + 3600)
            .unwrap();
    }
    let cfg = GatewayConfig {
        deployment: env.deployment.clone(),
        state: &state,
        gateway_key: &env.gw_key_path,
        workspace: &ws,
        exports: Some(ExportPaths {
            jsonl: &jsonl,
            sidecar: &sidecar,
        }),
    };
    {
        let _g = opening();
        let mut gw = cfg.open(load_secret_key).unwrap();
        let rev_b0 =
            sign_revoke_submission(b_full.raw(), 0, &env.pay_root, cut_epoch.policy(), env.now)
                .unwrap();
        assert_eq!(
            gw.submit_revoke(&rev_b0).unwrap().decision.decision,
            DecisionKind::RevokedAck
        );
        drop(gw);
        cfg.checkpoint(Some(&anchor), load_secret_key).unwrap();
    }
    init_custody_dir(
        &env.deployment,
        &[CustodyEpochInput {
            policy_bytes: cut_epoch.policy_bytes(),
            trust_bytes: cut_epoch.trust_bytes(),
            valid_from: env.now - 300,
            valid_until: env.now + 3600,
        }],
        Some(&anchor),
        &cust,
    )
    .unwrap();
    let rep = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &cust.join("history.bin"),
        effective_intervals: &cust.join("intervals.txt"),
        anchor: Some(&cust.join("anchor")),
    }
    .verify(
        &env.deployment,
        VerificationRequirements {
            require_anchor: true,
            require_final_anchor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.revoked_count, 1);
}
