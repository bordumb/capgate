//! PostgreSQL fleet verification and retroactive `ThresholdV1` / `Hop.version = 3` dependency-root
//! cutoff negative controls (`Spec 0021 §3.1`, `EE Spec 0001`).

use capgate_crypto::{KeyPair, ValidatedEpoch, random_object_id, trust_digest};
use capgate_ee_postgres::{EphemeralPostgresCluster, PostgresBackendOptions, PostgresStateBackend};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, EnforcementMode,
    MatchMode, NAMESPACE_FILESYSTEM, ObjectId, ProfileId, ReasonCode, ResourceScope,
    SCHEMA_VERSION_V2, SuiteId, TrustBundle, TrustEntry, TrustRole, TypedToolCall, to_hex,
};
use capgate_runtime::{AnchoredClock, EvaluatorBackend, Gateway, StateBackend, WorkspaceExecutor};
use capgate_sdk::{
    GrantV2Params, Provisioning, build_threshold_public_key, extract_chain_dependencies,
    mint_root_grant_v2, mint_root_grant_v3, public_key_id, sign_revoke_submission,
    sign_typed_action,
};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn postgres_verifies_cross_branch_tombstones_and_retroactive_threshold_dep_root_cutoffs() {
    let pg = EphemeralPostgresCluster::start().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let dir = std::env::temp_dir().join(format!(
        "cg-ee-v3-pg-{}",
        &to_hex(random_object_id().unwrap().as_bytes())[..12]
    ));
    let ws = dir.join("ws");
    fs::create_dir_all(ws.join("src/auth")).unwrap();
    fs::create_dir_all(ws.join("src/payments")).unwrap();
    fs::write(ws.join("src/auth/login.rs"), "pub fn login() {}\n").unwrap();
    fs::write(ws.join("src/payments/stripe.rs"), "pub fn pay() {}\n").unwrap();

    let (m1, m2, m3, pay_root, gw_kp, leaf) = (
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
        KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap(),
    );
    let deployment = Deployment {
        audience: CanonicalName::parse("ee.spec0021.pg").unwrap(),
        workspace: ObjectId::from_bytes([0x71; 16]).unwrap(),
    };

    // Epoch 1: standalone `m1` is a `TrustRole::Root` that is retroactively cut off at `revoked_at = now - 5`,
    // alongside active `m2` (`auth_root_e1`) and `pay_root`.
    let base_e1 = Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: m2.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 600,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let mut entries_e1 = base_e1.trust().entries.clone();
    entries_e1.push(TrustEntry {
        role: TrustRole::Root,
        key: pay_root.public_key(),
        valid_from: now - 600,
        valid_until: now + 3600,
        revoked_at: 0,
    });
    entries_e1.push(TrustEntry {
        role: TrustRole::Root,
        key: m1.public_key(),
        valid_from: now - 600,
        valid_until: now + 3600,
        revoked_at: now - 5,
    });
    entries_e1.sort_by_key(|e| (e.role, public_key_id(&e.key)));
    let trust_e1 = TrustBundle {
        epoch: 1,
        entries: entries_e1,
    };
    let mut pol_e1 = base_e1.policy().clone();
    pol_e1.trust_digest = trust_digest(pol_e1.profile.commitment_suite(), &trust_e1);
    let epoch1 = ValidatedEpoch::validate(pol_e1, trust_e1).unwrap();

    PostgresStateBackend::provision(pg.connection_string(), &epoch1, now - 600, now + 3600)
        .unwrap();

    // 1. Live cross-branch revocation on Postgres (`verify_active_delegation_chain` + `Gateway::submit_action`).
    let sess_a_raw = mint_root_grant_v2(
        &m2,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 30,
            exp: now + 600,
        },
    )
    .unwrap();
    let (deps_a, _) = extract_chain_dependencies(&[(&sess_a_raw, None)], &deployment).unwrap();
    let supp_b_raw = mint_root_grant_v3(
        &pay_root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
        },
        deps_a,
    )
    .unwrap();
    let supp_b = DelegationChain::decode_exact(&supp_b_raw).unwrap();

    PostgresStateBackend::verify_active_delegation_chain(
        pg.connection_string(),
        &deployment,
        &supp_b,
        now,
    )
    .unwrap();

    let backend = PostgresStateBackend::connect_replica_with_options(
        pg.connection_string(),
        deployment.clone(),
        PostgresBackendOptions::production().unwrap(),
    )
    .unwrap();
    let clock = AnchoredClock::from_system_checked(backend.clock_high_water().unwrap()).unwrap();
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "ee-ws").unwrap();
    let mut gw = Gateway::with_backend(
        backend,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_kp.to_secret_bytes()).unwrap(),
        exec,
        clock,
    )
    .unwrap();
    let rev_a = sign_revoke_submission(&sess_a_raw, 0, &m2, epoch1.policy(), now).unwrap();
    assert_eq!(
        gw.submit_revoke(&rev_a).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );

    // After revoking `sess_a`, BOTH `verify_active_delegation_chain` AND `gw.submit_action` reject `supp_b`!
    assert!(
        PostgresStateBackend::verify_active_delegation_chain(
            pg.connection_string(),
            &deployment,
            &supp_b,
            now + 1,
        )
        .is_err()
    );
    let read_call = TypedToolCall::new_with_schema(
        SCHEMA_VERSION_V2,
        CallOperation::ReadFile,
        ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
        None,
    )
    .unwrap();
    let b_sub = sign_typed_action(&supp_b, &leaf, epoch1.policy(), 1, now + 1, read_call).unwrap();
    let b_res = gw.submit_action(&b_sub).unwrap();
    assert_eq!(b_res.decision.decision, DecisionKind::Deny);
    assert_eq!(b_res.decision.reason, ReasonCode::Revoked);

    // 2. Rotate to Epoch 2 where `th_auth_root` (`2-of-3` ThresholdV1) embeds retroactively cut-off `m1`!
    let th_auth_root =
        build_threshold_public_key(2, vec![m1.public_key(), m2.public_key(), m3.public_key()])
            .unwrap();
    let mut entries_e2 = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: th_auth_root.clone(),
            valid_from: now + 10,
            valid_until: now + 3600,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::Root,
            key: pay_root.public_key(),
            valid_from: now - 600,
            valid_until: now + 3600,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw_kp.public_key(),
            valid_from: now - 600,
            valid_until: now + 3600,
            revoked_at: 0,
        },
    ];
    entries_e2.sort_by_key(|e| (e.role, public_key_id(&e.key)));
    let trust_e2 = TrustBundle {
        epoch: 2,
        entries: entries_e2,
    };
    let mut pol_e2 = epoch1.policy().clone();
    pol_e2.epoch = 2;
    pol_e2.trust_digest = trust_digest(pol_e2.profile.commitment_suite(), &trust_e2);
    let epoch2 = ValidatedEpoch::validate(pol_e2, trust_e2).unwrap();
    gw.store_mut()
        .activate_epoch(&epoch2, now + 10, now + 3600)
        .unwrap();

    // Mint a `Hop.version = 3` chain under `pay_root` carrying a dependency rooted at `th_auth_root`
    // (whose member `m1` has retroactive cutoff `now - 5` in `historical_trust`):
    // `verify_active_delegation_chain` MUST reject it via `verify_root_and_dep_root_cutoffs`!
    let th_dep = capgate_protocol::TombstoneDependency::new(
        public_key_id(&th_auth_root),
        ObjectId::from_bytes([0x91; 16]).unwrap(),
        public_key_id(&th_auth_root),
        [0u8; 64],
        ObjectId::from_bytes([0x92; 16]).unwrap(),
    )
    .unwrap();
    let supp_c_raw = mint_root_grant_v3(
        &pay_root,
        &leaf.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/stripe.rs").unwrap(),
            excludes: vec![],
            quotas: vec![],
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now + 10,
            exp: now + 300,
        },
        vec![th_dep],
    )
    .unwrap();
    let supp_c = DelegationChain::decode_exact(&supp_c_raw).unwrap();
    assert!(
        PostgresStateBackend::verify_active_delegation_chain(
            pg.connection_string(),
            &deployment,
            &supp_c,
            now + 15,
        )
        .is_err()
    );

    let _ = fs::remove_dir_all(&dir);
}
