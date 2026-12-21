//! End-to-end acceptance tests for Enterprise Edition multi-user fleet session supervision,
//! bounded staged workspace overlays, `ThresholdV1` multi-reviewer change governance, stale-base
//! CAS conflict detection, mid-review revocation blocking, accepted-head outbound HTTP release
//! composition, and pure Apache-2.0 offline verification (`EE Spec 0002 §4`).

use capgate_crypto::{KeyPair, random_object_id};
use capgate_ee_broker::{
    ApprovalState, AuthInjectionScheme, HttpBrokerRequest, NAMESPACE_HTTP_BROKER,
    PinnedServiceRoute, SecretValue, SecretlessHttpBrokerAdapter, SecretlessVault,
};
use capgate_ee_postgres::{EphemeralPostgresCluster, PostgresBackendOptions, PostgresStateBackend};
use capgate_ee_sessions::{
    AcceptedHeadHttpGuardAdapter, ChangeOp, FleetSessionSupervisor, FrozenCandidateManifest,
    MAX_FILE_BYTES, NAMESPACE_REVIEWED_WORKSPACE, ReviewPublicationOp, ReviewedWorkspaceAdapter,
    ReviewedWorkspaceCall, SessionMode, SessionRegisterParams, SessionStatus, StagedWorkspaceStore,
    ThresholdChangeGovernor, WorkspaceObject, review_publication_resource,
    verify_diff_completeness,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, EncodedKey,
    EnforcementMode, ExecOutcome, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, PolicyRecord,
    ProfileId, QuotaLimit, ReasonCode, ResourceScope, SCHEMA_VERSION_V2, SuiteId, to_hex,
};
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, RuntimeError, StateBackend, WorkspaceExecutor,
};
use capgate_sdk::{
    CustodyEpochInput, GrantV2Params, Provisioning, ReceiptBundle, VerificationRequirements,
    assemble_threshold_intent, build_adapter_call_v2, build_threshold_public_key, init_custody_dir,
    mint_root_grant_v2, prepare_threshold_attenuation_v2, prepare_threshold_root_grant_v2,
    save_secret_key, sign_threshold_intent_share, sign_typed_action,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const RELEASE_BEARER_SECRET: &str = "rel_live_enterprise_deploy_token_445566";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn temp_test_dir(prefix: &str) -> PathBuf {
    let id = random_object_id().unwrap();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", &to_hex(id.as_bytes())[..12]));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ws")).unwrap();
    dir
}

fn initial_payments_tree() -> BTreeMap<String, WorkspaceObject> {
    let mut tree = BTreeMap::new();
    tree.insert("src".into(), WorkspaceObject::directory(0o755).unwrap());
    tree.insert(
        "src/auth".into(),
        WorkspaceObject::directory(0o755).unwrap(),
    );
    tree.insert(
        "src/auth/login.rs".into(),
        WorkspaceObject::text_file(0o644, b"pub fn login() -> bool { false }\n".to_vec()).unwrap(),
    );
    tree.insert(
        "src/auth/obsolete.rs".into(),
        WorkspaceObject::text_file(0o644, b"pub fn legacy() {}\n".to_vec()).unwrap(),
    );
    tree.insert(
        "src/private.rs".into(),
        WorkspaceObject::text_file(
            0o644,
            b"pub const TREASURY: &str = \"top_secret\";\n".to_vec(),
        )
        .unwrap(),
    );
    tree
}

fn mint_fs_leaf_v2(
    root: &KeyPair,
    leaf: &KeyPair,
    dep: &Deployment,
    scope_path: &str,
    excludes: Vec<ResourceScope>,
    mask: u64,
    now: u64,
) -> Vec<u8> {
    mint_root_grant_v2(
        root,
        &leaf.public_key(),
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, scope_path).unwrap(),
            excludes,
            quotas: Vec::new(),
            mask,
            can_delegate: false,
            not_before: now - 60,
            exp: now + 900,
        },
    )
    .unwrap()
}

fn open_pg_gateway(
    pg_url: &str,
    deployment: Deployment,
    gw_kp: &KeyPair,
    ws_dir: &Path,
) -> Gateway<PostgresStateBackend> {
    let backend = PostgresStateBackend::connect_replica_with_options(
        pg_url,
        deployment,
        PostgresBackendOptions::production().unwrap(),
    )
    .unwrap();
    let epoch = backend.current_epoch().unwrap();
    let hwm = backend.clock_high_water().unwrap();
    let clock = AnchoredClock::from_system_checked(hwm).unwrap();
    let gw_copy = KeyPair::from_secret_bytes(&gw_kp.to_secret_bytes()).unwrap();
    let exec = WorkspaceExecutor::open(ws_dir, epoch.policy().mode, "ee-ws").unwrap();
    Gateway::with_backend(
        backend,
        EvaluatorBackend::ReferenceRust,
        gw_copy,
        exec,
        clock,
    )
    .unwrap()
}

#[test]
fn honest_os_mode_principal_isolation_budget_bounds_and_cli_supervision() {
    assert!(
        FleetSessionSupervisor::check_host_mode_with_inputs(
            "macos",
            EnforcementMode::Enforced,
            false,
            true
        )
        .is_err()
    );
    assert!(
        FleetSessionSupervisor::check_host_mode_with_inputs(
            "linux",
            EnforcementMode::Enforced,
            false,
            true
        )
        .is_err()
    );
    assert!(
        FleetSessionSupervisor::check_host_mode_with_inputs(
            "linux",
            EnforcementMode::Cooperative,
            true,
            false
        )
        .is_err()
    );
    let coop = FleetSessionSupervisor::check_host_mode_with_inputs(
        "macos",
        EnforcementMode::Cooperative,
        false,
        true,
    )
    .unwrap();
    assert!(!coop.complete_os_mediation());

    let cluster = EphemeralPostgresCluster::start().unwrap();
    let dir = temp_test_dir("cg-ee-sess-iso");
    let now = now_unix();
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let alice = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let bob = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("ee.sessions.iso").unwrap(),
        workspace: ObjectId::from_bytes([0x41; 16]).unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let pg_url = cluster.connection_string();
    let _ = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 3600).unwrap();
    let sup = FleetSessionSupervisor::initialize(pg_url).unwrap();
    let store = StagedWorkspaceStore::initialize(pg_url).unwrap();
    let ws_name = CanonicalName::parse("payments").unwrap();
    let rev1 = store
        .provision_workspace(&dep, &ws_name, &initial_payments_tree(), ProfileId::Default)
        .unwrap();

    verify_session_isolation_and_budgets(
        (&sup, &store),
        &dep,
        &ws_name,
        (&root, &alice, &bob),
        (rev1.revision(), *rev1.manifest_digest()),
        &dir,
        now,
    );
    let _ = fs::remove_dir_all(&dir);
}

fn verify_session_isolation_and_budgets(
    svcs: (&FleetSessionSupervisor, &StagedWorkspaceStore),
    dep: &Deployment,
    ws_name: &CanonicalName,
    keys: (&KeyPair, &KeyPair, &KeyPair),
    base: (u64, [u8; 64]),
    dir: &Path,
    now: u64,
) {
    let (sup, store) = svcs;
    let (root, alice, bob) = keys;
    let ro_mask =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
    let rw_mask = ro_mask | CallOperation::WriteFile.required_mask();
    let alice_chain = mint_fs_leaf_v2(root, alice, dep, "src/auth", vec![], ro_mask, now);
    let bob_chain = mint_fs_leaf_v2(
        root,
        bob,
        dep,
        "src",
        vec![ResourceScope::parse_fs(MatchMode::Exact, "src/private.rs").unwrap()],
        rw_mask,
        now,
    );

    // Read-only grant cannot register a StagedReview session; wider edit_scope fails closed!
    let bad_ro = SessionRegisterParams::staged_review(
        dep,
        ws_name.clone(),
        CanonicalName::parse("alice").unwrap(),
        &alice_chain,
        ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
        base,
        now + 300,
    )
    .unwrap();
    assert!(sup.register_session(bad_ro, now).is_err());

    let s_alice = sup
        .register_session(
            SessionRegisterParams::read_only(
                dep,
                ws_name.clone(),
                CanonicalName::parse("alice").unwrap(),
                &alice_chain,
                base,
                now + 300,
            )
            .unwrap(),
            now,
        )
        .unwrap();
    let s_bob = sup
        .register_session(
            SessionRegisterParams::staged_review(
                dep,
                ws_name.clone(),
                CanonicalName::parse("bob").unwrap(),
                &bob_chain,
                ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
                base,
                now + 300,
            )
            .unwrap(),
            now,
        )
        .unwrap();
    assert_eq!(s_alice.mode(), SessionMode::ReadOnly);
    assert_eq!(s_bob.mode(), SessionMode::StagedReview);

    exercise_bob_edits_alice_isolation_and_cli(
        (sup, store),
        dep,
        (s_alice.session_id(), s_bob.session_id()),
        (root, alice, bob),
        dir,
        now,
    );
}

fn exercise_bob_edits_alice_isolation_and_cli(
    svcs: (&FleetSessionSupervisor, &StagedWorkspaceStore),
    dep: &Deployment,
    sids: (ObjectId, ObjectId),
    keys: (&KeyPair, &KeyPair, &KeyPair),
    dir: &Path,
    now: u64,
) {
    let (sup, store) = svcs;
    let (alice_sid, bob_sid) = sids;
    let (root, alice, bob) = keys;

    store
        .stage_write_file(
            dep,
            bob_sid,
            bob,
            "src/auth/login.rs",
            b"pub fn login() -> bool { true }\n".to_vec(),
            now,
        )
        .unwrap();
    store
        .stage_remove_entry(dep, bob_sid, bob, "src/auth/obsolete.rs", now)
        .unwrap();

    // Alice still sees unmodified rev 1 (`false` + `obsolete.rs`) and cannot read `src/private.rs`!
    let alice_login = store
        .read_published_in_session(dep, alice_sid, alice, "src/auth/login.rs", now)
        .unwrap()
        .unwrap();
    assert_eq!(alice_login.bytes(), b"pub fn login() -> bool { false }\n");
    assert!(
        store
            .read_published_in_session(dep, alice_sid, alice, "src/auth/obsolete.rs", now)
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .read_published_in_session(dep, alice_sid, alice, "src/private.rs", now)
            .is_err()
    );

    // Cross-principal isolation: Alice cannot read, write, freeze, or tear down Bob's session!
    assert!(matches!(
        store.read_staged(dep, bob_sid, alice, "src/auth/login.rs", now),
        Err(RuntimeError::WrongPrincipal)
    ));
    assert!(matches!(
        store.stage_write_file(dep, bob_sid, alice, "src/auth/x.rs", b"bad".to_vec(), now),
        Err(RuntimeError::WrongPrincipal)
    ));
    assert!(matches!(
        sup.teardown_session(dep, bob_sid, alice, now),
        Err(RuntimeError::WrongPrincipal)
    ));

    // Binary/NUL, out-of-scope, and > MAX_FILE_BYTES writes fail closed without corrupting Bob's overlay!
    assert!(
        store
            .stage_write_file(dep, bob_sid, bob, "src/auth/nul.rs", vec![0, 1, 2], now)
            .is_err()
    );
    assert!(
        store
            .stage_write_file(dep, bob_sid, bob, "src/private.rs", b"pwn".to_vec(), now)
            .is_err()
    );
    assert!(
        store
            .stage_write_file(
                dep,
                bob_sid,
                bob,
                "src/auth/huge.txt",
                vec![b'a'; MAX_FILE_BYTES + 1],
                now
            )
            .is_err()
    );
    let bob_login = store
        .read_staged(dep, bob_sid, bob, "src/auth/login.rs", now)
        .unwrap()
        .unwrap();
    assert_eq!(bob_login.bytes(), b"pub fn login() -> bool { true }\n");

    verify_ee_cli_session_subcommands(sup.connection_string(), dep, bob_sid, root, alice, dir, now);
}

fn verify_ee_cli_session_subcommands(
    pg_url: &str,
    dep: &Deployment,
    bob_sid: ObjectId,
    root: &KeyPair,
    alice: &KeyPair,
    dir: &Path,
    now: u64,
) {
    let ee_bin = env!("CARGO_BIN_EXE_capgate-ee");
    let coop_out = Command::new(ee_bin)
        .args(["session-check", "--mode", "cooperative"])
        .output()
        .unwrap();
    assert!(coop_out.status.success());
    if std::env::consts::OS != "linux" {
        let enf_out = Command::new(ee_bin)
            .args(["session-check", "--mode", "enforced"])
            .output()
            .unwrap();
        assert!(!enf_out.status.success());
    }

    let root_key_path = dir.join("root.key");
    let alice_key_path = dir.join("alice.key");
    save_secret_key(&root_key_path, root).unwrap();
    save_secret_key(&alice_key_path, alice).unwrap();
    let ws_hex = to_hex(dep.workspace.as_bytes());
    let sid_hex = to_hex(bob_sid.as_bytes());
    let now_txt = now.to_string();

    // Unauthorized inspection/teardown by sibling Alice fails closed!
    let bad_td = Command::new(ee_bin)
        .args([
            "session-teardown",
            "--pg-url",
            pg_url,
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &ws_hex,
            "--session-id",
            &sid_hex,
            "--operator-key",
            alice_key_path.to_str().unwrap(),
            "--now",
            &now_txt,
        ])
        .output()
        .unwrap();
    assert!(!bad_td.status.success());

    // Root inspect -> ACTIVE; root teardown -> REVOKED!
    let insp = Command::new(ee_bin)
        .args([
            "session-inspect",
            "--pg-url",
            pg_url,
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &ws_hex,
            "--session-id",
            &sid_hex,
            "--operator-key",
            root_key_path.to_str().unwrap(),
            "--now",
            &now_txt,
        ])
        .output()
        .unwrap();
    assert!(insp.status.success());
    assert!(String::from_utf8_lossy(&insp.stdout).contains("\"status\":\"ACTIVE\""));

    let td = Command::new(ee_bin)
        .args([
            "session-teardown",
            "--pg-url",
            pg_url,
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &ws_hex,
            "--session-id",
            &sid_hex,
            "--operator-key",
            root_key_path.to_str().unwrap(),
            "--now",
            &now_txt,
        ])
        .output()
        .unwrap();
    assert!(td.status.success());
    assert!(String::from_utf8_lossy(&td.stdout).contains("\"status\":\"REVOKED\""));
}

#[test]
fn atomic_freeze_diff_completeness_anti_self_approval_and_offline_bypass_defense() {
    let cluster = EphemeralPostgresCluster::start().unwrap();
    let dir = temp_test_dir("cg-ee-freeze-gov");
    let now = now_unix();
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let bob = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let rev_2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let rev_3 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let outsider = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let publisher = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    // Note: Bob's own key is intentionally one of the 3 members in the 2-of-3 reviewer quorum!
    let reviewers_q = build_threshold_public_key(
        2,
        vec![bob.public_key(), rev_2.public_key(), rev_3.public_key()],
    )
    .unwrap();
    let dep = Deployment {
        audience: CanonicalName::parse("ee.sessions.gov").unwrap(),
        workspace: ObjectId::from_bytes([0x42; 16]).unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root.public_key(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let pg_url = cluster.connection_string();
    let _ = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 3600).unwrap();
    let sup = FleetSessionSupervisor::initialize(pg_url).unwrap();
    let store = StagedWorkspaceStore::initialize(pg_url).unwrap();
    let gov = ThresholdChangeGovernor::initialize(pg_url).unwrap();
    let ws_name = CanonicalName::parse("payments").unwrap();
    let rev1 = store
        .provision_workspace(&dep, &ws_name, &initial_payments_tree(), ProfileId::Default)
        .unwrap();

    let manifest = stage_and_freeze_bob_candidate(
        (&sup, &store),
        &dep,
        &ws_name,
        (&root, &bob),
        (rev1.revision(), *rev1.manifest_digest()),
        now,
    );
    verify_quorum_anti_self_approval_and_bypass(
        (pg_url, &gov),
        (&dep, epoch.policy(), *rev1.effect_digest()),
        (&root, &gw_kp, &reviewers_q, &publisher),
        (&bob, &rev_2, &rev_3, &outsider),
        &manifest,
        &dir.join("ws"),
        now,
    );
    let _ = fs::remove_dir_all(&dir);
}

fn stage_and_freeze_bob_candidate(
    svcs: (&FleetSessionSupervisor, &StagedWorkspaceStore),
    dep: &Deployment,
    ws_name: &CanonicalName,
    keys: (&KeyPair, &KeyPair),
    base: (u64, [u8; 64]),
    now: u64,
) -> FrozenCandidateManifest {
    let (sup, store) = svcs;
    let (root, bob) = keys;
    let rw_mask = CallOperation::ReadFile.required_mask()
        | CallOperation::ListDirectory.required_mask()
        | CallOperation::WriteFile.required_mask();
    let bob_chain = mint_fs_leaf_v2(root, bob, dep, "src/auth", vec![], rw_mask, now);
    let sess = sup
        .register_session(
            SessionRegisterParams::staged_review(
                dep,
                ws_name.clone(),
                CanonicalName::parse("bob").unwrap(),
                &bob_chain,
                ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
                base,
                now + 600,
            )
            .unwrap(),
            now,
        )
        .unwrap();
    let sid = sess.session_id();
    store
        .stage_write_file(
            dep,
            sid,
            bob,
            "src/auth/login.rs",
            b"pub fn login() -> bool {\ttrue\n}\n".to_vec(),
            now,
        )
        .unwrap();
    // Stage an empty 0-byte file AND delete `obsolete.rs` to prove absent != 0-byte empty!
    store
        .stage_write_file(dep, sid, bob, "src/auth/empty.txt", Vec::new(), now)
        .unwrap();
    store
        .stage_remove_entry(dep, sid, bob, "src/auth/obsolete.rs", now)
        .unwrap();

    let manifest = store.freeze_candidate(dep, sid, bob, now).unwrap();
    assert_eq!(manifest.changes().len(), 3);
    assert_eq!(manifest.changes()[0].op(), ChangeOp::Add);
    assert_eq!(manifest.changes()[1].op(), ChangeOp::Modify);
    assert_eq!(manifest.changes()[2].op(), ChangeOp::Delete);
    assert!(manifest.changes()[0].after().unwrap().bytes().is_empty());
    assert!(manifest.changes()[2].after().is_none());

    // Mutations after freeze MUST fail closed!
    assert!(
        store
            .stage_write_file(dep, sid, bob, "src/auth/late.rs", b"nope".to_vec(), now)
            .is_err()
    );
    assert!(
        store
            .stage_remove_entry(dep, sid, bob, "src/auth/login.rs", now)
            .is_err()
    );

    // Verified escaped diff passes; omitting one changed path fails `verify_diff_completeness`!
    let diff = manifest.render_verified_diff().unwrap();
    assert!(diff.contains("\\ttrue\\n"));
    let tampered = manifest.render_diff_omitting_path_for_test("src/auth/obsolete.rs");
    assert!(verify_diff_completeness(&tampered, &manifest).is_err());
    manifest
}

fn verify_quorum_anti_self_approval_and_bypass(
    db: (&str, &ThresholdChangeGovernor),
    ctx: (&Deployment, &PolicyRecord, [u8; 64]),
    principals: (&KeyPair, &KeyPair, &EncodedKey, &KeyPair),
    voters: (&KeyPair, &KeyPair, &KeyPair, &KeyPair),
    manifest: &FrozenCandidateManifest,
    ws_dir: &Path,
    now: u64,
) {
    let (pg_url, gov) = db;
    let (dep, policy, rev1_eff) = ctx;
    let (root, gw_kp, reviewers_q, publisher) = principals;
    let (bob, rev_2, rev_3, outsider) = voters;

    let rev_parent = mint_root_grant_v2(
        root,
        reviewers_q,
        dep.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_REVIEWED_WORKSPACE,
            scope: ResourceScope::parse_resource(
                MatchMode::PrefixSubtree,
                "workspaces/payments/revisions",
            )
            .unwrap(),
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 1, 10).unwrap(),
                QuotaLimit::new(1, 50, 100).unwrap(),
            ],
            mask: ReviewPublicationOp::Apply.mask() | ReviewPublicationOp::Discard.mask(),
            can_delegate: true,
            not_before: now - 60,
            exp: now + 900,
        },
    )
    .unwrap();

    // 1. Authenticated rejection gate (`FinalDenied` at 2 of 3; outsider rejected):
    let rej_req = gov
        .submit_review_escalation(
            dep,
            &rev_parent,
            &publisher.public_key(),
            manifest,
            ReviewPublicationOp::Discard,
            (now, now + 300),
        )
        .unwrap();
    assert!(matches!(
        gov.record_reviewer_rejection(rej_req, outsider, now),
        Err(RuntimeError::WrongPrincipal)
    ));
    assert!(matches!(
        gov.record_reviewer_rejection(rej_req, rev_2, now).unwrap(),
        ApprovalState::Pending { rejections: 1, .. }
    ));
    assert_eq!(
        gov.record_reviewer_rejection(rej_req, rev_3, now).unwrap(),
        ApprovalState::FinalDenied { rejections: 2 }
    );

    // 2. Anti-self-approval gate: Bob (author) CANNOT approve his own frozen review!
    let app_req = gov
        .submit_review_escalation(
            dep,
            &rev_parent,
            &publisher.public_key(),
            manifest,
            ReviewPublicationOp::Apply,
            (now, now + 300),
        )
        .unwrap();
    assert!(matches!(
        gov.record_reviewer_approval(app_req, bob, now),
        Err(RuntimeError::WrongPrincipal)
    ));

    // 3. Offline co-sign bypass defense: Bob + Rev2 co-sign offline without `APPROVED` escalation!
    let mut gw = open_pg_gateway(pg_url, dep.clone(), gw_kp, ws_dir);
    gw.register_adapter(Arc::new(ReviewedWorkspaceAdapter::new(pg_url, dep.clone())))
        .unwrap();
    let offline_sub = craft_offline_self_approved_apply(
        (reviewers_q, &rev_parent),
        (bob, rev_2),
        publisher,
        manifest,
        policy,
        rev1_eff,
        now,
    );
    let r_bypass = gw.submit_action(&offline_sub).unwrap();
    assert_eq!(r_bypass.decision.decision, DecisionKind::Allow);
    assert_eq!(r_bypass.outcome, Some(ExecOutcome::Failed));

    // 4. Disjoint quorum (`rev_2` + `rev_3`) succeeds and publishes `1 -> 2`!
    assert!(matches!(
        gov.record_reviewer_approval(app_req, rev_2, now).unwrap(),
        ApprovalState::Pending { approvals: 1, .. }
    ));
    let ApprovalState::Approved { chain_bytes } =
        gov.record_reviewer_approval(app_req, rev_3, now).unwrap()
    else {
        panic!("expected Approved state from disjoint 2-of-3 reviewers");
    };
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();
    let sub_ok = build_publication_submission(
        (&chain, publisher),
        manifest,
        ReviewPublicationOp::Apply,
        Some(rev1_eff),
        policy,
        (1, now),
    );
    let r_ok = gw.submit_action(&sub_ok).unwrap();
    assert_eq!(r_ok.outcome, Some(ExecOutcome::Succeeded));
}

fn craft_offline_self_approved_apply(
    quorum: (&EncodedKey, &[u8]),
    colluders: (&KeyPair, &KeyPair),
    publisher: &KeyPair,
    manifest: &FrozenCandidateManifest,
    policy: &PolicyRecord,
    rev1_eff: [u8; 64],
    now: u64,
) -> Vec<u8> {
    let (reviewers_q, rev_parent) = quorum;
    let scope = review_publication_resource(
        manifest.workspace_name(),
        manifest.session_id(),
        manifest.review_digest(),
        ReviewPublicationOp::Apply,
    )
    .unwrap();
    let ch = manifest.changes().len() as u64;
    let intent = prepare_threshold_attenuation_v2(
        reviewers_q,
        rev_parent,
        &publisher.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_REVIEWED_WORKSPACE,
            scope,
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 1, 1).unwrap(),
                QuotaLimit::new(1, ch, ch).unwrap(),
            ],
            mask: ReviewPublicationOp::Apply.mask(),
            can_delegate: false,
            not_before: now - 10,
            exp: now + 300,
        },
    )
    .unwrap();
    let s1 = sign_threshold_intent_share(&intent, colluders.0).unwrap();
    let s2 = sign_threshold_intent_share(&intent, colluders.1).unwrap();
    let raw_chain = assemble_threshold_intent(&intent, &[s1, s2]).unwrap();
    let parsed = DelegationChain::decode_exact(&raw_chain).unwrap();
    build_publication_submission(
        (&parsed, publisher),
        manifest,
        ReviewPublicationOp::Apply,
        Some(rev1_eff),
        policy,
        (1, now),
    )
}

fn build_publication_submission(
    caller: (&DelegationChain, &KeyPair),
    manifest: &FrozenCandidateManifest,
    op: ReviewPublicationOp,
    expected_pre_state: Option<[u8; 64]>,
    policy: &PolicyRecord,
    seq_now: (u64, u64),
) -> Vec<u8> {
    let (chain, publisher) = caller;
    let (seq, now) = seq_now;
    let scope = review_publication_resource(
        manifest.workspace_name(),
        manifest.session_id(),
        manifest.review_digest(),
        op,
    )
    .unwrap();
    let body = ReviewedWorkspaceCall::from_manifest(manifest, op)
        .unwrap()
        .encode();
    let call = build_adapter_call_v2(
        publisher.suite(),
        NAMESPACE_REVIEWED_WORKSPACE,
        op.op_bit(),
        scope,
        expected_pre_state,
        body,
    )
    .unwrap();
    sign_typed_action(chain, publisher, policy, seq, now, call).unwrap()
}

#[test]
fn mid_review_revocation_stale_base_cas_accepted_head_release_and_pure_oss_offline_verify() {
    let cluster = EphemeralPostgresCluster::start().unwrap();
    let dir = temp_test_dir("cg-ee-sess-e2e");
    let now = now_unix();
    let (http_addr, upstream_hits) = spawn_counting_release_service();

    let root_a = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_b = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let root_q =
        build_threshold_public_key(2, vec![root_a.public_key(), root_b.public_key()]).unwrap();
    let gw_kp = KeyPair::generate(SuiteId::Cnsa2MlDsa87).unwrap();

    let rev_1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let rev_2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let rev_3 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let reviewers_q = build_threshold_public_key(
        2,
        vec![rev_1.public_key(), rev_2.public_key(), rev_3.public_key()],
    )
    .unwrap();

    let author_revoked = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let author_win = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let author_stale = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let publisher = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let release_worker = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let dep = Deployment {
        audience: CanonicalName::parse("ee.prod.reviews").unwrap(),
        workspace: ObjectId::from_bytes([0x77; 16]).unwrap(),
    };
    let epoch = Provisioning {
        deployment: dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: root_q.clone(),
        gateway: gw_kp.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let pg_url = cluster.connection_string();
    let _ = PostgresStateBackend::provision(pg_url, &epoch, now - 300, now + 3600).unwrap();
    let sup = FleetSessionSupervisor::initialize(pg_url).unwrap();
    let store = StagedWorkspaceStore::initialize(pg_url).unwrap();
    let gov = ThresholdChangeGovernor::initialize(pg_url).unwrap();
    let ws_name = CanonicalName::parse("payments").unwrap();
    let rev1_head = store
        .provision_workspace(&dep, &ws_name, &initial_payments_tree(), ProfileId::Default)
        .unwrap();

    let (mut gw1, mut gw2) =
        open_two_governed_replicas(pg_url, &dep, &ws_name, &gw_kp, &http_addr, &dir.join("ws"));

    let rev_parent = mint_threshold_root_v2(
        (&root_q, &root_a, &root_b),
        &reviewers_q,
        &dep,
        (
            NAMESPACE_REVIEWED_WORKSPACE,
            "workspaces/payments/revisions",
            ReviewPublicationOp::Apply.mask() | ReviewPublicationOp::Discard.mask(),
        ),
        now,
    );

    // Gate A: Mid-review revocation blocks Apply while permitting Discard!
    exercise_mid_review_revocation_gate(
        (&sup, &store, &gov),
        (&mut gw1, &mut gw2),
        (&dep, &ws_name, epoch.policy()),
        (&root_q, &root_a, &root_b),
        (&author_revoked, &publisher, &rev_1, &rev_2, &rev_parent),
        (
            rev1_head.revision(),
            *rev1_head.manifest_digest(),
            *rev1_head.effect_digest(),
        ),
        now,
    );

    // Gate B: Two competing reviews on rev 1 -> winner publishes rev 2, stale loser gets PreconditionFailed!
    let win_apply_receipt = exercise_competing_reviews_cas_gate(
        (&sup, &store, &gov),
        (&mut gw1, &mut gw2),
        (&dep, &ws_name, epoch.policy()),
        (&root_q, &root_a, &root_b),
        (
            &author_win,
            &author_stale,
            &publisher,
            &rev_1,
            &rev_3,
            &rev_parent,
        ),
        (
            rev1_head.revision(),
            *rev1_head.manifest_digest(),
            *rev1_head.effect_digest(),
        ),
        now,
    );

    let rev2_head = store
        .current_head(&dep, &ws_name, ProfileId::Default)
        .unwrap();
    assert_eq!(rev2_head.revision(), 2);

    // Gate C: Accepted-head HTTP release composition + 100% pure Apache-2.0 offline verification!
    exercise_accepted_head_release_and_pure_oss_verify(
        (&mut gw1, &mut gw2),
        (&dep, &epoch),
        (&root_q, &root_a, &root_b, &release_worker),
        (*rev1_head.effect_digest(), &rev2_head, win_apply_receipt),
        &upstream_hits,
        &dir,
        now,
    );
    let _ = fs::remove_dir_all(&dir);
}

fn open_two_governed_replicas(
    pg_url: &str,
    dep: &Deployment,
    ws_name: &CanonicalName,
    gw_kp: &KeyPair,
    http_addr: &str,
    ws_dir: &Path,
) -> (Gateway<PostgresStateBackend>, Gateway<PostgresStateBackend>) {
    let mut vault = SecretlessVault::new();
    let sec_id = CanonicalName::parse("release-deploy-token").unwrap();
    vault
        .insert_secret(
            sec_id.clone(),
            SecretValue::new(RELEASE_BEARER_SECRET.as_bytes().to_vec()).unwrap(),
        )
        .unwrap();
    vault
        .register_route(
            PinnedServiceRoute::new(
                NAMESPACE_HTTP_BROKER,
                ResourceScope::parse_resource(
                    MatchMode::PrefixSubtree,
                    "services/release/payments",
                )
                .unwrap(),
                http_addr,
                "/deploy",
                AuthInjectionScheme::BearerToken,
                sec_id,
            )
            .unwrap(),
        )
        .unwrap();
    let vault = Arc::new(vault);
    let mk_gw = || {
        let mut gw = open_pg_gateway(pg_url, dep.clone(), gw_kp, ws_dir);
        gw.register_adapter(Arc::new(ReviewedWorkspaceAdapter::new(pg_url, dep.clone())))
            .unwrap();
        let inner = SecretlessHttpBrokerAdapter::new(Arc::clone(&vault), Duration::from_secs(3));
        gw.register_adapter(Arc::new(AcceptedHeadHttpGuardAdapter::new(
            pg_url,
            dep.clone(),
            ws_name.clone(),
            inner,
        )))
        .unwrap();
        gw
    };
    (mk_gw(), mk_gw())
}

fn mint_threshold_root_v2(
    root: (&EncodedKey, &KeyPair, &KeyPair),
    child: &EncodedKey,
    dep: &Deployment,
    target: (u16, &str, u64),
    now: u64,
) -> Vec<u8> {
    let (root_q, r_a, r_b) = root;
    let signers = (r_a, r_b);
    let (namespace_id, scope_path, mask) = target;
    let scope = if namespace_id == NAMESPACE_FILESYSTEM {
        ResourceScope::parse_fs(MatchMode::PrefixSubtree, scope_path).unwrap()
    } else {
        ResourceScope::parse_resource(MatchMode::PrefixSubtree, scope_path).unwrap()
    };
    let quotas = if namespace_id == NAMESPACE_FILESYSTEM {
        Vec::new()
    } else {
        vec![
            QuotaLimit::new(0, 1, 20).unwrap(),
            QuotaLimit::new(1, 50, 200).unwrap(),
        ]
    };
    let intent = prepare_threshold_root_grant_v2(
        root_q,
        child,
        dep.clone(),
        GrantV2Params {
            namespace_id,
            scope,
            excludes: Vec::new(),
            quotas,
            mask,
            can_delegate: namespace_id == NAMESPACE_REVIEWED_WORKSPACE,
            not_before: now - 60,
            exp: now + 1200,
        },
    )
    .unwrap();
    let s1 = sign_threshold_intent_share(&intent, signers.0).unwrap();
    let s2 = sign_threshold_intent_share(&intent, signers.1).unwrap();
    assemble_threshold_intent(&intent, &[s1, s2]).unwrap()
}

fn approve_review_decision(
    gov_dep: (&ThresholdChangeGovernor, &Deployment),
    rev_parent: &[u8],
    publisher: &KeyPair,
    manifest: &FrozenCandidateManifest,
    op: ReviewPublicationOp,
    approvers: (&KeyPair, &KeyPair),
    now: u64,
) -> DelegationChain {
    let (gov, dep) = gov_dep;
    let req_id = gov
        .submit_review_escalation(
            dep,
            rev_parent,
            &publisher.public_key(),
            manifest,
            op,
            (now, now + 300),
        )
        .unwrap();
    let _ = gov
        .record_reviewer_approval(req_id, approvers.0, now)
        .unwrap();
    let ApprovalState::Approved { chain_bytes } = gov
        .record_reviewer_approval(req_id, approvers.1, now)
        .unwrap()
    else {
        panic!("expected Approved review escalation");
    };
    DelegationChain::decode_exact(&chain_bytes).unwrap()
}

fn exercise_mid_review_revocation_gate(
    svcs: (
        &FleetSessionSupervisor,
        &StagedWorkspaceStore,
        &ThresholdChangeGovernor,
    ),
    gws: (
        &mut Gateway<PostgresStateBackend>,
        &mut Gateway<PostgresStateBackend>,
    ),
    ctx: (&Deployment, &CanonicalName, &PolicyRecord),
    roots: (&EncodedKey, &KeyPair, &KeyPair),
    actors: (&KeyPair, &KeyPair, &KeyPair, &KeyPair, &[u8]),
    base: (u64, [u8; 64], [u8; 64]),
    now: u64,
) {
    let (sup, store, gov) = svcs;
    let (gw1, gw2) = gws;
    let (dep, ws_name, policy) = ctx;
    let (root_q, root_a, root_b) = roots;
    let (author, publisher, r1, r2, rev_parent) = actors;
    let rw_mask = CallOperation::ReadFile.required_mask()
        | CallOperation::ListDirectory.required_mask()
        | CallOperation::WriteFile.required_mask();
    let author_raw = mint_threshold_root_v2(
        (root_q, root_a, root_b),
        &author.public_key(),
        dep,
        (NAMESPACE_FILESYSTEM, "src/auth", rw_mask),
        now,
    );
    let s_rev = sup
        .register_session(
            SessionRegisterParams::staged_review(
                dep,
                ws_name.clone(),
                CanonicalName::parse("author-revoked").unwrap(),
                &author_raw,
                ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
                (base.0, base.1),
                now + 600,
            )
            .unwrap(),
            now,
        )
        .unwrap();
    store
        .stage_write_file(
            dep,
            s_rev.session_id(),
            author,
            "src/auth/login.rs",
            b"pub fn login() -> bool { /* revoked author */ true }\n".to_vec(),
            now,
        )
        .unwrap();
    let manifest = store
        .freeze_candidate(dep, s_rev.session_id(), author, now)
        .unwrap();
    let apply_chain = approve_review_decision(
        (gov, dep),
        rev_parent,
        publisher,
        &manifest,
        ReviewPublicationOp::Apply,
        (r1, r2),
        now,
    );
    let discard_chain = approve_review_decision(
        (gov, dep),
        rev_parent,
        publisher,
        &manifest,
        ReviewPublicationOp::Discard,
        (r1, r2),
        now,
    );

    // Revoke `author_raw` on replica 2 AFTER quorum approval is assembled, BEFORE Apply runs!
    let rev_intent =
        capgate_sdk::prepare_threshold_revocation(root_q, &author_raw, 0, policy, now).unwrap();
    let rs1 = sign_threshold_intent_share(&rev_intent, root_a).unwrap();
    let rs2 = sign_threshold_intent_share(&rev_intent, root_b).unwrap();
    let rev_bytes = assemble_threshold_intent(&rev_intent, &[rs1, rs2]).unwrap();
    assert_eq!(
        gw2.submit_revoke(&rev_bytes).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );

    let sub_apply = build_publication_submission(
        (&apply_chain, publisher),
        &manifest,
        ReviewPublicationOp::Apply,
        Some(base.2),
        policy,
        (1, now),
    );
    let res_apply = gw1.submit_action(&sub_apply).unwrap();
    assert_eq!(res_apply.outcome, Some(ExecOutcome::Failed));
    assert_eq!(
        store
            .current_head(dep, ws_name, ProfileId::Default)
            .unwrap()
            .revision(),
        1
    );

    // Discard on the frozen session remains available and transitions status -> DISCARDED!
    let sub_discard = build_publication_submission(
        (&discard_chain, publisher),
        &manifest,
        ReviewPublicationOp::Discard,
        None,
        policy,
        (1, now),
    );
    let res_discard = gw1.submit_action(&sub_discard).unwrap();
    assert_eq!(res_discard.outcome, Some(ExecOutcome::Succeeded));
    assert_eq!(
        sup.inspect_session(dep, s_rev.session_id(), author, now)
            .unwrap()
            .status(),
        SessionStatus::Discarded
    );
}

fn exercise_competing_reviews_cas_gate(
    svcs: (
        &FleetSessionSupervisor,
        &StagedWorkspaceStore,
        &ThresholdChangeGovernor,
    ),
    gws: (
        &mut Gateway<PostgresStateBackend>,
        &mut Gateway<PostgresStateBackend>,
    ),
    ctx: (&Deployment, &CanonicalName, &PolicyRecord),
    roots: (&EncodedKey, &KeyPair, &KeyPair),
    actors: (&KeyPair, &KeyPair, &KeyPair, &KeyPair, &KeyPair, &[u8]),
    base: (u64, [u8; 64], [u8; 64]),
    now: u64,
) -> ObjectId {
    let (sup, store, gov) = svcs;
    let (gw1, gw2) = gws;
    let (dep, ws_name, policy) = ctx;
    let (root_q, root_a, root_b) = roots;
    let (author_win, author_stale, publisher, r1, r3, rev_parent) = actors;
    let rw_mask = CallOperation::ReadFile.required_mask()
        | CallOperation::ListDirectory.required_mask()
        | CallOperation::WriteFile.required_mask();

    let mk_frozen = |author: &KeyPair, label: &str, body: &[u8]| {
        let raw = mint_threshold_root_v2(
            (root_q, root_a, root_b),
            &author.public_key(),
            dep,
            (NAMESPACE_FILESYSTEM, "src/auth", rw_mask),
            now,
        );
        let s = sup
            .register_session(
                SessionRegisterParams::staged_review(
                    dep,
                    ws_name.clone(),
                    CanonicalName::parse(label).unwrap(),
                    &raw,
                    ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
                    (base.0, base.1),
                    now + 600,
                )
                .unwrap(),
                now,
            )
            .unwrap();
        store
            .stage_write_file(dep, s.session_id(), author, "src/auth/login.rs", body, now)
            .unwrap();
        store
            .stage_write_file(
                dep,
                s.session_id(),
                author,
                "src/auth/login_test.rs",
                b"#[test]\nfn login_ok() { assert!(login()); }\n".to_vec(),
                now,
            )
            .unwrap();
        store
            .stage_remove_entry(dep, s.session_id(), author, "src/auth/obsolete.rs", now)
            .unwrap();
        store
            .freeze_candidate(dep, s.session_id(), author, now)
            .unwrap()
    };

    let man_win = mk_frozen(
        author_win,
        "author-win",
        b"pub fn login() -> bool { true }\n",
    );
    let man_stale = mk_frozen(
        author_stale,
        "author-stale",
        b"pub fn login() -> bool { /* stale competing edit */ false }\n",
    );

    let chain_win = approve_review_decision(
        (gov, dep),
        rev_parent,
        publisher,
        &man_win,
        ReviewPublicationOp::Apply,
        (r1, r3),
        now,
    );
    let chain_stale = approve_review_decision(
        (gov, dep),
        rev_parent,
        publisher,
        &man_stale,
        ReviewPublicationOp::Apply,
        (r1, r3),
        now,
    );

    // Winner applies on replica 1 (`rev 1 -> rev 2`)!
    let sub_win = build_publication_submission(
        (&chain_win, publisher),
        &man_win,
        ReviewPublicationOp::Apply,
        Some(base.2),
        policy,
        (1, now),
    );
    let res_win = gw1.submit_action(&sub_win).unwrap();
    assert_eq!(res_win.outcome, Some(ExecOutcome::Succeeded));

    // Reusing single-use `chain_win` (`QuotaLimit(0, 1, 1)`) is denied with `QuotaExceeded`!
    let sub_reuse = build_publication_submission(
        (&chain_win, publisher),
        &man_win,
        ReviewPublicationOp::Apply,
        Some(base.2),
        policy,
        (2, now),
    );
    let res_reuse = gw2.submit_action(&sub_reuse).unwrap();
    assert_eq!(res_reuse.decision.decision, DecisionKind::Deny);
    assert_eq!(res_reuse.decision.reason, ReasonCode::QuotaExceeded);

    // Stale competing candidate (`expected_pre_state = rev1`) fails with `PreconditionFailed`!
    let sub_stale = build_publication_submission(
        (&chain_stale, publisher),
        &man_stale,
        ReviewPublicationOp::Apply,
        Some(base.2),
        policy,
        (1, now),
    );
    let res_stale = gw2.submit_action(&sub_stale).unwrap();
    assert_eq!(res_stale.outcome, Some(ExecOutcome::PreconditionFailed));
    res_win.auth_receipt_id
}

fn exercise_accepted_head_release_and_pure_oss_verify(
    gws: (
        &mut Gateway<PostgresStateBackend>,
        &mut Gateway<PostgresStateBackend>,
    ),
    ctx: (&Deployment, &capgate_crypto::ValidatedEpoch),
    principals: (&EncodedKey, &KeyPair, &KeyPair, &KeyPair),
    heads: (
        [u8; 64],
        &capgate_ee_sessions::WorkspaceRevisionHead,
        ObjectId,
    ),
    upstream_hits: &Arc<AtomicUsize>,
    dir: &Path,
    now: u64,
) {
    let (gw1, gw2) = gws;
    let (dep, epoch) = ctx;
    let (root_q, root_a, root_b, release_worker) = principals;
    let (rev1_eff, rev2_head, win_apply_receipt) = heads;

    let rel_raw = mint_threshold_root_v2(
        (root_q, root_a, root_b),
        &release_worker.public_key(),
        dep,
        (NAMESPACE_HTTP_BROKER, "services/release/payments", 2),
        now,
    );
    let rel_chain = DelegationChain::decode_exact(&rel_raw).unwrap();
    let mk_release = |seq: u64, expected_head: [u8; 64]| {
        let req = HttpBrokerRequest::new(10, br#"{"artifact":"payments-v2"}"#.to_vec()).unwrap();
        let call = build_adapter_call_v2(
            release_worker.suite(),
            NAMESPACE_HTTP_BROKER,
            1,
            ResourceScope::parse_resource(MatchMode::Exact, "services/release/payments/prod")
                .unwrap(),
            Some(expected_head),
            req.encode(),
        )
        .unwrap();
        sign_typed_action(&rel_chain, release_worker, epoch.policy(), seq, now, call).unwrap()
    };

    // Stale rev1 head -> `PreconditionFailed` with ZERO outbound HTTP requests!
    let r_stale_rel = gw1.submit_action(&mk_release(1, rev1_eff)).unwrap();
    assert_eq!(r_stale_rel.outcome, Some(ExecOutcome::PreconditionFailed));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);

    // Accepted rev2 head -> `Succeeded` with secret injected and echoed secret redacted!
    let r_ok_rel = gw2
        .submit_action(&mk_release(2, *rev2_head.effect_digest()))
        .unwrap();
    assert_eq!(r_ok_rel.outcome, Some(ExecOutcome::Succeeded));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    let rel_txt = String::from_utf8(r_ok_rel.output.unwrap()).unwrap();
    assert!(rel_txt.contains("\"deployed\":true"));
    assert!(rel_txt.contains("[REDACTED-BY-CAPGATE-VAULT]"));
    assert!(!rel_txt.contains(RELEASE_BEARER_SECRET));

    verify_exported_bundle_with_pure_oss_sdk_and_cli(
        (gw1, gw2),
        dep,
        epoch,
        (win_apply_receipt, rev2_head.snapshot_bytes()),
        dir,
        now,
    );
}

fn verify_exported_bundle_with_pure_oss_sdk_and_cli(
    gws: (
        &mut Gateway<PostgresStateBackend>,
        &mut Gateway<PostgresStateBackend>,
    ),
    dep: &Deployment,
    epoch: &capgate_crypto::ValidatedEpoch,
    effect: (ObjectId, &[u8]),
    dir: &Path,
    now: u64,
) {
    let (gw1, gw2) = gws;
    let (win_apply_receipt, rev2_snapshot_bytes) = effect;
    let (cp_idx, cp_hash) = gw1.append_checkpoint().unwrap();
    let incident = dir.join("incident");
    fs::create_dir_all(&incident).unwrap();
    let jsonl = incident.join("audit.jsonl");
    let sidecar = incident.join("sidecar.bin");
    let anchor = dir.join("anchor.txt");
    fs::write(&anchor, format!("{cp_idx} {}\n", to_hex(&cp_hash))).unwrap();
    gw2.store().export_bundle(&jsonl, &sidecar).unwrap();

    let custody = dir.join("custody");
    init_custody_dir(
        dep,
        &[CustodyEpochInput {
            policy_bytes: epoch.policy_bytes(),
            trust_bytes: epoch.trust_bytes(),
            valid_from: now - 300,
            valid_until: now + 3600,
        }],
        Some(&anchor),
        &custody,
    )
    .unwrap();

    let bundle = ReceiptBundle {
        jsonl: &jsonl,
        sidecar: &sidecar,
        trusted_history: &custody.join("history.bin"),
        effective_intervals: &custody.join("intervals.txt"),
        anchor: Some(&custody.join("anchor")),
    };
    let reqs = VerificationRequirements {
        require_anchor: true,
        require_final_anchor: true,
        ..Default::default()
    };
    let mut verifiers = BTreeMap::new();
    verifiers.insert(
        NAMESPACE_HTTP_BROKER,
        SecretlessHttpBrokerAdapter::cost_verifier(),
    );
    verifiers.insert(
        NAMESPACE_REVIEWED_WORKSPACE,
        ReviewedWorkspaceAdapter::cost_verifier(),
    );
    let rep = bundle
        .verify_with_cost_verifiers(dep, reqs, verifiers)
        .unwrap();
    assert!(rep.anchored);
    assert_eq!(rep.precondition_failed_count, 2);

    let inv = bundle
        .investigate_with_effects(
            dep,
            reqs,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::from([(win_apply_receipt, rev2_snapshot_bytes.to_vec())]),
        )
        .unwrap();
    assert!(inv.verified_effect_ids().contains(&win_apply_receipt));

    run_pure_oss_capgate_cli_checks(
        dep,
        (&jsonl, &sidecar, &custody),
        (win_apply_receipt, rev2_snapshot_bytes),
        dir,
    );
}

fn run_pure_oss_capgate_cli_checks(
    dep: &Deployment,
    bundle_paths: (&Path, &Path, &Path),
    effect: (ObjectId, &[u8]),
    dir: &Path,
) {
    let (jsonl, sidecar, custody) = bundle_paths;
    let (win_apply_receipt, rev2_snapshot_bytes) = effect;
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let snap_file = dir.join("rev2.snapshot.bin");
    let bad_snap_file = dir.join("rev2.tampered.bin");
    fs::write(&snap_file, rev2_snapshot_bytes).unwrap();
    let mut bad = rev2_snapshot_bytes.to_vec();
    bad.push(b'!');
    fs::write(&bad_snap_file, &bad).unwrap();
    let ws_hex = to_hex(dep.workspace.as_bytes());
    let incident_dir = jsonl.parent().unwrap();

    let vr = Command::new("cargo")
        .current_dir(repo_root)
        .args([
            "run",
            "--locked",
            "-q",
            "-p",
            "capgate-cli",
            "--",
            "verify-receipt",
            "--audience",
            dep.audience.as_str(),
            "--workspace",
            &ws_hex,
            "--jsonl",
            jsonl.to_str().unwrap(),
            "--sidecar",
            sidecar.to_str().unwrap(),
            "--trusted-history",
            custody.join("history.bin").to_str().unwrap(),
            "--effective-intervals",
            custody.join("intervals.txt").to_str().unwrap(),
            "--anchor",
            custody.join("anchor").to_str().unwrap(),
            "--require-final-anchor",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        vr.status.success(),
        "pure OSS verify-receipt failed: {}",
        String::from_utf8_lossy(&vr.stderr)
    );
    let vr_json: serde_json::Value = serde_json::from_slice(&vr.stdout).unwrap();
    assert_eq!(vr_json["verified"], true);
    assert_eq!(vr_json["precondition_failed"], 2);

    let receipt_hex = to_hex(win_apply_receipt.as_bytes());
    let exp_ok = Command::new("cargo")
        .current_dir(repo_root)
        .args([
            "run",
            "--locked",
            "-q",
            "-p",
            "capgate-cli",
            "--",
            "audit",
            "explain",
            incident_dir.to_str().unwrap(),
            "--trust",
            custody.to_str().unwrap(),
            "--effect-for",
            &receipt_hex,
            "--effect",
            snap_file.to_str().unwrap(),
            "--require-final-anchor",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        exp_ok.status.success(),
        "pure OSS audit explain --effect-for failed: {}",
        String::from_utf8_lossy(&exp_ok.stderr)
    );
    let exp_json: serde_json::Value = serde_json::from_slice(&exp_ok.stdout).unwrap();
    assert_eq!(exp_json["coverage"]["effects_verified"], 1);
    assert_eq!(exp_json["coverage"]["precondition_failed"], 2);

    let exp_bad = Command::new("cargo")
        .current_dir(repo_root)
        .args([
            "run",
            "--locked",
            "-q",
            "-p",
            "capgate-cli",
            "--",
            "audit",
            "explain",
            incident_dir.to_str().unwrap(),
            "--trust",
            custody.to_str().unwrap(),
            "--effect-for",
            &receipt_hex,
            "--effect",
            bad_snap_file.to_str().unwrap(),
            "--require-final-anchor",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!exp_bad.status.success());
}

fn spawn_counting_release_service() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream);
            let mut content_len = 0usize;
            let mut auth_hdr = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if let Some(rest) = lower.strip_prefix("content-length:") {
                    content_len = rest.trim().parse().unwrap_or(0);
                }
                if lower.starts_with("authorization:") {
                    auth_hdr = line.trim().to_owned();
                }
            }
            let mut body = vec![0u8; content_len];
            let _ = reader.read_exact(&mut body);
            let ok = auth_hdr == format!("Authorization: Bearer {RELEASE_BEARER_SECRET}");
            let resp_body = format!("{{\"deployed\":{ok},\"echo_auth\":{:?}}}", auth_hdr);
            let mut sock = reader.into_inner();
            let _ = write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = sock.flush();
        }
    });
    (addr, hits)
}
