use capgate_crypto::{
    KeyPair, ValidatedEpoch, VerifyOptions, digest_slot, key_id, policy_digest, trust_digest,
    verify_log_from_genesis,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, DomainId,
    EnforcementMode, HopBody, MatchMode, ObjectId, PolicyRecord, ProfileId, ReasonCode,
    ResourceScope, SCHEMA_VERSION, SuiteId, ToolCallRecord, TrustBundle, TrustEntry, TrustRole,
};
use capgate_runtime::{
    AnchoredClock, EvaluatorBackend, Gateway, McpMessage, StateStore, WorkspaceExecutor,
    classify_mcp_message, reconstruct_tools_call_json,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("capgate-rt-{prefix}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

mod common;
use common::{build_action_submission, build_revoke_submission, build_signed_hop};

#[test]
fn strict_mcp_classifier_rejects_ambiguous_inputs() {
    // Valid read_file call
    let ok = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"src/auth/login.rs"}}}"#;
    let msg = classify_mcp_message(ok).unwrap();
    match msg {
        McpMessage::ToolsCall { id, call } => {
            let recon = reconstruct_tools_call_json(&id, &call);
            assert!(recon.contains("\"read_file\""));
            assert!(recon.contains("src/auth/login.rs"));
        }
        _ => panic!("expected ToolsCall"),
    }

    // Duplicate object key at top level AND nested inside arguments
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"ping"}"#)
            .is_err()
    );
    assert!(classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a","path":"b"}}}"#).is_err());
    // Batches rejected
    assert!(classify_mcp_message(br#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#).is_err());
    // Unsupported methods rejected
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"resources/read"}"#).is_err()
    );
    // Extra argument field rejected
    assert!(classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a","extra":"x"}}}"#).is_err());
    // Unsafe integer ID > 2^53 - 1 rejected
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","id":9007199254740992,"method":"ping"}"#)
            .is_err()
    );
    // Valid JSON numbers (-1, 0.5) as tool arguments preserve request ID and return InvalidParams (-32602).
    for bad_arg in [
        br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path":-1}}}"#.as_slice(),
        br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path":0.5}}}"#.as_slice(),
    ] {
        let (maybe_id, err) = capgate_runtime::classify_mcp_message_with_id(bad_arg).unwrap_err();
        assert_eq!(maybe_id, Some(capgate_runtime::RpcId::Int(7)));
        assert!(matches!(err, capgate_runtime::JsonError::InvalidParams(_)), "got: {err:?}");
    }
    // Non-canonical path rejected
    assert!(classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"./src/a"}}}"#).is_err());
    // Unsupported notification silently ignored
    assert_eq!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","method":"notifications/progress"}"#).unwrap(),
        McpMessage::IgnoredNotification
    );
    // Nesting depth > 16 rejected
    let deep = format!("{}{}{}", "[".repeat(17), "0", "]".repeat(17));
    assert!(capgate_runtime::parse_strict_json(deep.as_bytes()).is_err());
    // initialize with params=false rejected
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":false}"#)
            .is_err()
    );
    // initialize with restricted number nested inside capabilities.experimental rejected.
    assert!(
        classify_mcp_message(
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{"experimental":{"n":9007199254740992}},"clientInfo":{"name":"t","version":"1"}}}"#
        )
        .is_err()
    );
    // ping with non-empty params rejected
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":1}}"#)
            .is_err()
    );
}

#[test]
fn codex_433b29b_runtime_regressions() {
    let dir = temp_dir("reg");
    let ws = dir.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_key = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let deployment = Deployment {
        audience: CanonicalName::parse("rt-reg").unwrap(),
        workspace: ObjectId::from_bytes([0x77; 16]).unwrap(),
    };
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root.public_key(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw_key.public_key(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, key_id(&e.key)));
    let trust1 = TrustBundle {
        epoch: 1,
        entries: entries.clone(),
    };
    let policy1 = PolicyRecord {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION,
        trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust1),
    };
    let epoch1 = ValidatedEpoch::validate(policy1, trust1).unwrap();
    let db_path = dir.join("capgate.db");
    let mut store = StateStore::provision_with_root(&db_path, &epoch1, &ws).unwrap();

    // 1. Concurrent open must fail due to exclusive advisory lock.
    assert!(StateStore::open_existing(&db_path, &deployment).is_err());

    // 2. Mode switch Cooperative -> Enforced rejected on epoch activation.
    let trust2 = TrustBundle { epoch: 2, entries };
    let policy2 = PolicyRecord {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Enforced,
        epoch: 2,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION,
        trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust2),
    };
    let epoch2 = ValidatedEpoch::validate(policy2, trust2).unwrap();
    assert!(
        store
            .activate_epoch(&epoch2, epoch2.policy_digest().as_bytes(), now, now + 3600)
            .is_err()
    );

    // 3. VerifiedRattleElf backend fails closed without claiming host_flags.
    let elf_backend = EvaluatorBackend::VerifiedRattleElf {
        elf_path: dir.join("nonexistent"),
        expected_sha256: [0; 32],
        expected_sha512: [0; 64],
        timeout: std::time::Duration::from_secs(1),
    };
    assert!(elf_backend.evaluate(b"anything").is_err());

    // 4. Unrecoverable export conflict halts admissions.
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let clock = AnchoredClock::from_system_checked(0).unwrap();
    let mut gw = Gateway::new(store, EvaluatorBackend::ReferenceRust, gw_key, exec, clock).unwrap();
    gw.append_checkpoint().unwrap();
    let bad_export = dir.join("conflict.jsonl");
    std::fs::write(&bad_export, "{\"record\":\"deadbeef\"}\n").unwrap();
    assert!(gw.sync_jsonl_export(&bad_export).is_err());
    assert!(matches!(
        gw.authorize_action_tx(b"anything"),
        Err(capgate_runtime::RuntimeError::AuditHalted)
    ));
    // Durable export_halted survives reopening the store!
    assert!(gw.store().is_export_halted().unwrap());

    // 5. Symlink alias cannot bypass DB inode flock.
    #[cfg(unix)]
    {
        let alias = dir.join("db_alias.db");
        std::os::unix::fs::symlink(&db_path, &alias).unwrap();
        assert!(StateStore::open_existing(&alias, &deployment).is_err());
    }

    // 6. Workspace root binding rejects reopening against a different directory.
    let db2 = dir.join("bound.db");
    let other_ws = dir.join("other_ws");
    std::fs::create_dir_all(&other_ws).unwrap();
    let bound_store = StateStore::provision_with_root(&db2, &epoch1, &ws).unwrap();
    let other_exec =
        WorkspaceExecutor::open(&other_ws, EnforcementMode::Cooperative, "local").unwrap();
    let gw_key2 = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    assert!(
        Gateway::new(
            bound_store,
            EvaluatorBackend::ReferenceRust,
            gw_key2,
            other_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .is_err()
    );

    // 7. Strict initialize params rejects empty {} and extra fields.
    assert!(
        classify_mcp_message(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .is_err()
    );
    assert!(classify_mcp_message(
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#
    )
    .is_ok());
}

#[test]
fn end_to_end_gateway_scenario_and_offline_replay() {
    let dir = temp_dir("e2e");
    let workspace = dir.join("ws");
    std::fs::create_dir_all(workspace.join("src/auth")).unwrap();
    std::fs::create_dir_all(workspace.join("src/payments")).unwrap();
    std::fs::write(workspace.join("src/auth/login.rs"), "pub fn login() {}\n").unwrap();
    std::fs::write(workspace.join("src/payments/k.rs"), "secret").unwrap();
    std::fs::write(workspace.join(".env"), "TOKEN=nope").unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let issuer = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gateway_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();

    let deployment = Deployment {
        audience: CanonicalName::parse("local-e2e").unwrap(),
        workspace: ObjectId::from_bytes([0x22; 16]).unwrap(),
    };
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root.public_key(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gateway_key.public_key(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, key_id(&e.key)));
    let trust = TrustBundle { epoch: 1, entries };
    let mode = if cfg!(target_os = "linux") {
        EnforcementMode::Enforced
    } else {
        EnforcementMode::Cooperative
    };
    let policy = PolicyRecord {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION,
        trust_digest: trust_digest(ProfileId::Default.commitment_suite(), &trust),
    };
    let epoch = ValidatedEpoch::validate(policy, trust).unwrap();
    let pol_digest = policy_digest(epoch.policy()).into_bytes();

    let db_path = dir.join("capgate.db");
    let store = StateStore::provision_with_root(&db_path, &epoch, &workspace).unwrap();
    let exec = WorkspaceExecutor::open(&workspace, mode, "local").unwrap();
    let clock = AnchoredClock::from_system_checked(0).unwrap();
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gateway_key,
        exec,
        clock,
    )
    .unwrap();

    // Non-Linux host must refuse Enforced mode!
    #[cfg(not(target_os = "linux"))]
    assert!(WorkspaceExecutor::open(&workspace, EnforcementMode::Enforced, "local").is_err());

    let chain_id = ObjectId::from_bytes([0x33; 16]).unwrap();
    let hop0_body = HopBody {
        chain_id,
        index: 0,
        revocation_id: ObjectId::from_bytes([0x41; 16]).unwrap(),
        parent_kid: root.kid(),
        parent_suite: root.suite(),
        child: issuer.public_key(),
        deployment: deployment.clone(),
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
        mask: 0x03, // read + list
        can_delegate: true,
        not_before: now - 60,
        exp: now + 600,
        previous: [0u8; 64],
    };
    let hop0 = build_signed_hop(&root, DomainId::RootGrant, &hop0_body);
    let prev = digest_slot(root.suite(), DomainId::HopDigest, &hop0).into_bytes();

    // Child 1: src/auth (will be revoked)
    let hop1_body = HopBody {
        chain_id,
        index: 1,
        revocation_id: ObjectId::from_bytes([0x42; 16]).unwrap(),
        parent_kid: issuer.kid(),
        parent_suite: issuer.suite(),
        child: leaf1.public_key(),
        deployment: deployment.clone(),
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
        mask: 0x01,
        can_delegate: false,
        not_before: now - 30,
        exp: now + 120,
        previous: prev,
    };
    let hop1 = build_signed_hop(&issuer, DomainId::DelegationHop, &hop1_body);
    let chain1_bytes = DelegationChain::encode_from_signed(&[hop0.clone(), hop1]).unwrap();
    let chain1 = DelegationChain::decode_exact(&chain1_bytes).unwrap();

    // Sibling child 2: src/payments (must stay active after child 1 revoked!)
    let hop2_body = HopBody {
        chain_id,
        index: 1,
        revocation_id: ObjectId::from_bytes([0x43; 16]).unwrap(),
        parent_kid: issuer.kid(),
        parent_suite: issuer.suite(),
        child: leaf2.public_key(),
        deployment: deployment.clone(),
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/payments").unwrap(),
        mask: 0x01,
        can_delegate: false,
        not_before: now - 30,
        exp: now + 120,
        previous: prev,
    };
    let hop2 = build_signed_hop(&issuer, DomainId::DelegationHop, &hop2_body);
    let chain2_bytes = DelegationChain::encode_from_signed(&[hop0, hop2]).unwrap();
    let chain2 = DelegationChain::decode_exact(&chain2_bytes).unwrap();

    // 1. Allowed read of src/auth/login.rs
    let read_auth = ToolCallRecord {
        schema: SCHEMA_VERSION,
        operation: CallOperation::ReadFile,
        resource: ResourceScope::parse_fs(MatchMode::Exact, "src/auth/login.rs").unwrap(),
        content: Vec::new(),
    };
    let sub1 = build_action_submission(
        &chain1_bytes,
        &chain1,
        &leaf1,
        &deployment,
        pol_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0x51; 16]).unwrap(),
        now,
        read_auth.clone(),
    );
    let res1 = gw.submit_action(&sub1).unwrap();
    assert_eq!(res1.decision.decision, DecisionKind::Allow);
    assert_eq!(
        res1.output.as_deref(),
        Some(b"pub fn login() {}\n".as_slice())
    );

    // Exact retry returns cached receipt without re-executing.
    let retry1 = gw.submit_action(&sub1).unwrap();
    assert!(retry1.replayed);
    assert_eq!(retry1.auth_receipt_id, res1.auth_receipt_id);

    // 2. Denied read of src/payments/k.rs and .env with child 1 (RESOURCE_DENIED)
    let read_pay = ToolCallRecord {
        schema: SCHEMA_VERSION,
        operation: CallOperation::ReadFile,
        resource: ResourceScope::parse_fs(MatchMode::Exact, "src/payments/k.rs").unwrap(),
        content: Vec::new(),
    };
    let sub_deny_pay = build_action_submission(
        &chain1_bytes,
        &chain1,
        &leaf1,
        &deployment,
        pol_digest,
        chain_id,
        2,
        ObjectId::from_bytes([0x52; 16]).unwrap(),
        now,
        read_pay.clone(),
    );
    let r_pay = gw.submit_action(&sub_deny_pay).unwrap();
    assert_eq!(r_pay.decision.decision, DecisionKind::Deny);
    assert_eq!(r_pay.decision.reason, ReasonCode::ResourceDenied);

    let read_env = ToolCallRecord {
        schema: SCHEMA_VERSION,
        operation: CallOperation::ReadFile,
        resource: ResourceScope::parse_fs(MatchMode::Exact, ".env").unwrap(),
        content: Vec::new(),
    };
    let sub_deny_env = build_action_submission(
        &chain1_bytes,
        &chain1,
        &leaf1,
        &deployment,
        pol_digest,
        chain_id,
        2, // same unused sequence after denial!
        ObjectId::from_bytes([0x53; 16]).unwrap(),
        now,
        read_env,
    );
    let r_env = gw.submit_action(&sub_deny_env).unwrap();
    assert_eq!(r_env.decision.decision, DecisionKind::Deny);
    assert_eq!(r_env.decision.reason, ReasonCode::ResourceDenied);

    // 3. Revoke child 1 via its immediate issuer.
    let rev = build_revoke_submission(
        &chain1_bytes,
        &issuer,
        &deployment,
        pol_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0x42; 16]).unwrap(),
        ObjectId::from_bytes([0x61; 16]).unwrap(),
        now,
    );
    let r_rev = gw.submit_revoke(&rev).unwrap();
    assert_eq!(r_rev.decision.decision, DecisionKind::RevokedAck);

    // Subsequent action on child 1 MUST return REVOKED.
    let sub_after_rev = build_action_submission(
        &chain1_bytes,
        &chain1,
        &leaf1,
        &deployment,
        pol_digest,
        chain_id,
        2,
        ObjectId::from_bytes([0x54; 16]).unwrap(),
        now,
        read_auth,
    );
    let r_revoked = gw.submit_action(&sub_after_rev).unwrap();
    assert_eq!(r_revoked.decision.decision, DecisionKind::Deny);
    assert_eq!(r_revoked.decision.reason, ReasonCode::Revoked);

    // 4. Sibling child 2 still succeeds!
    let sub_sibling = build_action_submission(
        &chain2_bytes,
        &chain2,
        &leaf2,
        &deployment,
        pol_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0x55; 16]).unwrap(),
        now,
        read_pay,
    );
    let r_sib = gw.submit_action(&sub_sibling).unwrap();
    assert_eq!(r_sib.decision.decision, DecisionKind::Allow);
    assert_eq!(r_sib.output.as_deref(), Some(b"secret".as_slice()));

    // 5. Checkpoint, export JSONL, simulate torn final line & verify repair + full offline replay.
    let (cp_idx, cp_hash) = gw.append_checkpoint().unwrap();
    let jsonl = dir.join("audit.jsonl");
    let sidecar = dir.join("sidecar.bin");
    gw.export_bundle(&jsonl, &sidecar).unwrap();
    let full = std::fs::read_to_string(&jsonl).unwrap();
    std::fs::write(&jsonl, &full[..full.len() - 10]).unwrap();
    gw.sync_jsonl_export(&jsonl).unwrap();
    assert_eq!(std::fs::read_to_string(&jsonl).unwrap(), full);

    let records = gw.store().load_log_records().unwrap();
    let mut history = BTreeMap::new();
    history.insert(1, epoch);
    let mut outputs = BTreeMap::new();
    outputs.insert(res1.auth_receipt_id, b"pub fn login() {}\n".to_vec());
    outputs.insert(r_sib.auth_receipt_id, b"secret".to_vec());

    let ep1_iv = vec![capgate_crypto::EpochInterval {
        epoch: 1,
        policy_digest: *history[&1].policy_digest().as_bytes(),
        valid_from: 0,
        valid_until: u64::MAX,
    }];
    let report = verify_log_from_genesis(
        &records,
        &deployment,
        &history,
        &VerifyOptions {
            expected_checkpoint_index: Some(cp_idx),
            expected_checkpoint_hash: Some(cp_hash),
            require_anchor: true,
            supplied_outputs: outputs,
            effective_intervals: Some(ep1_iv),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(report.allowed_count, 2);
    assert_eq!(report.denied_count, 3);
    assert_eq!(report.revoked_count, 1);
    assert_eq!(report.succeeded_count, 2);
    assert!(report.anchored);
    assert!(report.pending_auth_ids.is_empty());
}

struct Scenario {
    dir: std::path::PathBuf,
    ws: std::path::PathBuf,
    now: u64,
    root: KeyPair,
    leaf: KeyPair,
    deployment: Deployment,
    root_pub: capgate_protocol::EncodedKey,
    gw_pub: capgate_protocol::EncodedKey,
    gw_key: KeyPair,
    epoch1: ValidatedEpoch,
    epoch2: ValidatedEpoch,
    pol1_digest: [u8; 64],
    gw_secret_bytes: Vec<u8>,
    chain_id: ObjectId,
    chain_bytes: Vec<u8>,
    chain: DelegationChain,
    sub: Vec<u8>,
    rev: Vec<u8>,
}

fn make_epoch(
    ep: u64,
    root_pub: &capgate_protocol::EncodedKey,
    gw_pub: &capgate_protocol::EncodedKey,
    deployment: &Deployment,
    now: u64,
) -> ValidatedEpoch {
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root_pub.clone(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw_pub.clone(),
            valid_from: now - 3600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, key_id(&e.key)));
    let trust = TrustBundle { epoch: ep, entries };
    let policy = PolicyRecord {
        deployment: deployment.clone(),
        profile: ProfileId::Ed25519Compat,
        mode: EnforcementMode::Cooperative,
        epoch: ep,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION,
        trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust),
    };
    ValidatedEpoch::validate(policy, trust).unwrap()
}

fn scenario() -> Scenario {
    let dir = temp_dir("d26");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/a.txt"), "hello").unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let leaf = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let gw_key = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
    let deployment = Deployment {
        audience: CanonicalName::parse("rt-d26").unwrap(),
        workspace: ObjectId::from_bytes([0x88; 16]).unwrap(),
    };
    let root_pub = root.public_key();
    let gw_pub = gw_key.public_key();

    let epoch1 = make_epoch(1, &root_pub, &gw_pub, &deployment, now);
    let epoch2 = make_epoch(2, &root_pub, &gw_pub, &deployment, now);
    let pol1_digest = policy_digest(epoch1.policy()).into_bytes();
    let gw_secret_bytes = gw_key.to_secret_bytes();
    let chain_id = ObjectId::from_bytes([0x11; 16]).unwrap();
    let hop0_body = HopBody {
        chain_id,
        index: 0,
        revocation_id: ObjectId::from_bytes([0x12; 16]).unwrap(),
        parent_kid: root.kid(),
        parent_suite: root.suite(),
        child: leaf.public_key(),
        deployment: deployment.clone(),
        scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap(),
        mask: 0x01,
        can_delegate: false,
        not_before: now - 60,
        exp: now + 600,
        previous: [0u8; 64],
    };
    let hop0 = build_signed_hop(&root, DomainId::RootGrant, &hop0_body);
    let chain_bytes = DelegationChain::encode_from_signed(&[hop0]).unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();
    let read_call = ToolCallRecord {
        schema: SCHEMA_VERSION,
        operation: CallOperation::ReadFile,
        resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
        content: Vec::new(),
    };
    let sub = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        &deployment,
        pol1_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0x13; 16]).unwrap(),
        now,
        read_call,
    );
    let rev = build_revoke_submission(
        &chain_bytes,
        &root,
        &deployment,
        pol1_digest,
        chain_id,
        0,
        ObjectId::from_bytes([0x12; 16]).unwrap(),
        ObjectId::from_bytes([0x14; 16]).unwrap(),
        now,
    );
    Scenario {
        dir,
        ws,
        now,
        root,
        leaf,
        deployment,
        root_pub,
        gw_pub,
        gw_key,
        epoch1,
        epoch2,
        pol1_digest,
        gw_secret_bytes,
        chain_id,
        chain_bytes,
        chain,
        sub,
        rev,
    }
}
static CWD: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn unbound_store_cannot_start_gateway() {
    let Scenario {
        dir, ws, epoch1, ..
    } = scenario();
    // 1. Unbound StateStore::provision() MUST be rejected by Gateway::new().
    let unbound_db = dir.join("unbound.db");
    let unbound_store = StateStore::provision(&unbound_db, &epoch1).unwrap();
    let exec_unbound = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    assert!(
        Gateway::new(
            unbound_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
            exec_unbound,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .is_err()
    );
}

#[test]
fn bound_store_replay_rejects_inconsistent_state() {
    let Scenario {
        dir,
        ws,
        deployment,
        gw_key,
        epoch1,
        epoch2,
        sub,
        rev,
        ..
    } = scenario();
    // 2. Provision bound store, execute an action, revoke the grant, activate epoch 2.
    let db_path = dir.join("main.db");
    let store = StateStore::provision_with_root(&db_path, &epoch1, &ws).unwrap();
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();

    assert_eq!(
        gw.submit_action(&sub).unwrap().decision.decision,
        DecisionKind::Allow
    );
    assert_eq!(
        gw.submit_revoke(&rev).unwrap().decision.decision,
        DecisionKind::RevokedAck
    );

    // 3. validate_export_targets rejects identical path before writing without halting.
    let same = dir.join("same.bin");
    assert!(gw.validate_export_targets(&same, &same).is_err());
    assert!(!gw.store().is_export_halted().unwrap());
    let jsonl = dir.join("ok.jsonl");
    let sidecar = dir.join("ok.sidecar");
    gw.export_bundle(&jsonl, &sidecar).unwrap();
    #[cfg(unix)]
    {
        let hard_sc = dir.join("hard_sc.bin");
        std::fs::hard_link(&jsonl, &hard_sc).unwrap();
        assert!(gw.export_bundle(&jsonl, &hard_sc).is_err());
        // JSONL content was NOT overwritten by sidecar!
        let text = std::fs::read_to_string(&jsonl).unwrap();
        assert!(text.starts_with("{\"record\":\""));
    }

    // 4. Halted conflict cannot be bypassed by exporting to a different JSONL path.
    let bad_jsonl = dir.join("bad.jsonl");
    std::fs::write(&bad_jsonl, "{\"record\":\"deadbeef\"}\n").unwrap();
    assert!(gw.sync_jsonl_export(&bad_jsonl).is_err());
    let dodge_jsonl = dir.join("dodge.jsonl");
    assert!(gw.export_bundle(&dodge_jsonl, &sidecar).is_err());
    assert!(gw.store().is_export_halted().unwrap());

    // 5. Clean shutdown appends a final checkpoint.
    gw.shutdown().unwrap();

    // 6. Hard-linked DB across different directories fails open_existing.
    #[cfg(unix)]
    {
        let other_dir = dir.join("other");
        std::fs::create_dir_all(&other_dir).unwrap();
        let hl_db = other_dir.join("hl.db");
        std::fs::hard_link(&db_path, &hl_db).unwrap();
        assert!(StateStore::open_existing(&hl_db, &deployment).is_err());
        assert!(StateStore::open_existing(&db_path, &deployment).is_err());
        std::fs::remove_file(&hl_db).unwrap();
    }

    // Sanity check: unmodified DB reopens cleanly.
    drop(StateStore::open_existing(&db_path, &deployment).unwrap());

    // 7. Tampering tests on isolated copies.
    let copy_db = |name: &str| {
        let p = dir.join(format!("{name}.db"));
        std::fs::copy(&db_path, &p).unwrap();
        p
    };

    // 7a. Lost tombstone after signed revocation ACK fails open_existing.
    let p_tomb = copy_db("tomb");
    {
        let c = rusqlite::Connection::open(&p_tomb).unwrap();
        c.execute("DELETE FROM tombstones", []).unwrap();
    }
    assert!(StateStore::open_existing(&p_tomb, &deployment).is_err());

    // 7b. Stale meta.current_epoch when epoch 2 exists fails open_existing.
    let p_ep = copy_db("ep");
    {
        let c = rusqlite::Connection::open(&p_ep).unwrap();
        c.execute(
            "INSERT INTO epochs (epoch, policy_bytes, trust_bytes, policy_digest) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                2i64,
                epoch2.policy_bytes(),
                epoch2.trust_bytes(),
                epoch2.policy_digest().as_bytes().as_slice(),
            ],
        )
        .unwrap();
    }
    assert!(StateStore::open_existing(&p_ep, &deployment).is_err());

    // 7c. Stale meta.clock_hwm behind recorded_at fails open_existing.
    let p_hwm = copy_db("hwm");
    {
        let c = rusqlite::Connection::open(&p_hwm).unwrap();
        c.execute("UPDATE meta SET clock_hwm = 0 WHERE id = 1", [])
            .unwrap();
    }
    assert!(StateStore::open_existing(&p_hwm, &deployment).is_err());

    // 7d. Stale cached log.record_hash fails open_existing.
    let p_hash = copy_db("hash");
    {
        let c = rusqlite::Connection::open(&p_hash).unwrap();
        c.execute(
            "UPDATE log SET record_hash = ?1 WHERE log_index = (SELECT MAX(log_index) FROM log)",
            rusqlite::params![vec![0xAAu8; 64]],
        )
        .unwrap();
    }
    assert!(StateStore::open_existing(&p_hash, &deployment).is_err());

    // 7e. Tampered cached log.domain fails open_existing.
    let p_dom = copy_db("dom");
    {
        let c = rusqlite::Connection::open(&p_dom).unwrap();
        c.execute("UPDATE log SET domain = 9 WHERE log_index = 1", [])
            .unwrap();
    }
    assert!(StateStore::open_existing(&p_dom, &deployment).is_err());

    // 7f. Completed attempt reverted to CLAIMED (unchanged row count!) fails open_existing.
    let p_att = copy_db("att");
    {
        let c = rusqlite::Connection::open(&p_att).unwrap();
        c.execute("UPDATE attempts SET status = 'CLAIMED'", [])
            .unwrap();
    }
    assert!(StateStore::open_existing(&p_att, &deployment).is_err());

    // 7g. Missing root_bindings row fails open_existing.
    let p_rb = copy_db("rb");
    {
        let c = rusqlite::Connection::open(&p_rb).unwrap();
        c.execute("DELETE FROM root_bindings", []).unwrap();
    }
    assert!(StateStore::open_existing(&p_rb, &deployment).is_err());

    // 7h. Stale epochs.policy_digest fails open_existing immediately.
    let p_pd = copy_db("pd");
    {
        let c = rusqlite::Connection::open(&p_pd).unwrap();
        c.execute(
            "UPDATE epochs SET policy_digest = ?1 WHERE epoch = 1",
            rusqlite::params![vec![0x55u8; 64]],
        )
        .unwrap();
    }
    assert!(StateStore::open_existing(&p_pd, &deployment).is_err());
}

#[test]
fn empty_store_rejects_invalid_metadata() {
    let Scenario {
        dir,
        ws,
        deployment,
        epoch1,
        ..
    } = scenario();

    // 8a. Empty log with nonzero clock_hwm (lost checkpoint-only log) fails open_existing.
    let empty_hwm_db = dir.join("empty_hwm.db");
    drop(StateStore::provision_with_root(&empty_hwm_db, &epoch1, &ws).unwrap());
    {
        let c = rusqlite::Connection::open(&empty_hwm_db).unwrap();
        c.execute("UPDATE meta SET clock_hwm = 100 WHERE id = 1", [])
            .unwrap();
    }
    assert!(StateStore::open_existing(&empty_hwm_db, &deployment).is_err());

    // 8b. Empty log with mismatched epochs deployment fails open_existing.
    let empty_dep_db = dir.join("empty_dep.db");
    drop(StateStore::provision_with_root(&empty_dep_db, &epoch1, &ws).unwrap());
    let wrong_dep = Deployment {
        audience: CanonicalName::parse("other-aud").unwrap(),
        workspace: ObjectId::from_bytes([0x99; 16]).unwrap(),
    };
    {
        let c = rusqlite::Connection::open(&empty_dep_db).unwrap();
        c.execute(
            "UPDATE meta SET deployment = ?1 WHERE id = 1",
            rusqlite::params![wrong_dep.to_bytes()],
        )
        .unwrap();
    }
    assert!(StateStore::open_existing(&empty_dep_db, &wrong_dep).is_err());
}

#[test]
fn export_halt_retains_original_targets() {
    let Scenario {
        dir, ws, epoch1, ..
    } = scenario();
    // 8c. export_bundle targeting DB or WAL path fails closed without touching DB!
    let guard_db = dir.join("guard.db");
    let guard_store = StateStore::provision_with_root(&guard_db, &epoch1, &ws).unwrap();
    let guard_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut guard_gw = Gateway::new(
        guard_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        guard_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let ok_j = dir.join("guard.jsonl");
    let wal_path = dir.join("guard.db-wal");
    assert!(guard_gw.export_bundle(&ok_j, &guard_db).is_err());
    assert!(guard_gw.export_bundle(&ok_j, &wal_path).is_err());
    assert!(guard_gw.sync_jsonl_export(&guard_db).is_err());

    // 8d. First halt pin cannot be replaced by a failing sync_jsonl_export(&B).
    let conflict_a = dir.join("conflict_a.jsonl");
    let conflict_b = dir.join("conflict_b.jsonl");
    let ok_sc = dir.join("guard.sidecar");
    std::fs::write(&conflict_a, "{\"record\":\"aaaa\"}\n").unwrap();
    std::fs::write(&conflict_b, "{\"record\":\"bbbb\"}\n").unwrap();
    assert!(guard_gw.export_bundle(&conflict_a, &ok_sc).is_err());
    assert!(guard_gw.store().is_export_halted().unwrap());
    assert!(guard_gw.sync_jsonl_export(&conflict_b).is_err());
    // Original pin A is preserved! Repairing B cannot clear the halt.
    let _ = std::fs::remove_file(&conflict_b);
    assert!(guard_gw.export_bundle(&conflict_b, &ok_sc).is_err());
    assert!(guard_gw.store().is_export_halted().unwrap());
    drop(guard_gw);
}

#[test]
fn missing_export_directory_halts_gateway() {
    let Scenario {
        dir, ws, epoch1, ..
    } = scenario();
    // 8e. Missing parent dir on export_bundle still persists halt flag.
    let miss_db = dir.join("miss.db");
    let miss_store = StateStore::provision_with_root(&miss_db, &epoch1, &ws).unwrap();
    let miss_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut miss_gw = Gateway::new(
        miss_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        miss_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    assert!(
        miss_gw
            .export_bundle(&dir.join("no_such_dir/a.jsonl"), &dir.join("sc.bin"))
            .is_err()
    );
    assert!(miss_gw.store().is_export_halted().unwrap());
}

#[test]
fn missing_sidecar_preserves_destination() {
    let Scenario {
        dir, ws, epoch1, ..
    } = scenario();
    // 9a. Missing sidecar dir persists the requested pair so unrelated destinations cannot clear halt.
    let miss2_db = dir.join("miss2.db");
    let miss2_store = StateStore::provision_with_root(&miss2_db, &epoch1, &ws).unwrap();
    let miss2_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut miss2_gw = Gateway::new(
        miss2_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        miss2_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let orig_j = dir.join("orig_j.jsonl");
    assert!(
        miss2_gw
            .export_bundle(&orig_j, &dir.join("missing_sc_dir/sc.bin"))
            .is_err()
    );
    assert!(miss2_gw.store().is_export_halted().unwrap());
    // Trying to clear using unrelated paths MUST fail!
    assert!(
        miss2_gw
            .export_bundle(&dir.join("other_j.jsonl"), &dir.join("other_s.bin"))
            .is_err()
    );
    assert!(miss2_gw.store().is_export_halted().unwrap());
    drop(miss2_gw);
}

#[test]
fn jsonl_rejects_database_companions() {
    let Scenario {
        dir, ws, epoch1, ..
    } = scenario();
    // 9b. Gateway::sync_jsonl_export rejects db-journal companion and paths inside workspace.
    let jdb = dir.join("jguard.db");
    let jstore = StateStore::provision_with_root(&jdb, &epoch1, &ws).unwrap();
    let jexec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut jgw = Gateway::new(
        jstore,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        jexec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    assert!(
        jgw.sync_jsonl_export(&dir.join("jguard.db-journal"))
            .is_err()
    );
    assert!(jgw.sync_jsonl_export(&ws.join("src/bad.jsonl")).is_err());
    // Missing descendant inside workspace must fail WITHOUT durably pinning!
    assert!(
        jgw.export_bundle(
            &ws.join("missing_ws_sub/a.jsonl"),
            &dir.join("ok_outside.bin")
        )
        .is_err()
    );
    assert!(!jgw.store().is_export_halted().unwrap());
    drop(jgw);
}

#[test]
fn renamed_workspace_prevents_admission_and_export() {
    let Scenario {
        dir,
        ws,
        now,
        leaf,
        deployment,
        epoch1,
        pol1_digest,
        gw_secret_bytes,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    // 9b2. Renamed bound workspace root with replacement dir at old path fails closed on export
    // and admission (using the epoch's trusted signer with a passing pre-rename control!).
    #[cfg(unix)]
    {
        let mv_ws = dir.join("mv_ws");
        let mv_ws_new = dir.join("mv_ws_new");
        std::fs::create_dir_all(mv_ws.join("src")).unwrap();
        std::fs::write(mv_ws.join("src/a.txt"), "orig").unwrap();
        let mv_db = dir.join("mv.db");
        let mv_store = StateStore::provision_with_root(&mv_db, &epoch1, &mv_ws).unwrap();
        let mv_exec =
            WorkspaceExecutor::open(&mv_ws, EnforcementMode::Cooperative, "local").unwrap();
        let mv_gw_key = KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap();
        let mut mv_gw = Gateway::new(
            mv_store,
            EvaluatorBackend::ReferenceRust,
            mv_gw_key,
            mv_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        // Control call BEFORE rename succeeds with the trusted signer.
        let mv_sub_ok = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            1,
            ObjectId::from_bytes([0x23; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let ctrl = mv_gw.submit_action(&mv_sub_ok).unwrap();
        assert_eq!(ctrl.decision.decision, DecisionKind::Allow);
        let log_len_before = mv_gw.store().load_log_records().unwrap().len();

        std::fs::rename(&mv_ws, &mv_ws_new).unwrap();
        std::fs::create_dir_all(mv_ws.join("src")).unwrap();
        std::fs::write(mv_ws.join("src/a.txt"), "replacement").unwrap();

        let mv_sub_after = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            2,
            ObjectId::from_bytes([0x24; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let err = mv_gw.submit_action(&mv_sub_after).unwrap_err();
        assert!(
            matches!(err, capgate_runtime::RuntimeError::Conflict(m) if m.contains("workspace")),
            "expected workspace conflict, got: {err:?}"
        );
        assert_eq!(
            mv_gw.store().load_log_records().unwrap().len(),
            log_len_before
        );
        assert!(
            mv_gw
                .export_bundle(&mv_ws_new.join("j.jsonl"), &dir.join("mv_sc.bin"))
                .is_err()
        );
        assert!(!mv_ws_new.join("j.jsonl").exists());

        // Symlink-relative provision_with_root(link/../moved.db) inside workspace fails closed.
        let nested = ws.join("src/nested");
        std::fs::create_dir_all(&nested).unwrap();
        let ws_link = dir.join("ws_nested_link");
        std::os::unix::fs::symlink(&nested, &ws_link).unwrap();
        assert!(
            StateStore::provision_with_root(&ws_link.join("../moved.db"), &epoch1, &ws).is_err()
        );
        assert!(!ws.join("src/moved.db").exists());
    }
}

#[test]
fn epoch_order_crosses_signed_boundary() {
    let Scenario {
        dir,
        ws,
        now,
        deployment,
        root_pub,
        gw_pub,
        epoch1,
        ..
    } = scenario();
    // 9c. Unsigned u64 epoch ordering across i64::MAX (activate 2^63 after 1, export, reopen).
    let hi_ep_num = 1u64 << 63;
    let hi_ep = make_epoch(hi_ep_num, &root_pub, &gw_pub, &deployment, now);
    let hi_db = dir.join("hi_epoch.db");
    let mut hi_store = StateStore::provision_with_root(&hi_db, &epoch1, &ws).unwrap();
    hi_store
        .activate_epoch(&hi_ep, hi_ep.policy_digest().as_bytes(), now, now + 86_400)
        .unwrap();
    let sc_bytes = hi_store.load_sidecar_bytes().unwrap();
    // First blob pair in sidecar must be epoch 1, NOT epoch 2^63!
    let mut r = capgate_protocol::Reader::new(&sc_bytes);
    let first_pol = r.read_blob(4096, "pol").unwrap();
    assert_eq!(PolicyRecord::decode_exact(first_pol).unwrap().epoch, 1);
    drop(hi_store);
    let reopened = StateStore::open_existing(&hi_db, &deployment).unwrap();
    assert_eq!(reopened.current_epoch().unwrap().policy().epoch, hi_ep_num);
    drop(reopened);
}

#[test]
fn case_folded_export_collision_halts() {
    let Scenario {
        dir, ws, epoch1, ..
    } = scenario();
    // 9d. Case-insensitive APFS export_bundle("casebundle", "CASEBUNDLE") fails closed,
    // keeps JSONL intact, and persists export_halted = true.
    let probe_l = dir.join("cbprobe");
    let probe_u = dir.join("CBPROBE");
    std::fs::write(&probe_l, b"x").unwrap();
    let is_ci = probe_u.exists();
    let _ = std::fs::remove_file(&probe_l);
    if is_ci {
        let cb_db = dir.join("cb.db");
        let cb_store = StateStore::provision_with_root(&cb_db, &epoch1, &ws).unwrap();
        let cb_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut cb_gw = Gateway::new(
            cb_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
            cb_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        // Preflight rejects casebundle/CASEBUNDLE without creating files or halting;
        // post-commit export_bundle rejects AND persists durable halt.
        assert!(
            cb_gw
                .validate_export_targets(&dir.join("casebundle"), &dir.join("CASEBUNDLE"))
                .is_err()
        );
        assert!(!dir.join("casebundle").exists());
        assert!(!cb_gw.store().is_export_halted().unwrap());
        assert!(
            cb_gw
                .export_bundle(&dir.join("casebundle"), &dir.join("CASEBUNDLE"))
                .is_err()
        );
        assert!(!dir.join("casebundle").exists());
        assert!(cb_gw.store().is_export_halted().unwrap());
    }
}

#[test]
fn jsonl_only_halt_preserves_empty_sidecar_pin() {
    let Scenario {
        dir, ws, epoch1, ..
    } = scenario();

    // 10a. JSONL-only halt preserves empty sidecar pin when an unrelated export fails.
    let jonly_db = dir.join("jonly.db");
    let jonly_store = StateStore::provision_with_root(&jonly_db, &epoch1, &ws).unwrap();
    let jonly_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut jonly_gw = Gateway::new(
        jonly_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        jonly_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let bad_j1 = dir.join("bad_j1.jsonl");
    std::fs::write(&bad_j1, "{\"record\":\"1111\"}\n").unwrap();
    assert!(jonly_gw.sync_jsonl_export(&bad_j1).is_err());
    let (pj, ps) = jonly_gw.store().pinned_export_paths().unwrap();
    assert!(pj.is_some() && ps.is_none());
    // Unrelated export_bundle must fail pin check WITHOUT populating empty sidecar pin!
    assert!(
        jonly_gw
            .export_bundle(&dir.join("other_j2.jsonl"), &dir.join("other_s2.bin"))
            .is_err()
    );
    let (_, ps_after) = jonly_gw.store().pinned_export_paths().unwrap();
    assert!(ps_after.is_none());
}

#[test]
fn export_preflight_rejects_conflict() {
    let Scenario {
        dir, ws, epoch1, ..
    } = scenario();
    // 10b. Preflight rejects 0644 JSONL and conflicting 0600 JSONL before dispatch.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let pre_db = dir.join("pre.db");
        let pre_store = StateStore::provision_with_root(&pre_db, &epoch1, &ws).unwrap();
        let pre_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let pre_gw = Gateway::new(
            pre_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
            pre_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let j_0644 = dir.join("j0644.jsonl");
        std::fs::write(&j_0644, "").unwrap();
        std::fs::set_permissions(&j_0644, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            pre_gw
                .validate_export_targets(&j_0644, &dir.join("sc_pre.bin"))
                .is_err()
        );
        let j_conflict = dir.join("jconf.jsonl");
        std::fs::write(&j_conflict, "{\"record\":\"dead\"}\n").unwrap();
        std::fs::set_permissions(&j_conflict, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            pre_gw
                .validate_export_targets(&j_conflict, &dir.join("sc_pre.bin"))
                .is_err()
        );
    }
}

#[test]
fn relative_export_paths_survive_directory_creation() {
    let Scenario {
        dir, ws, epoch1, ..
    } = scenario();
    let _cwd_lock = CWD.lock().unwrap();
    // 10c. Missing-parent relative path halt pin matches canonical path after dir creation.
    let rel_db = dir.join("rel.db");
    let rel_store = StateStore::provision_with_root(&rel_db, &epoch1, &ws).unwrap();
    let rel_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut rel_gw = Gateway::new(
        rel_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        rel_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let rel_missing_dir = dir.join("later_dir");
    let rel_j = dir.join("rel_ok.jsonl");
    let rel_s = rel_missing_dir.join("sc.bin");
    let orig_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&dir).unwrap();
    let res_fail = rel_gw.export_bundle(
        std::path::Path::new("rel_ok.jsonl"),
        std::path::Path::new("later_dir/sc.bin"),
    );
    assert!(res_fail.is_err());
    std::fs::create_dir_all(&rel_missing_dir).unwrap();
    let res_ok = rel_gw.export_bundle(
        std::path::Path::new("rel_ok.jsonl"),
        std::path::Path::new("later_dir/sc.bin"),
    );
    std::env::set_current_dir(&orig_cwd).unwrap();
    assert!(
        res_ok.is_ok(),
        "expected relative recovery after dir creation: {res_ok:?}"
    );
    assert!(rel_j.exists() && rel_s.exists());
    assert!(!rel_gw.store().is_export_halted().unwrap());

    // 11a. Regular file as sidecar parent & 360-char basename fail validate_export_targets!
    let file_parent = dir.join("not_a_dir");
    std::fs::write(&file_parent, b"file").unwrap();
    assert!(
        rel_gw
            .validate_export_targets(&dir.join("ok_j11.jsonl"), &file_parent.join("sc.bin"))
            .is_err()
    );
    let long_name = "x".repeat(360);
    assert!(
        rel_gw
            .validate_export_targets(&dir.join("ok_j11.jsonl"), &dir.join(long_name))
            .is_err()
    );

    // 11b. Unicode case-folded absent pair (élog / Élog) rejected in preflight on APFS.
    let probe_u1 = dir.join("éprobe");
    let probe_u2 = dir.join("Éprobe");
    std::fs::write(&probe_u1, b"x").unwrap();
    let is_unicode_ci = probe_u2.exists();
    let _ = std::fs::remove_file(&probe_u1);
    if is_unicode_ci {
        assert!(
            rel_gw
                .validate_export_targets(&dir.join("élog"), &dir.join("Élog"))
                .is_err()
        );
        assert!(!dir.join("élog").exists());
    }

    // 11c. Symlink-aware missing-parent pin: link -> base/sub, link/../missing/side.bin pins base/missing/side.bin.
    #[cfg(unix)]
    {
        let base = dir.join("sym_base");
        let sub = base.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let link = dir.join("sym_link");
        std::os::unix::fs::symlink(&sub, &link).unwrap();
        let sym_db = dir.join("sym.db");
        let sym_store = StateStore::provision_with_root(&sym_db, &epoch1, &ws).unwrap();
        let sym_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut sym_gw = Gateway::new(
            sym_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
            sym_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let sym_target = link.join("../missing/side.bin");
        assert!(
            sym_gw
                .export_bundle(&dir.join("sym_j.jsonl"), &sym_target)
                .is_err()
        );
        let expected_sc = std::fs::canonicalize(&base)
            .unwrap()
            .join("missing/side.bin");
        let (_, pin_s) = sym_gw.store().pinned_export_paths().unwrap();
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(pin_s.as_deref(), Some(expected_sc.as_os_str().as_bytes()));
    }

    // 11d. Post-commit export_bundle failure on a 0644 sidecar sets export_halted = true.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sc0644 = dir.join("sc0644.bin");
        std::fs::write(&sc0644, b"old").unwrap();
        std::fs::set_permissions(&sc0644, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            rel_gw
                .export_bundle(&dir.join("j_for_0644.jsonl"), &sc0644)
                .is_err()
        );
        assert!(rel_gw.store().is_export_halted().unwrap());
    }
}

#[test]
fn identical_exports_pin_only_jsonl() {
    let Scenario {
        dir, ws, epoch1, ..
    } = scenario();

    // 12a. Direct export_bundle(A, A) halts with JSONL pin only (sidecar_pin = None),
    // rejects unrelated (B, B.sc), and recovers cleanly with (A, A.sc) without editing SQLite!
    let aa_db = dir.join("aa.db");
    let aa_store = StateStore::provision_with_root(&aa_db, &epoch1, &ws).unwrap();
    let aa_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut aa_gw = Gateway::new(
        aa_store,
        EvaluatorBackend::ReferenceRust,
        KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
        aa_exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let path_a = dir.join("aa_log.jsonl");
    let path_a_sc = dir.join("aa_log.sc");
    assert!(aa_gw.export_bundle(&path_a, &path_a).is_err());
    assert!(aa_gw.store().is_export_halted().unwrap());
    let (pj, ps) = aa_gw.store().pinned_export_paths().unwrap();
    assert!(pj.is_some() && ps.is_none());
    // Unrelated (B, B) MUST fail without touching sidecar_pin!
    assert!(
        aa_gw
            .export_bundle(&dir.join("bb.jsonl"), &dir.join("bb.jsonl"))
            .is_err()
    );
    let (_, ps2) = aa_gw.store().pinned_export_paths().unwrap();
    assert!(ps2.is_none());
    // Corrected (A, A.sc) recovers cleanly and clears the halt!
    aa_gw.export_bundle(&path_a, &path_a_sc).unwrap();
    assert!(!aa_gw.store().is_export_halted().unwrap());
    assert!(path_a.exists() && path_a_sc.exists());
}

#[test]
fn unicode_companion_and_export_aliases() {
    let Scenario {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = scenario();
    let probe_u1 = dir.join("éprobe");
    let probe_u2 = dir.join("Éprobe");
    std::fs::write(&probe_u1, b"x").unwrap();
    let is_unicode_ci = probe_u2.exists();
    let _ = std::fs::remove_file(&probe_u1);
    // 12b. APFS Unicode companion (café0.db + CAFÉ0.DB-journal) rejected in runtime preflight.
    if is_unicode_ci {
        let cu_db = dir.join("café0.db");
        let cu_store = StateStore::provision_with_root(&cu_db, &epoch1, &ws).unwrap();
        let cu_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let cu_gw = Gateway::new(
            cu_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
            cu_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(
            cu_gw
                .validate_export_targets(&dir.join("CAFÉ0.DB-journal"), &dir.join("cu_sc.bin"))
                .is_err()
        );
        assert!(
            cu_gw
                .validate_export_targets(&dir.join("cu_j.jsonl"), &dir.join("CAFÉ0.DB-journal"))
                .is_err()
        );

        // 12c. APFS case-spelling consistency: trigger conflict via PREVIOUS.JSONL on existing
        // previous.jsonl, repair in place, and recover via either spelling.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let prev_db = dir.join("prev.db");
            let prev_store = StateStore::provision_with_root(&prev_db, &epoch1, &ws).unwrap();
            let prev_exec =
                WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
            let mut prev_gw = Gateway::new(
                prev_store,
                EvaluatorBackend::ReferenceRust,
                KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
                prev_exec,
                AnchoredClock::from_system_checked(0).unwrap(),
            )
            .unwrap();
            let prev_j = dir.join("previous.jsonl");
            let prev_upper = dir.join("PREVIOUS.JSONL");
            let prev_sc = dir.join("prev_sc.bin");
            std::fs::write(&prev_j, "{\"record\":\"bad\"}\n").unwrap();
            std::fs::set_permissions(&prev_j, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(prev_gw.export_bundle(&prev_upper, &prev_sc).is_err());
            assert!(prev_gw.store().is_export_halted().unwrap());
            std::fs::write(&prev_j, "").unwrap();
            prev_gw.export_bundle(&prev_j, &prev_sc).unwrap();
            assert!(!prev_gw.store().is_export_halted().unwrap());
        }

        // 13a. Standalone Gateway::sync_jsonl_export rejects CAFÉ0.DB-journal on APFS.
        let cu2_db = dir.join("café2.db");
        let cu2_store = StateStore::provision_with_root(&cu2_db, &epoch1, &ws).unwrap();
        let cu2_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut cu2_gw = Gateway::new(
            cu2_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::generate(SuiteId::Ed25519Compat).unwrap(),
            cu2_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(
            cu2_gw
                .sync_jsonl_export(&dir.join("CAFÉ2.DB-journal"))
                .is_err()
        );
        // Unusable target (companion alias) MUST NOT pin jsonl_pin!
        let (p2j, p2s) = cu2_gw.store().pinned_export_paths().unwrap();
        assert!(p2j.is_none() && p2s.is_none());
        // Valid replacement recovers cleanly and clears the halt!
        cu2_gw
            .export_bundle(&dir.join("cu2_ok.jsonl"), &dir.join("cu2_ok.sc"))
            .unwrap();
        assert!(!cu2_gw.store().is_export_halted().unwrap());

        // 13b. export_bundle with 360-char JSONL basename halts WITHOUT pinning the unusable name.
        assert!(
            cu2_gw
                .export_bundle(&dir.join("z".repeat(360)), &dir.join("cu2_ok2.sc"))
                .is_err()
        );
        assert!(cu2_gw.store().is_export_halted().unwrap());
        let (p3j, _) = cu2_gw.store().pinned_export_paths().unwrap();
        assert!(p3j.is_none());
        cu2_gw
            .export_bundle(&dir.join("cu2_ok2.jsonl"), &dir.join("cu2_ok2.sc"))
            .unwrap();
        assert!(!cu2_gw.store().is_export_halted().unwrap());

        // 13c. Missing parent with Unicode alias (missing/élog, missing/Élog): once dir exists,
        // retrying the pinned alias clears ONLY sidecar_pin so (missing/élog, missing/side.sc) recovers!
        let mdir = dir.join("m_unicode");
        let mj = mdir.join("élog");
        let ms_bad = mdir.join("Élog");
        let ms_good = mdir.join("side.sc");
        assert!(cu2_gw.export_bundle(&mj, &ms_bad).is_err());
        assert!(cu2_gw.store().is_export_halted().unwrap());
        std::fs::create_dir_all(&mdir).unwrap();
        assert!(cu2_gw.export_bundle(&mj, &ms_bad).is_err());
        let (mpj, mps) = cu2_gw.store().pinned_export_paths().unwrap();
        assert!(
            mpj.is_some() && mps.is_none(),
            "expected sidecar pin cleared"
        );
        cu2_gw.export_bundle(&mj, &ms_good).unwrap();
        assert!(!cu2_gw.store().is_export_halted().unwrap());

        // 15b. Pinned (missing/élog, missing/Élog) with élog ALREADY created before reopen
        // reconciles automatically in Gateway::new() and recovers with (missing/élog, missing/side.sc)!
        let e15_db = dir.join("e15b.db");
        let e15_store = StateStore::provision_with_root(&e15_db, &epoch1, &ws).unwrap();
        let e15_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut e15_gw = Gateway::new(
            e15_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e15_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let m15_dir = dir.join("m15_uni");
        let m15_j = m15_dir.join("élog");
        let m15_s_bad = m15_dir.join("Élog");
        let m15_s_good = m15_dir.join("side.sc");
        assert!(e15_gw.export_bundle(&m15_j, &m15_s_bad).is_err());
        let orig_pins = e15_gw.store().pinned_export_paths().unwrap();
        drop(e15_gw);

        // P1-1: replacing missing parent with a symlink to the bound workspace
        // MUST fail reconciliation WITHOUT overwriting the original pin!
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&ws, &m15_dir).unwrap();
            let redir_store = StateStore::open_existing(&e15_db, &deployment).unwrap();
            let redir_exec =
                WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
            let redir_err = Gateway::new(
                redir_store,
                EvaluatorBackend::ReferenceRust,
                KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
                redir_exec,
                AnchoredClock::from_system_checked(0).unwrap(),
            );
            assert!(
                redir_err.is_err(),
                "expected workspace redirection error on reopen"
            );
            let check_store = StateStore::open_existing(&e15_db, &deployment).unwrap();
            assert_eq!(
                check_store.pinned_export_paths().unwrap(),
                orig_pins,
                "symlink redirection must NOT rewrite pinned export paths"
            );
            drop(check_store);
            std::fs::remove_file(&m15_dir).unwrap();

            // P1-3: replacing missing parent with a symlink to a DIFFERENT external
            // directory MUST fail reconciliation WITHOUT rewriting the JSONL pin!
            let ext_other = dir.join("ext_other_dir");
            std::fs::create_dir_all(&ext_other).unwrap();
            std::os::unix::fs::symlink(&ext_other, &m15_dir).unwrap();
            let redir_ext_store = StateStore::open_existing(&e15_db, &deployment).unwrap();
            let redir_ext_exec =
                WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
            let redir_ext_err = Gateway::new(
                redir_ext_store,
                EvaluatorBackend::ReferenceRust,
                KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
                redir_ext_exec,
                AnchoredClock::from_system_checked(0).unwrap(),
            );
            assert!(
                redir_ext_err.is_err(),
                "expected external parent symlink redirection error on reopen"
            );
            let check_store2 = StateStore::open_existing(&e15_db, &deployment).unwrap();
            assert_eq!(
                check_store2.pinned_export_paths().unwrap(),
                orig_pins,
                "external parent symlink redirection must NOT rewrite pinned export paths"
            );
            drop(check_store2);
            std::fs::remove_file(&m15_dir).unwrap();
        }

        std::fs::create_dir_all(&m15_dir).unwrap();
        std::fs::write(&m15_j, "").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&m15_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let e15_store2 = StateStore::open_existing(&e15_db, &deployment).unwrap();
        let e15_exec2 =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut e15_gw2 = Gateway::new(
            e15_store2,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e15_exec2,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let (pj_rec, ps_rec) = e15_gw2.store().pinned_export_paths().unwrap();
        assert!(
            pj_rec.is_some() && ps_rec.is_none(),
            "expected alias sidecar pin reconciled on reopen"
        );
        e15_gw2.export_bundle(&m15_j, &m15_s_good).unwrap();
        assert!(!e15_gw2.store().is_export_halted().unwrap());

        // P2: APFS on-disk spelling Élog when original pin was élog:
        // original pin bytes remain élog, and recovery with (élog, side.sc) succeeds!
        let m15u_dir = dir.join("m15_upper");
        let m15u_j = m15u_dir.join("élog");
        let m15u_s_bad = m15u_dir.join("Élog");
        let m15u_s_good = m15u_dir.join("side.sc");
        assert!(e15_gw2.export_bundle(&m15u_j, &m15u_s_bad).is_err());
        let orig_u_pin_j = e15_gw2.store().pinned_export_paths().unwrap().0.unwrap();
        drop(e15_gw2);
        std::fs::create_dir_all(&m15u_dir).unwrap();
        std::fs::write(&m15u_s_bad, "").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&m15u_s_bad, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let e15u_store = StateStore::open_existing(&e15_db, &deployment).unwrap();
        let e15u_exec =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut e15u_gw = Gateway::new(
            e15u_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e15u_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let (pj_u, ps_u) = e15u_gw.store().pinned_export_paths().unwrap();
        assert_eq!(pj_u.as_deref(), Some(orig_u_pin_j.as_slice()));
        assert!(ps_u.is_none());
        e15u_gw.export_bundle(&m15u_j, &m15u_s_good).unwrap();
        assert!(!e15u_gw.store().is_export_halted().unwrap());
    }
}

#[test]
fn invalid_export_parents_preserve_pins() {
    let Scenario {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = scenario();
    // 15a (platform-independent, outside is_unicode_ci):
    // ENOTDIR (regular_file/sub/log) and 360-char basename under missing parent do NOT pin!
    {
        let e15a_db = dir.join("e15a.db");
        let e15a_store = StateStore::provision_with_root(&e15a_db, &epoch1, &ws).unwrap();
        let e15a_exec =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut e15a_gw = Gateway::new(
            e15a_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e15a_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let reg_file = dir.join("reg_parent");
        std::fs::write(&reg_file, b"x").unwrap();
        assert!(
            e15a_gw
                .sync_jsonl_export(&reg_file.join("sub/log"))
                .is_err()
        );
        assert!(e15a_gw.store().is_export_halted().unwrap());
        assert_eq!(e15a_gw.store().pinned_export_paths().unwrap(), (None, None));
        assert!(
            e15a_gw
                .export_bundle(
                    &dir.join("missing_long").join("q".repeat(360)),
                    &dir.join("e15_sc.bin"),
                )
                .is_err()
        );
        let (pj15, _) = e15a_gw.store().pinned_export_paths().unwrap();
        assert!(pj15.is_none());
        // Valid replacement clears halt cleanly.
        e15a_gw
            .export_bundle(&dir.join("e15_ok.jsonl"), &dir.join("e15_sc.bin"))
            .unwrap();
        assert!(!e15a_gw.store().is_export_halted().unwrap());
        // P2: on an unhalted store, export_bundle(A, A) with a 360-char basename
        // must halt WITHOUT pinning A!
        let long_a = dir.join("a".repeat(360));
        assert!(e15a_gw.export_bundle(&long_a, &long_a).is_err());
        assert!(e15a_gw.store().is_export_halted().unwrap());
        assert_eq!(e15a_gw.store().pinned_export_paths().unwrap(), (None, None));
        e15a_gw
            .export_bundle(&dir.join("e15_ok1b.jsonl"), &dir.join("e15_sc1b.bin"))
            .unwrap();
        assert!(!e15a_gw.store().is_export_halted().unwrap());

        // Also verify lone unusable pin reconciliation on reopen (set directly in DB).
        drop(e15a_gw);
        {
            let c = rusqlite::Connection::open(&e15a_db).unwrap();
            let long_canon = std::fs::canonicalize(&dir).unwrap().join("a".repeat(360));
            let long_bytes = long_canon.to_string_lossy().into_owned().into_bytes();
            c.execute(
                "UPDATE meta SET export_halted = 1, export_jsonl_path = ?1, export_sidecar_path = NULL WHERE id = 1",
                rusqlite::params![long_bytes],
            )
            .unwrap();
        }
        let e15a_store2 = StateStore::open_existing(&e15a_db, &deployment).unwrap();
        let e15a_exec2 =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut e15a_gw2 = Gateway::new(
            e15a_store2,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e15a_exec2,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(e15a_gw2.store().is_export_halted().unwrap());
        assert_eq!(
            e15a_gw2.store().pinned_export_paths().unwrap(),
            (None, None),
            "expected lone unusable pin cleared on reopen"
        );
        e15a_gw2
            .export_bundle(&dir.join("e15_ok2.jsonl"), &dir.join("e15_sc2.bin"))
            .unwrap();
        assert!(!e15a_gw2.store().is_export_halted().unwrap());
    }
}

#[test]
fn workspace_identity_on_recovery() {
    let Scenario {
        dir,
        now,
        leaf,
        deployment,
        epoch1,
        pol1_digest,
        gw_secret_bytes,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    // 14. Independent Unix test (runs on case-sensitive Linux CI too!):
    // rename between WorkspaceExecutor::open and Gateway::new fails closed with a workspace
    // conflict, leaving an existing PENDING attempt untouched until the bound root returns.
    #[cfg(unix)]
    {
        let rn_ws = dir.join("rn_ws");
        let rn_ws_new = dir.join("rn_ws_new");
        let rn_ws_fake = dir.join("rn_ws_fake");
        std::fs::create_dir_all(rn_ws.join("src")).unwrap();
        std::fs::write(rn_ws.join("src/a.txt"), "orig").unwrap();
        let rn_db = dir.join("rn.db");
        let rn_store = StateStore::provision_with_root(&rn_db, &epoch1, &rn_ws).unwrap();
        let rn_exec =
            WorkspaceExecutor::open(&rn_ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut rn_gw = Gateway::new(
            rn_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            rn_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let pending_sub = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            1,
            ObjectId::from_bytes([0x25; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let (_, dec, _) = rn_gw.authorize_action_tx(&pending_sub).unwrap();
        assert_eq!(dec.decision, DecisionKind::Allow);
        let log_len_before = rn_gw.store().load_log_records().unwrap().len();
        drop(rn_gw);

        let rn_store2 = StateStore::open_existing(&rn_db, &deployment).unwrap();
        let rn_exec2 =
            WorkspaceExecutor::open(&rn_ws, EnforcementMode::Cooperative, "local").unwrap();
        std::fs::rename(&rn_ws, &rn_ws_new).unwrap();
        std::fs::create_dir_all(&rn_ws).unwrap();
        let err = match Gateway::new(
            rn_store2,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            rn_exec2,
            AnchoredClock::from_system_checked(0).unwrap(),
        ) {
            Ok(_) => panic!("expected workspace conflict on Gateway::new"),
            Err(e) => e,
        };
        assert!(
            matches!(err, capgate_runtime::RuntimeError::Conflict(m) if m.contains("workspace")),
            "expected workspace conflict, got: {err:?}"
        );
        // Restore original bound root: log is untouched and pending attempt recovers cleanly.
        std::fs::rename(&rn_ws, &rn_ws_fake).unwrap();
        std::fs::rename(&rn_ws_new, &rn_ws).unwrap();
        let rn_store3 = StateStore::open_existing(&rn_db, &deployment).unwrap();
        assert_eq!(rn_store3.load_log_records().unwrap().len(), log_len_before);
        assert!(rn_store3.has_incomplete_attempts().unwrap());
        let rn_exec3 =
            WorkspaceExecutor::open(&rn_ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut rn_gw3 = Gateway::new(
            rn_store3,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            rn_exec3,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let (canceled, unknown) = rn_gw3.recover_incomplete().unwrap();
        assert_eq!((canceled, unknown), (1, 0));
    }
}

#[test]
fn temporary_directory_permissions_preserve_pins() {
    let Scenario {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = scenario();
    // 16. P1-2: transient EACCES (0500 dir) MUST preserve pins and propagate error!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Skip only if running as root (root bypasses 0500 directory permissions).
        let is_root = unsafe { libc::geteuid() == 0 };
        if !is_root {
            let p_db = dir.join("perm.db");
            let p_store = StateStore::provision_with_root(&p_db, &epoch1, &ws).unwrap();
            let p_exec =
                WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
            let mut p_gw = Gateway::new(
                p_store,
                EvaluatorBackend::ReferenceRust,
                KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
                p_exec,
                AnchoredClock::from_system_checked(0).unwrap(),
            )
            .unwrap();
            let p_dir = dir.join("perm_missing");
            let p_j = p_dir.join("log.jsonl");
            let p_s = dir.join("perm_valid.sc");
            assert!(p_gw.export_bundle(&p_j, &p_s).is_err());
            let pins_before = p_gw.store().pinned_export_paths().unwrap();
            assert!(pins_before.0.is_some() && pins_before.1.is_some());
            drop(p_gw);

            std::fs::create_dir_all(&p_dir).unwrap();
            std::fs::set_permissions(&p_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let p_store2 = StateStore::open_existing(&p_db, &deployment).unwrap();
            let p_exec2 =
                WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
            let reopen_res = Gateway::new(
                p_store2,
                EvaluatorBackend::ReferenceRust,
                KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
                p_exec2,
                AnchoredClock::from_system_checked(0).unwrap(),
            );
            // Restore perms before asserting so cleanup always succeeds on panic.
            std::fs::set_permissions(&p_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                reopen_res.is_err(),
                "expected transient EACCES failure propagated from Gateway::new"
            );
            let p_store3 = StateStore::open_existing(&p_db, &deployment).unwrap();
            assert_eq!(
                p_store3.pinned_export_paths().unwrap(),
                pins_before,
                "transient EACCES must NOT erase pinned export paths"
            );
            let p_exec3 =
                WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
            let mut p_gw3 = Gateway::new(
                p_store3,
                EvaluatorBackend::ReferenceRust,
                KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
                p_exec3,
                AnchoredClock::from_system_checked(0).unwrap(),
            )
            .unwrap();
            assert!(
                p_gw3
                    .export_bundle(&dir.join("unrelated.jsonl"), &p_s)
                    .is_err(),
                "unrelated JSONL must NOT clear halt after transient error"
            );
            p_gw3.export_bundle(&p_j, &p_s).unwrap();
            assert!(!p_gw3.store().is_export_halted().unwrap());
        }
    }
}

#[test]
fn relative_pins_survive_reopen() {
    let Scenario {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = scenario();
    let _cwd_lock = CWD.lock().unwrap();
    // 17. P1-3: bare relative missing/log and missing/side.sc (no leading './',
    // no existing ancestor) MUST pin both resolved paths and block unrelated recovery.
    {
        struct CwdGuard(std::path::PathBuf);
        impl Drop for CwdGuard {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }
        let orig_cwd = std::env::current_dir().unwrap();
        let rel_base = dir.join("rel17_base");
        std::fs::create_dir_all(&rel_base).unwrap();
        let rel_db = dir.join("rel17.db");
        let rel_store = StateStore::provision_with_root(&rel_db, &epoch1, &ws).unwrap();
        let rel_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut rel_gw = Gateway::new(
            rel_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            rel_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let _guard = CwdGuard(orig_cwd);
        std::env::set_current_dir(&rel_base).unwrap();
        assert!(
            rel_gw
                .export_bundle(
                    std::path::Path::new("missing/log"),
                    std::path::Path::new("missing/side.sc"),
                )
                .is_err()
        );
        let (rpj, rps) = rel_gw.store().pinned_export_paths().unwrap();
        assert!(
            rpj.is_some() && rps.is_some(),
            "bare relative missing-dir export must pin both paths"
        );
        drop(rel_gw);

        let rel_store2 = StateStore::open_existing(&rel_db, &deployment).unwrap();
        let rel_exec2 =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut rel_gw2 = Gateway::new(
            rel_store2,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            rel_exec2,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(
            rel_gw2
                .export_bundle(&dir.join("other.jsonl"), &dir.join("other.sc"))
                .is_err(),
            "unrelated pair must NOT clear halt for bare relative missing-dir pin"
        );
        std::fs::create_dir_all(rel_base.join("missing")).unwrap();
        rel_gw2
            .export_bundle(
                std::path::Path::new("missing/log"),
                std::path::Path::new("missing/side.sc"),
            )
            .unwrap();
        assert!(!rel_gw2.store().is_export_halted().unwrap());
    }
}

#[test]
fn changed_export_targets_preserve_original_pins() {
    let Scenario {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = scenario();
    // 18. P1-1 & P1-2: final symlinks rejected before writing; changed pinned leaf
    // (temporarily symlinked) preserves original pin bytes and fails reopen with Conflict!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sym_db = dir.join("sym18.db");
        let sym_store = StateStore::provision_with_root(&sym_db, &epoch1, &ws).unwrap();
        let sym_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut sym_gw = Gateway::new(
            sym_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            sym_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        sym_gw.append_checkpoint().unwrap();

        let victim_j = dir.join("victim_j.jsonl");
        let victim_s = dir.join("victim_s.bin");
        std::fs::write(&victim_j, b"keep-j").unwrap();
        std::fs::write(&victim_s, b"keep-s").unwrap();
        std::fs::set_permissions(&victim_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&victim_s, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link_j = dir.join("link_j.jsonl");
        let link_s = dir.join("link_s.bin");
        std::os::unix::fs::symlink(&victim_j, &link_j).unwrap();
        std::os::unix::fs::symlink(&victim_s, &link_s).unwrap();

        assert!(sym_gw.sync_jsonl_export(&link_j).is_err());
        assert_eq!(std::fs::read(&victim_j).unwrap(), b"keep-j");
        assert!(
            sym_gw
                .export_bundle(&link_j, &dir.join("ok18.bin"))
                .is_err()
        );
        assert_eq!(std::fs::read(&victim_j).unwrap(), b"keep-j");
        // Clear the valid sidecar pin left by the rejected link_j attempt.
        sym_gw
            .export_bundle(&dir.join("ok18.jsonl"), &dir.join("ok18.bin"))
            .unwrap();
        assert!(
            sym_gw
                .export_bundle(&dir.join("ok18_reset.jsonl"), &link_s)
                .is_err()
        );
        assert_eq!(std::fs::read(&victim_s).unwrap(), b"keep-s");

        // Recover cleanly first, then pin a real conflicting JSONL and replace its leaf with a symlink.
        sym_gw
            .export_bundle(&dir.join("ok18_reset.jsonl"), &dir.join("ok18_reset.bin"))
            .unwrap();
        let conf_j = dir.join("conf18.jsonl");
        let conf_s = dir.join("conf18.bin");
        std::fs::write(&conf_j, "{\"bad\":1}\n").unwrap();
        std::fs::set_permissions(&conf_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(sym_gw.export_bundle(&conf_j, &conf_s).is_err());
        let saved_pins = sym_gw.store().pinned_export_paths().unwrap();
        assert!(saved_pins.0.is_some() && saved_pins.1.is_some());
        drop(sym_gw);

        // Temporarily turn pinned JSONL leaf into a symlink to another regular file outside ws.
        std::fs::remove_file(&conf_j).unwrap();
        std::os::unix::fs::symlink(&victim_j, &conf_j).unwrap();
        let sym_store2 = StateStore::open_existing(&sym_db, &deployment).unwrap();
        let sym_exec2 =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let reopen_err = Gateway::new(
            sym_store2,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            sym_exec2,
            AnchoredClock::from_system_checked(0).unwrap(),
        );
        assert!(
            matches!(reopen_err, Err(capgate_runtime::RuntimeError::Conflict(_))),
            "changed pinned leaf must fail reopen with Conflict"
        );
        let check_sym = StateStore::open_existing(&sym_db, &deployment).unwrap();
        assert_eq!(
            check_sym.pinned_export_paths().unwrap(),
            saved_pins,
            "changed pinned leaf must NOT clear original pin"
        );
        drop(check_sym);

        // Restore original conflicting file: unrelated JSONL must still be refused!
        std::fs::remove_file(&conf_j).unwrap();
        std::fs::write(&conf_j, "{\"bad\":1}\n").unwrap();
        std::fs::set_permissions(&conf_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        let sym_store3 = StateStore::open_existing(&sym_db, &deployment).unwrap();
        let sym_exec3 =
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut sym_gw3 = Gateway::new(
            sym_store3,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            sym_exec3,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(
            sym_gw3
                .export_bundle(&dir.join("unrel18.jsonl"), &conf_s)
                .is_err()
        );
        drop(sym_gw3);

        // 19a. Replacing a pinned parent directory with a regular file (ENOTDIR) returns Conflict
        // and preserves both pins.
        let p19_dir = dir.join("p19_dir");
        let p19_dir_bak = dir.join("p19_dir_bak");
        std::fs::create_dir_all(&p19_dir).unwrap();
        let p19_j = p19_dir.join("conf.jsonl");
        let p19_s = p19_dir.join("conf.bin");
        std::fs::write(&p19_j, "{\"bad\":1}\n").unwrap();
        std::fs::set_permissions(&p19_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        let db19 = dir.join("p19.db");
        let s19 = StateStore::provision_with_root(&db19, &epoch1, &ws).unwrap();
        let e19 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw19 = Gateway::new(
            s19,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e19,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(gw19.export_bundle(&p19_j, &p19_s).is_err());
        let pins19 = gw19.store().pinned_export_paths().unwrap();
        assert!(pins19.0.is_some() && pins19.1.is_some());
        drop(gw19);

        std::fs::rename(&p19_dir, &p19_dir_bak).unwrap();
        std::fs::write(&p19_dir, b"not-a-dir").unwrap();
        let s19_nd = StateStore::open_existing(&db19, &deployment).unwrap();
        let e19_nd = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let nd_err = Gateway::new(
            s19_nd,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e19_nd,
            AnchoredClock::from_system_checked(0).unwrap(),
        );
        assert!(matches!(
            nd_err,
            Err(capgate_runtime::RuntimeError::Conflict(_))
        ));
        let s19_chk = StateStore::open_existing(&db19, &deployment).unwrap();
        assert_eq!(s19_chk.pinned_export_paths().unwrap(), pins19);
        drop(s19_chk);
        std::fs::remove_file(&p19_dir).unwrap();
        std::fs::rename(&p19_dir_bak, &p19_dir).unwrap();

        // 19b. Temporary hard link from sidecar name to pinned JSONL returns Conflict and preserves
        // both pins instead of classifying as PairAlias.
        std::fs::hard_link(&p19_j, &p19_s).unwrap();
        let s19_hl = StateStore::open_existing(&db19, &deployment).unwrap();
        let e19_hl = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let hl_err = Gateway::new(
            s19_hl,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e19_hl,
            AnchoredClock::from_system_checked(0).unwrap(),
        );
        assert!(matches!(
            hl_err,
            Err(capgate_runtime::RuntimeError::Conflict(_))
        ));
        let s19_chk2 = StateStore::open_existing(&db19, &deployment).unwrap();
        assert_eq!(s19_chk2.pinned_export_paths().unwrap(), pins19);
        drop(s19_chk2);
        std::fs::remove_file(&p19_s).unwrap();
        std::fs::write(&p19_j, "").unwrap();
        let s19_ok = StateStore::open_existing(&db19, &deployment).unwrap();
        let e19_ok = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw19_ok = Gateway::new(
            s19_ok,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e19_ok,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        assert!(
            gw19_ok
                .export_bundle(&p19_j, &dir.join("unrel19.bin"))
                .is_err(),
            "unrelated sidecar must still be refused after hard-link removal"
        );
        gw19_ok.export_bundle(&p19_j, &p19_s).unwrap();
        assert!(!gw19_ok.store().is_export_halted().unwrap());
    }
}

#[test]
fn epoch_rotation_preserves_revocation_cutoff() {
    let Scenario {
        dir,
        ws,
        now,
        leaf,
        deployment,
        root_pub,
        gw_pub,
        epoch1,
        gw_secret_bytes,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    // 20. Final-review P0: epoch 2 cuts off a root or receipt key; epoch 3 resetting revoked_at to 0
    // MUST be rejected on activate_epoch AND blocked on live transactions even if inserted directly.
    {
        for revoke_receipt in [false, true] {
            let r_db = dir.join(if revoke_receipt {
                "rev_receipt.db"
            } else {
                "rev_root.db"
            });
            let mut r_store = StateStore::provision_with_root(&r_db, &epoch1, &ws).unwrap();
            let make_rev_epoch = |ep: u64, root_rev: u64, gw_rev: u64| {
                let mut entries = vec![
                    TrustEntry {
                        role: TrustRole::Root,
                        key: root_pub.clone(),
                        valid_from: now - 3600,
                        valid_until: now + 86_400,
                        revoked_at: root_rev,
                    },
                    TrustEntry {
                        role: TrustRole::ReceiptSigner,
                        key: gw_pub.clone(),
                        valid_from: now - 3600,
                        valid_until: now + 86_400,
                        revoked_at: gw_rev,
                    },
                ];
                entries.sort_by_key(|e| (e.role, key_id(&e.key)));
                let trust = TrustBundle { epoch: ep, entries };
                let policy = PolicyRecord {
                    deployment: deployment.clone(),
                    profile: ProfileId::Ed25519Compat,
                    mode: EnforcementMode::Cooperative,
                    epoch: ep,
                    ttl_limit: 86_400,
                    skew: 30,
                    schema: SCHEMA_VERSION,
                    trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust),
                };
                ValidatedEpoch::validate(policy, trust).unwrap()
            };
            let ep2 = if revoke_receipt {
                make_rev_epoch(2, 0, now - 10)
            } else {
                make_rev_epoch(2, now - 10, 0)
            };
            let ep3_unrevoked = make_rev_epoch(3, 0, 0);
            r_store
                .activate_epoch(&ep2, ep2.policy_digest().as_bytes(), now - 5, now + 86_400)
                .unwrap();
            assert!(
                r_store
                    .activate_epoch(
                        &ep3_unrevoked,
                        ep3_unrevoked.policy_digest().as_bytes(),
                        now,
                        now + 86_400,
                    )
                    .is_err(),
                "activate_epoch must reject clearing historical revoked_at"
            );
            drop(r_store);

            // Simulate direct DB injection bypassing activate_epoch: live paths must STILL fail closed.
            {
                let c = rusqlite::Connection::open(&r_db).unwrap();
                c.execute(
                    "UPDATE epoch_windows SET valid_until = ?1 WHERE epoch = 2",
                    rusqlite::params![(now - 1) as i64],
                )
                .unwrap();
                c.execute(
                    "INSERT INTO epoch_windows (epoch, valid_from, valid_until) VALUES (3, ?1, ?2)",
                    rusqlite::params![(now - 1) as i64, (now + 86_400) as i64],
                )
                .unwrap();
                c.execute(
                    "INSERT INTO epochs (epoch, policy_bytes, trust_bytes, policy_digest) VALUES (3, ?1, ?2, ?3)",
                    rusqlite::params![
                        ep3_unrevoked.policy_bytes(),
                        ep3_unrevoked.trust_bytes(),
                        ep3_unrevoked.policy_digest().as_bytes().as_slice(),
                    ],
                )
                .unwrap();
                c.execute("UPDATE meta SET current_epoch = 3 WHERE id = 1", [])
                    .unwrap();
            }
            let r_store2 = StateStore::open_existing(&r_db, &deployment).unwrap();
            let r_exec2 =
                WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
            let mut r_gw = Gateway::new(
                r_store2,
                EvaluatorBackend::ReferenceRust,
                KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
                r_exec2,
                AnchoredClock::from_system_checked(0).unwrap(),
            )
            .unwrap();
            let sub_r = build_action_submission(
                &chain_bytes,
                &chain,
                &leaf,
                &deployment,
                *ep3_unrevoked.policy_digest().as_bytes(),
                chain_id,
                1,
                ObjectId::from_bytes([if revoke_receipt { 0x91 } else { 0x92 }; 16]).unwrap(),
                now,
                ToolCallRecord {
                    schema: SCHEMA_VERSION,
                    operation: CallOperation::ReadFile,
                    resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                    content: Vec::new(),
                },
            );
            let res = r_gw.submit_action(&sub_r);
            assert!(
                matches!(
                    res,
                    Err(capgate_runtime::RuntimeError::Crypto(
                        capgate_crypto::CryptoError::KeyRevoked { .. }
                    ))
                ),
                "revoked key must stay blocked in epoch 3, got: {res:?}"
            );
        }
    }
}

#[test]
fn anchored_clock_tracks_second_boundary() {
    // 21. Final-review P1-1: AnchoredClock preserves subsecond precision through addition so
    // crossing a wall-second boundary advances mono_s accurately and avoids false zero-skew drift.
    {
        let start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let wait_ms = (1000 - start.subsec_millis()).saturating_add(20).min(1050);
        let clock = AnchoredClock::from_system_checked(start.as_secs()).unwrap();
        let target_s = start.as_secs() + 1;
        std::thread::sleep(std::time::Duration::from_millis(u64::from(wait_ms)));
        let sampled = clock.sample_checked(0, 0).unwrap();
        assert!(
            sampled >= target_s,
            "expected sampled >= {target_s} after crossing second boundary, got {sampled}"
        );
    }
}

#[test]
fn retired_key_cannot_return_after_cutoff() {
    let Scenario {
        dir,
        ws,
        now,
        root,
        leaf,
        deployment,
        root_pub,
        gw_pub,
        epoch1,
        gw_secret_bytes,
        ..
    } = scenario();
    // 22. P1-A: a retired, cut-off key K from epoch 2 removed in epoch 3 MUST NOT
    // sign in a delegated leaf role under a distinct active root; a distinct key still succeeds.
    {
        let retired_k = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let retired_k_pub = retired_k.public_key();
        let p22_db = dir.join("p22_retired_k.db");
        let mut p22_store = StateStore::provision_with_root(&p22_db, &epoch1, &ws).unwrap();
        let mut ep2_entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: root_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::Root,
                key: retired_k_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: now - 10,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: gw_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ];
        ep2_entries.sort_by_key(|e| (e.role, key_id(&e.key)));
        let ep2_trust = TrustBundle {
            epoch: 2,
            entries: ep2_entries,
        };
        let ep2_policy = PolicyRecord {
            deployment: deployment.clone(),
            profile: ProfileId::Ed25519Compat,
            mode: EnforcementMode::Cooperative,
            epoch: 2,
            ttl_limit: 86_400,
            skew: 30,
            schema: SCHEMA_VERSION,
            trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &ep2_trust),
        };
        let ep2 = ValidatedEpoch::validate(ep2_policy, ep2_trust).unwrap();
        let ep3 = make_epoch(3, &root_pub, &gw_pub, &deployment, now);
        p22_store
            .activate_epoch(&ep2, ep2.policy_digest().as_bytes(), now - 10, now + 86_400)
            .unwrap();
        p22_store
            .activate_epoch(&ep3, ep3.policy_digest().as_bytes(), now, now + 86_400)
            .unwrap();
        let p22_exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut p22_gw = Gateway::new(
            p22_store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            p22_exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();

        let bad_cid = ObjectId::from_bytes([0xC1; 16]).unwrap();
        let bad_hop0 = build_signed_hop(
            &root,
            DomainId::RootGrant,
            &HopBody {
                chain_id: bad_cid,
                index: 0,
                revocation_id: ObjectId::from_bytes([0xC5; 16]).unwrap(),
                parent_kid: root.kid(),
                parent_suite: root.suite(),
                child: retired_k_pub,
                deployment: deployment.clone(),
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                mask: 0x01,
                can_delegate: false,
                not_before: now - 5,
                exp: now + 300,
                previous: [0u8; 64],
            },
        );
        let bad_chain_bytes = DelegationChain::encode_from_signed(&[bad_hop0]).unwrap();
        let bad_chain = DelegationChain::decode_exact(&bad_chain_bytes).unwrap();
        let bad_sub = build_action_submission(
            &bad_chain_bytes,
            &bad_chain,
            &retired_k,
            &deployment,
            *ep3.policy_digest().as_bytes(),
            bad_cid,
            1,
            ObjectId::from_bytes([0xC2; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        assert!(
            p22_gw.submit_action(&bad_sub).is_err(),
            "retired cut-off key K must be rejected in delegated leaf role"
        );

        // Positive control: distinct fresh leaf key under active root succeeds in epoch 3.
        let good_cid = ObjectId::from_bytes([0xC3; 16]).unwrap();
        let good_hop0 = build_signed_hop(
            &root,
            DomainId::RootGrant,
            &HopBody {
                chain_id: good_cid,
                index: 0,
                revocation_id: ObjectId::from_bytes([0xC6; 16]).unwrap(),
                parent_kid: root.kid(),
                parent_suite: root.suite(),
                child: leaf.public_key(),
                deployment: deployment.clone(),
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                mask: 0x01,
                can_delegate: false,
                not_before: now - 5,
                exp: now + 300,
                previous: [0u8; 64],
            },
        );
        let good_chain_bytes = DelegationChain::encode_from_signed(&[good_hop0]).unwrap();
        let good_chain = DelegationChain::decode_exact(&good_chain_bytes).unwrap();
        let good_sub = build_action_submission(
            &good_chain_bytes,
            &good_chain,
            &leaf,
            &deployment,
            *ep3.policy_digest().as_bytes(),
            good_cid,
            1,
            ObjectId::from_bytes([0xC4; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let ok = p22_gw.submit_action(&good_sub).unwrap();
        assert_eq!(ok.decision.decision, DecisionKind::Allow);
        assert_eq!(ok.outcome, Some(capgate_protocol::ExecOutcome::Succeeded));
    }
}

#[test]
fn provision_refuses_existing_companions() {
    let Scenario {
        dir, ws, epoch1, ..
    } = scenario();
    // 23a. Provisioning rejects any pre-existing SQLite companion sentinel (even 0600).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for suffix in ["-wal", "-shm", "-journal"] {
            let db23 = dir.join(format!("comp23{suffix}.db"));
            let comp = std::path::PathBuf::from(format!("{}{suffix}", db23.display()));
            std::fs::write(&comp, b"sentinel").unwrap();
            std::fs::set_permissions(&comp, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(
                StateStore::provision_with_root(&db23, &epoch1, &ws).is_err(),
                "provision must reject pre-existing {suffix}"
            );
            assert_eq!(
                std::fs::read(&comp).unwrap(),
                b"sentinel",
                "provision must NOT delete pre-existing {suffix}"
            );
        }
    }
}

#[test]
fn invalid_sidecar_cannot_displace_pin() {
    let Scenario {
        dir,
        ws,
        epoch1,
        gw_secret_bytes,
        ..
    } = scenario();
    // 23b. preflight_exports_or_halt does not pin a bogus sidecar (non-sidecar bytes) on JSONL
    // conflict, and never populates an empty sidecar slot from a mismatched request.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db23b = dir.join("p23b.db");
        let s23b = StateStore::provision_with_root(&db23b, &epoch1, &ws).unwrap();
        let e23b = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw23b = Gateway::new(
            s23b,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e23b,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let (cp_idx, cp_hash) = gw23b.append_checkpoint().unwrap();
        // 23c. verify_anchor_matches_log accepts real checkpoint and rejects foreign/ahead anchors.
        gw23b
            .store()
            .verify_anchor_matches_log(cp_idx, &cp_hash)
            .unwrap();
        assert!(
            gw23b
                .store()
                .verify_anchor_matches_log(cp_idx, &[0xFF; 64])
                .is_err()
        );
        assert!(
            gw23b
                .store()
                .verify_anchor_matches_log(cp_idx + 1, &cp_hash)
                .is_err()
        );

        let j23a = dir.join("p23a.jsonl");
        let fake_sc = dir.join("fake_key_sidecar.bin");
        let bin_j = dir.join("unrelated_key.bin");
        std::fs::write(&bin_j, [0x01, 0xff, 0xfe, 0x00, 0x42]).unwrap();
        std::fs::set_permissions(&bin_j, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&fake_sc, b"not-a-sidecar-key-bytes").unwrap();
        std::fs::set_permissions(&fake_sc, std::fs::Permissions::from_mode(0o600)).unwrap();
        // P1-4b: unrelated binary file supplied as JSONL must NOT halt or displace pins!
        assert!(gw23b.preflight_exports_or_halt(&bin_j, &fake_sc).is_err());
        assert!(!gw23b.store().is_export_halted().unwrap());
        assert_eq!(gw23b.store().pinned_export_paths().unwrap(), (None, None));

        // P1-4a: empty 0600 sidecar with two hard links must NOT be pinned on JSONL conflict!
        std::fs::write(&j23a, "{\"record\":\"deadbeef\"}\n").unwrap();
        std::fs::set_permissions(&j23a, std::fs::Permissions::from_mode(0o600)).unwrap();
        let empty_sc = dir.join("empty23.bin");
        let empty_sc_hl = dir.join("empty23_hl.bin");
        std::fs::write(&empty_sc, b"").unwrap();
        std::fs::set_permissions(&empty_sc, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&empty_sc, &empty_sc_hl).unwrap();
        assert!(gw23b.preflight_exports_or_halt(&j23a, &empty_sc).is_err());
        let (pj, ps) = gw23b.store().pinned_export_paths().unwrap();
        assert!(pj.is_some(), "conflicting JSONL must be pinned");
        assert!(ps.is_none(), "hard-linked empty sidecar must NOT be pinned");

        // Mismatched preflight(B, other) must NOT populate the empty sidecar slot.
        let j23b = dir.join("p23b.jsonl");
        let other_sc = dir.join("other23.bin");
        std::fs::write(&j23b, "{\"record\":\"cafebabe\"}\n").unwrap();
        std::fs::set_permissions(&j23b, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(gw23b.preflight_exports_or_halt(&j23b, &other_sc).is_err());
        let (pj2, ps2) = gw23b.store().pinned_export_paths().unwrap();
        assert_eq!(pj2, pj);
        assert!(ps2.is_none());
    }
}

#[test]
fn recorded_leaf_cannot_be_promoted() {
    let Scenario {
        dir,
        ws,
        now,
        root,
        leaf,
        deployment,
        root_pub,
        gw_pub,
        epoch1,
        pol1_digest,
        gw_secret_bytes,
        ..
    } = scenario();
    // 24a (P1-C): activating an epoch that promotes a previously recorded leaf into Root fails
    // and leaves epoch 1, log, and reopen intact.
    {
        let db24 = dir.join("p24.db");
        let s24 = StateStore::provision_with_root(&db24, &epoch1, &ws).unwrap();
        let e24 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw24 = Gateway::new(
            s24,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e24,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let cid24 = ObjectId::from_bytes([0xD1; 16]).unwrap();
        let h0 = build_signed_hop(
            &root,
            DomainId::RootGrant,
            &HopBody {
                chain_id: cid24,
                index: 0,
                revocation_id: ObjectId::from_bytes([0xD2; 16]).unwrap(),
                parent_kid: root.kid(),
                parent_suite: root.suite(),
                child: leaf.public_key(),
                deployment: deployment.clone(),
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                mask: 0x01,
                can_delegate: false,
                not_before: now - 5,
                exp: now + 300,
                previous: [0u8; 64],
            },
        );
        let cb24 = DelegationChain::encode_from_signed(&[h0]).unwrap();
        let ch24 = DelegationChain::decode_exact(&cb24).unwrap();
        let sub24 = build_action_submission(
            &cb24,
            &ch24,
            &leaf,
            &deployment,
            pol1_digest,
            cid24,
            1,
            ObjectId::from_bytes([0xD3; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        gw24.submit_action(&sub24).unwrap();
        let log_len24 = gw24.store().load_log_records().unwrap().len();
        drop(gw24);

        let mut s24_rot = StateStore::open_existing(&db24, &deployment).unwrap();
        let make_ep2 = |mut entries: Vec<TrustEntry>| {
            entries.sort_by_key(|e| (e.role, key_id(&e.key)));
            let trust = TrustBundle { epoch: 2, entries };
            let policy = PolicyRecord {
                deployment: deployment.clone(),
                profile: ProfileId::Ed25519Compat,
                mode: EnforcementMode::Cooperative,
                epoch: 2,
                ttl_limit: 86_400,
                skew: 30,
                schema: SCHEMA_VERSION,
                trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust),
            };
            ValidatedEpoch::validate(policy, trust).unwrap()
        };
        let ep2_promote_leaf = make_ep2(vec![
            TrustEntry {
                role: TrustRole::Root,
                key: root_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::Root,
                key: leaf.public_key(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: gw_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ]);
        let promote_err = s24_rot
            .activate_epoch(
                &ep2_promote_leaf,
                ep2_promote_leaf.policy_digest().as_bytes(),
                now,
                now + 86_400,
            )
            .expect_err("P1-C: promoting recorded leaf into Root must fail");
        assert!(
            promote_err.to_string().contains("delegated/leaf"),
            "expected delegated/leaf error, got: {promote_err}"
        );
        // 24b (P1-D): swapping root and receipt signer roles across epochs must fail.
        let ep2_swap_roles = make_ep2(vec![
            TrustEntry {
                role: TrustRole::Root,
                key: gw_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: root_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ]);
        let swap_err = s24_rot
            .activate_epoch(
                &ep2_swap_roles,
                ep2_swap_roles.policy_digest().as_bytes(),
                now,
                now + 86_400,
            )
            .expect_err("P1-D: swapping trust roles for existing kids must fail");
        assert!(
            swap_err.to_string().contains("trust role"),
            "expected trust role error, got: {swap_err}"
        );
        assert_eq!(s24_rot.current_epoch().unwrap().policy().epoch, 1);
        assert_eq!(s24_rot.load_log_records().unwrap().len(), log_len24);
        drop(s24_rot);
        let s24_reopen = StateStore::open_existing(&db24, &deployment).unwrap();
        assert_eq!(s24_reopen.current_epoch().unwrap().policy().epoch, 1);
    }
}

#[test]
fn component_ownership_survives_rotation() {
    let Scenario {
        dir,
        ws,
        now,
        deployment,
        ..
    } = scenario();
    // 24c (P1-E): reusing a hybrid component public key under a different kid across epochs fails!
    {
        let h_root1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let h_root2_other = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let h_gw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        // Construct h_root_reused with h_root1's Ed25519 component + h_root2_other's ML-DSA-65 component.
        let s1 = h_root1.to_secret_bytes();
        let s2 = h_root2_other.to_secret_bytes();
        let mut reused_secret = Vec::with_capacity(65);
        reused_secret.push(SuiteId::HybridEd25519MlDsa65.as_u8());
        reused_secret.extend_from_slice(&s1[1..33]);
        reused_secret.extend_from_slice(&s2[33..65]);
        let h_root_reused = KeyPair::from_secret_bytes(&reused_secret).unwrap();
        let make_h_ep = |ep: u64, rkey: &capgate_protocol::EncodedKey| {
            let mut entries = vec![
                TrustEntry {
                    role: TrustRole::Root,
                    key: rkey.clone(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
                TrustEntry {
                    role: TrustRole::ReceiptSigner,
                    key: h_gw.public_key(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
            ];
            entries.sort_by_key(|e| (e.role, key_id(&e.key)));
            let trust = TrustBundle { epoch: ep, entries };
            let policy = PolicyRecord {
                deployment: deployment.clone(),
                profile: ProfileId::Default,
                mode: EnforcementMode::Cooperative,
                epoch: ep,
                ttl_limit: 86_400,
                skew: 30,
                schema: SCHEMA_VERSION,
                trust_digest: trust_digest(ProfileId::Default.commitment_suite(), &trust),
            };
            ValidatedEpoch::validate(policy, trust).unwrap()
        };
        let db24e = dir.join("p24e.db");
        let mut s24e =
            StateStore::provision_with_root(&db24e, &make_h_ep(1, &h_root1.public_key()), &ws)
                .unwrap();
        let ep_h_reused = make_h_ep(2, &h_root_reused.public_key());
        assert!(
            s24e.activate_epoch(
                &ep_h_reused,
                ep_h_reused.policy_digest().as_bytes(),
                now,
                now + 86_400,
            )
            .is_err(),
            "P1-E: reusing Ed25519 component across hybrid roots must fail"
        );
        // Positive control: retaining the exact same composite or rotating to a fully fresh key succeeds.
        let ep_h_other = make_h_ep(2, &h_root2_other.public_key());
        s24e.activate_epoch(
            &ep_h_other,
            ep_h_other.policy_digest().as_bytes(),
            now,
            now + 86_400,
        )
        .unwrap();
    }
}

#[test]
fn rotation_after_same_second_event_is_rejected() {
    let Scenario {
        dir,
        ws,
        now,
        deployment,
        gw_pub,
        epoch1,
        epoch2,
        gw_secret_bytes,
        ..
    } = scenario();
    // 25. P1-3a: same-second rotation after a recorded event MUST be rejected;
    // waiting until the next wall second succeeds and produces a disjointly verifiable log!
    {
        let db25 = dir.join("p25_rot.db");
        let s25 = StateStore::provision_with_root(&db25, &epoch1, &ws).unwrap();
        let e25 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw25 = Gateway::new(
            s25,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e25,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        gw25.append_checkpoint().unwrap();
        let t1 = gw25.store().clock_high_water().unwrap();
        drop(gw25);

        let mut s25_r = StateStore::open_existing(&db25, &deployment).unwrap();
        let cur_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if cur_s == t1 {
            assert!(
                s25_r
                    .activate_epoch(&epoch2, epoch2.policy_digest().as_bytes(), t1, now + 86_400,)
                    .is_err(),
                "same-second rotation must fail closed"
            );
            while std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                <= t1
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        s25_r
            .activate_epoch(
                &epoch2,
                epoch2.policy_digest().as_bytes(),
                t1 + 1,
                now + 86_400,
            )
            .unwrap();
        let e25_r = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw25_r = Gateway::new(
            s25_r,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e25_r,
            AnchoredClock::from_system_checked(t1 + 1).unwrap(),
        )
        .unwrap();
        gw25_r.append_checkpoint().unwrap();
        let recs = gw25_r.store().load_log_records().unwrap();
        let mut hist = BTreeMap::new();
        hist.insert(1, epoch1.clone());
        hist.insert(2, epoch2.clone());
        let ivs = vec![
            capgate_crypto::EpochInterval {
                epoch: 1,
                policy_digest: *epoch1.policy_digest().as_bytes(),
                valid_from: 0,
                valid_until: t1 + 1,
            },
            capgate_crypto::EpochInterval {
                epoch: 2,
                policy_digest: *epoch2.policy_digest().as_bytes(),
                valid_from: t1 + 1,
                valid_until: u64::MAX,
            },
        ];
        // Also verify P1-3c: same-second epoch-1 + epoch-2 log MUST fail store reconciliation!
        let ep1_cp = gw25_r.store().load_log_records().unwrap()[0].clone();
        let ep1_hash =
            capgate_crypto::digest_slot(SuiteId::Ed25519Compat, DomainId::RecordDigest, &ep1_cp)
                .into_bytes();
        let bad_ep2_body = capgate_protocol::CheckpointRecordBody {
            common: capgate_protocol::RecordCommon {
                deployment: deployment.clone(),
                log_index: 2,
                recorded_at: t1,
                policy_digest: *epoch2.policy_digest().as_bytes(),
                signer_kid: key_id(&gw_pub),
                previous_record_hash: ep1_hash,
            },
            record_count: 1,
            head_record_hash: ep1_hash,
        };
        let mut bw = capgate_protocol::Writer::new();
        bad_ep2_body.encode(&mut bw);
        let (bad_ep2_rec, _) = capgate_crypto::sign_log_record(
            &KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            capgate_protocol::RecordDomain::Checkpoint,
            &bw.into_bytes(),
        )
        .unwrap();
        let bad_recs = vec![ep1_cp, bad_ep2_rec];
        assert!(
            capgate_crypto::verify_log_for_store_reconciliation(&bad_recs, &deployment, &hist)
                .unwrap_err()
                .to_string()
                .contains("same recorded_at"),
            "P1-3c: same-second epoch advance must fail reconciliation"
        );
        verify_log_from_genesis(
            &recs,
            &deployment,
            &hist,
            &VerifyOptions {
                effective_intervals: Some(ivs),
                ..Default::default()
            },
        )
        .unwrap();
    }
}

#[test]
fn startup_rejects_swapped_roles() {
    let Scenario {
        dir,
        ws,
        now,
        deployment,
        root_pub,
        gw_pub,
        epoch1,
        ..
    } = scenario();
    // 26a (P1-F): empty-log startup rejects swapped trust roles before any write.
    {
        let db26f = dir.join("p26f.db");
        let s26f = StateStore::provision_with_root(&db26f, &epoch1, &ws).unwrap();
        drop(s26f);
        let mut swapped_entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: gw_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: root_pub.clone(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ];
        swapped_entries.sort_by_key(|e| (e.role, key_id(&e.key)));
        let swapped_trust = TrustBundle {
            epoch: 2,
            entries: swapped_entries,
        };
        let swapped_pol = PolicyRecord {
            deployment: deployment.clone(),
            profile: ProfileId::Ed25519Compat,
            mode: EnforcementMode::Cooperative,
            epoch: 2,
            ttl_limit: 86_400,
            skew: 30,
            schema: SCHEMA_VERSION,
            trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &swapped_trust),
        };
        let swapped_ep = ValidatedEpoch::validate(swapped_pol, swapped_trust).unwrap();
        {
            let c = rusqlite::Connection::open(&db26f).unwrap();
            c.execute(
                "INSERT INTO epochs (epoch, policy_bytes, trust_bytes, policy_digest) VALUES (2, ?1, ?2, ?3)",
                rusqlite::params![
                    swapped_ep.policy_bytes(),
                    swapped_ep.trust_bytes(),
                    swapped_ep.policy_digest().as_bytes().as_slice(),
                ],
            )
            .unwrap();
            c.execute("UPDATE meta SET current_epoch = 2 WHERE id = 1", [])
                .unwrap();
        }
        assert!(
            StateStore::open_existing(&db26f, &deployment).is_err(),
            "P1-F: empty-log startup must reject swapped trust roles"
        );
    }
}

#[test]
fn reject_delegated_component_reuse() {
    let Scenario {
        dir,
        ws,
        now,
        deployment,
        ..
    } = scenario();
    // 26b (P1-G): component reuse between trusted root and delegated leaf rejected in BOTH directions.
    {
        let r1 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let r2 = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let gw_h = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let leaf_h = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
        let mk_mixed = |a: &KeyPair, b: &KeyPair| {
            let sa = a.to_secret_bytes();
            let sb = b.to_secret_bytes();
            let mut buf = Vec::with_capacity(65);
            buf.push(SuiteId::HybridEd25519MlDsa65.as_u8());
            buf.extend_from_slice(&sa[1..33]);
            buf.extend_from_slice(&sb[33..65]);
            KeyPair::from_secret_bytes(&buf).unwrap()
        };
        let leaf_sharing_r1 = mk_mixed(&r1, &leaf_h);
        let r2_sharing_leaf = mk_mixed(&leaf_h, &r2);
        let mk_ep = |ep: u64, rk: &capgate_protocol::EncodedKey| {
            let mut entries = vec![
                TrustEntry {
                    role: TrustRole::Root,
                    key: rk.clone(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
                TrustEntry {
                    role: TrustRole::ReceiptSigner,
                    key: gw_h.public_key(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
            ];
            entries.sort_by_key(|e| (e.role, key_id(&e.key)));
            let trust = TrustBundle { epoch: ep, entries };
            let pol = PolicyRecord {
                deployment: deployment.clone(),
                profile: ProfileId::Default,
                mode: EnforcementMode::Cooperative,
                epoch: ep,
                ttl_limit: 86_400,
                skew: 30,
                schema: SCHEMA_VERSION,
                trust_digest: trust_digest(ProfileId::Default.commitment_suite(), &trust),
            };
            ValidatedEpoch::validate(pol, trust).unwrap()
        };
        let db26g = dir.join("p26g.db");
        let mut s26g =
            StateStore::provision_with_root(&db26g, &mk_ep(1, &r1.public_key()), &ws).unwrap();
        let ep2_r2 = mk_ep(2, &r2.public_key());
        s26g.activate_epoch(
            &ep2_r2,
            ep2_r2.policy_digest().as_bytes(),
            now - 5,
            now + 86_400,
        )
        .unwrap();
        let e26g = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw26g = Gateway::new(
            s26g,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_h.to_secret_bytes()).unwrap(),
            e26g,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        // Forward: delegated leaf sharing retired r1's Ed25519 component must fail live.
        let cid_f = ObjectId::from_bytes([0xE1; 16]).unwrap();
        let hop_f = build_signed_hop(
            &r2,
            DomainId::RootGrant,
            &HopBody {
                chain_id: cid_f,
                index: 0,
                revocation_id: ObjectId::from_bytes([0xE2; 16]).unwrap(),
                parent_kid: r2.kid(),
                parent_suite: r2.suite(),
                child: leaf_sharing_r1.public_key(),
                deployment: deployment.clone(),
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                mask: 0x01,
                can_delegate: false,
                not_before: now - 5,
                exp: now + 300,
                previous: [0u8; 64],
            },
        );
        let cbf = DelegationChain::encode_from_signed(&[hop_f]).unwrap();
        let chf = DelegationChain::decode_exact(&cbf).unwrap();
        let sub_f = build_action_submission(
            &cbf,
            &chf,
            &leaf_sharing_r1,
            &deployment,
            *ep2_r2.policy_digest().as_bytes(),
            cid_f,
            1,
            ObjectId::from_bytes([0xE3; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        assert!(
            gw26g.submit_action(&sub_f).is_err(),
            "P1-G forward: delegated leaf reusing retired root component must fail"
        );
        // Reverse: valid read with leaf_h, then promoting a new root sharing leaf_h's component fails.
        let cid_ok = ObjectId::from_bytes([0xE4; 16]).unwrap();
        let hop_ok = build_signed_hop(
            &r2,
            DomainId::RootGrant,
            &HopBody {
                chain_id: cid_ok,
                index: 0,
                revocation_id: ObjectId::from_bytes([0xE5; 16]).unwrap(),
                parent_kid: r2.kid(),
                parent_suite: r2.suite(),
                child: leaf_h.public_key(),
                deployment: deployment.clone(),
                scope: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                mask: 0x01,
                can_delegate: false,
                not_before: now - 5,
                exp: now + 300,
                previous: [0u8; 64],
            },
        );
        let cbok = DelegationChain::encode_from_signed(&[hop_ok]).unwrap();
        let chok = DelegationChain::decode_exact(&cbok).unwrap();
        let sub_ok = build_action_submission(
            &cbok,
            &chok,
            &leaf_h,
            &deployment,
            *ep2_r2.policy_digest().as_bytes(),
            cid_ok,
            1,
            ObjectId::from_bytes([0xE6; 16]).unwrap(),
            now,
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        gw26g.submit_action(&sub_ok).unwrap();
        drop(gw26g);
        let mut s26g_r = StateStore::open_existing(&db26g, &deployment).unwrap();
        let ep3_share = mk_ep(3, &r2_sharing_leaf.public_key());
        let ep3_err = s26g_r
            .activate_epoch(
                &ep3_share,
                ep3_share.policy_digest().as_bytes(),
                now,
                now + 86_400,
            )
            .expect_err("P1-G reverse: new root reusing recorded leaf component must fail");
        assert!(
            ep3_err.to_string().contains("component"),
            "expected component reuse error, got: {ep3_err}"
        );
    }
}

#[test]
fn same_second_rotation_fails_reconciliation() {
    let Scenario {
        now,
        deployment,
        root_pub,
        gw_pub,
        gw_secret_bytes,
        ..
    } = scenario();
    // 27a (P1-3d): same-second epoch 0 -> epoch 1 MUST fail reconciliation.
    {
        let make_ep_num = |ep: u64| {
            let mut entries = vec![
                TrustEntry {
                    role: TrustRole::Root,
                    key: root_pub.clone(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
                TrustEntry {
                    role: TrustRole::ReceiptSigner,
                    key: gw_pub.clone(),
                    valid_from: now - 3600,
                    valid_until: now + 86_400,
                    revoked_at: 0,
                },
            ];
            entries.sort_by_key(|e| (e.role, key_id(&e.key)));
            let trust = TrustBundle { epoch: ep, entries };
            let pol = PolicyRecord {
                deployment: deployment.clone(),
                profile: ProfileId::Ed25519Compat,
                mode: EnforcementMode::Cooperative,
                epoch: ep,
                ttl_limit: 86_400,
                skew: 30,
                schema: SCHEMA_VERSION,
                trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust),
            };
            ValidatedEpoch::validate(pol, trust).unwrap()
        };
        let ep0 = make_ep_num(0);
        let ep1_z = make_ep_num(1);
        let gw_kp = KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap();
        let mk_cp = |idx: u64, prev: [u8; 64], ep: &ValidatedEpoch| {
            let body = capgate_protocol::CheckpointRecordBody {
                common: capgate_protocol::RecordCommon {
                    deployment: deployment.clone(),
                    log_index: idx,
                    recorded_at: now,
                    policy_digest: *ep.policy_digest().as_bytes(),
                    signer_kid: key_id(&gw_pub),
                    previous_record_hash: prev,
                },
                record_count: idx - 1,
                head_record_hash: prev,
            };
            let mut w = capgate_protocol::Writer::new();
            body.encode(&mut w);
            capgate_crypto::sign_log_record(
                &gw_kp,
                capgate_protocol::RecordDomain::Checkpoint,
                &w.into_bytes(),
            )
            .unwrap()
        };
        let (r1, h1) = mk_cp(1, [0u8; 64], &ep0);
        let (r2, _) = mk_cp(2, h1.into_bytes(), &ep1_z);
        let mut h01 = BTreeMap::new();
        h01.insert(0, ep0);
        h01.insert(1, ep1_z);
        assert!(
            capgate_crypto::verify_log_for_store_reconciliation(&[r1, r2], &deployment, &h01)
                .unwrap_err()
                .to_string()
                .contains("same recorded_at"),
            "P1-3d: same-second epoch 0 -> 1 must fail reconciliation"
        );
    }
}

#[test]
fn checkpoint_debt_is_independent_of_export_halt() {
    let Scenario {
        dir,
        ws,
        deployment,
        epoch1,
        gw_secret_bytes,
        ..
    } = scenario();
    // 27b (P1-4c & P1-5a): binary file at genesis does not halt; corrupt row 2 after valid row 1
    // halts; independent checkpoint_debt is NOT cleared by export_bundle alone and clears on checkpoint.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db27 = dir.join("p27.db");
        let s27 = StateStore::provision_with_root(&db27, &epoch1, &ws).unwrap();
        let e27 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw27 = Gateway::new(
            s27,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            e27,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        let bin2 = dir.join("bin2_genesis.bin");
        let sc27 = dir.join("sc27.bin");
        std::fs::write(&bin2, [0xff, 0xfe]).unwrap();
        std::fs::set_permissions(&bin2, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(gw27.preflight_exports_or_halt(&bin2, &sc27).is_err());
        assert!(!gw27.store().is_export_halted().unwrap());
        assert_eq!(gw27.store().pinned_export_paths().unwrap(), (None, None));
        // P1-4d: genesis file starting with {"record":" followed by non-UTF-8 MUST NOT pin!
        let rec_bin = dir.join("rec_nonutf8_genesis.bin");
        let mut rb = b"{\"record\":\"".to_vec();
        rb.extend_from_slice(&[0xff, 0xfe]);
        std::fs::write(&rec_bin, rb).unwrap();
        std::fs::set_permissions(&rec_bin, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(gw27.preflight_exports_or_halt(&rec_bin, &sc27).is_err());
        assert!(!gw27.store().is_export_halted().unwrap());
        assert_eq!(gw27.store().pinned_export_paths().unwrap(), (None, None));

        // P1 migration: opening an unrelated 0600 SQLite DB with only `todo` must NOT create checkpoint_debt.
        let todo_db = dir.join("unrelated_todo.db");
        {
            let c = rusqlite::Connection::open(&todo_db).unwrap();
            c.execute_batch("CREATE TABLE todo (id INTEGER PRIMARY KEY, item TEXT);")
                .unwrap();
        }
        std::fs::set_permissions(&todo_db, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(StateStore::open_existing(&todo_db, &deployment).is_err());
        {
            let c = rusqlite::Connection::open(&todo_db).unwrap();
            let has_debt: i64 = c
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='checkpoint_debt'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                has_debt, 0,
                "rejected open must NOT mutate foreign SQLite schema"
            );
        }

        // Append two records, export row 1, append corrupt non-UTF-8 row 2 -> must halt!
        gw27.append_checkpoint().unwrap();
        let j27 = dir.join("j27.jsonl");
        gw27.export_bundle(&j27, &sc27).unwrap();
        gw27.append_checkpoint().unwrap();
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&j27).unwrap();
            f.write_all(&[0xff, 0xfe, b'\n']).unwrap();
        }
        assert!(gw27.preflight_exports_or_halt(&j27, &sc27).is_err());
        assert!(gw27.store().is_export_halted().unwrap());

        // Clear export halt by repairing j27, then verify independent checkpoint_debt (P1-5a).
        std::fs::write(&j27, "").unwrap();
        gw27.export_bundle(&j27, &sc27).unwrap();
        assert!(!gw27.store().is_export_halted().unwrap());
        gw27.persist_checkpoint_halt().unwrap();
        assert!(gw27.store().is_checkpoint_required().unwrap());
        assert!(!gw27.store().is_export_halted().unwrap());
        // export_bundle alone MUST NOT clear checkpoint_debt!
        gw27.export_bundle(&j27, &sc27).unwrap();
        assert!(gw27.store().is_checkpoint_required().unwrap());
        // Explicit debt still needs a checkpoint even when the last record was a checkpoint.
        assert_eq!(gw27.store().non_checkpoint_since_last().unwrap(), 0);
        let before = gw27.store().load_log_records().unwrap().len();
        gw27.finalize_checkpoint_or_halt().unwrap();
        assert!(!gw27.store().is_checkpoint_required().unwrap());
        gw27.finalize_checkpoint_or_halt().unwrap();
        assert_eq!(gw27.store().load_log_records().unwrap().len(), before + 1);
    }
}

#[cfg(unix)]
#[test]
fn uncheckpointed_tail_blocks_admission() {
    let Scenario {
        dir,
        ws,
        leaf,
        deployment,
        epoch1,
        pol1_digest,
        gw_secret_bytes,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    let cur_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let db27 = dir.join("p27.db");
    let s27 = StateStore::provision_with_root(&db27, &epoch1, &ws).unwrap();
    let e27 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw27 = Gateway::new(
        s27,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e27,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    gw27.append_checkpoint().unwrap();
    // 28a (P1-5f): legacy required=0 with an uncheckpointed non-checkpoint tail MUST block
    // new admissions on reopen until append_checkpoint() commits.
    let tail_sub = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        &deployment,
        pol1_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0xF1; 16]).unwrap(),
        cur_now(),
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            content: Vec::new(),
        },
    );
    gw27.submit_action(&tail_sub).unwrap();
    drop(gw27);
    {
        let c = rusqlite::Connection::open(&db27).unwrap();
        c.execute(
            "INSERT INTO checkpoint_debt (id, required) VALUES (1, 0) \
                 ON CONFLICT(id) DO UPDATE SET required = 0",
            [],
        )
        .unwrap();
    }
    let s28 = StateStore::open_existing(&db27, &deployment).unwrap();
    assert!(s28.non_checkpoint_since_last().unwrap() > 0);
    assert!(!s28.is_checkpoint_required().unwrap());
    let e28 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw28 = Gateway::new(
        s28,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e28,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let tail_sub2 = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        &deployment,
        pol1_digest,
        chain_id,
        2,
        ObjectId::from_bytes([0xF2; 16]).unwrap(),
        cur_now(),
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            content: Vec::new(),
        },
    );
    assert!(
        gw28.submit_action(&tail_sub2).is_err(),
        "P1-5f: uncheckpointed tail must block admission even with required=0"
    );
    gw28.append_checkpoint().unwrap();
    assert!(!gw28.store().is_checkpoint_required().unwrap());
    assert_eq!(gw28.store().non_checkpoint_since_last().unwrap(), 0);
    gw28.submit_action(&tail_sub2).unwrap();
    gw28.shutdown().unwrap();
}

#[cfg(unix)]
#[test]
fn automatic_checkpoint_clears_debt() {
    let Scenario {
        dir,
        ws,
        leaf,
        deployment,
        epoch1,
        pol1_digest,
        gw_secret_bytes,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    let cur_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    // 28b (P1-5e + P2): hitting the real 1,024-event auto-checkpoint clears checkpoint_debt
    // atomically so shutdown + reopen admits the next action immediately; sample fresh
    // issued_at per submission so slow debug runs cannot hit FreshnessFailed.
    let db28b = dir.join("p28b.db");
    let s28b = StateStore::provision_with_root(&db28b, &epoch1, &ws).unwrap();
    let e28b = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw28b = Gateway::new(
        s28b,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e28b,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    for seq in 0u64..1024 {
        let mut id_b = [0u8; 16];
        id_b[..8].copy_from_slice(&seq.to_le_bytes());
        id_b[8] = 0xAA;
        let deny_sub = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            1,
            ObjectId::from_bytes(id_b).unwrap(),
            cur_now(),
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "other/denied.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let r = gw28b.submit_action(&deny_sub).unwrap();
        assert_eq!(r.decision.decision, DecisionKind::Deny);
    }
    assert_eq!(gw28b.store().non_checkpoint_since_last().unwrap(), 0);
    assert!(
        !gw28b.store().is_checkpoint_required().unwrap(),
        "P1-5e: auto-checkpoint at 1024 events must clear checkpoint_debt atomically"
    );
    gw28b.shutdown().unwrap();

    let s28b2 = StateStore::open_existing(&db28b, &deployment).unwrap();
    let e28b2 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw28b2 = Gateway::new(
        s28b2,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e28b2,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    let next_ok = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        &deployment,
        pol1_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0xF9; 16]).unwrap(),
        cur_now(),
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            content: Vec::new(),
        },
    );
    assert_eq!(
        gw28b2.submit_action(&next_ok).unwrap().decision.decision,
        DecisionKind::Allow
    );
}

#[cfg(unix)]
#[test]
fn recovery_checkpoint_resets_session_debt() {
    let Scenario {
        dir,
        ws,
        leaf,
        deployment,
        epoch1,
        pol1_digest,
        gw_secret_bytes,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    let cur_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    // 28c (P1-5g): when recover_incomplete commits the 1,024-event auto-checkpoint, the
    // SAME Gateway instance must reset its session debt flags and immediately admit work.
    let db28c = dir.join("p28c.db");
    let s28c = StateStore::provision_with_root(&db28c, &epoch1, &ws).unwrap();
    let e28c = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw28c = Gateway::new(
        s28c,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e28c,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    for seq in 0u64..1022 {
        let mut id_b = [0u8; 16];
        id_b[..8].copy_from_slice(&seq.to_le_bytes());
        id_b[8] = 0xAB;
        let deny_sub = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            1,
            ObjectId::from_bytes(id_b).unwrap(),
            cur_now(),
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "other/denied.txt").unwrap(),
                content: Vec::new(),
            },
        );
        assert_eq!(
            gw28c.submit_action(&deny_sub).unwrap().decision.decision,
            DecisionKind::Deny
        );
    }
    // Event 1,023: PENDING authorization (not yet dispatched) -> drop to simulate crash.
    let pend_1023 = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        &deployment,
        pol1_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0xFA; 16]).unwrap(),
        cur_now(),
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            content: Vec::new(),
        },
    );
    let (_, dec_1023, _) = gw28c.authorize_action_tx(&pend_1023).unwrap();
    assert_eq!(dec_1023.decision, DecisionKind::Allow);
    assert_eq!(gw28c.store().non_checkpoint_since_last().unwrap(), 1023);
    drop(gw28c);

    let s28c2 = StateStore::open_existing(&db28c, &deployment).unwrap();
    let e28c2 = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let mut gw28c2 = Gateway::new(
        s28c2,
        EvaluatorBackend::ReferenceRust,
        KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
        e28c2,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();
    assert_eq!(gw28c2.recover_incomplete().unwrap(), (1, 0));
    assert_eq!(gw28c2.store().load_log_records().unwrap().len(), 1025);
    assert_eq!(gw28c2.store().non_checkpoint_since_last().unwrap(), 0);
    assert!(!gw28c2.store().is_checkpoint_required().unwrap());
    assert!(!gw28c2.store().has_incomplete_attempts().unwrap());
    let after_rec = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf,
        &deployment,
        pol1_digest,
        chain_id,
        2,
        ObjectId::from_bytes([0xFB; 16]).unwrap(),
        cur_now(),
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
            content: Vec::new(),
        },
    );
    let rec_res = gw28c2.submit_action(&after_rec).unwrap();
    assert!(!rec_res.replayed);
    assert_eq!(rec_res.decision.decision, DecisionKind::Allow);
    assert_eq!(
        rec_res.outcome,
        Some(capgate_protocol::ExecOutcome::Succeeded)
    );
    gw28c2.shutdown().unwrap();
}

#[cfg(unix)]
#[test]
fn recovery_requires_checkpoint_even_after_pending_was_checkpointed() {
    let Scenario {
        dir,
        ws,
        leaf,
        deployment,
        epoch1,
        pol1_digest,
        gw_secret_bytes,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    let cur_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    // 28d. Below threshold, the recovery outcome must be checkpointed before
    // admission even when the pending authorization was already checkpointed.
    let new_gateway = |store: StateStore| {
        let clock = AnchoredClock::from_system_checked(store.clock_high_water().unwrap()).unwrap();
        Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap(),
            clock,
        )
        .unwrap()
    };
    let signed_read = |seq, id| {
        build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            seq,
            ObjectId::from_bytes([id; 16]).unwrap(),
            cur_now(),
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        )
    };
    for checkpoint_pending in [false, true] {
        let db = dir.join(format!("p28d-{checkpoint_pending}.db"));
        let mut gw = new_gateway(StateStore::provision_with_root(&db, &epoch1, &ws).unwrap());
        let (_, decision, _) = gw.authorize_action_tx(&signed_read(1, 0xFC)).unwrap();
        assert_eq!(decision.decision, DecisionKind::Allow);
        if checkpoint_pending {
            gw.append_checkpoint().unwrap();
        }
        drop(gw);

        let store = StateStore::open_existing(&db, &deployment).unwrap();
        assert_eq!(store.is_checkpoint_required().unwrap(), !checkpoint_pending);
        let mut gw = new_gateway(store);
        assert_eq!(gw.recover_incomplete().unwrap(), (1, 0));
        let tail = if checkpoint_pending { 1 } else { 2 };
        assert_eq!(gw.store().non_checkpoint_since_last().unwrap(), tail);
        assert!(gw.store().is_checkpoint_required().unwrap());
        assert!(!gw.store().has_incomplete_attempts().unwrap());

        let next = signed_read(2, 0xFD);
        let err = gw.submit_action(&next).unwrap_err();
        assert!(
            matches!(err, capgate_runtime::RuntimeError::Conflict(m) if m.contains("checkpoint")),
            "expected pending-checkpoint conflict below threshold, got: {err:?}"
        );
        assert_eq!(gw.store().non_checkpoint_since_last().unwrap(), tail);
        gw.append_checkpoint().unwrap();
        let result = gw.submit_action(&next).unwrap();
        assert!(!result.replayed);
        assert_eq!(result.decision.decision, DecisionKind::Allow);
        gw.shutdown().unwrap();
    }
}

#[cfg(unix)]
#[test]
fn epoch_windows_cover_activation_reopen_and_replay() {
    let Scenario {
        dir,
        ws,
        leaf,
        deployment,
        epoch1,
        epoch2,
        pol1_digest,
        gw_secret_bytes,
        chain_id,
        chain_bytes,
        chain,
        ..
    } = scenario();
    let cur_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let new_gateway = |store: StateStore| {
        let clock = AnchoredClock::from_system_checked(store.clock_high_water().unwrap()).unwrap();
        Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap(),
            clock,
        )
        .unwrap()
    };
    let signed_read = |seq, id| {
        build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            pol1_digest,
            chain_id,
            seq,
            ObjectId::from_bytes([id; 16]).unwrap(),
            cur_now(),
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        )
    };
    // 29. P1-3d: live effective-window enforcement across provisioning,
    // activation, live actions/checkpoints, reopen, and offline replay.
    {
        let t0 = cur_now();
        // 29a. Future-window provisioned epoch rejects live actions and checkpoints until valid_from.
        let db_fut = dir.join("p29_fut.db");
        let mut s_fut =
            StateStore::provision_with_window(&db_fut, &epoch1, &ws, t0 + 60, t0 + 120).unwrap();
        let ep2_dig = *epoch2.policy_digest().as_bytes();
        // Use a contiguous boundary so a gap cannot mask the clock check.
        assert!(matches!(
            s_fut.activate_epoch(&epoch2, &ep2_dig, t0 + 120, t0 + 240),
            Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("outside the new epoch")
        ));
        let mut gw_fut = new_gateway(s_fut);
        assert!(
            matches!(
                gw_fut.submit_action(&signed_read(1, 0xE1)),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("effective window")
            ),
            "P1-3d: action before epoch valid_from must fail closed"
        );
        assert!(
            matches!(
                gw_fut.append_checkpoint(),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("effective window")
            ),
            "P1-3d: checkpoint before epoch valid_from must fail closed"
        );
        drop(gw_fut);

        // 29b. Expired-window provisioned epoch rejects live actions and checkpoints at/after valid_until.
        let db_exp = dir.join("p29_exp.db");
        let mut s_exp =
            StateStore::provision_with_window(&db_exp, &epoch1, &ws, t0 - 120, t0 - 1).unwrap();
        assert!(matches!(
            s_exp.activate_epoch(&epoch2, &ep2_dig, t0 - 1, t0),
            Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("outside the new epoch")
        ));
        let mut gw_exp = new_gateway(s_exp);
        assert!(
            matches!(
                gw_exp.submit_action(&signed_read(1, 0xE2)),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("effective window")
            ),
            "P1-3d: action after epoch valid_until must fail closed"
        );
        assert!(
            matches!(
                gw_exp.append_checkpoint(),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("effective window")
            ),
            "P1-3d: checkpoint after epoch valid_until must fail closed"
        );
        drop(gw_exp);

        // 29c. Rotate at a contiguous boundary and replay both epochs.
        // Keep the first clock inside the old window without racing a two-second deadline.
        let db_rot = dir.join("p29_rot.db");
        let boundary = t0;
        let s_rot =
            StateStore::provision_with_window(&db_rot, &epoch1, &ws, t0 - 60, boundary).unwrap();
        let mut gw_rot = Gateway::new(
            s_rot,
            EvaluatorBackend::ReferenceRust,
            KeyPair::from_secret_bytes(&gw_secret_bytes).unwrap(),
            WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap(),
            AnchoredClock::fixed_for_test(t0 - 10),
        )
        .unwrap();
        let r1 = gw_rot.submit_action(&signed_read(1, 0xE3)).unwrap();
        assert_eq!(r1.decision.decision, DecisionKind::Allow);
        gw_rot.shutdown().unwrap();

        let mut s_rot2 = StateStore::open_existing(&db_rot, &deployment).unwrap();
        // Wrong pinned policy digest fails closed.
        assert!(
            s_rot2
                .activate_epoch(&epoch2, &[0x99; 64], boundary, boundary + 3600)
                .is_err()
        );
        // Gap after epoch 1 (boundary + 1 > boundary) fails closed.
        assert!(
            matches!(
                s_rot2.activate_epoch(&epoch2, &ep2_dig, boundary + 1, boundary + 3600),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("gap")
            ),
            "P1-3d: gap between epoch windows must fail closed"
        );
        // Overlap with epoch 1 start (t0 - 60 <= cur_from) fails closed.
        assert!(
            matches!(
                s_rot2.activate_epoch(&epoch2, &ep2_dig, t0 - 60, boundary + 3600),
                Err(capgate_runtime::RuntimeError::Conflict(m)) if m.contains("overlap")
            ),
            "P1-3d: overlapping epoch window must fail closed"
        );
        assert_eq!(s_rot2.current_epoch().unwrap().policy().epoch, 1);

        s_rot2
            .activate_epoch(&epoch2, &ep2_dig, boundary, boundary + 3600)
            .unwrap();
        let mut gw_rot2 = new_gateway(s_rot2);
        let sub_ep2 = build_action_submission(
            &chain_bytes,
            &chain,
            &leaf,
            &deployment,
            ep2_dig,
            chain_id,
            2,
            ObjectId::from_bytes([0xE4; 16]).unwrap(),
            cur_now(),
            ToolCallRecord {
                schema: SCHEMA_VERSION,
                operation: CallOperation::ReadFile,
                resource: ResourceScope::parse_fs(MatchMode::Exact, "src/a.txt").unwrap(),
                content: Vec::new(),
            },
        );
        let r2 = gw_rot2.submit_action(&sub_ep2).unwrap();
        assert_eq!(r2.decision.decision, DecisionKind::Allow);
        gw_rot2.shutdown().unwrap();

        // Reopen validates persisted epoch_windows against full signed log AND external replay matches!
        let s_rot3 = StateStore::open_existing(&db_rot, &deployment).unwrap();
        let persisted_ivs = s_rot3.epoch_intervals().unwrap();
        assert_eq!(persisted_ivs.len(), 2);
        assert_eq!(persisted_ivs[0].valid_until, boundary);
        assert_eq!(persisted_ivs[1].valid_from, boundary);
        let recs = s_rot3.load_log_records().unwrap();
        let mut hist = BTreeMap::new();
        hist.insert(1, epoch1.clone());
        hist.insert(2, epoch2.clone());
        let rep = capgate_crypto::verify_log_from_genesis(
            &recs,
            &deployment,
            &hist,
            &capgate_crypto::VerifyOptions {
                effective_intervals: Some(persisted_ivs.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rep.allowed_count, 2);
        assert_eq!(rep.succeeded_count, 2);
        drop(s_rot3);
        check_window_migration(&db_rot, &deployment, &persisted_ivs, &recs);
    }
}

fn check_window_migration(
    path: &std::path::Path,
    deployment: &Deployment,
    intervals: &[capgate_crypto::EpochInterval],
    records: &[Vec<u8>],
) {
    let migrate = |pins: &[capgate_crypto::EpochInterval]| {
        StateStore::migrate_epoch_windows(path, deployment, pins)
    };
    let open = || StateStore::open_existing(path, deployment);
    let sql = |stmt: &str| {
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch(stmt)
            .unwrap();
    };
    // Neither an existing schedule nor a damaged partial one may be overwritten.
    assert!(migrate(intervals).is_err());
    sql("DELETE FROM epoch_windows WHERE epoch = 1");
    assert!(open().is_err());
    assert!(migrate(intervals).is_err());

    // Older stores may have no table, or an empty table from a prior open.
    for stmt in ["DROP TABLE epoch_windows", "DELETE FROM epoch_windows"] {
        sql(stmt);
        assert!(
            open()
                .err()
                .unwrap()
                .to_string()
                .contains("migrate-epoch-windows")
        );
        assert!(migrate(&intervals[..1]).is_err());
        let mut wrong = intervals.to_vec();
        wrong[1].policy_digest[0] ^= 1;
        assert!(migrate(&wrong).unwrap_err().to_string().contains("digest"));
        let mut gap = intervals.to_vec();
        gap[1].valid_from += 1;
        assert!(
            migrate(&gap)
                .unwrap_err()
                .to_string()
                .contains("contiguous")
        );
        let mut misplaced = intervals.to_vec();
        misplaced[0].valid_until = misplaced[0].valid_from + 1;
        misplaced[1].valid_from = misplaced[0].valid_until;
        assert!(
            migrate(&misplaced)
                .unwrap_err()
                .to_string()
                .contains("startup log replay")
        );
        // The failed migrations rolled back. An independently correct schedule still works.
        migrate(intervals).unwrap();
        let store = open().unwrap();
        assert_eq!(store.epoch_intervals().unwrap(), intervals);
        assert_eq!(store.load_log_records().unwrap(), records);
    }
}

#[cfg(unix)]
#[test]
fn principal_bound_ipc_separates_principals_and_blocks_captured_replay() {
    use capgate_runtime::{GatewayClient, GatewayServer};
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("ipc");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src/auth")).unwrap();
    // A successful read may exceed the request frame limit, up to the executor bound.
    let contents = vec![0xa5; capgate_runtime::MAX_EXEC_READ_BYTES as usize];
    std::fs::write(ws.join("src/auth/login.rs"), &contents).unwrap();
    std::fs::write(ws.join(".env"), "SECRET=nope\n").unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_a = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let leaf_b = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let rogue_gw = KeyPair::generate(SuiteId::HybridEd25519MlDsa65).unwrap();
    let deployment = Deployment {
        audience: CanonicalName::parse("ipc-split").unwrap(),
        workspace: ObjectId::from_bytes([0x55; 16]).unwrap(),
    };
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root.public_key(),
            valid_from: now - 600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw_key.public_key(),
            valid_from: now - 600,
            valid_until: now + 86_400,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, key_id(&e.key)));
    let trust = TrustBundle { epoch: 1, entries };
    let policy = PolicyRecord {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        schema: SCHEMA_VERSION,
        trust_digest: trust_digest(ProfileId::Default.commitment_suite(), &trust),
    };
    let epoch = ValidatedEpoch::validate(policy, trust).unwrap();
    let pol_digest = *epoch.policy_digest().as_bytes();

    let db = dir.join("gw.db");
    let store =
        StateStore::provision_with_window(&db, &epoch, &ws, now - 600, now + 86_400).unwrap();
    let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
    let gw_pub = gw_key.public_key();
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec,
        AnchoredClock::from_system_checked(0).unwrap(),
    )
    .unwrap();

    // Socket safety guards: reject world-accessible mode, inside-workspace path, and DB companion.
    let sock = dir.join("gateway.sock");
    assert!(GatewayServer::bind(&gw, &sock, 0o666, None).is_err());
    assert!(GatewayServer::bind(&gw, &ws.join("inside.sock"), 0o600, None).is_err());
    assert!(GatewayServer::bind(&gw, &dir.join("gw.db-wal"), 0o600, None).is_err());

    let shared = dir.join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(GatewayServer::bind(&gw, &shared.join("s"), 0o600, None).is_err());
    let server = GatewayServer::bind(&gw, &sock, 0o600, None).unwrap();
    let smode = std::fs::symlink_metadata(&sock)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(smode, 0o600);

    let chain_id = ObjectId::from_bytes([0x61; 16]).unwrap();
    let rev_id = ObjectId::from_bytes([0x62; 16]).unwrap();
    let hop0 = build_signed_hop(
        &root,
        DomainId::RootGrant,
        &HopBody {
            chain_id,
            index: 0,
            revocation_id: rev_id,
            parent_kid: root.kid(),
            parent_suite: root.suite(),
            child: leaf_a.public_key(),
            deployment: deployment.clone(),
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            mask: 0x01,
            can_delegate: false,
            not_before: now - 30,
            exp: now + 300,
            previous: [0u8; 64],
        },
    );
    let chain_bytes = DelegationChain::encode_from_signed(&[hop0]).unwrap();
    let chain = DelegationChain::decode_exact(&chain_bytes).unwrap();

    // Serve 8 authenticated requests total across multiple clients, then cleanly shut down.
    let server_thread = std::thread::spawn(move || {
        let handled = server.serve(&mut gw, Some(8)).unwrap();
        assert_eq!(handled, 8);
        let recs = gw.store().load_log_records().unwrap();
        let ivs = gw.store().epoch_intervals().unwrap();
        gw.shutdown().unwrap();
        (recs, ivs)
    });

    // 1. Client with wrong pinned gateway public key MUST fail handshake before sending auth.
    assert!(
        GatewayClient::connect(&sock, &rogue_gw.public_key(), &leaf_a).is_err(),
        "wrong pinned gateway pubkey must fail handshake"
    );

    // 2. Principal A authenticates, queries next_seq (req #1), and submits ALLOW read (req #2).
    let mut client_a = GatewayClient::connect(&sock, &gw_pub, &leaf_a).unwrap();
    assert_eq!(client_a.next_seq(&chain_bytes).unwrap(), 1);
    let sub_allow = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf_a,
        &deployment,
        pol_digest,
        chain_id,
        1,
        ObjectId::from_bytes([0x71; 16]).unwrap(),
        now,
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/auth/login.rs").unwrap(),
            content: Vec::new(),
        },
    );
    let res_a = client_a.submit_action(&sub_allow).unwrap();
    assert_eq!(res_a.decision.decision, DecisionKind::Allow);
    assert_eq!(
        res_a.outcome,
        Some(capgate_protocol::ExecOutcome::Succeeded)
    );
    assert!(res_a.output.as_deref() == Some(contents.as_slice()));
    // Keep this caller alive while other principals make requests, including revocation.

    // 3. Principal B (distinct leaf) connects and attempts to query A's seq (req #3) or replay
    //    A's captured signed ActionSubmission (req #4) — BOTH MUST FAIL CLOSED with zero output!
    let mut client_b = GatewayClient::connect(&sock, &gw_pub, &leaf_b).unwrap();
    assert!(
        client_b.next_seq(&chain_bytes).is_err(),
        "principal B must not query principal A's stream sequence"
    );
    assert!(
        client_b.submit_action(&sub_allow).is_err(),
        "principal B must not retrieve principal A's captured action receipt or output"
    );
    drop(client_b);

    // 4. Root connects and revokes A's grant (req #5).
    let rev_bytes = build_revoke_submission(
        &chain_bytes,
        &root,
        &deployment,
        pol_digest,
        chain_id,
        0,
        rev_id,
        ObjectId::from_bytes([0x72; 16]).unwrap(),
        now,
    );

    let mut client_root = GatewayClient::connect(&sock, &gw_pub, &root).unwrap();
    let rev_res = client_root.submit_revoke(&rev_bytes).unwrap();
    assert_eq!(rev_res.decision.decision, DecisionKind::RevokedAck);
    assert!(!rev_res.replayed);
    // Exact retry by authenticated original issuer (Root) returns replayed=true (req #6).
    let rev_retry = client_root.submit_revoke(&rev_bytes).unwrap();
    assert_eq!(rev_retry.decision.decision, DecisionKind::RevokedAck);
    assert!(rev_retry.replayed);
    assert_eq!(rev_retry.auth_receipt_id, rev_res.auth_receipt_id);
    drop(client_root);

    // 5. Principal B presenting Root's captured RevokeSubmission MUST FAIL CLOSED (req #7)!
    let mut client_b2 = GatewayClient::connect(&sock, &gw_pub, &leaf_b).unwrap();
    assert!(
        client_b2.submit_revoke(&rev_bytes).is_err(),
        "principal B must not retrieve Root's captured revoke order receipt"
    );
    drop(client_b2);

    // 6. Principal A submits a fresh signed action after revocation -> DENY Revoked (req #8).

    let sub_after_rev = build_action_submission(
        &chain_bytes,
        &chain,
        &leaf_a,
        &deployment,
        pol_digest,
        chain_id,
        2,
        ObjectId::from_bytes([0x73; 16]).unwrap(),
        now,
        ToolCallRecord {
            schema: SCHEMA_VERSION,
            operation: CallOperation::ReadFile,
            resource: ResourceScope::parse_fs(MatchMode::Exact, "src/auth/login.rs").unwrap(),
            content: Vec::new(),
        },
    );
    let after_res = client_a.submit_action(&sub_after_rev).unwrap();
    assert_eq!(after_res.decision.decision, DecisionKind::Deny);
    assert_eq!(after_res.decision.reason, ReasonCode::Revoked);
    drop(client_a);

    let (recs, ivs) = server_thread.join().unwrap();
    assert!(
        !sock.exists(),
        "GatewayServer Drop must remove its owned socket"
    );
    let mut hist = BTreeMap::new();
    hist.insert(1, epoch);
    let rep = capgate_crypto::verify_log_from_genesis(
        &recs,
        &deployment,
        &hist,
        &capgate_crypto::VerifyOptions {
            effective_intervals: Some(ivs),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.allowed_count, 1);
    assert_eq!(rep.succeeded_count, 1);
    assert_eq!(rep.revoked_count, 1);
    assert_eq!(rep.denied_count, 1);
}
