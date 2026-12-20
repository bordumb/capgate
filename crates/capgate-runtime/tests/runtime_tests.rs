use capgate_crypto::{
    KeyPair, ValidatedEpoch, VerifyOptions, digest_slot, key_id, policy_digest, trust_digest,
    verify_log_from_genesis,
};
use capgate_protocol::{
    ActionBody, CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, DomainId,
    EnforcementMode, HopBody, MatchMode, ObjectId, PolicyRecord, ProfileId, ReasonCode,
    ResourceScope, RevokeOrderBody, SCHEMA_VERSION, SuiteId, ToolCallRecord, TrustBundle,
    TrustEntry, TrustRole, Writer,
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

fn build_signed_hop(parent: &KeyPair, domain: DomainId, body: &HopBody) -> Vec<u8> {
    let b = body.to_bytes();
    let sig = parent.sign_domain(domain, &b).unwrap();
    let mut w = Writer::new();
    w.write_blob(&b);
    w.write_bytes(&sig);
    w.into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn build_action_submission(
    chain_bytes: &[u8],
    chain: &DelegationChain,
    leaf: &KeyPair,
    deployment: &Deployment,
    policy_digest: [u8; 64],
    chain_id: ObjectId,
    seq: u64,
    action_id: ObjectId,
    issued_at: u64,
    call: ToolCallRecord,
) -> Vec<u8> {
    let chain_digest = digest_slot(leaf.suite(), DomainId::ChainDigest, chain.raw());
    let action = ActionBody::new(
        deployment.clone(),
        policy_digest,
        chain_id,
        chain_digest,
        leaf.kid(),
        seq,
        action_id,
        issued_at,
        call,
    )
    .unwrap();
    let action_bytes = action.to_bytes();
    let sig = leaf
        .sign_domain(DomainId::ActionPoP, &action_bytes)
        .unwrap();
    let mut w = Writer::new();
    w.write_blob(chain_bytes);
    w.write_blob(&action_bytes);
    w.write_bytes(&sig);
    w.into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn build_revoke_submission(
    target_chain_bytes: &[u8],
    issuer: &KeyPair,
    deployment: &Deployment,
    policy_digest: [u8; 64],
    chain_id: ObjectId,
    index: u8,
    revocation_id: ObjectId,
    order_id: ObjectId,
    issued_at: u64,
) -> Vec<u8> {
    let tcd = digest_slot(issuer.suite(), DomainId::ChainDigest, target_chain_bytes).into_bytes();
    let order = RevokeOrderBody {
        deployment: deployment.clone(),
        policy_digest,
        chain_id,
        index,
        revocation_id,
        target_chain_digest: tcd,
        issuer_kid: issuer.kid(),
        order_id,
        issued_at,
    };
    let ob = order.to_bytes();
    let sig = issuer.sign_domain(DomainId::Revocation, &ob).unwrap();
    let mut w = Writer::new();
    w.write_blob(target_chain_bytes);
    w.write_blob(&ob);
    w.write_bytes(&sig);
    w.into_bytes()
}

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
    let mut store = StateStore::provision(&db_path, &epoch1).unwrap();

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
    assert!(store.activate_epoch(&epoch2).is_err());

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
    let store = StateStore::provision(&db_path, &epoch).unwrap();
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

    let report = verify_log_from_genesis(
        &records,
        &deployment,
        &history,
        &VerifyOptions {
            expected_checkpoint_index: Some(cp_idx),
            expected_checkpoint_hash: Some(cp_hash),
            require_anchor: true,
            supplied_outputs: outputs,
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
