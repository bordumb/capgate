#[path = "runtime_tests/checkpoints.rs"]
mod checkpoints;
#[path = "runtime_tests/epochs.rs"]
mod epochs;
#[path = "runtime_tests/exports.rs"]
mod exports;
#[path = "runtime_tests/fixtures.rs"]
mod fixtures;
#[path = "runtime_tests/ipc.rs"]
mod ipc;
#[path = "runtime_tests/mcp.rs"]
mod mcp;
#[path = "runtime_tests/pins.rs"]
mod pins;
#[path = "runtime_tests/replay.rs"]
mod replay;
#[path = "runtime_tests/roles.rs"]
mod roles;
#[path = "runtime_tests/storage.rs"]
mod storage;
#[path = "runtime_tests/unicode.rs"]
mod unicode;

use fixtures::*;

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
mod common;
use common::{build_action_submission, build_revoke_submission, build_signed_hop};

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
