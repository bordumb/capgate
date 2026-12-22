//! Acceptance and negative-control tests for `Spec 0021` (`Hop.version = 3` cross-branch
//! revocation dependencies, quota pool isolation, `capgate access` elevation, and multi-chain
//! `CapabilityKeyring` routing across `FsPath` and `ResourcePath` domains).

use capgate_crypto::{
    CryptoError, KeyPair, TombstoneKey, ValidatedEpoch, compute_effect_digest, digest_slot,
    random_object_id,
    stage2::{derive_stage2_obligations, verify_stage2_obligations},
    verify_chain,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, DomainId,
    EnforcementMode, ExecOutcome, HOP_VERSION_V3, HopBody, HopV2Ext, MAX_HOPS, MAX_QUOTA_SLOTS,
    MatchMode, NAMESPACE_FILESYSTEM, ObjectId, ProfileId, ProtocolError, QuotaLimit, ReasonCode,
    ResourceScope, SCHEMA_VERSION, SCHEMA_VERSION_V2, SignedObject, SuiteId, TombstoneDependency,
    TrustBundle, TrustEntry, TrustRole, TypedToolCall,
    stage2::{EvaluateRawChainV2, EvaluateRawChainV2Params},
    to_hex,
};
use capgate_runtime::{
    AdapterExecOutcome, AdapterReconcileOutcome, ExportPaths, Gateway, GatewayConfig,
    ProvisionFiles, ResourceAdapter, RuntimeError, StateBackend,
};
use capgate_sdk::{
    CapabilityKeyring, CustodyEpochInput, GrantV2Params, KeyringError, Provisioning, ReceiptBundle,
    SdkError, VerificationRequirements,
    access::{
        AccessRequestStage, AccessRequestSubmission, AccessStore, ApprovalAuthority, ApprovalTerms,
    },
    attenuate_grant_v2, attenuate_grant_v3, build_adapter_call_v2, build_threshold_public_key,
    extract_chain_dependencies, init_custody_dir, load_secret_key, mint_root_grant_v2,
    mint_root_grant_v3, public_key_id, read_input, save_keypair_exclusive, save_public_key,
    sign_revoke_submission, sign_typed_action,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

static FORK_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

fn run_cli(args: &[&str]) -> std::process::Output {
    use std::process::Stdio;
    let child = {
        let _g = FORK_LOCK.write().unwrap_or_else(|e| e.into_inner());
        Command::new(env!("CARGO_BIN_EXE_capgate"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    child.wait_with_output().unwrap()
}

fn run_cli_ok(args: &[&str]) -> String {
    let out = run_cli(args);
    assert!(
        out.status.success(),
        "capgate {:?} failed:\nstdout={}\nstderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn make_warehouse_call(suite: SuiteId, target: ResourceScope, rows: u64) -> TypedToolCall {
    build_adapter_call_v2(suite, 2, 0, target, None, rows.to_le_bytes().to_vec()).unwrap()
}

struct WarehouseAdapter;

impl ResourceAdapter for WarehouseAdapter {
    fn namespace_id(&self) -> u16 {
        2
    }

    fn executor_id(&self) -> &'static str {
        "warehouse-v1"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let body = call
            .adapter_v2()
            .ok_or_else(|| RuntimeError::Executor("missing AdapterCallV2".into()))?
            .adapter_body();
        let rows = if body.len() == 8 {
            u64::from_le_bytes(body.try_into().unwrap())
        } else {
            1
        };
        Ok([1, rows])
    }

    fn execute(
        &self,
        _idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let out = format!("rows:{}", call.resource().path_str()).into_bytes();
        let eff = compute_effect_digest(profile, &out).into_bytes();
        AdapterExecOutcome::Succeeded {
            output: out,
            effect_digest: Some(eff),
        }
    }

    fn reconcile(
        &self,
        _idempotency_key: &[u8; 32],
        _call: &TypedToolCall,
        _profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        Ok(AdapterReconcileOutcome::StillUncertain)
    }
}

struct V3Env {
    dir: PathBuf,
    ws: PathBuf,
    state: PathBuf,
    incident: PathBuf,
    jsonl: PathBuf,
    sidecar: PathBuf,
    anchor: PathBuf,
    custody: PathBuf,
    custody_history: PathBuf,
    custody_intervals: PathBuf,
    custody_anchor: PathBuf,
    gw_key_path: PathBuf,
    policy_path: PathBuf,
    trust_path: PathBuf,
    deployment: Deployment,
    epoch: ValidatedEpoch,
    auth_root: KeyPair,
    pay_root: KeyPair,
    gw_key: KeyPair,
    now: u64,
}

impl Drop for V3Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct GuardedGateway {
    gw: Gateway,
    _fork_guard: std::sync::RwLockReadGuard<'static, ()>,
}

impl std::ops::Deref for GuardedGateway {
    type Target = Gateway;
    fn deref(&self) -> &Self::Target {
        &self.gw
    }
}

impl std::ops::DerefMut for GuardedGateway {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.gw
    }
}

impl V3Env {
    fn new(profile: ProfileId, suite: SuiteId) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "cg-spec0021-{}",
            &to_hex(random_object_id().unwrap().as_bytes())[..12]
        ));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        fs::create_dir_all(ws.join("src/auth/oauth")).unwrap();
        fs::create_dir_all(ws.join("src/payments")).unwrap();
        fs::write(ws.join("src/auth/login.rs"), "pub fn login() {}\n").unwrap();
        fs::write(ws.join("src/auth/oauth/cb.rs"), "pub fn cb() {}\n").unwrap();
        fs::write(ws.join("src/payments/stripe.rs"), "pub fn charge() {}\n").unwrap();
        fs::write(ws.join("src/payments/ledger.rs"), "pub fn secret() {}\n").unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let auth_root = KeyPair::generate(suite).unwrap();
        let pay_root = KeyPair::generate(suite).unwrap();
        let gw_key = KeyPair::generate(suite).unwrap();
        let deployment = Deployment {
            audience: CanonicalName::parse("spec0021.test").unwrap(),
            workspace: ObjectId::from_bytes([0x21; 16]).unwrap(),
        };
        let epoch = build_two_root_epoch(&deployment, profile, &auth_root, &pay_root, &gw_key, now);
        let state = dir.join("state.db");
        let incident = dir.join("incident");
        fs::create_dir_all(&incident).unwrap();
        let jsonl = incident.join("audit.jsonl");
        let sidecar = incident.join("sidecar.bin");
        let anchor = dir.join("anchor.txt");
        let custody = dir.join("custody");
        let custody_history = custody.join("history.bin");
        let custody_intervals = custody.join("intervals.txt");
        let custody_anchor = custody.join("anchor");
        let gw_key_path = dir.join("gw.key");
        let policy_path = dir.join("policy.bin");
        let trust_path = dir.join("trust.bin");
        save_keypair_exclusive(&gw_key_path, &dir.join("gw.pub"), &gw_key).unwrap();
        save_keypair_exclusive(
            &dir.join("auth_root.key"),
            &dir.join("auth_root.pub"),
            &auth_root,
        )
        .unwrap();
        save_keypair_exclusive(
            &dir.join("pay_root.key"),
            &dir.join("pay_root.pub"),
            &pay_root,
        )
        .unwrap();
        {
            let _g = FORK_LOCK.read().unwrap_or_else(|e| e.into_inner());
            ProvisionFiles {
                policy: Some(&policy_path),
                trust: Some(&trust_path),
                ..Default::default()
            }
            .provision(&state, &ws, &epoch, now - 300, now + 3600)
            .unwrap();
        }
        Self {
            dir,
            ws,
            state,
            incident,
            jsonl,
            sidecar,
            anchor,
            custody,
            custody_history,
            custody_intervals,
            custody_anchor,
            gw_key_path,
            policy_path,
            trust_path,
            deployment,
            epoch,
            auth_root,
            pay_root,
            gw_key,
            now,
        }
    }

    fn open_gateway(&self) -> GuardedGateway {
        let fork_guard = FORK_LOCK.read().unwrap_or_else(|e| e.into_inner());
        let cfg = self.gateway_config();
        let mut gw = cfg.open(load_secret_key).unwrap();
        gw.register_adapter(Arc::new(WarehouseAdapter)).unwrap();
        GuardedGateway {
            gw,
            _fork_guard: fork_guard,
        }
    }

    fn gateway_config(&self) -> GatewayConfig<'_> {
        GatewayConfig {
            deployment: self.deployment.clone(),
            state: &self.state,
            gateway_key: &self.gw_key_path,
            workspace: &self.ws,
            exports: Some(ExportPaths {
                jsonl: &self.jsonl,
                sidecar: &self.sidecar,
            }),
        }
    }

    fn checkpoint_and_verify(&self) -> ReceiptBundle<'_> {
        let _g = FORK_LOCK.read().unwrap_or_else(|e| e.into_inner());
        self.gateway_config()
            .checkpoint(Some(&self.anchor), load_secret_key)
            .unwrap();
        init_custody_dir(
            &self.deployment,
            &[CustodyEpochInput {
                policy_bytes: self.epoch.policy_bytes(),
                trust_bytes: self.epoch.trust_bytes(),
                valid_from: self.now - 300,
                valid_until: self.now + 3600,
            }],
            Some(&self.anchor),
            &self.custody,
        )
        .unwrap();
        ReceiptBundle {
            jsonl: &self.jsonl,
            sidecar: &self.sidecar,
            trusted_history: &self.custody_history,
            effective_intervals: &self.custody_intervals,
            anchor: Some(&self.custody_anchor),
        }
    }
}

fn build_two_root_epoch(
    deployment: &Deployment,
    profile: ProfileId,
    auth_root: &KeyPair,
    pay_root: &KeyPair,
    gw_key: &KeyPair,
    now: u64,
) -> ValidatedEpoch {
    let base = Provisioning {
        deployment: deployment.clone(),
        profile,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 86_400,
        skew: 30,
        root: auth_root.public_key(),
        gateway: gw_key.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .unwrap();
    let mut entries = base.trust().entries.clone();
    entries.push(TrustEntry {
        role: TrustRole::Root,
        key: pay_root.public_key(),
        valid_from: now - 300,
        valid_until: now + 3600,
        revoked_at: 0,
    });
    entries.sort_by_key(|e| (e.role, public_key_id(&e.key)));
    let trust = TrustBundle { epoch: 1, entries };
    let mut policy = base.policy().clone();
    policy.trust_digest = capgate_crypto::trust_digest(profile.commitment_suite(), &trust);
    ValidatedEpoch::validate(policy, trust).unwrap()
}

fn mint_two_hop_session(
    root: &KeyPair,
    lead: &KeyPair,
    leaf: &KeyPair,
    deployment: &Deployment,
    now: u64,
    quotas: Vec<QuotaLimit>,
) -> DelegationChain {
    let hop0 = mint_root_grant_v2(
        root,
        &lead.public_key(),
        deployment.clone(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            excludes: vec![],
            quotas: quotas.clone(),
            mask: CallOperation::ReadFile.required_mask()
                | CallOperation::ListDirectory.required_mask()
                | CallOperation::WriteFile.required_mask(),
            can_delegate: true,
            not_before: now - 30,
            exp: now + 900,
        },
    )
    .unwrap();
    let hop1 = attenuate_grant_v2(
        lead,
        &hop0,
        &leaf.public_key(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
            excludes: vec![],
            quotas,
            mask: CallOperation::ReadFile.required_mask(),
            can_delegate: false,
            not_before: now - 30,
            exp: now + 600,
        },
    )
    .unwrap();
    DelegationChain::decode_exact(&hop1).unwrap()
}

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
        let _g = FORK_LOCK.read().unwrap_or_else(|e| e.into_inner());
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
        let _g = FORK_LOCK.read().unwrap_or_else(|e| e.into_inner());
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
