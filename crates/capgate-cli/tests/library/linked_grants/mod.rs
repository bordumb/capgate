//! Acceptance and negative-control tests for `Spec 0021` (`Hop.version = 3` cross-branch
//! revocation dependencies, quota pool isolation, `capgate access` elevation, and multi-chain
//! `CapabilityKeyring` routing across `FsPath` and `ResourcePath` domains).

mod access_requests;
mod revocation;

use crate::process::{opening, run};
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

fn run_cli(args: &[&str]) -> std::process::Output {
    run(Command::new(env!("CARGO_BIN_EXE_capgate")).args(args)).unwrap()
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
            let _g = opening();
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
        let fork_guard = opening();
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
        let _g = opening();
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
