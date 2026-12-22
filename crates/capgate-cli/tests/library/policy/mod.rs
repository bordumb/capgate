//! Acceptance and negative-control tests for `Spec 0022`:
//! 1. Schema-v2 `policy suggest` & `policy simulate` across two distinct domains
//!    (`namespace_id = 1` `FsPath` carve-outs + byte quotas AND `namespace_id = 2` `ResourcePath`
//!    service/query adapter + unit quotas), proving immunity to `Deny`, `PreconditionFailed`,
//!    and `ConfirmedNoEffect` (`Failed`) probes, unanchored suffix exclusion + disclosure,
//!    `--within-grant` ceiling checks, `ReasonCode::QuotaExceeded` first divergence, and
//!    `UnitCatalog` labels across `policy suggest`, `policy simulate`, `verify-receipt`, and `audit explain`.
//! 2. Pure FIPS 205 `SuiteId::SlhDsaShake256f = 4` deterministic vector + `ProfileId::StatelessHash = 4`
//!    end-to-end live gateway + offline `verify-receipt` workflow (`4 -> 1`, `4 -> 2`, and 8-hop
//!    `4 -> 1 -> ... -> 1`, plus `ThresholdV1` over `{1, 2}`), and fail-closed negative controls:
//!    `SuiteId = 4` rejected under `ProfileId` `1`, `2`, `3`; upward `(1 -> 4)`, `(2 -> 4)`, `(5 -> 4)`
//!    edges rejected; `SuiteId = 4` rejected inside `ThresholdV1`; and 3-hop `(4 -> 4 -> 4)` chain
//!    rejected with `ProtocolError::LengthOutOfBounds` (`> MAX_CHAIN_BYTES = 131,072` B).

mod stateless_hash_signatures;
mod suggest_and_simulate;

use crate::process::{opening, run};
use capgate_crypto::{
    CryptoError, KeyPair, ValidatedEpoch, assemble_threshold_public_key, compute_effect_digest,
    slh_dsa::{
        SLH_DSA_SHAKE_256F_PK_LEN, SLH_DSA_SHAKE_256F_SEED_LEN, SLH_DSA_SHAKE_256F_SIG_LEN,
        slh_public_key_from_seed, slh_sign_pure_deterministic, slh_verify_pure,
    },
    stage2::{derive_stage2_obligations, verify_stage2_obligations},
    trust_digest, verify_chain, verify_domain,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, Deployment, DomainId,
    EnforcementMode, ExecOutcome, MAX_CHAIN_BYTES, MatchMode, NAMESPACE_FILESYSTEM, ObjectId,
    PolicyRecord, ProfileId, ProtocolError, QuotaLimit, ReasonCode, ResourceScope,
    SCHEMA_VERSION_V2, SuiteId, TrustBundle, TrustEntry, TrustRole, TypedToolCall,
    build_transcript,
    stage2::{EvaluateRawChainV2, EvaluateRawChainV2Params},
    to_hex,
};
use capgate_runtime::{
    AdapterExecOutcome, AdapterReconcileOutcome, Gateway, GatewayConfig, ProvisionFiles,
    ResourceAdapter, RuntimeError,
};
use capgate_sdk::{
    CustodyEpochInput, GrantParams, GrantV2Params, Provisioning, ReceiptBundle, SdkError,
    VerificationRequirements, assemble_threshold_intent, attenuate_grant, attenuate_grant_v2,
    build_adapter_call_v2, build_threshold_public_key, init_custody_dir, load_secret_key,
    mint_root_grant, mint_root_grant_v2, policy::digest, prepare_threshold_root_grant,
    save_keypair_exclusive, save_public_key, sign_threshold_intent_share, sign_typed_action,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut rnd = [0u8; 8];
        let _ =
            capgate_crypto::random_object_id().map(|id| rnd.copy_from_slice(&id.as_bytes()[..8]));
        let dir = std::env::temp_dir().join(format!(
            "cg-0022-{tag}-{}-{}",
            std::process::id(),
            to_hex(&rnd)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_cli(cwd: &Path, args: &[&str]) -> std::process::Output {
    run(Command::new(env!("CARGO_BIN_EXE_capgate"))
        .current_dir(cwd)
        .args(args))
    .unwrap()
}

fn run_cli_err(cwd: &Path, args: &[&str]) -> String {
    let out = run_cli(cwd, args);
    assert!(
        !out.status.success(),
        "expected capgate {args:?} to fail, got stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

struct V2PolicyEnv {
    tmp: TempDir,
    deployment: Deployment,
    now: u64,
    root: KeyPair,
    gw_kp: KeyPair,
    policy: PolicyRecord,
    state_db: PathBuf,
    gw_key_path: PathBuf,
    ws_dir: PathBuf,
    incident_dir: PathBuf,
    custody_dir: PathBuf,
}

impl V2PolicyEnv {
    fn new(tag: &str, profile: ProfileId, root_suite: SuiteId, gw_suite: SuiteId) -> Self {
        let tmp = TempDir::new(tag);
        let dir = tmp.path();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let deployment = Deployment {
            audience: CanonicalName::parse("spec-0022").unwrap(),
            workspace: ObjectId::from_bytes([0x22; 16]).unwrap(),
        };
        let root = KeyPair::generate(root_suite).unwrap();
        let gw_kp = KeyPair::generate(gw_suite).unwrap();
        let state_db = dir.join("state.sqlite");
        let gw_key_path = dir.join("gw.key");
        let policy_path = dir.join("policy.bin");
        let trust_path = dir.join("trust.bin");
        let ws_dir = dir.join("ws");
        let incident_dir = dir.join("incident");
        let custody_dir = dir.join("custody");
        fs::create_dir_all(&ws_dir).unwrap();
        fs::create_dir_all(&incident_dir).unwrap();
        save_keypair_exclusive(&gw_key_path, &dir.join("gw.pub"), &gw_kp).unwrap();

        let epoch = Provisioning {
            deployment: deployment.clone(),
            profile,
            mode: EnforcementMode::Cooperative,
            epoch: 1,
            ttl_limit: 3600,
            skew: 30,
            root: root.public_key(),
            gateway: gw_kp.public_key(),
            valid_from: now - 300,
            valid_until: now + 7200,
        }
        .build_with_schema(SCHEMA_VERSION_V2)
        .unwrap();

        {
            let _g = opening();
            ProvisionFiles {
                policy: Some(&policy_path),
                trust: Some(&trust_path),
                ..Default::default()
            }
            .provision(&state_db, &ws_dir, &epoch, now - 300, now + 7200)
            .unwrap();
        }

        init_custody_dir(
            &deployment,
            &[CustodyEpochInput {
                policy_bytes: epoch.policy_bytes(),
                trust_bytes: epoch.trust_bytes(),
                valid_from: now - 300,
                valid_until: now + 7200,
            }],
            None,
            &custody_dir,
        )
        .unwrap();

        Self {
            tmp,
            deployment,
            now,
            root,
            gw_kp,
            policy: epoch.policy().clone(),
            state_db,
            gw_key_path,
            ws_dir,
            incident_dir,
            custody_dir,
        }
    }

    fn open_gateway(&self) -> Gateway {
        let _guard = opening();
        GatewayConfig {
            deployment: self.deployment.clone(),
            state: &self.state_db,
            gateway_key: &self.gw_key_path,
            workspace: &self.ws_dir,
            exports: None,
        }
        .open(load_secret_key)
        .unwrap()
    }

    fn checkpoint_and_export(&self, gw: &mut Gateway, write_anchor: bool) {
        if write_anchor {
            let (idx, hash) = gw.append_checkpoint().unwrap();
            fs::write(
                self.custody_dir.join("anchor"),
                format!("{idx} {}\n", to_hex(&hash)),
            )
            .unwrap();
        }
        gw.export_bundle(
            &self.incident_dir.join("audit.jsonl"),
            &self.incident_dir.join("sidecar.bin"),
        )
        .unwrap();
    }
}
