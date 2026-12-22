//! Spec 0027 acceptance and negative-control suite:
//! 1. Redacted audit bundles (`capgate audit redact`, `verify-receipt --redacted`, `audit explain`)
//!    with secret-byte absence scans and tamper negative controls.
//! 2. Live `Policy.schema = 1 -> Policy.schema = 2` epoch rotation, v1 sequence & tombstone
//!    carryover, schema downgrade rejection, and mixed-history offline replay.
//! 3. Signed `O(tail)` SQLite `checkpoint_snapshots` reopen vs `open_full_genesis` parity,
//!    CLI `--verify-from-genesis`, and 1-byte snapshot/tail/durable-state corruption rejection.

mod checkpoint_snapshots;
mod redaction;
mod schema_upgrade;

use crate::process::{open_state, run};
use capgate_crypto::redaction::{OmissionEntry, OmissionEntryFields, OmissionKind};
use capgate_crypto::{KeyPair, ValidatedEpoch, compute_effect_digest, key_id};
use capgate_protocol::{
    AdapterCallV2, BackendId, CallOperation, CanonicalName, DecisionKind, DelegationChain,
    Deployment, EnforcementMode, ExecOutcome, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, ProfileId,
    QuotaLimit, ReasonCode, ResourceScope, SCHEMA_VERSION, SCHEMA_VERSION_V2, SuiteId,
    TombstoneDependency, TypedToolCall, to_hex,
};
use capgate_runtime::{
    AdapterExecOutcome, AdapterReconcileOutcome, AnchoredClock, EpochError, EvaluatorBackend,
    Gateway, GatewayConfig, ResourceAdapter, RuntimeError, StateStore, WorkspaceExecutor,
};
use capgate_sdk::{
    CustodyEpochInput, GrantParams, GrantV2Params, Provisioning, attenuate_grant_v2,
    attenuate_grant_v3, init_custody_dir, load_secret_key, mint_root_grant, mint_root_grant_v2,
    save_secret_key, sign_revoke_submission, sign_typed_action,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NS_CUSTOM: u16 = 7;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("cg-s27-{label}-{}-{nanos}", std::process::id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .unwrap();
        }
        #[cfg(not(unix))]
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

fn capgate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate")
}

fn run_cli(args: &[&str]) -> (bool, String, String) {
    let out = run(Command::new(capgate_bin()).args(args)).unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct MockMeteredAdapter {
    fail_unknown_once: Mutex<bool>,
    reconciled: Mutex<BTreeMap<[u8; 32], Vec<u8>>>,
}

impl MockMeteredAdapter {
    fn new(fail_unknown_once: bool) -> Self {
        Self {
            fail_unknown_once: Mutex::new(fail_unknown_once),
            reconciled: Mutex::new(BTreeMap::new()),
        }
    }
}

impl ResourceAdapter for MockMeteredAdapter {
    fn namespace_id(&self) -> u16 {
        NS_CUSTOM
    }

    fn executor_id(&self) -> &str {
        "mock-metered-ns7"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let body_len = call
            .adapter_v2()
            .map(|a| a.adapter_body().len() as u64)
            .unwrap_or(0);
        Ok([1, body_len.max(10)])
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let mut flag = self.fail_unknown_once.lock().unwrap();
        let body = call
            .adapter_v2()
            .map(|a| a.adapter_body().to_vec())
            .unwrap_or_default();
        self.reconciled
            .lock()
            .unwrap()
            .insert(*idempotency_key, body.clone());
        if *flag {
            *flag = false;
            return AdapterExecOutcome::Uncertain(RuntimeError::Backend(
                "simulated transport timeout".into(),
            ));
        }
        let eff = compute_effect_digest(profile, &body).into_bytes();
        AdapterExecOutcome::Succeeded {
            output: b"ok-ns7".to_vec(),
            effect_digest: Some(eff),
        }
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        _call: &TypedToolCall,
        profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        if let Some(body) = self.reconciled.lock().unwrap().get(idempotency_key) {
            let eff = compute_effect_digest(profile, body).into_bytes();
            Ok(AdapterReconcileOutcome::Succeeded {
                output: Some(b"reconciled-ns7".to_vec()),
                effect_digest: Some(eff),
            })
        } else {
            Ok(AdapterReconcileOutcome::ConfirmedNoEffect)
        }
    }
}

fn make_deployment(aud: &str, ws_byte: u8) -> Deployment {
    Deployment {
        audience: CanonicalName::parse(aud).unwrap(),
        workspace: ObjectId::from_bytes([ws_byte; 16]).unwrap(),
    }
}

fn make_epoch(
    deployment: &Deployment,
    root: &KeyPair,
    gw: &KeyPair,
    epoch: u64,
    schema: u16,
    now: u64,
) -> ValidatedEpoch {
    Provisioning {
        deployment: deployment.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch,
        ttl_limit: 3600,
        skew: 30,
        root: root.public_key(),
        gateway: gw.public_key(),
        valid_from: now - 300,
        valid_until: now + 7200,
    }
    .build_with_schema(schema)
    .unwrap()
}

fn dir_contains_secret(dir: &Path, secret: &[u8]) -> bool {
    let secret_hex = to_hex(secret).into_bytes();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if dir_contains_secret(&path, secret) {
                return true;
            }
            continue;
        }
        let bytes = fs::read(&path).unwrap();
        if bytes.windows(secret.len()).any(|w| w == secret)
            || bytes.windows(secret_hex.len()).any(|w| w == secret_hex)
        {
            return true;
        }
    }
    false
}

fn open_gw_with_custom_adapter(
    db_path: &Path,
    ws: &Path,
    deployment: &Deployment,
    gw_key_path: &Path,
    fail_unknown_once: bool,
) -> Gateway {
    let cfg = GatewayConfig {
        state: db_path,
        workspace: ws,
        deployment: deployment.clone(),
        gateway_key: gw_key_path,
        exports: None,
    };
    let mut gw = open_state(|| cfg.open(load_secret_key)).unwrap();
    gw.register_adapter(Arc::new(MockMeteredAdapter::new(fail_unknown_once)))
        .unwrap();
    gw
}
