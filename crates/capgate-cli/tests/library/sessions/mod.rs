mod change_review;
mod direct_submission;
mod modes;
mod offline_merge;
mod stored_sessions;

use crate::process::{open_state, run};
use capgate_crypto::{KeyPair, ValidatedEpoch, random_object_id, trust_digest};
use capgate_protocol::{
    CanonicalName, DelegationChain, Deployment, DomainId, EnforcementMode, ExecOutcome, HopBody,
    HopV2Ext, MAX_QUOTA_SLOTS, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, PolicyRecord, ProfileId,
    QuotaLimit, ReadSlice, ResourceScope, SCHEMA_VERSION_V2, SignedObject, SuiteId, TrustBundle,
    TrustEntry, TrustRole, TypedToolCall, to_hex,
};
use capgate_runtime::{
    AdapterExecOutcome, AdapterReconcileOutcome, AnchoredClock, EvaluatorBackend, Gateway,
    HostContainmentCapabilities, ResourceAdapter, RuntimeError, StateStore, WorkspaceExecutor,
    local_session::{
        FrozenCandidateManifest, LocalSessionLifecycle, LocalSessionStore,
        LocalWorkspaceRevisionAdapter, NAMESPACE_LOCAL_WORKSPACE_REVISION, OP_BIT_WORKSPACE_APPLY,
        ScrubbedEnvAllowlist, SessionChangesMode, SessionRunParams, WorkspaceRevisionCallPayload,
        WorkspaceRevisionCallSpec, WorkspaceTreeSnapshot, derive_local_workspace_revision_cost,
        run_bounded_subprocess_session, verify_session_mode_preflight,
        verify_session_mode_with_supervisor,
    },
};
use capgate_sdk::{
    AdapterCostVerifier, CustodyEpochInput, EnclaveBundleInput, GrantV2Params,
    MergeVerificationError, MissionAuthority, ReceiptBundle, SdkError, VerificationRequirements,
    attenuate_grant_v2, build_adapter_call_v2, init_custody_dir, mint_root_grant_v2,
    save_public_key, save_secret_key, sign_revoke_submission, sign_typed_action,
    verify_and_merge_enclaves,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nonce = to_hex(random_object_id().unwrap().as_bytes());
        let p = std::env::temp_dir().join(format!("cg-0023-{prefix}-{nonce}"));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        unlock_all(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn unlock_all(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(m) = fs::symlink_metadata(p) else {
        return;
    };
    if m.file_type().is_symlink() || !m.is_dir() {
        return;
    }
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
    if let Ok(rd) = fs::read_dir(p) {
        for item in rd.flatten() {
            unlock_all(&item.path());
        }
    }
}

fn capgate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_capgate")
}

fn run_cli_with_env(cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(capgate_bin());
    cmd.args(args).current_dir(cwd);
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    run(&mut cmd).expect("spawn capgate")
}

fn run_cli_json(cwd: &Path, args: &[&str]) -> Value {
    let out = run_cli_with_env(cwd, args, &[]);
    assert!(
        out.status.success(),
        "capgate {args:?} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON output")
}

fn run_cli_err(cwd: &Path, args: &[&str]) -> String {
    let out = run_cli_with_env(cwd, args, &[]);
    assert!(
        !out.status.success(),
        "expected capgate {args:?} to fail closed, but it succeeded:\nstdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn build_epoch(
    deployment: Deployment,
    epoch_num: u64,
    profile: ProfileId,
    mode: EnforcementMode,
    root_pub: capgate_protocol::EncodedKey,
    gw_pub: capgate_protocol::EncodedKey,
    (valid_from, valid_until): (u64, u64),
) -> ValidatedEpoch {
    let mut entries = vec![
        TrustEntry {
            role: TrustRole::Root,
            key: root_pub,
            valid_from,
            valid_until,
            revoked_at: 0,
        },
        TrustEntry {
            role: TrustRole::ReceiptSigner,
            key: gw_pub,
            valid_from,
            valid_until,
            revoked_at: 0,
        },
    ];
    entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
    let trust = TrustBundle {
        epoch: epoch_num,
        entries,
    };
    let policy = PolicyRecord {
        deployment,
        epoch: epoch_num,
        profile,
        mode,
        ttl_limit: 3600,
        skew: 30,
        schema: SCHEMA_VERSION_V2,
        trust_digest: trust_digest(profile.commitment_suite(), &trust),
        observation: None,
    };
    ValidatedEpoch::validate(policy, trust).unwrap()
}
