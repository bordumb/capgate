//! Bounded subprocess session runner (`capgate run`) and isolated frozen-candidate test runner
//! (`capgate session test`) with honest OS containment preflight, `Include \ {Excludes}` projection,
//! external `CAPGATE_SCRATCH_DIR` cleanup, and scrubbed environments (`Spec 0023 §3.1.1–3`).

use super::snapshot::{
    WorkspaceTreeSnapshot, create_private_dir_exact, unlock_tree_for_cleanup,
    write_regular_file_exact,
};
use super::store::{
    LocalSessionLifecycle, LocalSessionStore, LocalSessionView, SessionChangesMode,
    StoredSessionRecord, verify_worker_chain_live,
};
use crate::{RuntimeError, StateStore, random_object_id};
use capgate_crypto::{ValidatedEpoch, policy_digest};
use capgate_files::HostContainmentCapabilities;
use capgate_protocol::{
    CanonicalName, DelegationChain, EnforcementMode, ObjectId, ProfileId, to_hex,
};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Ephemeral directory removed unconditionally on teardown (`Drop`), unlocking any `0555` subtrees.
pub(crate) struct EphemeralDirGuard {
    path: PathBuf,
}

impl EphemeralDirGuard {
    pub(crate) fn create_unique(prefix: &str) -> Result<Self, RuntimeError> {
        let id = random_object_id()?;
        let path = std::env::temp_dir().join(format!("{prefix}-{}", to_hex(id.as_bytes())));
        create_private_dir_exact(&path, 0o700)?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralDirGuard {
    fn drop(&mut self) {
        unlock_tree_for_cleanup(&self.path);
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Validate requested session `EnforcementMode` against `epoch.policy().mode`, host OS
/// containment prerequisites, and whether an enforced kernel mount supervisor is actually attached
/// (`Spec 0000 §3`, `Spec 0023 §2`, `§3.1.1–2`).
///
/// Never claims `EnforcementMode::Enforced` on an unmounted projected staging directory, and never
/// silently downgrades `Enforced` to `Cooperative`.
pub fn verify_session_mode_preflight(
    requested_mode: Option<EnforcementMode>,
    policy_mode: EnforcementMode,
    caps: &HostContainmentCapabilities,
) -> Result<EnforcementMode, RuntimeError> {
    verify_session_mode_with_supervisor(requested_mode, policy_mode, caps, false)
}

/// Validate session mode when `enforced_supervisor_attached` indicates whether a real Linux kernel
/// FUSE + `openat2` + `seccomp_unotify` mount supervisor mediates the subprocess.
pub fn verify_session_mode_with_supervisor(
    requested_mode: Option<EnforcementMode>,
    policy_mode: EnforcementMode,
    caps: &HostContainmentCapabilities,
    enforced_supervisor_attached: bool,
) -> Result<EnforcementMode, RuntimeError> {
    if !caps.unprivileged_caller() {
        return Err(RuntimeError::Filesystem(
            "refusing to run session as root (UID 0); use an unprivileged user".into(),
        ));
    }
    let effective = requested_mode.unwrap_or(policy_mode);
    if effective != policy_mode {
        return Err(RuntimeError::Conflict(
            "requested --mode disagrees with pinned Policy.mode; refusing silent mode downgrade or mismatch",
        ));
    }
    if effective == EnforcementMode::Enforced {
        if !caps.enforced_ready() {
            let missing = caps.missing_enforced_prerequisites().join(", ");
            return Err(RuntimeError::Filesystem(format!(
                "enforced session containment unavailable on host '{}' (missing: {missing}); refusing silent fallback to cooperative mode",
                caps.os()
            )));
        }
        if !enforced_supervisor_attached {
            return Err(RuntimeError::Conflict(
                "enforced kernel mount supervisor is not attached; refusing to claim EnforcementMode::Enforced on a projected directory or silently downgrade to cooperative mode",
            ));
        }
    }
    Ok(effective)
}

/// Explicit allowlisted environment variables injected into a scrubbed subprocess (`Spec 0023 §3.1.2`).
#[derive(Debug, Clone)]
pub struct ScrubbedEnvAllowlist {
    path: String,
    lang: String,
    lc_all: String,
    term: String,
    git_ceiling: Option<String>,
}

impl ScrubbedEnvAllowlist {
    pub fn new(path: String, lang: String, lc_all: String, term: String) -> Self {
        Self {
            path: sanitize_search_path(&path),
            lang: sanitize_token(lang, "C.UTF-8"),
            lc_all: sanitize_token(lc_all, "C.UTF-8"),
            term: sanitize_token(term, "dumb"),
            git_ceiling: None,
        }
    }

    pub fn with_git_ceiling(mut self, raw: String) -> Self {
        let cleaned: Vec<&str> = raw
            .split(':')
            .filter(|seg| seg.starts_with('/') && !seg.contains(".."))
            .collect();
        self.git_ceiling = (!cleaned.is_empty()).then(|| cleaned.join(":"));
        self
    }

    /// Build the canonical scrubbed `(key, value)` environment variable set for a session child
    /// (`Spec 0023 §3.1.2`, `Spec 0026 §3.1.2`).
    pub fn scrubbed_env_pairs(
        &self,
        session_id: ObjectId,
        scratch_root: &Path,
        home_dir: &Path,
        tmp_dir: &Path,
    ) -> Vec<(&'static str, String)> {
        vec![
            ("PATH", self.path.clone()),
            ("LANG", self.lang.clone()),
            ("LC_ALL", self.lc_all.clone()),
            ("TERM", self.term.clone()),
            ("CAPGATE_SCRATCH_DIR", scratch_root.display().to_string()),
            ("CAPGATE_SESSION_ID", to_hex(session_id.as_bytes())),
            ("HOME", home_dir.display().to_string()),
            ("TMPDIR", tmp_dir.display().to_string()),
            ("CARGO_NET_OFFLINE", "true".to_owned()),
            ("PIP_NO_INDEX", "1".to_owned()),
            ("NPM_CONFIG_OFFLINE", "true".to_owned()),
            ("GIT_CONFIG_NOSYSTEM", "1".to_owned()),
            ("HTTP_PROXY", "http://127.0.0.1:0".to_owned()),
            ("HTTPS_PROXY", "http://127.0.0.1:0".to_owned()),
        ]
    }
}

fn sanitize_search_path(raw: &str) -> String {
    let cleaned: Vec<&str> = raw
        .split(':')
        .filter(|seg| seg.starts_with('/') && !seg.contains(".."))
        .collect();
    if cleaned.is_empty() {
        "/usr/bin:/bin".to_owned()
    } else {
        cleaned.join(":")
    }
}

impl Default for ScrubbedEnvAllowlist {
    fn default() -> Self {
        Self::new(
            "/usr/bin:/bin".to_owned(),
            "C.UTF-8".to_owned(),
            "C.UTF-8".to_owned(),
            "dumb".to_owned(),
        )
    }
}

fn sanitize_token(val: String, fallback: &str) -> String {
    if !val.is_empty() && val.len() <= 64 && val.bytes().all(|b| b.is_ascii_graphic()) {
        val
    } else {
        fallback.to_owned()
    }
}

/// Parameters for `capgate run` (`Spec 0023 §3.1.2`).
pub struct SessionRunParams<'a> {
    pub workspace_name: CanonicalName,
    pub requested_mode: Option<EnforcementMode>,
    pub changes: SessionChangesMode,
    pub session_id: Option<ObjectId>,
    pub worker_chain_bytes: &'a [u8],
    pub epoch: &'a ValidatedEpoch,
    pub live_state: Option<&'a StateStore>,
    pub host_caps: &'a HostContainmentCapabilities,
    pub env_allowlist: &'a ScrubbedEnvAllowlist,
    pub now: u64,
    pub command: &'a [String],
}

/// Initialize the built-in `--demo` fixture workspace (`src/auth/login.rs` + `src/private.rs`)
/// inside `store` if not yet initialized (`Spec 0005 §1`, `Spec 0023 §3.1.2`).
pub fn ensure_demo_workspace_initialized(
    store: &LocalSessionStore,
    profile: ProfileId,
) -> Result<CanonicalName, RuntimeError> {
    let demo_name = CanonicalName::parse("demo")?;
    if store.workspace_exists(&demo_name) {
        return Ok(demo_name);
    }
    let seed = EphemeralDirGuard::create_unique("cg-demo-seed")?;
    create_private_dir_exact(&seed.path().join("src"), 0o755)?;
    create_private_dir_exact(&seed.path().join("src/auth"), 0o755)?;
    write_regular_file_exact(
        &seed.path().join("src/auth/login.rs"),
        b"pub fn login() {}\n",
        0o644,
    )?;
    write_regular_file_exact(
        &seed.path().join("src/private.rs"),
        b"const PRIVATE_KEY: &str = \"do-not-disclose\";\n",
        0o644,
    )?;
    let _ = store.init_workspace(&demo_name, seed.path(), profile)?;
    Ok(demo_name)
}

/// Execute a bounded subprocess inside an isolated `Include \ {Excludes}` projected view with an
/// external auto-cleaned `CAPGATE_SCRATCH_DIR` and scrubbed environment (`Spec 0023 §3.1.2`).
pub fn run_bounded_subprocess_session(
    store: &LocalSessionStore,
    params: SessionRunParams<'_>,
) -> Result<LocalSessionView, RuntimeError> {
    if params.command.is_empty() {
        return Err(RuntimeError::Filesystem(
            "capgate run requires a command after '--'".into(),
        ));
    }
    let mode = verify_session_mode_preflight(
        params.requested_mode,
        params.epoch.policy().mode,
        params.host_caps,
    )?;
    let (session_id, view_dir, projected) = prepare_session_view(store, &params, mode)?;
    let exit_code =
        spawn_scrubbed_in_view(&view_dir, session_id, params.env_allowlist, params.command)?;
    if params.changes == SessionChangesMode::ReadOnly
        && WorkspaceTreeSnapshot::scan_dir(&view_dir, false)? != projected
    {
        return Err(RuntimeError::Filesystem(
            "read-only session view drifted unexpectedly during execution".into(),
        ));
    }
    let _guard = store.lock_exclusive()?;
    let mut rec = store.read_session_record(session_id)?;
    rec.cmd_exit_code = Some(exit_code);
    store.save_session_record(&rec)?;
    Ok(rec.to_view())
}

fn prepare_session_view(
    store: &LocalSessionStore,
    params: &SessionRunParams<'_>,
    mode: EnforcementMode,
) -> Result<(ObjectId, PathBuf, WorkspaceTreeSnapshot), RuntimeError> {
    let _guard = store.lock_exclusive()?;
    store.ensure_workspace_mount_clean(&params.workspace_name)?;
    let require_write = params.changes == SessionChangesMode::Review;
    let (include, excludes) = verify_worker_chain_live(
        params.worker_chain_bytes,
        params.epoch,
        params.live_state,
        params.now,
        require_write,
    )?;
    let chain = DelegationChain::decode_exact(params.worker_chain_bytes)?;
    let leaf_pub = chain
        .hops()
        .last()
        .ok_or(RuntimeError::Conflict("empty worker chain"))?
        .body()
        .child
        .clone();
    let (head, base_snap, _) =
        store.load_workspace_head(&params.workspace_name, params.epoch.policy().profile)?;
    let session_id = match params.session_id {
        Some(id) => id,
        None => random_object_id()?,
    };
    let sdir = store.session_dir(session_id);
    if sdir.exists() || std::fs::symlink_metadata(&sdir).is_ok() {
        return Err(RuntimeError::Conflict(
            "session_id already exists in session store",
        ));
    }
    create_private_dir_exact(&sdir, 0o700)?;
    let view_dir = sdir.join("view");
    let projected = base_snap.project_authorized(&include, &excludes);
    projected.materialize_to(&view_dir, !require_write)?;
    let rec = build_initial_session_record(session_id, &head, mode, leaf_pub, params);
    store.save_session_record(&rec)?;
    Ok((session_id, view_dir, projected))
}

fn build_initial_session_record(
    session_id: ObjectId,
    head: &super::store::WorkspaceHeadView,
    mode: EnforcementMode,
    worker_leaf_pub: capgate_protocol::EncodedKey,
    params: &SessionRunParams<'_>,
) -> StoredSessionRecord {
    StoredSessionRecord {
        session_id,
        workspace_name: params.workspace_name.clone(),
        base_revision: head.revision(),
        base_effect_digest: *head.effect_digest(),
        mode,
        changes: params.changes,
        status: LocalSessionLifecycle::Active,
        worker_leaf_pub,
        worker_chain_bytes: params.worker_chain_bytes.to_vec(),
        policy_digest: *policy_digest(params.epoch.policy()).as_bytes(),
        bound_state_deployment: params
            .live_state
            .map(|_| params.epoch.policy().deployment.clone()),
        cmd_exit_code: None,
        review_id: None,
        candidate_sha512: None,
        last_test_exit_code: None,
        published_revision: None,
        decision_receipt_id: None,
    }
}

/// Run an isolated operator check command against a disposable clone of a `Frozen` candidate
/// without mutating the frozen candidate or auto-publishing (`Spec 0023 §3.1.3`).
pub fn test_frozen_candidate(
    store: &LocalSessionStore,
    session_id: ObjectId,
    env_allowlist: &ScrubbedEnvAllowlist,
    command: &[String],
) -> Result<(LocalSessionView, i32), RuntimeError> {
    if command.is_empty() {
        return Err(RuntimeError::Filesystem(
            "capgate session test requires a command after '--'".into(),
        ));
    }
    let rec = store.read_session_record(session_id)?;
    if rec.status != LocalSessionLifecycle::Frozen {
        return Err(RuntimeError::Conflict(
            "session must be frozen before running isolated candidate tests",
        ));
    }
    let (manifest_before, candidate_snap, cand_raw_before) = store.verify_frozen_artifacts(&rec)?;
    let clone_guard = EphemeralDirGuard::create_unique("cg-test-clone")?;
    let clone_tree = clone_guard.path().join("workspace");
    candidate_snap.materialize_to(&clone_tree, false)?;
    let exit_code = spawn_scrubbed_in_view(&clone_tree, session_id, env_allowlist, command)?;
    drop(clone_guard);
    let (manifest_after, _, cand_raw_after) = store.verify_frozen_artifacts(&rec)?;
    if manifest_before != manifest_after || cand_raw_before != cand_raw_after {
        return Err(RuntimeError::Filesystem(
            "frozen candidate bytes changed during isolated test execution".into(),
        ));
    }
    let _guard = store.lock_exclusive()?;
    let mut latest = store.read_session_record(session_id)?;
    latest.last_test_exit_code = Some(exit_code);
    store.save_session_record(&latest)?;
    Ok((latest.to_view(), exit_code))
}

const COOP_GIT_SHIM_SCRIPT: &[u8] = b"#!/bin/sh\n\
if [ -e .git ]; then\n\
    exec /usr/bin/git \"$@\"\n\
fi\n\
echo \"capgate: refusing 'git': .git is outside the allowed folder in this protected session.\" >&2\n\
echo \"next: inspect and apply staged changes from the host with 'capgate review'.\" >&2\n\
exit 126\n";

fn git_ceiling_dirs(working_dir: &Path, caller_ceiling: Option<&str>) -> Option<String> {
    let mut ceilings: Vec<String> = Vec::new();
    if let Ok(real) = working_dir.canonicalize()
        && let Some(parent) = real.parent()
    {
        ceilings.push(parent.display().to_string());
    }
    if let Some(parent) = working_dir.parent() {
        let raw = parent.display().to_string();
        if !ceilings.contains(&raw) {
            ceilings.push(raw);
        }
    }
    if let Some(existing) = caller_ceiling {
        for entry in existing.split(':').filter(|s| !s.is_empty()) {
            if !ceilings.iter().any(|c| c == entry) {
                ceilings.push(entry.to_owned());
            }
        }
    }
    (!ceilings.is_empty()).then(|| ceilings.join(":"))
}

fn spawn_scrubbed_in_view(
    working_dir: &Path,
    session_id: ObjectId,
    allowlist: &ScrubbedEnvAllowlist,
    command: &[String],
) -> Result<i32, RuntimeError> {
    let scratch = EphemeralDirGuard::create_unique("cg-scratch")?;
    let home_dir = scratch.path().join("home");
    let tmp_dir = scratch.path().join("tmp");
    create_private_dir_exact(&home_dir, 0o700)?;
    create_private_dir_exact(&tmp_dir, 0o700)?;
    let install_git_shim = !working_dir.join(".git").exists();
    let shim_bin_dir = scratch.path().join("bin");
    let shim_git = shim_bin_dir.join("git");
    if install_git_shim {
        create_private_dir_exact(&shim_bin_dir, 0o755)?;
        write_regular_file_exact(&shim_git, COOP_GIT_SHIM_SCRIPT, 0o555)?;
    }
    let exec_prog =
        if install_git_shim && matches!(command[0].as_str(), "git" | "/usr/bin/git" | "/bin/git") {
            shim_git.as_os_str()
        } else {
            std::ffi::OsStr::new(&command[0])
        };
    let mut cmd = Command::new(exec_prog);
    cmd.args(&command[1..]).current_dir(working_dir).env_clear();
    for (k, v) in allowlist.scrubbed_env_pairs(session_id, scratch.path(), &home_dir, &tmp_dir) {
        if k == "PATH" && install_git_shim {
            cmd.env(k, format!("{}:{v}", shim_bin_dir.display()));
        } else {
            cmd.env(k, v);
        }
    }
    if let Some(ceiling) = git_ceiling_dirs(working_dir, allowlist.git_ceiling.as_deref()) {
        cmd.env("GIT_CEILING_DIRECTORIES", ceiling);
    }
    let status = cmd.status().map_err(|e| {
        RuntimeError::Filesystem(format!("failed to execute '{}': {e}", command[0]))
    })?;
    Ok(status.code().unwrap_or(128))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooperative_git_ceiling_blocks_parent_repo_walk_and_refuses_missing_git() {
        let outer = EphemeralDirGuard::create_unique("cg-git-ceil").expect("outer");
        create_private_dir_exact(&outer.path().join(".git"), 0o700).expect("outer git");
        let view = outer.path().join("view");
        create_private_dir_exact(&view, 0o700).expect("view");
        let allowlist = ScrubbedEnvAllowlist::default().with_git_ceiling("/opt/extra".into());
        let ceiling =
            git_ceiling_dirs(&view, allowlist.git_ceiling.as_deref()).expect("ceiling set");
        let real_outer = outer.path().canonicalize().expect("canon outer");
        assert!(
            ceiling
                .split(':')
                .any(|d| d == real_outer.to_string_lossy())
        );
        assert!(ceiling.split(':').any(|d| d == "/opt/extra"));
        let code = spawn_scrubbed_in_view(
            &view,
            ObjectId::from_bytes([7u8; 16]).expect("id"),
            &allowlist,
            &["git".into(), "status".into()],
        )
        .expect("spawn");
        assert_eq!(code, 126);
    }
}
