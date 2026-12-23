//! Durable single-host managed workspace & session store (`Spec 0007`, `Spec 0023 §3.1`).

use super::manifest::FrozenCandidateManifest;
use super::snapshot::{
    MAX_SNAPSHOT_TOTAL_BYTES, WorkspaceTreeSnapshot, create_private_dir_exact, io_err,
    lock_tree_read_only_in_place, unlock_tree_for_cleanup,
};
use crate::{RuntimeError, StateBackend, StateStore, random_object_id};
use capgate_crypto::{ValidatedEpoch, compute_effect_digest, policy_digest};
use capgate_files::{
    MAX_INPUT_BYTES, lock_private_file_exclusive, open_regular, read_bounded, sync_parent_dir,
};
use capgate_protocol::{
    CallOperation, CanonicalName, DelegationChain, Deployment, EncodedKey, EnforcementMode,
    NAMESPACE_FILESYSTEM, ObjectId, ProfileId, Reader, ResourceScope, Writer, to_hex,
};
use sha2::{Digest, Sha512};
use std::io::Write;
use std::path::{Path, PathBuf};

const HEAD_MAGIC: &[u8; 6] = b"CGWH\x02\0";
const SESSION_MAGIC: &[u8; 6] = b"CGSM\x02\0";
const LEDGER_MAGIC: &[u8; 6] = b"CGWL\x01\0";
const MAX_COMMITTED_HEAD_KEYS: usize = 65_536;
/// Maximum serialized `.snap` artifact size (256 MiB content budget + 32 MiB framing headroom).
const MAX_SNAPSHOT_ARTIFACT_BYTES: u64 = MAX_SNAPSHOT_TOTAL_BYTES + (32 * 1024 * 1024);
pub(crate) type CommittedHeadKeys = Vec<(u64, [u8; 32])>;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionChangesMode {
    ReadOnly = 1,
    Review = 2,
}

impl SessionChangesMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::Review => "review",
        }
    }

    pub(crate) const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ReadOnly),
            2 => Some(Self::Review),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalSessionLifecycle {
    Active = 1,
    Frozen = 2,
    Applied = 3,
    Discarded = 4,
}

impl LocalSessionLifecycle {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Frozen => "frozen",
            Self::Applied => "applied",
            Self::Discarded => "discarded",
        }
    }

    pub(crate) const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Active),
            2 => Some(Self::Frozen),
            3 => Some(Self::Applied),
            4 => Some(Self::Discarded),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceHeadView {
    workspace_name: CanonicalName,
    revision: u64,
    snapshot_sha512: [u8; 64],
    effect_digest: [u8; 64],
    snapshot_path: PathBuf,
    tree_path: PathBuf,
}

impl WorkspaceHeadView {
    pub const fn workspace_name(&self) -> &CanonicalName {
        &self.workspace_name
    }
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    pub const fn snapshot_sha512(&self) -> &[u8; 64] {
        &self.snapshot_sha512
    }
    pub const fn effect_digest(&self) -> &[u8; 64] {
        &self.effect_digest
    }
    pub fn snapshot_path(&self) -> &Path {
        &self.snapshot_path
    }
    pub fn tree_path(&self) -> &Path {
        &self.tree_path
    }
}

/// Where the edits of a session are (`Spec 0039 §2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEdits {
    /// This store holds everything the session changed, or the session cannot change anything.
    Saved,
    /// The session is still running and has not handed its edits over.
    HeldByRunningSession,
    /// The supervisor stopped before it could save them.
    Lost,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSessionView {
    session_id: ObjectId,
    workspace_name: CanonicalName,
    base_revision: u64,
    base_effect_digest: [u8; 64],
    mode: EnforcementMode,
    changes: SessionChangesMode,
    status: LocalSessionLifecycle,
    worker_leaf_pub: EncodedKey,
    cmd_exit_code: Option<i32>,
    review_id: Option<ObjectId>,
    candidate_sha512: Option<[u8; 64]>,
    last_test_exit_code: Option<i32>,
    published_revision: Option<u64>,
    decision_receipt_id: Option<ObjectId>,
}

impl LocalSessionView {
    pub const fn session_id(&self) -> ObjectId {
        self.session_id
    }
    pub const fn workspace_name(&self) -> &CanonicalName {
        &self.workspace_name
    }
    pub const fn base_revision(&self) -> u64 {
        self.base_revision
    }
    pub const fn base_effect_digest(&self) -> &[u8; 64] {
        &self.base_effect_digest
    }
    pub const fn mode(&self) -> EnforcementMode {
        self.mode
    }
    pub const fn changes(&self) -> SessionChangesMode {
        self.changes
    }
    pub const fn status(&self) -> LocalSessionLifecycle {
        self.status
    }
    pub const fn worker_leaf_pub(&self) -> &EncodedKey {
        &self.worker_leaf_pub
    }
    pub const fn cmd_exit_code(&self) -> Option<i32> {
        self.cmd_exit_code
    }
    pub const fn review_id(&self) -> Option<ObjectId> {
        self.review_id
    }
    pub const fn candidate_sha512(&self) -> Option<&[u8; 64]> {
        self.candidate_sha512.as_ref()
    }
    pub const fn last_test_exit_code(&self) -> Option<i32> {
        self.last_test_exit_code
    }
    pub const fn published_revision(&self) -> Option<u64> {
        self.published_revision
    }
    pub const fn decision_receipt_id(&self) -> Option<ObjectId> {
        self.decision_receipt_id
    }
}

#[derive(Debug, Clone)]
pub(crate) struct StoredSessionRecord {
    pub session_id: ObjectId,
    pub workspace_name: CanonicalName,
    pub base_revision: u64,
    pub base_effect_digest: [u8; 64],
    pub mode: EnforcementMode,
    pub changes: SessionChangesMode,
    pub status: LocalSessionLifecycle,
    pub worker_leaf_pub: EncodedKey,
    pub worker_chain_bytes: Vec<u8>,
    pub policy_digest: [u8; 64],
    pub bound_state_deployment: Option<Deployment>,
    pub cmd_exit_code: Option<i32>,
    pub review_id: Option<ObjectId>,
    pub candidate_sha512: Option<[u8; 64]>,
    pub last_test_exit_code: Option<i32>,
    pub published_revision: Option<u64>,
    pub decision_receipt_id: Option<ObjectId>,
}

impl StoredSessionRecord {
    pub(crate) fn to_view(&self) -> LocalSessionView {
        LocalSessionView {
            session_id: self.session_id,
            workspace_name: self.workspace_name.clone(),
            base_revision: self.base_revision,
            base_effect_digest: self.base_effect_digest,
            mode: self.mode,
            changes: self.changes,
            status: self.status,
            worker_leaf_pub: self.worker_leaf_pub.clone(),
            cmd_exit_code: self.cmd_exit_code,
            review_id: self.review_id,
            candidate_sha512: self.candidate_sha512,
            last_test_exit_code: self.last_test_exit_code,
            published_revision: self.published_revision,
            decision_receipt_id: self.decision_receipt_id,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct LedgerDecisionRecord {
    pub op_bit: u8,
    pub session_id: ObjectId,
    pub review_id: ObjectId,
    pub resulting_revision: u64,
    pub effect_digest: [u8; 64],
    pub output_bytes: Vec<u8>,
}

const CONTROL_ENDPOINT_FILE: &str = "ctl_path";
const GATEWAY_ENDPOINT_FILE: &str = "gateway_path";
const CONNECTION_GRANT_FILE: &str = "connection.cap";
const REVIEW_NOTICES_FILE: &str = "review-notices.txt";

#[derive(Debug, Clone)]
pub struct LocalSessionStore {
    root: PathBuf,
}

/// Inputs for registering an active `EnforcementMode::Enforced` FUSE session (`Spec 0026 §3.1`).
pub struct PrepareEnforcedParams<'a> {
    pub workspace_name: &'a CanonicalName,
    pub changes: SessionChangesMode,
    pub session_id: Option<ObjectId>,
    pub worker_chain_bytes: &'a [u8],
    pub epoch: &'a ValidatedEpoch,
    pub live_state: Option<&'a StateStore>,
    pub bound_state_deployment: Option<Deployment>,
    pub control_socket_path: &'a Path,
    pub now: u64,
}

/// Validated metadata and initial workspace snapshot for a live `Enforced` session.
pub struct PreparedEnforcedSession {
    pub session_id: ObjectId,
    pub head: WorkspaceHeadView,
    pub base_snapshot: WorkspaceTreeSnapshot,
    pub primary_include: ResourceScope,
    pub primary_excludes: Vec<ResourceScope>,
    pub view_dir: PathBuf,
}

impl LocalSessionStore {
    pub fn open_or_init(dir: &Path) -> Result<Self, RuntimeError> {
        ensure_private_dir(dir)?;
        ensure_private_dir(&dir.join("workspaces"))?;
        ensure_private_dir(&dir.join("sessions"))?;
        Ok(Self {
            root: dir.to_path_buf(),
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root
    }

    pub(crate) fn lock_exclusive(&self) -> Result<std::fs::File, RuntimeError> {
        lock_private_file_exclusive(&self.root.join("store.lock"))
            .map_err(|e| RuntimeError::Filesystem(format!("lock session store: {e}")))
    }

    pub fn revision_snapshot_path(&self, workspace: &CanonicalName, revision: u64) -> PathBuf {
        self.workspace_dir(workspace)
            .join("revisions")
            .join(format!("rev_{revision}.snap"))
    }

    pub(crate) fn revision_tree_path(&self, workspace: &CanonicalName, revision: u64) -> PathBuf {
        self.workspace_dir(workspace)
            .join("revisions")
            .join(format!("rev_{revision}_tree"))
    }

    pub(crate) fn workspace_dir(&self, workspace: &CanonicalName) -> PathBuf {
        self.root.join("workspaces").join(workspace.as_str())
    }

    pub(crate) fn session_dir(&self, session_id: ObjectId) -> PathBuf {
        self.root
            .join("sessions")
            .join(to_hex(session_id.as_bytes()))
    }

    pub fn init_workspace(
        &self,
        name: &CanonicalName,
        source_dir: &Path,
        profile: ProfileId,
    ) -> Result<WorkspaceHeadView, RuntimeError> {
        let snapshot = WorkspaceTreeSnapshot::scan_dir(source_dir, false)?;
        self.init_workspace_from_snapshot(name, &snapshot, profile)
    }

    pub fn init_workspace_from_snapshot(
        &self,
        name: &CanonicalName,
        snapshot: &WorkspaceTreeSnapshot,
        profile: ProfileId,
    ) -> Result<WorkspaceHeadView, RuntimeError> {
        let _guard = self.lock_exclusive()?;
        let ws_dir = self.workspace_dir(name);
        if ws_dir.exists() || std::fs::symlink_metadata(&ws_dir).is_ok() {
            return Err(RuntimeError::Conflict(
                "managed workspace already exists in session store",
            ));
        }
        let snap_bytes = snapshot.encode_canonical();
        let snap_sha512: [u8; 64] = Sha512::digest(&snap_bytes).into();
        let eff = *compute_effect_digest(profile, &snap_bytes).as_bytes();
        create_private_dir_exact(&ws_dir, 0o700)?;
        create_private_dir_exact(&ws_dir.join("revisions"), 0o700)?;
        create_private_dir_exact(&ws_dir.join("ledger"), 0o700)?;
        let snap_path = self.revision_snapshot_path(name, 1);
        let tree_path = self.revision_tree_path(name, 1);
        write_atomic_private(&snap_path, &snap_bytes)?;
        snapshot.materialize_to(&tree_path, false)?;
        self.write_head_atomic(name, 1, &snap_sha512, &[])?;
        Ok(WorkspaceHeadView {
            workspace_name: name.clone(),
            revision: 1,
            snapshot_sha512: snap_sha512,
            effect_digest: eff,
            snapshot_path: snap_path,
            tree_path,
        })
    }

    pub fn workspace_exists(&self, name: &CanonicalName) -> bool {
        self.workspace_dir(name).join("head.bin").is_file()
    }

    pub fn ensure_workspace_mount_clean(&self, name: &CanonicalName) -> Result<(), RuntimeError> {
        let marker = self.workspace_dir(name).join("degraded_mount.flag");
        if marker.exists() || std::fs::symlink_metadata(&marker).is_ok() {
            return Err(RuntimeError::Filesystem(format!(
                "workspace '{}' had a busy FUSE MNT_DETACH fallback; refusing reuse until clean",
                name.as_str()
            )));
        }
        Ok(())
    }

    pub fn prepare_enforced_session(
        &self,
        params: PrepareEnforcedParams<'_>,
    ) -> Result<PreparedEnforcedSession, RuntimeError> {
        if params.epoch.policy().mode != EnforcementMode::Enforced {
            return Err(RuntimeError::Conflict(
                "prepare_enforced_session requires Policy.mode == Enforced",
            ));
        }
        let _guard = self.lock_exclusive()?;
        self.ensure_workspace_mount_clean(params.workspace_name)?;
        let require_write = params.changes == SessionChangesMode::Review;
        let (include, excludes) = verify_worker_chain_live(
            params.worker_chain_bytes,
            params.epoch,
            params.live_state,
            params.now,
            require_write,
        )?;
        let (session_id, head, base_snap, view_dir) =
            self.persist_initial_enforced_record(&params, &include, &excludes)?;
        Ok(PreparedEnforcedSession {
            session_id,
            head,
            base_snapshot: base_snap,
            primary_include: include,
            primary_excludes: excludes,
            view_dir,
        })
    }

    fn persist_initial_enforced_record(
        &self,
        params: &PrepareEnforcedParams<'_>,
        include: &ResourceScope,
        excludes: &[ResourceScope],
    ) -> Result<(ObjectId, WorkspaceHeadView, WorkspaceTreeSnapshot, PathBuf), RuntimeError> {
        let chain = DelegationChain::decode_exact(params.worker_chain_bytes)?;
        let leaf_pub = chain
            .hops()
            .last()
            .ok_or(RuntimeError::Conflict("empty worker chain"))?
            .body()
            .child
            .clone();
        let (head, base_snap, _) =
            self.load_workspace_head(params.workspace_name, params.epoch.policy().profile)?;
        let session_id = match params.session_id {
            Some(id) => id,
            None => random_object_id()?,
        };
        let sdir = self.session_dir(session_id);
        if sdir.exists() || std::fs::symlink_metadata(&sdir).is_ok() {
            return Err(RuntimeError::Conflict(
                "session_id already exists in session store",
            ));
        }
        create_private_dir_exact(&sdir, 0o700)?;
        let view_dir = sdir.join("view");
        if params.changes == SessionChangesMode::Review {
            base_snap
                .project_authorized(include, excludes)
                .materialize_to(&view_dir, false)?;
        }
        let rec = StoredSessionRecord {
            session_id,
            workspace_name: params.workspace_name.clone(),
            base_revision: head.revision(),
            base_effect_digest: *head.effect_digest(),
            mode: EnforcementMode::Enforced,
            changes: params.changes,
            status: LocalSessionLifecycle::Active,
            worker_leaf_pub: leaf_pub,
            worker_chain_bytes: params.worker_chain_bytes.to_vec(),
            policy_digest: *policy_digest(params.epoch.policy()).as_bytes(),
            bound_state_deployment: params.bound_state_deployment.clone(),
            cmd_exit_code: None,
            review_id: None,
            candidate_sha512: None,
            last_test_exit_code: None,
            published_revision: None,
            decision_receipt_id: None,
        };
        self.save_session_record(&rec)?;
        let ctl_str = params
            .control_socket_path
            .to_str()
            .ok_or_else(|| RuntimeError::Filesystem("non-UTF-8 control socket path".into()))?;
        write_atomic_private(&sdir.join(CONTROL_ENDPOINT_FILE), ctl_str.as_bytes())?;
        Ok((session_id, head, base_snap, view_dir))
    }

    /// Report whether a session's edits reached this store. An enforced session keeps them in the
    /// supervisor's memory until it ends, so a killed supervisor takes them with it.
    pub fn session_edits(&self, session_id: ObjectId) -> Result<SessionEdits, RuntimeError> {
        // Ending a session saves its edits and exit code under this lock.
        let _guard = self.lock_exclusive()?;
        self.locate_edits(&self.read_session_record(session_id)?)
    }

    fn locate_edits(&self, rec: &StoredSessionRecord) -> Result<SessionEdits, RuntimeError> {
        if rec.mode != EnforcementMode::Enforced
            || rec.changes != SessionChangesMode::Review
            || rec.status != LocalSessionLifecycle::Active
            || rec.cmd_exit_code.is_some()
        {
            return Ok(SessionEdits::Saved);
        }
        let running = self
            .read_live_endpoint(rec.session_id, CONTROL_ENDPOINT_FILE)?
            .is_some_and(|socket| std::os::unix::net::UnixStream::connect(socket).is_ok());
        Ok(if running {
            SessionEdits::HeldByRunningSession
        } else {
            SessionEdits::Lost
        })
    }

    pub fn read_active_enforced_control_socket(
        &self,
        session_id: ObjectId,
    ) -> Result<Option<PathBuf>, RuntimeError> {
        self.read_live_endpoint(session_id, CONTROL_ENDPOINT_FILE)
    }

    /// Record the private gateway socket that owns the deployment state while this session runs.
    pub fn publish_session_gateway_socket(
        &self,
        session_id: ObjectId,
        socket_path: &Path,
    ) -> Result<(), RuntimeError> {
        let raw = socket_path
            .to_str()
            .ok_or_else(|| RuntimeError::Filesystem("non-UTF-8 gateway socket path".into()))?;
        write_atomic_private(
            &self.session_dir(session_id).join(GATEWAY_ENDPOINT_FILE),
            raw.as_bytes(),
        )
    }

    /// Gateway sockets published by running sessions. A crashed session can leave a stale entry,
    /// so callers must authenticate the gateway before trusting one.
    pub fn list_session_gateway_sockets(&self) -> Result<Vec<PathBuf>, RuntimeError> {
        let mut sockets = Vec::new();
        for view in self.list_sessions()? {
            sockets.extend(self.read_live_endpoint(view.session_id(), GATEWAY_ENDPOINT_FILE)?);
        }
        Ok(sockets)
    }

    fn read_live_endpoint(
        &self,
        session_id: ObjectId,
        name: &str,
    ) -> Result<Option<PathBuf>, RuntimeError> {
        let file = self.session_dir(session_id).join(name);
        match open_regular(&file) {
            Ok(file) => {
                let raw = read_bounded(file, 4096)
                    .map_err(|e| RuntimeError::Filesystem(e.to_string()))?;
                let s = core::str::from_utf8(&raw)
                    .map_err(|_| RuntimeError::Filesystem(format!("corrupt {name} UTF-8")))?;
                Ok(Some(PathBuf::from(s)))
            }
            Err(capgate_files::InputError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(None)
            }
            Err(e) => Err(RuntimeError::Filesystem(e.to_string())),
        }
    }

    pub fn sync_enforced_review_overlay(
        &self,
        session_id: ObjectId,
        staged: &WorkspaceTreeSnapshot,
    ) -> Result<(), RuntimeError> {
        self.sync_enforced_review_overlay_with_base(session_id, staged, None)
    }

    pub fn sync_enforced_review_overlay_with_base(
        &self,
        session_id: ObjectId,
        staged: &WorkspaceTreeSnapshot,
        delta_base: Option<(&WorkspaceTreeSnapshot, ProfileId)>,
    ) -> Result<(), RuntimeError> {
        let _guard = self.lock_exclusive()?;
        if let Some((base_snap, profile)) = delta_base {
            let mut rec = self.read_session_record(session_id)?;
            if rec.status == LocalSessionLifecycle::Active {
                self.replace_single_session_base_snapshot(&mut rec, base_snap, profile)?;
                self.save_session_record(&rec)?;
            }
        }
        let view_dir = self.session_dir(session_id).join("view");
        staged.replace_materialized_dir(&view_dir, false)
    }

    pub fn finish_enforced_session(
        &self,
        session_id: ObjectId,
        final_overlay: Option<&WorkspaceTreeSnapshot>,
        exit_code: i32,
        degraded_detach: bool,
    ) -> Result<LocalSessionView, RuntimeError> {
        self.finish_enforced_session_with_base(
            session_id,
            final_overlay,
            None,
            exit_code,
            degraded_detach,
        )
    }

    pub fn finish_enforced_session_with_base(
        &self,
        session_id: ObjectId,
        final_overlay: Option<&WorkspaceTreeSnapshot>,
        delta_base: Option<(&WorkspaceTreeSnapshot, ProfileId)>,
        exit_code: i32,
        degraded_detach: bool,
    ) -> Result<LocalSessionView, RuntimeError> {
        let _guard = self.lock_exclusive()?;
        let sdir = self.session_dir(session_id);
        for name in [CONTROL_ENDPOINT_FILE, GATEWAY_ENDPOINT_FILE] {
            let endpoint = sdir.join(name);
            match std::fs::remove_file(&endpoint) {
                Ok(()) => {
                    let _ = sync_parent_dir(&endpoint);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io_err(e)),
            }
        }
        let mut rec = self.read_session_record(session_id)?;
        if degraded_detach {
            let marker = self
                .workspace_dir(&rec.workspace_name)
                .join("degraded_mount.flag");
            write_atomic_private(&marker, b"MNT_DETACH\n")?;
        }
        if rec.status == LocalSessionLifecycle::Active
            && rec.changes == SessionChangesMode::Review
            && let Some(staged) = final_overlay
        {
            if let Some((base_snap, profile)) = delta_base {
                self.replace_single_session_base_snapshot(&mut rec, base_snap, profile)?;
            }
            staged.replace_materialized_dir(&sdir.join("view"), false)?;
        }
        rec.cmd_exit_code = Some(exit_code);
        self.save_session_record(&rec)?;
        Ok(rec.to_view())
    }

    fn replace_single_session_base_snapshot(
        &self,
        rec: &mut StoredSessionRecord,
        delta_base: &WorkspaceTreeSnapshot,
        profile: ProfileId,
    ) -> Result<(), RuntimeError> {
        let snap_bytes = delta_base.encode_canonical();
        let snap_sha512: [u8; 64] = Sha512::digest(&snap_bytes).into();
        let eff = *compute_effect_digest(profile, &snap_bytes).as_bytes();
        let snap_path = self.revision_snapshot_path(&rec.workspace_name, rec.base_revision);
        write_atomic_private(&snap_path, &snap_bytes)?;
        let (_, keys) = self.load_committed_apply_keys(&rec.workspace_name)?;
        self.write_head_atomic(&rec.workspace_name, rec.base_revision, &snap_sha512, &keys)?;
        rec.base_effect_digest = eff;
        Ok(())
    }

    pub fn load_workspace_head(
        &self,
        name: &CanonicalName,
        profile: ProfileId,
    ) -> Result<(WorkspaceHeadView, WorkspaceTreeSnapshot, Vec<u8>), RuntimeError> {
        let head_path = self.workspace_dir(name).join("head.bin");
        let head_raw = read_regular_bytes(&head_path)?;
        let (revision, expected_sha, _) = decode_head_bytes(&head_raw)?;
        let snap_path = self.revision_snapshot_path(name, revision);
        let snap_bytes = read_snapshot_artifact_bytes(&snap_path)?;
        let actual_sha: [u8; 64] = Sha512::digest(&snap_bytes).into();
        if actual_sha != expected_sha {
            return Err(RuntimeError::Filesystem(
                "managed workspace head snapshot digest mismatch".into(),
            ));
        }
        let snapshot = WorkspaceTreeSnapshot::decode_canonical(&snap_bytes)?;
        let eff = *compute_effect_digest(profile, &snap_bytes).as_bytes();
        let view = WorkspaceHeadView {
            workspace_name: name.clone(),
            revision,
            snapshot_sha512: actual_sha,
            effect_digest: eff,
            snapshot_path: snap_path,
            tree_path: self.revision_tree_path(name, revision),
        };
        Ok((view, snapshot, snap_bytes))
    }

    pub fn inspect_session(&self, session_id: ObjectId) -> Result<LocalSessionView, RuntimeError> {
        Ok(self.read_session_record(session_id)?.to_view())
    }

    /// List all recorded sessions in deterministic `session_id` order (`Spec 0029 §4.4`).
    pub fn list_sessions(&self) -> Result<Vec<LocalSessionView>, RuntimeError> {
        let sessions_dir = self.root.join("sessions");
        let mut views = Vec::new();
        for entry in std::fs::read_dir(&sessions_dir).map_err(io_err)? {
            let entry = entry.map_err(io_err)?;
            let meta_path = entry.path().join("meta.bin");
            if !meta_path.is_file() {
                continue;
            }
            let raw = read_regular_bytes(&meta_path)?;
            views.push(decode_session_record(&raw)?.to_view());
        }
        views.sort_by_key(|v| (v.base_revision(), *v.session_id().as_bytes()));
        Ok(views)
    }

    /// Count added, modified, or deleted entries in an `Active` review session's view relative to
    /// its starting base snapshot (`Spec 0029 §3.2`).
    pub fn count_staged_view_changes(&self, session_id: ObjectId) -> Result<usize, RuntimeError> {
        let rec = self.read_session_record(session_id)?;
        let (_, base_snap, _) =
            self.load_base_revision_snapshot(&rec.workspace_name, rec.base_revision)?;
        let chain = DelegationChain::decode_exact(&rec.worker_chain_bytes)?;
        let leaf = chain
            .hops()
            .last()
            .ok_or(RuntimeError::Conflict("empty worker grant chain"))?;
        let base_proj = base_snap.project_authorized(&leaf.body().scope, leaf.excludes());
        let staged =
            WorkspaceTreeSnapshot::scan_dir(&self.session_dir(session_id).join("view"), false)?;
        let mut changed = 0usize;
        for (path, obj) in staged.entries() {
            if base_proj.entries().get(path) != Some(obj) {
                changed += 1;
            }
        }
        for path in base_proj.entries().keys() {
            if !staged.entries().contains_key(path) {
                changed += 1;
            }
        }
        Ok(changed)
    }

    /// Resolve a full 32-hex session ID or `4..=31`-hex prefix (`Spec 0029 §4.4`).
    pub fn resolve_session_id(
        &self,
        raw: &str,
    ) -> Result<ObjectId, capgate_protocol::IdPrefixError> {
        let views = self
            .list_sessions()
            .map_err(|_| capgate_protocol::IdPrefixError::NotFound)?;
        let ids: Vec<ObjectId> = views.iter().map(LocalSessionView::session_id).collect();
        capgate_protocol::resolve_hex_id_prefix(raw, &ids)
    }

    /// Resolve a full 32-hex review ID or `4..=31`-hex prefix across frozen sessions (`Spec 0029 §4.4`).
    pub fn resolve_review_id(
        &self,
        raw: &str,
    ) -> Result<ObjectId, capgate_protocol::IdPrefixError> {
        let views = self
            .list_sessions()
            .map_err(|_| capgate_protocol::IdPrefixError::NotFound)?;
        let ids: Vec<ObjectId> = views
            .iter()
            .filter_map(LocalSessionView::review_id)
            .collect();
        capgate_protocol::resolve_hex_id_prefix(raw, &ids)
    }

    /// Keep the session's connection grant so its owner can revoke it separately (`Spec 0031 §3.4`).
    pub fn save_connection_grant(
        &self,
        session_id: ObjectId,
        chain_bytes: &[u8],
    ) -> Result<(), RuntimeError> {
        DelegationChain::decode_exact(chain_bytes)?;
        let path = self.session_dir(session_id).join(CONNECTION_GRANT_FILE);
        write_atomic_private(&path, chain_bytes)
    }

    pub fn read_connection_grant(
        &self,
        session_id: ObjectId,
    ) -> Result<Option<Vec<u8>>, RuntimeError> {
        let path = self.session_dir(session_id).join(CONNECTION_GRANT_FILE);
        if !path.exists() {
            return Ok(None);
        }
        read_regular_bytes(&path).map(Some)
    }

    /// Connection grants of running sessions whose own grant starts at `root_chain_id`. A crashed
    /// session can stay listed, which overstates what is open but never hides it.
    pub fn list_running_connection_grants(
        &self,
        root_chain_id: ObjectId,
    ) -> Result<Vec<(ObjectId, Vec<u8>)>, RuntimeError> {
        let mut grants = Vec::new();
        for view in self.list_sessions()? {
            let id = view.session_id();
            let Some(grant) = self.read_connection_grant(id)? else {
                continue;
            };
            let chain = DelegationChain::decode_exact(&self.read_session_chain_bytes(id)?)?;
            if chain.hops()[0].body().chain_id == root_chain_id
                && self
                    .read_live_endpoint(id, GATEWAY_ENDPOINT_FILE)?
                    .is_some()
            {
                grants.push((id, grant));
            }
        }
        Ok(grants)
    }

    /// Record what the session's owner must know at review time, one line per notice.
    pub fn save_review_notices(
        &self,
        session_id: ObjectId,
        notices: &[String],
    ) -> Result<(), RuntimeError> {
        let path = self.session_dir(session_id).join(REVIEW_NOTICES_FILE);
        write_atomic_private(&path, notices.join("\n").as_bytes())
    }

    pub fn read_review_notices(&self, session_id: ObjectId) -> Result<Vec<String>, RuntimeError> {
        let path = self.session_dir(session_id).join(REVIEW_NOTICES_FILE);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let text = String::from_utf8(read_regular_bytes(&path)?)
            .map_err(|_| RuntimeError::Filesystem("corrupt review notices".into()))?;
        Ok(text.lines().map(str::to_owned).collect())
    }

    /// Return the stored worker delegation chain bytes for a session (`Spec 0029 §3.5, §4.6`).
    pub fn read_session_chain_bytes(&self, session_id: ObjectId) -> Result<Vec<u8>, RuntimeError> {
        Ok(self.read_session_record(session_id)?.worker_chain_bytes)
    }

    /// Return the terminal `(include, excludes)` scope rule of a session's worker grant.
    pub fn read_session_scope_rule(
        &self,
        session_id: ObjectId,
    ) -> Result<(ResourceScope, Vec<ResourceScope>), RuntimeError> {
        let chain_bytes = self.read_session_chain_bytes(session_id)?;
        let chain = DelegationChain::decode_exact(&chain_bytes)?;
        let leaf = chain
            .hops()
            .last()
            .ok_or(RuntimeError::Conflict("empty worker grant chain"))?;
        Ok((leaf.body().scope, leaf.excludes().to_vec()))
    }

    /// Load the verified base snapshot, candidate snapshot, and manifest for a frozen/applied
    /// session so safe project-file writeback can verify pre-state and write atomically (`Spec 0029 §3.4`).
    pub fn read_session_writeback_snapshots(
        &self,
        session_id: ObjectId,
    ) -> Result<
        (
            FrozenCandidateManifest,
            WorkspaceTreeSnapshot,
            WorkspaceTreeSnapshot,
        ),
        RuntimeError,
    > {
        let rec = self.read_session_record(session_id)?;
        let (_, base_snap, _) =
            self.load_base_revision_snapshot(&rec.workspace_name, rec.base_revision)?;
        let (manifest, candidate_snap, _) = self.verify_frozen_artifacts(&rec)?;
        Ok((manifest, base_snap, candidate_snap))
    }

    /// Return other `Active` sessions whose leaf hop shares `target_revocation_id` (`Spec 0029 §4.6`).
    pub fn list_active_sessions_sharing_revocation_id(
        &self,
        target_revocation_id: ObjectId,
        exclude_session: Option<ObjectId>,
    ) -> Result<Vec<ObjectId>, RuntimeError> {
        let sessions_dir = self.root.join("sessions");
        let mut shared = Vec::new();
        for entry in std::fs::read_dir(&sessions_dir).map_err(io_err)? {
            let entry = entry.map_err(io_err)?;
            let meta_path = entry.path().join("meta.bin");
            if !meta_path.is_file() {
                continue;
            }
            let rec = decode_session_record(&read_regular_bytes(&meta_path)?)?;
            if !matches!(
                rec.status,
                LocalSessionLifecycle::Active | LocalSessionLifecycle::Frozen
            ) || Some(rec.session_id) == exclude_session
            {
                continue;
            }
            let Ok(chain) = DelegationChain::decode_exact(&rec.worker_chain_bytes) else {
                continue;
            };
            if chain
                .hops()
                .iter()
                .any(|h| h.body().revocation_id == target_revocation_id)
            {
                shared.push(rec.session_id);
            }
        }
        shared.sort_by_key(|id| *id.as_bytes());
        Ok(shared)
    }

    /// Stage an isolated writable `Include \ {Excludes}` candidate overlay against the current
    /// workspace head without spawning an external shell subprocess (`Spec 0023 §3.1`, `Spec 0024 §3.2.3`).
    pub fn create_staged_review_session(
        &self,
        workspace_name: &CanonicalName,
        worker_chain_bytes: &[u8],
        epoch: &ValidatedEpoch,
        live_state: Option<&StateStore>,
        now: u64,
    ) -> Result<(LocalSessionView, PathBuf), RuntimeError> {
        if epoch.policy().mode != EnforcementMode::Cooperative {
            return Err(RuntimeError::Conflict(
                "create_staged_review_session materializes an unmounted projected directory and requires Policy.mode == Cooperative",
            ));
        }
        let _guard = self.lock_exclusive()?;
        let (include, excludes) =
            verify_worker_chain_live(worker_chain_bytes, epoch, live_state, now, true)?;
        let chain = DelegationChain::decode_exact(worker_chain_bytes)?;
        let leaf_pub = chain
            .hops()
            .last()
            .ok_or(RuntimeError::Conflict("empty worker chain"))?
            .body()
            .child
            .clone();
        let (head, base_snap, _) =
            self.load_workspace_head(workspace_name, epoch.policy().profile)?;
        let session_id = random_object_id()?;
        let sdir = self.session_dir(session_id);
        create_private_dir_exact(&sdir, 0o700)?;
        let view_dir = sdir.join("view");
        base_snap
            .project_authorized(&include, &excludes)
            .materialize_to(&view_dir, false)?;
        let rec = StoredSessionRecord {
            session_id,
            workspace_name: workspace_name.clone(),
            base_revision: head.revision(),
            base_effect_digest: *head.effect_digest(),
            mode: epoch.policy().mode,
            changes: SessionChangesMode::Review,
            status: LocalSessionLifecycle::Active,
            worker_leaf_pub: leaf_pub,
            worker_chain_bytes: worker_chain_bytes.to_vec(),
            policy_digest: *policy_digest(epoch.policy()).as_bytes(),
            bound_state_deployment: live_state.map(|_| epoch.policy().deployment.clone()),
            cmd_exit_code: Some(0),
            review_id: None,
            candidate_sha512: None,
            last_test_exit_code: None,
            published_revision: None,
            decision_receipt_id: None,
        };
        self.save_session_record(&rec)?;
        Ok((rec.to_view(), view_dir))
    }

    /// Pre-validate policy digest, bound state deployment, and live worker chain before signaling
    /// an active `Enforced` supervisor to flip its writable review overlay to frozen.
    pub fn validate_freeze_preflight(
        &self,
        session_id: ObjectId,
        epoch: &ValidatedEpoch,
        live_state: Option<&StateStore>,
        now: u64,
    ) -> Result<(), RuntimeError> {
        let _guard = self.lock_exclusive()?;
        let rec = self.read_session_record(session_id)?;
        if rec.changes != SessionChangesMode::Review {
            return Err(RuntimeError::Conflict(
                "read-only session has no staged review changes to freeze or diff",
            ));
        }
        if rec.status != LocalSessionLifecycle::Active {
            return Ok(());
        }
        if *policy_digest(epoch.policy()).as_bytes() != rec.policy_digest {
            return Err(RuntimeError::Conflict(
                "supplied policy disagrees with session's pinned policy digest",
            ));
        }
        verify_bound_state_on_freeze(&rec, live_state)?;
        let _ = verify_worker_chain_live(&rec.worker_chain_bytes, epoch, live_state, now, true)?;
        Ok(())
    }

    /// Freeze a `review` session into an immutable [`FrozenCandidateManifest`] and verify 1-for-1
    /// rendered diff completeness (`Spec 0007 §4`, `Spec 0023 §3.1.3`).
    pub fn freeze_or_diff_session(
        &self,
        session_id: ObjectId,
        epoch: Option<&ValidatedEpoch>,
        live_state: Option<&StateStore>,
        now: Option<u64>,
    ) -> Result<(LocalSessionView, FrozenCandidateManifest, String), RuntimeError> {
        let _guard = self.lock_exclusive()?;
        let mut rec = self.read_session_record(session_id)?;
        if rec.changes != SessionChangesMode::Review {
            return Err(RuntimeError::Conflict(
                "read-only session has no staged review changes to freeze or diff",
            ));
        }
        let (_, base_snap, base_raw) =
            self.load_base_revision_snapshot(&rec.workspace_name, rec.base_revision)?;
        if self.locate_edits(&rec)? == SessionEdits::Lost {
            return Err(RuntimeError::Conflict(
                "the session stopped before its changes were saved, so there is nothing to freeze",
            ));
        }
        if rec.status == LocalSessionLifecycle::Active {
            let (ep, ts) = epoch.zip(now).ok_or(RuntimeError::Conflict(
                "freezing an active session requires --policy, --trust, and evaluation timestamp",
            ))?;
            return self.freeze_active_session(&mut rec, &base_snap, &base_raw, ep, live_state, ts);
        }
        self.load_existing_frozen_diff(&rec, &base_snap)
    }

    fn freeze_active_session(
        &self,
        rec: &mut StoredSessionRecord,
        base_snap: &WorkspaceTreeSnapshot,
        base_raw: &[u8],
        epoch: &ValidatedEpoch,
        live_state: Option<&StateStore>,
        now: u64,
    ) -> Result<(LocalSessionView, FrozenCandidateManifest, String), RuntimeError> {
        if *policy_digest(epoch.policy()).as_bytes() != rec.policy_digest {
            return Err(RuntimeError::Conflict(
                "supplied policy disagrees with session's pinned policy digest",
            ));
        }
        verify_bound_state_on_freeze(rec, live_state)?;
        let (include, excludes) =
            verify_worker_chain_live(&rec.worker_chain_bytes, epoch, live_state, now, true)?;
        let view_dir = self.session_dir(rec.session_id).join("view");
        let staged_snap = WorkspaceTreeSnapshot::scan_dir(&view_dir, true)?;
        let candidate_snap = WorkspaceTreeSnapshot::merge_staged_into_base(
            base_snap,
            &staged_snap,
            &include,
            &excludes,
        )?;
        lock_tree_read_only_in_place(&view_dir)?;
        let candidate_raw = candidate_snap.encode_canonical();
        let review_id = random_object_id()?;
        let manifest = FrozenCandidateManifest::build(
            review_id,
            rec.session_id,
            rec.base_revision,
            base_snap,
            base_raw,
            &candidate_snap,
            &candidate_raw,
        )?;
        let rendered = manifest.render_escaped_diff(base_snap, &candidate_snap);
        manifest.verify_diff_completeness(&rendered)?;
        let sdir = self.session_dir(rec.session_id);
        write_atomic_private(&sdir.join("candidate.snap"), &candidate_raw)?;
        write_atomic_private(&sdir.join("manifest.bin"), &manifest.to_bytes())?;
        write_atomic_private(&sdir.join("view.snap"), &staged_snap.encode_canonical())?;
        rec.status = LocalSessionLifecycle::Frozen;
        rec.review_id = Some(review_id);
        rec.candidate_sha512 = Some(*manifest.candidate_sha512());
        self.save_session_record(rec)?;
        Ok((rec.to_view(), manifest, rendered))
    }

    fn load_existing_frozen_diff(
        &self,
        rec: &StoredSessionRecord,
        base_snap: &WorkspaceTreeSnapshot,
    ) -> Result<(LocalSessionView, FrozenCandidateManifest, String), RuntimeError> {
        let (manifest, candidate_snap, _) = self.verify_frozen_artifacts(rec)?;
        let rendered = manifest.render_escaped_diff(base_snap, &candidate_snap);
        manifest.verify_diff_completeness(&rendered)?;
        Ok((rec.to_view(), manifest, rendered))
    }

    pub(crate) fn verify_frozen_artifacts(
        &self,
        rec: &StoredSessionRecord,
    ) -> Result<(FrozenCandidateManifest, WorkspaceTreeSnapshot, Vec<u8>), RuntimeError> {
        let expected_sha = rec.candidate_sha512.ok_or(RuntimeError::Conflict(
            "session has no frozen candidate digest",
        ))?;
        let sdir = self.session_dir(rec.session_id);
        let cand_raw = read_snapshot_artifact_bytes(&sdir.join("candidate.snap"))?;
        let actual_sha: [u8; 64] = Sha512::digest(&cand_raw).into();
        if actual_sha != expected_sha {
            return Err(RuntimeError::Filesystem(
                "frozen candidate snapshot tampered after freeze".into(),
            ));
        }
        let expected_view_raw = read_snapshot_artifact_bytes(&sdir.join("view.snap"))?;
        let live_view = WorkspaceTreeSnapshot::scan_dir(&sdir.join("view"), false)?;
        if live_view.encode_canonical() != expected_view_raw {
            return Err(RuntimeError::Filesystem(
                "frozen session view directory drifted after freeze".into(),
            ));
        }
        let manifest = FrozenCandidateManifest::decode_exact(&read_regular_bytes(
            &sdir.join("manifest.bin"),
        )?)?;
        if manifest.candidate_sha512() != &expected_sha
            || Some(manifest.review_id()) != rec.review_id
        {
            return Err(RuntimeError::Filesystem(
                "frozen manifest disagrees with session metadata".into(),
            ));
        }
        let candidate_snap = WorkspaceTreeSnapshot::decode_canonical(&cand_raw)?;
        Ok((manifest, candidate_snap, cand_raw))
    }

    pub(crate) fn load_base_revision_snapshot(
        &self,
        workspace: &CanonicalName,
        revision: u64,
    ) -> Result<(PathBuf, WorkspaceTreeSnapshot, Vec<u8>), RuntimeError> {
        let snap_path = self.revision_snapshot_path(workspace, revision);
        let raw = read_snapshot_artifact_bytes(&snap_path)?;
        let snap = WorkspaceTreeSnapshot::decode_canonical(&raw)?;
        Ok((snap_path, snap, raw))
    }

    pub(crate) fn read_session_record(
        &self,
        session_id: ObjectId,
    ) -> Result<StoredSessionRecord, RuntimeError> {
        let path = self.session_dir(session_id).join("meta.bin");
        let raw = read_regular_bytes(&path)?;
        decode_session_record(&raw)
    }

    pub(crate) fn save_session_record(
        &self,
        rec: &StoredSessionRecord,
    ) -> Result<(), RuntimeError> {
        let path = self.session_dir(rec.session_id).join("meta.bin");
        write_atomic_private(&path, &encode_session_record(rec))
    }

    pub(crate) fn write_head_atomic(
        &self,
        workspace: &CanonicalName,
        revision: u64,
        snapshot_sha512: &[u8; 64],
        committed_keys: &[(u64, [u8; 32])],
    ) -> Result<(), RuntimeError> {
        let mut w = Writer::new();
        w.write_bytes(HEAD_MAGIC);
        w.write_u64(revision);
        w.write_bytes(snapshot_sha512);
        w.write_u32(committed_keys.len() as u32);
        for (rev, key) in committed_keys {
            w.write_u64(*rev);
            w.write_bytes(key);
        }
        write_atomic_private(
            &self.workspace_dir(workspace).join("head.bin"),
            &w.into_bytes(),
        )
    }

    pub(crate) fn load_committed_apply_keys(
        &self,
        workspace: &CanonicalName,
    ) -> Result<(u64, CommittedHeadKeys), RuntimeError> {
        let head_raw = read_regular_bytes(&self.workspace_dir(workspace).join("head.bin"))?;
        let (rev, _, keys) = decode_head_bytes(&head_raw)?;
        Ok((rev, keys))
    }

    pub(crate) fn is_apply_key_committed(
        &self,
        workspace: &CanonicalName,
        expected_revision: u64,
        idempotency_key: &[u8; 32],
    ) -> Result<bool, RuntimeError> {
        let (_, keys) = self.load_committed_apply_keys(workspace)?;
        Ok(keys.contains(&(expected_revision, *idempotency_key)))
    }

    pub(crate) fn clean_uncommitted_revision_artifacts(
        &self,
        workspace: &CanonicalName,
        revision: u64,
    ) -> Result<(), RuntimeError> {
        let (head_rev, _) = self.load_committed_apply_keys(workspace)?;
        if head_rev >= revision {
            return Ok(());
        }
        let snap_path = self.revision_snapshot_path(workspace, revision);
        match std::fs::remove_file(&snap_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(e)),
        }
        let tree_path = self.revision_tree_path(workspace, revision);
        if tree_path.exists() || std::fs::symlink_metadata(&tree_path).is_ok() {
            unlock_tree_for_cleanup(&tree_path);
            std::fs::remove_dir_all(&tree_path).map_err(io_err)?;
        }
        Ok(())
    }

    pub(crate) fn remove_ledger_entry(
        &self,
        workspace: &CanonicalName,
        idempotency_key: &[u8; 32],
    ) -> Result<(), RuntimeError> {
        let path = self
            .workspace_dir(workspace)
            .join("ledger")
            .join(format!("{}.bin", to_hex(idempotency_key)));
        match std::fs::remove_file(&path) {
            Ok(()) => sync_parent_dir(&path).map_err(|e| RuntimeError::Filesystem(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(e)),
        }
    }

    pub(crate) fn read_ledger_entry(
        &self,
        workspace: &CanonicalName,
        idempotency_key: &[u8; 32],
    ) -> Result<Option<LedgerDecisionRecord>, RuntimeError> {
        let path = self
            .workspace_dir(workspace)
            .join("ledger")
            .join(format!("{}.bin", to_hex(idempotency_key)));
        match open_regular(&path) {
            Ok(file) => {
                let raw = read_bounded(file, MAX_INPUT_BYTES)
                    .map_err(|e| RuntimeError::Filesystem(e.to_string()))?;
                Ok(Some(decode_ledger_record(&raw)?))
            }
            Err(capgate_files::InputError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(None)
            }
            Err(e) => Err(RuntimeError::Filesystem(e.to_string())),
        }
    }

    pub(crate) fn write_ledger_entry(
        &self,
        workspace: &CanonicalName,
        idempotency_key: &[u8; 32],
        entry: &LedgerDecisionRecord,
    ) -> Result<(), RuntimeError> {
        let path = self
            .workspace_dir(workspace)
            .join("ledger")
            .join(format!("{}.bin", to_hex(idempotency_key)));
        let mut w = Writer::new();
        w.write_bytes(LEDGER_MAGIC);
        w.write_u8(entry.op_bit);
        w.write_bytes(entry.session_id.as_bytes());
        w.write_bytes(entry.review_id.as_bytes());
        w.write_u64(entry.resulting_revision);
        w.write_bytes(&entry.effect_digest);
        w.write_blob(&entry.output_bytes);
        write_atomic_private(&path, &w.into_bytes())
    }
}

fn verify_bound_state_on_freeze(
    rec: &StoredSessionRecord,
    live_state: Option<&StateStore>,
) -> Result<(), RuntimeError> {
    let Some(ref expected_dep) = rec.bound_state_deployment else {
        return Ok(());
    };
    let store = live_state.ok_or(RuntimeError::Conflict(
        "session was started with --state; freezing requires --state for live revocation verification",
    ))?;
    let store_dep = store.current_epoch()?.policy().deployment.clone();
    if &store_dep != expected_dep {
        return Err(RuntimeError::Conflict(
            "supplied --state deployment disagrees with session's bound state deployment",
        ));
    }
    Ok(())
}

pub(crate) fn verify_worker_chain_live(
    chain_bytes: &[u8],
    epoch: &ValidatedEpoch,
    live_state: Option<&StateStore>,
    now: u64,
    require_write: bool,
) -> Result<(ResourceScope, Vec<ResourceScope>), RuntimeError> {
    let chain = DelegationChain::decode_exact(chain_bytes)?;
    let _ = capgate_crypto::verify_chain(&chain, epoch, now)?;
    let _ = capgate_crypto::verify_chain_time_window(&chain, now)?;
    if let Some(store) = live_state {
        StateBackend::verify_chain_liveness_at(store, epoch, &chain, now)?;
    }
    let leaf = chain
        .hops()
        .last()
        .ok_or(RuntimeError::Conflict("empty worker grant chain"))?;
    if leaf.namespace_id() != NAMESPACE_FILESYSTEM {
        return Err(RuntimeError::Conflict(
            "workspace session grant must target filesystem namespace_id = 1",
        ));
    }
    let required = if require_write {
        CallOperation::ReadFile.required_mask() | CallOperation::WriteFile.required_mask()
    } else {
        CallOperation::ReadFile.required_mask()
    };
    if (leaf.body().mask & required) != required {
        return Err(RuntimeError::Conflict(
            "worker session grant lacks required filesystem capability bits for requested changes mode",
        ));
    }
    Ok((leaf.body().scope, leaf.excludes().to_vec()))
}

fn ensure_private_dir(path: &Path) -> Result<(), RuntimeError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(RuntimeError::Filesystem(
                    "session store path must be a non-symlink directory".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if (meta.mode() & 0o077) != 0 {
                    return Err(RuntimeError::Filesystem(
                        "session store directory must be owner-private (mode 0700 without group/other permissions)"
                            .into(),
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_private_dir_exact(path, 0o700),
        Err(e) => Err(io_err(e)),
    }
}

pub(crate) fn read_regular_bytes(path: &Path) -> Result<Vec<u8>, RuntimeError> {
    let file = open_regular(path)
        .map_err(|e| RuntimeError::Filesystem(format!("{}: {e}", path.display())))?;
    read_bounded(file, MAX_INPUT_BYTES)
        .map_err(|e| RuntimeError::Filesystem(format!("{}: {e}", path.display())))
}

fn read_snapshot_artifact_bytes(path: &Path) -> Result<Vec<u8>, RuntimeError> {
    let file = open_regular(path)
        .map_err(|e| RuntimeError::Filesystem(format!("{}: {e}", path.display())))?;
    read_bounded(file, MAX_SNAPSHOT_ARTIFACT_BYTES)
        .map_err(|e| RuntimeError::Filesystem(format!("{}: {e}", path.display())))
}

pub(crate) fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), RuntimeError> {
    let nonce = random_object_id()?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("atomic");
    let tmp = parent.join(format!(".{fname}.{}.tmp", to_hex(nonce.as_bytes())));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(&tmp).map_err(io_err)?;
    if let Err(err) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(io_err(err));
    }
    drop(f);
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io_err(err));
    }
    sync_parent_dir(path)
        .map_err(|e| RuntimeError::Filesystem(format!("{}: {e}", path.display())))?;
    Ok(())
}

type HeadDecoded = (u64, [u8; 64], Vec<(u64, [u8; 32])>);

fn decode_head_bytes(raw: &[u8]) -> Result<HeadDecoded, RuntimeError> {
    let mut r = Reader::new(raw);
    if r.read_exact(6)? != HEAD_MAGIC {
        return Err(RuntimeError::Filesystem(
            "invalid workspace head.bin".into(),
        ));
    }
    let rev = r.read_u64()?;
    let sha = r.read_array::<64>()?;
    let count = r.read_u32()? as usize;
    if count > MAX_COMMITTED_HEAD_KEYS {
        return Err(RuntimeError::Filesystem(
            "workspace head.bin committed key count out of bounds".into(),
        ));
    }
    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        let r_num = r.read_u64()?;
        let idk = r.read_array::<32>()?;
        keys.push((r_num, idk));
    }
    r.finish()?;
    Ok((rev, sha, keys))
}

fn encode_session_record(rec: &StoredSessionRecord) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_bytes(SESSION_MAGIC);
    w.write_bytes(rec.session_id.as_bytes());
    w.write_blob(rec.workspace_name.as_str().as_bytes());
    w.write_u64(rec.base_revision);
    w.write_bytes(&rec.base_effect_digest);
    w.write_u8(rec.mode as u8);
    w.write_u8(rec.changes as u8);
    w.write_u8(rec.status as u8);
    w.write_blob(&rec.worker_leaf_pub.to_bytes());
    w.write_blob(&rec.worker_chain_bytes);
    w.write_bytes(&rec.policy_digest);
    write_opt_deployment(&mut w, rec.bound_state_deployment.as_ref());
    write_opt_i32(&mut w, rec.cmd_exit_code);
    write_opt_id(&mut w, rec.review_id);
    write_opt_arr64(&mut w, rec.candidate_sha512.as_ref());
    write_opt_i32(&mut w, rec.last_test_exit_code);
    write_opt_u64(&mut w, rec.published_revision);
    write_opt_id(&mut w, rec.decision_receipt_id);
    w.into_bytes()
}

fn decode_session_record(raw: &[u8]) -> Result<StoredSessionRecord, RuntimeError> {
    let mut r = Reader::new(raw);
    if r.read_exact(6)? != SESSION_MAGIC {
        return Err(RuntimeError::Filesystem("invalid session meta.bin".into()));
    }
    let session_id = ObjectId::from_bytes(r.read_array::<16>()?)?;
    let ws_raw = r.read_blob(128, "session.workspace")?;
    let ws_str = core::str::from_utf8(ws_raw)
        .map_err(|_| RuntimeError::Filesystem("non-UTF-8 workspace name".into()))?;
    let workspace_name = CanonicalName::parse(ws_str)?;
    let base_revision = r.read_u64()?;
    let base_effect_digest = r.read_array::<64>()?;
    let mode = EnforcementMode::from_u8(r.read_u8()?)
        .ok_or_else(|| RuntimeError::Filesystem("invalid session enforcement mode".into()))?;
    let changes = SessionChangesMode::from_u8(r.read_u8()?)
        .ok_or_else(|| RuntimeError::Filesystem("invalid session changes mode".into()))?;
    let status = LocalSessionLifecycle::from_u8(r.read_u8()?)
        .ok_or_else(|| RuntimeError::Filesystem("invalid session lifecycle status".into()))?;
    let pub_raw = r.read_blob(16_384, "session.worker_pub")?;
    let mut kr = Reader::new(pub_raw);
    let worker_leaf_pub = EncodedKey::decode(&mut kr)?;
    kr.finish()?;
    let worker_chain_bytes = r
        .read_blob(capgate_protocol::MAX_CHAIN_BYTES, "session.chain")?
        .to_vec();
    let policy_digest = r.read_array::<64>()?;
    let bound_state_deployment = read_opt_deployment(&mut r)?;
    let cmd_exit_code = read_opt_i32(&mut r)?;
    let review_id = read_opt_id(&mut r)?;
    let candidate_sha512 = read_opt_arr64(&mut r)?;
    let last_test_exit_code = read_opt_i32(&mut r)?;
    let published_revision = read_opt_u64(&mut r)?;
    let decision_receipt_id = read_opt_id(&mut r)?;
    r.finish()?;
    Ok(StoredSessionRecord {
        session_id,
        workspace_name,
        base_revision,
        base_effect_digest,
        mode,
        changes,
        status,
        worker_leaf_pub,
        worker_chain_bytes,
        policy_digest,
        bound_state_deployment,
        cmd_exit_code,
        review_id,
        candidate_sha512,
        last_test_exit_code,
        published_revision,
        decision_receipt_id,
    })
}

fn decode_ledger_record(raw: &[u8]) -> Result<LedgerDecisionRecord, RuntimeError> {
    let mut r = Reader::new(raw);
    if r.read_exact(6)? != LEDGER_MAGIC {
        return Err(RuntimeError::Filesystem(
            "invalid workspace ledger entry".into(),
        ));
    }
    let op_bit = r.read_u8()?;
    let session_id = ObjectId::from_bytes(r.read_array::<16>()?)?;
    let review_id = ObjectId::from_bytes(r.read_array::<16>()?)?;
    let resulting_revision = r.read_u64()?;
    let effect_digest = r.read_array::<64>()?;
    let output_bytes = r.read_blob(4096, "ledger.output")?.to_vec();
    r.finish()?;
    Ok(LedgerDecisionRecord {
        op_bit,
        session_id,
        review_id,
        resulting_revision,
        effect_digest,
        output_bytes,
    })
}

fn write_opt_u64(w: &mut Writer, v: Option<u64>) {
    match v {
        Some(n) => {
            w.write_u8(1);
            w.write_u64(n);
        }
        None => w.write_u8(0),
    }
}

fn read_opt_u64(r: &mut Reader<'_>) -> Result<Option<u64>, RuntimeError> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.read_u64()?)),
        _ => Err(RuntimeError::Filesystem("invalid optional u64 tag".into())),
    }
}

fn write_opt_i32(w: &mut Writer, v: Option<i32>) {
    match v {
        Some(n) => {
            w.write_u8(1);
            w.write_u32(n as u32);
        }
        None => w.write_u8(0),
    }
}

fn read_opt_i32(r: &mut Reader<'_>) -> Result<Option<i32>, RuntimeError> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.read_u32()? as i32)),
        _ => Err(RuntimeError::Filesystem("invalid optional i32 tag".into())),
    }
}

fn write_opt_id(w: &mut Writer, v: Option<ObjectId>) {
    match v {
        Some(id) => {
            w.write_u8(1);
            w.write_bytes(id.as_bytes());
        }
        None => w.write_u8(0),
    }
}

fn read_opt_id(r: &mut Reader<'_>) -> Result<Option<ObjectId>, RuntimeError> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(ObjectId::from_bytes(r.read_array::<16>()?)?)),
        _ => Err(RuntimeError::Filesystem(
            "invalid optional ObjectId tag".into(),
        )),
    }
}

fn write_opt_arr64(w: &mut Writer, v: Option<&[u8; 64]>) {
    match v {
        Some(arr) => {
            w.write_u8(1);
            w.write_bytes(arr);
        }
        None => w.write_u8(0),
    }
}

fn read_opt_arr64(r: &mut Reader<'_>) -> Result<Option<[u8; 64]>, RuntimeError> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.read_array::<64>()?)),
        _ => Err(RuntimeError::Filesystem(
            "invalid optional [u8; 64] tag".into(),
        )),
    }
}

fn write_opt_deployment(w: &mut Writer, v: Option<&Deployment>) {
    match v {
        Some(dep) => {
            w.write_u8(1);
            w.write_blob(&dep.to_bytes());
        }
        None => w.write_u8(0),
    }
}

fn read_opt_deployment(r: &mut Reader<'_>) -> Result<Option<Deployment>, RuntimeError> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => {
            let raw = r.read_blob(256, "session.bound_deployment")?;
            let mut dr = Reader::new(raw);
            let dep = Deployment::decode(&mut dr)?;
            dr.finish()?;
            Ok(Some(dep))
        }
        _ => Err(RuntimeError::Filesystem(
            "invalid optional Deployment tag".into(),
        )),
    }
}
