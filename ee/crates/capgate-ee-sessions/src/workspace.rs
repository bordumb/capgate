//! PostgreSQL-backed managed workspace revisions, bounded private staged overlays, and atomic
//! candidate freezing (`Spec 0007`, `EE Spec 0002 §3.3`).

use crate::manifest::{
    FrozenCandidateManifest, MAX_EDIT_EVENTS, MAX_ENTRIES, MAX_TOTAL_BYTES, ManifestLineage,
    WorkspaceObject, encode_canonical_snapshot, load_published_tree, snapshot_sha512,
    validate_workspace_tree,
};
use crate::supervisor::{
    LoadedSessionRow, SessionMode, SessionStatus, StagedEditRights,
    authenticate_live_session_owner, verify_chain_allows_fs_path,
};
use capgate_crypto::{KeyPair, compute_effect_digest};
use capgate_ee_postgres::{PostgresTlsMode, connect_postgres_checked};
use capgate_protocol::{
    CallOperation, CanonicalName, Deployment, MatchMode, ObjectId, ProfileId, ResourceScope,
};
use capgate_runtime::RuntimeError;
use postgres::{Client, Transaction};
use std::collections::BTreeMap;

const WORKSPACE_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ee_managed_workspaces (
    deployment_bytes BYTEA NOT NULL,
    workspace_name TEXT NOT NULL,
    head_revision BIGINT NOT NULL,
    head_manifest_digest BYTEA NOT NULL,
    head_effect_digest BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, workspace_name)
);

CREATE TABLE IF NOT EXISTS ee_published_entries (
    deployment_bytes BYTEA NOT NULL,
    workspace_name TEXT NOT NULL,
    revision BIGINT NOT NULL,
    entry_path TEXT NOT NULL,
    is_directory BOOLEAN NOT NULL,
    file_mode BIGINT NOT NULL,
    content_bytes BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, workspace_name, revision, entry_path)
);

CREATE TABLE IF NOT EXISTS ee_staged_entries (
    session_id BYTEA NOT NULL,
    entry_path TEXT NOT NULL,
    deleted BOOLEAN NOT NULL,
    is_directory BOOLEAN NOT NULL,
    file_mode BIGINT NOT NULL,
    content_bytes BYTEA NOT NULL,
    PRIMARY KEY (session_id, entry_path)
);

CREATE TABLE IF NOT EXISTS ee_frozen_reviews (
    session_id BYTEA PRIMARY KEY,
    review_digest BYTEA NOT NULL,
    base_revision BIGINT NOT NULL,
    base_manifest_digest BYTEA NOT NULL,
    candidate_manifest_digest BYTEA NOT NULL,
    changed_count BIGINT NOT NULL,
    canonical_manifest_bytes BYTEA NOT NULL
);

CREATE TABLE IF NOT EXISTS ee_workspace_publications (
    idempotency_key BYTEA PRIMARY KEY,
    call_sha512 BYTEA NOT NULL,
    output_bytes BYTEA NOT NULL,
    effect_digest BYTEA
);
"#;

/// Summary of an immutable published managed workspace revision head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRevisionHead {
    revision: u64,
    snapshot_bytes: Vec<u8>,
    manifest_digest: [u8; 64],
    effect_digest: [u8; 64],
}

impl WorkspaceRevisionHead {
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn snapshot_bytes(&self) -> &[u8] {
        &self.snapshot_bytes
    }
    pub fn manifest_digest(&self) -> &[u8; 64] {
        &self.manifest_digest
    }
    pub fn effect_digest(&self) -> &[u8; 64] {
        &self.effect_digest
    }
}

/// Multi-session managed workspace revision and private staged overlay store.
pub struct StagedWorkspaceStore {
    conn_str: String,
    tls_mode: PostgresTlsMode,
}

impl StagedWorkspaceStore {
    pub fn initialize(conn_str: &str) -> Result<Self, RuntimeError> {
        Self::initialize_with_tls(conn_str, PostgresTlsMode::DisableLoopbackOnly)
    }

    pub fn initialize_with_tls(
        conn_str: &str,
        tls_mode: PostgresTlsMode,
    ) -> Result<Self, RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, &tls_mode)?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("workspace schema tx: {e}")))?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572112)")
            .map_err(|e| RuntimeError::State(format!("workspace schema lock: {e}")))?;
        tx.batch_execute(WORKSPACE_SCHEMA_SQL)
            .map_err(|e| RuntimeError::State(format!("workspace schema init: {e}")))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("workspace schema commit: {e}")))?;
        Ok(Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
        })
    }

    pub fn connection_string(&self) -> &str {
        &self.conn_str
    }

    /// Provision revision `1` of a managed workspace from a validated canonical tree.
    pub fn provision_workspace(
        &self,
        deployment: &Deployment,
        workspace_name: &CanonicalName,
        initial_tree: &BTreeMap<String, WorkspaceObject>,
        profile: ProfileId,
    ) -> Result<WorkspaceRevisionHead, RuntimeError> {
        validate_workspace_tree(initial_tree)?;
        let snapshot_bytes = encode_canonical_snapshot(initial_tree);
        let manifest_digest = snapshot_sha512(initial_tree);
        let effect_digest = compute_effect_digest(profile, &snapshot_bytes).into_bytes();
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("provision workspace tx: {e}")))?;
        let dep = deployment.to_bytes();
        insert_published_tree(&mut tx, &dep, workspace_name.as_str(), 1, initial_tree)?;
        tx.execute(
            "INSERT INTO ee_managed_workspaces \
             (deployment_bytes, workspace_name, head_revision, head_manifest_digest, head_effect_digest) \
             VALUES ($1, $2, 1, $3, $4)",
            &[
                &dep.as_slice(),
                &workspace_name.as_str(),
                &manifest_digest.as_slice(),
                &effect_digest.as_slice(),
            ],
        )
        .map_err(|e| RuntimeError::State(format!("insert managed workspace: {e}")))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit managed workspace: {e}")))?;
        Ok(WorkspaceRevisionHead {
            revision: 1,
            snapshot_bytes,
            manifest_digest,
            effect_digest,
        })
    }

    /// Query the current committed revision head for `workspace_name`.
    pub fn current_head(
        &self,
        deployment: &Deployment,
        workspace_name: &CanonicalName,
        profile: ProfileId,
    ) -> Result<WorkspaceRevisionHead, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("current_head tx: {e}")))?;
        let dep = deployment.to_bytes();
        let row = tx
            .query_opt(
                "SELECT head_revision, head_manifest_digest, head_effect_digest \
                 FROM ee_managed_workspaces \
                 WHERE deployment_bytes = $1 AND workspace_name = $2",
                &[&dep.as_slice(), &workspace_name.as_str()],
            )
            .map_err(|e| RuntimeError::State(format!("query managed workspace: {e}")))?
            .ok_or(RuntimeError::Conflict("unknown managed workspace"))?;
        let rev = row.get::<_, i64>(0) as u64;
        let tree = load_published_tree(&mut tx, &dep, workspace_name.as_str(), rev)?;
        let snapshot_bytes = encode_canonical_snapshot(&tree);
        let manifest_digest: [u8; 64] = row
            .get::<_, &[u8]>(1)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt head_manifest_digest".into()))?;
        let effect_digest: [u8; 64] = row
            .get::<_, &[u8]>(2)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt head_effect_digest".into()))?;
        let expected_eff = compute_effect_digest(profile, &snapshot_bytes).into_bytes();
        if snapshot_sha512(&tree) != manifest_digest || expected_eff != effect_digest {
            return Err(RuntimeError::State(
                "managed workspace head digest disagrees with published entries".into(),
            ));
        }
        Ok(WorkspaceRevisionHead {
            revision: rev,
            snapshot_bytes,
            manifest_digest,
            effect_digest,
        })
    }

    /// Read an immutable published object from `revision` under an authenticated session (`ReadOnly`
    /// or `StagedReview`). Never exposes uncommitted edits from sibling sessions.
    pub fn read_published_in_session(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        caller_key: &KeyPair,
        path: &str,
        now: u64,
    ) -> Result<Option<WorkspaceObject>, RuntimeError> {
        let _ = ResourceScope::parse_fs(MatchMode::PrefixSubtree, path)?;
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("read published tx: {e}")))?;
        let sess = authenticate_live_session_owner(
            &self.conn_str,
            &self.tls_mode,
            &mut tx,
            deployment,
            session_id,
            caller_key,
            now,
        )?;
        verify_chain_allows_fs_path(&sess.chain_bytes, path, CallOperation::ReadFile)?;
        let dep = deployment.to_bytes();
        let tree = load_published_tree(
            &mut tx,
            &dep,
            sess.workspace_name.as_str(),
            sess.base_revision,
        )?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit read published: {e}")))?;
        Ok(tree.get(path).cloned())
    }

    /// Read a path from `session_id`'s private staged overlay merged over its pinned `base_revision`.
    pub fn read_staged(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        caller_key: &KeyPair,
        path: &str,
        now: u64,
    ) -> Result<Option<WorkspaceObject>, RuntimeError> {
        let _ = ResourceScope::parse_fs(MatchMode::PrefixSubtree, path)?;
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("read staged tx: {e}")))?;
        let sess = authenticate_live_session_owner(
            &self.conn_str,
            &self.tls_mode,
            &mut tx,
            deployment,
            session_id,
            caller_key,
            now,
        )?;
        verify_chain_allows_fs_path(&sess.chain_bytes, path, CallOperation::ReadFile)?;
        let dep = deployment.to_bytes();
        let merged = build_merged_candidate_tree(&mut tx, &dep, &sess)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit read staged: {e}")))?;
        Ok(merged.get(path).cloned())
    }

    /// Write or replace a regular text file inside `session_id`'s private staged overlay.
    /// Preserves the base mode for existing files and uses fixed `0o644` for new files (`Spec 0007 §3`).
    pub fn stage_write_file(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        caller_key: &KeyPair,
        path: &str,
        content: impl Into<Vec<u8>>,
        now: u64,
    ) -> Result<(), RuntimeError> {
        let content_vec = content.into();
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("stage write tx: {e}")))?;
        let sess = authenticate_writable_session(
            (&self.conn_str, &self.tls_mode),
            &mut tx,
            deployment,
            session_id,
            caller_key,
            path,
            now,
        )?;
        let dep = deployment.to_bytes();
        let mut merged = build_merged_candidate_tree(&mut tx, &dep, &sess)?;
        let (mode, required_right) = match merged.get(path) {
            Some(existing) if existing.is_directory() => {
                return Err(RuntimeError::Conflict(
                    "cannot overwrite directory with file",
                ));
            }
            Some(existing) => (existing.mode(), StagedEditRights::MODIFY_FILE),
            None => (0o644, StagedEditRights::CREATE_FILE),
        };
        require_staged_right(&sess, required_right)?;
        let obj = WorkspaceObject::text_file(mode, content_vec)?;
        merged.insert(path.to_owned(), obj.clone());
        validate_workspace_tree(&merged)?;
        reserve_edit_event(&mut tx, session_id)?;
        upsert_staged_row(&mut tx, session_id, path, false, &obj)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit staged write: {e}")))
    }

    /// Create a new subdirectory (`0o755`) inside `session_id`'s private staged overlay,
    /// requiring explicit `StagedEditRights::CREATE_DIR` (`Spec 0007 §3`).
    pub fn stage_create_dir(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        caller_key: &KeyPair,
        path: &str,
        now: u64,
    ) -> Result<(), RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("stage mkdir tx: {e}")))?;
        let sess = authenticate_writable_session(
            (&self.conn_str, &self.tls_mode),
            &mut tx,
            deployment,
            session_id,
            caller_key,
            path,
            now,
        )?;
        require_staged_right(&sess, StagedEditRights::CREATE_DIR)?;
        let dep = deployment.to_bytes();
        let mut merged = build_merged_candidate_tree(&mut tx, &dep, &sess)?;
        if merged.contains_key(path) {
            return Err(RuntimeError::Conflict(
                "workspace entry already exists at target directory path",
            ));
        }
        let dir_obj = WorkspaceObject::directory(0o755)?;
        merged.insert(path.to_owned(), dir_obj.clone());
        validate_workspace_tree(&merged)?;
        reserve_edit_event(&mut tx, session_id)?;
        upsert_staged_row(&mut tx, session_id, path, false, &dir_obj)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit staged mkdir: {e}")))
    }

    /// Remove a regular file or empty directory inside `session_id`'s private staged overlay.
    pub fn stage_remove_entry(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        caller_key: &KeyPair,
        path: &str,
        now: u64,
    ) -> Result<(), RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("stage remove tx: {e}")))?;
        let sess = authenticate_writable_session(
            (&self.conn_str, &self.tls_mode),
            &mut tx,
            deployment,
            session_id,
            caller_key,
            path,
            now,
        )?;
        let dep = deployment.to_bytes();
        let mut merged = build_merged_candidate_tree(&mut tx, &dep, &sess)?;
        let Some(removed) = merged.remove(path) else {
            return Err(RuntimeError::Conflict(
                "cannot remove missing workspace entry",
            ));
        };
        let req_right = if removed.is_directory() {
            StagedEditRights::REMOVE_DIR
        } else {
            StagedEditRights::REMOVE_FILE
        };
        require_staged_right(&sess, req_right)?;
        let prefix = format!("{path}/");
        if merged.keys().any(|k| k.starts_with(&prefix)) {
            return Err(RuntimeError::Conflict("cannot remove non-empty directory"));
        }
        validate_workspace_tree(&merged)?;
        reserve_edit_event(&mut tx, session_id)?;
        let tombstone_obj = WorkspaceObject::text_file(0o644, Vec::new())?;
        upsert_staged_row(&mut tx, session_id, path, true, &tombstone_obj)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit staged remove: {e}")))
    }

    /// Atomically freeze `session_id`'s staged candidate (`ACTIVE -> FROZEN`), blocking any further
    /// mutations and persisting the canonical `FrozenCandidateManifest` (`Spec 0007 §4`).
    pub fn freeze_candidate(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        caller_key: &KeyPair,
        now: u64,
    ) -> Result<FrozenCandidateManifest, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("freeze candidate tx: {e}")))?;
        let sess = authenticate_live_session_owner(
            &self.conn_str,
            &self.tls_mode,
            &mut tx,
            deployment,
            session_id,
            caller_key,
            now,
        )?;
        let manifest = build_frozen_manifest_in_tx(&mut tx, deployment, &sess)?;
        persist_frozen_review(&mut tx, session_id, &manifest)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit frozen review: {e}")))?;
        Ok(manifest)
    }

    fn connect(&self) -> Result<Client, RuntimeError> {
        connect_postgres_checked(&self.conn_str, &self.tls_mode)
    }
}

fn build_frozen_manifest_in_tx(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    sess: &LoadedSessionRow,
) -> Result<FrozenCandidateManifest, RuntimeError> {
    if sess.mode != SessionMode::StagedReview || sess.status != SessionStatus::Active {
        return Err(RuntimeError::Conflict(
            "freeze_candidate requires an ACTIVE StagedReview session",
        ));
    }
    let edit_scope = sess
        .edit_scope
        .as_deref()
        .ok_or(RuntimeError::Conflict("missing edit_scope on session"))?;
    let dep = deployment.to_bytes();
    let base_tree =
        load_published_tree(tx, &dep, sess.workspace_name.as_str(), sess.base_revision)?;
    if snapshot_sha512(&base_tree) != sess.base_manifest_digest {
        return Err(RuntimeError::State(
            "published base revision mutated unexpectedly".into(),
        ));
    }
    let cand_tree = build_merged_candidate_tree(tx, &dep, sess)?;
    FrozenCandidateManifest::build(
        ManifestLineage {
            deployment,
            workspace_name: &sess.workspace_name,
            session_id: sess.session_id,
            principal_id: &sess.principal_id,
            author_leaf_kid: sess.leaf_kid,
            author_terminal_hop_digest: sess.terminal_hop_digest,
            base_revision: sess.base_revision,
            edit_scope,
        },
        &base_tree,
        &cand_tree,
    )
}

fn require_staged_right(
    sess: &LoadedSessionRow,
    required: StagedEditRights,
) -> Result<(), RuntimeError> {
    let Some(rights) = sess.edit_rights else {
        return Err(RuntimeError::Conflict("session lacks StagedEditRights"));
    };
    if !rights.contains(required) {
        return Err(RuntimeError::Conflict(
            "session StagedEditRights forbid requested filesystem mutation kind",
        ));
    }
    Ok(())
}

fn authenticate_writable_session(
    db: (&str, &PostgresTlsMode),
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    session_id: ObjectId,
    caller_key: &KeyPair,
    target_path: &str,
    now: u64,
) -> Result<LoadedSessionRow, RuntimeError> {
    let target = ResourceScope::parse_fs(MatchMode::PrefixSubtree, target_path)?;
    let sess =
        authenticate_live_session_owner(db.0, db.1, tx, deployment, session_id, caller_key, now)?;
    verify_chain_allows_fs_path(&sess.chain_bytes, target_path, CallOperation::WriteFile)?;
    if sess.mode != SessionMode::StagedReview {
        return Err(RuntimeError::Conflict("session is read-only"));
    }
    if sess.status != SessionStatus::Active {
        return Err(RuntimeError::Conflict(
            "session is frozen or retired; further staged writes are forbidden",
        ));
    }
    let raw_scope = sess
        .edit_scope
        .as_deref()
        .ok_or(RuntimeError::Conflict("missing session edit_scope"))?;
    let allowed = ResourceScope::parse_fs(MatchMode::PrefixSubtree, raw_scope)?;
    if target_path == raw_scope || !allowed.contains(&target) {
        return Err(RuntimeError::Conflict(
            "staged mutation path is outside session edit_scope",
        ));
    }
    Ok(sess)
}

fn reserve_edit_event(tx: &mut Transaction<'_>, session_id: ObjectId) -> Result<(), RuntimeError> {
    let max_i64 = MAX_EDIT_EVENTS as i64;
    let updated = tx
        .execute(
            "UPDATE ee_fleet_sessions SET edit_count = edit_count + 1 \
             WHERE session_id = $1 AND status = 'ACTIVE' AND edit_count < $2",
            &[&session_id.as_bytes().as_slice(), &max_i64],
        )
        .map_err(|e| RuntimeError::State(format!("increment edit_count: {e}")))?;
    if updated != 1 {
        return Err(RuntimeError::Conflict(
            "session MAX_EDIT_EVENTS exhausted or session not active",
        ));
    }
    Ok(())
}

fn upsert_staged_row(
    tx: &mut Transaction<'_>,
    session_id: ObjectId,
    path: &str,
    deleted: bool,
    obj: &WorkspaceObject,
) -> Result<(), RuntimeError> {
    let mode_i64 = i64::from(obj.mode());
    let is_dir = obj.is_directory();
    tx.execute(
        "INSERT INTO ee_staged_entries \
         (session_id, entry_path, deleted, is_directory, file_mode, content_bytes) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (session_id, entry_path) DO UPDATE \
         SET deleted = EXCLUDED.deleted, is_directory = EXCLUDED.is_directory, \
             file_mode = EXCLUDED.file_mode, content_bytes = EXCLUDED.content_bytes",
        &[
            &session_id.as_bytes().as_slice(),
            &path,
            &deleted,
            &is_dir,
            &mode_i64,
            &obj.bytes(),
        ],
    )
    .map_err(|e| RuntimeError::State(format!("upsert staged entry: {e}")))?;
    Ok(())
}

fn persist_frozen_review(
    tx: &mut Transaction<'_>,
    session_id: ObjectId,
    manifest: &FrozenCandidateManifest,
) -> Result<(), RuntimeError> {
    let sid = session_id.as_bytes().as_slice();
    let rdig = manifest.review_digest().as_slice();
    let base_i64 = manifest.base_revision() as i64;
    let ch_i64 = manifest.changes().len() as i64;
    tx.execute(
        "INSERT INTO ee_frozen_reviews \
         (session_id, review_digest, base_revision, base_manifest_digest, \
          candidate_manifest_digest, changed_count, canonical_manifest_bytes) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        &[
            &sid,
            &rdig,
            &base_i64,
            &manifest.base_manifest_digest().as_slice(),
            &manifest.candidate_manifest_digest().as_slice(),
            &ch_i64,
            &manifest.canonical_bytes(),
        ],
    )
    .map_err(|e| RuntimeError::State(format!("insert frozen review: {e}")))?;
    tx.execute(
        "UPDATE ee_fleet_sessions SET status = 'FROZEN', frozen_review_digest = $2 \
         WHERE session_id = $1 AND status = 'ACTIVE'",
        &[&sid, &rdig],
    )
    .map_err(|e| RuntimeError::State(format!("mark session frozen: {e}")))?;
    Ok(())
}

pub(crate) fn insert_published_tree(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    workspace_name: &str,
    revision: u64,
    tree: &BTreeMap<String, WorkspaceObject>,
) -> Result<(), RuntimeError> {
    if tree.len() > MAX_ENTRIES
        || tree.values().map(|o| o.bytes().len()).sum::<usize>() > MAX_TOTAL_BYTES
    {
        return Err(RuntimeError::Conflict("published tree exceeds size bounds"));
    }
    let rev_i64 = revision as i64;
    for (path, obj) in tree {
        let mode_i64 = i64::from(obj.mode());
        let is_dir = obj.is_directory();
        tx.execute(
            "INSERT INTO ee_published_entries \
             (deployment_bytes, workspace_name, revision, entry_path, is_directory, file_mode, content_bytes) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &dep_bytes,
                &workspace_name,
                &rev_i64,
                &path.as_str(),
                &is_dir,
                &mode_i64,
                &obj.bytes(),
            ],
        )
        .map_err(|e| RuntimeError::State(format!("insert published entry: {e}")))?;
    }
    Ok(())
}

pub(crate) fn build_merged_candidate_tree(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    sess: &LoadedSessionRow,
) -> Result<BTreeMap<String, WorkspaceObject>, RuntimeError> {
    let mut tree = load_published_tree(
        tx,
        dep_bytes,
        sess.workspace_name.as_str(),
        sess.base_revision,
    )?;
    let rows = tx
        .query(
            "SELECT entry_path, deleted, is_directory, file_mode, content_bytes \
             FROM ee_staged_entries WHERE session_id = $1 ORDER BY entry_path ASC",
            &[&sess.session_id.as_bytes().as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("load staged overlay: {e}")))?;
    for r in rows {
        let path: String = r.get(0);
        let deleted: bool = r.get(1);
        if deleted {
            tree.remove(&path);
        } else {
            let is_dir: bool = r.get(2);
            let mode = u32::try_from(r.get::<_, i64>(3))
                .map_err(|_| RuntimeError::State("corrupt staged file_mode".into()))?;
            let data: Vec<u8> = r.get(4);
            tree.insert(path, WorkspaceObject::from_db_checked(is_dir, mode, data)?);
        }
    }
    Ok(tree)
}
