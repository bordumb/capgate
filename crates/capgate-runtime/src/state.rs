//! Durable single-writer SQLite WAL store for deployments, epoch/clock high-water marks,
//! stream counters, permanent tombstones, dispatch claims, and signed log export (Spec 0001 §4.D.2).

pub(crate) mod attempts;
pub use attempts::{AttemptPhase, IncompleteAttempt};
pub(crate) mod backend;
mod epochs;
mod exports;
mod log;
pub(crate) mod ownership;
mod paths;
pub(crate) mod quotas;
mod replay;
mod snapshots;
pub(crate) mod trust;

use crate::RuntimeError;
use capgate_crypto::{
    EpochInterval, StreamKey, TombstoneKey, ValidatedEpoch, VerifyOptions, verify_log_from_genesis,
};
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, DecisionFrameV1, DecisionKind, Deployment,
    DispatchRecordBody, ExecRecordBody, ObjectId, PolicyRecord, RecordDomain, RequestKind,
    RevokeSubmission, TrustBundle, TrustRole, decode_envelope,
};
pub(crate) use epochs::*;
pub(crate) use log::*;
pub(crate) use paths::*;
use replay::verify_log_consistency;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Controls whether JSONL prefix comparison scans from byte `0` or verifies the
/// cached anchor line + tail incrementally between full scans (`Spec 0035 §3.1`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExportVerifyMode {
    Full,
    Incremental,
}

/// Monotonic-anchored wall clock rejecting backward jumps and excessive drift (§4.D.2 item 1).
/// Preserves subsecond precision through anchor + elapsed addition, then floors once to seconds.
#[derive(Debug, Clone)]
pub struct AnchoredClock {
    anchor_wall: Duration,
    anchor_instant: Instant,
}

impl AnchoredClock {
    pub fn from_system_checked(high_water_s: u64) -> Result<Self, RuntimeError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| RuntimeError::Clock("system clock before UNIX epoch"))?;
        if now.as_secs() < high_water_s {
            return Err(RuntimeError::Clock(
                "system clock is behind persisted high-water mark",
            ));
        }
        Ok(Self {
            anchor_wall: now,
            anchor_instant: Instant::now(),
        })
    }

    pub fn fixed_for_test(now_s: u64) -> Self {
        Self {
            anchor_wall: Duration::from_secs(now_s),
            anchor_instant: Instant::now(),
        }
    }

    pub fn sample_checked(&self, high_water_s: u64, max_skew_s: u64) -> Result<u64, RuntimeError> {
        let mono = self
            .anchor_wall
            .checked_add(self.anchor_instant.elapsed())
            .ok_or(RuntimeError::Clock("clock overflow"))?;
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| RuntimeError::Clock("system clock before UNIX epoch"))?;
        let mono_s = mono.as_secs();
        if wall.as_secs().abs_diff(mono_s) > max_skew_s {
            return Err(RuntimeError::Clock(
                "wall clock drifted beyond policy skew vs monotonic anchor",
            ));
        }
        if mono_s < high_water_s {
            return Err(RuntimeError::Clock("sampled time precedes high-water mark"));
        }
        Ok(mono_s)
    }
}

/// Persisted pending/claimed attempt row for recovery and dispatch linearization.
#[derive(Debug, Clone)]
pub struct AttemptRow {
    pub auth_receipt_id: ObjectId,
    pub attempt_id: ObjectId,
    pub status: String, // "PENDING" | "CLAIMED" | "TERMINAL"
    pub submission_bytes: Vec<u8>,
    pub call_bytes: Vec<u8>,
    pub executor_id: Option<String>,
    pub started_at: Option<u64>,
}

/// Lossless raw OS-byte export pin pair `(jsonl_pin, sidecar_pin)`.
pub type PinnedExportPaths = (Option<Vec<u8>>, Option<Vec<u8>>);

/// Owned advisory `flock` handle for a SQLite database inode that explicitly unlocks on `Drop`
/// so an inherited descriptor in a concurrent fork cannot retain the lock after the last owner exits.
#[derive(Debug)]
pub struct DbInodeLock(std::fs::File);

impl Drop for DbInodeLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: `self.0` is an owned open file descriptor; `LOCK_UN` releases its advisory lock.
            unsafe {
                let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

/// Compact in-memory index of derived observation action IDs (`log_index`-ordered on disk)
/// so live `ActionSubmission` checks reject collisions in `O(1)` without random B-tree writes.
#[derive(Default)]
pub(crate) struct ObsActionIndex {
    streams: std::collections::HashMap<Vec<u8>, u32>,
    used: std::collections::HashSet<(u32, [u8; 16])>,
}

impl ObsActionIndex {
    pub(crate) fn contains(&self, stream_key: &[u8], action_id: ObjectId) -> bool {
        self.streams
            .get(stream_key)
            .is_some_and(|&sid| self.used.contains(&(sid, *action_id.as_bytes())))
    }

    pub(crate) fn insert(&mut self, stream_key: &[u8], action_id: ObjectId) -> bool {
        let sid = if let Some(&id) = self.streams.get(stream_key) {
            id
        } else {
            let next = self.streams.len() as u32;
            self.streams.insert(stream_key.to_vec(), next);
            next
        };
        self.used.insert((sid, *action_id.as_bytes()))
    }

    fn load_from_conn(conn: &Connection) -> Result<Self, RuntimeError> {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'observation_action_ids')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        if !exists {
            return Ok(Self::default());
        }
        let mut idx = Self::default();
        let mut stmt = conn
            .prepare(
                "SELECT stream_key, action_ids FROM observation_action_ids ORDER BY log_index ASC",
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| RuntimeError::State(e.to_string()))?
        {
            let sk: Vec<u8> = row.get(0).map_err(|e| RuntimeError::State(e.to_string()))?;
            let packed: Vec<u8> = row.get(1).map_err(|e| RuntimeError::State(e.to_string()))?;
            if !packed.len().is_multiple_of(16) {
                return Err(RuntimeError::State(
                    "corrupt observation_action_ids packed length".into(),
                ));
            }
            for chunk in packed.chunks_exact(16) {
                let mut raw = [0u8; 16];
                raw.copy_from_slice(chunk);
                let aid = ObjectId::from_bytes(raw)?;
                if !idx.insert(&sk, aid) {
                    return Err(RuntimeError::State(
                        "duplicate action_id in observation_action_ids".into(),
                    ));
                }
            }
        }
        Ok(idx)
    }
}

/// Durable SQLite WAL transactional state authority holding an inode-bound `flock` on the DB file.
pub struct StateStore {
    conn: Connection,
    exports: exports::ExportCache,
    obs_action_ids: ObsActionIndex,
    db_path: PathBuf,
    #[cfg(unix)]
    db_identity: (u64, u64),
    lock_path: PathBuf,
    _lock_file: std::sync::Arc<DbInodeLock>,
    last_open_replayed_records: u64,
}

impl StateStore {
    /// Provision a brand-new deployment store without a bound root (prefer `provision_with_window`).
    pub fn provision(path: &Path, initial_epoch: &ValidatedEpoch) -> Result<Self, RuntimeError> {
        let (vf, vu) = default_epoch_window(initial_epoch)?;
        Self::provision_inner(path, initial_epoch, None, vf, vu)
    }

    /// Provision a brand-new deployment store bound permanently to a workspace root `(dev, ino)`
    /// using the initial trust bundle's outer `[min_valid_from, max_valid_until)` window.
    /// Rejects any database path located inside the workspace root directory.
    pub fn provision_with_root(
        path: &Path,
        initial_epoch: &ValidatedEpoch,
        workspace_root: &Path,
    ) -> Result<Self, RuntimeError> {
        let (vf, vu) = default_epoch_window(initial_epoch)?;
        Self::provision_with_window(path, initial_epoch, workspace_root, vf, vu)
    }

    /// Provision a brand-new deployment store bound permanently to a workspace root `(dev, ino)`
    /// AND an explicit half-open `[valid_from, valid_until)` effective window (§4.A.2, P1-3d).
    pub fn provision_with_window(
        path: &Path,
        initial_epoch: &ValidatedEpoch,
        workspace_root: &Path,
        valid_from: u64,
        valid_until: u64,
    ) -> Result<Self, RuntimeError> {
        let (dev, ino) = stat_dir_identity(workspace_root)?;
        ensure_outside_workspace_dir(path, workspace_root)?;
        Self::provision_inner(
            path,
            initial_epoch,
            Some((dev, ino)),
            valid_from,
            valid_until,
        )
    }

    fn provision_inner(
        path: &Path,
        initial_epoch: &ValidatedEpoch,
        root_id: Option<(u64, u64)>,
        valid_from: u64,
        valid_until: u64,
    ) -> Result<Self, RuntimeError> {
        validate_window_bounds(valid_from, valid_until)?;
        if path.exists() || std::fs::symlink_metadata(path).is_ok() {
            return Err(RuntimeError::State(
                "store already exists; refusing reset".into(),
            ));
        }
        // Reject ANY pre-existing SQLite companion (-wal, -shm, -journal) before opening SQLite
        // so fresh provisioning can never delete or consume an existing sentinel file (even 0600).
        for comp in database_paths(path).into_iter().skip(1) {
            match std::fs::symlink_metadata(&comp) {
                Ok(_) => {
                    return Err(RuntimeError::State(format!(
                        "database companion already exists ({}); refusing provision",
                        comp.display()
                    )));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(RuntimeError::State(format!(
                        "stat database companion ({}): {e}",
                        comp.display()
                    )));
                }
            }
        }
        // Create the DB file exclusively first so we can lock by its stable (dev, ino) identity
        // without conflicting with SQLite's own internal locking on macOS/Linux.
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| RuntimeError::State(format!("create db: {e}")))?;
        }
        let (lock_file, db_identity, lock_path) = acquire_db_inode_lock(path)?;
        verify_private_db_file(&lock_path, "lock")?;
        let canon_db = canonical_export_path(path)?;
        let mut conn =
            Connection::open(&canon_db).map_err(|e| RuntimeError::State(e.to_string()))?;
        verify_db_file_unchanged(&canon_db, db_identity)?;
        configure_and_verify_pragmas(&conn)?;
        conn.execute_batch(SCHEMA_SQL)
            .and_then(|()| conn.execute_batch(CREATE_SCHEDULE_TABLES))
            .and_then(|()| conn.execute_batch(snapshots::CREATE_SNAPSHOT_TABLES))
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let dep_bytes = initial_epoch.policy().deployment.to_bytes();
        let (rdev, rino) = root_id
            .map(|(d, i)| (Some(d as i64), Some(i as i64)))
            .unwrap_or((None, None));
        tx.execute(
            "INSERT INTO meta (id, deployment, current_epoch, clock_hwm, provisioned, export_halted, ws_dev, ws_ino) \
             VALUES (1, ?1, ?2, 0, 1, 0, ?3, ?4)",
            params![dep_bytes, initial_epoch.policy().epoch as i64, rdev, rino],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "INSERT INTO epochs (epoch, policy_bytes, trust_bytes, policy_digest) VALUES (?1, ?2, ?3, ?4)",
            params![
                initial_epoch.policy().epoch as i64,
                initial_epoch.policy_bytes(),
                initial_epoch.trust_bytes(),
                initial_epoch.policy_digest().as_bytes().as_slice(),
            ],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "INSERT INTO epoch_windows (epoch, valid_from, valid_until) VALUES (?1, ?2, ?3)",
            params![
                initial_epoch.policy().epoch as i64,
                valid_from as i64,
                valid_until as i64,
            ],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        attempts::init_outcomes(&conn)?;
        ownership::rebuild(&conn)?;
        quotas::rebuild(&conn, &initial_epoch.policy().deployment)?;
        prepare_lookup_indexes(&conn)?;
        Ok(Self {
            conn,
            db_path: canon_db,
            exports: exports::ExportCache::default(),
            obs_action_ids: ObsActionIndex::default(),
            #[cfg(unix)]
            db_identity,
            lock_path,
            _lock_file: std::sync::Arc::new(DbInodeLock(lock_file)),
            last_open_replayed_records: 0,
        })
    }

    /// Open an already-provisioned store with inode-bound lock (rejecting symlinks), using a
    /// verified signed checkpoint snapshot for bounded `O(tail)` replay when present or falling
    /// back to full genesis replay when no snapshot table/row exists (`Spec 0027 §3.3`).
    pub fn open_existing(
        path: &Path,
        expected_deployment: &Deployment,
    ) -> Result<Self, RuntimeError> {
        Self::open_inner(path, expected_deployment, OpenMode::SnapshotAccelerated)
    }

    /// Open an already-provisioned store performing full `#1..=head` genesis verification even
    /// when a signed checkpoint snapshot is persisted (`Spec 0027 §3.3`, `--verify-from-genesis`).
    pub fn open_full_genesis(
        path: &Path,
        expected_deployment: &Deployment,
    ) -> Result<Self, RuntimeError> {
        Self::open_inner(path, expected_deployment, OpenMode::FullGenesis)
    }

    /// Install an independently pinned schedule on a store created before epoch windows.
    /// Existing schedules (including partial ones) are never overwritten.
    pub fn migrate_epoch_windows(
        path: &Path,
        expected_deployment: &Deployment,
        intervals: &[EpochInterval],
    ) -> Result<(), RuntimeError> {
        Self::open_inner(path, expected_deployment, OpenMode::Migrate(intervals)).map(drop)
    }

    /// Number of signed log records replayed during the startup open of this store.
    pub const fn last_open_replayed_records(&self) -> u64 {
        self.last_open_replayed_records
    }

    fn open_inner(
        path: &Path,
        expected_deployment: &Deployment,
        mode: OpenMode<'_>,
    ) -> Result<Self, RuntimeError> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|_| RuntimeError::State("state store does not exist".into()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(RuntimeError::State(
                "state store path must be an ordinary non-symlink file".into(),
            ));
        }
        // Acquire exclusive flock on the database inode BEFORE opening SQLite so aliases fail immediately.
        let (lock_file, db_identity, lock_path) = acquire_db_inode_lock(path)?;
        let canon_db = canonical_export_path(path)?;
        let mut conn =
            Connection::open(&canon_db).map_err(|e| RuntimeError::State(e.to_string()))?;
        verify_db_file_unchanged(&canon_db, db_identity)?;
        verify_db_and_companions_private(&canon_db, &lock_path)?;
        // Check the deployment before touching the schema or persistent PRAGMAs.
        let row: Option<(Vec<u8>, i64)> = conn
            .query_row(
                "SELECT deployment, provisioned FROM meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let (dep_bytes, provisioned) =
            row.ok_or_else(|| RuntimeError::State("store missing meta row".into()))?;
        if provisioned != 1 || dep_bytes != expected_deployment.to_bytes() {
            return Err(RuntimeError::State(
                "store deployment mismatch or unprovisioned".into(),
            ));
        }
        attempts::init_outcomes(&conn)?;
        let replayed = verify_and_prepare_store(&mut conn, expected_deployment, mode)?;
        let obs_action_ids = ObsActionIndex::load_from_conn(&conn)?;
        Ok(Self {
            conn,
            db_path: canon_db,
            exports: exports::ExportCache::default(),
            obs_action_ids,
            #[cfg(unix)]
            db_identity,
            lock_path,
            _lock_file: std::sync::Arc::new(DbInodeLock(lock_file)),
            last_open_replayed_records: replayed,
        })
    }

    pub(crate) fn lock_lease(&self) -> std::sync::Arc<DbInodeLock> {
        std::sync::Arc::clone(&self._lock_file)
    }

    pub(crate) fn db_path(&self) -> &Path {
        &self.db_path
    }
    #[cfg(test)]
    pub(crate) fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    pub fn workspace_binding(&self) -> Result<Option<(u64, u64)>, RuntimeError> {
        let (dev, ino): (Option<i64>, Option<i64>) = self
            .conn
            .query_row("SELECT ws_dev, ws_ino FROM meta WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        match (dev, ino) {
            (Some(d), Some(i)) => Ok(Some((d as u64, i as u64))),
            (None, None) => Ok(None),
            _ => Err(RuntimeError::State("corrupt workspace root binding".into())),
        }
    }

    /// Query settled, reserved, and released quota slot counts for `tombstone`.
    pub fn quota_usage(
        &self,
        tombstone: &TombstoneKey,
    ) -> Result<crate::adapter::QuotaPoolCounts, RuntimeError> {
        quotas::usage(&self.conn, tombstone)
    }
}

enum OpenMode<'a> {
    SnapshotAccelerated,
    FullGenesis,
    Migrate(&'a [EpochInterval]),
}

fn verify_and_prepare_store(
    conn: &mut Connection,
    expected_deployment: &Deployment,
    mode: OpenMode<'_>,
) -> Result<u64, RuntimeError> {
    match mode {
        OpenMode::Migrate(intervals) => {
            let jmode: String = conn
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            if !jmode.eq_ignore_ascii_case("wal") {
                return Err(RuntimeError::State(
                    "legacy store must already use WAL".into(),
                ));
            }
            configure_and_verify_pragmas(conn)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            install_epoch_windows(&tx, expected_deployment, intervals)?;
            let replayed = verify_log_consistency(&tx, expected_deployment)?;
            tx.commit()
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            finish_full_genesis_setup(conn, expected_deployment)?;
            Ok(replayed)
        }
        OpenMode::FullGenesis => {
            let replayed = verify_log_consistency(conn, expected_deployment)?;
            configure_and_verify_pragmas(conn)?;
            finish_full_genesis_setup(conn, expected_deployment)?;
            Ok(replayed)
        }
        OpenMode::SnapshotAccelerated => {
            if let Some(tail_replayed) =
                snapshots::try_open_from_snapshot(conn, expected_deployment)?
            {
                configure_and_verify_pragmas(conn)?;
                conn.execute_batch(snapshots::CREATE_SNAPSHOT_TABLES)
                    .map_err(|e| RuntimeError::State(e.to_string()))?;
                prepare_lookup_indexes_fast(conn)?;
                return Ok(tail_replayed);
            }
            let replayed = verify_log_consistency(conn, expected_deployment)?;
            configure_and_verify_pragmas(conn)?;
            finish_full_genesis_setup(conn, expected_deployment)?;
            Ok(replayed)
        }
    }
}

fn finish_full_genesis_setup(
    conn: &Connection,
    expected_deployment: &Deployment,
) -> Result<(), RuntimeError> {
    conn.execute_batch(snapshots::CREATE_SNAPSHOT_TABLES)
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    ownership::rebuild(conn)?;
    quotas::rebuild(conn, expected_deployment)?;
    prepare_lookup_indexes(conn)
}

fn prepare_lookup_indexes_fast(conn: &Connection) -> Result<(), RuntimeError> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS capgate_policy_digest ON epochs(policy_digest);
         CREATE INDEX IF NOT EXISTS capgate_checkpoints ON log(log_index) WHERE domain = 8;",
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
    attempts::ensure_index_present(conn)
}
/// Reject symlinks, non-regular files, and multiply-linked (hard-linked) DB files, and lock a
/// companion lockfile in the canonical parent directory keyed by `(st_dev, st_ino)`.
fn acquire_db_inode_lock(
    db_path: &Path,
) -> Result<(std::fs::File, (u64, u64), PathBuf), RuntimeError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let meta = std::fs::symlink_metadata(db_path)
        .map_err(|e| RuntimeError::State(format!("stat db for lock: {e}")))?;
    check_db_metadata(&meta, "database")?;
    let db_identity = (meta.dev(), meta.ino());
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = std::fs::canonicalize(parent)
        .map_err(|e| RuntimeError::State(format!("canonicalize db parent: {e}")))?;
    let lock_path = database_lock_path(&canon_parent, &meta);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .map_err(|e| RuntimeError::State(format!("open inode lock file: {e}")))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(RuntimeError::State(
            "state store is already locked by another active gateway".into(),
        ));
    }
    Ok((file, db_identity, lock_path))
}

fn verify_db_file_unchanged(db_path: &Path, expected_id: (u64, u64)) -> Result<(), RuntimeError> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(db_path)
        .map_err(|e| RuntimeError::State(format!("re-stat db: {e}")))?;
    check_db_metadata(&meta, "database")?;
    if (meta.dev(), meta.ino()) != expected_id {
        return Err(RuntimeError::State(
            "database file changed identity during open".into(),
        ));
    }
    Ok(())
}

fn configure_and_verify_pragmas(conn: &Connection) -> Result<(), RuntimeError> {
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(RuntimeError::State(format!(
            "failed to enable WAL mode (got {mode})"
        )));
    }
    conn.execute_batch(
        "PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA cache_size = -65536;",
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
    let sync: i64 = conn
        .query_row("PRAGMA synchronous;", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    if sync != 2 {
        return Err(RuntimeError::State(format!(
            "failed to verify synchronous=FULL (got {sync})"
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn check_db_metadata(meta: &std::fs::Metadata, label: &str) -> Result<(), RuntimeError> {
    use std::os::unix::fs::MetadataExt;
    crate::files::check_regular(meta, label, true).map_err(RuntimeError::State)?;
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(RuntimeError::State(format!(
            "{label} file must be owned by the current user"
        )));
    }
    Ok(())
}

fn verify_private_db_file(path: &Path, label: &str) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| RuntimeError::State(format!("stat {label} file: {e}")))?;
        check_db_metadata(&meta, label)?;
    }
    #[cfg(not(unix))]
    let _ = (path, label);
    Ok(())
}

fn verify_db_and_companions_private(db_path: &Path, lock_path: &Path) -> Result<(), RuntimeError> {
    verify_private_db_file(db_path, "database")?;
    verify_private_db_file(lock_path, "lock")?;
    for p in database_paths(db_path).into_iter().skip(1) {
        match std::fs::symlink_metadata(&p) {
            Ok(_) => verify_private_db_file(&p, "database companion")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(RuntimeError::State(format!("stat database companion: {e}")));
            }
        }
    }
    Ok(())
}

const CREATE_SCHEDULE_TABLES: &str = r#"
CREATE TABLE IF NOT EXISTS epoch_windows (
    epoch INTEGER PRIMARY KEY,
    valid_from INTEGER NOT NULL,
    valid_until INTEGER NOT NULL,
    CHECK (valid_from < valid_until)
);
CREATE TABLE IF NOT EXISTS checkpoint_debt (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    required INTEGER NOT NULL DEFAULT 0
);
"#;

// Install on upgrade as well as provision. Existing writers maintain these
// ordinary SQLite indexes, including when rolling back to an older binary.
fn prepare_lookup_indexes(conn: &Connection) -> Result<(), RuntimeError> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS capgate_policy_digest ON epochs(policy_digest);
         CREATE INDEX IF NOT EXISTS capgate_checkpoints ON log(log_index) WHERE domain = 8;",
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
    attempts::prepare_index(conn)
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    deployment BLOB NOT NULL,
    current_epoch INTEGER NOT NULL,
    clock_hwm INTEGER NOT NULL,
    provisioned INTEGER NOT NULL,
    export_halted INTEGER NOT NULL DEFAULT 0,
    export_jsonl_path TEXT,
    export_sidecar_path TEXT,
    ws_dev INTEGER,
    ws_ino INTEGER
);
CREATE TABLE epochs (
    epoch INTEGER PRIMARY KEY,
    policy_bytes BLOB NOT NULL,
    trust_bytes BLOB NOT NULL,
    policy_digest BLOB NOT NULL
);
CREATE TABLE root_bindings (
    root_key BLOB PRIMARY KEY,
    hop0_bytes BLOB NOT NULL
);
CREATE TABLE streams (
    stream_key BLOB PRIMARY KEY,
    seq INTEGER NOT NULL
);
CREATE TABLE tombstones (
    tombstone_key BLOB PRIMARY KEY
);
CREATE TABLE action_ids (
    stream_key BLOB NOT NULL,
    action_id BLOB NOT NULL,
    submission_bytes BLOB NOT NULL,
    auth_record BLOB NOT NULL,
    PRIMARY KEY (stream_key, action_id)
);
CREATE TABLE order_ids (
    deployment BLOB NOT NULL,
    issuer_kid BLOB NOT NULL,
    order_id BLOB NOT NULL,
    submission_bytes BLOB NOT NULL,
    auth_record BLOB NOT NULL,
    PRIMARY KEY (deployment, issuer_kid, order_id)
);
CREATE TABLE attempts (
    auth_receipt_id BLOB PRIMARY KEY,
    attempt_id BLOB UNIQUE NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'CLAIMED', 'TERMINAL')),
    submission_bytes BLOB NOT NULL,
    call_bytes BLOB NOT NULL,
    executor_id TEXT,
    started_at INTEGER
);
CREATE TABLE log (
    log_index INTEGER PRIMARY KEY,
    domain INTEGER NOT NULL,
    record_bytes BLOB NOT NULL,
    record_hash BLOB NOT NULL
);
"#;
