//! Durable single-writer SQLite WAL store for deployments, epoch/clock high-water marks,
//! stream counters, permanent tombstones, dispatch claims, and signed log export (Spec 0001 §4.D.2).

use crate::RuntimeError;
use capgate_crypto::{
    EpochInterval, StreamKey, TombstoneKey, ValidatedEpoch, VerifyOptions, digest_slot,
    verify_log_from_genesis,
};
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, DecisionFrameV1, DecisionKind, Deployment,
    DispatchRecordBody, ExecRecordBody, ObjectId, PolicyRecord, RecordDomain, RequestKind,
    RevokeSubmission, TrustBundle, TrustRole, decode_envelope,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

/// Durable SQLite WAL transactional state authority holding an inode-bound `flock` on the DB file.
pub struct StateStore {
    conn: Connection,
    db_path: PathBuf,
    #[cfg(unix)]
    db_identity: (u64, u64),
    lock_path: PathBuf,
    _lock_file: std::sync::Arc<std::fs::File>,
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
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut s = path.as_os_str().to_os_string();
            s.push(suffix);
            let comp = PathBuf::from(s);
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
        Ok(Self {
            conn,
            db_path: canon_db,
            #[cfg(unix)]
            db_identity,
            lock_path,
            _lock_file: std::sync::Arc::new(lock_file),
        })
    }

    /// Open an already-provisioned store with inode-bound lock (rejecting symlinks) and full
    /// signed-log replay reconciliation against durable state.
    pub fn open_existing(
        path: &Path,
        expected_deployment: &Deployment,
    ) -> Result<Self, RuntimeError> {
        Self::open_inner(path, expected_deployment, None)
    }

    /// Install an independently pinned schedule on a store created before epoch windows.
    /// Existing schedules (including partial ones) are never overwritten.
    pub fn migrate_epoch_windows(
        path: &Path,
        expected_deployment: &Deployment,
        intervals: &[EpochInterval],
    ) -> Result<(), RuntimeError> {
        Self::open_inner(path, expected_deployment, Some(intervals)).map(drop)
    }

    fn open_inner(
        path: &Path,
        expected_deployment: &Deployment,
        migration: Option<&[EpochInterval]>,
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
        if let Some(intervals) = migration {
            // A legacy Capgate database is already in WAL mode. Refuse to change
            // journal mode on an unverified database during migration.
            let mode: String = conn
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            if !mode.eq_ignore_ascii_case("wal") {
                return Err(RuntimeError::State(
                    "legacy store must already use WAL".into(),
                ));
            }
            configure_and_verify_pragmas(&conn)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            install_epoch_windows(&tx, expected_deployment, intervals)?;
            verify_log_consistency(&tx, expected_deployment)?;
            tx.commit()
                .map_err(|e| RuntimeError::State(e.to_string()))?;
        } else {
            verify_log_consistency(&conn, expected_deployment)?;
            configure_and_verify_pragmas(&conn)?;
        }
        Ok(Self {
            conn,
            db_path: canon_db,
            #[cfg(unix)]
            db_identity,
            lock_path,
            _lock_file: std::sync::Arc::new(lock_file),
        })
    }

    pub(crate) fn lock_lease(&self) -> std::sync::Arc<std::fs::File> {
        std::sync::Arc::clone(&self._lock_file)
    }

    pub(crate) fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Reject export targets that match the SQLite DB, WAL, SHM, journal, or lockfile
    /// (by canonical path, ASCII case-folded companion name in DB dir, or existing inode).
    pub(crate) fn reserved_companion_paths(&self) -> Vec<PathBuf> {
        let db_os = self.db_path.as_os_str().to_string_lossy();
        vec![
            self.db_path.clone(),
            PathBuf::from(format!("{db_os}-wal")),
            PathBuf::from(format!("{db_os}-shm")),
            PathBuf::from(format!("{db_os}-journal")),
            self.lock_path.clone(),
        ]
    }

    pub(crate) fn ensure_not_store_path(&self, candidate: &Path) -> Result<(), RuntimeError> {
        let mut reserved = vec![self.db_path.clone(), self.lock_path.clone()];
        let db_os = self.db_path.as_os_str().to_string_lossy();
        reserved.push(PathBuf::from(format!("{db_os}-wal")));
        reserved.push(PathBuf::from(format!("{db_os}-shm")));
        reserved.push(PathBuf::from(format!("{db_os}-journal")));

        let cand_abs =
            normalize_export_path_lossless(candidate).unwrap_or_else(|_| candidate.to_path_buf());
        let cand_parent = cand_abs.parent();
        let cand_name_low = cand_abs
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase());

        for r in &reserved {
            if candidate == r || cand_abs == *r {
                return Err(RuntimeError::State(
                    "export path must not target database, WAL, SHM, journal, or lock file".into(),
                ));
            }
            if let (Some(cp), Some(rp), Some(cn), Some(rn)) = (
                cand_parent,
                r.parent(),
                cand_name_low.as_deref(),
                r.file_name()
                    .map(|n| n.to_string_lossy().to_ascii_lowercase()),
            ) && cp == rp
                && cn == rn
            {
                return Err(RuntimeError::State(
                    "export path collides (case-insensitively) with database, WAL, SHM, journal, or lock file".into(),
                ));
            }
        }
        #[cfg(unix)]
        if let Ok(cand_meta) = std::fs::symlink_metadata(candidate) {
            use std::os::unix::fs::MetadataExt;
            let cand_id = (cand_meta.dev(), cand_meta.ino());
            if cand_id == self.db_identity {
                return Err(RuntimeError::State(
                    "export path resolves to the active database inode".into(),
                ));
            }
            for r in &reserved[1..] {
                if let Ok(rm) = std::fs::symlink_metadata(r)
                    && cand_id == (rm.dev(), rm.ino())
                {
                    return Err(RuntimeError::State(
                        "export path resolves to a reserved database companion/lock inode".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Preflight JSONL destination before dispatch/recovery: verify parent is a directory,
    /// propagate non-`NotFound` errors (`ENOTDIR`, `ENAMETOOLONG`, etc.), and verify any existing
    /// file is a regular non-symlink, single-link, exact `0600` prefix of the authoritative log.
    /// Returns `ExportPreflightError::PrefixConflict` on confirmed content/prefix divergence so
    /// admission can halt durably.
    pub(crate) fn preflight_jsonl_export(
        &self,
        canon_export: &Path,
    ) -> Result<(), ExportPreflightError> {
        use std::io::Read;
        let parent = canon_export.parent().unwrap_or_else(|| Path::new("."));
        let pmeta = std::fs::symlink_metadata(parent).map_err(|e| {
            ExportPreflightError::InvalidTarget(RuntimeError::State(format!(
                "stat export parent: {e}"
            )))
        })?;
        if !pmeta.file_type().is_dir() {
            return Err(ExportPreflightError::InvalidTarget(RuntimeError::State(
                "export parent path is not a directory".into(),
            )));
        }
        let meta = match std::fs::symlink_metadata(canon_export) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(ExportPreflightError::InvalidTarget(RuntimeError::State(
                    format!("stat export: {e}"),
                )));
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(ExportPreflightError::InvalidTarget(RuntimeError::State(
                "export path must be an ordinary non-symlink file".into(),
            )));
        }
        let f = open_private_regular_checked(canon_export, true, false, false)
            .map_err(ExportPreflightError::InvalidTarget)?;
        // Stream SQLite rows alongside JSONL lines so preflight never buffers the full log (P1-8).
        let mut stmt = self
            .conn
            .prepare("SELECT record_bytes FROM log ORDER BY log_index ASC")
            .map_err(|e| ExportPreflightError::InvalidTarget(RuntimeError::State(e.to_string())))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| ExportPreflightError::InvalidTarget(RuntimeError::State(e.to_string())))?;
        use std::io::{BufRead, BufReader};
        let mut reader = BufReader::new(f);
        let mut line_buf = Vec::new();
        const MAX_JSONL_LINE_BYTES: usize = 16 * 1024 * 1024;
        let mut i = 0usize;
        while let Some(row) = rows
            .next()
            .map_err(|e| ExportPreflightError::InvalidTarget(RuntimeError::State(e.to_string())))?
        {
            let raw: Vec<u8> = row.get(0).map_err(|e| {
                ExportPreflightError::InvalidTarget(RuntimeError::State(e.to_string()))
            })?;
            line_buf.clear();
            let n = (&mut reader)
                .take((MAX_JSONL_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut line_buf)
                .map_err(|e| {
                    ExportPreflightError::InvalidTarget(RuntimeError::State(format!(
                        "read export: {e}"
                    )))
                })?;
            if n == 0 {
                return Ok(());
            }
            if line_buf.len() > MAX_JSONL_LINE_BYTES {
                // After a confirmed canonical prefix, an oversized line is a prefix conflict (P1-4c).
                return Err(if i > 0 {
                    ExportPreflightError::PrefixConflict(RuntimeError::State(format!(
                        "export conflict at record {} (line exceeds cap)",
                        i + 1
                    )))
                } else {
                    ExportPreflightError::InvalidTarget(RuntimeError::State(format!(
                        "export line {} exceeds cap",
                        i + 1
                    )))
                });
            }
            let line_str = match core::str::from_utf8(&line_buf) {
                Ok(s) => s,
                Err(_) => {
                    // After a confirmed canonical prefix, corrupt bytes are a PrefixConflict;
                    // at record 0, reject unrelated binary files without displacing pins (P1-4c).
                    return Err(if i > 0 {
                        ExportPreflightError::PrefixConflict(RuntimeError::State(
                            "export contains corrupt non-UTF-8 bytes after valid prefix".into(),
                        ))
                    } else {
                        ExportPreflightError::InvalidTarget(RuntimeError::State(
                            "export contains non-UTF-8 (not a canonical JSONL audit log)".into(),
                        ))
                    });
                }
            };
            let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            let exp_line = format!("{{\"record\":\"{hex}\"}}\n");
            if line_str == exp_line {
                i += 1;
                continue;
            }
            if !line_str.ends_with('\n') && exp_line.starts_with(line_str) {
                // Only valid if EOF immediately follows the torn final line.
                let mut probe = [0u8; 1];
                let more = reader.read(&mut probe).map_err(|e| {
                    ExportPreflightError::InvalidTarget(RuntimeError::State(format!(
                        "read export: {e}"
                    )))
                })?;
                if more == 0 {
                    return Ok(());
                }
            }
            if line_str.starts_with("{\"record\":\"") || i > 0 {
                return Err(ExportPreflightError::PrefixConflict(RuntimeError::State(
                    format!("export conflict at record {}", i + 1),
                )));
            }
            return Err(ExportPreflightError::InvalidTarget(RuntimeError::State(
                "existing file is not a canonical JSONL audit log".into(),
            )));
        }
        // Check trailing bytes after the authoritative log (including at genesis when i == 0)
        // using the exact same bounded first-line classifier as row 0 (P1-4d).
        line_buf.clear();
        let n = (&mut reader)
            .take((MAX_JSONL_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut line_buf)
            .map_err(|e| {
                ExportPreflightError::InvalidTarget(RuntimeError::State(format!(
                    "read export: {e}"
                )))
            })?;
        if n > 0 {
            if i > 0 {
                return Err(ExportPreflightError::PrefixConflict(RuntimeError::State(
                    "export contains extra records beyond authoritative log".into(),
                )));
            }
            if line_buf.len() > MAX_JSONL_LINE_BYTES {
                return Err(ExportPreflightError::InvalidTarget(RuntimeError::State(
                    "export line 1 exceeds cap".into(),
                )));
            }
            let line_str = core::str::from_utf8(&line_buf).map_err(|_| {
                ExportPreflightError::InvalidTarget(RuntimeError::State(
                    "export contains non-UTF-8 (not a canonical JSONL audit log)".into(),
                ))
            })?;
            if line_str.starts_with("{\"record\":\"") {
                return Err(ExportPreflightError::PrefixConflict(RuntimeError::State(
                    "export contains extra records beyond authoritative log".into(),
                )));
            }
            return Err(ExportPreflightError::InvalidTarget(RuntimeError::State(
                "existing file is not a canonical JSONL audit log".into(),
            )));
        }
        Ok(())
    }

    /// Reject overwriting an existing non-empty sidecar file unless it decodes cleanly as a
    /// history sidecar belonging to THIS deployment (streams bounded epoch pairs so arbitrary
    /// rotation counts work without rejecting valid >16 MiB sidecars).
    pub(crate) fn validate_existing_sidecar_for_deployment(
        &self,
        canon_sidecar: &Path,
    ) -> Result<(), RuntimeError> {
        use std::io::{BufReader, Read};
        let meta = match std::fs::symlink_metadata(canon_sidecar) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(RuntimeError::State(format!("stat sidecar: {e}"))),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(RuntimeError::State(
                "sidecar destination must be an ordinary non-symlink file".into(),
            ));
        }
        // Validate descriptor nlink and exact 0600 permissions BEFORE accepting empty files (P1-4a).
        let f = open_private_regular_checked(canon_sidecar, true, false, false)?;
        if meta.len() == 0 {
            return Ok(());
        }
        let expected_dep = self.current_epoch()?.policy().deployment.clone();
        let mut r = BufReader::new(f);
        let mut count = 0usize;
        let read_blob_stream = |rdr: &mut BufReader<std::fs::File>,
                                max_len: usize,
                                eof_ok: bool|
         -> Result<Option<Vec<u8>>, RuntimeError> {
            let mut len_buf = [0u8; 4];
            let mut got = 0usize;
            while got < 4 {
                let n = rdr
                    .read(&mut len_buf[got..])
                    .map_err(|e| RuntimeError::State(format!("read existing sidecar: {e}")))?;
                if n == 0 {
                    if got == 0 && eof_ok {
                        return Ok(None);
                    }
                    return Err(RuntimeError::State(
                        "existing sidecar file is truncated or invalid; refusing overwrite".into(),
                    ));
                }
                got += n;
            }
            let len = u32::from_le_bytes(len_buf) as usize;
            if len > max_len {
                return Err(RuntimeError::State(
                    "existing sidecar file is not a valid history sidecar; refusing overwrite"
                        .into(),
                ));
            }
            let mut buf = vec![0u8; len];
            rdr.read_exact(&mut buf).map_err(|_| {
                RuntimeError::State(
                    "existing sidecar file is truncated or invalid; refusing overwrite".into(),
                )
            })?;
            Ok(Some(buf))
        };
        while let Some(p_bytes) = read_blob_stream(&mut r, 4096, true)? {
            let t_bytes = read_blob_stream(&mut r, 1_048_576, false)?
                .expect("eof_ok=false never returns None");
            let p = PolicyRecord::decode_exact(&p_bytes).map_err(|_| {
                RuntimeError::State(
                    "existing sidecar file does not contain valid policy records; refusing overwrite"
                        .into(),
                )
            })?;
            let t = TrustBundle::decode_exact(&t_bytes).map_err(|_| {
                RuntimeError::State(
                    "existing sidecar file does not contain valid trust bundles; refusing overwrite"
                        .into(),
                )
            })?;
            let ep = ValidatedEpoch::validate(p, t).map_err(|_| {
                RuntimeError::State(
                    "existing sidecar file failed epoch validation; refusing overwrite".into(),
                )
            })?;
            if ep.policy().deployment != expected_dep {
                return Err(RuntimeError::State(
                    "existing sidecar file belongs to a different deployment; refusing overwrite"
                        .into(),
                ));
            }
            count += 1;
        }
        if count == 0 {
            return Err(RuntimeError::State(
                "existing sidecar file contains no epoch entries; refusing overwrite".into(),
            ));
        }
        Ok(())
    }

    /// Confirm `(index, hash)` matches an existing `Checkpoint` record in THIS store's log.
    pub fn verify_anchor_matches_log(
        &self,
        index: u64,
        hash: &[u8; 64],
    ) -> Result<(), RuntimeError> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT record_hash FROM log WHERE log_index = ?1 AND domain = 8",
                params![index as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        match row {
            Some(stored) if stored.as_slice() == hash.as_slice() => Ok(()),
            _ => Err(RuntimeError::State(
                "existing anchor does not match any checkpoint in this store; refusing overwrite"
                    .into(),
            )),
        }
    }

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

    pub fn is_checkpoint_required(&self) -> Result<bool, RuntimeError> {
        let v: Option<i64> = self
            .conn
            .query_row(
                "SELECT required FROM checkpoint_debt WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(v.unwrap_or(0) != 0)
    }

    /// Crate-private mark-only helper (P1-5d): clearing `checkpoint_debt` is only allowed
    /// atomically inside a successful `append_checkpoint` transaction.
    pub(crate) fn mark_checkpoint_required(&mut self) -> Result<(), RuntimeError> {
        self.conn
            .execute(
                "INSERT INTO checkpoint_debt (id, required) VALUES (1, 1) \
                 ON CONFLICT(id) DO UPDATE SET required = 1",
                [],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(())
    }

    pub fn is_export_halted(&self) -> Result<bool, RuntimeError> {
        let v: i64 = self
            .conn
            .query_row("SELECT export_halted FROM meta WHERE id = 1", [], |r| {
                r.get(0)
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(v != 0)
    }

    pub(crate) fn set_export_halted(
        &mut self,
        halted: bool,
        jsonl_pin: Option<&[u8]>,
        sidecar_pin: Option<&[u8]>,
    ) -> Result<(), RuntimeError> {
        self.conn
            .execute(
                "UPDATE meta SET export_halted = ?1, export_jsonl_path = ?2, export_sidecar_path = ?3 WHERE id = 1",
                params![i64::from(halted), jsonl_pin, sidecar_pin],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(())
    }

    pub fn pinned_export_paths(&self) -> Result<PinnedExportPaths, RuntimeError> {
        use rusqlite::types::Value;
        let to_bytes = |v: Value| match v {
            Value::Null => Ok(None),
            Value::Blob(b) => Ok(Some(b)),
            Value::Text(s) => Ok(Some(s.into_bytes())),
            _ => Err(RuntimeError::State("corrupt pinned export path".into())),
        };
        let (vj, vs): (Value, Value) = self
            .conn
            .query_row(
                "SELECT export_jsonl_path, export_sidecar_path FROM meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok((to_bytes(vj)?, to_bytes(vs)?))
    }

    pub fn clock_high_water(&self) -> Result<u64, RuntimeError> {
        load_clock_hwm(&self.conn)
    }

    /// Return the next unused action sequence (`last_seq + 1`, or `1` if unseen) for the given
    /// delegation chain and leaf key id. Enables durable resume across `mcp-proxy` restarts.
    pub fn next_seq_for_stream(
        &self,
        chain_bytes: &[u8],
        leaf_kid: &[u8; 32],
    ) -> Result<u64, RuntimeError> {
        let chain = capgate_protocol::DelegationChain::decode_exact(chain_bytes)?;
        self.next_seq_for_chain(&chain, leaf_kid)
    }

    pub(crate) fn next_seq_for_chain(
        &self,
        chain: &capgate_protocol::DelegationChain,
        leaf_kid: &[u8; 32],
    ) -> Result<u64, RuntimeError> {
        let hop0 = chain
            .hops()
            .first()
            .ok_or_else(|| RuntimeError::State("empty delegation chain".into()))?;
        let epoch = self.current_epoch()?;
        let sk = stream_db_key(&StreamKey {
            deployment_bytes: epoch.policy().deployment.to_bytes(),
            root_kid: hop0.body().parent_kid,
            chain_id: hop0.body().chain_id,
            leaf_kid: *leaf_kid,
        });
        let seq: Option<i64> = self
            .conn
            .query_row(
                "SELECT seq FROM streams WHERE stream_key = ?1",
                params![sk],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let next = seq
            .map(|v| (v as u64).checked_add(1))
            .unwrap_or(Some(1))
            .ok_or_else(|| RuntimeError::State("stream sequence exhausted".into()))?;
        Ok(next)
    }

    pub fn current_epoch(&self) -> Result<ValidatedEpoch, RuntimeError> {
        load_current_epoch(&self.conn)
    }

    /// Return the persisted `[valid_from, valid_until)` activation schedule for all stored epochs.
    pub fn epoch_intervals(&self) -> Result<Vec<EpochInterval>, RuntimeError> {
        let current = self.current_epoch()?;
        let history = load_all_epochs(&self.conn, &current.policy().deployment)?;
        load_verified_epoch_intervals(&self.conn, &history)
    }

    /// Install a strictly newer policy/trust epoch pinned to an explicit `expected_policy_digest`
    /// and half-open `[valid_from, valid_until)` effective window (§4.A.2, §4.D.2, P1-3d).
    /// Fails closed if:
    /// - `next.policy_digest()` does not match `expected_policy_digest`,
    /// - `valid_from >= valid_until` or exceeds signed 64-bit SQLite bounds,
    /// - current wall time `now` is outside `[valid_from, valid_until)` or behind `clock_hwm`,
    /// - the new start would erase the current window or leave a gap, or
    /// - any already-recorded log event has `recorded_at >= valid_from`.
    ///
    /// An early rotation shortens the current interval to end at the new start
    /// in the same transaction. Previously recorded events must remain covered.
    pub fn activate_epoch(
        &mut self,
        next: &ValidatedEpoch,
        expected_policy_digest: &[u8; 64],
        valid_from: u64,
        valid_until: u64,
    ) -> Result<(), RuntimeError> {
        validate_window_bounds(valid_from, valid_until)?;
        if next.policy_digest().as_bytes() != expected_policy_digest {
            return Err(RuntimeError::State(
                "new epoch policy_digest does not match pinned expected_policy_digest".into(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let current = load_current_epoch(&tx)?;
        if current.policy().deployment != next.policy().deployment {
            return Err(RuntimeError::State("epoch deployment mismatch".into()));
        }
        if current.policy().mode != next.policy().mode {
            return Err(RuntimeError::State(
                "enforcement mode cannot change after provisioning".into(),
            ));
        }
        if next.policy().epoch <= current.policy().epoch {
            return Err(RuntimeError::State(
                "new policy epoch must strictly increase".into(),
            ));
        }
        // Require persisted window on current epoch so partial epoch_windows can never occur.
        let (cur_from_i, cur_until_i): (i64, i64) = tx
            .query_row(
                "SELECT valid_from, valid_until FROM epoch_windows WHERE epoch = ?1",
                params![current.policy().epoch as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?
            .ok_or_else(|| {
                RuntimeError::State(
                    "current epoch has no persisted effective window; cannot activate rotation"
                        .into(),
                )
            })?;
        if cur_from_i < 0 || cur_until_i < 0 || cur_from_i >= cur_until_i {
            return Err(RuntimeError::State(
                "corrupt persisted effective window on current epoch".into(),
            ));
        }
        let cur_from = cur_from_i as u64;
        let cur_until = cur_until_i as u64;
        if valid_from <= cur_from {
            return Err(RuntimeError::Conflict(
                "new epoch effective window overlaps or invalidates current epoch",
            ));
        }
        if valid_from > cur_until {
            return Err(RuntimeError::Conflict(
                "new epoch effective window leaves a gap after current epoch",
            ));
        }

        // Enforce historical revocation cutoffs (§4.A.2), single role per kid (P1-D),
        // global component ownership across epochs AND recorded delegated hops (P1-E, P1-G),
        // and no collision with recorded delegated/target-chain keys (P1-C, P1-H).
        let (revs, role_by_kid, mut component_owner) = load_historical_trust_invariants(&tx)?;
        let (recorded_delegated_kids, recorded_comp_owner) =
            load_recorded_delegated_identities(&tx)?;
        for (comp, owner_kid) in recorded_comp_owner {
            if let Some(&prev) = component_owner.get(&comp) {
                if prev != owner_kid {
                    return Err(RuntimeError::State(
                        "existing history reuses a component public key across key IDs".into(),
                    ));
                }
            } else {
                component_owner.insert(comp, owner_kid);
            }
        }
        for entry in &next.trust().entries {
            let kid = capgate_crypto::key_id(&entry.key);
            if let Some(&prev_cut) = revs.get(&kid)
                && (entry.revoked_at == 0 || entry.revoked_at > prev_cut)
            {
                return Err(RuntimeError::State(
                    "new epoch cannot clear or relax historical key revocation cutoff".into(),
                ));
            }
            if let Some(&prev_role) = role_by_kid.get(&kid)
                && prev_role != entry.role
            {
                return Err(RuntimeError::State(
                    "new epoch cannot change trust role for an existing key ID".into(),
                ));
            }
            if recorded_delegated_kids.contains(&kid) {
                return Err(RuntimeError::State(
                    "new epoch cannot promote a previously delegated/leaf key into a trust role"
                        .into(),
                ));
            }
            for comp in capgate_crypto::component_keys(&entry.key) {
                if let Some(&owner_kid) = component_owner.get(&comp)
                    && owner_kid != kid
                {
                    return Err(RuntimeError::State(
                        "new epoch reuses a component public key under a different key ID (RFC 10073 §9.3)"
                            .into(),
                    ));
                }
            }
        }

        // Check live wall time against both persisted HWM and the new epoch's pinned window.
        let hwm = load_clock_hwm(&tx)?;
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| RuntimeError::Clock("system clock before UNIX epoch"))?
            .as_secs();
        if now_s < hwm {
            return Err(RuntimeError::Clock(
                "system clock is behind persisted high-water mark",
            ));
        }
        if now_s < valid_from || now_s >= valid_until {
            return Err(RuntimeError::Conflict(
                "current time is outside the new epoch's pinned effective window",
            ));
        }

        // For a nonempty log, every prior record must strictly precede the new epoch's valid_from
        // (and live wall time must strictly exceed the prior recorded second) so the half-open
        // schedule remains gap-free and replay-consistent (P1-3a, P1-3d).
        let last_rec_raw: Option<Vec<u8>> = tx
            .query_row(
                "SELECT record_bytes FROM log ORDER BY log_index DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        if let Some(raw) = last_rec_raw {
            let (_, body, _) = capgate_protocol::ParsedRecord::peek_header(&raw)?;
            let common = capgate_protocol::ParsedRecord::peek_common(&body)?;
            if common.recorded_at >= valid_from {
                return Err(RuntimeError::Conflict(
                    "new epoch valid_from must be strictly greater than the last recorded event timestamp",
                ));
            }
            if now_s <= hwm || now_s <= common.recorded_at {
                return Err(RuntimeError::Conflict(
                    "new epoch cannot activate in the same second as a prior recorded event; wait for the next second",
                ));
            }
            tx.execute(
                "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
                params![now_s as i64],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        }
        // Close current epoch cleanly at valid_from on an emergency early rotation so intervals
        // stay contiguous [cur_from, valid_from) | [valid_from, valid_until).
        if valid_from < cur_until {
            tx.execute(
                "UPDATE epoch_windows SET valid_until = ?1 WHERE epoch = ?2",
                params![valid_from as i64, current.policy().epoch as i64],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        }
        tx.execute(
            "INSERT INTO epochs (epoch, policy_bytes, trust_bytes, policy_digest) VALUES (?1, ?2, ?3, ?4)",
            params![
                next.policy().epoch as i64,
                next.policy_bytes(),
                next.trust_bytes(),
                next.policy_digest().as_bytes().as_slice(),
            ],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "INSERT INTO epoch_windows (epoch, valid_from, valid_until) VALUES (?1, ?2, ?3)",
            params![
                next.policy().epoch as i64,
                valid_from as i64,
                valid_until as i64,
            ],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "UPDATE meta SET current_epoch = ?1 WHERE id = 1",
            params![next.policy().epoch as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(())
    }

    pub fn load_log_records(&self) -> Result<Vec<Vec<u8>>, RuntimeError> {
        load_log_records_conn(&self.conn)
    }

    /// Export all records as canonical JSONL `{"record":"<hex>"}\n`, streaming SQLite rows and
    /// existing file lines without buffering the full log (P1-8), repairing only a torn final line
    /// via seek+append, and fsyncing both file and parent dir.
    /// Private to force callers through `Gateway`, which enforces workspace boundaries and halt pins.
    pub(crate) fn sync_jsonl_export(&mut self, export_path: &Path) -> Result<u64, RuntimeError> {
        use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};

        self.ensure_not_store_path(export_path)?;
        let canon_export = canonical_export_path(export_path)?;
        self.ensure_not_store_path(&canon_export)?;
        // Kernel companion check catches Unicode/NFC-NFD aliases (CAFÉ0.DB-journal) before writing.
        probe_single_not_companion(&canon_export, &self.reserved_companion_paths())
            .map_err(SingleProbeError::into_runtime)?;
        let export_parent = canon_export.parent().unwrap_or_else(|| Path::new("."));

        let mut stmt = self
            .conn
            .prepare("SELECT record_bytes FROM log ORDER BY log_index ASC")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        let write_line = |f: &mut std::fs::File, raw: &[u8]| -> Result<(), RuntimeError> {
            let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            f.write_all(b"{\"record\":\"")
                .and_then(|()| f.write_all(hex.as_bytes()))
                .and_then(|()| f.write_all(b"\"}\n"))
                .map_err(|e| RuntimeError::State(format!("write export: {e}")))
        };

        if let Ok(meta) = std::fs::symlink_metadata(&canon_export) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(RuntimeError::State(
                    "export path must be an ordinary non-symlink file".into(),
                ));
            }
            let f_read = open_private_regular_checked(&canon_export, true, false, false)?;
            let mut f_write = open_private_regular_checked(&canon_export, false, false, false)?;
            let mut reader = BufReader::new(f_read);
            let mut line_buf = Vec::new();
            const MAX_JSONL_LINE_BYTES: usize = 16 * 1024 * 1024;
            let mut count = 0u64;
            let mut cursor = 0u64;
            let mut appending = false;
            while let Some(row) = rows
                .next()
                .map_err(|e| RuntimeError::State(e.to_string()))?
            {
                let raw: Vec<u8> = row.get(0).map_err(|e| RuntimeError::State(e.to_string()))?;
                count += 1;
                if appending {
                    write_line(&mut f_write, &raw)?;
                    continue;
                }
                line_buf.clear();
                let n = (&mut reader)
                    .take((MAX_JSONL_LINE_BYTES + 1) as u64)
                    .read_until(b'\n', &mut line_buf)
                    .map_err(|e| RuntimeError::State(format!("read export: {e}")))?;
                if n == 0 {
                    f_write
                        .seek(SeekFrom::End(0))
                        .map_err(|e| RuntimeError::State(format!("seek export append: {e}")))?;
                    write_line(&mut f_write, &raw)?;
                    appending = true;
                    continue;
                }
                if line_buf.len() > MAX_JSONL_LINE_BYTES {
                    return Err(RuntimeError::State(format!(
                        "export conflict at record {count}"
                    )));
                }
                let line_str = core::str::from_utf8(&line_buf)
                    .map_err(|_| RuntimeError::State("export contains non-UTF-8".into()))?;
                let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
                let exp_line = format!("{{\"record\":\"{hex}\"}}\n");
                if line_str == exp_line {
                    cursor += n as u64;
                    continue;
                }
                if !line_str.ends_with('\n') && exp_line.starts_with(line_str) {
                    f_write
                        .seek(SeekFrom::Start(cursor + n as u64))
                        .and_then(|_| f_write.write_all(&exp_line.as_bytes()[n..]))
                        .map_err(|e| RuntimeError::State(format!("repair export tail: {e}")))?;
                    appending = true;
                    continue;
                }
                return Err(RuntimeError::State(format!(
                    "export conflict at record {count}"
                )));
            }
            if !appending {
                let mut extra = [0u8; 1];
                let more = reader
                    .read(&mut extra)
                    .map_err(|e| RuntimeError::State(format!("read export: {e}")))?;
                if more != 0 {
                    return Err(RuntimeError::State(
                        "export contains extra records beyond authoritative log".into(),
                    ));
                }
            }
            f_write
                .sync_all()
                .and_then(|()| sync_dir_fsync(export_parent))
                .map_err(|e| RuntimeError::State(format!("fsync export: {e}")))?;
            return Ok(count);
        }

        let mut f = open_private_regular_checked(&canon_export, false, true, true)?;
        let mut count = 0u64;
        while let Some(row) = rows
            .next()
            .map_err(|e| RuntimeError::State(e.to_string()))?
        {
            let raw: Vec<u8> = row.get(0).map_err(|e| RuntimeError::State(e.to_string()))?;
            write_line(&mut f, &raw)?;
            count += 1;
        }
        f.sync_all()
            .and_then(|()| sync_dir_fsync(export_parent))
            .map_err(|e| RuntimeError::State(format!("fsync export: {e}")))?;
        Ok(count)
    }

    pub fn load_sidecar_bytes(&self) -> Result<Vec<u8>, RuntimeError> {
        let mut stmt = self
            .conn
            .prepare("SELECT epoch, policy_bytes, trust_bytes FROM epochs")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        // Order strictly by unsigned u64 epoch (SQLite INTEGER ordering is signed i64).
        let mut ordered: BTreeMap<u64, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
        for r in rows {
            let (ep_i64, p, t) = r.map_err(|e| RuntimeError::State(e.to_string()))?;
            ordered.insert(ep_i64 as u64, (p, t));
        }
        let mut w = capgate_protocol::Writer::new();
        for (_, (p, t)) in ordered {
            w.write_blob(&p);
            w.write_blob(&t);
        }
        Ok(w.into_bytes())
    }

    pub fn has_incomplete_attempts(&self) -> Result<bool, RuntimeError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM attempts WHERE status IN ('PENDING', 'CLAIMED')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(count > 0)
    }

    pub fn list_incomplete_attempts(&self) -> Result<Vec<AttemptRow>, RuntimeError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT auth_receipt_id, attempt_id, status, submission_bytes, call_bytes, executor_id, started_at \
                 FROM attempts WHERE status IN ('PENDING', 'CLAIMED')",
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                let auth_b: Vec<u8> = r.get(0)?;
                let att_b: Vec<u8> = r.get(1)?;
                let status: String = r.get(2)?;
                let sub_b: Vec<u8> = r.get(3)?;
                let call_b: Vec<u8> = r.get(4)?;
                let executor_id: Option<String> = r.get(5)?;
                let started_at: Option<i64> = r.get(6)?;
                Ok((
                    auth_b,
                    att_b,
                    status,
                    sub_b,
                    call_b,
                    executor_id,
                    started_at,
                ))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let (a, att, status, sub_b, call_b, executor_id, started_at) =
                r.map_err(|e| RuntimeError::State(e.to_string()))?;
            let a_arr: [u8; 16] = a
                .try_into()
                .map_err(|_| RuntimeError::State("corrupt auth_receipt_id".into()))?;
            let att_arr: [u8; 16] = att
                .try_into()
                .map_err(|_| RuntimeError::State("corrupt attempt_id".into()))?;
            out.push(AttemptRow {
                auth_receipt_id: ObjectId::from_bytes(a_arr)?,
                attempt_id: ObjectId::from_bytes(att_arr)?,
                status,
                submission_bytes: sub_b,
                call_bytes: call_b,
                executor_id,
                started_at: started_at.map(|v| v as u64),
            });
        }
        Ok(out)
    }

    pub fn non_checkpoint_since_last(&self) -> Result<u64, RuntimeError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM log WHERE log_index > COALESCE((SELECT MAX(log_index) FROM log WHERE domain = 8), 0)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(count as u64)
    }
}

pub(crate) fn load_current_epoch(conn: &Connection) -> Result<ValidatedEpoch, RuntimeError> {
    let (p_bytes, t_bytes): (Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT e.policy_bytes, e.trust_bytes FROM meta m JOIN epochs e ON e.epoch = m.current_epoch WHERE m.id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let p = PolicyRecord::decode_exact(&p_bytes)?;
    let t = TrustBundle::decode_exact(&t_bytes)?;
    Ok(ValidatedEpoch::validate(p, t)?)
}

fn validate_window_bounds(valid_from: u64, valid_until: u64) -> Result<(), RuntimeError> {
    if valid_from >= valid_until {
        return Err(RuntimeError::State(
            "epoch effective window must satisfy valid_from < valid_until".into(),
        ));
    }
    if valid_from > i64::MAX as u64 || valid_until > i64::MAX as u64 {
        return Err(RuntimeError::State(
            "epoch effective window exceeds supported timestamp range".into(),
        ));
    }
    Ok(())
}

fn default_epoch_window(epoch: &ValidatedEpoch) -> Result<(u64, u64), RuntimeError> {
    let min_vf = epoch
        .trust()
        .entries
        .iter()
        .map(|e| e.valid_from)
        .min()
        .ok_or_else(|| RuntimeError::State("trust bundle has no entries".into()))?;
    let max_vu = epoch
        .trust()
        .entries
        .iter()
        .map(|e| e.valid_until)
        .max()
        .ok_or_else(|| RuntimeError::State("trust bundle has no entries".into()))?;
    validate_window_bounds(min_vf, max_vu)?;
    Ok((min_vf, max_vu))
}

const MISSING_WINDOWS: &str = "missing epoch windows: use migrate-epoch-windows with independently pinned --effective-intervals";

fn install_epoch_windows(
    tx: &rusqlite::Transaction<'_>,
    deployment: &Deployment,
    intervals: &[EpochInterval],
) -> Result<(), RuntimeError> {
    let history = load_all_epochs(tx, deployment)?;
    if intervals.is_empty() || intervals.len() != history.len() {
        return Err(RuntimeError::State(
            "migration requires exactly one interval per stored epoch".into(),
        ));
    }
    tx.execute_batch(CREATE_SCHEDULE_TABLES)
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let populated: bool = tx
        .query_row("SELECT EXISTS(SELECT 1 FROM epoch_windows)", [], |r| {
            r.get(0)
        })
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    if populated {
        return Err(RuntimeError::State(
            "refusing to replace existing epoch windows".into(),
        ));
    }
    for ((epoch, stored), iv) in history.iter().zip(intervals) {
        if *epoch != iv.epoch || stored.policy_digest().as_bytes() != &iv.policy_digest {
            return Err(RuntimeError::State(
                "pinned interval epoch or policy digest disagrees with stored history".into(),
            ));
        }
        validate_window_bounds(iv.valid_from, iv.valid_until)?;
        tx.execute(
            "INSERT INTO epoch_windows (epoch, valid_from, valid_until) VALUES (?1, ?2, ?3)",
            params![iv.epoch as i64, iv.valid_from as i64, iv.valid_until as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    }
    // The caller checks continuity and replays every record before committing.
    Ok(())
}

/// Enforce the active epoch's persisted half-open `[valid_from, valid_until)` window on live
/// transactions (§4.A.2, §4.D.2, P1-3d).
pub(crate) fn ensure_epoch_active_at(
    conn: &Connection,
    epoch: u64,
    now: u64,
) -> Result<(), RuntimeError> {
    let row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT valid_from, valid_until FROM epoch_windows WHERE epoch = ?1",
            params![epoch as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let (vf_i, vu_i) = row.ok_or_else(|| {
        RuntimeError::State("active epoch is missing persisted effective window".into())
    })?;
    if vf_i < 0 || vu_i < 0 || vf_i >= vu_i {
        return Err(RuntimeError::State(
            "corrupt persisted effective window on active epoch".into(),
        ));
    }
    let (vf, vu) = (vf_i as u64, vu_i as u64);
    if now < vf || now >= vu {
        return Err(RuntimeError::Conflict(
            "current time is outside the active epoch's pinned effective window",
        ));
    }
    Ok(())
}

/// Require one contiguous schedule covering every stored policy, including at genesis.
fn load_verified_epoch_intervals(
    conn: &Connection,
    history: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<Vec<EpochInterval>, RuntimeError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'epoch_windows')",
        [], |row| row.get(0),
    ).map_err(|e| RuntimeError::State(e.to_string()))?;
    if !exists {
        return Err(RuntimeError::State(MISSING_WINDOWS.into()));
    }
    let mut stmt = conn
        .prepare("SELECT epoch, valid_from, valid_until FROM epoch_windows")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut windows: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    for r in rows {
        let (ep_i, vf_i, vu_i) = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        if vf_i < 0 || vu_i < 0 || vf_i >= vu_i {
            return Err(RuntimeError::State(
                "corrupt epoch_windows bounds (valid_from < valid_until required)".into(),
            ));
        }
        let ep_u = ep_i as u64;
        if windows.insert(ep_u, (vf_i as u64, vu_i as u64)).is_some() {
            return Err(RuntimeError::State(
                "duplicate epoch in epoch_windows".into(),
            ));
        }
    }
    if windows.is_empty() {
        return Err(RuntimeError::State(MISSING_WINDOWS.into()));
    }
    if windows.len() != history.len() {
        return Err(RuntimeError::State(
            "epoch_windows does not match stored policy epochs 1-to-1".into(),
        ));
    }
    let mut intervals = Vec::with_capacity(history.len());
    let mut prev_until: Option<u64> = None;
    for (&ep_num, ep) in history {
        let &(vf, vu) = windows.get(&ep_num).ok_or_else(|| {
            RuntimeError::State("stored epoch missing entry in epoch_windows".into())
        })?;
        if let Some(pu) = prev_until
            && vf != pu
        {
            return Err(RuntimeError::State(
                "persisted epoch_windows are not contiguous and non-overlapping".into(),
            ));
        }
        prev_until = Some(vu);
        intervals.push(EpochInterval {
            epoch: ep_num,
            policy_digest: *ep.policy_digest().as_bytes(),
            valid_from: vf,
            valid_until: vu,
        });
    }
    Ok(intervals)
}

/// Earliest nonzero `revoked_at` cutoff for every key ID across all stored epochs (§4.A.2).
pub(crate) fn load_historical_revocations(
    conn: &Connection,
) -> Result<BTreeMap<[u8; 32], u64>, RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT trust_bytes FROM epochs")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut revs: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for r in rows {
        let raw = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        let trust = TrustBundle::decode_exact(&raw)?;
        for entry in &trust.entries {
            if entry.revoked_at != 0 {
                let kid = capgate_crypto::key_id(&entry.key);
                revs.entry(kid)
                    .and_modify(|cur| *cur = (*cur).min(entry.revoked_at))
                    .or_insert(entry.revoked_at);
            }
        }
    }
    Ok(revs)
}

/// Set of all root/receipt key IDs appearing in ANY stored epoch (for cross-epoch role separation).
pub(crate) fn load_historical_trusted_kids(
    conn: &Connection,
) -> Result<BTreeSet<[u8; 32]>, RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT trust_bytes FROM epochs")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut kids = BTreeSet::new();
    for r in rows {
        let raw = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        let trust = TrustBundle::decode_exact(&raw)?;
        for entry in &trust.entries {
            kids.insert(capgate_crypto::key_id(&entry.key));
        }
    }
    Ok(kids)
}

pub(crate) fn ensure_delegated_kids_valid(
    revs: &BTreeMap<[u8; 32], u64>,
    trusted_kids: &BTreeSet<[u8; 32]>,
    hop_kids: &[[u8; 32]],
    at: u64,
) -> Result<(), RuntimeError> {
    for kid in hop_kids {
        if trusted_kids.contains(kid) {
            return Err(RuntimeError::Crypto(
                capgate_crypto::CryptoError::InvalidDelegation(
                    "delegated key collides with historically trusted root or receipt key",
                ),
            ));
        }
        ensure_not_retroactively_revoked(revs, kid, at)?;
    }
    Ok(())
}

pub(crate) fn ensure_not_retroactively_revoked(
    revs: &BTreeMap<[u8; 32], u64>,
    kid: &[u8; 32],
    at: u64,
) -> Result<(), RuntimeError> {
    if let Some(&cut) = revs.get(kid)
        && cut != 0
        && at >= cut
    {
        return Err(RuntimeError::Crypto(
            capgate_crypto::CryptoError::KeyRevoked { at },
        ));
    }
    Ok(())
}

type HistoricalTrustInvariants = (
    BTreeMap<[u8; 32], u64>,
    BTreeMap<[u8; 32], TrustRole>,
    BTreeMap<Vec<u8>, [u8; 32]>,
);

/// Load earliest `revoked_at` cutoffs, single-role-per-kid map, and component key ownership map
/// across all stored epochs (§4.A.1–2).
fn load_historical_trust_invariants(
    conn: &Connection,
) -> Result<HistoricalTrustInvariants, RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT trust_bytes FROM epochs")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut revs: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let mut role_by_kid: BTreeMap<[u8; 32], TrustRole> = BTreeMap::new();
    let mut component_owner: BTreeMap<Vec<u8>, [u8; 32]> = BTreeMap::new();
    for r in rows {
        let raw = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        let trust = TrustBundle::decode_exact(&raw)?;
        for entry in &trust.entries {
            let kid = capgate_crypto::key_id(&entry.key);
            if entry.revoked_at != 0 {
                revs.entry(kid)
                    .and_modify(|cur| *cur = (*cur).min(entry.revoked_at))
                    .or_insert(entry.revoked_at);
            }
            if let Some(&prev_role) = role_by_kid.get(&kid) {
                if prev_role != entry.role {
                    return Err(RuntimeError::State(
                        "existing epoch history changed trust role for a key ID".into(),
                    ));
                }
            } else {
                role_by_kid.insert(kid, entry.role);
            }
            for comp in capgate_crypto::component_keys(&entry.key) {
                if let Some(&owner_kid) = component_owner.get(&comp) {
                    if owner_kid != kid {
                        return Err(RuntimeError::State(
                            "existing epoch history reuses a component public key across key IDs"
                                .into(),
                        ));
                    }
                } else {
                    component_owner.insert(comp, kid);
                }
            }
        }
    }
    Ok((revs, role_by_kid, component_owner))
}

/// Load complete global component ownership (across trusted epochs AND recorded delegated hops).
pub(crate) fn load_global_component_owners(
    conn: &Connection,
) -> Result<BTreeMap<Vec<u8>, [u8; 32]>, RuntimeError> {
    let (_, _, mut component_owner) = load_historical_trust_invariants(conn)?;
    let (_, del_owner) = load_recorded_delegated_identities(conn)?;
    for (comp, owner_kid) in del_owner {
        if let Some(&prev) = component_owner.get(&comp) {
            if prev != owner_kid {
                return Err(RuntimeError::State(
                    "existing history reuses a component public key across key IDs".into(),
                ));
            }
        } else {
            component_owner.insert(comp, owner_kid);
        }
    }
    Ok(component_owner)
}

pub(crate) fn ensure_delegated_components_valid(
    component_owner: &BTreeMap<Vec<u8>, [u8; 32]>,
    hops: &[capgate_protocol::ParsedSignedHop],
) -> Result<(), RuntimeError> {
    for hop in hops {
        let kid = capgate_crypto::key_id(&hop.body().child);
        for comp in capgate_crypto::component_keys(&hop.body().child) {
            if let Some(&owner_kid) = component_owner.get(&comp)
                && owner_kid != kid
            {
                return Err(RuntimeError::Crypto(
                    capgate_crypto::CryptoError::InvalidKeyEncoding(
                        "delegated component public key reused under a different key ID (RFC 10073 §9.3)",
                    ),
                ));
            }
        }
    }
    Ok(())
}

type DelegatedIdentities = (BTreeSet<[u8; 32]>, BTreeMap<Vec<u8>, [u8; 32]>);

/// Collect EVERY delegated/leaf key ID AND component ownership across recorded `Action` chains
/// and ALL hops of `Revoke` target chains (including the target hop itself, P1-H).
fn load_recorded_delegated_identities(
    conn: &Connection,
) -> Result<DelegatedIdentities, RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT record_bytes FROM log WHERE domain = ?1")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map(params![RecordDomain::Auth as u8 as i64], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut kids = BTreeSet::new();
    let mut comp_owner: BTreeMap<Vec<u8>, [u8; 32]> = BTreeMap::new();
    let record_hop = |hop: &capgate_protocol::ParsedSignedHop,
                      kids: &mut BTreeSet<[u8; 32]>,
                      comp_owner: &mut BTreeMap<Vec<u8>, [u8; 32]>|
     -> Result<(), RuntimeError> {
        let hkid = capgate_crypto::key_id(&hop.body().child);
        kids.insert(hkid);
        for comp in capgate_crypto::component_keys(&hop.body().child) {
            if let Some(&prev) = comp_owner.get(&comp) {
                if prev != hkid {
                    return Err(RuntimeError::State(
                        "recorded delegated history reuses a component public key across key IDs"
                            .into(),
                    ));
                }
            } else {
                comp_owner.insert(comp, hkid);
            }
        }
        Ok(())
    };
    for r in rows {
        let raw = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        let (_, body, _) = capgate_protocol::ParsedRecord::peek_header(&raw)?;
        let auth = AuthRecordBody::decode_exact(&body)?;
        match auth.request_kind {
            RequestKind::Action => {
                let sub = ActionSubmission::decode_exact(&auth.evidence)?;
                for hop in sub.chain().hops() {
                    record_hop(hop, &mut kids, &mut comp_owner)?;
                }
            }
            RequestKind::Revoke => {
                let sub = RevokeSubmission::decode_exact(&auth.evidence)?;
                // Include ALL target-chain hops (including the target hop itself, P1-H).
                for hop in sub.target_chain().hops() {
                    record_hop(hop, &mut kids, &mut comp_owner)?;
                }
                let root_kid = sub.target_chain().hops()[0].body().parent_kid;
                if sub.order().issuer_kid != root_kid {
                    kids.insert(sub.order().issuer_kid);
                }
            }
        }
    }
    Ok((kids, comp_owner))
}

pub(crate) fn load_clock_hwm(conn: &Connection) -> Result<u64, RuntimeError> {
    let v: i64 = conn
        .query_row("SELECT clock_hwm FROM meta WHERE id = 1", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    Ok(v as u64)
}

fn load_log_records_conn(conn: &Connection) -> Result<Vec<Vec<u8>>, RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT record_bytes FROM log ORDER BY log_index ASC")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| RuntimeError::State(e.to_string()))?);
    }
    Ok(out)
}

fn load_all_epochs(
    conn: &Connection,
    expected_deployment: &Deployment,
) -> Result<BTreeMap<u64, ValidatedEpoch>, RuntimeError> {
    let mut stmt = conn
        .prepare(
            "SELECT epoch, policy_bytes, trust_bytes, policy_digest FROM epochs ORDER BY epoch ASC",
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut map = BTreeMap::new();
    for r in rows {
        let (ep_num, p_b, t_b, db_digest) = r.map_err(|e| RuntimeError::State(e.to_string()))?;
        let p = PolicyRecord::decode_exact(&p_b)?;
        let t = TrustBundle::decode_exact(&t_b)?;
        let ep = ValidatedEpoch::validate(p, t)?;
        if ep.policy().epoch != ep_num as u64 {
            return Err(RuntimeError::State(
                "epochs.epoch key disagrees with encoded policy epoch".into(),
            ));
        }
        if ep.policy().deployment != *expected_deployment {
            return Err(RuntimeError::State(
                "epochs row deployment disagrees with expected deployment".into(),
            ));
        }
        if db_digest.as_slice() != ep.policy_digest().as_bytes().as_slice() {
            return Err(RuntimeError::State(
                "cached epochs.policy_digest disagrees with policy bytes".into(),
            ));
        }
        map.insert(ep_num as u64, ep);
    }
    Ok(map)
}

/// Full genesis-to-head replay reconciliation checking metadata (`current_epoch`, `clock_hwm`),
/// every cached `(log.domain, log.record_hash)`, and exact row-by-row equality for `root_bindings`,
/// `streams`, `tombstones`, `action_ids`, `order_ids`, and `attempts`.
fn verify_log_consistency(
    conn: &Connection,
    expected_deployment: &Deployment,
) -> Result<(), RuntimeError> {
    let history = load_all_epochs(conn, expected_deployment)?;
    // Validate cross-epoch role exclusivity & component ownership even on an empty log (P1-F).
    let _ = load_historical_trust_invariants(conn)?;
    // Validate the persisted effective-window schedule even on an empty log (P1-3d).
    let persisted_intervals = load_verified_epoch_intervals(conn, &history)?;
    let (meta_dep, meta_epoch, clock_hwm, provisioned): (Vec<u8>, i64, i64, i64) = conn
        .query_row(
            "SELECT deployment, current_epoch, clock_hwm, provisioned FROM meta WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    if provisioned != 1 || meta_dep != expected_deployment.to_bytes() {
        return Err(RuntimeError::State(
            "meta.deployment disagrees with expected deployment".into(),
        ));
    }
    // Compare using unsigned u64 epoch ordering (SQLite MAX() is signed i64).
    let Some((&max_epoch_u64, _)) = history.last_key_value() else {
        return Err(RuntimeError::State("store has no policy epochs".into()));
    };
    let meta_epoch_u64 = meta_epoch as u64;
    if meta_epoch_u64 != max_epoch_u64 || !history.contains_key(&meta_epoch_u64) {
        return Err(RuntimeError::State(
            "meta.current_epoch disagrees with latest epoch in epochs table".into(),
        ));
    }

    let (log_count, min_idx, max_idx): (i64, Option<i64>, Option<i64>) = conn
        .query_row(
            "SELECT COUNT(*), MIN(log_index), MAX(log_index) FROM log",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    if log_count > 0 && (min_idx != Some(1) || max_idx != Some(log_count)) {
        return Err(RuntimeError::State(
            "signed log indices are not contiguous 1..=N".into(),
        ));
    }

    let roots_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM root_bindings", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let streams_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM streams", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let actions_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM action_ids", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let orders_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM order_ids", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let tomb_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM tombstones", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let attempts_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM attempts", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;

    if log_count == 0 {
        if roots_cnt + streams_cnt + actions_cnt + orders_cnt + tomb_cnt + attempts_cnt > 0 {
            return Err(RuntimeError::State(
                "state rows exist but signed log is empty (possible log loss)".into(),
            ));
        }
        if clock_hwm != 0 {
            return Err(RuntimeError::State(
                "nonzero meta.clock_hwm with empty signed log (possible log loss)".into(),
            ));
        }
        return Ok(());
    }

    let mut log_rows: Vec<(i64, i64, Vec<u8>, Vec<u8>)> = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT log_index, domain, record_bytes, record_hash FROM log ORDER BY log_index ASC")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            log_rows.push(r.map_err(|e| RuntimeError::State(e.to_string()))?);
        }
    }
    let records: Vec<Vec<u8>> = log_rows.iter().map(|(_, _, b, _)| b.clone()).collect();
    let opts = VerifyOptions {
        effective_intervals: Some(persisted_intervals),
        ..Default::default()
    };
    let report = verify_log_from_genesis(&records, expected_deployment, &history, &opts)
        .map_err(|e| RuntimeError::State(format!("startup log replay failed: {e}")))?;

    let policy_by_digest: BTreeMap<[u8; 64], &ValidatedEpoch> = history
        .values()
        .map(|ep| (*ep.policy_digest().as_bytes(), ep))
        .collect();
    let dep_bytes = expected_deployment.to_bytes();

    #[derive(Debug)]
    struct ExpectedAttempt {
        status: &'static str,
        attempt_id: Option<Vec<u8>>,
        submission_bytes: Vec<u8>,
        call_bytes: Vec<u8>,
        executor_id: Option<String>,
        started_at: Option<u64>,
    }

    type ActionMap = BTreeMap<(Vec<u8>, Vec<u8>), (Vec<u8>, Vec<u8>)>;
    type OrderMap = BTreeMap<(Vec<u8>, Vec<u8>, Vec<u8>), (Vec<u8>, Vec<u8>)>;

    let mut expected_roots: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut expected_streams: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    let mut expected_tombstones: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut expected_actions: ActionMap = BTreeMap::new();
    let mut expected_orders: OrderMap = BTreeMap::new();
    let mut expected_attempts: BTreeMap<Vec<u8>, ExpectedAttempt> = BTreeMap::new();
    let mut max_recorded_at = 0u64;
    let mut last_log_epoch = 0u64;

    for (db_idx, db_domain, raw, db_hash) in &log_rows {
        let (domain, body, _) = capgate_protocol::ParsedRecord::peek_header(raw)?;
        let common = capgate_protocol::ParsedRecord::peek_common(&body)?;
        if *db_domain != domain as u8 as i64 {
            return Err(RuntimeError::State(format!(
                "cached log.domain disagrees with signed record at index {db_idx}"
            )));
        }
        let epoch = policy_by_digest
            .get(&common.policy_digest)
            .copied()
            .ok_or_else(|| {
                RuntimeError::State("signed record references unknown policy digest".into())
            })?;
        let signer = epoch.lookup_key(
            &common.signer_kid,
            TrustRole::ReceiptSigner,
            common.recorded_at,
        )?;
        let exp_hash = digest_slot(
            signer.key.suite,
            capgate_protocol::DomainId::RecordDigest,
            raw,
        )
        .into_bytes();
        if db_hash.as_slice() != exp_hash.as_slice() {
            return Err(RuntimeError::State(format!(
                "cached log.record_hash disagrees with signed record at index {db_idx}"
            )));
        }
        max_recorded_at = max_recorded_at.max(common.recorded_at);
        last_log_epoch = last_log_epoch.max(epoch.policy().epoch);

        match domain {
            RecordDomain::Auth => {
                let auth = AuthRecordBody::decode_exact(&body)?;
                let (_, dp) = decode_envelope(&auth.decision)?;
                let dec = DecisionFrameV1::decode_exact(dp)?;
                match auth.request_kind {
                    capgate_protocol::RequestKind::Action => {
                        let sub = ActionSubmission::decode_exact(&auth.evidence)?;
                        let hop0 = &sub.chain().hops()[0];
                        let rk = crate::root_binding_key(
                            expected_deployment,
                            &hop0.body().parent_kid,
                            sub.action().chain_id(),
                        );
                        expected_roots.insert(rk, hop0.raw_signed().to_vec());
                        let sk = stream_db_key(&StreamKey {
                            deployment_bytes: dep_bytes.clone(),
                            root_kid: hop0.body().parent_kid,
                            chain_id: sub.action().chain_id(),
                            leaf_kid: *sub.action().leaf_kid(),
                        });
                        expected_actions.insert(
                            (sk.clone(), sub.action().action_id().as_bytes().to_vec()),
                            (auth.evidence.clone(), raw.clone()),
                        );
                        if dec.decision == DecisionKind::Allow {
                            expected_streams.insert(sk, dec.next_seq);
                            expected_attempts.insert(
                                auth.receipt_id.as_bytes().to_vec(),
                                ExpectedAttempt {
                                    status: "PENDING",
                                    attempt_id: None,
                                    submission_bytes: auth.evidence,
                                    call_bytes: sub.action().call_bytes().to_vec(),
                                    executor_id: None,
                                    started_at: None,
                                },
                            );
                        }
                    }
                    RequestKind::Revoke => {
                        let sub = RevokeSubmission::decode_exact(&auth.evidence)?;
                        let hop0 = &sub.target_chain().hops()[0];
                        let rk = crate::root_binding_key(
                            expected_deployment,
                            &hop0.body().parent_kid,
                            sub.order().chain_id,
                        );
                        expected_roots.insert(rk, hop0.raw_signed().to_vec());
                        expected_orders.insert(
                            (
                                dep_bytes.clone(),
                                sub.order().issuer_kid.to_vec(),
                                sub.order().order_id.as_bytes().to_vec(),
                            ),
                            (auth.evidence.clone(), raw.clone()),
                        );
                        if dec.decision == DecisionKind::RevokedAck {
                            let target_idx = sub.order().index as usize;
                            let target_hop =
                                sub.target_chain().hops().get(target_idx).ok_or_else(|| {
                                    RuntimeError::State(
                                        "revocation target index out of bounds during replay"
                                            .into(),
                                    )
                                })?;
                            let tk = tombstone_db_key(&TombstoneKey {
                                deployment_bytes: dep_bytes.clone(),
                                root_kid: hop0.body().parent_kid,
                                chain_id: sub.order().chain_id,
                                parent_kid: target_hop.body().parent_kid,
                                previous: target_hop.body().previous,
                                revocation_id: target_hop.body().revocation_id,
                            });
                            expected_tombstones.insert(tk);
                        }
                    }
                }
            }
            RecordDomain::Dispatch => {
                let disp = DispatchRecordBody::decode_exact(&body)?;
                let att = expected_attempts
                    .get_mut(disp.auth_receipt_id.as_bytes().as_slice())
                    .ok_or_else(|| {
                        RuntimeError::State("dispatch references unknown ALLOW receipt".into())
                    })?;
                if att.status != "PENDING" {
                    return Err(RuntimeError::State(
                        "duplicate or invalid dispatch transition in log".into(),
                    ));
                }
                att.status = "CLAIMED";
                att.attempt_id = Some(disp.attempt_id.as_bytes().to_vec());
                att.executor_id = Some(disp.executor_id.as_str().to_string());
                att.started_at = Some(common.recorded_at);
            }
            RecordDomain::Exec => {
                let exec = ExecRecordBody::decode_exact(&body)?;
                let att = expected_attempts
                    .get_mut(exec.auth_receipt_id.as_bytes().as_slice())
                    .ok_or_else(|| {
                        RuntimeError::State("exec references unknown ALLOW receipt".into())
                    })?;
                match att.status {
                    "PENDING" => {
                        att.status = "TERMINAL";
                        att.attempt_id = Some(exec.attempt_id.as_bytes().to_vec());
                        att.executor_id = None;
                        att.started_at = None;
                    }
                    "CLAIMED" => {
                        if att.attempt_id.as_deref() != Some(exec.attempt_id.as_bytes().as_slice())
                            || att.executor_id.as_deref() != Some(exec.executor_id.as_str())
                            || att.started_at != Some(exec.started_at)
                        {
                            return Err(RuntimeError::State(
                                "exec record disagrees with claimed dispatch metadata".into(),
                            ));
                        }
                        att.status = "TERMINAL";
                    }
                    _ => {
                        return Err(RuntimeError::State(
                            "duplicate terminal exec record in log".into(),
                        ));
                    }
                }
            }
            RecordDomain::Checkpoint => {}
        }
    }

    if (meta_epoch as u64) < last_log_epoch {
        return Err(RuntimeError::State(
            "meta.current_epoch is behind signed log epoch".into(),
        ));
    }
    if (clock_hwm as u64) < max_recorded_at {
        return Err(RuntimeError::State(
            "meta.clock_hwm is behind signed log recorded_at".into(),
        ));
    }

    // Reconcile root_bindings.
    if roots_cnt as usize != expected_roots.len() {
        return Err(RuntimeError::State(
            "root_bindings count disagrees with signed log".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare("SELECT root_key, hop0_bytes FROM root_bindings")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let (rk, hop0) = r.map_err(|e| RuntimeError::State(e.to_string()))?;
            let Some(exp_hop0) = expected_roots.get(&rk) else {
                return Err(RuntimeError::State(
                    "unexpected root_bindings row missing from signed log".into(),
                ));
            };
            if exp_hop0 != &hop0 {
                return Err(RuntimeError::State(
                    "root_bindings hop0_bytes disagrees with signed log".into(),
                ));
            }
        }
    }

    // Reconcile action_ids.
    if report.record_count as i64 != log_count {
        return Err(RuntimeError::State(
            "replayed record count disagrees with SQLite log count".into(),
        ));
    }
    if actions_cnt as u64 != report.allowed_count + report.denied_count
        || actions_cnt as usize != expected_actions.len()
    {
        return Err(RuntimeError::State(
            "action_ids count disagrees with signed log".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare("SELECT stream_key, action_id, submission_bytes, auth_record FROM action_ids")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let (sk, aid, sub_b, rec_b) = r.map_err(|e| RuntimeError::State(e.to_string()))?;
            let Some((exp_sub, exp_rec)) = expected_actions.get(&(sk, aid)) else {
                return Err(RuntimeError::State(
                    "unexpected action_ids row missing from signed log".into(),
                ));
            };
            if exp_sub != &sub_b || exp_rec != &rec_b {
                return Err(RuntimeError::State(
                    "action_ids bytes disagree with signed log".into(),
                ));
            }
        }
    }

    // Reconcile order_ids.
    if orders_cnt as u64 != report.revoked_count || orders_cnt as usize != expected_orders.len() {
        return Err(RuntimeError::State(
            "order_ids count disagrees with signed log".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare(
                "SELECT deployment, issuer_kid, order_id, submission_bytes, auth_record FROM order_ids",
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let (dep, ikid, oid, sub_b, rec_b) =
                r.map_err(|e| RuntimeError::State(e.to_string()))?;
            let Some((exp_sub, exp_rec)) = expected_orders.get(&(dep, ikid, oid)) else {
                return Err(RuntimeError::State(
                    "unexpected order_ids row missing from signed log".into(),
                ));
            };
            if exp_sub != &sub_b || exp_rec != &rec_b {
                return Err(RuntimeError::State(
                    "order_ids bytes disagree with signed log".into(),
                ));
            }
        }
    }

    // Reconcile tombstones (exact set equality; repeated ACKs may share one tombstone).
    if tomb_cnt as usize != expected_tombstones.len() {
        return Err(RuntimeError::State(
            "tombstones count disagrees with signed log".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare("SELECT tombstone_key FROM tombstones")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let tk = r.map_err(|e| RuntimeError::State(e.to_string()))?;
            if !expected_tombstones.contains(&tk) {
                return Err(RuntimeError::State(
                    "unexpected tombstone row missing from signed log".into(),
                ));
            }
        }
    }

    // Reconcile streams.
    if streams_cnt as usize != expected_streams.len() {
        return Err(RuntimeError::State(
            "streams count disagrees with signed log".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare("SELECT stream_key, seq FROM streams")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let (sk, seq) = r.map_err(|e| RuntimeError::State(e.to_string()))?;
            let Some(&exp_seq) = expected_streams.get(&sk) else {
                return Err(RuntimeError::State(
                    "unexpected stream row missing from signed log".into(),
                ));
            };
            if seq as u64 != exp_seq {
                return Err(RuntimeError::State(
                    "stream sequence disagrees with signed log".into(),
                ));
            }
        }
    }

    // Reconcile attempts row-by-row (status, attempt_id, bytes, executor_id, started_at).
    if attempts_cnt as u64 != report.allowed_count
        || attempts_cnt as usize != expected_attempts.len()
    {
        return Err(RuntimeError::State(
            "attempts count disagrees with signed log ALLOW records".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare(
                "SELECT auth_receipt_id, attempt_id, status, submission_bytes, call_bytes, executor_id, started_at FROM attempts",
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                ))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let (rid, att_id, status, sub_b, call_b, exec_id, started_at) =
                r.map_err(|e| RuntimeError::State(e.to_string()))?;
            let Some(exp) = expected_attempts.get(&rid) else {
                return Err(RuntimeError::State(
                    "unexpected attempts row missing from signed log".into(),
                ));
            };
            if status != exp.status
                || sub_b != exp.submission_bytes
                || call_b != exp.call_bytes
                || exec_id != exp.executor_id
                || started_at.map(|v| v as u64) != exp.started_at
            {
                return Err(RuntimeError::State(
                    "attempts row disagrees with signed log replay".into(),
                ));
            }
            if let Some(ref exp_att_id) = exp.attempt_id {
                if &att_id != exp_att_id {
                    return Err(RuntimeError::State(
                        "attempts attempt_id disagrees with signed log".into(),
                    ));
                }
            } else {
                let arr: [u8; 16] = att_id
                    .try_into()
                    .map_err(|_| RuntimeError::State("corrupt pending attempt_id".into()))?;
                let _ = ObjectId::from_bytes(arr)?;
            }
        }
    }
    Ok(())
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
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(RuntimeError::State(
            "database path must be an ordinary non-symlink file".into(),
        ));
    }
    if meta.nlink() != 1 {
        return Err(RuntimeError::State(format!(
            "database file must not have multiple hard links (nlink={})",
            meta.nlink()
        )));
    }
    verify_private_db_file(db_path, "database")?;
    let db_identity = (meta.dev(), meta.ino());
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = std::fs::canonicalize(parent)
        .map_err(|e| RuntimeError::State(format!("canonicalize db parent: {e}")))?;
    let lock_path = canon_parent.join(format!(".capgate-lock-{}-{}", meta.dev(), meta.ino()));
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
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.nlink() != 1
        || (meta.dev(), meta.ino()) != expected_id
    {
        return Err(RuntimeError::State(
            "database file changed identity or gained hard links during open".into(),
        ));
    }
    Ok(())
}

pub(crate) fn ensure_outside_workspace_dir(
    target: &Path,
    workspace_root: &Path,
) -> Result<(), RuntimeError> {
    let canon_ws = std::fs::canonicalize(workspace_root)
        .map_err(|e| RuntimeError::State(format!("canonicalize workspace root: {e}")))?;
    let norm_target = normalize_export_path_lossless(target)?;
    if norm_target.starts_with(&canon_ws) {
        return Err(RuntimeError::State(
            "database/export path must be outside the workspace root directory".into(),
        ));
    }
    Ok(())
}

/// Walk every existing ancestor of `target` and reject if any directory matches the bound
/// workspace root's `(st_dev, st_ino)` identity (catches renamed/moved workspace roots).
#[cfg(unix)]
pub(crate) fn ensure_not_inside_workspace_identity(
    target: &Path,
    expected_ws_id: (u64, u64),
) -> Result<(), RuntimeError> {
    use std::os::unix::fs::MetadataExt;
    let mut cur = normalize_export_path_lossless(target)?;
    loop {
        if let Ok(m) = std::fs::symlink_metadata(&cur)
            && (m.dev(), m.ino()) == expected_ws_id
        {
            return Err(RuntimeError::State(
                "database/export path resolves inside the bound workspace root inode".into(),
            ));
        }
        if !cur.pop() {
            break;
        }
    }
    Ok(())
}

pub(crate) fn canonical_export_path(path: &Path) -> Result<PathBuf, RuntimeError> {
    canonical_export_path_classified(path).map_err(CanonError::into_runtime)
}

pub(crate) fn canonical_export_path_classified(path: &Path) -> Result<PathBuf, CanonError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CanonError::ChangedLeaf(RuntimeError::State(
                    "symlink path rejected".into(),
                )));
            }
            if meta.file_type().is_dir() {
                return Err(CanonError::ChangedLeaf(RuntimeError::State(
                    "export path must be a regular file, not a directory".into(),
                )));
            }
            if !meta.file_type().is_file() {
                return Err(CanonError::ChangedLeaf(RuntimeError::State(
                    "export path must be an ordinary non-symlink file".into(),
                )));
            }
            // Return the canonical on-disk spelling (matches APFS case folding just like normalize_export_path_lossless).
            std::fs::canonicalize(path)
                .map_err(|e| classify_canon_io_error(path, "canonicalize export file", e))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let file_name = path.file_name().ok_or_else(|| {
                CanonError::Unusable(RuntimeError::State("export path missing file name".into()))
            })?;
            if file_name.len() > 255 {
                return Err(CanonError::Unusable(RuntimeError::State(
                    "export path filename exceeds 255 bytes".into(),
                )));
            }
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let canon_parent = std::fs::canonicalize(parent)
                .map_err(|pe| classify_canon_io_error(path, "canonicalize export parent", pe))?;
            Ok(canon_parent.join(file_name))
        }
        Err(e) => Err(classify_canon_io_error(path, "stat export path", e)),
    }
}

fn classify_canon_io_error(path: &Path, ctx: &str, e: std::io::Error) -> CanonError {
    let rt = RuntimeError::State(format!("{ctx}: {e}"));
    if e.kind() == std::io::ErrorKind::NotFound {
        if is_recoverable_missing_dir(path) {
            CanonError::MissingDir(rt)
        } else {
            CanonError::Unusable(rt)
        }
    } else if is_unusable_path_io_error(&e) {
        CanonError::Unusable(rt)
    } else {
        CanonError::Transient(rt)
    }
}

/// Resolve a path left-to-right honoring symlinks before `..` (so `link/../missing/side.bin`
/// resolves `link` to `base/sub` first, then `..` to `base`, then pushes `missing/side.bin`).
/// Rejects `..` after a non-existent path component as ambiguous.
pub(crate) fn normalize_export_path_lossless(path: &Path) -> Result<PathBuf, RuntimeError> {
    use std::path::Component;
    let abs = if path.is_relative() {
        std::env::current_dir()
            .map_err(|e| RuntimeError::State(format!("current_dir: {e}")))?
            .join(path)
    } else {
        path.to_path_buf()
    };
    let mut cur = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur.exists() {
                    return Err(RuntimeError::State(
                        "ambiguous '..' after non-existent path component".into(),
                    ));
                }
                cur = std::fs::canonicalize(&cur)
                    .map_err(|e| RuntimeError::State(format!("canonicalize before '..': {e}")))?;
                cur.pop();
            }
            Component::Normal(name) => cur.push(name),
        }
    }
    // Canonicalize the deepest existing ancestor (handles /var -> /private/var consistently).
    let mut existing = cur;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !existing.pop() {
            break;
        }
    }
    let mut base = if existing.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        std::fs::canonicalize(&existing)
            .map_err(|e| RuntimeError::State(format!("canonicalize ancestor: {e}")))?
    };
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    Ok(base)
}

/// Probe creating absent file(s) exclusively (`create_new` + `O_NOFOLLOW` + `0600`) so the kernel
/// catches Unicode case-folding/NFC-NFD collisions (`élog`/`Élog`) and path errors (`ENAMETOOLONG`,
/// `ENOTDIR`) before dispatch, removing only files created by this probe (verifying inode match).
/// Kernel-authoritative check for a single export target against DB/`-wal`/`-shm`/`-journal`/lock
/// (probes absent file via `create_new` + `O_NOFOLLOW` + `0600` and checks its inode against every
/// companion entry, catching Unicode case-folding and NFC/NFD aliases before writing).
pub(crate) fn probe_single_not_companion(
    canon_path: &Path,
    reserved_companions: &[PathBuf],
) -> Result<(), SingleProbeError> {
    let mut created: Option<(PathBuf, Option<(u64, u64)>)> = None;
    let map_io = |ctx: &str, e: std::io::Error| {
        let rt = RuntimeError::State(format!("{ctx}: {e}"));
        if is_unusable_path_io_error(&e) {
            SingleProbeError::Unusable(rt)
        } else {
            SingleProbeError::Transient(rt)
        }
    };
    let target_id: Option<(u64, u64)> = match std::fs::symlink_metadata(canon_path) {
        Ok(m) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                Some((m.dev(), m.ino()))
            }
            #[cfg(not(unix))]
            {
                let _ = m;
                None
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let f = opts
                .open(canon_path)
                .map_err(|oe| map_io("probe export target", oe))?;
            #[cfg(unix)]
            let id = {
                use std::os::unix::fs::MetadataExt;
                let m = f.metadata().map_err(|oe| map_io("stat probe target", oe))?;
                Some((m.dev(), m.ino()))
            };
            #[cfg(not(unix))]
            let id: Option<(u64, u64)> = None;
            created = Some((canon_path.to_path_buf(), id));
            id
        }
        Err(e) => return Err(map_io("stat export target", e)),
    };
    let mut res = Ok(());
    #[cfg(unix)]
    if let Some(tid) = target_id {
        for comp in reserved_companions {
            let Ok(cm) = std::fs::symlink_metadata(comp) else {
                continue;
            };
            use std::os::unix::fs::MetadataExt;
            if (cm.dev(), cm.ino()) == tid {
                res = Err(SingleProbeError::Unusable(RuntimeError::State(format!(
                    "export target aliases reserved database/companion/lock entry ({})",
                    comp.display()
                ))));
                break;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (target_id, reserved_companions);
    #[cfg(unix)]
    if let Some((p, Some(expected_id))) = created {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = std::fs::symlink_metadata(&p)
            && (m.dev(), m.ino()) == expected_id
        {
            let _ = std::fs::remove_file(&p);
        }
    }
    #[cfg(not(unix))]
    if let Some((p, _)) = created {
        let _ = std::fs::remove_file(&p);
    }
    res
}

pub(crate) fn probe_distinct_export_files(
    canon_j: &Path,
    canon_s: &Path,
    reserved_companions: &[PathBuf],
) -> Result<(), ProbeError> {
    let mut created: Vec<(PathBuf, Option<(u64, u64)>)> = Vec::new();
    let mut j_id: Option<(u64, u64)> = None;
    let mut s_id: Option<(u64, u64)> = None;
    let check_id_not_companion =
        |id: Option<(u64, u64)>, is_jsonl: bool| -> Result<(), ProbeError> {
            #[cfg(unix)]
            if let Some(tid) = id {
                for comp in reserved_companions {
                    let Ok(cm) = std::fs::symlink_metadata(comp) else {
                        continue;
                    };
                    use std::os::unix::fs::MetadataExt;
                    if (cm.dev(), cm.ino()) == tid {
                        let err = RuntimeError::State(format!(
                            "export target aliases reserved database/companion/lock entry ({})",
                            comp.display()
                        ));
                        return Err(if is_jsonl {
                            ProbeError::UnusableJsonl(err)
                        } else {
                            ProbeError::UnusableSidecar(err)
                        });
                    }
                }
            }
            let _ = (id, is_jsonl, reserved_companions);
            Ok(())
        };
    let probe_one = |p: &Path,
                     is_jsonl: bool,
                     created: &mut Vec<(PathBuf, Option<(u64, u64)>)>|
     -> Result<Option<(u64, u64)>, ProbeError> {
        let wrap_io = |ctx: &str, e: std::io::Error| {
            let rt = RuntimeError::State(format!("{ctx}: {e}"));
            if !is_unusable_path_io_error(&e) {
                ProbeError::Transient(rt)
            } else if is_jsonl {
                ProbeError::UnusableJsonl(rt)
            } else {
                ProbeError::UnusableSidecar(rt)
            }
        };
        match std::fs::symlink_metadata(p) {
            Ok(m) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let id = (m.dev(), m.ino());
                    if created.iter().any(|(_, cid)| *cid == Some(id)) {
                        return Err(ProbeError::PairAlias(RuntimeError::State(
                            "JSONL and sidecar export paths alias the same filesystem entry".into(),
                        )));
                    }
                    Ok(Some(id))
                }
                #[cfg(not(unix))]
                {
                    let _ = m;
                    Ok(None)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                }
                let f = opts
                    .open(p)
                    .map_err(|oe| wrap_io("probe export target", oe))?;
                #[cfg(unix)]
                let id = {
                    use std::os::unix::fs::MetadataExt;
                    let m = f
                        .metadata()
                        .map_err(|oe| wrap_io("stat probe target", oe))?;
                    Some((m.dev(), m.ino()))
                };
                #[cfg(not(unix))]
                let id: Option<(u64, u64)> = None;
                created.push((p.to_path_buf(), id));
                Ok(id)
            }
            Err(e) => Err(wrap_io("stat export target", e)),
        }
    };
    let res = probe_one(canon_j, true, &mut created)
        .and_then(|id| {
            j_id = id;
            check_id_not_companion(j_id, true)
        })
        .and_then(|()| {
            probe_one(canon_s, false, &mut created).and_then(|id| {
                s_id = id;
                if j_id.is_some() && j_id == s_id {
                    return Err(ProbeError::PairAlias(RuntimeError::State(
                        "JSONL and sidecar export paths alias the same filesystem entry".into(),
                    )));
                }
                check_id_not_companion(s_id, false)
            })
        });
    // Clean up our probe files (verifying inode matches what we created).
    for (p, maybe_id) in created {
        #[cfg(unix)]
        if let Some(expected_id) = maybe_id {
            use std::os::unix::fs::MetadataExt;
            if let Ok(m) = std::fs::symlink_metadata(&p)
                && (m.dev(), m.ino()) == expected_id
            {
                let _ = std::fs::remove_file(&p);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = maybe_id;
            let _ = std::fs::remove_file(&p);
        }
    }
    res
}

pub(crate) fn ensure_distinct_export_files(a: &Path, b: &Path) -> Result<(), RuntimeError> {
    if a == b {
        return Err(RuntimeError::State(
            "JSONL and sidecar export paths must be distinct".into(),
        ));
    }
    if let (Some(ap), Some(bp), Some(an), Some(bn)) = (
        a.parent(),
        b.parent(),
        a.file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase()),
        b.file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase()),
    ) && ap == bp
        && an == bn
    {
        return Err(RuntimeError::State(
            "JSONL and sidecar export paths collide case-insensitively in the same directory"
                .into(),
        ));
    }
    #[cfg(unix)]
    if let (Ok(ma), Ok(mb)) = (std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)) {
        use std::os::unix::fs::MetadataExt;
        if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
            return Err(RuntimeError::State(
                "JSONL and sidecar export paths resolve to the same file inode".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn stat_dir_identity(dir: &Path) -> Result<(u64, u64), RuntimeError> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| RuntimeError::State(format!("stat workspace root: {e}")))?;
    if !meta.file_type().is_dir() {
        return Err(RuntimeError::State(
            "workspace root must be a directory".into(),
        ));
    }
    Ok((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn stat_dir_identity(_dir: &Path) -> Result<(u64, u64), RuntimeError> {
    Err(RuntimeError::State(
        "workspace identity binding requires Unix".into(),
    ))
}

pub(crate) fn stream_db_key(s: &StreamKey) -> Vec<u8> {
    let mut w = capgate_protocol::Writer::new();
    w.write_blob(&s.deployment_bytes);
    w.write_bytes(&s.root_kid);
    w.write_bytes(s.chain_id.as_bytes());
    w.write_bytes(&s.leaf_kid);
    w.into_bytes()
}

pub(crate) fn tombstone_db_key(t: &TombstoneKey) -> Vec<u8> {
    let mut w = capgate_protocol::Writer::new();
    w.write_blob(&t.deployment_bytes);
    w.write_bytes(&t.root_kid);
    w.write_bytes(t.chain_id.as_bytes());
    w.write_bytes(&t.parent_kid);
    w.write_bytes(&t.previous);
    w.write_bytes(t.revocation_id.as_bytes());
    w.into_bytes()
}

pub(crate) fn log_head(tx: &rusqlite::Transaction<'_>) -> Result<(u64, [u8; 64]), RuntimeError> {
    let row: Option<(i64, i64, Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT log_index, domain, record_bytes, record_hash FROM log ORDER BY log_index DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    match row {
        None => Ok((0, [0u8; 64])),
        Some((idx, db_domain, raw, h)) => {
            let hash: [u8; 64] = h
                .try_into()
                .map_err(|_| RuntimeError::State("corrupt log head hash".into()))?;
            let (domain, body, _) = capgate_protocol::ParsedRecord::peek_header(&raw)?;
            if db_domain != domain as u8 as i64 {
                return Err(RuntimeError::State(
                    "cached log head domain disagrees with signed record".into(),
                ));
            }
            let common = capgate_protocol::ParsedRecord::peek_common(&body)?;
            let (p_bytes, t_bytes): (Vec<u8>, Vec<u8>) = tx
                .query_row(
                    "SELECT policy_bytes, trust_bytes FROM epochs WHERE policy_digest = ?1",
                    params![common.policy_digest.as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| RuntimeError::State(format!("lookup log head epoch: {e}")))?;
            let ep = ValidatedEpoch::validate(
                PolicyRecord::decode_exact(&p_bytes)?,
                TrustBundle::decode_exact(&t_bytes)?,
            )?;
            let signer = ep.lookup_key(
                &common.signer_kid,
                TrustRole::ReceiptSigner,
                common.recorded_at,
            )?;
            let expected = digest_slot(
                signer.key.suite,
                capgate_protocol::DomainId::RecordDigest,
                &raw,
            )
            .into_bytes();
            if hash != expected {
                return Err(RuntimeError::State(
                    "cached log head hash disagrees with signed record".into(),
                ));
            }
            Ok((idx as u64, hash))
        }
    }
}

pub(crate) fn non_checkpoint_since_last_tx(
    tx: &rusqlite::Transaction<'_>,
) -> Result<u64, RuntimeError> {
    let count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM log WHERE log_index > COALESCE((SELECT MAX(log_index) FROM log WHERE domain = 8), 0)",
            [],
            |r| r.get(0),
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    Ok(count as u64)
}

pub(crate) fn insert_log_row(
    tx: &rusqlite::Transaction<'_>,
    log_index: u64,
    domain: RecordDomain,
    record_bytes: &[u8],
    record_hash: &[u8; 64],
) -> Result<(), RuntimeError> {
    tx.execute(
        "INSERT INTO log (log_index, domain, record_bytes, record_hash) VALUES (?1, ?2, ?3, ?4)",
        params![
            log_index as i64,
            domain as u8 as i64,
            record_bytes,
            record_hash.as_slice()
        ],
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
    // Set checkpoint debt atomically for non-checkpoint records and clear it on EVERY
    // checkpoint path (both manual append_checkpoint and auto maybe_checkpoint_in_tx, P1-5e).
    let debt_val = i64::from(domain != RecordDomain::Checkpoint);
    tx.execute(
        "INSERT INTO checkpoint_debt (id, required) VALUES (1, ?1) \
         ON CONFLICT(id) DO UPDATE SET required = excluded.required",
        params![debt_val],
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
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
    conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")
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

/// Open a regular, non-symlink, owner-only (`0600`) file without following links or blocking
/// on FIFOs, verifying permissions on the opened descriptor before any truncation/write.
fn open_private_regular_checked(
    path: &Path,
    read: bool,
    create: bool,
    truncate: bool,
) -> Result<std::fs::File, RuntimeError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(read).write(true).create(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts
        .open(path)
        .map_err(|e| RuntimeError::State(format!("open private file: {e}")))?;
    let meta = f
        .metadata()
        .map_err(|e| RuntimeError::State(format!("fstat private file: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(RuntimeError::State(
            "export destination must be a regular file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.nlink() != 1 {
            return Err(RuntimeError::State(
                "export destination must not have multiple hard links".into(),
            ));
        }
        if (meta.permissions().mode() & 0o777) != 0o600 {
            return Err(RuntimeError::State(
                "export destination must have exact mode 0600".into(),
            ));
        }
    }
    if truncate {
        f.set_len(0)
            .map_err(|e| RuntimeError::State(format!("truncate export file: {e}")))?;
    }
    Ok(f)
}

pub(crate) fn sync_dir_fsync(parent: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let dir = std::fs::File::open(parent)?;
        dir.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
        Ok(())
    }
}

pub(crate) fn bytes_to_path(bytes: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(OsStr::from_bytes(bytes))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// Returns `true` ONLY when `path` fails canonicalization due to a genuinely missing parent
/// directory (NOT `ENOTDIR` like `regular_file/sub/log`, and NOT an oversized basename `> 255`).
/// Relative paths (including bare `missing/log` with no `./`) are anchored at `current_dir()`.
pub(crate) fn is_recoverable_missing_dir(path: &Path) -> bool {
    let abs = if path.is_relative() {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => PathBuf::from(".").join(path),
        }
    } else {
        path.to_path_buf()
    };
    if let Some(name) = abs.file_name()
        && name.len() > 255
    {
        return false;
    }
    let mut cur = match abs.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    loop {
        if let Some(name) = cur.file_name()
            && name.len() > 255
        {
            return false;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(m) => {
                if m.file_type().is_dir() {
                    return true;
                }
                if m.file_type().is_symlink() {
                    return match std::fs::metadata(&cur) {
                        Ok(tm) => tm.file_type().is_dir(),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                        Err(e) => !is_unusable_path_io_error(&e),
                    };
                }
                // Regular file or special file used as a parent directory (ENOTDIR)!
                return false;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !cur.pop() {
                    return false;
                }
                if cur.as_os_str().is_empty() {
                    return std::fs::metadata(".").is_ok_and(|tm| tm.file_type().is_dir());
                }
            }
            Err(e) => return !is_unusable_path_io_error(&e),
        }
    }
}

/// Returns `true` ONLY for definitive, permanent pathname errors (never transient/permission
/// errors such as `EACCES`, `EPERM`, `ENOSPC`, `EROFS`, or `EIO`).
pub(crate) fn is_unusable_path_io_error(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    if let Some(code) = e.raw_os_error() {
        return matches!(
            code,
            libc::ENAMETOOLONG | libc::ENOTDIR | libc::EISDIR | libc::ELOOP | libc::EINVAL
        );
    }
    matches!(e.kind(), std::io::ErrorKind::InvalidInput)
}

/// Reject if any existing parent component of `path` is a symlink or non-directory (detects
/// parent-directory redirection or temporary replacement with a regular file on pinned exports).
pub(crate) fn ensure_no_parent_symlink_or_nondir(path: &Path) -> Result<(), RuntimeError> {
    let mut cur = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => return Ok(()),
    };
    loop {
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(RuntimeError::Conflict(
                    "pinned export parent path was redirected through a symlink",
                ));
            }
            Ok(m) if !m.file_type().is_dir() => {
                return Err(RuntimeError::Conflict(
                    "pinned export parent path is not a directory",
                ));
            }
            Ok(_) | Err(_) => {
                if !cur.pop() || cur.as_os_str().is_empty() {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Reject if `path` exists as a regular file with multiple hard links (`nlink != 1`), preventing
/// temporary hard-link aliases from erasing a pinned export slot during reconciliation.
pub(crate) fn ensure_single_link_if_exists(path: &Path) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    if let Ok(m) = std::fs::symlink_metadata(path)
        && m.file_type().is_file()
    {
        use std::os::unix::fs::MetadataExt;
        if m.nlink() != 1 {
            return Err(RuntimeError::Conflict(
                "pinned export path has multiple hard links",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Compare a stored pinned path against a requested normalized path: exact byte match OR
/// (for APFS case-folded/NFC-NFD on-disk spellings) the exact same single-link, non-symlink
/// entry inside the same non-symlinked directory. Original stored bytes remain unchanged.
pub(crate) fn matches_pinned_path(stored_pin: &[u8], requested_path: &Path) -> bool {
    if stored_pin == path_to_bytes(requested_path).as_slice() {
        return true;
    }
    let pin_path = bytes_to_path(stored_pin);
    if ensure_no_parent_symlink_or_nondir(&pin_path).is_err()
        || ensure_no_parent_symlink_or_nondir(requested_path).is_err()
    {
        return false;
    }
    if ensure_single_link_if_exists(&pin_path).is_err()
        || ensure_single_link_if_exists(requested_path).is_err()
    {
        return false;
    }
    let (Ok(canon_pin), Ok(canon_req)) = (
        canonical_export_path_classified(&pin_path),
        canonical_export_path_classified(requested_path),
    ) else {
        return false;
    };
    canon_pin == canon_req
}

fn verify_private_db_file(path: &Path, label: &str) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| RuntimeError::State(format!("stat {label} file: {e}")))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(RuntimeError::State(format!(
                "{label} path must be an ordinary non-symlink file"
            )));
        }
        if meta.nlink() != 1 {
            return Err(RuntimeError::State(format!(
                "{label} file must not have multiple hard links"
            )));
        }
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(RuntimeError::State(format!(
                "{label} file must be owned by the current user"
            )));
        }
        if (meta.permissions().mode() & 0o777) != 0o600 {
            return Err(RuntimeError::State(format!(
                "{label} file must have exact mode 0600"
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = (path, label);
    Ok(())
}

fn verify_db_and_companions_private(db_path: &Path, lock_path: &Path) -> Result<(), RuntimeError> {
    verify_private_db_file(db_path, "database")?;
    verify_private_db_file(lock_path, "lock")?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut s = db_path.as_os_str().to_os_string();
        s.push(suffix);
        let p = PathBuf::from(s);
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

/// Typed preflight failure distinguishing confirmed prefix conflicts (which halt admission)
/// from invalid/unusable target paths.
#[derive(Debug)]
pub(crate) enum ExportPreflightError {
    PrefixConflict(RuntimeError),
    InvalidTarget(RuntimeError),
}

impl ExportPreflightError {
    pub(crate) fn into_runtime(self) -> RuntimeError {
        match self {
            Self::PrefixConflict(e) | Self::InvalidTarget(e) => e,
        }
    }
}

/// Typed canonicalization failure preserving missing-dir vs changed-leaf vs unusable vs transient.
#[derive(Debug)]
pub(crate) enum CanonError {
    MissingDir(RuntimeError),
    /// Existing leaf is a symlink, directory, or non-regular file (never clears an existing pin).
    ChangedLeaf(RuntimeError),
    /// Permanently unusable pathname (e.g., ENAMETOOLONG, ENOTDIR, EINVAL, ELOOP).
    Unusable(RuntimeError),
    /// Transient/permission error (e.g., EACCES, EPERM, ENOSPC, EROFS, EIO).
    Transient(RuntimeError),
}

impl CanonError {
    pub(crate) fn into_runtime(self) -> RuntimeError {
        match self {
            Self::MissingDir(e) | Self::ChangedLeaf(e) | Self::Unusable(e) | Self::Transient(e) => {
                e
            }
        }
    }
}

/// Typed single-target probe failure distinguishing permanent unusable targets from transient I/O.
#[derive(Debug)]
pub(crate) enum SingleProbeError {
    Unusable(RuntimeError),
    Transient(RuntimeError),
}

impl SingleProbeError {
    pub(crate) fn into_runtime(self) -> RuntimeError {
        match self {
            Self::Unusable(e) | Self::Transient(e) => e,
        }
    }
}

/// Typed probe failure identifying which destination slot failed (avoids string matching).
#[derive(Debug)]
pub(crate) enum ProbeError {
    PairAlias(RuntimeError),
    UnusableJsonl(RuntimeError),
    UnusableSidecar(RuntimeError),
    Transient(RuntimeError),
}

impl ProbeError {
    pub(crate) fn into_runtime(self) -> RuntimeError {
        match self {
            Self::PairAlias(e)
            | Self::UnusableJsonl(e)
            | Self::UnusableSidecar(e)
            | Self::Transient(e) => e,
        }
    }
}

pub(crate) fn path_to_bytes(path: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().into_owned().into_bytes()
    }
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
