//! Audit projections, prefix comparison and durable recovery pins.
use super::*;
use crate::SidecarError;

use sha2::{Digest, Sha256};
#[cfg(test)]
use std::cell::Cell;
use std::{
    cell::RefCell,
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    sync::Arc,
};

/// One append-only writer. Other connections invalidate cached projections
/// through SQLite's data_version. No projection survives a reopen.
#[derive(Default)]
pub(super) struct ExportCache {
    prefix: RefCell<Option<VerifiedPrefix>>,
    sidecar: RefCell<Option<(i64, Arc<[u8]>)>>,
    published_sidecar: RefCell<Option<(PathBuf, FileIdentity, [u8; 32])>>,
    #[cfg(test)]
    compared_rows: Cell<u64>,
    #[cfg(test)]
    full_scans: Cell<u64>,
}

impl ExportCache {
    pub(super) fn invalidate_sidecar(&mut self) {
        self.sidecar.get_mut().take();
        self.published_sidecar.get_mut().take();
    }
}

#[cfg(unix)]
type FileIdentity = (u64, u64);
#[cfg(not(unix))]
type FileIdentity = ();

fn file_identity(meta: &std::fs::Metadata) -> FileIdentity {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
    }
}

#[derive(Clone)]
struct VerifiedPrefix {
    version: i64,
    file_id: FileIdentity,
    count: u64,
    bytes: u64,
    last_line_offset: u64,
    last_line_digest: [u8; 32],
    last_full_scan_bytes: u64,
    running_hash: Sha256,
}

impl VerifiedPrefix {
    fn full_digest(&self) -> [u8; 32] {
        self.running_hash.clone().finalize().into()
    }
}

struct Cursor {
    count: u64,
    bytes: u64,
    last_line_offset: u64,
    last_line_digest: [u8; 32],
    last_full_scan_bytes: u64,
    hash: Sha256,
    torn: usize,
}

impl Default for Cursor {
    fn default() -> Self {
        Self {
            count: 0,
            bytes: 0,
            last_line_offset: 0,
            last_line_digest: [0u8; 32],
            last_full_scan_bytes: 0,
            hash: Sha256::new(),
            torn: 0,
        }
    }
}

impl Cursor {
    fn complete(&mut self, line: &[u8]) {
        self.last_line_offset = self.bytes;
        self.last_line_digest = Sha256::digest(line).into();
        self.hash.update(line);
        self.count += 1;
        self.bytes += line.len() as u64;
        self.torn = 0;
    }

    fn verified(&self, version: i64, file_id: FileIdentity, full_scanned: bool) -> VerifiedPrefix {
        let last_full_scan_bytes = if full_scanned || self.last_full_scan_bytes == 0 {
            self.bytes
        } else {
            self.last_full_scan_bytes
        };
        VerifiedPrefix {
            version,
            file_id,
            count: self.count,
            bytes: self.bytes,
            last_line_offset: self.last_line_offset,
            last_line_digest: self.last_line_digest,
            last_full_scan_bytes,
            running_hash: self.hash.clone(),
        }
    }
}

fn storage(e: rusqlite::Error) -> RuntimeError {
    RuntimeError::State(e.to_string())
}
fn file_error(e: std::io::Error) -> RuntimeError {
    RuntimeError::Filesystem(format!("audit export: {e}"))
}

impl From<RuntimeError> for ExportPreflightError {
    fn from(error: RuntimeError) -> Self {
        Self::InvalidTarget(error)
    }
}

/// Fast incremental anchor check (`Spec 0035 §3.1`): when inode, version, length, and
/// size-doubling bounds hold, seek to the last verified complete line and confirm its digest.
fn try_resume_incremental(
    file: &mut File,
    file_id: FileIdentity,
    file_len: u64,
    cached: &VerifiedPrefix,
) -> Result<Option<Cursor>, RuntimeError> {
    if cached.file_id != file_id || cached.bytes == 0 || file_len < cached.bytes {
        return Ok(None);
    }
    let doubling_threshold = cached.last_full_scan_bytes.saturating_mul(2);
    if cached.last_full_scan_bytes == 0 || file_len >= doubling_threshold {
        return Ok(None);
    }
    let anchor_len = usize::try_from(cached.bytes - cached.last_line_offset).ok();
    let Some(anchor_len) = anchor_len.filter(|&n| n > 0 && n <= 16 * 1024 * 1024) else {
        return Ok(None);
    };
    file.seek(SeekFrom::Start(cached.last_line_offset))
        .map_err(file_error)?;
    let mut anchor = vec![0u8; anchor_len];
    if file.read_exact(&mut anchor).is_err() {
        file.rewind().map_err(file_error)?;
        return Ok(None);
    }
    let digest: [u8; 32] = Sha256::digest(&anchor).into();
    if digest != cached.last_line_digest {
        file.rewind().map_err(file_error)?;
        return Ok(None);
    }
    Ok(Some(Cursor {
        count: cached.count,
        bytes: cached.bytes,
        last_line_offset: cached.last_line_offset,
        last_line_digest: cached.last_line_digest,
        last_full_scan_bytes: cached.last_full_scan_bytes,
        hash: cached.running_hash.clone(),
        torn: 0,
    }))
}

/// Full byte-0 scan: verify every byte in `0..cached.bytes` against `cached.full_digest()`,
/// rewinding to byte `0` for row-by-row comparison if any byte diverged.
fn resume_full(file: &mut File, cached: Option<&VerifiedPrefix>) -> Result<Cursor, RuntimeError> {
    file.rewind().map_err(file_error)?;
    if let Some(prefix) = cached
        && prefix.bytes > 0
    {
        let mut hasher = Sha256::new();
        let mut input = file.take(prefix.bytes);
        let mut buf = [0u8; 32768];
        while input.limit() > 0 {
            let n = input.read(&mut buf).map_err(file_error)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual: [u8; 32] = hasher.finalize().into();
        if input.limit() == 0 && actual == prefix.full_digest() {
            return Ok(Cursor {
                count: prefix.count,
                bytes: prefix.bytes,
                last_line_offset: prefix.last_line_offset,
                last_line_digest: prefix.last_line_digest,
                last_full_scan_bytes: prefix.bytes,
                hash: prefix.running_hash.clone(),
                torn: 0,
            });
        }
        file.rewind().map_err(file_error)?;
    }
    Ok(Cursor::default())
}

impl StateStore {
    fn projection_version(&self) -> Result<i64, RuntimeError> {
        self.conn
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .map_err(storage)
    }

    pub(crate) fn sidecar_for_export(&self) -> Result<Arc<[u8]>, RuntimeError> {
        let version = self.projection_version()?;
        if let Some((v, bytes)) = &*self.exports.sidecar.borrow()
            && *v == version
        {
            return Ok(Arc::clone(bytes));
        }
        let bytes: Arc<[u8]> = self.load_sidecar_bytes()?.into();
        self.exports
            .sidecar
            .replace(Some((version, Arc::clone(&bytes))));
        Ok(bytes)
    }

    /// Called on the actual descriptor for both read-only checks and repair.
    /// Only complete canonical lines are eligible for prefix reuse.
    fn compare_prefix(
        &self,
        file: &mut File,
        version: i64,
        mode: ExportVerifyMode,
    ) -> Result<(Cursor, FileIdentity, bool), ExportPreflightError> {
        const MAX_LINE: usize = 16 * 1024 * 1024;
        let meta = file.metadata().map_err(file_error)?;
        let file_id = file_identity(&meta);
        let file_len = meta.len();
        let cached = self
            .exports
            .prefix
            .borrow()
            .as_ref()
            .filter(|p| p.version == version)
            .cloned();
        let (mut cursor, full_scanned) = if mode == ExportVerifyMode::Incremental
            && let Some(ref pref) = cached
            && let Some(inc) = try_resume_incremental(file, file_id, file_len, pref)?
        {
            (inc, false)
        } else {
            #[cfg(test)]
            self.exports
                .full_scans
                .set(self.exports.full_scans.get() + 1);
            (resume_full(file, cached.as_ref())?, true)
        };
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        let mut stmt = self.conn.prepare(LOG_SUFFIX).map_err(storage)?;
        let mut rows = stmt.query([cursor.count as i64]).map_err(storage)?;
        loop {
            line.clear();
            let n = reader
                .by_ref()
                .take((MAX_LINE + 1) as u64)
                .read_until(b'\n', &mut line)
                .map_err(file_error)?;
            if n == 0 {
                break;
            }
            let mismatch = |audit_like: bool| {
                let error = RuntimeError::ExportConflict {
                    record: cursor.count + 1,
                };
                if cursor.count > 0 || audit_like {
                    ExportPreflightError::PrefixConflict(error)
                } else {
                    ExportPreflightError::InvalidTarget(RuntimeError::Filesystem(
                        "existing file is not a canonical JSONL audit log".into(),
                    ))
                }
            };
            if n > MAX_LINE || std::str::from_utf8(&line).is_err() {
                return Err(mismatch(false));
            }
            let audit_like = line.starts_with(b"{\"record\":\"");
            let row = rows
                .next()
                .map_err(storage)?
                .ok_or_else(|| mismatch(audit_like))?;
            #[cfg(test)]
            self.exports
                .compared_rows
                .set(self.exports.compared_rows.get() + 1);
            let raw: Vec<u8> = row.get(0).map_err(storage)?;
            let expected = record_line(&raw);
            if expected.as_bytes() == line {
                cursor.complete(&line);
            } else if !line.ends_with(b"\n")
                && expected.as_bytes().starts_with(&line)
                && reader.fill_buf().map_err(file_error)?.is_empty()
            {
                cursor.torn = n;
                break;
            } else {
                return Err(mismatch(audit_like));
            }
        }
        self.exports
            .prefix
            .replace(Some(cursor.verified(version, file_id, full_scanned)));
        Ok((cursor, file_id, full_scanned))
    }

    /// Preflight JSONL destination before dispatch/recovery: verify parent is a directory,
    /// propagate non-`NotFound` errors (`ENOTDIR`, `ENAMETOOLONG`, etc.), and verify any existing
    /// file is a regular non-symlink, single-link, exact `0600` prefix of the authoritative log.
    /// Returns `ExportPreflightError::PrefixConflict` on confirmed content/prefix divergence so
    /// admission can halt durably.
    pub(crate) fn preflight_jsonl_export(
        &self,
        canon_export: &Path,
        mode: ExportVerifyMode,
    ) -> Result<(), ExportPreflightError> {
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
        match std::fs::symlink_metadata(canon_export) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(file_error(e).into()),
            Ok(meta) => crate::files::check_regular(&meta, "export destination", true)
                .map_err(RuntimeError::Filesystem)?,
        }
        let mut file = open_private_regular_checked(canon_export, false)?;
        self.compare_prefix(&mut file, self.projection_version()?, mode)?;
        Ok(())
    }

    /// Reject overwriting an existing non-empty sidecar file unless it decodes cleanly as a
    /// history sidecar belonging to THIS deployment (streams bounded epoch pairs so arbitrary
    /// rotation counts work without rejecting valid >16 MiB sidecars).
    pub(crate) fn validate_existing_sidecar_for_deployment(
        &self,
        canon_sidecar: &Path,
    ) -> Result<(), RuntimeError> {
        let meta = match std::fs::symlink_metadata(canon_sidecar) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(RuntimeError::State(format!("stat sidecar: {e}"))),
        };
        crate::files::check_regular(&meta, "sidecar destination", true)
            .map_err(RuntimeError::Filesystem)?;
        let f = open_private_regular_checked(canon_sidecar, false)?;
        if f.metadata().map_err(file_error)?.len() == 0 {
            return Ok(());
        }
        let expected_dep = self.current_epoch()?.policy().deployment.clone();
        let mut r = BufReader::new(f);
        let mut seen = false;
        while !r.fill_buf().map_err(sidecar_read)?.is_empty() {
            let policy = read_sidecar_blob(&mut r, 4096)?;
            let trust = read_sidecar_blob(&mut r, 1_048_576)?;
            let policy = PolicyRecord::decode_exact(&policy).map_err(SidecarError::Policy)?;
            let trust = TrustBundle::decode_exact(&trust).map_err(SidecarError::Trust)?;
            let epoch = ValidatedEpoch::validate_with_observable_adapters(policy, trust)
                .map_err(SidecarError::Epoch)?;
            if epoch.policy().deployment != expected_dep {
                return Err(SidecarError::DeploymentMismatch.into());
            }
            seen = true;
        }
        if !seen {
            return Err(SidecarError::Empty.into());
        }
        Ok(())
    }

    /// True when `canon_sidecar` was already atomically published by this process with the exact
    /// same bytes, inode, and on-disk contents (so incremental appends can skip redundant sidecar
    /// rewrite/fsyncs while `ExportVerifyMode::Full` always re-publishes).
    pub(crate) fn sidecar_matches_published(
        &self,
        canon_sidecar: &Path,
        expected_bytes: &[u8],
    ) -> Result<bool, RuntimeError> {
        let digest: [u8; 32] = Sha256::digest(expected_bytes).into();
        let cached = self.exports.published_sidecar.borrow();
        let Some((ref cached_path, cached_id, cached_digest)) = *cached else {
            return Ok(false);
        };
        if cached_path != canon_sidecar || cached_digest != digest {
            return Ok(false);
        }
        let Ok(meta) = std::fs::symlink_metadata(canon_sidecar) else {
            return Ok(false);
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || file_identity(&meta) != cached_id
            || meta.len() != expected_bytes.len() as u64
        {
            return Ok(false);
        }
        let mut f = open_private_regular_checked(canon_sidecar, false)?;
        let mut actual = Vec::with_capacity(expected_bytes.len());
        f.read_to_end(&mut actual).map_err(file_error)?;
        Ok(actual == expected_bytes)
    }

    pub(crate) fn record_published_sidecar(&self, canon_sidecar: &Path, published_bytes: &[u8]) {
        if let Ok(meta) = std::fs::symlink_metadata(canon_sidecar)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            let digest: [u8; 32] = Sha256::digest(published_bytes).into();
            self.exports.published_sidecar.replace(Some((
                canon_sidecar.to_path_buf(),
                file_identity(&meta),
                digest,
            )));
        }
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

    /// Export all records as canonical JSONL `{"record":"<hex>"}\n`, streaming SQLite rows and
    /// existing file lines without buffering the full log (P1-8), repairing only a torn final line
    /// via seek+append, and fsyncing both file and parent dir.
    /// Private to force callers through `Gateway`, which enforces workspace boundaries and halt pins.
    pub(crate) fn sync_jsonl_export(
        &mut self,
        export_path: &Path,
        mode: ExportVerifyMode,
    ) -> Result<u64, RuntimeError> {
        self.ensure_not_store_path(export_path)?;
        let canon_export = canonical_export_path(export_path)?;
        self.ensure_not_store_path(&canon_export)?;
        // Kernel companion check catches Unicode/NFC-NFD aliases (CAFÉ0.DB-journal) before writing.
        probe_single_not_companion(&canon_export, &self.reserved_companion_paths())
            .map_err(SingleProbeError::into_runtime)?;
        let export_parent = canon_export.parent().unwrap_or_else(|| Path::new("."));

        let create = match std::fs::symlink_metadata(&canon_export) {
            Ok(meta) => {
                crate::files::check_regular(&meta, "export destination", true)
                    .map_err(RuntimeError::Filesystem)?;
                false
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => return Err(file_error(e)),
        };
        let mut file = open_private_regular_checked(&canon_export, create)?;
        let version = self.projection_version()?;
        let (mut cursor, file_id, full_scanned) = self
            .compare_prefix(&mut file, version, mode)
            .map_err(ExportPreflightError::into_runtime)?;
        file.seek(SeekFrom::Start(cursor.bytes + cursor.torn as u64))
            .map_err(file_error)?;
        let mut stmt = self.conn.prepare(LOG_SUFFIX).map_err(storage)?;
        let mut rows = stmt.query([cursor.count as i64]).map_err(storage)?;
        while let Some(row) = rows.next().map_err(storage)? {
            let raw: Vec<u8> = row.get(0).map_err(storage)?;
            let line = record_line(&raw);
            file.write_all(&line.as_bytes()[cursor.torn..])
                .map_err(file_error)?;
            cursor.complete(line.as_bytes());
        }
        file.sync_all().map_err(file_error)?;
        if create || mode == ExportVerifyMode::Full {
            sync_dir_fsync(export_parent).map_err(file_error)?;
        }
        self.exports
            .prefix
            .replace(Some(cursor.verified(version, file_id, full_scanned)));
        Ok(cursor.count)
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
}

fn sidecar_read(error: std::io::Error) -> SidecarError {
    match error.kind() {
        std::io::ErrorKind::UnexpectedEof => SidecarError::Truncated,
        _ => SidecarError::Read(Arc::new(error)),
    }
}

fn read_sidecar_blob(reader: &mut impl Read, limit: u32) -> Result<Vec<u8>, SidecarError> {
    let mut header = [0; 4];
    reader.read_exact(&mut header).map_err(sidecar_read)?;
    let length = u32::from_le_bytes(header);
    if length > limit {
        return Err(SidecarError::Oversized { length, limit });
    }
    let mut bytes = vec![0; length as usize];
    reader.read_exact(&mut bytes).map_err(sidecar_read)?;
    Ok(bytes)
}

const LOG_SUFFIX: &str = "SELECT record_bytes FROM log WHERE log_index > ?1 ORDER BY log_index";

fn open_private_regular_checked(path: &Path, create: bool) -> Result<File, RuntimeError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create_new(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(file_error)?;
    crate::files::check_regular(
        &file.metadata().map_err(file_error)?,
        "export destination",
        true,
    )
    .map_err(RuntimeError::Filesystem)?;
    Ok(file)
}

fn record_line(raw: &[u8]) -> String {
    format!("{{\"record\":\"{}\"}}\n", capgate_protocol::to_hex(raw))
}

#[test]
fn record_line_is_canonical_lowercase_jsonl() {
    assert_eq!(
        record_line(&[0, 15, 171, 255]),
        "{\"record\":\"000fabff\"}\n"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery_tests::{SPAWN_OR_REOPEN, open, private_dir, setup};
    use std::fs;

    fn with_export(run: impl FnOnce(&mut crate::Gateway, &Path, &Path)) {
        let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
        let dir = private_dir();
        let (_, sub) = setup(&dir, 300);
        let mut gateway = open(&dir);
        gateway.submit_action(&sub).unwrap();
        let log = dir.join("log");
        let side = dir.join("side");
        gateway.export_bundle(&log, &side).unwrap();
        run(&mut gateway, &log, &side);
        drop(gateway);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn malformed_sidecars_preserve_typed_causes_and_original_bytes() {
        use std::error::Error;
        with_export(|gw, log, side| {
            let epoch = gw.store().current_epoch().unwrap();
            let mut policy = epoch.policy().clone();
            let encode = |policy: &[u8], trust: &[u8]| {
                let mut w = capgate_protocol::Writer::new();
                w.write_blob(policy);
                w.write_blob(trust);
                w.into_bytes()
            };
            let reject = |bytes: &[u8]| {
                fs::write(side, bytes).unwrap();
                let error = gw.validate_export_targets(log, side).unwrap_err();
                assert_eq!(error.code(), crate::ErrorCode::State);
                assert_eq!(fs::read(side).unwrap(), bytes);
                let RuntimeError::Sidecar(reason) = error else {
                    panic!("{error}")
                };
                reason
            };
            assert!(matches!(reject(&[1, 0]), SidecarError::Truncated));
            assert!(matches!(
                reject(&4097u32.to_le_bytes()),
                SidecarError::Oversized { limit: 4096, .. }
            ));
            let bad = reject(&encode(&[], epoch.trust_bytes()));
            assert!(matches!(bad, SidecarError::Policy(_)));
            assert!(
                bad.source()
                    .unwrap()
                    .is::<capgate_protocol::ProtocolError>()
            );
            assert!(matches!(
                reject(&encode(epoch.policy_bytes(), &[])),
                SidecarError::Trust(_)
            ));
            policy.epoch += 1;
            assert!(matches!(
                reject(&encode(&policy.to_bytes(), epoch.trust_bytes())),
                SidecarError::Epoch(_)
            ));
            policy.epoch -= 1;
            policy.deployment.audience = capgate_protocol::CanonicalName::parse("other").unwrap();
            assert!(matches!(
                reject(&encode(&policy.to_bytes(), epoch.trust_bytes())),
                SidecarError::DeploymentMismatch
            ));
        });
    }

    #[test]
    fn unchanged_prefix_skips_database_rows_and_appends_new_records() {
        with_export(|gw, log, side| {
            let previous = fs::read(log).unwrap();
            gw.validate_export_targets(log, side).unwrap();
            gw.append_checkpoint().unwrap();
            assert_eq!(gw.export_bundle(log, side).unwrap(), 4);
            assert_eq!(gw.store().exports.compared_rows.get(), 0);
            let full = fs::read(log).unwrap();
            assert!(full.starts_with(&previous));
            assert!(full.len() > previous.len());
            assert_eq!(full.as_slice().lines().count(), 4);
        });
    }

    #[test]
    fn same_length_replacement_after_preflight_halts_publication() {
        with_export(|gw, log, side| {
            gw.preflight_exports_or_halt(log, side).unwrap();
            let mut changed = fs::read(log).unwrap();
            let pos = changed.len() - 5;
            changed[pos] = if changed[pos] == b'0' { b'1' } else { b'0' };
            fs::rename(log, log.with_extension("old")).unwrap();
            fs::copy(log.with_extension("old"), log).unwrap();
            fs::write(log, &changed).unwrap();
            assert!(gw.export_bundle(log, side).is_err());
            assert!(gw.store().is_export_halted().unwrap());
            assert_eq!(fs::read(log).unwrap(), changed);
        });
    }

    #[test]
    fn preflight_never_repairs_or_accepts_an_invalid_tail() {
        with_export(|gw, log, side| {
            let original = fs::read(log).unwrap();
            for len in [0, original.len() / 2, original.len() - 1] {
                let prefix = &original[..len];
                fs::write(log, prefix).unwrap();
                gw.validate_export_targets(log, side).unwrap();
                assert_eq!(fs::read(log).unwrap(), prefix);
                gw.export_bundle(log, side).unwrap();
                assert_eq!(fs::read(log).unwrap(), original);
            }
            for tail in [b"junk".as_slice(), b"{\"record\":\"00\"}\n", b"\xff"] {
                let mut invalid = original.clone();
                invalid.extend_from_slice(tail);
                fs::write(log, &invalid).unwrap();
                assert!(gw.validate_export_targets(log, side).is_err());
                assert!(!gw.store().is_export_halted().unwrap());
                assert_eq!(fs::read(log).unwrap(), invalid);
            }
        });
    }

    #[test]
    fn reopen_checks_existing_records_from_genesis() {
        let _guard = SPAWN_OR_REOPEN.lock().unwrap_or_else(|e| e.into_inner());
        let dir = private_dir();
        let (_, sub) = setup(&dir, 300);
        let log = dir.join("log");
        let side = dir.join("side");
        let mut gw = open(&dir);
        gw.submit_action(&sub).unwrap();
        gw.export_bundle(&log, &side).unwrap();
        drop(gw);
        let gw = open(&dir);
        gw.validate_export_targets(&log, &side).unwrap();
        assert_eq!(gw.store().exports.compared_rows.get(), 3);
        drop(gw);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn incremental_export_skips_full_scans_until_size_doubles_or_session_end() {
        with_export(|gw, log, side| {
            let initial_scans = gw.store().exports.full_scans.get();
            assert_eq!(initial_scans, 1);
            // Small live append stays below 2x size -> zero additional full scans!
            gw.append_checkpoint().unwrap();
            gw.preflight_exports_or_halt(log, side).unwrap();
            gw.export_bundle(log, side).unwrap();
            assert_eq!(gw.store().exports.full_scans.get(), initial_scans);
            assert_eq!(gw.store().exports.compared_rows.get(), 0);
            // Force size doubling -> automatic full byte-0 scan triggers.
            let start_len = fs::metadata(log).unwrap().len();
            while fs::metadata(log).unwrap().len() < start_len * 2 {
                gw.append_checkpoint().unwrap();
                gw.export_bundle(log, side).unwrap();
            }
            // One more incremental check observes file_len >= 2 * last_full_scan_bytes.
            gw.preflight_exports_or_halt(log, side).unwrap();
            let after_doubling = gw.store().exports.full_scans.get();
            assert!(after_doubling > initial_scans);
            // Session end (`export_bundle_full`) always performs a full byte-0 scan.
            gw.export_bundle_full(log, side).unwrap();
            assert_eq!(gw.store().exports.full_scans.get(), after_doubling + 1);
        });
    }

    #[test]
    fn incremental_export_catches_in_place_tail_edit_and_inode_swap_immediately() {
        // 1. Same-length in-place edit on the last line (same inode) must fail closed immediately.
        with_export(|gw, log, side| {
            let mut raw = fs::read(log).unwrap();
            let pos = raw.len() - 4;
            raw[pos] = if raw[pos] == b'0' { b'1' } else { b'0' };
            fs::write(log, &raw).unwrap();
            assert!(gw.preflight_exports_or_halt(log, side).is_err());
            assert!(gw.store().is_export_halted().unwrap());
        });
        // 2. Truncation + garbage on the same inode fails closed immediately.
        with_export(|gw, log, side| {
            let mut raw = fs::read(log).unwrap();
            raw.truncate(raw.len() - 10);
            raw.extend_from_slice(b"corrupted!\n");
            fs::write(log, &raw).unwrap();
            assert!(gw.preflight_exports_or_halt(log, side).is_err());
            assert!(gw.store().is_export_halted().unwrap());
        });
    }

    #[test]
    fn mid_file_byte_edit_is_caught_at_session_end_and_size_doubling() {
        // Caught at session end (`export_bundle_full`).
        with_export(|gw, log, side| {
            let mut raw = fs::read(log).unwrap();
            // Flip a hex byte inside record #1 (first line), leaving the last line untouched.
            let pos = 14;
            raw[pos] = if raw[pos] == b'0' { b'1' } else { b'0' };
            fs::write(log, &raw).unwrap();
            assert!(gw.export_bundle_full(log, side).is_err());
            assert!(gw.store().is_export_halted().unwrap());
        });
        // Caught automatically at 2x size doubling during incremental exports.
        with_export(|gw, log, side| {
            let start_len = fs::metadata(log).unwrap().len();
            let mut raw = fs::read(log).unwrap();
            let pos = 14;
            raw[pos] = if raw[pos] == b'0' { b'1' } else { b'0' };
            fs::write(log, &raw).unwrap();
            let mut caught = false;
            for _ in 0..32 {
                gw.append_checkpoint().unwrap();
                if gw.export_bundle(log, side).is_err() {
                    caught = true;
                    break;
                }
                if fs::metadata(log).unwrap().len() >= start_len * 3 {
                    break;
                }
            }
            assert!(caught, "mid-file edit must be caught on 2x size doubling");
            assert!(gw.store().is_export_halted().unwrap());
        });
    }
}
