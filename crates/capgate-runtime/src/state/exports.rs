//! Audit projections, prefix comparison and durable recovery pins.
use super::*;

impl StateStore {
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
