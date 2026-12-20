//! Path identity and retained descriptor checks shared by runtime operations.
use crate::RuntimeError;
use capgate_protocol::parse_lower_hex;
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
};

/// Grants are public. Signed action and revocation submissions require private files.
pub enum Artifact<'a> {
    Grant(&'a [u8]),
    Submission(&'a [u8]),
}

/// Publish a signed artifact without clobbering any of its inputs.
pub fn write_artifact(
    path: &Path,
    artifact: Artifact<'_>,
    inputs: &[(&str, &Path)],
) -> Result<(), RuntimeError> {
    let (data, private) = match artifact {
        Artifact::Grant(bytes) => (bytes, false),
        Artifact::Submission(bytes) => (bytes, true),
    };
    let out = canonical_path_no_follow(path).map_err(RuntimeError::Filesystem)?;
    for &(label, input) in inputs {
        if canonical_path_no_follow(input).map_err(RuntimeError::Filesystem)? == out {
            return Err(RuntimeError::Filesystem(format!(
                "{label} and output must be distinct paths"
            )));
        }
    }
    let mut outputs = ReservedOutputs::new(inputs).map_err(RuntimeError::Filesystem)?;
    outputs
        .reserve("output", path, private, true)
        .map_err(RuntimeError::Filesystem)?;
    outputs
        .write_to("output", data)
        .map_err(RuntimeError::Filesystem)?;
    outputs
        .verify_still_linked("output")
        .map_err(RuntimeError::Filesystem)?;
    outputs.commit();
    Ok(())
}

type FileIdEntry = (String, (u64, u64));

#[cfg(unix)]
fn stat_existing_identities(paths: &[(&str, &Path)]) -> Result<Vec<FileIdEntry>, String> {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    for (label, p) in paths {
        if let Ok(m) = std::fs::symlink_metadata(p) {
            if m.file_type().is_symlink() {
                return Err(format!(
                    "symlink path rejected for {label}: {}",
                    p.display()
                ));
            }
            out.push(((*label).to_string(), (m.dev(), m.ino())));
        }
    }
    Ok(out)
}

#[cfg(not(unix))]
fn stat_existing_identities(_paths: &[(&str, &Path)]) -> Result<Vec<FileIdEntry>, String> {
    Ok(Vec::new())
}

struct ReservedEntry {
    path: PathBuf,
    file: std::fs::File,
    expected_id: Option<(u64, u64)>,
    require_private_0600: bool,
    created_by_us: bool,
}

/// Retains opened descriptors for reserved output files and writes directly through them.
/// On `Drop` (when uncommitted), removes only files WE created whose `(dev, ino)` still matches.
pub(crate) struct ReservedOutputs {
    entries: BTreeMap<String, ReservedEntry>,
    committed: bool,
    seen_ids: Vec<FileIdEntry>,
}

impl ReservedOutputs {
    pub(crate) fn new(forbidden_inputs: &[(&str, &Path)]) -> Result<Self, String> {
        Ok(Self {
            entries: BTreeMap::new(),
            committed: false,
            seen_ids: stat_existing_identities(forbidden_inputs)?,
        })
    }

    /// Reserve an output path exclusively if it does not yet exist; otherwise open it non-blocking
    /// without following symlinks and verify regular file, `nlink == 1`, exact mode `0600` (if
    /// private), and distinctness from all inputs and previously reserved outputs.
    pub(crate) fn reserve(
        &mut self,
        label: &str,
        path: &Path,
        require_private_0600: bool,
        allow_existing: bool,
    ) -> Result<(), String> {
        let mode = if require_private_0600 { 0o600 } else { 0o644 };
        let mut create_opts = std::fs::OpenOptions::new();
        create_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            create_opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
        }
        match create_opts.open(path) {
            Ok(f) => {
                #[cfg(unix)]
                let expected_id = {
                    use std::os::unix::fs::MetadataExt;
                    let m = f.metadata().map_err(|e| e.to_string())?;
                    let id = (m.dev(), m.ino());
                    for (prev_label, prev_id) in &self.seen_ids {
                        if *prev_id == id {
                            self.entries.insert(
                                label.to_string(),
                                ReservedEntry {
                                    path: path.to_path_buf(),
                                    file: f,
                                    expected_id: Some(id),
                                    require_private_0600,
                                    created_by_us: true,
                                },
                            );
                            return Err(format!(
                                "{prev_label} and {label} resolve to the same file inode"
                            ));
                        }
                    }
                    self.seen_ids.push((label.to_string(), id));
                    Some(id)
                };
                #[cfg(not(unix))]
                let expected_id: Option<(u64, u64)> = None;
                self.entries.insert(
                    label.to_string(),
                    ReservedEntry {
                        path: path.to_path_buf(),
                        file: f,
                        expected_id,
                        require_private_0600,
                        created_by_us: true,
                    },
                );
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && allow_existing => {
                let mut open_opts = std::fs::OpenOptions::new();
                open_opts.write(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                }
                let f = open_opts.open(path).map_err(|oe| oe.to_string())?;
                let m = f.metadata().map_err(|oe| oe.to_string())?;
                if !m.file_type().is_file() {
                    return Err(format!("{label} must be a regular file"));
                }
                #[cfg(unix)]
                let expected_id = {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    if m.nlink() != 1 {
                        return Err(format!("{label} must not have multiple hard links"));
                    }
                    if require_private_0600 && (m.permissions().mode() & 0o777) != 0o600 {
                        return Err(format!("{label} must have exact mode 0600"));
                    }
                    let id = (m.dev(), m.ino());
                    for (prev_label, prev_id) in &self.seen_ids {
                        if *prev_id == id {
                            return Err(format!(
                                "{prev_label} and {label} resolve to the same file inode"
                            ));
                        }
                    }
                    self.seen_ids.push((label.to_string(), id));
                    Some(id)
                };
                #[cfg(not(unix))]
                let expected_id: Option<(u64, u64)> = None;
                self.entries.insert(
                    label.to_string(),
                    ReservedEntry {
                        path: path.to_path_buf(),
                        file: f,
                        expected_id,
                        require_private_0600,
                        created_by_us: false,
                    },
                );
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
                "{label} already exists or collides with another output path: {}",
                path.display()
            )),
            Err(e) => Err(format!("reserve {label}: {e}")),
        }
    }

    /// Verify inode still matches before writing, then write directly through the retained descriptor.
    pub(crate) fn write_to(&mut self, label: &str, data: &[u8]) -> Result<(), String> {
        self.verify_still_linked(label)?;
        use std::io::{Seek, SeekFrom};
        let entry = self
            .entries
            .get_mut(label)
            .ok_or_else(|| format!("missing retained descriptor for {label}"))?;
        entry.file.set_len(0).map_err(|e| e.to_string())?;
        entry
            .file
            .seek(SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        entry
            .file
            .write_all(data)
            .and_then(|()| entry.file.sync_all())
            .map_err(|e| e.to_string())
    }

    /// Verify that every retained output (new OR existing) still lives at its path with our exact
    /// inode, regular file type, `nlink == 1`, and required mode (`0600` if private) — checked on
    /// BOTH the live path and the retained descriptor before truncation and before commit!
    pub(crate) fn verify_still_linked(&self, label: &str) -> Result<(), String> {
        let entry = self
            .entries
            .get(label)
            .ok_or_else(|| format!("missing reserved entry for {label}"))?;
        let fm = entry.file.metadata().map_err(|e| e.to_string())?;
        if !fm.file_type().is_file() {
            return Err(format!("{label} descriptor is no longer a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if fm.nlink() != 1 {
                return Err(format!(
                    "{label} gained extra hard link(s) during publication"
                ));
            }
            if entry.require_private_0600 && (fm.permissions().mode() & 0o777) != 0o600 {
                return Err(format!(
                    "{label} permissions changed from exact mode 0600 during publication"
                ));
            }
            let pm = std::fs::symlink_metadata(&entry.path)
                .map_err(|_| format!("{label} was removed or replaced during publication"))?;
            if pm.file_type().is_symlink() || !pm.file_type().is_file() {
                return Err(format!("{label} is no longer a regular non-symlink file"));
            }
            if let Some(expected_id) = entry.expected_id
                && ((pm.dev(), pm.ino()) != expected_id || (fm.dev(), fm.ino()) != expected_id)
            {
                return Err(format!("{label} inode changed during publication"));
            }
            if pm.nlink() != 1 {
                return Err(format!(
                    "{label} gained extra hard link(s) during publication"
                ));
            }
            if entry.require_private_0600 && (pm.permissions().mode() & 0o777) != 0o600 {
                return Err(format!(
                    "{label} permissions changed from exact mode 0600 during publication"
                ));
            }
        }
        Ok(())
    }

    /// Kernel-authoritative check against DB, `-wal`, `-shm`, `-journal`, and lockfile using the
    /// actual `(dev, ino)` of every reserved output (catches APFS Unicode case-folding and NFC/NFD).
    pub(crate) fn verify_not_db_companion(&self, state_path: &Path) -> Result<(), String> {
        let companions = state_paths(state_path)?;
        #[cfg(unix)]
        for comp in &companions {
            let Ok(cm) = std::fs::symlink_metadata(comp) else {
                continue;
            };
            use std::os::unix::fs::MetadataExt;
            let cid = (cm.dev(), cm.ino());
            for (label, entry) in &self.entries {
                if entry.expected_id == Some(cid) {
                    return Err(format!(
                        "{label} aliases reserved database/companion/lock entry ({})",
                        comp.display()
                    ));
                }
            }
        }
        let _ = companions;
        Ok(())
    }

    /// Disown cleanup for an output that has already been durably published so a later error
    /// on another output (e.g. `anchor`) cannot unlink the published audit export.
    pub(crate) fn release_cleanup(&mut self, label: &str) {
        if let Some(entry) = self.entries.get_mut(label) {
            entry.created_by_us = false;
        }
    }

    #[cfg(test)]
    pub(crate) fn owns_cleanup(&self, label: &str) -> bool {
        self.entries.get(label).is_some_and(|e| e.created_by_us)
    }

    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for ReservedOutputs {
    fn drop(&mut self) {
        if !self.committed {
            for entry in self.entries.values() {
                if !entry.created_by_us {
                    continue;
                }
                #[cfg(unix)]
                {
                    let Some(expected_id) = entry.expected_id else {
                        continue;
                    };
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(m) = std::fs::symlink_metadata(&entry.path)
                        && (m.dev(), m.ino()) == expected_id
                    {
                        let _ = std::fs::remove_file(&entry.path);
                    }
                }
                // On non-Unix targets without verified file identity, leave uncertain paths
                // untouched rather than unlinking a potentially replaced file by pathname alone.
                #[cfg(not(unix))]
                {
                    let _ = entry;
                }
            }
        }
    }
}

fn canonical_path_no_follow(path: &Path) -> Result<PathBuf, String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("symlink path rejected: {}", path.display()));
        }
        if meta.file_type().is_dir() {
            return std::fs::canonicalize(path).map_err(|e| e.to_string());
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = std::fs::canonicalize(parent).map_err(|e| e.to_string())?;
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("path missing file name: {}", path.display()))?;
    Ok(canon_parent.join(file_name))
}

pub(crate) fn ensure_outside_workspace(
    label: &str,
    target: &Path,
    ws_root: &Path,
) -> Result<(), String> {
    let canon_ws = std::fs::canonicalize(ws_root).map_err(|e| e.to_string())?;
    let canon_target = canonical_path_no_follow(target)?;
    if canon_target.starts_with(&canon_ws) {
        return Err(format!(
            "{label} must be located outside the workspace ({})",
            canon_ws.display()
        ));
    }
    Ok(())
}

fn ensure_distinct_paths(entries: &[(&str, &Path)]) -> Result<(), String> {
    let mut resolved: Vec<(&str, PathBuf)> = Vec::with_capacity(entries.len());
    for (label, path) in entries {
        let canon = canonical_path_no_follow(path)?;
        for (prev_label, prev_canon) in &resolved {
            if prev_canon == &canon {
                return Err(format!("{prev_label} and {label} must be distinct paths"));
            }
            #[cfg(unix)]
            if let (Ok(ma), Ok(mb)) = (
                std::fs::symlink_metadata(prev_canon),
                std::fs::symlink_metadata(&canon),
            ) {
                use std::os::unix::fs::MetadataExt;
                if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                    return Err(format!(
                        "{prev_label} and {label} resolve to the same file inode"
                    ));
                }
            }
        }
        resolved.push((label, canon));
    }
    Ok(())
}

pub(crate) const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Read a bounded regular non-symlink file without blocking on FIFOs/devices (`O_NONBLOCK`).
pub(crate) fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path).map_err(|e| format!("open {label}: {e}"))?;
    let meta = f.metadata().map_err(|e| format!("stat {label}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{label} must be an ordinary non-symlink regular file"
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!("{label} exceeds {max_bytes}-byte limit"));
    }
    let mut buf = Vec::new();
    f.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {label}: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("{label} exceeds {max_bytes}-byte limit"));
    }
    Ok(buf)
}

/// Reject overwriting an existing non-empty anchor file unless it already matches the canonical
/// checkpoint anchor format `<u64> <128 lowercase hex chars>\n` (prevents destroying unrelated
/// 0600 files such as issuer/leaf keys).
pub(crate) fn parse_existing_anchor_pair(path: &Path) -> Result<Option<(u64, [u8; 64])>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat anchor: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("anchor must be an ordinary non-symlink regular file".into());
    }
    if meta.len() == 0 {
        return Ok(None);
    }
    let bytes = read_bounded_regular_file(path, 256, "anchor")?;
    let s = core::str::from_utf8(&bytes)
        .map_err(|_| "existing anchor is not a valid checkpoint anchor; refusing overwrite")?;
    let Some(trimmed) = s.strip_suffix('\n') else {
        return Err("existing anchor is not a valid checkpoint anchor; refusing overwrite".into());
    };
    let Some((idx_s, hash_s)) = trimmed.split_once(' ') else {
        return Err("existing anchor is not a valid checkpoint anchor; refusing overwrite".into());
    };
    if idx_s.is_empty()
        || !idx_s.bytes().all(|b| b.is_ascii_digit())
        || hash_s.len() != 128
        || !hash_s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("existing anchor is not a valid checkpoint anchor; refusing overwrite".into());
    }
    let idx = idx_s
        .parse::<u64>()
        .map_err(|_| "existing anchor index overflow; refusing overwrite".to_string())?;
    let hash: [u8; 64] = parse_lower_hex(hash_s)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "existing anchor hash must be 64 bytes".to_string())?;
    Ok(Some((idx, hash)))
}

fn ensure_not_dir_target(label: &str, path: &Path) -> Result<(), String> {
    if let Ok(m) = std::fs::symlink_metadata(path)
        && m.file_type().is_dir()
    {
        return Err(format!("{label} must be a regular file, not a directory"));
    }
    Ok(())
}

pub(crate) fn check_state_paths(state: &Path, paths: &[(&str, &Path)]) -> Result<(), String> {
    let reserved = state_paths(state)?;
    for &(label, path) in paths {
        ensure_not_dir_target(label, path)?;
        let canon = canonical_path_no_follow(path)?;
        for r in &reserved {
            if &canon == r {
                return Err(format!(
                    "{label} must not target database, WAL, SHM, journal, or lock file"
                ));
            }
            if crate::state::same_folded_name(&canon, r) {
                return Err(format!(
                    "{label} collides (case-insensitively) with database, WAL, SHM, journal, or lock file"
                ));
            }
            #[cfg(unix)]
            if let (Ok(ma), Ok(mb)) = (
                std::fs::symlink_metadata(&canon),
                std::fs::symlink_metadata(r),
            ) {
                use std::os::unix::fs::MetadataExt;
                if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                    return Err(format!(
                        "{label} resolves to reserved database/companion/lock inode"
                    ));
                }
            }
        }
    }

    let mut all = vec![("state", state)];
    all.extend_from_slice(paths);
    ensure_distinct_paths(&all)
}

fn state_paths(state: &Path) -> Result<Vec<PathBuf>, String> {
    let canon_db = canonical_path_no_follow(state)?;
    let mut reserved = crate::state::database_paths(&canon_db);
    #[cfg(unix)]
    if let Ok(m) = std::fs::symlink_metadata(&canon_db) {
        use std::os::unix::fs::MetadataExt;
        let parent = canon_db.parent().unwrap_or_else(|| Path::new("."));
        reserved.push(parent.join(format!(".capgate-lock-{}-{}", m.dev(), m.ino())));
    }

    Ok(reserved)
}

fn create_temp(
    label: &str,
    parent: &Path,
) -> Result<(std::path::PathBuf, std::fs::File), RuntimeError> {
    for _ in 0..16 {
        let id_hex = capgate_protocol::to_hex(crate::random_object_id()?.as_bytes());
        let tmp_path = parent.join(format!(
            ".capgate-{label}-{}-{id_hex}.tmp",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&tmp_path) {
            Ok(f) => return Ok((tmp_path, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(RuntimeError::State(format!("create {label} temp: {e}"))),
        }
    }
    Err(RuntimeError::State(
        "exhausted retries creating unique sidecar temp file".into(),
    ))
}

pub(crate) fn publish_atomic(
    label: &str,
    path: &Path,
    bytes: &[u8],
    before_rename: impl FnOnce() -> Result<(), RuntimeError>,
) -> Result<(), RuntimeError> {
    let parent = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (tmp, mut file) = create_temp(label, parent)?;
    let io = |e| RuntimeError::Filesystem(format!("publish {label} atomically: {e}"));
    let result = (|| {
        file.write_all(bytes).map_err(io)?;
        file.sync_all().map_err(io)?;
        drop(file);
        before_rename()?;
        std::fs::rename(&tmp, path).map_err(io)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    crate::state::sync_dir_fsync(parent).map_err(io)
}
