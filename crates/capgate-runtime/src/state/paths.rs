//! Inode identity, path normalization and filesystem alias checks.
use super::*;

impl StateStore {
    /// Reject export targets that match the SQLite DB, WAL, SHM, journal, or lockfile
    /// (by canonical path, ASCII case-folded companion name in DB dir, or existing inode).
    pub(crate) fn reserved_companion_paths(&self) -> Vec<PathBuf> {
        let mut reserved = database_paths(&self.db_path);
        reserved.push(self.lock_path.clone());
        reserved
            .push(crate::observations::pending_journal::pending_observations_dir(&self.db_path));
        reserved
    }

    pub(crate) fn ensure_not_store_path(&self, candidate: &Path) -> Result<(), RuntimeError> {
        let reserved = self.reserved_companion_paths();
        let cand_abs =
            normalize_export_path_lossless(candidate).unwrap_or_else(|_| candidate.to_path_buf());
        for r in &reserved {
            if candidate == r || cand_abs == *r {
                return Err(RuntimeError::State(
                    "export path must not target database, WAL, SHM, journal, or lock file".into(),
                ));
            }
            if same_folded_name(&cand_abs, r) {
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
    if same_folded_name(a, b) {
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
pub(super) fn stat_dir_identity(dir: &Path) -> Result<(u64, u64), RuntimeError> {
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
pub(super) fn stat_dir_identity(_dir: &Path) -> Result<(u64, u64), RuntimeError> {
    Err(RuntimeError::State(
        "workspace identity binding requires Unix".into(),
    ))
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

#[cfg(unix)]
pub(crate) fn database_lock_path(parent: &Path, meta: &std::fs::Metadata) -> PathBuf {
    use std::os::unix::fs::MetadataExt;
    parent.join(format!(".capgate-lock-{}-{}", meta.dev(), meta.ino()))
}

pub(crate) fn database_paths(db: &Path) -> Vec<PathBuf> {
    let mut paths = vec![db.to_owned()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut path = db.as_os_str().to_owned();
        path.push(suffix);
        paths.push(PathBuf::from(path));
    }
    paths
}

pub(crate) fn same_folded_name(a: &Path, b: &Path) -> bool {
    a.parent() == b.parent()
        && a.file_name()
            .zip(b.file_name())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    #[test]
    fn database_companions_preserve_non_utf8_names() {
        let db = Path::new(std::ffi::OsStr::from_bytes(b"state-\xff"));
        let paths = database_paths(db);
        assert_eq!(paths[1].as_os_str().as_bytes(), b"state-\xff-wal");
        assert!(same_folded_name(
            &paths[2],
            Path::new(std::ffi::OsStr::from_bytes(b"STATE-\xff-SHM"))
        ));
        assert!(!same_folded_name(
            &paths[2],
            Path::new(std::ffi::OsStr::from_bytes(b"state-\xfe-shm"))
        ));
    }
}
