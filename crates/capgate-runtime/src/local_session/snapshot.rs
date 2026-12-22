//! Canonical deterministic workspace tree snapshot, bounded directory scanning,
//! `Include \ {Excludes}` projection, and staged overlay merge (`Spec 0007 §3–§4`, `Spec 0023 §3.1`).

use crate::RuntimeError;
use capgate_files::{check_single_link, open_regular, read_bounded};
use capgate_protocol::{MatchMode, Reader, ResourceScope, Writer, carve_out_rule_matches};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

const SNAPSHOT_MAGIC: &[u8; 30] = b"capgate/workspace-snapshot/v1\0";
pub const MAX_SNAPSHOT_ENTRIES: usize = 4_096;
pub const MAX_SNAPSHOT_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_SNAPSHOT_TOTAL_BYTES: u64 = 32 * 1024 * 1024;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotEntryKind {
    Dir = 1,
    File = 2,
}

impl SnapshotEntryKind {
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Dir),
            2 => Some(Self::File),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotObject {
    kind: SnapshotEntryKind,
    rel_path: String,
    mode: u32,
    content: Vec<u8>,
}

impl SnapshotObject {
    pub fn new_dir(rel_path: impl Into<String>) -> Result<Self, RuntimeError> {
        let rel = rel_path.into();
        let _ = parse_fs_exact_err(&rel)?;
        Ok(Self {
            kind: SnapshotEntryKind::Dir,
            rel_path: rel,
            mode: 0o755,
            content: Vec::new(),
        })
    }

    pub fn new_file(
        rel_path: impl Into<String>,
        mode: u32,
        content: Vec<u8>,
    ) -> Result<Self, RuntimeError> {
        let rel = rel_path.into();
        let _ = parse_fs_exact_err(&rel)?;
        if content.len() as u64 > MAX_SNAPSHOT_FILE_BYTES {
            return Err(RuntimeError::Filesystem(
                "snapshot file exceeds MAX_SNAPSHOT_FILE_BYTES".into(),
            ));
        }
        let clean_mode = if (mode & 0o111) != 0 { 0o755 } else { 0o644 };
        Ok(Self {
            kind: SnapshotEntryKind::File,
            rel_path: rel,
            mode: clean_mode,
            content,
        })
    }

    pub const fn kind(&self) -> SnapshotEntryKind {
        self.kind
    }
    pub fn rel_path(&self) -> &str {
        &self.rel_path
    }
    pub const fn mode(&self) -> u32 {
        self.mode
    }
    pub fn content(&self) -> &[u8] {
        &self.content
    }
    pub fn content_sha512(&self) -> [u8; 64] {
        Sha512::digest(&self.content).into()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceTreeSnapshot {
    entries: BTreeMap<String, SnapshotObject>,
}

impl WorkspaceTreeSnapshot {
    pub fn entries(&self) -> &BTreeMap<String, SnapshotObject> {
        &self.entries
    }

    pub fn from_entries_checked(
        mut entries: BTreeMap<String, SnapshotObject>,
    ) -> Result<Self, RuntimeError> {
        let keys: Vec<String> = entries.keys().cloned().collect();
        for key in keys {
            let _ = parse_fs_exact_err(&key)?;
            insert_ancestor_dirs(&key, &mut entries);
        }
        enforce_merged_limits(&entries)?;
        Ok(Self { entries })
    }

    pub fn replace_materialized_dir(
        &self,
        dest: &Path,
        read_only_perms: bool,
    ) -> Result<(), RuntimeError> {
        let nonce = crate::random_object_id()?;
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let base_name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("view");
        let staging = parent.join(format!(
            ".{base_name}.tmp-{}",
            capgate_protocol::to_hex(nonce.as_bytes())
        ));
        self.materialize_to(&staging, read_only_perms)?;
        if dest.exists() || std::fs::symlink_metadata(dest).is_ok() {
            unlock_tree_for_cleanup(dest);
            std::fs::remove_dir_all(dest).map_err(io_err)?;
        }
        if let Err(e) = std::fs::rename(&staging, dest) {
            unlock_tree_for_cleanup(&staging);
            let _ = std::fs::remove_dir_all(&staging);
            return Err(io_err(e));
        }
        capgate_files::sync_parent_dir(dest)
            .map_err(|e| RuntimeError::Filesystem(format!("{}: {e}", dest.display())))?;
        Ok(())
    }

    pub fn scan_dir(root: &Path, require_single_link_files: bool) -> Result<Self, RuntimeError> {
        let root_meta = std::fs::symlink_metadata(root).map_err(io_err)?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return Err(RuntimeError::Filesystem(
                "workspace root must be a non-symlink directory".into(),
            ));
        }
        let mut entries = BTreeMap::new();
        let mut total_bytes = 0u64;
        scan_subdir(
            root,
            "",
            require_single_link_files,
            &mut entries,
            &mut total_bytes,
        )?;
        Ok(Self { entries })
    }

    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(SNAPSHOT_MAGIC);
        w.write_u32(self.entries.len() as u32);
        for obj in self.entries.values() {
            w.write_u8(obj.kind as u8);
            w.write_blob(obj.rel_path.as_bytes());
            w.write_u32(obj.mode);
            w.write_blob(&obj.content);
        }
        w.into_bytes()
    }

    pub fn decode_canonical(raw: &[u8]) -> Result<Self, RuntimeError> {
        let mut r = Reader::new(raw);
        if r.read_exact(SNAPSHOT_MAGIC.len())? != SNAPSHOT_MAGIC {
            return Err(RuntimeError::Filesystem(
                "invalid workspace snapshot header".into(),
            ));
        }
        let count = r.read_u32()? as usize;
        if count > MAX_SNAPSHOT_ENTRIES {
            return Err(RuntimeError::Filesystem(
                "workspace snapshot exceeds MAX_SNAPSHOT_ENTRIES".into(),
            ));
        }
        decode_snapshot_entries(r, count)
    }

    pub fn materialize_to(&self, dest: &Path, read_only_perms: bool) -> Result<(), RuntimeError> {
        create_private_dir_exact(dest, 0o700)?;
        let mut created_dirs = Vec::new();
        for obj in self.entries.values() {
            let full = dest.join(&obj.rel_path);
            match obj.kind {
                SnapshotEntryKind::Dir => {
                    create_private_dir_exact(&full, 0o755)?;
                    created_dirs.push(full);
                }
                SnapshotEntryKind::File => {
                    let mode = effective_materialized_file_mode(obj.mode, read_only_perms);
                    write_regular_file_exact(&full, &obj.content, mode)?;
                }
            }
        }
        if read_only_perms {
            lock_dirs_read_only(dest, &created_dirs)?;
        }
        Ok(())
    }

    /// Project only entries matched by `Include \ {Excludes}` plus minimal ancestor directories.
    pub fn project_authorized(&self, include: &ResourceScope, excludes: &[ResourceScope]) -> Self {
        let mut projected = BTreeMap::new();
        for (path, obj) in &self.entries {
            let Ok(exact_scope) = ResourceScope::parse_fs(MatchMode::Exact, path) else {
                continue;
            };
            if carve_out_rule_matches(include, excludes, &exact_scope) {
                insert_ancestor_dirs(path, &mut projected);
                projected.insert(path.clone(), obj.clone());
            }
        }
        if include.match_mode() == MatchMode::PrefixSubtree && !include.path_str().is_empty() {
            let inc_str = include.path_str().to_owned();
            if self
                .entries
                .get(&inc_str)
                .is_some_and(|o| o.kind == SnapshotEntryKind::Dir)
            {
                insert_ancestor_dirs(&inc_str, &mut projected);
                projected.entry(inc_str.clone()).or_insert(SnapshotObject {
                    kind: SnapshotEntryKind::Dir,
                    rel_path: inc_str,
                    mode: 0o755,
                    content: Vec::new(),
                });
            }
        }
        Self { entries: projected }
    }

    /// Merge a staged `review` view back into `base`, rejecting any out-of-scope edits (`Spec 0007 §3`).
    pub fn merge_staged_into_base(
        base: &Self,
        staged: &Self,
        include: &ResourceScope,
        excludes: &[ResourceScope],
    ) -> Result<Self, RuntimeError> {
        validate_staged_within_grant(staged, include, excludes)?;
        let mut merged = BTreeMap::new();
        for (path, obj) in &base.entries {
            let scope = parse_fs_exact_err(path)?;
            if !carve_out_rule_matches(include, excludes, &scope) {
                merged.insert(path.clone(), obj.clone());
            }
        }
        for (path, obj) in &staged.entries {
            let scope = parse_fs_exact_err(path)?;
            if !carve_out_rule_matches(include, excludes, &scope) {
                continue;
            }
            insert_ancestor_dirs(path, &mut merged);
            let mode = resolve_merged_mode(obj);
            merged.insert(
                path.clone(),
                SnapshotObject {
                    kind: obj.kind,
                    rel_path: path.clone(),
                    mode,
                    content: obj.content.clone(),
                },
            );
        }
        enforce_merged_limits(&merged)?;
        Ok(Self { entries: merged })
    }

    /// Scan ONLY the authorized subset (`Include \ {Excludes}`) under `root` without touching
    /// unrelated files (`.git`, symlinks, or >4 MiB binaries) outside `include` (`Spec 0029 §3.2`).
    pub fn scan_subset_dir(
        root: &Path,
        include: &ResourceScope,
        excludes: &[ResourceScope],
    ) -> Result<Self, RuntimeError> {
        let inc_rel = include.path_str();
        if inc_rel.is_empty() {
            return Err(RuntimeError::Filesystem(
                "subset scan requires a non-empty relative path inside the project".into(),
            ));
        }
        verify_no_symlink_ancestors(root, inc_rel)?;
        let target = root.join(inc_rel);
        let meta = std::fs::symlink_metadata(&target).map_err(io_err)?;
        if meta.file_type().is_symlink() {
            return Err(RuntimeError::Filesystem(format!(
                "symlinks are forbidden in managed workspace: {inc_rel}"
            )));
        }
        let mut entries = BTreeMap::new();
        let mut total_bytes = 0u64;
        insert_ancestor_dirs(inc_rel, &mut entries);
        scan_subset_entry(
            &target,
            inc_rel.to_owned(),
            include,
            excludes,
            &mut entries,
            &mut total_bytes,
        )?;
        enforce_merged_limits(&entries)?;
        Ok(Self { entries })
    }
}

fn verify_no_symlink_ancestors(root: &Path, rel: &str) -> Result<(), RuntimeError> {
    let mut cur = root.to_path_buf();
    for seg in rel.split('/') {
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur).map_err(io_err)?;
        if meta.file_type().is_symlink() {
            return Err(RuntimeError::Filesystem(format!(
                "path component is a symlink: {}",
                cur.display()
            )));
        }
    }
    Ok(())
}

fn scan_subset_entry(
    full_path: &Path,
    rel: String,
    include: &ResourceScope,
    excludes: &[ResourceScope],
    entries: &mut BTreeMap<String, SnapshotObject>,
    total_bytes: &mut u64,
) -> Result<(), RuntimeError> {
    let scope = parse_fs_exact_err(&rel)?;
    if !carve_out_rule_matches(include, excludes, &scope) {
        return Ok(());
    }
    if entries.len() >= MAX_SNAPSHOT_ENTRIES {
        return Err(RuntimeError::Filesystem(
            "workspace exceeds MAX_SNAPSHOT_ENTRIES (4096)".into(),
        ));
    }
    let meta = std::fs::symlink_metadata(full_path).map_err(io_err)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(RuntimeError::Filesystem(format!(
            "symlinks are forbidden in managed workspace: {rel}"
        )));
    }
    if ft.is_dir() {
        entries.insert(
            rel.clone(),
            SnapshotObject {
                kind: SnapshotEntryKind::Dir,
                rel_path: rel.clone(),
                mode: 0o755,
                content: Vec::new(),
            },
        );
        return scan_subset_children(full_path, &rel, include, excludes, entries, total_bytes);
    }
    if !ft.is_file() {
        return Err(RuntimeError::Filesystem(format!(
            "special files (FIFO/socket/device) are forbidden in managed workspace: {rel}"
        )));
    }
    let obj = read_snapshot_file(full_path, rel, &meta, false, total_bytes)?;
    entries.insert(obj.rel_path.clone(), obj);
    Ok(())
}

fn scan_subset_children(
    dir: &Path,
    prefix: &str,
    include: &ResourceScope,
    excludes: &[ResourceScope],
    entries: &mut BTreeMap<String, SnapshotObject>,
    total_bytes: &mut u64,
) -> Result<(), RuntimeError> {
    let mut children = Vec::new();
    for item in std::fs::read_dir(dir).map_err(io_err)? {
        let item = item.map_err(io_err)?;
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| RuntimeError::Filesystem("non-UTF-8 filename in workspace".into()))?;
        children.push((name, item.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, full_path) in children {
        let rel = format!("{prefix}/{name}");
        scan_subset_entry(&full_path, rel, include, excludes, entries, total_bytes)?;
    }
    Ok(())
}

fn scan_subdir(
    dir: &Path,
    prefix: &str,
    require_single_link_files: bool,
    entries: &mut BTreeMap<String, SnapshotObject>,
    total_bytes: &mut u64,
) -> Result<(), RuntimeError> {
    let mut children = Vec::new();
    for item in std::fs::read_dir(dir).map_err(io_err)? {
        let item = item.map_err(io_err)?;
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| RuntimeError::Filesystem("non-UTF-8 filename in workspace".into()))?;
        children.push((name, item.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, full_path) in children {
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let _ = parse_fs_exact_err(&rel)?;
        scan_single_entry(
            &full_path,
            rel,
            require_single_link_files,
            entries,
            total_bytes,
        )?;
    }
    Ok(())
}

fn scan_single_entry(
    full_path: &Path,
    rel: String,
    require_single_link_files: bool,
    entries: &mut BTreeMap<String, SnapshotObject>,
    total_bytes: &mut u64,
) -> Result<(), RuntimeError> {
    if entries.len() >= MAX_SNAPSHOT_ENTRIES {
        return Err(RuntimeError::Filesystem(
            "workspace exceeds MAX_SNAPSHOT_ENTRIES (4096)".into(),
        ));
    }
    let meta = std::fs::symlink_metadata(full_path).map_err(io_err)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(RuntimeError::Filesystem(format!(
            "symlinks are forbidden in managed workspace: {rel}"
        )));
    }
    if ft.is_dir() {
        entries.insert(
            rel.clone(),
            SnapshotObject {
                kind: SnapshotEntryKind::Dir,
                rel_path: rel.clone(),
                mode: 0o755,
                content: Vec::new(),
            },
        );
        return scan_subdir(
            full_path,
            &rel,
            require_single_link_files,
            entries,
            total_bytes,
        );
    }
    if !ft.is_file() {
        return Err(RuntimeError::Filesystem(format!(
            "special files (FIFO/socket/device) are forbidden in managed workspace: {rel}"
        )));
    }
    let obj = read_snapshot_file(
        full_path,
        rel,
        &meta,
        require_single_link_files,
        total_bytes,
    )?;
    entries.insert(obj.rel_path.clone(), obj);
    Ok(())
}

fn read_snapshot_file(
    full_path: &Path,
    rel: String,
    meta: &std::fs::Metadata,
    require_single_link: bool,
    total_bytes: &mut u64,
) -> Result<SnapshotObject, RuntimeError> {
    if require_single_link {
        check_single_link(meta, false)
            .map_err(|m| RuntimeError::Filesystem(format!("{rel}: {m}")))?;
    }
    let file =
        open_regular(full_path).map_err(|e| RuntimeError::Filesystem(format!("{rel}: {e}")))?;
    let content = read_bounded(file, MAX_SNAPSHOT_FILE_BYTES)
        .map_err(|e| RuntimeError::Filesystem(format!("{rel}: {e}")))?;
    *total_bytes = total_bytes
        .checked_add(content.len() as u64)
        .filter(|&tot| tot <= MAX_SNAPSHOT_TOTAL_BYTES)
        .ok_or_else(|| {
            RuntimeError::Filesystem("workspace exceeds MAX_SNAPSHOT_TOTAL_BYTES (32 MiB)".into())
        })?;
    let mode = normalize_file_mode(meta);
    Ok(SnapshotObject {
        kind: SnapshotEntryKind::File,
        rel_path: rel,
        mode,
        content,
    })
}

fn normalize_file_mode(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.mode() & 0o111) != 0 {
            0o755
        } else {
            0o644
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o644
    }
}

fn decode_snapshot_entries(
    mut r: Reader<'_>,
    count: usize,
) -> Result<WorkspaceTreeSnapshot, RuntimeError> {
    let mut entries = BTreeMap::new();
    let mut prev: Option<String> = None;
    let mut total = 0u64;
    for _ in 0..count {
        let kind = SnapshotEntryKind::from_u8(r.read_u8()?)
            .ok_or_else(|| RuntimeError::Filesystem("invalid snapshot entry kind".into()))?;
        let path_raw = r.read_blob(capgate_protocol::MAX_SCOPE_LEN, "snapshot.path")?;
        let rel = core::str::from_utf8(path_raw)
            .map_err(|_| RuntimeError::Filesystem("non-UTF-8 snapshot path".into()))?
            .to_owned();
        let _ = parse_fs_exact_err(&rel)?;
        if prev.as_ref().is_some_and(|p| &rel <= p) {
            return Err(RuntimeError::Filesystem(
                "non-canonical snapshot entry sort order".into(),
            ));
        }
        let mode = r.read_u32()?;
        let content = r
            .read_blob(MAX_SNAPSHOT_FILE_BYTES as usize, "snapshot.content")?
            .to_vec();
        validate_decoded_entry(kind, mode, &content, &mut total)?;
        prev = Some(rel.clone());
        entries.insert(
            rel.clone(),
            SnapshotObject {
                kind,
                rel_path: rel,
                mode,
                content,
            },
        );
    }
    r.finish()?;
    Ok(WorkspaceTreeSnapshot { entries })
}

fn validate_decoded_entry(
    kind: SnapshotEntryKind,
    mode: u32,
    content: &[u8],
    total: &mut u64,
) -> Result<(), RuntimeError> {
    match kind {
        SnapshotEntryKind::Dir if mode != 0o755 || !content.is_empty() => {
            return Err(RuntimeError::Filesystem(
                "invalid directory entry in workspace snapshot".into(),
            ));
        }
        SnapshotEntryKind::File if mode != 0o644 && mode != 0o755 => {
            return Err(RuntimeError::Filesystem(
                "invalid file mode in workspace snapshot".into(),
            ));
        }
        _ => {}
    }
    *total = total
        .checked_add(content.len() as u64)
        .filter(|&tot| tot <= MAX_SNAPSHOT_TOTAL_BYTES)
        .ok_or_else(|| {
            RuntimeError::Filesystem("decoded snapshot exceeds MAX_SNAPSHOT_TOTAL_BYTES".into())
        })?;
    Ok(())
}

fn parse_fs_exact_err(rel: &str) -> Result<ResourceScope, RuntimeError> {
    ResourceScope::parse_fs(MatchMode::Exact, rel)
        .map_err(|e| RuntimeError::Filesystem(format!("non-canonical path '{rel}': {e}")))
}

fn insert_ancestor_dirs(rel: &str, out: &mut BTreeMap<String, SnapshotObject>) {
    let mut cur = rel;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        out.entry(parent.to_owned())
            .or_insert_with(|| SnapshotObject {
                kind: SnapshotEntryKind::Dir,
                rel_path: parent.to_owned(),
                mode: 0o755,
                content: Vec::new(),
            });
        cur = parent;
    }
}

fn is_strict_ancestor_dir_of_include(dir_path: &str, include: &ResourceScope) -> bool {
    let Ok(dir_prefix) = ResourceScope::parse_fs(MatchMode::PrefixSubtree, dir_path) else {
        return false;
    };
    dir_path != include.path_str() && dir_prefix.contains(include)
}

fn validate_staged_within_grant(
    staged: &WorkspaceTreeSnapshot,
    include: &ResourceScope,
    excludes: &[ResourceScope],
) -> Result<(), RuntimeError> {
    for (path, obj) in &staged.entries {
        let scope = parse_fs_exact_err(path)?;
        if carve_out_rule_matches(include, excludes, &scope) {
            continue;
        }
        if obj.kind == SnapshotEntryKind::Dir && is_strict_ancestor_dir_of_include(path, include) {
            continue;
        }
        return Err(RuntimeError::Filesystem(format!(
            "staged workspace contains unauthorized path outside Include \\ {{Excludes}}: {path}"
        )));
    }
    Ok(())
}

const fn effective_materialized_file_mode(base_mode: u32, read_only_perms: bool) -> u32 {
    if !read_only_perms {
        return base_mode;
    }
    if (base_mode & 0o111) != 0 {
        0o555
    } else {
        0o444
    }
}

fn resolve_merged_mode(staged_obj: &SnapshotObject) -> u32 {
    if staged_obj.kind == SnapshotEntryKind::Dir || staged_obj.mode == 0o755 {
        0o755
    } else {
        0o644
    }
}

fn enforce_merged_limits(merged: &BTreeMap<String, SnapshotObject>) -> Result<(), RuntimeError> {
    if merged.len() > MAX_SNAPSHOT_ENTRIES {
        return Err(RuntimeError::Filesystem(
            "merged workspace exceeds MAX_SNAPSHOT_ENTRIES".into(),
        ));
    }
    let mut total = 0u64;
    for obj in merged.values() {
        total = total
            .checked_add(obj.content.len() as u64)
            .filter(|&t| t <= MAX_SNAPSHOT_TOTAL_BYTES)
            .ok_or_else(|| {
                RuntimeError::Filesystem("merged workspace exceeds MAX_SNAPSHOT_TOTAL_BYTES".into())
            })?;
    }
    Ok(())
}

pub(crate) fn io_err(e: std::io::Error) -> RuntimeError {
    RuntimeError::Filesystem(e.to_string())
}

pub(crate) fn create_private_dir_exact(path: &Path, mode: u32) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(mode)
            .create(path)
            .map_err(io_err)?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        std::fs::DirBuilder::new().create(path).map_err(io_err)?;
    }
    Ok(())
}

pub(crate) fn write_regular_file_exact(
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), RuntimeError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts.open(path).map_err(io_err)?;
    f.write_all(bytes).map_err(io_err)?;
    f.sync_all().map_err(io_err)?;
    drop(f);
    capgate_files::sync_parent_dir(path)
        .map_err(|e| RuntimeError::Filesystem(format!("{}: {e}", path.display())))?;
    Ok(())
}

pub(crate) fn lock_tree_read_only_in_place(root: &Path) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(root).map_err(io_err)?;
        if meta.file_type().is_symlink() {
            return Err(RuntimeError::Filesystem(
                "refusing to chmod symlink inside staged view".into(),
            ));
        }
        if meta.is_dir() {
            for item in std::fs::read_dir(root).map_err(io_err)? {
                let item = item.map_err(io_err)?;
                lock_tree_read_only_in_place(&item.path())?;
            }
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o555))
                .map_err(io_err)?;
        } else if meta.is_file() {
            use std::os::unix::fs::MetadataExt;
            let locked_mode = if (meta.mode() & 0o111) != 0 {
                0o555
            } else {
                0o444
            };
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(locked_mode))
                .map_err(io_err)?;
        }
    }
    #[cfg(not(unix))]
    let _ = root;
    Ok(())
}

pub(crate) fn unlock_tree_for_cleanup(root: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::symlink_metadata(root) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return;
        }
        let _ = std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700));
        if let Ok(rd) = std::fs::read_dir(root) {
            for item in rd.flatten() {
                unlock_tree_for_cleanup(&item.path());
            }
        }
    }
    #[cfg(not(unix))]
    let _ = root;
}

fn lock_dirs_read_only(
    root: &Path,
    created_dirs: &[std::path::PathBuf],
) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for d in created_dirs.iter().rev() {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o555)).map_err(io_err)?;
        }
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o555)).map_err(io_err)?;
    }
    #[cfg(not(unix))]
    let _ = (root, created_dirs);
    Ok(())
}
