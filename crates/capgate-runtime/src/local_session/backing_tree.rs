//! Read-only lazy backing-tree reader port and exclusion-pruned startup metadata index
//! (`Spec 0037 §3.2–§3.4`).
//!
//! Keeps untouched multi-gigabyte repositories out of RAM: startup walks only non-excluded
//! entries (pruning excluded directories before calling `read_dir`), records pinned host
//! `(dev, ino, mtime, size)` identity, serves bounded `read_at` slices through a bounded
//! (`<= 64` descriptor) LRU pool with `O_NOFOLLOW` + `fstat` verification (`ESTALE` on any
//! mid-session swap or edit), and computes pre-edit SHA-512 digests lazily on first mutation.

use super::snapshot::{
    SnapshotEntryKind, WorkspaceTreeSnapshot, resolve_contained_symlink_target,
    verify_no_symlink_ancestors,
};
use crate::RuntimeError;
use capgate_files::open_regular;
use capgate_protocol::{MatchMode, ResourceScope, carve_out_rule_matches};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Maximum indexed visible entries in a lazy backing tree (`Spec 0037 §3.4`).
pub const MAX_BACKING_INDEX_ENTRIES: usize = 250_000;
/// Maximum simultaneously open host descriptors retained by [`PinnedHostTreeReader`].
pub const MAX_OPEN_HOST_FDS: usize = 64;
const HASH_STREAM_CHUNK: usize = 64 * 1024;

/// Pinned host file identity verified on every lazy read (`Spec 0037 §3.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostFilePin {
    pub dev: u64,
    pub ino: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub size: u64,
}

impl HostFilePin {
    #[cfg(unix)]
    pub fn from_metadata(meta: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            size: meta.len(),
        }
    }

    #[cfg(not(unix))]
    pub fn from_metadata(meta: &Metadata) -> Self {
        Self {
            dev: 0,
            ino: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            size: meta.len(),
        }
    }

    pub fn matches_metadata(self, meta: &Metadata) -> bool {
        meta.is_file() && Self::from_metadata(meta) == self
    }
}

/// Metadata-only entry recorded in the exclusion-pruned startup index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackingEntryMeta {
    pub kind: SnapshotEntryKind,
    pub mode: u32,
    pub size: u64,
    pub host_pin: Option<HostFilePin>,
    pub resolved_rel: Option<String>,
}

/// Structured read error returned by [`BackingTreeReader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackingReadError {
    Missing,
    Denied,
    Stale,
    IsDirectory,
    TooLarge,
    Io(String),
}

impl std::fmt::Display for BackingReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => f.write_str("backing file not found"),
            Self::Denied => f.write_str("backing file outside authorized scope"),
            Self::Stale => f.write_str("backing file changed or swapped on host (ESTALE)"),
            Self::IsDirectory => f.write_str("backing entry is a directory"),
            Self::TooLarge => f.write_str("backing file exceeds copy-on-write byte budget"),
            Self::Io(msg) => write!(f, "backing read I/O error: {msg}"),
        }
    }
}

impl std::error::Error for BackingReadError {}

/// Read-only backing-tree port shared by the session engine, review overlay, and gateway executor.
pub trait BackingTreeReader: Send + Sync {
    /// Exclusion-pruned startup metadata index mapping canonical relative paths to metadata.
    fn index(&self) -> &BTreeMap<String, BackingEntryMeta>;

    /// Verify that `rel_path` is still unchanged on the host without reading file contents.
    fn verify_pin(&self, rel_path: &str) -> Result<u64, BackingReadError>;

    /// Stream `[offset .. min(offset + len, size)]` bytes from `rel_path`.
    fn read_at(&self, rel_path: &str, offset: u64, len: usize)
    -> Result<Vec<u8>, BackingReadError>;

    /// Compute (and cache) the pre-edit SHA-512 digest of `rel_path` in bounded streaming chunks.
    fn base_sha512(&self, rel_path: &str) -> Result<[u8; 64], BackingReadError>;

    /// Read full bytes of `rel_path` only if `size <= max_bytes` (for copy-on-first-write).
    fn read_full_bounded(
        &self,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, BackingReadError>;

    /// Direct child names of `dir_rel` (`""` for root) visible in the startup index.
    fn list_children(&self, dir_rel: &str) -> Vec<String> {
        let mut names = Vec::new();
        if dir_rel.is_empty() {
            for key in self.index().keys() {
                if !key.is_empty() && !key.contains('/') {
                    names.push(key.clone());
                }
            }
            return names;
        }
        let prefix = format!("{dir_rel}/");
        for (key, _) in self.index().range(prefix.clone()..) {
            let Some(rest) = key.strip_prefix(&prefix) else {
                break;
            };
            if !rest.is_empty() && !rest.contains('/') {
                names.push(rest.to_owned());
            }
        }
        names
    }
}

/// In-memory [`BackingTreeReader`] over a materialized [`WorkspaceTreeSnapshot`].
pub struct InMemoryTreeReader {
    snapshot: Arc<WorkspaceTreeSnapshot>,
    index: BTreeMap<String, BackingEntryMeta>,
    hashes: Mutex<BTreeMap<String, [u8; 64]>>,
}

impl InMemoryTreeReader {
    pub fn from_snapshot(snapshot: Arc<WorkspaceTreeSnapshot>) -> Self {
        let mut index = BTreeMap::new();
        for (path, obj) in snapshot.entries() {
            index.insert(
                path.clone(),
                BackingEntryMeta {
                    kind: obj.kind(),
                    mode: obj.mode(),
                    size: obj.content().len() as u64,
                    host_pin: None,
                    resolved_rel: None,
                },
            );
        }
        Self {
            snapshot,
            index,
            hashes: Mutex::new(BTreeMap::new()),
        }
    }
}

impl BackingTreeReader for InMemoryTreeReader {
    fn index(&self) -> &BTreeMap<String, BackingEntryMeta> {
        &self.index
    }

    fn verify_pin(&self, rel_path: &str) -> Result<u64, BackingReadError> {
        let obj = self
            .snapshot
            .entries()
            .get(rel_path)
            .ok_or(BackingReadError::Missing)?;
        if obj.kind() != SnapshotEntryKind::File {
            return Err(BackingReadError::IsDirectory);
        }
        Ok(obj.content().len() as u64)
    }

    fn read_at(
        &self,
        rel_path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, BackingReadError> {
        let obj = self
            .snapshot
            .entries()
            .get(rel_path)
            .ok_or(BackingReadError::Missing)?;
        if obj.kind() != SnapshotEntryKind::File {
            return Err(BackingReadError::IsDirectory);
        }
        let data = obj.content();
        let total = data.len() as u64;
        let start = offset.min(total) as usize;
        let end = offset.saturating_add(len as u64).min(total) as usize;
        Ok(data[start..end].to_vec())
    }

    fn base_sha512(&self, rel_path: &str) -> Result<[u8; 64], BackingReadError> {
        if let Ok(cache) = self.hashes.lock()
            && let Some(&h) = cache.get(rel_path)
        {
            return Ok(h);
        }
        let obj = self
            .snapshot
            .entries()
            .get(rel_path)
            .ok_or(BackingReadError::Missing)?;
        if obj.kind() != SnapshotEntryKind::File {
            return Err(BackingReadError::IsDirectory);
        }
        let digest = obj.content_sha512();
        if let Ok(mut cache) = self.hashes.lock() {
            cache.insert(rel_path.to_owned(), digest);
        }
        Ok(digest)
    }

    fn read_full_bounded(
        &self,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, BackingReadError> {
        let obj = self
            .snapshot
            .entries()
            .get(rel_path)
            .ok_or(BackingReadError::Missing)?;
        if obj.kind() != SnapshotEntryKind::File {
            return Err(BackingReadError::IsDirectory);
        }
        if obj.content().len() as u64 > max_bytes {
            return Err(BackingReadError::TooLarge);
        }
        Ok(obj.content().to_vec())
    }
}

struct BoundedFdPool {
    cap: usize,
    entries: VecDeque<(String, File)>,
}

impl BoundedFdPool {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: VecDeque::with_capacity(cap.max(1)),
        }
    }

    fn take(&mut self, key: &str) -> Option<File> {
        let pos = self.entries.iter().position(|(k, _)| k == key)?;
        self.entries.remove(pos).map(|(_, f)| f)
    }

    fn put(&mut self, key: String, file: File) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == &key) {
            let _ = self.entries.remove(pos);
        }
        while self.entries.len() >= self.cap {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back((key, file));
    }
}

/// Pinned read-only host directory reader (`Spec 0037 §3.2.1`):
/// - Prunes excluded directories before calling `read_dir`
/// - Validates every contained relative symlink hop & target against `include \ excludes`
/// - Verifies `(dev, ino, mtime, size)` on every read (`ESTALE` on host swap/edit)
/// - Keeps at most `MAX_OPEN_HOST_FDS` (`64`) host file descriptors open
pub struct PinnedHostTreeReader {
    root: PathBuf,
    root_dev_ino: (u64, u64),
    include: ResourceScope,
    excludes: Vec<ResourceScope>,
    index: BTreeMap<String, BackingEntryMeta>,
    pruned_dirs: usize,
    fd_pool: Mutex<BoundedFdPool>,
    hashes: Mutex<BTreeMap<String, [u8; 64]>>,
}

struct IndexWalkCtx<'a> {
    root: &'a Path,
    include: &'a ResourceScope,
    excludes: &'a [ResourceScope],
    max_entries: usize,
    #[cfg(test)]
    skip_dir_prune: bool,
    #[cfg(test)]
    skip_symlink_exclude_check: bool,
}

impl PinnedHostTreeReader {
    /// Build an exclusion-pruned metadata-only index over `root` for `include \ excludes`.
    pub fn index_host_tree(
        root: &Path,
        include: ResourceScope,
        excludes: Vec<ResourceScope>,
        max_entries: usize,
    ) -> Result<Self, RuntimeError> {
        Self::index_with_flags(root, include, excludes, max_entries, false, false)
    }

    fn index_with_flags(
        root: &Path,
        include: ResourceScope,
        excludes: Vec<ResourceScope>,
        max_entries: usize,
        skip_dir_prune: bool,
        skip_symlink_exclude_check: bool,
    ) -> Result<Self, RuntimeError> {
        #[cfg(not(test))]
        let _ = (skip_dir_prune, skip_symlink_exclude_check);
        let root_meta = std::fs::symlink_metadata(root).map_err(io_err)?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return Err(RuntimeError::Filesystem(
                "workspace source root must be a non-symlink directory".into(),
            ));
        }
        let canon_root = std::fs::canonicalize(root).map_err(io_err)?;
        let canon_meta = std::fs::symlink_metadata(&canon_root).map_err(io_err)?;
        if canon_meta.file_type().is_symlink() || !canon_meta.is_dir() {
            return Err(RuntimeError::Filesystem(
                "workspace source root must be a non-symlink directory".into(),
            ));
        }
        let root_dev_ino = meta_dev_ino(&canon_meta);
        let ctx = IndexWalkCtx {
            root: &canon_root,
            include: &include,
            excludes: &excludes,
            max_entries: max_entries.min(MAX_BACKING_INDEX_ENTRIES),
            #[cfg(test)]
            skip_dir_prune,
            #[cfg(test)]
            skip_symlink_exclude_check,
        };
        let mut index = BTreeMap::new();
        let mut pruned_dirs = 0usize;
        walk_root(&ctx, &mut index, &mut pruned_dirs)?;
        Ok(Self {
            root: canon_root,
            root_dev_ino,
            include,
            excludes,
            index,
            pruned_dirs,
            fd_pool: Mutex::new(BoundedFdPool::new(MAX_OPEN_HOST_FDS)),
            hashes: Mutex::new(BTreeMap::new()),
        })
    }

    /// Number of excluded directories pruned without calling `read_dir`.
    pub const fn pruned_dir_count(&self) -> usize {
        self.pruned_dirs
    }

    /// Host directory root pinned by this reader.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn authorized_file_meta(
        &self,
        rel_path: &str,
    ) -> Result<(&BackingEntryMeta, HostFilePin), BackingReadError> {
        let scope = ResourceScope::parse_fs(MatchMode::Exact, rel_path)
            .map_err(|_| BackingReadError::Denied)?;
        if !carve_out_rule_matches(&self.include, &self.excludes, &scope) {
            return Err(BackingReadError::Denied);
        }
        let meta = self.index.get(rel_path).ok_or(BackingReadError::Missing)?;
        if meta.kind != SnapshotEntryKind::File {
            return Err(BackingReadError::IsDirectory);
        }
        let pin = meta.host_pin.ok_or(BackingReadError::Stale)?;
        Ok((meta, pin))
    }

    fn check_disk_identity(
        &self,
        rel_path: &str,
        meta: &BackingEntryMeta,
        pin: HostFilePin,
    ) -> Result<PathBuf, BackingReadError> {
        let root_meta =
            std::fs::symlink_metadata(&self.root).map_err(|_| BackingReadError::Stale)?;
        if root_meta.file_type().is_symlink()
            || !root_meta.is_dir()
            || meta_dev_ino(&root_meta) != self.root_dev_ino
        {
            return Err(BackingReadError::Stale);
        }
        if let Some(expected_target) = meta.resolved_rel.as_deref() {
            self.verify_indexed_symlink_target(rel_path, expected_target)?;
        }
        let target_rel = meta.resolved_rel.as_deref().unwrap_or(rel_path);
        if let Some((parent_rel, _)) = target_rel.rsplit_once('/')
            && verify_no_symlink_ancestors(&self.root, parent_rel).is_err()
        {
            return Err(BackingReadError::Stale);
        }
        let full = self.root.join(target_rel);
        let lmeta = std::fs::symlink_metadata(&full).map_err(|_| BackingReadError::Stale)?;
        if lmeta.file_type().is_symlink() || !pin.matches_metadata(&lmeta) {
            return Err(BackingReadError::Stale);
        }
        Ok(full)
    }

    fn verify_indexed_symlink_target(
        &self,
        rel_path: &str,
        expected_target: &str,
    ) -> Result<(), BackingReadError> {
        let (resolved_path, _) = resolve_contained_symlink_target(
            &self.root,
            rel_path,
            Some((&self.include, &self.excludes)),
        )
        .map_err(|_| BackingReadError::Stale)?;
        let resolved_rel = resolved_path
            .strip_prefix(&self.root)
            .ok()
            .and_then(|p| p.to_str())
            .ok_or(BackingReadError::Stale)?;
        if resolved_rel != expected_target {
            return Err(BackingReadError::Stale);
        }
        Ok(())
    }

    fn open_verified_file(
        &self,
        rel_path: &str,
        meta: &BackingEntryMeta,
        pin: HostFilePin,
    ) -> Result<File, BackingReadError> {
        let full = self.check_disk_identity(rel_path, meta, pin)?;
        if let Ok(mut pool) = self.fd_pool.lock()
            && let Some(cached) = pool.take(rel_path)
        {
            if cached.metadata().is_ok_and(|m| pin.matches_metadata(&m)) {
                return Ok(cached);
            }
            return Err(BackingReadError::Stale);
        }
        let file = open_regular(&full).map_err(|_| BackingReadError::Stale)?;
        let fmeta = file.metadata().map_err(|_| BackingReadError::Stale)?;
        if !pin.matches_metadata(&fmeta) {
            return Err(BackingReadError::Stale);
        }
        Ok(file)
    }

    fn return_fd(&self, rel_path: &str, file: File) {
        if let Ok(mut pool) = self.fd_pool.lock() {
            pool.put(rel_path.to_owned(), file);
        }
    }
}

impl BackingTreeReader for PinnedHostTreeReader {
    fn index(&self) -> &BTreeMap<String, BackingEntryMeta> {
        &self.index
    }

    fn verify_pin(&self, rel_path: &str) -> Result<u64, BackingReadError> {
        let (meta, pin) = self.authorized_file_meta(rel_path)?;
        let _ = self.check_disk_identity(rel_path, meta, pin)?;
        Ok(pin.size)
    }

    fn read_at(
        &self,
        rel_path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, BackingReadError> {
        let (meta, pin) = self.authorized_file_meta(rel_path)?;
        let file = self.open_verified_file(rel_path, meta, pin)?;
        if offset >= pin.size || len == 0 {
            self.return_fd(rel_path, file);
            return Ok(Vec::new());
        }
        let want = (pin.size - offset).min(len as u64) as usize;
        let out = read_exact_at_offset(&file, offset, want)?;
        let post_meta = file.metadata().map_err(|_| BackingReadError::Stale)?;
        if !pin.matches_metadata(&post_meta) {
            return Err(BackingReadError::Stale);
        }
        self.return_fd(rel_path, file);
        Ok(out)
    }

    fn base_sha512(&self, rel_path: &str) -> Result<[u8; 64], BackingReadError> {
        if let Ok(cache) = self.hashes.lock()
            && let Some(&h) = cache.get(rel_path)
        {
            return Ok(h);
        }
        let (meta, pin) = self.authorized_file_meta(rel_path)?;
        let file = self.open_verified_file(rel_path, meta, pin)?;
        let mut hasher = Sha512::new();
        let mut off = 0u64;
        while off < pin.size {
            let chunk_len = (pin.size - off).min(HASH_STREAM_CHUNK as u64) as usize;
            let chunk = read_exact_at_offset(&file, off, chunk_len)?;
            if chunk.len() != chunk_len {
                return Err(BackingReadError::Stale);
            }
            hasher.update(&chunk);
            off += chunk_len as u64;
        }
        let post_meta = file.metadata().map_err(|_| BackingReadError::Stale)?;
        if !pin.matches_metadata(&post_meta) {
            return Err(BackingReadError::Stale);
        }
        self.return_fd(rel_path, file);
        let digest: [u8; 64] = hasher.finalize().into();
        if let Ok(mut cache) = self.hashes.lock() {
            cache.insert(rel_path.to_owned(), digest);
        }
        Ok(digest)
    }

    fn read_full_bounded(
        &self,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, BackingReadError> {
        let (_, pin) = self.authorized_file_meta(rel_path)?;
        if pin.size > max_bytes {
            return Err(BackingReadError::TooLarge);
        }
        self.read_at(rel_path, 0, pin.size as usize)
    }
}

#[cfg(unix)]
fn read_exact_at_offset(
    file: &File,
    mut offset: u64,
    want: usize,
) -> Result<Vec<u8>, BackingReadError> {
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; want];
    let mut done = 0usize;
    while done < want {
        match file.read_at(&mut buf[done..], offset) {
            Ok(0) => return Err(BackingReadError::Stale),
            Ok(n) => {
                done += n;
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(BackingReadError::Io(e.to_string())),
        }
    }
    Ok(buf)
}

#[cfg(not(unix))]
fn read_exact_at_offset(
    file: &File,
    offset: u64,
    want: usize,
) -> Result<Vec<u8>, BackingReadError> {
    use std::io::{Read, Seek, SeekFrom};
    let mut clone = file
        .try_clone()
        .map_err(|e| BackingReadError::Io(e.to_string()))?;
    clone
        .seek(SeekFrom::Start(offset))
        .map_err(|e| BackingReadError::Io(e.to_string()))?;
    let mut buf = vec![0u8; want];
    clone
        .read_exact(&mut buf)
        .map_err(|_| BackingReadError::Stale)?;
    Ok(buf)
}

fn walk_root(
    ctx: &IndexWalkCtx<'_>,
    index: &mut BTreeMap<String, BackingEntryMeta>,
    pruned_dirs: &mut usize,
) -> Result<(), RuntimeError> {
    if ctx.include.match_mode() == MatchMode::WholeTree {
        return walk_children(ctx, ctx.root, "", index, pruned_dirs);
    }
    let inc_rel = ctx.include.path_str();
    if inc_rel.is_empty() {
        return Err(RuntimeError::Filesystem(
            "backing tree index requires a non-empty include path or WholeTree".into(),
        ));
    }
    verify_no_symlink_ancestors(ctx.root, inc_rel)?;
    let target = ctx.root.join(inc_rel);
    let meta = std::fs::symlink_metadata(&target).map_err(io_err)?;
    if meta.file_type().is_symlink() {
        return Err(RuntimeError::Filesystem(format!(
            "symlinks are forbidden at grant root: {inc_rel}"
        )));
    }
    insert_index_ancestors(inc_rel, index);
    walk_entry(ctx, &target, inc_rel.to_owned(), index, pruned_dirs)
}

fn walk_children(
    ctx: &IndexWalkCtx<'_>,
    dir: &Path,
    prefix: &str,
    index: &mut BTreeMap<String, BackingEntryMeta>,
    pruned_dirs: &mut usize,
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
        walk_entry(ctx, &full_path, rel, index, pruned_dirs)?;
    }
    Ok(())
}

fn walk_entry(
    ctx: &IndexWalkCtx<'_>,
    full_path: &Path,
    rel: String,
    index: &mut BTreeMap<String, BackingEntryMeta>,
    pruned_dirs: &mut usize,
) -> Result<(), RuntimeError> {
    let scope = ResourceScope::parse_fs(MatchMode::Exact, &rel)?;
    let excluded = !carve_out_rule_matches(ctx.include, ctx.excludes, &scope);
    #[cfg(test)]
    let should_prune = excluded && !ctx.skip_dir_prune;
    #[cfg(not(test))]
    let should_prune = excluded;
    if should_prune {
        if std::fs::symlink_metadata(full_path).is_ok_and(|m| m.file_type().is_dir()) {
            *pruned_dirs += 1;
        }
        return Ok(());
    }
    if index.len() >= ctx.max_entries {
        return Err(RuntimeError::Filesystem(format!(
            "workspace exceeds maximum indexed entry limit ({})",
            ctx.max_entries
        )));
    }
    let meta = std::fs::symlink_metadata(full_path).map_err(io_err)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return index_symlink_entry(ctx, &rel, index);
    }
    if ft.is_dir() {
        return index_dir_entry(ctx, full_path, rel, excluded, index, pruned_dirs);
    }
    if !ft.is_file() {
        return Err(RuntimeError::Filesystem(format!(
            "special files (FIFO/socket/device) are forbidden in workspace: {rel}"
        )));
    }
    if !excluded {
        index.insert(
            rel,
            BackingEntryMeta {
                kind: SnapshotEntryKind::File,
                mode: normalized_file_mode(&meta),
                size: meta.len(),
                host_pin: Some(HostFilePin::from_metadata(&meta)),
                resolved_rel: None,
            },
        );
    }
    Ok(())
}

fn index_dir_entry(
    ctx: &IndexWalkCtx<'_>,
    full_path: &Path,
    rel: String,
    excluded: bool,
    index: &mut BTreeMap<String, BackingEntryMeta>,
    pruned_dirs: &mut usize,
) -> Result<(), RuntimeError> {
    if !excluded {
        index.insert(
            rel.clone(),
            BackingEntryMeta {
                kind: SnapshotEntryKind::Dir,
                mode: 0o755,
                size: 0,
                host_pin: None,
                resolved_rel: None,
            },
        );
    }
    walk_children(ctx, full_path, &rel, index, pruned_dirs)
}

fn index_symlink_entry(
    ctx: &IndexWalkCtx<'_>,
    rel: &str,
    index: &mut BTreeMap<String, BackingEntryMeta>,
) -> Result<(), RuntimeError> {
    #[cfg(test)]
    let boundary = if ctx.skip_symlink_exclude_check {
        Some((ctx.include, &[][..]))
    } else {
        Some((ctx.include, ctx.excludes))
    };
    #[cfg(not(test))]
    let boundary = Some((ctx.include, ctx.excludes));
    let (target_path, target_meta) = resolve_contained_symlink_target(ctx.root, rel, boundary)?;
    let target_rel = target_path
        .strip_prefix(ctx.root)
        .map_err(|_| RuntimeError::Filesystem(format!("symlink escapes workspace root: {rel}")))?
        .to_str()
        .ok_or_else(|| RuntimeError::Filesystem(format!("non-UTF-8 symlink target: {rel}")))?
        .to_owned();
    index.insert(
        rel.to_owned(),
        BackingEntryMeta {
            kind: SnapshotEntryKind::File,
            mode: normalized_file_mode(&target_meta),
            size: target_meta.len(),
            host_pin: Some(HostFilePin::from_metadata(&target_meta)),
            resolved_rel: Some(target_rel),
        },
    );
    Ok(())
}

fn insert_index_ancestors(rel: &str, index: &mut BTreeMap<String, BackingEntryMeta>) {
    let mut cur = rel;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        index.entry(parent.to_owned()).or_insert(BackingEntryMeta {
            kind: SnapshotEntryKind::Dir,
            mode: 0o755,
            size: 0,
            host_pin: None,
            resolved_rel: None,
        });
        cur = parent;
    }
}

#[cfg(unix)]
fn meta_dev_ino(meta: &Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn meta_dev_ino(_meta: &Metadata) -> (u64, u64) {
    (0, 0)
}

#[cfg(unix)]
fn normalized_file_mode(meta: &Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    if (meta.permissions().mode() & 0o111) != 0 {
        0o755
    } else {
        0o644
    }
}

#[cfg(not(unix))]
fn normalized_file_mode(_meta: &Metadata) -> u32 {
    0o644
}

fn io_err(e: std::io::Error) -> RuntimeError {
    RuntimeError::Filesystem(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn make_tmp_dir(tag: &str) -> PathBuf {
        let id = crate::random_object_id().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "cg-backing-{tag}-{}",
            &capgate_protocol::to_hex(id.as_bytes())[..12]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn host_reader_prunes_excluded_dirs_rejects_excluded_symlinks_and_catches_negative_controls() {
        let dir = make_tmp_dir("prune-sym");
        std::fs::create_dir_all(dir.join("src/private")).unwrap();
        std::fs::create_dir_all(dir.join("src/sub")).unwrap();
        std::fs::write(dir.join("src/env.rs"), "pub const OK: u8 = 1;\n").unwrap();
        std::fs::write(dir.join("src/.env.local"), "SECRET=123\n").unwrap();
        std::fs::write(dir.join("src/private/key.pem"), "PRIVATE_KEY\n").unwrap();
        // Put an unreadable/broken symlink inside `src/private/` — proves `private/` is pruned!
        symlink("/etc/passwd", dir.join("src/private/outside_link")).unwrap();

        let inc = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap();
        let exs = vec![
            ResourceScope::parse_fs(MatchMode::SegmentName, "private").unwrap(),
            ResourceScope::parse_fs(MatchMode::SegmentPrefix, ".env").unwrap(),
        ];
        let reader = PinnedHostTreeReader::index_host_tree(&dir, inc, exs.clone(), 1024).unwrap();
        assert_eq!(reader.pruned_dir_count(), 1);
        assert!(reader.index().contains_key("src/env.rs"));
        assert!(!reader.index().contains_key("src/.env.local"));
        assert!(!reader.index().contains_key("src/private"));
        assert_eq!(
            reader.read_at("src/env.rs", 0, 64).unwrap(),
            b"pub const OK: u8 = 1;\n"
        );
        assert_eq!(
            reader.read_at("src/.env.local", 0, 64).unwrap_err(),
            BackingReadError::Denied
        );

        // Negative control 1: disabling directory pruning descends into `src/private/` and trips
        // over `outside_link` (proving pruning genuinely prevented descent!).
        let prune_err =
            PinnedHostTreeReader::index_with_flags(&dir, inc, exs.clone(), 1024, true, false)
                .err()
                .expect("disabling pruning should fail on outside_link")
                .to_string();
        assert!(
            prune_err.contains("absolute or empty symlink"),
            "unexpected pruning negative-control error: {prune_err}"
        );

        // Relative symlink inside `src/` targeting excluded `.env.local` fails closed.
        symlink(".env.local", dir.join("src/alias.txt")).unwrap();
        let sym_err = PinnedHostTreeReader::index_host_tree(&dir, inc, exs.clone(), 1024)
            .err()
            .expect("excluded symlink target should fail closed")
            .to_string();
        assert!(
            sym_err.contains("symlink traverses excluded path"),
            "unexpected symlink error: {sym_err}"
        );

        // Negative control 2: disabling symlink-target exclusion check lets `src/alias.txt` slip in!
        let weakened =
            PinnedHostTreeReader::index_with_flags(&dir, inc, exs, 1024, false, true).unwrap();
        assert!(weakened.index().contains_key("src/alias.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_reader_detects_mid_session_symlink_swap_and_same_length_overwrite() {
        let dir = make_tmp_dir("stale-swap");
        std::fs::create_dir_all(dir.join("app")).unwrap();
        std::fs::write(dir.join("app/a.txt"), "AAAA1111").unwrap();
        std::fs::write(dir.join("app/b.txt"), "BBBB2222").unwrap();
        std::fs::write(dir.join("app/c.txt"), "CCCC3333").unwrap();
        symlink("c.txt", dir.join("app/alias.txt")).unwrap();
        std::fs::write(dir.join("outside.txt"), "OUTSIDE!").unwrap();

        let inc = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "app").unwrap();
        let reader = PinnedHostTreeReader::index_host_tree(&dir, inc, vec![], 1024).unwrap();
        assert_eq!(reader.read_at("app/a.txt", 0, 8).unwrap(), b"AAAA1111");
        assert_eq!(reader.read_at("app/b.txt", 0, 8).unwrap(), b"BBBB2222");
        assert_eq!(reader.read_at("app/alias.txt", 0, 8).unwrap(), b"CCCC3333");

        // Swap `app/a.txt` with a symlink to `../outside.txt`:
        std::fs::remove_file(dir.join("app/a.txt")).unwrap();
        symlink("../outside.txt", dir.join("app/a.txt")).unwrap();
        assert_eq!(
            reader.read_at("app/a.txt", 0, 8).unwrap_err(),
            BackingReadError::Stale
        );

        // Retarget indexed relative symlink `app/alias.txt` mid-session while `c.txt` is unchanged:
        std::fs::remove_file(dir.join("app/alias.txt")).unwrap();
        symlink("../outside.txt", dir.join("app/alias.txt")).unwrap();
        assert_eq!(
            reader.read_at("app/alias.txt", 0, 8).unwrap_err(),
            BackingReadError::Stale
        );

        // Overwrite `app/b.txt` atomically via rename to same byte length (changes inode/mtime):
        std::fs::write(dir.join("app/b.tmp"), "XXXX9999").unwrap();
        std::fs::rename(dir.join("app/b.tmp"), dir.join("app/b.txt")).unwrap();
        assert_eq!(
            reader.read_at("app/b.txt", 0, 8).unwrap_err(),
            BackingReadError::Stale
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
