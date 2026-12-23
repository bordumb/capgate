//! Domain types, bounded budgets, and POSIX fault classification for `Enforced` FUSE sessions
//! (`Spec 0026 §3.1–3.3`).

use capgate_runtime::local_session::{
    MAX_BACKING_INDEX_ENTRIES, MAX_SNAPSHOT_ENTRIES, MAX_SNAPSHOT_FILE_BYTES,
    MAX_SNAPSHOT_TOTAL_BYTES,
};

pub(crate) const INO_ROOT: u64 = 1;
pub(crate) const MAX_VFS_NODES: usize = MAX_BACKING_INDEX_ENTRIES;
pub(crate) const MAX_VFS_DIR_ENTRIES: usize = 10_000;
pub(crate) const MAX_VFS_OPEN_HANDLES: usize = 1_024;
pub(crate) const MAX_VFS_READ_FILE_BYTES: u64 = 16 << 20;
pub(crate) const DEFAULT_MAX_OVERLAY_EVENTS: usize = 4_096;

/// Structured VFS fault mapped deterministically to POSIX `errno` values (`Spec 0005 §6`, `Spec 0026 §2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VfsFault {
    Denied,
    Missing,
    Exists,
    IsDirectory,
    NotDirectory,
    NonEmpty,
    ReadOnlyFs,
    Frozen,
    NoSpace,
    Stale,
    Invalid,
    Limit,
    Unavailable,
    Uncertain,
    ExecutionFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VfsNodeKind {
    Directory,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VfsDirEntry {
    pub name: String,
    pub ino: u64,
    pub kind: VfsNodeKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VfsAttr {
    pub ino: u64,
    pub kind: VfsNodeKind,
    pub size: u64,
    pub perm: u16,
}

/// Resource ceilings enforced transactionally on every private `--changes review` mutation
/// (`Spec 0007 §3`, `Spec 0026 §3.3.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OverlayBudgets {
    pub max_events: usize,
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for OverlayBudgets {
    fn default() -> Self {
        Self {
            max_events: DEFAULT_MAX_OVERLAY_EVENTS,
            max_entries: MAX_SNAPSHOT_ENTRIES,
            max_file_bytes: MAX_SNAPSHOT_FILE_BYTES,
            max_total_bytes: MAX_SNAPSHOT_TOTAL_BYTES,
        }
    }
}
