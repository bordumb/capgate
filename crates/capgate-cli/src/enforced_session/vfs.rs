//! Unified opaque-handle VFS state machine (`EnforcedVfsEngine`) mediating every non-synthetic
//! operation over `GatewayServer` IPC, supporting live `CapabilityKeyring` hot-reload and
//! private `--changes review` staging overlays (`Spec 0026 §3.2–3.3`).

use super::ipc_source::KeyringGatewaySource;
use super::overlay::{OverlayExport, PrivateReviewOverlay, StagedEntry, fault_from_backing_err};
use super::types::{
    INO_ROOT, MAX_VFS_DIR_ENTRIES, MAX_VFS_NODES, MAX_VFS_OPEN_HANDLES, OverlayBudgets, VfsAttr,
    VfsDirEntry, VfsFault, VfsNodeKind,
};
use capgate_protocol::{
    CallOperation, MAX_READ_SLICE_BYTES, MatchMode, ReadSlice, ResourceScope,
    carve_out_rule_matches,
};
use capgate_runtime::{
    RuntimeError,
    local_session::{
        BackingReadError, BackingTreeReader, InMemoryTreeReader, SnapshotEntryKind,
        WorkspaceTreeSnapshot,
    },
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
struct OpenHandle {
    ino: u64,
    kind: VfsNodeKind,
    writable: bool,
    append: bool,
    route_idx: usize,
    cached_size: Option<u64>,
    cached_prefix: Option<Arc<[u8]>>,
}

impl OpenHandle {
    fn plain(ino: u64, kind: VfsNodeKind, writable: bool, append: bool) -> Self {
        Self {
            ino,
            kind,
            writable,
            append,
            route_idx: 0,
            cached_size: None,
            cached_prefix: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum PrimaryLivenessProbe {
    Existing(CallOperation, ResourceScope),
    SyntheticAbsentFile(ResourceScope),
}

pub(crate) struct VfsInitParams {
    pub source: KeyringGatewaySource,
    pub base_snapshot: WorkspaceTreeSnapshot,
    pub backing: Option<Arc<dyn BackingTreeReader>>,
    pub delta_overlay: bool,
    pub primary_include: ResourceScope,
    pub primary_excludes: Vec<ResourceScope>,
    pub review_overlay: bool,
    pub budgets: OverlayBudgets,
}

pub(crate) struct EnforcedVfsEngine {
    source: KeyringGatewaySource,
    backing: Arc<dyn BackingTreeReader>,
    primary_include: ResourceScope,
    primary_excludes: Vec<ResourceScope>,
    primary_probe: PrimaryLivenessProbe,
    overlay: Option<PrivateReviewOverlay>,
    overlay_dirty_paths: BTreeSet<String>,
    path_to_ino: BTreeMap<String, u64>,
    ino_to_path: BTreeMap<u64, String>,
    next_ino: u64,
    visible_tree: BTreeMap<String, VfsNodeKind>,
    handles: BTreeMap<u64, OpenHandle>,
    next_handle: u64,
    observed_revocation_epoch: u64,
    #[cfg(test)]
    clock_override: Option<u64>,
}

impl EnforcedVfsEngine {
    pub fn new(p: VfsInitParams) -> Result<Self, String> {
        let backing: Arc<dyn BackingTreeReader> = match p.backing {
            Some(reader) => reader,
            None => Arc::new(InMemoryTreeReader::from_snapshot(Arc::new(p.base_snapshot))),
        };
        if backing.index().len() > MAX_VFS_NODES {
            return Err(format!(
                "workspace snapshot exceeds MAX_VFS_NODES ({MAX_VFS_NODES})"
            ));
        }
        let primary_probe = select_primary_liveness_probe(
            backing.as_ref(),
            &p.primary_include,
            &p.primary_excludes,
        )?;
        let overlay = if p.review_overlay {
            Some(PrivateReviewOverlay::from_backing(
                Arc::clone(&backing),
                p.primary_include,
                p.primary_excludes.clone(),
                p.budgets,
                p.delta_overlay,
            )?)
        } else {
            None
        };
        let mut engine = Self {
            source: p.source,
            backing,
            primary_include: p.primary_include,
            primary_excludes: p.primary_excludes,
            primary_probe,
            overlay,
            overlay_dirty_paths: BTreeSet::new(),
            path_to_ino: BTreeMap::from([(String::new(), INO_ROOT)]),
            ino_to_path: BTreeMap::from([(INO_ROOT, String::new())]),
            next_ino: INO_ROOT + 1,
            visible_tree: BTreeMap::new(),
            handles: BTreeMap::new(),
            next_handle: 1,
            observed_revocation_epoch: 0,
            #[cfg(test)]
            clock_override: None,
        };
        let now = engine.sample_now().map_err(|_| "system clock error")?;
        engine.rebuild_visible_tree(now)?;
        Ok(engine)
    }

    #[cfg(test)]
    pub fn set_clock_override(&mut self, ts: Option<u64>) {
        self.clock_override = ts;
    }

    pub fn generation(&self) -> u64 {
        self.overlay
            .as_ref()
            .map_or(1, PrivateReviewOverlay::generation)
    }

    pub fn is_writable_mount(&self) -> bool {
        self.overlay.as_ref().is_some_and(|ov| !ov.is_frozen())
    }

    #[cfg(test)]
    pub fn open_handle_count(&self) -> usize {
        self.handles.len()
    }

    pub fn export_review_overlay(&self) -> Result<Option<OverlayExport>, RuntimeError> {
        self.overlay
            .as_ref()
            .map(PrivateReviewOverlay::export_overlay)
            .transpose()
    }

    pub fn freeze_and_export_overlay(&mut self) -> Result<OverlayExport, String> {
        self.source.flush_observations()?;
        let ov = self
            .overlay
            .as_mut()
            .ok_or_else(|| "read-only enforced session cannot be frozen".to_owned())?;
        ov.freeze().map_err(|e| e.to_string())
    }

    pub fn close_observations(&self) -> Result<(), String> {
        self.source.close_observations()
    }

    pub fn install_supplemental_chain(&mut self, chain_bytes: &[u8]) -> Result<usize, String> {
        let now = self.sample_now().map_err(|_| "clock unavailable")?;
        let idx = self.source.install_supplemental_chain(chain_bytes, now)?;
        self.rebuild_visible_tree(now)?;
        Ok(idx)
    }

    pub fn lookup(&mut self, parent_ino: u64, name: &str) -> Result<VfsAttr, VfsFault> {
        let now = self.refresh_expiry()?;
        validate_entry_component(name)?;
        let parent_path = self.path_for_ino(parent_ino)?;
        if self.visible_tree.get(&parent_path) != Some(&VfsNodeKind::Directory) {
            return Err(VfsFault::NotDirectory);
        }
        let child_path = join_rel_path(&parent_path, name);
        let child_scope =
            ResourceScope::parse_fs(MatchMode::Exact, &child_path).map_err(|_| VfsFault::Denied)?;

        if self.is_whole_tree_root(&parent_path) || self.is_granted_list_dir(&parent_path, now) {
            if !self.is_path_potentially_authorized(&child_scope, now)
                && !self.visible_tree.contains_key(&child_path)
            {
                let _ = self.probe_denied_path_for_audit(child_scope, now);
                return Err(VfsFault::Denied);
            }
            let Some(&kind) = self.visible_tree.get(&child_path) else {
                // Missing file inside granted dir: confirm parent dir grant is still live.
                self.check_dir_live(&parent_path, now)?;
                return Err(VfsFault::Missing);
            };
            let child_ino = self.ensure_ino(&child_path)?;
            return self.stat_visible_entry(child_ino, &child_path, kind, now);
        }

        // Synthetic traversal ancestor: disclose ONLY active granted descendants; everything else is EACCES.
        let Some(&kind) = self.visible_tree.get(&child_path) else {
            return Err(VfsFault::Denied);
        };
        let child_ino = self.ensure_ino(&child_path)?;
        self.stat_visible_entry(child_ino, &child_path, kind, now)
    }

    pub fn getattr(&mut self, ino: u64, fh: Option<u64>) -> Result<VfsAttr, VfsFault> {
        let now = self.refresh_expiry()?;
        let path = self.path_for_ino(ino)?;
        let kind = *self.visible_tree.get(&path).ok_or(VfsFault::Denied)?;
        if let Some(h) = fh {
            let handle = self.require_handle(ino, h)?;
            if self.source.has_live_tracker() && !self.source.route_has_quotas(handle.route_idx) {
                self.verify_route_live_fast(handle.route_idx, now)?;
                let size = self.local_entry_size(&path, kind, handle.cached_size)?;
                return Ok(self.build_attr(ino, &path, kind, size));
            }
        }
        self.stat_visible_entry(ino, &path, kind, now)
    }

    pub fn open(
        &mut self,
        ino: u64,
        writable: bool,
        truncate: bool,
        append: bool,
    ) -> Result<u64, VfsFault> {
        let now = self.refresh_expiry()?;
        if self.handles.len() >= MAX_VFS_OPEN_HANDLES {
            return Err(VfsFault::Limit);
        }
        let path = self.path_for_ino(ino)?;
        let kind = *self.visible_tree.get(&path).ok_or(VfsFault::Denied)?;
        if kind == VfsNodeKind::Directory {
            return Err(VfsFault::IsDirectory);
        }
        if writable || truncate {
            self.verify_writable_file_open(&path, truncate, now)?;
            return self.alloc_handle(OpenHandle::plain(ino, VfsNodeKind::File, writable, append));
        }
        if self.is_overlay_dirty_file(&path) {
            self.probe_primary_live(now)?;
            return self.alloc_handle(OpenHandle::plain(ino, VfsNodeKind::File, false, append));
        }
        let scope =
            ResourceScope::parse_fs(MatchMode::Exact, &path).map_err(|_| VfsFault::Invalid)?;
        let expected_size = self.backing.index().get(&path).map_or(0, |meta| meta.size);
        let auth = match self.source.authorize_file_open(scope, expected_size, now) {
            Ok(auth) => auth,
            Err(VfsFault::ExecutionFailed)
                if matches!(self.backing.verify_pin(&path), Err(BackingReadError::Stale)) =>
            {
                return Err(VfsFault::Stale);
            }
            Err(err) => return Err(err),
        };
        if auth.tree_changed {
            let _ = self.rebuild_visible_tree(now);
        }
        let _ = self
            .backing
            .verify_pin(&path)
            .map_err(fault_from_backing_err)?;
        self.alloc_handle(OpenHandle {
            ino,
            kind: VfsNodeKind::File,
            writable: false,
            append,
            route_idx: auth.route_idx,
            cached_size: Some(auth.total_size),
            cached_prefix: auth.cached_prefix,
        })
    }

    pub fn opendir(&mut self, ino: u64) -> Result<u64, VfsFault> {
        let now = self.refresh_expiry()?;
        if self.handles.len() >= MAX_VFS_OPEN_HANDLES {
            return Err(VfsFault::Limit);
        }
        let path = self.path_for_ino(ino)?;
        let kind = *self.visible_tree.get(&path).ok_or(VfsFault::Denied)?;
        if kind != VfsNodeKind::Directory {
            return Err(VfsFault::NotDirectory);
        }
        let _ = self.stat_visible_entry(ino, &path, VfsNodeKind::Directory, now)?;
        self.alloc_handle(OpenHandle::plain(ino, VfsNodeKind::Directory, false, false))
    }

    pub fn read(&mut self, ino: u64, fh: u64, offset: u64, size: u32) -> Result<Vec<u8>, VfsFault> {
        let now = self.refresh_expiry()?;
        let handle = self.require_handle(ino, fh)?;
        if handle.kind != VfsNodeKind::File {
            return Err(VfsFault::IsDirectory);
        }
        let _ = offset
            .checked_add(u64::from(size))
            .ok_or(VfsFault::Invalid)?;
        let path = self.path_for_ino(ino)?;
        if self.is_overlay_dirty_file(&path) {
            self.verify_primary_or_fast(now)?;
            return self.read_from_overlay(&path, offset, size);
        }
        if self.source.has_live_tracker() && !self.source.route_has_quotas(handle.route_idx) {
            self.verify_route_live_fast(handle.route_idx, now)?;
            let total = self
                .backing
                .verify_pin(&path)
                .map_err(fault_from_backing_err)?;
            if offset >= total {
                return Ok(Vec::new());
            }
            let capped = size.min(MAX_READ_SLICE_BYTES);
            let want_end = offset.saturating_add(u64::from(capped)).min(total);
            if let Some(ref bytes) = handle.cached_prefix
                && want_end <= bytes.len() as u64
            {
                return Ok(bytes[offset as usize..want_end as usize].to_vec());
            }
            let want = (want_end - offset) as usize;
            return self
                .backing
                .read_at(&path, offset, want)
                .map_err(fault_from_backing_err);
        }
        let scope =
            ResourceScope::parse_fs(MatchMode::Exact, &path).map_err(|_| VfsFault::Invalid)?;
        let capped = size.min(MAX_READ_SLICE_BYTES);
        let slice = ReadSlice::new(offset, capped).map_err(|_| VfsFault::Invalid)?;
        let (total_size, bytes, tree_changed) =
            match self.source.fetch_file_range(scope, slice, now) {
                Ok(ok) => ok,
                Err(VfsFault::ExecutionFailed)
                    if matches!(self.backing.verify_pin(&path), Err(BackingReadError::Stale)) =>
                {
                    return Err(VfsFault::Stale);
                }
                Err(err) => return Err(err),
            };
        if tree_changed {
            let _ = self.rebuild_visible_tree(now);
        }
        if bytes.len() != slice.expected_len(total_size) {
            return Err(VfsFault::Invalid);
        }
        Ok(bytes)
    }

    pub fn readdir(
        &mut self,
        ino: u64,
        fh: u64,
        offset: u64,
    ) -> Result<Vec<VfsDirEntry>, VfsFault> {
        let now = self.refresh_expiry()?;
        let handle = self.require_handle(ino, fh)?;
        if handle.kind != VfsNodeKind::Directory {
            return Err(VfsFault::NotDirectory);
        }
        let dir_path = self.path_for_ino(ino)?;
        if dir_path.is_empty() {
            self.probe_primary_live(now)?;
        } else {
            if !self.is_granted_list_dir(&dir_path, now) {
                return Err(VfsFault::Denied);
            }
            self.verify_directory_access(&dir_path, now)?;
        }
        let all_entries = self.collect_visible_dir_entries(&dir_path)?;
        let start = usize::try_from(offset)
            .unwrap_or(all_entries.len())
            .min(all_entries.len());
        Ok(all_entries[start..].to_vec())
    }

    pub fn create(
        &mut self,
        parent_ino: u64,
        name: &str,
        mode: u32,
        append: bool,
    ) -> Result<(VfsAttr, u64), VfsFault> {
        let now = self.refresh_expiry()?;
        if self.handles.len() >= MAX_VFS_OPEN_HANDLES {
            return Err(VfsFault::Limit);
        }
        validate_entry_component(name)?;
        let parent_path = self.path_for_ino(parent_ino)?;
        self.ensure_overlay_writable()?;
        self.probe_primary_live(now)?;
        let created_path = self
            .overlay
            .as_mut()
            .ok_or(VfsFault::ReadOnlyFs)?
            .create_entry(&parent_path, name, false, mode)?;
        self.overlay_dirty_paths.insert(created_path.clone());
        self.visible_tree
            .insert(created_path.clone(), VfsNodeKind::File);
        let ino = self.ensure_ino(&created_path)?;
        let fh = self.alloc_handle(OpenHandle::plain(ino, VfsNodeKind::File, true, append))?;
        let attr = self.build_attr(ino, &created_path, VfsNodeKind::File, 0);
        Ok((attr, fh))
    }

    pub fn mkdir(&mut self, parent_ino: u64, name: &str) -> Result<VfsAttr, VfsFault> {
        let now = self.refresh_expiry()?;
        validate_entry_component(name)?;
        let parent_path = self.path_for_ino(parent_ino)?;
        self.ensure_overlay_writable()?;
        self.probe_primary_live(now)?;
        let created_path = self
            .overlay
            .as_mut()
            .ok_or(VfsFault::ReadOnlyFs)?
            .create_entry(&parent_path, name, true, 0o755)?;
        self.overlay_dirty_paths.insert(created_path.clone());
        self.visible_tree
            .insert(created_path.clone(), VfsNodeKind::Directory);
        let ino = self.ensure_ino(&created_path)?;
        Ok(self.build_attr(ino, &created_path, VfsNodeKind::Directory, 0))
    }

    pub fn write(&mut self, ino: u64, fh: u64, offset: u64, data: &[u8]) -> Result<u32, VfsFault> {
        let now = self.refresh_expiry()?;
        let handle = self.require_handle(ino, fh)?;
        if handle.kind != VfsNodeKind::File || !handle.writable {
            return Err(VfsFault::Denied);
        }
        if self
            .overlay
            .as_ref()
            .is_none_or(PrivateReviewOverlay::is_frozen)
        {
            return Err(VfsFault::Frozen);
        }
        self.verify_primary_or_fast(now)?;
        let path = self.path_for_ino(ino)?;
        let write_offset = if handle.append {
            self.overlay
                .as_ref()
                .and_then(|ov| ov.file_size(&path))
                .unwrap_or(offset)
        } else {
            offset
        };
        let _ = self
            .overlay
            .as_mut()
            .ok_or(VfsFault::ReadOnlyFs)?
            .write_at(&path, write_offset, data)?;
        self.overlay_dirty_paths.insert(path);
        Ok(data.len() as u32)
    }

    pub fn truncate(&mut self, ino: u64, fh: Option<u64>, size: u64) -> Result<VfsAttr, VfsFault> {
        let now = self.refresh_expiry()?;
        if let Some(h) = fh {
            let handle = self.require_handle(ino, h)?;
            if !handle.writable {
                return Err(VfsFault::Denied);
            }
        }
        if self
            .overlay
            .as_ref()
            .is_none_or(PrivateReviewOverlay::is_frozen)
        {
            return Err(VfsFault::Frozen);
        }
        if fh.is_some() {
            self.verify_primary_or_fast(now)?;
        } else {
            self.probe_primary_live(now)?;
        }
        let path = self.path_for_ino(ino)?;
        let new_size = self
            .overlay
            .as_mut()
            .ok_or(VfsFault::ReadOnlyFs)?
            .truncate(&path, size)?;
        self.overlay_dirty_paths.insert(path.clone());
        Ok(self.build_attr(ino, &path, VfsNodeKind::File, new_size))
    }

    pub fn chmod(&mut self, ino: u64, mode: u32) -> Result<VfsAttr, VfsFault> {
        let now = self.refresh_expiry()?;
        if self
            .overlay
            .as_ref()
            .is_none_or(PrivateReviewOverlay::is_frozen)
        {
            return Err(VfsFault::Frozen);
        }
        self.probe_primary_live(now)?;
        let path = self.path_for_ino(ino)?;
        let size = self
            .overlay
            .as_mut()
            .ok_or(VfsFault::ReadOnlyFs)?
            .chmod_file(&path, mode)?;
        self.overlay_dirty_paths.insert(path.clone());
        let kind = *self.visible_tree.get(&path).ok_or(VfsFault::Stale)?;
        Ok(self.build_attr(ino, &path, kind, size))
    }

    pub fn unlink(&mut self, parent_ino: u64, name: &str) -> Result<(), VfsFault> {
        self.remove_in_overlay(parent_ino, name, false)
    }

    pub fn rmdir(&mut self, parent_ino: u64, name: &str) -> Result<(), VfsFault> {
        self.remove_in_overlay(parent_ino, name, true)
    }

    pub fn rename(
        &mut self,
        parent_ino: u64,
        from_name: &str,
        new_parent_ino: u64,
        to_name: &str,
        no_replace: bool,
    ) -> Result<(), VfsFault> {
        let now = self.refresh_expiry()?;
        validate_entry_component(from_name)?;
        validate_entry_component(to_name)?;
        let from_parent = self.path_for_ino(parent_ino)?;
        let to_parent = self.path_for_ino(new_parent_ino)?;
        self.ensure_overlay_writable()?;
        self.probe_primary_live(now)?;
        let (src_path, dst_path) = self
            .overlay
            .as_mut()
            .ok_or(VfsFault::ReadOnlyFs)?
            .rename_entry(&from_parent, from_name, &to_parent, to_name, no_replace)?;
        if src_path != dst_path {
            self.rebind_renamed_inode(&src_path, &dst_path);
            self.overlay_dirty_paths.insert(src_path);
            self.overlay_dirty_paths.insert(dst_path);
        }
        self.rebuild_visible_tree(now)
            .map_err(|_| VfsFault::Invalid)
    }

    pub fn fsync(&self, ino: u64, fh: u64) -> Result<(), VfsFault> {
        let _ = self.require_handle(ino, fh)?;
        Ok(())
    }

    /// Release an open file or directory handle. Always succeeds on a valid handle even after
    /// grant revocation or session freeze (`Spec 0026 §3.2.2`).
    pub fn release(&mut self, ino: u64, fh: u64) -> Result<(), VfsFault> {
        let _ = self.require_handle(ino, fh)?;
        self.handles.remove(&fh);
        Ok(())
    }

    fn remove_in_overlay(
        &mut self,
        parent_ino: u64,
        name: &str,
        expect_dir: bool,
    ) -> Result<(), VfsFault> {
        let now = self.refresh_expiry()?;
        validate_entry_component(name)?;
        let parent_path = self.path_for_ino(parent_ino)?;
        self.ensure_overlay_writable()?;
        self.probe_primary_live(now)?;
        let removed_path = self
            .overlay
            .as_mut()
            .ok_or(VfsFault::ReadOnlyFs)?
            .remove_entry(&parent_path, name, expect_dir)?;
        self.overlay_dirty_paths.insert(removed_path.clone());
        self.visible_tree.remove(&removed_path);
        Ok(())
    }

    fn verify_writable_file_open(
        &mut self,
        path: &str,
        truncate: bool,
        now: u64,
    ) -> Result<(), VfsFault> {
        self.ensure_overlay_writable()?;
        let scope =
            ResourceScope::parse_fs(MatchMode::Exact, path).map_err(|_| VfsFault::Denied)?;
        if !carve_out_rule_matches(&self.primary_include, &self.primary_excludes, &scope) {
            return Err(VfsFault::Denied);
        }
        self.probe_primary_live(now)?;
        if truncate {
            let _ = self
                .overlay
                .as_mut()
                .ok_or(VfsFault::ReadOnlyFs)?
                .truncate(path, 0)?;
            self.overlay_dirty_paths.insert(path.to_owned());
        }
        Ok(())
    }

    fn ensure_overlay_writable(&self) -> Result<(), VfsFault> {
        let Some(ref ov) = self.overlay else {
            return Err(VfsFault::ReadOnlyFs);
        };
        if ov.is_frozen() {
            return Err(VfsFault::ReadOnlyFs);
        }
        Ok(())
    }

    fn verify_route_live_fast(&mut self, route_idx: usize, now: u64) -> Result<(), VfsFault> {
        if let Some(Err(err)) = self.source.check_route_live_fast(route_idx, now) {
            if route_idx > 0 {
                let _ = self.rebuild_visible_tree(now);
            }
            return Err(err);
        }
        Ok(())
    }

    fn verify_primary_or_fast(&mut self, now: u64) -> Result<(), VfsFault> {
        if self.source.has_live_tracker() && !self.source.route_has_quotas(0) {
            self.verify_route_live_fast(0, now)
        } else {
            self.probe_primary_live(now)
        }
    }

    fn check_dir_live(&mut self, dir_path: &str, now: u64) -> Result<(), VfsFault> {
        if dir_path.is_empty() {
            return self.verify_primary_or_fast(now);
        }
        if !self.source.has_live_tracker() {
            return self.verify_directory_access(dir_path, now);
        }
        let scope =
            ResourceScope::parse_fs(MatchMode::Exact, dir_path).map_err(|_| VfsFault::Denied)?;
        match self
            .source
            .check_path_live_fast(CallOperation::ListDirectory, &scope, now)
        {
            Some(Ok((_, changed))) => {
                if changed {
                    let _ = self.rebuild_visible_tree(now);
                }
                Ok(())
            }
            Some(Err(err)) => {
                let _ = self.rebuild_visible_tree(now);
                Err(err)
            }
            None => self.verify_directory_access(dir_path, now),
        }
    }

    fn local_entry_size(
        &self,
        path: &str,
        kind: VfsNodeKind,
        cached_size: Option<u64>,
    ) -> Result<u64, VfsFault> {
        if kind == VfsNodeKind::Directory {
            return Ok(0);
        }
        if self.is_overlay_dirty_file(path) {
            return self
                .overlay
                .as_ref()
                .and_then(|ov| ov.file_size(path))
                .ok_or(VfsFault::Missing);
        }
        if let Some(sz) = cached_size {
            return Ok(sz);
        }
        self.backing
            .index()
            .get(path)
            .map(|meta| meta.size)
            .ok_or(VfsFault::Missing)
    }

    fn stat_visible_entry(
        &mut self,
        ino: u64,
        path: &str,
        kind: VfsNodeKind,
        now: u64,
    ) -> Result<VfsAttr, VfsFault> {
        if !self.source.has_live_tracker() {
            return self.stat_by_path(ino, path, kind, now);
        }
        match kind {
            VfsNodeKind::Directory => {
                if self.is_whole_tree_root(path) || self.is_granted_list_dir(path, now) {
                    self.check_dir_live(path, now)?;
                }
                Ok(self.build_attr(ino, path, VfsNodeKind::Directory, 0))
            }
            VfsNodeKind::File => self.stat_visible_file_fast(ino, path, now),
        }
    }

    fn stat_visible_file_fast(
        &mut self,
        ino: u64,
        path: &str,
        now: u64,
    ) -> Result<VfsAttr, VfsFault> {
        if self.is_overlay_dirty_file(path) {
            self.verify_primary_or_fast(now)?;
        } else {
            let scope =
                ResourceScope::parse_fs(MatchMode::Exact, path).map_err(|_| VfsFault::Denied)?;
            match self
                .source
                .check_path_live_fast(CallOperation::ReadFile, &scope, now)
            {
                Some(Ok((_, changed))) => {
                    if changed {
                        let _ = self.rebuild_visible_tree(now);
                    }
                }
                Some(Err(err)) => {
                    let _ = self.rebuild_visible_tree(now);
                    return Err(err);
                }
                None => return self.stat_by_path(ino, path, VfsNodeKind::File, now),
            }
        }
        let size = self.local_entry_size(path, VfsNodeKind::File, None)?;
        Ok(self.build_attr(ino, path, VfsNodeKind::File, size))
    }

    fn stat_by_path(
        &mut self,
        ino: u64,
        path: &str,
        kind: VfsNodeKind,
        now: u64,
    ) -> Result<VfsAttr, VfsFault> {
        match kind {
            VfsNodeKind::Directory => {
                if self.is_whole_tree_root(path) || self.is_granted_list_dir(path, now) {
                    self.verify_directory_access(path, now)?;
                }
                Ok(self.build_attr(ino, path, VfsNodeKind::Directory, 0))
            }
            VfsNodeKind::File => {
                let size = if self.is_overlay_dirty_file(path) {
                    self.probe_primary_live(now)?;
                    self.overlay
                        .as_ref()
                        .and_then(|ov| ov.file_size(path))
                        .ok_or(VfsFault::Missing)?
                } else {
                    let scope = ResourceScope::parse_fs(MatchMode::Exact, path)
                        .map_err(|_| VfsFault::Invalid)?;
                    let probe = ReadSlice::new(0, 0).map_err(|_| VfsFault::Invalid)?;
                    let (total, _, changed) = self.source.fetch_file_range(scope, probe, now)?;
                    if changed {
                        let _ = self.rebuild_visible_tree(now);
                    }
                    total
                };
                Ok(self.build_attr(ino, path, VfsNodeKind::File, size))
            }
        }
    }

    fn verify_directory_access(&mut self, dir_path: &str, now: u64) -> Result<(), VfsFault> {
        if dir_path.is_empty() {
            return self.probe_primary_live(now);
        }
        if self.overlay.is_some()
            && (self.overlay_dirty_paths.contains(dir_path)
                || !self.backing.index().contains_key(dir_path))
        {
            return self.probe_primary_live(now);
        }
        let dir_scope =
            ResourceScope::parse_fs(MatchMode::Exact, dir_path).map_err(|_| VfsFault::Invalid)?;
        let (raw_names, changed) = self.source.fetch_dir_listing(dir_scope, now)?;
        if changed {
            let _ = self.rebuild_visible_tree(now);
        }
        if self.overlay.is_none() {
            self.verify_readonly_listing_consistency(dir_path, &raw_names, now)?;
        }
        Ok(())
    }

    fn verify_readonly_listing_consistency(
        &self,
        dir_path: &str,
        gateway_names: &[String],
        now: u64,
    ) -> Result<(), VfsFault> {
        let mut expected = Vec::new();
        for name in gateway_names {
            let child = join_rel_path(dir_path, name);
            if self.visible_tree.contains_key(&child) {
                let Ok(cs) = ResourceScope::parse_fs(MatchMode::Exact, &child) else {
                    return Err(VfsFault::Invalid);
                };
                if self
                    .source
                    .is_covered_for_op(&cs, CallOperation::ReadFile, now)
                    || self
                        .source
                        .is_covered_for_op(&cs, CallOperation::ListDirectory, now)
                {
                    expected.push(name.as_str());
                }
            }
        }
        let visible_children = self.direct_visible_child_names(dir_path);
        if expected.len() != visible_children.len() {
            return Err(VfsFault::Invalid);
        }
        for (a, b) in expected.iter().zip(visible_children.iter()) {
            if *a != b.as_str() {
                return Err(VfsFault::Invalid);
            }
        }
        Ok(())
    }

    fn direct_visible_child_names(&self, dir_path: &str) -> Vec<String> {
        let mut names = Vec::new();
        if dir_path.is_empty() {
            for key in self.visible_tree.keys() {
                if !key.is_empty() && !key.contains('/') {
                    names.push(key.clone());
                }
            }
            return names;
        }
        let prefix = format!("{dir_path}/");
        for (key, _) in self.visible_tree.range(prefix.clone()..) {
            let Some(rest) = key.strip_prefix(&prefix) else {
                break;
            };
            if !rest.is_empty() && !rest.contains('/') {
                names.push(rest.to_owned());
            }
        }
        names
    }

    fn collect_visible_dir_entries(
        &mut self,
        dir_path: &str,
    ) -> Result<Vec<VfsDirEntry>, VfsFault> {
        let names = self.direct_visible_child_names(dir_path);
        if names.len() > MAX_VFS_DIR_ENTRIES {
            return Err(VfsFault::Limit);
        }
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let child_path = join_rel_path(dir_path, &name);
            let kind = *self
                .visible_tree
                .get(&child_path)
                .ok_or(VfsFault::Invalid)?;
            let ino = self.ensure_ino(&child_path)?;
            out.push(VfsDirEntry { name, ino, kind });
        }
        Ok(out)
    }

    fn read_from_overlay(&self, path: &str, offset: u64, size: u32) -> Result<Vec<u8>, VfsFault> {
        let obj = self
            .overlay
            .as_ref()
            .and_then(|ov| ov.get_staged(path))
            .ok_or(VfsFault::Stale)?;
        let data = obj.content();
        let start = offset.min(data.len() as u64) as usize;
        let end = offset
            .saturating_add(u64::from(size))
            .min(data.len() as u64) as usize;
        Ok(data[start..end].to_vec())
    }

    fn probe_primary_live(&mut self, now: u64) -> Result<(), VfsFault> {
        match self.primary_probe {
            PrimaryLivenessProbe::Existing(op, scope) => {
                self.source.probe_primary_liveness(op, scope, false, now)
            }
            PrimaryLivenessProbe::SyntheticAbsentFile(scope) => {
                self.source
                    .probe_primary_liveness(CallOperation::ReadFile, scope, true, now)
            }
        }
    }

    fn probe_denied_path_for_audit(
        &mut self,
        target: ResourceScope,
        now: u64,
    ) -> Result<(), VfsFault> {
        let probe = ReadSlice::new(0, 0).map_err(|_| VfsFault::Invalid)?;
        let _ = self.source.fetch_file_range(target, probe, now)?;
        Ok(())
    }

    fn is_overlay_dirty_file(&self, path: &str) -> bool {
        self.overlay.is_some() && self.overlay_dirty_paths.contains(path)
    }

    fn is_whole_tree_root(&self, dir_path: &str) -> bool {
        dir_path.is_empty() && self.primary_include.match_mode() == MatchMode::WholeTree
    }

    fn is_granted_list_dir(&self, dir_path: &str, now: u64) -> bool {
        if dir_path.is_empty() {
            return false;
        }
        let Ok(scope) = ResourceScope::parse_fs(MatchMode::Exact, dir_path) else {
            return false;
        };
        self.source
            .is_covered_for_op(&scope, CallOperation::ListDirectory, now)
    }

    fn is_path_potentially_authorized(&self, target: &ResourceScope, now: u64) -> bool {
        self.source
            .is_covered_for_op(target, CallOperation::ReadFile, now)
            || self
                .source
                .is_covered_for_op(target, CallOperation::ListDirectory, now)
    }

    fn build_attr(&self, ino: u64, path: &str, kind: VfsNodeKind, size: u64) -> VfsAttr {
        let editable = self.is_writable_mount()
            && if path.is_empty() {
                self.primary_include.match_mode() == MatchMode::WholeTree
            } else {
                ResourceScope::parse_fs(MatchMode::Exact, path)
                    .map(|s| {
                        carve_out_rule_matches(&self.primary_include, &self.primary_excludes, &s)
                    })
                    .unwrap_or(false)
            };
        let perm = match (kind, editable) {
            (VfsNodeKind::Directory, true) => 0o700,
            (VfsNodeKind::Directory, false) => 0o500,
            (VfsNodeKind::File, true) => 0o600,
            (VfsNodeKind::File, false) => 0o400,
        };
        VfsAttr {
            ino,
            kind,
            size,
            perm,
        }
    }

    fn refresh_expiry(&mut self) -> Result<u64, VfsFault> {
        let now = self.sample_now()?;
        let mut tree_changed = false;
        let rev_epoch = self.source.revocation_epoch();
        if rev_epoch != self.observed_revocation_epoch {
            if self.source.sync_revoked_routes()? {
                tree_changed = true;
            }
            self.observed_revocation_epoch = rev_epoch;
        }
        if self.source.evict_expired(now) {
            tree_changed = true;
        }
        if tree_changed {
            self.rebuild_visible_tree(now)
                .map_err(|_| VfsFault::Invalid)?;
        }
        Ok(now)
    }

    fn sample_now(&self) -> Result<u64, VfsFault> {
        #[cfg(test)]
        if let Some(ts) = self.clock_override {
            return Ok(ts);
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| VfsFault::Unavailable)
    }

    fn rebuild_visible_tree(&mut self, now: u64) -> Result<(), String> {
        let mut visible = BTreeMap::from([(String::new(), VfsNodeKind::Directory)]);
        if let Some(ref ov) = self.overlay {
            for dir in ov.synthetic_dirs() {
                insert_synthetic_ancestors(dir, &mut visible);
                visible.insert(dir.clone(), VfsNodeKind::Directory);
            }
        }
        self.collect_backing_visible_entries(now, &mut visible);
        if let Some(ref ov) = self.overlay {
            for (path, entry) in ov.staged() {
                match entry {
                    StagedEntry::Present(obj) => {
                        insert_synthetic_ancestors(path, &mut visible);
                        visible.insert(path.clone(), map_snapshot_kind(obj.kind()));
                    }
                    StagedEntry::Deleted => {
                        visible.remove(path);
                    }
                }
            }
        }
        if visible.len() > MAX_VFS_NODES {
            return Err("visible VFS tree exceeds MAX_VFS_NODES".into());
        }
        for path in visible.keys() {
            let _ = self.ensure_ino(path).map_err(|_| "inode table exhausted")?;
        }
        self.visible_tree = visible;
        Ok(())
    }

    fn collect_backing_visible_entries(
        &self,
        now: u64,
        visible: &mut BTreeMap<String, VfsNodeKind>,
    ) {
        for (path, meta) in self.backing.index() {
            if self
                .overlay
                .as_ref()
                .is_some_and(|ov| matches!(ov.staged().get(path), Some(StagedEntry::Deleted)))
            {
                continue;
            }
            if self.overlay.is_some() && self.is_in_primary_rule(path) {
                insert_synthetic_ancestors(path, visible);
                visible.insert(path.clone(), map_snapshot_kind(meta.kind));
                continue;
            }
            let Ok(exact) = ResourceScope::parse_fs(MatchMode::Exact, path) else {
                continue;
            };
            let op = match meta.kind {
                SnapshotEntryKind::File => CallOperation::ReadFile,
                SnapshotEntryKind::Dir => CallOperation::ListDirectory,
            };
            if self.source.is_covered_for_op(&exact, op, now) {
                insert_synthetic_ancestors(path, visible);
                visible.insert(path.clone(), map_snapshot_kind(meta.kind));
            }
        }
    }

    fn is_in_primary_rule(&self, path: &str) -> bool {
        ResourceScope::parse_fs(MatchMode::Exact, path)
            .map(|s| carve_out_rule_matches(&self.primary_include, &self.primary_excludes, &s))
            .unwrap_or(false)
    }

    fn ensure_ino(&mut self, path: &str) -> Result<u64, VfsFault> {
        if let Some(&ino) = self.path_to_ino.get(path) {
            return Ok(ino);
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.checked_add(1).ok_or(VfsFault::Limit)?;
        self.path_to_ino.insert(path.to_owned(), ino);
        self.ino_to_path.insert(ino, path.to_owned());
        Ok(ino)
    }

    fn rebind_renamed_inode(&mut self, src_path: &str, dst_path: &str) {
        if let Some(old_dst_ino) = self.path_to_ino.remove(dst_path) {
            self.ino_to_path.remove(&old_dst_ino);
        }
        if let Some(src_ino) = self.path_to_ino.remove(src_path) {
            self.path_to_ino.insert(dst_path.to_owned(), src_ino);
            self.ino_to_path.insert(src_ino, dst_path.to_owned());
        }
    }

    fn path_for_ino(&self, ino: u64) -> Result<String, VfsFault> {
        self.ino_to_path.get(&ino).cloned().ok_or(VfsFault::Stale)
    }

    fn alloc_handle(&mut self, handle: OpenHandle) -> Result<u64, VfsFault> {
        let fh = self.next_handle;
        self.next_handle = self.next_handle.checked_add(1).ok_or(VfsFault::Limit)?;
        self.handles.insert(fh, handle);
        Ok(fh)
    }

    fn require_handle(&self, ino: u64, fh: u64) -> Result<OpenHandle, VfsFault> {
        let h = self.handles.get(&fh).cloned().ok_or(VfsFault::Stale)?;
        if h.ino != ino {
            return Err(VfsFault::Stale);
        }
        Ok(h)
    }
}

fn select_primary_liveness_probe(
    backing: &dyn BackingTreeReader,
    include: &ResourceScope,
    excludes: &[ResourceScope],
) -> Result<PrimaryLivenessProbe, String> {
    for (path, meta) in backing.index() {
        let Ok(exact) = ResourceScope::parse_fs(MatchMode::Exact, path) else {
            continue;
        };
        if !carve_out_rule_matches(include, excludes, &exact) {
            continue;
        }
        if meta.kind == SnapshotEntryKind::File {
            return Ok(PrimaryLivenessProbe::Existing(
                CallOperation::ReadFile,
                exact,
            ));
        }
    }
    for (path, meta) in backing.index() {
        let Ok(exact) = ResourceScope::parse_fs(MatchMode::Exact, path) else {
            continue;
        };
        if meta.kind == SnapshotEntryKind::Dir && carve_out_rule_matches(include, excludes, &exact)
        {
            return Ok(PrimaryLivenessProbe::Existing(
                CallOperation::ListDirectory,
                exact,
            ));
        }
    }
    synthesize_absent_liveness_probe(include, excludes)
}

fn synthesize_absent_liveness_probe(
    include: &ResourceScope,
    excludes: &[ResourceScope],
) -> Result<PrimaryLivenessProbe, String> {
    if include.match_mode() == MatchMode::Exact {
        if carve_out_rule_matches(include, excludes, include) {
            return Ok(PrimaryLivenessProbe::SyntheticAbsentFile(*include));
        }
        return Err("primary exact grant is completely excluded by carve-outs".into());
    }
    let base = include.path_str();
    for idx in 0..=32u32 {
        let candidate = if base.is_empty() {
            format!(".__capgate_live_{idx}")
        } else {
            format!("{base}/.__capgate_live_{idx}")
        };
        let Ok(scope) = ResourceScope::parse_fs(MatchMode::Exact, &candidate) else {
            continue;
        };
        if carve_out_rule_matches(include, excludes, &scope) {
            return Ok(PrimaryLivenessProbe::SyntheticAbsentFile(scope));
        }
    }
    Err("unable to construct in-scope gateway liveness probe for primary grant".into())
}

const fn map_snapshot_kind(k: SnapshotEntryKind) -> VfsNodeKind {
    match k {
        SnapshotEntryKind::Dir => VfsNodeKind::Directory,
        SnapshotEntryKind::File => VfsNodeKind::File,
    }
}

fn insert_synthetic_ancestors(rel_path: &str, tree: &mut BTreeMap<String, VfsNodeKind>) {
    let mut cur = rel_path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        tree.entry(parent.to_owned())
            .or_insert(VfsNodeKind::Directory);
        cur = parent;
    }
}

fn validate_entry_component(name: &str) -> Result<(), VfsFault> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.len() > capgate_protocol::MAX_SCOPE_LEN
    {
        return Err(VfsFault::Denied);
    }
    Ok(())
}

fn join_rel_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}
