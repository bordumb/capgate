//! Bounded transactional copy-on-first-write private staging overlay for `Enforced`
//! `--changes review` sessions (`Spec 0007 §3`, `Spec 0026 §3.3.2`, `Spec 0037 §3.4`).
//!
//! Unmodified backing files stay outside the overlay and consume zero overlay bytes. First
//! mutation pins the pre-edit host SHA-512 digest lazily, checks per-file and total byte budgets
//! before promoting bytes (`ENOSPC` without mutating prior staged state), refuses any target
//! outside `primary_include \ primary_excludes`, and supports compact delta export for lazy
//! multi-gigabyte repositories alongside full projection export for managed workspaces.

use super::types::{OverlayBudgets, VfsFault};
use capgate_protocol::{MatchMode, ResourceScope, carve_out_rule_matches};
use capgate_runtime::{
    RuntimeError,
    local_session::{
        BackingReadError, BackingTreeReader, SnapshotEntryKind, SnapshotObject,
        WorkspaceTreeSnapshot,
    },
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub(crate) enum StagedEntry {
    Present(SnapshotObject),
    Deleted,
}

/// Exported overlay state: full candidate snapshot (for managed workspaces) or compact delta
/// pair `(delta_base, candidate)` containing only touched entries (for lazy host sessions).
#[derive(Debug, Clone)]
pub(crate) struct OverlayExport {
    pub candidate: WorkspaceTreeSnapshot,
    pub delta_base: Option<WorkspaceTreeSnapshot>,
}

pub(crate) struct PrivateReviewOverlay {
    backing: Arc<dyn BackingTreeReader>,
    primary_include: ResourceScope,
    primary_excludes: Vec<ResourceScope>,
    synthetic_dirs: BTreeSet<String>,
    staged: BTreeMap<String, StagedEntry>,
    pinned_bases: BTreeMap<String, Option<SnapshotObject>>,
    pinned_base_hashes: BTreeMap<String, [u8; 64]>,
    base_entry_count: usize,
    base_total_bytes: u64,
    staged_bytes: u64,
    events_recorded: usize,
    budgets: OverlayBudgets,
    delta_mode: bool,
    frozen: bool,
    generation: u64,
}

impl PrivateReviewOverlay {
    pub fn from_backing(
        backing: Arc<dyn BackingTreeReader>,
        primary_include: ResourceScope,
        primary_excludes: Vec<ResourceScope>,
        budgets: OverlayBudgets,
        delta_mode: bool,
    ) -> Result<Self, String> {
        let mut synthetic_dirs = BTreeSet::new();
        collect_editable_root_dirs(&primary_include, backing.index(), &mut synthetic_dirs);
        let (base_entry_count, base_total_bytes) = if delta_mode {
            (0, 0)
        } else {
            let mut entries = synthetic_dirs.len();
            let mut bytes = 0u64;
            for (path, meta) in backing.index() {
                if is_authorized(&primary_include, &primary_excludes, path) {
                    entries += 1;
                    if meta.kind == SnapshotEntryKind::File {
                        bytes = bytes.saturating_add(meta.size);
                    }
                }
            }
            if entries > budgets.max_entries || bytes > budgets.max_total_bytes {
                return Err("initial projected workspace exceeds private overlay budgets".into());
            }
            (entries, bytes)
        };
        Ok(Self {
            backing,
            primary_include,
            primary_excludes,
            synthetic_dirs,
            staged: BTreeMap::new(),
            pinned_bases: BTreeMap::new(),
            pinned_base_hashes: BTreeMap::new(),
            base_entry_count,
            base_total_bytes,
            staged_bytes: 0,
            events_recorded: 0,
            budgets,
            delta_mode,
            frozen: false,
            generation: 1,
        })
    }

    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub fn synthetic_dirs(&self) -> &BTreeSet<String> {
        &self.synthetic_dirs
    }

    pub fn staged(&self) -> &BTreeMap<String, StagedEntry> {
        &self.staged
    }

    pub fn get_staged(&self, rel_path: &str) -> Option<&SnapshotObject> {
        match self.staged.get(rel_path) {
            Some(StagedEntry::Present(obj)) => Some(obj),
            _ => None,
        }
    }

    pub fn file_size(&self, rel_path: &str) -> Option<u64> {
        match self.staged.get(rel_path) {
            Some(StagedEntry::Present(obj)) if obj.kind() == SnapshotEntryKind::File => {
                Some(obj.content().len() as u64)
            }
            Some(_) => None,
            None => {
                if !self.is_primary_authorized(rel_path) {
                    return None;
                }
                self.backing
                    .index()
                    .get(rel_path)
                    .filter(|m| m.kind == SnapshotEntryKind::File)
                    .map(|m| m.size)
            }
        }
    }

    pub fn freeze(&mut self) -> Result<OverlayExport, RuntimeError> {
        self.frozen = true;
        self.generation = self.generation.saturating_add(1);
        self.export_overlay()
    }

    pub fn export_overlay(&self) -> Result<OverlayExport, RuntimeError> {
        if self.delta_mode {
            return self.export_delta_overlay();
        }
        let mut entries = BTreeMap::new();
        for dir in &self.synthetic_dirs {
            entries.insert(dir.clone(), SnapshotObject::new_dir(dir.clone())?);
        }
        for (path, meta) in self.backing.index() {
            if !self.is_primary_authorized(path) {
                continue;
            }
            insert_ancestor_dir_objs(path, &mut entries)?;
            let obj = match meta.kind {
                SnapshotEntryKind::Dir => SnapshotObject::new_dir(path.clone())?,
                SnapshotEntryKind::File => {
                    let bytes = self
                        .backing
                        .read_full_bounded(path, self.budgets.max_file_bytes)
                        .map_err(|e| RuntimeError::Filesystem(e.to_string()))?;
                    SnapshotObject::new_file(path.clone(), meta.mode, bytes)?
                }
            };
            entries.insert(path.clone(), obj);
        }
        for (path, staged) in &self.staged {
            match staged {
                StagedEntry::Present(obj) => {
                    insert_ancestor_dir_objs(path, &mut entries)?;
                    entries.insert(path.clone(), obj.clone());
                }
                StagedEntry::Deleted => {
                    entries.remove(path);
                }
            }
        }
        Ok(OverlayExport {
            candidate: WorkspaceTreeSnapshot::from_entries_checked(entries)?,
            delta_base: None,
        })
    }

    fn export_delta_overlay(&self) -> Result<OverlayExport, RuntimeError> {
        let mut base_entries = BTreeMap::new();
        let mut cand_entries = BTreeMap::new();
        for (path, entry) in &self.staged {
            let base_opt = self.pinned_bases.get(path).and_then(|o| o.as_ref());
            match (base_opt, entry) {
                (None, StagedEntry::Deleted) => {}
                (Some(base_obj), StagedEntry::Deleted) => {
                    self.insert_delta_ancestors(path, &mut base_entries, &mut cand_entries)?;
                    base_entries.insert(path.clone(), base_obj.clone());
                }
                (Some(base_obj), StagedEntry::Present(cand_obj)) => {
                    if base_obj != cand_obj {
                        self.insert_delta_ancestors(path, &mut base_entries, &mut cand_entries)?;
                        base_entries.insert(path.clone(), base_obj.clone());
                        cand_entries.insert(path.clone(), cand_obj.clone());
                    }
                }
                (None, StagedEntry::Present(cand_obj)) => {
                    self.insert_delta_ancestors(path, &mut base_entries, &mut cand_entries)?;
                    cand_entries.insert(path.clone(), cand_obj.clone());
                }
            }
        }
        Ok(OverlayExport {
            candidate: WorkspaceTreeSnapshot::from_entries_checked(cand_entries)?,
            delta_base: Some(WorkspaceTreeSnapshot::from_entries_checked(base_entries)?),
        })
    }

    fn insert_delta_ancestors(
        &self,
        rel_path: &str,
        base_entries: &mut BTreeMap<String, SnapshotObject>,
        cand_entries: &mut BTreeMap<String, SnapshotObject>,
    ) -> Result<(), RuntimeError> {
        let mut cur = rel_path;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            let dir_obj = SnapshotObject::new_dir(parent.to_owned())?;
            if self.backing.index().contains_key(parent)
                && !matches!(self.staged.get(parent), Some(StagedEntry::Deleted))
            {
                base_entries
                    .entry(parent.to_owned())
                    .or_insert_with(|| dir_obj.clone());
                cand_entries.entry(parent.to_owned()).or_insert(dir_obj);
            } else {
                cand_entries.entry(parent.to_owned()).or_insert(dir_obj);
            }
            cur = parent;
        }
        Ok(())
    }

    pub fn create_entry(
        &mut self,
        parent_path: &str,
        name: &str,
        directory: bool,
        mode: u32,
    ) -> Result<String, VfsFault> {
        if self.frozen {
            return Err(VfsFault::ReadOnlyFs);
        }
        let target = join_and_authorize_editable(self, parent_path, name)?;
        self.verify_parent_dir_exists(parent_path)?;
        if self.resolve_entry_kind(&target).is_some() {
            return Err(VfsFault::Exists);
        }
        self.check_event_and_entry_budget(1, 0)?;
        let obj = if directory {
            SnapshotObject::new_dir(target.clone()).map_err(|_| VfsFault::Invalid)?
        } else {
            SnapshotObject::new_file(target.clone(), mode, Vec::new())
                .map_err(|_| VfsFault::Invalid)?
        };
        self.pinned_bases.entry(target.clone()).or_insert(None);
        self.staged
            .insert(target.clone(), StagedEntry::Present(obj));
        self.events_recorded += 1;
        Ok(target)
    }

    pub fn write_at(&mut self, rel_path: &str, offset: u64, data: &[u8]) -> Result<u64, VfsFault> {
        if self.frozen {
            return Err(VfsFault::Frozen);
        }
        self.require_editable_path(rel_path)?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(VfsFault::NoSpace)?;
        if end > self.budgets.max_file_bytes {
            return Err(VfsFault::NoSpace);
        }
        let (mode, mut buf, prev_staged_bytes, entry_delta) =
            self.load_for_file_mutation(rel_path, end, true)?;
        let new_len = (buf.len() as u64).max(end);
        let next_bytes_delta = (new_len as i64) - (prev_staged_bytes as i64);
        self.check_event_and_entry_budget(entry_delta, next_bytes_delta)?;

        if new_len as usize > buf.len() {
            buf.resize(new_len as usize, 0);
        }
        if !data.is_empty() {
            let start = offset as usize;
            buf[start..start + data.len()].copy_from_slice(data);
        }
        let updated = SnapshotObject::new_file(rel_path.to_owned(), mode, buf)
            .map_err(|_| VfsFault::NoSpace)?;
        self.staged
            .insert(rel_path.to_owned(), StagedEntry::Present(updated));
        self.staged_bytes = apply_byte_delta(self.staged_bytes, next_bytes_delta);
        self.events_recorded += 1;
        Ok(new_len)
    }

    pub fn truncate(&mut self, rel_path: &str, size: u64) -> Result<u64, VfsFault> {
        if self.frozen {
            return Err(VfsFault::Frozen);
        }
        self.require_editable_path(rel_path)?;
        if size > self.budgets.max_file_bytes {
            return Err(VfsFault::NoSpace);
        }
        let (mode, mut buf, prev_staged_bytes, entry_delta) =
            self.load_for_file_mutation(rel_path, size, size > 0)?;
        let next_bytes_delta = (size as i64) - (prev_staged_bytes as i64);
        self.check_event_and_entry_budget(entry_delta, next_bytes_delta)?;

        buf.resize(size as usize, 0);
        let updated = SnapshotObject::new_file(rel_path.to_owned(), mode, buf)
            .map_err(|_| VfsFault::NoSpace)?;
        self.staged
            .insert(rel_path.to_owned(), StagedEntry::Present(updated));
        self.staged_bytes = apply_byte_delta(self.staged_bytes, next_bytes_delta);
        self.events_recorded += 1;
        Ok(size)
    }

    pub fn chmod_file(&mut self, rel_path: &str, mode: u32) -> Result<u64, VfsFault> {
        if self.frozen {
            return Err(VfsFault::Frozen);
        }
        self.require_editable_path(rel_path)?;
        if self.resolve_entry_kind(rel_path) == Some(SnapshotEntryKind::Dir) {
            return Ok(0);
        }
        let (_, buf, prev_staged_bytes, entry_delta) =
            self.load_for_file_mutation(rel_path, 0, true)?;
        let size = buf.len() as u64;
        let next_bytes_delta = (size as i64) - (prev_staged_bytes as i64);
        self.check_event_and_entry_budget(entry_delta, next_bytes_delta)?;

        let updated = SnapshotObject::new_file(rel_path.to_owned(), mode, buf)
            .map_err(|_| VfsFault::Invalid)?;
        self.staged
            .insert(rel_path.to_owned(), StagedEntry::Present(updated));
        self.staged_bytes = apply_byte_delta(self.staged_bytes, next_bytes_delta);
        self.events_recorded += 1;
        Ok(size)
    }

    pub fn remove_entry(
        &mut self,
        parent_path: &str,
        name: &str,
        expect_dir: bool,
    ) -> Result<String, VfsFault> {
        if self.frozen {
            return Err(VfsFault::ReadOnlyFs);
        }
        let target = join_and_authorize_editable(self, parent_path, name)?;
        let kind = self.resolve_entry_kind(&target).ok_or(VfsFault::Missing)?;
        let is_dir = kind == SnapshotEntryKind::Dir;
        if expect_dir && !is_dir {
            return Err(VfsFault::NotDirectory);
        }
        if !expect_dir && is_dir {
            return Err(VfsFault::IsDirectory);
        }
        if is_dir && self.has_descendants(&target) {
            return Err(VfsFault::NonEmpty);
        }
        let prev_staged_bytes = match self.staged.get(&target) {
            Some(StagedEntry::Present(obj)) => obj.content().len() as i64,
            _ => 0,
        };
        let entry_delta = if self.delta_mode {
            if matches!(self.staged.get(&target), Some(StagedEntry::Present(_))) {
                -1
            } else {
                0
            }
        } else {
            -1
        };
        self.check_event_and_entry_budget(entry_delta, -prev_staged_bytes)?;
        self.pin_base_entry_if_needed(&target, kind)?;
        self.staged.insert(target.clone(), StagedEntry::Deleted);
        self.staged_bytes = apply_byte_delta(self.staged_bytes, -prev_staged_bytes);
        self.events_recorded += 1;
        Ok(target)
    }

    pub fn rename_entry(
        &mut self,
        from_parent: &str,
        from_name: &str,
        to_parent: &str,
        to_name: &str,
        no_replace: bool,
    ) -> Result<(String, String), VfsFault> {
        if self.frozen {
            return Err(VfsFault::ReadOnlyFs);
        }
        self.verify_parent_dir_exists(from_parent)?;
        self.verify_parent_dir_exists(to_parent)?;
        let src_path = join_and_authorize_editable(self, from_parent, from_name)?;
        let dst_path = join_and_authorize_editable(self, to_parent, to_name)?;
        if src_path == dst_path {
            return Ok((src_path, dst_path));
        }
        let dst_kind = self.validate_rename_endpoints(&src_path, &dst_path, no_replace)?;
        let (src_mode, src_bytes, src_prev_staged, _) =
            self.load_for_file_mutation(&src_path, 0, true)?;
        let (entry_delta, byte_delta) = self.compute_rename_deltas(
            &src_path,
            &dst_path,
            dst_kind.is_some(),
            src_bytes.len(),
            src_prev_staged,
        );
        self.check_event_and_entry_budget(entry_delta, byte_delta)?;
        if let Some(dk) = dst_kind {
            self.pin_base_entry_if_needed(&dst_path, dk)?;
        } else {
            self.pinned_bases.entry(dst_path.clone()).or_insert(None);
        }
        let moved = SnapshotObject::new_file(dst_path.clone(), src_mode, src_bytes)
            .map_err(|_| VfsFault::Invalid)?;
        self.staged.insert(src_path.clone(), StagedEntry::Deleted);
        self.staged
            .insert(dst_path.clone(), StagedEntry::Present(moved));
        self.staged_bytes = apply_byte_delta(self.staged_bytes, byte_delta);
        self.events_recorded += 1;
        Ok((src_path, dst_path))
    }

    fn validate_rename_endpoints(
        &self,
        src_path: &str,
        dst_path: &str,
        no_replace: bool,
    ) -> Result<Option<SnapshotEntryKind>, VfsFault> {
        let src_kind = self.resolve_entry_kind(src_path).ok_or(VfsFault::Missing)?;
        if src_kind != SnapshotEntryKind::File {
            return Err(VfsFault::IsDirectory);
        }
        let dst_kind = self.resolve_entry_kind(dst_path);
        if let Some(dk) = dst_kind {
            if no_replace {
                return Err(VfsFault::Exists);
            }
            if dk != SnapshotEntryKind::File {
                return Err(VfsFault::IsDirectory);
            }
        }
        Ok(dst_kind)
    }

    fn compute_rename_deltas(
        &self,
        src_path: &str,
        dst_path: &str,
        replacing: bool,
        src_len: usize,
        src_prev_staged: u64,
    ) -> (i64, i64) {
        let dst_prev_staged = match self.staged.get(dst_path) {
            Some(StagedEntry::Present(obj)) => obj.content().len() as u64,
            _ => 0,
        };
        let byte_delta = (src_len as i64) - (src_prev_staged as i64) - (dst_prev_staged as i64);
        let entry_delta = if !self.delta_mode {
            if replacing { -1 } else { 0 }
        } else {
            let had_src = matches!(self.staged.get(src_path), Some(StagedEntry::Present(_)));
            let had_dst =
                replacing && matches!(self.staged.get(dst_path), Some(StagedEntry::Present(_)));
            1i64 - i64::from(had_src) - i64::from(had_dst)
        };
        (entry_delta, byte_delta)
    }

    /// Load `(mode, bytes, previously_staged_bytes, entry_delta)` for mutating a file, pinning its
    /// host SHA-512 and pre-edit content lazily if it is still unmodified in `self.backing`.
    fn load_for_file_mutation(
        &mut self,
        rel_path: &str,
        target_size: u64,
        load_bytes: bool,
    ) -> Result<(u32, Vec<u8>, u64, i64), VfsFault> {
        match self.staged.get(rel_path) {
            Some(StagedEntry::Present(obj)) => {
                if obj.kind() != SnapshotEntryKind::File {
                    return Err(VfsFault::IsDirectory);
                }
                let prev = obj.content().len() as u64;
                let buf = if load_bytes {
                    obj.content().to_vec()
                } else {
                    Vec::new()
                };
                Ok((obj.mode(), buf, prev, 0))
            }
            Some(StagedEntry::Deleted) => Err(VfsFault::Stale),
            None => self.promote_backing_file_for_mutation(rel_path, target_size, load_bytes),
        }
    }

    fn promote_backing_file_for_mutation(
        &mut self,
        rel_path: &str,
        target_size: u64,
        load_bytes: bool,
    ) -> Result<(u32, Vec<u8>, u64, i64), VfsFault> {
        let meta = self
            .backing
            .index()
            .get(rel_path)
            .ok_or(VfsFault::Stale)?
            .clone();
        if meta.kind != SnapshotEntryKind::File {
            return Err(VfsFault::IsDirectory);
        }
        if meta.size > self.budgets.max_file_bytes || target_size > self.budgets.max_file_bytes {
            return Err(VfsFault::NoSpace);
        }
        let next_len = if load_bytes {
            meta.size.max(target_size)
        } else {
            target_size
        };
        let entry_delta = i64::from(self.delta_mode);
        self.check_event_and_entry_budget(entry_delta, next_len as i64)?;
        let sha = self
            .backing
            .base_sha512(rel_path)
            .map_err(fault_from_backing_err)?;
        let orig_bytes = self
            .backing
            .read_full_bounded(rel_path, self.budgets.max_file_bytes)
            .map_err(fault_from_backing_err)?;
        if orig_bytes.len() as u64 != meta.size {
            return Err(VfsFault::Stale);
        }
        self.pinned_base_hashes
            .entry(rel_path.to_owned())
            .or_insert(sha);
        let base_obj = SnapshotObject::new_file(rel_path.to_owned(), meta.mode, orig_bytes.clone())
            .map_err(|_| VfsFault::NoSpace)?;
        self.pinned_bases
            .entry(rel_path.to_owned())
            .or_insert(Some(base_obj));
        let prev_accounted = if self.delta_mode { 0 } else { meta.size };
        Ok((
            meta.mode,
            if load_bytes { orig_bytes } else { Vec::new() },
            prev_accounted,
            entry_delta,
        ))
    }

    fn pin_base_entry_if_needed(
        &mut self,
        rel_path: &str,
        kind: SnapshotEntryKind,
    ) -> Result<(), VfsFault> {
        if self.pinned_bases.contains_key(rel_path) {
            return Ok(());
        }
        let Some(meta) = self.backing.index().get(rel_path).cloned() else {
            self.pinned_bases.insert(rel_path.to_owned(), None);
            return Ok(());
        };
        match kind {
            SnapshotEntryKind::Dir => {
                let dir =
                    SnapshotObject::new_dir(rel_path.to_owned()).map_err(|_| VfsFault::Invalid)?;
                self.pinned_bases.insert(rel_path.to_owned(), Some(dir));
            }
            SnapshotEntryKind::File => {
                let sha = self
                    .backing
                    .base_sha512(rel_path)
                    .map_err(fault_from_backing_err)?;
                self.pinned_base_hashes.insert(rel_path.to_owned(), sha);
                let orig_bytes = self
                    .backing
                    .read_full_bounded(rel_path, self.budgets.max_file_bytes)
                    .map_err(fault_from_backing_err)?;
                let obj = SnapshotObject::new_file(rel_path.to_owned(), meta.mode, orig_bytes)
                    .map_err(|_| VfsFault::NoSpace)?;
                self.pinned_bases.insert(rel_path.to_owned(), Some(obj));
            }
        }
        Ok(())
    }

    fn resolve_entry_kind(&self, rel_path: &str) -> Option<SnapshotEntryKind> {
        match self.staged.get(rel_path) {
            Some(StagedEntry::Present(obj)) => Some(obj.kind()),
            Some(StagedEntry::Deleted) => None,
            None => {
                if self.synthetic_dirs.contains(rel_path) {
                    return Some(SnapshotEntryKind::Dir);
                }
                if !self.is_primary_authorized(rel_path) {
                    return None;
                }
                self.backing.index().get(rel_path).map(|m| m.kind)
            }
        }
    }

    fn verify_parent_dir_exists(&self, parent_path: &str) -> Result<(), VfsFault> {
        if parent_path.is_empty() {
            return Ok(());
        }
        match self.resolve_entry_kind(parent_path) {
            Some(SnapshotEntryKind::Dir) => Ok(()),
            Some(SnapshotEntryKind::File) => Err(VfsFault::NotDirectory),
            None => Err(VfsFault::Missing),
        }
    }

    fn has_descendants(&self, dir_path: &str) -> bool {
        let prefix = format!("{dir_path}/");
        for (k, v) in self.staged.range(prefix.clone()..) {
            if !k.starts_with(&prefix) {
                break;
            }
            if matches!(v, StagedEntry::Present(_)) {
                return true;
            }
        }
        for (k, _) in self.backing.index().range(prefix.clone()..) {
            if !k.starts_with(&prefix) {
                break;
            }
            if self.is_primary_authorized(k)
                && !matches!(self.staged.get(k), Some(StagedEntry::Deleted))
            {
                return true;
            }
        }
        false
    }

    fn is_primary_authorized(&self, rel_path: &str) -> bool {
        is_authorized(&self.primary_include, &self.primary_excludes, rel_path)
    }

    fn require_editable_path(&self, rel_path: &str) -> Result<(), VfsFault> {
        if !self.is_primary_authorized(rel_path) {
            return Err(VfsFault::Denied);
        }
        Ok(())
    }

    fn current_accounted_entries(&self) -> usize {
        if self.delta_mode {
            self.staged
                .values()
                .filter(|e| matches!(e, StagedEntry::Present(_)))
                .count()
        } else {
            let mut count = self.base_entry_count as i64;
            for (path, entry) in &self.staged {
                let in_base = self.synthetic_dirs.contains(path)
                    || (self.is_primary_authorized(path)
                        && self.backing.index().contains_key(path));
                match (in_base, entry) {
                    (false, StagedEntry::Present(_)) => count += 1,
                    (true, StagedEntry::Deleted) => count -= 1,
                    _ => {}
                }
            }
            count.max(0) as usize
        }
    }

    fn current_accounted_bytes(&self) -> u64 {
        if self.delta_mode {
            self.staged_bytes
        } else {
            let mut total = self.base_total_bytes as i128;
            for (path, entry) in &self.staged {
                let base_sz = if self.is_primary_authorized(path) {
                    self.backing
                        .index()
                        .get(path)
                        .filter(|m| m.kind == SnapshotEntryKind::File)
                        .map_or(0, |m| m.size) as i128
                } else {
                    0
                };
                match entry {
                    StagedEntry::Present(obj) => {
                        total += (obj.content().len() as i128) - base_sz;
                    }
                    StagedEntry::Deleted => {
                        total -= base_sz;
                    }
                }
            }
            total.max(0) as u64
        }
    }

    fn check_event_and_entry_budget(
        &self,
        entry_delta: i64,
        byte_delta: i64,
    ) -> Result<(), VfsFault> {
        if self.events_recorded >= self.budgets.max_events {
            return Err(VfsFault::NoSpace);
        }
        let next_entries = (self.current_accounted_entries() as i64)
            .checked_add(entry_delta)
            .ok_or(VfsFault::NoSpace)?;
        if next_entries < 0 || (next_entries as usize) > self.budgets.max_entries {
            return Err(VfsFault::NoSpace);
        }
        let next_bytes = (self.current_accounted_bytes() as i128) + (byte_delta as i128);
        if next_bytes < 0 || (next_bytes as u64) > self.budgets.max_total_bytes {
            return Err(VfsFault::NoSpace);
        }
        Ok(())
    }
}

pub(crate) fn fault_from_backing_err(err: BackingReadError) -> VfsFault {
    match err {
        BackingReadError::Missing => VfsFault::Missing,
        BackingReadError::Denied => VfsFault::Denied,
        BackingReadError::Stale => VfsFault::Stale,
        BackingReadError::IsDirectory => VfsFault::IsDirectory,
        BackingReadError::TooLarge => VfsFault::NoSpace,
        BackingReadError::Io(_) => VfsFault::ExecutionFailed,
    }
}

fn is_authorized(include: &ResourceScope, excludes: &[ResourceScope], rel_path: &str) -> bool {
    ResourceScope::parse_fs(MatchMode::Exact, rel_path)
        .map(|s| carve_out_rule_matches(include, excludes, &s))
        .unwrap_or(false)
}

fn collect_editable_root_dirs(
    include: &ResourceScope,
    backing_index: &BTreeMap<String, capgate_runtime::local_session::BackingEntryMeta>,
    synthetic_dirs: &mut BTreeSet<String>,
) {
    let root = include.path_str();
    if root.is_empty() {
        return;
    }
    let mut prefix = String::new();
    let segments: Vec<&str> = root.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        let is_last = idx + 1 == segments.len();
        if (!is_last || include.match_mode() == MatchMode::PrefixSubtree)
            && !backing_index.contains_key(&prefix)
        {
            synthetic_dirs.insert(prefix.clone());
        }
    }
}

fn insert_ancestor_dir_objs(
    rel_path: &str,
    entries: &mut BTreeMap<String, SnapshotObject>,
) -> Result<(), RuntimeError> {
    let mut cur = rel_path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if !entries.contains_key(parent) {
            entries.insert(
                parent.to_owned(),
                SnapshotObject::new_dir(parent.to_owned())?,
            );
        }
        cur = parent;
    }
    Ok(())
}

fn join_and_authorize_editable(
    overlay: &PrivateReviewOverlay,
    parent_path: &str,
    name: &str,
) -> Result<String, VfsFault> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.len() > 255 {
        return Err(VfsFault::Invalid);
    }
    let joined = if parent_path.is_empty() {
        name.to_owned()
    } else {
        format!("{parent_path}/{name}")
    };
    let exact =
        ResourceScope::parse_fs(MatchMode::Exact, &joined).map_err(|_| VfsFault::Invalid)?;
    if !carve_out_rule_matches(&overlay.primary_include, &overlay.primary_excludes, &exact) {
        return Err(VfsFault::Denied);
    }
    Ok(joined)
}

fn apply_byte_delta(cur: u64, delta: i64) -> u64 {
    if delta >= 0 {
        cur.saturating_add(delta as u64)
    } else {
        cur.saturating_sub(delta.unsigned_abs())
    }
}
