//! Bounded transactional private copy-on-write staging overlay for `Enforced` `--changes review`
//! sessions (`Spec 0007 §3`, `Spec 0026 §3.3.2`).
//!
//! Enforces event, entry, per-file, and total byte budgets (`ENOSPC` without mutating prior staged
//! state), supports POSIX atomic editor saves (`create` -> `write` -> `fsync` -> `close` ->
//! same-directory `rename`) and deletion tombstones, and atomically flips to read-only/frozen on
//! `capgate session freeze`.

use super::types::{OverlayBudgets, VfsFault};
use capgate_protocol::{MatchMode, ResourceScope, carve_out_rule_matches};
use capgate_runtime::{
    RuntimeError,
    local_session::{SnapshotEntryKind, SnapshotObject, WorkspaceTreeSnapshot},
};
use std::collections::BTreeMap;

pub(crate) struct PrivateReviewOverlay {
    primary_include: ResourceScope,
    primary_excludes: Vec<ResourceScope>,
    entries: BTreeMap<String, SnapshotObject>,
    total_bytes: u64,
    events_recorded: usize,
    budgets: OverlayBudgets,
    frozen: bool,
    generation: u64,
}

impl PrivateReviewOverlay {
    pub fn from_base_projection(
        base_snapshot: &WorkspaceTreeSnapshot,
        primary_include: ResourceScope,
        primary_excludes: Vec<ResourceScope>,
        budgets: OverlayBudgets,
    ) -> Result<Self, String> {
        let projected = base_snapshot.project_authorized(&primary_include, &primary_excludes);
        let mut entries = projected.entries().clone();
        ensure_editable_root_dirs(&primary_include, &mut entries)?;
        let total_bytes: u64 = entries.values().map(|o| o.content().len() as u64).sum();
        if entries.len() > budgets.max_entries || total_bytes > budgets.max_total_bytes {
            return Err("initial projected workspace exceeds private overlay budgets".into());
        }
        Ok(Self {
            primary_include,
            primary_excludes,
            entries,
            total_bytes,
            events_recorded: 0,
            budgets,
            frozen: false,
            generation: 1,
        })
    }

    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    #[cfg(any(target_os = "linux", test))]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub fn entries(&self) -> &BTreeMap<String, SnapshotObject> {
        &self.entries
    }

    pub fn get(&self, rel_path: &str) -> Option<&SnapshotObject> {
        self.entries.get(rel_path)
    }

    pub fn freeze(&mut self) -> Result<WorkspaceTreeSnapshot, RuntimeError> {
        self.frozen = true;
        self.generation = self.generation.saturating_add(1);
        self.export_snapshot()
    }

    pub fn export_snapshot(&self) -> Result<WorkspaceTreeSnapshot, RuntimeError> {
        WorkspaceTreeSnapshot::from_entries_checked(self.entries.clone())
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
        if self.entries.contains_key(&target) {
            return Err(VfsFault::Exists);
        }
        self.check_event_and_entry_budget(1, 0)?;
        let obj = if directory {
            SnapshotObject::new_dir(target.clone()).map_err(|_| VfsFault::Invalid)?
        } else {
            SnapshotObject::new_file(target.clone(), mode, Vec::new())
                .map_err(|_| VfsFault::Invalid)?
        };
        self.entries.insert(target.clone(), obj);
        self.events_recorded += 1;
        Ok(target)
    }

    pub fn write_at(&mut self, rel_path: &str, offset: u64, data: &[u8]) -> Result<u64, VfsFault> {
        if self.frozen {
            return Err(VfsFault::Frozen);
        }
        self.require_editable_path(rel_path)?;
        let existing = self.entries.get(rel_path).ok_or(VfsFault::Stale)?;
        if existing.kind() != SnapshotEntryKind::File {
            return Err(VfsFault::IsDirectory);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(VfsFault::NoSpace)?;
        if end > self.budgets.max_file_bytes {
            return Err(VfsFault::NoSpace);
        }
        let old_len = existing.content().len() as u64;
        let new_len = old_len.max(end);
        let added = new_len.saturating_sub(old_len);
        self.check_event_and_entry_budget(0, added as i64)?;

        let mut buf = existing.content().to_vec();
        if new_len as usize > buf.len() {
            buf.resize(new_len as usize, 0);
        }
        if !data.is_empty() {
            let start = offset as usize;
            buf[start..start + data.len()].copy_from_slice(data);
        }
        let updated = SnapshotObject::new_file(rel_path.to_owned(), existing.mode(), buf)
            .map_err(|_| VfsFault::NoSpace)?;
        self.entries.insert(rel_path.to_owned(), updated);
        self.total_bytes = self.total_bytes.saturating_add(added);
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
        let existing = self.entries.get(rel_path).ok_or(VfsFault::Stale)?;
        if existing.kind() != SnapshotEntryKind::File {
            return Err(VfsFault::IsDirectory);
        }
        let old_len = existing.content().len() as u64;
        let delta = (size as i64) - (old_len as i64);
        self.check_event_and_entry_budget(0, delta)?;

        let mut buf = existing.content().to_vec();
        buf.resize(size as usize, 0);
        let updated = SnapshotObject::new_file(rel_path.to_owned(), existing.mode(), buf)
            .map_err(|_| VfsFault::NoSpace)?;
        self.entries.insert(rel_path.to_owned(), updated);
        self.total_bytes = apply_byte_delta(self.total_bytes, delta);
        self.events_recorded += 1;
        Ok(size)
    }

    pub fn chmod_file(&mut self, rel_path: &str, mode: u32) -> Result<u64, VfsFault> {
        if self.frozen {
            return Err(VfsFault::Frozen);
        }
        self.require_editable_path(rel_path)?;
        let existing = self.entries.get(rel_path).ok_or(VfsFault::Stale)?;
        if existing.kind() == SnapshotEntryKind::Dir {
            return Ok(0);
        }
        self.check_event_and_entry_budget(0, 0)?;
        let size = existing.content().len() as u64;
        let updated =
            SnapshotObject::new_file(rel_path.to_owned(), mode, existing.content().to_vec())
                .map_err(|_| VfsFault::Invalid)?;
        self.entries.insert(rel_path.to_owned(), updated);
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
        let existing = self.entries.get(&target).ok_or(VfsFault::Missing)?;
        let is_dir = existing.kind() == SnapshotEntryKind::Dir;
        if expect_dir && !is_dir {
            return Err(VfsFault::NotDirectory);
        }
        if !expect_dir && is_dir {
            return Err(VfsFault::IsDirectory);
        }
        if is_dir && self.has_descendants(&target) {
            return Err(VfsFault::NonEmpty);
        }
        let removed_bytes = existing.content().len() as i64;
        self.check_event_and_entry_budget(-1, -removed_bytes)?;
        self.entries.remove(&target);
        self.total_bytes = apply_byte_delta(self.total_bytes, -removed_bytes);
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
        let src_obj = self
            .entries
            .get(&src_path)
            .ok_or(VfsFault::Missing)?
            .clone();
        if src_obj.kind() != SnapshotEntryKind::File {
            return Err(VfsFault::IsDirectory);
        }
        let mut entry_delta = 0i64;
        let mut byte_delta = 0i64;
        if let Some(dst_obj) = self.entries.get(&dst_path) {
            if no_replace {
                return Err(VfsFault::Exists);
            }
            if dst_obj.kind() != SnapshotEntryKind::File {
                return Err(VfsFault::IsDirectory);
            }
            entry_delta = -1;
            byte_delta = -(dst_obj.content().len() as i64);
        }
        self.check_event_and_entry_budget(entry_delta, byte_delta)?;
        let moved =
            SnapshotObject::new_file(dst_path.clone(), src_obj.mode(), src_obj.content().to_vec())
                .map_err(|_| VfsFault::Invalid)?;
        self.entries.remove(&src_path);
        self.entries.insert(dst_path.clone(), moved);
        self.total_bytes = apply_byte_delta(self.total_bytes, byte_delta);
        self.events_recorded += 1;
        Ok((src_path, dst_path))
    }

    fn verify_parent_dir_exists(&self, parent_path: &str) -> Result<(), VfsFault> {
        if parent_path.is_empty() {
            return Ok(());
        }
        match self.entries.get(parent_path) {
            Some(obj) if obj.kind() == SnapshotEntryKind::Dir => Ok(()),
            Some(_) => Err(VfsFault::NotDirectory),
            None => Err(VfsFault::Missing),
        }
    }

    fn has_descendants(&self, dir_path: &str) -> bool {
        let prefix = format!("{dir_path}/");
        self.entries.keys().any(|k| k.starts_with(&prefix))
    }

    fn require_editable_path(&self, rel_path: &str) -> Result<(), VfsFault> {
        let exact =
            ResourceScope::parse_fs(MatchMode::Exact, rel_path).map_err(|_| VfsFault::Denied)?;
        if !carve_out_rule_matches(&self.primary_include, &self.primary_excludes, &exact) {
            return Err(VfsFault::Denied);
        }
        Ok(())
    }

    fn check_event_and_entry_budget(
        &self,
        entry_delta: i64,
        byte_delta: i64,
    ) -> Result<(), VfsFault> {
        if self.events_recorded >= self.budgets.max_events {
            return Err(VfsFault::NoSpace);
        }
        let next_entries = (self.entries.len() as i64)
            .checked_add(entry_delta)
            .ok_or(VfsFault::NoSpace)?;
        if next_entries < 0 || (next_entries as usize) > self.budgets.max_entries {
            return Err(VfsFault::NoSpace);
        }
        let next_bytes = (self.total_bytes as i128) + (byte_delta as i128);
        if next_bytes < 0 || (next_bytes as u64) > self.budgets.max_total_bytes {
            return Err(VfsFault::NoSpace);
        }
        Ok(())
    }
}

fn ensure_editable_root_dirs(
    include: &ResourceScope,
    entries: &mut BTreeMap<String, SnapshotObject>,
) -> Result<(), String> {
    let root = include.path_str();
    if root.is_empty() {
        return Ok(());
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
            && !entries.contains_key(&prefix)
        {
            let d = SnapshotObject::new_dir(prefix.clone()).map_err(|e| e.to_string())?;
            entries.insert(prefix.clone(), d);
        }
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
