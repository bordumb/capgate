//! Immutable `FrozenCandidateManifest`, escaped diff rendering, and independent 1-for-1 diff
//! completeness verification (`Spec 0007 §4`, `Spec 0023 §3.1.3`).

use super::snapshot::{
    MAX_SNAPSHOT_ENTRIES, SnapshotEntryKind, SnapshotObject, WorkspaceTreeSnapshot,
};
use crate::RuntimeError;
use capgate_protocol::{MatchMode, ObjectId, Reader, ResourceScope, Writer, to_hex};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};

const MANIFEST_MAGIC: &[u8; 4] = b"CGFM";
const MANIFEST_VERSION: u16 = 1;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateChangeOp {
    Added = 1,
    Modified = 2,
    Deleted = 3,
}

impl CandidateChangeOp {
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Added),
            2 => Some(Self::Modified),
            3 => Some(Self::Deleted),
            _ => None,
        }
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::Added => "A",
            Self::Modified => "M",
            Self::Deleted => "D",
        }
    }

    pub const fn hunk_word(self) -> &'static str {
        match self {
            Self::Added => "add",
            Self::Modified => "modify",
            Self::Deleted => "delete",
        }
    }

    fn from_hunk_word(word: &str) -> Option<Self> {
        match word {
            "add" => Some(Self::Added),
            "modify" => Some(Self::Modified),
            "delete" => Some(Self::Deleted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateChangeEntry {
    path: String,
    op: CandidateChangeOp,
    entry_kind: SnapshotEntryKind,
    old_len: u64,
    new_len: u64,
    old_mode: u32,
    new_mode: u32,
    old_sha512: [u8; 64],
    new_sha512: [u8; 64],
}

impl CandidateChangeEntry {
    pub fn path(&self) -> &str {
        &self.path
    }
    pub const fn op(&self) -> CandidateChangeOp {
        self.op
    }
    pub const fn entry_kind(&self) -> SnapshotEntryKind {
        self.entry_kind
    }
    pub const fn old_len(&self) -> u64 {
        self.old_len
    }
    pub const fn new_len(&self) -> u64 {
        self.new_len
    }
    pub const fn old_mode(&self) -> u32 {
        self.old_mode
    }
    pub const fn new_mode(&self) -> u32 {
        self.new_mode
    }
    pub const fn old_sha512(&self) -> &[u8; 64] {
        &self.old_sha512
    }
    pub const fn new_sha512(&self) -> &[u8; 64] {
        &self.new_sha512
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenCandidateManifest {
    review_id: ObjectId,
    session_id: ObjectId,
    base_revision: u64,
    base_sha512: [u8; 64],
    candidate_sha512: [u8; 64],
    changed_bytes: u64,
    changes: Vec<CandidateChangeEntry>,
}

impl FrozenCandidateManifest {
    pub fn build(
        review_id: ObjectId,
        session_id: ObjectId,
        base_revision: u64,
        base: &WorkspaceTreeSnapshot,
        base_raw: &[u8],
        candidate: &WorkspaceTreeSnapshot,
        candidate_raw: &[u8],
    ) -> Result<Self, RuntimeError> {
        let base_sha512: [u8; 64] = Sha512::digest(base_raw).into();
        let candidate_sha512: [u8; 64] = Sha512::digest(candidate_raw).into();
        let all_paths: BTreeSet<&String> = base
            .entries()
            .keys()
            .chain(candidate.entries().keys())
            .collect();
        let mut changes = Vec::new();
        let mut changed_bytes = 0u64;
        for path in all_paths {
            if let Some(entry) = diff_single_path(
                path,
                base.entries().get(path),
                candidate.entries().get(path),
            ) {
                let delta = entry.new_len.max(entry.old_len);
                changed_bytes = changed_bytes.saturating_add(delta);
                changes.push(entry);
            }
        }
        Ok(Self {
            review_id,
            session_id,
            base_revision,
            base_sha512,
            candidate_sha512,
            changed_bytes,
            changes,
        })
    }

    pub const fn review_id(&self) -> ObjectId {
        self.review_id
    }
    pub const fn session_id(&self) -> ObjectId {
        self.session_id
    }
    pub const fn base_revision(&self) -> u64 {
        self.base_revision
    }
    pub const fn base_sha512(&self) -> &[u8; 64] {
        &self.base_sha512
    }
    pub const fn candidate_sha512(&self) -> &[u8; 64] {
        &self.candidate_sha512
    }
    pub const fn changed_bytes(&self) -> u64 {
        self.changed_bytes
    }
    pub fn changes(&self) -> &[CandidateChangeEntry] {
        &self.changes
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(MANIFEST_MAGIC);
        w.write_u16(MANIFEST_VERSION);
        w.write_bytes(self.review_id.as_bytes());
        w.write_bytes(self.session_id.as_bytes());
        w.write_u64(self.base_revision);
        w.write_bytes(&self.base_sha512);
        w.write_bytes(&self.candidate_sha512);
        w.write_u64(self.changed_bytes);
        w.write_u32(self.changes.len() as u32);
        for c in &self.changes {
            w.write_blob(c.path.as_bytes());
            w.write_u8(c.op as u8);
            w.write_u8(c.entry_kind as u8);
            w.write_u64(c.old_len);
            w.write_u64(c.new_len);
            w.write_u32(c.old_mode);
            w.write_u32(c.new_mode);
            w.write_bytes(&c.old_sha512);
            w.write_bytes(&c.new_sha512);
        }
        w.into_bytes()
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, RuntimeError> {
        let mut r = Reader::new(raw);
        if r.read_exact(4)? != MANIFEST_MAGIC || r.read_u16()? != MANIFEST_VERSION {
            return Err(RuntimeError::Filesystem(
                "invalid frozen candidate manifest header".into(),
            ));
        }
        let review_id = ObjectId::from_bytes(r.read_array::<16>()?)?;
        let session_id = ObjectId::from_bytes(r.read_array::<16>()?)?;
        let base_revision = r.read_u64()?;
        let base_sha512 = r.read_array::<64>()?;
        let candidate_sha512 = r.read_array::<64>()?;
        let changed_bytes = r.read_u64()?;
        let count = r.read_u32()? as usize;
        if count > MAX_SNAPSHOT_ENTRIES * 2 {
            return Err(RuntimeError::Filesystem(
                "frozen manifest change count out of bounds".into(),
            ));
        }
        let changes = decode_change_entries(&mut r, count)?;
        r.finish()?;
        Ok(Self {
            review_id,
            session_id,
            base_revision,
            base_sha512,
            candidate_sha512,
            changed_bytes,
            changes,
        })
    }

    /// Render a deterministic escaped preview covering every changed path (`Spec 0007 §4`).
    pub fn render_escaped_diff(
        &self,
        base: &WorkspaceTreeSnapshot,
        candidate: &WorkspaceTreeSnapshot,
    ) -> String {
        let mut out = format!(
            "Review {} · base r{} · frozen\n",
            to_hex(self.review_id.as_bytes()),
            self.base_revision
        );
        let deletions = self
            .changes
            .iter()
            .filter(|c| c.op == CandidateChangeOp::Deleted)
            .count();
        for c in &self.changes {
            out.push_str(&format!("{}  {}\n", c.op.code(), c.path));
        }
        out.push_str(&format!(
            "{} paths · {} deletions · no changes published\n",
            self.changes.len(),
            deletions
        ));
        for c in &self.changes {
            append_change_hunk(
                &mut out,
                c,
                base.entries().get(&c.path),
                candidate.entries().get(&c.path),
            );
        }
        out
    }

    /// Independent two-phase 1-for-1 completeness check ensuring every changed path, operation,
    /// and mode transition in `self.changes` appears once in the summary header (before the divider)
    /// and once in the hunk section (after the divider) of `rendered` (`Spec 0023 §3.1.3`).
    pub fn verify_diff_completeness(&self, rendered: &str) -> Result<(), RuntimeError> {
        let (summary_ops, hunk_entries) = parse_two_phase_diff(rendered)?;
        if summary_ops.len() != self.changes.len() || hunk_entries.len() != self.changes.len() {
            return Err(RuntimeError::Filesystem(
                "rendered diff completeness check failed: path count mismatch".into(),
            ));
        }
        for c in &self.changes {
            let expected_hunk = (c.op, c.old_mode, c.new_mode);
            if summary_ops.get(c.path.as_str()) != Some(&c.op)
                || hunk_entries.get(c.path.as_str()) != Some(&expected_hunk)
            {
                return Err(RuntimeError::Filesystem(format!(
                    "rendered diff completeness check failed for path '{}'",
                    c.path
                )));
            }
        }
        Ok(())
    }
}

fn diff_single_path(
    path: &str,
    old_obj: Option<&SnapshotObject>,
    new_obj: Option<&SnapshotObject>,
) -> Option<CandidateChangeEntry> {
    match (old_obj, new_obj) {
        (None, Some(n)) => Some(CandidateChangeEntry {
            path: path.to_owned(),
            op: CandidateChangeOp::Added,
            entry_kind: n.kind(),
            old_len: 0,
            new_len: n.content().len() as u64,
            old_mode: 0,
            new_mode: n.mode(),
            old_sha512: [0u8; 64],
            new_sha512: n.content_sha512(),
        }),
        (Some(o), None) => Some(CandidateChangeEntry {
            path: path.to_owned(),
            op: CandidateChangeOp::Deleted,
            entry_kind: o.kind(),
            old_len: o.content().len() as u64,
            new_len: 0,
            old_mode: o.mode(),
            new_mode: 0,
            old_sha512: o.content_sha512(),
            new_sha512: [0u8; 64],
        }),
        (Some(o), Some(n)) if o != n => Some(CandidateChangeEntry {
            path: path.to_owned(),
            op: CandidateChangeOp::Modified,
            entry_kind: n.kind(),
            old_len: o.content().len() as u64,
            new_len: n.content().len() as u64,
            old_mode: o.mode(),
            new_mode: n.mode(),
            old_sha512: o.content_sha512(),
            new_sha512: n.content_sha512(),
        }),
        _ => None,
    }
}

fn decode_change_entries(
    r: &mut Reader<'_>,
    count: usize,
) -> Result<Vec<CandidateChangeEntry>, RuntimeError> {
    let mut out = Vec::with_capacity(count);
    let mut prev: Option<String> = None;
    for _ in 0..count {
        let p_raw = r.read_blob(capgate_protocol::MAX_SCOPE_LEN, "manifest.path")?;
        let path = core::str::from_utf8(p_raw)
            .map_err(|_| RuntimeError::Filesystem("non-UTF-8 manifest path".into()))?
            .to_owned();
        let _ = ResourceScope::parse_fs(MatchMode::Exact, &path)
            .map_err(|e| RuntimeError::Filesystem(format!("invalid manifest path: {e}")))?;
        if prev.as_ref().is_some_and(|p| &path <= p) {
            return Err(RuntimeError::Filesystem(
                "non-canonical manifest change order".into(),
            ));
        }
        let op = CandidateChangeOp::from_u8(r.read_u8()?)
            .ok_or_else(|| RuntimeError::Filesystem("invalid manifest change op".into()))?;
        let entry_kind = match r.read_u8()? {
            1 => SnapshotEntryKind::Dir,
            2 => SnapshotEntryKind::File,
            _ => {
                return Err(RuntimeError::Filesystem(
                    "invalid manifest entry kind".into(),
                ));
            }
        };
        let old_len = r.read_u64()?;
        let new_len = r.read_u64()?;
        let old_mode = r.read_u32()?;
        let new_mode = r.read_u32()?;
        let old_sha512 = r.read_array::<64>()?;
        let new_sha512 = r.read_array::<64>()?;
        prev = Some(path.clone());
        out.push(CandidateChangeEntry {
            path,
            op,
            entry_kind,
            old_len,
            new_len,
            old_mode,
            new_mode,
            old_sha512,
            new_sha512,
        });
    }
    Ok(out)
}

fn append_change_hunk(
    out: &mut String,
    c: &CandidateChangeEntry,
    old_obj: Option<&SnapshotObject>,
    new_obj: Option<&SnapshotObject>,
) {
    out.push_str(&format!(
        "@@ {} {} mode={:04o}->{:04o} @@\n",
        c.op.hunk_word(),
        c.path,
        c.old_mode,
        c.new_mode
    ));
    if let Some(o) = old_obj
        && o.kind() == SnapshotEntryKind::File
    {
        for line in format_escaped_lines(o.content()) {
            out.push_str(&format!("-{line}\n"));
        }
    }
    if let Some(n) = new_obj
        && n.kind() == SnapshotEntryKind::File
    {
        for line in format_escaped_lines(n.content()) {
            out.push_str(&format!("+{line}\n"));
        }
    }
}

fn format_escaped_lines(bytes: &[u8]) -> Vec<String> {
    let Ok(text) = core::str::from_utf8(bytes) else {
        return vec![format!(
            "[binary {} bytes sha512={}]",
            bytes.len(),
            to_hex(&Sha512::digest(bytes))
        )];
    };
    if text.is_empty() {
        return Vec::new();
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    body.split('\n').map(escape_control_chars).collect()
}

fn escape_control_chars(line: &str) -> String {
    let mut escaped = String::with_capacity(line.len());
    for ch in line.chars() {
        if ch.is_control() {
            for b in ch.to_string().as_bytes() {
                escaped.push_str(&format!("\\x{b:02x}"));
            }
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

type HunkMetaMap<'a> = BTreeMap<&'a str, (CandidateChangeOp, u32, u32)>;

fn parse_two_phase_diff(
    rendered: &str,
) -> Result<(BTreeMap<&str, CandidateChangeOp>, HunkMetaMap<'_>), RuntimeError> {
    let mut lines = rendered.lines();
    let Some(first) = lines.next() else {
        return Err(RuntimeError::Filesystem("empty rendered diff".into()));
    };
    if !first.starts_with("Review ") {
        return Err(RuntimeError::Filesystem(
            "missing Review header in diff".into(),
        ));
    }
    let mut summary_ops = BTreeMap::new();
    let mut saw_divider = false;
    for line in &mut lines {
        if line.ends_with(" · no changes published") {
            saw_divider = true;
            break;
        }
        let (op, path) = parse_summary_row(line)?;
        if summary_ops.insert(path, op).is_some() {
            return Err(RuntimeError::Filesystem(
                "duplicate path in diff summary".into(),
            ));
        }
    }
    if !saw_divider {
        return Err(RuntimeError::Filesystem(
            "missing summary divider in diff".into(),
        ));
    }
    let hunks = parse_hunk_section(lines)?;
    Ok((summary_ops, hunks))
}

fn parse_summary_row(line: &str) -> Result<(CandidateChangeOp, &str), RuntimeError> {
    for (prefix, op) in [
        ("A  ", CandidateChangeOp::Added),
        ("M  ", CandidateChangeOp::Modified),
        ("D  ", CandidateChangeOp::Deleted),
    ] {
        if let Some(path) = line.strip_prefix(prefix) {
            return Ok((op, path));
        }
    }
    Err(RuntimeError::Filesystem(
        "unexpected line in diff summary header".into(),
    ))
}

fn parse_hunk_section<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<HunkMetaMap<'a>, RuntimeError> {
    let mut hunks: HunkMetaMap<'a> = BTreeMap::new();
    let mut active_hunk = false;
    for line in lines {
        if let Some(inner) = line.strip_prefix("@@ ").and_then(|s| s.strip_suffix(" @@")) {
            let (op, path, old_m, new_m) = parse_hunk_header(inner)?;
            if hunks.insert(path, (op, old_m, new_m)).is_some() {
                return Err(RuntimeError::Filesystem(
                    "duplicate hunk section in diff".into(),
                ));
            }
            active_hunk = true;
            continue;
        }
        if !active_hunk || (!line.starts_with('+') && !line.starts_with('-')) {
            return Err(RuntimeError::Filesystem(
                "unprefixed or stray line in diff hunk section".into(),
            ));
        }
    }
    Ok(hunks)
}

fn parse_hunk_header(inner: &str) -> Result<(CandidateChangeOp, &str, u32, u32), RuntimeError> {
    let (word, rest) = inner
        .split_once(' ')
        .ok_or_else(|| RuntimeError::Filesystem("malformed hunk header".into()))?;
    let op = CandidateChangeOp::from_hunk_word(word)
        .ok_or_else(|| RuntimeError::Filesystem("unknown hunk change kind".into()))?;
    let (path, mode_spec) = rest
        .rsplit_once(" mode=")
        .ok_or_else(|| RuntimeError::Filesystem("missing mode metadata in hunk header".into()))?;
    let (old_s, new_s) = mode_spec
        .split_once("->")
        .ok_or_else(|| RuntimeError::Filesystem("malformed mode transition in hunk".into()))?;
    let old_m = u32::from_str_radix(old_s, 8)
        .map_err(|_| RuntimeError::Filesystem("invalid octal old_mode in hunk".into()))?;
    let new_m = u32::from_str_radix(new_s, 8)
        .map_err(|_| RuntimeError::Filesystem("invalid octal new_mode in hunk".into()))?;
    Ok((op, path, old_m, new_m))
}
