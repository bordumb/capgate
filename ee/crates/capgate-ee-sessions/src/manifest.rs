//! Canonical workspace revision snapshots, frozen candidate manifests, and completeness-checked
//! diff rendering (`Spec 0007 §4`, `EE Spec 0002 §3.3`).

use capgate_protocol::{
    CanonicalName, Deployment, MatchMode, ObjectId, Reader, ResourceScope, Writer, to_hex,
};
use capgate_runtime::RuntimeError;
use postgres::Transaction;
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ENTRIES: usize = 1024;
pub const MAX_FILE_BYTES: usize = 1 << 20;
pub const MAX_TOTAL_BYTES: usize = 8 << 20;
pub const MAX_EDIT_EVENTS: u64 = 4096;

/// Validated managed workspace object (regular non-NUL UTF-8 file or directory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceObject {
    directory: bool,
    mode: u32,
    data: Vec<u8>,
}

impl WorkspaceObject {
    pub fn text_file(mode: u32, text: impl Into<Vec<u8>>) -> Result<Self, RuntimeError> {
        let data = text.into();
        if data.len() > MAX_FILE_BYTES {
            return Err(RuntimeError::Conflict(
                "workspace file exceeds MAX_FILE_BYTES",
            ));
        }
        if !matches!(mode, 0o644 | 0o755) {
            return Err(RuntimeError::Conflict(
                "regular workspace file mode must be 0644 or 0755",
            ));
        }
        if data.contains(&0) || core::str::from_utf8(&data).is_err() {
            return Err(RuntimeError::Conflict(
                "binary or NUL-containing files are rejected in v1 staged reviews",
            ));
        }
        Ok(Self {
            directory: false,
            mode,
            data,
        })
    }

    pub fn directory(mode: u32) -> Result<Self, RuntimeError> {
        if mode != 0o755 {
            return Err(RuntimeError::Conflict(
                "workspace directory mode must be 0755",
            ));
        }
        Ok(Self {
            directory: true,
            mode: 0o755,
            data: Vec::new(),
        })
    }

    pub(crate) fn from_db_checked(
        directory: bool,
        mode: u32,
        data: Vec<u8>,
    ) -> Result<Self, RuntimeError> {
        if directory {
            if !data.is_empty() {
                return Err(RuntimeError::State("corrupt directory with data".into()));
            }
            Self::directory(mode)
        } else {
            Self::text_file(mode, data)
        }
    }

    pub fn is_directory(&self) -> bool {
        self.directory
    }
    pub fn mode(&self) -> u32 {
        self.mode
    }
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }
}

/// Validate a complete workspace tree for canonical `FsPath` grammar, parent directory presence,
/// entry count, and cumulative byte budget.
pub(crate) fn validate_workspace_tree(
    tree: &BTreeMap<String, WorkspaceObject>,
) -> Result<(), RuntimeError> {
    if tree.len() > MAX_ENTRIES {
        return Err(RuntimeError::Conflict("workspace exceeds MAX_ENTRIES"));
    }
    let mut total_bytes = 0usize;
    for (name, obj) in tree {
        let _ = ResourceScope::parse_fs(MatchMode::PrefixSubtree, name)?;
        total_bytes = total_bytes
            .checked_add(obj.data.len())
            .ok_or(RuntimeError::Conflict("workspace size overflow"))?;
        if total_bytes > MAX_TOTAL_BYTES {
            return Err(RuntimeError::Conflict("workspace exceeds MAX_TOTAL_BYTES"));
        }
        if let Some((parent, _)) = name.rsplit_once('/')
            && !tree.get(parent).is_some_and(WorkspaceObject::is_directory)
        {
            return Err(RuntimeError::Conflict(
                "workspace entry missing parent directory in tree",
            ));
        }
    }
    Ok(())
}

/// Deterministically encode a complete sorted workspace tree so `snapshot_sha512` and gateway
/// `effect_digest` (`capgate audit explain --effect-for`) commit every entry, mode, and byte.
pub fn encode_canonical_snapshot(tree: &BTreeMap<String, WorkspaceObject>) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_bytes(b"capgate/ee/managed-revision/v1\0");
    w.write_u32(tree.len() as u32);
    for (name, obj) in tree {
        w.write_blob(name.as_bytes());
        w.write_bool(obj.directory);
        w.write_u32(obj.mode);
        w.write_blob(&obj.data);
    }
    w.into_bytes()
}

/// Compute the SHA-512 digest of a canonical workspace revision snapshot.
pub fn snapshot_sha512(tree: &BTreeMap<String, WorkspaceObject>) -> [u8; 64] {
    Sha512::digest(encode_canonical_snapshot(tree)).into()
}

/// Per-path change classification in a frozen candidate manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeOp {
    Add,
    Modify,
    Delete,
}

impl ChangeOp {
    pub fn code(self) -> char {
        match self {
            Self::Add => 'A',
            Self::Modify => 'M',
            Self::Delete => 'D',
        }
    }
}

/// Single path transition in a frozen candidate manifest (`None` = absent, distinct from empty file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateChange {
    path: String,
    op: ChangeOp,
    before: Option<WorkspaceObject>,
    after: Option<WorkspaceObject>,
}

impl CandidateChange {
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn op(&self) -> ChangeOp {
        self.op
    }
    pub fn before(&self) -> Option<&WorkspaceObject> {
        self.before.as_ref()
    }
    pub fn after(&self) -> Option<&WorkspaceObject> {
        self.after.as_ref()
    }
}

/// Immutable frozen candidate manifest binding session lineage, base snapshot, candidate snapshot,
/// and every changed object (`Spec 0007 §4`, `EE Spec 0002 §3.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenCandidateManifest {
    deployment: Deployment,
    workspace_name: CanonicalName,
    session_id: ObjectId,
    principal_id: CanonicalName,
    author_leaf_kid: [u8; 32],
    author_terminal_hop_digest: [u8; 64],
    base_revision: u64,
    base_manifest_digest: [u8; 64],
    candidate_manifest_digest: [u8; 64],
    changes: Vec<CandidateChange>,
    canonical_bytes: Vec<u8>,
    review_digest: [u8; 64],
}

pub(crate) struct ManifestLineage<'a> {
    pub deployment: &'a Deployment,
    pub workspace_name: &'a CanonicalName,
    pub session_id: ObjectId,
    pub principal_id: &'a CanonicalName,
    pub author_leaf_kid: [u8; 32],
    pub author_terminal_hop_digest: [u8; 64],
    pub base_revision: u64,
    pub edit_scope: &'a str,
}

impl FrozenCandidateManifest {
    pub(crate) fn build(
        lineage: ManifestLineage<'_>,
        base_tree: &BTreeMap<String, WorkspaceObject>,
        candidate_tree: &BTreeMap<String, WorkspaceObject>,
    ) -> Result<Self, RuntimeError> {
        validate_workspace_tree(base_tree)?;
        validate_workspace_tree(candidate_tree)?;
        let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, lineage.edit_scope)?;
        let changes = diff_trees_within_scope(base_tree, candidate_tree, &scope)?;
        if changes.is_empty() {
            return Err(RuntimeError::Conflict(
                "cannot freeze candidate with zero changed paths",
            ));
        }
        let base_manifest_digest = snapshot_sha512(base_tree);
        let candidate_manifest_digest = snapshot_sha512(candidate_tree);
        let canonical_bytes = encode_manifest_bytes(
            &lineage,
            &base_manifest_digest,
            &candidate_manifest_digest,
            &changes,
        );
        let review_digest: [u8; 64] = Sha512::digest(&canonical_bytes).into();
        Ok(Self {
            deployment: lineage.deployment.clone(),
            workspace_name: lineage.workspace_name.clone(),
            session_id: lineage.session_id,
            principal_id: lineage.principal_id.clone(),
            author_leaf_kid: lineage.author_leaf_kid,
            author_terminal_hop_digest: lineage.author_terminal_hop_digest,
            base_revision: lineage.base_revision,
            base_manifest_digest,
            candidate_manifest_digest,
            changes,
            canonical_bytes,
            review_digest,
        })
    }

    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub fn workspace_name(&self) -> &CanonicalName {
        &self.workspace_name
    }
    pub fn session_id(&self) -> ObjectId {
        self.session_id
    }
    pub fn principal_id(&self) -> &CanonicalName {
        &self.principal_id
    }
    pub fn author_leaf_kid(&self) -> &[u8; 32] {
        &self.author_leaf_kid
    }
    pub fn author_terminal_hop_digest(&self) -> &[u8; 64] {
        &self.author_terminal_hop_digest
    }
    pub fn base_revision(&self) -> u64 {
        self.base_revision
    }
    pub fn base_manifest_digest(&self) -> &[u8; 64] {
        &self.base_manifest_digest
    }
    pub fn candidate_manifest_digest(&self) -> &[u8; 64] {
        &self.candidate_manifest_digest
    }
    pub fn changes(&self) -> &[CandidateChange] {
        &self.changes
    }
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }
    pub fn review_digest(&self) -> &[u8; 64] {
        &self.review_digest
    }

    /// Render the complete escaped diff and run an independent 1-for-1 manifest comparison check
    /// before returning (`Spec 0007 §4` & `§6`).
    pub fn render_verified_diff(&self) -> Result<String, RuntimeError> {
        let rendered = self.render_diff_inner(None);
        verify_diff_completeness(&rendered, self)?;
        Ok(rendered)
    }

    /// Negative-control helper rendering a diff with one omitted path to prove
    /// [`verify_diff_completeness`] catches incomplete diff output (`Spec 0007 §6`).
    pub fn render_diff_omitting_path_for_test(&self, omitted_path: &str) -> String {
        self.render_diff_inner(Some(omitted_path))
    }

    fn render_diff_inner(&self, omitted: Option<&str>) -> String {
        let mut out = format!(
            "capgate-ee-review/v1 workspace={} session={} base={} review={}\n",
            self.workspace_name.as_str(),
            to_hex(self.session_id.as_bytes()),
            self.base_revision,
            to_hex(&self.review_digest),
        );
        for ch in &self.changes {
            if omitted == Some(ch.path.as_str()) {
                continue;
            }
            render_single_change(&mut out, ch);
        }
        out
    }
}

fn diff_trees_within_scope(
    base_tree: &BTreeMap<String, WorkspaceObject>,
    candidate_tree: &BTreeMap<String, WorkspaceObject>,
    scope: &ResourceScope,
) -> Result<Vec<CandidateChange>, RuntimeError> {
    let all_paths: BTreeSet<&String> = base_tree.keys().chain(candidate_tree.keys()).collect();
    let mut changes = Vec::new();
    for path in all_paths {
        let before = base_tree.get(path).cloned();
        let after = candidate_tree.get(path).cloned();
        if before == after {
            continue;
        }
        let parsed = ResourceScope::parse_fs(MatchMode::PrefixSubtree, path)?;
        if path == scope.path_str() || !scope.contains(&parsed) {
            return Err(RuntimeError::Conflict(
                "staged candidate modified path outside session edit_scope",
            ));
        }
        let op = match (&before, &after) {
            (None, Some(_)) => ChangeOp::Add,
            (Some(_), None) => ChangeOp::Delete,
            (Some(_), Some(_)) => ChangeOp::Modify,
            (None, None) => continue,
        };
        changes.push(CandidateChange {
            path: path.clone(),
            op,
            before,
            after,
        });
    }
    Ok(changes)
}

fn encode_manifest_bytes(
    lineage: &ManifestLineage<'_>,
    base_digest: &[u8; 64],
    candidate_digest: &[u8; 64],
    changes: &[CandidateChange],
) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_bytes(b"capgate/ee/frozen-manifest/v1\0");
    w.write_blob(&lineage.deployment.to_bytes());
    w.write_blob(lineage.workspace_name.as_str().as_bytes());
    w.write_bytes(lineage.session_id.as_bytes());
    w.write_blob(lineage.principal_id.as_str().as_bytes());
    w.write_bytes(&lineage.author_leaf_kid);
    w.write_bytes(&lineage.author_terminal_hop_digest);
    w.write_u64(lineage.base_revision);
    w.write_bytes(base_digest);
    w.write_bytes(candidate_digest);
    w.write_u32(changes.len() as u32);
    for ch in changes {
        w.write_u8(ch.op.code() as u8);
        w.write_blob(ch.path.as_bytes());
        write_optional_obj(&mut w, ch.before.as_ref());
        write_optional_obj(&mut w, ch.after.as_ref());
    }
    w.into_bytes()
}

/// Cryptographically verify `Sha512(canonical_bytes) == *expected_review_digest` and parse the
/// canonical frozen-manifest identity `(deployment, workspace_name, session_id, changed_count)`
/// directly from `canonical_bytes` (`EE Spec 0001 §4.3` Rule 2 zero-trust DB verification).
pub(crate) fn decode_verified_manifest_header(
    canonical_bytes: &[u8],
    expected_review_digest: &[u8; 64],
) -> Result<(Deployment, CanonicalName, ObjectId, u64), RuntimeError> {
    let actual_digest: [u8; 64] = Sha512::digest(canonical_bytes).into();
    if &actual_digest != expected_review_digest {
        return Err(RuntimeError::Conflict(
            "stored canonical_manifest_bytes SHA-512 disagrees with expected review_digest",
        ));
    }
    let mut r = Reader::new(canonical_bytes);
    let hdr = r
        .read_exact(b"capgate/ee/frozen-manifest/v1\0".len())
        .map_err(RuntimeError::from)?;
    if hdr != b"capgate/ee/frozen-manifest/v1\0" {
        return Err(RuntimeError::Conflict("invalid frozen-manifest magic"));
    }
    let mut dep_r = Reader::new(r.read_blob(512, "manifest.deployment")?);
    let dep = Deployment::decode(&mut dep_r)?;
    dep_r.finish()?;
    let ws = CanonicalName::from_bytes(r.read_blob(32, "manifest.workspace")?)?;
    let sid = ObjectId::from_bytes(r.read_array::<16>()?)?;
    let _principal = CanonicalName::from_bytes(r.read_blob(128, "manifest.principal")?)?;
    let _leaf_kid = r.read_array::<32>()?;
    let _term_hop = r.read_array::<64>()?;
    let _base_rev = r.read_u64()?;
    let _base_dig = r.read_array::<64>()?;
    let _cand_dig = r.read_array::<64>()?;
    let count = r.read_u32()?;
    if count == 0 || count as usize > MAX_ENTRIES {
        return Err(RuntimeError::Conflict(
            "manifest change count out of bounds",
        ));
    }
    for _ in 0..count {
        skip_encoded_manifest_change(&mut r)?;
    }
    r.finish()?;
    Ok((dep, ws, sid, u64::from(count)))
}

fn skip_encoded_manifest_change(r: &mut Reader<'_>) -> Result<(), RuntimeError> {
    if !matches!(r.read_u8()?, b'A' | b'M' | b'D') {
        return Err(RuntimeError::Conflict("invalid manifest change op"));
    }
    let path_str = core::str::from_utf8(r.read_blob(128, "manifest.path")?)
        .map_err(|_| RuntimeError::Conflict("non-utf8 manifest path"))?;
    let _ = ResourceScope::parse_fs(MatchMode::PrefixSubtree, path_str)?;
    for _ in 0..2 {
        if r.read_bool()? {
            let _is_dir = r.read_bool()?;
            let _mode = r.read_u32()?;
            let _len = r.read_u64()?;
            let _dig = r.read_array::<64>()?;
        }
    }
    Ok(())
}

fn write_optional_obj(w: &mut Writer, obj: Option<&WorkspaceObject>) {
    match obj {
        None => w.write_bool(false),
        Some(o) => {
            w.write_bool(true);
            w.write_bool(o.directory);
            w.write_u32(o.mode);
            w.write_u64(o.data.len() as u64);
            let dig: [u8; 64] = Sha512::digest(&o.data).into();
            w.write_bytes(&dig);
        }
    }
}

fn format_object_identity(obj: Option<&WorkspaceObject>) -> String {
    match obj {
        None => "absent".to_owned(),
        Some(o) => format!(
            "{}:{:04o}:{}:{}",
            if o.directory { "dir" } else { "file" },
            o.mode,
            o.data.len(),
            to_hex(&Sha512::digest(&o.data))
        ),
    }
}

fn escape_ascii_bytes(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    for &b in data {
        for esc in core::ascii::escape_default(b) {
            out.push(char::from(esc));
        }
    }
    out
}

fn append_escaped_file_line(out: &mut String, label: &str, data: &[u8]) {
    out.push_str(&format!("  {label} {}\n", escape_ascii_bytes(data)));
}

fn render_single_change(out: &mut String, ch: &CandidateChange) {
    out.push_str(&format!(
        "{} {} before={} after={}\n",
        ch.op.code(),
        ch.path,
        format_object_identity(ch.before.as_ref()),
        format_object_identity(ch.after.as_ref()),
    ));
    if let Some(o) = ch.before.as_ref()
        && !o.directory
    {
        append_escaped_file_line(out, "-", &o.data);
    }
    if let Some(o) = ch.after.as_ref()
        && !o.directory
    {
        append_escaped_file_line(out, "+", &o.data);
    }
}

/// Independently parse a rendered diff and verify 1-for-1 header metadata, path, operation,
/// object-identity, and escaped `-`/`+` byte-content parity against `manifest` (`Spec 0007 §6`).
pub fn verify_diff_completeness(
    diff_text: &str,
    manifest: &FrozenCandidateManifest,
) -> Result<(), RuntimeError> {
    let mut lines = diff_text.lines();
    let expected_hdr = format!(
        "capgate-ee-review/v1 workspace={} session={} base={} review={}",
        manifest.workspace_name.as_str(),
        to_hex(manifest.session_id.as_bytes()),
        manifest.base_revision,
        to_hex(&manifest.review_digest),
    );
    if lines.next() != Some(expected_hdr.as_str()) {
        return Err(RuntimeError::Conflict(
            "rendered diff header disagrees with frozen candidate manifest",
        ));
    }
    for exp in &manifest.changes {
        verify_diff_change_block(&mut lines, exp)?;
    }
    if lines.next().is_some() {
        return Err(RuntimeError::Conflict(
            "rendered diff contains trailing lines beyond frozen candidate manifest",
        ));
    }
    Ok(())
}

fn verify_diff_change_block<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
    exp: &CandidateChange,
) -> Result<(), RuntimeError> {
    let expected_summary = format!(
        "{} {} before={} after={}",
        exp.op.code(),
        exp.path,
        format_object_identity(exp.before.as_ref()),
        format_object_identity(exp.after.as_ref()),
    );
    if lines.next() != Some(expected_summary.as_str()) {
        return Err(RuntimeError::Conflict(
            "rendered diff summary line disagrees with frozen candidate manifest",
        ));
    }
    verify_optional_content_line(lines, "  - ", exp.before.as_ref())?;
    verify_optional_content_line(lines, "  + ", exp.after.as_ref())
}

fn verify_optional_content_line<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
    prefix: &str,
    obj: Option<&WorkspaceObject>,
) -> Result<(), RuntimeError> {
    let Some(o) = obj.filter(|o| !o.directory) else {
        return Ok(());
    };
    let line = lines
        .next()
        .ok_or(RuntimeError::Conflict("rendered diff missing content line"))?;
    let payload = line.strip_prefix(prefix).ok_or(RuntimeError::Conflict(
        "rendered diff missing expected -/+ prefix",
    ))?;
    if payload != escape_ascii_bytes(&o.data) || unescape_ascii_default(payload)? != o.data {
        return Err(RuntimeError::Conflict(
            "rendered diff content bytes disagree with frozen candidate manifest",
        ));
    }
    Ok(())
}

fn unescape_ascii_default(escaped: &str) -> Result<Vec<u8>, RuntimeError> {
    let bytes = escaped.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            if !(0x20..=0x7e).contains(&bytes[i]) {
                return Err(RuntimeError::Conflict("unescaped control byte in diff"));
            }
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let (decoded, step) = decode_escape_seq(&bytes[i + 1..])?;
        out.push(decoded);
        i += 1 + step;
    }
    Ok(out)
}

fn decode_escape_seq(tail: &[u8]) -> Result<(u8, usize), RuntimeError> {
    let Some(&tag) = tail.first() else {
        return Err(RuntimeError::Conflict("truncated escape sequence in diff"));
    };
    match tag {
        b't' => Ok((b'\t', 1)),
        b'r' => Ok((b'\r', 1)),
        b'n' => Ok((b'\n', 1)),
        b'\\' => Ok((b'\\', 1)),
        b'\'' => Ok((b'\'', 1)),
        b'"' => Ok((b'"', 1)),
        b'x' if tail.len() >= 3 => {
            let hex = core::str::from_utf8(&tail[1..3])
                .map_err(|_| RuntimeError::Conflict("invalid hex escape in diff"))?;
            let val = u8::from_str_radix(hex, 16)
                .map_err(|_| RuntimeError::Conflict("invalid hex escape in diff"))?;
            Ok((val, 3))
        }
        _ => Err(RuntimeError::Conflict(
            "unsupported escape sequence in diff",
        )),
    }
}

pub(crate) fn load_published_tree(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    workspace_name: &str,
    revision: u64,
) -> Result<BTreeMap<String, WorkspaceObject>, RuntimeError> {
    let rev_i64 = revision as i64;
    let rows = tx
        .query(
            "SELECT entry_path, is_directory, file_mode, content_bytes \
             FROM ee_published_entries \
             WHERE deployment_bytes = $1 AND workspace_name = $2 AND revision = $3 \
             ORDER BY entry_path ASC",
            &[&dep_bytes, &workspace_name, &rev_i64],
        )
        .map_err(|e| RuntimeError::State(format!("load published tree: {e}")))?;
    let mut tree = BTreeMap::new();
    for r in rows {
        let path: String = r.get(0);
        let is_dir: bool = r.get(1);
        let mode = u32::try_from(r.get::<_, i64>(2))
            .map_err(|_| RuntimeError::State("corrupt file_mode".into()))?;
        let data: Vec<u8> = r.get(3);
        tree.insert(path, WorkspaceObject::from_db_checked(is_dir, mode, data)?);
    }
    validate_workspace_tree(&tree)?;
    Ok(tree)
}
