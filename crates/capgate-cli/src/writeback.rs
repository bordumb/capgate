//! Two-phase journaled, atomic, symlink-safe project-file writeback (`Spec 0029 §3.4`).
//!
//! Shared by everyday `capgate review` and expert `capgate session apply --write-project`.
//! Never writes to project files before verifying pre-state against the session's starting
//! snapshot, never follows symlinks, uses same-directory temp files + atomic rename, records a
//! private crash-recovery journal under the deployment home, and verifies every written file
//! by reading it back before reporting success.

use super::{
    CliResult,
    format::CliError,
    home::{create_private_dir_0700, write_private_file},
};
use capgate_files::{open_regular, read_bounded};
use capgate_protocol::{MatchMode, ObjectId, ResourceScope, carve_out_rule_matches, to_hex};
use capgate_runtime::local_session::{
    CandidateChangeOp, FrozenCandidateManifest, SnapshotEntryKind, SnapshotObject,
    WorkspaceTreeSnapshot,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

const JOURNAL_VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WritebackStatus {
    Completed,
    ResumedCompleted,
}

impl WritebackStatus {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "written",
            Self::ResumedCompleted => "resumed_written",
        }
    }
}

/// Phase 1 pre-check: confirm every changed path in `manifest` satisfies `scope_rule` (if given),
/// still matches `base_snap` on disk inside `project_dir` (with zero symlinks along the path),
/// and has zero case-only path collisions before committing apply (`Spec 0029 §3.4`, `Spec 0033 §4`,
/// `Spec 0037 §3.4.4`).
pub(super) fn preflight_project_writeback(
    project_dir: &Path,
    manifest: &FrozenCandidateManifest,
    base_snap: &WorkspaceTreeSnapshot,
    scope_rule: Option<(&ResourceScope, &[ResourceScope])>,
) -> CliResult<()> {
    if let Some((include, excludes)) = scope_rule {
        verify_manifest_within_scope(manifest, include, excludes)?;
    }
    check_case_collisions(project_dir, manifest, base_snap)?;
    let mut conflicts = Vec::new();
    for ch in manifest.changes() {
        if let Err(reason) = verify_path_matches_expected(
            project_dir,
            ch.path(),
            base_snap.entries().get(ch.path()),
            None,
        ) {
            conflicts.push(format!("{}: {reason}", ch.path()));
        }
    }
    if !conflicts.is_empty() {
        return Err(CliError::new(
            "writeback_conflict",
            format!(
                "project files changed since the session started ({})",
                conflicts.join("; ")
            ),
        )
        .with_why("refusing to overwrite concurrent edits in the project directory")
        .into());
    }
    Ok(())
}

/// Defense-in-depth scope check (`Spec 0037 §3.4.4`): reject any manifest entry targeting a path
/// outside `include \ excludes` (such as a tampered candidate manifest touching `.env*` or
/// `private/`) before writing anything to the host project directory.
fn verify_manifest_within_scope(
    manifest: &FrozenCandidateManifest,
    include: &ResourceScope,
    excludes: &[ResourceScope],
) -> CliResult<()> {
    let mut violations = Vec::new();
    for ch in manifest.changes() {
        let allowed = ResourceScope::parse_fs(MatchMode::Exact, ch.path())
            .is_ok_and(|exact| carve_out_rule_matches(include, excludes, &exact));
        if !allowed {
            violations.push(ch.path().to_owned());
        }
    }
    if !violations.is_empty() {
        return Err(CliError::new(
            "writeback_scope_violation",
            format!(
                "refusing to apply changes outside the session's granted scope ({})",
                violations.join(", ")
            ),
        )
        .with_why("every writeback target must satisfy the session's include and --except rules")
        .into());
    }
    Ok(())
}

/// Refuse to apply changes whose resulting paths collide when compared case-insensitively
/// (`Login.rs` vs `login.rs`), protecting case-insensitive filesystems from silent overwrite.
fn check_case_collisions(
    project_dir: &Path,
    manifest: &FrozenCandidateManifest,
    base_snap: &WorkspaceTreeSnapshot,
) -> CliResult<()> {
    let mut post_paths: BTreeSet<String> = base_snap.entries().keys().cloned().collect();
    let mut deleted: BTreeSet<&str> = BTreeSet::new();
    let mut added: Vec<&str> = Vec::new();
    for ch in manifest.changes() {
        match ch.op() {
            CandidateChangeOp::Added => {
                post_paths.insert(ch.path().to_owned());
                added.push(ch.path());
            }
            CandidateChangeOp::Modified => {
                post_paths.insert(ch.path().to_owned());
            }
            CandidateChangeOp::Deleted => {
                post_paths.remove(ch.path());
                deleted.insert(ch.path());
            }
        }
    }
    check_case_only_renames(&deleted, &added)?;
    for rel_path in &added {
        collect_disk_ancestor_siblings(project_dir, rel_path, &deleted, &mut post_paths);
    }

    let mut folded: BTreeMap<String, String> = BTreeMap::new();
    for path in &post_paths {
        register_case_folded(&mut folded, path)?;
        let mut cursor = path.as_str();
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            register_case_folded(&mut folded, parent)?;
            cursor = parent;
        }
    }
    Ok(())
}

/// Refuse case-only rename/replace pairs (`Deleted("src/login.rs")` + `Added("src/Login.rs")`),
/// which collide on case-insensitive filesystems such as default macOS APFS.
fn check_case_only_renames(deleted: &BTreeSet<&str>, added: &[&str]) -> CliResult<()> {
    let folded_deleted: BTreeMap<String, &str> =
        deleted.iter().map(|d| (d.to_lowercase(), *d)).collect();
    for add in added {
        let key = add.to_lowercase();
        if let Some(&del) = folded_deleted.get(&key)
            && del != *add
        {
            return Err(case_collision_error(del, add).into());
        }
    }
    Ok(())
}

/// Walk every existing ancestor directory of `rel_path` from the project root downward so a new
/// nested directory (e.g. `src/Auth/helper.rs`) still detects an untouched case-colliding sibling
/// (`src/auth`) on disk even when `src/Auth` does not yet exist.
fn collect_disk_ancestor_siblings(
    project_dir: &Path,
    rel_path: &str,
    deleted: &BTreeSet<&str>,
    post_paths: &mut BTreeSet<String>,
) {
    collect_dir_entries(project_dir, "", deleted, post_paths);
    let mut prefix = String::new();
    let segments: Vec<&str> = rel_path.split('/').collect();
    for seg in &segments[..segments.len().saturating_sub(1)] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        collect_dir_entries(project_dir, &prefix, deleted, post_paths);
    }
}

fn collect_dir_entries(
    project_dir: &Path,
    parent_rel: &str,
    deleted: &BTreeSet<&str>,
    post_paths: &mut BTreeSet<String>,
) {
    let parent_dir = if parent_rel.is_empty() {
        project_dir.to_path_buf()
    } else {
        project_dir.join(parent_rel)
    };
    let Ok(meta) = std::fs::symlink_metadata(&parent_dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&parent_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let sibling_rel = if parent_rel.is_empty() {
            name
        } else {
            format!("{parent_rel}/{name}")
        };
        if !deleted.contains(sibling_rel.as_str()) {
            post_paths.insert(sibling_rel);
        }
    }
}

fn register_case_folded(folded: &mut BTreeMap<String, String>, path: &str) -> CliResult<()> {
    let key = path.to_lowercase();
    if let Some(existing) = folded.get(&key) {
        if existing != path {
            return Err(case_collision_error(existing, path).into());
        }
    } else {
        folded.insert(key, path.to_owned());
    }
    Ok(())
}

fn case_collision_error(first: &str, second: &str) -> CliError {
    CliError::new(
        "case_collision",
        format!("refusing to apply changes: '{first}' and '{second}' differ only in letter case"),
    )
    .with_why("case-insensitive filesystems cannot store both paths without overwriting one")
}

/// Return `true` iff a private writeback journal for `session_id` exists in `in_progress` state.
pub(super) fn has_incomplete_journal(journals_dir: &Path, session_id: ObjectId) -> bool {
    let path = journal_path(journals_dir, session_id);
    let Ok(file) = open_regular(&path) else {
        return false;
    };
    let Ok(raw) = read_bounded(file, 64 * 1024) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
        return false;
    };
    val.get("stage").and_then(Value::as_str) == Some("in_progress")
}

#[derive(Debug, Clone)]
pub(super) struct WritebackFailure {
    pub files_total: usize,
    pub files_unwritten: usize,
    pub cause: String,
}

/// Build the structured `Spec 0029 §3.4` error reporting a committed approval separately from
/// unfinished project-file writeback (`approved, but <N> of <M> files are not written yet`).
pub(super) fn interrupted_writeback_error(
    receipt_hex: &str,
    failure: &WritebackFailure,
    resume_argv: Vec<String>,
) -> CliError {
    let mut extra = serde_json::Map::new();
    extra.insert("receipt_approved".into(), json!(true));
    extra.insert("receipt_id".into(), json!(receipt_hex));
    extra.insert("project_files_written".into(), json!(false));
    extra.insert("files_total".into(), json!(failure.files_total));
    extra.insert("files_unwritten".into(), json!(failure.files_unwritten));
    CliError::new(
        "writeback_incomplete",
        format!(
            "approved (receipt={receipt_hex}), but {} of {} files are not written yet ({})",
            failure.files_unwritten, failure.files_total, failure.cause
        ),
    )
    .with_why("the gateway receipt committed, but project-file writeback did not finish; re-run to resume")
    .with_next(resume_argv)
    .with_extra(extra)
}

/// Execute (or safely resume after a crash) Phase 2 journaled atomic writeback of `manifest`
/// into `project_dir`, followed by full read-back verification before returning `Ok`.
pub(super) fn execute_journaled_writeback(
    journals_dir: &Path,
    project_dir: &Path,
    session_id: ObjectId,
    manifest: &FrozenCandidateManifest,
    base_snap: &WorkspaceTreeSnapshot,
    candidate_snap: &WorkspaceTreeSnapshot,
    scope_rule: Option<(&ResourceScope, &[ResourceScope])>,
) -> Result<WritebackStatus, WritebackFailure> {
    run_writeback_steps(
        journals_dir,
        project_dir,
        session_id,
        manifest,
        base_snap,
        candidate_snap,
        scope_rule,
    )
    .map_err(|cause| WritebackFailure {
        files_total: manifest.changes().len(),
        files_unwritten: count_unwritten_changes(project_dir, manifest, candidate_snap),
        cause: cause.to_string(),
    })
}

fn run_writeback_steps(
    journals_dir: &Path,
    project_dir: &Path,
    session_id: ObjectId,
    manifest: &FrozenCandidateManifest,
    base_snap: &WorkspaceTreeSnapshot,
    candidate_snap: &WorkspaceTreeSnapshot,
    scope_rule: Option<(&ResourceScope, &[ResourceScope])>,
) -> CliResult<WritebackStatus> {
    if let Some((include, excludes)) = scope_rule {
        verify_manifest_within_scope(manifest, include, excludes)?;
    }
    create_private_dir_0700(journals_dir)?;
    let resuming = has_incomplete_journal(journals_dir, session_id);
    if !resuming {
        preflight_project_writeback(project_dir, manifest, base_snap, scope_rule)?;
    }
    write_journal_stage(
        journals_dir,
        project_dir,
        session_id,
        manifest.review_id(),
        "in_progress",
    )?;
    // Apply deletions before additions/modifications as defense-in-depth on case-insensitive disks.
    for ch in manifest
        .changes()
        .iter()
        .filter(|c| c.op() == CandidateChangeOp::Deleted)
        .chain(
            manifest
                .changes()
                .iter()
                .filter(|c| c.op() != CandidateChangeOp::Deleted),
        )
    {
        apply_single_change(
            project_dir,
            ch.path(),
            ch.op(),
            base_snap.entries().get(ch.path()),
            candidate_snap.entries().get(ch.path()),
            resuming,
        )?;
    }
    verify_all_written_readback(project_dir, manifest, candidate_snap)?;
    write_journal_stage(
        journals_dir,
        project_dir,
        session_id,
        manifest.review_id(),
        "completed",
    )?;
    Ok(if resuming {
        WritebackStatus::ResumedCompleted
    } else {
        WritebackStatus::Completed
    })
}

fn count_unwritten_changes(
    project_dir: &Path,
    manifest: &FrozenCandidateManifest,
    candidate_snap: &WorkspaceTreeSnapshot,
) -> usize {
    let mut unwritten = 0usize;
    for ch in manifest.changes() {
        let done = match ch.op() {
            CandidateChangeOp::Added | CandidateChangeOp::Modified => {
                candidate_snap.entries().get(ch.path()).is_some_and(|obj| {
                    verify_target_equals_snapshot(project_dir, ch.path(), obj).is_ok()
                })
            }
            CandidateChangeOp::Deleted => matches!(
                std::fs::symlink_metadata(project_dir.join(ch.path())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ),
        };
        if !done {
            unwritten += 1;
        }
    }
    unwritten
}

fn journal_path(journals_dir: &Path, session_id: ObjectId) -> PathBuf {
    journals_dir.join(format!("{}.json", to_hex(session_id.as_bytes())))
}

fn write_journal_stage(
    journals_dir: &Path,
    project_dir: &Path,
    session_id: ObjectId,
    review_id: ObjectId,
    stage: &str,
) -> CliResult<()> {
    let doc = json!({
        "format_version": JOURNAL_VERSION,
        "session_id": to_hex(session_id.as_bytes()),
        "review_id": to_hex(review_id.as_bytes()),
        "project_dir": project_dir.display().to_string(),
        "stage": stage,
    });
    let bytes = serde_json::to_vec_pretty(&doc)?;
    write_private_file(&journal_path(journals_dir, session_id), &bytes)
}

fn apply_single_change(
    project_dir: &Path,
    rel: &str,
    op: CandidateChangeOp,
    base_obj: Option<&SnapshotObject>,
    cand_obj: Option<&SnapshotObject>,
    resuming: bool,
) -> CliResult<()> {
    let fallback_cand = if resuming { cand_obj } else { None };
    match op {
        CandidateChangeOp::Added | CandidateChangeOp::Modified => {
            let target_obj = cand_obj.ok_or("candidate snapshot missing changed entry")?;
            if target_obj.kind() == SnapshotEntryKind::Dir {
                return ensure_non_symlink_dirs(project_dir, rel);
            }
            if resuming && verify_target_equals_snapshot(project_dir, rel, target_obj).is_ok() {
                return Ok(());
            }
            verify_path_matches_expected(project_dir, rel, base_obj, fallback_cand)
                .map_err(|r| CliError::new("writeback_conflict", format!("{rel}: {r}")))?;
            write_atomic_file_verified(project_dir, rel, target_obj, base_obj, fallback_cand)
        }
        CandidateChangeOp::Deleted => {
            let full = project_dir.join(rel);
            if resuming
                && matches!(std::fs::symlink_metadata(&full), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                return Ok(());
            }
            verify_path_matches_expected(project_dir, rel, base_obj, None)
                .map_err(|r| CliError::new("writeback_conflict", format!("{rel}: {r}")))?;
            remove_regular_or_empty_dir(&full, base_obj)
        }
    }
}

fn write_atomic_file_verified(
    project_dir: &Path,
    rel: &str,
    cand_obj: &SnapshotObject,
    base_obj: Option<&SnapshotObject>,
    fallback_cand: Option<&SnapshotObject>,
) -> CliResult<()> {
    if let Some((parent_rel, _)) = rel.rsplit_once('/') {
        ensure_non_symlink_dirs(project_dir, parent_rel)?;
    }
    let full = project_dir.join(rel);
    let parent = full.parent().ok_or("target path has no parent directory")?;
    let nonce = capgate_runtime::random_object_id()?;
    let tmp = parent.join(format!(".capgate-wb-{}", to_hex(nonce.as_bytes())));
    let write_res = write_temp_file(&tmp, cand_obj);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(reason) = verify_path_matches_expected(project_dir, rel, base_obj, fallback_cand) {
        let _ = std::fs::remove_file(&tmp);
        return Err(CliError::new("writeback_conflict", format!("{rel}: {reason}")).into());
    }
    if let Err(e) = std::fs::rename(&tmp, &full) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn write_temp_file(tmp: &Path, obj: &SnapshotObject) -> CliResult<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(obj.mode());
    }
    let mut f = opts.open(tmp)?;
    f.write_all(obj.content())?;
    f.sync_all()?;
    Ok(())
}

fn remove_regular_or_empty_dir(full: &Path, base_obj: Option<&SnapshotObject>) -> CliResult<()> {
    let meta = std::fs::symlink_metadata(full)?;
    if meta.file_type().is_symlink() {
        return Err(CliError::new("writeback_conflict", "refusing to delete symlink").into());
    }
    if base_obj.is_some_and(|o| o.kind() == SnapshotEntryKind::Dir) {
        let _ = std::fs::remove_dir(full);
        return Ok(());
    }
    if !meta.file_type().is_file() {
        return Err(
            CliError::new("writeback_conflict", "expected regular file for deletion").into(),
        );
    }
    std::fs::remove_file(full)?;
    Ok(())
}

fn ensure_non_symlink_dirs(project_dir: &Path, rel_dir: &str) -> CliResult<()> {
    let mut cur = project_dir.to_path_buf();
    for seg in rel_dir.split('/') {
        if seg.is_empty() {
            continue;
        }
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(CliError::new(
                        "writeback_conflict",
                        format!(
                            "parent component '{}' is a symlink or non-directory",
                            cur.display()
                        ),
                    )
                    .into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn verify_ancestors_no_symlink(project_dir: &Path, rel: &str) -> Result<(), String> {
    let mut cur = project_dir.to_path_buf();
    let segments: Vec<&str> = rel.split('/').collect();
    for seg in &segments[..segments.len().saturating_sub(1)] {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("ancestor '{seg}' is a symlink"));
                }
                if !meta.is_dir() {
                    return Err(format!("ancestor '{seg}' is not a directory"));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("stat ancestor failed: {e}")),
        }
    }
    Ok(())
}

fn verify_path_matches_expected(
    project_dir: &Path,
    rel: &str,
    base_obj: Option<&SnapshotObject>,
    allow_cand: Option<&SnapshotObject>,
) -> Result<(), String> {
    verify_ancestors_no_symlink(project_dir, rel)?;
    let full = project_dir.join(rel);
    match std::fs::symlink_metadata(&full) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if base_obj.is_none() {
                Ok(())
            } else {
                Err("file was deleted on disk since session started".into())
            }
        }
        Err(e) => Err(format!("stat failed: {e}")),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("target path is a symlink".into());
            }
            if let Some(base) = base_obj
                && verify_target_equals_snapshot(project_dir, rel, base).is_ok()
            {
                return Ok(());
            }
            if let Some(cand) = allow_cand
                && verify_target_equals_snapshot(project_dir, rel, cand).is_ok()
            {
                return Ok(());
            }
            if base_obj.is_none() {
                Err("file already exists on disk (concurrently added)".into())
            } else {
                Err("file contents or mode changed on disk since session started".into())
            }
        }
    }
}

fn verify_target_equals_snapshot(
    project_dir: &Path,
    rel: &str,
    expected: &SnapshotObject,
) -> Result<(), String> {
    let full = project_dir.join(rel);
    let meta = std::fs::symlink_metadata(&full).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        return Err("target is a symlink".into());
    }
    if expected.kind() == SnapshotEntryKind::Dir {
        return if meta.is_dir() {
            Ok(())
        } else {
            Err("expected directory".into())
        };
    }
    let file = open_regular(&full).map_err(|e| e.to_string())?;
    let bytes = read_bounded(
        file,
        capgate_runtime::local_session::MAX_SNAPSHOT_FILE_BYTES,
    )
    .map_err(|e| e.to_string())?;
    if bytes != expected.content() {
        return Err("file content mismatch".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let actual_exec = (meta.mode() & 0o111) != 0;
        let expected_exec = (expected.mode() & 0o111) != 0;
        if actual_exec != expected_exec {
            return Err("executable bit mismatch".into());
        }
    }
    Ok(())
}

fn verify_all_written_readback(
    project_dir: &Path,
    manifest: &FrozenCandidateManifest,
    candidate_snap: &WorkspaceTreeSnapshot,
) -> CliResult<()> {
    for ch in manifest.changes() {
        let full = project_dir.join(ch.path());
        match ch.op() {
            CandidateChangeOp::Added | CandidateChangeOp::Modified => {
                let obj = candidate_snap
                    .entries()
                    .get(ch.path())
                    .ok_or("candidate snapshot missing written path")?;
                verify_target_equals_snapshot(project_dir, ch.path(), obj).map_err(|r| {
                    CliError::new(
                        "writeback_verification_failed",
                        format!("read-back verification failed for {}: {r}", ch.path()),
                    )
                })?;
            }
            CandidateChangeOp::Deleted => {
                if !matches!(
                    std::fs::symlink_metadata(&full),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                ) {
                    return Err(CliError::new(
                        "writeback_verification_failed",
                        format!("deleted path still exists on disk: {}", ch.path()),
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use capgate_protocol::{MatchMode, ResourceScope};
    use std::os::unix::fs::symlink;

    #[test]
    fn writeback_preflight_rejects_modifying_materialized_symlink_target() {
        let tmp = std::env::temp_dir().join(format!(
            "cg-wb-symlink-{}-{}",
            std::process::id(),
            capgate_protocol::to_hex(capgate_runtime::random_object_id().unwrap().as_bytes())
        ));
        let proj = tmp.join("project");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join("src/lib.txt"), b"original lib\n").unwrap();
        symlink("lib.txt", proj.join("src/alias.txt")).unwrap();

        let inc = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap();
        let base_snap = WorkspaceTreeSnapshot::scan_subset_dir(&proj, &inc, &[]).unwrap();
        assert_eq!(
            base_snap.entries().get("src/alias.txt").unwrap().content(),
            b"original lib\n"
        );

        let staged_dir = tmp.join("staged");
        base_snap.materialize_to(&staged_dir, false).unwrap();
        std::fs::write(staged_dir.join("src/alias.txt"), b"mutated alias\n").unwrap();
        let cand_snap = WorkspaceTreeSnapshot::scan_dir(&staged_dir, true).unwrap();
        let base_raw = base_snap.encode_canonical();
        let cand_raw = cand_snap.encode_canonical();

        let manifest = FrozenCandidateManifest::build(
            capgate_runtime::random_object_id().unwrap(),
            capgate_runtime::random_object_id().unwrap(),
            1,
            &base_snap,
            &base_raw,
            &cand_snap,
            &cand_raw,
        )
        .unwrap();

        let err = preflight_project_writeback(&proj, &manifest, &base_snap, None)
            .expect_err("modifying a symlink path must fail closed");
        assert!(
            err.to_string().contains("target path is a symlink"),
            "unexpected error: {err}"
        );
        assert!(
            std::fs::symlink_metadata(proj.join("src/alias.txt"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read(proj.join("src/lib.txt")).unwrap(),
            b"original lib\n"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn writeback_preflight_rejects_case_only_path_collision() {
        let tmp = std::env::temp_dir().join(format!(
            "cg-wb-case-{}-{}",
            std::process::id(),
            capgate_protocol::to_hex(capgate_runtime::random_object_id().unwrap().as_bytes())
        ));
        let proj = tmp.join("project");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join("src/login.rs"), b"pub fn login() {}\n").unwrap();

        let inc = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap();
        let base_snap = WorkspaceTreeSnapshot::scan_subset_dir(&proj, &inc, &[]).unwrap();

        let mut cand_entries = base_snap.entries().clone();
        cand_entries.insert(
            "src/Login.rs".to_owned(),
            SnapshotObject::new_file("src/Login.rs", 0o644, b"pub fn colliding() {}\n".to_vec())
                .unwrap(),
        );
        let cand_snap = WorkspaceTreeSnapshot::from_entries_checked(cand_entries).unwrap();
        let base_raw = base_snap.encode_canonical();
        let cand_raw = cand_snap.encode_canonical();

        let manifest = FrozenCandidateManifest::build(
            capgate_runtime::random_object_id().unwrap(),
            capgate_runtime::random_object_id().unwrap(),
            1,
            &base_snap,
            &base_raw,
            &cand_snap,
            &cand_raw,
        )
        .unwrap();

        let err = preflight_project_writeback(&proj, &manifest, &base_snap, None)
            .expect_err("case-only collision between src/login.rs and src/Login.rs must fail");
        let cli_err = err
            .downcast_ref::<CliError>()
            .expect("expected structured CliError");
        assert_eq!(cli_err.code, "case_collision");
        assert!(cli_err.what.contains("src/login.rs"));
        assert!(cli_err.what.contains("src/Login.rs"));
        assert_eq!(
            std::fs::read(proj.join("src/login.rs")).unwrap(),
            b"pub fn login() {}\n"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn writeback_preflight_rejects_case_only_rename() {
        let tmp = std::env::temp_dir().join(format!(
            "cg-wb-case-rename-{}-{}",
            std::process::id(),
            capgate_protocol::to_hex(capgate_runtime::random_object_id().unwrap().as_bytes())
        ));
        let proj = tmp.join("project");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join("src/login.rs"), b"pub fn login() {}\n").unwrap();

        let inc = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap();
        let base_snap = WorkspaceTreeSnapshot::scan_subset_dir(&proj, &inc, &[]).unwrap();

        let mut cand_entries = base_snap.entries().clone();
        cand_entries.remove("src/login.rs");
        cand_entries.insert(
            "src/Login.rs".to_owned(),
            SnapshotObject::new_file("src/Login.rs", 0o644, b"pub fn login() {}\n".to_vec())
                .unwrap(),
        );
        let cand_snap = WorkspaceTreeSnapshot::from_entries_checked(cand_entries).unwrap();
        let base_raw = base_snap.encode_canonical();
        let cand_raw = cand_snap.encode_canonical();

        let manifest = FrozenCandidateManifest::build(
            capgate_runtime::random_object_id().unwrap(),
            capgate_runtime::random_object_id().unwrap(),
            1,
            &base_snap,
            &base_raw,
            &cand_snap,
            &cand_raw,
        )
        .unwrap();

        let err = preflight_project_writeback(&proj, &manifest, &base_snap, None)
            .expect_err("case-only rename src/login.rs -> src/Login.rs must fail closed");
        let cli_err = err
            .downcast_ref::<CliError>()
            .expect("expected structured CliError");
        assert_eq!(cli_err.code, "case_collision");
        assert!(cli_err.what.contains("src/login.rs"));
        assert!(cli_err.what.contains("src/Login.rs"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn writeback_preflight_rejects_nested_new_dir_case_collision() {
        let tmp = std::env::temp_dir().join(format!(
            "cg-wb-case-dir-{}-{}",
            std::process::id(),
            capgate_protocol::to_hex(capgate_runtime::random_object_id().unwrap().as_bytes())
        ));
        let proj = tmp.join("project");
        std::fs::create_dir_all(proj.join("src/auth")).unwrap();
        std::fs::create_dir_all(proj.join("src/other")).unwrap();
        std::fs::write(proj.join("src/auth/existing.rs"), b"pub fn existing() {}\n").unwrap();
        std::fs::write(proj.join("src/other/file.rs"), b"pub fn other() {}\n").unwrap();

        // Narrow base snapshot that only includes `src/other`, leaving `src/auth` untouched on disk.
        let inc = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/other").unwrap();
        let base_snap = WorkspaceTreeSnapshot::scan_subset_dir(&proj, &inc, &[]).unwrap();

        let mut cand_entries = base_snap.entries().clone();
        cand_entries.insert(
            "src/Auth/helper.rs".to_owned(),
            SnapshotObject::new_file(
                "src/Auth/helper.rs",
                0o644,
                b"pub fn helper() {}\n".to_vec(),
            )
            .unwrap(),
        );
        let cand_snap = WorkspaceTreeSnapshot::from_entries_checked(cand_entries).unwrap();
        let base_raw = base_snap.encode_canonical();
        let cand_raw = cand_snap.encode_canonical();

        let manifest = FrozenCandidateManifest::build(
            capgate_runtime::random_object_id().unwrap(),
            capgate_runtime::random_object_id().unwrap(),
            1,
            &base_snap,
            &base_raw,
            &cand_snap,
            &cand_raw,
        )
        .unwrap();

        let err = preflight_project_writeback(&proj, &manifest, &base_snap, None)
            .expect_err("new nested dir src/Auth colliding with on-disk src/auth must fail closed");
        let cli_err = err
            .downcast_ref::<CliError>()
            .expect("expected structured CliError");
        assert_eq!(cli_err.code, "case_collision");
        assert!(cli_err.what.contains("src/Auth"));
        assert!(cli_err.what.contains("src/auth"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn writeback_preflight_rejects_tampered_manifest_targeting_excluded_path() {
        let tmp = std::env::temp_dir().join(format!(
            "cg-wb-scope-ex-{}-{}",
            std::process::id(),
            capgate_protocol::to_hex(capgate_runtime::random_object_id().unwrap().as_bytes())
        ));
        let proj = tmp.join("project");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join("src/login.rs"), b"pub fn login() {}\n").unwrap();
        std::fs::write(proj.join("src/.env"), b"SECRET=keep-me\n").unwrap();

        let inc = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src").unwrap();
        let ex_env = ResourceScope::parse_fs(MatchMode::SegmentPrefix, ".env").unwrap();
        let base_snap = WorkspaceTreeSnapshot::scan_subset_dir(&proj, &inc, &[ex_env]).unwrap();

        // Tamper candidate snapshot directly to inject an excluded `src/.env` entry.
        let mut cand_entries = base_snap.entries().clone();
        cand_entries.insert(
            "src/.env".to_owned(),
            SnapshotObject::new_file("src/.env", 0o644, b"SECRET=overwritten\n".to_vec()).unwrap(),
        );
        let cand_snap = WorkspaceTreeSnapshot::from_entries_checked(cand_entries).unwrap();
        let base_raw = base_snap.encode_canonical();
        let cand_raw = cand_snap.encode_canonical();
        let manifest = FrozenCandidateManifest::build(
            capgate_runtime::random_object_id().unwrap(),
            capgate_runtime::random_object_id().unwrap(),
            1,
            &base_snap,
            &base_raw,
            &cand_snap,
            &cand_raw,
        )
        .unwrap();

        let err =
            preflight_project_writeback(&proj, &manifest, &base_snap, Some((&inc, &[ex_env])))
                .expect_err("tampered manifest touching excluded src/.env must fail closed");
        let cli_err = err
            .downcast_ref::<CliError>()
            .expect("expected structured CliError");
        assert_eq!(cli_err.code, "writeback_scope_violation");
        assert!(cli_err.what.contains("src/.env"));
        assert_eq!(
            std::fs::read(proj.join("src/.env")).unwrap(),
            b"SECRET=keep-me\n"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
