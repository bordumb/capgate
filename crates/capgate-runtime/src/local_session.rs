//! Unified single-host staged copy-on-write workspace lifecycle, honest OS containment preflight,
//! isolated candidate test runner, and `LocalWorkspaceRevisionAdapter` (`namespace_id = 4`, `Spec 0023 §3.1`).

mod adapter;
mod backing_tree;
mod manifest;
mod runner;
mod snapshot;
mod store;

pub use adapter::{
    LocalWorkspaceRevisionAdapter, NAMESPACE_LOCAL_WORKSPACE_REVISION, OP_BIT_WORKSPACE_APPLY,
    OP_BIT_WORKSPACE_DISCARD, SessionDecisionParams, WorkspaceRevisionCallPayload,
    WorkspaceRevisionCallSpec, derive_local_workspace_revision_cost,
    submit_reviewed_session_decision,
};
pub use backing_tree::{
    BackingEntryMeta, BackingReadError, BackingTreeReader, HostFilePin, InMemoryTreeReader,
    MAX_BACKING_INDEX_ENTRIES, MAX_OPEN_HOST_FDS, PinnedHostTreeReader,
};
pub use manifest::{CandidateChangeEntry, CandidateChangeOp, FrozenCandidateManifest};
pub use runner::{
    ScrubbedEnvAllowlist, SessionRunParams, ensure_demo_workspace_initialized,
    run_bounded_subprocess_session, test_frozen_candidate, verify_session_mode_preflight,
    verify_session_mode_with_supervisor,
};
pub use snapshot::{
    MAX_SNAPSHOT_ENTRIES, MAX_SNAPSHOT_FILE_BYTES, MAX_SNAPSHOT_TOTAL_BYTES, SnapshotEntryKind,
    SnapshotObject, WorkspaceTreeSnapshot,
};
pub use store::{
    LocalSessionLifecycle, LocalSessionStore, LocalSessionView, PrepareEnforcedParams,
    PreparedEnforcedSession, SessionChangesMode, SessionEdits, WorkspaceHeadView,
};
