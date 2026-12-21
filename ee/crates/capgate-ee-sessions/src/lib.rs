//! Enterprise Edition multi-user fleet session supervisor, bounded staged workspace overlays,
//! and `ThresholdV1` multi-reviewer change governance (`EE Spec 0002`).

mod governance;
mod manifest;
mod supervisor;
mod workspace;

pub use governance::{
    AcceptedHeadGuardAdapter, AcceptedHeadHttpGuardAdapter, NAMESPACE_REVIEWED_WORKSPACE,
    ReviewPublicationOp, ReviewedWorkspaceAdapter, ReviewedWorkspaceCall, ThresholdChangeGovernor,
    review_publication_resource,
};
pub use manifest::{
    CandidateChange, ChangeOp, FrozenCandidateManifest, MAX_EDIT_EVENTS, MAX_ENTRIES,
    MAX_FILE_BYTES, MAX_TOTAL_BYTES, WorkspaceObject, encode_canonical_snapshot, snapshot_sha512,
    verify_diff_completeness,
};
pub use supervisor::{
    FleetSessionSupervisor, HostModeVerdict, RegisteredSession, SessionInspection, SessionMode,
    SessionRegisterParams, SessionStatus, StagedEditRights,
};
pub use workspace::{StagedWorkspaceStore, WorkspaceRevisionHead};
