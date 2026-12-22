//! Enterprise Edition multi-user fleet session supervisor, bounded staged workspace overlays,
//! and `ThresholdV1` multi-reviewer change governance (`EE Spec 0002`).

mod gc;
mod git_forge;
mod governance;
mod manifest;
mod oidc;
mod runner;
mod runner_pool;
mod supervisor;
mod workspace;

pub use gc::SessionPurgeReport;
pub use git_forge::{
    GIT_FORGE_OPEN_DRAFT_PR_OP_BIT, GitForgeDraftAdapter, GitForgeDraftCall, GitForgeDraftParams,
    NAMESPACE_GIT_FORGE_DRAFT,
};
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
pub use oidc::{
    OidcAssertionClaims, OidcIssuerPolicy, OidcPrincipalVerifier, RoleCeiling,
    VerifiedOidcIdentity, mint_signed_oidc_assertion,
};
pub use runner::{
    AdmittedRunnerSession, FleetRevocationPollReport, MultiUidRunnerSupervisor, RunnerAdmitParams,
    RunnerTeardownOutcome,
};
pub use runner_pool::{
    MountContract, RealHostRunnerOps, RunnerCursorStatus, RunnerHandleError, RunnerHandleGate,
    RunnerIsolationOps, RunnerStatusReport, RunnerUidPool, SessionDirPaths, UidSlotEntry,
    UidSlotState, detect_current_uid,
};
pub use supervisor::{
    FleetSessionSupervisor, HostModeVerdict, RegisteredSession, SessionInspection, SessionMode,
    SessionRegisterParams, SessionStatus, StagedEditRights,
};
pub use workspace::{StagedWorkspaceStore, WorkspaceRevisionHead};
