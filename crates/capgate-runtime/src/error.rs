use super::*;
/// Stable category shared by Rust, signed publication reports and MCP error data.
/// Do not renumber or derive categories from diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    Protocol = 1,
    Crypto = 2,
    Json = 3,
    State = 4,
    Filesystem = 5,
    Mcp = 6,
    Clock = 7,
    Backend = 8,
    Executor = 9,
    Conflict = 10,
    AuditHalted = 11,
    RandomFailure = 12,
    Publication = 13,
    CheckpointRequired = 14,
    PendingAttempts = 15,
    WrongPrincipal = 16,
    ActionIdReuse = 17,
    OrderIdReuse = 18,
    ExportPreflight = 19,
    CommittedExport = 20,
    SubmissionUncertain = 21,
    ExecutionUncertain = 22,
}

impl ErrorCode {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Protocol),
            2 => Some(Self::Crypto),
            3 => Some(Self::Json),
            4 => Some(Self::State),
            5 => Some(Self::Filesystem),
            6 => Some(Self::Mcp),
            7 => Some(Self::Clock),
            8 => Some(Self::Backend),
            9 => Some(Self::Executor),
            10 => Some(Self::Conflict),
            11 => Some(Self::AuditHalted),
            12 => Some(Self::RandomFailure),
            13 => Some(Self::Publication),
            14 => Some(Self::CheckpointRequired),
            15 => Some(Self::PendingAttempts),
            16 => Some(Self::WrongPrincipal),
            17 => Some(Self::ActionIdReuse),
            18 => Some(Self::OrderIdReuse),
            19 => Some(Self::ExportPreflight),
            20 => Some(Self::CommittedExport),
            21 => Some(Self::SubmissionUncertain),
            22 => Some(Self::ExecutionUncertain),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochError {
    DigestMismatch,
    DeploymentMismatch,
    ModeChange,
    NonIncreasing,
    SchemaDowngrade,
    MissingCurrentWindow,
    CorruptCurrentWindow,
    Overlap,
    Gap,
    RelaxedCutoff,
    RoleChange,
    DelegatedPromotion,
    ComponentReuse,
    InactiveNext,
    EventOverlap,
    SameSecond,
    InvalidBounds,
    TimestampOverflow,
    EmptyTrust,
    IntervalCount,
    AlreadyInstalled,
    IntervalMismatch,
    MissingActiveWindow,
    CorruptActiveWindow,
    InactiveCurrent,
    CorruptBounds,
    DuplicateWindow,
    ScheduleMismatch,
    MissingWindow,
    Discontinuous,
    HistoricalRoleChange,
    HistoricalComponentReuse,
    DelegatedComponentReuse,
    EpochMismatch,
    StoredDeploymentMismatch,
    StoredDigestMismatch,
    SharedComponent,
    OwnershipMismatch,
    MissingOwner,
    ConflictingOwner,
    MissingSchedule,
}
impl core::fmt::Display for EpochError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::DigestMismatch => "new epoch policy_digest does not match pinned expected_policy_digest",
            Self::DeploymentMismatch => "epoch deployment mismatch",
            Self::ModeChange => "enforcement mode cannot change after provisioning",
            Self::NonIncreasing => "new policy epoch must strictly increase",
            Self::SchemaDowngrade => "new policy schema cannot downgrade below current epoch schema",
            Self::MissingCurrentWindow => "current epoch has no persisted effective window; cannot activate rotation",
            Self::CorruptCurrentWindow => "corrupt persisted effective window on current epoch",
            Self::Overlap => "new epoch effective window overlaps or invalidates current epoch",
            Self::Gap => "new epoch effective window leaves a gap after current epoch",
            Self::RelaxedCutoff => "new epoch cannot clear or relax historical key revocation cutoff",
            Self::RoleChange => "new epoch cannot change trust role for an existing key ID",
            Self::DelegatedPromotion => "new epoch cannot promote a previously delegated/leaf key into a trust role",
            Self::ComponentReuse => "new epoch reuses a component public key under a different key ID (RFC 10073 §9.3)",
            Self::InactiveNext => "current time is outside the new epoch's pinned effective window",
            Self::EventOverlap => "new epoch valid_from must be strictly greater than the last recorded event timestamp",
            Self::SameSecond => "new epoch cannot activate in the same second as a prior recorded event; wait for the next second",
            Self::InvalidBounds => "epoch effective window must satisfy valid_from < valid_until",
            Self::TimestampOverflow => "epoch effective window exceeds supported timestamp range",
            Self::EmptyTrust => "trust bundle has no entries",
            Self::IntervalCount => "migration requires exactly one interval per stored epoch",
            Self::AlreadyInstalled => "refusing to replace existing epoch windows",
            Self::IntervalMismatch => "pinned interval epoch or policy digest disagrees with stored history",
            Self::MissingActiveWindow => "active epoch is missing persisted effective window",
            Self::CorruptActiveWindow => "corrupt persisted effective window on active epoch",
            Self::InactiveCurrent => "current time is outside the active epoch's pinned effective window",
            Self::CorruptBounds => "corrupt epoch_windows bounds (valid_from < valid_until required)",
            Self::DuplicateWindow => "duplicate epoch in epoch_windows",
            Self::ScheduleMismatch => "epoch_windows does not match stored policy epochs 1-to-1",
            Self::MissingWindow => "stored epoch missing entry in epoch_windows",
            Self::Discontinuous => "persisted epoch_windows are not contiguous and non-overlapping",
            Self::HistoricalRoleChange => "existing epoch history changed trust role for a key ID",
            Self::HistoricalComponentReuse => "existing epoch history reuses a component public key across key IDs",
            Self::DelegatedComponentReuse => "recorded delegated history reuses a component public key across key IDs",
            Self::EpochMismatch => "epochs.epoch key disagrees with encoded policy epoch",
            Self::StoredDeploymentMismatch => "epochs row deployment disagrees with expected deployment",
            Self::StoredDigestMismatch => "cached epochs.policy_digest disagrees with policy bytes",
            Self::SharedComponent => "existing history reuses a component public key across key IDs",
            Self::OwnershipMismatch => "component ownership disagrees with replay",
            Self::MissingOwner => "missing component ownership after replay",
            Self::ConflictingOwner => "conflicting component ownership",
            Self::MissingSchedule => "missing epoch windows: use migrate-epoch-windows with independently pinned --effective-intervals",
        })
    }
}
impl EpochError {
    const fn code(self) -> ErrorCode {
        match self {
            Self::Overlap
            | Self::Gap
            | Self::InactiveNext
            | Self::EventOverlap
            | Self::SameSecond
            | Self::InactiveCurrent => ErrorCode::Conflict,
            _ => ErrorCode::State,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptError {
    IndexMismatch,
    NegativeStart,
    InvalidShape,
    Missing,
    NotPending,
    EvidenceMismatch,
    MissingIncomplete,
    InvalidOutcome,
}
impl core::fmt::Display for AttemptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::IndexMismatch => "incomplete attempt index disagrees with replay",
            Self::NegativeStart => "negative attempt start time",
            Self::InvalidShape => "inconsistent incomplete attempt",
            Self::Missing => "missing attempt",
            Self::NotPending => "attempt is no longer pending",
            Self::EvidenceMismatch => "persisted attempt bytes do not match verified submission",
            Self::MissingIncomplete => "missing incomplete attempt",
            Self::InvalidOutcome => "invalid stored outcome",
        })
    }
}
impl AttemptError {
    const fn code(self) -> ErrorCode {
        match self {
            Self::NotPending | Self::EvidenceMismatch => ErrorCode::Conflict,
            _ => ErrorCode::State,
        }
    }
}

/// A nonempty sidecar must contain complete epoch pairs for this deployment.
#[derive(Debug, Clone)]
pub enum SidecarError {
    Truncated,
    Oversized { length: u32, limit: u32 },
    Policy(ProtocolError),
    Trust(ProtocolError),
    Epoch(CryptoError),
    DeploymentMismatch,
    Empty,
    Read(Arc<std::io::Error>),
}

impl core::fmt::Display for SidecarError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated epoch pair"),
            Self::Oversized { length, limit } => write!(f, "blob length {length} exceeds {limit}"),
            Self::Policy(e) => write!(f, "invalid policy: {e}"),
            Self::Trust(e) => write!(f, "invalid trust bundle: {e}"),
            Self::Epoch(e) => write!(f, "invalid epoch: {e}"),
            Self::DeploymentMismatch => f.write_str("different deployment"),
            Self::Empty => f.write_str("missing epoch entries"),
            Self::Read(e) => write!(f, "read failed: {e}"),
        }
    }
}

impl std::error::Error for SidecarError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy(e) | Self::Trust(e) => Some(e),
            Self::Epoch(e) => Some(e),
            Self::Read(e) => Some(e.as_ref()),
            _ => None,
        }
    }
}

impl From<SidecarError> for RuntimeError {
    fn from(reason: SidecarError) -> Self {
        Self::Sidecar(reason)
    }
}

#[derive(Debug, Clone)]
pub enum RuntimeError {
    /// Multiple lifecycle steps failed. Single failures retain their original variant.
    Session {
        operation: Option<Box<RuntimeError>>,
        checkpoint: Option<Box<RuntimeError>>,
        export: Option<Box<RuntimeError>>,
    },
    Sidecar(SidecarError),
    ExportConflict {
        record: u64,
    },
    Epoch(EpochError),
    Attempt(AttemptError),
    Replay(CryptoError),
    WorkspaceChanged,
    IpcDeadline,
    AuthorizationDeadline,
    CheckpointDebt {
        source: Box<RuntimeError>,
        debt: Box<RuntimeError>,
    },
    Remote {
        code: ErrorCode,
        diagnostic: String,
    },
    /// Authorization committed, but the final effect could not be confirmed.
    ExecutionUncertain {
        receipt: Box<ActionResult>,
        source: Box<RuntimeError>,
    },
    CheckpointRequired,
    PendingAttempts,
    WrongPrincipal,
    ActionIdReuse,
    OrderIdReuse,

    Protocol(ProtocolError),
    Crypto(CryptoError),
    Json(JsonError),
    State(String),
    Filesystem(String),
    Mcp(String),
    ExportPreflight(Box<RuntimeError>),
    /// The request may have reached the gateway, but no trustworthy result arrived.
    SubmissionUncertain(Box<RuntimeError>),
    CommittedExport {
        receipt: Box<ActionResult>,
        source: Box<RuntimeError>,
    },
    /// The checkpoint is durable. Its publication failed after the log commit.
    Publication {
        index: u64,
        hash: Box<[u8; 64]>,
        exports_published: bool,
        source: Box<RuntimeError>,
    },
    Clock(&'static str),
    Backend(String),
    Executor(String),
    Conflict(&'static str),
    AuditHalted,
    RandomFailure,
}

impl RuntimeError {
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::Session { .. } => ErrorCode::State,
            Self::Epoch(reason) => reason.code(),
            Self::Attempt(reason) => reason.code(),
            Self::Replay(_) | Self::CheckpointDebt { .. } | Self::IpcDeadline => ErrorCode::State,
            Self::WorkspaceChanged => ErrorCode::Conflict,
            Self::AuthorizationDeadline => ErrorCode::Backend,
            Self::Remote { code, .. } => *code,
            Self::Protocol(_) => ErrorCode::Protocol,
            Self::Crypto(_) => ErrorCode::Crypto,
            Self::Json(_) => ErrorCode::Json,
            Self::State(_) | Self::Sidecar(_) | Self::ExportConflict { .. } => ErrorCode::State,
            Self::Filesystem(_) => ErrorCode::Filesystem,
            Self::Mcp(_) => ErrorCode::Mcp,
            Self::Clock(_) => ErrorCode::Clock,
            Self::Backend(_) => ErrorCode::Backend,
            Self::Executor(_) => ErrorCode::Executor,
            Self::Conflict(_) => ErrorCode::Conflict,
            Self::AuditHalted => ErrorCode::AuditHalted,
            Self::RandomFailure => ErrorCode::RandomFailure,
            Self::Publication { .. } => ErrorCode::Publication,
            Self::CheckpointRequired => ErrorCode::CheckpointRequired,
            Self::PendingAttempts => ErrorCode::PendingAttempts,
            Self::WrongPrincipal => ErrorCode::WrongPrincipal,
            Self::ActionIdReuse => ErrorCode::ActionIdReuse,
            Self::OrderIdReuse => ErrorCode::OrderIdReuse,
            Self::ExportPreflight(_) => ErrorCode::ExportPreflight,
            Self::CommittedExport { .. } => ErrorCode::CommittedExport,
            Self::SubmissionUncertain(_) => ErrorCode::SubmissionUncertain,
            Self::ExecutionUncertain { .. } => ErrorCode::ExecutionUncertain,
        }
    }
}

impl From<ProtocolError> for RuntimeError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}
impl From<CryptoError> for RuntimeError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}
impl From<JsonError> for RuntimeError {
    fn from(e: JsonError) -> Self {
        Self::Json(e)
    }
}

impl core::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Session { operation, checkpoint, export } => {
                f.write_str("gateway session failed")?;
                for (stage, error) in [("operation", operation), ("checkpoint", checkpoint), ("export", export)] {
                    if let Some(error) = error {
                        write!(f, ", {stage}: {error}")?;
                    }
                }
                Ok(())
            }
            Self::Epoch(reason) => write!(f, "epoch error: {reason}"),
            Self::Attempt(reason) => write!(f, "attempt error: {reason}"),
            Self::Replay(source) => write!(f, "startup log replay failed: {source}"),
            Self::WorkspaceChanged => f.write_str("conflict: bound workspace root directory changed or moved since gateway open"),
            Self::IpcDeadline => f.write_str("IPC deadline exceeded"),
            Self::AuthorizationDeadline => f.write_str("authorization evaluation/signing exceeded bounded deadline"),
            Self::CheckpointDebt { source, debt } => write!(f, "checkpoint failed ({source}), persisting checkpoint debt also failed ({debt})"),
            Self::Remote { diagnostic, .. } => f.write_str(diagnostic),
            Self::ExecutionUncertain { receipt, source } => write!(f, "authorized receipt_id={} execution uncertain, reconcile before retrying: {source}", capgate_protocol::to_hex(receipt.auth_receipt_id.as_bytes())),
            Self::CheckpointRequired => f.write_str("conflict: pending required checkpoint must succeed before admitting new work"),
            Self::PendingAttempts => f.write_str("conflict: incomplete PENDING/CLAIMED attempts exist; run recover_incomplete before admitting new work"),
            Self::WrongPrincipal => f.write_str("conflict: authenticated peer does not match submission principal"),
            Self::ActionIdReuse => f.write_str("conflict: action_id reused with different signed bytes"),
            Self::OrderIdReuse => f.write_str("conflict: order_id reused with different signed bytes"),
            Self::Protocol(e) => write!(f, "protocol error: {e}"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::Json(e) => write!(f, "json error: {e}"),
            Self::Mcp(m) => f.write_str(m),
            Self::ExportPreflight(source) => write!(f, "export preflight failed: {source}"),
            Self::SubmissionUncertain(source) => write!(
                f,
                "submission outcome unknown, reconcile before retrying: {source}"
            ),
            Self::CommittedExport { receipt, source } => write!(
                f,
                "committed receipt_id={} but export failed: {source}",
                capgate_protocol::to_hex(receipt.auth_receipt_id.as_bytes())
            ),
            Self::Filesystem(m) => f.write_str(m),
            Self::Publication {
                index,
                exports_published,
                source,
                ..
            } => write!(
                f,
                "checkpoint {index} committed (exports published={exports_published}): {source}"
            ),
            Self::Sidecar(reason) => write!(f, "cannot overwrite existing sidecar: {reason}"),
            Self::ExportConflict { record } => write!(f, "export conflict at record {record}"),
            Self::State(m) => write!(f, "state error: {m}"),
            Self::Clock(m) => write!(f, "clock error: {m}"),
            Self::Backend(m) => write!(f, "backend error: {m}"),
            Self::Executor(m) => write!(f, "executor error: {m}"),
            Self::Conflict(m) => write!(f, "conflict: {m}"),
            Self::AuditHalted => write!(
                f,
                "admissions halted due to unrecoverable audit export failure"
            ),
            Self::RandomFailure => write!(f, "CSPRNG failure"),
        }
    }
}

impl std::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Session {
                operation,
                checkpoint,
                export,
            } => operation
                .as_deref()
                .or(checkpoint.as_deref())
                .or(export.as_deref())
                .map(|error| error as &(dyn std::error::Error + 'static)),
            Self::Sidecar(reason) => Some(reason),
            Self::Protocol(e) => Some(e),
            Self::Crypto(e) | Self::Replay(e) => Some(e),
            Self::Json(e) => Some(e),
            Self::Publication { source, .. }
            | Self::CheckpointDebt { source, .. }
            | Self::ExecutionUncertain { source, .. }
            | Self::ExportPreflight(source)
            | Self::SubmissionUncertain(source)
            | Self::CommittedExport { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}
