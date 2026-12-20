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

#[derive(Debug, Clone)]
pub enum RuntimeError {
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
        detail: String,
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
            Self::Remote { code, .. } => *code,
            Self::Protocol(_) => ErrorCode::Protocol,
            Self::Crypto(_) => ErrorCode::Crypto,
            Self::Json(_) => ErrorCode::Json,
            Self::State(_) => ErrorCode::State,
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
            Self::Remote{diagnostic,..}=>f.write_str(diagnostic),
            Self::ExecutionUncertain{receipt,source}=>write!(f,"authorized receipt_id={} execution uncertain, reconcile before retrying: {source}",capgate_protocol::to_hex(receipt.auth_receipt_id.as_bytes())),
            Self::CheckpointRequired=>f.write_str("conflict: pending required checkpoint must succeed before admitting new work"),
            Self::PendingAttempts=>f.write_str("conflict: incomplete PENDING/CLAIMED attempts exist; run recover_incomplete before admitting new work"),
            Self::WrongPrincipal=>f.write_str("conflict: authenticated peer does not match submission principal"),
            Self::ActionIdReuse=>f.write_str("conflict: action_id reused with different signed bytes"),
            Self::OrderIdReuse=>f.write_str("conflict: order_id reused with different signed bytes"),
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
                detail,
                ..
            } => write!(
                f,
                "checkpoint {index} committed (exports published={exports_published}): {detail}"
            ),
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
            Self::Protocol(e) => Some(e),
            Self::Crypto(e) => Some(e),
            Self::Json(e) => Some(e),
            Self::ExecutionUncertain { source, .. }
            | Self::ExportPreflight(source)
            | Self::SubmissionUncertain(source)
            | Self::CommittedExport { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}
