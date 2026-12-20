use super::*;
#[derive(Debug, Clone)]
pub enum RuntimeError {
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
            Self::ExportPreflight(source)
            | Self::SubmissionUncertain(source)
            | Self::CommittedExport { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}
