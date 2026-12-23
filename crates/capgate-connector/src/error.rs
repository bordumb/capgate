//! Shared constants and structured error types for Capgate connectors (`Spec 0034`).

use capgate_protocol::ProtocolError;
use capgate_runtime::RuntimeError;
use std::fmt;

/// Single collision-free `namespace_id` shared by all declarative and SDK connectors (`Spec 0034 §3.1`).
/// Namespaces 1..=9 are reserved by filesystem, demo/EE brokers, sessions, CUA (`8`), and outbound (`9`).
pub const NAMESPACE_CONNECTOR: u16 = 10;

/// Maximum raw size of a connector TOML definition file (`64 KiB`).
pub const MAX_CONNECTOR_FILE_BYTES: usize = 64 * 1024;

/// Maximum canonical resource path length (`Spec 0001` / `Spec 0034 §3.1`).
pub const MAX_RESOURCE_PATH_BYTES: usize = 128;

/// Maximum HTTP request body size (`64 KiB`).
pub const MAX_HTTP_REQUEST_BYTES: usize = 64 * 1024;

/// Maximum HTTP response or SDK stdout message size (`1 MiB`).
pub const MAX_REPLY_BYTES: usize = 1024 * 1024;

/// Structured errors across connector parsing, call encoding, HTTP/SDK execution, and credential scrubbing.
#[derive(Debug)]
pub enum ConnectorError {
    Parse {
        line: usize,
        message: String,
    },
    Schema(String),
    InvalidField {
        field: String,
        message: String,
    },
    DigestMismatch {
        connector: String,
    },
    UnknownConnector(String),
    UnknownOperation {
        connector: String,
        operation: String,
    },
    ZeroCost,
    CredentialMissing(String),
    CredentialUnauthorized(String),
    CredentialLeakDetected {
        encoding: &'static str,
    },
    LoginRefused(String),
    NetworkRefused(String),
    Tls(String),
    HttpProtocol(String),
    Timeout(String),
    ProgramFault(String),
    PinMismatch(String),
    Io(std::io::Error),
    Protocol(ProtocolError),
    Runtime(String),
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { line, message } => write!(f, "connector TOML line {line}: {message}"),
            Self::Schema(msg) => write!(f, "invalid connector file: {msg}"),
            Self::InvalidField { field, message } => {
                write!(f, "invalid field '{field}': {message}")
            }
            Self::DigestMismatch { connector } => {
                write!(
                    f,
                    "connector '{connector}' file digest does not match signed call"
                )
            }
            Self::UnknownConnector(name) => write!(f, "unknown connector '{name}'"),
            Self::UnknownOperation {
                connector,
                operation,
            } => {
                write!(
                    f,
                    "unknown operation '{operation}' on connector '{connector}'"
                )
            }
            Self::ZeroCost => f.write_str("request cost must be strictly positive (zero refused)"),
            Self::CredentialMissing(name) => write!(f, "missing required credential '{name}'"),
            Self::CredentialUnauthorized(name) => {
                write!(f, "connector requested undeclared credential '{name}'")
            }
            Self::CredentialLeakDetected { encoding } => {
                write!(f, "refused output containing secret material ({encoding})")
            }
            Self::LoginRefused(msg) => write!(f, "login failed: {msg}"),
            Self::NetworkRefused(msg) => write!(f, "network destination refused: {msg}"),
            Self::Tls(msg) => write!(f, "TLS error: {msg}"),
            Self::HttpProtocol(msg) => write!(f, "HTTP protocol error: {msg}"),
            Self::Timeout(msg) => write!(f, "connector operation timed out: {msg}"),
            Self::ProgramFault(msg) => write!(f, "connector program fault: {msg}"),
            Self::PinMismatch(msg) => write!(f, "connector pin verification failed: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Protocol(err) => write!(f, "protocol error: {err}"),
            Self::Runtime(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ConnectorError {}

impl From<std::io::Error> for ConnectorError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<ProtocolError> for ConnectorError {
    fn from(err: ProtocolError) -> Self {
        Self::Protocol(err)
    }
}

impl From<ConnectorError> for RuntimeError {
    fn from(err: ConnectorError) -> Self {
        RuntimeError::State(err.to_string())
    }
}

impl From<RuntimeError> for ConnectorError {
    fn from(err: RuntimeError) -> Self {
        Self::Runtime(err.to_string())
    }
}
