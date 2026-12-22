//! Pure-Rust caller Unix domain socket IPC client (`CGIP` v2) for `capgate-sdk`.
//!
//! Delegates transport framing, mutual handshake, and partial-outcome report decoding to
//! `capgate_crypto::ipc_wire` while keeping `capgate-sdk` free of `capgate-runtime` and `rusqlite`
//! (Spec 0003).

use crate::SdkError;
use capgate_crypto::ipc_wire::{
    ExpectedPolicy, IpcWireError, IpcWireReceipt, IpcWireReport, METHOD_ACTION_REPORT,
    METHOD_NEXT_SEQ, METHOD_REVOKE_REPORT, decode_ipc_method_body, decode_ipc_report,
    ipc_client_exchange,
};
use capgate_crypto::{CryptoError, KeyPair};
use capgate_protocol::{
    DecisionFrameV1, EncodedKey, ExecOutcome, ObjectId, PolicyRecord, ProtocolError, Reader,
};
use std::path::{Path, PathBuf};

/// Gateway-returned decision receipt and optional execution output over Unix IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerActionResult {
    pub auth_receipt_id: ObjectId,
    pub decision: DecisionFrameV1,
    pub replayed: bool,
    pub outcome: Option<ExecOutcome>,
    pub output: Option<Vec<u8>>,
}

impl From<IpcWireReceipt> for CallerActionResult {
    fn from(r: IpcWireReceipt) -> Self {
        Self {
            auth_receipt_id: r.auth_receipt_id,
            decision: r.decision,
            replayed: r.replayed,
            outcome: r.outcome,
            output: r.output,
        }
    }
}

/// Receipt paired with post-commit export status from a live `capgate serve` daemon.
#[derive(Debug)]
#[must_use]
pub struct CallerPublicationReport {
    pub receipt: CallerActionResult,
    pub export: Result<Option<u64>, IpcClientError>,
}

impl CallerPublicationReport {
    pub fn into_receipt(self) -> Result<CallerActionResult, IpcClientError> {
        match self.export {
            Ok(_) => Ok(self.receipt),
            Err(source) => Err(IpcClientError::CommittedExport {
                receipt: Box::new(self.receipt),
                source: Box::new(source),
            }),
        }
    }
}

impl From<IpcWireReport> for CallerPublicationReport {
    fn from(rep: IpcWireReport) -> Self {
        Self {
            receipt: rep.receipt.into(),
            export: rep.export.map_err(IpcClientError::from),
        }
    }
}

/// Structured transport and partial-outcome errors preserving commit/dispatch uncertainty.
#[derive(Debug)]
pub enum IpcClientError {
    Protocol(ProtocolError),
    Crypto(CryptoError),
    DeadlineExceeded,
    PolicyConflict(&'static str),
    Transport(String),
    Remote {
        code: u8,
        diagnostic: String,
    },
    ExportPreflight(Box<IpcClientError>),
    CommittedExport {
        receipt: Box<CallerActionResult>,
        source: Box<IpcClientError>,
    },
    ExecutionUncertain {
        receipt: Box<CallerActionResult>,
        source: Box<IpcClientError>,
    },
    SubmissionUncertain(Box<IpcClientError>),
}

impl From<ProtocolError> for IpcClientError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

impl From<CryptoError> for IpcClientError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<IpcWireError> for IpcClientError {
    fn from(e: IpcWireError) -> Self {
        match e {
            IpcWireError::Protocol(p) => Self::Protocol(p),
            IpcWireError::Crypto(c) => Self::Crypto(c),
            IpcWireError::RandomFailure => Self::Crypto(CryptoError::RandomFailure),
            IpcWireError::DeadlineExceeded => Self::DeadlineExceeded,
            IpcWireError::PolicyConflict(m) => Self::PolicyConflict(m),
            IpcWireError::Transport(m) => Self::Transport(m),
            IpcWireError::Remote { code, diagnostic } => Self::Remote { code, diagnostic },
            IpcWireError::ExportPreflight(src) => Self::ExportPreflight(Box::new((*src).into())),
            IpcWireError::ExecutionUncertain { receipt, source } => Self::ExecutionUncertain {
                receipt: Box::new((*receipt).into()),
                source: Box::new((*source).into()),
            },
            IpcWireError::SubmissionUncertain(src) => {
                Self::SubmissionUncertain(Box::new((*src).into()))
            }
        }
    }
}

impl core::fmt::Display for IpcClientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "{e}"),
            Self::Crypto(e) => write!(f, "{e}"),
            Self::DeadlineExceeded => f.write_str("IPC deadline exceeded"),
            Self::PolicyConflict(m) => f.write_str(m),
            Self::Transport(m) => f.write_str(m),
            Self::Remote { code, diagnostic } => {
                write!(f, "remote gateway error (code {code}): {diagnostic}")
            }
            Self::ExportPreflight(src) => write!(f, "export preflight rejected: {src}"),
            Self::CommittedExport { receipt, source } => write!(
                f,
                "committed receipt {} but export failed: {source}",
                capgate_protocol::to_hex(receipt.auth_receipt_id.as_bytes())
            ),
            Self::ExecutionUncertain { receipt, source } => write!(
                f,
                "execution uncertain for committed receipt {}: {source}",
                capgate_protocol::to_hex(receipt.auth_receipt_id.as_bytes())
            ),
            Self::SubmissionUncertain(src) => {
                write!(
                    f,
                    "submission outcome uncertain (reconcile before retry): {src}"
                )
            }
        }
    }
}

impl std::error::Error for IpcClientError {}

/// Mutual-auth caller client bound to a leaf or issuer `KeyPair` and pinned gateway public key.
pub struct CallerClient<'a> {
    socket: PathBuf,
    gateway: EncodedKey,
    principal: &'a KeyPair,
    policy: PolicyRecord,
}

impl<'a> CallerClient<'a> {
    pub fn connect(
        socket_path: &Path,
        expected_gateway_pub: &EncodedKey,
        principal_key: &'a KeyPair,
    ) -> Result<Self, SdkError> {
        let socket = std::path::absolute(socket_path).map_err(|e| {
            SdkError::Ipc(IpcClientError::Transport(format!("resolve socket: {e}")))
        })?;
        let (policy, _) = ipc_client_exchange(
            &socket,
            expected_gateway_pub,
            principal_key,
            ExpectedPolicy::Unknown,
            None,
        )
        .map_err(|e| SdkError::Ipc(e.into()))?;
        Ok(Self {
            socket,
            gateway: expected_gateway_pub.clone(),
            principal: principal_key,
            policy,
        })
    }

    pub fn policy(&self) -> &PolicyRecord {
        &self.policy
    }

    pub fn next_seq(&mut self, chain_bytes: &[u8]) -> Result<u64, SdkError> {
        let response = self
            .call_method(METHOD_NEXT_SEQ, chain_bytes)
            .map_err(SdkError::Ipc)?;
        let mut r = Reader::new(&response);
        let seq = r.read_u64()?;
        r.finish()?;
        Ok(seq)
    }

    pub fn submit_action(&mut self, bytes: &[u8]) -> Result<CallerActionResult, SdkError> {
        self.submit_action_report(bytes)?
            .into_receipt()
            .map_err(SdkError::Ipc)
    }

    pub fn submit_revoke(&mut self, bytes: &[u8]) -> Result<CallerActionResult, SdkError> {
        self.submit_revoke_report(bytes)?
            .into_receipt()
            .map_err(SdkError::Ipc)
    }

    pub fn submit_action_report(
        &mut self,
        bytes: &[u8],
    ) -> Result<CallerPublicationReport, SdkError> {
        let reply = self
            .call_method(METHOD_ACTION_REPORT, bytes)
            .map_err(SdkError::Ipc)?;
        decode_ipc_report(METHOD_ACTION_REPORT, &reply)
            .map(CallerPublicationReport::from)
            .map_err(|e| SdkError::Ipc(e.into()))
    }

    pub fn submit_revoke_report(
        &mut self,
        bytes: &[u8],
    ) -> Result<CallerPublicationReport, SdkError> {
        let reply = self
            .call_method(METHOD_REVOKE_REPORT, bytes)
            .map_err(SdkError::Ipc)?;
        decode_ipc_report(METHOD_REVOKE_REPORT, &reply)
            .map(CallerPublicationReport::from)
            .map_err(|e| SdkError::Ipc(e.into()))
    }

    fn call_method(&mut self, method: u8, payload: &[u8]) -> Result<Vec<u8>, IpcClientError> {
        if payload.len() > capgate_protocol::MAX_RECORD_BYTES {
            return Err(IpcClientError::Transport(
                "IPC request payload exceeds MAX_RECORD_BYTES".into(),
            ));
        }
        let (policy, body) = ipc_client_exchange(
            &self.socket,
            &self.gateway,
            self.principal,
            ExpectedPolicy::AtLeast(&self.policy),
            Some((method, payload)),
        )?;
        let reply = decode_ipc_method_body(method, &body)?.to_vec();
        self.policy = policy;
        Ok(reply)
    }
}
