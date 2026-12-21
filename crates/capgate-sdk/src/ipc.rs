//! Pure-Rust caller Unix domain socket IPC client (`CGIP` v2) for `capgate-sdk`.
//!
//! Allows external Rust SDK consumers to authenticate to `capgate serve`, query `next_seq`, and
//! submit signed `ActionSubmission` / `RevokeSubmission` payloads without pulling in
//! `capgate-runtime` or `rusqlite` (preserving Spec 0003 dependency boundaries).

use crate::SdkError;
use capgate_crypto::{
    CryptoError, KeyPair, key_id, policy_digest, random_nonce_32, raw_sha512, verify_channel_auth,
};
use capgate_protocol::{
    DecisionFrameV1, DecisionKind, EncodedKey, ExecOutcome, ObjectId, PolicyRecord, ProtocolError,
    Reader, Writer,
};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const IPC_MAGIC: &[u8; 4] = b"CGIP";
const IPC_VERSION: u16 = 2;
const MAX_REQUEST: usize = 512 * 1024;
const MAX_EXEC_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESPONSE: usize = MAX_EXEC_READ_BYTES + 16 * 1024;
const MAX_HANDSHAKE: usize = 16 * 1024;
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

const KIND_CLIENT_HELLO: u8 = 0;
const KIND_SERVER_HELLO: u8 = 1;
const KIND_CLIENT_AUTH: u8 = 2;
const KIND_AUTH_OK: u8 = 3;
const KIND_REQUEST: u8 = 4;
const KIND_RESPONSE: u8 = 5;
const KIND_ERROR: u8 = 0xff;

const METHOD_NEXT_SEQ: u8 = 1;
const METHOD_ACTION_REPORT: u8 = 6;
const METHOD_REVOKE_REPORT: u8 = 7;
const REPORT_VERSION: u8 = 2;

/// Gateway-returned decision receipt and optional execution output over Unix IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerActionResult {
    pub auth_receipt_id: ObjectId,
    pub decision: DecisionFrameV1,
    pub replayed: bool,
    pub outcome: Option<ExecOutcome>,
    pub output: Option<Vec<u8>>,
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
        let (policy, _) = exchange(&socket, expected_gateway_pub, principal_key, None, None)
            .map_err(SdkError::Ipc)?;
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
        decode_report(METHOD_ACTION_REPORT, &reply).map_err(SdkError::Ipc)
    }

    pub fn submit_revoke_report(
        &mut self,
        bytes: &[u8],
    ) -> Result<CallerPublicationReport, SdkError> {
        let reply = self
            .call_method(METHOD_REVOKE_REPORT, bytes)
            .map_err(SdkError::Ipc)?;
        decode_report(METHOD_REVOKE_REPORT, &reply).map_err(SdkError::Ipc)
    }

    fn call_method(&mut self, method: u8, payload: &[u8]) -> Result<Vec<u8>, IpcClientError> {
        if payload.len() > capgate_protocol::MAX_RECORD_BYTES {
            return Err(IpcClientError::Transport(
                "IPC request payload exceeds MAX_RECORD_BYTES".into(),
            ));
        }
        let (policy, body) = exchange(
            &self.socket,
            &self.gateway,
            self.principal,
            Some(&self.policy),
            Some((method, payload)),
        )?;
        let reply = decode_method_body(method, &body)?.to_vec();
        self.policy = policy;
        Ok(reply)
    }
}

fn header(kind: u8) -> Writer {
    let mut w = Writer::new();
    w.write_bytes(IPC_MAGIC);
    w.write_u16(IPC_VERSION);
    w.write_u8(kind);
    w
}

fn expect_header(r: &mut Reader<'_>, kind: u8) -> Result<(), IpcClientError> {
    if &r.read_array::<4>()? != IPC_MAGIC || r.read_u16()? != IPC_VERSION || r.read_u8()? != kind {
        return Err(IpcClientError::Transport("invalid IPC envelope".into()));
    }
    Ok(())
}

fn hello_transcript(
    client: &[u8; 32],
    server: &[u8; 32],
    policy: &PolicyRecord,
    gateway: &[u8; 32],
) -> Vec<u8> {
    let mut w = header(KIND_SERVER_HELLO);
    w.write_bytes(client);
    w.write_bytes(server);
    w.write_bytes(policy_digest(policy).as_bytes());
    w.write_bytes(gateway);
    w.into_bytes()
}

fn bind_request(transcript: &mut Vec<u8>, principal: &[u8; 32], request: &[u8]) {
    transcript.extend_from_slice(principal);
    transcript.extend_from_slice(&raw_sha512(request));
}

fn unconfirmed(method: u8, source: IpcClientError) -> IpcClientError {
    if matches!(method, METHOD_ACTION_REPORT | METHOD_REVOKE_REPORT) {
        IpcClientError::SubmissionUncertain(Box::new(source))
    } else {
        source
    }
}

fn exchange(
    socket: &Path,
    gateway: &EncodedKey,
    principal: &KeyPair,
    previous: Option<&PolicyRecord>,
    call: Option<(u8, &[u8])>,
) -> Result<(PolicyRecord, Vec<u8>), IpcClientError> {
    let request = if let Some((method, payload)) = call {
        let mut w = header(KIND_REQUEST);
        w.write_u8(method);
        w.write_blob(payload);
        w.into_bytes()
    } else {
        Vec::new()
    };
    let meta = std::fs::symlink_metadata(socket)
        .map_err(|e| IpcClientError::Transport(format!("stat gateway socket: {e}")))?;
    if !meta.file_type().is_socket() || !matches!(meta.mode() & 0o7777, 0o600 | 0o660) {
        return Err(IpcClientError::Transport(
            "expected a 0600 or 0660 Unix socket".into(),
        ));
    }
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| IpcClientError::Transport(format!("connect gateway socket: {e}")))?;
    stream
        .set_nonblocking(true)
        .map_err(|e| IpcClientError::Transport(format!("IPC I/O: {e}")))?;
    let client_nonce = random_nonce_32()?;
    let mut init = header(KIND_CLIENT_HELLO);
    init.write_bytes(&client_nonce);
    let deadline = Instant::now() + RESPONSE_TIMEOUT;
    write_frame(&mut stream, &init.into_bytes(), MAX_HANDSHAKE, deadline)?;
    let hello = read_frame(&mut stream, MAX_HANDSHAKE, deadline)?;
    let mut r = Reader::new(&hello);
    expect_header(&mut r, KIND_SERVER_HELLO)?;
    let server_nonce = r.read_array::<32>()?;
    let policy = PolicyRecord::decode_exact(r.read_blob(4096, "ipc.policy")?)?;
    let sig = r.read_blob(8192, "ipc.server_sig")?;
    r.finish()?;
    let mut transcript = hello_transcript(&client_nonce, &server_nonce, &policy, &key_id(gateway));
    verify_channel_auth(gateway, b"server-hello", &transcript, sig)?;
    if let Some(old) = previous
        && (old.deployment != policy.deployment
            || policy.epoch < old.epoch
            || (policy.epoch == old.epoch && old != &policy))
    {
        return Err(IpcClientError::PolicyConflict(
            "gateway deployment or policy history changed",
        ));
    }
    bind_request(&mut transcript, &principal.kid(), &request);
    let signature = principal.sign_channel_auth(b"client-auth", &transcript)?;
    let mut auth = header(KIND_CLIENT_AUTH);
    auth.write_blob(&principal.public_key().to_bytes());
    auth.write_blob(&request);
    auth.write_blob(&signature);
    let uncertain = |e| match call {
        Some((method, _)) => unconfirmed(method, e),
        None => e,
    };
    write_frame(&mut stream, &auth.into_bytes(), MAX_REQUEST, deadline).map_err(uncertain)?;
    let raw = read_frame(&mut stream, MAX_RESPONSE, Instant::now() + RESPONSE_TIMEOUT)
        .map_err(uncertain)?;
    let body = verify_reply(gateway, transcript, &raw, request.is_empty()).map_err(uncertain)?;
    Ok((policy, body.to_vec()))
}

fn verify_reply<'a>(
    gateway: &EncodedKey,
    mut transcript: Vec<u8>,
    raw: &'a [u8],
    handshake: bool,
) -> Result<&'a [u8], IpcClientError> {
    let mut r = Reader::new(raw);
    let body = r.read_blob(MAX_RESPONSE, "ipc.response")?;
    let sig = r.read_blob(8192, "ipc.response_sig")?;
    r.finish()?;
    transcript.extend_from_slice(&raw_sha512(body));
    verify_channel_auth(gateway, b"server-response", &transcript, sig)?;
    let mut r = Reader::new(body);
    if handshake {
        expect_header(&mut r, KIND_AUTH_OK)?;
        r.finish()?;
    }
    Ok(body)
}

fn decode_method_body(method: u8, body: &[u8]) -> Result<&[u8], IpcClientError> {
    let mut r = Reader::new(body);
    if body.get(6) == Some(&KIND_ERROR) {
        expect_header(&mut r, KIND_ERROR).map_err(|e| unconfirmed(method, e))?;
        let msg = read_diagnostic(&mut r).map_err(|e| unconfirmed(method, e))?;
        r.finish().map_err(|e| unconfirmed(method, e.into()))?;
        return Err(IpcClientError::Transport(msg));
    }
    expect_header(&mut r, KIND_RESPONSE).map_err(|e| unconfirmed(method, e))?;
    if r.read_u8().map_err(|e| unconfirmed(method, e.into()))? != method {
        return Err(unconfirmed(
            method,
            IpcClientError::Transport("IPC response method mismatch".into()),
        ));
    }
    Ok(&body[r.position()..])
}

fn read_diagnostic(r: &mut Reader<'_>) -> Result<String, IpcClientError> {
    let msg = std::str::from_utf8(r.read_blob(MAX_REQUEST, "ipc.error")?)
        .map_err(|_| IpcClientError::Transport("invalid UTF-8 in IPC error".into()))?;
    Ok(msg.into())
}

fn read_failure(r: &mut Reader<'_>) -> Result<IpcClientError, IpcClientError> {
    let code = r.read_u8()?;
    if !(1..=21).contains(&code) || matches!(code, 18..=21) {
        return Err(IpcClientError::Transport("invalid IPC failure code".into()));
    }
    Ok(IpcClientError::Remote {
        code,
        diagnostic: read_diagnostic(r)?,
    })
}

fn decode_report(method: u8, body: &[u8]) -> Result<CallerPublicationReport, IpcClientError> {
    parse_report(method, body).map_err(|e| match e {
        IpcClientError::ExportPreflight(_)
        | IpcClientError::Remote { .. }
        | IpcClientError::ExecutionUncertain { .. } => e,
        other => IpcClientError::SubmissionUncertain(Box::new(other)),
    })
}

fn parse_report(method: u8, body: &[u8]) -> Result<CallerPublicationReport, IpcClientError> {
    let mut r = Reader::new(body);
    if r.read_u8()? != REPORT_VERSION {
        return Err(IpcClientError::Transport(
            "unsupported publication report version".into(),
        ));
    }
    let status = r.read_u8()?;
    let export = match status {
        0 => Ok(None),
        1 => Ok(Some(r.read_u64()?)),
        2 => Err(read_failure(&mut r)?),
        3 | 4 => {
            let source = read_failure(&mut r)?;
            r.finish()?;
            return Err(if status == 3 {
                IpcClientError::ExportPreflight(Box::new(source))
            } else {
                source
            });
        }
        5 => {
            let source = read_failure(&mut r)?;
            let receipt = decode_action_reply(&body[r.position()..])?;
            if method != METHOD_ACTION_REPORT
                || receipt.decision.decision != DecisionKind::Allow
                || receipt.replayed
                || receipt.outcome.is_some()
                || receipt.output.is_some()
            {
                return Err(IpcClientError::Transport(
                    "invalid uncertain receipt".into(),
                ));
            }
            return Err(IpcClientError::ExecutionUncertain {
                receipt: Box::new(receipt),
                source: Box::new(source),
            });
        }
        _ => {
            return Err(IpcClientError::Transport(
                "invalid publication status".into(),
            ));
        }
    };
    let receipt = decode_action_reply(&body[r.position()..])?;
    let valid = match (method, receipt.decision.decision) {
        (METHOD_ACTION_REPORT, DecisionKind::Allow) if receipt.replayed => receipt.output.is_none(),
        (METHOD_ACTION_REPORT, DecisionKind::Allow) => match receipt.outcome {
            Some(ExecOutcome::Succeeded) => receipt.output.is_some(),
            Some(_) => receipt.output.is_none(),
            None => false,
        },
        (METHOD_ACTION_REPORT, DecisionKind::Deny)
        | (METHOD_REVOKE_REPORT, DecisionKind::RevokedAck) => {
            receipt.outcome.is_none() && receipt.output.is_none()
        }
        _ => false,
    };
    if !valid {
        return Err(ProtocolError::DecisionMismatch(
            "inconsistent method, decision, replay flag, outcome or output",
        )
        .into());
    }
    Ok(CallerPublicationReport { receipt, export })
}

fn decode_action_reply(body: &[u8]) -> Result<CallerActionResult, IpcClientError> {
    let mut r = Reader::new(body);
    let auth_receipt_id = ObjectId::from_bytes(r.read_array::<16>()?)?;
    let decision = DecisionFrameV1::decode_exact(r.read_blob(256, "ipc.decision")?)?;
    let replayed = match r.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(IpcClientError::Transport("invalid replayed flag".into())),
    };
    let outcome = match r.read_u8()? {
        0 => None,
        v => Some(
            ExecOutcome::from_u8(v)
                .ok_or_else(|| IpcClientError::Transport("invalid ExecOutcome".into()))?,
        ),
    };
    let has_output = match r.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(IpcClientError::Transport("invalid output flag".into())),
    };
    let out_bytes = r.read_blob(MAX_EXEC_READ_BYTES, "ipc.output")?.to_vec();
    r.finish()?;
    if !has_output && !out_bytes.is_empty() {
        return Err(IpcClientError::Transport(
            "non-empty output payload when output flag is 0".into(),
        ));
    }
    Ok(CallerActionResult {
        auth_receipt_id,
        decision,
        replayed,
        outcome,
        output: has_output.then_some(out_bytes),
    })
}

fn wait_for(
    stream: &UnixStream,
    events: libc::c_short,
    deadline: Instant,
) -> Result<(), IpcClientError> {
    use std::os::fd::AsRawFd;
    let mut pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events,
        revents: 0,
    };
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(IpcClientError::DeadlineExceeded);
        }
        let millis = left.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: pfd is a single live pollfd on the stack and stream owns its fd throughout.
        match unsafe { libc::poll(&mut pfd, 1, millis) } {
            n if n > 0 => return Ok(()),
            0 => continue,
            _ => {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(IpcClientError::Transport(format!("IPC poll: {err}")));
                }
            }
        }
    }
}

fn write_frame(
    stream: &mut UnixStream,
    payload: &[u8],
    limit: usize,
    deadline: Instant,
) -> Result<(), IpcClientError> {
    if payload.is_empty() || payload.len() > limit {
        return Err(IpcClientError::Transport(
            "IPC frame size out of bounds".into(),
        ));
    }
    for mut part in [&(payload.len() as u32).to_be_bytes()[..], payload] {
        while !part.is_empty() {
            wait_for(stream, libc::POLLOUT, deadline)?;
            match stream.write(part) {
                Ok(0) => return Err(IpcClientError::Transport("short IPC write".into())),
                Ok(n) => part = &part[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(IpcClientError::Transport(format!("IPC write: {e}"))),
            }
        }
    }
    Ok(())
}

fn read_frame(
    stream: &mut UnixStream,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, IpcClientError> {
    let mut fill = |mut buf: &mut [u8]| -> Result<(), IpcClientError> {
        while !buf.is_empty() {
            wait_for(stream, libc::POLLIN, deadline)?;
            match stream.read(buf) {
                Ok(0) => return Err(IpcClientError::Transport("incomplete IPC frame".into())),
                Ok(n) => buf = &mut buf[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(IpcClientError::Transport(format!("IPC read: {e}"))),
            }
        }
        Ok(())
    };
    let mut len_buf = [0; 4];
    fill(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > limit {
        return Err(IpcClientError::Transport(
            "IPC frame length out of bounds".into(),
        ));
    }
    let mut buf = vec![0; len];
    fill(&mut buf)?;
    Ok(buf)
}
