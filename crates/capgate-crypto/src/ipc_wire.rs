//! Shared mutually authenticated Unix domain socket IPC wire exchange (`CGIP` v2).
//!
//! Owns nonblocking frame I/O, handshake transcript binding, server-reply verification, and
//! partial-outcome publication report parsing so `capgate-sdk` and `capgate-runtime` never
//! duplicate wire classification while keeping `capgate-sdk` free of `rusqlite` (Spec 0003).

use crate::{
    CryptoError, KeyPair, key_id, policy_digest, random_nonce_32, raw_sha512, verify_channel_auth,
};
use capgate_protocol::{
    DecisionFrameV1, DecisionKind, EncodedKey, ExecOutcome, ObjectId, PolicyRecord, ProtocolError,
    Reader, Writer,
};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

pub const IPC_MAGIC: &[u8; 4] = b"CGIP";
pub const IPC_VERSION: u16 = 2;
pub const MAX_IPC_REQUEST: usize = 512 * 1024;
pub const MAX_IPC_EXEC_READ_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IPC_RESPONSE: usize = MAX_IPC_EXEC_READ_BYTES + 64 * 1024;
pub const MAX_IPC_HANDSHAKE: usize = 64 * 1024;
pub const MAX_IPC_SIGNATURE: usize = 64 * 1024;
pub const IPC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const IPC_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

pub const KIND_CLIENT_HELLO: u8 = 0;
pub const KIND_SERVER_HELLO: u8 = 1;
pub const KIND_CLIENT_AUTH: u8 = 2;
pub const KIND_AUTH_OK: u8 = 3;
pub const KIND_REQUEST: u8 = 4;
pub const KIND_RESPONSE: u8 = 5;
pub const KIND_ERROR: u8 = 0xff;

pub const METHOD_NEXT_SEQ: u8 = 1;
pub const METHOD_SUBMIT_ACTION: u8 = 2;
pub const METHOD_SUBMIT_REVOKE: u8 = 3;
pub const METHOD_ACTION_REPORT_V1: u8 = 4;
pub const METHOD_REVOKE_REPORT_V1: u8 = 5;
pub const METHOD_ACTION_REPORT: u8 = 6;
pub const METHOD_REVOKE_REPORT: u8 = 7;
pub const REPORT_VERSION: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcWireReceipt {
    pub auth_receipt_id: ObjectId,
    pub decision: DecisionFrameV1,
    pub replayed: bool,
    pub outcome: Option<ExecOutcome>,
    pub output: Option<Vec<u8>>,
}

#[derive(Debug)]
pub struct IpcWireReport {
    pub receipt: IpcWireReceipt,
    pub export: Result<Option<u64>, IpcWireError>,
}

#[derive(Debug)]
pub enum IpcWireError {
    Protocol(ProtocolError),
    Crypto(CryptoError),
    RandomFailure,
    DeadlineExceeded,
    PolicyConflict(&'static str),
    Transport(String),
    Remote {
        code: u8,
        diagnostic: String,
    },
    ExportPreflight(Box<IpcWireError>),
    ExecutionUncertain {
        receipt: Box<IpcWireReceipt>,
        source: Box<IpcWireError>,
    },
    SubmissionUncertain(Box<IpcWireError>),
}

impl From<ProtocolError> for IpcWireError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

impl From<CryptoError> for IpcWireError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::RandomFailure => Self::RandomFailure,
            other => Self::Crypto(other),
        }
    }
}

pub fn ipc_header(kind: u8) -> Writer {
    let mut w = Writer::new();
    w.write_bytes(IPC_MAGIC);
    w.write_u16(IPC_VERSION);
    w.write_u8(kind);
    w
}

pub fn expect_ipc_header(r: &mut Reader<'_>, kind: u8) -> Result<(), IpcWireError> {
    if &r.read_array::<4>()? != IPC_MAGIC || r.read_u16()? != IPC_VERSION || r.read_u8()? != kind {
        return Err(IpcWireError::Transport("invalid IPC envelope".into()));
    }
    Ok(())
}

pub fn hello_transcript(
    client: &[u8; 32],
    server: &[u8; 32],
    policy: &PolicyRecord,
    gateway: &[u8; 32],
) -> Vec<u8> {
    let mut w = ipc_header(KIND_SERVER_HELLO);
    w.write_bytes(client);
    w.write_bytes(server);
    w.write_bytes(policy_digest(policy).as_bytes());
    w.write_bytes(gateway);
    w.into_bytes()
}

pub fn bind_request(transcript: &mut Vec<u8>, principal: &[u8; 32], request: &[u8]) {
    transcript.extend_from_slice(principal);
    transcript.extend_from_slice(&raw_sha512(request));
}

pub fn unconfirmed(method: u8, source: IpcWireError) -> IpcWireError {
    if matches!(method, METHOD_ACTION_REPORT | METHOD_REVOKE_REPORT) {
        IpcWireError::SubmissionUncertain(Box::new(source))
    } else {
        source
    }
}

/// What the caller already knows about the gateway's policy. It is compared after the gateway has
/// proved its identity and before the request is sent, so a mismatch never has an effect.
#[derive(Clone, Copy)]
pub enum ExpectedPolicy<'a> {
    /// First contact: accept the policy that the gateway presents.
    Unknown,
    /// Accept this policy or a later epoch of the same deployment.
    AtLeast(&'a PolicyRecord),
    /// Accept only this policy.
    Exactly(&'a PolicyRecord),
}

impl ExpectedPolicy<'_> {
    fn accepts(self, presented: &PolicyRecord) -> bool {
        match self {
            Self::Unknown => true,
            Self::AtLeast(old) => {
                old == presented
                    || (old.deployment == presented.deployment && presented.epoch > old.epoch)
            }
            Self::Exactly(pinned) => pinned == presented,
        }
    }
}

pub fn ipc_client_exchange(
    socket: &Path,
    gateway: &EncodedKey,
    principal: &KeyPair,
    expected: ExpectedPolicy<'_>,
    call: Option<(u8, &[u8])>,
) -> Result<(PolicyRecord, Vec<u8>), IpcWireError> {
    let request = if let Some((method, payload)) = call {
        let mut w = ipc_header(KIND_REQUEST);
        w.write_u8(method);
        w.write_blob(payload);
        w.into_bytes()
    } else {
        Vec::new()
    };
    let meta = std::fs::symlink_metadata(socket)
        .map_err(|e| IpcWireError::Transport(format!("stat gateway socket: {e}")))?;
    if !meta.file_type().is_socket() || !matches!(meta.mode() & 0o7777, 0o600 | 0o660) {
        return Err(IpcWireError::Transport(
            "expected a 0600 or 0660 Unix socket".into(),
        ));
    }
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| IpcWireError::Transport(format!("connect gateway socket: {e}")))?;
    stream
        .set_nonblocking(true)
        .map_err(|e| IpcWireError::Transport(format!("IPC I/O: {e}")))?;
    let client_nonce = random_nonce_32()?;
    let mut init = ipc_header(KIND_CLIENT_HELLO);
    init.write_bytes(&client_nonce);
    let deadline = Instant::now() + IPC_RESPONSE_TIMEOUT;
    write_ipc_frame(&mut stream, &init.into_bytes(), MAX_IPC_HANDSHAKE, deadline)?;
    let hello = read_ipc_frame(&mut stream, MAX_IPC_HANDSHAKE, deadline)?;
    let mut r = Reader::new(&hello);
    expect_ipc_header(&mut r, KIND_SERVER_HELLO)?;
    let server_nonce = r.read_array::<32>()?;
    let policy = PolicyRecord::decode_exact(r.read_blob(4096, "ipc.policy")?)?;
    let sig = r.read_blob(MAX_IPC_SIGNATURE, "ipc.server_sig")?;
    r.finish()?;
    let mut transcript = hello_transcript(&client_nonce, &server_nonce, &policy, &key_id(gateway));
    verify_channel_auth(gateway, b"server-hello", &transcript, sig)?;
    if !expected.accepts(&policy) {
        return Err(IpcWireError::PolicyConflict(
            "gateway deployment or policy history changed",
        ));
    }
    bind_request(&mut transcript, &principal.kid(), &request);
    let signature = principal.sign_channel_auth(b"client-auth", &transcript)?;
    let mut auth = ipc_header(KIND_CLIENT_AUTH);
    auth.write_blob(&principal.public_key().to_bytes());
    auth.write_blob(&request);
    auth.write_blob(&signature);
    let uncertain = |e| match call {
        Some((method, _)) => unconfirmed(method, e),
        None => e,
    };
    write_ipc_frame(&mut stream, &auth.into_bytes(), MAX_IPC_REQUEST, deadline)
        .map_err(uncertain)?;
    let raw = read_ipc_frame(
        &mut stream,
        MAX_IPC_RESPONSE,
        Instant::now() + IPC_RESPONSE_TIMEOUT,
    )
    .map_err(uncertain)?;
    let body =
        verify_ipc_reply(gateway, transcript, &raw, request.is_empty()).map_err(uncertain)?;
    Ok((policy, body.to_vec()))
}

pub fn verify_ipc_reply<'a>(
    gateway: &EncodedKey,
    mut transcript: Vec<u8>,
    raw: &'a [u8],
    handshake: bool,
) -> Result<&'a [u8], IpcWireError> {
    let mut r = Reader::new(raw);
    let body = r.read_blob(MAX_IPC_RESPONSE, "ipc.response")?;
    let sig = r.read_blob(MAX_IPC_SIGNATURE, "ipc.response_sig")?;
    r.finish()?;
    transcript.extend_from_slice(&raw_sha512(body));
    verify_channel_auth(gateway, b"server-response", &transcript, sig)?;
    let mut r = Reader::new(body);
    if handshake {
        expect_ipc_header(&mut r, KIND_AUTH_OK)?;
        r.finish()?;
    }
    Ok(body)
}

pub fn decode_ipc_method_body(method: u8, body: &[u8]) -> Result<&[u8], IpcWireError> {
    let mut r = Reader::new(body);
    if body.get(6) == Some(&KIND_ERROR) {
        expect_ipc_header(&mut r, KIND_ERROR).map_err(|e| unconfirmed(method, e))?;
        let msg = read_diagnostic(&mut r).map_err(|e| unconfirmed(method, e))?;
        r.finish().map_err(|e| unconfirmed(method, e.into()))?;
        return Err(IpcWireError::Transport(msg));
    }
    expect_ipc_header(&mut r, KIND_RESPONSE).map_err(|e| unconfirmed(method, e))?;
    if r.read_u8().map_err(|e| unconfirmed(method, e.into()))? != method {
        return Err(unconfirmed(
            method,
            IpcWireError::Transport("IPC response method mismatch".into()),
        ));
    }
    Ok(&body[r.position()..])
}

fn read_diagnostic(r: &mut Reader<'_>) -> Result<String, IpcWireError> {
    let msg = std::str::from_utf8(r.read_blob(MAX_IPC_REQUEST, "ipc.error")?)
        .map_err(|_| IpcWireError::Transport("invalid UTF-8 in IPC error".into()))?;
    Ok(msg.into())
}

fn read_failure(r: &mut Reader<'_>) -> Result<IpcWireError, IpcWireError> {
    let code = r.read_u8()?;
    // Base runtime error codes are 1..=18; 19..=22 are outer status wrappers that must not nest.
    if !(1..=18).contains(&code) {
        return Err(IpcWireError::Transport("invalid IPC failure code".into()));
    }
    Ok(IpcWireError::Remote {
        code,
        diagnostic: read_diagnostic(r)?,
    })
}

pub fn decode_ipc_report(method: u8, body: &[u8]) -> Result<IpcWireReport, IpcWireError> {
    parse_ipc_report(method, body).map_err(|e| match e {
        IpcWireError::ExportPreflight(_)
        | IpcWireError::Remote { .. }
        | IpcWireError::ExecutionUncertain { .. } => e,
        other => IpcWireError::SubmissionUncertain(Box::new(other)),
    })
}

fn parse_ipc_report(method: u8, body: &[u8]) -> Result<IpcWireReport, IpcWireError> {
    let mut r = Reader::new(body);
    if r.read_u8()? != REPORT_VERSION {
        return Err(IpcWireError::Transport(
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
                IpcWireError::ExportPreflight(Box::new(source))
            } else {
                source
            });
        }
        5 => {
            let source = read_failure(&mut r)?;
            let receipt = decode_ipc_action_reply(&body[r.position()..])?;
            if method != METHOD_ACTION_REPORT
                || receipt.decision.decision != DecisionKind::Allow
                || receipt.replayed
                || receipt.outcome.is_some()
                || receipt.output.is_some()
            {
                return Err(IpcWireError::Transport("invalid uncertain receipt".into()));
            }
            return Err(IpcWireError::ExecutionUncertain {
                receipt: Box::new(receipt),
                source: Box::new(source),
            });
        }
        _ => return Err(IpcWireError::Transport("invalid publication status".into())),
    };
    let receipt = decode_ipc_action_reply(&body[r.position()..])?;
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
    Ok(IpcWireReport { receipt, export })
}

pub fn decode_ipc_action_reply(body: &[u8]) -> Result<IpcWireReceipt, IpcWireError> {
    let mut r = Reader::new(body);
    let auth_receipt_id = ObjectId::from_bytes(r.read_array::<16>()?)?;
    let decision = DecisionFrameV1::decode_exact(r.read_blob(256, "ipc.decision")?)?;
    let replayed = match r.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(IpcWireError::Transport("invalid replayed flag".into())),
    };
    let outcome = match r.read_u8()? {
        0 => None,
        v => Some(
            ExecOutcome::from_u8(v)
                .ok_or_else(|| IpcWireError::Transport("invalid ExecOutcome".into()))?,
        ),
    };
    let has_output = match r.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(IpcWireError::Transport("invalid output flag".into())),
    };
    let out_bytes = r.read_blob(MAX_IPC_EXEC_READ_BYTES, "ipc.output")?.to_vec();
    r.finish()?;
    if !has_output && !out_bytes.is_empty() {
        return Err(IpcWireError::Transport(
            "non-empty output payload when output flag is 0".into(),
        ));
    }
    Ok(IpcWireReceipt {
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
) -> Result<(), IpcWireError> {
    use std::os::fd::AsRawFd;
    let mut pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events,
        revents: 0,
    };
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(IpcWireError::DeadlineExceeded);
        }
        let millis = left.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: pfd is a single live pollfd on the stack and stream owns its descriptor throughout.
        match unsafe { libc::poll(&mut pfd, 1, millis) } {
            n if n > 0 => return Ok(()),
            0 => continue,
            _ => {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(IpcWireError::Transport(format!("IPC I/O: {err}")));
                }
            }
        }
    }
}

pub fn write_ipc_frame(
    stream: &mut UnixStream,
    payload: &[u8],
    limit: usize,
    deadline: Instant,
) -> Result<(), IpcWireError> {
    if payload.is_empty() || payload.len() > limit {
        return Err(IpcWireError::Transport(
            "IPC frame size out of bounds".into(),
        ));
    }
    for mut part in [&(payload.len() as u32).to_be_bytes()[..], payload] {
        while !part.is_empty() {
            wait_for(stream, libc::POLLOUT, deadline)?;
            match stream.write(part) {
                Ok(0) => return Err(IpcWireError::Transport("short IPC write".into())),
                Ok(n) => part = &part[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(IpcWireError::Transport(format!("IPC I/O: {e}"))),
            }
        }
    }
    Ok(())
}

pub fn read_ipc_frame(
    stream: &mut UnixStream,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, IpcWireError> {
    let mut fill = |mut buf: &mut [u8]| -> Result<(), IpcWireError> {
        while !buf.is_empty() {
            wait_for(stream, libc::POLLIN, deadline)?;
            match stream.read(buf) {
                Ok(0) => return Err(IpcWireError::Transport("incomplete IPC frame".into())),
                Ok(n) => buf = &mut buf[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(IpcWireError::Transport(format!("IPC I/O: {e}"))),
            }
        }
        Ok(())
    };
    let mut len_buf = [0; 4];
    fill(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > limit {
        return Err(IpcWireError::Transport(
            "IPC frame length out of bounds".into(),
        ));
    }
    let mut buf = vec![0; len];
    fill(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use capgate_protocol::{
        CanonicalDigest64, CanonicalName, Deployment, EnforcementMode, HashAlgId, ObjectId,
        ProfileId, SCHEMA_VERSION,
    };

    fn policy(audience: &str, epoch: u64, skew: u64) -> PolicyRecord {
        PolicyRecord {
            deployment: Deployment {
                audience: CanonicalName::parse(audience).unwrap(),
                workspace: ObjectId::from_bytes([7; 16]).unwrap(),
            },
            profile: ProfileId::Default,
            mode: EnforcementMode::Cooperative,
            epoch,
            ttl_limit: 60,
            skew,
            schema: SCHEMA_VERSION,
            trust_digest: CanonicalDigest64::zero(HashAlgId::Sha512),
            observation: None,
        }
    }

    #[test]
    fn only_an_exact_expectation_refuses_a_later_epoch() {
        let known = policy("a", 2, 5);
        for (presented, at_least, exactly) in [
            (policy("a", 2, 5), true, true),
            (policy("a", 3, 5), true, false),
            (policy("a", 1, 5), false, false),
            (policy("a", 2, 6), false, false),
            (policy("b", 3, 5), false, false),
        ] {
            assert!(ExpectedPolicy::Unknown.accepts(&presented));
            assert_eq!(
                ExpectedPolicy::AtLeast(&known).accepts(&presented),
                at_least
            );
            assert_eq!(ExpectedPolicy::Exactly(&known).accepts(&presented), exactly);
        }
    }
}
