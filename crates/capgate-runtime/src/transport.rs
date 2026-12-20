//! Principal-bound local Unix domain socket transport separating caller leaf/issuer credentials
//! from the gateway daemon (Spec 0001 §4.A.3:103, §4.A.4:119, §4.D.1:260, §4.E:315–317).
//!
//! Security properties:
//! - Mutual cryptographic challenge-response on every connection using domain-separated channel
//!   auth transcripts (`CAPGATE-IPC-V1\0`, disjoint from Spec 0001 domains 1..=16).
//! - Client pins the gateway's expected receipt public key (`expected_gateway_pub`) before
//!   proving possession of its own principal key (`leaf` for actions, `issuer` for orders).
//! - Every `NextSeq`, `SubmitAction`, and `SubmitRevoke` request is bound strictly to the
//!   connection's authenticated `peer_kid`, preventing captured signed messages from retrieving
//!   receipts or outputs or replaying retries under another principal.
//! - Socket creation refuses pre-existing paths/symlinks, enforces outside-workspace & non-DB
//!   placement, sets `0600` (or `0660` for dedicated-group enforced isolation, never world bits),
//!   and unlinks only its own `(dev, ino)` socket on drop.

use crate::{ActionResult, Gateway, RuntimeError};
use capgate_crypto::{KeyPair, key_id, policy_digest, verify_channel_auth};
use capgate_protocol::{
    DecisionFrameV1, DelegationChain, EncodedKey, ExecOutcome, ObjectId, PolicyRecord, Reader,
    Writer,
};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

const IPC_MAGIC: &[u8; 4] = b"CGIP";
const IPC_VERSION: u16 = 1;
const MAX_IPC_FRAME_BYTES: usize = 512 * 1024;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(30);

const KIND_SERVER_HELLO: u8 = 1;
const KIND_CLIENT_AUTH: u8 = 2;
const KIND_AUTH_OK: u8 = 3;
const KIND_REQUEST: u8 = 4;
const KIND_RESPONSE: u8 = 5;
const KIND_ERROR: u8 = 0xff;

const METHOD_NEXT_SEQ: u8 = 1;
const METHOD_SUBMIT_ACTION: u8 = 2;
const METHOD_SUBMIT_REVOKE: u8 = 3;

/// Optional paired JSONL + sidecar export targets synchronized by `GatewayServer` after commits.
#[derive(Debug, Clone)]
pub struct ServerExportConfig {
    pub jsonl_path: PathBuf,
    pub sidecar_path: PathBuf,
}

/// Standalone principal-bound gateway daemon serving authenticated clients over a Unix socket.
pub struct GatewayServer {
    listener: UnixListener,
    socket_path: PathBuf,
    socket_id: (u64, u64),
    export: Option<ServerExportConfig>,
}

impl Drop for GatewayServer {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.socket_path)
            && meta.file_type().is_socket()
            && (meta.dev(), meta.ino()) == self.socket_id
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

impl GatewayServer {
    /// Bind a fresh Unix domain socket outside the workspace and database files.
    /// Only `0o600` (owner-only, default) or `0o660` (dedicated-group multi-UID enforced mode)
    /// are permitted; world-accessible or special permission bits are rejected.
    pub fn bind(
        gateway: &Gateway,
        socket_path: &Path,
        socket_mode: u32,
        export: Option<ServerExportConfig>,
    ) -> Result<Self, RuntimeError> {
        if socket_mode != 0o600 && socket_mode != 0o660 {
            return Err(RuntimeError::State(
                "socket mode must be 0600 or 0660 (world-accessible sockets are forbidden)".into(),
            ));
        }
        gateway.validate_socket_path(socket_path)?;
        if let Some(ref exp) = export {
            let norm_sock = crate::state::normalize_export_path_lossless(socket_path)?;
            let norm_j = crate::state::normalize_export_path_lossless(&exp.jsonl_path)?;
            let norm_s = crate::state::normalize_export_path_lossless(&exp.sidecar_path)?;
            if norm_sock == norm_j || norm_sock == norm_s {
                return Err(RuntimeError::State(
                    "socket path must be distinct from export destinations".into(),
                ));
            }
            if let (Some(sp), Some(sn)) = (
                norm_sock.parent(),
                norm_sock
                    .file_name()
                    .map(|n| n.to_string_lossy().to_ascii_lowercase()),
            ) {
                for other in [&norm_j, &norm_s] {
                    if let (Some(op), Some(on)) = (
                        other.parent(),
                        other
                            .file_name()
                            .map(|n| n.to_string_lossy().to_ascii_lowercase()),
                    ) && sp == op
                        && sn == on
                    {
                        return Err(RuntimeError::State(
                            "socket path collides (case-insensitively) with export destination"
                                .into(),
                        ));
                    }
                }
            }
        }
        match std::fs::symlink_metadata(socket_path) {
            Ok(_) => {
                return Err(RuntimeError::State(
                    "socket path already exists; refusing to overwrite or unlink existing entry"
                        .into(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(RuntimeError::State(format!("stat socket path: {e}")));
            }
        }
        let parent = socket_path.parent().unwrap_or_else(|| Path::new("."));
        let parent_meta = std::fs::symlink_metadata(parent)
            .map_err(|e| RuntimeError::State(format!("socket parent unavailable: {e}")))?;
        if !parent_meta.file_type().is_dir() {
            return Err(RuntimeError::State(
                "socket parent must be an existing directory".into(),
            ));
        }

        let listener = UnixListener::bind(socket_path)
            .map_err(|e| RuntimeError::State(format!("bind unix socket: {e}")))?;
        if let Err(e) =
            std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(socket_mode))
        {
            let _ = std::fs::remove_file(socket_path);
            return Err(RuntimeError::State(format!("chmod unix socket: {e}")));
        }
        let smeta = std::fs::symlink_metadata(socket_path)
            .map_err(|e| RuntimeError::State(format!("stat bound unix socket: {e}")))?;
        if !smeta.file_type().is_socket() {
            return Err(RuntimeError::State(
                "bound socket path is not a Unix domain socket".into(),
            ));
        }
        let socket_id = (smeta.dev(), smeta.ino());
        Ok(Self {
            listener,
            socket_path: socket_path.to_path_buf(),
            socket_id,
            export,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Serve incoming authenticated client connections sequentially.
    /// When `max_requests` is `Some(n)`, stops cleanly after processing `n` authenticated requests
    /// (not counting failed handshakes). When `None`, runs until listener error.
    pub fn serve(
        &self,
        gateway: &mut Gateway,
        max_requests: Option<u64>,
    ) -> Result<u64, RuntimeError> {
        let mut handled: u64 = 0;
        loop {
            if let Some(limit) = max_requests
                && handled >= limit
            {
                return Ok(handled);
            }
            let (mut stream, _) = self
                .listener
                .accept()
                .map_err(|e| RuntimeError::State(format!("accept unix connection: {e}")))?;
            let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));
            let peer_kid = match self.handshake_server(&mut stream, gateway) {
                Ok(kid) => kid,
                Err(e) => {
                    let _ = send_error(&mut stream, &e.to_string());
                    continue;
                }
            };
            let remaining = max_requests.map(|limit| limit.saturating_sub(handled));
            let served =
                self.serve_authenticated_connection(&mut stream, gateway, &peer_kid, remaining);
            handled = handled.saturating_add(served);
        }
    }

    fn handshake_server(
        &self,
        stream: &mut UnixStream,
        gateway: &Gateway,
    ) -> Result<[u8; 32], RuntimeError> {
        let mut server_nonce = [0u8; 32];
        getrandom::fill(&mut server_nonce).map_err(|_| RuntimeError::RandomFailure)?;
        let epoch = gateway.store().current_epoch()?;
        let gw_pub = gateway.gateway_public_key();
        let gw_kid = key_id(&gw_pub);
        let policy_bytes = epoch.policy_bytes();
        let pdig = *epoch.policy_digest().as_bytes();

        let mut hello_challenge = Vec::with_capacity(32 + 64);
        hello_challenge.extend_from_slice(&server_nonce);
        hello_challenge.extend_from_slice(&pdig);
        let server_sig = gateway.sign_ipc_challenge(&hello_challenge)?;

        let mut w = Writer::new();
        w.write_bytes(IPC_MAGIC);
        w.write_u16(IPC_VERSION);
        w.write_u8(KIND_SERVER_HELLO);
        w.write_bytes(&server_nonce);
        w.write_blob(&gw_pub.to_bytes());
        w.write_blob(policy_bytes);
        w.write_blob(&server_sig);
        write_frame(stream, &w.into_bytes())?;

        let auth_raw = read_frame(stream)?.ok_or_else(|| {
            RuntimeError::State("client closed connection before completing authentication".into())
        })?;
        let mut r = Reader::new(&auth_raw);
        let magic = r.read_array::<4>()?;
        let ver = r.read_u16()?;
        let kind = r.read_u8()?;
        if &magic != IPC_MAGIC || ver != IPC_VERSION || kind != KIND_CLIENT_AUTH {
            return Err(RuntimeError::State("malformed client auth frame".into()));
        }
        let client_pub = decode_key_exact(r.read_blob(4096, "ipc.client_pub")?)?;
        let client_nonce = r.read_array::<32>()?;
        let client_sig = r.read_blob(8192, "ipc.client_sig")?;
        r.finish()?;

        if !epoch.policy().profile.allows_suite(client_pub.suite) {
            return Err(RuntimeError::Crypto(
                capgate_crypto::CryptoError::SuiteRejectedByProfile(client_pub.suite),
            ));
        }

        let mut client_payload = Vec::with_capacity(32 + 32 + 64 + 32);
        client_payload.extend_from_slice(&server_nonce);
        client_payload.extend_from_slice(&client_nonce);
        client_payload.extend_from_slice(&pdig);
        client_payload.extend_from_slice(&gw_kid);
        verify_channel_auth(&client_pub, b"client-auth", &client_payload, client_sig)?;

        let mut ok_w = Writer::new();
        ok_w.write_bytes(IPC_MAGIC);
        ok_w.write_u16(IPC_VERSION);
        ok_w.write_u8(KIND_AUTH_OK);
        write_frame(stream, &ok_w.into_bytes())?;

        Ok(key_id(&client_pub))
    }

    fn serve_authenticated_connection(
        &self,
        stream: &mut UnixStream,
        gateway: &mut Gateway,
        peer_kid: &[u8; 32],
        limit: Option<u64>,
    ) -> u64 {
        let mut count = 0u64;
        loop {
            if let Some(max) = limit
                && count >= max
            {
                break;
            }
            let frame = match read_frame(stream) {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    let _ = send_error(stream, &e.to_string());
                    break;
                }
            };
            count += 1;
            match self.handle_request_frame(&frame, gateway, peer_kid) {
                Ok(resp) => {
                    if write_frame(stream, &resp).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    if send_error(stream, &e.to_string()).is_err() {
                        break;
                    }
                }
            }
        }
        count
    }

    fn handle_request_frame(
        &self,
        frame: &[u8],
        gateway: &mut Gateway,
        peer_kid: &[u8; 32],
    ) -> Result<Vec<u8>, RuntimeError> {
        let mut r = Reader::new(frame);
        let magic = r.read_array::<4>()?;
        let ver = r.read_u16()?;
        let kind = r.read_u8()?;
        if &magic != IPC_MAGIC || ver != IPC_VERSION || kind != KIND_REQUEST {
            return Err(RuntimeError::State("invalid IPC request envelope".into()));
        }
        let method = r.read_u8()?;
        let payload = r.read_blob(MAX_IPC_FRAME_BYTES, "ipc.payload")?;
        r.finish()?;

        match method {
            METHOD_NEXT_SEQ => {
                let chain = DelegationChain::decode_exact(payload)?;
                let leaf_hop = chain
                    .hops()
                    .last()
                    .ok_or_else(|| RuntimeError::State("empty delegation chain".into()))?;
                let chain_leaf_kid = key_id(&leaf_hop.body().child);
                if &chain_leaf_kid != peer_kid {
                    return Err(RuntimeError::Conflict(
                        "authenticated peer does not match delegation chain leaf key",
                    ));
                }
                let next_seq = gateway.store().next_seq_for_stream(payload, peer_kid)?;
                let epoch = gateway.store().current_epoch()?;
                let mut w = Writer::new();
                w.write_bytes(IPC_MAGIC);
                w.write_u16(IPC_VERSION);
                w.write_u8(KIND_RESPONSE);
                w.write_u8(METHOD_NEXT_SEQ);
                w.write_u64(next_seq);
                w.write_blob(epoch.policy_bytes());
                Ok(w.into_bytes())
            }
            METHOD_SUBMIT_ACTION => {
                if let Some(ref exp) = self.export {
                    gateway.preflight_exports_or_halt(&exp.jsonl_path, &exp.sidecar_path)?;
                }
                let res = gateway.submit_action_as(peer_kid, payload)?;
                if let Some(ref exp) = self.export {
                    gateway
                        .export_bundle(&exp.jsonl_path, &exp.sidecar_path)
                        .map_err(|e| {
                            RuntimeError::State(format!(
                                "committed receipt_id={} decision={:?} outcome={:?} but export failed: {e}",
                                hex_bytes(res.auth_receipt_id.as_bytes()),
                                res.decision.decision,
                                res.outcome
                            ))
                        })?;
                }
                Ok(encode_action_reply(METHOD_SUBMIT_ACTION, &res))
            }
            METHOD_SUBMIT_REVOKE => {
                if let Some(ref exp) = self.export {
                    gateway.preflight_exports_or_halt(&exp.jsonl_path, &exp.sidecar_path)?;
                }
                let res = gateway.submit_revoke_as(peer_kid, payload)?;
                if let Some(ref exp) = self.export {
                    gateway
                        .export_bundle(&exp.jsonl_path, &exp.sidecar_path)
                        .map_err(|e| {
                            RuntimeError::State(format!(
                                "committed receipt_id={} decision={:?} but export failed: {e}",
                                hex_bytes(res.auth_receipt_id.as_bytes()),
                                res.decision.decision,
                            ))
                        })?;
                }
                Ok(encode_action_reply(METHOD_SUBMIT_REVOKE, &res))
            }
            _ => Err(RuntimeError::State("unsupported IPC method".into())),
        }
    }
}

/// Authenticated leaf/issuer client connecting to a `GatewayServer` over Unix domain socket.
/// Holds NO gateway signing key, state DB, or workspace handles.
pub struct GatewayClient {
    stream: UnixStream,
    policy: PolicyRecord,
}

impl GatewayClient {
    /// Connect to `socket_path`, verify the server's pinned `expected_gateway_pub` signature over
    /// the live handshake challenge, and prove possession of `principal_key`.
    pub fn connect(
        socket_path: &Path,
        expected_gateway_pub: &EncodedKey,
        principal_key: &KeyPair,
    ) -> Result<Self, RuntimeError> {
        let smeta = std::fs::symlink_metadata(socket_path)
            .map_err(|e| RuntimeError::State(format!("stat gateway socket: {e}")))?;
        if !smeta.file_type().is_socket() {
            return Err(RuntimeError::State(
                "gateway socket path must be a non-symlink Unix domain socket".into(),
            ));
        }
        let mut stream = UnixStream::connect(socket_path)
            .map_err(|e| RuntimeError::State(format!("connect gateway socket: {e}")))?;
        let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));

        let hello_raw = read_frame(&mut stream)?.ok_or_else(|| {
            RuntimeError::State("gateway closed connection before sending ServerHello".into())
        })?;
        let mut r = Reader::new(&hello_raw);
        let magic = r.read_array::<4>()?;
        let ver = r.read_u16()?;
        let kind = r.read_u8()?;
        if &magic != IPC_MAGIC || ver != IPC_VERSION {
            return Err(RuntimeError::State("invalid ServerHello header".into()));
        }
        if kind == KIND_ERROR {
            let msg = String::from_utf8_lossy(r.read_blob(MAX_IPC_FRAME_BYTES, "ipc.error")?)
                .into_owned();
            return Err(RuntimeError::State(format!(
                "gateway handshake error: {msg}"
            )));
        }
        if kind != KIND_SERVER_HELLO {
            return Err(RuntimeError::State(
                "unexpected handshake frame kind".into(),
            ));
        }
        let server_nonce = r.read_array::<32>()?;
        let gw_pub = decode_key_exact(r.read_blob(4096, "ipc.gw_pub")?)?;
        let policy = PolicyRecord::decode_exact(r.read_blob(4096, "ipc.policy")?)?;
        let server_sig = r.read_blob(8192, "ipc.server_sig")?;
        r.finish()?;

        if &gw_pub != expected_gateway_pub {
            return Err(RuntimeError::Conflict(
                "gateway public key does not match pinned expected_gateway_pub",
            ));
        }
        let pdig = policy_digest(&policy);
        let mut hello_challenge = Vec::with_capacity(32 + 64);
        hello_challenge.extend_from_slice(&server_nonce);
        hello_challenge.extend_from_slice(pdig.as_bytes());
        verify_channel_auth(
            expected_gateway_pub,
            b"server-hello",
            &hello_challenge,
            server_sig,
        )?;

        let mut client_nonce = [0u8; 32];
        getrandom::fill(&mut client_nonce).map_err(|_| RuntimeError::RandomFailure)?;
        let gw_kid = key_id(expected_gateway_pub);
        let mut client_payload = Vec::with_capacity(32 + 32 + 64 + 32);
        client_payload.extend_from_slice(&server_nonce);
        client_payload.extend_from_slice(&client_nonce);
        client_payload.extend_from_slice(pdig.as_bytes());
        client_payload.extend_from_slice(&gw_kid);
        let client_sig = principal_key.sign_channel_auth(b"client-auth", &client_payload)?;

        let mut w = Writer::new();
        w.write_bytes(IPC_MAGIC);
        w.write_u16(IPC_VERSION);
        w.write_u8(KIND_CLIENT_AUTH);
        w.write_blob(&principal_key.public_key().to_bytes());
        w.write_bytes(&client_nonce);
        w.write_blob(&client_sig);
        write_frame(&mut stream, &w.into_bytes())?;

        let ack_raw = read_frame(&mut stream)?.ok_or_else(|| {
            RuntimeError::State("gateway closed connection during client authentication".into())
        })?;
        let mut ar = Reader::new(&ack_raw);
        let amagic = ar.read_array::<4>()?;
        let aver = ar.read_u16()?;
        let akind = ar.read_u8()?;
        if &amagic != IPC_MAGIC || aver != IPC_VERSION {
            return Err(RuntimeError::State("invalid AuthOk header".into()));
        }
        if akind == KIND_ERROR {
            let msg = String::from_utf8_lossy(ar.read_blob(MAX_IPC_FRAME_BYTES, "ipc.error")?)
                .into_owned();
            return Err(RuntimeError::State(format!("gateway rejected auth: {msg}")));
        }
        if akind != KIND_AUTH_OK {
            return Err(RuntimeError::State("expected AuthOk from gateway".into()));
        }
        ar.finish()?;

        Ok(Self { stream, policy })
    }

    pub fn policy(&self) -> &PolicyRecord {
        &self.policy
    }

    /// Query the next unused sequence number for this principal's delegation chain and refresh
    /// the active `PolicyRecord`.
    pub fn next_seq(&mut self, chain_bytes: &[u8]) -> Result<u64, RuntimeError> {
        let resp = self.call_method(METHOD_NEXT_SEQ, chain_bytes)?;
        let mut r = Reader::new(&resp);
        let seq = r.read_u64()?;
        let pol = PolicyRecord::decode_exact(r.read_blob(4096, "ipc.policy")?)?;
        r.finish()?;
        self.policy = pol;
        Ok(seq)
    }

    /// Submit a signed `ActionSubmission` bound to this authenticated leaf principal.
    pub fn submit_action(&mut self, submission_bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        let resp = self.call_method(METHOD_SUBMIT_ACTION, submission_bytes)?;
        decode_action_reply(&resp)
    }

    /// Submit a signed `RevokeSubmission` bound to this authenticated issuer principal.
    pub fn submit_revoke(&mut self, revoke_bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        let resp = self.call_method(METHOD_SUBMIT_REVOKE, revoke_bytes)?;
        decode_action_reply(&resp)
    }

    fn call_method(&mut self, method: u8, payload: &[u8]) -> Result<Vec<u8>, RuntimeError> {
        let mut w = Writer::new();
        w.write_bytes(IPC_MAGIC);
        w.write_u16(IPC_VERSION);
        w.write_u8(KIND_REQUEST);
        w.write_u8(method);
        w.write_blob(payload);
        write_frame(&mut self.stream, &w.into_bytes())?;

        let raw = read_frame(&mut self.stream)?.ok_or_else(|| {
            RuntimeError::State("gateway closed connection before sending response".into())
        })?;
        let mut r = Reader::new(&raw);
        let magic = r.read_array::<4>()?;
        let ver = r.read_u16()?;
        let kind = r.read_u8()?;
        if &magic != IPC_MAGIC || ver != IPC_VERSION {
            return Err(RuntimeError::State("invalid IPC response header".into()));
        }
        if kind == KIND_ERROR {
            let msg = String::from_utf8_lossy(r.read_blob(MAX_IPC_FRAME_BYTES, "ipc.error")?)
                .into_owned();
            return Err(RuntimeError::State(msg));
        }
        if kind != KIND_RESPONSE {
            return Err(RuntimeError::State("unexpected IPC response kind".into()));
        }
        let resp_method = r.read_u8()?;
        if resp_method != method {
            return Err(RuntimeError::State("IPC response method mismatch".into()));
        }
        Ok(raw[8..].to_vec())
    }
}

fn encode_action_reply(method: u8, res: &ActionResult) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_bytes(IPC_MAGIC);
    w.write_u16(IPC_VERSION);
    w.write_u8(KIND_RESPONSE);
    w.write_u8(method);
    w.write_bytes(res.auth_receipt_id.as_bytes());
    w.write_blob(&res.decision.encode_payload());
    w.write_u8(u8::from(res.replayed));
    w.write_u8(res.outcome.map(|o| o as u8).unwrap_or(0));
    match &res.output {
        Some(bytes) => {
            w.write_u8(1);
            w.write_blob(bytes);
        }
        None => {
            w.write_u8(0);
            w.write_blob(&[]);
        }
    }
    w.into_bytes()
}

fn decode_key_exact(bytes: &[u8]) -> Result<EncodedKey, RuntimeError> {
    let mut r = Reader::new(bytes);
    let key = EncodedKey::decode(&mut r)?;
    r.finish()?;
    Ok(key)
}

fn decode_action_reply(body: &[u8]) -> Result<ActionResult, RuntimeError> {
    let mut r = Reader::new(body);
    let receipt_arr = r.read_array::<16>()?;
    let auth_receipt_id = ObjectId::from_bytes(receipt_arr)?;
    let decision = DecisionFrameV1::decode_exact(r.read_blob(256, "ipc.decision")?)?;
    let replayed = match r.read_u8()? {
        0 => false,
        1 => true,
        _ => {
            return Err(RuntimeError::State(
                "invalid replayed flag in IPC reply".into(),
            ));
        }
    };
    let outcome = match r.read_u8()? {
        0 => None,
        v => Some(
            ExecOutcome::from_u8(v)
                .ok_or_else(|| RuntimeError::State("invalid ExecOutcome in IPC reply".into()))?,
        ),
    };
    let has_output = match r.read_u8()? {
        0 => false,
        1 => true,
        _ => {
            return Err(RuntimeError::State(
                "invalid output flag in IPC reply".into(),
            ));
        }
    };
    let out_bytes = r.read_blob(MAX_IPC_FRAME_BYTES, "ipc.output")?.to_vec();
    r.finish()?;
    if !has_output && !out_bytes.is_empty() {
        return Err(RuntimeError::State(
            "non-empty output payload when output flag is 0".into(),
        ));
    }
    Ok(ActionResult {
        auth_receipt_id,
        decision,
        replayed,
        outcome,
        output: if has_output { Some(out_bytes) } else { None },
    })
}

fn send_error(stream: &mut UnixStream, message: &str) -> Result<(), RuntimeError> {
    let mut w = Writer::new();
    w.write_bytes(IPC_MAGIC);
    w.write_u16(IPC_VERSION);
    w.write_u8(KIND_ERROR);
    w.write_blob(message.as_bytes());
    write_frame(stream, &w.into_bytes())
}

fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> Result<(), RuntimeError> {
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(RuntimeError::State(
            "IPC frame size out of bounds (1..=512 KiB)".into(),
        ));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    stream
        .write_all(&len_be)
        .map_err(|e| RuntimeError::State(format!("write IPC frame length: {e}")))?;
    stream
        .write_all(payload)
        .map_err(|e| RuntimeError::State(format!("write IPC frame payload: {e}")))?;
    stream
        .flush()
        .map_err(|e| RuntimeError::State(format!("flush IPC frame: {e}")))?;
    Ok(())
}

fn read_frame(stream: &mut UnixStream) -> Result<Option<Vec<u8>>, RuntimeError> {
    let mut len_buf = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        match stream.read(&mut len_buf[read..]) {
            Ok(0) => {
                if read == 0 {
                    return Ok(None);
                }
                return Err(RuntimeError::State("truncated IPC frame header".into()));
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(RuntimeError::State(format!("read IPC frame header: {e}"))),
        }
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(RuntimeError::State(
            "IPC frame length out of bounds (1..=512 KiB)".into(),
        ));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| RuntimeError::State(format!("read IPC frame body: {e}")))?;
    Ok(Some(buf))
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
