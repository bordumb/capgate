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

use crate::{
    ActionResult, ExportPaths, Gateway, PublishedSubmission, RuntimeError,
    operations::submit_and_publish,
};
use capgate_crypto::{
    KeyPair, key_id, policy_digest, raw_sha512, verify_chain, verify_channel_auth,
};
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, CheckpointRecordBody, DecisionFrameV1, DecisionKind,
    DelegationChain, DispatchRecordBody, EncodedKey, ExecOutcome, ExecRecordBody, ObjectId,
    ParsedRecord, PolicyRecord, Reader, RecordDomain, RequestKind, RevokeSubmission, Writer,
    decode_envelope, to_hex,
};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const IPC_MAGIC: &[u8; 4] = b"CGIP";
// v2 uses one fresh exchange per call. No fallback to unsigned v1 responses.
const IPC_VERSION: u16 = 2;
const MAX_REQUEST: usize = 512 * 1024;
const MAX_RESPONSE: usize = crate::MAX_EXEC_READ_BYTES as usize + 16 * 1024;
const MAX_HANDSHAKE: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

const KIND_CLIENT_HELLO: u8 = 0;

const KIND_SERVER_HELLO: u8 = 1;
const KIND_CLIENT_AUTH: u8 = 2;
const KIND_AUTH_OK: u8 = 3;
const KIND_REQUEST: u8 = 4;
const KIND_RESPONSE: u8 = 5;
const KIND_ERROR: u8 = 0xff;

const METHOD_NEXT_SEQ: u8 = 1;
const METHOD_SUBMIT_ACTION: u8 = 2;
const METHOD_SUBMIT_REVOKE: u8 = 3;
const METHOD_ACTION_REPORT_V1: u8 = 4;
const METHOD_REVOKE_REPORT_V1: u8 = 5;
const METHOD_ACTION_REPORT: u8 = 6;
const METHOD_REVOKE_REPORT: u8 = 7;
const REPORT_VERSION: u8 = 2;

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
    events_stream: Option<Mutex<(std::fs::File, u64)>>,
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
        let parent = socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent_meta = std::fs::symlink_metadata(parent)
            .map_err(|e| RuntimeError::State(format!("socket parent unavailable: {e}")))?;
        if !parent_meta.file_type().is_dir() || parent_meta.mode() & 0o022 != 0 {
            return Err(RuntimeError::State(
                "socket parent must be an existing directory without group or other write access"
                    .into(),
            ));
        }

        let listener = UnixListener::bind(socket_path)
            .map_err(|e| RuntimeError::State(format!("bind unix socket: {e}")))?;
        let smeta = std::fs::symlink_metadata(socket_path)
            .map_err(|e| RuntimeError::State(format!("stat bound unix socket: {e}")))?;
        if !smeta.file_type().is_socket() {
            return Err(RuntimeError::State(
                "bound socket path is not a Unix domain socket".into(),
            ));
        }
        let socket_id = (smeta.dev(), smeta.ino());
        // Keep cleanup tied to this socket even if a post-bind check fails.
        let server = Self {
            listener,
            socket_path: std::path::absolute(socket_path).map_err(ipc_io)?,
            socket_id,
            export,
            events_stream: None,
        };
        // Once created, the kernel can identify aliases on case-folding filesystems.
        gateway.validate_socket_path(socket_path)?;
        if let Some(exp) = &server.export {
            gateway.validate_export_targets(&exp.jsonl_path, &exp.sidecar_path)?;
        }
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(socket_mode))
            .map_err(|e| RuntimeError::State(format!("chmod unix socket: {e}")))?;
        let live = std::fs::symlink_metadata(socket_path).map_err(ipc_io)?;
        if (live.dev(), live.ino()) != socket_id || live.mode() & 0o7777 != socket_mode {
            return Err(RuntimeError::Conflict(
                "socket identity or mode changed after bind",
            ));
        }
        Ok(server)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Attach an append-only, owner-only (`0600`) JSONL live receipt event stream outside the
    /// workspace and distinct from the socket, SQLite store, and export files. Emits metadata-only
    /// action and revocation receipt lines (never file payloads) as decisions commit.
    pub fn with_event_stream(
        mut self,
        gateway: &Gateway,
        events_path: &Path,
    ) -> Result<Self, RuntimeError> {
        use std::os::unix::fs::OpenOptionsExt;
        gateway.validate_socket_path(events_path)?;
        let norm_ev = crate::state::normalize_export_path_lossless(events_path)?;
        let norm_sock = crate::state::normalize_export_path_lossless(&self.socket_path)?;
        if norm_ev == norm_sock {
            return Err(RuntimeError::State(
                "events stream path must be distinct from socket path".into(),
            ));
        }
        if let Some(ref exp) = self.export {
            let norm_j = crate::state::normalize_export_path_lossless(&exp.jsonl_path)?;
            let norm_s = crate::state::normalize_export_path_lossless(&exp.sidecar_path)?;
            if norm_ev == norm_j || norm_ev == norm_s {
                return Err(RuntimeError::State(
                    "events stream path must be distinct from export destinations".into(),
                ));
            }
        }
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(events_path)
            .map_err(|e| RuntimeError::State(format!("open events stream: {e}")))?;
        let meta = file.metadata().map_err(ipc_io)?;
        if !meta.file_type().is_file() || meta.nlink() != 1 || (meta.mode() & 0o7777) != 0o600 {
            return Err(RuntimeError::State(
                "events stream must be a single-link 0600 regular file".into(),
            ));
        }
        let cursor = if meta.len() == 0 {
            0
        } else {
            recover_verified_events_cursor(&mut file, gateway)?
        };
        self.events_stream = Some(Mutex::new((file, cursor)));
        self.flush_pending_events_checked(gateway)?;
        Ok(self)
    }

    /// Flush any newly committed SQLite log records (`action`, `revoke`, `dispatch`, `exec`,
    /// `checkpoint`) to the attached live `--events-jsonl` cursor stream in `log_index` order,
    /// streaming rows in `O(1)` memory and propagating any write/flush error.
    pub fn flush_pending_events_checked(&self, gateway: &Gateway) -> Result<(), RuntimeError> {
        let Some(stream_lock) = &self.events_stream else {
            return Ok(());
        };
        let mut guard = stream_lock
            .lock()
            .map_err(|_| RuntimeError::State("events stream mutex poisoned".into()))?;
        let (ref mut file, ref mut cursor) = *guard;
        gateway
            .store()
            .visit_log_records_after(*cursor, |log_index, record_bytes, record_hash| {
                let line = format_committed_log_event(log_index, record_bytes, record_hash)
                    .ok_or_else(|| {
                        RuntimeError::State(format!(
                            "failed to format committed log event at index {log_index}"
                        ))
                    })?;
                file.write_all(line.as_bytes())
                    .and_then(|()| file.flush())
                    .map_err(ipc_io)?;
                *cursor = log_index;
                Ok(std::ops::ControlFlow::Continue(()))
            })
    }

    /// Best-effort convenience wrapper around [`Self::flush_pending_events_checked`].
    pub fn flush_pending_events(&self, gateway: &Gateway) {
        let _ = self.flush_pending_events_checked(gateway);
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
            // A closed or invalid handshake never counts as a request. The
            // stream is dropped after one exchange, including on any error.
            if let Ok(true) = self.exchange(&mut stream, gateway) {
                handled += 1;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn serve_until_stopped(
        &self,
        gateway: &mut Gateway,
        max_requests: u64,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<u64, RuntimeError> {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::Relaxed;
        self.listener.set_nonblocking(true).map_err(ipc_io)?;
        let mut handled = 0;
        while handled < max_requests && !stop.load(Relaxed) {
            let mut pfd = libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pfd is a single live pollfd and listener owns its descriptor throughout.
            let ready = unsafe { libc::poll(&mut pfd, 1, 20) };
            if ready < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(ipc_io(err));
            }
            if ready == 0 {
                continue;
            }
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    if let Ok(true) = self.exchange(&mut stream, gateway) {
                        handled += 1;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => {
                    return Err(RuntimeError::State(format!("accept unix connection: {e}")));
                }
            }
        }
        Ok(handled)
    }

    fn exchange(
        &self,
        stream: &mut UnixStream,
        gateway: &mut Gateway,
    ) -> Result<bool, RuntimeError> {
        stream.set_nonblocking(true).map_err(ipc_io)?;
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let init = read_frame(stream, MAX_HANDSHAKE, deadline)?;
        let mut r = Reader::new(&init);
        expect_header(&mut r, KIND_CLIENT_HELLO)?;
        let client_nonce = r.read_array::<32>()?;
        r.finish()?;

        let epoch = gateway.store.current_epoch()?;
        let now = gateway
            .clock
            .sample_checked(gateway.store.clock_high_water()?, epoch.policy().skew)?;
        let conn = gateway.store.conn_mut();
        crate::ensure_epoch_active_at(conn, epoch.policy().epoch, now)?;
        let gw_kid = gateway.gateway_key.kid();
        epoch.lookup_key(&gw_kid, capgate_protocol::TrustRole::ReceiptSigner, now)?;
        crate::trust::check_signer(conn, gw_kid, now)?;

        let mut server_nonce = [0u8; 32];
        getrandom::fill(&mut server_nonce).map_err(|_| RuntimeError::RandomFailure)?;
        let mut transcript =
            hello_transcript(&client_nonce, &server_nonce, epoch.policy(), &gw_kid);
        let signature = gateway
            .gateway_key
            .sign_channel_auth(b"server-hello", &transcript)?;
        let mut hello = header(KIND_SERVER_HELLO);
        hello.write_bytes(&server_nonce);
        hello.write_blob(epoch.policy_bytes());
        hello.write_blob(&signature);
        write_frame(stream, &hello.into_bytes(), MAX_HANDSHAKE, deadline)?;

        let auth = read_frame(stream, MAX_REQUEST, deadline)?;
        let mut r = Reader::new(&auth);
        expect_header(&mut r, KIND_CLIENT_AUTH)?;
        let principal = decode_key_exact(r.read_blob(4096, "ipc.client_pub")?)?;
        let request = r.read_blob(MAX_REQUEST, "ipc.request")?;
        let sig = r.read_blob(8192, "ipc.client_sig")?;
        r.finish()?;
        if !epoch.policy().profile.allows_suite(principal.suite) {
            return Err(RuntimeError::Crypto(
                capgate_crypto::CryptoError::SuiteRejectedByProfile(principal.suite),
            ));
        }
        let peer_kid = key_id(&principal);
        bind_request(&mut transcript, &peer_kid, request);
        verify_channel_auth(&principal, b"client-auth", &transcript, sig)?;

        let response = if request.is_empty() {
            header(KIND_AUTH_OK).into_bytes()
        } else {
            match self.handle_request_frame(request, gateway, &peer_kid) {
                Ok(response) => response,
                Err(err) => {
                    let mut error = header(KIND_ERROR);
                    error.write_blob(err.to_string().as_bytes());
                    error.into_bytes()
                }
            }
        };
        #[cfg(test)]
        if !request.is_empty() && crate::recovery_tests::publication::DROP_REPLY.get() {
            return Ok(true);
        }
        transcript.extend_from_slice(&raw_sha512(&response));
        let signature = gateway
            .gateway_key
            .sign_channel_auth(b"server-response", &transcript)?;
        let mut reply = Writer::new();
        reply.write_blob(&response);
        reply.write_blob(&signature);
        // Losing the connection after a commit never changes the request count.
        let _ = write_frame(
            stream,
            &reply.into_bytes(),
            MAX_RESPONSE,
            Instant::now() + RESPONSE_TIMEOUT,
        );
        Ok(!request.is_empty())
    }

    fn handle_request_frame(
        &self,
        frame: &[u8],
        gateway: &mut Gateway,
        peer_kid: &[u8; 32],
    ) -> Result<Vec<u8>, RuntimeError> {
        let mut r = Reader::new(frame);
        expect_header(&mut r, KIND_REQUEST)?;
        let method = r.read_u8()?;
        let payload = r.read_blob(MAX_REQUEST, "ipc.payload")?;
        r.finish()?;

        #[cfg(test)]
        if method > METHOD_SUBMIT_REVOKE && crate::recovery_tests::publication::LEGACY.get() {
            return Err(RuntimeError::State("unsupported IPC method".into()));
        }
        match method {
            METHOD_NEXT_SEQ => {
                let chain = DelegationChain::decode_exact(payload)?;
                let epoch = gateway.store().current_epoch()?;
                let now = gateway
                    .clock
                    .sample_checked(gateway.store.clock_high_water()?, epoch.policy().skew)?;
                crate::ensure_epoch_active_at(gateway.store.conn_mut(), epoch.policy().epoch, now)?;
                let verified = verify_chain(&chain, &epoch, now)?;
                if &verified.leaf_kid != peer_kid {
                    return Err(RuntimeError::WrongPrincipal);
                }
                let next_seq = gateway.store().next_seq_for_chain(&chain, peer_kid)?;
                let mut w = Writer::new();
                w.write_bytes(IPC_MAGIC);
                w.write_u16(IPC_VERSION);
                w.write_u8(KIND_RESPONSE);
                w.write_u8(METHOD_NEXT_SEQ);
                w.write_u64(next_seq);
                Ok(w.into_bytes())
            }
            METHOD_SUBMIT_ACTION
            | METHOD_SUBMIT_REVOKE
            | METHOD_ACTION_REPORT
            | METHOD_REVOKE_REPORT
            | METHOD_ACTION_REPORT_V1
            | METHOD_REVOKE_REPORT_V1 => {
                let paths = self.export.as_ref().map(|exp| ExportPaths {
                    jsonl: &exp.jsonl_path,
                    sidecar: &exp.sidecar_path,
                });
                let is_action = matches!(
                    method,
                    METHOD_SUBMIT_ACTION | METHOD_ACTION_REPORT | METHOD_ACTION_REPORT_V1
                );
                let mut report = submit_and_publish(gateway, paths, |gw| {
                    if is_action {
                        gw.submit_action_as(peer_kid, payload)
                    } else {
                        gw.submit_revoke_as(peer_kid, payload)
                    }
                });
                if let Ok(ref mut published) = report
                    && let Err(ev_err) = self.flush_pending_events_checked(gateway)
                    && published.export.is_ok()
                {
                    published.export = Err(ev_err);
                }
                if matches!(method, METHOD_SUBMIT_ACTION | METHOD_SUBMIT_REVOKE) {
                    encode_legacy_reply(method, report)
                } else {
                    encode_report(method, report)
                }
            }
            _ => Err(RuntimeError::State("unsupported IPC method".into())),
        }
    }
}

const MAX_EVENT_LINE_BYTES: usize = 524_288;

fn recover_verified_events_cursor(
    file: &mut std::fs::File,
    gateway: &Gateway,
) -> Result<u64, RuntimeError> {
    use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
    use std::ops::ControlFlow;

    file.seek(SeekFrom::Start(0)).map_err(ipc_io)?;
    let mut reader = BufReader::new(&mut *file);
    let mut line_buf = Vec::with_capacity(1024);
    let mut verified_cursor: u64 = 0;
    let mut line_no: u64 = 0;
    let mut reached_eof = false;

    gateway
        .store()
        .visit_log_records_after(0, |log_index, record_bytes, record_hash| {
            line_buf.clear();
            let n = (&mut reader)
                .take((MAX_EVENT_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut line_buf)
                .map_err(ipc_io)?;
            if n == 0 {
                reached_eof = true;
                return Ok(ControlFlow::Break(()));
            }
            line_no += 1;
            if n > MAX_EVENT_LINE_BYTES {
                return Err(RuntimeError::State(format!(
                    "existing events-jsonl stream line {line_no} exceeds {MAX_EVENT_LINE_BYTES}-byte limit"
                )));
            }
            if line_buf.last() != Some(&b'\n') || line_buf.contains(&b'\r') {
                return Err(RuntimeError::State(
                    "existing events-jsonl stream has CRLF or torn trailing line; reconcile before serving"
                        .into(),
                ));
            }
            let actual = std::str::from_utf8(&line_buf).map_err(|_| {
                RuntimeError::State(
                    "existing events-jsonl stream is not valid UTF-8; reconcile before serving"
                        .into(),
                )
            })?;
            let expected = format_committed_log_event(log_index, record_bytes, record_hash)
                .ok_or_else(|| {
                    RuntimeError::State(format!(
                        "failed to reconstruct committed log event at index {log_index}"
                    ))
                })?;
            if actual != expected {
                return Err(RuntimeError::State(format!(
                    "existing events-jsonl stream line {line_no} diverges from SQLite log record {log_index}"
                )));
            }
            verified_cursor = log_index;
            Ok(ControlFlow::Continue(()))
        })?;

    if !reached_eof {
        line_buf.clear();
        let extra = (&mut reader)
            .take(1)
            .read_to_end(&mut line_buf)
            .map_err(ipc_io)?;
        if extra > 0 {
            return Err(RuntimeError::State(
                "existing events-jsonl stream exceeds SQLite log length (wrong deployment or truncated DB)"
                    .into(),
            ));
        }
    }
    drop(reader);
    file.seek(SeekFrom::End(0)).map_err(ipc_io)?;
    Ok(verified_cursor)
}

fn format_committed_log_event(
    expected_idx: u64,
    raw: &[u8],
    record_hash: &[u8; 64],
) -> Option<String> {
    use crate::classifier::json_str;
    let (domain, body, _) = ParsedRecord::peek_header(raw).ok()?;
    let hash_hex = to_hex(record_hash);
    match domain {
        RecordDomain::Auth => {
            let auth = AuthRecordBody::decode_exact(&body).ok()?;
            let c = &auth.common;
            if c.log_index != expected_idx {
                return None;
            }
            let prev_hex = to_hex(&c.previous_record_hash);
            let receipt_hex = to_hex(auth.receipt_id.as_bytes());
            let (_, dec_payload) = decode_envelope(&auth.decision).ok()?;
            let dec = DecisionFrameV1::decode_exact(dec_payload).ok()?;
            match auth.request_kind {
                RequestKind::Action => {
                    let sub = ActionSubmission::decode_exact(&auth.evidence).ok()?;
                    let act = sub.action();
                    let term_hop = to_hex(&capgate_crypto::terminal_hop_digest(sub.chain()));
                    Some(format!(
                        "{{\"kind\":\"action\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"receipt_id\":\"{receipt_hex}\",\"decision\":\"{:?}\",\"reason\":\"{:?}\",\"operation\":{},\"path\":{},\"chain_id\":\"{}\",\"terminal_hop_digest\":\"{term_hop}\",\"leaf_kid\":\"{}\",\"seq\":{}}}\n",
                        c.log_index,
                        c.recorded_at,
                        dec.decision,
                        dec.reason,
                        json_str(act.call().operation().tool_name()),
                        json_str(act.call().resource().path_str()),
                        to_hex(act.chain_id().as_bytes()),
                        to_hex(act.leaf_kid()),
                        act.seq(),
                    ))
                }
                RequestKind::Revoke => {
                    let rev = RevokeSubmission::decode_exact(&auth.evidence).ok()?;
                    let ord = rev.order();
                    Some(format!(
                        "{{\"kind\":\"revoke\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"receipt_id\":\"{receipt_hex}\",\"decision\":\"{:?}\",\"reason\":\"{:?}\",\"chain_id\":\"{}\",\"hop_index\":{},\"issuer_kid\":\"{}\"}}\n",
                        c.log_index,
                        c.recorded_at,
                        dec.decision,
                        dec.reason,
                        to_hex(ord.chain_id.as_bytes()),
                        ord.index,
                        to_hex(&ord.issuer_kid),
                    ))
                }
            }
        }
        RecordDomain::Dispatch => {
            let disp = DispatchRecordBody::decode_exact(&body).ok()?;
            let c = &disp.common;
            if c.log_index != expected_idx {
                return None;
            }
            let prev_hex = to_hex(&c.previous_record_hash);
            Some(format!(
                "{{\"kind\":\"dispatch\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"auth_receipt_id\":\"{}\",\"attempt_id\":\"{}\",\"executor_id\":{}}}\n",
                c.log_index,
                c.recorded_at,
                to_hex(disp.auth_receipt_id.as_bytes()),
                to_hex(disp.attempt_id.as_bytes()),
                json_str(disp.executor_id.as_str()),
            ))
        }
        RecordDomain::Exec => {
            let exec = ExecRecordBody::decode_exact(&body).ok()?;
            let c = &exec.common;
            if c.log_index != expected_idx {
                return None;
            }
            let prev_hex = to_hex(&c.previous_record_hash);
            Some(format!(
                "{{\"kind\":\"exec\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"auth_receipt_id\":\"{}\",\"attempt_id\":\"{}\",\"executor_id\":{},\"started_at\":{},\"outcome\":\"{:?}\",\"output_digest\":\"{}\"}}\n",
                c.log_index,
                c.recorded_at,
                to_hex(exec.auth_receipt_id.as_bytes()),
                to_hex(exec.attempt_id.as_bytes()),
                json_str(exec.executor_id.as_str()),
                exec.started_at,
                exec.outcome,
                to_hex(&exec.output_digest),
            ))
        }
        RecordDomain::Checkpoint => {
            let cp = CheckpointRecordBody::decode_exact(&body).ok()?;
            let c = &cp.common;
            if c.log_index != expected_idx {
                return None;
            }
            let prev_hex = to_hex(&c.previous_record_hash);
            let head_hex = to_hex(&cp.head_record_hash);
            let anchor_line = format!("{} {hash_hex}", c.log_index);
            Some(format!(
                "{{\"kind\":\"checkpoint\",\"log_index\":{},\"recorded_at\":{},\"record_hash\":\"{hash_hex}\",\"previous_record_hash\":\"{prev_hex}\",\"record_count\":{},\"head_record_hash\":\"{head_hex}\",\"anchor_line\":{},\"signed_record_hex\":\"{}\"}}\n",
                c.log_index,
                c.recorded_at,
                cp.record_count,
                json_str(&anchor_line),
                to_hex(raw),
            ))
        }
    }
}

// Fixed-size, versioned context shared by the three domain-separated signatures.
// Both peers contribute freshness. The response covers the exact authenticated
// request, including method, as well as every returned byte (including errors).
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

fn header(kind: u8) -> Writer {
    let mut w = Writer::new();
    w.write_bytes(IPC_MAGIC);
    w.write_u16(IPC_VERSION);
    w.write_u8(kind);
    w
}

fn expect_header(r: &mut Reader<'_>, kind: u8) -> Result<(), RuntimeError> {
    if &r.read_array::<4>()? != IPC_MAGIC || r.read_u16()? != IPC_VERSION || r.read_u8()? != kind {
        return Err(RuntimeError::State("invalid IPC envelope".into()));
    }
    Ok(())
}

/// Leaf/issuer client. Borrows the caller's principal credential for the
/// lifetime of the client. Never holds a gateway secret or an idle connection.
pub struct GatewayClient<'a> {
    socket: PathBuf,
    gateway: EncodedKey,
    principal: &'a KeyPair,
    policy: PolicyRecord,
}

impl<'a> GatewayClient<'a> {
    pub fn connect(
        socket_path: &Path,
        expected_gateway_pub: &EncodedKey,
        principal_key: &'a KeyPair,
    ) -> Result<Self, RuntimeError> {
        let socket = std::path::absolute(socket_path)
            .map_err(|e| RuntimeError::State(format!("resolve socket path: {e}")))?;
        let (policy, _) = exchange(&socket, expected_gateway_pub, principal_key, None, None)?;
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

    /// Query the next unused sequence and refresh the active policy within this deployment.
    pub fn next_seq(&mut self, chain_bytes: &[u8]) -> Result<u64, RuntimeError> {
        let response = self.call_method(METHOD_NEXT_SEQ, chain_bytes)?;
        let mut r = Reader::new(&response);
        let seq = r.read_u64()?;
        r.finish()?;
        Ok(seq)
    }

    pub fn submit_action(&mut self, bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        self.submit_action_report(bytes)?.into_receipt()
    }

    pub fn submit_revoke(&mut self, bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        self.submit_revoke_report(bytes)?.into_receipt()
    }

    pub fn submit_action_report(
        &mut self,
        bytes: &[u8],
    ) -> Result<PublishedSubmission, RuntimeError> {
        decode_report(
            METHOD_ACTION_REPORT,
            &self.call_method(METHOD_ACTION_REPORT, bytes)?,
        )
    }

    pub fn submit_revoke_report(
        &mut self,
        bytes: &[u8],
    ) -> Result<PublishedSubmission, RuntimeError> {
        decode_report(
            METHOD_REVOKE_REPORT,
            &self.call_method(METHOD_REVOKE_REPORT, bytes)?,
        )
    }

    #[cfg(test)]
    pub(crate) fn legacy_action(&mut self, bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        decode_action_reply(&self.call_method(METHOD_SUBMIT_ACTION, bytes)?)
    }

    #[cfg(test)]
    pub(crate) fn prior_action(&mut self, bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        let body = self.call_method(METHOD_ACTION_REPORT_V1, bytes)?;
        let mut r = Reader::new(&body);
        assert_eq!(r.read_u8()?, 1);
        assert_eq!(r.read_u8()?, 1);
        assert_eq!(r.read_u64()?, 3);
        decode_action_reply(&body[r.position()..])
    }

    fn call_method(&mut self, method: u8, payload: &[u8]) -> Result<Vec<u8>, RuntimeError> {
        if payload.len() > capgate_protocol::MAX_RECORD_BYTES {
            return Err(RuntimeError::State("IPC request payload too large".into()));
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

fn decode_method_body(method: u8, body: &[u8]) -> Result<&[u8], RuntimeError> {
    let mut r = Reader::new(body);
    if body.get(6) == Some(&KIND_ERROR) {
        expect_header(&mut r, KIND_ERROR).map_err(|e| unconfirmed(method, e))?;
        let diagnostic = read_diagnostic(&mut r).map_err(|e| unconfirmed(method, e))?;
        r.finish().map_err(|e| unconfirmed(method, e.into()))?;
        return Err(RuntimeError::State(diagnostic));
    }
    expect_header(&mut r, KIND_RESPONSE).map_err(|e| unconfirmed(method, e))?;
    if r.read_u8().map_err(|e| unconfirmed(method, e.into()))? != method {
        return Err(unconfirmed(
            method,
            RuntimeError::State("IPC response method mismatch".into()),
        ));
    }
    Ok(&body[r.position()..])
}

fn unconfirmed(method: u8, source: RuntimeError) -> RuntimeError {
    if matches!(method, METHOD_ACTION_REPORT | METHOD_REVOKE_REPORT) {
        RuntimeError::SubmissionUncertain(Box::new(source))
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
) -> Result<(PolicyRecord, Vec<u8>), RuntimeError> {
    let request = if let Some((method, payload)) = call {
        let mut w = header(KIND_REQUEST);
        w.write_u8(method);
        w.write_blob(payload);
        w.into_bytes()
    } else {
        Vec::new()
    };
    let meta = std::fs::symlink_metadata(socket)
        .map_err(|e| RuntimeError::State(format!("stat gateway socket: {e}")))?;
    if !meta.file_type().is_socket() || !matches!(meta.mode() & 0o7777, 0o600 | 0o660) {
        return Err(RuntimeError::State(
            "expected a 0600 or 0660 Unix socket".into(),
        ));
    }
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| RuntimeError::State(format!("connect gateway socket: {e}")))?;
    stream.set_nonblocking(true).map_err(ipc_io)?;
    let mut client_nonce = [0u8; 32];
    getrandom::fill(&mut client_nonce).map_err(|_| RuntimeError::RandomFailure)?;
    let mut init = header(KIND_CLIENT_HELLO);
    init.write_bytes(&client_nonce);
    // An earlier serialized request may still be executing when we connect.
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
        return Err(RuntimeError::Conflict(
            "gateway deployment or policy history changed",
        ));
    }
    bind_request(&mut transcript, &principal.kid(), &request);
    let signature = principal.sign_channel_auth(b"client-auth", &transcript)?;
    let mut auth = header(KIND_CLIENT_AUTH);
    auth.write_blob(&principal.public_key().to_bytes());
    auth.write_blob(&request);
    auth.write_blob(&signature);
    // Once transmission begins, a failed exchange cannot establish non-execution.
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
) -> Result<&'a [u8], RuntimeError> {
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

fn read_diagnostic(r: &mut Reader<'_>) -> Result<String, RuntimeError> {
    let msg = std::str::from_utf8(r.read_blob(MAX_REQUEST, "ipc.error")?)
        .map_err(|_| RuntimeError::State("invalid UTF-8 in IPC error".into()))?;
    Ok(msg.into())
}

fn encode_legacy_reply(
    method: u8,
    result: Result<PublishedSubmission, RuntimeError>,
) -> Result<Vec<u8>, RuntimeError> {
    let report = result.map_err(|e| match e {
        RuntimeError::ExportPreflight(source) => *source,
        other => other,
    })?;
    let mut res = report.receipt;
    if res.replayed {
        res.outcome = None;
    }
    if let Err(e) = report.export {
        let detail = if method == METHOD_SUBMIT_ACTION {
            format!(" outcome={:?}", res.outcome)
        } else {
            String::new()
        };
        return Err(RuntimeError::State(format!(
            "committed receipt_id={} decision={:?}{detail} but export failed: {e}",
            capgate_protocol::to_hex(res.auth_receipt_id.as_bytes()),
            res.decision.decision
        )));
    }
    let mut w = header(KIND_RESPONSE);
    w.write_u8(method);
    write_receipt(&mut w, &res);
    Ok(w.into_bytes())
}

fn encode_report(
    method: u8,
    result: Result<PublishedSubmission, RuntimeError>,
) -> Result<Vec<u8>, RuntimeError> {
    let version = if matches!(method, METHOD_ACTION_REPORT_V1 | METHOD_REVOKE_REPORT_V1) {
        1
    } else {
        REPORT_VERSION
    };
    let mut w = header(KIND_RESPONSE);
    w.write_u8(method);
    w.write_u8(version);
    let failure = |w: &mut Writer, tag: u8, e: &RuntimeError| {
        w.write_u8(tag);
        if version == REPORT_VERSION {
            w.write_u8(e.code() as u8);
        }
        w.write_blob(e.to_string().as_bytes());
    };
    match result {
        Err(RuntimeError::ExportPreflight(source)) => failure(&mut w, 3, &source),
        Err(e) if version == 1 => return Err(e),
        Err(RuntimeError::ExecutionUncertain { receipt, source }) => {
            failure(&mut w, 5, &source);
            write_receipt(&mut w, &receipt);
        }
        Err(e) => failure(&mut w, 4, &e),
        Ok(mut report) => {
            if version == 1 && report.receipt.replayed {
                report.receipt.outcome = None;
            }
            match report.export {
                Ok(None) => w.write_u8(0),
                Ok(Some(count)) => {
                    w.write_u8(1);
                    w.write_u64(count);
                }
                Err(e) => failure(&mut w, 2, &e),
            }
            write_receipt(&mut w, &report.receipt);
        }
    }
    Ok(w.into_bytes())
}

fn read_failure(r: &mut Reader<'_>) -> Result<RuntimeError, RuntimeError> {
    let code = crate::ErrorCode::from_u8(r.read_u8()?)
        .ok_or_else(|| RuntimeError::State("invalid IPC failure code".into()))?;
    // A nested status would omit its mandatory receipt or source.
    if matches!(
        code,
        crate::ErrorCode::CommittedExport
            | crate::ErrorCode::ExportPreflight
            | crate::ErrorCode::SubmissionUncertain
            | crate::ErrorCode::ExecutionUncertain
    ) {
        return Err(RuntimeError::State("invalid nested failure".into()));
    }
    Ok(RuntimeError::Remote {
        code,
        diagnostic: read_diagnostic(r)?,
    })
}

fn decode_report(method: u8, body: &[u8]) -> Result<PublishedSubmission, RuntimeError> {
    parse_report(method, body).map_err(|e| match e {
        RuntimeError::ExportPreflight(_)
        | RuntimeError::Remote { .. }
        | RuntimeError::ExecutionUncertain { .. } => e,
        other => RuntimeError::SubmissionUncertain(Box::new(other)),
    })
}

fn parse_report(method: u8, body: &[u8]) -> Result<PublishedSubmission, RuntimeError> {
    let mut r = Reader::new(body);
    if r.read_u8()? != REPORT_VERSION {
        return Err(RuntimeError::State(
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
                RuntimeError::ExportPreflight(Box::new(source))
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
                return Err(RuntimeError::State("invalid uncertain receipt".into()));
            }
            return Err(RuntimeError::ExecutionUncertain {
                receipt: Box::new(receipt),
                source: Box::new(source),
            });
        }
        _ => return Err(RuntimeError::State("invalid publication status".into())),
    };
    let receipt = decode_action_reply(&body[r.position()..])?;
    let valid = match (method, receipt.decision.decision) {
        (METHOD_ACTION_REPORT, DecisionKind::Allow) if receipt.replayed => {
            // Earlier v2 gateways omitted the terminal outcome on exact retries.
            receipt.output.is_none()
        }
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
        return Err(capgate_protocol::ProtocolError::DecisionMismatch(
            "inconsistent method, decision, replay flag, outcome or output",
        )
        .into());
    }
    Ok(PublishedSubmission { receipt, export })
}

fn write_receipt(w: &mut Writer, res: &ActionResult) {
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
    let out_bytes = r
        .read_blob(crate::MAX_EXEC_READ_BYTES as usize, "ipc.output")?
        .to_vec();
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

fn ipc_io(e: std::io::Error) -> RuntimeError {
    RuntimeError::State(format!("IPC I/O: {e}"))
}

// Nonblocking I/O with a single absolute deadline for all fragments. A peer
// closing immediately after a write may still have queued bytes to read.
fn wait_for(
    stream: &UnixStream,
    events: libc::c_short,
    deadline: Instant,
) -> Result<(), RuntimeError> {
    use std::os::fd::AsRawFd;
    let mut pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events,
        revents: 0,
    };
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(RuntimeError::IpcDeadline);
        }
        let millis = left.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: pfd is a single live pollfd and stream owns its descriptor throughout.
        match unsafe { libc::poll(&mut pfd, 1, millis) } {
            n if n > 0 => return Ok(()),
            0 => continue,
            _ => {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(ipc_io(err));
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
) -> Result<(), RuntimeError> {
    if payload.is_empty() || payload.len() > limit {
        return Err(RuntimeError::State("IPC frame size out of bounds".into()));
    }
    for mut part in [&(payload.len() as u32).to_be_bytes()[..], payload] {
        while !part.is_empty() {
            wait_for(stream, libc::POLLOUT, deadline)?;
            match stream.write(part) {
                Ok(0) => return Err(RuntimeError::State("short IPC write".into())),
                Ok(n) => part = &part[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(ipc_io(e)),
            }
        }
    }
    Ok(())
}

fn read_frame(
    stream: &mut UnixStream,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, RuntimeError> {
    let mut fill = |mut buf: &mut [u8]| -> Result<(), RuntimeError> {
        while !buf.is_empty() {
            wait_for(stream, libc::POLLIN, deadline)?;
            match stream.read(buf) {
                Ok(0) => return Err(RuntimeError::State("incomplete IPC frame".into())),
                Ok(n) => buf = &mut buf[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(ipc_io(e)),
            }
        }
        Ok(())
    };
    let mut len_buf = [0; 4];
    fill(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > limit {
        return Err(RuntimeError::State("IPC frame length out of bounds".into()));
    }
    let mut buf = vec![0; len];
    fill(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_is_bound_to_exchange_request_and_returned_bytes() {
        let key = KeyPair::generate(capgate_protocol::SuiteId::Ed25519Compat).unwrap();
        let gateway = key.public_key();
        let mut transcript = vec![1; 32];
        bind_request(&mut transcript, &[2; 32], b"request");
        let body = header(KIND_AUTH_OK).into_bytes();
        let mut signed = transcript.clone();
        signed.extend_from_slice(&raw_sha512(&body));
        let sig = key.sign_channel_auth(b"server-response", &signed).unwrap();
        let mut w = Writer::new();
        w.write_blob(&body);
        w.write_blob(&sig);
        let mut frame = w.into_bytes();
        assert_eq!(
            verify_reply(&gateway, transcript.clone(), &frame, true).unwrap(),
            body
        );
        for index in [0, 32, 64] {
            let mut other = transcript.clone();
            other[index] ^= 1;
            assert!(verify_reply(&gateway, other, &frame, true).is_err());
        }
        frame[4] ^= 1;
        assert!(matches!(
            verify_reply(&gateway, transcript, &frame, true),
            Err(RuntimeError::Crypto(_))
        ));
    }

    #[test]
    fn report_requires_consistent_method_decision_and_effect() {
        let check = |method, decision, replayed, outcome, output| {
            let receipt = ActionResult {
                auth_receipt_id: ObjectId::from_bytes([9; 16]).unwrap(),
                decision,
                replayed,
                outcome,
                output,
            };
            let report = PublishedSubmission {
                receipt,
                export: Ok(None),
            };
            let reply = encode_report(method, Ok(report)).unwrap();
            decode_report(method, &reply[8..])
        };
        let allow = DecisionFrameV1::allow(1, 1, [1; 64]);
        let deny = DecisionFrameV1::malformed();
        let ack = DecisionFrameV1::revoked_ack([2; 64]);
        let success = Some(ExecOutcome::Succeeded);
        let action = METHOD_ACTION_REPORT;
        let revoke = METHOD_REVOKE_REPORT;
        assert!(check(action, allow.clone(), true, None, None).is_ok());
        assert!(check(action, allow.clone(), true, success, None).is_ok());
        assert!(check(action, allow.clone(), false, success, Some(vec![])).is_ok());
        assert!(check(revoke, ack.clone(), true, None, None).is_ok());
        for result in [
            check(action, allow.clone(), true, success, Some(vec![])),
            check(action, allow.clone(), false, None, None),
            check(action, allow.clone(), false, success, None),
            check(
                action,
                allow.clone(),
                false,
                Some(ExecOutcome::Failed),
                Some(vec![1]),
            ),
            check(action, deny.clone(), false, success, None),
            check(action, deny, true, None, Some(vec![1])),
            check(revoke, ack.clone(), false, success, None),
            check(action, ack, false, None, None),
            check(revoke, allow, false, success, Some(vec![])),
        ] {
            assert!(matches!(result, Err(RuntimeError::SubmissionUncertain(_))));
        }
    }

    #[test]
    fn report_rejects_bad_flags_and_inconsistent_output() {
        let receipt = ActionResult {
            auth_receipt_id: ObjectId::from_bytes([9; 16]).unwrap(),
            decision: DecisionFrameV1::malformed(),
            replayed: false,
            outcome: None,
            output: None,
        };
        let mut w = Writer::new();
        w.write_u8(REPORT_VERSION);
        w.write_u8(0);
        write_receipt(&mut w, &receipt);
        let body = w.into_bytes();
        assert!(decode_report(METHOD_ACTION_REPORT, &body).is_ok());
        // replayed, outcome, output presence and an empty length-prefixed blob
        let flags = body.len() - 7;
        for offset in 0..3 {
            let mut bad = body.clone();
            bad[flags + offset] = 255;
            assert!(matches!(
                decode_report(METHOD_ACTION_REPORT, &bad),
                Err(RuntimeError::SubmissionUncertain(_))
            ));
        }
        let mut bad = body.clone();
        bad[flags + 3] = 1;
        bad.push(42);
        assert!(matches!(
            decode_report(METHOD_ACTION_REPORT, &bad),
            Err(RuntimeError::SubmissionUncertain(_))
        ));
        let mut trailing = body;
        trailing.push(0);
        assert!(matches!(
            decode_report(METHOD_ACTION_REPORT, &trailing),
            Err(RuntimeError::SubmissionUncertain(_))
        ));
    }

    #[test]
    fn report_rejects_invalid_versions_statuses_and_trailing_bytes() {
        for bytes in [
            &[2, 0][..],
            &[1, 4],
            &[2, 6],
            &[2, 4, 255, 0, 0, 0, 0],
            &[2, 4, 4, 0, 0, 0, 0, 1],
            &[2, 4, 22, 0, 0, 0, 0],
            &[2, 5, 4, 0, 0, 0, 0],
            &[2, 2, 1, 255, 255, 255, 255],
            &[1, 3, 0, 0, 0, 0, 1],
            &[1, 2, 0, 0, 0, 0],
            &[1, 1],
        ] {
            assert!(matches!(
                decode_report(METHOD_ACTION_REPORT, bytes),
                Err(RuntimeError::SubmissionUncertain(_))
            ));
        }
    }

    #[test]
    fn both_submission_methods_preserve_error_codes_independently_of_text() {
        for method in [METHOD_ACTION_REPORT, METHOD_REVOKE_REPORT] {
            for error in [
                RuntimeError::State("one".into()),
                RuntimeError::State("two".into()),
                RuntimeError::WrongPrincipal,
                RuntimeError::CheckpointRequired,
                RuntimeError::PendingAttempts,
                RuntimeError::OrderIdReuse,
                RuntimeError::ActionIdReuse,
                RuntimeError::AuditHalted,
            ] {
                let expected = error.code();
                let reply = encode_report(method, Err(error)).unwrap();
                assert_eq!(
                    decode_report(method, &reply[8..]).unwrap_err().code(),
                    expected
                );
            }
        }
    }

    #[test]
    fn incomplete_frame_expires_within_one_budget() {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        receiver.set_nonblocking(true).unwrap();
        sender.write_all(&[0, 0, 0, 2, 1]).unwrap();
        let deadline = Instant::now() + Duration::from_millis(25);
        let error = read_frame(&mut receiver, MAX_REQUEST, deadline).unwrap_err();
        assert!(matches!(error, RuntimeError::IpcDeadline));
    }

    #[test]
    fn malformed_error_and_response_envelopes_are_uncertain_for_reports() {
        let mut valid_err = header(KIND_ERROR);
        let diagnostic = "peer supplied a diagnostic";
        valid_err.write_blob(diagnostic.as_bytes());
        let valid_err = valid_err.into_bytes();

        let mut bad_magic_err = valid_err.clone();
        bad_magic_err[0] ^= 1;

        let mut non_utf8_err = header(KIND_ERROR);
        non_utf8_err.write_blob(&[0xff]);
        let non_utf8_err = non_utf8_err.into_bytes();

        let mut trailing_err = valid_err.clone();
        trailing_err.push(0);

        let mut wrong_method = header(KIND_RESPONSE);
        wrong_method.write_u8(METHOD_NEXT_SEQ);
        let wrong_method = wrong_method.into_bytes();

        for method in [METHOD_ACTION_REPORT, METHOD_REVOKE_REPORT] {
            assert!(matches!(
                decode_method_body(method, &valid_err),
                Err(RuntimeError::State(msg)) if msg == diagnostic
            ));
            for malformed in [
                &bad_magic_err[..],
                &non_utf8_err,
                &trailing_err,
                &wrong_method,
                &[0; 7],
            ] {
                assert!(matches!(
                    decode_method_body(method, malformed),
                    Err(RuntimeError::SubmissionUncertain(_))
                ));
            }
        }
        assert!(matches!(
            decode_method_body(METHOD_SUBMIT_ACTION, &bad_magic_err),
            Err(RuntimeError::State(_))
        ));
    }

    #[test]
    fn events_stream_propagates_flush_errors_and_rejects_oversized_lines() {
        use crate::{AnchoredClock, EvaluatorBackend, StateStore, WorkspaceExecutor};
        use capgate_crypto::{ValidatedEpoch, trust_digest};
        use capgate_protocol::{
            CanonicalName, Deployment, EnforcementMode, ObjectId, ProfileId, SCHEMA_VERSION,
            SuiteId, TrustBundle, TrustEntry, TrustRole,
        };
        use std::os::unix::fs::OpenOptionsExt;

        let mut rnd = [0u8; 6];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::path::PathBuf::from(format!("/tmp/cg-ev-{}", to_hex(&rnd)));
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        }
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let db = dir.join("cp.db");
        let sock = dir.join("s.sock");
        let events = dir.join("events.jsonl");

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let root_key = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let gw_key = KeyPair::generate(SuiteId::Ed25519Compat).unwrap();
        let deployment = Deployment {
            audience: CanonicalName::parse("svc.example").unwrap(),
            workspace: ObjectId::from_bytes([0x51; 16]).unwrap(),
        };
        let mut entries = vec![
            TrustEntry {
                role: TrustRole::Root,
                key: root_key.public_key(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
            TrustEntry {
                role: TrustRole::ReceiptSigner,
                key: gw_key.public_key(),
                valid_from: now - 3600,
                valid_until: now + 86_400,
                revoked_at: 0,
            },
        ];
        entries.sort_by_key(|e| (e.role, capgate_crypto::key_id(&e.key)));
        let trust = TrustBundle { epoch: 1, entries };
        let policy = PolicyRecord {
            deployment,
            profile: ProfileId::Ed25519Compat,
            mode: EnforcementMode::Cooperative,
            epoch: 1,
            ttl_limit: 86_400,
            skew: 30,
            schema: SCHEMA_VERSION,
            trust_digest: trust_digest(ProfileId::Ed25519Compat.commitment_suite(), &trust),
        };
        let epoch1 = ValidatedEpoch::validate(policy, trust).unwrap();
        let store = StateStore::provision_with_root(&db, &epoch1, &ws).unwrap();
        let exec = WorkspaceExecutor::open(&ws, EnforcementMode::Cooperative, "local").unwrap();
        let mut gw = Gateway::new(
            store,
            EvaluatorBackend::ReferenceRust,
            gw_key,
            exec,
            AnchoredClock::from_system_checked(0).unwrap(),
        )
        .unwrap();
        gw.append_checkpoint().unwrap();

        // 1. Oversized single-line events.jsonl (> MAX_EVENT_LINE_BYTES) is rejected in bounded memory.
        {
            let mut f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&events)
                .unwrap();
            f.write_all(&vec![b'x'; MAX_EVENT_LINE_BYTES + 1]).unwrap();
        }
        let server = GatewayServer::bind(&gw, &sock, 0o600, None).unwrap();
        let err = match server.with_event_stream(&gw, &events) {
            Ok(_) => panic!("expected oversized line rejection"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("exceeds"), "{err}");

        // 2. Valid events stream propagates flush I/O failure on subsequent checkpoint flush.
        std::fs::remove_file(&events).unwrap();
        let server = GatewayServer::bind(&gw, &sock, 0o600, None)
            .unwrap()
            .with_event_stream(&gw, &events)
            .unwrap();
        {
            let mut guard = server.events_stream.as_ref().unwrap().lock().unwrap();
            guard.0 = std::fs::File::open("/dev/null").unwrap();
        }
        gw.append_checkpoint().unwrap();
        assert!(server.flush_pending_events_checked(&gw).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
