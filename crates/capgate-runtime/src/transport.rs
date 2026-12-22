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
    ActionResult, DomainSigner, ExportPaths, Gateway, PublishedSubmission, RuntimeError,
    StateBackend,
    authorization::PreparedAction,
    operations::{export, preflight, submit_and_publish},
};
use capgate_crypto::ipc_wire::{
    ExpectedPolicy, IPC_HANDSHAKE_TIMEOUT as HANDSHAKE_TIMEOUT, IPC_MAGIC,
    IPC_RESPONSE_TIMEOUT as RESPONSE_TIMEOUT, IPC_VERSION, IpcWireError, IpcWireReceipt,
    KIND_AUTH_OK, KIND_CLIENT_AUTH, KIND_CLIENT_HELLO, KIND_ERROR, KIND_REQUEST, KIND_RESPONSE,
    KIND_SERVER_HELLO, MAX_IPC_HANDSHAKE as MAX_HANDSHAKE, MAX_IPC_REQUEST as MAX_REQUEST,
    MAX_IPC_RESPONSE as MAX_RESPONSE, MAX_IPC_SIGNATURE as MAX_SIGNATURE, METHOD_ACTION_REPORT,
    METHOD_ACTION_REPORT_V1, METHOD_NEXT_SEQ, METHOD_REVOKE_REPORT, METHOD_REVOKE_REPORT_V1,
    METHOD_SUBMIT_ACTION, METHOD_SUBMIT_REVOKE, REPORT_VERSION, bind_request,
    decode_ipc_method_body, decode_ipc_report, expect_ipc_header, hello_transcript,
    ipc_client_exchange, ipc_header as header, read_ipc_frame, write_ipc_frame,
};
use capgate_crypto::{KeyPair, key_id, raw_sha512, verify_chain, verify_channel_auth};
#[cfg(test)]
use capgate_protocol::{DecisionFrameV1, to_hex};
use capgate_protocol::{DelegationChain, EncodedKey, PolicyRecord, Reader, Writer};
use std::io::Write;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Instant;

const MAX_CONCURRENT_IPC_WORKERS: usize = 32;

struct WorkerLimiter {
    active: Mutex<usize>,
    released: Condvar,
    limit: usize,
}

impl WorkerLimiter {
    fn new(limit: usize) -> Self {
        Self {
            active: Mutex::new(0),
            released: Condvar::new(),
            limit,
        }
    }

    fn acquire(&self) -> WorkerPermit<'_> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *active >= self.limit {
            active = self
                .released
                .wait(active)
                .unwrap_or_else(|e| e.into_inner());
        }
        *active += 1;
        WorkerPermit(self)
    }
}

struct WorkerPermit<'a>(&'a WorkerLimiter);

impl Drop for WorkerPermit<'_> {
    fn drop(&mut self) {
        let mut active = self.0.active.lock().unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        self.0.released.notify_one();
    }
}

#[derive(Clone, Copy, Default)]
struct WorkerTestFlags {
    #[cfg(test)]
    drop_reply: bool,
    #[cfg(test)]
    legacy: bool,
    #[cfg(test)]
    break_export: bool,
}

impl WorkerTestFlags {
    fn capture() -> Self {
        Self {
            #[cfg(test)]
            drop_reply: crate::recovery_tests::publication::DROP_REPLY.get(),
            #[cfg(test)]
            legacy: crate::recovery_tests::publication::LEGACY.get(),
            #[cfg(test)]
            break_export: crate::recovery_tests::publication::BREAK_EXPORT.replace(false),
        }
    }

    fn apply_on_worker(self) {
        #[cfg(test)]
        {
            crate::recovery_tests::publication::DROP_REPLY.set(self.drop_reply);
            crate::recovery_tests::publication::LEGACY.set(self.legacy);
            if self.break_export {
                crate::recovery_tests::publication::BREAK_EXPORT.set(true);
            }
        }
    }
}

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
        Self::bind_with_events(gateway, socket_path, socket_mode, export, None)
    }

    /// Bind a fresh Unix domain socket only AFTER optional `--events-jsonl` cursor recovery and
    /// catch-up flushing succeed so clients observing `socket_path` on disk never race startup
    /// recovery and invalid event streams never create a transient socket inode.
    pub fn bind_with_events(
        gateway: &Gateway,
        socket_path: &Path,
        socket_mode: u32,
        export: Option<ServerExportConfig>,
        events_path: Option<&Path>,
    ) -> Result<Self, RuntimeError> {
        Self::bind_inner(
            gateway,
            socket_path,
            socket_mode,
            export,
            events_path,
            |gw, exp| gw.validate_export_targets(&exp.jsonl_path, &exp.sidecar_path),
        )
    }

    fn bind_inner<S: StateBackend>(
        gateway: &Gateway<S>,
        socket_path: &Path,
        socket_mode: u32,
        export: Option<ServerExportConfig>,
        events_path: Option<&Path>,
        check_export: impl FnOnce(&Gateway<S>, &ServerExportConfig) -> Result<(), RuntimeError>,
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
        let prepared_events = match events_path {
            Some(ev) => Some(Mutex::new(open_and_recover_event_stream(
                gateway,
                socket_path,
                export.as_ref(),
                ev,
            )?)),
            None => None,
        };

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
            events_stream: prepared_events,
        };
        // Once created, the kernel can identify aliases on case-folding filesystems.
        gateway.validate_socket_path(socket_path)?;
        if let Some(exp) = &server.export {
            check_export(gateway, exp)?;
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
        self.init_event_stream(gateway, events_path)?;
        Ok(self)
    }

    fn init_event_stream<S: StateBackend>(
        &mut self,
        gateway: &Gateway<S>,
        events_path: &Path,
    ) -> Result<(), RuntimeError> {
        let pair = open_and_recover_event_stream(
            gateway,
            &self.socket_path,
            self.export.as_ref(),
            events_path,
        )?;
        self.events_stream = Some(Mutex::new(pair));
        Ok(())
    }

    /// Flush any newly committed log records (`action`, `revoke`, `dispatch`, `exec`, `reconcile`,
    /// `checkpoint`) to the attached live `--events-jsonl` cursor stream in `log_index` order,
    /// streaming rows in `O(1)` memory and propagating any write/flush error.
    pub fn flush_pending_events_checked<S: StateBackend>(
        &self,
        gateway: &Gateway<S>,
    ) -> Result<(), RuntimeError> {
        let Some(stream_lock) = &self.events_stream else {
            return Ok(());
        };
        let mut guard = stream_lock
            .lock()
            .map_err(|_| RuntimeError::State("events stream mutex poisoned".into()))?;
        let (ref mut file, ref mut cursor) = *guard;
        flush_events_to_file(gateway, file, cursor)
    }

    /// Best-effort convenience wrapper around [`Self::flush_pending_events_checked`].
    pub fn flush_pending_events<S: StateBackend>(&self, gateway: &Gateway<S>) {
        let _ = self.flush_pending_events_checked(gateway);
    }

    /// Bind a Unix domain socket for any transactional [`StateBackend`]-backed [`Gateway`]
    /// (without file-pinned SQLite sidecar exports).
    pub fn bind_backend<S: StateBackend>(
        gateway: &Gateway<S>,
        socket_path: &Path,
        socket_mode: u32,
    ) -> Result<Self, RuntimeError> {
        Self::bind_backend_with_events(gateway, socket_path, socket_mode, None)
    }

    /// Bind a Unix domain socket for any [`StateBackend`]-backed [`Gateway`] only AFTER optional
    /// `--events-jsonl` cursor recovery finishes.
    pub fn bind_backend_with_events<S: StateBackend>(
        gateway: &Gateway<S>,
        socket_path: &Path,
        socket_mode: u32,
        events_path: Option<&Path>,
    ) -> Result<Self, RuntimeError> {
        Self::bind_inner(
            gateway,
            socket_path,
            socket_mode,
            None,
            events_path,
            |_, _| Ok(()),
        )
    }

    /// Attach a live `--events-jsonl` cursor stream to a [`Gateway`] backed by any [`StateBackend`].
    pub fn with_event_stream_backend<S: StateBackend>(
        mut self,
        gateway: &Gateway<S>,
        events_path: &Path,
    ) -> Result<Self, RuntimeError> {
        self.init_event_stream(gateway, events_path)?;
        Ok(self)
    }

    /// Serve incoming authenticated client connections against any [`StateBackend`]-backed [`Gateway`].
    pub fn serve_backend<S: StateBackend>(
        &self,
        gateway: &mut Gateway<S>,
        max_requests: Option<u64>,
    ) -> Result<u64, RuntimeError> {
        if self.export.is_some() {
            return Err(RuntimeError::Conflict(
                "file-pinned ServerExportConfig requires Gateway<StateStore>; use serve()",
            ));
        }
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
            if let Ok(true) = self.exchange_with(
                &mut stream,
                gateway,
                |gw, is_action, peer, pay| {
                    let receipt = if is_action {
                        gw.submit_action_as(peer, pay)?
                    } else {
                        gw.submit_revoke_as(peer, pay)?
                    };
                    Ok(PublishedSubmission {
                        receipt,
                        export: Ok(None),
                    })
                },
                |_| {},
            ) {
                handled += 1;
            }
        }
    }

    /// Serve incoming authenticated client connections concurrently using a bounded worker pool
    /// and three-phase non-blocking adapter execution (`Spec 0035 §3.3`).
    /// When `max_requests` is `Some(n)`, stops cleanly after processing `n` authenticated requests
    /// (not counting failed handshakes). When `None`, runs until listener error.
    pub fn serve(
        &self,
        gateway: &mut Gateway,
        max_requests: Option<u64>,
    ) -> Result<u64, RuntimeError> {
        let signer = gateway.gateway_signer();
        let gw_mutex = Mutex::new(gateway);
        let claimed = AtomicU64::new(0);
        let handled = AtomicU64::new(0);
        let limiter = WorkerLimiter::new(MAX_CONCURRENT_IPC_WORKERS);
        let test_flags = WorkerTestFlags::capture();
        self.listener.set_nonblocking(true).map_err(ipc_io)?;

        let ctx = ConcurrentServeCtx {
            gw_mutex: &gw_mutex,
            signer: &signer,
            limiter: &limiter,
            claimed: &claimed,
            handled: &handled,
            max_requests,
            test_flags,
        };
        let result = std::thread::scope(|scope| -> Result<(), RuntimeError> {
            loop {
                if limit_reached(max_requests, &claimed) {
                    return Ok(());
                }
                if !poll_listener_readable(&self.listener, 10)? {
                    continue;
                }
                self.accept_ready_connections(scope, &ctx)?;
            }
        });
        result?;
        Ok(handled.load(Ordering::Acquire))
    }

    fn accept_ready_connections<'scope, 'env>(
        &'env self,
        scope: &'scope std::thread::Scope<'scope, 'env>,
        ctx: &'env ConcurrentServeCtx<'env>,
    ) -> Result<(), RuntimeError> {
        loop {
            if limit_reached(ctx.max_requests, ctx.claimed) {
                return Ok(());
            }
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    let permit = ctx.limiter.acquire();
                    let signer_ref = Arc::clone(ctx.signer);
                    scope.spawn(move || {
                        let _permit = permit;
                        ctx.test_flags.apply_on_worker();
                        if let Ok(true) = self.exchange_concurrent(&mut stream, ctx, &signer_ref) {
                            ctx.handled.fetch_add(1, Ordering::Release);
                        }
                    });
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(());
                }
                Err(e) => {
                    return Err(RuntimeError::State(format!("accept unix connection: {e}")));
                }
            }
        }
    }

    /// Serve incoming authenticated client connections until `handled >= max_requests` or
    /// `stop` becomes `true`.
    pub fn serve_until_stopped(
        &self,
        gateway: &mut Gateway,
        max_requests: u64,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<u64, RuntimeError> {
        self.serve_observed(gateway, max_requests, stop, |_| {})
    }

    /// As [`Self::serve_until_stopped`], calling `observe` synchronously after each committed
    /// request (before writing the reply ACK to the socket) and at least every 20 ms while idle
    /// so observers see committed revocations with zero window (`Spec 0035 §3.2`).
    pub fn serve_observed(
        &self,
        gateway: &mut Gateway,
        max_requests: u64,
        stop: &std::sync::atomic::AtomicBool,
        mut observe: impl FnMut(&Gateway),
    ) -> Result<u64, RuntimeError> {
        use std::sync::atomic::Ordering::Relaxed;
        self.listener.set_nonblocking(true).map_err(ipc_io)?;
        let mut handled = 0;
        while handled < max_requests && !stop.load(Relaxed) {
            observe(gateway);
            if !poll_listener_readable(&self.listener, 20)? {
                continue;
            }
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    if let Ok(true) = self.exchange_observed(&mut stream, gateway, &mut observe) {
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

    /// As [`Self::serve_observed`], sharing `gateway` behind an `Arc<Mutex<Gateway>>` so an
    /// embedded session's [`crate::InProcessPort`] can submit directly under the exact same
    /// gateway lock while external socket callers (`capgate revoke`, etc.) keep full mutual
    /// channel authentication (`Spec 0038 §3.1`).
    pub fn serve_shared_observed(
        &self,
        gateway: Arc<Mutex<Gateway>>,
        max_requests: u64,
        stop: &std::sync::atomic::AtomicBool,
        mut observe: impl FnMut(&Gateway),
    ) -> Result<u64, RuntimeError> {
        use std::sync::atomic::Ordering::Relaxed;
        self.listener.set_nonblocking(true).map_err(ipc_io)?;
        let signer = {
            let gw = gateway
                .lock()
                .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
            gw.gateway_signer()
        };
        let mut handled = 0;
        while handled < max_requests && !stop.load(Relaxed) {
            {
                let gw = gateway
                    .lock()
                    .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
                observe(&gw);
            }
            if !poll_listener_readable(&self.listener, 20)? {
                continue;
            }
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    if let Ok(true) = self.exchange_shared_observed(
                        &mut stream,
                        &gateway,
                        signer.as_ref(),
                        &mut observe,
                    ) {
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

    fn exchange_shared_observed(
        &self,
        stream: &mut UnixStream,
        gateway: &Arc<Mutex<Gateway>>,
        signer: &dyn DomainSigner,
        observe: &mut impl FnMut(&Gateway),
    ) -> Result<bool, RuntimeError> {
        let paths = self.export.as_ref().map(|exp| ExportPaths {
            jsonl: &exp.jsonl_path,
            sidecar: &exp.sidecar_path,
        });
        let HandshakeResult {
            mut transcript,
            peer_kid,
            request,
        } = run_authenticated_handshake(stream, signer, || {
            let gw = gateway
                .lock()
                .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
            Ok(gw.verify_channel_epoch()?.0)
        })?;
        let response = if request.is_empty() {
            header(KIND_AUTH_OK).into_bytes()
        } else {
            let mut gw = gateway
                .lock()
                .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
            let resp = match self.handle_request_frame_with(
                &request,
                &mut gw,
                &peer_kid,
                |gw, is_action, peer_kid, payload| {
                    submit_and_publish(gw, paths, |gw| {
                        if is_action {
                            gw.submit_action_as(peer_kid, payload)
                        } else {
                            gw.submit_revoke_as(peer_kid, payload)
                        }
                    })
                },
            ) {
                Ok(response) => response,
                Err(err) => {
                    let mut error = header(KIND_ERROR);
                    error.write_blob(err.to_string().as_bytes());
                    error.into_bytes()
                }
            };
            observe(&gw);
            resp
        };
        #[cfg(test)]
        if !request.is_empty() && crate::recovery_tests::publication::DROP_REPLY.get() {
            return Ok(true);
        }
        sign_and_write_reply(stream, signer, &mut transcript, &response)?;
        Ok(!request.is_empty())
    }

    fn exchange_observed(
        &self,
        stream: &mut UnixStream,
        gateway: &mut Gateway,
        observe: &mut impl FnMut(&Gateway),
    ) -> Result<bool, RuntimeError> {
        let paths = self.export.as_ref().map(|exp| ExportPaths {
            jsonl: &exp.jsonl_path,
            sidecar: &exp.sidecar_path,
        });
        self.exchange_with(
            stream,
            gateway,
            |gw, is_action, peer_kid, payload| {
                submit_and_publish(gw, paths, |gw| {
                    if is_action {
                        gw.submit_action_as(peer_kid, payload)
                    } else {
                        gw.submit_revoke_as(peer_kid, payload)
                    }
                })
            },
            |gw| observe(gw),
        )
    }

    fn exchange_concurrent(
        &self,
        stream: &mut UnixStream,
        ctx: &ConcurrentServeCtx<'_>,
        signer: &Arc<dyn DomainSigner>,
    ) -> Result<bool, RuntimeError> {
        let HandshakeResult {
            mut transcript,
            peer_kid,
            request,
        } = run_authenticated_handshake(stream, signer.as_ref(), || {
            let gw = ctx
                .gw_mutex
                .lock()
                .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
            Ok(gw.verify_channel_epoch()?.0)
        })?;
        if !request.is_empty() && !try_claim_request_slot(ctx.max_requests, ctx.claimed) {
            return Ok(false);
        }
        let response = if request.is_empty() {
            header(KIND_AUTH_OK).into_bytes()
        } else {
            match self.handle_request_concurrent(&request, ctx.gw_mutex, &peer_kid) {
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
        sign_and_write_reply(stream, signer.as_ref(), &mut transcript, &response)?;
        Ok(!request.is_empty())
    }

    fn handle_request_concurrent(
        &self,
        frame: &[u8],
        gateway: &Mutex<&mut Gateway>,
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
                let gw = gateway
                    .lock()
                    .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
                let (epoch, now) = gw.verify_channel_epoch()?;
                let verified = verify_chain(&chain, &epoch, now)?;
                if &verified.leaf_kid != peer_kid {
                    return Err(RuntimeError::WrongPrincipal);
                }
                let next_seq = gw.store().next_seq_for_stream(chain.raw(), peer_kid)?;
                let mut w = Writer::new();
                w.write_bytes(IPC_MAGIC);
                w.write_u16(IPC_VERSION);
                w.write_u8(KIND_RESPONSE);
                w.write_u8(METHOD_NEXT_SEQ);
                w.write_u64(next_seq);
                Ok(w.into_bytes())
            }
            METHOD_SUBMIT_REVOKE | METHOD_REVOKE_REPORT | METHOD_REVOKE_REPORT_V1 => {
                let paths = self.export.as_ref().map(|exp| ExportPaths {
                    jsonl: &exp.jsonl_path,
                    sidecar: &exp.sidecar_path,
                });
                let report = {
                    let mut gw = gateway
                        .lock()
                        .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
                    let mut rep = submit_and_publish(&mut gw, paths, |gw| {
                        gw.submit_revoke_as(peer_kid, payload)
                    });
                    self.finish_report_events(&gw, &mut rep);
                    rep
                };
                self.encode_method_reply(method, report)
            }
            METHOD_SUBMIT_ACTION | METHOD_ACTION_REPORT | METHOD_ACTION_REPORT_V1 => {
                let report = self.execute_action_three_phase(gateway, peer_kid, payload);
                self.encode_method_reply(method, report)
            }
            _ => Err(RuntimeError::State("unsupported IPC method".into())),
        }
    }

    fn execute_action_three_phase(
        &self,
        gateway: &Mutex<&mut Gateway>,
        peer_kid: &[u8; 32],
        payload: &[u8],
    ) -> Result<PublishedSubmission, RuntimeError> {
        let paths = self.export.as_ref().map(|exp| ExportPaths {
            jsonl: &exp.jsonl_path,
            sidecar: &exp.sidecar_path,
        });
        // Phase 1 (serialized under Mutex<Gateway>): preflight + Authorization + DispatchClaimed.
        let deferred = {
            let mut gw = gateway
                .lock()
                .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
            preflight(&mut gw, paths)?;
            match gw.prepare_action_as(peer_kid, payload)? {
                PreparedAction::Immediate(receipt) => {
                    let mut rep = Ok(PublishedSubmission {
                        receipt,
                        export: export(&mut gw, paths),
                    });
                    self.finish_report_events(&gw, &mut rep);
                    return rep;
                }
                PreparedAction::Deferred(d) => d,
            }
        };
        // Phase 2 (OUTSIDE Mutex<Gateway>): execute slow external ResourceAdapter concurrently.
        let exec_res = deferred.execute();
        // Phase 3 (re-acquire Mutex<Gateway>): commit terminal Exec outcome & publish exports.
        let mut gw = gateway
            .lock()
            .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))?;
        let receipt = gw.complete_deferred_action(exec_res)?;
        let mut rep = Ok(PublishedSubmission {
            receipt,
            export: export(&mut gw, paths),
        });
        self.finish_report_events(&gw, &mut rep);
        rep
    }

    fn finish_report_events<S: StateBackend>(
        &self,
        gateway: &Gateway<S>,
        report: &mut Result<PublishedSubmission, RuntimeError>,
    ) {
        if let Ok(published) = report
            && let Err(ev_err) = self.flush_pending_events_checked(gateway)
            && published.export.is_ok()
        {
            published.export = Err(ev_err);
        }
    }

    fn encode_method_reply(
        &self,
        method: u8,
        report: Result<PublishedSubmission, RuntimeError>,
    ) -> Result<Vec<u8>, RuntimeError> {
        if matches!(method, METHOD_SUBMIT_ACTION | METHOD_SUBMIT_REVOKE) {
            encode_legacy_reply(method, report)
        } else {
            encode_report(method, report)
        }
    }

    fn exchange_with<S: StateBackend>(
        &self,
        stream: &mut UnixStream,
        gateway: &mut Gateway<S>,
        submit_fn: impl FnOnce(
            &mut Gateway<S>,
            bool,
            &[u8; 32],
            &[u8],
        ) -> Result<PublishedSubmission, RuntimeError>,
        after_handle: impl FnOnce(&Gateway<S>),
    ) -> Result<bool, RuntimeError> {
        let HandshakeResult {
            mut transcript,
            peer_kid,
            request,
        } = run_authenticated_handshake(stream, gateway.gateway_key.as_ref(), || {
            Ok(gateway.verify_channel_epoch()?.0)
        })?;
        let response = if request.is_empty() {
            header(KIND_AUTH_OK).into_bytes()
        } else {
            match self.handle_request_frame_with(&request, gateway, &peer_kid, submit_fn) {
                Ok(response) => response,
                Err(err) => {
                    let mut error = header(KIND_ERROR);
                    error.write_blob(err.to_string().as_bytes());
                    error.into_bytes()
                }
            }
        };
        after_handle(gateway);
        #[cfg(test)]
        if !request.is_empty() && crate::recovery_tests::publication::DROP_REPLY.get() {
            return Ok(true);
        }
        sign_and_write_reply(
            stream,
            gateway.gateway_key.as_ref(),
            &mut transcript,
            &response,
        )?;
        Ok(!request.is_empty())
    }

    fn handle_request_frame_with<S: StateBackend>(
        &self,
        frame: &[u8],
        gateway: &mut Gateway<S>,
        peer_kid: &[u8; 32],
        submit_fn: impl FnOnce(
            &mut Gateway<S>,
            bool,
            &[u8; 32],
            &[u8],
        ) -> Result<PublishedSubmission, RuntimeError>,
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
                let (epoch, now) = gateway.verify_channel_epoch()?;
                let verified = verify_chain(&chain, &epoch, now)?;
                if &verified.leaf_kid != peer_kid {
                    return Err(RuntimeError::WrongPrincipal);
                }
                let next_seq = gateway.store().next_seq_for_stream(chain.raw(), peer_kid)?;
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
                let is_action = matches!(
                    method,
                    METHOD_SUBMIT_ACTION | METHOD_ACTION_REPORT | METHOD_ACTION_REPORT_V1
                );
                let mut report = submit_fn(gateway, is_action, peer_kid, payload);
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

fn poll_listener_readable(listener: &UnixListener, timeout_ms: i32) -> Result<bool, RuntimeError> {
    use std::os::fd::AsRawFd;
    let mut pfd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pfd is a single live pollfd and listener owns its descriptor throughout.
    let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if ready < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(ipc_io(err));
    }
    Ok(ready > 0)
}

struct ConcurrentServeCtx<'env> {
    gw_mutex: &'env Mutex<&'env mut Gateway>,
    signer: &'env Arc<dyn DomainSigner>,
    limiter: &'env WorkerLimiter,
    claimed: &'env AtomicU64,
    handled: &'env AtomicU64,
    max_requests: Option<u64>,
    test_flags: WorkerTestFlags,
}

fn limit_reached(max_requests: Option<u64>, claimed: &AtomicU64) -> bool {
    max_requests.is_some_and(|limit| claimed.load(Ordering::Acquire) >= limit)
}

fn try_claim_request_slot(max_requests: Option<u64>, claimed: &AtomicU64) -> bool {
    let Some(limit) = max_requests else {
        return true;
    };
    let mut cur = claimed.load(Ordering::Acquire);
    while cur < limit {
        match claimed.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(next) => cur = next,
        }
    }
    false
}

struct HandshakeResult {
    transcript: Vec<u8>,
    peer_kid: [u8; 32],
    request: Vec<u8>,
}

fn run_authenticated_handshake(
    stream: &mut UnixStream,
    signer: &dyn DomainSigner,
    load_epoch: impl FnOnce() -> Result<capgate_crypto::ValidatedEpoch, RuntimeError>,
) -> Result<HandshakeResult, RuntimeError> {
    stream.set_nonblocking(true).map_err(ipc_io)?;
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let init = read_frame(stream, MAX_HANDSHAKE, deadline)?;
    let mut r = Reader::new(&init);
    expect_header(&mut r, KIND_CLIENT_HELLO)?;
    let client_nonce = r.read_array::<32>()?;
    r.finish()?;

    let epoch = load_epoch()?;
    let gw_kid = signer.kid();
    let mut server_nonce = [0u8; 32];
    getrandom::fill(&mut server_nonce).map_err(|_| RuntimeError::RandomFailure)?;
    let mut transcript = hello_transcript(&client_nonce, &server_nonce, epoch.policy(), &gw_kid);
    let signature =
        capgate_crypto::sign_channel_auth_verified(signer, b"server-hello", &transcript)?;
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
    let sig = r.read_blob(MAX_SIGNATURE, "ipc.client_sig")?;
    r.finish()?;
    if !epoch.policy().profile.allows_suite(principal.suite) {
        return Err(RuntimeError::Crypto(
            capgate_crypto::CryptoError::SuiteRejectedByProfile(principal.suite),
        ));
    }
    let peer_kid = key_id(&principal);
    bind_request(&mut transcript, &peer_kid, request);
    verify_channel_auth(&principal, b"client-auth", &transcript, sig)?;
    Ok(HandshakeResult {
        transcript,
        peer_kid,
        request: request.to_vec(),
    })
}

fn sign_and_write_reply(
    stream: &mut UnixStream,
    signer: &dyn DomainSigner,
    transcript: &mut Vec<u8>,
    response: &[u8],
) -> Result<(), RuntimeError> {
    transcript.extend_from_slice(&raw_sha512(response));
    let signature =
        capgate_crypto::sign_channel_auth_verified(signer, b"server-response", transcript)?;
    let mut reply = Writer::new();
    reply.write_blob(response);
    reply.write_blob(&signature);
    // Losing the connection after a commit never changes the request count.
    let _ = write_frame(
        stream,
        &reply.into_bytes(),
        MAX_RESPONSE,
        Instant::now() + RESPONSE_TIMEOUT,
    );
    Ok(())
}

fn open_and_recover_event_stream<S: StateBackend>(
    gateway: &Gateway<S>,
    socket_path: &Path,
    export: Option<&ServerExportConfig>,
    events_path: &Path,
) -> Result<(std::fs::File, u64), RuntimeError> {
    use std::os::unix::fs::OpenOptionsExt;
    validate_distinct_event_stream_path(gateway, socket_path, export, events_path)?;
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
    let mut cursor = if meta.len() == 0 {
        0
    } else {
        recover_verified_events_cursor(&mut file, gateway)?
    };
    flush_events_to_file(gateway, &mut file, &mut cursor)?;
    Ok((file, cursor))
}

fn validate_distinct_event_stream_path<S: StateBackend>(
    gateway: &Gateway<S>,
    socket_path: &Path,
    export: Option<&ServerExportConfig>,
    events_path: &Path,
) -> Result<(), RuntimeError> {
    gateway.validate_socket_path(events_path)?;
    let norm_ev = crate::state::normalize_export_path_lossless(events_path)?;
    let norm_sock = crate::state::normalize_export_path_lossless(socket_path)?;
    if norm_ev == norm_sock {
        return Err(RuntimeError::State(
            "events stream path must be distinct from socket path".into(),
        ));
    }
    if let Some(exp) = export {
        let norm_j = crate::state::normalize_export_path_lossless(&exp.jsonl_path)?;
        let norm_s = crate::state::normalize_export_path_lossless(&exp.sidecar_path)?;
        if norm_ev == norm_j || norm_ev == norm_s {
            return Err(RuntimeError::State(
                "events stream path must be distinct from export destinations".into(),
            ));
        }
    }
    Ok(())
}

fn flush_events_to_file<S: StateBackend>(
    gateway: &Gateway<S>,
    file: &mut std::fs::File,
    cursor: &mut u64,
) -> Result<(), RuntimeError> {
    gateway
        .store()
        .visit_log_records_after(*cursor, &mut |log_index, record_bytes, record_hash| {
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

fn recover_verified_events_cursor<S: StateBackend>(
    file: &mut std::fs::File,
    gateway: &Gateway<S>,
) -> Result<u64, RuntimeError> {
    use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
    use std::ops::ControlFlow;

    file.seek(SeekFrom::Start(0)).map_err(ipc_io)?;
    let mut reader = BufReader::new(&mut *file);
    let mut line_buf = Vec::with_capacity(1024);
    let mut verified_cursor: u64 = 0;
    let mut line_no: u64 = 0;
    let mut reached_eof = false;

    gateway.store().visit_log_records_after(
        0,
        &mut |log_index, record_bytes, record_hash| {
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
        },
    )?;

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

use crate::cursor_line::format_committed_log_event;

// Fixed-size, versioned context shared by the three domain-separated signatures.
// Both peers contribute freshness. The response covers the exact authenticated
// request, including method, as well as every returned byte (including errors).
fn expect_header(r: &mut Reader<'_>, kind: u8) -> Result<(), RuntimeError> {
    expect_ipc_header(r, kind).map_err(from_ipc_wire)
}

/// Leaf/issuer client. Borrows the caller's principal credential for the
/// lifetime of the client. Never holds a gateway secret or an idle connection.
pub struct GatewayClient<'a> {
    socket: PathBuf,
    gateway: EncodedKey,
    principal: &'a KeyPair,
    policy: PolicyRecord,
    pinned: bool,
}

impl<'a> GatewayClient<'a> {
    pub fn connect(
        socket_path: &Path,
        expected_gateway_pub: &EncodedKey,
        principal_key: &'a KeyPair,
    ) -> Result<Self, RuntimeError> {
        let socket = std::path::absolute(socket_path)
            .map_err(|e| RuntimeError::State(format!("resolve socket path: {e}")))?;
        let (policy, _) = exchange(
            &socket,
            expected_gateway_pub,
            principal_key,
            ExpectedPolicy::Unknown,
            None,
        )?;
        Ok(Self {
            socket,
            gateway: expected_gateway_pub.clone(),
            principal: principal_key,
            policy,
            pinned: false,
        })
    }

    /// A client that already knows the gateway's policy, so it needs no first contact. Every call
    /// still authenticates the gateway, and is refused with [`RuntimeError::Conflict`] before
    /// anything is sent if the gateway presents any other policy.
    pub fn with_pinned_policy(
        socket_path: &Path,
        expected_gateway_pub: &EncodedKey,
        principal_key: &'a KeyPair,
        policy: PolicyRecord,
    ) -> Result<Self, RuntimeError> {
        Ok(Self {
            socket: std::path::absolute(socket_path)
                .map_err(|e| RuntimeError::State(format!("resolve socket path: {e}")))?,
            gateway: expected_gateway_pub.clone(),
            principal: principal_key,
            policy,
            pinned: true,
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
        let expected = if self.pinned {
            ExpectedPolicy::Exactly(&self.policy)
        } else {
            ExpectedPolicy::AtLeast(&self.policy)
        };
        let (policy, body) = exchange(
            &self.socket,
            &self.gateway,
            self.principal,
            expected,
            Some((method, payload)),
        )?;
        let reply = decode_method_body(method, &body)?.to_vec();
        self.policy = policy;
        Ok(reply)
    }
}

fn action_from_wire(r: IpcWireReceipt) -> ActionResult {
    ActionResult {
        auth_receipt_id: r.auth_receipt_id,
        decision: r.decision,
        replayed: r.replayed,
        outcome: r.outcome,
        output: r.output,
    }
}

fn from_ipc_wire(err: IpcWireError) -> RuntimeError {
    match err {
        IpcWireError::Protocol(p) => RuntimeError::Protocol(p),
        IpcWireError::Crypto(c) => RuntimeError::Crypto(c),
        IpcWireError::RandomFailure => RuntimeError::RandomFailure,
        IpcWireError::DeadlineExceeded => RuntimeError::IpcDeadline,
        IpcWireError::PolicyConflict(m) => RuntimeError::Conflict(m),
        IpcWireError::Transport(m) => RuntimeError::State(m),
        IpcWireError::Remote { code, diagnostic } => match crate::ErrorCode::from_u8(code) {
            Some(c) => RuntimeError::Remote {
                code: c,
                diagnostic,
            },
            None => RuntimeError::State("invalid IPC failure code".into()),
        },
        IpcWireError::ExportPreflight(src) => {
            RuntimeError::ExportPreflight(Box::new(from_ipc_wire(*src)))
        }
        IpcWireError::ExecutionUncertain { receipt, source } => RuntimeError::ExecutionUncertain {
            receipt: Box::new(action_from_wire(*receipt)),
            source: Box::new(from_ipc_wire(*source)),
        },
        IpcWireError::SubmissionUncertain(src) => {
            RuntimeError::SubmissionUncertain(Box::new(from_ipc_wire(*src)))
        }
    }
}

fn decode_method_body(method: u8, body: &[u8]) -> Result<&[u8], RuntimeError> {
    decode_ipc_method_body(method, body).map_err(from_ipc_wire)
}

fn exchange(
    socket: &Path,
    gateway: &EncodedKey,
    principal: &KeyPair,
    expected: ExpectedPolicy<'_>,
    call: Option<(u8, &[u8])>,
) -> Result<(PolicyRecord, Vec<u8>), RuntimeError> {
    ipc_client_exchange(socket, gateway, principal, expected, call).map_err(from_ipc_wire)
}

#[cfg(test)]
fn verify_reply<'a>(
    gateway: &EncodedKey,
    transcript: Vec<u8>,
    raw: &'a [u8],
    handshake: bool,
) -> Result<&'a [u8], RuntimeError> {
    capgate_crypto::ipc_wire::verify_ipc_reply(gateway, transcript, raw, handshake)
        .map_err(from_ipc_wire)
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

fn decode_report(method: u8, body: &[u8]) -> Result<PublishedSubmission, RuntimeError> {
    let rep = decode_ipc_report(method, body).map_err(from_ipc_wire)?;
    Ok(PublishedSubmission {
        receipt: action_from_wire(rep.receipt),
        export: rep.export.map_err(from_ipc_wire),
    })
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

#[cfg(test)]
fn decode_action_reply(body: &[u8]) -> Result<ActionResult, RuntimeError> {
    capgate_crypto::ipc_wire::decode_ipc_action_reply(body)
        .map(action_from_wire)
        .map_err(from_ipc_wire)
}

fn ipc_io(e: std::io::Error) -> RuntimeError {
    RuntimeError::State(format!("IPC I/O: {e}"))
}

fn write_frame(
    stream: &mut UnixStream,
    payload: &[u8],
    limit: usize,
    deadline: Instant,
) -> Result<(), RuntimeError> {
    write_ipc_frame(stream, payload, limit, deadline).map_err(from_ipc_wire)
}

fn read_frame(
    stream: &mut UnixStream,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, RuntimeError> {
    read_ipc_frame(stream, limit, deadline).map_err(from_ipc_wire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use capgate_protocol::{ExecOutcome, ObjectId};
    use std::time::Duration;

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
            observation: None,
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
