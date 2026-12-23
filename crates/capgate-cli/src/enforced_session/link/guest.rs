//! Linux guest helper (`capgate internal-guest-helper --link-unix <PATH>`) for both
//! two-process Linux sessions and the macOS Apple Silicon Linux VM (`Spec 0033 §3.1, §3.5`).
//!
//! Holds zero policy authority, keys, or host filesystem access:
//! - Serves `/workspace` via the shared [`LinuxFuseBridge`] over `CGLK` file op frames.
//! - Isolates the command with the existing [`linux_sys::spawn_isolated_fuse_child`] namespaces,
//!   `pivot_root`, and `seccomp_unotify` (blocking `mmap` and `AF_VSOCK`).
//! - When an outbound channel is enabled, bridges the isolated loopback TCP listener byte-for-byte
//!   over `StreamOpen`/`StreamData`/`StreamHalfClose`/`StreamReset` frames without parsing
//!   hostnames or resolving DNS.

use super::super::fuse_bridge::LinuxFuseBridge;
use super::super::linux_sys;
use super::super::port::{FileOpReply, FileOpRequest, FileOpTransport};
use super::super::setup::{
    passed_env::PassedVariables,
    program::{ProgramDir, ProtectedDirs},
};
use super::super::terminal::TerminalRelay;
use super::super::types::VfsFault;
use super::wire::{
    GuestSessionStart, LINK_PROTOCOL_VERSION, LinkError, LinkFrame, MAX_ACTIVE_STREAMS,
    MAX_IN_FLIGHT_REQUESTS, MAX_STREAM_CHUNK_BYTES, StreamPhase, read_frame, write_frame,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

struct GuestStreamEntry {
    peer: TcpStream,
    phase: StreamPhase,
}

struct GuestLinkMux {
    writer: Mutex<UnixStream>,
    next_req_id: AtomicU64,
    next_stream_id: AtomicU32,
    pending_file_ops: Mutex<BTreeMap<u64, mpsc::Sender<Result<FileOpReply, VfsFault>>>>,
    pending_streams: Mutex<BTreeMap<u32, mpsc::Sender<Result<(), ()>>>>,
    active_streams: Mutex<BTreeMap<u32, GuestStreamEntry>>,
    closed: AtomicBool,
}

impl GuestLinkMux {
    fn new(writer: UnixStream) -> Arc<Self> {
        Arc::new(Self {
            writer: Mutex::new(writer),
            next_req_id: AtomicU64::new(1),
            next_stream_id: AtomicU32::new(1),
            pending_file_ops: Mutex::new(BTreeMap::new()),
            pending_streams: Mutex::new(BTreeMap::new()),
            active_streams: Mutex::new(BTreeMap::new()),
            closed: AtomicBool::new(false),
        })
    }

    fn send(&self, req_id: u64, frame: &LinkFrame) -> Result<(), LinkError> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| LinkError::ProtocolViolation("guest link writer poisoned"))?;
        write_frame(&mut *guard, req_id, frame)
    }

    fn close_all(&self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Ok(mut pending) = self.pending_file_ops.lock() {
            for (_, tx) in std::mem::take(&mut *pending) {
                let _ = tx.send(Err(VfsFault::Unavailable));
            }
        }
        if let Ok(mut pending) = self.pending_streams.lock() {
            for (_, tx) in std::mem::take(&mut *pending) {
                let _ = tx.send(Err(()));
            }
        }
        if let Ok(mut active) = self.active_streams.lock() {
            for (_, entry) in std::mem::take(&mut *active) {
                let _ = entry.peer.shutdown(Shutdown::Both);
            }
        }
    }

    fn mark_local_half_closed(&self, stream_id: u32) {
        if let Ok(mut active) = self.active_streams.lock() {
            let remove = match active.get_mut(&stream_id) {
                Some(entry) => {
                    entry.phase = entry.phase.on_local_half_close();
                    entry.phase == StreamPhase::Closed
                }
                None => false,
            };
            if remove {
                active.remove(&stream_id);
            }
        }
    }

    fn dispatch_incoming(&self, req_id: u64, frame: LinkFrame) -> bool {
        match frame {
            LinkFrame::FileReply(reply) => {
                if let Ok(mut pending) = self.pending_file_ops.lock()
                    && let Some(tx) = pending.remove(&req_id)
                {
                    let _ = tx.send(reply);
                }
                true
            }
            LinkFrame::StreamOpened { stream_id } => {
                if let Ok(mut pending) = self.pending_streams.lock()
                    && let Some(tx) = pending.remove(&stream_id)
                {
                    let _ = tx.send(Ok(()));
                }
                true
            }
            LinkFrame::StreamData { stream_id, data } => {
                if let Ok(mut active) = self.active_streams.lock()
                    && let Some(entry) = active.get_mut(&stream_id)
                    && entry.peer.write_all(&data).is_err()
                {
                    let _ = entry.peer.shutdown(Shutdown::Both);
                    active.remove(&stream_id);
                    let _ = self.send(0, &LinkFrame::StreamReset { stream_id });
                }
                true
            }
            LinkFrame::StreamHalfClose { stream_id } => {
                if let Ok(mut active) = self.active_streams.lock() {
                    let remove = match active.get_mut(&stream_id) {
                        Some(entry) => {
                            let _ = entry.peer.shutdown(Shutdown::Write);
                            entry.phase = entry.phase.on_peer_half_close();
                            entry.phase == StreamPhase::Closed
                        }
                        None => false,
                    };
                    if remove {
                        active.remove(&stream_id);
                    }
                }
                true
            }
            LinkFrame::StreamReset { stream_id } => {
                if let Ok(mut pending) = self.pending_streams.lock()
                    && let Some(tx) = pending.remove(&stream_id)
                {
                    let _ = tx.send(Err(()));
                }
                if let Ok(mut active) = self.active_streams.lock()
                    && let Some(entry) = active.remove(&stream_id)
                {
                    let _ = entry.peer.shutdown(Shutdown::Both);
                }
                true
            }
            LinkFrame::HostShutdown => {
                // Ask the supervisor loop to terminate the child cleanly, while keeping the link
                // open so final FUSE releases and `GuestExited` complete.
                linux_sys::request_termination();
                true
            }
            LinkFrame::GuestReady { .. }
            | LinkFrame::SessionStart(_)
            | LinkFrame::FileRequest(_)
            | LinkFrame::StreamOpen { .. }
            | LinkFrame::GuestExited { .. } => false,
        }
    }
}

#[derive(Clone)]
struct LinkFileClient {
    mux: Arc<GuestLinkMux>,
}

impl FileOpTransport for LinkFileClient {
    fn execute_file_op(&self, req: FileOpRequest) -> Result<FileOpReply, VfsFault> {
        if self.mux.closed.load(Ordering::SeqCst) {
            return Err(VfsFault::Unavailable);
        }
        let req_id = self.mux.next_req_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        {
            let mut pending = self
                .mux
                .pending_file_ops
                .lock()
                .map_err(|_| VfsFault::Unavailable)?;
            if pending.len() >= MAX_IN_FLIGHT_REQUESTS {
                return Err(VfsFault::Limit);
            }
            pending.insert(req_id, tx);
        }
        if self.mux.send(req_id, &LinkFrame::FileRequest(req)).is_err() {
            if let Ok(mut pending) = self.mux.pending_file_ops.lock() {
                pending.remove(&req_id);
            }
            return Err(VfsFault::Unavailable);
        }
        rx.recv().unwrap_or(Err(VfsFault::Unavailable))
    }
}

/// Entry point for `capgate internal-guest-helper --link-unix <PATH>`.
pub(crate) fn run_guest_helper(link_socket: &Path) -> Result<i32, String> {
    linux_sys::harden_supervisor_dumpable()?;
    linux_sys::validate_stdio_descriptors()?;
    let (uid, gid) = linux_sys::current_uid_gid();
    let mut stream = UnixStream::connect(link_socket)
        .map_err(|e| format!("connect host session link '{}': {e}", link_socket.display()))?;
    write_frame(
        &mut stream,
        0,
        &LinkFrame::GuestReady {
            protocol_version: LINK_PROTOCOL_VERSION,
            helper_uid: uid,
            helper_gid: gid,
        },
    )
    .map_err(|e| format!("send GuestReady: {e}"))?;
    let (_, first) = read_frame(&mut stream).map_err(|e| format!("read SessionStart: {e}"))?;
    let LinkFrame::SessionStart(start) = first else {
        return Err("host did not send SessionStart after GuestReady".into());
    };
    let child_spec = build_linux_child_spec(&start, link_socket)?;
    // Fork isolated child BEFORE spawning any background link/FUSE threads.
    let spawned = linux_sys::spawn_isolated_fuse_child(child_spec)?;

    let mut reader_stream = stream
        .try_clone()
        .map_err(|e| format!("clone link stream: {e}"))?;
    let mux = GuestLinkMux::new(stream);
    let reader_mux = Arc::clone(&mux);
    let reader_join = std::thread::Builder::new()
        .name("cg-guest-link-rx".into())
        .spawn(move || {
            while let Ok((req_id, frame)) = read_frame(&mut reader_stream) {
                if !reader_mux.dispatch_incoming(req_id, frame) {
                    break;
                }
            }
            // Shared-fate: if the host link closes or dies unexpectedly, terminate the isolated
            // child immediately instead of letting it linger until natural exit.
            linux_sys::request_termination();
            reader_mux.close_all();
        })
        .map_err(|e| format!("spawn guest link reader: {e}"))?;

    let _signals = linux_sys::SignalHandlerGuard::install()
        .map_err(|e| format!("install guest helper signals: {e}"))?;
    let terminal = spawned
        .terminal
        .map(TerminalRelay::start)
        .transpose()
        .map_err(|e| format!("start guest terminal relay: {e}"))?;
    let endpoint_bridge = spawned
        .endpoint
        .map(|listener| GuestEndpointBridge::start(listener, Arc::clone(&mux)))
        .transpose()?;

    let fuse_done = Arc::new(AtomicBool::new(false));
    let fuse_done_flag = Arc::clone(&fuse_done);
    let fuse_client = LinkFileClient {
        mux: Arc::clone(&mux),
    };
    let fuse_file = spawned.fuse_file;
    let host_uid = spawned.host_uid;
    let host_gid = spawned.host_gid;
    let fuse_join = std::thread::Builder::new()
        .name("cg-guest-fuse".into())
        .spawn(move || {
            let _ = LinuxFuseBridge::serve_fd(fuse_client, fuse_file, host_uid, host_gid);
            fuse_done_flag.store(true, Ordering::SeqCst);
        })
        .map_err(|e| format!("spawn guest FUSE bridge: {e}"))?;

    let (exit_code, child_detach) = linux_sys::supervise_child_until_exit(
        spawned.ready_writer,
        spawned.seccomp_sock,
        spawned.child_pid,
        spawned.blocked_dev,
        spawned.host_uid,
    )?;

    drop(terminal);
    drop(endpoint_bridge);
    let fuse_drained = wait_for_fuse_drain(&fuse_done, fuse_join);
    let degraded_detach = child_detach || !fuse_drained;
    let _ = mux.send(
        0,
        &LinkFrame::GuestExited {
            exit_code,
            degraded_detach,
            ran_startup_check: true,
        },
    );
    mux.close_all();
    let _ = reader_join.join();
    Ok(exit_code)
}

fn build_linux_child_spec(
    start: &GuestSessionStart,
    link_socket: &Path,
) -> Result<linux_sys::LinuxChildSpec, String> {
    let protected = ProtectedDirs {
        homes: Vec::new(),
        private: Vec::new(),
        session: super::super::setup::program::SESSION_DIRS,
    };
    let mut programs = Vec::with_capacity(start.program_dirs.len());
    for dir in &start.program_dirs {
        let verified = ProgramDir::verify(Path::new(dir), &protected)
            .map_err(|e| format!("guest verify program dir '{dir}': {e}"))?;
        programs.push(verified);
    }
    let names: Vec<String> = start.passed_env.iter().map(|(k, _)| k.clone()).collect();
    let passed = PassedVariables::read(&names, &[], |name| {
        start
            .passed_env
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| OsString::from(v))
    })
    .map_err(|(name, err)| format!("guest passed env '{name}': {err}"))?;

    let mut env_pairs: Vec<(&'static str, String)> = Vec::new();
    for (k, v) in &start.env_pairs {
        if let Some(static_key) = map_known_env_key(k) {
            env_pairs.push((static_key, v.clone()));
        }
    }
    let link_canon = link_socket
        .canonicalize()
        .unwrap_or_else(|_| link_socket.to_path_buf());
    let forbidden_dirs = link_canon
        .parent()
        .map(|p| vec![p.to_path_buf()])
        .unwrap_or_default();
    let forbidden_files = vec![link_canon];

    Ok(linux_sys::LinuxChildSpec {
        read_only_mount: start.read_only_mount,
        forbidden_dirs,
        forbidden_files,
        env_pairs,
        with_endpoint: start.with_endpoint,
        with_terminal: start.with_terminal,
        install_git_refusal_shim: start.install_git_refusal_shim,
        programs,
        passed,
        command: start.command.clone(),
    })
}

fn map_known_env_key(key: &str) -> Option<&'static str> {
    match key {
        "PATH" => Some("PATH"),
        "LANG" => Some("LANG"),
        "LC_ALL" => Some("LC_ALL"),
        "LC_CTYPE" => Some("LC_CTYPE"),
        "TERM" => Some("TERM"),
        "COLORTERM" => Some("COLORTERM"),
        "NO_COLOR" => Some("NO_COLOR"),
        "TZ" => Some("TZ"),
        "HOME" => Some("HOME"),
        "TMPDIR" => Some("TMPDIR"),
        "CAPGATE_SESSION_ID" => Some("CAPGATE_SESSION_ID"),
        "CAPGATE_SCRATCH_DIR" => Some("CAPGATE_SCRATCH_DIR"),
        "CARGO_NET_OFFLINE" => Some("CARGO_NET_OFFLINE"),
        "PIP_NO_INDEX" => Some("PIP_NO_INDEX"),
        "NPM_CONFIG_OFFLINE" => Some("NPM_CONFIG_OFFLINE"),
        "SSL_CERT_FILE" => Some("SSL_CERT_FILE"),
        "SSL_CERT_DIR" => Some("SSL_CERT_DIR"),
        _ => None,
    }
}

struct GuestEndpointBridge {
    stop: Arc<AtomicBool>,
    listener: TcpListener,
    join: Option<JoinHandle<()>>,
}

impl GuestEndpointBridge {
    fn start(listener: TcpListener, mux: Arc<GuestLinkMux>) -> Result<Self, String> {
        let accept_listener = listener
            .try_clone()
            .map_err(|e| format!("clone guest endpoint listener: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = std::thread::Builder::new()
            .name("cg-guest-net-acc".into())
            .spawn(move || accept_guest_streams(accept_listener, mux, stop_flag))
            .map_err(|e| format!("spawn guest endpoint bridge: {e}"))?;
        Ok(Self {
            stop,
            listener,
            join: Some(join),
        })
    }
}

impl Drop for GuestEndpointBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(copy) = self.listener.try_clone() {
            let _ = TcpStream::from(std::os::fd::OwnedFd::from(copy)).shutdown(Shutdown::Both);
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

fn accept_guest_streams(listener: TcpListener, mux: Arc<GuestLinkMux>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        let Ok((client, _)) = listener.accept() else {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        let stream_mux = Arc::clone(&mux);
        let _ = std::thread::Builder::new()
            .name("cg-guest-net-io".into())
            .spawn(move || bridge_one_guest_stream(client, stream_mux));
    }
}

fn bridge_one_guest_stream(mut client: TcpStream, mux: Arc<GuestLinkMux>) {
    let stream_id = mux.next_stream_id.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = mpsc::channel();
    {
        let Ok(active) = mux.active_streams.lock() else {
            return;
        };
        if active.len() >= MAX_ACTIVE_STREAMS {
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
    }
    let Ok(writer_peer) = client.try_clone() else {
        return;
    };
    {
        let Ok(mut pending) = mux.pending_streams.lock() else {
            return;
        };
        pending.insert(stream_id, tx);
    }
    {
        let Ok(mut active) = mux.active_streams.lock() else {
            return;
        };
        active.insert(
            stream_id,
            GuestStreamEntry {
                peer: writer_peer,
                phase: StreamPhase::Open,
            },
        );
    }
    if mux.send(0, &LinkFrame::StreamOpen { stream_id }).is_err()
        || rx.recv().unwrap_or(Err(())).is_err()
    {
        if let Ok(mut active) = mux.active_streams.lock() {
            active.remove(&stream_id);
        }
        let _ = client.shutdown(Shutdown::Both);
        return;
    }

    let mut buf = [0u8; MAX_STREAM_CHUNK_BYTES];
    loop {
        match client.read(&mut buf) {
            Ok(0) => {
                let _ = mux.send(0, &LinkFrame::StreamHalfClose { stream_id });
                mux.mark_local_half_closed(stream_id);
                return;
            }
            Ok(n) => {
                if mux
                    .send(
                        0,
                        &LinkFrame::StreamData {
                            stream_id,
                            data: buf[..n].to_vec(),
                        },
                    )
                    .is_err()
                {
                    if let Ok(mut active) = mux.active_streams.lock() {
                        active.remove(&stream_id);
                    }
                    let _ = client.shutdown(Shutdown::Both);
                    return;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if let Ok(mut active) = mux.active_streams.lock() {
                    active.remove(&stream_id);
                }
                let _ = mux.send(0, &LinkFrame::StreamReset { stream_id });
                return;
            }
        }
    }
}

fn wait_for_fuse_drain(fuse_done: &AtomicBool, fuse_join: JoinHandle<()>) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !fuse_done.load(Ordering::SeqCst) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = fuse_join.join();
    true
}
