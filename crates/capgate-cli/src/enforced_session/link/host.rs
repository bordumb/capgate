//! OS-independent host side of the session link (`Spec 0033 §3.1, §3.1.5, §3.5`).
//!
//! Enforces:
//! - Single-accept listener (`accept == 1`, listener dropped and socket unlinked immediately,
//!   failing fast if the guest exits before connecting).
//! - Strict protocol phase ordering (`AwaitingReady` -> `Running` -> `Exited`).
//! - Bounded active outbound streams (`MAX_ACTIVE_STREAMS`) with full bidirectional half-close
//!   reaping and close-race tolerance, bridged to the host's local `RunningEndpoint`.
//! - Immediate fail-closed link termination on any malformed, oversized, unknown, or out-of-order
//!   frame from a hostile guest.

use super::super::port::{FileOpTransport, SessionDeliveryPort};
use super::wire::{
    GuestSessionStart, LINK_PROTOCOL_VERSION, LinkError, LinkFrame, MAX_ACTIVE_STREAMS,
    MAX_STREAM_CHUNK_BYTES, StreamPhase, read_frame, write_frame,
};
use capgate_protocol::to_hex;
use capgate_runtime::random_object_id;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const ACCEPT_POLL: Duration = Duration::from_millis(15);
const MAX_RECENTLY_CLOSED_STREAMS: usize = 1_024;

/// Outcome returned when a linked guest session exits cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostLinkOutcome {
    pub exit_code: i32,
    pub degraded_detach: bool,
    pub ran_startup_check: bool,
}

/// Private `0700` directory + `0600` Unix listener that accepts at most one guest connection.
pub(crate) struct SingleAcceptLinkServer {
    dir: PathBuf,
    sock_path: PathBuf,
    listener: Option<UnixListener>,
}

impl SingleAcceptLinkServer {
    pub fn bind_private() -> Result<Self, String> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let nonce = random_object_id().map_err(|e| e.to_string())?;
        let short_hex = &to_hex(nonce.as_bytes())[..16];
        let dir = std::env::temp_dir().join(format!("cg-lnk-{short_hex}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("create private session link dir: {e}"))?;
        let sock_path = dir.join("link.sock");
        let listener = match UnixListener::bind(&sock_path) {
            Ok(l) => l,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(format!("bind session link socket: {e}"));
            }
        };
        if let Err(e) = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        {
            drop(listener);
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!("chmod 0600 session link socket: {e}"));
        }
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set link listener nonblocking: {e}"))?;
        Ok(Self {
            dir,
            sock_path,
            listener: Some(listener),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.sock_path
    }

    /// Accept the sole allowed guest connection within `timeout`, polling `check_guest_alive` so
    /// an early guest crash fails fast instead of waiting for `timeout`. Immediately closes and
    /// unlinks the listening socket so no second connection can ever be accepted.
    pub fn accept_one(
        &mut self,
        timeout: Duration,
        mut check_guest_alive: impl FnMut() -> Result<(), String>,
    ) -> Result<UnixStream, String> {
        let listener = self
            .listener
            .take()
            .ok_or_else(|| "session link already accepted its sole connection".to_owned())?;
        let deadline = Instant::now() + timeout;
        let accepted = loop {
            match listener.accept() {
                Ok((stream, _)) => break Ok(stream),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if let Err(early) = check_guest_alive() {
                        break Err(early);
                    }
                    if Instant::now() >= deadline {
                        break Err("timed out waiting for guest session link connection".to_owned());
                    }
                    std::thread::sleep(ACCEPT_POLL);
                }
                Err(err) => break Err(format!("accept guest session link: {err}")),
            }
        };
        drop(listener);
        let _ = std::fs::remove_file(&self.sock_path);
        let stream = accepted?;
        stream
            .set_nonblocking(false)
            .map_err(|e| format!("configure accepted session link blocking mode: {e}"))?;
        Ok(stream)
    }
}

impl Drop for SingleAcceptLinkServer {
    fn drop(&mut self) {
        self.listener.take();
        let _ = std::fs::remove_file(&self.sock_path);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Explicit host-side state machine for one guest link session.
#[derive(Debug, PartialEq, Eq)]
enum HostLinkPhase {
    AwaitingReady,
    Running,
    Exited(HostLinkOutcome),
}

enum HostPumpDone {
    HalfClosed(u32),
    Reset(u32),
}

struct ActiveOutboundStream {
    peer: TcpStream,
    phase: StreamPhase,
    reader_thread: Option<JoinHandle<()>>,
}

struct HostStreams {
    endpoint: Option<SocketAddr>,
    writer: Arc<Mutex<UnixStream>>,
    active: BTreeMap<u32, ActiveOutboundStream>,
    recently_closed: BTreeSet<u32>,
    closed_order: VecDeque<u32>,
    done_tx: mpsc::Sender<HostPumpDone>,
    done_rx: mpsc::Receiver<HostPumpDone>,
}

impl HostStreams {
    fn new(endpoint: Option<SocketAddr>, writer: Arc<Mutex<UnixStream>>) -> Self {
        let (done_tx, done_rx) = mpsc::channel();
        Self {
            endpoint,
            writer,
            active: BTreeMap::new(),
            recently_closed: BTreeSet::new(),
            closed_order: VecDeque::new(),
            done_tx,
            done_rx,
        }
    }

    fn record_closed(&mut self, stream_id: u32) {
        if self.recently_closed.insert(stream_id) {
            self.closed_order.push_back(stream_id);
            while self.closed_order.len() > MAX_RECENTLY_CLOSED_STREAMS {
                if let Some(oldest) = self.closed_order.pop_front() {
                    self.recently_closed.remove(&oldest);
                }
            }
        }
    }

    fn remove_and_reap(&mut self, stream_id: u32, shutdown_both: bool) {
        if let Some(mut entry) = self.active.remove(&stream_id) {
            if shutdown_both {
                let _ = entry.peer.shutdown(Shutdown::Both);
            }
            if let Some(handle) = entry.reader_thread.take() {
                let _ = handle.join();
            }
        }
        self.record_closed(stream_id);
    }

    fn reap_finished(&mut self) {
        while let Ok(done) = self.done_rx.try_recv() {
            match done {
                HostPumpDone::Reset(stream_id) => self.remove_and_reap(stream_id, true),
                HostPumpDone::HalfClosed(stream_id) => {
                    let fully_closed = match self.active.get_mut(&stream_id) {
                        Some(entry) => {
                            entry.phase = entry.phase.on_local_half_close();
                            entry.phase == StreamPhase::Closed
                        }
                        None => false,
                    };
                    if fully_closed {
                        self.remove_and_reap(stream_id, false);
                    }
                }
            }
        }
    }

    fn open(&mut self, req_id: u64, stream_id: u32) -> Result<(), LinkError> {
        self.reap_finished();
        if stream_id == 0 {
            return Err(LinkError::ProtocolViolation("stream_id 0 is reserved"));
        }
        let Some(endpoint_addr) = self.endpoint else {
            return Err(LinkError::ProtocolViolation(
                "guest requested outbound stream without an approved channel",
            ));
        };
        if self.active.len() >= MAX_ACTIVE_STREAMS {
            return Err(LinkError::ProtocolViolation(
                "guest exceeded MAX_ACTIVE_STREAMS",
            ));
        }
        if self.active.contains_key(&stream_id) || self.recently_closed.contains(&stream_id) {
            return Err(LinkError::ProtocolViolation("duplicate outbound stream_id"));
        }
        let peer = TcpStream::connect(endpoint_addr).map_err(LinkError::Io)?;
        let reader_peer = peer.try_clone().map_err(LinkError::Io)?;
        let writer = Arc::clone(&self.writer);
        let done_tx = self.done_tx.clone();
        let reader_thread = std::thread::Builder::new()
            .name(format!("cg-lnk-st-{stream_id}"))
            .spawn(move || pump_host_endpoint_to_guest(stream_id, reader_peer, writer, done_tx))
            .map_err(LinkError::Io)?;
        self.active.insert(
            stream_id,
            ActiveOutboundStream {
                peer,
                phase: StreamPhase::Open,
                reader_thread: Some(reader_thread),
            },
        );
        send_shared(&self.writer, req_id, &LinkFrame::StreamOpened { stream_id })
    }

    fn write_data(&mut self, stream_id: u32, data: &[u8]) -> Result<(), LinkError> {
        use std::io::Write;
        self.reap_finished();
        let Some(entry) = self.active.get_mut(&stream_id) else {
            return self.tolerate_recently_closed(stream_id, "StreamData for unknown stream_id");
        };
        if entry.peer.write_all(data).is_err() {
            self.remove_and_reap(stream_id, true);
            let _ = send_shared(&self.writer, 0, &LinkFrame::StreamReset { stream_id });
        }
        Ok(())
    }

    fn half_close(&mut self, stream_id: u32) -> Result<(), LinkError> {
        self.reap_finished();
        let Some(entry) = self.active.get_mut(&stream_id) else {
            return self
                .tolerate_recently_closed(stream_id, "StreamHalfClose for unknown stream_id");
        };
        let _ = entry.peer.shutdown(Shutdown::Write);
        entry.phase = entry.phase.on_peer_half_close();
        if entry.phase == StreamPhase::Closed {
            self.remove_and_reap(stream_id, false);
        }
        Ok(())
    }

    fn reset(&mut self, stream_id: u32) -> Result<(), LinkError> {
        self.reap_finished();
        if !self.active.contains_key(&stream_id) {
            return self.tolerate_recently_closed(stream_id, "StreamReset for unknown stream_id");
        }
        self.remove_and_reap(stream_id, true);
        Ok(())
    }

    fn tolerate_recently_closed(
        &self,
        stream_id: u32,
        err_msg: &'static str,
    ) -> Result<(), LinkError> {
        if self.recently_closed.contains(&stream_id) {
            Ok(())
        } else {
            Err(LinkError::ProtocolViolation(err_msg))
        }
    }

    fn close_all(&mut self) {
        let entries: Vec<ActiveOutboundStream> =
            std::mem::take(&mut self.active).into_values().collect();
        for entry in &entries {
            let _ = entry.peer.shutdown(Shutdown::Both);
        }
        for mut entry in entries {
            if let Some(handle) = entry.reader_thread.take() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for HostStreams {
    fn drop(&mut self) {
        self.close_all();
    }
}

/// Serve one accepted guest link stream until the guest exits cleanly or violates the protocol.
///
/// Any malformed, oversized, unknown, or out-of-order frame closes the link immediately and
/// returns `Err`, stopping the session fail-closed.
#[cfg(test)]
pub(crate) fn serve_host_link(
    stream: UnixStream,
    port: &SessionDeliveryPort,
    start_spec: GuestSessionStart,
) -> Result<HostLinkOutcome, LinkError> {
    serve_host_link_with_shutdown(stream, port, start_spec, || false)
}

/// Serve one accepted guest link stream while forwarding host termination signals via
/// [`LinkFrame::HostShutdown`] so the guest helper can tear down cleanly and restore terminals.
pub(crate) fn serve_host_link_with_shutdown(
    stream: UnixStream,
    port: &SessionDeliveryPort,
    start_spec: GuestSessionStart,
    shutdown_requested: fn() -> bool,
) -> Result<HostLinkOutcome, LinkError> {
    let mut reader = stream.try_clone()?;
    let writer = Arc::new(Mutex::new(stream));
    let mut streams = HostStreams::new(port.outbound_endpoint(), Arc::clone(&writer));
    let mut phase = HostLinkPhase::AwaitingReady;
    let running = Arc::new(AtomicBool::new(false));
    let stop_watcher = Arc::new(AtomicBool::new(false));
    let watcher = spawn_shutdown_watcher(
        Arc::clone(&writer),
        Arc::clone(&running),
        Arc::clone(&stop_watcher),
        shutdown_requested,
    );

    reader.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let result = run_host_link_loop(
        &mut reader,
        &writer,
        port,
        &start_spec,
        &mut streams,
        &mut phase,
        &running,
    );
    stop_watcher.store(true, Ordering::SeqCst);
    if let Some(handle) = watcher {
        let _ = handle.join();
    }
    streams.close_all();
    if let Ok(guard) = writer.lock() {
        let _ = guard.shutdown(Shutdown::Both);
    }
    result
}

fn spawn_shutdown_watcher(
    writer: Arc<Mutex<UnixStream>>,
    running: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    shutdown_requested: fn() -> bool,
) -> Option<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("cg-lnk-sig".into())
        .spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if running.load(Ordering::SeqCst) && shutdown_requested() {
                    let _ = send_shared(&writer, 0, &LinkFrame::HostShutdown);
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })
        .ok()
}

fn run_host_link_loop(
    reader: &mut UnixStream,
    writer: &Arc<Mutex<UnixStream>>,
    port: &SessionDeliveryPort,
    start_spec: &GuestSessionStart,
    streams: &mut HostStreams,
    phase: &mut HostLinkPhase,
    running: &AtomicBool,
) -> Result<HostLinkOutcome, LinkError> {
    loop {
        let (req_id, frame) = read_frame(reader)?;
        match phase {
            HostLinkPhase::AwaitingReady => {
                handle_awaiting_ready(reader, writer, start_spec, frame, phase, running)?;
            }
            HostLinkPhase::Running => {
                handle_running_frame(req_id, frame, writer, port, streams, phase)?;
                if let HostLinkPhase::Exited(outcome) = *phase {
                    return Ok(outcome);
                }
            }
            HostLinkPhase::Exited(outcome) => return Ok(*outcome),
        }
    }
}

fn handle_awaiting_ready(
    reader: &mut UnixStream,
    writer: &Arc<Mutex<UnixStream>>,
    start_spec: &GuestSessionStart,
    frame: LinkFrame,
    phase: &mut HostLinkPhase,
    running: &AtomicBool,
) -> Result<(), LinkError> {
    match frame {
        LinkFrame::GuestReady {
            protocol_version, ..
        } => {
            if protocol_version != LINK_PROTOCOL_VERSION {
                return Err(LinkError::ProtocolViolation(
                    "unsupported guest link protocol version",
                ));
            }
            send_shared(writer, 0, &LinkFrame::SessionStart(start_spec.clone()))?;
            reader.set_read_timeout(None)?;
            *phase = HostLinkPhase::Running;
            running.store(true, Ordering::SeqCst);
            Ok(())
        }
        LinkFrame::SessionStart(_)
        | LinkFrame::FileRequest(_)
        | LinkFrame::FileReply(_)
        | LinkFrame::StreamOpen { .. }
        | LinkFrame::StreamOpened { .. }
        | LinkFrame::StreamData { .. }
        | LinkFrame::StreamHalfClose { .. }
        | LinkFrame::StreamReset { .. }
        | LinkFrame::GuestExited { .. }
        | LinkFrame::HostShutdown => Err(LinkError::ProtocolViolation(
            "expected GuestReady as first guest frame",
        )),
    }
}

fn handle_running_frame(
    req_id: u64,
    frame: LinkFrame,
    writer: &Arc<Mutex<UnixStream>>,
    port: &SessionDeliveryPort,
    streams: &mut HostStreams,
    phase: &mut HostLinkPhase,
) -> Result<(), LinkError> {
    match frame {
        LinkFrame::FileRequest(op) => {
            let reply = port.execute_file_op(op);
            send_shared(writer, req_id, &LinkFrame::FileReply(reply))
        }
        LinkFrame::StreamOpen { stream_id } => streams.open(req_id, stream_id),
        LinkFrame::StreamData { stream_id, data } => streams.write_data(stream_id, &data),
        LinkFrame::StreamHalfClose { stream_id } => streams.half_close(stream_id),
        LinkFrame::StreamReset { stream_id } => streams.reset(stream_id),
        LinkFrame::GuestExited {
            exit_code,
            degraded_detach,
            ran_startup_check,
        } => {
            *phase = HostLinkPhase::Exited(HostLinkOutcome {
                exit_code,
                degraded_detach,
                ran_startup_check,
            });
            Ok(())
        }
        LinkFrame::GuestReady { .. }
        | LinkFrame::SessionStart(_)
        | LinkFrame::FileReply(_)
        | LinkFrame::StreamOpened { .. }
        | LinkFrame::HostShutdown => Err(LinkError::ProtocolViolation(
            "out-of-order or host-only frame received from guest",
        )),
    }
}

fn send_shared(
    writer: &Arc<Mutex<UnixStream>>,
    req_id: u64,
    frame: &LinkFrame,
) -> Result<(), LinkError> {
    let mut guard = writer
        .lock()
        .map_err(|_| LinkError::ProtocolViolation("link writer mutex poisoned"))?;
    write_frame(&mut *guard, req_id, frame)
}

fn pump_host_endpoint_to_guest(
    stream_id: u32,
    mut peer: TcpStream,
    writer: Arc<Mutex<UnixStream>>,
    done_tx: mpsc::Sender<HostPumpDone>,
) {
    let mut buf = [0u8; MAX_STREAM_CHUNK_BYTES];
    loop {
        match peer.read(&mut buf) {
            Ok(0) => {
                let _ = send_shared(&writer, 0, &LinkFrame::StreamHalfClose { stream_id });
                let _ = done_tx.send(HostPumpDone::HalfClosed(stream_id));
                return;
            }
            Ok(n) => {
                if send_shared(
                    &writer,
                    0,
                    &LinkFrame::StreamData {
                        stream_id,
                        data: buf[..n].to_vec(),
                    },
                )
                .is_err()
                {
                    let _ = peer.shutdown(Shutdown::Both);
                    let _ = done_tx.send(HostPumpDone::Reset(stream_id));
                    return;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = send_shared(&writer, 0, &LinkFrame::StreamReset { stream_id });
                let _ = done_tx.send(HostPumpDone::Reset(stream_id));
                return;
            }
        }
    }
}
