//! OS-independent host side of the session link (`Spec 0033 §3.1, §3.1.5, §3.5`).
//!
//! Enforces:
//! - Single-accept listener (`accept == 1`, listener dropped and socket unlinked immediately).
//! - Strict protocol phase ordering (`AwaitingReady` -> `Running` -> `Exited` | `Failed`).
//! - Bounded active outbound streams (`MAX_ACTIVE_STREAMS`) bridged to the host's local
//!   `RunningEndpoint`, so all hostnames, DNS, TLS SNI, and grant/revocation rules stay on the
//!   host.
//! - Immediate fail-closed link termination on any malformed, oversized, unknown, or out-of-order
//!   frame from a hostile guest.

use super::super::port::{FileOpTransport, SessionDeliveryPort};
use super::wire::{
    GuestSessionStart, LINK_PROTOCOL_VERSION, LinkError, LinkFrame, MAX_ACTIVE_STREAMS,
    MAX_STREAM_CHUNK_BYTES, read_frame, write_frame,
};
use capgate_protocol::to_hex;
use capgate_runtime::random_object_id;
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const ACCEPT_POLL: Duration = Duration::from_millis(15);

/// Outcome returned when a linked guest session exits cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostLinkOutcome {
    pub exit_code: i32,
    pub degraded_detach: bool,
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

    /// Accept the sole allowed guest connection within `timeout`, then immediately close and
    /// unlink the listening socket so no second connection can ever be accepted.
    pub fn accept_one(&mut self, timeout: Duration) -> Result<UnixStream, String> {
        let listener = self
            .listener
            .take()
            .ok_or_else(|| "session link already accepted its sole connection".to_owned())?;
        let deadline = Instant::now() + timeout;
        let accepted = loop {
            match listener.accept() {
                Ok((stream, _)) => break Ok(stream),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        break Err("timed out waiting for guest session link connection".to_owned());
                    }
                    std::thread::sleep(ACCEPT_POLL);
                }
                Err(err) => break Err(format!("accept guest session link: {err}")),
            }
        };
        // Immediately stop listening and unlink the socket path before returning.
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

struct ActiveOutboundStream {
    peer: TcpStream,
    reader_thread: Option<JoinHandle<()>>,
}

struct HostStreams {
    endpoint: Option<SocketAddr>,
    writer: Arc<Mutex<UnixStream>>,
    active: BTreeMap<u32, ActiveOutboundStream>,
}

impl HostStreams {
    fn new(endpoint: Option<SocketAddr>, writer: Arc<Mutex<UnixStream>>) -> Self {
        Self {
            endpoint,
            writer,
            active: BTreeMap::new(),
        }
    }

    fn open(&mut self, req_id: u64, stream_id: u32) -> Result<(), LinkError> {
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
        if self.active.contains_key(&stream_id) {
            return Err(LinkError::ProtocolViolation("duplicate outbound stream_id"));
        }
        let peer = TcpStream::connect(endpoint_addr).map_err(LinkError::Io)?;
        let reader_peer = peer.try_clone().map_err(LinkError::Io)?;
        let writer = Arc::clone(&self.writer);
        let reader_thread = std::thread::Builder::new()
            .name(format!("cg-lnk-st-{stream_id}"))
            .spawn(move || pump_host_endpoint_to_guest(stream_id, reader_peer, writer))
            .map_err(LinkError::Io)?;
        self.active.insert(
            stream_id,
            ActiveOutboundStream {
                peer,
                reader_thread: Some(reader_thread),
            },
        );
        send_shared(&self.writer, req_id, &LinkFrame::StreamOpened { stream_id })
    }

    fn write_data(&mut self, stream_id: u32, data: &[u8]) -> Result<(), LinkError> {
        use std::io::Write;
        let entry = self
            .active
            .get_mut(&stream_id)
            .ok_or(LinkError::ProtocolViolation(
                "StreamData for unknown stream_id",
            ))?;
        if entry.peer.write_all(data).is_err() {
            let _ = entry.peer.shutdown(Shutdown::Both);
            let _ = send_shared(&self.writer, 0, &LinkFrame::StreamReset { stream_id });
        }
        Ok(())
    }

    fn half_close(&mut self, stream_id: u32) -> Result<(), LinkError> {
        let entry = self
            .active
            .get_mut(&stream_id)
            .ok_or(LinkError::ProtocolViolation(
                "StreamHalfClose for unknown stream_id",
            ))?;
        let _ = entry.peer.shutdown(Shutdown::Write);
        Ok(())
    }

    fn reset(&mut self, stream_id: u32) -> Result<(), LinkError> {
        let Some(mut entry) = self.active.remove(&stream_id) else {
            return Err(LinkError::ProtocolViolation(
                "StreamReset for unknown stream_id",
            ));
        };
        let _ = entry.peer.shutdown(Shutdown::Both);
        if let Some(handle) = entry.reader_thread.take() {
            let _ = handle.join();
        }
        Ok(())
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
pub(crate) fn serve_host_link(
    stream: UnixStream,
    port: &SessionDeliveryPort,
    start_spec: GuestSessionStart,
) -> Result<HostLinkOutcome, LinkError> {
    let mut reader = stream.try_clone()?;
    let writer = Arc::new(Mutex::new(stream));
    let mut streams = HostStreams::new(port.outbound_endpoint(), Arc::clone(&writer));
    let mut phase = HostLinkPhase::AwaitingReady;

    reader.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let result = run_host_link_loop(
        &mut reader,
        &writer,
        port,
        &start_spec,
        &mut streams,
        &mut phase,
    );
    streams.close_all();
    if let Ok(guard) = writer.lock() {
        let _ = guard.shutdown(Shutdown::Both);
    }
    result
}

fn run_host_link_loop(
    reader: &mut UnixStream,
    writer: &Arc<Mutex<UnixStream>>,
    port: &SessionDeliveryPort,
    start_spec: &GuestSessionStart,
    streams: &mut HostStreams,
    phase: &mut HostLinkPhase,
) -> Result<HostLinkOutcome, LinkError> {
    loop {
        let (req_id, frame) = read_frame(reader)?;
        match phase {
            HostLinkPhase::AwaitingReady => {
                handle_awaiting_ready(reader, writer, start_spec, frame, phase)?;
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
        } => {
            *phase = HostLinkPhase::Exited(HostLinkOutcome {
                exit_code,
                degraded_detach,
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
) {
    let mut buf = [0u8; MAX_STREAM_CHUNK_BYTES];
    loop {
        match peer.read(&mut buf) {
            Ok(0) => {
                let _ = send_shared(&writer, 0, &LinkFrame::StreamHalfClose { stream_id });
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
                    return;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = send_shared(&writer, 0, &LinkFrame::StreamReset { stream_id });
                return;
            }
        }
    }
}
