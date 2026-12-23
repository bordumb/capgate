//! Private out-of-namespace supervisor Unix control socket (`0700` dir, `0600` socket, `5s`
//! read/write timeouts, bounded frames) for `capgate access install --session <ID>` live
//! `CapabilityKeyring` hot-reload and `capgate session freeze` atomic overlay cutoff
//! (`Spec 0026 §3.3.1–2`).

#[cfg(any(target_os = "linux", test))]
use capgate_protocol::ObjectId;
use capgate_protocol::to_hex;
#[cfg(any(target_os = "linux", test))]
use capgate_runtime::local_session::LocalSessionStore;
#[cfg(any(target_os = "linux", test))]
use capgate_runtime::random_object_id;
use std::io::{Read, Write};
#[cfg(any(target_os = "linux", test))]
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;
#[cfg(any(target_os = "linux", test))]
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

#[cfg(any(target_os = "linux", test))]
use super::setup::passed_env::SealGuard;
#[cfg(any(target_os = "linux", test))]
use super::vfs::EnforcedVfsEngine;

const CONTROL_MAGIC: &[u8; 5] = b"CGSC\x01";
const CMD_INSTALL_CHAIN: u8 = 0x01;
const CMD_FREEZE_OVERLAY: u8 = 0x02;
#[cfg(any(target_os = "linux", test))]
const CMD_SHUTDOWN: u8 = 0x03;
const RESP_OK: u8 = 0x00;
#[cfg(any(target_os = "linux", test))]
const RESP_ERR: u8 = 0x01;
const MAX_CONTROL_PAYLOAD_BYTES: usize = 262_144;
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Host-private `0700` directory + `0600` Unix control socket cleaned up unconditionally on `Drop`.
#[cfg(any(target_os = "linux", test))]
pub(crate) struct ControlEndpointGuard {
    dir: PathBuf,
    sock_path: PathBuf,
}

#[cfg(any(target_os = "linux", test))]
impl ControlEndpointGuard {
    pub fn bind_private() -> Result<(Self, UnixListener), String> {
        let nonce = random_object_id().map_err(|e| e.to_string())?;
        let short_hex = &to_hex(nonce.as_bytes())[..16];
        let dir = std::env::temp_dir().join(format!("cg-ctl-{short_hex}"));
        create_dir_0700(&dir)?;
        let sock_path = dir.join("ctl.sock");
        let listener = match UnixListener::bind(&sock_path) {
            Ok(l) => l,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(format!("bind supervisor control socket: {e}"));
            }
        };
        if let Err(e) = set_mode_0600(&sock_path) {
            drop(listener);
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        Ok((Self { dir, sock_path }, listener))
    }

    #[cfg(target_os = "linux")]
    pub fn dir_path(&self) -> &Path {
        &self.dir
    }

    pub fn socket_path(&self) -> &Path {
        &self.sock_path
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for ControlEndpointGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.sock_path);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) struct RunningControlServer {
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
    _guard: ControlEndpointGuard,
}

#[cfg(any(target_os = "linux", test))]
impl RunningControlServer {
    pub fn spawn(
        guard: ControlEndpointGuard,
        listener: UnixListener,
        engine: Arc<Mutex<EnforcedVfsEngine>>,
        session_store: LocalSessionStore,
        session_id: ObjectId,
        seal: Arc<SealGuard>,
    ) -> Self {
        let sock_path = guard.socket_path().to_path_buf();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = std::thread::spawn(move || {
            serve_control_loop(
                listener,
                engine,
                (session_store, session_id),
                &seal,
                &stop_flag,
            );
        });
        Self {
            sock_path,
            stop,
            join: Some(join),
            _guard: guard,
        }
    }

    pub fn shutdown(&mut self) {
        // Dropping a stopped server must not ask again: nothing would answer.
        let Some(serving) = self.join.take() else {
            return;
        };
        self.stop.store(true, Ordering::SeqCst);
        let _ = send_raw_control_request(&self.sock_path, CMD_SHUTDOWN, 0, &[]);
        let _ = serving.join();
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for RunningControlServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Send an authenticated `install_chain` RPC to a running `Enforced` session supervisor.
pub(crate) fn send_control_install_chain(
    socket_path: &Path,
    chain_bytes: &[u8],
) -> Result<(), String> {
    verify_control_socket_file(socket_path)?;
    send_raw_control_request(socket_path, CMD_INSTALL_CHAIN, 0, chain_bytes)
}

/// Send an atomic `freeze` RPC to a running `Enforced` `--changes review` session supervisor.
pub(crate) fn send_control_freeze(socket_path: &Path) -> Result<(), String> {
    verify_control_socket_file(socket_path)?;
    send_raw_control_request(socket_path, CMD_FREEZE_OVERLAY, 0, &[])
}

#[cfg(any(target_os = "linux", test))]
fn serve_control_loop(
    listener: UnixListener,
    engine: Arc<Mutex<EnforcedVfsEngine>>,
    (session_store, session_id): (LocalSessionStore, ObjectId),
    seal: &SealGuard,
    stop: &AtomicBool,
) {
    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            continue;
        };
        let _ = stream.set_read_timeout(Some(CONTROL_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CONTROL_IO_TIMEOUT));
        if handle_one_control_conn(&mut stream, &engine, (&session_store, session_id), seal)
            || stop.load(Ordering::SeqCst)
        {
            break;
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn handle_one_control_conn(
    stream: &mut UnixStream,
    engine: &Arc<Mutex<EnforcedVfsEngine>>,
    session: (&LocalSessionStore, ObjectId),
    seal: &SealGuard,
) -> bool {
    let req = read_control_request(stream);
    let (cmd, ts, payload) = match req {
        Ok(t) => t,
        Err(msg) => {
            let _ = write_control_reply(stream, RESP_ERR, msg.as_bytes());
            return false;
        }
    };
    if cmd == CMD_SHUTDOWN {
        let _ = write_control_reply(stream, RESP_OK, &[]);
        return true;
    }
    let result = dispatch_control_command((cmd, ts, &payload), engine, session, seal);
    match result {
        Ok(()) => {
            let _ = write_control_reply(stream, RESP_OK, &[]);
        }
        Err(msg) => {
            let _ = write_control_reply(stream, RESP_ERR, msg.as_bytes());
        }
    }
    false
}

#[cfg(any(target_os = "linux", test))]
fn dispatch_control_command(
    (cmd, ts, payload): (u8, u64, &[u8]),
    engine: &Arc<Mutex<EnforcedVfsEngine>>,
    (session_store, session_id): (&LocalSessionStore, ObjectId),
    seal: &SealGuard,
) -> Result<(), String> {
    let mut guard = engine
        .lock()
        .map_err(|_| "supervisor VFS mutex poisoned".to_owned())?;
    match cmd {
        CMD_INSTALL_CHAIN => {
            if ts != 0 {
                return Err(
                    "unexpected non-zero timestamp field on install control command".into(),
                );
            }
            let _ = guard.install_supplemental_chain(payload)?;
            Ok(())
        }
        CMD_FREEZE_OVERLAY => {
            if !payload.is_empty() {
                return Err("unexpected payload on freeze control command".into());
            }
            // Checked first, so that the session can still correct the file and try again.
            if let Some(staged) = guard.export_review_overlay().map_err(|e| e.to_string())? {
                seal.check(&staged)?;
            }
            let staged = guard.freeze_and_export_overlay()?;
            session_store
                .sync_enforced_review_overlay(session_id, &staged)
                .map_err(|e| format!("sync frozen enforced overlay: {e}"))?;
            Ok(())
        }
        _ => Err("unknown supervisor control command".into()),
    }
}

#[cfg(any(target_os = "linux", test))]
fn read_control_request(stream: &mut UnixStream) -> Result<(u8, u64, Vec<u8>), String> {
    let mut header = [0u8; 18];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("read control header: {e}"))?;
    if &header[..5] != CONTROL_MAGIC {
        return Err("invalid supervisor control frame magic".into());
    }
    let cmd = header[5];
    let ts = u64::from_le_bytes(header[6..14].try_into().unwrap());
    let len = u32::from_le_bytes(header[14..18].try_into().unwrap()) as usize;
    if len > MAX_CONTROL_PAYLOAD_BYTES {
        return Err("control payload exceeds MAX_CONTROL_PAYLOAD_BYTES".into());
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| format!("read control payload: {e}"))?;
    Ok((cmd, ts, payload))
}

#[cfg(any(target_os = "linux", test))]
fn write_control_reply(stream: &mut UnixStream, status: u8, payload: &[u8]) -> Result<(), String> {
    let len = u32::try_from(payload.len()).map_err(|_| "control reply overflow")?;
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(status);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(payload);
    stream
        .write_all(&frame)
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write control reply: {e}"))
}

fn send_raw_control_request(
    socket_path: &Path,
    cmd: u8,
    ts: u64,
    payload: &[u8],
) -> Result<(), String> {
    if payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
        return Err("control request payload exceeds MAX_CONTROL_PAYLOAD_BYTES".into());
    }
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("connect active session supervisor socket: {e}"))?;
    stream
        .set_read_timeout(Some(CONTROL_IO_TIMEOUT))
        .map_err(|e| format!("set control read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(CONTROL_IO_TIMEOUT))
        .map_err(|e| format!("set control write timeout: {e}"))?;
    let len = payload.len() as u32;
    let mut head = [0u8; 18];
    head[..5].copy_from_slice(CONTROL_MAGIC);
    head[5] = cmd;
    head[6..14].copy_from_slice(&ts.to_le_bytes());
    head[14..18].copy_from_slice(&len.to_le_bytes());
    stream
        .write_all(&head)
        .and_then(|()| stream.write_all(payload))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("send supervisor control request: {e}"))?;
    let mut resp_head = [0u8; 5];
    stream
        .read_exact(&mut resp_head)
        .map_err(|e| format!("read supervisor control reply: {e}"))?;
    let status = resp_head[0];
    let rlen = u32::from_le_bytes(resp_head[1..5].try_into().unwrap()) as usize;
    if rlen > MAX_CONTROL_PAYLOAD_BYTES {
        return Err("oversized supervisor control reply".into());
    }
    let mut body = vec![0u8; rlen];
    stream
        .read_exact(&mut body)
        .map_err(|e| format!("read supervisor control reply body: {e}"))?;
    if status == RESP_OK {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&body).into_owned())
    }
}

fn verify_control_socket_file(socket_path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = std::fs::symlink_metadata(socket_path)
        .map_err(|e| format!("active session control socket missing: {e}"))?;
    if !meta.file_type().is_socket() {
        return Err("session control endpoint is not a Unix domain socket".into());
    }
    if (meta.mode() & 0o077) != 0 {
        return Err("session control socket must be owner-private (0600)".into());
    }
    if let Some(parent) = socket_path.parent() {
        let pmeta = std::fs::symlink_metadata(parent)
            .map_err(|e| format!("inspect control socket parent: {e}"))?;
        if (pmeta.mode() & 0o077) != 0 {
            return Err("session control directory must be owner-private (0700)".into());
        }
    }
    let _ = to_hex(&[]);
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn create_dir_0700(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("create private control dir: {e}"))
}

#[cfg(any(target_os = "linux", test))]
fn set_mode_0600(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 control socket: {e}"))
}
