//! Serves the session's only network endpoint: one checked request, then a sealed pipe.

use super::client_hello;
use super::lifecycle::{Admission, Lifecycle, Refusal};
use super::request::{MAX_REQUEST_BYTES, RequestError, parse_connect};
use super::target::ChannelTarget;
use super::traffic::Traffic;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Time to send a request, and again to start encryption once connected.
const SETUP_BUDGET: Duration = Duration::from_secs(10);
const REFUSAL_LINGER: Duration = Duration::from_millis(100);
const EXPIRY_POLL: Duration = Duration::from_millis(200);
const DRAIN_BUDGET: Duration = Duration::from_secs(1);
const PIPE_BUFFER_BYTES: usize = 16_384;

/// Authorizes, records and establishes one connection to the granted destination.
pub(crate) trait ConnectionOpener: Send {
    fn open(&mut self) -> Result<TcpStream, Refusal>;
}

struct Shared {
    target: ChannelTarget,
    lifecycle: Arc<Lifecycle>,
    /// Opening is serialized because every open is the next action in one signed sequence.
    opener: Mutex<Box<dyn ConnectionOpener>>,
    stopping: AtomicBool,
}

pub(crate) struct RunningEndpoint {
    shared: Arc<Shared>,
    listener: TcpListener,
    threads: Vec<JoinHandle<()>>,
}

impl RunningEndpoint {
    pub fn start(
        listener: TcpListener,
        target: ChannelTarget,
        opener: impl ConnectionOpener + 'static,
        lifecycle: Arc<Lifecycle>,
        expires_at: u64,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            target,
            lifecycle,
            opener: Mutex::new(Box::new(opener)),
            stopping: AtomicBool::new(false),
        });
        let (serving, accepting) = (Arc::clone(&shared), listener.try_clone()?);
        let accept = std::thread::Builder::new()
            .name("capgate-endpoint".into())
            .spawn(move || accept_loop(&serving, &accepting))?;
        let watched = Arc::clone(&shared.lifecycle);
        let mut running = Self {
            shared,
            listener,
            threads: vec![accept],
        };
        let expiry = std::thread::Builder::new()
            .name("capgate-expiry".into())
            .spawn(move || close_at_expiry(&watched, expires_at))?;
        running.threads.push(expiry);
        Ok(running)
    }

    /// Close every connection, stop accepting, and report what was carried.
    pub fn shutdown(&mut self) -> Traffic {
        self.shared.stopping.store(true, Ordering::SeqCst);
        self.shared.lifecycle.close(Refusal::SessionEnded);
        wake_accept(&self.listener);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        self.shared.lifecycle.wait_idle(DRAIN_BUDGET);
        self.shared.lifecycle.traffic()
    }
}

impl Drop for RunningEndpoint {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// The listener lives in the session's network, so it cannot be woken by connecting to it.
/// Shutting it down makes a blocked `accept` return on Linux.
fn wake_accept(listener: &TcpListener) {
    if let Ok(copy) = listener.try_clone() {
        let _ = TcpStream::from(OwnedFd::from(copy)).shutdown(Shutdown::Both);
    }
    #[cfg(not(target_os = "linux"))]
    if let Ok(addr) = listener.local_addr() {
        let _ = TcpStream::connect(addr);
    }
}

/// Uses the wall clock and a monotonic limit, so setting the clock back cannot extend a grant.
fn close_at_expiry(lifecycle: &Lifecycle, expires_at: u64) {
    let started = Instant::now();
    let budget = Duration::from_secs(expires_at.saturating_sub(unix_now()));
    while lifecycle.wait_closed(EXPIRY_POLL).is_none() {
        if started.elapsed() >= budget || unix_now() >= expires_at {
            lifecycle.close(Refusal::Expired);
        }
    }
}

/// An unreadable clock counts as past every expiry.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

fn accept_loop(shared: &Arc<Shared>, listener: &TcpListener) {
    loop {
        let accepted = listener.accept();
        if shared.stopping.load(Ordering::SeqCst) {
            return;
        }
        let Ok((client, _)) = accepted else {
            // Usually out of descriptors. Wait for connections to finish instead of spinning.
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        let admission = match shared.lifecycle.admit(&client) {
            Ok(Ok(admission)) => admission,
            Ok(Err(reason)) => {
                refuse(shared, &client, reason);
                continue;
            }
            Err(_) => continue,
        };
        let serving = Arc::clone(shared);
        let spawned = std::thread::Builder::new()
            .name("capgate-connection".into())
            .spawn(move || serve_connection(&serving, &admission, &client));
        if spawned.is_err() {
            shared.lifecycle.record_refusal(Refusal::LimitReached);
        }
    }
}

fn serve_connection(shared: &Shared, admission: &Admission, client: &TcpStream) {
    let server = match connect(shared, admission, client) {
        Ok(server) => server,
        Err(reason) => return refuse(shared, client, reason),
    };
    shared.lifecycle.record_opened();
    if answer(client, "200 Connection established").is_err() {
        return;
    }
    match read_checked_hello(shared, client) {
        Ok(first) => pump(&shared.lifecycle, client, &server, &first),
        // The client was already told it is connected, so only the summary can carry the reason.
        Err(reason) => shared.lifecycle.record_refusal(reason),
    }
}

fn connect(
    shared: &Shared,
    admission: &Admission,
    client: &TcpStream,
) -> Result<TcpStream, Refusal> {
    let requested = read_until(client, MAX_REQUEST_BYTES, |bytes| {
        parse_connect(bytes).map_err(|err| match err {
            RequestError::Destination(_) => Refusal::HostNotGranted,
            RequestError::Malformed | RequestError::Method => Refusal::BadRequest,
        })
    })?
    .0;
    if requested != shared.target {
        return Err(Refusal::HostNotGranted);
    }
    let server = {
        let mut opener = shared.opener.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(reason) = shared.lifecycle.closed() {
            return Err(reason);
        }
        opener.open()?
    };
    admission
        .attach(&server)
        .map_err(|_| Refusal::HostUnreachable)??;
    Ok(server)
}

fn read_checked_hello(shared: &Shared, client: &TcpStream) -> Result<Vec<u8>, Refusal> {
    // Record headers add a little to the largest accepted message.
    const MAX_FIRST_BYTES: usize = 32_768;
    let (name, bytes) = read_until(client, MAX_FIRST_BYTES, |bytes| {
        client_hello::server_name(bytes).map_err(|_| Refusal::NotEncryptedToHost)
    })?;
    if name == shared.target.host() {
        Ok(bytes)
    } else {
        Err(Refusal::NotEncryptedToHost)
    }
}

/// Read until `parse` succeeds, within one deadline and size limit. Returns the bytes consumed.
fn read_until<T>(
    mut stream: &TcpStream,
    limit: usize,
    mut parse: impl FnMut(&[u8]) -> Result<Option<T>, Refusal>,
) -> Result<(T, Vec<u8>), Refusal> {
    let deadline = Instant::now() + SETUP_BUDGET;
    let mut bytes = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while bytes.len() < limit {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            break;
        }
        let room = chunk.len().min(limit - bytes.len());
        match stream.read(&mut chunk[..room]) {
            Ok(0) => break,
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
        if let Some(parsed) = parse(&bytes)? {
            return Ok((parsed, bytes));
        }
    }
    Err(Refusal::BadRequest)
}

fn refuse(shared: &Shared, client: &TcpStream, reason: Refusal) {
    shared.lifecycle.record_refusal(reason);
    let _ = answer(client, &format!("{} {}", reason.status(), reason.reason()));
    let _ = client.shutdown(Shutdown::Write);
    // Closing with unread bytes resets the connection, and the client could lose the reason.
    let _ = client.set_read_timeout(Some(REFUSAL_LINGER));
    let _ = (&mut &*client).read(&mut [0u8; MAX_REQUEST_BYTES]);
}

fn answer(mut client: &TcpStream, status: &str) -> io::Result<()> {
    client.set_write_timeout(Some(SETUP_BUDGET))?;
    client.write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes())
}

/// Forward bytes unchanged until both directions end or the channel closes the sockets.
fn pump(lifecycle: &Lifecycle, client: &TcpStream, server: &TcpStream, first: &[u8]) {
    let ready = client
        .set_read_timeout(None)
        .and_then(|()| client.set_write_timeout(None))
        .and_then(|()| client.set_nodelay(true))
        .and_then(|()| server.set_nodelay(true))
        .and_then(|()| (&mut &*server).write_all(first));
    if ready.is_err() {
        return;
    }
    lifecycle
        .sent
        .fetch_add(first.len() as u64, Ordering::Relaxed);
    std::thread::scope(|scope| {
        let replies = std::thread::Builder::new()
            .name("capgate-reply".into())
            .spawn_scoped(scope, || copy(server, client, &lifecycle.received));
        if replies.is_ok() {
            copy(client, server, &lifecycle.sent);
        }
    });
}

fn copy(mut from: &TcpStream, mut to: &TcpStream, count: &AtomicU64) {
    let mut buffer = [0u8; PIPE_BUFFER_BYTES];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => {
                let _ = to.shutdown(Shutdown::Write);
                return;
            }
            Ok(n) if to.write_all(&buffer[..n]).is_ok() => {
                count.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            _ => {
                let _ = from.shutdown(Shutdown::Both);
                let _ = to.shutdown(Shutdown::Both);
                return;
            }
        }
    }
}
