//! Drives the endpoint and pipe against local servers, without a session around them.

use super::client_hello::tests::{hello_for, hello_without_name};
use super::endpoint::{ConnectionOpener, RunningEndpoint, unix_now};
use super::lifecycle::{Lifecycle, MAX_OPEN_CONNECTIONS, Refusal};
use super::target::ChannelTarget;
use super::traffic::Traffic;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HOST: &str = "api.example.com";
const REQUEST: &str = "CONNECT api.example.com:443 HTTP/1.1\r\n\r\n";
const WAIT: Duration = Duration::from_secs(5);

struct LocalOpener(Result<SocketAddr, Refusal>);

impl ConnectionOpener for LocalOpener {
    fn open(&mut self) -> Result<TcpStream, Refusal> {
        TcpStream::connect(self.0?).map_err(|_| Refusal::HostUnreachable)
    }
}

struct Rig {
    endpoint: RunningEndpoint,
    address: SocketAddr,
    lifecycle: Arc<Lifecycle>,
    server: TcpListener,
}

impl Rig {
    fn new() -> Self {
        Self::with(None, 600)
    }

    fn with(failure: Option<Refusal>, ttl: u64) -> Self {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let lifecycle = Arc::new(Lifecycle::default());
        let opener = LocalOpener(failure.map_or_else(|| Ok(server.local_addr().unwrap()), Err));
        let endpoint = RunningEndpoint::start(
            listener,
            ChannelTarget::parse_owner_input(HOST).unwrap(),
            opener,
            Arc::clone(&lifecycle),
            unix_now() + ttl,
        )
        .unwrap();
        Self {
            endpoint,
            address,
            lifecycle,
            server,
        }
    }

    fn client(&self) -> TcpStream {
        let client = TcpStream::connect(self.address).unwrap();
        client.set_read_timeout(Some(WAIT)).unwrap();
        client
    }

    /// Send one request head and return the client with the status line it received.
    fn request(&self, head: &str) -> (TcpStream, String) {
        let mut client = self.client();
        client.write_all(head.as_bytes()).unwrap();
        let mut answer = Vec::new();
        let mut byte = [0u8; 1];
        while !answer.ends_with(b"\r\n\r\n") && client.read(&mut byte).unwrap() == 1 {
            answer.push(byte[0]);
        }
        let answer = String::from_utf8(answer).unwrap();
        (client, answer.lines().next().unwrap_or("").to_owned())
    }

    fn accept(&self) -> TcpStream {
        let (server, _) = self.server.accept().unwrap();
        server.set_read_timeout(Some(WAIT)).unwrap();
        server
    }

    fn open_pipe(&self) -> (TcpStream, TcpStream) {
        let (mut client, status) = self.request(REQUEST);
        assert_eq!(status, "HTTP/1.1 200 Connection established");
        let mut server = self.accept();
        let hello = hello_for(HOST);
        client.write_all(&hello).unwrap();
        let mut seen = vec![0u8; hello.len()];
        server.read_exact(&mut seen).unwrap();
        assert_eq!(seen, hello);
        (client, server)
    }

    fn assert_server_untouched(&self) {
        self.server.set_nonblocking(true).unwrap();
        assert_eq!(
            self.server.accept().unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }

    fn finish(mut self) -> Traffic {
        self.endpoint.shutdown()
    }
}

/// A shut-down socket reports either end-of-file or a reset, never a timeout.
fn assert_closed(mut stream: &TcpStream) {
    match stream.read(&mut [0u8; 64]) {
        Ok(0) => {}
        Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
        other => panic!("connection still open: {other:?}"),
    }
}

#[test]
fn bytes_pass_unchanged_in_both_directions_and_are_counted() {
    let rig = Rig::new();
    let (mut client, mut server) = rig.open_pipe();
    let sent: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
    let copy = sent.clone();
    let writer = std::thread::spawn(move || {
        client.write_all(&copy).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        reply
    });
    let mut seen = Vec::new();
    server.read_to_end(&mut seen).unwrap();
    assert!(seen == sent, "the server saw different bytes");
    server.write_all(b"\0reply\xff").unwrap();
    drop(server);
    assert_eq!(writer.join().unwrap(), b"\0reply\xff");
    let traffic = rig.finish();
    assert_eq!(traffic.opened, 1);
    assert_eq!(traffic.sent, (sent.len() + hello_for(HOST).len()) as u64);
    assert_eq!(traffic.received, 7);
    assert!(traffic.refused.is_empty());
}

#[test]
fn ungranted_requests_never_reach_the_opener() {
    let rig = Rig::new();
    for authority in [
        "other.example.com:443",
        "api.example.com:444",
        "api.example.com.evil.example:443",
        "evil-api.example.com:443",
        "evil.api.example.com:443",
        "example.com:443",
        "127.0.0.1:443",
        "*.example.com:443",
    ] {
        let (_, status) = rig.request(&format!("CONNECT {authority} HTTP/1.1\r\n\r\n"));
        assert_eq!(status, "HTTP/1.1 403 host not granted", "{authority}");
    }
    let (_, status) = rig.request("GET http://api.example.com/ HTTP/1.1\r\n\r\n");
    assert_eq!(status, "HTTP/1.1 403 bad request");
    rig.assert_server_untouched();
    let traffic = rig.finish();
    assert_eq!(traffic.opened, 0);
    assert_eq!(traffic.refused[Refusal::HostNotGranted.reason()], 8);
}

#[test]
fn a_connection_not_encrypted_to_the_host_forwards_no_byte() {
    let rig = Rig::new();
    let hostile = [
        b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n".to_vec(),
        hello_without_name(),
        hello_for("other.example.com"),
        hello_for("api.example.com.evil.example"),
        hello_for("evil-api.example.com"),
        hello_for("evil.api.example.com"),
        hello_for("example.com"),
        vec![22, 3, 1, 0x40, 0, 1, 0, 0x40, 0],
    ];
    let count = hostile.len() as u64;
    for first in hostile {
        let (mut client, status) = rig.request(REQUEST);
        assert_eq!(status, "HTTP/1.1 200 Connection established");
        let mut server = rig.accept();
        client.write_all(&first).unwrap();
        let mut seen = Vec::new();
        server.read_to_end(&mut seen).unwrap();
        assert!(seen.is_empty(), "forwarded {seen:?}");
        assert_closed(&client);
    }
    let traffic = rig.finish();
    assert_eq!(traffic.sent, 0);
    assert_eq!(traffic.refused[Refusal::NotEncryptedToHost.reason()], count);
}

#[test]
fn closing_the_channel_cuts_open_pipes_and_refuses_new_ones() {
    let rig = Rig::new();
    let (client, server) = rig.open_pipe();
    let started = Instant::now();
    rig.lifecycle.close(Refusal::Revoked);
    assert_closed(&client);
    assert_closed(&server);
    assert!(started.elapsed() < Duration::from_secs(1));
    let (_, status) = rig.request(REQUEST);
    assert_eq!(status, "HTTP/1.1 403 revoked");
    // Shutdown must also finish when the channel had already closed for another reason.
    assert_eq!(rig.finish().refused[Refusal::Revoked.reason()], 1);
}

#[test]
fn expiry_closes_an_open_pipe() {
    let rig = Rig::with(None, 2);
    let (client, server) = rig.open_pipe();
    assert_closed(&client);
    assert_closed(&server);
    let (_, status) = rig.request(REQUEST);
    assert_eq!(status, "HTTP/1.1 403 expired");
}

#[test]
fn session_end_closes_open_pipes() {
    let rig = Rig::new();
    let (client, server) = rig.open_pipe();
    rig.finish();
    assert_closed(&client);
    assert_closed(&server);
}

#[test]
fn connections_past_the_limit_are_refused_until_one_closes() {
    let rig = Rig::new();
    let mut open: Vec<_> = (0..MAX_OPEN_CONNECTIONS).map(|_| rig.open_pipe()).collect();
    let (_, status) = rig.request(REQUEST);
    assert_eq!(status, "HTTP/1.1 403 limit reached");
    drop(open.pop());
    let deadline = Instant::now() + WAIT;
    while rig.request(REQUEST).1 != "HTTP/1.1 200 Connection established" {
        assert!(Instant::now() < deadline, "the freed place was not reused");
    }
}

#[test]
fn each_reason_stays_distinct_for_the_client() {
    for (reason, expected) in [
        (Refusal::HostUnreachable, "502 host unreachable"),
        (Refusal::GatewayUnavailable, "503 gateway unavailable"),
        (Refusal::LimitReached, "403 limit reached"),
        (Refusal::Revoked, "403 revoked"),
    ] {
        let rig = Rig::with(Some(reason), 600);
        let (_, status) = rig.request(REQUEST);
        assert_eq!(status, format!("HTTP/1.1 {expected}"));
        assert_eq!(rig.finish().refused[reason.reason()], 1);
    }
}

/// Fill every buffer on the way to a server that does not read, end the channel, and count what
/// the server can still collect.
#[cfg(target_os = "linux")]
fn delivered_after(reason: Refusal) -> (u64, u64) {
    let rig = Rig::new();
    let (client, mut server) = rig.open_pipe();
    client.set_nonblocking(true).unwrap();
    let mut idle_since = Instant::now();
    while idle_since.elapsed() < Duration::from_millis(300) {
        match (&client).write(&[7u8; 64 * 1024]) {
            Ok(_) => idle_since = Instant::now(),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("{e}"),
        }
    }
    let accepted = rig.lifecycle.traffic().sent - hello_for(HOST).len() as u64;
    rig.lifecycle.close(reason);
    rig.lifecycle.wait_idle(WAIT);
    let (mut delivered, mut buffer) = (0, vec![0u8; 64 * 1024]);
    while let Ok(count @ 1..) = server.read(&mut buffer) {
        delivered += count as u64;
    }
    (accepted, delivered)
}

#[cfg(target_os = "linux")]
#[test]
fn revocation_drops_data_that_has_not_left_yet() {
    let (accepted, delivered) = delivered_after(Refusal::SessionEnded);
    assert!(delivered >= accepted, "{delivered} of {accepted}");
    for reason in [Refusal::Revoked, Refusal::Expired] {
        let (accepted, delivered) = delivered_after(reason);
        assert!(
            delivered < accepted,
            "{reason:?}: {delivered} of {accepted}"
        );
    }
}
