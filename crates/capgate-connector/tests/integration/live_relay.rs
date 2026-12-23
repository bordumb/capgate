//! A relay in front of a real service that loses the reply to an action on purpose.
//!
//! Lookups and logins pass through unchanged.

use capgate_connector::{
    HttpRuntimePolicy, ProgramTestTransport, build_client_config, generate_local_test_tls,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
pub(super) enum LostReply {
    /// The service carried out the action, and only its reply is lost.
    AfterTheServiceActed,
    /// The action never reaches the service.
    BeforeTheServiceHeard,
}

/// The real hosts behind the relay. A connector may log in at a second address.
#[derive(Clone)]
pub(super) struct RealHosts {
    pub(super) actions: String,
    pub(super) login: Option<LoginAddress>,
}

#[derive(Clone)]
pub(super) struct LoginAddress {
    pub(super) host: String,
    pub(super) path: String,
}

impl RealHosts {
    fn is_login(&self, req: &RelayedRequest) -> bool {
        req.method == "POST" && self.login.as_ref().is_some_and(|l| l.path == req.target)
    }

    fn host_for(&self, req: &RelayedRequest) -> &str {
        match &self.login {
            Some(login) if self.is_login(req) => &login.host,
            _ => &self.actions,
        }
    }
}

pub(super) struct LostReplyRelay {
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    mode: Arc<Mutex<LostReply>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl LostReplyRelay {
    pub(super) fn start(hosts: RealHosts, initial_mode: LostReply) -> Self {
        let local_tls = generate_local_test_tls().expect("local tls");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind relay");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("relay addr");
        let mode = Arc::new(Mutex::new(initial_mode));
        let stop = Arc::new(AtomicBool::new(false));
        let (mode_bg, stop_bg) = (Arc::clone(&mode), Arc::clone(&stop));
        let server_cfg = local_tls.server_config;
        let worker = std::thread::spawn(move || {
            accept_loop(&listener, &server_cfg, &hosts, &mode_bg, &stop_bg);
        });
        Self {
            addr,
            ca_pem: local_tls.ca_pem,
            mode,
            stop,
            worker: Some(worker),
        }
    }

    pub(super) fn set_mode(&self, next: LostReply) {
        *self.mode.lock().expect("relay mode lock") = next;
    }

    pub(super) fn http_policy(&self) -> HttpRuntimePolicy {
        HttpRuntimePolicy {
            ca_pem: Some(self.ca_pem.clone()),
            allowed_private_hosts: vec!["127.0.0.1".into()],
            origin_override: Some(("127.0.0.1".into(), self.addr.port())),
        }
    }

    pub(super) fn program_transport(&self) -> ProgramTestTransport {
        ProgramTestTransport {
            origin: format!("https://127.0.0.1:{}", self.addr.port()),
            ca_pem: String::from_utf8_lossy(&self.ca_pem).into_owned(),
        }
    }
}

impl Drop for LostReplyRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn accept_loop(
    listener: &TcpListener,
    server_cfg: &Arc<ServerConfig>,
    hosts: &RealHosts,
    mode: &Mutex<LostReply>,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let current = *mode.lock().expect("mode");
                relay_one_request(stream, Arc::clone(server_cfg), hosts, current);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
}

/// A reply other than 2xx is passed on, so a refused action never looks like a lost reply.
fn relay_one_request(
    tcp: TcpStream,
    server_cfg: Arc<ServerConfig>,
    hosts: &RealHosts,
    mode: LostReply,
) {
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
    let Ok(srv_conn) = ServerConnection::new(server_cfg) else {
        return;
    };
    let mut inbound = StreamOwned::new(srv_conn, tcp);
    let Some(req) = RelayedRequest::read(&mut inbound) else {
        return;
    };
    let is_action = req.method != "GET" && !hosts.is_login(&req);
    if is_action && matches!(mode, LostReply::BeforeTheServiceHeard) {
        return;
    }
    let host = hosts.host_for(&req);
    let reply = forward(host, &req.addressed_to(host));
    if is_action && reply.starts_with(b"HTTP/1.1 2") {
        return;
    }
    let _ = inbound.write_all(&reply);
    let _ = inbound.flush();
}

struct RelayedRequest {
    method: String,
    target: String,
    head: String,
    body: Vec<u8>,
}

impl RelayedRequest {
    fn read(stream: &mut impl Read) -> Option<Self> {
        let mut buf = Vec::new();
        let head_end = loop {
            read_more(stream, &mut buf)?;
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = std::str::from_utf8(&buf[..head_end]).ok()?.to_owned();
        let total = head_end + 4 + content_length(&head);
        while buf.len() < total {
            read_more(stream, &mut buf)?;
        }
        let mut words = head.split_whitespace();
        Some(Self {
            method: words.next()?.to_owned(),
            target: words.next()?.to_owned(),
            body: buf[head_end + 4..].to_vec(),
            head,
        })
    }

    /// Rewrite the headers that name this relay instead of the real host.
    fn addressed_to(&self, host: &str) -> Vec<u8> {
        let mut out = String::new();
        for line in self.head.split("\r\n") {
            let name = line.split(':').next().unwrap_or_default();
            if !name.eq_ignore_ascii_case("host") && !name.eq_ignore_ascii_case("connection") {
                out.push_str(line);
                out.push_str("\r\n");
            }
        }
        out.push_str(&format!("Host: {host}\r\nConnection: close\r\n\r\n"));
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

fn read_more(stream: &mut impl Read, buf: &mut Vec<u8>) -> Option<()> {
    let mut chunk = [0u8; 2048];
    let n = stream.read(&mut chunk).ok().filter(|n| *n > 0)?;
    buf.extend_from_slice(&chunk[..n]);
    Some(())
}

fn content_length(head: &str) -> usize {
    head.split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
        .unwrap_or(0)
}

fn forward(host: &str, req_bytes: &[u8]) -> Vec<u8> {
    let addr = (host, 443u16)
        .to_socket_addrs()
        .expect("resolve the real host")
        .next()
        .expect("real host address");
    let tcp = TcpStream::connect_timeout(&addr, IO_TIMEOUT).expect("connect to the real host");
    tcp.set_read_timeout(Some(IO_TIMEOUT)).expect("timeout");
    tcp.set_write_timeout(Some(IO_TIMEOUT)).expect("timeout");
    let tls_cfg = build_client_config(None).expect("native tls roots");
    let server_name = ServerName::try_from(host.to_owned()).expect("server name");
    let conn = ClientConnection::new(tls_cfg, server_name).expect("tls conn");
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(req_bytes).expect("write to the real host");
    tls.flush().expect("flush to the real host");
    let mut reply = Vec::new();
    let _ = tls.read_to_end(&mut reply);
    assert!(!reply.is_empty(), "empty reply from {host}");
    reply
}
