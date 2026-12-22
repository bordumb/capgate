//! Last check inside the session before its command starts (`Spec 0031 §3.5`).

use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::net::{Ipv4Addr, TcpStream, UdpSocket};
use std::time::Duration;

/// Reserved names and addresses, which can never belong to a real host.
const UNGRANTED: &str = "startup-check.invalid:443";
const OUTSIDE_V4: &str = "192.0.2.1:443";
const OUTSIDE_V6: &str = "[2001:db8::1]:443";
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// Require that no network route exists, and that the session's endpoint refuses a host that was
/// not granted. The error names the check that failed.
pub(super) fn confirm_only_way_out(endpoint_port: Option<u16>) -> Result<(), String> {
    for (local, outside) in [("0.0.0.0:0", OUTSIDE_V4), ("[::]:0", OUTSIDE_V6)] {
        match find_route(local, outside) {
            Err(err) if means_no_route(&err) => {}
            Err(err) => return Err(format!("startup check 'no direct route': {err}")),
            Ok(()) => {
                return Err(
                    "startup check 'no direct route' failed: this session could reach the network directly"
                        .into(),
                );
            }
        }
    }
    let Some(port) = endpoint_port else {
        return Ok(());
    };
    let status = ask_endpoint(port).map_err(|e| format!("startup check 'other hosts': {e}"))?;
    if status.split(' ').nth(1) != Some("403") {
        return Err(format!(
            "startup check 'other hosts' failed: a host that was not granted got '{}'",
            status.trim_end().escape_debug()
        ));
    }
    Ok(())
}

/// Connecting a UDP socket only looks up a route. It sends nothing, even if the check fails.
fn find_route(local: &str, outside: &str) -> io::Result<()> {
    UdpSocket::bind(local)?.connect(outside)
}

fn means_no_route(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable | ErrorKind::AddrNotAvailable
    ) || err.raw_os_error() == Some(libc::EAFNOSUPPORT)
}

fn ask_endpoint(port: u16) -> io::Result<String> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
    stream.write_all(format!("CONNECT {UNGRANTED} HTTP/1.1\r\n\r\n").as_bytes())?;
    let mut status = String::new();
    BufReader::new(io::Read::take(stream, 256)).read_line(&mut status)?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    fn endpoint_that_answers(reply: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let mut request = [0u8; 512];
            let _ = peer.read(&mut request);
            let _ = peer.write_all(reply.as_bytes());
        });
        port
    }

    #[test]
    fn the_endpoints_own_words_are_read_back() {
        for reply in [
            "HTTP/1.1 403 host not granted\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n",
            "",
        ] {
            let status = ask_endpoint(endpoint_that_answers(reply)).unwrap();
            assert_eq!(status, reply.strip_suffix("\r\n").unwrap_or(reply));
        }
    }

    #[test]
    fn only_a_missing_route_counts_as_blocked() {
        for code in [libc::ENETUNREACH, libc::EHOSTUNREACH, libc::EAFNOSUPPORT] {
            assert!(means_no_route(&io::Error::from_raw_os_error(code)));
        }
        for code in [
            libc::EACCES,
            libc::EPERM,
            libc::ETIMEDOUT,
            libc::ECONNREFUSED,
        ] {
            assert!(!means_no_route(&io::Error::from_raw_os_error(code)));
        }
        // Loopback always has a route, so the lookup itself can succeed.
        assert!(find_route("0.0.0.0:0", "127.0.0.1:443").is_ok());
    }
}
