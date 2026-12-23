//! Strict HTTPS/1.1 transport for declarative connectors (`Spec 0034 §4.1`).
//!
//! One request per connection, no redirects, bounded replies and one deadline for the whole
//! operation. Private addresses are refused unless the owner allowed them.

use crate::error::ConnectorError;
use crate::schema::HttpMethod;
use crate::tls::{
    HttpRuntimePolicy, build_client_config, parse_server_name, resolve_and_guard_addr,
};
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Raw HTTP/1.1 response returned by the strict TLS client.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Transport settings shared by every request of one operation, including its deadline.
pub(crate) struct HttpTransport<'a> {
    tls_cfg: Arc<ClientConfig>,
    policy: &'a HttpRuntimePolicy,
    deadline: Instant,
    max_reply_bytes: usize,
}

impl<'a> HttpTransport<'a> {
    pub(crate) fn new(
        policy: &'a HttpRuntimePolicy,
        timeout_ms: u64,
        max_reply_bytes: usize,
    ) -> Result<Self, ConnectorError> {
        Ok(Self {
            tls_cfg: build_client_config(policy.ca_pem.as_deref())?,
            policy,
            deadline: Instant::now() + Duration::from_millis(timeout_ms),
            max_reply_bytes,
        })
    }

    pub(crate) fn send(
        &self,
        origin: (&str, u16),
        method: HttpMethod,
        target: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, ConnectorError> {
        let (host, port) = match &self.policy.origin_override {
            Some((h, p)) => (h.as_str(), *p),
            None => origin,
        };
        let addr = resolve_and_guard_addr(host, port, &self.policy.allowed_private_hosts)?;
        let rem = remaining_timeout(self.deadline)?;
        let tcp = TcpStream::connect_timeout(&addr, rem)
            .map_err(|e| ConnectorError::Timeout(format!("TCP connect: {e}")))?;
        tcp.set_read_timeout(Some(rem))?;
        tcp.set_write_timeout(Some(rem))?;

        let server_name = parse_server_name(host)?;
        let conn = ClientConnection::new(Arc::clone(&self.tls_cfg), server_name)
            .map_err(|e| ConnectorError::Tls(format!("TLS client init: {e}")))?;
        let mut tls = StreamOwned::new(conn, tcp);

        let req_bytes = format_http1_request(method, target, host, port, headers, body)?;
        tls.write_all(&req_bytes)
            .map_err(|e| ConnectorError::HttpProtocol(format!("write request: {e}")))?;
        tls.flush()
            .map_err(|e| ConnectorError::HttpProtocol(format!("flush request: {e}")))?;

        read_bounded_http1_response(&mut tls, self.max_reply_bytes, self.deadline)
    }
}

pub(crate) fn validate_header_value(name: &str, value: &str) -> Result<(), ConnectorError> {
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(ConnectorError::InvalidField {
            field: name.to_owned(),
            message: "HTTP header value forbids CR/LF and control characters".into(),
        });
    }
    Ok(())
}

fn format_http1_request(
    method: HttpMethod,
    target: &str,
    host: &str,
    port: u16,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, ConnectorError> {
    if target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(ConnectorError::HttpProtocol(
            "request target contains control/whitespace byte".into(),
        ));
    }
    let host_hdr = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let body_bytes = body.unwrap_or(&[]);
    let mut out = Vec::with_capacity(256 + body_bytes.len());
    write!(out, "{} {} HTTP/1.1\r\n", method.as_str(), target)?;
    write!(
        out,
        "Host: {host_hdr}\r\nConnection: close\r\nUser-Agent: capgate-connector/1\r\n"
    )?;
    for (k, v) in headers {
        validate_header_value(k, v)?;
        write!(out, "{k}: {v}\r\n")?;
    }
    if !body_bytes.is_empty() {
        write!(out, "Content-Length: {}\r\n", body_bytes.len())?;
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body_bytes);
    Ok(out)
}

fn read_bounded_http1_response(
    stream: &mut impl Read,
    max_reply_bytes: usize,
    deadline: Instant,
) -> Result<HttpResponse, ConnectorError> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let limit = max_reply_bytes.saturating_add(16 * 1024);
    loop {
        let _ = remaining_timeout(deadline)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > limit {
                    return Err(ConnectorError::HttpProtocol(
                        "HTTP response exceeded max_reply_bytes".into(),
                    ));
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(ConnectorError::Timeout("HTTP response timed out".into()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
            Err(e) => return Err(ConnectorError::HttpProtocol(format!("read response: {e}"))),
        }
    }
    parse_http1_response(&raw, max_reply_bytes)
}

struct ParsedHttpHeaders {
    status: u16,
    is_chunked: bool,
    content_len: Option<usize>,
}

fn parse_http1_headers(head: &str) -> Result<ParsedHttpHeaders, ConnectorError> {
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ConnectorError::HttpProtocol("empty status line".into()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ConnectorError::HttpProtocol("invalid HTTP status code".into()))?;
    if (300..=399).contains(&status) {
        return Err(ConnectorError::HttpProtocol(format!(
            "refused HTTP redirect status {status}"
        )));
    }
    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let kl = k.trim().to_ascii_lowercase();
        let vl = v.trim().to_ascii_lowercase();
        if kl == "transfer-encoding" && vl.contains("chunked") {
            is_chunked = true;
        } else if kl == "content-length" {
            let parsed = vl
                .parse::<usize>()
                .map_err(|_| ConnectorError::HttpProtocol("invalid Content-Length".into()))?;
            if content_len.is_some() {
                return Err(ConnectorError::HttpProtocol(
                    "duplicate Content-Length".into(),
                ));
            }
            content_len = Some(parsed);
        }
    }
    Ok(ParsedHttpHeaders {
        status,
        is_chunked,
        content_len,
    })
}

fn parse_http1_response(
    raw: &[u8],
    max_reply_bytes: usize,
) -> Result<HttpResponse, ConnectorError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            ConnectorError::HttpProtocol("malformed HTTP response (missing header end)".into())
        })?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| ConnectorError::HttpProtocol("HTTP headers not UTF-8".into()))?;
    let parsed = parse_http1_headers(head)?;
    let body_raw = &raw[split + 4..];
    let body = if parsed.is_chunked {
        decode_chunked_body(body_raw, max_reply_bytes)?
    } else {
        if let Some(expected) = parsed.content_len
            && body_raw.len() != expected
        {
            return Err(ConnectorError::HttpProtocol(
                "HTTP reply truncated vs Content-Length".into(),
            ));
        }
        if body_raw.len() > max_reply_bytes {
            return Err(ConnectorError::HttpProtocol(
                "HTTP reply body exceeded max_reply_bytes".into(),
            ));
        }
        body_raw.to_vec()
    };
    Ok(HttpResponse {
        status: parsed.status,
        body,
    })
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, ConnectorError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let crlf = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| ConnectorError::HttpProtocol("malformed chunked header".into()))?;
        let size_hex = std::str::from_utf8(&raw[pos..pos + crlf])
            .ok()
            .and_then(|s| s.split(';').next())
            .map(str::trim)
            .ok_or_else(|| ConnectorError::HttpProtocol("invalid chunk size".into()))?;
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ConnectorError::HttpProtocol("bad chunk hex size".into()))?;
        pos += crlf + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if pos + chunk_len + 2 > raw.len() || &raw[pos + chunk_len..pos + chunk_len + 2] != b"\r\n"
        {
            return Err(ConnectorError::HttpProtocol(
                "truncated chunked body".into(),
            ));
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(ConnectorError::HttpProtocol(
                "chunked reply exceeded max_reply_bytes".into(),
            ));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
}

pub(crate) fn pct_encode_rfc3986(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let hex = b"0123456789ABCDEF";
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, ConnectorError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| ConnectorError::Timeout("connector request deadline exceeded".into()))
}
