//! Networked HTTP/JSON server and client for `capgate-ee witness-{serve,register,submit,seal-epoch,alerts}`
//! (`EE Spec 0005 §3.2`). Enforces server-owned `AnchoredClock`, 5s socket timeouts, constant-time
//! bearer authentication, strict key allowlists, and duplicate-key-rejecting JSON parsing.

use crate::service::{MerkleWitnessService, validate_witness_token};
use crate::types::{WitnessAlertsReport, WitnessError};
use capgate_ee_broker::parse_json_no_duplicate_keys;
use capgate_protocol::{CanonicalName, Deployment, ObjectId, TrustBundle, parse_lower_hex, to_hex};
use capgate_runtime::RuntimeError;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_WITNESS_HTTP_BYTES: usize = 512 * 1024;
const SERVER_IO_TIMEOUT: Duration = Duration::from_secs(5);

impl MerkleWitnessService {
    #[cfg(unix)]
    pub fn serve_unix_until_shutdown(
        &self,
        socket_path: &Path,
        max_requests: Option<usize>,
    ) -> Result<(), RuntimeError> {
        let _ = std::fs::remove_file(socket_path);
        let listener = UnixListener::bind(socket_path)
            .map_err(|e| RuntimeError::Filesystem(format!("bind witness socket: {e}")))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| RuntimeError::Filesystem(format!("chmod witness socket: {e}")))?;
        }
        for (served, incoming) in listener.incoming().enumerate() {
            let mut stream =
                incoming.map_err(|e| RuntimeError::Executor(format!("witness accept: {e}")))?;
            stream.set_read_timeout(Some(SERVER_IO_TIMEOUT)).ok();
            stream.set_write_timeout(Some(SERVER_IO_TIMEOUT)).ok();
            let _ = self.handle_http_stream(&mut stream);
            if max_requests.is_some_and(|lim| served + 1 >= lim) {
                break;
            }
        }
        let _ = std::fs::remove_file(socket_path);
        Ok(())
    }

    pub fn serve_tcp_until_shutdown(
        &self,
        listener: TcpListener,
        max_requests: Option<usize>,
    ) -> Result<(), RuntimeError> {
        for (served, incoming) in listener.incoming().enumerate() {
            let mut stream =
                incoming.map_err(|e| RuntimeError::Executor(format!("witness TCP accept: {e}")))?;
            stream.set_read_timeout(Some(SERVER_IO_TIMEOUT)).ok();
            stream.set_write_timeout(Some(SERVER_IO_TIMEOUT)).ok();
            let _ = self.handle_http_stream(&mut stream);
            if max_requests.is_some_and(|lim| served + 1 >= lim) {
                break;
            }
        }
        Ok(())
    }

    pub fn handle_http_stream(&self, stream: &mut (impl Read + Write)) -> Result<(), RuntimeError> {
        let (path, auth_hdr, req_json) = read_witness_http_request(stream)?;
        let expected = Zeroizing::new(format!("Bearer {}", self.bearer_token_str()));
        if auth_hdr.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
            return write_witness_http_response(stream, 401, &json!({ "error": "unauthorized" }));
        }
        match self.dispatch_http_route(&path, &req_json) {
            Ok(val) => write_witness_http_response(stream, 200, &val),
            Err(WitnessError::EquivocationDetected(alert)) => write_witness_http_response(
                stream,
                409,
                &json!({
                    "error": "equivocation_detected",
                    "alert_id": alert.alert_id(),
                    "deployment_digest": to_hex(alert.deployment_digest()),
                    "committed_log_index": alert.committed_log_index(),
                    "committed_head_hash": to_hex(alert.committed_head_hash()),
                    "conflicting_log_index": alert.conflicting_log_index(),
                    "conflicting_head_hash": to_hex(alert.conflicting_head_hash()),
                }),
            ),
            Err(WitnessError::Runtime(err)) => write_witness_http_response(
                stream,
                400,
                &json!({ "error": "rejected", "detail": err.to_string() }),
            ),
        }
    }

    fn dispatch_http_route(&self, path: &str, req: &Value) -> Result<Value, WitnessError> {
        match path {
            "/v1/witness/register" => Ok(self.http_register(req)?),
            "/v1/witness/submit" => self.http_submit(req),
            "/v1/witness/seal-epoch" => Ok(self.http_seal_epoch(req)?),
            "/v1/witness/proof" => Ok(self.http_proof(req)?),
            "/v1/witness/alerts" => Ok(self.http_alerts(req)?),
            _ => Err(RuntimeError::Conflict("unknown witness daemon endpoint").into()),
        }
    }

    fn http_register(&self, req: &Value) -> Result<Value, RuntimeError> {
        ensure_exact_keys(
            req,
            &["audience", "workspace", "trust_hex", "max_silence_s"],
        )?;
        let dep = parse_deployment_json(req)?;
        let trust_raw = parse_lower_hex(req_str(req, "trust_hex")?)?;
        let trust = TrustBundle::decode_exact(&trust_raw)?;
        let max_silence_s = req_u64(req, "max_silence_s")?;
        let now = self.sample_server_now()?;
        let digest = self.register_deployment(&dep, &trust, max_silence_s, now)?;
        Ok(json!({
            "registered": true,
            "deployment_digest": to_hex(&digest),
        }))
    }

    fn http_submit(&self, req: &Value) -> Result<Value, WitnessError> {
        ensure_exact_keys(req, &["checkpoint_hex"])?;
        let raw = parse_lower_hex(req_str(req, "checkpoint_hex")?)?;
        let now = self.sample_server_now()?;
        let out = self.submit_checkpoint(&raw, now)?;
        Ok(json!({
            "deployment_digest": to_hex(out.deployment_digest()),
            "log_index": out.log_index(),
            "head_record_hash": to_hex(out.head_record_hash()),
            "idempotent": out.idempotent(),
        }))
    }

    fn http_seal_epoch(&self, req: &Value) -> Result<Value, RuntimeError> {
        ensure_exact_keys(req, &[])?;
        let signer = self.epoch_signer().ok_or(RuntimeError::Conflict(
            "witness-serve started without an epoch signer",
        ))?;
        let now = self.sample_server_now()?;
        let sealed = self.seal_epoch(signer, now)?;
        Ok(json!({
            "witness_id": sealed.witness_id().as_str(),
            "witness_epoch": sealed.witness_epoch(),
            "issued_at": sealed.issued_at(),
            "leaf_count": sealed.leaf_count(),
            "root_hash": to_hex(sealed.root_hash()),
            "signed_tree_head_hex": to_hex(sealed.signed_tree_head_bytes()),
            "silence_alerts_emitted": sealed.silence_alerts().len(),
        }))
    }

    fn http_proof(&self, req: &Value) -> Result<Value, RuntimeError> {
        ensure_exact_keys(req, &["audience", "workspace", "witness_epoch"])?;
        let dep = parse_deployment_json(req)?;
        let ep = match req.get("witness_epoch") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .ok_or(RuntimeError::Conflict("witness_epoch must be u64 or null"))?,
            ),
        };
        let proof_bytes = self.load_inclusion_proof(&dep, ep)?;
        Ok(json!({ "proof_hex": to_hex(&proof_bytes) }))
    }

    fn http_alerts(&self, req: &Value) -> Result<Value, RuntimeError> {
        ensure_exact_keys(req, &["audience", "workspace"])?;
        let dep_opt = if req.get("audience").is_some_and(|v| !v.is_null()) {
            Some(parse_deployment_json(req)?)
        } else {
            None
        };
        let rep = self.list_alerts(dep_opt.as_ref())?;
        Ok(encode_alerts_report_json(&rep))
    }
}

/// Format [`WitnessAlertsReport`] into deterministic JSON.
pub fn encode_alerts_report_json(rep: &WitnessAlertsReport) -> Value {
    let equivs: Vec<Value> = rep
        .equivocations()
        .iter()
        .map(|a| {
            json!({
                "alert_id": a.alert_id(),
                "audience": a.deployment().audience.as_str(),
                "workspace": to_hex(a.deployment().workspace.as_bytes()),
                "deployment_digest": to_hex(a.deployment_digest()),
                "detected_at": a.detected_at(),
                "committed_log_index": a.committed_log_index(),
                "committed_head_hash": to_hex(a.committed_head_hash()),
                "conflicting_log_index": a.conflicting_log_index(),
                "conflicting_head_hash": to_hex(a.conflicting_head_hash()),
            })
        })
        .collect();
    let silences: Vec<Value> = rep
        .silence_alerts()
        .iter()
        .map(|s| {
            json!({
                "alert_id": s.alert_id(),
                "witness_epoch": s.witness_epoch(),
                "audience": s.deployment().audience.as_str(),
                "workspace": to_hex(s.deployment().workspace.as_bytes()),
                "deployment_digest": to_hex(s.deployment_digest()),
                "detected_at": s.detected_at(),
                "last_activity_at": s.last_activity_at(),
                "silence_elapsed_s": s.silence_elapsed_s(),
                "max_silence_s": s.max_silence_s(),
            })
        })
        .collect();
    json!({
        "equivocation_alerts": equivs,
        "silence_alerts": silences,
    })
}

/// Loopback / Unix-socket RPC client for `MerkleWitnessService`.
#[derive(Clone)]
pub enum WitnessGridEndpoint {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    LoopbackHttp(SocketAddr),
}

pub struct WitnessGridClient {
    endpoint: WitnessGridEndpoint,
    bearer_token: Zeroizing<String>,
    timeout: Duration,
}

impl WitnessGridClient {
    pub fn new(
        endpoint: WitnessGridEndpoint,
        bearer_token: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        if let WitnessGridEndpoint::LoopbackHttp(addr) = &endpoint
            && (addr.port() == 0 || !addr.ip().is_loopback())
        {
            return Err(RuntimeError::Conflict(
                "WitnessGridClient LoopbackHttp requires literal loopback SocketAddr",
            ));
        }
        let tok = validate_witness_token(bearer_token.into())?;
        Ok(Self {
            endpoint,
            bearer_token: tok,
            timeout,
        })
    }

    pub fn post_json(&self, path: &str, body: &Value) -> Result<(u16, Value), RuntimeError> {
        let payload = serde_json::to_vec(body)
            .map_err(|_| RuntimeError::Conflict("serialize witness RPC"))?;
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.bearer_token.as_str(),
            payload.len()
        );
        let raw = self.exchange(head.as_bytes(), &payload)?;
        parse_witness_http_response(&raw)
    }

    fn exchange(&self, head: &[u8], body: &[u8]) -> Result<Vec<u8>, RuntimeError> {
        match &self.endpoint {
            #[cfg(unix)]
            WitnessGridEndpoint::UnixSocket(path) => {
                let mut stream = UnixStream::connect(path)
                    .map_err(|e| RuntimeError::Executor(format!("witness unix connect: {e}")))?;
                stream.set_read_timeout(Some(self.timeout)).ok();
                stream.set_write_timeout(Some(self.timeout)).ok();
                write_and_read(&mut stream, head, body)
            }
            WitnessGridEndpoint::LoopbackHttp(addr) => {
                let mut stream = TcpStream::connect_timeout(addr, self.timeout)
                    .map_err(|e| RuntimeError::Executor(format!("witness tcp connect: {e}")))?;
                stream.set_read_timeout(Some(self.timeout)).ok();
                stream.set_write_timeout(Some(self.timeout)).ok();
                write_and_read(&mut stream, head, body)
            }
        }
    }
}

fn ensure_exact_keys(val: &Value, allowed: &[&str]) -> Result<(), RuntimeError> {
    let obj = val
        .as_object()
        .ok_or(RuntimeError::Conflict("expected JSON object"))?;
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(RuntimeError::Conflict(
                "unknown or forbidden JSON field in witness RPC",
            ));
        }
    }
    Ok(())
}

fn parse_deployment_json(val: &Value) -> Result<Deployment, RuntimeError> {
    let audience = CanonicalName::parse(req_str(val, "audience")?)?;
    let ws_raw = parse_lower_hex(req_str(val, "workspace")?)?;
    let ws_arr: [u8; 16] = ws_raw
        .try_into()
        .map_err(|_| RuntimeError::Conflict("workspace must be 32 lowercase hex chars"))?;
    Ok(Deployment {
        audience,
        workspace: ObjectId::from_bytes(ws_arr)?,
    })
}

fn req_str<'a>(val: &'a Value, key: &'static str) -> Result<&'a str, RuntimeError> {
    val.get(key)
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict(
            "missing string field in witness RPC",
        ))
}

fn req_u64(val: &Value, key: &'static str) -> Result<u64, RuntimeError> {
    val.get(key)
        .and_then(Value::as_u64)
        .ok_or(RuntimeError::Conflict("missing u64 field in witness RPC"))
}

fn read_witness_http_request(
    stream: &mut impl Read,
) -> Result<(String, String, Value), RuntimeError> {
    let mut head_buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while !head_buf.ends_with(b"\r\n\r\n") {
        if head_buf.len() >= 16 * 1024 {
            return Err(RuntimeError::Conflict("witness HTTP header too large"));
        }
        let n = stream
            .read(&mut byte)
            .map_err(|e| RuntimeError::Executor(format!("witness header read: {e}")))?;
        if n == 0 {
            return Err(RuntimeError::Executor("witness client closed early".into()));
        }
        head_buf.push(byte[0]);
    }
    let head_str = core::str::from_utf8(&head_buf[..head_buf.len() - 4])
        .map_err(|_| RuntimeError::Conflict("non-UTF8 witness HTTP headers"))?;
    let (path, auth, body_len) = parse_witness_headers(head_str)?;
    if body_len > MAX_WITNESS_HTTP_BYTES {
        return Err(RuntimeError::Conflict("witness HTTP body too large"));
    }
    let mut body = vec![0u8; body_len];
    stream
        .read_exact(&mut body)
        .map_err(|e| RuntimeError::Executor(format!("witness body read: {e}")))?;
    let val = parse_json_no_duplicate_keys(&body)?;
    Ok((path, auth, val))
}

fn parse_witness_headers(head_str: &str) -> Result<(String, String, usize), RuntimeError> {
    let mut lines = head_str.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    if parts.next() != Some("POST") {
        return Err(RuntimeError::Conflict("witness daemon requires HTTP POST"));
    }
    let path = parts
        .next()
        .ok_or(RuntimeError::Conflict("missing witness HTTP path"))?
        .to_owned();
    let mut auth = String::new();
    let mut content_len: Option<usize> = None;
    for line in lines {
        apply_header_line(line, &mut auth, &mut content_len)?;
    }
    let len = content_len.ok_or(RuntimeError::Conflict("missing Content-Length"))?;
    Ok((path, auth, len))
}

fn apply_header_line(
    line: &str,
    auth: &mut String,
    content_len: &mut Option<usize>,
) -> Result<(), RuntimeError> {
    let Some((k, v)) = line.split_once(':') else {
        return Ok(());
    };
    if k.eq_ignore_ascii_case("authorization") {
        *auth = v.trim().to_owned();
        return Ok(());
    }
    if k.eq_ignore_ascii_case("transfer-encoding") {
        return Err(RuntimeError::Conflict("Transfer-Encoding forbidden"));
    }
    if !k.eq_ignore_ascii_case("content-length") {
        return Ok(());
    }
    if content_len.is_some() {
        return Err(RuntimeError::Conflict("duplicate Content-Length"));
    }
    *content_len = Some(
        v.trim()
            .parse::<usize>()
            .map_err(|_| RuntimeError::Conflict("invalid Content-Length"))?,
    );
    Ok(())
}

fn write_witness_http_response(
    stream: &mut impl Write,
    status: u16,
    body: &Value,
) -> Result<(), RuntimeError> {
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        409 => "Conflict",
        _ => "Bad Request",
    };
    let payload = serde_json::to_vec(body)
        .map_err(|_| RuntimeError::Conflict("serialize witness response"))?;
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|e| RuntimeError::Executor(format!("witness response write: {e}")))
}

fn write_and_read(
    stream: &mut (impl Read + Write),
    head: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, RuntimeError> {
    stream
        .write_all(head)
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|e| RuntimeError::Executor(format!("witness client write: {e}")))?;
    let mut buf = Vec::new();
    stream
        .take((MAX_WITNESS_HTTP_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| RuntimeError::Executor(format!("witness client read: {e}")))?;
    if buf.len() > MAX_WITNESS_HTTP_BYTES {
        return Err(RuntimeError::Conflict(
            "witness response exceeds size bound",
        ));
    }
    Ok(buf)
}

fn parse_witness_http_response(raw: &[u8]) -> Result<(u16, Value), RuntimeError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| RuntimeError::Executor("malformed witness HTTP response".into()))?;
    let head_str = core::str::from_utf8(&raw[..sep])
        .map_err(|_| RuntimeError::Executor("non-UTF8 witness response headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let code = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| RuntimeError::Executor("invalid witness HTTP status".into()))?;
    let mut unused_auth = String::new();
    let mut content_len: Option<usize> = None;
    for line in lines {
        apply_header_line(line, &mut unused_auth, &mut content_len)?;
    }
    let body = &raw[sep + 4..];
    if content_len != Some(body.len()) {
        return Err(RuntimeError::Conflict(
            "witness response Content-Length mismatch",
        ));
    }
    let val = parse_json_no_duplicate_keys(body)?;
    Ok((code, val))
}
