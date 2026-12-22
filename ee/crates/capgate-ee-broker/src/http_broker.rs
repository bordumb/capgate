//! Destination-pinned secretless HTTP/JSON service broker (`namespace_id = 2`, `Spec 0009`,
//! `Spec 0016`, `Spec 0019`, `EE Spec 0001 §4.3`).

use crate::vault::{ResolvedServiceCall, SecretlessVault};
use capgate_crypto::{AdapterCostVerifier, compute_effect_digest};
use capgate_protocol::{
    ProfileId, ProtocolError, Reader, TypedToolCall, Writer, parse_lower_hex, to_hex,
};
use capgate_runtime::{AdapterExecOutcome, AdapterReconcileOutcome, ResourceAdapter, RuntimeError};
use sha2::{Digest, Sha512};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

pub const NAMESPACE_HTTP_BROKER: u16 = 2;
const EEHB_MAGIC: &[u8; 4] = b"EEHB";
const EEHB_VERSION: u16 = 1;
const MAX_HTTP_BODY_BYTES: usize = 32_768;
const MAX_HTTP_RESP_BYTES: usize = 65_536;

/// Canonical wire payload carried inside `AdapterCallV2.adapter_body()` for `NAMESPACE_HTTP_BROKER`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpBrokerRequest {
    metered_units: u64,
    body: Vec<u8>,
}

impl HttpBrokerRequest {
    pub fn new(metered_units: u64, body: Vec<u8>) -> Result<Self, ProtocolError> {
        if metered_units == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "http broker metered_units must be > 0",
            ));
        }
        if body.len() > MAX_HTTP_BODY_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "http_broker.body",
                len: body.len(),
            });
        }
        Ok(Self {
            metered_units,
            body,
        })
    }

    pub fn metered_units(&self) -> u64 {
        self.metered_units
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(EEHB_MAGIC);
        w.write_u16(EEHB_VERSION);
        w.write_u64(self.metered_units);
        w.write_blob(&self.body);
        w.into_bytes()
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(raw);
        if &r.read_array::<4>()? != EEHB_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        if r.read_u16()? != EEHB_VERSION {
            return Err(ProtocolError::UnsupportedVersion(0));
        }
        let metered_units = r.read_u64()?;
        let body = r
            .read_blob(MAX_HTTP_BODY_BYTES, "http_broker.body")?
            .to_vec();
        r.finish()?;
        Self::new(metered_units, body)
    }
}

/// Production `ResourceAdapter` brokering destination-pinned secretless HTTP service calls.
pub struct SecretlessHttpBrokerAdapter {
    vault: Arc<SecretlessVault>,
    timeout: Duration,
}

impl SecretlessHttpBrokerAdapter {
    pub fn new(vault: Arc<SecretlessVault>, timeout: Duration) -> Self {
        Self { vault, timeout }
    }

    /// Pure, vendor-independent cost schedule callback for offline `ReceiptBundle::verify_with_cost_verifiers`.
    pub fn cost_verifier() -> AdapterCostVerifier {
        Arc::new(|call| {
            let (_, req) = parse_http_call(call).map_err(|e| e.to_string())?;
            Ok([1, req.metered_units])
        })
    }
}

impl ResourceAdapter for SecretlessHttpBrokerAdapter {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_HTTP_BROKER
    }

    fn executor_id(&self) -> &str {
        "ee-http-broker"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let (_, req) = parse_http_call(call)?;
        Ok([1, req.metered_units])
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let (method, req) = match parse_http_call(call) {
            Ok(v) => v,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        execute_loopback_http_call(
            &self.vault,
            NAMESPACE_HTTP_BROKER,
            method,
            idempotency_key,
            call,
            &req.body,
            (self.timeout, profile),
        )
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let (method, _) = parse_http_call(call)?;
        reconcile_loopback_by_idempotency(
            &self.vault,
            NAMESPACE_HTTP_BROKER,
            idempotency_key,
            call,
            method != "GET",
            (self.timeout, profile),
        )
    }
}

/// Shared loopback-pinned secretless HTTP POST execution helper for enterprise connectors
/// (`EE Spec 0004 §3.2`).
pub fn execute_loopback_json_post(
    vault: &SecretlessVault,
    namespace_id: u16,
    idempotency_key: &[u8; 32],
    call: &TypedToolCall,
    json_body: &[u8],
    (timeout, profile): (Duration, ProfileId),
) -> AdapterExecOutcome {
    if vault.contains_any_secret_encoding(call.resource().path_str())
        || core::str::from_utf8(json_body)
            .is_ok_and(|body_str| vault.contains_any_secret_encoding(body_str))
    {
        return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Conflict(
            "outbound connector request path or payload contains encoded vault secret",
        ));
    }
    execute_loopback_http_call(
        vault,
        namespace_id,
        "POST",
        idempotency_key,
        call,
        json_body,
        (timeout, profile),
    )
}

fn execute_loopback_http_call(
    vault: &SecretlessVault,
    namespace_id: u16,
    method: &str,
    idempotency_key: &[u8; 32],
    call: &TypedToolCall,
    body: &[u8],
    (timeout, profile): (Duration, ProfileId),
) -> AdapterExecOutcome {
    let resolved = match vault.resolve_target(namespace_id, call.resource()) {
        Ok(r) => r,
        Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
    };
    let call_sha = to_hex(&Sha512::digest(call.to_bytes()));
    let pre_hdr = format_pre_state_header(call.expected_pre_state());
    let wire = build_http_wire(
        method,
        &resolved,
        Some(&to_hex(idempotency_key)),
        &call_sha,
        pre_hdr.as_deref(),
        body,
    );
    let resp = match send_http_exchange(resolved.host_port, &wire, timeout) {
        Ok(r) => r,
        Err(HttpTransportFault::BeforeWrite(e)) => {
            return AdapterExecOutcome::ConfirmedNoEffect(e);
        }
        Err(HttpTransportFault::AfterWrite(e)) => return AdapterExecOutcome::Uncertain(e),
    };
    classify_http_response(vault, method, resp, profile)
}

/// Shared loopback-pinned `GET /_idempotency/<idk_hex>` reconciliation helper for enterprise
/// connectors (`EE Spec 0004 §3.2`).
pub fn reconcile_loopback_by_idempotency(
    vault: &SecretlessVault,
    namespace_id: u16,
    idempotency_key: &[u8; 32],
    call: &TypedToolCall,
    is_mutation: bool,
    (timeout, profile): (Duration, ProfileId),
) -> Result<AdapterReconcileOutcome, RuntimeError> {
    let idk_hex = to_hex(idempotency_key);
    let resolved = vault.resolve_reconcile_endpoint(namespace_id, call.resource(), &idk_hex)?;
    let call_sha = to_hex(&Sha512::digest(call.to_bytes()));
    let wire = build_http_wire("GET", &resolved, None, &call_sha, None, &[]);
    let Ok(resp) = send_http_exchange(resolved.host_port, &wire, timeout) else {
        return Ok(AdapterReconcileOutcome::StillUncertain);
    };
    match resp.status {
        200 => {
            let scrubbed = vault.redact_output(&resp.body);
            let eff_dig =
                is_mutation.then(|| compute_effect_digest(profile, &scrubbed).into_bytes());
            Ok(AdapterReconcileOutcome::Succeeded {
                output: Some(scrubbed),
                effect_digest: eff_dig,
            })
        }
        404 => Ok(AdapterReconcileOutcome::ConfirmedNoEffect),
        409 => Ok(AdapterReconcileOutcome::ProviderConflict),
        _ => Ok(AdapterReconcileOutcome::StillUncertain),
    }
}

fn parse_http_call(
    call: &TypedToolCall,
) -> Result<(&'static str, HttpBrokerRequest), RuntimeError> {
    let ad = call
        .adapter_v2()
        .ok_or_else(|| RuntimeError::Executor("expected AdapterCallV2 for HTTP broker".into()))?;
    if ad.namespace_id() != NAMESPACE_HTTP_BROKER {
        return Err(RuntimeError::Executor(
            "wrong namespace_id for HTTP broker".into(),
        ));
    }
    let method = match ad.op_bit() {
        0 => "GET",
        1 => "POST",
        2 => "PUT",
        other => {
            return Err(RuntimeError::Executor(format!(
                "unsupported HTTP broker op_bit {other}"
            )));
        }
    };
    let req = HttpBrokerRequest::decode_exact(ad.adapter_body())?;
    if method == "GET" && (!req.body.is_empty() || call.expected_pre_state().is_some()) {
        return Err(RuntimeError::Executor(
            "GET op_bit 0 forbids request body and expected_pre_state".into(),
        ));
    }
    Ok((method, req))
}

fn format_pre_state_header(pre: Option<&[u8; 64]>) -> Option<String> {
    pre.map(|arr| {
        if arr == &[0u8; 64] {
            "absent".to_owned()
        } else {
            to_hex(arr)
        }
    })
}

fn build_http_wire(
    method: &str,
    resolved: &ResolvedServiceCall<'_>,
    idk_hex: Option<&str>,
    call_sha: &str,
    pre_state: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\n{}: {}\r\nX-Capgate-Call-Sha512: {call_sha}\r\nConnection: close\r\nContent-Length: {}\r\n",
        resolved.request_path,
        resolved.host_port,
        resolved.auth_header_name,
        resolved.auth_header_value.as_str(),
        body.len(),
    );
    if let Some(idk) = idk_hex {
        head.push_str(&format!("Idempotency-Key: {idk}\r\n"));
    }
    if let Some(pre) = pre_state {
        head.push_str(&format!("X-Capgate-Expected-Pre-State: {pre}\r\n"));
    }
    if !body.is_empty() {
        head.push_str("Content-Type: application/json\r\n");
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

struct ParsedHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum HttpTransportFault {
    BeforeWrite(RuntimeError),
    AfterWrite(RuntimeError),
}

fn send_http_exchange(
    host_port: &str,
    wire: &[u8],
    timeout: Duration,
) -> Result<ParsedHttpResponse, HttpTransportFault> {
    let addr: SocketAddr = host_port.parse().map_err(|_| {
        HttpTransportFault::BeforeWrite(RuntimeError::Executor(
            "pinned service host_port must be a literal loopback SocketAddr".into(),
        ))
    })?;
    if addr.port() == 0 || !addr.ip().is_loopback() {
        return Err(HttpTransportFault::BeforeWrite(RuntimeError::Executor(
            "refusing cleartext HTTP egress to non-loopback address".into(),
        )));
    }
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
        HttpTransportFault::BeforeWrite(RuntimeError::Executor(format!("connect failed: {e}")))
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(wire)
        .and_then(|()| stream.flush())
        .map_err(|e| {
            HttpTransportFault::AfterWrite(RuntimeError::Executor(format!("write failed: {e}")))
        })?;
    read_http_response(stream)
        .map_err(|e| HttpTransportFault::AfterWrite(RuntimeError::Executor(e)))
}

fn read_http_response(stream: TcpStream) -> Result<ParsedHttpResponse, String> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    if reader
        .read_line(&mut status_line)
        .map_err(|e| format!("read status line: {e}"))?
        == 0
    {
        return Err("empty upstream HTTP response (connection dropped)".into());
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "malformed HTTP status line".to_owned())?
        .parse()
        .map_err(|_| "invalid HTTP status code".to_owned())?;
    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read header: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let Some((k, v)) = line.trim_end().split_once(':') else {
            return Err("malformed HTTP header line without colon".into());
        };
        let key_low = k.trim().to_ascii_lowercase();
        let val_trim = v.trim().to_owned();
        if key_low == "transfer-encoding" {
            return Err("unsupported HTTP Transfer-Encoding header".into());
        }
        if key_low == "content-length" {
            if content_len.is_some() {
                return Err("duplicate HTTP Content-Length header".into());
            }
            let parsed = val_trim
                .parse::<usize>()
                .map_err(|_| "invalid HTTP Content-Length header".to_owned())?;
            content_len = Some(parsed);
        }
        headers.push((key_low, val_trim));
    }
    let body = read_bounded_http_body(&mut reader, content_len)?;
    Ok(ParsedHttpResponse {
        status,
        headers,
        body,
    })
}

fn read_bounded_http_body(
    reader: &mut BufReader<TcpStream>,
    content_len: Option<usize>,
) -> Result<Vec<u8>, String> {
    if let Some(expected) = content_len {
        if expected > MAX_HTTP_RESP_BYTES {
            return Err("upstream response exceeds MAX_HTTP_RESP_BYTES".into());
        }
        let mut buf = vec![0u8; expected];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("truncated HTTP body: {e}"))?;
        return Ok(buf);
    }
    let mut buf = Vec::new();
    reader
        .take(MAX_HTTP_RESP_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read HTTP body: {e}"))?;
    if buf.len() > MAX_HTTP_RESP_BYTES {
        return Err("upstream response exceeds MAX_HTTP_RESP_BYTES".into());
    }
    Ok(buf)
}

fn classify_http_response(
    vault: &SecretlessVault,
    method: &str,
    resp: ParsedHttpResponse,
    profile: ProfileId,
) -> AdapterExecOutcome {
    if resp.status == 412 {
        let observed = resp
            .headers
            .iter()
            .find(|(k, _)| k == "x-capgate-observed-state")
            .and_then(|(_, v)| {
                if v == "absent" {
                    Some([0u8; 64])
                } else {
                    parse_lower_hex(v).ok().and_then(|b| b.try_into().ok())
                }
            });
        return AdapterExecOutcome::PreconditionFailed {
            observed_effect_digest: observed,
        };
    }
    if matches!(resp.status, 200 | 201) {
        let scrubbed = vault.redact_output(&resp.body);
        let eff = (method != "GET").then(|| compute_effect_digest(profile, &scrubbed).into_bytes());
        return AdapterExecOutcome::Succeeded {
            output: scrubbed,
            effect_digest: eff,
        };
    }
    let zero_eff = resp
        .headers
        .iter()
        .any(|(k, v)| k == "x-capgate-zero-effect" && v == "true");
    if zero_eff && (400..500).contains(&resp.status) {
        return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(format!(
            "upstream rejected with zero effect (HTTP {})",
            resp.status
        )));
    }
    AdapterExecOutcome::Uncertain(RuntimeError::Executor(format!(
        "ambiguous upstream HTTP status {}",
        resp.status
    )))
}
