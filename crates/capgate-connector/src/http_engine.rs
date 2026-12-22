//! Declarative `[http]` connector execution & reconciliation engine (`Spec 0034 §4.1`).
//!
//! Performs strict HTTPS/1.1 with context-aware value encoding (path, query, form, header, JSON),
//! zero redirect following, bounded payloads/timeouts, private-IP blocking, and multi-encoding
//! secret scrubbing.

use crate::call::{FieldValue, VerifiedConnectorCall, substitute_single_pass};
use crate::error::{ConnectorError, MAX_HTTP_REQUEST_BYTES};
use crate::schema::{
    HttpCheckSpec, HttpCredentialPlacement, HttpFindSpec, HttpMethod, HttpOperationSteps,
    HttpOriginSpec, HttpSendBody, HttpSendSpec,
};
use crate::scrub::CredentialStore;
use crate::tls::{
    HttpRuntimePolicy, build_client_config, parse_server_name, resolve_and_guard_addr,
};
use crate::toml_parse::TomlValue;
use capgate_protocol::to_hex;
use capgate_runtime::{AdapterExecOutcome, AdapterReconcileOutcome, RuntimeError};
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde_json::{Map, Value};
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

struct HttpExecCtx<'a> {
    origin: &'a HttpOriginSpec,
    tls_cfg: &'a Arc<ClientConfig>,
    creds: &'a CredentialStore,
    declared: &'a [&'a str],
    policy: &'a HttpRuntimePolicy,
    deadline: Instant,
}

/// Execute `check` (optional) + `send` for one verified declarative `[http]` connector call.
pub fn execute_http_call(
    origin: &HttpOriginSpec,
    steps: &HttpOperationSteps,
    call: &VerifiedConnectorCall,
    idempotency_key: &[u8; 32],
    creds: &CredentialStore,
    policy: &HttpRuntimePolicy,
) -> AdapterExecOutcome {
    let key_hex = to_hex(idempotency_key);
    let tls_cfg = match build_client_config(policy.ca_pem.as_deref()) {
        Ok(c) => c,
        Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e.into()),
    };
    let declared: Vec<&str> = origin.credential.iter().map(|c| c.name.as_str()).collect();
    let ctx = HttpExecCtx {
        origin,
        tls_cfg: &tls_cfg,
        creds,
        declared: &declared,
        policy,
        deadline: Instant::now() + Duration::from_millis(origin.timeout_ms),
    };

    let captured = if let Some(check) = &steps.check {
        match run_check_step(&ctx, check, call) {
            Ok(Some(vars)) => vars,
            Ok(None) => {
                return AdapterExecOutcome::ConfirmedNoEffect(
                    ConnectorError::HttpProtocol(
                        "pre-send check requirement not met; nothing sent".into(),
                    )
                    .into(),
                );
            }
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e.into()),
        }
    } else {
        BTreeMap::new()
    };

    run_send_step(&ctx, &steps.send, call, &captured, &key_hex)
}

/// Reconcile an `Unknown` execution via `find` (`GET` ONLY — never re-sends `send`!).
pub fn reconcile_http_call(
    origin: &HttpOriginSpec,
    find: &HttpFindSpec,
    call: &VerifiedConnectorCall,
    idempotency_key: &[u8; 32],
    creds: &CredentialStore,
    policy: &HttpRuntimePolicy,
) -> Result<AdapterReconcileOutcome, RuntimeError> {
    let key_hex = to_hex(idempotency_key);
    let tls_cfg = build_client_config(policy.ca_pem.as_deref())?;
    let declared: Vec<&str> = origin.credential.iter().map(|c| c.name.as_str()).collect();
    let ctx = HttpExecCtx {
        origin,
        tls_cfg: &tls_cfg,
        creds,
        declared: &declared,
        policy,
        deadline: Instant::now() + Duration::from_millis(origin.timeout_ms),
    };

    let target = encode_request_target(&find.path, &call.fields, Some(&key_hex))?;
    let mut headers = BTreeMap::new();
    attach_credential_header(origin, creds, &declared, &mut headers)?;
    let resp = match send_https_request(&ctx, HttpMethod::Get, &target, &headers, None) {
        Ok(r) => r,
        Err(_) => return Ok(AdapterReconcileOutcome::StillUncertain),
    };
    if !(200..=299).contains(&resp.status) {
        return Ok(AdapterReconcileOutcome::StillUncertain);
    }
    if creds.check_no_leak(&resp.body).is_err() {
        return Ok(AdapterReconcileOutcome::StillUncertain);
    }
    let json: Value = match serde_json::from_slice(&resp.body) {
        Ok(v) => v,
        Err(_) => return Ok(AdapterReconcileOutcome::StillUncertain),
    };
    evaluate_find_matches(find, &json, &call.fields, &key_hex)
}

fn run_check_step(
    ctx: &HttpExecCtx<'_>,
    check: &HttpCheckSpec,
    call: &VerifiedConnectorCall,
) -> Result<Option<BTreeMap<String, FieldValue>>, ConnectorError> {
    let target = encode_request_target(&check.path, &call.fields, None)?;
    let mut headers = BTreeMap::new();
    attach_credential_header(ctx.origin, ctx.creds, ctx.declared, &mut headers)?;
    let resp = send_https_request(ctx, HttpMethod::Get, &target, &headers, None)?;
    if !(200..=299).contains(&resp.status) {
        return Ok(None);
    }
    ctx.creds.check_no_leak(&resp.body)?;
    let json: Value = serde_json::from_slice(&resp.body)
        .map_err(|_| ConnectorError::HttpProtocol("check reply is not valid JSON".into()))?;
    for (dot_path, expected_toml) in &check.require {
        let Some(actual) = lookup_dot_path(&json, dot_path) else {
            return Ok(None);
        };
        let expected = render_expected_json(expected_toml, &call.fields, None)?;
        if !json_values_equal(actual, &expected) {
            return Ok(None);
        }
    }
    let mut captured = BTreeMap::new();
    for (var, dot_path) in &check.capture {
        let Some(val) = lookup_dot_path(&json, dot_path) else {
            return Ok(None);
        };
        let scalar = match val {
            Value::String(s) if !s.is_empty() => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => return Ok(None),
        };
        captured.insert(var.clone(), FieldValue::Text(scalar));
    }
    Ok(Some(captured))
}

struct PreparedHttpRequest {
    target: String,
    headers: BTreeMap<String, String>,
    body: Option<Vec<u8>>,
}

fn run_send_step(
    ctx: &HttpExecCtx<'_>,
    send: &HttpSendSpec,
    call: &VerifiedConnectorCall,
    captured: &BTreeMap<String, FieldValue>,
    key_hex: &str,
) -> AdapterExecOutcome {
    let mut effective_fields = call.fields.clone();
    for (k, v) in captured {
        effective_fields.insert(k.clone(), v.clone());
    }
    let req = match build_send_request(
        ctx.origin,
        send,
        &effective_fields,
        key_hex,
        ctx.creds,
        ctx.declared,
    ) {
        Ok(v) => v,
        Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e.into()),
    };
    let resp = match send_https_request(
        ctx,
        send.method,
        &req.target,
        &req.headers,
        req.body.as_deref(),
    ) {
        Ok(r) => r,
        Err(ConnectorError::NetworkRefused(msg)) => {
            return AdapterExecOutcome::ConfirmedNoEffect(
                ConnectorError::NetworkRefused(msg).into(),
            );
        }
        Err(e) => return AdapterExecOutcome::Uncertain(e.into()),
    };
    classify_send_response(ctx, send, resp)
}

fn classify_send_response(
    ctx: &HttpExecCtx<'_>,
    send: &HttpSendSpec,
    resp: HttpResponse,
) -> AdapterExecOutcome {
    if (200..=299).contains(&resp.status) {
        if let Err(leak) = ctx.creds.check_no_leak(&resp.body) {
            return AdapterExecOutcome::Uncertain(leak.into());
        }
        if !resp.body.is_empty() && serde_json::from_slice::<Value>(&resp.body).is_err() {
            return AdapterExecOutcome::Uncertain(
                ConnectorError::HttpProtocol("send 2xx reply is malformed JSON".into()).into(),
            );
        }
        return AdapterExecOutcome::Succeeded {
            output: resp.body,
            effect_digest: None,
        };
    }
    if send.no_effect_status.contains(&resp.status) {
        return AdapterExecOutcome::ConfirmedNoEffect(
            ConnectorError::HttpProtocol(format!(
                "service refused with no-effect HTTP {}",
                resp.status
            ))
            .into(),
        );
    }
    AdapterExecOutcome::Uncertain(
        ConnectorError::HttpProtocol(format!("uncertain HTTP status {}", resp.status)).into(),
    )
}

fn build_send_request(
    origin: &HttpOriginSpec,
    send: &HttpSendSpec,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: &str,
    creds: &CredentialStore,
    declared: &[&str],
) -> Result<PreparedHttpRequest, ConnectorError> {
    let target = encode_request_target(&send.path, fields, Some(key_hex))?;
    let mut headers = BTreeMap::new();
    attach_credential_header(origin, creds, declared, &mut headers)?;
    for (k, tmpl) in &send.headers {
        let rendered =
            substitute_single_pass(tmpl, |name| lookup_text(name, fields, Some(key_hex)))?;
        validate_header_value(k, &rendered)?;
        headers.insert(k.clone(), rendered);
    }
    let body =
        match &send.body {
            HttpSendBody::Empty => None,
            HttpSendBody::Form(form) => {
                headers.insert(
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                );
                Some(encode_form_body(form, fields, key_hex)?)
            }
            HttpSendBody::Json(jmap) => {
                if !headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("content-type"))
                {
                    headers.insert("Content-Type".into(), "application/json".into());
                }
                let obj = build_json_object(jmap, fields, Some(key_hex))?;
                Some(serde_json::to_vec(&Value::Object(obj)).map_err(|e| {
                    ConnectorError::HttpProtocol(format!("JSON serialize failed: {e}"))
                })?)
            }
        };
    if let Some(ref b) = body
        && b.len() > MAX_HTTP_REQUEST_BYTES
    {
        return Err(ConnectorError::HttpProtocol(format!(
            "HTTP request exceeds {MAX_HTTP_REQUEST_BYTES} bytes"
        )));
    }
    Ok(PreparedHttpRequest {
        target,
        headers,
        body,
    })
}

fn evaluate_find_matches(
    find: &HttpFindSpec,
    json: &Value,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: &str,
) -> Result<AdapterReconcileOutcome, RuntimeError> {
    let items: Vec<&Value> = match &find.list_path {
        Some(path) => match lookup_dot_path(json, path).and_then(Value::as_array) {
            Some(arr) => arr.iter().collect(),
            None => return Ok(AdapterReconcileOutcome::StillUncertain),
        },
        None => {
            if json.is_array() {
                return Ok(AdapterReconcileOutcome::ProviderConflict);
            }
            vec![json]
        }
    };
    let mut key_matched_exact: Vec<&Value> = Vec::new();
    let mut key_conflict = false;
    for item in items {
        let mut has_key = false;
        let mut all_match = true;
        for (dot_path, expected_toml) in &find.match_rules {
            let is_key_rule = expected_toml.as_str().is_some_and(|s| s.contains("{key}"));
            let expected = render_expected_json(expected_toml, fields, Some(key_hex))?;
            let actual = lookup_dot_path(item, dot_path);
            let eq = actual.is_some_and(|a| json_values_equal(a, &expected));
            if is_key_rule && eq {
                has_key = true;
            }
            if !eq {
                all_match = false;
            }
        }
        if has_key && all_match {
            key_matched_exact.push(item);
        } else if has_key && !all_match {
            key_conflict = true;
        }
    }
    if key_conflict || key_matched_exact.len() > 1 {
        return Ok(AdapterReconcileOutcome::ProviderConflict);
    }
    if let [single] = key_matched_exact.as_slice() {
        let bytes = serde_json::to_vec(single).unwrap_or_default();
        return Ok(AdapterReconcileOutcome::Succeeded {
            output: Some(bytes),
            effect_digest: None,
        });
    }
    // Absence NEVER proves no-effect (`Spec 0034 §3.2, §7 bullet 4`).
    Ok(AdapterReconcileOutcome::StillUncertain)
}

fn send_https_request(
    ctx: &HttpExecCtx<'_>,
    method: HttpMethod,
    target: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
) -> Result<HttpResponse, ConnectorError> {
    let (host, port) = match &ctx.policy.origin_override {
        Some((h, p)) => (h.as_str(), *p),
        None => (ctx.origin.host.as_str(), ctx.origin.port),
    };
    let addr = resolve_and_guard_addr(host, port, &ctx.policy.allowed_private_hosts)?;
    let rem = remaining_timeout(ctx.deadline)?;
    let tcp = TcpStream::connect_timeout(&addr, rem)
        .map_err(|e| ConnectorError::Timeout(format!("TCP connect: {e}")))?;
    tcp.set_read_timeout(Some(rem))?;
    tcp.set_write_timeout(Some(rem))?;

    let server_name = parse_server_name(host)?;
    let conn = ClientConnection::new(Arc::clone(ctx.tls_cfg), server_name)
        .map_err(|e| ConnectorError::Tls(format!("TLS client init: {e}")))?;
    let mut tls = StreamOwned::new(conn, tcp);

    let req_bytes = format_http1_request(method, target, host, port, headers, body)?;
    tls.write_all(&req_bytes)
        .map_err(|e| ConnectorError::HttpProtocol(format!("write request: {e}")))?;
    tls.flush()
        .map_err(|e| ConnectorError::HttpProtocol(format!("flush request: {e}")))?;

    read_bounded_http1_response(&mut tls, ctx.origin.max_reply_bytes, ctx.deadline)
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

/// Context-aware path + query encoder: path segments encode `/ ? # %` and neutralize `.`/`..`
/// dot-segments; query values encode `& = # % +`.
pub fn encode_request_target(
    template: &str,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: Option<&str>,
) -> Result<String, ConnectorError> {
    let (path_tmpl, query_tmpl) = match template.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (template, None),
    };
    let raw_path = substitute_single_pass(path_tmpl, |name| {
        lookup_text(name, fields, key_hex).map(|v| pct_encode_path_value(&v))
    })?;
    let encoded_path = neutralize_dot_segments(&raw_path);
    let Some(q) = query_tmpl else {
        return Ok(encoded_path);
    };
    let mut pairs = Vec::new();
    for part in q.split('&') {
        let (k, v_tmpl) = part
            .split_once('=')
            .ok_or_else(|| ConnectorError::Schema("query parameter must be key=value".into()))?;
        let val = substitute_single_pass(v_tmpl, |name| {
            lookup_text(name, fields, key_hex).map(|v| pct_encode_rfc3986(&v))
        })?;
        pairs.push(format!("{}={val}", pct_encode_rfc3986(k)));
    }
    Ok(format!("{encoded_path}?{}", pairs.join("&")))
}

fn pct_encode_path_value(s: &str) -> String {
    match s {
        "." => "%2E".to_owned(),
        ".." => "%2E%2E".to_owned(),
        other => pct_encode_rfc3986(other),
    }
}

fn neutralize_dot_segments(path: &str) -> String {
    path.split('/')
        .map(|seg| match seg {
            "." => "%2E",
            ".." | ".%2E" | "%2E." => "%2E%2E",
            other => other,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Context-aware `application/x-www-form-urlencoded` body encoder (`§4.1.3`).
pub fn encode_form_body(
    form: &BTreeMap<String, String>,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: &str,
) -> Result<Vec<u8>, ConnectorError> {
    let mut pairs = Vec::with_capacity(form.len());
    for (k, v_tmpl) in form {
        let raw_val =
            substitute_single_pass(v_tmpl, |name| lookup_text(name, fields, Some(key_hex)))?;
        pairs.push(format!(
            "{}={}",
            pct_encode_rfc3986(k),
            pct_encode_rfc3986(&raw_val)
        ));
    }
    Ok(pairs.join("&").into_bytes())
}

fn build_json_object(
    map: &BTreeMap<String, TomlValue>,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: Option<&str>,
) -> Result<Map<String, Value>, ConnectorError> {
    let mut obj = Map::new();
    for (k, v) in map {
        let jval = render_expected_json(v, fields, key_hex)?;
        obj.insert(k.clone(), jval);
    }
    Ok(obj)
}

fn render_expected_json(
    val: &TomlValue,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: Option<&str>,
) -> Result<Value, ConnectorError> {
    match val {
        TomlValue::Integer(n) => Ok(Value::Number((*n).into())),
        TomlValue::Bool(b) => Ok(Value::Bool(*b)),
        TomlValue::Table(sub) => Ok(Value::Object(build_json_object(sub, fields, key_hex)?)),
        TomlValue::String(s) => {
            if let Some(exact_field) = exact_placeholder(s)
                && let Some(FieldValue::WholeNumber(n)) = fields.get(exact_field)
            {
                return Ok(Value::Number((*n).into()));
            }
            let rendered = substitute_single_pass(s, |name| lookup_text(name, fields, key_hex))?;
            Ok(Value::String(rendered))
        }
        TomlValue::Array(_) => Err(ConnectorError::Schema(
            "arrays unsupported in JSON template".into(),
        )),
    }
}

fn exact_placeholder(s: &str) -> Option<&str> {
    let inner = s.strip_prefix('{')?.strip_suffix('}')?;
    if !inner.is_empty() && !inner.contains('{') && !inner.contains('}') {
        Some(inner)
    } else {
        None
    }
}

fn attach_credential_header(
    origin: &HttpOriginSpec,
    creds: &CredentialStore,
    declared: &[&str],
    headers: &mut BTreeMap<String, String>,
) -> Result<(), ConnectorError> {
    let Some(cred_spec) = &origin.credential else {
        return Ok(());
    };
    let secret = creds.get_declared(declared, &cred_spec.name)?;
    let s = secret.as_utf8()?;
    let (hname, hval) = match &cred_spec.placement {
        HttpCredentialPlacement::Bearer => ("Authorization".to_owned(), format!("Bearer {s}")),
        HttpCredentialPlacement::Header(name) => (name.clone(), s.to_owned()),
    };
    validate_header_value(&hname, &hval)?;
    headers.insert(hname, hval);
    Ok(())
}

fn validate_header_value(name: &str, value: &str) -> Result<(), ConnectorError> {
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

fn lookup_text(
    name: &str,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: Option<&str>,
) -> Option<String> {
    if name == "key" {
        return key_hex.map(str::to_owned);
    }
    fields.get(name).map(FieldValue::as_display_string)
}

fn lookup_dot_path<'a>(root: &'a Value, dot_path: &str) -> Option<&'a Value> {
    let mut cur = root;
    let mut rest = dot_path;
    loop {
        let obj = cur.as_object()?;
        if let Some(exact) = obj.get(rest) {
            return Some(exact);
        }
        let (head, tail) = rest.split_once('.')?;
        cur = obj.get(head)?;
        rest = tail;
    }
}

fn json_values_equal(a: &Value, b: &Value) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (Value::Number(n), Value::String(s)) | (Value::String(s), Value::Number(n)) => {
            n.to_string() == *s
        }
        _ => false,
    }
}

fn pct_encode_rfc3986(s: &str) -> String {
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
