//! Declarative `[http]` connector execution & reconciliation engine (`Spec 0034 §4.1`).
//!
//! Performs strict HTTPS/1.1 with context-aware value encoding (path, query, form, header, JSON),
//! zero redirect following, bounded payloads/timeouts, private-IP blocking, and multi-encoding
//! secret scrubbing.

use crate::call::{FieldValue, VerifiedConnectorCall, substitute_single_pass};
use crate::error::{ConnectorError, MAX_HTTP_REQUEST_BYTES};
use crate::http_transport::{
    HttpResponse, HttpTransport, pct_encode_rfc3986, validate_header_value,
};
use crate::login::fetch_access_token;
use crate::schema::{
    HttpCheckSpec, HttpCredentialPlacement, HttpFindSpec, HttpMethod, HttpOperationSteps,
    HttpOriginSpec, HttpSendBody, HttpSendSpec,
};
use crate::scrub::{CredentialStore, SecretValue, check_secret_absent};
use crate::tls::HttpRuntimePolicy;
use crate::toml_parse::TomlValue;
use capgate_protocol::to_hex;
use capgate_runtime::{AdapterExecOutcome, AdapterReconcileOutcome, RuntimeError};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

struct HttpExecCtx<'a> {
    origin: &'a HttpOriginSpec,
    transport: HttpTransport<'a>,
    creds: &'a CredentialStore,
    auth: Option<AuthHeader>,
}

/// The header that proves who is asking, from a stored credential or a fresh login.
struct AuthHeader {
    name: String,
    value: SecretValue,
    /// Present when the secret came from a login, so replies are searched for it too.
    login_token: Option<SecretValue>,
}

impl<'a> HttpExecCtx<'a> {
    /// Prepare one operation. A connector with a login gets a new token here, so an expired or
    /// withdrawn login stops the operation before the service hears about it.
    fn open(
        origin: &'a HttpOriginSpec,
        creds: &'a CredentialStore,
        policy: &'a HttpRuntimePolicy,
    ) -> Result<Self, ConnectorError> {
        let transport = HttpTransport::new(policy, origin.timeout_ms, origin.max_reply_bytes)?;
        let auth = resolve_auth_header(origin, creds, &transport)?;
        Ok(Self {
            origin,
            transport,
            creds,
            auth,
        })
    }

    fn auth_headers(&self) -> Result<BTreeMap<String, String>, ConnectorError> {
        let mut headers = BTreeMap::new();
        if let Some(auth) = &self.auth {
            headers.insert(auth.name.clone(), auth.value.as_utf8()?.to_owned());
        }
        Ok(headers)
    }

    fn send(
        &self,
        method: HttpMethod,
        target: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, ConnectorError> {
        let origin = (self.origin.host.as_str(), self.origin.port);
        self.transport.send(origin, method, target, headers, body)
    }

    fn check_no_leak(&self, reply: &[u8]) -> Result<(), ConnectorError> {
        self.creds.check_no_leak(reply)?;
        match self.auth.as_ref().and_then(|a| a.login_token.as_ref()) {
            Some(token) => check_secret_absent(token.as_bytes(), reply),
            None => Ok(()),
        }
    }
}

fn resolve_auth_header(
    origin: &HttpOriginSpec,
    creds: &CredentialStore,
    transport: &HttpTransport<'_>,
) -> Result<Option<AuthHeader>, ConnectorError> {
    let (name, value, login_token) = if let Some(login) = &origin.login {
        let token = fetch_access_token(login, creds, transport)?;
        let value = format!("Bearer {}", token.as_utf8()?);
        ("Authorization".to_owned(), value, Some(token))
    } else if let Some(cred) = &origin.credential {
        let secret = creds.get_declared(&[cred.name.as_str()], &cred.name)?;
        let raw = secret.as_utf8()?;
        match &cred.placement {
            HttpCredentialPlacement::Bearer => {
                ("Authorization".to_owned(), format!("Bearer {raw}"), None)
            }
            HttpCredentialPlacement::Header(name) => (name.clone(), raw.to_owned(), None),
        }
    } else {
        return Ok(None);
    };
    validate_header_value(&name, &value)?;
    Ok(Some(AuthHeader {
        name,
        value: SecretValue::new(value.into_bytes())?,
        login_token,
    }))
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
    let ctx = match HttpExecCtx::open(origin, creds, policy) {
        Ok(ctx) => ctx,
        Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e.into()),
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
    let ctx = match HttpExecCtx::open(origin, creds, policy) {
        Ok(ctx) => ctx,
        Err(_) => return Ok(AdapterReconcileOutcome::StillUncertain),
    };

    let target = encode_request_target(&find.path, &call.fields, Some(&key_hex))?;
    let resp = match ctx.send(HttpMethod::Get, &target, &ctx.auth_headers()?, None) {
        Ok(r) => r,
        Err(_) => return Ok(AdapterReconcileOutcome::StillUncertain),
    };
    if !(200..=299).contains(&resp.status) {
        return Ok(AdapterReconcileOutcome::StillUncertain);
    }
    if ctx.check_no_leak(&resp.body).is_err() {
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
    let resp = ctx.send(HttpMethod::Get, &target, &ctx.auth_headers()?, None)?;
    if !(200..=299).contains(&resp.status) {
        return Ok(None);
    }
    ctx.check_no_leak(&resp.body)?;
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
    let req = match build_send_request(ctx, send, &effective_fields, key_hex) {
        Ok(v) => v,
        Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e.into()),
    };
    let resp = match ctx.send(send.method, &req.target, &req.headers, req.body.as_deref()) {
        Ok(r) => r,
        Err(ConnectorError::NetworkRefused(msg)) => {
            return AdapterExecOutcome::ConfirmedNoEffect(
                ConnectorError::NetworkRefused(msg).into(),
            );
        }
        Err(e) => return AdapterExecOutcome::Uncertain(e.into()),
    };
    classify_send_response(ctx, send, &effective_fields, key_hex, resp)
}

fn classify_send_response(
    ctx: &HttpExecCtx<'_>,
    send: &HttpSendSpec,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: &str,
    resp: HttpResponse,
) -> AdapterExecOutcome {
    if (200..=299).contains(&resp.status) {
        if let Err(leak) = ctx.check_no_leak(&resp.body) {
            return AdapterExecOutcome::Uncertain(leak.into());
        }
        return match judge_accepted_reply(send, fields, key_hex, &resp.body) {
            Ok(ReplyVerdict::Accepted) => AdapterExecOutcome::Succeeded {
                output: resp.body,
                effect_digest: None,
            },
            Ok(ReplyVerdict::Refused) => AdapterExecOutcome::ConfirmedNoEffect(
                ConnectorError::HttpProtocol("service refused inside a 2xx reply".into()).into(),
            ),
            Err(e) => AdapterExecOutcome::Uncertain(e.into()),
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

enum ReplyVerdict {
    Accepted,
    Refused,
}

/// Read a 2xx reply under the file's `require` and `no_effect_reply` rules. A reply that meets
/// neither rule, or both, proves nothing.
fn judge_accepted_reply(
    send: &HttpSendSpec,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: &str,
    body: &[u8],
) -> Result<ReplyVerdict, ConnectorError> {
    let json = match serde_json::from_slice::<Value>(body) {
        Ok(json) => json,
        Err(_) if body.is_empty() && send.require.is_empty() => return Ok(ReplyVerdict::Accepted),
        Err(_) => {
            return Err(ConnectorError::HttpProtocol(
                "send 2xx reply is malformed JSON".into(),
            ));
        }
    };
    let mut accepted = true;
    for (dot_path, rule) in &send.require {
        let expected = render_expected_json(rule, fields, Some(key_hex))?;
        accepted &=
            lookup_dot_path(&json, dot_path).is_some_and(|v| json_values_equal(v, &expected));
    }
    let refused = !send.no_effect_reply.is_empty()
        && send.no_effect_reply.iter().all(|(dot_path, listed)| {
            lookup_dot_path(&json, dot_path)
                .and_then(Value::as_str)
                .is_some_and(|actual| listed.iter().any(|l| l == actual))
        });
    match (accepted, refused) {
        (true, false) => Ok(ReplyVerdict::Accepted),
        (false, true) => Ok(ReplyVerdict::Refused),
        _ => Err(ConnectorError::HttpProtocol(
            "send 2xx reply does not prove a result".into(),
        )),
    }
}

fn build_send_request(
    ctx: &HttpExecCtx<'_>,
    send: &HttpSendSpec,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: &str,
) -> Result<PreparedHttpRequest, ConnectorError> {
    let target = encode_request_target(&send.path, fields, Some(key_hex))?;
    let mut headers = ctx.auth_headers()?;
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
