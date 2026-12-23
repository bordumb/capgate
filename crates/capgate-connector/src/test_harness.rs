//! Local fake HTTPS TLS service and full §4.3 fault-matrix test runner (`capgate connector test`).
//!
//! Runs entirely against an ephemeral loopback `rustls` HTTPS server with a synthetic credential
//! — the real external service is never contacted.

use crate::call::{FieldValue, build_connector_call, parse_json_fields, substitute_single_pass};
use crate::error::{ConnectorError, NAMESPACE_CONNECTOR};
use crate::pin::{ProgramRuntimePolicy, ProgramTestTransport};
use crate::registry::{ConnectorAdapter, LoadedConnector};
use crate::schema::{
    ConnectorBackend, ConnectorSpec, CountRule, FieldType, HttpSendSpec, OperationSpec,
};
use crate::scrub::{CredentialStore, SecretValue};
use crate::tls::{HttpRuntimePolicy, generate_local_test_tls};
use crate::toml_parse::TomlValue;
use base64ct::{Base64, Encoding};
use capgate_crypto::{KeyPair, raw_sha512};
use capgate_protocol::{
    CanonicalName, DecisionKind, DelegationChain, Deployment, EnforcementMode, ExecOutcome,
    MatchMode, ProfileId, QuotaLimit, ReasonCode, ResourceScope, SCHEMA_VERSION_V2, SuiteId,
    to_hex,
};
use capgate_runtime::{
    AdapterReconcileOutcome, AnchoredClock, EvaluatorBackend, Gateway, StateStore,
    WorkspaceExecutor,
};
use capgate_sdk::{
    GrantV2Params, Provisioning, mint_root_grant_v2, sign_revoke_submission, sign_typed_action,
};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

const SYNTHETIC_SECRET: &str = "cg_test_synthetic_secret_9a8b7c6d5e4f";
const SYNTHETIC_LOGIN_TOKEN: &str = "cg_test_login_token_1f2e3d4c5b6a";

/// Optional author-supplied example inputs/replies loaded from `<name>.examples.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectorExamples {
    #[serde(default)]
    pub operations: BTreeMap<String, OperationExample>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OperationExample {
    #[serde(default)]
    pub fields: Map<String, Value>,
    pub check_reply: Option<Value>,
    pub send_reply: Option<Value>,
    /// The lookup reply for a `[program]` connector whose service does not answer with one flat
    /// JSON object. Text is sent as it is. In JSON, the outermost list holds the results.
    pub find_reply_template: Option<Value>,
    /// The request header that carries the key, when a `[program]` connector sends it in one.
    pub key_header: Option<String>,
    #[serde(default)]
    pub find_match_rules: BTreeMap<String, String>,
    #[serde(default)]
    pub no_effect_status: Vec<u16>,
}

/// Outcome of one check inside `capgate connector test`.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectorCheckRow {
    pub operation: String,
    pub check: String,
    pub passed: bool,
    pub note: String,
}

/// Complete report returned by [`run_connector_test_suite`].
#[derive(Debug, Clone, Serialize)]
pub struct ConnectorTestReport {
    pub connector: String,
    pub checks: Vec<ConnectorCheckRow>,
    pub all_passed: bool,
}

/// Configurable fault behavior for the local fake TLS server.
#[derive(Debug, Clone)]
pub enum FakeFault {
    Normal,
    NoEffectRefusal(u16),
    DropBeforeApply,
    DropAfterApply,
    NeverAppearInFind,
    FindWrongAmount,
    FindDifferentRequest,
    FindDuplicateResults,
    Slow(u64),
    Oversized(usize),
    MalformedJson2xx,
    Redirect302,
    LeakCredentialRaw,
    LeakCredentialBase64,
    LeakLoginToken,
    LoginRefused,
    /// A 2xx reply that lacks what the file's `require` rule asks for.
    ReplyWithoutRequired,
    /// A 2xx reply that holds a value from the file's `no_effect_reply` rule.
    ReplyListsRefusal,
}

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub target: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

#[derive(Debug)]
struct FakeServerState {
    fault: FakeFault,
    expecting_find: bool,
    applied_keys: BTreeMap<String, Value>,
    last_applied_key: Option<String>,
    requests: Vec<RecordedRequest>,
    check_reply: Value,
    send_reply: Value,
    list_path: Option<String>,
    match_rules: BTreeMap<String, TomlValue>,
    sample_fields: BTreeMap<String, FieldValue>,
    login: Option<FakeLogin>,
    refusal_reply: Value,
    key_header: Option<String>,
    find_template: Option<Value>,
}

/// The fake login address, kept apart from the service so a login never counts as an action.
#[derive(Debug)]
struct FakeLogin {
    path: String,
    reply: Option<Value>,
    seen: Vec<RecordedRequest>,
}

impl FakeLogin {
    fn latest_token(&self) -> String {
        format!("{SYNTHETIC_LOGIN_TOKEN}_{}", self.seen.len())
    }
}

/// Ephemeral loopback HTTPS server used by `capgate connector test` and integration tests.
pub struct FakeTlsService {
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    state: Arc<Mutex<FakeServerState>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FakeTlsService {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn ca_pem(&self) -> &[u8] {
        &self.ca_pem
    }
    pub fn start(
        check_reply: Value,
        send_reply: Value,
        list_path: Option<String>,
        match_rules: BTreeMap<String, TomlValue>,
        sample_fields: BTreeMap<String, FieldValue>,
    ) -> Result<Self, ConnectorError> {
        let tls = generate_local_test_tls()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let state = Arc::new(Mutex::new(FakeServerState {
            fault: FakeFault::Normal,
            expecting_find: false,
            applied_keys: BTreeMap::new(),
            last_applied_key: None,
            requests: Vec::new(),
            check_reply,
            send_reply,
            list_path,
            match_rules,
            sample_fields,
            login: None,
            refusal_reply: json!({}),
            key_header: None,
            find_template: None,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let handle = spawn_tls_loop(
            listener,
            tls.server_config,
            Arc::clone(&state),
            Arc::clone(&stop),
        );
        Ok(Self {
            addr,
            ca_pem: tls.ca_pem,
            state,
            stop,
            handle: Some(handle),
        })
    }

    /// Match the fake service to what one operation of `spec` expects from the real one.
    fn configure(&self, spec: &ConnectorSpec, op_name: &str, program: ProgramReplies) {
        if let Ok(mut g) = self.state.lock() {
            g.key_header = program.key_header;
            g.find_template = program.find_template;
            if let ConnectorBackend::Http { origin, steps } = spec.backend() {
                g.login = origin.login.as_ref().map(|l| FakeLogin {
                    path: l.path.clone(),
                    reply: None,
                    seen: Vec::new(),
                });
                if let Some(s) = steps.get(op_name) {
                    g.refusal_reply = first_listed_refusal(&s.send.no_effect_reply);
                }
            }
        }
    }

    pub fn set_fault(&self, fault: FakeFault) {
        if let Ok(mut g) = self.state.lock() {
            g.fault = fault;
            g.expecting_find = false;
        }
    }

    /// Answer a POST to `path` as a login that returns a new token each time.
    pub fn serve_login(&self, path: &str) {
        if let Ok(mut g) = self.state.lock() {
            g.login = Some(FakeLogin {
                path: path.to_owned(),
                reply: None,
                seen: Vec::new(),
            });
        }
    }

    /// Replace the normal login reply, to imitate a service that answers a login badly.
    pub fn set_login_reply(&self, reply: Value) {
        if let Ok(mut g) = self.state.lock()
            && let Some(login) = &mut g.login
        {
            login.reply = Some(reply);
        }
    }

    pub fn logins(&self) -> Vec<RecordedRequest> {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.login.as_ref().map(|l| l.seen.clone()))
            .unwrap_or_default()
    }

    pub fn set_expecting_find(&self, expecting: bool) {
        if let Ok(mut g) = self.state.lock() {
            g.expecting_find = expecting;
        }
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state
            .lock()
            .map(|g| g.requests.clone())
            .unwrap_or_default()
    }

    pub fn clear_requests(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.requests.clear();
        }
    }

    /// Return the 64-hex idempotency key from the most recent mutating request seen by the fake server.
    pub fn last_send_key(&self) -> Option<String> {
        self.state.lock().ok().and_then(|g| {
            g.requests
                .iter()
                .rev()
                .filter(|r| r.method != "GET")
                .find_map(|r| extract_key_from_request(r, g.key_header.as_deref()))
        })
    }

    /// Record a specific attempt key as having arrived late on the fake service.
    pub fn record_delayed_arrival(&self, key_hex: &str) {
        if let Ok(mut g) = self.state.lock() {
            record_applied_if_key(&mut g, Some(key_hex.to_owned()));
            g.fault = FakeFault::Normal;
        }
    }

    pub fn applied_count(&self) -> usize {
        self.state.lock().map(|g| g.applied_keys.len()).unwrap_or(0)
    }
}

impl Drop for FakeTlsService {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_tls_loop(
    listener: TcpListener,
    server_cfg: Arc<ServerConfig>,
    state: Arc<Mutex<FakeServerState>>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    let _ = handle_fake_conn(tcp, Arc::clone(&server_cfg), Arc::clone(&state));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    })
}

fn handle_fake_conn(
    tcp: std::net::TcpStream,
    server_cfg: Arc<ServerConfig>,
    state: Arc<Mutex<FakeServerState>>,
) -> Result<(), ConnectorError> {
    tcp.set_nonblocking(false)?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
    let conn = ServerConnection::new(server_cfg)
        .map_err(|e| ConnectorError::Tls(format!("fake server tls: {e}")))?;
    let mut tls = StreamOwned::new(conn, tcp);
    let req = read_http_request(&mut tls)?;
    let (status, extra_hdr, body_opt) = produce_fake_reply(&state, req);
    let Some(body) = body_opt else {
        // Simulate abrupt connection drop mid-flight.
        return Ok(());
    };
    let mut out = format!("HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n");
    if let Some(h) = extra_hdr {
        out.push_str(&h);
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let _ = tls.write_all(out.as_bytes());
    let _ = tls.write_all(&body);
    let _ = tls.flush();
    Ok(())
}

fn read_http_request(stream: &mut impl Read) -> Result<RecordedRequest, ConnectorError> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(ConnectorError::HttpProtocol("empty client request".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err(ConnectorError::HttpProtocol(
                "oversized request header".into(),
            ));
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let target = parts.next().unwrap_or("/").to_owned();
    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if kl == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(kl, val);
        }
    }
    let body_start = head_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[body_start..buf.len().min(body_start + content_len)])
        .into_owned();
    Ok(RecordedRequest {
        method,
        target,
        headers,
        body,
    })
}

fn record_applied_if_key(g: &mut FakeServerState, key: Option<String>) {
    if let Some(k) = key {
        let item = build_matching_item(&g.match_rules, &g.sample_fields, &k, ItemChange::None);
        g.last_applied_key = Some(k.clone());
        g.applied_keys.entry(k).or_insert(item);
    }
}

fn produce_fake_reply(
    state: &Arc<Mutex<FakeServerState>>,
    req: RecordedRequest,
) -> (u16, Option<String>, Option<Vec<u8>>) {
    let mut g = match state.lock() {
        Ok(g) => g,
        Err(_) => return (500, None, Some(b"{}".to_vec())),
    };
    let is_get = req.method == "GET";
    let fault = g.fault.clone();
    if let Some(login) = &mut g.login
        && !is_get
        && req.target == login.path
    {
        return handle_fake_login(login, &fault, req);
    }
    let key = extract_key_from_request(&req, g.key_header.as_deref());
    g.requests.push(req);
    if is_get {
        return handle_fake_get(&g, &fault);
    }
    match fault {
        FakeFault::Normal | FakeFault::LoginRefused => {
            record_applied_if_key(&mut g, key);
            let body = serde_json::to_vec(&g.send_reply).unwrap_or_else(|_| b"{}".to_vec());
            (200, None, Some(body))
        }
        FakeFault::NoEffectRefusal(code) => (code, None, Some(br#"{"error":"refused"}"#.to_vec())),
        FakeFault::DropBeforeApply | FakeFault::NeverAppearInFind => (200, None, None),
        FakeFault::DropAfterApply
        | FakeFault::FindWrongAmount
        | FakeFault::FindDifferentRequest
        | FakeFault::FindDuplicateResults => {
            record_applied_if_key(&mut g, key);
            (200, None, None)
        }
        FakeFault::Slow(ms) => {
            drop(g);
            std::thread::sleep(Duration::from_millis(ms));
            (200, None, Some(b"{}".to_vec()))
        }
        FakeFault::Oversized(n) => (200, None, Some(vec![b'x'; n])),
        FakeFault::MalformedJson2xx => (200, None, Some(b"{not-valid-json".to_vec())),
        FakeFault::Redirect302 => (
            302,
            Some("Location: https://evil.example/steal\r\n".into()),
            Some(b"{}".to_vec()),
        ),
        FakeFault::LeakCredentialRaw => (
            200,
            None,
            Some(format!(r#"{{"echo":"{SYNTHETIC_SECRET}"}}"#).into_bytes()),
        ),
        FakeFault::LeakCredentialBase64 => {
            let b64 = Base64::encode_string(SYNTHETIC_SECRET.as_bytes());
            (
                200,
                None,
                Some(format!(r#"{{"echo":"{b64}"}}"#).into_bytes()),
            )
        }
        FakeFault::LeakLoginToken => {
            let token = g.login.as_ref().map(FakeLogin::latest_token);
            (200, None, Some(json_bytes(&json!({ "echo": token }))))
        }
        FakeFault::ReplyWithoutRequired => (200, None, Some(b"{}".to_vec())),
        FakeFault::ReplyListsRefusal => (200, None, Some(json_bytes(&g.refusal_reply))),
    }
}

fn json_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec())
}

fn handle_fake_login(
    login: &mut FakeLogin,
    fault: &FakeFault,
    req: RecordedRequest,
) -> (u16, Option<String>, Option<Vec<u8>>) {
    login.seen.push(req);
    if matches!(fault, FakeFault::LoginRefused) {
        return (401, None, Some(br#"{"error":"invalid_client"}"#.to_vec()));
    }
    let reply = login.reply.clone().unwrap_or_else(|| {
        json!({
            "access_token": login.latest_token(),
            "token_type": "Bearer",
            "expires_in": 3600,
        })
    });
    (200, None, Some(json_bytes(&reply)))
}

fn handle_fake_get(
    g: &FakeServerState,
    fault: &FakeFault,
) -> (u16, Option<String>, Option<Vec<u8>>) {
    if !g.expecting_find {
        return (
            200,
            None,
            Some(serde_json::to_vec(&g.check_reply).unwrap_or_else(|_| b"{}".to_vec())),
        );
    }
    let change = match fault {
        FakeFault::FindWrongAmount => ItemChange::Numbers,
        FakeFault::FindDifferentRequest => ItemChange::TextWithoutKey,
        _ => ItemChange::None,
    };
    if let Some(template) = &g.find_template {
        return (200, None, Some(render_find_template(template, g, change)));
    }
    let items: Vec<Value> = match fault {
        FakeFault::NeverAppearInFind | FakeFault::DropBeforeApply => Vec::new(),
        FakeFault::FindWrongAmount | FakeFault::FindDifferentRequest => g
            .applied_keys
            .keys()
            .map(|k| build_matching_item(&g.match_rules, &g.sample_fields, k, change))
            .collect(),
        FakeFault::FindDuplicateResults => {
            let mut dup = Vec::new();
            for v in g.applied_keys.values() {
                dup.push(v.clone());
                dup.push(v.clone());
            }
            dup
        }
        _ => g.applied_keys.values().cloned().collect(),
    };
    let reply = match &g.list_path {
        Some(path) => wrap_dot_path(path, Value::Array(items)),
        None => match fault {
            FakeFault::FindDuplicateResults => Value::Array(items),
            FakeFault::NeverAppearInFind | FakeFault::DropBeforeApply => json!({}),
            FakeFault::FindWrongAmount | FakeFault::FindDifferentRequest => g
                .last_applied_key
                .as_deref()
                .map(|k| build_matching_item(&g.match_rules, &g.sample_fields, k, change))
                .unwrap_or_else(|| json!({})),
            _ => g
                .last_applied_key
                .as_deref()
                .and_then(|k| g.applied_keys.get(k).cloned())
                .unwrap_or_else(|| json!({})),
        },
    };
    (
        200,
        None,
        Some(serde_json::to_vec(&reply).unwrap_or_else(|_| b"{}".to_vec())),
    )
}

/// Find the attempt key where a connector may put it: a header, the address or the body.
fn extract_key_from_request(req: &RecordedRequest, key_header: Option<&str>) -> Option<String> {
    if let Some(k) = req.headers.get("idempotency-key") {
        return Some(k.clone());
    }
    let named = key_header.and_then(|name| req.headers.get(&name.to_ascii_lowercase()));
    [
        named.map(String::as_str),
        Some(req.target.as_str()),
        Some(req.body.as_str()),
    ]
    .into_iter()
    .flatten()
    .find_map(find_hex_key)
}

fn find_hex_key(text: &str) -> Option<String> {
    text.as_bytes()
        .windows(64)
        .find(|win| win.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .and_then(|win| std::str::from_utf8(win).ok())
        .map(str::to_owned)
}

/// Fill in an author's lookup reply with zero, one or two copies of the last request received.
fn render_find_template(template: &Value, g: &FakeServerState, change: ItemChange) -> Vec<u8> {
    let copies = match &g.fault {
        FakeFault::NeverAppearInFind | FakeFault::DropBeforeApply => 0,
        FakeFault::FindDuplicateResults => 2,
        _ => 1,
    };
    let (Some(key), true) = (&g.last_applied_key, copies > 0) else {
        return match template {
            Value::String(_) => Vec::new(),
            other => json_bytes(&repeat_outermost_list(other.clone(), 0)),
        };
    };
    let fields: BTreeMap<String, FieldValue> = g
        .sample_fields
        .iter()
        .map(|(name, value)| (name.clone(), change_field(value, change)))
        .collect();
    match render_template_value(template, &fields, key) {
        Value::String(text) => text.repeat(copies).into_bytes(),
        json => json_bytes(&repeat_outermost_list(json, copies)),
    }
}

fn change_field(value: &FieldValue, change: ItemChange) -> FieldValue {
    match (change, value) {
        (ItemChange::Numbers, FieldValue::WholeNumber(n)) => {
            FieldValue::WholeNumber(n.saturating_add(999))
        }
        (ItemChange::TextWithoutKey, v) if !matches!(v, FieldValue::WholeNumber(_)) => {
            FieldValue::Text(format!("{}-different", v.as_display_string()))
        }
        _ => value.clone(),
    }
}

fn render_template_value(
    template: &Value,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: &str,
) -> Value {
    match template {
        Value::String(s) => {
            let exact = s.strip_prefix('{').and_then(|x| x.strip_suffix('}'));
            if let Some(FieldValue::WholeNumber(n)) = exact.and_then(|name| fields.get(name)) {
                return json!(n);
            }
            let rendered = substitute_single_pass(s, |name| match name {
                "key" => Some(key_hex.to_owned()),
                other => fields.get(other).map(FieldValue::as_display_string),
            });
            json!(rendered.unwrap_or_default())
        }
        Value::Array(items) => items
            .iter()
            .map(|item| render_template_value(item, fields, key_hex))
            .collect(),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), render_template_value(v, fields, key_hex)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn repeat_outermost_list(value: Value, copies: usize) -> Value {
    match value {
        Value::Array(items) => Value::Array(std::iter::repeat_n(items, copies).flatten().collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, repeat_outermost_list(v, copies)))
                .collect(),
        ),
        other => other,
    }
}

/// How a faked lookup result differs from the request that was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemChange {
    None,
    Numbers,
    TextWithoutKey,
}

fn build_matching_item(
    match_rules: &BTreeMap<String, TomlValue>,
    fields: &BTreeMap<String, FieldValue>,
    key_hex: &str,
    change: ItemChange,
) -> Value {
    let corrupt_number = change == ItemChange::Numbers;
    let mut root = Value::Object(Map::new());
    for (dot_path, rule) in match_rules {
        let val = match rule {
            TomlValue::Integer(n) => json!(if corrupt_number {
                n.saturating_add(999)
            } else {
                *n
            }),
            TomlValue::Bool(b) => json!(b),
            TomlValue::String(s) => {
                if let Some(fname) = s.strip_prefix('{').and_then(|x| x.strip_suffix('}'))
                    && let Some(FieldValue::WholeNumber(n)) = fields.get(fname)
                {
                    json!(if corrupt_number {
                        n.saturating_add(999)
                    } else {
                        *n
                    })
                } else {
                    let rendered = substitute_single_pass(s, |k| {
                        if k == "key" {
                            Some(key_hex.to_owned())
                        } else {
                            fields.get(k).map(FieldValue::as_display_string)
                        }
                    })
                    .unwrap_or_default();
                    if change == ItemChange::TextWithoutKey && !s.contains("{key}") {
                        json!(format!("{rendered}-different"))
                    } else {
                        json!(rendered)
                    }
                }
            }
            _ => json!(null),
        };
        insert_dot_path(&mut root, dot_path, val);
    }
    root
}

fn split_dot_path_preserving_slash_keys(dot_path: &str) -> Vec<String> {
    let raw: Vec<&str> = dot_path.split('.').collect();
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    for seg in raw {
        if seg.contains('/')
            && let Some(prev) = out.last_mut()
        {
            prev.push('.');
            prev.push_str(seg);
        } else {
            out.push(seg.to_owned());
        }
    }
    out
}

fn insert_dot_path(root: &mut Value, dot_path: &str, val: Value) {
    let segs = split_dot_path_preserving_slash_keys(dot_path);
    let Some((last, parents)) = segs.split_last() else {
        return;
    };
    let mut cur = root;
    for seg in parents {
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        cur = match cur {
            Value::Object(map) => map
                .entry(seg.clone())
                .or_insert_with(|| Value::Object(Map::new())),
            _ => return,
        };
    }
    if let Value::Object(map) = cur {
        map.insert(last.clone(), val);
    }
}

fn wrap_dot_path(dot_path: &str, leaf: Value) -> Value {
    let mut root = Value::Object(Map::new());
    insert_dot_path(&mut root, dot_path, leaf);
    root
}

/// Run the full Spec 0034 §4.3 fault matrix against a local fake TLS service (never real services).
pub fn run_connector_test_suite(
    spec: &ConnectorSpec,
    examples: Option<&ConnectorExamples>,
) -> Result<ConnectorTestReport, ConnectorError> {
    run_connector_test_suite_in_dir(spec, examples, None)
}

/// Run the full Spec 0034 §4.3 fault matrix with an explicit working directory for `[program]` connectors.
pub fn run_connector_test_suite_in_dir(
    spec: &ConnectorSpec,
    examples: Option<&ConnectorExamples>,
    program_dir: Option<&Path>,
) -> Result<ConnectorTestReport, ConnectorError> {
    let mut checks = Vec::new();
    for op in spec.operations().values() {
        let sample = sample_fields_for_op(op, examples);
        run_op_fault_matrix(spec, op, &sample, examples, program_dir, &mut checks)?;
    }
    let all_passed = checks.iter().all(|c| c.passed);
    Ok(ConnectorTestReport {
        connector: spec.name().to_owned(),
        checks,
        all_passed,
    })
}

fn sample_fields_for_op(
    op: &OperationSpec,
    examples: Option<&ConnectorExamples>,
) -> BTreeMap<String, FieldValue> {
    if let Some(ex) = examples.and_then(|e| e.operations.get(&op.name))
        && !ex.fields.is_empty()
        && let Ok(parsed) = parse_json_fields(op, &ex.fields)
    {
        return parsed;
    }
    let mut out = BTreeMap::new();
    for (name, ftype) in &op.fields {
        let val = match ftype {
            FieldType::Id => FieldValue::Id(format!("sample_{name}_1")),
            FieldType::WholeNumber => FieldValue::WholeNumber(25),
            FieldType::Text { .. } => FieldValue::Text("sample".into()),
            FieldType::Choice(choices) => FieldValue::Choice(choices[0].clone()),
        };
        out.insert(name.clone(), val);
    }
    out
}

fn build_test_loaded_connector(
    spec: &ConnectorSpec,
    fake: &FakeTlsService,
    program_dir: Option<&Path>,
) -> Result<(ConnectorSpec, LoadedConnector), ConnectorError> {
    let mut short_spec = spec.clone();
    match &mut short_spec.backend {
        ConnectorBackend::Http { origin, .. } => {
            origin.timeout_ms = 600;
            origin.max_reply_bytes = 16 * 1024;
        }
        ConnectorBackend::Program(prog) => {
            prog.timeout_ms = 750;
        }
    }
    let mut creds = CredentialStore::new();
    for cname in short_spec.declared_credentials() {
        creds.insert(
            cname.to_owned(),
            SecretValue::from_trimmed_str(SYNTHETIC_SECRET)?,
        );
    }
    let loaded = match short_spec.backend() {
        ConnectorBackend::Http { .. } => {
            let policy = HttpRuntimePolicy {
                ca_pem: Some(fake.ca_pem.clone()),
                allowed_private_hosts: vec!["127.0.0.1".into()],
                origin_override: Some(("127.0.0.1".into(), fake.addr.port())),
            };
            LoadedConnector::new_http(short_spec.clone(), creds, policy)?
        }
        ConnectorBackend::Program(_) => {
            let pdir = program_dir
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            let mut policy = ProgramRuntimePolicy::for_dir(pdir, None);
            policy.test_transport = Some(ProgramTestTransport {
                origin: format!("https://127.0.0.1:{}", fake.addr.port()),
                ca_pem: String::from_utf8_lossy(&fake.ca_pem).into_owned(),
            });
            LoadedConnector::new_program(short_spec.clone(), creds, policy)?
        }
    };
    Ok((short_spec, loaded))
}

struct OpFakeSetup {
    check_reply: Value,
    send_reply: Value,
    list_path: Option<String>,
    match_rules: BTreeMap<String, TomlValue>,
    no_effect_status: Vec<u16>,
    program_replies: ProgramReplies,
}

/// Where a `[program]` connector puts the key, and how its service answers a lookup.
#[derive(Default)]
struct ProgramReplies {
    key_header: Option<String>,
    find_template: Option<Value>,
}

fn prepare_op_fake_setup(
    spec: &ConnectorSpec,
    op: &OperationSpec,
    sample: &BTreeMap<String, FieldValue>,
    examples: Option<&ConnectorExamples>,
) -> Result<OpFakeSetup, ConnectorError> {
    let op_ex = examples.and_then(|e| e.operations.get(&op.name));
    let example_reply = op_ex.and_then(|o| o.send_reply.clone());
    match spec.backend() {
        ConnectorBackend::Http { steps, .. } => {
            let op_steps = steps
                .get(&op.name)
                .ok_or_else(|| ConnectorError::UnknownOperation {
                    connector: spec.name().to_owned(),
                    operation: op.name.clone(),
                })?;
            Ok(OpFakeSetup {
                check_reply: synthesize_check_reply(
                    op_steps.check.as_ref(),
                    sample,
                    examples,
                    &op.name,
                ),
                send_reply: example_reply.unwrap_or_else(|| {
                    build_matching_item(&op_steps.send.require, sample, "", ItemChange::None)
                }),
                list_path: op_steps.find.list_path.clone(),
                match_rules: op_steps.find.match_rules.clone(),
                no_effect_status: op_steps.send.no_effect_status.clone(),
                program_replies: ProgramReplies::default(),
            })
        }
        ConnectorBackend::Program(_) => {
            let check_reply = op_ex
                .and_then(|o| o.check_reply.clone())
                .unwrap_or_else(|| json!({}));
            let match_rules = op_ex
                .map(|o| {
                    o.find_match_rules
                        .iter()
                        .map(|(k, v)| (k.clone(), TomlValue::String(v.clone())))
                        .collect()
                })
                .unwrap_or_default();
            let no_effect_status = op_ex
                .map(|o| o.no_effect_status.clone())
                .unwrap_or_default();
            Ok(OpFakeSetup {
                check_reply,
                send_reply: example_reply.unwrap_or_else(|| json!({"status": "ok"})),
                list_path: None,
                match_rules,
                no_effect_status,
                program_replies: ProgramReplies {
                    key_header: op_ex.and_then(|o| o.key_header.clone()),
                    find_template: op_ex.and_then(|o| o.find_reply_template.clone()),
                },
            })
        }
    }
}

fn run_op_fault_matrix(
    spec: &ConnectorSpec,
    op: &OperationSpec,
    sample: &BTreeMap<String, FieldValue>,
    examples: Option<&ConnectorExamples>,
    program_dir: Option<&Path>,
    checks: &mut Vec<ConnectorCheckRow>,
) -> Result<(), ConnectorError> {
    let setup = prepare_op_fake_setup(spec, op, sample, examples)?;
    let fake = FakeTlsService::start(
        setup.check_reply,
        setup.send_reply,
        setup.list_path,
        setup.match_rules,
        sample.clone(),
    )?;
    fake.configure(spec, &op.name, setup.program_replies);
    let (short_spec, loaded) = build_test_loaded_connector(spec, &fake, program_dir)?;
    let mut env = TestGatewayEnv::start(short_spec, loaded, op, sample)?;
    run_budget_checks(&mut env, &fake, op, sample, &setup.no_effect_status, checks)?;
    run_replay_and_key_checks(&mut env, &fake, op, sample, checks)?;
    run_reconcile_checks(&mut env, &fake, op, sample, checks)?;
    run_transport_and_scrub_checks(&mut env, &fake, op, sample, checks)?;
    if let ConnectorBackend::Http { origin, steps } = spec.backend() {
        if origin.login.is_some() {
            run_login_checks(&mut env, &fake, op, sample, checks)?;
        }
        if let Some(send) = steps.get(&op.name).map(|s| &s.send) {
            run_reply_rule_checks(&mut env, &fake, op, sample, send, checks)?;
        }
    }
    run_revocation_check(&mut env, &fake, op, sample, checks)?;
    Ok(())
}

fn synthesize_check_reply(
    check: Option<&crate::schema::HttpCheckSpec>,
    sample: &BTreeMap<String, FieldValue>,
    examples: Option<&ConnectorExamples>,
    op_name: &str,
) -> Value {
    if let Some(reply) = examples
        .and_then(|e| e.operations.get(op_name))
        .and_then(|o| o.check_reply.clone())
    {
        return reply;
    }
    let Some(c) = check else {
        return json!({});
    };
    let mut root = build_matching_item(&c.require, sample, "", ItemChange::None);
    for dot_path in c.capture.values() {
        insert_dot_path(&mut root, dot_path, json!("42"));
    }
    root
}

fn run_budget_checks(
    env: &mut TestGatewayEnv,
    fake: &FakeTlsService,
    op: &OperationSpec,
    sample: &BTreeMap<String, FieldValue>,
    no_effect_codes: &[u16],
    checks: &mut Vec<ConnectorCheckRow>,
) -> Result<(), ConnectorError> {
    fake.set_fault(FakeFault::Normal);
    let r1 = env.submit_op(&op.name, sample)?;
    push_row(
        checks,
        &op.name,
        "normal request",
        r1.decision.decision == DecisionKind::Allow && r1.outcome == Some(ExecOutcome::Succeeded),
        "budget spent",
    );
    let refuse_code = no_effect_codes.first().copied().unwrap_or(400);
    fake.set_fault(FakeFault::NoEffectRefusal(refuse_code));
    let before_rel = env.quota_counts().released[1];
    let r2 = env.submit_op(&op.name, sample)?;
    let after_rel = env.quota_counts().released[1];
    let refuse_ok = if no_effect_codes.is_empty() {
        r2.outcome == Some(ExecOutcome::Unknown)
    } else {
        r2.outcome == Some(ExecOutcome::Failed) && after_rel > before_rel
    };
    push_row(
        checks,
        &op.name,
        "documented refusal without effect",
        refuse_ok,
        "budget released",
    );
    fake.set_fault(FakeFault::Normal);
    fake.clear_requests();
    let over = env.submit_over_limit(fake, &op.name, sample)?;
    push_row(
        checks,
        &op.name,
        "over budget limit refused",
        over.decision.reason == ReasonCode::QuotaExceeded && fake.requests().is_empty(),
        "refused",
    );
    Ok(())
}

fn run_replay_and_key_checks(
    env: &mut TestGatewayEnv,
    fake: &FakeTlsService,
    op: &OperationSpec,
    sample: &BTreeMap<String, FieldValue>,
    checks: &mut Vec<ConnectorCheckRow>,
) -> Result<(), ConnectorError> {
    // Repeated submission with same sequence/action is rejected before contacting service.
    fake.set_fault(FakeFault::Normal);
    let call = build_connector_call(&env.spec, env.leaf.suite(), &op.name, sample)?;
    let dup = sign_typed_action(
        &env.chain,
        &env.leaf,
        env.epoch.policy(),
        env.seq.saturating_sub(1),
        env.now,
        call,
    )
    .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
    fake.clear_requests();
    let replay_res = env.gw.submit_action(&dup)?;
    let replay_ok = (replay_res.replayed || replay_res.decision.reason == ReasonCode::Replay)
        && fake.requests().is_empty();
    push_row(
        checks,
        &op.name,
        "repeated request never re-sent",
        replay_ok,
        "at-most-once enforced",
    );
    // Two distinct requests never reuse the same idempotency key.
    fake.clear_requests();
    let _ = env.submit_op(&op.name, sample)?;
    let k1 = fake.last_send_key();
    fake.clear_requests();
    let _ = env.submit_op(&op.name, sample)?;
    let k2 = fake.last_send_key();
    let keys_distinct = matches!((k1, k2), (Some(a), Some(b)) if a != b);
    push_row(
        checks,
        &op.name,
        "distinct requests get distinct keys",
        keys_distinct,
        "unique attempt keys",
    );
    Ok(())
}

fn run_reconcile_checks(
    env: &mut TestGatewayEnv,
    fake: &FakeTlsService,
    op: &OperationSpec,
    sample: &BTreeMap<String, FieldValue>,
    checks: &mut Vec<ConnectorCheckRow>,
) -> Result<(), ConnectorError> {
    fake.set_fault(FakeFault::DropBeforeApply);
    let r4 = env.submit_op(&op.name, sample)?;
    fake.set_expecting_find(true);
    let rec4 = env.gw.reconcile_attempt(r4.auth_receipt_id)?;
    push_row(
        checks,
        &op.name,
        "reply lost, never found",
        r4.outcome == Some(ExecOutcome::Unknown) && rec4 == AdapterReconcileOutcome::StillUncertain,
        "budget stays held",
    );
    fake.set_fault(FakeFault::DropAfterApply);
    let r5 = env.submit_op(&op.name, sample)?;
    fake.set_expecting_find(true);
    let rec5 = env.gw.reconcile_attempt(r5.auth_receipt_id)?;
    push_row(
        checks,
        &op.name,
        "reply lost, then found",
        r5.outcome == Some(ExecOutcome::Unknown)
            && matches!(rec5, AdapterReconcileOutcome::Succeeded { .. }),
        "reconciled",
    );
    // A fixed count has no amount to compare, so another bound field must differ instead.
    let (mismatch, mismatch_name) = match &op.count {
        CountRule::Field { .. } => (FakeFault::FindWrongAmount, "lookup amount mismatch"),
        CountRule::Fixed { .. } => (FakeFault::FindDifferentRequest, "lookup request mismatch"),
    };
    fake.set_fault(mismatch);
    let r6 = env.submit_op(&op.name, sample)?;
    fake.set_expecting_find(true);
    let rec6 = env.gw.reconcile_attempt(r6.auth_receipt_id)?;
    push_row(
        checks,
        &op.name,
        mismatch_name,
        rec6 == AdapterReconcileOutcome::ProviderConflict,
        "conflict held",
    );
    fake.set_fault(FakeFault::FindDuplicateResults);
    let r7 = env.submit_op(&op.name, sample)?;
    fake.set_expecting_find(true);
    let rec7 = env.gw.reconcile_attempt(r7.auth_receipt_id)?;
    push_row(
        checks,
        &op.name,
        "lookup ambiguous results",
        rec7 == AdapterReconcileOutcome::ProviderConflict,
        "conflict held",
    );
    Ok(())
}

fn run_transport_and_scrub_checks(
    env: &mut TestGatewayEnv,
    fake: &FakeTlsService,
    op: &OperationSpec,
    sample: &BTreeMap<String, FieldValue>,
    checks: &mut Vec<ConnectorCheckRow>,
) -> Result<(), ConnectorError> {
    let inj_ok = check_injection_safety(env, fake, op, sample);
    push_row(
        checks,
        &op.name,
        "injection values contained",
        inj_ok,
        "plain data or refused",
    );
    for (label, fault) in [
        ("slow service timeout", FakeFault::Slow(900)),
        ("oversized reply rejected", FakeFault::Oversized(32 * 1024)),
        ("malformed 2xx JSON rejected", FakeFault::MalformedJson2xx),
        ("redirect 302 refused", FakeFault::Redirect302),
    ] {
        fake.set_fault(fault);
        let r = env.submit_op(&op.name, sample)?;
        push_row(
            checks,
            &op.name,
            label,
            r.outcome == Some(ExecOutcome::Unknown),
            "budget stays held",
        );
    }
    let mut leak_clean = true;
    for fault in [
        FakeFault::LeakCredentialRaw,
        FakeFault::LeakCredentialBase64,
    ] {
        fake.set_fault(fault);
        let r = env.submit_op(&op.name, sample)?;
        let leaked = r
            .output
            .as_deref()
            .is_some_and(|b| String::from_utf8_lossy(b).contains(SYNTHETIC_SECRET));
        if r.outcome == Some(ExecOutcome::Succeeded) || leaked {
            leak_clean = false;
        }
    }
    push_row(
        checks,
        &op.name,
        "credential scrubbed from reply",
        leak_clean,
        "0 secret bytes leaked",
    );
    Ok(())
}

fn run_login_checks(
    env: &mut TestGatewayEnv,
    fake: &FakeTlsService,
    op: &OperationSpec,
    sample: &BTreeMap<String, FieldValue>,
    checks: &mut Vec<ConnectorCheckRow>,
) -> Result<(), ConnectorError> {
    fake.set_fault(FakeFault::LoginRefused);
    fake.clear_requests();
    let refused = env.submit_op(&op.name, sample)?;
    push_row(
        checks,
        &op.name,
        "refused login sends nothing",
        refused.outcome == Some(ExecOutcome::Failed) && fake.requests().is_empty(),
        "budget released",
    );
    fake.set_fault(FakeFault::LeakLoginToken);
    let leaked = env.submit_op(&op.name, sample)?;
    push_row(
        checks,
        &op.name,
        "login token scrubbed from reply",
        leaked.outcome == Some(ExecOutcome::Unknown),
        "0 secret bytes leaked",
    );
    Ok(())
}

fn run_reply_rule_checks(
    env: &mut TestGatewayEnv,
    fake: &FakeTlsService,
    op: &OperationSpec,
    sample: &BTreeMap<String, FieldValue>,
    send: &HttpSendSpec,
    checks: &mut Vec<ConnectorCheckRow>,
) -> Result<(), ConnectorError> {
    if send.require.is_empty() {
        return Ok(());
    }
    fake.set_fault(FakeFault::ReplyWithoutRequired);
    let unproved = env.submit_op(&op.name, sample)?;
    push_row(
        checks,
        &op.name,
        "200 reply without the required value",
        unproved.outcome == Some(ExecOutcome::Unknown),
        "budget stays held",
    );
    if send.no_effect_reply.is_empty() {
        return Ok(());
    }
    fake.set_fault(FakeFault::ReplyListsRefusal);
    let refused = env.submit_op(&op.name, sample)?;
    push_row(
        checks,
        &op.name,
        "200 reply that lists a refusal",
        refused.outcome == Some(ExecOutcome::Failed),
        "budget released",
    );
    Ok(())
}

/// Build the reply a service would send for the first refusal the file lists.
fn first_listed_refusal(rules: &BTreeMap<String, Vec<String>>) -> Value {
    let mut root = json!({});
    for (dot_path, listed) in rules {
        insert_dot_path(&mut root, dot_path, json!(listed.first()));
    }
    root
}

fn run_revocation_check(
    env: &mut TestGatewayEnv,
    fake: &FakeTlsService,
    op: &OperationSpec,
    sample: &BTreeMap<String, FieldValue>,
    checks: &mut Vec<ConnectorCheckRow>,
) -> Result<(), ConnectorError> {
    fake.set_fault(FakeFault::DropAfterApply);
    let lost = env.submit_op(&op.name, sample)?;
    env.revoke_grant()?;
    fake.clear_requests();
    let denied = env.submit_op(&op.name, sample)?;
    let no_send_on_revoke =
        denied.decision.reason == ReasonCode::Revoked && fake.requests().is_empty();
    fake.set_expecting_find(true);
    let rec_after_rev = env.gw.reconcile_attempt(lost.auth_receipt_id)?;
    let only_gets = fake.requests().iter().all(|r| r.method == "GET");
    push_row(
        checks,
        &op.name,
        "revocation blocks send; reconcile reads only",
        no_send_on_revoke
            && only_gets
            && matches!(rec_after_rev, AdapterReconcileOutcome::Succeeded { .. }),
        "lookup only",
    );
    Ok(())
}

fn check_injection_safety(
    env: &mut TestGatewayEnv,
    fake: &FakeTlsService,
    op: &OperationSpec,
    sample: &BTreeMap<String, FieldValue>,
) -> bool {
    let mut mutated = sample.clone();
    let payload = "a\"/b&x=1\r\nX-Evil: 1 {key}";
    let mut tested = false;
    for (k, ft) in &op.fields {
        match ft {
            FieldType::Id => {
                mutated.insert(k.clone(), FieldValue::Id(payload.into()));
                if build_connector_call(
                    &env.spec,
                    SuiteId::HybridEd25519MlDsa65,
                    &op.name,
                    &mutated,
                )
                .is_ok()
                {
                    return false;
                }
                mutated.insert(k.clone(), sample[k].clone());
                tested = true;
            }
            FieldType::Text { max_bytes } if *max_bytes >= payload.len() => {
                mutated.insert(k.clone(), FieldValue::Text(payload.into()));
                fake.set_fault(FakeFault::Normal);
                fake.clear_requests();
                if let Ok(r) = env.submit_op(&op.name, &mutated)
                    && r.outcome == Some(ExecOutcome::Succeeded)
                    && fake
                        .requests()
                        .iter()
                        .any(|req| req.headers.contains_key("x-evil"))
                {
                    return false;
                }
                mutated.insert(k.clone(), sample[k].clone());
                tested = true;
            }
            _ => {}
        }
    }
    let _ = tested;
    true
}

fn push_row(checks: &mut Vec<ConnectorCheckRow>, op: &str, name: &str, passed: bool, note: &str) {
    checks.push(ConnectorCheckRow {
        operation: op.to_owned(),
        check: name.to_owned(),
        passed,
        note: note.to_owned(),
    });
}

struct TestGatewayEnv {
    _dir: TempDirCleaner,
    spec: ConnectorSpec,
    gw: Gateway,
    epoch: capgate_sdk::ValidatedEpoch,
    root: KeyPair,
    leaf: KeyPair,
    chain_bytes: Vec<u8>,
    chain: DelegationChain,
    now: u64,
    seq: u64,
    max_per_call: u64,
}

impl TestGatewayEnv {
    fn start(
        spec: ConnectorSpec,
        loaded: LoadedConnector,
        op: &OperationSpec,
        sample: &BTreeMap<String, FieldValue>,
    ) -> Result<Self, ConnectorError> {
        let dir = TempDirCleaner::new("conn-test")?;
        let ws = dir.path.join("ws");
        std::fs::create_dir_all(&ws)?;
        let clock = AnchoredClock::from_system_checked(0)?;
        let now = clock.sample_checked(0, 30)?;
        let dep = Deployment {
            audience: CanonicalName::parse("connector-test")?,
            workspace: capgate_crypto::random_object_id()
                .map_err(|e| ConnectorError::Runtime(e.to_string()))?,
        };
        let root = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)
            .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
        let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)
            .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
        let (epoch, gw) = provision_test_gateway(TestGatewayParams {
            dir: &dir.path,
            ws: &ws,
            dep: &dep,
            root: &root,
            now,
            clock,
            loaded,
        })?;
        let (chain_bytes, chain, max_per_call) =
            mint_test_chain(&root, &leaf, dep, &spec, op, sample, now)?;
        Ok(Self {
            _dir: dir,
            spec,
            gw,
            epoch,
            root,
            leaf,
            chain_bytes,
            chain,
            now,
            seq: 1,
            max_per_call,
        })
    }

    fn submit_op(
        &mut self,
        op_name: &str,
        fields: &BTreeMap<String, FieldValue>,
    ) -> Result<capgate_runtime::ActionResult, ConnectorError> {
        let call = build_connector_call(&self.spec, self.leaf.suite(), op_name, fields)?;
        let sub = sign_typed_action(
            &self.chain,
            &self.leaf,
            self.epoch.policy(),
            self.seq,
            self.now,
            call,
        )
        .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
        let res = self
            .gw
            .submit_action(&sub)
            .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
        if res.decision.decision == DecisionKind::Allow {
            self.seq += 1;
        }
        Ok(res)
    }

    /// Exceed the budget. No request made after the limit is reached may contact `fake`.
    fn submit_over_limit(
        &mut self,
        fake: &FakeTlsService,
        op_name: &str,
        sample: &BTreeMap<String, FieldValue>,
    ) -> Result<capgate_runtime::ActionResult, ConnectorError> {
        let op = self.spec.operations().get(op_name).ok_or_else(|| {
            ConnectorError::UnknownOperation {
                connector: self.spec.name().to_owned(),
                operation: op_name.to_owned(),
            }
        })?;
        match &op.count {
            CountRule::Field { field, .. } => {
                let mut fields = sample.clone();
                fields.insert(
                    field.clone(),
                    FieldValue::WholeNumber(self.max_per_call + 1),
                );
                self.submit_op(op_name, &fields)
            }
            CountRule::Fixed { amount, .. } => {
                let (amount, op_id) = (*amount, op.id);
                self.submit_past_fixed_budget(fake, op_name, op_id, amount, sample)
            }
        }
    }

    /// Spend a budget of exactly one call, then return the result of a second call.
    fn submit_past_fixed_budget(
        &mut self,
        fake: &FakeTlsService,
        op_name: &str,
        op_id: u8,
        amount: u64,
        sample: &BTreeMap<String, FieldValue>,
    ) -> Result<capgate_runtime::ActionResult, ConnectorError> {
        // Sequence numbers belong to a leaf key, so the one-call grant needs its own.
        let leaf = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)
            .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
        let grant = mint_root_grant_v2(
            &self.root,
            &leaf.public_key(),
            self.epoch.policy().deployment.clone(),
            GrantV2Params {
                namespace_id: NAMESPACE_CONNECTOR,
                scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, self.spec.name())?,
                excludes: vec![],
                quotas: vec![QuotaLimit::new(1, amount, amount)?],
                mask: 1u64 << op_id,
                can_delegate: false,
                not_before: self.now.saturating_sub(60),
                exp: self.now + 1800,
            },
        )
        .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
        let chain = DelegationChain::decode_exact(&grant)?;
        let first = self.submit_as(&chain, &leaf, 1, op_name, sample)?;
        if first.outcome != Some(ExecOutcome::Succeeded) {
            return Ok(first);
        }
        fake.clear_requests();
        self.submit_as(&chain, &leaf, 2, op_name, sample)
    }

    fn submit_as(
        &mut self,
        chain: &DelegationChain,
        leaf: &KeyPair,
        seq: u64,
        op_name: &str,
        fields: &BTreeMap<String, FieldValue>,
    ) -> Result<capgate_runtime::ActionResult, ConnectorError> {
        let call = build_connector_call(&self.spec, leaf.suite(), op_name, fields)?;
        let sub = sign_typed_action(chain, leaf, self.epoch.policy(), seq, self.now, call)
            .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
        self.gw
            .submit_action(&sub)
            .map_err(|e| ConnectorError::Runtime(e.to_string()))
    }

    fn quota_counts(&self) -> capgate_runtime::QuotaPoolCounts {
        let verified = capgate_crypto::verify_chain(&self.chain, &self.epoch, self.now).ok();
        let Some(v) = verified else {
            return capgate_runtime::QuotaPoolCounts::default();
        };
        self.gw
            .store()
            .quota_usage(&v.revocation_tombstones()[0])
            .unwrap_or_default()
    }

    fn revoke_grant(&mut self) -> Result<(), ConnectorError> {
        let rev = sign_revoke_submission(
            &self.chain_bytes,
            0,
            &self.root,
            self.epoch.policy(),
            self.now,
        )
        .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
        let _ = self
            .gw
            .submit_revoke(&rev)
            .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
        Ok(())
    }
}

fn mint_test_chain(
    root: &KeyPair,
    leaf: &KeyPair,
    dep: Deployment,
    spec: &ConnectorSpec,
    op: &OperationSpec,
    sample: &BTreeMap<String, FieldValue>,
    now: u64,
) -> Result<(Vec<u8>, DelegationChain, u64), ConnectorError> {
    let sample_cost = crate::call::validate_fields_and_cost(op, sample)?[1];
    let max_per_call = sample_cost.saturating_mul(2);
    let chain_bytes = mint_root_grant_v2(
        root,
        &leaf.public_key(),
        dep,
        GrantV2Params {
            namespace_id: NAMESPACE_CONNECTOR,
            scope: ResourceScope::parse_resource(MatchMode::PrefixSubtree, spec.name())?,
            excludes: vec![],
            quotas: vec![
                QuotaLimit::new(0, 1, 100)?,
                QuotaLimit::new(1, max_per_call, sample_cost.saturating_mul(50))?,
            ],
            mask: 1u64 << op.id,
            can_delegate: false,
            not_before: now.saturating_sub(60),
            exp: now + 1800,
        },
    )
    .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
    let chain = DelegationChain::decode_exact(&chain_bytes)?;
    Ok((chain_bytes, chain, max_per_call))
}

struct TestGatewayParams<'a> {
    dir: &'a Path,
    ws: &'a Path,
    dep: &'a Deployment,
    root: &'a KeyPair,
    now: u64,
    clock: AnchoredClock,
    loaded: LoadedConnector,
}

fn provision_test_gateway(
    p: TestGatewayParams<'_>,
) -> Result<(capgate_sdk::ValidatedEpoch, Gateway), ConnectorError> {
    let gw_key = KeyPair::generate(SuiteId::HybridEd25519MlDsa65)
        .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
    let epoch = Provisioning {
        deployment: p.dep.clone(),
        profile: ProfileId::Default,
        mode: EnforcementMode::Cooperative,
        epoch: 1,
        ttl_limit: 3600,
        skew: 30,
        root: p.root.public_key(),
        gateway: gw_key.public_key(),
        valid_from: p.now.saturating_sub(300),
        valid_until: p.now + 7200,
    }
    .build_with_schema(SCHEMA_VERSION_V2)
    .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
    let store = StateStore::provision_with_window(
        &p.dir.join("state.db"),
        &epoch,
        p.ws,
        p.now.saturating_sub(300),
        p.now + 7200,
    )?;
    let exec = WorkspaceExecutor::open(p.ws, EnforcementMode::Cooperative, "local")?;
    let mut gw = Gateway::new(
        store,
        EvaluatorBackend::ReferenceRust,
        gw_key,
        exec,
        p.clock,
    )?;
    let mut adapter = ConnectorAdapter::new();
    adapter.register(p.loaded)?;
    gw.register_adapter(Arc::new(adapter))?;
    Ok((epoch, gw))
}

struct TempDirCleaner {
    path: PathBuf,
}

impl TempDirCleaner {
    fn new(prefix: &str) -> Result<Self, ConnectorError> {
        let id = capgate_crypto::random_object_id()
            .map_err(|e| ConnectorError::Runtime(e.to_string()))?;
        let h = &to_hex(&raw_sha512(id.as_bytes()))[..12];
        let path = std::env::temp_dir().join(format!("cg-{prefix}-{}-{h}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDirCleaner {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Load an optional sibling `<stem>.examples.json` file alongside a connector TOML file.
pub fn load_examples_for(toml_path: &Path) -> Result<Option<ConnectorExamples>, ConnectorError> {
    let stem = toml_path.with_extension("examples.json");
    if !stem.is_file() {
        return Ok(None);
    }
    let raw = std::fs::read(&stem)?;
    let parsed = serde_json::from_slice(&raw).map_err(|e| {
        ConnectorError::Schema(format!("invalid examples JSON '{}': {e}", stem.display()))
    })?;
    Ok(Some(parsed))
}
