//! Closed, domain-blind connector file schema (`Spec 0034 §3.1, §4.1, §4.2`).
//!
//! No service names appear anywhere in this parser. Unknown keys, zero costs, duplicate
//! operation IDs, and type mismatches fail closed at parse time.

use crate::error::{ConnectorError, MAX_CONNECTOR_FILE_BYTES, MAX_REPLY_BYTES};
use crate::toml_parse::{TomlValue, parse_toml};
use capgate_crypto::raw_sha512;
use std::collections::{BTreeMap, BTreeSet};

const DEFAULT_TIMEOUT_MS: u64 = 15_000;
const MAX_TEXT_FIELD_BYTES: usize = 4096;

/// Strictly typed connector field schema (`Spec 0034 §3.1.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldType {
    Id,
    WholeNumber,
    Text { max_bytes: usize },
    Choice(Vec<String>),
}

/// Deterministic cost rule derived strictly from a request field or fixed positive integer (`§3.1.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CountRule {
    Field { field: String, unit: String },
    Fixed { amount: u64, unit: String },
}

impl CountRule {
    pub fn unit(&self) -> &str {
        match self {
            Self::Field { unit, .. } | Self::Fixed { unit, .. } => unit,
        }
    }
}

/// How an `[http]` connector attaches its declared credential (`§4.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpCredentialPlacement {
    Bearer,
    Header(String),
}

/// Declared credential binding for an `[http]` connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpCredentialSpec {
    pub name: String,
    pub placement: HttpCredentialPlacement,
}

/// Where and how to exchange a long-lived secret for a short-lived token (`[http.login]`, `§3.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpLoginSpec {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub credentials: Vec<String>,
    pub form: BTreeMap<String, String>,
}

/// Fixed HTTPS origin and limits for declarative `[http]` connectors (`§4.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpOriginSpec {
    pub origin: String,
    pub host: String,
    pub port: u16,
    pub credential: Option<HttpCredentialSpec>,
    pub login: Option<HttpLoginSpec>,
    pub timeout_ms: u64,
    pub max_reply_bytes: usize,
}

/// Supported HTTP mutation methods for `send`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// Optional pre-send JSON assertion & scalar capture (`[operation.<op>.check]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpCheckSpec {
    pub path: String,
    pub require: BTreeMap<String, TomlValue>,
    pub capture: BTreeMap<String, String>,
}

/// Body encoding for `send` (`form` or `json`, never raw string concatenation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpSendBody {
    Empty,
    Form(BTreeMap<String, String>),
    Json(BTreeMap<String, TomlValue>),
}

/// Required send step (`[operation.<op>.send]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpSendSpec {
    pub method: HttpMethod,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: HttpSendBody,
    pub no_effect_status: Vec<u16>,
    /// Values a 2xx reply must hold to count as success.
    pub require: BTreeMap<String, TomlValue>,
    /// Values that prove a 2xx reply is a refusal without effect.
    pub no_effect_reply: BTreeMap<String, Vec<String>>,
}

/// Required post-uncertainty lookup step (`[operation.<op>.find]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpFindSpec {
    pub path: String,
    pub list_path: Option<String>,
    pub match_rules: BTreeMap<String, TomlValue>,
}

/// Declarative HTTP steps for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpOperationSteps {
    pub check: Option<HttpCheckSpec>,
    pub send: HttpSendSpec,
    pub find: HttpFindSpec,
}

/// Subprocess SDK execution header (`[program]`, `§4.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramSpec {
    pub run: Vec<String>,
    pub credentials: Vec<String>,
    pub timeout_ms: u64,
}

/// Execution backend chosen by a connector file (mutually exclusive).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorBackend {
    Http {
        origin: HttpOriginSpec,
        steps: BTreeMap<String, HttpOperationSteps>,
    },
    Program(ProgramSpec),
}

/// Single operation declared under `[operation.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationSpec {
    pub name: String,
    pub id: u8,
    pub resource_template: String,
    pub fields: BTreeMap<String, FieldType>,
    pub count: CountRule,
}

/// Fully validated connector specification pinned to its exact SHA-512 file digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorSpec {
    pub(crate) version: u64,
    pub(crate) name: String,
    pub(crate) file_digest: [u8; 64],
    pub(crate) operations: BTreeMap<String, OperationSpec>,
    pub(crate) backend: ConnectorBackend,
}

impl ConnectorSpec {
    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn file_digest(&self) -> &[u8; 64] {
        &self.file_digest
    }

    pub fn operations(&self) -> &BTreeMap<String, OperationSpec> {
        &self.operations
    }

    pub fn backend(&self) -> &ConnectorBackend {
        &self.backend
    }

    /// Parse and validate a connector file from exact raw TOML bytes.
    /// Read and parse a connector TOML file from disk with strict size bounds.
    pub fn parse_file(path: &std::path::Path) -> Result<Self, ConnectorError> {
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(ConnectorError::Schema(format!(
                "connector path '{}' must be a regular file (symlinks refused)",
                path.display()
            )));
        }
        if meta.len() as usize > MAX_CONNECTOR_FILE_BYTES {
            return Err(ConnectorError::Schema(format!(
                "connector file '{}' exceeds {} bytes",
                path.display(),
                MAX_CONNECTOR_FILE_BYTES
            )));
        }
        let raw = std::fs::read(path)?;
        Self::parse_bytes(&raw)
    }

    pub fn parse_bytes(raw: &[u8]) -> Result<Self, ConnectorError> {
        let root = parse_toml(raw)?;
        reject_unknown_keys(
            &root,
            &["version", "name", "operation", "http", "program"],
            "root",
        )?;
        let version = req_u64(&root, "version", "root")?;
        if version != 1 {
            return Err(schema_err("only connector format version = 1 is supported"));
        }
        let name = req_str(&root, "name", "root")?.to_owned();
        validate_connector_name(&name)?;
        let has_http = root.contains_key("http");
        let has_prog = root.contains_key("program");
        if has_http == has_prog {
            return Err(schema_err(
                "connector must declare exactly one of [http] or [program]",
            ));
        }
        let op_table = req_table(&root, "operation", "root")?;
        if op_table.is_empty() {
            return Err(schema_err(
                "connector must declare at least one [operation.<name>]",
            ));
        }
        let (operations, http_steps) = parse_operations(op_table, has_http)?;
        let backend = if has_http {
            let origin = parse_http_origin(req_table(&root, "http", "root")?)?;
            ConnectorBackend::Http {
                origin,
                steps: http_steps,
            }
        } else {
            ConnectorBackend::Program(parse_program(req_table(&root, "program", "root")?)?)
        };
        Ok(Self {
            version,
            name,
            file_digest: raw_sha512(raw),
            operations,
            backend,
        })
    }

    pub fn declared_credentials(&self) -> Vec<&str> {
        match &self.backend {
            ConnectorBackend::Http { origin, .. } => match (&origin.login, &origin.credential) {
                (Some(login), _) => login.credentials.iter().map(String::as_str).collect(),
                (None, Some(cred)) => vec![cred.name.as_str()],
                (None, None) => Vec::new(),
            },
            ConnectorBackend::Program(p) => p.credentials.iter().map(String::as_str).collect(),
        }
    }

    pub fn operation_by_id(&self, op_bit: u8) -> Option<&OperationSpec> {
        self.operations.values().find(|op| op.id == op_bit)
    }
}

type ParsedOperations = (
    BTreeMap<String, OperationSpec>,
    BTreeMap<String, HttpOperationSteps>,
);

fn parse_operations(
    op_table: &BTreeMap<String, TomlValue>,
    is_http: bool,
) -> Result<ParsedOperations, ConnectorError> {
    let mut ops = BTreeMap::new();
    let mut steps = BTreeMap::new();
    let mut used_ids = BTreeSet::new();
    for (op_name, val) in op_table {
        validate_ident(op_name, "operation name")?;
        let tbl = val
            .as_table()
            .ok_or_else(|| schema_err(&format!("operation.{op_name} must be a table")))?;
        let allowed: &[&str] = if is_http {
            &["id", "resource", "fields", "count", "check", "send", "find"]
        } else {
            &["id", "resource", "fields", "count"]
        };
        reject_unknown_keys(tbl, allowed, &format!("operation.{op_name}"))?;
        let op = parse_operation_header(op_name, tbl, &mut used_ids)?;
        if is_http {
            steps.insert(op_name.clone(), parse_http_op_steps(&op, tbl)?);
        }
        ops.insert(op_name.clone(), op);
    }
    Ok((ops, steps))
}

fn parse_operation_header(
    op_name: &str,
    tbl: &BTreeMap<String, TomlValue>,
    used_ids: &mut BTreeSet<u8>,
) -> Result<OperationSpec, ConnectorError> {
    let ctx = format!("operation.{op_name}");
    let id_u64 = req_u64(tbl, "id", &ctx)?;
    let id = u8::try_from(id_u64)
        .ok()
        .filter(|&n| n < 64)
        .ok_or_else(|| schema_err(&format!("{ctx}.id must be in 0..=63")))?;
    if !used_ids.insert(id) {
        return Err(schema_err(&format!("duplicate operation id {id}")));
    }
    let resource_template = req_str(tbl, "resource", &ctx)?.to_owned();
    if resource_template.is_empty() {
        return Err(schema_err(&format!("{ctx}.resource must be non-empty")));
    }
    let fields = parse_fields(req_table(tbl, "fields", &ctx)?, &ctx)?;
    validate_template_placeholders(&resource_template, &fields, false, &ctx)?;
    let count = parse_count_rule(req_table(tbl, "count", &ctx)?, &fields, &ctx)?;
    Ok(OperationSpec {
        name: op_name.to_owned(),
        id,
        resource_template,
        fields,
        count,
    })
}

fn parse_fields(
    tbl: &BTreeMap<String, TomlValue>,
    ctx: &str,
) -> Result<BTreeMap<String, FieldType>, ConnectorError> {
    let mut out = BTreeMap::new();
    for (fname, val) in tbl {
        validate_ident(fname, "field name")?;
        if fname == "key" {
            return Err(schema_err(&format!(
                "{ctx}.fields cannot use reserved name 'key'"
            )));
        }
        out.insert(fname.clone(), parse_field_type(val, ctx, fname)?);
    }
    Ok(out)
}

fn parse_field_type(val: &TomlValue, ctx: &str, fname: &str) -> Result<FieldType, ConnectorError> {
    match val {
        TomlValue::String(s) => match s.as_str() {
            "id" => Ok(FieldType::Id),
            "whole number" => Ok(FieldType::WholeNumber),
            other => parse_text_shorthand(other, ctx, fname),
        },
        TomlValue::Array(arr) => parse_choice_list(arr, ctx, fname),
        TomlValue::Table(t) => parse_field_type_table(t, ctx, fname),
        _ => Err(schema_err(&format!(
            "{ctx}.fields.{fname}: unsupported field type"
        ))),
    }
}

fn parse_text_shorthand(s: &str, ctx: &str, fname: &str) -> Result<FieldType, ConnectorError> {
    let inner = s
        .strip_prefix("text(")
        .and_then(|x| x.strip_suffix(')'))
        .ok_or_else(|| schema_err(&format!("{ctx}.fields.{fname}: unknown type '{s}'")))?;
    let max_bytes: usize = inner
        .parse()
        .ok()
        .filter(|&n| (1..=MAX_TEXT_FIELD_BYTES).contains(&n))
        .ok_or_else(|| {
            schema_err(&format!(
                "{ctx}.fields.{fname}: text max must be 1..={MAX_TEXT_FIELD_BYTES}"
            ))
        })?;
    Ok(FieldType::Text { max_bytes })
}

fn parse_field_type_table(
    t: &BTreeMap<String, TomlValue>,
    ctx: &str,
    fname: &str,
) -> Result<FieldType, ConnectorError> {
    let fctx = format!("{ctx}.fields.{fname}");
    if let Some(choices) = t.get("choices") {
        reject_unknown_keys(t, &["choices"], &fctx)?;
        let arr = choices
            .as_array()
            .ok_or_else(|| schema_err(&format!("{fctx}.choices must be array")))?;
        return parse_choice_list(arr, ctx, fname);
    }
    reject_unknown_keys(t, &["type", "max"], &fctx)?;
    if req_str(t, "type", &fctx)? != "text" {
        return Err(schema_err(&format!(
            "{fctx}: table field type must be 'text' or 'choices'"
        )));
    }
    let max_u64 = req_u64(t, "max", &fctx)?;
    let max_bytes = usize::try_from(max_u64)
        .ok()
        .filter(|&n| (1..=MAX_TEXT_FIELD_BYTES).contains(&n))
        .ok_or_else(|| schema_err(&format!("{fctx}.max must be 1..={MAX_TEXT_FIELD_BYTES}")))?;
    Ok(FieldType::Text { max_bytes })
}

fn parse_choice_list(
    arr: &[TomlValue],
    ctx: &str,
    fname: &str,
) -> Result<FieldType, ConnectorError> {
    if arr.is_empty() {
        return Err(schema_err(&format!(
            "{ctx}.fields.{fname}: choice list cannot be empty"
        )));
    }
    let mut choices = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    for item in arr {
        let s = item.as_str().filter(|v| !v.is_empty()).ok_or_else(|| {
            schema_err(&format!(
                "{ctx}.fields.{fname}: choices must be non-empty strings"
            ))
        })?;
        if !seen.insert(s) {
            return Err(schema_err(&format!(
                "{ctx}.fields.{fname}: duplicate choice '{s}'"
            )));
        }
        choices.push(s.to_owned());
    }
    Ok(FieldType::Choice(choices))
}

fn parse_count_rule(
    tbl: &BTreeMap<String, TomlValue>,
    fields: &BTreeMap<String, FieldType>,
    ctx: &str,
) -> Result<CountRule, ConnectorError> {
    let cctx = format!("{ctx}.count");
    reject_unknown_keys(tbl, &["field", "fixed", "unit"], &cctx)?;
    let unit = req_str(tbl, "unit", &cctx)?.to_owned();
    validate_unit_name(&unit)?;
    match (tbl.get("field"), tbl.get("fixed")) {
        (Some(fval), None) => {
            let fname = fval
                .as_str()
                .ok_or_else(|| schema_err(&format!("{cctx}.field must be string")))?;
            if fields.get(fname) != Some(&FieldType::WholeNumber) {
                return Err(schema_err(&format!(
                    "{cctx}.field '{fname}' must be a 'whole number' field"
                )));
            }
            Ok(CountRule::Field {
                field: fname.to_owned(),
                unit,
            })
        }
        (None, Some(nval)) => {
            let amount = nval
                .as_u64()
                .ok_or_else(|| schema_err(&format!("{cctx}.fixed must be integer")))?;
            if amount == 0 {
                return Err(ConnectorError::ZeroCost);
            }
            Ok(CountRule::Fixed { amount, unit })
        }
        _ => Err(schema_err(&format!(
            "{cctx} must specify exactly one of 'field' or 'fixed'"
        ))),
    }
}

fn parse_http_origin(tbl: &BTreeMap<String, TomlValue>) -> Result<HttpOriginSpec, ConnectorError> {
    reject_unknown_keys(
        tbl,
        &[
            "origin",
            "credential",
            "login",
            "timeout_ms",
            "max_reply_bytes",
        ],
        "http",
    )?;
    let origin = req_str(tbl, "origin", "http")?.to_owned();
    let (host, port) = parse_https_origin(&origin)?;
    let credential = match tbl.get("credential") {
        None => None,
        Some(v) => {
            Some(parse_http_credential(v.as_table().ok_or_else(|| {
                schema_err("http.credential must be a table")
            })?)?)
        }
    };
    let login = match tbl.get("login") {
        None => None,
        Some(_) if credential.is_some() => {
            return Err(schema_err(
                "http must declare only one of 'credential' or 'login'",
            ));
        }
        Some(_) => Some(parse_http_login(req_table(tbl, "login", "http")?)?),
    };
    let timeout_ms = match tbl.get("timeout_ms") {
        None => DEFAULT_TIMEOUT_MS,
        Some(v) => v
            .as_u64()
            .filter(|&ms| (100..=120_000).contains(&ms))
            .ok_or_else(|| schema_err("http.timeout_ms must be in 100..=120000"))?,
    };
    let max_reply_bytes = match tbl.get("max_reply_bytes") {
        None => MAX_REPLY_BYTES,
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| (256..=MAX_REPLY_BYTES).contains(&n))
            .ok_or_else(|| {
                schema_err(&format!(
                    "http.max_reply_bytes must be in 256..={MAX_REPLY_BYTES}"
                ))
            })?,
    };
    Ok(HttpOriginSpec {
        origin,
        host,
        port,
        credential,
        login,
        timeout_ms,
        max_reply_bytes,
    })
}

fn parse_http_credential(
    tbl: &BTreeMap<String, TomlValue>,
) -> Result<HttpCredentialSpec, ConnectorError> {
    reject_unknown_keys(tbl, &["name", "send"], "http.credential")?;
    let name = req_str(tbl, "name", "http.credential")?.to_owned();
    validate_ident(&name, "credential name")?;
    let send = req_str(tbl, "send", "http.credential")?;
    let placement = if send == "bearer" {
        HttpCredentialPlacement::Bearer
    } else if let Some(h) = send.strip_prefix("header:") {
        validate_header_name(h)?;
        HttpCredentialPlacement::Header(h.to_owned())
    } else {
        return Err(schema_err(
            "http.credential.send must be 'bearer' or 'header:<Name>'",
        ));
    };
    Ok(HttpCredentialSpec { name, placement })
}

fn parse_http_login(tbl: &BTreeMap<String, TomlValue>) -> Result<HttpLoginSpec, ConnectorError> {
    let ctx = "http.login";
    reject_unknown_keys(tbl, &["post", "credentials", "form"], ctx)?;
    let url = req_str(tbl, "post", ctx)?;
    let path_at = url
        .strip_prefix("https://")
        .and_then(|rest| rest.find('/'))
        .map(|i| i + "https://".len())
        .ok_or_else(|| schema_err("http.login.post must be 'https://host/path'"))?;
    let (origin, path) = url.split_at(path_at);
    let (host, port) = parse_https_origin(origin)?;
    if path
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'?' | b'#' | b'{' | b'}'))
    {
        return Err(schema_err(
            "http.login.post must be a fixed path without a query or placeholders",
        ));
    }
    let credentials = parse_credential_names(tbl.get("credentials"), "http.login.credentials")?;
    if credentials.is_empty() {
        return Err(schema_err("http.login.credentials cannot be empty"));
    }
    let names: BTreeMap<String, FieldType> = credentials
        .iter()
        .map(|name| (name.clone(), FieldType::Id))
        .collect();
    let form = parse_string_map(tbl.get("form"), &names, false, "http.login.form")?;
    for name in &credentials {
        let placeholder = format!("{{{name}}}");
        if !form.values().any(|v| v.contains(&placeholder)) {
            return Err(schema_err(&format!(
                "http.login.form never sends credential '{name}'"
            )));
        }
    }
    Ok(HttpLoginSpec {
        host,
        port,
        path: path.to_owned(),
        credentials,
        form,
    })
}

fn parse_https_origin(origin: &str) -> Result<(String, u16), ConnectorError> {
    let rest = origin
        .strip_prefix("https://")
        .ok_or_else(|| schema_err("http.origin must start with 'https://'"))?;
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
    {
        return Err(schema_err(
            "http.origin must be a bare 'https://host[:port]' origin without path or credentials",
        ));
    }
    let (host, port) = if let Some(bracketed) = rest.strip_prefix('[') {
        let (h, after) = bracketed
            .split_once(']')
            .ok_or_else(|| schema_err("malformed IPv6 origin"))?;
        let p = parse_optional_port(after)?;
        (h.to_owned(), p)
    } else if let Some((h, p_str)) = rest.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| schema_err("invalid origin port"))?;
        (h.to_owned(), p)
    } else {
        (rest.to_owned(), 443)
    };
    if host.is_empty() || host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(schema_err("invalid http.origin hostname"));
    }
    Ok((host, port))
}

fn parse_optional_port(after: &str) -> Result<u16, ConnectorError> {
    if after.is_empty() {
        return Ok(443);
    }
    after
        .strip_prefix(':')
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&n| n > 0)
        .ok_or_else(|| schema_err("invalid origin port"))
}

fn parse_http_op_steps(
    op: &OperationSpec,
    tbl: &BTreeMap<String, TomlValue>,
) -> Result<HttpOperationSteps, ConnectorError> {
    let ctx = format!("operation.{}", op.name);
    let check = match tbl.get("check") {
        None => None,
        Some(v) => Some(parse_http_check(
            v.as_table()
                .ok_or_else(|| schema_err(&format!("{ctx}.check must be a table")))?,
            &op.fields,
            &ctx,
        )?),
    };
    let mut send_fields = op.fields.clone();
    if let Some(ref c) = check {
        for var in c.capture.keys() {
            send_fields.insert(var.clone(), FieldType::Id);
        }
    }
    let send = parse_http_send(req_table(tbl, "send", &ctx)?, &send_fields, &ctx)?;
    let find = parse_http_find(req_table(tbl, "find", &ctx)?, &op.fields, &ctx)?;
    Ok(HttpOperationSteps { check, send, find })
}

fn parse_http_check(
    tbl: &BTreeMap<String, TomlValue>,
    fields: &BTreeMap<String, FieldType>,
    ctx: &str,
) -> Result<HttpCheckSpec, ConnectorError> {
    let cctx = format!("{ctx}.check");
    reject_unknown_keys(tbl, &["get", "require", "capture"], &cctx)?;
    let path = req_path_template(tbl, "get", &cctx, fields, false)?;
    let require = match tbl.get("require") {
        None => BTreeMap::new(),
        Some(v) => v
            .as_table()
            .ok_or_else(|| schema_err(&format!("{cctx}.require must be a table")))?
            .clone(),
    };
    let capture = parse_check_capture(tbl.get("capture"), fields, &cctx)?;
    if require.is_empty() && capture.is_empty() {
        return Err(schema_err(&format!(
            "{cctx} must specify at least one 'require' or 'capture' entry"
        )));
    }
    for val in require.values() {
        if let Some(s) = val.as_str() {
            validate_template_placeholders(s, fields, false, &cctx)?;
        }
    }
    Ok(HttpCheckSpec {
        path,
        require,
        capture,
    })
}

fn parse_check_capture(
    opt: Option<&TomlValue>,
    fields: &BTreeMap<String, FieldType>,
    cctx: &str,
) -> Result<BTreeMap<String, String>, ConnectorError> {
    let Some(val) = opt else {
        return Ok(BTreeMap::new());
    };
    let tbl = val
        .as_table()
        .ok_or_else(|| schema_err(&format!("{cctx}.capture must be a table")))?;
    let mut out = BTreeMap::new();
    for (var, path_val) in tbl {
        validate_ident(var, "capture variable name")?;
        if var == "key" || fields.contains_key(var) {
            return Err(schema_err(&format!(
                "{cctx}.capture variable '{var}' cannot shadow 'key' or an operation field"
            )));
        }
        let dot_path = path_val
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| schema_err(&format!("{cctx}.capture.{var} must be a non-empty path")))?;
        out.insert(var.clone(), dot_path.to_owned());
    }
    Ok(out)
}

fn parse_http_send(
    tbl: &BTreeMap<String, TomlValue>,
    fields: &BTreeMap<String, FieldType>,
    ctx: &str,
) -> Result<HttpSendSpec, ConnectorError> {
    let sctx = format!("{ctx}.send");
    reject_unknown_keys(
        tbl,
        &[
            "post",
            "put",
            "patch",
            "delete",
            "header",
            "form",
            "json",
            "no_effect_status",
            "require",
            "no_effect_reply",
        ],
        &sctx,
    )?;
    let (method, path) = extract_send_method_path(tbl, fields, &sctx)?;
    let headers = parse_string_map(tbl.get("header"), fields, true, &format!("{sctx}.header"))?;
    for hname in headers.keys() {
        validate_header_name(hname)?;
    }
    let body = parse_send_body(tbl, fields, &sctx)?;
    let no_effect_status = parse_status_list(tbl.get("no_effect_status"), &sctx)?;
    let require = parse_reply_require(tbl.get("require"), fields, &sctx)?;
    let no_effect_reply = parse_no_effect_reply(tbl.get("no_effect_reply"), &sctx)?;
    if require.is_empty() && !no_effect_reply.is_empty() {
        return Err(schema_err(&format!(
            "{sctx}.no_effect_reply needs 'require', which states what success looks like"
        )));
    }
    Ok(HttpSendSpec {
        method,
        path,
        headers,
        body,
        no_effect_status,
        require,
        no_effect_reply,
    })
}

fn parse_reply_require(
    opt: Option<&TomlValue>,
    fields: &BTreeMap<String, FieldType>,
    sctx: &str,
) -> Result<BTreeMap<String, TomlValue>, ConnectorError> {
    let Some(val) = opt else {
        return Ok(BTreeMap::new());
    };
    let ctx = format!("{sctx}.require");
    let tbl = val
        .as_table()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| schema_err(&format!("{ctx} must be a table with at least one entry")))?;
    validate_toml_placeholders(tbl, fields, true, &ctx)?;
    Ok(tbl.clone())
}

fn parse_no_effect_reply(
    opt: Option<&TomlValue>,
    sctx: &str,
) -> Result<BTreeMap<String, Vec<String>>, ConnectorError> {
    let Some(val) = opt else {
        return Ok(BTreeMap::new());
    };
    let ctx = format!("{sctx}.no_effect_reply");
    let tbl = val
        .as_table()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| schema_err(&format!("{ctx} must be a table with at least one entry")))?;
    let mut out = BTreeMap::new();
    for (dot_path, listed) in tbl {
        let values: Option<Vec<String>> = listed.as_array().and_then(|items| {
            items
                .iter()
                .map(|i| i.as_str().filter(|s| !s.is_empty()).map(str::to_owned))
                .collect()
        });
        let values = values.filter(|v| !v.is_empty()).ok_or_else(|| {
            schema_err(&format!("{ctx}.{dot_path} must list one or more strings"))
        })?;
        out.insert(dot_path.clone(), values);
    }
    Ok(out)
}

fn extract_send_method_path(
    tbl: &BTreeMap<String, TomlValue>,
    fields: &BTreeMap<String, FieldType>,
    sctx: &str,
) -> Result<(HttpMethod, String), ConnectorError> {
    let candidates = [
        ("post", HttpMethod::Post),
        ("put", HttpMethod::Put),
        ("patch", HttpMethod::Patch),
        ("delete", HttpMethod::Delete),
    ];
    let mut found = None;
    for (k, m) in candidates {
        if tbl.contains_key(k) {
            if found.is_some() {
                return Err(schema_err(&format!(
                    "{sctx} must specify only one HTTP method"
                )));
            }
            found = Some((m, req_path_template(tbl, k, sctx, fields, true)?));
        }
    }
    found.ok_or_else(|| schema_err(&format!("{sctx} must specify one of post/put/patch/delete")))
}

fn parse_send_body(
    tbl: &BTreeMap<String, TomlValue>,
    fields: &BTreeMap<String, FieldType>,
    sctx: &str,
) -> Result<HttpSendBody, ConnectorError> {
    match (tbl.get("form"), tbl.get("json")) {
        (Some(_), Some(_)) => Err(schema_err(&format!(
            "{sctx} cannot specify both form and json"
        ))),
        (Some(f), None) => Ok(HttpSendBody::Form(parse_string_map(
            Some(f),
            fields,
            true,
            &format!("{sctx}.form"),
        )?)),
        (None, Some(j)) => {
            let map = j
                .as_table()
                .ok_or_else(|| schema_err(&format!("{sctx}.json must be a table")))?;
            validate_toml_placeholders(map, fields, true, &format!("{sctx}.json"))?;
            Ok(HttpSendBody::Json(map.clone()))
        }
        (None, None) => Ok(HttpSendBody::Empty),
    }
}

fn parse_http_find(
    tbl: &BTreeMap<String, TomlValue>,
    fields: &BTreeMap<String, FieldType>,
    ctx: &str,
) -> Result<HttpFindSpec, ConnectorError> {
    let fctx = format!("{ctx}.find");
    reject_unknown_keys(tbl, &["get", "in", "match"], &fctx)?;
    let path = req_path_template(tbl, "get", &fctx, fields, true)?;
    let list_path = match tbl.get("in") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| schema_err(&format!("{fctx}.in must be a non-empty string")))?
                .to_owned(),
        ),
    };
    let match_rules = req_table(tbl, "match", &fctx)?.clone();
    if match_rules.is_empty() {
        return Err(schema_err(&format!("{fctx}.match cannot be empty")));
    }
    validate_toml_placeholders(&match_rules, fields, true, &format!("{fctx}.match"))?;
    let binds_key = match_rules
        .values()
        .any(|v| v.as_str().is_some_and(|s| s.contains("{key}")));
    if !binds_key {
        return Err(schema_err(&format!(
            "{fctx}.match must match {{key}} against the service response"
        )));
    }
    Ok(HttpFindSpec {
        path,
        list_path,
        match_rules,
    })
}

fn parse_program(tbl: &BTreeMap<String, TomlValue>) -> Result<ProgramSpec, ConnectorError> {
    reject_unknown_keys(tbl, &["run", "credentials", "timeout_ms"], "program")?;
    let run_arr = tbl
        .get("run")
        .and_then(TomlValue::as_array)
        .ok_or_else(|| schema_err("program.run must be a non-empty string array"))?;
    if run_arr.is_empty() {
        return Err(schema_err("program.run cannot be empty"));
    }
    let mut run = Vec::with_capacity(run_arr.len());
    for item in run_arr {
        let s = item
            .as_str()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| schema_err("program.run items must be non-empty strings"))?;
        run.push(s.to_owned());
    }
    let credentials = parse_credential_names(tbl.get("credentials"), "program.credentials")?;
    let timeout_ms = match tbl.get("timeout_ms") {
        None => DEFAULT_TIMEOUT_MS,
        Some(v) => v
            .as_u64()
            .filter(|&ms| (100..=120_000).contains(&ms))
            .ok_or_else(|| schema_err("program.timeout_ms must be in 100..=120000"))?,
    };
    Ok(ProgramSpec {
        run,
        credentials,
        timeout_ms,
    })
}

fn parse_credential_names(
    opt: Option<&TomlValue>,
    ctx: &str,
) -> Result<Vec<String>, ConnectorError> {
    let Some(val) = opt else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| schema_err(&format!("{ctx} must be string array")))?;
    let mut out: Vec<String> = Vec::with_capacity(arr.len());
    for item in arr {
        let name = item
            .as_str()
            .ok_or_else(|| schema_err(&format!("{ctx} items must be strings")))?;
        validate_ident(name, "credential name")?;
        if out.iter().any(|seen| seen == name) {
            return Err(schema_err(&format!(
                "duplicate credential '{name}' in {ctx}"
            )));
        }
        out.push(name.to_owned());
    }
    Ok(out)
}

fn parse_status_list(opt: Option<&TomlValue>, ctx: &str) -> Result<Vec<u16>, ConnectorError> {
    let Some(val) = opt else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| schema_err(&format!("{ctx}.no_effect_status must be array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let code = item
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|&c| (400..=599).contains(&c))
            .ok_or_else(|| {
                schema_err(&format!("{ctx}.no_effect_status entries must be 400..=599"))
            })?;
        out.push(code);
    }
    Ok(out)
}

fn parse_string_map(
    opt: Option<&TomlValue>,
    fields: &BTreeMap<String, FieldType>,
    allow_key: bool,
    ctx: &str,
) -> Result<BTreeMap<String, String>, ConnectorError> {
    let Some(val) = opt else {
        return Ok(BTreeMap::new());
    };
    let tbl = val
        .as_table()
        .ok_or_else(|| schema_err(&format!("{ctx} must be a table")))?;
    let mut out = BTreeMap::new();
    for (k, v) in tbl {
        let s = v
            .as_str()
            .ok_or_else(|| schema_err(&format!("{ctx}.{k} must be a string")))?;
        validate_template_placeholders(s, fields, allow_key, ctx)?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn validate_toml_placeholders(
    map: &BTreeMap<String, TomlValue>,
    fields: &BTreeMap<String, FieldType>,
    allow_key: bool,
    ctx: &str,
) -> Result<(), ConnectorError> {
    for val in map.values() {
        match val {
            TomlValue::String(s) => validate_template_placeholders(s, fields, allow_key, ctx)?,
            TomlValue::Table(sub) => validate_toml_placeholders(sub, fields, allow_key, ctx)?,
            TomlValue::Integer(_) | TomlValue::Bool(_) => {}
            TomlValue::Array(_) => {
                return Err(schema_err(&format!(
                    "{ctx}: arrays unsupported in template map"
                )));
            }
        }
    }
    Ok(())
}

fn req_path_template(
    tbl: &BTreeMap<String, TomlValue>,
    key: &str,
    ctx: &str,
    fields: &BTreeMap<String, FieldType>,
    allow_key: bool,
) -> Result<String, ConnectorError> {
    let path = req_str(tbl, key, ctx)?;
    if !path.starts_with('/')
        || path.contains("://")
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(schema_err(&format!(
            "{ctx}.{key} must be a relative '/...' path"
        )));
    }
    validate_template_placeholders(path, fields, allow_key, ctx)?;
    Ok(path.to_owned())
}

pub(crate) fn validate_template_placeholders(
    template: &str,
    fields: &BTreeMap<String, FieldType>,
    allow_key: bool,
    ctx: &str,
) -> Result<(), ConnectorError> {
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let close = template[i + 1..].find('}').ok_or_else(|| {
                schema_err(&format!("{ctx}: unclosed placeholder in '{template}'"))
            })?;
            let name = &template[i + 1..i + 1 + close];
            if name.is_empty() || name.contains('{') {
                return Err(schema_err(&format!(
                    "{ctx}: malformed placeholder in '{template}'"
                )));
            }
            let valid = (allow_key && name == "key") || fields.contains_key(name);
            if !valid {
                return Err(schema_err(&format!(
                    "{ctx}: unknown placeholder '{{{name}}}'"
                )));
            }
            i += close + 2;
        } else if bytes[i] == b'}' {
            return Err(schema_err(&format!("{ctx}: stray '}}' in '{template}'")));
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn reject_unknown_keys(
    tbl: &BTreeMap<String, TomlValue>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), ConnectorError> {
    for key in tbl.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(schema_err(&format!("{ctx}: unknown key '{key}'")));
        }
    }
    Ok(())
}

fn req_str<'a>(
    tbl: &'a BTreeMap<String, TomlValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a str, ConnectorError> {
    tbl.get(key)
        .and_then(TomlValue::as_str)
        .ok_or_else(|| schema_err(&format!("{ctx}: missing or non-string key '{key}'")))
}

fn req_u64(tbl: &BTreeMap<String, TomlValue>, key: &str, ctx: &str) -> Result<u64, ConnectorError> {
    tbl.get(key)
        .and_then(TomlValue::as_u64)
        .ok_or_else(|| schema_err(&format!("{ctx}: missing or non-integer key '{key}'")))
}

fn req_table<'a>(
    tbl: &'a BTreeMap<String, TomlValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a BTreeMap<String, TomlValue>, ConnectorError> {
    tbl.get(key)
        .and_then(TomlValue::as_table)
        .ok_or_else(|| schema_err(&format!("{ctx}: missing or non-table key '{key}'")))
}

fn validate_connector_name(name: &str) -> Result<(), ConnectorError> {
    if name.is_empty()
        || name.len() > 48
        || !name.as_bytes()[0].is_ascii_lowercase() && !name.as_bytes()[0].is_ascii_digit()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(schema_err(
            "connector name must match [a-z0-9][a-z0-9_-]{0,47}",
        ));
    }
    Ok(())
}

fn validate_ident(name: &str, label: &str) -> Result<(), ConnectorError> {
    if name.is_empty()
        || name.len() > 48
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(schema_err(&format!("invalid {label} '{name}'")));
    }
    Ok(())
}

fn validate_unit_name(unit: &str) -> Result<(), ConnectorError> {
    if unit.is_empty()
        || unit.len() > 32
        || !unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(schema_err(&format!("invalid unit name '{unit}'")));
    }
    Ok(())
}

fn validate_header_name(name: &str) -> Result<(), ConnectorError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(schema_err(&format!("invalid HTTP header name '{name}'")));
    }
    Ok(())
}

fn schema_err(msg: &str) -> ConnectorError {
    ConnectorError::Schema(msg.to_owned())
}
