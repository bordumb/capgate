//! Strict UTF-8 JSON-RPC 2.0 MCP parser and typed tool classifier (Spec 0001 §4.D.1).
//!
//! Parses JSON directly without `serde_json::Value` so duplicate object keys are rejected
//! at every depth, nesting is strictly bounded to 16, and exact integer bounds (`<= 2^53 - 1`)
//! are enforced before any allocation.

use capgate_protocol::{
    CallOperation, CanonicalName, MatchMode, ProtocolError, ResourceScope, SuiteId, TypedToolCall,
};
use std::collections::BTreeSet;

/// Domain-blind external MCP tool provider registered on an `McpSession` or `MultiplexedMcpSession`.
pub trait McpToolProvider: Send + Sync {
    /// JSON tool descriptor objects (`{"name":...,"inputSchema":...}`) appended to `tools/list`.
    /// When `multiplexed` is true, each schema requires `"principal":{"type":"string"}`.
    fn tool_list_json_entries(&self, multiplexed: bool) -> Vec<String>;

    /// Parse a dynamic tool call into a canonical `TypedToolCall` for signing under `suite`.
    fn classify_call(
        &self,
        suite: SuiteId,
        name: &str,
        args: &[(String, JsonValue)],
    ) -> Result<TypedToolCall, JsonError>;
}

/// Callback used internally by `McpSession` / `MultiplexedMcpSession` to classify dynamic tools.
pub(crate) type DynamicToolClassifier<'a> = &'a dyn Fn(
    &str,
    &[(String, JsonValue)],
    Option<&CanonicalName>,
) -> Result<TypedToolCall, JsonError>;

pub const MAX_MCP_MESSAGE_BYTES: usize = 524_288;
pub const MAX_JSON_DEPTH: usize = 16;
pub const MAX_JSON_ID_BYTES: usize = 128;
pub const MAX_SAFE_INT: u64 = (1u64 << 53) - 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    TooLarge,
    InvalidUtf8,
    NestingTooDeep,
    DuplicateKey(String),
    InvalidSyntax(&'static str),
    InvalidNumber(&'static str),
    InvalidEscape,
    TrailingData,
    Protocol(ProtocolError),
    UnsupportedMethod(String),
    InvalidParams(String),
    InvalidRequest(&'static str),
}

impl From<ProtocolError> for JsonError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

impl core::fmt::Display for JsonError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooLarge => write!(f, "MCP message exceeds 524288 bytes"),
            Self::InvalidUtf8 => write!(f, "MCP message is not valid UTF-8"),
            Self::NestingTooDeep => write!(f, "JSON nesting exceeds limit of 16"),
            Self::DuplicateKey(k) => write!(f, "duplicate JSON object key: {k}"),
            Self::InvalidSyntax(m) => write!(f, "invalid JSON syntax: {m}"),
            Self::InvalidNumber(m) => write!(f, "invalid JSON number: {m}"),
            Self::InvalidEscape => write!(f, "invalid JSON string escape"),
            Self::TrailingData => write!(f, "trailing data after JSON value"),
            Self::Protocol(e) => write!(f, "protocol error: {e}"),
            Self::UnsupportedMethod(m) => write!(f, "unsupported MCP method: {m}"),
            Self::InvalidParams(m) => write!(f, "invalid MCP params: {m}"),
            Self::InvalidRequest(m) => write!(f, "invalid MCP request: {m}"),
        }
    }
}

impl std::error::Error for JsonError {}

/// Strict JSON value tree preserving exact integer representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    UInt(u64),
    /// Valid RFC 8259 JSON number outside the restricted safe unsigned integer domain
    /// (e.g. negative, fractional, exponent, or `> 2^53 - 1`). Parsed so envelopes keep their `id`.
    RejectedNumber,
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.src.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn next(&mut self) -> Result<u8, JsonError> {
        let b = self
            .peek()
            .ok_or(JsonError::InvalidSyntax("unexpected EOF"))?;
        self.pos += 1;
        Ok(b)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or(JsonError::InvalidSyntax("expected value"))?;
        match b {
            b'{' => {
                if depth >= MAX_JSON_DEPTH {
                    return Err(JsonError::NestingTooDeep);
                }
                self.parse_object(depth + 1)
            }
            b'[' => {
                if depth >= MAX_JSON_DEPTH {
                    return Err(JsonError::NestingTooDeep);
                }
                self.parse_array(depth + 1)
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'0'..=b'9' | b'-' => self.parse_number(),
            _ => Err(JsonError::InvalidSyntax("unexpected character")),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JsonError::InvalidSyntax("invalid literal"))
        }
    }

    /// Strict RFC 8259 number grammar. Malformed syntax (`01`, `1.`, `-`, `1e`) yields
    /// `InvalidSyntax` (-32700), while valid JSON negatives/floats/exponents/`> 2^53-1` yield
    /// `JsonValue::RejectedNumber` so callers can emit `-32602` / `-32600` with the request `id`.
    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        let mut restricted = false;
        if self.peek() == Some(b'-') {
            restricted = true;
            self.pos += 1;
        }
        let first = self
            .peek()
            .ok_or(JsonError::InvalidSyntax("invalid number"))?;
        match first {
            b'0' => {
                self.pos += 1;
                if let Some(d) = self.peek()
                    && d.is_ascii_digit()
                {
                    return Err(JsonError::InvalidSyntax("leading zero in JSON number"));
                }
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while let Some(d) = self.peek() {
                    if d.is_ascii_digit() {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
            }
            _ => return Err(JsonError::InvalidSyntax("expected digit in number")),
        }
        if self.peek() == Some(b'.') {
            restricted = true;
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(JsonError::InvalidSyntax(
                    "expected digit after decimal point",
                ));
            }
            while let Some(d) = self.peek() {
                if d.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            restricted = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(JsonError::InvalidSyntax("expected digit in exponent"));
            }
            while let Some(d) = self.peek() {
                if d.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if restricted {
            return Ok(JsonValue::RejectedNumber);
        }
        let s =
            core::str::from_utf8(&self.src[start..self.pos]).map_err(|_| JsonError::InvalidUtf8)?;
        let Ok(n) = s.parse::<u64>() else {
            return Ok(JsonValue::RejectedNumber);
        };
        if n > MAX_SAFE_INT {
            return Ok(JsonValue::RejectedNumber);
        }
        Ok(JsonValue::UInt(n))
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        if self.next()? != b'"' {
            return Err(JsonError::InvalidSyntax("expected quote"));
        }
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(JsonError::InvalidSyntax("unescaped control character"));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.next()?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.src[self.pos..].starts_with(b"\\u") {
                                return Err(JsonError::InvalidEscape);
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(JsonError::InvalidEscape);
                            }
                            let cp = 0x10000
                                + (((code - 0xD800) as u32) << 10)
                                + ((low - 0xDC00) as u32);
                            let ch = char::from_u32(cp).ok_or(JsonError::InvalidEscape)?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(JsonError::InvalidEscape);
                        } else {
                            let ch = char::from_u32(code as u32).ok_or(JsonError::InvalidEscape)?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(JsonError::InvalidEscape),
                }
            } else {
                // `parse_strict_json` already validated `self.src` as UTF-8 once up front.
                let width = utf8_char_width(b);
                let end = self
                    .pos
                    .checked_add(width)
                    .ok_or(JsonError::InvalidSyntax("EOF"))?;
                let ch_bytes = self.src.get(self.pos..end).ok_or(JsonError::InvalidUtf8)?;
                let ch_str = core::str::from_utf8(ch_bytes).map_err(|_| JsonError::InvalidUtf8)?;
                out.push_str(ch_str);
                self.pos = end;
            }
        }
        Err(JsonError::InvalidSyntax("unterminated string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let mut val = 0u16;
        for _ in 0..4 {
            let b = self.next()?;
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(JsonError::InvalidEscape),
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.next()?; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b']' => return Ok(JsonValue::Array(items)),
                _ => return Err(JsonError::InvalidSyntax("expected ',' or ']'")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.next()?; // '{'
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError::InvalidSyntax("expected object key string"));
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(JsonError::DuplicateKey(key));
            }
            self.skip_ws();
            if self.next()? != b':' {
                return Err(JsonError::InvalidSyntax("expected ':' after key"));
            }
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b'}' => return Ok(JsonValue::Object(entries)),
                _ => return Err(JsonError::InvalidSyntax("expected ',' or '}'")),
            }
        }
    }
}

/// Strictly parse one UTF-8 JSON value with duplicate-key rejection and depth limit 16.
pub fn parse_strict_json(raw: &[u8]) -> Result<JsonValue, JsonError> {
    if raw.len() > MAX_MCP_MESSAGE_BYTES {
        return Err(JsonError::TooLarge);
    }
    if core::str::from_utf8(raw).is_err() {
        return Err(JsonError::InvalidUtf8);
    }
    let mut parser = Parser::new(raw);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.src.len() {
        return Err(JsonError::TrailingData);
    }
    Ok(val)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcId {
    Str(String),
    Int(u64),
}

/// Validated MCP JSON-RPC 2.0 request/notification variants allowed in v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpMessage {
    Initialize { id: RpcId },
    InitializedNotification,
    Ping { id: RpcId },
    ToolsList { id: RpcId },
    ToolsCall { id: RpcId, call: TypedToolCall },
    IgnoredNotification,
}

/// Validated MCP JSON-RPC 2.0 request/notification variants for multi-principal multiplexed sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultiplexedMcpMessage {
    Initialize {
        id: RpcId,
    },
    InitializedNotification,
    Ping {
        id: RpcId,
    },
    ToolsList {
        id: RpcId,
    },
    ToolsCall {
        id: RpcId,
        principal: CanonicalName,
        call: TypedToolCall,
    },
    IgnoredNotification,
}

fn parse_rpc_id(v: &JsonValue) -> Result<RpcId, JsonError> {
    match v {
        JsonValue::String(s) if !s.is_empty() && s.len() <= MAX_JSON_ID_BYTES => {
            Ok(RpcId::Str(s.clone()))
        }
        JsonValue::UInt(n) if *n <= MAX_SAFE_INT => Ok(RpcId::Int(*n)),
        _ => Err(JsonError::InvalidRequest("invalid JSON-RPC id")),
    }
}

fn find_field<'a>(obj: &'a [(String, JsonValue)], name: &str) -> Option<&'a JsonValue> {
    obj.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

/// Classify a single newline-delimited MCP JSON-RPC 2.0 message.
pub fn classify_mcp_message(raw: &[u8]) -> Result<McpMessage, JsonError> {
    classify_mcp_message_with_id(raw).map_err(|(_, e)| e)
}

/// Classify a single newline-delimited MCP JSON-RPC 2.0 message, preserving any valid request
/// `id` on error so callers can emit standards-compliant JSON-RPC `-32600` / `-32601` replies.
pub fn classify_mcp_message_with_id(raw: &[u8]) -> Result<McpMessage, (Option<RpcId>, JsonError)> {
    classify_mcp_message_with_dynamic(raw, None)
}

pub(crate) fn classify_mcp_message_with_dynamic(
    raw: &[u8],
    dynamic: Option<DynamicToolClassifier<'_>>,
) -> Result<McpMessage, (Option<RpcId>, JsonError)> {
    match classify_mcp_inner(raw, false, dynamic)? {
        MultiplexedMcpMessage::Initialize { id } => Ok(McpMessage::Initialize { id }),
        MultiplexedMcpMessage::InitializedNotification => Ok(McpMessage::InitializedNotification),
        MultiplexedMcpMessage::Ping { id } => Ok(McpMessage::Ping { id }),
        MultiplexedMcpMessage::ToolsList { id } => Ok(McpMessage::ToolsList { id }),
        MultiplexedMcpMessage::ToolsCall { id, call, .. } => Ok(McpMessage::ToolsCall { id, call }),
        MultiplexedMcpMessage::IgnoredNotification => Ok(McpMessage::IgnoredNotification),
    }
}

/// Classify a newline-delimited MCP JSON-RPC 2.0 message for a multi-principal multiplexed
/// session, requiring an explicit canonical `"principal"` routing field on `tools/call`.
pub fn classify_multiplexed_mcp_message_with_id(
    raw: &[u8],
) -> Result<MultiplexedMcpMessage, (Option<RpcId>, JsonError)> {
    classify_mcp_inner(raw, true, None)
}

pub(crate) fn classify_multiplexed_mcp_message_with_dynamic(
    raw: &[u8],
    dynamic: Option<DynamicToolClassifier<'_>>,
) -> Result<MultiplexedMcpMessage, (Option<RpcId>, JsonError)> {
    classify_mcp_inner(raw, true, dynamic)
}

fn classify_mcp_inner(
    raw: &[u8],
    multiplexed: bool,
    dynamic: Option<DynamicToolClassifier<'_>>,
) -> Result<MultiplexedMcpMessage, (Option<RpcId>, JsonError)> {
    let val = parse_strict_json(raw).map_err(|e| (None, e))?;
    let obj = val.as_object().ok_or((
        None,
        JsonError::InvalidRequest("batches and non-objects rejected"),
    ))?;

    let valid_id = find_field(obj, "id").and_then(|v| parse_rpc_id(v).ok());

    let jsonrpc = find_field(obj, "jsonrpc")
        .and_then(JsonValue::as_str)
        .ok_or((
            valid_id.clone(),
            JsonError::InvalidRequest("missing jsonrpc field"),
        ))?;
    if jsonrpc != "2.0" {
        return Err((valid_id, JsonError::InvalidRequest("jsonrpc must be '2.0'")));
    }

    let method = find_field(obj, "method")
        .and_then(JsonValue::as_str)
        .ok_or((
            valid_id.clone(),
            JsonError::InvalidRequest("missing method field"),
        ))?;

    let id_opt = find_field(obj, "id");
    let params_opt = find_field(obj, "params");

    // Reject extra top-level keys outside {jsonrpc, id, method, params}.
    for (k, _) in obj {
        if !matches!(k.as_str(), "jsonrpc" | "id" | "method" | "params") {
            return Err((
                valid_id,
                JsonError::InvalidRequest("unexpected top-level field"),
            ));
        }
    }

    match id_opt {
        None => {
            if method == "notifications/initialized" {
                // Per JSON-RPC 2.0 §4.1, drop malformed notifications silently without replying or advancing state.
                if let Some(p) = params_opt {
                    let Some(po) = p.as_object() else {
                        return Ok(MultiplexedMcpMessage::IgnoredNotification);
                    };
                    if !po.is_empty() {
                        return Ok(MultiplexedMcpMessage::IgnoredNotification);
                    }
                }
                Ok(MultiplexedMcpMessage::InitializedNotification)
            } else {
                Ok(MultiplexedMcpMessage::IgnoredNotification)
            }
        }
        Some(id_val) => {
            let id = parse_rpc_id(id_val).map_err(|e| (None, e))?;
            match method {
                "initialize" => {
                    let p = params_opt.and_then(JsonValue::as_object).ok_or((
                        Some(id.clone()),
                        JsonError::InvalidRequest("initialize requires params object"),
                    ))?;
                    validate_initialize_params(p).map_err(|e| (Some(id.clone()), e))?;
                    Ok(MultiplexedMcpMessage::Initialize { id })
                }
                "ping" => {
                    if let Some(p) = params_opt {
                        let po = p.as_object().ok_or((
                            Some(id.clone()),
                            JsonError::InvalidParams("ping params must be object".into()),
                        ))?;
                        if !po.is_empty() {
                            return Err((
                                Some(id.clone()),
                                JsonError::InvalidParams("ping params must be empty".into()),
                            ));
                        }
                    }
                    Ok(MultiplexedMcpMessage::Ping { id })
                }
                "tools/list" => {
                    if let Some(p) = params_opt {
                        let po = p.as_object().ok_or((
                            Some(id.clone()),
                            JsonError::InvalidParams("tools/list params must be object".into()),
                        ))?;
                        validate_tool_metadata(po, false).map_err(|e| (Some(id.clone()), e))?;
                    }
                    Ok(MultiplexedMcpMessage::ToolsList { id })
                }
                "tools/call" => classify_tools_call_params(id, params_opt, multiplexed, dynamic),
                other => Err((Some(id), JsonError::UnsupportedMethod(other.to_string()))),
            }
        }
    }
}

fn classify_tools_call_params(
    id: RpcId,
    params_opt: Option<&JsonValue>,
    multiplexed: bool,
    dynamic: Option<DynamicToolClassifier<'_>>,
) -> Result<MultiplexedMcpMessage, (Option<RpcId>, JsonError)> {
    let params = params_opt.and_then(JsonValue::as_object).ok_or((
        Some(id.clone()),
        JsonError::InvalidParams("tools/call requires params object".into()),
    ))?;
    validate_tool_metadata(params, true).map_err(|e| (Some(id.clone()), e))?;
    let tool_name = find_field(params, "name")
        .and_then(JsonValue::as_str)
        .ok_or((
            Some(id.clone()),
            JsonError::InvalidParams("missing string name".into()),
        ))?;
    let args = find_field(params, "arguments")
        .and_then(JsonValue::as_object)
        .ok_or((
            Some(id.clone()),
            JsonError::InvalidParams("missing arguments object".into()),
        ))?;
    let (principal, call) = if let Some(op) = CallOperation::from_tool_name(tool_name) {
        if multiplexed {
            classify_multiplexed_tool_args(op, args)
                .map_err(|e| (Some(id.clone()), JsonError::InvalidParams(e.to_string())))?
        } else {
            let call = classify_tool_args(op, args)
                .map_err(|e| (Some(id.clone()), JsonError::InvalidParams(e.to_string())))?;
            let default_name = CanonicalName::parse("default")
                .map_err(|e| (Some(id.clone()), JsonError::Protocol(e)))?;
            (default_name, call)
        }
    } else if let Some(classify_dyn) = dynamic {
        classify_dynamic_tool_args(tool_name, args, multiplexed, classify_dyn)
            .map_err(|e| (Some(id.clone()), e))?
    } else {
        return Err((
            Some(id),
            JsonError::InvalidParams(format!("unknown tool: {tool_name}")),
        ));
    };
    Ok(MultiplexedMcpMessage::ToolsCall {
        id,
        principal,
        call,
    })
}

fn classify_dynamic_tool_args(
    tool_name: &str,
    args: &[(String, JsonValue)],
    multiplexed: bool,
    classify_dyn: DynamicToolClassifier<'_>,
) -> Result<(CanonicalName, TypedToolCall), JsonError> {
    if !multiplexed {
        let call = classify_dyn(tool_name, args, None)?;
        return Ok((CanonicalName::parse("default")?, call));
    }
    let pname = find_field(args, "principal")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| JsonError::InvalidParams("missing string principal".into()))?;
    let principal = CanonicalName::parse(pname)
        .map_err(|e| JsonError::InvalidParams(format!("invalid principal: {e}")))?;
    let rest: Vec<(String, JsonValue)> = args
        .iter()
        .filter(|(k, _)| k != "principal")
        .cloned()
        .collect();
    let call = classify_dyn(tool_name, &rest, Some(&principal))?;
    Ok((principal, call))
}

fn contains_rejected_number(v: &JsonValue) -> bool {
    match v {
        JsonValue::RejectedNumber => true,
        JsonValue::Array(items) => items.iter().any(contains_rejected_number),
        JsonValue::Object(entries) => entries.iter().any(|(_, val)| contains_rejected_number(val)),
        _ => false,
    }
}

fn bounded_metadata_string(value: &JsonValue) -> bool {
    value
        .as_str()
        .is_some_and(|s| !s.is_empty() && s.len() <= MAX_JSON_ID_BYTES)
}

// Model-initiated Codex calls carry a diagnostic object absent from direct RPCs.
// Only accept the observed scalar fields. No client claims influence policy.
fn valid_turn_metadata(value: &JsonValue) -> bool {
    value.as_object().is_some_and(|fields| {
        fields.iter().all(|(name, value)| match name.as_str() {
            "session_id" | "thread_id" | "turn_id" | "model" | "reasoning_effort"
            | "thread_source" | "turn_trigger" | "sandbox" | "sandbox_mode" | "codex_version" => {
                bounded_metadata_string(value)
            }
            "auto_review_enabled"
            | "node_repl_auto_review_required"
            | "node_repl_disabled"
            | "user_input_requested_during_turn" => {
                matches!(value, JsonValue::Bool(_))
            }
            "turn_started_at_unix_ms" => matches!(value, JsonValue::UInt(_)),
            _ => false,
        })
    })
}

// Transport metadata is consumed here. It never reaches TypedToolCall or selects a key.
fn validate_tool_metadata(params: &[(String, JsonValue)], call: bool) -> Result<(), JsonError> {
    for (key, value) in params {
        if call && matches!(key.as_str(), "name" | "arguments") {
            continue;
        }
        let Some(fields) = value.as_object().filter(|_| key == "_meta") else {
            return Err(JsonError::InvalidParams("unexpected tool parameter".into()));
        };
        for (name, value) in fields {
            let valid = match name.as_str() {
                "progressToken" => parse_rpc_id(value).is_ok(),
                "threadId"
                | "sessionId"
                | "windowId"
                | "itemId"
                | "callId"
                | "claudecode/toolUseId"
                    if call =>
                {
                    bounded_metadata_string(value)
                }
                "x-codex-turn-metadata" if call => valid_turn_metadata(value),
                _ => false,
            };
            if !valid {
                return Err(JsonError::InvalidParams("unsupported tool metadata".into()));
            }
        }
    }
    Ok(())
}

fn validate_initialize_params(p: &[(String, JsonValue)]) -> Result<(), JsonError> {
    if p.len() != 3 {
        return Err(JsonError::InvalidRequest(
            "initialize params must contain exactly protocolVersion, capabilities, and clientInfo",
        ));
    }
    let proto = find_field(p, "protocolVersion")
        .and_then(JsonValue::as_str)
        .ok_or(JsonError::InvalidRequest(
            "initialize protocolVersion must be string",
        ))?;
    // Newer clients can negotiate down to the implemented 2025-03-26 subset.
    if !matches!(proto, "2025-03-26" | "2025-06-18" | "2025-11-25") {
        return Err(JsonError::InvalidRequest("unsupported MCP protocolVersion"));
    }
    let caps = find_field(p, "capabilities")
        .and_then(JsonValue::as_object)
        .ok_or(JsonError::InvalidRequest(
            "initialize capabilities must be object",
        ))?;
    if caps.iter().any(|(_, v)| contains_rejected_number(v)) {
        return Err(JsonError::InvalidParams(
            "initialize capabilities must not contain restricted JSON numbers".into(),
        ));
    }
    let info = find_field(p, "clientInfo")
        .and_then(JsonValue::as_object)
        .ok_or(JsonError::InvalidRequest(
            "initialize clientInfo must be object",
        ))?;
    if info.iter().any(|(name, value)| {
        !matches!(
            name.as_str(),
            "name" | "version" | "title" | "description" | "websiteUrl"
        ) || value.as_str().is_none()
    }) {
        return Err(JsonError::InvalidRequest(
            "unexpected clientInfo field or type",
        ));
    }
    if find_field(info, "name")
        .and_then(JsonValue::as_str)
        .is_none()
        || find_field(info, "version")
            .and_then(JsonValue::as_str)
            .is_none()
    {
        return Err(JsonError::InvalidRequest(
            "clientInfo name and version must be strings",
        ));
    }
    Ok(())
}

fn classify_tool_args(
    op: CallOperation,
    args: &[(String, JsonValue)],
) -> Result<TypedToolCall, JsonError> {
    match op {
        CallOperation::ReadFile | CallOperation::ListDirectory => {
            if args.len() != 1 {
                return Err(JsonError::InvalidRequest("read/list require exactly path"));
            }
            let path = find_field(args, "path")
                .and_then(JsonValue::as_str)
                .ok_or(JsonError::InvalidRequest("path must be string"))?;
            let resource = ResourceScope::parse_fs(MatchMode::Exact, path)?;
            Ok(TypedToolCall::new(op, resource, None)?)
        }
        CallOperation::WriteFile => {
            if args.len() != 2 {
                return Err(JsonError::InvalidRequest(
                    "write_file requires exactly path and content",
                ));
            }
            let path = find_field(args, "path")
                .and_then(JsonValue::as_str)
                .ok_or(JsonError::InvalidRequest("path must be string"))?;
            let content = find_field(args, "content")
                .and_then(JsonValue::as_str)
                .ok_or(JsonError::InvalidRequest("content must be string"))?;
            let resource = ResourceScope::parse_fs(MatchMode::Exact, path)?;
            Ok(TypedToolCall::new(op, resource, Some(content.to_owned()))?)
        }
    }
}

fn classify_multiplexed_tool_args(
    op: CallOperation,
    args: &[(String, JsonValue)],
) -> Result<(CanonicalName, TypedToolCall), JsonError> {
    let raw_principal = find_field(args, "principal")
        .and_then(JsonValue::as_str)
        .ok_or(JsonError::InvalidRequest(
            "multiplexed tools/call requires string principal",
        ))?;
    let principal = CanonicalName::parse(raw_principal)?;
    let stripped: Vec<(String, JsonValue)> = args
        .iter()
        .filter(|(k, _)| k != "principal")
        .cloned()
        .collect();
    let call = classify_tool_args(op, &stripped)?;
    Ok((principal, call))
}

/// Reconstruct a canonical downstream JSON-RPC `tools/call` payload strictly from a validated
/// `TypedToolCall` (never forwarding original untrusted JSON).
pub fn reconstruct_tools_call_json(id: &RpcId, call: &TypedToolCall) -> String {
    let id_json = rpc_id_json(id);
    let path_json = json_str(call.resource().path_str());
    let label = call.operation_label();
    let args_json = match call.operation_opt() {
        Some(CallOperation::WriteFile) => {
            let content = call.content();
            format!("{{\"path\":{path_json},\"content\":{}}}", json_str(content))
        }
        _ => format!("{{\"path\":{path_json}}}"),
    };
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"method\":\"tools/call\",\"params\":{{\"name\":{},\"arguments\":{args_json}}}}}",
        json_str(&label)
    )
}

const fn utf8_char_width(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first < 0xE0 {
        2
    } else if first < 0xF0 {
        3
    } else {
        4
    }
}

pub(crate) fn rpc_id_json(id: &RpcId) -> String {
    match id {
        RpcId::Str(s) => json_str(s),
        RpcId::Int(n) => n.to_string(),
    }
}

pub(crate) fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[test]
fn rpc_ids_and_text_round_trip_all_controls_and_unicode() {
    let mut text: String = (0u8..32).map(char::from).collect();
    text.push_str("\"\\é☃");
    let encoded = json_str(&text);
    assert_eq!(
        parse_strict_json(encoded.as_bytes()).unwrap(),
        JsonValue::String(text.clone())
    );
    assert_eq!(rpc_id_json(&RpcId::Str(text)), encoded);
    assert_eq!(
        rpc_id_json(&RpcId::Int(MAX_SAFE_INT)),
        MAX_SAFE_INT.to_string()
    );
}
