//! Canonical connector `AdapterCallV2` codec and code-free offline cost recalculation (`Spec 0034 §3.1`).

use crate::error::{ConnectorError, MAX_RESOURCE_PATH_BYTES, NAMESPACE_CONNECTOR};
use crate::schema::{ConnectorSpec, CountRule, FieldType, OperationSpec};
use capgate_crypto::AdapterCostVerifier;
use capgate_protocol::{
    MAX_QUOTA_SLOTS, MatchMode, Reader, ResourceScope, ScopeKind, SuiteId, TypedToolCall, Writer,
};
use capgate_sdk::build_adapter_call_v2;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

const CONNECTOR_CALL_MAGIC: &[u8; 4] = b"CGC1";
const TAG_ID: u8 = 1;
const TAG_WHOLE_NUMBER: u8 = 2;
const TAG_TEXT: u8 = 3;
const TAG_CHOICE: u8 = 4;

/// Strictly typed runtime value for one declared connector field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Id(String),
    WholeNumber(u64),
    Text(String),
    Choice(String),
}

impl FieldValue {
    pub fn as_display_string(&self) -> String {
        match self {
            Self::Id(s) | Self::Text(s) | Self::Choice(s) => s.clone(),
            Self::WholeNumber(n) => n.to_string(),
        }
    }

    pub fn to_json_value(&self) -> Value {
        match self {
            Self::Id(s) | Self::Text(s) | Self::Choice(s) => Value::String(s.clone()),
            Self::WholeNumber(n) => Value::Number((*n).into()),
        }
    }
}

/// Verified, canonical connector invocation bound to a pinned connector file digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedConnectorCall {
    pub connector_name: String,
    pub connector_digest: [u8; 64],
    pub operation_name: String,
    pub op_bit: u8,
    pub resource_path: String,
    pub fields: BTreeMap<String, FieldValue>,
    pub cost: [u64; MAX_QUOTA_SLOTS],
}

/// Parse untrusted JSON field arguments strictly against `OperationSpec::fields`.
pub fn parse_json_fields(
    op: &OperationSpec,
    args: &Map<String, Value>,
) -> Result<BTreeMap<String, FieldValue>, ConnectorError> {
    for key in args.keys() {
        if !op.fields.contains_key(key) {
            return Err(ConnectorError::InvalidField {
                field: key.clone(),
                message: "unexpected field not declared in connector operation".into(),
            });
        }
    }
    let mut typed = BTreeMap::new();
    for (name, ftype) in &op.fields {
        let raw = args.get(name).ok_or_else(|| ConnectorError::InvalidField {
            field: name.clone(),
            message: "missing required field".into(),
        })?;
        typed.insert(name.clone(), coerce_json_field(name, ftype, raw)?);
    }
    Ok(typed)
}

/// Validate typed fields and build a canonical signed-ready `TypedToolCall` (`AdapterCallV2`).
pub fn build_connector_call(
    spec: &ConnectorSpec,
    leaf_suite: SuiteId,
    op_name: &str,
    fields: &BTreeMap<String, FieldValue>,
) -> Result<TypedToolCall, ConnectorError> {
    let op = spec
        .operations
        .get(op_name)
        .ok_or_else(|| ConnectorError::UnknownOperation {
            connector: spec.name.clone(),
            operation: op_name.to_owned(),
        })?;
    validate_fields_and_cost(op, fields)?;
    let resource_path = render_resource_path(&spec.name, op, fields)?;
    let scope = ResourceScope::parse_resource(MatchMode::Exact, &resource_path)?;
    let body = encode_call_body(&spec.name, &spec.file_digest, op_name, fields);
    build_adapter_call_v2(leaf_suite, NAMESPACE_CONNECTOR, op.id, scope, None, body)
        .map_err(|e| ConnectorError::Runtime(e.to_string()))
}

/// Decode `AdapterCallV2`, verify exact connector file digest, scope, types, and derive cost.
pub fn decode_and_verify_call(
    spec: &ConnectorSpec,
    call: &TypedToolCall,
) -> Result<VerifiedConnectorCall, ConnectorError> {
    let adapter = call
        .adapter_v2()
        .ok_or_else(|| ConnectorError::Runtime("connector call requires AdapterCallV2".into()))?;
    if adapter.namespace_id() != NAMESPACE_CONNECTOR {
        return Err(ConnectorError::Runtime(
            "connector namespace_id mismatch".into(),
        ));
    }
    if adapter.target().kind() != ScopeKind::ResourcePath
        || adapter.target().match_mode() != MatchMode::Exact
    {
        return Err(ConnectorError::Runtime(
            "connector call requires Exact ResourcePath scope".into(),
        ));
    }
    let decoded = decode_call_body(adapter.adapter_body())?;
    if decoded.connector_name != spec.name {
        return Err(ConnectorError::UnknownConnector(decoded.connector_name));
    }
    if decoded.connector_digest != spec.file_digest {
        return Err(ConnectorError::DigestMismatch {
            connector: spec.name.clone(),
        });
    }
    let op = spec
        .operations
        .get(&decoded.operation_name)
        .ok_or_else(|| ConnectorError::UnknownOperation {
            connector: spec.name.clone(),
            operation: decoded.operation_name.clone(),
        })?;
    if adapter.op_bit() != op.id {
        return Err(ConnectorError::Runtime(
            "AdapterCallV2 op_bit does not match operation.id".into(),
        ));
    }
    let cost = validate_fields_and_cost(op, &decoded.fields)?;
    let expected_resource = render_resource_path(&spec.name, op, &decoded.fields)?;
    if adapter.target().path_str() != expected_resource {
        return Err(ConnectorError::Runtime(
            "AdapterCallV2 target scope does not match canonical connector resource path".into(),
        ));
    }
    Ok(VerifiedConnectorCall {
        connector_name: decoded.connector_name,
        connector_digest: decoded.connector_digest,
        operation_name: decoded.operation_name,
        op_bit: op.id,
        resource_path: expected_resource,
        fields: decoded.fields,
        cost,
    })
}

/// Extract connector name from an `AdapterCallV2` payload to route among registered connectors.
pub fn peek_connector_name(call: &TypedToolCall) -> Result<String, ConnectorError> {
    let adapter = call
        .adapter_v2()
        .ok_or_else(|| ConnectorError::Runtime("connector call requires AdapterCallV2".into()))?;
    let mut r = Reader::new(adapter.adapter_body());
    let magic = r.read_array::<4>()?;
    if &magic != CONNECTOR_CALL_MAGIC {
        return Err(ConnectorError::Runtime(
            "invalid connector call magic".into(),
        ));
    }
    let raw_name = r.read_blob(64, "connector_name")?;
    std::str::from_utf8(raw_name)
        .map(str::to_owned)
        .map_err(|_| ConnectorError::Runtime("connector_name must be UTF-8".into()))
}

/// Build a pure offline `AdapterCostVerifier` from connector TOML files alone (`§3.1.5, §7`).
/// Zero author code is required: an auditor supplies only the log + `.toml` files.
pub fn offline_cost_verifier(specs: Vec<ConnectorSpec>) -> AdapterCostVerifier {
    let mut by_name: BTreeMap<String, ConnectorSpec> = BTreeMap::new();
    for spec in specs {
        by_name.insert(spec.name.clone(), spec);
    }
    Arc::new(
        move |call: &TypedToolCall| -> Result<[u64; MAX_QUOTA_SLOTS], String> {
            let name = peek_connector_name(call).map_err(|e| e.to_string())?;
            let spec = by_name
                .get(&name)
                .ok_or_else(|| format!("unknown connector '{name}' for offline cost audit"))?;
            let verified = decode_and_verify_call(spec, call).map_err(|e| e.to_string())?;
            Ok(verified.cost)
        },
    )
}

/// Validate all typed fields against `OperationSpec` and derive deterministic `[1, count]` cost.
pub fn validate_fields_and_cost(
    op: &OperationSpec,
    fields: &BTreeMap<String, FieldValue>,
) -> Result<[u64; MAX_QUOTA_SLOTS], ConnectorError> {
    if fields.len() != op.fields.len() {
        return Err(ConnectorError::InvalidField {
            field: op.name.clone(),
            message: "field count mismatch (missing or extra field)".into(),
        });
    }
    for (name, ftype) in &op.fields {
        let val = fields
            .get(name)
            .ok_or_else(|| ConnectorError::InvalidField {
                field: name.clone(),
                message: "missing required field".into(),
            })?;
        validate_field_value(name, ftype, val)?;
    }
    let slot_1 = match &op.count {
        CountRule::Fixed { amount, .. } => *amount,
        CountRule::Field { field, .. } => match fields.get(field) {
            Some(FieldValue::WholeNumber(n)) => *n,
            _ => {
                return Err(ConnectorError::InvalidField {
                    field: field.clone(),
                    message: "count field must be a whole number".into(),
                });
            }
        },
    };
    if slot_1 == 0 {
        return Err(ConnectorError::ZeroCost);
    }
    Ok([1, slot_1])
}

fn coerce_json_field(
    name: &str,
    ftype: &FieldType,
    raw: &Value,
) -> Result<FieldValue, ConnectorError> {
    let val = match (ftype, raw) {
        (FieldType::Id, Value::String(s)) => FieldValue::Id(s.clone()),
        (FieldType::WholeNumber, Value::Number(n)) => {
            let u = n.as_u64().ok_or_else(|| ConnectorError::InvalidField {
                field: name.to_owned(),
                message: "must be a non-negative whole number".into(),
            })?;
            FieldValue::WholeNumber(u)
        }
        (FieldType::Text { .. }, Value::String(s)) => FieldValue::Text(s.clone()),
        (FieldType::Choice(_), Value::String(s)) => FieldValue::Choice(s.clone()),
        _ => {
            return Err(ConnectorError::InvalidField {
                field: name.to_owned(),
                message: "JSON value type does not match connector schema".into(),
            });
        }
    };
    validate_field_value(name, ftype, &val)?;
    Ok(val)
}

fn validate_field_value(
    name: &str,
    ftype: &FieldType,
    val: &FieldValue,
) -> Result<(), ConnectorError> {
    match (ftype, val) {
        (FieldType::Id, FieldValue::Id(s)) => validate_id_value(name, s),
        (FieldType::WholeNumber, FieldValue::WholeNumber(_)) => Ok(()),
        (FieldType::Text { max_bytes }, FieldValue::Text(s)) => {
            if s.len() > *max_bytes || s.bytes().any(|b| b == 0) {
                return Err(ConnectorError::InvalidField {
                    field: name.to_owned(),
                    message: format!("text exceeds {max_bytes} bytes or contains NUL"),
                });
            }
            Ok(())
        }
        (FieldType::Choice(allowed), FieldValue::Choice(s)) => {
            if !allowed.iter().any(|c| c == s) {
                return Err(ConnectorError::InvalidField {
                    field: name.to_owned(),
                    message: format!("value '{s}' not in allowed choices"),
                });
            }
            Ok(())
        }
        _ => Err(ConnectorError::InvalidField {
            field: name.to_owned(),
            message: "field value variant does not match declared type".into(),
        }),
    }
}

fn validate_id_value(name: &str, s: &str) -> Result<(), ConnectorError> {
    if s.is_empty()
        || s.len() > 64
        || s == "."
        || s == ".."
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ConnectorError::InvalidField {
            field: name.to_owned(),
            message: "id must match [A-Za-z0-9._-]{1,64} and not be '.' or '..'".into(),
        });
    }
    Ok(())
}

/// Render `<connector>/<resource>` strictly verifying ASCII `[A-Za-z0-9._-]+` segments (`<= 128` chars).
pub fn render_resource_path(
    connector_name: &str,
    op: &OperationSpec,
    fields: &BTreeMap<String, FieldValue>,
) -> Result<String, ConnectorError> {
    let rendered = substitute_single_pass(&op.resource_template, |key| {
        fields.get(key).map(FieldValue::as_display_string)
    })?;
    let full = format!("{connector_name}/{rendered}");
    if full.len() > MAX_RESOURCE_PATH_BYTES {
        return Err(ConnectorError::InvalidField {
            field: "resource".into(),
            message: format!("resource path exceeds {MAX_RESOURCE_PATH_BYTES} bytes"),
        });
    }
    for seg in full.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(ConnectorError::InvalidField {
                field: "resource".into(),
                message: format!("resource path segment '{seg}' violates canonical path rules"),
            });
        }
    }
    Ok(full)
}

/// Single-pass non-recursive `{placeholder}` substitution so injected `{key}` values are never re-expanded.
pub fn substitute_single_pass(
    template: &str,
    mut lookup: impl FnMut(&str) -> Option<String>,
) -> Result<String, ConnectorError> {
    let mut out = String::with_capacity(template.len());
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let close = template[i + 1..]
                .find('}')
                .ok_or_else(|| ConnectorError::Schema("unclosed placeholder".into()))?;
            let key = &template[i + 1..i + 1 + close];
            let replacement = lookup(key).ok_or_else(|| ConnectorError::InvalidField {
                field: key.to_owned(),
                message: "missing value for template placeholder".into(),
            })?;
            out.push_str(&replacement);
            i += close + 2;
        } else {
            let ch = template[i..]
                .chars()
                .next()
                .ok_or_else(|| ConnectorError::Schema("invalid utf8".into()))?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

struct DecodedCallBody {
    connector_name: String,
    connector_digest: [u8; 64],
    operation_name: String,
    fields: BTreeMap<String, FieldValue>,
}

fn encode_call_body(
    connector_name: &str,
    connector_digest: &[u8; 64],
    op_name: &str,
    fields: &BTreeMap<String, FieldValue>,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_bytes(CONNECTOR_CALL_MAGIC);
    w.write_blob(connector_name.as_bytes());
    w.write_bytes(connector_digest);
    w.write_blob(op_name.as_bytes());
    w.write_u16(fields.len() as u16);
    for (k, v) in fields {
        w.write_blob(k.as_bytes());
        match v {
            FieldValue::Id(s) => {
                w.write_u8(TAG_ID);
                w.write_blob(s.as_bytes());
            }
            FieldValue::WholeNumber(n) => {
                w.write_u8(TAG_WHOLE_NUMBER);
                w.write_u64(*n);
            }
            FieldValue::Text(s) => {
                w.write_u8(TAG_TEXT);
                w.write_blob(s.as_bytes());
            }
            FieldValue::Choice(s) => {
                w.write_u8(TAG_CHOICE);
                w.write_blob(s.as_bytes());
            }
        }
    }
    w.into_bytes()
}

fn decode_call_body(bytes: &[u8]) -> Result<DecodedCallBody, ConnectorError> {
    let mut r = Reader::new(bytes);
    let magic = r.read_array::<4>()?;
    if &magic != CONNECTOR_CALL_MAGIC {
        return Err(ConnectorError::Runtime(
            "invalid connector call magic".into(),
        ));
    }
    let connector_name = read_utf8(&mut r, 64, "connector_name")?;
    let connector_digest = r.read_array::<64>()?;
    let operation_name = read_utf8(&mut r, 64, "operation_name")?;
    let count = usize::from(r.read_u16()?);
    let mut fields = BTreeMap::new();
    let mut prev_key: Option<String> = None;
    for _ in 0..count {
        let key = read_utf8(&mut r, 64, "field_name")?;
        if let Some(prev) = &prev_key
            && &key <= prev
        {
            return Err(ConnectorError::Runtime(
                "connector fields must be strictly sorted".into(),
            ));
        }
        prev_key = Some(key.clone());
        let val = match r.read_u8()? {
            TAG_ID => FieldValue::Id(read_utf8(&mut r, 64, "id_value")?),
            TAG_WHOLE_NUMBER => FieldValue::WholeNumber(r.read_u64()?),
            TAG_TEXT => FieldValue::Text(read_utf8(&mut r, 4096, "text_value")?),
            TAG_CHOICE => FieldValue::Choice(read_utf8(&mut r, 256, "choice_value")?),
            _ => {
                return Err(ConnectorError::Runtime(
                    "unknown connector field tag".into(),
                ));
            }
        };
        fields.insert(key, val);
    }
    r.finish()?;
    Ok(DecodedCallBody {
        connector_name,
        connector_digest,
        operation_name,
        fields,
    })
}

fn read_utf8(
    r: &mut Reader<'_>,
    max: usize,
    label: &'static str,
) -> Result<String, ConnectorError> {
    let raw = r.read_blob(max, label)?;
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|_| ConnectorError::Runtime(format!("{label} must be valid UTF-8")))
}
