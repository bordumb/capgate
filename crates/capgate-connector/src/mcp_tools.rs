//! Domain-blind MCP tool schema generation and strict argument classification for connectors.
//!
//! Derives MCP `tools/list` JSON Schemas directly from `ConnectorSpec` headers (identical for
//! `[http]` and `[program]` connectors) and classifies `tools/call` arguments into canonical
//! `CGC1` `AdapterCallV2` payloads.

use crate::call::{FieldValue, build_connector_call};
use crate::error::ConnectorError;
use crate::schema::{ConnectorSpec, CountRule, FieldType, OperationSpec};
use capgate_protocol::{SuiteId, TypedToolCall};
use capgate_runtime::{JsonError, JsonValue, McpToolProvider};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

const BUILTIN_FS_TOOLS: &[&str] = &["read_file", "list_directory", "write_file"];

/// Domain-blind [`McpToolProvider`] exposing loaded connectors to `McpSession` / `MultiplexedMcpSession`.
pub struct ConnectorMcpTools {
    specs: Vec<ConnectorSpec>,
    /// Maps qualified `<connector>__<op>` -> `(spec_idx, op_name)`.
    qualified: BTreeMap<String, (usize, String)>,
    /// Maps unambiguous bare `<op>` -> `(spec_idx, op_name)`.
    bare: BTreeMap<String, (usize, String)>,
    /// Bare operation names that exist on 2+ connectors and MUST be called qualified.
    ambiguous_bare: BTreeSet<String>,
}

impl ConnectorMcpTools {
    pub fn new(specs: Vec<ConnectorSpec>) -> Result<Self, ConnectorError> {
        let mut seen_connectors = BTreeSet::new();
        let mut op_counts: BTreeMap<String, usize> = BTreeMap::new();
        for spec in &specs {
            if !seen_connectors.insert(spec.name().to_owned()) {
                return Err(ConnectorError::Schema(format!(
                    "duplicate connector '{}' passed to MCP proxy",
                    spec.name()
                )));
            }
            for op_name in spec.operations().keys() {
                *op_counts.entry(op_name.clone()).or_insert(0) += 1;
            }
        }
        let mut qualified = BTreeMap::new();
        let mut bare = BTreeMap::new();
        let mut ambiguous_bare = BTreeSet::new();
        for (idx, spec) in specs.iter().enumerate() {
            for op_name in spec.operations().keys() {
                let qname = format!("{}__{op_name}", spec.name());
                qualified.insert(qname, (idx, op_name.clone()));
                if BUILTIN_FS_TOOLS.contains(&op_name.as_str()) {
                    continue;
                }
                if op_counts.get(op_name).copied().unwrap_or(0) == 1 {
                    bare.insert(op_name.clone(), (idx, op_name.clone()));
                } else {
                    ambiguous_bare.insert(op_name.clone());
                }
            }
        }
        Ok(Self {
            specs,
            qualified,
            bare,
            ambiguous_bare,
        })
    }

    fn resolve(&self, name: &str) -> Result<(&ConnectorSpec, &OperationSpec), JsonError> {
        if let Some((idx, op_name)) = self.bare.get(name).or_else(|| self.qualified.get(name)) {
            let spec = &self.specs[*idx];
            let op = spec
                .operations()
                .get(op_name)
                .ok_or_else(|| JsonError::InvalidParams(format!("unknown tool: {name}")))?;
            return Ok((spec, op));
        }
        if self.ambiguous_bare.contains(name) {
            return Err(JsonError::InvalidParams(format!(
                "ambiguous tool '{name}': multiple connectors define '{name}'; use '<connector>__{name}'"
            )));
        }
        Err(JsonError::InvalidParams(format!("unknown tool: {name}")))
    }
}

impl McpToolProvider for ConnectorMcpTools {
    fn tool_list_json_entries(&self, multiplexed: bool) -> Vec<String> {
        let mut out = Vec::new();
        for spec in &self.specs {
            for op in spec.operations().values() {
                let exposed_name = if self.bare.contains_key(&op.name) {
                    op.name.clone()
                } else {
                    format!("{}__{}", spec.name(), op.name)
                };
                out.push(render_tool_schema_json(&exposed_name, op, multiplexed));
            }
        }
        out
    }

    fn classify_call(
        &self,
        suite: SuiteId,
        name: &str,
        args: &[(String, JsonValue)],
    ) -> Result<TypedToolCall, JsonError> {
        let (spec, op) = self.resolve(name)?;
        let fields = parse_mcp_args_to_fields(op, args)?;
        build_connector_call(spec, suite, &op.name, &fields)
            .map_err(|e| JsonError::InvalidParams(e.to_string()))
    }
}

fn render_tool_schema_json(tool_name: &str, op: &OperationSpec, multiplexed: bool) -> String {
    let mut props = Map::new();
    let mut required: Vec<Value> = Vec::new();
    if multiplexed {
        props.insert("principal".into(), json!({"type": "string"}));
        required.push(json!("principal"));
    }
    let counted_field = match &op.count {
        CountRule::Field { field, .. } => Some(field.as_str()),
        CountRule::Fixed { .. } => None,
    };
    for (fname, ftype) in &op.fields {
        let schema = match ftype {
            FieldType::Id => json!({
                "type": "string",
                "minLength": 1,
                "maxLength": 128,
                "pattern": "^[A-Za-z0-9._-]+$"
            }),
            FieldType::WholeNumber => {
                let min = if counted_field == Some(fname.as_str()) {
                    1
                } else {
                    0
                };
                json!({ "type": "integer", "minimum": min })
            }
            FieldType::Text { max_bytes } => json!({
                "type": "string",
                "maxLength": max_bytes
            }),
            FieldType::Choice(choices) => json!({
                "type": "string",
                "enum": choices
            }),
        };
        props.insert(fname.clone(), schema);
        required.push(json!(fname));
    }
    let entry = json!({
        "name": tool_name,
        "inputSchema": {
            "type": "object",
            "properties": Value::Object(props),
            "required": required,
            "additionalProperties": false
        }
    });
    entry.to_string()
}

fn parse_mcp_args_to_fields(
    op: &OperationSpec,
    args: &[(String, JsonValue)],
) -> Result<BTreeMap<String, FieldValue>, JsonError> {
    let mut seen = BTreeMap::new();
    for (k, v) in args {
        let Some(ftype) = op.fields.get(k) else {
            return Err(JsonError::InvalidParams(format!(
                "unexpected argument '{k}'"
            )));
        };
        let parsed = match (ftype, v) {
            (FieldType::Id, JsonValue::String(s)) => FieldValue::Id(s.clone()),
            (FieldType::WholeNumber, JsonValue::UInt(n)) => FieldValue::WholeNumber(*n),
            (FieldType::Text { .. }, JsonValue::String(s)) => FieldValue::Text(s.clone()),
            (FieldType::Choice(_), JsonValue::String(s)) => FieldValue::Choice(s.clone()),
            _ => {
                return Err(JsonError::InvalidParams(format!(
                    "argument '{k}' has invalid type or value"
                )));
            }
        };
        if seen.insert(k.clone(), parsed).is_some() {
            return Err(JsonError::DuplicateKey(k.clone()));
        }
    }
    for req in op.fields.keys() {
        if !seen.contains_key(req) {
            return Err(JsonError::InvalidParams(format!(
                "missing required argument '{req}'"
            )));
        }
    }
    Ok(seen)
}
