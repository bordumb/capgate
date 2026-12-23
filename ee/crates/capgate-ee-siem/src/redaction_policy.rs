//! Declarative `RedactionPolicy` strict TOML and JSON parser (`EE Spec 0006 §3.2.1`).
//!
//! Rejects unknown keys, duplicate keys, missing required fields, and invalid scopes fail-closed.

use capgate_ee_broker::parse_json_no_duplicate_keys;
use capgate_protocol::{
    CanonicalName, Deployment, MatchMode, NAMESPACE_FILESYSTEM, ObjectId, ResourceScope,
    parse_lower_hex, to_hex,
};
use capgate_runtime::RuntimeError;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha512};

const POLICY_ROOT_KEYS: &[&str] = &[
    "profile_name",
    "allowed_deployments",
    "disclose_scopes",
    "always_withhold_write_bodies",
    "always_withhold_adapter_bodies",
    "scrub_detectors",
];
const SCOPE_RULE_KEYS: &[&str] = &["namespace_id", "match_mode", "path"];
const DETECTOR_KEYS: &[&str] = &[
    "vault_secrets",
    "api_keys",
    "pii_email",
    "pii_ssn",
    "pii_pan",
    "custom_literals",
];

/// Deployment allowlist selector inside a [`RedactionPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeploymentSelector {
    All,
    Exact(Deployment),
}

impl DeploymentSelector {
    pub fn matches(&self, dep: &Deployment) -> bool {
        match self {
            Self::All => true,
            Self::Exact(expected) => expected == dep,
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, RuntimeError> {
        if raw == "*" {
            return Ok(Self::All);
        }
        let (aud_str, ws_hex) = raw.split_once('/').ok_or(RuntimeError::Conflict(
            "allowed_deployments entry must be \"*\" or \"<audience>/<32-char-workspace-hex>\"",
        ))?;
        let audience = CanonicalName::parse(aud_str)?;
        let ws_bytes = parse_lower_hex(ws_hex)?;
        let ws_arr: [u8; 16] = ws_bytes.try_into().map_err(|_| {
            RuntimeError::Conflict("allowed_deployments workspace must be 32 lowercase hex chars")
        })?;
        Ok(Self::Exact(Deployment {
            audience,
            workspace: ObjectId::from_bytes(ws_arr)?,
        }))
    }

    fn canonical_str(&self) -> String {
        match self {
            Self::All => "*".to_owned(),
            Self::Exact(dep) => format!(
                "{}/{}",
                dep.audience.as_str(),
                to_hex(dep.workspace.as_bytes())
            ),
        }
    }
}

/// Ordered `(namespace_id, ResourceScope)` allowlist entry for disclosing `ActionSubmission` rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscloseScopeRule {
    namespace_id: u16,
    scope: ResourceScope,
}

impl DiscloseScopeRule {
    pub fn new(namespace_id: u16, scope: ResourceScope) -> Result<Self, RuntimeError> {
        if namespace_id == 0 {
            return Err(RuntimeError::Conflict(
                "disclose_scopes namespace_id must be >= 1",
            ));
        }
        Ok(Self {
            namespace_id,
            scope,
        })
    }

    pub const fn namespace_id(&self) -> u16 {
        self.namespace_id
    }

    pub fn scope(&self) -> &ResourceScope {
        &self.scope
    }

    pub fn matches(&self, namespace_id: u16, target: &ResourceScope) -> bool {
        self.namespace_id == namespace_id && self.scope.contains(target)
    }
}

/// Deterministic secret and PII withholding detector switches (`EE Spec 0006 §3.2.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubDetectorConfig {
    pub vault_secrets: bool,
    pub api_keys: bool,
    pub pii_email: bool,
    pub pii_ssn: bool,
    pub pii_pan: bool,
    pub custom_literals: Vec<String>,
}

impl Default for ScrubDetectorConfig {
    fn default() -> Self {
        Self {
            vault_secrets: true,
            api_keys: true,
            pii_email: true,
            pii_ssn: true,
            pii_pan: true,
            custom_literals: Vec::new(),
        }
    }
}

/// Validated enterprise compliance & external-counsel redaction policy (`EE Spec 0006 §3.2.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionPolicy {
    profile_name: CanonicalName,
    allowed_deployments: Vec<DeploymentSelector>,
    disclose_scopes: Vec<DiscloseScopeRule>,
    always_withhold_write_bodies: bool,
    always_withhold_adapter_bodies: bool,
    scrub_detectors: ScrubDetectorConfig,
}

impl RedactionPolicy {
    pub fn new(
        profile_name: CanonicalName,
        allowed_deployments: Vec<DeploymentSelector>,
        disclose_scopes: Vec<DiscloseScopeRule>,
        always_withhold_write_bodies: bool,
        always_withhold_adapter_bodies: bool,
        scrub_detectors: ScrubDetectorConfig,
    ) -> Result<Self, RuntimeError> {
        if allowed_deployments.is_empty() {
            return Err(RuntimeError::Conflict(
                "RedactionPolicy requires non-empty allowed_deployments (use [\"*\"] for all)",
            ));
        }
        if scrub_detectors.custom_literals.iter().any(String::is_empty) {
            return Err(RuntimeError::Conflict(
                "scrub_detectors.custom_literals must not contain empty strings",
            ));
        }
        Ok(Self {
            profile_name,
            allowed_deployments,
            disclose_scopes,
            always_withhold_write_bodies,
            always_withhold_adapter_bodies,
            scrub_detectors,
        })
    }

    /// Auto-detect strict JSON (leading `{`) vs. strict TOML and parse fail-closed.
    pub fn from_bytes_auto(raw: &[u8]) -> Result<Self, RuntimeError> {
        let text = core::str::from_utf8(raw)
            .map_err(|_| RuntimeError::Conflict("redaction policy must be valid UTF-8"))?;
        if text.trim_start().starts_with('{') {
            Self::from_json_bytes(raw)
        } else {
            Self::from_toml_str(text)
        }
    }

    /// Parse a strict JSON `RedactionPolicy` rejecting unknown and duplicate keys fail-closed.
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, RuntimeError> {
        let val = parse_json_no_duplicate_keys(raw)?;
        Self::from_json_value(&val)
    }

    /// Parse a strict TOML `RedactionPolicy` rejecting unknown and duplicate keys fail-closed.
    pub fn from_toml_str(raw: &str) -> Result<Self, RuntimeError> {
        let val = parse_strict_policy_toml(raw)?;
        Self::from_json_value(&val)
    }

    fn from_json_value(val: &Value) -> Result<Self, RuntimeError> {
        let obj = val.as_object().ok_or(RuntimeError::Conflict(
            "redaction policy root must be an object",
        ))?;
        reject_unknown_keys(obj, POLICY_ROOT_KEYS, "RedactionPolicy")?;
        let profile_raw =
            obj.get("profile_name")
                .and_then(Value::as_str)
                .ok_or(RuntimeError::Conflict(
                    "RedactionPolicy missing profile_name",
                ))?;
        let profile_name = CanonicalName::parse(profile_raw)?;
        let allowed_deployments = parse_allowed_deployments(obj.get("allowed_deployments"))?;
        let disclose_scopes = parse_disclose_scopes(obj.get("disclose_scopes"))?;
        let always_withhold_write_bodies = parse_opt_bool(
            obj.get("always_withhold_write_bodies"),
            true,
            "always_withhold_write_bodies",
        )?;
        let always_withhold_adapter_bodies = parse_opt_bool(
            obj.get("always_withhold_adapter_bodies"),
            true,
            "always_withhold_adapter_bodies",
        )?;
        let scrub_detectors = parse_scrub_detectors(obj.get("scrub_detectors"))?;
        Self::new(
            profile_name,
            allowed_deployments,
            disclose_scopes,
            always_withhold_write_bodies,
            always_withhold_adapter_bodies,
            scrub_detectors,
        )
    }

    pub fn profile_name(&self) -> &CanonicalName {
        &self.profile_name
    }

    pub fn allows_deployment(&self, dep: &Deployment) -> bool {
        self.allowed_deployments.iter().any(|s| s.matches(dep))
    }

    pub fn disclose_scopes(&self) -> &[DiscloseScopeRule] {
        &self.disclose_scopes
    }

    pub const fn always_withhold_write_bodies(&self) -> bool {
        self.always_withhold_write_bodies
    }

    pub const fn always_withhold_adapter_bodies(&self) -> bool {
        self.always_withhold_adapter_bodies
    }

    pub fn scrub_detectors(&self) -> &ScrubDetectorConfig {
        &self.scrub_detectors
    }

    /// Deterministic SHA-512 commitment over the canonical parsed policy representation.
    pub fn policy_sha512(&self) -> [u8; 64] {
        let deps: Vec<String> = self
            .allowed_deployments
            .iter()
            .map(DeploymentSelector::canonical_str)
            .collect();
        let scopes: Vec<Value> = self
            .disclose_scopes
            .iter()
            .map(|r| {
                json!({
                    "namespace_id": r.namespace_id,
                    "match_mode": match r.scope.match_mode() {
                        MatchMode::Exact => "exact",
                        MatchMode::PrefixSubtree => "prefix",
                        MatchMode::SegmentName => "segment_name",
                        MatchMode::SegmentPrefix => "segment_prefix",
                        MatchMode::WholeTree => "whole_tree",
                    },
                    "path": r.scope.path_str(),
                })
            })
            .collect();
        let canonical = json!({
            "profile_name": self.profile_name.as_str(),
            "allowed_deployments": deps,
            "disclose_scopes": scopes,
            "always_withhold_write_bodies": self.always_withhold_write_bodies,
            "always_withhold_adapter_bodies": self.always_withhold_adapter_bodies,
            "scrub_detectors": {
                "vault_secrets": self.scrub_detectors.vault_secrets,
                "api_keys": self.scrub_detectors.api_keys,
                "pii_email": self.scrub_detectors.pii_email,
                "pii_ssn": self.scrub_detectors.pii_ssn,
                "pii_pan": self.scrub_detectors.pii_pan,
                "custom_literals": self.scrub_detectors.custom_literals,
            },
        });
        let encoded = canonical.to_string();
        Sha512::new()
            .chain_update(b"capgate/ee/redaction-policy/v1\0")
            .chain_update(encoded.as_bytes())
            .finalize()
            .into()
    }
}

fn reject_unknown_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    ctx: &'static str,
) -> Result<(), RuntimeError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(RuntimeError::State(format!(
                "unknown key `{k}` in {ctx} (fail-closed)"
            )));
        }
    }
    Ok(())
}

fn parse_allowed_deployments(val: Option<&Value>) -> Result<Vec<DeploymentSelector>, RuntimeError> {
    let arr = val.and_then(Value::as_array).ok_or(RuntimeError::Conflict(
        "RedactionPolicy missing allowed_deployments array",
    ))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or(RuntimeError::Conflict(
            "allowed_deployments entries must be strings",
        ))?;
        out.push(DeploymentSelector::parse_str(s)?);
    }
    Ok(out)
}

fn parse_disclose_scopes(val: Option<&Value>) -> Result<Vec<DiscloseScopeRule>, RuntimeError> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or(RuntimeError::Conflict("disclose_scopes must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_object().ok_or(RuntimeError::Conflict(
            "disclose_scopes entry must be an object",
        ))?;
        reject_unknown_keys(obj, SCOPE_RULE_KEYS, "disclose_scopes[]")?;
        let ns_u64 =
            obj.get("namespace_id")
                .and_then(Value::as_u64)
                .ok_or(RuntimeError::Conflict(
                    "disclose_scopes entry missing namespace_id",
                ))?;
        let ns = u16::try_from(ns_u64)
            .map_err(|_| RuntimeError::Conflict("disclose_scopes namespace_id exceeds u16"))?;
        let path = obj
            .get("path")
            .and_then(Value::as_str)
            .ok_or(RuntimeError::Conflict("disclose_scopes entry missing path"))?;
        let mode = match obj.get("match_mode").and_then(Value::as_str) {
            Some("exact") => MatchMode::Exact,
            Some("prefix") | None => MatchMode::PrefixSubtree,
            _ => {
                return Err(RuntimeError::Conflict(
                    "disclose_scopes match_mode must be \"exact\" or \"prefix\"",
                ));
            }
        };
        let scope = if ns == NAMESPACE_FILESYSTEM {
            ResourceScope::parse_fs(mode, path)?
        } else {
            ResourceScope::parse_resource(mode, path)?
        };
        out.push(DiscloseScopeRule::new(ns, scope)?);
    }
    Ok(out)
}

fn parse_opt_bool(
    val: Option<&Value>,
    default: bool,
    field: &'static str,
) -> Result<bool, RuntimeError> {
    match val {
        None => Ok(default),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| RuntimeError::State(format!("{field} must be a boolean"))),
    }
}

fn parse_scrub_detectors(val: Option<&Value>) -> Result<ScrubDetectorConfig, RuntimeError> {
    let Some(v) = val else {
        return Ok(ScrubDetectorConfig::default());
    };
    let obj = v.as_object().ok_or(RuntimeError::Conflict(
        "scrub_detectors must be a table/object",
    ))?;
    reject_unknown_keys(obj, DETECTOR_KEYS, "scrub_detectors")?;
    let mut custom_literals = Vec::new();
    if let Some(arr_v) = obj.get("custom_literals") {
        let arr = arr_v
            .as_array()
            .ok_or(RuntimeError::Conflict("custom_literals must be an array"))?;
        for item in arr {
            let s = item.as_str().ok_or(RuntimeError::Conflict(
                "custom_literals entries must be strings",
            ))?;
            custom_literals.push(s.to_owned());
        }
    }
    Ok(ScrubDetectorConfig {
        vault_secrets: parse_opt_bool(obj.get("vault_secrets"), true, "vault_secrets")?,
        api_keys: parse_opt_bool(obj.get("api_keys"), true, "api_keys")?,
        pii_email: parse_opt_bool(obj.get("pii_email"), true, "pii_email")?,
        pii_ssn: parse_opt_bool(obj.get("pii_ssn"), true, "pii_ssn")?,
        pii_pan: parse_opt_bool(obj.get("pii_pan"), true, "pii_pan")?,
        custom_literals,
    })
}

enum TomlSection {
    Root,
    ScrubDetectors,
    DiscloseScopeItem,
}

fn parse_strict_policy_toml(raw: &str) -> Result<Value, RuntimeError> {
    let mut root = Map::new();
    let mut scrub = Map::new();
    let mut scopes: Vec<Map<String, Value>> = Vec::new();
    let mut section = TomlSection::Root;
    let mut seen_scrub_header = false;
    for (idx, raw_line) in raw.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[disclose_scopes]]" {
            scopes.push(Map::new());
            section = TomlSection::DiscloseScopeItem;
            continue;
        }
        if line == "[scrub_detectors]" {
            if seen_scrub_header {
                return Err(RuntimeError::Conflict(
                    "duplicate [scrub_detectors] TOML section",
                ));
            }
            seen_scrub_header = true;
            section = TomlSection::ScrubDetectors;
            continue;
        }
        if line.starts_with('[') {
            return Err(RuntimeError::State(format!(
                "unknown TOML section on line {}: {line}",
                idx + 1
            )));
        }
        let (key, val) = parse_toml_kv(line, idx + 1)?;
        match section {
            TomlSection::Root => insert_unique(&mut root, key, val)?,
            TomlSection::ScrubDetectors => insert_unique(&mut scrub, key, val)?,
            TomlSection::DiscloseScopeItem => {
                let last = scopes
                    .last_mut()
                    .ok_or(RuntimeError::Conflict("internal TOML scope state error"))?;
                insert_unique(last, key, val)?;
            }
        }
    }
    if !scrub.is_empty() {
        insert_unique(
            &mut root,
            "scrub_detectors".to_owned(),
            Value::Object(scrub),
        )?;
    }
    if !scopes.is_empty() {
        let arr = scopes.into_iter().map(Value::Object).collect();
        insert_unique(&mut root, "disclose_scopes".to_owned(), Value::Array(arr))?;
    }
    Ok(Value::Object(root))
}

fn insert_unique(
    map: &mut Map<String, Value>,
    key: String,
    val: Value,
) -> Result<(), RuntimeError> {
    if map.contains_key(&key) {
        return Err(RuntimeError::State(format!(
            "duplicate key `{key}` in TOML RedactionPolicy"
        )));
    }
    map.insert(key, val);
    Ok(())
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_toml_kv(line: &str, lineno: usize) -> Result<(String, Value), RuntimeError> {
    let (raw_key, raw_val) = line.split_once('=').ok_or_else(|| {
        RuntimeError::State(format!("expected `key = value` on TOML line {lineno}"))
    })?;
    let key = raw_key.trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(RuntimeError::State(format!(
            "invalid TOML key `{key}` on line {lineno}"
        )));
    }
    let val = parse_toml_value(raw_val.trim(), lineno)?;
    Ok((key.to_owned(), val))
}

fn parse_toml_value(raw: &str, lineno: usize) -> Result<Value, RuntimeError> {
    if raw == "true" {
        return Ok(Value::Bool(true));
    }
    if raw == "false" {
        return Ok(Value::Bool(false));
    }
    if raw.starts_with('"') {
        let parsed: String = serde_json::from_str(raw)
            .map_err(|_| RuntimeError::State(format!("invalid TOML string on line {lineno}")))?;
        return Ok(Value::String(parsed));
    }
    if raw.starts_with('[') && raw.ends_with(']') {
        let parsed: Value = serde_json::from_str(raw)
            .map_err(|_| RuntimeError::State(format!("invalid TOML array on line {lineno}")))?;
        return Ok(parsed);
    }
    if raw.bytes().all(|b| b.is_ascii_digit()) && !raw.is_empty() {
        let num = raw
            .parse::<u64>()
            .map_err(|_| RuntimeError::State(format!("invalid TOML integer on line {lineno}")))?;
        return Ok(Value::Number(num.into()));
    }
    Err(RuntimeError::State(format!(
        "unsupported TOML value `{raw}` on line {lineno}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_and_json_policies_hash_identically_and_reject_unknown_or_duplicate_keys() {
        let toml = r#"
profile_name = "external-counsel"
allowed_deployments = ["*"]
always_withhold_write_bodies = true
always_withhold_adapter_bodies = true

[[disclose_scopes]]
namespace_id = 1
match_mode = "prefix"
path = "tenants/acme"

[scrub_detectors]
vault_secrets = true
api_keys = true
pii_email = true
pii_ssn = true
pii_pan = true
custom_literals = ["CONFIDENTIAL-PROJECT-X"]
"#;
        let json = br#"{
            "profile_name": "external-counsel",
            "allowed_deployments": ["*"],
            "always_withhold_write_bodies": true,
            "always_withhold_adapter_bodies": true,
            "disclose_scopes": [{"namespace_id": 1, "match_mode": "prefix", "path": "tenants/acme"}],
            "scrub_detectors": {
                "vault_secrets": true,
                "api_keys": true,
                "pii_email": true,
                "pii_ssn": true,
                "pii_pan": true,
                "custom_literals": ["CONFIDENTIAL-PROJECT-X"]
            }
        }"#;
        let p_toml = RedactionPolicy::from_bytes_auto(toml.as_bytes()).expect("toml");
        let p_json = RedactionPolicy::from_bytes_auto(json).expect("json");
        assert_eq!(p_toml, p_json);
        assert_eq!(p_toml.policy_sha512(), p_json.policy_sha512());

        assert!(
            RedactionPolicy::from_toml_str(
                "profile_name = \"a\"\nprofile_name = \"b\"\nallowed_deployments = [\"*\"]\n"
            )
            .is_err()
        );
        assert!(
            RedactionPolicy::from_toml_str("profile_name = \"a\"\nallowed_deployments = []\n")
                .is_err()
        );
        assert!(
            RedactionPolicy::from_toml_str(
                "profile_name = \"a\"\nallowed_deployments = [\"*\"]\n[unknown]\nx = 1\n"
            )
            .is_err()
        );
    }
}
