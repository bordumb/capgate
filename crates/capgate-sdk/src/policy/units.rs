//! Unsigned presentation-layer `(namespace_id, slot_id) -> unit_label` catalog (`Spec 0022 §3.1.4`).
//!
//! Core signed `Hop.version = 2/3` grants, `CPGE` evaluation frames, and signed receipts remain
//! strictly unit-blind (`(slot: u8, u64)`). `UnitCatalog` annotates human and JSON review outputs
//! across `policy suggest`, `policy simulate`, `verify-receipt`, and `audit explain`.

use crate::SdkError;
use capgate_protocol::{CanonicalName, MAX_QUOTA_SLOTS, NAMESPACE_FILESYSTEM};
use std::collections::BTreeMap;

/// Validated unsigned mapping from `(namespace_id, slot_id)` to a canonical unit label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitCatalog {
    entries: BTreeMap<(u16, u8), CanonicalName>,
}

impl Default for UnitCatalog {
    fn default() -> Self {
        let mut entries = BTreeMap::new();
        if let Ok(ops) = CanonicalName::parse("operations") {
            entries.insert((NAMESPACE_FILESYSTEM, 0), ops);
        }
        if let Ok(bytes) = CanonicalName::parse("bytes") {
            entries.insert((NAMESPACE_FILESYSTEM, 1), bytes);
        }
        Self { entries }
    }
}

impl UnitCatalog {
    /// Create a catalog seeded with the built-in `namespace_id = 1` defaults
    /// (`(1, 0) -> "operations"`, `(1, 1) -> "bytes"`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or override the unit label for `(namespace_id, slot_id)`.
    pub fn insert(&mut self, namespace_id: u16, slot_id: u8, label: &str) -> Result<(), SdkError> {
        if namespace_id == 0 || usize::from(slot_id) >= MAX_QUOTA_SLOTS {
            return Err(SdkError::InvalidInput(
                "unit catalog requires namespace_id >= 1 and slot_id in 0..=1",
            ));
        }
        let canonical = CanonicalName::parse(label)?;
        self.entries.insert((namespace_id, slot_id), canonical);
        Ok(())
    }

    /// Resolve a unit label for `(namespace_id, slot_id)`, falling back to `"slot_0"` / `"slot_1"`.
    pub fn unit_label(&self, namespace_id: u16, slot_id: u8) -> &str {
        if let Some(name) = self.entries.get(&(namespace_id, slot_id)) {
            return name.as_str();
        }
        match slot_id {
            0 => "slot_0",
            1 => "slot_1",
            _ => "unknown_slot",
        }
    }

    /// Pair `[slot_0_label, slot_1_label]` for `namespace_id`.
    pub fn slot_labels(&self, namespace_id: u16) -> [&str; MAX_QUOTA_SLOTS] {
        [
            self.unit_label(namespace_id, 0),
            self.unit_label(namespace_id, 1),
        ]
    }

    /// Resolve a canonical unit name (or `"0"`/`"1"`) to a numeric quota slot for `namespace_id`
    /// (`Spec 0029 §4.7`). Fails closed on unknown or ambiguous names.
    pub fn resolve_slot(&self, namespace_id: u16, unit_or_slot: &str) -> Result<u8, SdkError> {
        if unit_or_slot == "0" {
            return Ok(0);
        }
        if unit_or_slot == "1" {
            return Ok(1);
        }
        let mut matched: Option<u8> = None;
        for slot in 0..(MAX_QUOTA_SLOTS as u8) {
            if self
                .entries
                .get(&(namespace_id, slot))
                .is_some_and(|name| name.as_str() == unit_or_slot)
            {
                if matched.is_some() {
                    return Err(SdkError::InvalidInput(
                        "ambiguous unit name maps to multiple quota slots",
                    ));
                }
                matched = Some(slot);
            }
        }
        matched.ok_or(SdkError::InvalidInput(
            "unknown quota unit name for namespace (pass 0/1 or supply --unit-catalog)",
        ))
    }

    /// Parse a strict TOML (`ns_<N>_slot_<S> = "<label>"` / `[namespace.<N>]\nslot_<S> = "<label>"`)
    /// or strict JSON (`{"<N>":{"<S>":"<label>"}}`) unit catalog, seeded with built-in defaults.
    pub fn parse(text: &str) -> Result<Self, SdkError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(SdkError::InvalidInput("unit catalog cannot be empty"));
        }
        if trimmed.starts_with('{') {
            Self::parse_strict_json(trimmed)
        } else {
            Self::parse_strict_toml(text)
        }
    }

    fn parse_strict_toml(text: &str) -> Result<Self, SdkError> {
        let mut catalog = Self::default();
        let mut seen = BTreeMap::new();
        let mut current_ns: Option<u16> = None;
        let mut count = 0usize;
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                let ns_str = sec
                    .strip_prefix("namespace.")
                    .ok_or(SdkError::InvalidInput("expected [namespace.<id>] section"))?;
                current_ns = Some(parse_ns(ns_str)?);
                continue;
            }
            let (lhs, rhs) = line.split_once('=').ok_or(SdkError::InvalidInput(
                "expected key = \"unit\" in unit catalog",
            ))?;
            let key = lhs.trim();
            let val = parse_quoted_label(rhs.trim())?;
            let (ns, slot) = parse_toml_key(key, current_ns)?;
            if seen.insert((ns, slot), ()).is_some() {
                return Err(SdkError::InvalidInput(
                    "duplicate (namespace_id, slot_id) in unit catalog",
                ));
            }
            catalog.insert(ns, slot, val)?;
            count += 1;
        }
        if count == 0 {
            return Err(SdkError::InvalidInput("unit catalog defines zero mappings"));
        }
        Ok(catalog)
    }

    fn parse_strict_json(s: &str) -> Result<Self, SdkError> {
        let mut catalog = Self::default();
        let mut seen = BTreeMap::new();
        let mut i = expect_json_byte(s.as_bytes(), 0, b'{')?;
        let bytes = s.as_bytes();
        i = skip_ws(bytes, i);
        if bytes.get(i) == Some(&b'}') {
            return Err(SdkError::InvalidInput("unit catalog defines zero mappings"));
        }
        loop {
            let (ns_str, next_i) = read_json_string(s, i)?;
            let ns = parse_ns(ns_str)?;
            i = expect_json_byte(bytes, next_i, b':')?;
            i = parse_json_slot_object(s, i, ns, &mut catalog, &mut seen)?;
            i = skip_ws(bytes, i);
            match bytes.get(i) {
                Some(&b',') => i = skip_ws(bytes, i + 1),
                Some(&b'}') => {
                    i = skip_ws(bytes, i + 1);
                    break;
                }
                _ => return Err(SdkError::InvalidInput("malformed JSON unit catalog")),
            }
        }
        if i != bytes.len() || seen.is_empty() {
            return Err(SdkError::InvalidInput(
                "trailing or empty JSON unit catalog",
            ));
        }
        Ok(catalog)
    }
}

fn parse_json_slot_object(
    s: &str,
    start: usize,
    ns: u16,
    catalog: &mut UnitCatalog,
    seen: &mut BTreeMap<(u16, u8), ()>,
) -> Result<usize, SdkError> {
    let bytes = s.as_bytes();
    let mut i = expect_json_byte(bytes, start, b'{')?;
    i = skip_ws(bytes, i);
    if bytes.get(i) == Some(&b'}') {
        return Err(SdkError::InvalidInput(
            "empty namespace slot object in unit catalog",
        ));
    }
    loop {
        let (slot_str, next_i) = read_json_string(s, i)?;
        let slot = parse_slot(slot_str.strip_prefix("slot_").unwrap_or(slot_str))?;
        i = expect_json_byte(bytes, next_i, b':')?;
        let (label, val_end) = read_json_string(s, skip_ws(bytes, i))?;
        if seen.insert((ns, slot), ()).is_some() {
            return Err(SdkError::InvalidInput(
                "duplicate (namespace_id, slot_id) in unit catalog",
            ));
        }
        catalog.insert(ns, slot, label)?;
        i = skip_ws(bytes, val_end);
        match bytes.get(i) {
            Some(&b',') => i = skip_ws(bytes, i + 1),
            Some(&b'}') => return Ok(i + 1),
            _ => {
                return Err(SdkError::InvalidInput(
                    "malformed JSON slot map in unit catalog",
                ));
            }
        }
    }
}

fn parse_toml_key(key: &str, section_ns: Option<u16>) -> Result<(u16, u8), SdkError> {
    if let Some(rest) = key.strip_prefix("ns_") {
        let (ns_part, slot_part) = rest
            .split_once("_slot_")
            .ok_or(SdkError::InvalidInput("expected ns_<id>_slot_<0|1>"))?;
        if section_ns.is_some() {
            return Err(SdkError::InvalidInput(
                "do not mix [namespace.<id>] sections with ns_<id>_slot_<s > keys",
            ));
        }
        return Ok((parse_ns(ns_part)?, parse_slot(slot_part)?));
    }
    let ns = section_ns.ok_or(SdkError::InvalidInput(
        "slot_<0|1> requires an enclosing [namespace.<id>] section",
    ))?;
    let slot_part = key
        .strip_prefix("slot_")
        .ok_or(SdkError::InvalidInput("expected slot_0 or slot_1"))?;
    Ok((ns, parse_slot(slot_part)?))
}

fn parse_ns(raw: &str) -> Result<u16, SdkError> {
    let ns: u16 = raw
        .parse()
        .ok()
        .filter(|n: &u16| *n > 0 && n.to_string() == raw)
        .ok_or(SdkError::InvalidInput("invalid canonical namespace_id"))?;
    Ok(ns)
}

fn parse_slot(raw: &str) -> Result<u8, SdkError> {
    let slot: u8 = raw
        .parse()
        .ok()
        .filter(|s: &u8| usize::from(*s) < MAX_QUOTA_SLOTS && s.to_string() == raw)
        .ok_or(SdkError::InvalidInput("slot_id must be 0 or 1"))?;
    Ok(slot)
}

fn parse_quoted_label(raw: &str) -> Result<&str, SdkError> {
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or(SdkError::InvalidInput("unit label must be a quoted string"))?;
    if inner.contains('"') || inner.contains('\\') {
        return Err(SdkError::InvalidInput(
            "escapes forbidden in canonical unit label",
        ));
    }
    Ok(inner)
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn expect_json_byte(bytes: &[u8], start: usize, expected: u8) -> Result<usize, SdkError> {
    let i = skip_ws(bytes, start);
    if bytes.get(i) != Some(&expected) {
        return Err(SdkError::InvalidInput("malformed JSON unit catalog"));
    }
    Ok(skip_ws(bytes, i + 1))
}

fn read_json_string(s: &str, start: usize) -> Result<(&str, usize), SdkError> {
    let bytes = s.as_bytes();
    let i = skip_ws(bytes, start);
    if bytes.get(i) != Some(&b'"') {
        return Err(SdkError::InvalidInput(
            "expected JSON string in unit catalog",
        ));
    }
    let mut end = i + 1;
    while end < bytes.len() && bytes[end] != b'"' {
        if bytes[end] == b'\\' || bytes[end] < 0x20 {
            return Err(SdkError::InvalidInput(
                "escapes and control bytes forbidden in unit catalog string",
            ));
        }
        end += 1;
    }
    if bytes.get(end) != Some(&b'"') {
        return Err(SdkError::InvalidInput(
            "unterminated JSON string in unit catalog",
        ));
    }
    Ok((&s[i + 1..end], end + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_catalog_defaults_and_strict_toml_and_json_parsing() {
        let def = UnitCatalog::new();
        assert_eq!(def.unit_label(1, 0), "operations");
        assert_eq!(def.unit_label(1, 1), "bytes");
        assert_eq!(def.unit_label(2, 0), "slot_0");
        assert_eq!(def.unit_label(2, 1), "slot_1");

        let toml_cat = UnitCatalog::parse(
            "# Warehouse units\n[namespace.2]\nslot_0 = \"queries\"\nslot_1 = \"rows\"\n",
        )
        .unwrap();
        assert_eq!(toml_cat.unit_label(1, 1), "bytes");
        assert_eq!(toml_cat.unit_label(2, 0), "queries");
        assert_eq!(toml_cat.unit_label(2, 1), "rows");

        let flat_cat =
            UnitCatalog::parse("ns_3_slot_0 = \"requests\"\nns_3_slot_1 = \"credits\"\n").unwrap();
        assert_eq!(flat_cat.unit_label(3, 0), "requests");
        assert_eq!(flat_cat.unit_label(3, 1), "credits");

        let json_cat =
            UnitCatalog::parse("{\"2\": {\"0\": \"queries\", \"1\": \"rows\"}}").unwrap();
        assert_eq!(json_cat.unit_label(2, 0), "queries");
        assert_eq!(json_cat.unit_label(2, 1), "rows");

        // Fail-closed rejections: invalid slot, zero namespace, duplicate entry, non-canonical label.
        assert!(UnitCatalog::parse("ns_0_slot_0 = \"bad\"").is_err());
        assert!(UnitCatalog::parse("ns_2_slot_2 = \"bad\"").is_err());
        assert!(UnitCatalog::parse("ns_2_slot_0 = \"UPPER\"").is_err());
        assert!(UnitCatalog::parse("ns_2_slot_0 = \"ok\"\nns_2_slot_0 = \"dup\"\n").is_err());
    }
}
