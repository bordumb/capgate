//! Secretless credential custody, destination route pinning, and outbound response redaction
//! (`Spec 0009`, `EE Spec 0001 §4.1`). Callers never see or hold upstream credentials.

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use capgate_protocol::{CanonicalName, MatchMode, ResourceScope, ScopeKind, to_hex};
use capgate_runtime::RuntimeError;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use zeroize::Zeroizing;

const REDACTED_MARKER: &[u8] = b"[REDACTED-BY-CAPGATE-VAULT]";
const MIN_VAULT_SECRET_BYTES: usize = 8;
const MAX_VAULT_SECRET_BYTES: usize = 4096;

/// Zeroize-on-drop credential bytes whose `Debug` impl never prints secret contents.
pub struct SecretValue {
    bytes: Zeroizing<Vec<u8>>,
}

impl SecretValue {
    pub fn new(raw: Vec<u8>) -> Result<Self, RuntimeError> {
        if raw.len() < MIN_VAULT_SECRET_BYTES || raw.len() > MAX_VAULT_SECRET_BYTES {
            return Err(RuntimeError::Conflict(
                "vault secret must be 8..=4096 bytes",
            ));
        }
        if raw.iter().any(|&b| b < 0x20 || b == 0x7f) {
            return Err(RuntimeError::Conflict(
                "vault header secret must not contain ASCII control bytes or CRLF",
            ));
        }
        Ok(Self {
            bytes: Zeroizing::new(raw),
        })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl core::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Outbound HTTP authentication header injection scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthInjectionScheme {
    BearerToken,
    CustomHeader(CanonicalName),
}

/// Operator-pinned destination mapping a `ResourcePath` prefix to a single local TLS-terminating
/// egress sidecar (`127.0.0.1:<port>` or `[::1]:<port>`) and vault secret identifier (`Spec 0009`).
///
/// Because `capgate-ee-broker` operates without an in-process TLS stack, non-loopback `host_port`
/// destinations are rejected fail-closed so credentials can never traverse an unencrypted remote
/// network or target cloud link-local metadata endpoints (`169.254.169.254`).
#[derive(Debug, Clone)]
pub struct PinnedServiceRoute {
    namespace_id: u16,
    route_prefix: ResourceScope,
    host_port: String,
    base_path: String,
    scheme: AuthInjectionScheme,
    secret_id: CanonicalName,
}

impl PinnedServiceRoute {
    pub fn new(
        namespace_id: u16,
        route_prefix: ResourceScope,
        host_port: &str,
        base_path: &str,
        scheme: AuthInjectionScheme,
        secret_id: CanonicalName,
    ) -> Result<Self, RuntimeError> {
        if namespace_id < 2 || route_prefix.kind() != ScopeKind::ResourcePath {
            return Err(RuntimeError::Conflict(
                "pinned service route requires namespace_id >= 2 and ResourcePath scope",
            ));
        }
        validate_host_port(host_port)?;
        validate_base_path(base_path)?;
        Ok(Self {
            namespace_id,
            route_prefix,
            host_port: host_port.to_owned(),
            base_path: base_path.to_owned(),
            scheme,
            secret_id,
        })
    }

    pub fn namespace_id(&self) -> u16 {
        self.namespace_id
    }
    pub fn route_prefix(&self) -> &ResourceScope {
        &self.route_prefix
    }
    pub fn host_port(&self) -> &str {
        &self.host_port
    }
    pub fn base_path(&self) -> &str {
        &self.base_path
    }
    pub fn scheme(&self) -> &AuthInjectionScheme {
        &self.scheme
    }
    pub fn secret_id(&self) -> &CanonicalName {
        &self.secret_id
    }
}

/// Resolved route + borrowed credential material used strictly inside the broker transport.
pub(crate) struct ResolvedServiceCall<'a> {
    pub host_port: &'a str,
    pub request_path: String,
    pub auth_header_name: String,
    pub auth_header_value: Zeroizing<String>,
}

/// In-memory secretless credential vault and pinned destination directory.
#[derive(Default)]
pub struct SecretlessVault {
    secrets: BTreeMap<CanonicalName, SecretValue>,
    routes: Vec<PinnedServiceRoute>,
}

impl SecretlessVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_secret(
        &mut self,
        secret_id: CanonicalName,
        secret: SecretValue,
    ) -> Result<(), RuntimeError> {
        if self.secrets.contains_key(&secret_id) {
            return Err(RuntimeError::Conflict("duplicate secret_id in vault"));
        }
        self.secrets.insert(secret_id, secret);
        Ok(())
    }

    pub fn register_route(&mut self, route: PinnedServiceRoute) -> Result<(), RuntimeError> {
        if !self.secrets.contains_key(route.secret_id()) {
            return Err(RuntimeError::Conflict(
                "pinned route references unregistered vault secret_id",
            ));
        }
        if self
            .routes
            .iter()
            .any(|r| r.namespace_id == route.namespace_id && r.route_prefix == route.route_prefix)
        {
            return Err(RuntimeError::Conflict(
                "duplicate pinned service route for namespace and prefix",
            ));
        }
        self.routes.push(route);
        Ok(())
    }

    pub(crate) fn resolve_target(
        &self,
        namespace_id: u16,
        target: &ResourceScope,
    ) -> Result<ResolvedServiceCall<'_>, RuntimeError> {
        let best = self
            .routes
            .iter()
            .filter(|r| r.namespace_id == namespace_id && r.route_prefix.contains(target))
            .max_by_key(|r| r.route_prefix.path_str().len())
            .ok_or(RuntimeError::Conflict(
                "no pinned service route matches target resource",
            ))?;
        let secret = self
            .secrets
            .get(&best.secret_id)
            .ok_or(RuntimeError::Conflict("missing secret for pinned route"))?;
        let sec_str = core::str::from_utf8(secret.as_bytes())
            .map_err(|_| RuntimeError::Conflict("non-UTF8 HTTP header secret"))?;
        let (auth_header_name, auth_header_value) = match &best.scheme {
            AuthInjectionScheme::BearerToken => (
                "Authorization".to_owned(),
                Zeroizing::new(format!("Bearer {sec_str}")),
            ),
            AuthInjectionScheme::CustomHeader(h) => {
                (h.as_str().to_owned(), Zeroizing::new(sec_str.to_owned()))
            }
        };
        let suffix = target
            .path_str()
            .strip_prefix(best.route_prefix.path_str())
            .unwrap_or("");
        let request_path = if best.base_path == "/" {
            format!("/{}{}", best.route_prefix.path_str(), suffix)
        } else {
            format!("{}{}", best.base_path, suffix)
        };
        Ok(ResolvedServiceCall {
            host_port: &best.host_port,
            request_path,
            auth_header_name,
            auth_header_value,
        })
    }

    pub(crate) fn resolve_reconcile_endpoint(
        &self,
        namespace_id: u16,
        target: &ResourceScope,
        idempotency_hex: &str,
    ) -> Result<ResolvedServiceCall<'_>, RuntimeError> {
        let mut resolved = self.resolve_target(namespace_id, target)?;
        resolved.request_path = format!("/_idempotency/{idempotency_hex}");
        Ok(resolved)
    }

    /// Parse an operator vault JSON configuration (`secrets` + `routes`) from private file bytes.
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, RuntimeError> {
        let doc: Value = serde_json::from_slice(raw)
            .map_err(|_| RuntimeError::Conflict("invalid JSON in vault config"))?;
        let mut vault = Self::new();
        let secrets = doc
            .get("secrets")
            .and_then(Value::as_array)
            .ok_or(RuntimeError::Conflict("vault config missing secrets array"))?;
        for item in secrets {
            let (id, secret) = parse_json_secret(item)?;
            vault.insert_secret(id, secret)?;
        }
        let routes = doc
            .get("routes")
            .and_then(Value::as_array)
            .ok_or(RuntimeError::Conflict("vault config missing routes array"))?;
        for item in routes {
            vault.register_route(parse_json_route(item)?)?;
        }
        Ok(vault)
    }

    /// Scrub any registered raw secret sequence from upstream response bytes so credentials can
    /// never leak back into caller tool outputs or receipts.
    pub fn redact_output(&self, raw: &[u8]) -> Vec<u8> {
        let mut current = raw.to_vec();
        for sec in self.secrets.values() {
            let needle = sec.as_bytes();
            if !needle.is_empty() {
                current = replace_subslice(&current, needle, REDACTED_MARKER);
            }
        }
        current
    }

    /// Detect whether `candidate` contains any registered vault secret in raw UTF-8, lowercase/upper
    /// hex, 0/1/2-byte aligned Base64/Base64url (catching `Authorization: Basic` prefixes),
    /// RFC 3986/full/`x-www-form-urlencoded` percent encodings, or partial `%XX` percent-encoding
    /// (`EE Spec 0004 §3.2.1`, `EE Spec 0006 §3.2.1`).
    pub fn contains_any_secret_encoding(&self, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        let cand_lower = candidate.to_ascii_lowercase();
        let decoded_pct = candidate
            .contains('%')
            .then(|| percent_decode_bounded(candidate, false));
        let decoded_form = (candidate.contains('%') || candidate.contains('+'))
            .then(|| percent_decode_bounded(candidate, true));
        for sec in self.secrets.values() {
            let s = sec.as_bytes();
            if secret_matches_any_encoding(s, candidate, &cand_lower) {
                return true;
            }
            if let Some(ref d) = decoded_pct
                && secret_matches_any_encoding(s, d, &d.to_ascii_lowercase())
            {
                return true;
            }
            if let Some(ref d) = decoded_form
                && secret_matches_any_encoding(s, d, &d.to_ascii_lowercase())
            {
                return true;
            }
        }
        false
    }

    /// Detect whether raw `candidate` bytes contain any registered vault secret in raw byte form
    /// or any supported text/URL/hex/Base64 encoding (`EE Spec 0006 §3.2.1`).
    pub fn contains_any_secret_encoding_bytes(&self, candidate: &[u8]) -> bool {
        if candidate.is_empty() {
            return false;
        }
        for sec in self.secrets.values() {
            let needle = sec.as_bytes();
            if !needle.is_empty() && contains_subslice(candidate, needle) {
                return true;
            }
        }
        let lossy = String::from_utf8_lossy(candidate);
        self.contains_any_secret_encoding(&lossy)
    }
}

fn secret_matches_any_encoding(secret_bytes: &[u8], candidate: &str, cand_lower: &str) -> bool {
    if secret_bytes.is_empty() {
        return false;
    }
    if let Ok(raw_str) = core::str::from_utf8(secret_bytes)
        && candidate.contains(raw_str)
    {
        return true;
    }
    let hex_low = Zeroizing::new(to_hex(secret_bytes));
    if cand_lower.contains(hex_low.as_str()) {
        return true;
    }
    if matches_aligned_base64(secret_bytes, candidate) {
        return true;
    }
    for pct in [
        Zeroizing::new(percent_encode_lower(secret_bytes, false, false)),
        Zeroizing::new(percent_encode_lower(secret_bytes, true, false)),
        Zeroizing::new(percent_encode_lower(secret_bytes, false, true)),
    ] {
        if cand_lower.contains(pct.as_str()) {
            return true;
        }
    }
    false
}

/// Check invariant interior Base64 and Base64url substrings across all 3 byte-alignment offsets
/// (`0`, `1`, `2`), catching shifted encodings such as `Authorization: Basic base64("user:" + secret)`.
fn matches_aligned_base64(secret_bytes: &[u8], candidate: &str) -> bool {
    for enc in [
        Zeroizing::new(STANDARD.encode(secret_bytes)),
        Zeroizing::new(STANDARD_NO_PAD.encode(secret_bytes)),
        Zeroizing::new(URL_SAFE.encode(secret_bytes)),
        Zeroizing::new(URL_SAFE_NO_PAD.encode(secret_bytes)),
    ] {
        if candidate.contains(enc.as_str()) {
            return true;
        }
    }
    let n_bits = secret_bytes.len() * 8;
    for offset in 0usize..3 {
        let mut padded = Zeroizing::new(vec![0u8; offset + secret_bytes.len()]);
        padded[offset..].copy_from_slice(secret_bytes);
        let start = match offset {
            0 => 0,
            1 => 2,
            _ => 3,
        };
        let end = (offset * 8 + n_bits) / 6;
        if end <= start {
            continue;
        }
        for full in [
            Zeroizing::new(STANDARD_NO_PAD.encode(padded.as_slice())),
            Zeroizing::new(URL_SAFE_NO_PAD.encode(padded.as_slice())),
        ] {
            if let Some(slice) = full.get(start..end)
                && !slice.is_empty()
                && candidate.contains(slice)
            {
                return true;
            }
        }
    }
    false
}

fn percent_decode_bounded(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode_lower(bytes: &[u8], encode_all: bool, space_as_plus: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if space_as_plus && b == b' ' {
            out.push('+');
        } else if !encode_all
            && (b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        {
            out.push((b as char).to_ascii_lowercase());
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn replace_subslice(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0usize;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

fn validate_host_port(host_port: &str) -> Result<(), RuntimeError> {
    let addr: SocketAddr = host_port.parse().map_err(|_| {
        RuntimeError::Conflict(
            "pinned service route host_port must be a literal loopback SocketAddr (127.0.0.1:<port> or [::1]:<port>)",
        )
    })?;
    if addr.port() == 0 || !addr.ip().is_loopback() {
        return Err(RuntimeError::Conflict(
            "pinned service route requires a local loopback TLS-terminating egress sidecar (non-loopback IPs are forbidden)",
        ));
    }
    Ok(())
}

fn parse_json_secret(item: &Value) -> Result<(CanonicalName, SecretValue), RuntimeError> {
    let id_raw = item
        .get("id")
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict("vault secret entry missing id"))?;
    let val_raw = item
        .get("value")
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict("vault secret entry missing value"))?;
    Ok((
        CanonicalName::parse(id_raw)?,
        SecretValue::new(val_raw.as_bytes().to_vec())?,
    ))
}

fn parse_json_route(item: &Value) -> Result<PinnedServiceRoute, RuntimeError> {
    let ns_u64 = item
        .get("namespace_id")
        .and_then(Value::as_u64)
        .ok_or(RuntimeError::Conflict("vault route missing namespace_id"))?;
    let ns = u16::try_from(ns_u64)
        .map_err(|_| RuntimeError::Conflict("vault route namespace_id exceeds u16"))?;
    let prefix = item
        .get("prefix")
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict("vault route missing prefix"))?;
    let mode = match item.get("match_mode").and_then(Value::as_str) {
        Some("exact") => MatchMode::Exact,
        Some("prefix") | None => MatchMode::PrefixSubtree,
        _ => return Err(RuntimeError::Conflict("vault route invalid match_mode")),
    };
    let host_port = item
        .get("host_port")
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict("vault route missing host_port"))?;
    let base_path = item
        .get("base_path")
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict("vault route missing base_path"))?;
    let scheme = parse_json_scheme(item)?;
    let sec_id = item
        .get("secret_id")
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict("vault route missing secret_id"))?;
    PinnedServiceRoute::new(
        ns,
        ResourceScope::parse_resource(mode, prefix)?,
        host_port,
        base_path,
        scheme,
        CanonicalName::parse(sec_id)?,
    )
}

fn parse_json_scheme(item: &Value) -> Result<AuthInjectionScheme, RuntimeError> {
    if let Some("bearer") = item.get("scheme").and_then(Value::as_str) {
        return Ok(AuthInjectionScheme::BearerToken);
    }
    if let Some(hdr) = item.get("header").and_then(Value::as_str) {
        return Ok(AuthInjectionScheme::CustomHeader(CanonicalName::parse(
            hdr,
        )?));
    }
    Err(RuntimeError::Conflict(
        "vault route requires scheme=\"bearer\" or header=\"<CanonicalName>\"",
    ))
}

fn validate_base_path(base_path: &str) -> Result<(), RuntimeError> {
    if !base_path.starts_with('/')
        || base_path.contains("..")
        || (base_path.len() > 1 && base_path.ends_with('/'))
        || !base_path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return Err(RuntimeError::Conflict(
            "invalid base_path in pinned service route",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_detects_shifted_basic_auth_base64_and_partial_percent_encoding() {
        let mut vault = SecretlessVault::new();
        let secret = "vlt_Secret_Token_2026!";
        vault
            .insert_secret(
                CanonicalName::parse("api-tok").expect("id"),
                SecretValue::new(secret.as_bytes().to_vec()).expect("sec"),
            )
            .expect("insert");

        // 0 mod 3 prefix ("usr:" -> 4 bytes is 1 mod 3; "us:" -> 3 bytes is 0 mod 3; "user:" -> 5 bytes is 2 mod 3)
        let basic_0 = STANDARD.encode(format!("us:{secret}"));
        let basic_1 = STANDARD.encode(format!(":{secret}"));
        let basic_2 = STANDARD.encode(format!("user:{secret}"));
        assert!(vault.contains_any_secret_encoding(&format!("Authorization: Basic {basic_0}")));
        assert!(vault.contains_any_secret_encoding(&format!("Authorization: Basic {basic_1}")));
        assert!(vault.contains_any_secret_encoding(&format!("Authorization: Basic {basic_2}")));

        // Partial percent-encoding (only a single character encoded)
        assert!(vault.contains_any_secret_encoding("token=vlt_%53ecret_Token_2026!"));
        assert!(vault.contains_any_secret_encoding("token=vlt_Secret_Token_2026%21"));
        assert!(!vault.contains_any_secret_encoding("Authorization: Basic dXNlcjpwdWJsaWM="));
    }
}
