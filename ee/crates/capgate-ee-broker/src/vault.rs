//! Secretless credential custody, destination route pinning, and outbound response redaction
//! (`Spec 0009`, `EE Spec 0001 §4.1`). Callers never see or hold upstream credentials.

use capgate_protocol::{CanonicalName, ResourceScope, ScopeKind};
use capgate_runtime::RuntimeError;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const REDACTED_MARKER: &[u8] = b"[REDACTED-BY-CAPGATE-VAULT]";

/// Zeroize-on-drop credential bytes whose `Debug` impl never prints secret contents.
pub struct SecretValue {
    bytes: Zeroizing<Vec<u8>>,
}

impl SecretValue {
    pub fn new(raw: Vec<u8>) -> Result<Self, RuntimeError> {
        if raw.is_empty() || raw.len() > 4096 {
            return Err(RuntimeError::Conflict(
                "vault secret must be 1..=4096 bytes",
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

/// Operator-pinned destination mapping a `ResourcePath` prefix to a single upstream authority and
/// vault secret identifier (`Spec 0009`).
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

    /// Scrub any registered raw secret sequence from upstream response bytes so credentials can
    /// never leak back into caller tool outputs or receipts.
    pub fn redact_output(&self, raw: &[u8]) -> Vec<u8> {
        let mut current = raw.to_vec();
        for sec in self.secrets.values() {
            let needle = sec.as_bytes();
            if needle.len() >= 4 {
                current = replace_subslice(&current, needle, REDACTED_MARKER);
            }
        }
        current
    }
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
    let Some((host, port_str)) = host_port.rsplit_once(':') else {
        return Err(RuntimeError::Conflict(
            "host_port must include explicit :port",
        ));
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| RuntimeError::Conflict("invalid port in host_port"))?;
    if host.is_empty()
        || port == 0
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(RuntimeError::Conflict(
            "invalid host in pinned service route",
        ));
    }
    Ok(())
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
