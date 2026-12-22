//! Local owner credential custody and multi-encoding reply/error leak scrubbing (`Spec 0034 §3.3`).

use crate::error::ConnectorError;
use base64ct::{Base64, Base64Url, Base64UrlUnpadded, Encoding};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use zeroize::Zeroizing;

/// Exact encodings searched when scrubbing replies, logs, and errors (`Spec 0034 §3.3.3`).
pub const SCRUBBED_ENCODINGS: &[&str] = &[
    "raw",
    "url_lower",
    "url_upper",
    "base64_std",
    "base64_url",
    "base64_url_unpadded",
    "hex_lower",
    "hex_upper",
];

const MAX_CREDENTIAL_BYTES: usize = 16 * 1024;
const MIN_ENCODED_SCRUB_BYTES: usize = 6;

/// Zeroizing secret container whose `Debug` output never reveals key bytes.
#[derive(Clone)]
pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    pub fn new(bytes: Vec<u8>) -> Result<Self, ConnectorError> {
        if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL_BYTES {
            return Err(ConnectorError::CredentialMissing(
                "credential must be 1..=16384 bytes".into(),
            ));
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn from_trimmed_str(raw: &str) -> Result<Self, ConnectorError> {
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        Self::new(trimmed.as_bytes().to_vec())
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn as_utf8(&self) -> Result<&str, ConnectorError> {
        std::str::from_utf8(self.as_bytes())
            .map_err(|_| ConnectorError::CredentialMissing("credential must be valid UTF-8".into()))
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Owner-supplied credential bundle scoped to one connector's declared names.
#[derive(Clone, Default)]
pub struct CredentialStore {
    values: BTreeMap<String, SecretValue>,
}

impl fmt::Debug for CredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.values.keys().map(String::as_str).collect();
        f.debug_struct("CredentialStore")
            .field("names", &names)
            .finish()
    }
}

impl CredentialStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl Into<String>, secret: SecretValue) {
        self.values.insert(name.into(), secret);
    }

    /// Load a credential from a private file (rejects symlinks) or `env:<VAR_NAME>` using an
    /// explicit environment lookup closure (avoiding ambient process state in library code).
    pub fn load_source_with_env(
        &mut self,
        name: &str,
        source: &str,
        env_lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<(), ConnectorError> {
        let raw = if let Some(var_name) = source.strip_prefix("env:") {
            env_lookup(var_name).ok_or_else(|| {
                ConnectorError::CredentialMissing(format!(
                    "environment variable '{var_name}' for credential '{name}' is unset"
                ))
            })?
        } else {
            let path_str = source.strip_prefix("file:").unwrap_or(source);
            let path = Path::new(path_str);
            let meta = std::fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(ConnectorError::CredentialMissing(format!(
                    "credential file '{}' must be a regular non-symlink file",
                    path.display()
                )));
            }
            let bytes = std::fs::read(path)?;
            String::from_utf8(bytes).map_err(|_| {
                ConnectorError::CredentialMissing(format!("credential '{name}' must be UTF-8"))
            })?
        };
        self.insert(name.to_owned(), SecretValue::from_trimmed_str(&raw)?);
        Ok(())
    }

    /// Fetch only a credential explicitly declared by the connector header.
    pub fn get_declared(
        &self,
        declared: &[&str],
        name: &str,
    ) -> Result<&SecretValue, ConnectorError> {
        if !declared.contains(&name) {
            return Err(ConnectorError::CredentialUnauthorized(name.to_owned()));
        }
        self.values
            .get(name)
            .ok_or_else(|| ConnectorError::CredentialMissing(name.to_owned()))
    }

    /// Verify all declared credentials exist before admitting live requests.
    pub fn verify_all_declared(&self, declared: &[&str]) -> Result<(), ConnectorError> {
        for name in declared {
            if !self.values.contains_key(*name) {
                return Err(ConnectorError::CredentialMissing((*name).to_owned()));
            }
        }
        Ok(())
    }

    /// Return a restricted map containing ONLY the credentials declared by the connector.
    pub fn scoped_to(
        &self,
        declared: &[&str],
    ) -> Result<BTreeMap<String, SecretValue>, ConnectorError> {
        let mut out = BTreeMap::new();
        for name in declared {
            let val = self.get_declared(declared, name)?;
            out.insert((*name).to_owned(), val.clone());
        }
        Ok(out)
    }

    /// Refuse `data` if any held secret appears in raw or common encoded forms (`§3.3.3`).
    pub fn check_no_leak(&self, data: &[u8]) -> Result<(), ConnectorError> {
        for secret in self.values.values() {
            check_secret_absent(secret.as_bytes(), data)?;
        }
        Ok(())
    }
}

/// Check `haystack` against `secret` in all 7 documented encodings (`SCRUBBED_ENCODINGS`).
pub fn check_secret_absent(secret: &[u8], haystack: &[u8]) -> Result<(), ConnectorError> {
    if secret.is_empty() {
        return Ok(());
    }
    if contains_subslice(haystack, secret) {
        return Err(ConnectorError::CredentialLeakDetected { encoding: "raw" });
    }
    if secret.len() < MIN_ENCODED_SCRUB_BYTES {
        return Ok(());
    }
    let variants: [(&'static str, Vec<u8>); 7] = [
        ("url_lower", percent_encode_all(secret, false)),
        ("url_upper", percent_encode_all(secret, true)),
        ("base64_std", Base64::encode_string(secret).into_bytes()),
        ("base64_url", Base64Url::encode_string(secret).into_bytes()),
        (
            "base64_url_unpadded",
            Base64UrlUnpadded::encode_string(secret).into_bytes(),
        ),
        ("hex_lower", hex_encode(secret, false)),
        ("hex_upper", hex_encode(secret, true)),
    ];
    for (encoding, needle) in variants {
        if !needle.is_empty() && contains_subslice(haystack, &needle) {
            return Err(ConnectorError::CredentialLeakDetected { encoding });
        }
    }
    // Also check URL-encoded forms of non-unreserved characters (standard form/query encoding).
    let query_lower = percent_encode_component(secret, false);
    if query_lower != secret && contains_subslice(haystack, &query_lower) {
        return Err(ConnectorError::CredentialLeakDetected {
            encoding: "url_lower",
        });
    }
    let query_upper = percent_encode_component(secret, true);
    if query_upper != secret && contains_subslice(haystack, &query_upper) {
        return Err(ConnectorError::CredentialLeakDetected {
            encoding: "url_upper",
        });
    }
    Ok(())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn percent_encode_all(bytes: &[u8], upper: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 3);
    for &b in bytes {
        push_pct(&mut out, b, upper);
    }
    out
}

fn percent_encode_component(bytes: &[u8], upper: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b);
        } else {
            push_pct(&mut out, b, upper);
        }
    }
    out
}

fn push_pct(out: &mut Vec<u8>, b: u8, upper: bool) {
    let hex = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    out.push(b'%');
    out.push(hex[(b >> 4) as usize]);
    out.push(hex[(b & 0x0f) as usize]);
}

fn hex_encode(bytes: &[u8], upper: bool) -> Vec<u8> {
    let hex = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(hex[(b >> 4) as usize]);
        out.push(hex[(b & 0x0f) as usize]);
    }
    out
}
