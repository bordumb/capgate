//! Fail-closed PostgreSQL transport security policy (`EE Spec 0003 §3.4`).
//!
//! `PostgresTlsMode::DisableLoopbackOnly` restricts unencrypted PostgreSQL sockets strictly to
//! local Unix domain socket directories and literal loopback IP addresses (`127.0.0.0/8`, `::1`).
//! `PostgresTlsMode::Require` enforces TLS 1.2/1.3 negotiation via `rustls` (`sslmode=require`)
//! with optional pinned root CA certificates, failing closed before any query executes if TLS
//! negotiation fails or the server refuses SSL.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use capgate_runtime::RuntimeError;
use postgres::{
    Client, Config, NoTls,
    config::{Host, SslMode},
};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use std::net::IpAddr;
use tokio_postgres_rustls::MakeRustlsConnect;

/// Explicit PostgreSQL transport encryption policy (`EE Spec 0003 §3.4`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PostgresTlsMode {
    /// Permit `NoTls` strictly for local Unix domain sockets and literal loopback IPs
    /// (`127.0.0.1`, `::1`). Any non-loopback IP or remote hostname is rejected fail-closed
    /// before opening a socket.
    #[default]
    DisableLoopbackOnly,
    /// Require TLS 1.2/1.3 transport encryption (`sslmode=require`). When `pinned_root_certs_der`
    /// is non-empty, server certificates must chain strictly to those pinned roots; when empty,
    /// platform native root certificates are loaded (failing closed if none are available).
    Require { pinned_root_certs_der: Vec<Vec<u8>> },
}

impl PostgresTlsMode {
    /// Require TLS using platform native root certificates.
    pub fn require_system_roots() -> Self {
        Self::Require {
            pinned_root_certs_der: Vec::new(),
        }
    }

    /// Require TLS pinned strictly to one or more DER-encoded root CA certificates.
    pub fn require_pinned_roots(certs_der: Vec<Vec<u8>>) -> Result<Self, RuntimeError> {
        if certs_der.is_empty() || certs_der.iter().any(Vec::is_empty) {
            return Err(RuntimeError::Conflict(
                "require_pinned_roots expects at least one non-empty DER certificate",
            ));
        }
        let _ = build_root_store(&certs_der)?;
        Ok(Self::Require {
            pinned_root_certs_der: certs_der,
        })
    }
}

/// Parse PEM (`-----BEGIN CERTIFICATE-----`) or single raw DER certificate bytes into DER blobs.
pub fn parse_pem_or_der_certificates(raw: &[u8]) -> Result<Vec<Vec<u8>>, RuntimeError> {
    if raw.is_empty() {
        return Err(RuntimeError::Conflict("empty TLS CA certificate bundle"));
    }
    if let Ok(text) = core::str::from_utf8(raw)
        && text.contains("-----BEGIN CERTIFICATE-----")
    {
        return parse_pem_blocks(text);
    }
    let der = raw.to_vec();
    let _ = build_root_store(core::slice::from_ref(&der))?;
    Ok(vec![der])
}

/// Parse PEM (`-----BEGIN PRIVATE KEY-----`) or raw PKCS#8 DER private key bytes into DER.
pub fn parse_pem_or_der_pkcs8_private_key(raw: &[u8]) -> Result<Vec<u8>, RuntimeError> {
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    if raw.is_empty() {
        return Err(RuntimeError::Conflict("empty PKCS#8 private key"));
    }
    if let Ok(text) = core::str::from_utf8(raw)
        && text.contains("-----BEGIN ")
    {
        let start = text.find(BEGIN).ok_or(RuntimeError::Conflict(
            "expected PKCS#8 PEM block (-----BEGIN PRIVATE KEY-----)",
        ))?;
        let after = &text[start + BEGIN.len()..];
        let end = after.find(END).ok_or(RuntimeError::Conflict(
            "unterminated PKCS#8 PEM private key block",
        ))?;
        let b64: String = after[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = BASE64_STD
            .decode(b64.as_bytes())
            .map_err(|_| RuntimeError::Conflict("invalid base64 in PKCS#8 PEM private key"))?;
        if der.is_empty() {
            return Err(RuntimeError::Conflict("empty PKCS#8 PEM payload"));
        }
        return Ok(der);
    }
    Ok(raw.to_vec())
}

fn parse_pem_blocks(text: &str) -> Result<Vec<Vec<u8>>, RuntimeError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let end = after_begin
            .find(END)
            .ok_or(RuntimeError::Conflict("unterminated PEM certificate block"))?;
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = BASE64_STD
            .decode(b64.as_bytes())
            .map_err(|_| RuntimeError::Conflict("invalid base64 in PEM certificate"))?;
        if der.is_empty() {
            return Err(RuntimeError::Conflict("empty PEM certificate payload"));
        }
        certs.push(der);
        rest = &after_begin[end + END.len()..];
    }
    if certs.is_empty() {
        return Err(RuntimeError::Conflict(
            "no PEM certificates found in bundle",
        ));
    }
    let _ = build_root_store(&certs)?;
    Ok(certs)
}

/// Validate `conn_str` against `tls_mode` and open a PostgreSQL [`Client`], failing closed before
/// running any query if loopback bounds or TLS requirements are violated.
pub fn connect_postgres_checked(
    conn_str: &str,
    tls_mode: &PostgresTlsMode,
) -> Result<Client, RuntimeError> {
    let mut config: Config = conn_str
        .parse()
        .map_err(|_| RuntimeError::Conflict("invalid PostgreSQL connection string"))?;
    if config.get_hosts().is_empty() {
        return Err(RuntimeError::Conflict(
            "PostgreSQL connection string must specify an explicit host or socket path",
        ));
    }
    match tls_mode {
        PostgresTlsMode::DisableLoopbackOnly => {
            verify_all_hosts_loopback_or_unix(&config)?;
            config
                .connect(NoTls)
                .map_err(|e| RuntimeError::State(format!("postgres loopback connect error: {e}")))
        }
        PostgresTlsMode::Require {
            pinned_root_certs_der,
        } => {
            if config.get_ssl_mode() == SslMode::Disable {
                return Err(RuntimeError::Conflict(
                    "PostgresTlsMode::Require forbids sslmode=disable in connection string",
                ));
            }
            config.ssl_mode(SslMode::Require);
            let tls_connector = build_rustls_connector(pinned_root_certs_der)?;
            config
                .connect(tls_connector)
                .map_err(|e| RuntimeError::State(format!("postgres TLS connect failed: {e}")))
        }
    }
}

fn verify_all_hosts_loopback_or_unix(config: &Config) -> Result<(), RuntimeError> {
    for host in config.get_hosts() {
        match host {
            #[cfg(unix)]
            Host::Unix(_) => {}
            Host::Tcp(raw) => {
                let ip: IpAddr = raw.parse().map_err(|_| {
                    RuntimeError::Conflict(
                        "PostgresTlsMode::DisableLoopbackOnly forbids non-literal/remote TCP hostnames; use 127.0.0.1, ::1, Unix socket, or PostgresTlsMode::Require",
                    )
                })?;
                if !ip.is_loopback() {
                    return Err(RuntimeError::Conflict(
                        "PostgresTlsMode::DisableLoopbackOnly rejects non-loopback PostgreSQL IP host",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn build_rustls_connector(pinned_roots_der: &[Vec<u8>]) -> Result<MakeRustlsConnect, RuntimeError> {
    let roots = build_root_store(pinned_roots_der)?;
    let tls_cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(MakeRustlsConnect::new(tls_cfg))
}

fn build_root_store(pinned_roots_der: &[Vec<u8>]) -> Result<RootCertStore, RuntimeError> {
    let mut store = RootCertStore::empty();
    if pinned_roots_der.is_empty() {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            store
                .add(cert)
                .map_err(|_| RuntimeError::Conflict("invalid native root CA certificate"))?;
        }
    } else {
        for raw in pinned_roots_der {
            store
                .add(CertificateDer::from(raw.clone()))
                .map_err(|_| RuntimeError::Conflict("invalid pinned root CA DER certificate"))?;
        }
    }
    if store.is_empty() {
        return Err(RuntimeError::Conflict(
            "TLS RootCertStore contains zero trusted CA certificates",
        ));
    }
    Ok(store)
}
