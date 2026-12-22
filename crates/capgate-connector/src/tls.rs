//! TLS client configuration, private-IP egress guard, and pure-Rust Ed25519 self-signed X.509
//! certificate generation for local fake TLS connector tests (`Spec 0034 §4.1.4, §4.3`).

use crate::error::ConnectorError;
use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signer, SigningKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;

/// Runtime transport policy attached when installing an `[http]` connector.
#[derive(Debug, Clone, Default)]
pub struct HttpRuntimePolicy {
    pub ca_pem: Option<Vec<u8>>,
    pub allowed_private_hosts: Vec<String>,
    pub origin_override: Option<(String, u16)>,
}

/// Resolve `(host, port)` once, refusing loopback/private/link-local/multicast IPs unless the
/// owner explicitly allowed that exact hostname (`Spec 0034 §4.1.4`).
pub fn resolve_and_guard_addr(
    host: &str,
    port: u16,
    allowed_private_hosts: &[String],
) -> Result<SocketAddr, ConnectorError> {
    let allow_private = allowed_private_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(host));
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| ConnectorError::NetworkRefused(format!("DNS resolve '{host}:{port}': {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(ConnectorError::NetworkRefused(format!(
            "DNS returned no addresses for '{host}'"
        )));
    }
    for addr in &addrs {
        if !allow_private && is_disallowed_ip(addr.ip()) {
            return Err(ConnectorError::NetworkRefused(format!(
                "refused private/loopback/non-public address {} for '{host}' (pass --allow-private-host {host} to allow explicitly)",
                addr.ip()
            )));
        }
    }
    Ok(addrs[0])
}

/// Returns `true` for loopback, RFC1918 private, link-local, ULA, CGNAT, unspecified, or multicast IPs.
pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_v4(v4),
        IpAddr::V6(v6) => is_disallowed_v6(v6),
    }
}

fn is_disallowed_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || o[0] == 0
}

fn is_disallowed_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_v4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
}

/// Build a `rustls` TLS client config using optional custom CA PEM or OS native root certs.
pub fn build_client_config(ca_pem: Option<&[u8]>) -> Result<Arc<ClientConfig>, ConnectorError> {
    let mut roots = RootCertStore::empty();
    if let Some(pem_bytes) = ca_pem {
        let certs = parse_pem_certificates(pem_bytes)?;
        if certs.is_empty() {
            return Err(ConnectorError::Tls(
                "custom CA PEM contained zero certificates".into(),
            ));
        }
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| ConnectorError::Tls(format!("invalid custom CA cert: {e}")))?;
        }
    } else {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err(ConnectorError::Tls(
                "no native root certificates available; supply --ca-cert".into(),
            ));
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ConnectorError::Tls(format!("TLS protocol init: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Parse a `ServerName` for TLS SNI and certificate hostname verification.
pub fn parse_server_name(host: &str) -> Result<ServerName<'static>, ConnectorError> {
    ServerName::try_from(host.to_owned())
        .map_err(|_| ConnectorError::Tls(format!("invalid TLS server name '{host}'")))
}

/// Parse one or more `-----BEGIN CERTIFICATE-----` PEM blocks into DER certificates.
pub fn parse_pem_certificates(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, ConnectorError> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| ConnectorError::Tls("CA PEM must be valid UTF-8".into()))?;
    let mut out = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" && in_block {
            let der = Base64::decode_vec(&b64)
                .map_err(|_| ConnectorError::Tls("invalid base64 in CA PEM".into()))?;
            out.push(CertificateDer::from(der));
            in_block = false;
        } else if in_block {
            b64.push_str(trimmed);
        }
    }
    if in_block {
        return Err(ConnectorError::Tls(
            "unterminated PEM certificate block".into(),
        ));
    }
    Ok(out)
}

/// Ephemeral self-signed loopback TLS identity (`127.0.0.1` + `localhost`) for `connector test`.
pub struct EphemeralLocalTls {
    pub ca_pem: Vec<u8>,
    pub server_config: Arc<ServerConfig>,
}

/// Generate an ephemeral Ed25519 CA + leaf X.509 v3 pair valid for `127.0.0.1` and `localhost`.
pub fn generate_local_test_tls() -> Result<EphemeralLocalTls, ConnectorError> {
    let mut ca_seed = [0u8; 32];
    let mut leaf_seed = [0u8; 32];
    getrandom::fill(&mut ca_seed)
        .map_err(|e| ConnectorError::Tls(format!("CSPRNG failed: {e}")))?;
    getrandom::fill(&mut leaf_seed)
        .map_err(|e| ConnectorError::Tls(format!("CSPRNG failed: {e}")))?;

    let ca_sk = SigningKey::from_bytes(&ca_seed);
    let ca_pk = ca_sk.verifying_key().to_bytes();
    let ca_tbs = build_x509_tbs(&ca_pk, &[0x01], "capgate-test-ca", "capgate-test-ca", true);
    let ca_sig = ca_sk.sign(&ca_tbs).to_bytes();
    let ca_der = der_seq(&[
        ca_tbs,
        der_seq(&[der_oid_ed25519()]),
        der_bit_string(&ca_sig),
    ]);

    let leaf_sk = SigningKey::from_bytes(&leaf_seed);
    let leaf_pk = leaf_sk.verifying_key().to_bytes();
    let leaf_tbs = build_x509_tbs(&leaf_pk, &[0x02], "capgate-test-ca", "localhost", false);
    let leaf_sig = ca_sk.sign(&leaf_tbs).to_bytes();
    let leaf_der = der_seq(&[
        leaf_tbs,
        der_seq(&[der_oid_ed25519()]),
        der_bit_string(&leaf_sig),
    ]);

    let pkcs8_der = build_ed25519_pkcs8(&leaf_seed);
    let ca_pem = encode_cert_pem(&ca_der);

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ConnectorError::Tls(format!("TLS server init: {e}")))?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_der), CertificateDer::from(ca_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der)),
        )
        .map_err(|e| ConnectorError::Tls(format!("TLS server cert bind: {e}")))?;
    Ok(EphemeralLocalTls {
        ca_pem,
        server_config: Arc::new(server_config),
    })
}

fn encode_cert_pem(der: &[u8]) -> Vec<u8> {
    let b64 = Base64::encode_string(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            pem.push_str(s);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem.into_bytes()
}

fn build_x509_tbs(
    pubkey: &[u8; 32],
    serial_bytes: &[u8],
    issuer_cn: &str,
    subject_cn: &str,
    is_ca: bool,
) -> Vec<u8> {
    let version = der_explicit(0, &der_int(&[0x02])); // v3
    let serial = der_int(serial_bytes);
    let sig_alg = der_seq(&[der_oid_ed25519()]);
    let validity = der_seq(&[
        der_tlv(0x17, b"250101000000Z"), // 2025-01-01
        der_tlv(0x17, b"350101000000Z"), // 2035-01-01
    ]);
    let spki = der_seq(&[der_seq(&[der_oid_ed25519()]), der_bit_string(pubkey)]);
    let exts = if is_ca {
        vec![ext_basic_constraints(true), ext_key_usage_ca()]
    } else {
        vec![
            ext_basic_constraints(false),
            ext_eku_server_auth(),
            ext_san_loopback(),
        ]
    };
    let extensions = der_explicit(3, &der_seq(&exts));
    der_seq(&[
        version,
        serial,
        sig_alg,
        der_cn(issuer_cn),
        validity,
        der_cn(subject_cn),
        spki,
        extensions,
    ])
}

fn ext_basic_constraints(is_ca: bool) -> Vec<u8> {
    // OID 2.5.29.19 (basicConstraints), critical = true
    let oid = der_tlv(0x06, &[0x55, 0x1d, 0x13]);
    let critical = der_tlv(0x01, &[0xff]);
    let seq = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    let val = der_tlv(0x04, &seq);
    der_seq(&[oid, critical, val])
}

fn ext_key_usage_ca() -> Vec<u8> {
    // OID 2.5.29.15 (keyUsage), critical = true, keyCertSign (bit 5 = 0x04 with 2 unused bits)
    let oid = der_tlv(0x06, &[0x55, 0x1d, 0x0f]);
    let critical = der_tlv(0x01, &[0xff]);
    let bits = der_tlv(0x03, &[0x02, 0x04]);
    let val = der_tlv(0x04, &bits);
    der_seq(&[oid, critical, val])
}

fn ext_eku_server_auth() -> Vec<u8> {
    // OID 2.5.29.37 (extKeyUsage): id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
    let oid = der_tlv(0x06, &[0x55, 0x1d, 0x25]);
    let server_auth = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
    let val = der_tlv(0x04, &der_seq(&[server_auth]));
    der_seq(&[oid, val])
}

fn ext_san_loopback() -> Vec<u8> {
    // OID 2.5.29.17 (subjectAltName): DNS:localhost + IP:127.0.0.1
    let oid = der_tlv(0x06, &[0x55, 0x1d, 0x11]);
    let dns = der_tlv(0x82, b"localhost");
    let ip = der_tlv(0x87, &[127, 0, 0, 1]);
    let val = der_tlv(0x04, &der_seq(&[dns, ip]));
    der_seq(&[oid, val])
}

fn build_ed25519_pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    let inner_key = der_tlv(0x04, seed);
    der_seq(&[
        der_int(&[0x00]),
        der_seq(&[der_oid_ed25519()]),
        der_tlv(0x04, &inner_key),
    ])
}

fn der_oid_ed25519() -> Vec<u8> {
    der_tlv(0x06, &[0x2b, 0x65, 0x70]) // 1.3.101.112
}

fn der_cn(cn: &str) -> Vec<u8> {
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let atv = der_seq(&[oid_cn, der_tlv(0x0c, cn.as_bytes())]);
    der_seq(&[der_tlv(0x31, &atv)])
}

fn der_int(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x02, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(bytes.len() + 1);
    buf.push(0x00);
    buf.extend_from_slice(bytes);
    der_tlv(0x03, &buf)
}

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | tag_num, inner)
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}
