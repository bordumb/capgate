//! External KMS/HSM signer custody (`KmsCustodySigner`), KMS-backed [`VaultKekProvider`], and
//! hermetic out-of-process KMS daemon (`EE Spec 0003 §3.1–§3.2`).
//!
//! Gateway replicas hold zero raw private signing seeds or raw master KEKs in process memory or on
//! disk; every signature returned over the loopback TLS / Unix domain socket boundary is verified
//! immediately against the pinned public key via [`capgate_crypto::verify_domain`] or
//! [`capgate_crypto::verify_channel_auth`] before returning.

use crate::sealed_vault::{VaultKekProvider, derive_vault_aead_subkey};
use capgate_crypto::{
    CryptoError, DomainSigner, KeyPair, key_id, verify_channel_auth, verify_domain,
};
use capgate_protocol::{
    CanonicalName, DomainId, EncodedKey, Reader, SuiteId, parse_lower_hex, to_hex,
};
use capgate_runtime::RuntimeError;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_KMS_HTTP_BYTES: usize = 512 * 1024;
const MAX_KMS_TIMEOUT: Duration = Duration::from_secs(30);

/// Client certificate chain and PKCS#8 DER private key for mTLS KMS connections.
#[derive(Clone)]
pub struct KmsMtlsIdentity {
    cert_chain_der: Vec<Vec<u8>>,
    private_key_pkcs8_der: Zeroizing<Vec<u8>>,
}

impl KmsMtlsIdentity {
    pub fn new(
        cert_chain_der: Vec<Vec<u8>>,
        private_key_pkcs8_der: Vec<u8>,
    ) -> Result<Self, RuntimeError> {
        if cert_chain_der.is_empty() || private_key_pkcs8_der.is_empty() {
            return Err(RuntimeError::Conflict(
                "KmsMtlsIdentity requires non-empty cert_chain_der and private_key_pkcs8_der",
            ));
        }
        let certs: Vec<CertificateDer<'static>> = cert_chain_der
            .iter()
            .cloned()
            .map(CertificateDer::from)
            .collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key_pkcs8_der.clone()));
        let _ = ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_client_auth_cert(certs, key)
            .map_err(|_| RuntimeError::Conflict("invalid KMS mTLS client certificate or key"))?;
        Ok(Self {
            cert_chain_der,
            private_key_pkcs8_der: Zeroizing::new(private_key_pkcs8_der),
        })
    }
}

/// Loopback-pinned or Unix-socket KMS transport (`EE Spec 0003 §3.1`).
#[derive(Clone)]
pub enum KmsTransport {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    LoopbackHttp(SocketAddr),
    LoopbackTls {
        addr: SocketAddr,
        server_name: String,
        pinned_ca_der: Vec<Vec<u8>>,
        client_identity: Option<KmsMtlsIdentity>,
    },
}

impl KmsTransport {
    fn validate(&self) -> Result<(), RuntimeError> {
        match self {
            #[cfg(unix)]
            Self::UnixSocket(p) => {
                if p.as_os_str().is_empty() {
                    return Err(RuntimeError::Conflict("empty KMS Unix socket path"));
                }
                Ok(())
            }
            Self::LoopbackHttp(addr) => validate_loopback_addr(*addr),
            Self::LoopbackTls {
                addr,
                server_name,
                pinned_ca_der,
                ..
            } => {
                validate_loopback_addr(*addr)?;
                if server_name.trim().is_empty() || pinned_ca_der.is_empty() {
                    return Err(RuntimeError::Conflict(
                        "LoopbackTls KMS transport requires server_name and pinned CA certificate",
                    ));
                }
                Ok(())
            }
        }
    }
}

fn validate_loopback_addr(addr: SocketAddr) -> Result<(), RuntimeError> {
    if addr.port() == 0 || !addr.ip().is_loopback() {
        return Err(RuntimeError::Conflict(
            "KMS TCP transport requires a non-zero literal loopback SocketAddr (127.0.0.1 or ::1)",
        ));
    }
    Ok(())
}

#[derive(Clone)]
struct PreparedLoopbackTls {
    addr: SocketAddr,
    server_name: ServerName<'static>,
    tls_cfg: Arc<ClientConfig>,
}

/// Validated client connection settings for [`KmsCustodyClient`].
#[derive(Clone)]
pub struct KmsClientConfig {
    transport: KmsTransport,
    prepared_tls: Option<PreparedLoopbackTls>,
    bearer_token: Zeroizing<String>,
    timeout: Duration,
}

impl KmsClientConfig {
    pub fn new(
        transport: KmsTransport,
        bearer_token: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        transport.validate()?;
        let prepared_tls = prepare_optional_tls(&transport)?;
        let tok = validate_kms_bearer_token(bearer_token.into())?;
        if timeout.is_zero() || timeout > MAX_KMS_TIMEOUT {
            return Err(RuntimeError::Conflict(
                "KMS RPC timeout must fall within (0ms, 30s]",
            ));
        }
        Ok(Self {
            transport,
            prepared_tls,
            bearer_token: tok,
            timeout,
        })
    }
}

fn validate_kms_bearer_token(raw: String) -> Result<Zeroizing<String>, RuntimeError> {
    let tok = Zeroizing::new(raw);
    if tok.is_empty() || tok.len() > 512 || tok.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(RuntimeError::Conflict(
            "KMS bearer_token must be 1..=512 visible ASCII bytes without whitespace or CRLF",
        ));
    }
    Ok(tok)
}

fn prepare_optional_tls(
    transport: &KmsTransport,
) -> Result<Option<PreparedLoopbackTls>, RuntimeError> {
    let KmsTransport::LoopbackTls {
        addr,
        server_name,
        pinned_ca_der,
        client_identity,
    } = transport
    else {
        return Ok(None);
    };
    let mut roots = RootCertStore::empty();
    for der in pinned_ca_der {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|_| RuntimeError::Conflict("invalid KMS CA DER certificate"))?;
    }
    let builder = ClientConfig::builder().with_root_certificates(roots);
    let tls_cfg = match client_identity {
        Some(id) => {
            let certs: Vec<CertificateDer<'static>> = id
                .cert_chain_der
                .iter()
                .cloned()
                .map(CertificateDer::from)
                .collect();
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                id.private_key_pkcs8_der.as_slice().to_vec(),
            ));
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|_| RuntimeError::Conflict("invalid KMS mTLS client identity"))?
        }
        None => builder.with_no_client_auth(),
    };
    let sname = ServerName::try_from(server_name.clone())
        .map_err(|_| RuntimeError::Conflict("invalid KMS TLS server_name"))?;
    Ok(Some(PreparedLoopbackTls {
        addr: *addr,
        server_name: sname,
        tls_cfg: Arc::new(tls_cfg),
    }))
}

/// Stateless RPC client speaking `/v1/sign`, `/v1/sign-channel`, `/v1/public-key`, and
/// `/v1/derive-vault-key` to an external KMS/HSM custody endpoint.
pub struct KmsCustodyClient {
    cfg: KmsClientConfig,
}

impl KmsCustodyClient {
    pub fn new(cfg: KmsClientConfig) -> Self {
        Self { cfg }
    }

    pub fn fetch_public_key(&self, key_uri: &CanonicalName) -> Result<EncodedKey, RuntimeError> {
        let resp = self.post_json("/v1/public-key", &json!({ "key_uri": key_uri.as_str() }))?;
        let pk_hex =
            resp.get("public_key_hex")
                .and_then(Value::as_str)
                .ok_or(RuntimeError::Conflict(
                    "KMS response missing public_key_hex",
                ))?;
        decode_encoded_key_hex(pk_hex)
    }

    pub fn sign_protocol_domain(
        &self,
        key_uri: &CanonicalName,
        expected_pub: &EncodedKey,
        domain: DomainId,
        payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let body = json!({
            "key_uri": key_uri.as_str(),
            "suite_id": expected_pub.suite.as_u8(),
            "domain_id": domain as u8,
            "payload_hex": to_hex(payload),
        });
        let resp = self
            .post_json("/v1/sign", &body)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;
        verify_kms_returned_pubkey(&resp, expected_pub)?;
        let sig = extract_hex_field(&resp, "signature_hex")
            .map_err(|_| CryptoError::InvalidSignatureEncoding("invalid KMS signature_hex"))?;
        verify_domain(expected_pub, domain, payload, &sig)?;
        Ok(sig)
    }

    pub fn sign_ipc_channel(
        &self,
        key_uri: &CanonicalName,
        expected_pub: &EncodedKey,
        role_tag: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let body = json!({
            "key_uri": key_uri.as_str(),
            "suite_id": expected_pub.suite.as_u8(),
            "role_tag_hex": to_hex(role_tag),
            "payload_hex": to_hex(payload),
        });
        let resp = self
            .post_json("/v1/sign-channel", &body)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;
        verify_kms_returned_pubkey(&resp, expected_pub)?;
        let sig = extract_hex_field(&resp, "signature_hex")
            .map_err(|_| CryptoError::InvalidSignatureEncoding("invalid KMS signature_hex"))?;
        verify_channel_auth(expected_pub, role_tag, payload, &sig)?;
        Ok(sig)
    }

    fn post_json(&self, path: &str, payload: &Value) -> Result<Value, RuntimeError> {
        let body_bytes = serde_json::to_vec(payload)
            .map_err(|_| RuntimeError::Conflict("failed to serialize KMS request"))?;
        let host_hdr = match &self.cfg.transport {
            #[cfg(unix)]
            KmsTransport::UnixSocket(_) => "localhost".to_owned(),
            KmsTransport::LoopbackHttp(a) => a.to_string(),
            KmsTransport::LoopbackTls { server_name, .. } => server_name.clone(),
        };
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.cfg.bearer_token.as_str(),
            body_bytes.len(),
        );
        let raw_resp = self.exchange_raw(req.as_bytes(), &body_bytes)?;
        parse_kms_http_json_response(&raw_resp)
    }

    fn exchange_raw(&self, head: &[u8], body: &[u8]) -> Result<Vec<u8>, RuntimeError> {
        match &self.cfg.transport {
            #[cfg(unix)]
            KmsTransport::UnixSocket(path) => {
                let mut stream = UnixStream::connect(path)
                    .map_err(|e| RuntimeError::Executor(format!("KMS unix connect: {e}")))?;
                stream.set_read_timeout(Some(self.cfg.timeout)).ok();
                stream.set_write_timeout(Some(self.cfg.timeout)).ok();
                write_and_read_bounded(&mut stream, head, body)
            }
            KmsTransport::LoopbackHttp(addr) => {
                let mut stream = TcpStream::connect_timeout(addr, self.cfg.timeout)
                    .map_err(|e| RuntimeError::Executor(format!("KMS loopback connect: {e}")))?;
                stream.set_read_timeout(Some(self.cfg.timeout)).ok();
                stream.set_write_timeout(Some(self.cfg.timeout)).ok();
                write_and_read_bounded(&mut stream, head, body)
            }
            KmsTransport::LoopbackTls { .. } => {
                let prepared = self
                    .cfg
                    .prepared_tls
                    .as_ref()
                    .ok_or(RuntimeError::Conflict(
                        "missing pre-validated KMS LoopbackTls config",
                    ))?;
                exchange_loopback_tls(prepared, self.cfg.timeout, head, body)
            }
        }
    }
}

impl VaultKekProvider for KmsCustodyClient {
    fn resolve_aead_key(
        &self,
        kek_id: &CanonicalName,
        key_version: u32,
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, RuntimeError> {
        let resp = self.post_json(
            "/v1/derive-vault-key",
            &json!({
                "kek_id": kek_id.as_str(),
                "key_version": key_version,
                "aad_hex": to_hex(aad),
            }),
        )?;
        let raw = Zeroizing::new(extract_hex_field(&resp, "aead_key_hex")?);
        if raw.len() != 32 {
            return Err(RuntimeError::Conflict(
                "KMS returned invalid vault AEAD key length",
            ));
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&raw);
        Ok(arr)
    }
}

/// External KMS/HSM [`DomainSigner`] holding zero private key bytes in gateway memory (`EE Spec 0003 §3.1`).
pub struct KmsCustodySigner {
    client: Arc<KmsCustodyClient>,
    key_uri: CanonicalName,
    public_key: EncodedKey,
    kid: [u8; 32],
}

impl KmsCustodySigner {
    /// Bind a KMS key URI to a caller-pinned `expected_public_key`, verifying against the remote
    /// KMS endpoint that `key_uri` resolves to the exact pinned key before admitting use.
    pub fn connect_pinned(
        client: Arc<KmsCustodyClient>,
        key_uri: CanonicalName,
        expected_public_key: EncodedKey,
    ) -> Result<Self, RuntimeError> {
        if !expected_public_key.suite.is_base_suite() {
            return Err(RuntimeError::Conflict(
                "KmsCustodySigner requires a base signature suite",
            ));
        }
        let remote_pub = client.fetch_public_key(&key_uri)?;
        if remote_pub != expected_public_key {
            return Err(RuntimeError::Conflict(
                "remote KMS public key disagrees with pinned TrustBundle public key",
            ));
        }
        let kid = key_id(&expected_public_key);
        Ok(Self {
            client,
            key_uri,
            public_key: expected_public_key,
            kid,
        })
    }

    pub fn key_uri(&self) -> &CanonicalName {
        &self.key_uri
    }
}

impl DomainSigner for KmsCustodySigner {
    fn public_key(&self) -> &EncodedKey {
        &self.public_key
    }

    fn kid(&self) -> [u8; 32] {
        self.kid
    }

    fn suite(&self) -> SuiteId {
        self.public_key.suite
    }

    fn sign_domain(&self, domain: DomainId, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.client
            .sign_protocol_domain(&self.key_uri, &self.public_key, domain, payload)
    }

    fn sign_channel_auth(&self, role_tag: &[u8], payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.client
            .sign_ipc_channel(&self.key_uri, &self.public_key, role_tag, payload)
    }
}

fn exchange_loopback_tls(
    prepared: &PreparedLoopbackTls,
    timeout: Duration,
    head: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, RuntimeError> {
    let tcp = TcpStream::connect_timeout(&prepared.addr, timeout)
        .map_err(|e| RuntimeError::Executor(format!("KMS TLS TCP connect: {e}")))?;
    tcp.set_read_timeout(Some(timeout)).ok();
    tcp.set_write_timeout(Some(timeout)).ok();
    let conn = ClientConnection::new(Arc::clone(&prepared.tls_cfg), prepared.server_name.clone())
        .map_err(|_| RuntimeError::Conflict("KMS TLS session init failed"))?;
    let mut tls_stream = StreamOwned::new(conn, tcp);
    write_and_read_bounded(&mut tls_stream, head, body)
}

fn write_and_read_bounded(
    stream: &mut (impl Read + Write),
    head: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, RuntimeError> {
    stream
        .write_all(head)
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|e| RuntimeError::Executor(format!("KMS write failed: {e}")))?;
    let mut buf = Vec::new();
    stream
        .take((MAX_KMS_HTTP_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| RuntimeError::Executor(format!("KMS read failed: {e}")))?;
    if buf.len() > MAX_KMS_HTTP_BYTES {
        return Err(RuntimeError::Conflict(
            "KMS HTTP response exceeds size bound",
        ));
    }
    Ok(buf)
}

fn parse_kms_http_json_response(raw: &[u8]) -> Result<Value, RuntimeError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| RuntimeError::Executor("malformed KMS HTTP response".into()))?;
    let head_str = core::str::from_utf8(&raw[..sep])
        .map_err(|_| RuntimeError::Executor("non-UTF8 KMS HTTP headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| RuntimeError::Executor("invalid KMS HTTP status".into()))?;
    let mut auth_unused = String::new();
    let mut content_len: Option<usize> = None;
    for line in lines {
        apply_kms_header_line(line, &mut auth_unused, &mut content_len)?;
    }
    let body = &raw[sep + 4..];
    let expected_len = content_len.ok_or(RuntimeError::Conflict(
        "KMS HTTP response missing Content-Length",
    ))?;
    if body.len() != expected_len {
        return Err(RuntimeError::Conflict(
            "KMS HTTP response body length disagrees with Content-Length",
        ));
    }
    if code != 200 {
        return Err(RuntimeError::Conflict("KMS endpoint rejected request"));
    }
    serde_json::from_slice(body)
        .map_err(|_| RuntimeError::Executor("invalid JSON in KMS response".into()))
}

fn decode_encoded_key_hex(pk_hex: &str) -> Result<EncodedKey, RuntimeError> {
    let raw = parse_lower_hex(pk_hex)?;
    let mut r = Reader::new(&raw);
    let pk = EncodedKey::decode(&mut r)?;
    r.finish()?;
    Ok(pk)
}

fn verify_kms_returned_pubkey(resp: &Value, expected: &EncodedKey) -> Result<(), CryptoError> {
    let pk_hex = resp.get("public_key_hex").and_then(Value::as_str).ok_or(
        CryptoError::InvalidKeyEncoding("missing KMS public_key_hex"),
    )?;
    let actual = decode_encoded_key_hex(pk_hex)
        .map_err(|_| CryptoError::InvalidKeyEncoding("invalid KMS public_key_hex"))?;
    if &actual != expected {
        return Err(CryptoError::BindingMismatch(
            "KMS response public_key disagrees with pinned signer public_key",
        ));
    }
    Ok(())
}

fn extract_hex_field(doc: &Value, field: &'static str) -> Result<Vec<u8>, RuntimeError> {
    let hex_str = doc
        .get(field)
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict("missing hex field in KMS payload"))?;
    Ok(parse_lower_hex(hex_str)?)
}

/// Hermetic KMS custody engine holding private signing keys and master KEKs strictly inside the
/// KMS server process (`capgate-ee kms-serve-fixture` or dedicated daemon process).
pub struct HermeticKmsEngine {
    bearer_token: Zeroizing<String>,
    signing_keys: BTreeMap<CanonicalName, KeyPair>,
    vault_keks: BTreeMap<(CanonicalName, u32), Zeroizing<[u8; 32]>>,
    corrupt_signatures: AtomicBool,
}

impl HermeticKmsEngine {
    pub fn new(bearer_token: impl Into<String>) -> Result<Self, RuntimeError> {
        let tok = validate_kms_bearer_token(bearer_token.into())?;
        Ok(Self {
            bearer_token: tok,
            signing_keys: BTreeMap::new(),
            vault_keks: BTreeMap::new(),
            corrupt_signatures: AtomicBool::new(false),
        })
    }

    pub fn register_signing_key(
        &mut self,
        key_uri: CanonicalName,
        key: KeyPair,
    ) -> Result<(), RuntimeError> {
        if self.signing_keys.contains_key(&key_uri) {
            return Err(RuntimeError::Conflict("duplicate KMS key_uri"));
        }
        self.signing_keys.insert(key_uri, key);
        Ok(())
    }

    pub fn register_vault_kek(
        &mut self,
        kek_id: CanonicalName,
        key_version: u32,
        raw_kek: [u8; 32],
    ) -> Result<(), RuntimeError> {
        if key_version == 0 || raw_kek == [0u8; 32] {
            return Err(RuntimeError::Conflict("invalid KMS vault KEK"));
        }
        if self.vault_keks.contains_key(&(kek_id.clone(), key_version)) {
            return Err(RuntimeError::Conflict("duplicate KMS vault KEK version"));
        }
        self.vault_keks
            .insert((kek_id, key_version), Zeroizing::new(raw_kek));
        Ok(())
    }

    /// Enable or disable 1-bit signature corruption for faulty-HSM negative-control testing.
    pub fn set_corrupt_signatures(&self, corrupt: bool) {
        self.corrupt_signatures.store(corrupt, Ordering::SeqCst);
    }

    #[cfg(unix)]
    pub fn serve_unix_until_shutdown(
        &self,
        socket_path: &Path,
        max_requests: Option<usize>,
    ) -> Result<(), RuntimeError> {
        let _ = std::fs::remove_file(socket_path);
        let listener = UnixListener::bind(socket_path)
            .map_err(|e| RuntimeError::Filesystem(format!("bind KMS unix socket: {e}")))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| RuntimeError::Filesystem(format!("chmod KMS unix socket: {e}")))?;
        }
        for (served, incoming) in listener.incoming().enumerate() {
            let mut stream =
                incoming.map_err(|e| RuntimeError::Executor(format!("KMS accept: {e}")))?;
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
            stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
            let _ = self.handle_http_stream(&mut stream);
            if max_requests.is_some_and(|limit| served + 1 >= limit) {
                break;
            }
        }
        let _ = std::fs::remove_file(socket_path);
        Ok(())
    }

    pub fn serve_tcp_until_shutdown(
        &self,
        listener: TcpListener,
        max_requests: Option<usize>,
    ) -> Result<(), RuntimeError> {
        for (served, incoming) in listener.incoming().enumerate() {
            let mut stream =
                incoming.map_err(|e| RuntimeError::Executor(format!("KMS TCP accept: {e}")))?;
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
            stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
            let _ = self.handle_http_stream(&mut stream);
            if max_requests.is_some_and(|limit| served + 1 >= limit) {
                break;
            }
        }
        Ok(())
    }

    pub fn handle_http_stream(&self, stream: &mut (impl Read + Write)) -> Result<(), RuntimeError> {
        stream.set_nonblocking(false).ok();
        let (path, auth_hdr, req_json) = read_kms_http_request(stream)?;
        let expected_auth = format!("Bearer {}", self.bearer_token.as_str());
        if auth_hdr
            .as_bytes()
            .ct_eq(expected_auth.as_bytes())
            .unwrap_u8()
            != 1
        {
            return write_kms_http_response(stream, 401, &json!({"error": "unauthorized"}));
        }
        match self.dispatch_route(&path, &req_json) {
            Ok(val) => write_kms_http_response(stream, 200, &val),
            Err(msg) => write_kms_http_response(stream, 400, &json!({"error": msg})),
        }
    }

    fn dispatch_route(&self, path: &str, req: &Value) -> Result<Value, String> {
        match path {
            "/v1/public-key" => self.handle_public_key(req),
            "/v1/sign" => self.handle_sign_domain(req),
            "/v1/sign-channel" => self.handle_sign_channel(req),
            "/v1/derive-vault-key" => self.handle_derive_vault_key(req),
            _ => Err("unknown KMS endpoint".to_owned()),
        }
    }

    fn handle_public_key(&self, req: &Value) -> Result<Value, String> {
        let kp = self.lookup_key(req)?;
        Ok(json!({ "public_key_hex": to_hex(&kp.public_key().to_bytes()) }))
    }

    fn handle_sign_domain(&self, req: &Value) -> Result<Value, String> {
        let kp = self.lookup_key(req)?;
        let suite_raw = req
            .get("suite_id")
            .and_then(Value::as_u64)
            .ok_or("missing suite_id")? as u8;
        if kp.suite().as_u8() != suite_raw {
            return Err("suite_id mismatch".to_owned());
        }
        let dom_raw = req
            .get("domain_id")
            .and_then(Value::as_u64)
            .ok_or("missing domain_id")? as u8;
        let domain = DomainId::from_u8(dom_raw).ok_or("unknown domain_id")?;
        let payload = extract_hex_field(req, "payload_hex").map_err(|e| e.to_string())?;
        let mut sig = kp
            .sign_domain(domain, &payload)
            .map_err(|e| e.to_string())?;
        if self.corrupt_signatures.load(Ordering::SeqCst) && !sig.is_empty() {
            sig[0] ^= 0x01;
        }
        Ok(json!({
            "public_key_hex": to_hex(&kp.public_key().to_bytes()),
            "signature_hex": to_hex(&sig),
        }))
    }

    fn handle_sign_channel(&self, req: &Value) -> Result<Value, String> {
        let kp = self.lookup_key(req)?;
        let suite_raw = req
            .get("suite_id")
            .and_then(Value::as_u64)
            .ok_or("missing suite_id")? as u8;
        if kp.suite().as_u8() != suite_raw {
            return Err("suite_id mismatch".to_owned());
        }
        let role_tag = extract_hex_field(req, "role_tag_hex").map_err(|e| e.to_string())?;
        let payload = extract_hex_field(req, "payload_hex").map_err(|e| e.to_string())?;
        let mut sig = kp
            .sign_channel_auth(&role_tag, &payload)
            .map_err(|e| e.to_string())?;
        if self.corrupt_signatures.load(Ordering::SeqCst) && !sig.is_empty() {
            sig[0] ^= 0x01;
        }
        Ok(json!({
            "public_key_hex": to_hex(&kp.public_key().to_bytes()),
            "signature_hex": to_hex(&sig),
        }))
    }

    fn handle_derive_vault_key(&self, req: &Value) -> Result<Value, String> {
        let kek_raw = req
            .get("kek_id")
            .and_then(Value::as_str)
            .ok_or("missing kek_id")?;
        let kek_id = CanonicalName::parse(kek_raw).map_err(|e| e.to_string())?;
        let ver = u32::try_from(
            req.get("key_version")
                .and_then(Value::as_u64)
                .ok_or("missing key_version")?,
        )
        .map_err(|_| "key_version overflow")?;
        let aad = extract_hex_field(req, "aad_hex").map_err(|e| e.to_string())?;
        let master = self
            .vault_keks
            .get(&(kek_id, ver))
            .ok_or("unknown kek_id or key_version")?;
        let derived = derive_vault_aead_subkey(master, &aad);
        Ok(json!({ "aead_key_hex": to_hex(&*derived) }))
    }

    fn lookup_key(&self, req: &Value) -> Result<&KeyPair, String> {
        let uri_raw = req
            .get("key_uri")
            .and_then(Value::as_str)
            .ok_or("missing key_uri")?;
        let uri = CanonicalName::parse(uri_raw).map_err(|e| e.to_string())?;
        self.signing_keys
            .get(&uri)
            .ok_or_else(|| "unknown key_uri".to_owned())
    }
}

fn read_kms_http_request(stream: &mut impl Read) -> Result<(String, String, Value), RuntimeError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| RuntimeError::Executor(format!("KMS server read: {e}")))?;
        if n == 0 {
            return Err(RuntimeError::Conflict("truncated KMS HTTP request"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_KMS_HTTP_BYTES {
            return Err(RuntimeError::Conflict("KMS HTTP request exceeds bound"));
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let (path, auth_hdr, content_len) = parse_kms_request_headers(&buf[..header_end])?;
    let total_needed = header_end + 4 + content_len;
    if total_needed > MAX_KMS_HTTP_BYTES {
        return Err(RuntimeError::Conflict("KMS HTTP body exceeds bound"));
    }
    while buf.len() < total_needed {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| RuntimeError::Executor(format!("KMS server body read: {e}")))?;
        if n == 0 {
            return Err(RuntimeError::Conflict("truncated KMS HTTP body"));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let val: Value = serde_json::from_slice(&buf[header_end + 4..total_needed])
        .map_err(|_| RuntimeError::Conflict("invalid JSON in KMS request"))?;
    Ok((path, auth_hdr, val))
}

fn parse_kms_request_headers(raw_head: &[u8]) -> Result<(String, String, usize), RuntimeError> {
    let text = core::str::from_utf8(raw_head)
        .map_err(|_| RuntimeError::Conflict("non-UTF8 KMS request headers"))?;
    let mut lines = text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(RuntimeError::Conflict("empty KMS request line"))?;
    let mut parts = req_line.split_whitespace();
    if parts.next() != Some("POST") {
        return Err(RuntimeError::Conflict("KMS endpoints require HTTP POST"));
    }
    let path = parts
        .next()
        .ok_or(RuntimeError::Conflict("missing KMS request path"))?
        .to_owned();
    let mut auth = String::new();
    let mut content_len: Option<usize> = None;
    for line in lines {
        apply_kms_header_line(line, &mut auth, &mut content_len)?;
    }
    let len = content_len.ok_or(RuntimeError::Conflict("missing Content-Length"))?;
    Ok((path, auth, len))
}

fn apply_kms_header_line(
    line: &str,
    auth: &mut String,
    content_len: &mut Option<usize>,
) -> Result<(), RuntimeError> {
    let Some((k, v)) = line.split_once(':') else {
        return Ok(());
    };
    if k.eq_ignore_ascii_case("authorization") {
        *auth = v.trim().to_owned();
        return Ok(());
    }
    if k.eq_ignore_ascii_case("transfer-encoding") {
        return Err(RuntimeError::Conflict(
            "Transfer-Encoding forbidden on KMS RPC",
        ));
    }
    if !k.eq_ignore_ascii_case("content-length") {
        return Ok(());
    }
    if content_len.is_some() {
        return Err(RuntimeError::Conflict("duplicate Content-Length header"));
    }
    let parsed = v
        .trim()
        .parse::<usize>()
        .map_err(|_| RuntimeError::Conflict("invalid Content-Length"))?;
    *content_len = Some(parsed);
    Ok(())
}

fn write_kms_http_response(
    stream: &mut impl Write,
    status: u16,
    body: &Value,
) -> Result<(), RuntimeError> {
    let reason = if status == 200 { "OK" } else { "Bad Request" };
    let payload = serde_json::to_vec(body)
        .map_err(|_| RuntimeError::Conflict("failed to serialize KMS response"))?;
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|e| RuntimeError::Executor(format!("KMS server write: {e}")))
}

trait NonblockingOpt {
    fn set_nonblocking(&self, _nonblocking: bool) -> std::io::Result<()> {
        Ok(())
    }
}
impl<T: Read + Write> NonblockingOpt for T {}
