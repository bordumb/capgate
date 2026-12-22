//! FIDO2/WebAuthn `ES256` (NIST P-256 ECDSA over SHA-256) custodian presence step-up verification
//! (`EE Spec 0004 §3.1.3`).
//!
//! Verifies hardware/platform authenticator assertions (`rpIdHash`, `UP` + `UV` flags, strictly
//! monotonic `signCount`, `clientDataJSON` `type == "webauthn.get"`, pinned `origin`, and
//! `challenge` bound to `(request_id, Sha512(threshold_share_bytes))`) alongside standard
//! `DomainId::ThresholdShare = 17` co-signatures so assembled `.cap` grants remain 100% standard
//! `SuiteId::ThresholdV1` verifiable offline by Apache-2.0 `capgate verify-receipt`.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use capgate_protocol::ObjectId;
use capgate_runtime::RuntimeError;
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use subtle::ConstantTimeEq;

const WEBAUTHN_CHALLENGE_PREFIX: &[u8] = b"capgate/ee/webauthn/v1\0";
const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const MIN_AUTH_DATA_LEN: usize = 37;
const MAX_CREDENTIAL_ID_LEN: usize = 256;
const MAX_CLIENT_DATA_LEN: usize = 8192;
const MAX_AUTH_DATA_LEN: usize = 4096;
const MAX_DER_SIG_LEN: usize = 128;
const ASSERTION_JSON_KEYS: &[&str] = &[
    "credential_id_b64url",
    "authenticator_data_b64url",
    "client_data_json_b64url",
    "signature_der_b64url",
];

/// Canonical COSE_Key CBOR prefix for deterministic 5-entry P-256 `ES256` (`EC2`) public keys:
/// `{ 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: bstr(32), -3: bstr(32) }`.
/// CBOR canonical map order: `1` (`0x01`), `3` (`0x03`), `-1` (`0x20`), `-2` (`0x21`), `-3` (`0x22`).
const COSE_P256_HEADER: [u8; 10] = [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
const COSE_Y_TAG: [u8; 3] = [0x22, 0x58, 0x20];

/// Validated NIST P-256 (`ES256`) WebAuthn public key stored in uncompressed SEC1 (`65`-byte) form
/// and interoperable with canonical COSE_Key (`EC2`, `alg = -7`, `crv = 1`) bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnPublicKeyP256 {
    sec1_uncompressed: [u8; 65],
}

impl WebAuthnPublicKeyP256 {
    /// Parse either a `65`-byte uncompressed SEC1 P-256 key (`0x04 || x || y`) or a canonical
    /// `77`-byte COSE_Key (`EC2` / `ES256` / `P-256`) CBOR map.
    pub fn from_cose_or_sec1_bytes(raw: &[u8]) -> Result<Self, RuntimeError> {
        let sec1 = match raw.len() {
            65 => {
                if raw[0] != 0x04 {
                    return Err(RuntimeError::Conflict(
                        "SEC1 P-256 public key must start with uncompressed 0x04 prefix",
                    ));
                }
                let mut arr = [0u8; 65];
                arr.copy_from_slice(raw);
                arr
            }
            77 => decode_canonical_cose_p256(raw)?,
            _ => {
                return Err(RuntimeError::Conflict(
                    "unsupported WebAuthn P-256 public key encoding (expected 77B COSE_Key or 65B SEC1)",
                ));
            }
        };
        verify_p256_sec1_on_curve(&sec1)?;
        Ok(Self {
            sec1_uncompressed: sec1,
        })
    }

    pub fn to_cose_key_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(77);
        out.extend_from_slice(&COSE_P256_HEADER);
        out.extend_from_slice(&self.sec1_uncompressed[1..33]);
        out.extend_from_slice(&COSE_Y_TAG);
        out.extend_from_slice(&self.sec1_uncompressed[33..65]);
        out
    }

    pub fn as_sec1_bytes(&self) -> &[u8; 65] {
        &self.sec1_uncompressed
    }
}

fn decode_canonical_cose_p256(raw: &[u8]) -> Result<[u8; 65], RuntimeError> {
    if raw[..10] != COSE_P256_HEADER || raw[42..45] != COSE_Y_TAG {
        return Err(RuntimeError::Conflict(
            "non-canonical or unsupported COSE_Key (expected EC2 ES256 P-256)",
        ));
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&raw[10..42]);
    sec1[33..65].copy_from_slice(&raw[45..77]);
    Ok(sec1)
}

/// Pinned custodian WebAuthn hardware credential stored in `ee_custodian_webauthn_keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredWebAuthnCredential {
    member_kid: [u8; 32],
    credential_id: Vec<u8>,
    rp_id_hash: [u8; 32],
    expected_origin: String,
    public_key: WebAuthnPublicKeyP256,
    last_sign_count: u32,
}

impl RegisteredWebAuthnCredential {
    pub fn new(
        member_kid: [u8; 32],
        credential_id: Vec<u8>,
        rp_id: &str,
        expected_origin: impl Into<String>,
        public_key: WebAuthnPublicKeyP256,
        last_sign_count: u32,
    ) -> Result<Self, RuntimeError> {
        let rp_trimmed = rp_id.trim();
        let origin = expected_origin.into();
        if rp_trimmed.is_empty()
            || origin.trim().is_empty()
            || credential_id.is_empty()
            || credential_id.len() > MAX_CREDENTIAL_ID_LEN
        {
            return Err(RuntimeError::Conflict(
                "invalid WebAuthn credential_id, rp_id, or expected_origin",
            ));
        }
        let rp_id_hash: [u8; 32] = Sha256::digest(rp_trimmed.as_bytes()).into();
        Self::from_pinned_rp_hash(
            member_kid,
            credential_id,
            rp_id_hash,
            origin,
            public_key,
            last_sign_count,
        )
    }

    pub fn from_pinned_rp_hash(
        member_kid: [u8; 32],
        credential_id: Vec<u8>,
        rp_id_hash: [u8; 32],
        expected_origin: String,
        public_key: WebAuthnPublicKeyP256,
        last_sign_count: u32,
    ) -> Result<Self, RuntimeError> {
        if expected_origin.trim().is_empty()
            || credential_id.is_empty()
            || credential_id.len() > MAX_CREDENTIAL_ID_LEN
        {
            return Err(RuntimeError::Conflict(
                "invalid WebAuthn credential_id or expected_origin",
            ));
        }
        Ok(Self {
            member_kid,
            credential_id,
            rp_id_hash,
            expected_origin,
            public_key,
            last_sign_count,
        })
    }

    pub fn member_kid(&self) -> &[u8; 32] {
        &self.member_kid
    }
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }
    pub fn rp_id_hash(&self) -> &[u8; 32] {
        &self.rp_id_hash
    }
    pub fn expected_origin(&self) -> &str {
        &self.expected_origin
    }
    pub fn public_key(&self) -> &WebAuthnPublicKeyP256 {
        &self.public_key
    }
    pub fn last_sign_count(&self) -> u32 {
        self.last_sign_count
    }
}

/// Detached WebAuthn `authenticatorGetAssertion` response accompanying a custodian's
/// `DomainId::ThresholdShare = 17` vote (`EE Spec 0004 §3.1.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnAssertion {
    credential_id: Vec<u8>,
    authenticator_data: Vec<u8>,
    client_data_json: Vec<u8>,
    signature_der: Vec<u8>,
}

impl WebAuthnAssertion {
    pub fn new(
        credential_id: Vec<u8>,
        authenticator_data: Vec<u8>,
        client_data_json: Vec<u8>,
        signature_der: Vec<u8>,
    ) -> Result<Self, RuntimeError> {
        if credential_id.is_empty()
            || credential_id.len() > MAX_CREDENTIAL_ID_LEN
            || authenticator_data.len() < MIN_AUTH_DATA_LEN
            || authenticator_data.len() > MAX_AUTH_DATA_LEN
            || client_data_json.is_empty()
            || client_data_json.len() > MAX_CLIENT_DATA_LEN
            || signature_der.is_empty()
            || signature_der.len() > MAX_DER_SIG_LEN
        {
            return Err(RuntimeError::Conflict(
                "WebAuthn assertion field length out of bounds",
            ));
        }
        Ok(Self {
            credential_id,
            authenticator_data,
            client_data_json,
            signature_der,
        })
    }

    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    pub fn to_json_value(&self) -> Value {
        json!({
            "credential_id_b64url": URL_SAFE_NO_PAD.encode(&self.credential_id),
            "authenticator_data_b64url": URL_SAFE_NO_PAD.encode(&self.authenticator_data),
            "client_data_json_b64url": URL_SAFE_NO_PAD.encode(&self.client_data_json),
            "signature_der_b64url": URL_SAFE_NO_PAD.encode(&self.signature_der),
        })
    }

    pub fn from_json_value(val: &Value) -> Result<Self, RuntimeError> {
        let obj = val.as_object().ok_or(RuntimeError::Conflict(
            "WebAuthn assertion must be a JSON object",
        ))?;
        for k in obj.keys() {
            if !ASSERTION_JSON_KEYS.contains(&k.as_str()) {
                return Err(RuntimeError::Conflict(
                    "unknown JSON key in WebAuthn assertion",
                ));
            }
        }
        let dec = |field: &'static str| -> Result<Vec<u8>, RuntimeError> {
            let s = obj
                .get(field)
                .and_then(Value::as_str)
                .ok_or(RuntimeError::Conflict("missing WebAuthn b64url field"))?;
            URL_SAFE_NO_PAD
                .decode(s.as_bytes())
                .map_err(|_| RuntimeError::Conflict("invalid base64url in WebAuthn assertion"))
        };
        Self::new(
            dec("credential_id_b64url")?,
            dec("authenticator_data_b64url")?,
            dec("client_data_json_b64url")?,
            dec("signature_der_b64url")?,
        )
    }

    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, RuntimeError> {
        let val = parse_json_no_duplicate_keys(raw)?;
        Self::from_json_value(&val)
    }
}

/// Compute `Base64UrlNoPad(Sha256(b"capgate/ee/webauthn/v1\0" || request_id || Sha512(threshold_share_bytes)))`
/// (`EE Spec 0004 §3.1.3`).
pub fn compute_webauthn_approval_challenge(
    request_id: ObjectId,
    threshold_share_bytes: &[u8],
) -> String {
    let share_sha512 = Sha512::digest(threshold_share_bytes);
    let mut h = Sha256::new();
    h.update(WEBAUTHN_CHALLENGE_PREFIX);
    h.update(request_id.as_bytes());
    h.update(share_sha512);
    URL_SAFE_NO_PAD.encode(h.finalize())
}

/// Cryptographically verify `assertion` against `cred` for `(request_id, threshold_share_bytes)`
/// and return the new monotonic `sign_count` to persist in `ee_custodian_webauthn_keys`.
pub fn verify_webauthn_step_up_assertion(
    cred: &RegisteredWebAuthnCredential,
    request_id: ObjectId,
    threshold_share_bytes: &[u8],
    assertion: &WebAuthnAssertion,
) -> Result<u32, RuntimeError> {
    if assertion
        .credential_id
        .as_slice()
        .ct_eq(cred.credential_id.as_slice())
        .unwrap_u8()
        != 1
    {
        return Err(RuntimeError::WrongPrincipal);
    }
    let new_sign_count = verify_authenticator_data(cred, &assertion.authenticator_data)?;
    let expected_challenge = compute_webauthn_approval_challenge(request_id, threshold_share_bytes);
    verify_client_data_json(
        &assertion.client_data_json,
        &cred.expected_origin,
        &expected_challenge,
    )?;
    let client_data_hash = Sha256::digest(&assertion.client_data_json);
    let mut signed_msg = Vec::with_capacity(assertion.authenticator_data.len() + 32);
    signed_msg.extend_from_slice(&assertion.authenticator_data);
    signed_msg.extend_from_slice(&client_data_hash);
    let verifier = UnparsedPublicKey::new(
        &ECDSA_P256_SHA256_ASN1,
        cred.public_key.as_sec1_bytes().as_slice(),
    );
    verifier
        .verify(&signed_msg, &assertion.signature_der)
        .map_err(|_| RuntimeError::WrongPrincipal)?;
    Ok(new_sign_count)
}

fn verify_authenticator_data(
    cred: &RegisteredWebAuthnCredential,
    auth_data: &[u8],
) -> Result<u32, RuntimeError> {
    if auth_data.len() < MIN_AUTH_DATA_LEN {
        return Err(RuntimeError::Conflict(
            "WebAuthn authenticatorData too short",
        ));
    }
    if auth_data[..32]
        .ct_eq(cred.rp_id_hash.as_slice())
        .unwrap_u8()
        != 1
    {
        return Err(RuntimeError::Conflict(
            "WebAuthn rpIdHash disagrees with pinned relying party",
        ));
    }
    let flags = auth_data[32];
    if (flags & FLAG_USER_PRESENT) == 0 || (flags & FLAG_USER_VERIFIED) == 0 {
        return Err(RuntimeError::Conflict(
            "WebAuthn assertion requires both UserPresent (0x01) and UserVerified (0x04) flags",
        ));
    }
    let count_bytes: [u8; 4] = auth_data[33..37]
        .try_into()
        .map_err(|_| RuntimeError::Conflict("corrupt WebAuthn signCount slice"))?;
    let new_count = u32::from_be_bytes(count_bytes);
    if (cred.last_sign_count > 0 || new_count > 0) && new_count <= cred.last_sign_count {
        return Err(RuntimeError::Conflict(
            "WebAuthn signCount rollback or replay detected",
        ));
    }
    Ok(new_count)
}

fn verify_client_data_json(
    raw_json: &[u8],
    expected_origin: &str,
    expected_challenge: &str,
) -> Result<(), RuntimeError> {
    let doc = parse_json_no_duplicate_keys(raw_json)?;
    if doc.get("type").and_then(Value::as_str) != Some("webauthn.get") {
        return Err(RuntimeError::Conflict(
            "WebAuthn clientDataJSON.type must equal \"webauthn.get\"",
        ));
    }
    if doc.get("origin").and_then(Value::as_str) != Some(expected_origin) {
        return Err(RuntimeError::Conflict(
            "WebAuthn clientDataJSON.origin disagrees with pinned origin",
        ));
    }
    if doc.get("challenge").and_then(Value::as_str) != Some(expected_challenge) {
        return Err(RuntimeError::Conflict(
            "WebAuthn clientDataJSON.challenge disagrees with (request_id, threshold_share_digest)",
        ));
    }
    if doc.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
        return Err(RuntimeError::Conflict(
            "WebAuthn crossOrigin assertions are forbidden",
        ));
    }
    Ok(())
}

/// Parse UTF-8 JSON via `serde_json` while rejecting duplicate object keys (including `\uXXXX`
/// escaped duplicates) at every nesting depth (`MAX_JSON_DEPTH = 32`).
pub fn parse_json_no_duplicate_keys(raw: &[u8]) -> Result<Value, RuntimeError> {
    let val: Value =
        serde_json::from_slice(raw).map_err(|_| RuntimeError::Conflict("invalid JSON document"))?;
    let end = scan_json_value_no_dup_keys(raw, skip_json_ws(raw, 0), 0)?;
    if skip_json_ws(raw, end) != raw.len() {
        return Err(RuntimeError::Conflict("trailing bytes after JSON document"));
    }
    Ok(val)
}

fn skip_json_ws(raw: &[u8], mut idx: usize) -> usize {
    while idx < raw.len() && matches!(raw[idx], b' ' | b'\t' | b'\r' | b'\n') {
        idx += 1;
    }
    idx
}

fn scan_json_value_no_dup_keys(
    raw: &[u8],
    idx: usize,
    depth: usize,
) -> Result<usize, RuntimeError> {
    if depth > 32 || idx >= raw.len() {
        return Err(RuntimeError::Conflict("JSON nesting depth or EOF invalid"));
    }
    match raw[idx] {
        b'{' => scan_json_object_no_dup_keys(raw, idx + 1, depth + 1),
        b'[' => scan_json_array_no_dup_keys(raw, idx + 1, depth + 1),
        b'"' => scan_json_string_end(raw, idx),
        _ => Ok(scan_json_primitive_end(raw, idx)),
    }
}

fn scan_json_object_no_dup_keys(
    raw: &[u8],
    start: usize,
    depth: usize,
) -> Result<usize, RuntimeError> {
    let mut pos = skip_json_ws(raw, start);
    if pos < raw.len() && raw[pos] == b'}' {
        return Ok(pos + 1);
    }
    let mut seen = BTreeSet::new();
    loop {
        pos = skip_json_ws(raw, pos);
        let key_end = scan_json_string_end(raw, pos)?;
        let decoded_key: String = serde_json::from_slice(&raw[pos..key_end])
            .map_err(|_| RuntimeError::Conflict("invalid JSON object key"))?;
        if !seen.insert(decoded_key) {
            return Err(RuntimeError::Conflict(
                "duplicate JSON object key rejected fail-closed",
            ));
        }
        let colon = skip_json_ws(raw, key_end);
        if colon >= raw.len() || raw[colon] != b':' {
            return Err(RuntimeError::Conflict("expected ':' in JSON object"));
        }
        let val_end = scan_json_value_no_dup_keys(raw, skip_json_ws(raw, colon + 1), depth)?;
        pos = skip_json_ws(raw, val_end);
        if pos < raw.len() && raw[pos] == b',' {
            pos += 1;
            continue;
        }
        if pos < raw.len() && raw[pos] == b'}' {
            return Ok(pos + 1);
        }
        return Err(RuntimeError::Conflict("unterminated JSON object"));
    }
}

fn scan_json_array_no_dup_keys(
    raw: &[u8],
    start: usize,
    depth: usize,
) -> Result<usize, RuntimeError> {
    let mut pos = skip_json_ws(raw, start);
    if pos < raw.len() && raw[pos] == b']' {
        return Ok(pos + 1);
    }
    loop {
        let val_end = scan_json_value_no_dup_keys(raw, skip_json_ws(raw, pos), depth)?;
        pos = skip_json_ws(raw, val_end);
        if pos < raw.len() && raw[pos] == b',' {
            pos += 1;
            continue;
        }
        if pos < raw.len() && raw[pos] == b']' {
            return Ok(pos + 1);
        }
        return Err(RuntimeError::Conflict("unterminated JSON array"));
    }
}

fn scan_json_string_end(raw: &[u8], start: usize) -> Result<usize, RuntimeError> {
    if start >= raw.len() || raw[start] != b'"' {
        return Err(RuntimeError::Conflict("expected JSON string"));
    }
    let mut i = start + 1;
    while i < raw.len() {
        match raw[i] {
            b'\\' => i += 2,
            b'"' => return Ok(i + 1),
            _ => i += 1,
        }
    }
    Err(RuntimeError::Conflict("unterminated JSON string"))
}

fn scan_json_primitive_end(raw: &[u8], mut i: usize) -> usize {
    while i < raw.len() && !matches!(raw[i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}') {
        i += 1;
    }
    i
}

/// NIST FIPS 186-5 P-256 (`secp256r1`) prime `p` and constant `b` in little-endian `u64` limbs.
const P256_P: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
const P256_B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

fn verify_p256_sec1_on_curve(sec1: &[u8; 65]) -> Result<(), RuntimeError> {
    let x = be32_to_limbs(&sec1[1..33]);
    let y = be32_to_limbs(&sec1[33..65]);
    if x == [0; 4]
        || y == [0; 4]
        || cmp_u256(&x, &P256_P) != Ordering::Less
        || cmp_u256(&y, &P256_P) != Ordering::Less
    {
        return Err(RuntimeError::Conflict(
            "P-256 WebAuthn public key coordinate out of [1, p - 1] field range",
        ));
    }
    let y2 = mul_mod_p256(&y, &y);
    let x2 = mul_mod_p256(&x, &x);
    let x3 = mul_mod_p256(&x2, &x);
    let three_x = add_mod_p256(&add_mod_p256(&x, &x), &x);
    let rhs = add_mod_p256(&sub_mod_p256(&x3, &three_x), &P256_B);
    if y2 != rhs {
        return Err(RuntimeError::Conflict(
            "P-256 WebAuthn public key point does not lie on secp256r1 curve",
        ));
    }
    Ok(())
}

fn be32_to_limbs(be: &[u8]) -> [u64; 4] {
    [
        u64::from_be_bytes(be[24..32].try_into().unwrap_or([0; 8])),
        u64::from_be_bytes(be[16..24].try_into().unwrap_or([0; 8])),
        u64::from_be_bytes(be[8..16].try_into().unwrap_or([0; 8])),
        u64::from_be_bytes(be[0..8].try_into().unwrap_or([0; 8])),
    ]
}

fn cmp_u256(a: &[u64; 4], b: &[u64; 4]) -> Ordering {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    Ordering::Equal
}

fn cmp_u320(a: &[u64; 5], b: &[u64; 5]) -> Ordering {
    for i in (0..5).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    Ordering::Equal
}

fn sub_u320_assign(a: &mut [u64; 5], b: &[u64; 5]) {
    let mut borrow = 0u128;
    for i in 0..5 {
        let diff = (u128::from(a[i]))
            .wrapping_sub(u128::from(b[i]))
            .wrapping_sub(borrow);
        a[i] = diff as u64;
        borrow = (diff >> 127) & 1;
    }
}

fn add_mod_p256(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 5];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    out[4] = carry as u64;
    let p5 = [P256_P[0], P256_P[1], P256_P[2], P256_P[3], 0];
    if cmp_u320(&out, &p5) != Ordering::Less {
        sub_u320_assign(&mut out, &p5);
    }
    [out[0], out[1], out[2], out[3]]
}

fn sub_mod_p256(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    if cmp_u256(a, b) != Ordering::Less {
        let mut a5 = [a[0], a[1], a[2], a[3], 0];
        let b5 = [b[0], b[1], b[2], b[3], 0];
        sub_u320_assign(&mut a5, &b5);
        [a5[0], a5[1], a5[2], a5[3]]
    } else {
        let diff = sub_mod_p256(b, a);
        let mut p5 = [P256_P[0], P256_P[1], P256_P[2], P256_P[3], 0];
        let d5 = [diff[0], diff[1], diff[2], diff[3], 0];
        sub_u320_assign(&mut p5, &d5);
        [p5[0], p5[1], p5[2], p5[3]]
    }
}

fn mul_mod_p256(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let cur = u128::from(prod[i + j]) + u128::from(a[i]) * u128::from(b[j]) + carry;
            prod[i + j] = cur as u64;
            carry = cur >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    let p5 = [P256_P[0], P256_P[1], P256_P[2], P256_P[3], 0];
    let mut rem = [0u64; 5];
    for bit_idx in (0..512).rev() {
        let bit = (prod[bit_idx / 64] >> (bit_idx % 64)) & 1;
        rem[4] = (rem[4] << 1) | (rem[3] >> 63);
        rem[3] = (rem[3] << 1) | (rem[2] >> 63);
        rem[2] = (rem[2] << 1) | (rem[1] >> 63);
        rem[1] = (rem[1] << 1) | (rem[0] >> 63);
        rem[0] = (rem[0] << 1) | bit;
        if cmp_u320(&rem, &p5) != Ordering::Less {
            sub_u320_assign(&mut rem, &p5);
        }
    }
    [rem[0], rem[1], rem[2], rem[3]]
}
