//! Suite signing and strict verification for:
//! - Suite 1: RFC 10073 `id-MLDSA65-Ed25519-SHA512` (ML-DSA-65 first, composite `M'` + `ctx=Label`)
//! - Suite 2: Pure FIPS 204 ML-DSA-87 (`M=T`, `ctx=C(d)`)
//! - Suite 3: Strict RFC 8032 §5.1.7 Ed25519 (`M=SHA-512(T)`, canonical A/R/S, no small-order, uncofactored)

use crate::{CryptoError, digest_slot, key_id, raw_sha512};
use capgate_protocol::{DomainId, EncodedKey, SuiteId, build_transcript};
use ed25519_dalek::{Signature as EdSig, Signer as _, SigningKey as EdSk, VerifyingKey as EdVk};
use ml_dsa::{
    Keypair as _, MlDsa65, MlDsa87, Signature as MlSig, SigningKey as MlSk, VerifyingKey as MlVk,
};
use zeroize::Zeroize;

pub const RFC10073_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
pub const RFC10073_LABEL_MLDSA65_ED25519_SHA512: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
struct TranscriptDomain {
    prefix: &'static [u8],
    context: &'static [u8],
}
const IPC: TranscriptDomain = TranscriptDomain {
    prefix: b"CAPGATE-IPC-V1\0",
    context: b"capgate.v1.ipc.auth",
};
const BROKER: TranscriptDomain = TranscriptDomain {
    prefix: b"CAPGATE-BROKER-RECORD-V1\0",
    context: b"capgate.broker.record.v1",
};

const MLDSA65_PK_LEN: usize = 1952;
const MLDSA65_SIG_LEN: usize = 3309;
const MLDSA87_PK_LEN: usize = 2592;
const MLDSA87_SIG_LEN: usize = 4627;
const ED25519_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;

/// RFC 10073 message representative:
/// `M' = Prefix || Label || len(ctx):u8 || ctx || SHA-512(M)`.
pub fn composite_message_rep(message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let ctx_len: u8 = ctx
        .len()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignatureEncoding("context exceeds 255 bytes"))?;
    let prehash = raw_sha512(message);
    let mut out = Vec::with_capacity(
        RFC10073_PREFIX.len() + RFC10073_LABEL_MLDSA65_ED25519_SHA512.len() + 1 + ctx.len() + 64,
    );
    out.extend_from_slice(RFC10073_PREFIX);
    out.extend_from_slice(RFC10073_LABEL_MLDSA65_ED25519_SHA512);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&prehash);
    Ok(out)
}

/// Check canonical RFC 8032 compressed Edwards point y-coordinate encoding:
/// the 255-bit little-endian y-coordinate must be strictly less than `p = 2^255 - 19`.
/// Note: RFC 8032 §5.1.3's negative-zero rule concerns recovered `x == 0` with sign bit `1`,
/// which is enforced during point decompression in `ed25519-dalek::VerifyingKey::from_bytes` /
/// `verify_strict` (along with small-order rejection).
pub fn is_canonical_edwards_y(bytes: &[u8; 32]) -> bool {
    const P: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    let mut y = *bytes;
    y[31] &= 0x7f;
    for i in (0..32).rev() {
        if y[i] < P[i] {
            return true;
        }
        if y[i] > P[i] {
            return false;
        }
    }
    false
}

fn verify_ed25519_strict(
    pk_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), CryptoError> {
    let pk_arr: [u8; ED25519_LEN] = pk_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyEncoding("ed25519 pk length"))?;
    let sig_arr: [u8; ED25519_SIG_LEN] = sig_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidSignatureEncoding("ed25519 sig length"))?;
    if !is_canonical_edwards_y(&pk_arr) {
        return Err(CryptoError::InvalidKeyEncoding(
            "non-canonical ed25519 public key",
        ));
    }
    let r_arr: [u8; 32] = sig_arr[..32].try_into().expect("slice len 32");
    if !is_canonical_edwards_y(&r_arr) {
        return Err(CryptoError::InvalidSignatureEncoding(
            "non-canonical ed25519 R",
        ));
    }
    let vk = EdVk::from_bytes(&pk_arr)
        .map_err(|_| CryptoError::InvalidKeyEncoding("invalid ed25519 point"))?;
    let sig = EdSig::from_bytes(&sig_arr);
    vk.verify_strict(message, &sig)
        .map_err(|_| CryptoError::SignatureVerificationFailed)
}

fn framed_transcript(
    domain: &TranscriptDomain,
    suite: SuiteId,
    role_tag: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let role_len: u8 = role_tag
        .len()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignatureEncoding("role tag exceeds 255 bytes"))?;
    let payload_len: u32 = payload
        .len()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignatureEncoding("payload too large"))?;
    let mut out = Vec::with_capacity(domain.prefix.len() + 2 + role_tag.len() + 4 + payload.len());
    out.extend_from_slice(domain.prefix);
    out.push(suite.as_u8());
    out.push(role_len);
    out.extend_from_slice(role_tag);
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Verify a domain-separated local IPC channel authentication proof (completely disjoint from
/// Spec 0001 domains 1..=16 so captured protocol signatures can never authenticate a channel).
pub fn verify_channel_auth(
    key: &EncodedKey,
    role_tag: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    verify_framed(&IPC, key, role_tag, payload, signature)
}

/// Verify a durable pilot record under the pinned role key. No IPC or v1 fallback.
pub fn verify_broker_record(
    key: &EncodedKey,
    role_tag: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    verify_framed(&BROKER, key, role_tag, payload, signature)
}

fn verify_framed(
    domain: &TranscriptDomain,
    key: &EncodedKey,
    role_tag: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    if signature.len() != key.suite.signature_len() {
        return Err(CryptoError::InvalidSignatureEncoding(
            "suite signature length mismatch",
        ));
    }
    let transcript = framed_transcript(domain, key.suite, role_tag, payload)?;
    match key.suite {
        SuiteId::HybridEd25519MlDsa65 => {
            if key.raw.len() != MLDSA65_PK_LEN + ED25519_LEN {
                return Err(CryptoError::InvalidKeyEncoding("hybrid pk length"));
            }
            let (ml_pk_bytes, ed_pk_bytes) = key.raw.split_at(MLDSA65_PK_LEN);
            let (ml_sig_bytes, ed_sig_bytes) = signature.split_at(MLDSA65_SIG_LEN);
            let m_prime = composite_message_rep(&transcript, domain.context)?;

            let ml_pk_enc = ml_pk_bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyEncoding("mldsa65 pk length"))?;
            let ml_vk = MlVk::<MlDsa65>::decode(ml_pk_enc);
            let ml_sig_enc = ml_sig_bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidSignatureEncoding("mldsa65 sig length"))?;
            let ml_sig = MlSig::<MlDsa65>::decode(ml_sig_enc)
                .ok_or(CryptoError::InvalidSignatureEncoding("mldsa65 sig decode"))?;
            if !ml_vk.verify_with_context(&m_prime, RFC10073_LABEL_MLDSA65_ED25519_SHA512, &ml_sig)
            {
                return Err(CryptoError::SignatureVerificationFailed);
            }
            verify_ed25519_strict(ed_pk_bytes, &m_prime, ed_sig_bytes)
        }
        SuiteId::Cnsa2MlDsa87 => {
            let ml_pk_enc = key
                .raw
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyEncoding("mldsa87 pk length"))?;
            let ml_vk = MlVk::<MlDsa87>::decode(ml_pk_enc);
            let ml_sig_enc = signature
                .try_into()
                .map_err(|_| CryptoError::InvalidSignatureEncoding("mldsa87 sig length"))?;
            let ml_sig = MlSig::<MlDsa87>::decode(ml_sig_enc)
                .ok_or(CryptoError::InvalidSignatureEncoding("mldsa87 sig decode"))?;
            if ml_vk.verify_with_context(&transcript, domain.context, &ml_sig) {
                Ok(())
            } else {
                Err(CryptoError::SignatureVerificationFailed)
            }
        }
        SuiteId::Ed25519Compat => {
            let prehash = raw_sha512(&transcript);
            verify_ed25519_strict(&key.raw, &prehash, signature)
        }
    }
}

/// Verify a signed payload `P` for domain `d` under a key-bound `EncodedKey`.
pub fn verify_domain(
    key: &EncodedKey,
    domain: DomainId,
    payload: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    if signature.len() != key.suite.signature_len() {
        return Err(CryptoError::InvalidSignatureEncoding(
            "suite signature length mismatch",
        ));
    }
    let transcript = build_transcript(key.suite, domain, payload);
    let ctx = domain.context_bytes();
    match key.suite {
        SuiteId::HybridEd25519MlDsa65 => {
            if key.raw.len() != MLDSA65_PK_LEN + ED25519_LEN {
                return Err(CryptoError::InvalidKeyEncoding("hybrid pk length"));
            }
            let (ml_pk_bytes, ed_pk_bytes) = key.raw.split_at(MLDSA65_PK_LEN);
            let (ml_sig_bytes, ed_sig_bytes) = signature.split_at(MLDSA65_SIG_LEN);
            let m_prime = composite_message_rep(&transcript, &ctx)?;

            let ml_pk_enc = ml_pk_bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyEncoding("mldsa65 pk length"))?;
            let ml_vk = MlVk::<MlDsa65>::decode(ml_pk_enc);
            let ml_sig_enc = ml_sig_bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidSignatureEncoding("mldsa65 sig length"))?;
            let ml_sig = MlSig::<MlDsa65>::decode(ml_sig_enc)
                .ok_or(CryptoError::InvalidSignatureEncoding("mldsa65 sig decode"))?;
            if !ml_vk.verify_with_context(&m_prime, RFC10073_LABEL_MLDSA65_ED25519_SHA512, &ml_sig)
            {
                return Err(CryptoError::SignatureVerificationFailed);
            }
            verify_ed25519_strict(ed_pk_bytes, &m_prime, ed_sig_bytes)?;
            Ok(())
        }
        SuiteId::Cnsa2MlDsa87 => {
            let ml_pk_enc = key
                .raw
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyEncoding("mldsa87 pk length"))?;
            let ml_vk = MlVk::<MlDsa87>::decode(ml_pk_enc);
            let ml_sig_enc = signature
                .try_into()
                .map_err(|_| CryptoError::InvalidSignatureEncoding("mldsa87 sig length"))?;
            let ml_sig = MlSig::<MlDsa87>::decode(ml_sig_enc)
                .ok_or(CryptoError::InvalidSignatureEncoding("mldsa87 sig decode"))?;
            if ml_vk.verify_with_context(&transcript, &ctx, &ml_sig) {
                Ok(())
            } else {
                Err(CryptoError::SignatureVerificationFailed)
            }
        }
        SuiteId::Ed25519Compat => {
            let digest = digest_slot(SuiteId::Ed25519Compat, domain, payload);
            verify_ed25519_strict(&key.raw, digest.as_bytes(), signature)
        }
    }
}

enum KeyPairInner {
    HybridEd25519MlDsa65 {
        mldsa_seed: [u8; 32],
        ed_seed: [u8; 32],
    },
    Cnsa2MlDsa87 {
        mldsa_seed: [u8; 32],
    },
    Ed25519Compat {
        ed_seed: [u8; 32],
    },
}

/// Opaque private key material enforcing independent component seeds (RFC 10073 §9.3)
/// and zeroizing secrets on drop.
pub struct KeyPair(KeyPairInner);

impl Drop for KeyPair {
    fn drop(&mut self) {
        match &mut self.0 {
            KeyPairInner::HybridEd25519MlDsa65 {
                mldsa_seed,
                ed_seed,
            } => {
                mldsa_seed.zeroize();
                ed_seed.zeroize();
            }
            KeyPairInner::Cnsa2MlDsa87 { mldsa_seed } => mldsa_seed.zeroize(),
            KeyPairInner::Ed25519Compat { ed_seed } => ed_seed.zeroize(),
        }
    }
}

impl KeyPair {
    /// Generate a fresh keypair using the OS CSPRNG.
    pub fn generate(suite: SuiteId) -> Result<Self, CryptoError> {
        match suite {
            SuiteId::HybridEd25519MlDsa65 => {
                let mut mldsa_seed = [0u8; 32];
                let mut ed_seed = [0u8; 32];
                getrandom::fill(&mut mldsa_seed).map_err(|_| CryptoError::RandomFailure)?;
                getrandom::fill(&mut ed_seed).map_err(|_| CryptoError::RandomFailure)?;
                if mldsa_seed == ed_seed {
                    return Err(CryptoError::RandomFailure);
                }
                Ok(Self(KeyPairInner::HybridEd25519MlDsa65 {
                    mldsa_seed,
                    ed_seed,
                }))
            }
            SuiteId::Cnsa2MlDsa87 => {
                let mut mldsa_seed = [0u8; 32];
                getrandom::fill(&mut mldsa_seed).map_err(|_| CryptoError::RandomFailure)?;
                Ok(Self(KeyPairInner::Cnsa2MlDsa87 { mldsa_seed }))
            }
            SuiteId::Ed25519Compat => {
                let mut ed_seed = [0u8; 32];
                getrandom::fill(&mut ed_seed).map_err(|_| CryptoError::RandomFailure)?;
                Ok(Self(KeyPairInner::Ed25519Compat { ed_seed }))
            }
        }
    }

    pub const fn suite(&self) -> SuiteId {
        match &self.0 {
            KeyPairInner::HybridEd25519MlDsa65 { .. } => SuiteId::HybridEd25519MlDsa65,
            KeyPairInner::Cnsa2MlDsa87 { .. } => SuiteId::Cnsa2MlDsa87,
            KeyPairInner::Ed25519Compat { .. } => SuiteId::Ed25519Compat,
        }
    }

    /// Serialize secret seed material with suite prefix byte (for owner-only key files).
    pub fn to_secret_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(65);
        out.push(self.suite().as_u8());
        match &self.0 {
            KeyPairInner::HybridEd25519MlDsa65 {
                mldsa_seed,
                ed_seed,
            } => {
                out.extend_from_slice(mldsa_seed);
                out.extend_from_slice(ed_seed);
            }
            KeyPairInner::Cnsa2MlDsa87 { mldsa_seed } => out.extend_from_slice(mldsa_seed),
            KeyPairInner::Ed25519Compat { ed_seed } => out.extend_from_slice(ed_seed),
        }
        out
    }

    /// Deserialize secret seed material, enforcing independent hybrid seeds.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.is_empty() {
            return Err(CryptoError::InvalidKeyEncoding("empty secret key"));
        }
        let suite = SuiteId::from_u8(bytes[0])
            .ok_or(CryptoError::InvalidKeyEncoding("unknown secret key suite"))?;
        let rest = &bytes[1..];
        match suite {
            SuiteId::HybridEd25519MlDsa65 => {
                if rest.len() != 64 {
                    return Err(CryptoError::InvalidKeyEncoding(
                        "hybrid secret must be 65 bytes",
                    ));
                }
                let mut mldsa_seed = [0u8; 32];
                let mut ed_seed = [0u8; 32];
                mldsa_seed.copy_from_slice(&rest[..32]);
                ed_seed.copy_from_slice(&rest[32..]);
                if mldsa_seed == ed_seed {
                    return Err(CryptoError::InvalidKeyEncoding(
                        "hybrid component seeds must be independent (RFC 10073 §9.3)",
                    ));
                }
                Ok(Self(KeyPairInner::HybridEd25519MlDsa65 {
                    mldsa_seed,
                    ed_seed,
                }))
            }
            SuiteId::Cnsa2MlDsa87 => {
                let mldsa_seed: [u8; 32] = rest.try_into().map_err(|_| {
                    CryptoError::InvalidKeyEncoding("mldsa87 secret must be 33 bytes")
                })?;
                Ok(Self(KeyPairInner::Cnsa2MlDsa87 { mldsa_seed }))
            }
            SuiteId::Ed25519Compat => {
                let ed_seed: [u8; 32] = rest.try_into().map_err(|_| {
                    CryptoError::InvalidKeyEncoding("ed25519 secret must be 33 bytes")
                })?;
                Ok(Self(KeyPairInner::Ed25519Compat { ed_seed }))
            }
        }
    }

    /// Derive the public `EncodedKey` (ML-DSA first for composite Suite 1).
    pub fn public_key(&self) -> EncodedKey {
        match &self.0 {
            KeyPairInner::HybridEd25519MlDsa65 {
                mldsa_seed,
                ed_seed,
            } => {
                let ml_sk = MlSk::<MlDsa65>::from_seed(mldsa_seed.into());
                let ed_sk = EdSk::from_bytes(ed_seed);
                let mut raw = Vec::with_capacity(MLDSA65_PK_LEN + ED25519_LEN);
                raw.extend_from_slice(ml_sk.verifying_key().encode().as_slice());
                raw.extend_from_slice(ed_sk.verifying_key().as_bytes());
                EncodedKey::new(SuiteId::HybridEd25519MlDsa65, raw).expect("exact hybrid pk len")
            }
            KeyPairInner::Cnsa2MlDsa87 { mldsa_seed } => {
                let ml_sk = MlSk::<MlDsa87>::from_seed(mldsa_seed.into());
                let raw = ml_sk.verifying_key().encode().as_slice().to_vec();
                debug_assert_eq!(raw.len(), MLDSA87_PK_LEN);
                EncodedKey::new(SuiteId::Cnsa2MlDsa87, raw).expect("exact mldsa87 pk len")
            }
            KeyPairInner::Ed25519Compat { ed_seed } => {
                let ed_sk = EdSk::from_bytes(ed_seed);
                let raw = ed_sk.verifying_key().as_bytes().to_vec();
                EncodedKey::new(SuiteId::Ed25519Compat, raw).expect("exact ed25519 pk len")
            }
        }
    }

    pub fn kid(&self) -> [u8; 32] {
        key_id(&self.public_key())
    }

    /// Sign `payload` for `domain` using the exact Spec 0001 §4.A.1 signing inputs.
    pub fn sign_domain(&self, domain: DomainId, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let suite = self.suite();
        let transcript = build_transcript(suite, domain, payload);
        let ctx = domain.context_bytes();
        match &self.0 {
            KeyPairInner::HybridEd25519MlDsa65 {
                mldsa_seed,
                ed_seed,
            } => {
                let m_prime = composite_message_rep(&transcript, &ctx)?;
                let ml_sk = MlSk::<MlDsa65>::from_seed(mldsa_seed.into());
                let ml_sig = ml_sk
                    .expanded_key()
                    .sign_deterministic(&m_prime, RFC10073_LABEL_MLDSA65_ED25519_SHA512)
                    .map_err(|_| CryptoError::SignatureVerificationFailed)?;
                let ed_sk = EdSk::from_bytes(ed_seed);
                let ed_sig = ed_sk.sign(&m_prime);
                let mut sig = Vec::with_capacity(MLDSA65_SIG_LEN + ED25519_SIG_LEN);
                sig.extend_from_slice(ml_sig.encode().as_slice());
                sig.extend_from_slice(&ed_sig.to_bytes());
                Ok(sig)
            }
            KeyPairInner::Cnsa2MlDsa87 { mldsa_seed } => {
                let ml_sk = MlSk::<MlDsa87>::from_seed(mldsa_seed.into());
                let ml_sig = ml_sk
                    .expanded_key()
                    .sign_deterministic(&transcript, &ctx)
                    .map_err(|_| CryptoError::SignatureVerificationFailed)?;
                let sig = ml_sig.encode().as_slice().to_vec();
                debug_assert_eq!(sig.len(), MLDSA87_SIG_LEN);
                Ok(sig)
            }
            KeyPairInner::Ed25519Compat { ed_seed } => {
                let digest = digest_slot(SuiteId::Ed25519Compat, domain, payload);
                let ed_sk = EdSk::from_bytes(ed_seed);
                Ok(ed_sk.sign(digest.as_bytes()).to_bytes().to_vec())
            }
        }
    }

    /// Sign a domain-separated local IPC channel authentication proof (disjoint from domains 1..=16).
    pub fn sign_channel_auth(
        &self,
        role_tag: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.sign_framed(&IPC, role_tag, payload)
    }

    /// Sign a durable pilot record, disjoint from ephemeral IPC and v1 signatures.
    pub fn sign_broker_record(
        &self,
        role_tag: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.sign_framed(&BROKER, role_tag, payload)
    }

    fn sign_framed(
        &self,
        domain: &TranscriptDomain,
        role_tag: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let suite = self.suite();
        let transcript = framed_transcript(domain, suite, role_tag, payload)?;
        match &self.0 {
            KeyPairInner::HybridEd25519MlDsa65 {
                mldsa_seed,
                ed_seed,
            } => {
                let m_prime = composite_message_rep(&transcript, domain.context)?;
                let ml_sk = MlSk::<MlDsa65>::from_seed(mldsa_seed.into());
                let ml_sig = ml_sk
                    .expanded_key()
                    .sign_deterministic(&m_prime, RFC10073_LABEL_MLDSA65_ED25519_SHA512)
                    .map_err(|_| CryptoError::SignatureVerificationFailed)?;
                let ed_sk = EdSk::from_bytes(ed_seed);
                let ed_sig = ed_sk.sign(&m_prime);
                let mut sig = Vec::with_capacity(MLDSA65_SIG_LEN + ED25519_SIG_LEN);
                sig.extend_from_slice(ml_sig.encode().as_slice());
                sig.extend_from_slice(&ed_sig.to_bytes());
                Ok(sig)
            }
            KeyPairInner::Cnsa2MlDsa87 { mldsa_seed } => {
                let ml_sk = MlSk::<MlDsa87>::from_seed(mldsa_seed.into());
                let ml_sig = ml_sk
                    .expanded_key()
                    .sign_deterministic(&transcript, domain.context)
                    .map_err(|_| CryptoError::SignatureVerificationFailed)?;
                let sig = ml_sig.encode().as_slice().to_vec();
                debug_assert_eq!(sig.len(), MLDSA87_SIG_LEN);
                Ok(sig)
            }
            KeyPairInner::Ed25519Compat { ed_seed } => {
                let prehash = raw_sha512(&transcript);
                let ed_sk = EdSk::from_bytes(ed_seed);
                Ok(ed_sk.sign(&prehash).to_bytes().to_vec())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_records_are_disjoint_from_channel_proofs_and_other_roles() {
        for suite in [
            SuiteId::HybridEd25519MlDsa65,
            SuiteId::Cnsa2MlDsa87,
            SuiteId::Ed25519Compat,
        ] {
            let pair = KeyPair::generate(suite).unwrap();
            let key = pair.public_key();
            let ipc = pair.sign_channel_auth(b"vote", b"rs").unwrap();
            let record = pair.sign_broker_record(b"vote", b"rs").unwrap();
            verify_broker_record(&key, b"vote", b"rs", &record).unwrap();
            verify_channel_auth(&key, b"vote", b"rs", &ipc).unwrap();
            assert!(verify_broker_record(&key, b"vote", b"rs", &ipc).is_err());
            assert!(verify_channel_auth(&key, b"vote", b"rs", &record).is_err());
            assert!(verify_broker_record(&key, b"voter", b"s", &record).is_err());
            assert!(pair.sign_broker_record(&[0; 256], b"").is_err());
        }
    }
}
