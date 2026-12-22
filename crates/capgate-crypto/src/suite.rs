//! Suite signing and strict verification for:
//! - Suite 1: RFC 10073 `id-MLDSA65-Ed25519-SHA512` (ML-DSA-65 first, composite `M'` + `ctx=Label`)
//! - Suite 2: Pure FIPS 204 ML-DSA-87 (`M=T`, `ctx=C(d)`)
//! - Suite 3: Strict RFC 8032 §5.1.7 Ed25519 (`M=SHA-512(T)`, canonical A/R/S, no small-order, uncofactored)
//! - Suite 4: Pure FIPS 205 SLH-DSA-SHAKE-256f (`M=T`, `ctx=C(d)`, Spec 0022)

use crate::{
    CryptoError, digest_slot, key_id, raw_sha512,
    slh_dsa::{SLH_DSA_SHAKE_256F_SEED_LEN, slh_public_key_from_seed, slh_verify_pure},
};
use capgate_protocol::{
    DomainId, EncodedKey, EnvelopeKind, SuiteId, ThresholdPublicKeyPayload,
    ThresholdSignaturePayload, build_transcript,
    stage2::{RELEASE_MANIFEST_PREFIX, RattleReleaseManifest, RattleReleaseManifestBody},
};
use ed25519_dalek::{Signature as EdSig, Signer as _, SigningKey as EdSk, VerifyingKey as EdVk};
use ml_dsa::{
    Keypair as _, MlDsa65, MlDsa87, Signature as MlSig, SigningKey as MlSk, VerifyingKey as MlVk,
};
use std::collections::BTreeSet;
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
const RELEASE_MANIFEST: TranscriptDomain = TranscriptDomain {
    prefix: RELEASE_MANIFEST_PREFIX,
    context: b"capgate.release.manifest.v1",
};

const MLDSA65_PK_LEN: usize = 1952;
const MLDSA65_SIG_LEN: usize = 3309;
const MLDSA87_PK_LEN: usize = 2592;
const MLDSA87_SIG_LEN: usize = 4627;
const ED25519_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;

/// Extract visible component public keys from an `EncodedKey` to detect RFC 10073 §9.3 reuse.
pub fn component_keys(key: &EncodedKey) -> Vec<Vec<u8>> {
    match key.suite {
        SuiteId::HybridEd25519MlDsa65 => {
            if key.raw.len() == MLDSA65_PK_LEN + ED25519_LEN {
                let (ml, ed) = key.raw.split_at(MLDSA65_PK_LEN);
                vec![ml.to_vec(), ed.to_vec()]
            } else {
                vec![key.raw.clone()]
            }
        }
        SuiteId::Cnsa2MlDsa87 | SuiteId::Ed25519Compat | SuiteId::SlhDsaShake256f => {
            vec![key.raw.clone()]
        }
        SuiteId::ThresholdV1 => match ThresholdPublicKeyPayload::decode_exact(&key.raw) {
            Ok(tp) => tp.members().iter().flat_map(component_keys).collect(),
            Err(_) => vec![key.raw.clone()],
        },
    }
}

/// Build the length-delimited quorum-bound member payload
/// `enclosing_domain:u8 || threshold_kid:b32 || slot_index:u8 || len_u64_le(payload) || payload`
/// signed strictly under `DomainId::ThresholdShare = 17` (Spec 0018 §2).
pub fn quorum_member_payload(
    enclosing_domain: DomainId,
    threshold_kid: &[u8; 32],
    slot_index: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + 1 + 8 + payload.len());
    out.push(enclosing_domain as u8);
    out.extend_from_slice(threshold_kid);
    out.push(slot_index);
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Validate canonical `ThresholdV1` public key invariants: `1 <= k <= n <= 4`, base-suite members,
/// strict ascending `kid(member)` sort order, and internal RFC 10073 §9.3 component disjointness.
pub fn decode_canonical_threshold_key(
    key: &EncodedKey,
) -> Result<ThresholdPublicKeyPayload, CryptoError> {
    if key.suite != SuiteId::ThresholdV1 {
        return Err(CryptoError::InvalidKeyEncoding(
            "expected ThresholdV1 public key",
        ));
    }
    let tp = ThresholdPublicKeyPayload::decode_exact(&key.raw)?;
    let mut prev_kid: Option<[u8; 32]> = None;
    let mut seen_components = BTreeSet::new();
    for m in tp.members() {
        let mkid = key_id(m);
        if let Some(prev) = prev_kid
            && mkid <= prev
        {
            return Err(CryptoError::InvalidKeyEncoding(
                "threshold member keys must be strictly sorted by kid with no duplicates",
            ));
        }
        for comp in component_keys(m) {
            if !seen_components.insert(comp) {
                return Err(CryptoError::InvalidKeyEncoding(
                    "component public key reused across threshold members (RFC 10073 §9.3)",
                ));
            }
        }
        prev_kid = Some(mkid);
    }
    Ok(tp)
}

/// Assemble a canonical `SuiteId::ThresholdV1` public key from `1..=4` distinct base-suite member
/// keys, sorting members strictly by `kid` and checking RFC 10073 §9.3 component disjointness.
pub fn assemble_threshold_public_key(
    threshold: u8,
    mut members: Vec<EncodedKey>,
) -> Result<EncodedKey, CryptoError> {
    let n = members.len();
    if threshold == 0
        || (threshold as usize) > n
        || n > capgate_protocol::MAX_THRESHOLD_MEMBERS
        || members.iter().any(|m| !m.suite.is_threshold_member_suite())
    {
        return Err(CryptoError::InvalidKeyEncoding(
            "threshold public key requires 1 <= k <= n <= 4 member keys from suites 1..=3",
        ));
    }
    members.sort_by_key(key_id);
    let payload = ThresholdPublicKeyPayload::new(threshold, members)?;
    let raw = payload.to_raw_bytes()?;
    let encoded = EncodedKey::new(SuiteId::ThresholdV1, raw)?;
    let _ = decode_canonical_threshold_key(&encoded)?;
    Ok(encoded)
}

/// Sign a detached quorum share `(slot_index, member_signature)` for `threshold_key` using any
/// [`DomainSigner`] (local [`KeyPair`] or external signer) over `domain` and `payload`, verifying
/// the returned share with [`verify_domain`] before returning (`Spec 0018 §2`).
pub fn sign_threshold_member_share<S: DomainSigner + ?Sized>(
    threshold_key: &EncodedKey,
    signer: &S,
    domain: DomainId,
    payload: &[u8],
) -> Result<(u8, Vec<u8>), CryptoError> {
    if domain == DomainId::ThresholdShare {
        return Err(CryptoError::InvalidSignatureEncoding(
            "ThresholdShare domain cannot wrap a nested threshold domain",
        ));
    }
    let tp = decode_canonical_threshold_key(threshold_key)?;
    let signer_kid = signer.kid();
    let slot = tp
        .members()
        .iter()
        .position(|m| key_id(m) == signer_kid && m.suite == signer.suite())
        .ok_or(CryptoError::UntrustedKey)? as u8;
    let tkid = key_id(threshold_key);
    let qpayload = quorum_member_payload(domain, &tkid, slot, payload);
    let sig = sign_domain_verified(signer, DomainId::ThresholdShare, &qpayload)?;
    Ok((slot, sig))
}

/// Cryptographically verify a single detached quorum share `(slot, signature)` against `threshold_key`
/// over `(domain, payload)` and return the verified member [`EncodedKey`] (`Spec 0018 §2`).
pub fn verify_threshold_member_share(
    threshold_key: &EncodedKey,
    domain: DomainId,
    payload: &[u8],
    slot: u8,
    signature: &[u8],
) -> Result<EncodedKey, CryptoError> {
    if domain == DomainId::ThresholdShare {
        return Err(CryptoError::InvalidSignatureEncoding(
            "ThresholdShare domain cannot wrap a nested threshold domain",
        ));
    }
    let tp = decode_canonical_threshold_key(threshold_key)?;
    let member = tp
        .members()
        .get(slot as usize)
        .ok_or(CryptoError::InvalidSignatureEncoding(
            "threshold share slot index out of bounds",
        ))?;
    let tkid = key_id(threshold_key);
    let qpayload = quorum_member_payload(domain, &tkid, slot, payload);
    verify_domain(member, DomainId::ThresholdShare, &qpayload, signature)?;
    Ok(member.clone())
}

/// Assemble and cryptographically verify an exact `k`-of-`n` `ThresholdV1` signature from detached
/// `(slot_index, member_signature)` shares.
pub fn assemble_threshold_signature(
    threshold_key: &EncodedKey,
    domain: DomainId,
    payload: &[u8],
    shares: &[(u8, Vec<u8>)],
) -> Result<Vec<u8>, CryptoError> {
    if domain == DomainId::ThresholdShare {
        return Err(CryptoError::InvalidSignatureEncoding(
            "ThresholdShare domain cannot wrap a nested threshold domain",
        ));
    }
    let tp = decode_canonical_threshold_key(threshold_key)?;
    if shares.len() != tp.threshold() as usize {
        return Err(CryptoError::InvalidSignatureEncoding(
            "threshold signature requires exact k distinct member shares",
        ));
    }
    let mut ordered: Vec<(u8, Vec<u8>)> = shares.to_vec();
    ordered.sort_by_key(|(slot, _)| *slot);
    let mut bitmap: u8 = 0;
    let mut payload_shares = Vec::with_capacity(ordered.len());
    let tkid = key_id(threshold_key);
    for (slot, sig) in ordered {
        if (slot as usize) >= tp.members().len() {
            return Err(CryptoError::InvalidSignatureEncoding(
                "threshold share slot index out of bounds",
            ));
        }
        let bit = 1u8 << slot;
        if (bitmap & bit) != 0 {
            return Err(CryptoError::InvalidSignatureEncoding(
                "duplicate member slot in threshold shares",
            ));
        }
        bitmap |= bit;
        let member = &tp.members()[slot as usize];
        let qpayload = quorum_member_payload(domain, &tkid, slot, payload);
        verify_domain(member, DomainId::ThresholdShare, &qpayload, &sig)?;
        payload_shares.push((member.suite, sig));
    }
    let raw_sig = ThresholdSignaturePayload::new(bitmap, payload_shares)?.to_bytes()?;
    verify_domain(threshold_key, domain, payload, &raw_sig)?;
    Ok(raw_sig)
}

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

/// Verify a publisher-signed Rattle release qualification manifest (`Spec 0020 §3.3`),
/// strictly disjoint from protocol domains `1..=20`, IPC handshakes, and broker records.
pub fn verify_release_manifest_body(
    publisher_key: &EncodedKey,
    manifest_body: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    verify_framed(
        &RELEASE_MANIFEST,
        publisher_key,
        b"stage1-elf-manifest",
        manifest_body,
        signature,
    )
}

fn verify_framed(
    domain: &TranscriptDomain,
    key: &EncodedKey,
    role_tag: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    if !key.suite.is_base_suite() {
        return Err(CryptoError::InvalidKeyEncoding(
            "framed channel/broker authentication requires a base suite",
        ));
    }
    if Some(signature.len()) != key.suite.fixed_signature_len() {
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
        SuiteId::SlhDsaShake256f => {
            slh_verify_pure(&key.raw, &transcript, domain.context, signature)
        }
        SuiteId::ThresholdV1 => unreachable!("handled above"),
    }
}

/// Verify a signed payload `P` for domain `d` under a key-bound `EncodedKey`.
pub fn verify_domain(
    key: &EncodedKey,
    domain: DomainId,
    payload: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    if key.suite == SuiteId::ThresholdV1 {
        if domain == DomainId::ThresholdShare {
            return Err(CryptoError::InvalidSignatureEncoding(
                "ThresholdShare domain cannot wrap a nested threshold domain",
            ));
        }
        let tp = decode_canonical_threshold_key(key)?;
        let sig = ThresholdSignaturePayload::decode_exact(signature)?;
        let n = tp.members().len();
        if (sig.bitmap() >> n) != 0 || sig.bitmap().count_ones() as u8 != tp.threshold() {
            return Err(CryptoError::InvalidSignatureEncoding(
                "threshold signature bitmap does not match required k-of-n quorum",
            ));
        }
        let tkid = key_id(key);
        let mut share_iter = sig.shares().iter();
        for (slot, member) in tp.members().iter().enumerate() {
            if (sig.bitmap() & (1u8 << slot)) == 0 {
                continue;
            }
            let (msuite, msig) = share_iter
                .next()
                .ok_or(CryptoError::InvalidSignatureEncoding(
                    "missing threshold share",
                ))?;
            if *msuite != member.suite {
                return Err(CryptoError::InvalidSignatureEncoding(
                    "threshold share suite disagrees with member public key",
                ));
            }
            let qpayload = quorum_member_payload(domain, &tkid, slot as u8, payload);
            verify_domain(member, DomainId::ThresholdShare, &qpayload, msig)?;
        }
        return Ok(());
    }
    if Some(signature.len()) != key.suite.fixed_signature_len() {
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
        SuiteId::SlhDsaShake256f => slh_verify_pure(&key.raw, &transcript, &ctx, signature),
        SuiteId::ThresholdV1 => unreachable!("handled above"),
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
    SlhDsaShake256f {
        slh_seed: [u8; SLH_DSA_SHAKE_256F_SEED_LEN],
        pk_cached: [u8; 64],
    },
}

/// Narrow domain-blind signing interface for protocol domains and local IPC channel handshakes.
pub trait DomainSigner: Send + Sync {
    /// Return the canonical public [`EncodedKey`] bound to this signer.
    fn public_key(&self) -> &EncodedKey;

    /// Return `kid(public_key())`.
    fn kid(&self) -> [u8; 32] {
        key_id(self.public_key())
    }

    /// Return `public_key().suite`.
    fn suite(&self) -> SuiteId {
        self.public_key().suite
    }

    /// Sign `payload` for `domain` using the exact Spec 0001 §4.A.1 signing inputs.
    fn sign_domain(&self, domain: DomainId, payload: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// Sign a domain-separated local IPC channel authentication proof (`CAPGATE-IPC-V1\0`).
    fn sign_channel_auth(&self, _role_tag: &[u8], _payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::KeyRoleMismatch)
    }
}

impl<T: DomainSigner + ?Sized> DomainSigner for &T {
    fn public_key(&self) -> &EncodedKey {
        (**self).public_key()
    }

    fn kid(&self) -> [u8; 32] {
        (**self).kid()
    }

    fn suite(&self) -> SuiteId {
        (**self).suite()
    }

    fn sign_domain(&self, domain: DomainId, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        (**self).sign_domain(domain, payload)
    }

    fn sign_channel_auth(&self, role_tag: &[u8], payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        (**self).sign_channel_auth(role_tag, payload)
    }
}

impl<T: DomainSigner + ?Sized> DomainSigner for std::sync::Arc<T> {
    fn public_key(&self) -> &EncodedKey {
        (**self).public_key()
    }

    fn kid(&self) -> [u8; 32] {
        (**self).kid()
    }

    fn suite(&self) -> SuiteId {
        (**self).suite()
    }

    fn sign_domain(&self, domain: DomainId, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        (**self).sign_domain(domain, payload)
    }

    fn sign_channel_auth(&self, role_tag: &[u8], payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        (**self).sign_channel_auth(role_tag, payload)
    }
}

/// Invoke `signer.sign_domain` and immediately verify the returned signature against
/// `signer.public_key()` so a faulty or compromised external signer can never emit an unverifiable
/// receipt, checkpoint, grant, or threshold share.
pub fn sign_domain_verified<S: DomainSigner + ?Sized>(
    signer: &S,
    domain: DomainId,
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let pk = signer.public_key();
    if !pk.suite.is_base_suite() {
        return Err(CryptoError::InvalidKeyEncoding(
            "DomainSigner public_key must use a base signature suite",
        ));
    }
    if signer.kid() != key_id(pk) || signer.suite() != pk.suite {
        return Err(CryptoError::BindingMismatch(
            "DomainSigner kid or suite disagrees with public_key",
        ));
    }
    let sig = signer.sign_domain(domain, payload)?;
    verify_domain(pk, domain, payload, &sig)?;
    Ok(sig)
}

/// Invoke `signer.sign_channel_auth` and immediately verify the returned signature with
/// [`verify_channel_auth`] against `signer.public_key()`.
pub fn sign_channel_auth_verified<S: DomainSigner + ?Sized>(
    signer: &S,
    role_tag: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let pk = signer.public_key();
    if !pk.suite.is_base_suite() {
        return Err(CryptoError::InvalidKeyEncoding(
            "DomainSigner public_key must use a base signature suite",
        ));
    }
    if signer.kid() != key_id(pk) || signer.suite() != pk.suite {
        return Err(CryptoError::BindingMismatch(
            "DomainSigner kid or suite disagrees with public_key",
        ));
    }
    let sig = signer.sign_channel_auth(role_tag, payload)?;
    verify_channel_auth(pk, role_tag, payload, &sig)?;
    Ok(sig)
}

/// Opaque private key material enforcing independent component seeds (RFC 10073 §9.3)
/// and zeroizing secrets on drop.
pub struct KeyPair {
    inner: KeyPairInner,
    pk: EncodedKey,
    kid: [u8; 32],
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        match &mut self.inner {
            KeyPairInner::HybridEd25519MlDsa65 {
                mldsa_seed,
                ed_seed,
            } => {
                mldsa_seed.zeroize();
                ed_seed.zeroize();
            }
            KeyPairInner::Cnsa2MlDsa87 { mldsa_seed } => mldsa_seed.zeroize(),
            KeyPairInner::Ed25519Compat { ed_seed } => ed_seed.zeroize(),
            KeyPairInner::SlhDsaShake256f {
                slh_seed,
                pk_cached,
            } => {
                slh_seed.zeroize();
                pk_cached.zeroize();
            }
        }
    }
}

fn derive_public_key(inner: &KeyPairInner) -> Result<EncodedKey, CryptoError> {
    match inner {
        KeyPairInner::HybridEd25519MlDsa65 {
            mldsa_seed,
            ed_seed,
        } => {
            let ml_sk = MlSk::<MlDsa65>::from_seed(mldsa_seed.into());
            let ed_sk = EdSk::from_bytes(ed_seed);
            let mut raw = Vec::with_capacity(MLDSA65_PK_LEN + ED25519_LEN);
            raw.extend_from_slice(ml_sk.verifying_key().encode().as_slice());
            raw.extend_from_slice(ed_sk.verifying_key().as_bytes());
            Ok(EncodedKey::new(SuiteId::HybridEd25519MlDsa65, raw)?)
        }
        KeyPairInner::Cnsa2MlDsa87 { mldsa_seed } => {
            let ml_sk = MlSk::<MlDsa87>::from_seed(mldsa_seed.into());
            let raw = ml_sk.verifying_key().encode().as_slice().to_vec();
            debug_assert_eq!(raw.len(), MLDSA87_PK_LEN);
            Ok(EncodedKey::new(SuiteId::Cnsa2MlDsa87, raw)?)
        }
        KeyPairInner::Ed25519Compat { ed_seed } => {
            let ed_sk = EdSk::from_bytes(ed_seed);
            let raw = ed_sk.verifying_key().as_bytes().to_vec();
            Ok(EncodedKey::new(SuiteId::Ed25519Compat, raw)?)
        }
        KeyPairInner::SlhDsaShake256f { pk_cached, .. } => Ok(EncodedKey::new(
            SuiteId::SlhDsaShake256f,
            pk_cached.to_vec(),
        )?),
    }
}

impl KeyPair {
    fn from_inner(inner: KeyPairInner) -> Result<Self, CryptoError> {
        let pk = derive_public_key(&inner)?;
        let kid = key_id(&pk);
        Ok(Self { inner, pk, kid })
    }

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
                Self::from_inner(KeyPairInner::HybridEd25519MlDsa65 {
                    mldsa_seed,
                    ed_seed,
                })
            }
            SuiteId::Cnsa2MlDsa87 => {
                let mut mldsa_seed = [0u8; 32];
                getrandom::fill(&mut mldsa_seed).map_err(|_| CryptoError::RandomFailure)?;
                Self::from_inner(KeyPairInner::Cnsa2MlDsa87 { mldsa_seed })
            }
            SuiteId::Ed25519Compat => {
                let mut ed_seed = [0u8; 32];
                getrandom::fill(&mut ed_seed).map_err(|_| CryptoError::RandomFailure)?;
                Self::from_inner(KeyPairInner::Ed25519Compat { ed_seed })
            }
            SuiteId::SlhDsaShake256f => {
                let mut slh_seed = [0u8; SLH_DSA_SHAKE_256F_SEED_LEN];
                getrandom::fill(&mut slh_seed).map_err(|_| CryptoError::RandomFailure)?;
                let pk_cached = slh_public_key_from_seed(&slh_seed);
                Self::from_inner(KeyPairInner::SlhDsaShake256f {
                    slh_seed,
                    pk_cached,
                })
            }
            SuiteId::ThresholdV1 => Err(CryptoError::InvalidKeyEncoding(
                "ThresholdV1 public keys are assembled from member public keys",
            )),
        }
    }

    pub const fn suite(&self) -> SuiteId {
        match &self.inner {
            KeyPairInner::HybridEd25519MlDsa65 { .. } => SuiteId::HybridEd25519MlDsa65,
            KeyPairInner::Cnsa2MlDsa87 { .. } => SuiteId::Cnsa2MlDsa87,
            KeyPairInner::Ed25519Compat { .. } => SuiteId::Ed25519Compat,
            KeyPairInner::SlhDsaShake256f { .. } => SuiteId::SlhDsaShake256f,
        }
    }

    /// Serialize secret seed material with suite prefix byte (for owner-only key files).
    pub fn to_secret_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + SLH_DSA_SHAKE_256F_SEED_LEN);
        out.push(self.suite().as_u8());
        match &self.inner {
            KeyPairInner::HybridEd25519MlDsa65 {
                mldsa_seed,
                ed_seed,
            } => {
                out.extend_from_slice(mldsa_seed);
                out.extend_from_slice(ed_seed);
            }
            KeyPairInner::Cnsa2MlDsa87 { mldsa_seed } => out.extend_from_slice(mldsa_seed),
            KeyPairInner::Ed25519Compat { ed_seed } => out.extend_from_slice(ed_seed),
            KeyPairInner::SlhDsaShake256f { slh_seed, .. } => out.extend_from_slice(slh_seed),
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
                Self::from_inner(KeyPairInner::HybridEd25519MlDsa65 {
                    mldsa_seed,
                    ed_seed,
                })
            }
            SuiteId::Cnsa2MlDsa87 => {
                let mldsa_seed: [u8; 32] = rest.try_into().map_err(|_| {
                    CryptoError::InvalidKeyEncoding("mldsa87 secret must be 33 bytes")
                })?;
                Self::from_inner(KeyPairInner::Cnsa2MlDsa87 { mldsa_seed })
            }
            SuiteId::Ed25519Compat => {
                let ed_seed: [u8; 32] = rest.try_into().map_err(|_| {
                    CryptoError::InvalidKeyEncoding("ed25519 secret must be 33 bytes")
                })?;
                Self::from_inner(KeyPairInner::Ed25519Compat { ed_seed })
            }
            SuiteId::SlhDsaShake256f => {
                let slh_seed: [u8; SLH_DSA_SHAKE_256F_SEED_LEN] =
                    rest.try_into().map_err(|_| {
                        CryptoError::InvalidKeyEncoding(
                            "slh-dsa-shake-256f secret must be 97 bytes",
                        )
                    })?;
                let pk_cached = slh_public_key_from_seed(&slh_seed);
                Self::from_inner(KeyPairInner::SlhDsaShake256f {
                    slh_seed,
                    pk_cached,
                })
            }
            SuiteId::ThresholdV1 => Err(CryptoError::InvalidKeyEncoding(
                "ThresholdV1 has no monolithic secret key",
            )),
        }
    }

    /// Derive the public `EncodedKey` (ML-DSA first for composite Suite 1).
    pub fn public_key(&self) -> EncodedKey {
        self.pk.clone()
    }

    /// Borrow the cached public `EncodedKey`.
    pub fn public_key_ref(&self) -> &EncodedKey {
        &self.pk
    }

    pub const fn kid(&self) -> [u8; 32] {
        self.kid
    }

    /// Sign `payload` for `domain` using the exact Spec 0001 §4.A.1 signing inputs.
    pub fn sign_domain(&self, domain: DomainId, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let suite = self.suite();
        let transcript = build_transcript(suite, domain, payload);
        let ctx = domain.context_bytes();
        match &self.inner {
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
            KeyPairInner::SlhDsaShake256f {
                slh_seed,
                pk_cached,
            } => crate::slh_dsa::slh_sign_pure_with_pk(slh_seed, pk_cached, &transcript, &ctx),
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

    /// Sign a canonical `RattleReleaseManifestBody` byte payload under `b"capgate/release-manifest/v1\0"`.
    pub fn sign_release_manifest_body(&self, manifest_body: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.sign_framed(&RELEASE_MANIFEST, b"stage1-elf-manifest", manifest_body)
    }

    fn sign_framed(
        &self,
        domain: &TranscriptDomain,
        role_tag: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let suite = self.suite();
        let transcript = framed_transcript(domain, suite, role_tag, payload)?;
        match &self.inner {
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
            KeyPairInner::SlhDsaShake256f {
                slh_seed,
                pk_cached,
            } => crate::slh_dsa::slh_sign_pure_with_pk(
                slh_seed,
                pk_cached,
                &transcript,
                domain.context,
            ),
        }
    }
}

impl DomainSigner for KeyPair {
    fn public_key(&self) -> &EncodedKey {
        &self.pk
    }

    fn kid(&self) -> [u8; 32] {
        self.kid
    }

    fn suite(&self) -> SuiteId {
        KeyPair::suite(self)
    }

    fn sign_domain(&self, domain: DomainId, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        KeyPair::sign_domain(self, domain, payload)
    }

    fn sign_channel_auth(&self, role_tag: &[u8], payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        KeyPair::sign_channel_auth(self, role_tag, payload)
    }
}

/// Sign a canonical [`RattleReleaseManifestBody`] with a publisher [`KeyPair`] (`Spec 0020 §3.3`).
pub fn sign_release_manifest(
    publisher: &KeyPair,
    body: &RattleReleaseManifestBody,
) -> Result<RattleReleaseManifest, CryptoError> {
    let body_bytes = body.to_bytes();
    let signature = publisher.sign_release_manifest_body(&body_bytes)?;
    Ok(RattleReleaseManifest::from_signed_parts(
        publisher.suite(),
        body_bytes,
        signature,
    )?)
}

/// Cryptographically verified Rattle release qualification manifest (`Spec 0020 §3.3`).
/// Constructed solely via [`verify_release_manifest`] so unverified manifests cannot enter `--strict-verdict`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReleaseManifest {
    publisher_kid: [u8; 32],
    body: RattleReleaseManifestBody,
}

impl VerifiedReleaseManifest {
    pub const fn publisher_kid(&self) -> &[u8; 32] {
        &self.publisher_kid
    }

    pub const fn body(&self) -> &RattleReleaseManifestBody {
        &self.body
    }

    pub fn matches_elf(&self, elf_sha256: &[u8; 32], elf_sha512: &[u8; 64]) -> bool {
        (elf_sha256 == self.body.opt_elf_sha256() && elf_sha512 == self.body.opt_elf_sha512())
            || (elf_sha256 == self.body.unopt_elf_sha256()
                && elf_sha512 == self.body.unopt_elf_sha512())
    }

    pub fn supports_cpge_kind(&self, kind: EnvelopeKind) -> bool {
        self.body.supported_cpge_kinds().contains(&(kind as u8))
    }
}

/// Verify a signed `RattleReleaseManifest` against an externally pinned publisher `EncodedKey`
/// and enforce all Stage 1 qualification attestations (`Spec 0020 §3.3`).
pub fn verify_release_manifest(
    raw_manifest: &[u8],
    publisher_key: &EncodedKey,
) -> Result<VerifiedReleaseManifest, CryptoError> {
    if !publisher_key.suite.is_base_suite() {
        return Err(CryptoError::KeyRoleMismatch);
    }
    let manifest = RattleReleaseManifest::decode_exact(raw_manifest)?;
    if manifest.publisher_suite() != publisher_key.suite {
        return Err(CryptoError::KeyRoleMismatch);
    }
    verify_release_manifest_body(publisher_key, manifest.body_bytes(), manifest.signature())?;
    let body = manifest.body();
    validate_release_manifest_attestations(body)?;
    Ok(VerifiedReleaseManifest {
        publisher_kid: key_id(publisher_key),
        body: body.clone(),
    })
}

fn validate_release_manifest_attestations(
    body: &RattleReleaseManifestBody,
) -> Result<(), CryptoError> {
    if body.target_triple() != "x86_64-linux" {
        return Err(CryptoError::StrictVerdictRejected(format!(
            "unsupported manifest target_triple {:?} (expected \"x86_64-linux\")",
            body.target_triple()
        )));
    }
    for (flag, msg) in [
        (
            body.zero_axioms(),
            "release manifest does not attest zero_axioms=true",
        ),
        (
            body.full_executable_is_built_from(),
            "release manifest does not attest full_executable_is_built_from=true",
        ),
        (
            body.antt_core_both(),
            "release manifest does not attest antt_core_both=true",
        ),
        (
            body.require_guarantee_pin(),
            "release manifest does not attest require_guarantee_pin=true",
        ),
    ] {
        if !flag {
            return Err(CryptoError::StrictVerdictRejected(msg.into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slh_dsa::{
        SLH_DSA_SHAKE_256F_PK_LEN, SLH_DSA_SHAKE_256F_SEED_LEN, SLH_DSA_SHAKE_256F_SIG_LEN,
        slh_public_key_from_seed, slh_sign_pure_deterministic, slh_verify_pure,
    };
    use capgate_protocol::to_hex;

    #[test]
    fn slh_dsa_shake_256f_roundtrips_rejects_mutations_and_interoperates_with_openssl() {
        let mut seed = [0u8; SLH_DSA_SHAKE_256F_SEED_LEN];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let pk = slh_public_key_from_seed(&seed);
        assert_eq!(pk.len(), SLH_DSA_SHAKE_256F_PK_LEN);

        let mut sec_bytes = Vec::with_capacity(1 + SLH_DSA_SHAKE_256F_SEED_LEN);
        sec_bytes.push(SuiteId::SlhDsaShake256f.as_u8());
        sec_bytes.extend_from_slice(&seed);
        let kp = KeyPair::from_secret_bytes(&sec_bytes).unwrap();
        assert_eq!(kp.public_key().raw.as_slice(), &pk);

        let payload = b"capgate-spec-0022-slh-dsa-transcript-payload";
        let sig = kp.sign_domain(DomainId::RootGrant, payload).unwrap();
        assert_eq!(sig.len(), SLH_DSA_SHAKE_256F_SIG_LEN);
        verify_domain(&kp.public_key(), DomainId::RootGrant, payload, &sig).unwrap();

        // Wrong DomainId context must fail closed.
        assert!(verify_domain(&kp.public_key(), DomainId::DelegationHop, payload, &sig).is_err());

        // Single-bit mutation in signature (R, FORS, and HT regions) must fail closed.
        for idx in [0, 512, 25_000, SLH_DSA_SHAKE_256F_SIG_LEN - 1] {
            let mut bad_sig = sig.clone();
            bad_sig[idx] ^= 0x01;
            assert!(
                verify_domain(&kp.public_key(), DomainId::RootGrant, payload, &bad_sig).is_err()
            );
        }

        // Single-bit mutation in public key must fail closed.
        let mut bad_pk = kp.public_key();
        bad_pk.raw[33] ^= 0x80;
        assert!(verify_domain(&bad_pk, DomainId::RootGrant, payload, &sig).is_err());

        // Truncated and trailing signature bytes must fail closed.
        assert!(
            verify_domain(
                &kp.public_key(),
                DomainId::RootGrant,
                payload,
                &sig[..sig.len() - 1]
            )
            .is_err()
        );
        let mut extra = sig.clone();
        extra.push(0);
        assert!(verify_domain(&kp.public_key(), DomainId::RootGrant, payload, &extra).is_err());

        // If OpenSSL >= 3.5 with SLH-DSA-SHAKE-256f is present on PATH, verify bidirectional
        // byte-for-byte FIPS 205 interoperability over `T(4, RootGrant, payload)` and `ctx = C(2)`.
        if let Some(openssl_bin) =
            ["/opt/homebrew/bin/openssl", "openssl"]
                .into_iter()
                .find(|bin| {
                    std::process::Command::new(bin)
                        .args(["list", "-signature-algorithms"])
                        .output()
                        .ok()
                        .is_some_and(|o| {
                            String::from_utf8_lossy(&o.stdout).contains("SLH-DSA-SHAKE-256f")
                        })
                })
        {
            let dir = std::env::temp_dir().join(format!("cg-slh-interop-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            // 1. OpenSSL generates keypair + signs `T(4, RootGrant, payload)` with `ctx = C(2)` -> Rust verifies!
            let ossl_sk = dir.join("ossl_sk.der");
            let ossl_pk = dir.join("ossl_pk.der");
            let msg_path = dir.join("transcript.bin");
            let ossl_sig_path = dir.join("ossl_sig.bin");
            let transcript =
                build_transcript(SuiteId::SlhDsaShake256f, DomainId::RootGrant, payload);
            let ctx = DomainId::RootGrant.context_bytes();
            std::fs::write(&msg_path, &transcript).unwrap();

            assert!(
                std::process::Command::new(openssl_bin)
                    .args([
                        "genpkey",
                        "-algorithm",
                        "SLH-DSA-SHAKE-256f",
                        "-outform",
                        "DER",
                        "-out",
                    ])
                    .arg(&ossl_sk)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                std::process::Command::new(openssl_bin)
                    .args(["pkey", "-inform", "DER", "-in"])
                    .arg(&ossl_sk)
                    .args(["-pubout", "-outform", "DER", "-out"])
                    .arg(&ossl_pk)
                    .status()
                    .unwrap()
                    .success()
            );
            let pk_der = std::fs::read(&ossl_pk).unwrap();
            let sk_der = std::fs::read(&ossl_sk).unwrap();
            // SPKI DER ends with the 64-byte raw public key; PKCS#8 DER ends with the 128-byte raw secret key.
            let ossl_raw_pk = &pk_der[pk_der.len() - SLH_DSA_SHAKE_256F_PK_LEN..];
            let ossl_raw_sk = &sk_der[sk_der.len() - 128..];
            let mut extracted_seed = [0u8; SLH_DSA_SHAKE_256F_SEED_LEN];
            extracted_seed.copy_from_slice(&ossl_raw_sk[..SLH_DSA_SHAKE_256F_SEED_LEN]);

            // Keygen parity: Rust derives the exact same 64-byte `PK.seed || PK.root` from OpenSSL's 96-byte seed!
            assert_eq!(&slh_public_key_from_seed(&extracted_seed), ossl_raw_pk);

            let hex_ctx = format!("hexcontext-string:{}", to_hex(&ctx));
            assert!(
                std::process::Command::new(openssl_bin)
                    .args(["pkeyutl", "-sign", "-keyform", "DER", "-inkey"])
                    .arg(&ossl_sk)
                    .arg("-in")
                    .arg(&msg_path)
                    .arg("-out")
                    .arg(&ossl_sig_path)
                    .args(["-pkeyopt", &hex_ctx, "-pkeyopt", "deterministic:1"])
                    .status()
                    .unwrap()
                    .success()
            );
            let ossl_sig = std::fs::read(&ossl_sig_path).unwrap();
            slh_verify_pure(ossl_raw_pk, &transcript, &ctx, &ossl_sig).unwrap();

            // Deterministic signing parity: Rust produces the exact same 49,856 signature bytes!
            let rust_sig = slh_sign_pure_deterministic(&extracted_seed, &transcript, &ctx).unwrap();
            assert_eq!(rust_sig, ossl_sig);

            // 2. OpenSSL verifies signature produced by our fresh Rust keypair!
            let mut rust_pk_spki = pk_der[..pk_der.len() - SLH_DSA_SHAKE_256F_PK_LEN].to_vec();
            rust_pk_spki.extend_from_slice(&pk);
            let rust_pk_path = dir.join("rust_pk.der");
            let rust_sig_path = dir.join("rust_sig.bin");
            std::fs::write(&rust_pk_path, &rust_pk_spki).unwrap();
            std::fs::write(&rust_sig_path, &sig).unwrap();
            assert!(
                std::process::Command::new(openssl_bin)
                    .args(["pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey",])
                    .arg(&rust_pk_path)
                    .arg("-in")
                    .arg(&msg_path)
                    .arg("-sigfile")
                    .arg(&rust_sig_path)
                    .args(["-pkeyopt", &hex_ctx])
                    .status()
                    .unwrap()
                    .success()
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn durable_records_are_disjoint_from_channel_proofs_and_other_roles() {
        for suite in [
            SuiteId::HybridEd25519MlDsa65,
            SuiteId::Cnsa2MlDsa87,
            SuiteId::Ed25519Compat,
            SuiteId::SlhDsaShake256f,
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
