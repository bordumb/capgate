//! Domain-separated transcript digests and commitment helpers (Spec 0001 §4.A.1–A.2).

use capgate_protocol::{
    CanonicalDigest64, DelegationChain, DomainId, EncodedKey, HashAlgId, PolicyRecord, SuiteId,
    TrustBundle, build_transcript,
};
use sha2::{Digest, Sha384, Sha512};

pub fn raw_sha512(bytes: &[u8]) -> [u8; 64] {
    let digest = Sha512::digest(bytes);
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

pub fn raw_sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = Sha384::digest(bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    out
}

/// Compute `D(s, d, P)` into a validated [`CanonicalDigest64`].
pub fn digest_slot(suite: SuiteId, domain: DomainId, payload: &[u8]) -> CanonicalDigest64 {
    let transcript = build_transcript(suite, domain, payload);
    match suite.hash_alg() {
        HashAlgId::Sha512 => {
            let out = raw_sha512(&transcript);
            CanonicalDigest64::from_slot(HashAlgId::Sha512, out).expect("SHA-512 fills 64 bytes")
        }
        HashAlgId::Sha384 => {
            let mut out = [0u8; 64];
            out[..48].copy_from_slice(&raw_sha384(&transcript));
            CanonicalDigest64::from_slot(HashAlgId::Sha384, out).expect("SHA-384 zero-padded")
        }
    }
}

/// Compute `kid(K)` = first 32 bytes of `D(K.suite, 1, K)`.
pub fn key_id(key: &EncodedKey) -> [u8; 32] {
    let encoded = key.to_bytes();
    let d = digest_slot(key.suite, DomainId::KeyId, &encoded);
    let mut kid = [0u8; 32];
    kid.copy_from_slice(&d.as_bytes()[..32]);
    kid
}

/// Compute `trust_digest = D(p, 15, Trust)` where `p` is the policy profile's commitment suite.
pub fn trust_digest(profile_suite: SuiteId, trust: &TrustBundle) -> CanonicalDigest64 {
    digest_slot(profile_suite, DomainId::BundleDigest, &trust.to_bytes())
}

/// Compute `policy_digest = D(p, 11, Policy)` where `p` is the policy profile's commitment suite.
pub fn policy_digest(policy: &PolicyRecord) -> CanonicalDigest64 {
    digest_slot(
        policy.profile.commitment_suite(),
        DomainId::PolicyDigest,
        &policy.to_bytes(),
    )
}

/// Compute `terminal_hop_digest = D(last_issuer_suite, HopDigest, signed_hops[last])` (Spec 0017).
pub fn terminal_hop_digest(chain: &DelegationChain) -> [u8; 64] {
    let last = chain
        .hops()
        .last()
        .expect("validated DelegationChain always has 1..=8 hops");
    digest_slot(
        last.body().parent_suite,
        DomainId::HopDigest,
        last.raw_signed(),
    )
    .into_bytes()
}
