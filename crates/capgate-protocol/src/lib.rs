//! Canonical binary wire framing, bounded resource scopes, tagged 64-byte digests,
//! and identifiers for the planned evaluator. No codec or policy engine yet.
//!
//! See `docs/specs/0001_initial_spec.md` for the normative wire layout and invariants.

/// Hash algorithm tagging a [`CanonicalDigest64`] slot inside canonical wire frames.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlgId {
    /// Native 64-byte SHA-512 digest (`bytes[0..64]`).
    Sha512 = 1,
    /// 48-byte SHA-384 digest followed by 16 mandatory zero octets (`bytes[0..48] || [0u8; 16]`).
    Sha384 = 2,
}

impl HashAlgId {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Sha512),
            2 => Some(Self::Sha384),
            _ => None,
        }
    }
}

/// Fixed CPGE wire sizes from spec 0001 §4.B. Payload sizes exclude the header.
pub const ENVELOPE_HEADER_BYTES: usize = 12;
pub const ACTION_BYTES: usize = 1_584;
pub const REVOKE_BYTES: usize = 160;
pub const DECISION_BYTES: usize = 128;
pub const SCOPE_BYTES: usize = 132;
pub const MAX_HOPS: usize = 8;
pub const MAX_CHAIN_BYTES: usize = 128 * 1024;
pub const MAX_CALL_BYTES: usize = 64 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;

/// A digest slot checked against its expected algorithm. The suite determines
/// the algorithm externally. Neither this type nor its layout is a wire codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CanonicalDigest64 {
    alg: HashAlgId,
    bytes: [u8; 64],
}

impl CanonicalDigest64 {
    pub fn from_slot(alg: HashAlgId, bytes: [u8; 64]) -> Option<Self> {
        if alg == HashAlgId::Sha384 && bytes[48..].iter().any(|&byte| byte != 0) {
            return None;
        }
        Some(Self { alg, bytes })
    }

    pub const fn algorithm(&self) -> HashAlgId {
        self.alg
    }

    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.bytes
    }
}

/// Closed, versioned cryptographic suite identifier bound to a trusted public key.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuiteId {
    /// Default: RFC 10073 Composite ML-DSA-65 + Ed25519 with SHA-512 transcripts.
    HybridEd25519MlDsa65 = 1,
    /// CNSA 2.0 algorithm-selection profile using pure ML-DSA-87 and SHA-384 commitments.
    Cnsa2MlDsa87 = 2,
    /// Opt-in classical compatibility (RFC 8032 Ed25519, strict canonical verification).
    Ed25519Compat = 3,
}

impl SuiteId {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::HybridEd25519MlDsa65),
            2 => Some(Self::Cnsa2MlDsa87),
            3 => Some(Self::Ed25519Compat),
            // 4 is reserved for a future SLH-DSA profile.
            _ => None,
        }
    }

    pub const fn hash_alg(self) -> HashAlgId {
        match self {
            Self::Cnsa2MlDsa87 => HashAlgId::Sha384,
            Self::HybridEd25519MlDsa65 | Self::Ed25519Compat => HashAlgId::Sha512,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_requires_canonical_padding_for_its_algorithm() {
        let mut slot = [0; 64];
        slot[47] = 1;
        let digest = CanonicalDigest64::from_slot(HashAlgId::Sha384, slot).unwrap();
        assert_eq!(digest.as_bytes(), &slot);
        assert_eq!(digest.algorithm(), HashAlgId::Sha384);
        for i in 48..64 {
            let mut bad = slot;
            bad[i] = 1;
            assert!(CanonicalDigest64::from_slot(HashAlgId::Sha384, bad).is_none());
            assert!(CanonicalDigest64::from_slot(HashAlgId::Sha512, bad).is_some());
        }
    }

    #[test]
    fn fixed_sizes_include_both_digest_slots() {
        assert_eq!(
            ACTION_BYTES,
            48 + SCOPE_BYTES + MAX_HOPS * (24 + SCOPE_BYTES) + 28 + 128
        );
        assert_eq!(REVOKE_BYTES, 32 + 128);
        assert_eq!(DECISION_BYTES, 32 + 64 + 32);
        assert_eq!(ENVELOPE_HEADER_BYTES + ACTION_BYTES, 1596);
    }

    #[test]
    fn only_assigned_v1_identifiers_decode() {
        for id in 0..=u8::MAX {
            assert_eq!(HashAlgId::from_u8(id).is_some(), matches!(id, 1..=2));
            assert_eq!(SuiteId::from_u8(id).is_some(), matches!(id, 1..=3));
        }
        assert_eq!(SuiteId::Cnsa2MlDsa87.hash_alg(), HashAlgId::Sha384);
        assert_eq!(SuiteId::HybridEd25519MlDsa65.hash_alg(), HashAlgId::Sha512);
        assert_eq!(SuiteId::Ed25519Compat.hash_alg(), HashAlgId::Sha512);
    }
}
