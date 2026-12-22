//! Key-bound PQC-hybrid (RFC 10073), pure FIPS 204 ML-DSA-87, and strict RFC 8032 Ed25519
//! cryptography, delegation chain verification, signed evidence records, and offline log replay.

pub mod bundle;
pub mod digest;
#[cfg(unix)]
pub mod ipc_wire;
pub mod redaction;
pub mod slh_dsa;
pub mod snapshot;
pub mod stage2;
pub mod suite;
pub mod verify;
pub mod witness;

pub use digest::*;
pub use suite::*;
pub use verify::*;

/// Cryptographic and authority verification errors (fail closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    Protocol(capgate_protocol::ProtocolError),
    RandomFailure,
    InvalidKeyEncoding(&'static str),
    InvalidSignatureEncoding(&'static str),
    SignatureVerificationFailed,
    SuiteRejectedByProfile(capgate_protocol::SuiteId),
    EdgeRejectedByProfile {
        parent: capgate_protocol::SuiteId,
        child: capgate_protocol::SuiteId,
    },
    UntrustedKey,
    KeyRoleMismatch,
    KeyNotValidAt {
        at: u64,
    },
    KeyRevoked {
        at: u64,
    },
    GrantNotYetValid {
        not_before: u64,
        now: u64,
    },
    GrantExpired {
        expired_at: u64,
        now: u64,
    },
    AmbiguousKeyId,
    InvalidDelegation(&'static str),
    BindingMismatch(&'static str),
    FreshnessFailed,
    PolicyMismatch(&'static str),
    MissingTrustHistory {
        epoch: u64,
    },
    SameSecondEpoch {
        record: u64,
        previous: u64,
        next: u64,
        recorded_at: u64,
    },
    StrictVerdictUnavailable,
    StrictVerdictRejected(String),
    MissingIntervals,
    ReconstructedRequestMismatch {
        record: u64,
    },
    UnmatchedOutput(capgate_protocol::ObjectId),
    UnmatchedEffect(capgate_protocol::ObjectId),
    MissingAnchor,
    LogVerificationFailed(String),
}

impl From<capgate_protocol::ProtocolError> for CryptoError {
    fn from(e: capgate_protocol::ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "protocol error: {e}"),
            Self::RandomFailure => write!(f, "CSPRNG failure"),
            Self::InvalidKeyEncoding(m) => write!(f, "invalid key encoding: {m}"),
            Self::InvalidSignatureEncoding(m) => write!(f, "invalid signature encoding: {m}"),
            Self::SignatureVerificationFailed => write!(f, "signature verification failed"),
            Self::SuiteRejectedByProfile(s) => write!(f, "suite {s:?} rejected by profile"),
            Self::EdgeRejectedByProfile { parent, child } => {
                write!(
                    f,
                    "suite edge ({parent:?} -> {child:?}) rejected by profile"
                )
            }
            Self::UntrustedKey => write!(f, "key is not trusted"),
            Self::KeyRoleMismatch => write!(f, "key role does not permit this operation"),
            Self::KeyNotValidAt { at } => write!(f, "key not valid at unix time {at}"),
            Self::KeyRevoked { at } => write!(f, "key revoked at or before unix time {at}"),
            Self::GrantNotYetValid { not_before, now } => write!(
                f,
                "grant is not yet valid (valid from unix time {not_before}, current time {now})"
            ),
            Self::GrantExpired { expired_at, now } => write!(
                f,
                "grant expired at unix time {expired_at} (current time {now})"
            ),
            Self::AmbiguousKeyId => write!(f, "ambiguous key ID collision"),
            Self::InvalidDelegation(m) => write!(f, "invalid delegation chain: {m}"),
            Self::BindingMismatch(m) => write!(f, "binding mismatch: {m}"),
            Self::FreshnessFailed => write!(f, "submission issued_at outside policy skew"),
            Self::PolicyMismatch(m) => write!(f, "policy mismatch: {m}"),
            Self::MissingTrustHistory { epoch } => {
                write!(f, "missing trusted policy/bundle history for epoch {epoch}")
            }
            Self::SameSecondEpoch { record, previous, next, recorded_at } => write!(f, "log verification failed: record {record}: epoch advanced from {previous} to {next} at same recorded_at {recorded_at}"),
            Self::StrictVerdictUnavailable => f.write_str("log verification failed: strict_verdict requires a publisher-signed Rattle release manifest (--release-manifest and --publisher-key)"),
            Self::StrictVerdictRejected(m) => write!(f, "log verification failed: strict_verdict rejected: {m}"),
            Self::MissingIntervals => f.write_str("policy mismatch: effective_intervals schedule is required for offline log verification"),
            Self::ReconstructedRequestMismatch { record } => write!(f, "log verification failed: record {record}: reconstructed CPGE request bytes mismatch"),
            Self::UnmatchedOutput(id) => write!(f, "log verification failed: supplied output for {id:?} did not match any Succeeded Exec record"),
            Self::UnmatchedEffect(id) => write!(f, "log verification failed: supplied effect for {id:?} did not match any Exec record effect_digest"),
            Self::MissingAnchor => f.write_str("log verification failed: trusted anchor checkpoint missing or truncated"),
            Self::LogVerificationFailed(m) => write!(f, "log verification failed: {m}"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Generate a nonzero v1 identifier from the operating system CSPRNG.
pub fn random_object_id() -> Result<capgate_protocol::ObjectId, CryptoError> {
    loop {
        let mut buf = [0u8; 16];
        getrandom::fill(&mut buf).map_err(|_| CryptoError::RandomFailure)?;
        if buf != [0u8; 16] {
            return Ok(capgate_protocol::ObjectId::from_bytes(buf).expect("non-zero checked"));
        }
    }
}

/// Generate a fresh 32-byte cryptographic challenge nonce from the operating system CSPRNG.
pub fn random_nonce_32() -> Result<[u8; 32], CryptoError> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|_| CryptoError::RandomFailure)?;
    Ok(buf)
}
