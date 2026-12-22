//! Canonical binary wire framing, validated protocol types, and the pure Rust
//! reference evaluator for `capgate` v1.
//!
//! See `docs/specs/0001_initial_spec.md` §4 for the normative layout and invariants.

pub mod codec;
pub mod observation;
pub mod policy;
pub mod stage2;
pub mod wire;
pub mod witness;

pub use codec::*;
pub use observation::{
    OBSERVATION_FLAG_CLOSED, OBSERVATION_FLAG_OPENED, OBSERVATION_FLAG_RECOVERED,
    OBSERVATION_FLAGS_KNOWN, ObservableEntry, ObservationBatch, ObservationBatchParams,
    ObservationOpening, ObservationPolicy, ObservationRelease, ObservationRequest,
    ObservationResult, ObservationsRecordBody, ObservationsRecordParams, RedactedObservationSlot,
    decode_observation_openings, decode_redacted_observation_openings, encode_observation_openings,
    encode_redacted_observation_openings,
};
pub use policy::*;
pub use wire::*;

/// Fixed CPGE wire sizes from spec 0001 §4.B. Payload sizes exclude the header.
pub const ENVELOPE_HEADER_BYTES: usize = 12;
pub const ACTION_BYTES: usize = 1_584;
pub const ACTION_V2_BYTES: usize = 6_224;
pub const REVOKE_BYTES: usize = 160;
pub const DECISION_BYTES: usize = 128;
pub const SCOPE_BYTES: usize = 132;
pub const MAX_HOPS: usize = 8;
pub const MAX_HOP_EXCLUDES: usize = 4;
pub const MAX_HOP_DEPENDENCIES: usize = 4;
pub const MAX_QUOTA_SLOTS: usize = 2;
pub const HOP_VERSION_V2: u16 = 2;
pub const HOP_VERSION_V3: u16 = 3;
pub const TOMBSTONE_DEPENDENCY_BYTES: usize = 160;
pub const ADAPTER_CALL_V2_TAG: u8 = 0x10;
pub const NAMESPACE_FILESYSTEM: u16 = 1;
pub const MAX_CHAIN_BYTES: usize = 128 * 1024;
pub const MAX_CALL_BYTES: usize = 64 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_RECORD_BYTES: usize = 256 * 1024;
pub const MAX_TRUST_ENTRIES: usize = 256;
pub const MAX_NAME_BYTES: usize = 128;
pub const MAX_SCOPE_LEN: usize = 128;
pub const KNOWN_CAPS_MASK: u64 = 0x07;
pub const PROTOCOL_VERSION: u16 = 1;
pub const SCHEMA_VERSION: u16 = 1;
pub const SCHEMA_VERSION_V2: u16 = 2;
pub const SCHEMA_VERSION_V3: u16 = 3;
pub const MAX_OBSERVABLE_ENTRIES: usize = 8;
pub const FILESYSTEM_OBSERVABLE_MASK: u64 = 0x03;
pub const MAX_READ_SLICE_BYTES: u32 = 16 * 1024 * 1024;
pub const MIN_TTL_LIMIT_S: u64 = 1;
pub const MAX_TTL_LIMIT_S: u64 = 86_400;
pub const MAX_SKEW_S: u64 = 30;
pub const HOST_FLAGS_ENFORCED_ALL: u8 = 0x07;
pub const MAX_THRESHOLD_MEMBERS: usize = 4;
pub const CONTEXT_PREFIX: &[u8] = b"capgate/v1";

/// Protocol parsing and validation errors (fail closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    Truncated,
    TrailingBytes,
    InvalidMagic,
    UnsupportedVersion(u16),
    UnsupportedSchema(u16),
    InvalidEnum { field: &'static str, value: u8 },
    NonZeroReserved,
    LengthOverflow,
    LengthOutOfBounds { field: &'static str, len: usize },
    InvalidName,
    ZeroId,
    InvalidBool(u8),
    InvalidPadding,
    InvalidScope(&'static str),
    InvalidWindow,
    InvalidTrustOrder,
    DuplicateKeyId,
    InvalidMask,
    InvalidPolicy(&'static str),
    InvalidEnvelope(&'static str),
    DecisionMismatch(&'static str),
}

impl core::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => write!(f, "unexpected end of input"),
            Self::TrailingBytes => write!(f, "trailing bytes after canonical record"),
            Self::InvalidMagic => write!(f, "invalid magic header"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported version: {v}"),
            Self::UnsupportedSchema(s) => write!(f, "unsupported schema: {s}"),
            Self::InvalidEnum { field, value } => {
                write!(f, "invalid {field} discriminator: {value}")
            }
            Self::NonZeroReserved => write!(f, "reserved or inactive bytes must be zero"),
            Self::LengthOverflow => write!(f, "length overflow"),
            Self::LengthOutOfBounds { field, len } => {
                write!(f, "{field} length out of bounds: {len}")
            }
            Self::InvalidName => write!(f, "invalid canonical ASCII name"),
            Self::ZeroId => write!(f, "opaque identifier must be non-zero"),
            Self::InvalidBool(b) => write!(f, "invalid canonical bool byte: {b}"),
            Self::InvalidPadding => write!(f, "invalid canonical digest slot padding"),
            Self::InvalidScope(msg) => write!(f, "invalid canonical scope: {msg}"),
            Self::InvalidWindow => write!(f, "invalid validity window"),
            Self::InvalidTrustOrder => {
                write!(f, "trust entries must be sorted strictly by (role, kid)")
            }
            Self::DuplicateKeyId => write!(f, "duplicate key ID in trust bundle"),
            Self::InvalidMask => write!(f, "invalid capability mask"),
            Self::InvalidPolicy(msg) => write!(f, "invalid policy: {msg}"),
            Self::InvalidEnvelope(msg) => write!(f, "invalid CPGE envelope: {msg}"),
            Self::DecisionMismatch(msg) => write!(f, "decision mismatch: {msg}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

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

/// A digest slot checked against its expected algorithm.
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

    pub const fn zero(alg: HashAlgId) -> Self {
        Self {
            alg,
            bytes: [0; 64],
        }
    }

    pub const fn algorithm(&self) -> HashAlgId {
        self.alg
    }

    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.bytes
    }

    pub const fn into_bytes(self) -> [u8; 64] {
        self.bytes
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
    /// Pure stateless hash-based post-quantum NIST FIPS 205 SLH-DSA-SHAKE-256f (Spec 0022).
    SlhDsaShake256f = 4,
    /// Stateless k-of-n (1 <= k <= n <= 4) composite quorum public key (Spec 0018).
    ThresholdV1 = 5,
}

impl SuiteId {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::HybridEd25519MlDsa65),
            2 => Some(Self::Cnsa2MlDsa87),
            3 => Some(Self::Ed25519Compat),
            4 => Some(Self::SlhDsaShake256f),
            5 => Some(Self::ThresholdV1),
            _ => None,
        }
    }

    pub const fn is_base_suite(self) -> bool {
        matches!(
            self,
            Self::HybridEd25519MlDsa65
                | Self::Cnsa2MlDsa87
                | Self::Ed25519Compat
                | Self::SlhDsaShake256f
        )
    }

    /// Returns `true` for base suites permitted inside `ThresholdV1` (`1..=3`, Spec 0018 / Spec 0022 §3.2.2).
    pub const fn is_threshold_member_suite(self) -> bool {
        matches!(
            self,
            Self::HybridEd25519MlDsa65 | Self::Cnsa2MlDsa87 | Self::Ed25519Compat
        )
    }

    pub const fn hash_alg(self) -> HashAlgId {
        match self {
            Self::Cnsa2MlDsa87 => HashAlgId::Sha384,
            Self::HybridEd25519MlDsa65
            | Self::Ed25519Compat
            | Self::SlhDsaShake256f
            | Self::ThresholdV1 => HashAlgId::Sha512,
        }
    }

    /// Fixed public key byte length for base suites (`1..=4`); `None` for variable-length `ThresholdV1`.
    pub const fn fixed_public_key_len(self) -> Option<usize> {
        match self {
            Self::HybridEd25519MlDsa65 => Some(1984),
            Self::Cnsa2MlDsa87 => Some(2592),
            Self::Ed25519Compat => Some(32),
            Self::SlhDsaShake256f => Some(64),
            Self::ThresholdV1 => None,
        }
    }

    /// Fixed signature byte length for base suites (`1..=4`); `None` for self-delimiting `ThresholdV1`.
    pub const fn fixed_signature_len(self) -> Option<usize> {
        match self {
            Self::HybridEd25519MlDsa65 => Some(3373),
            Self::Cnsa2MlDsa87 => Some(4627),
            Self::Ed25519Compat => Some(64),
            Self::SlhDsaShake256f => Some(49_856),
            Self::ThresholdV1 => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Externally pinned cryptographic policy profile (Spec 0001 §4.A.1, Spec 0022 §3.2.2).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProfileId {
    /// Default: suites 1 and 2; edges (1,1), (2,2), (2,1).
    Default = 1,
    /// CNSA 2.0 algorithm-selection profile: suite 2 only; edge (2,2).
    Cnsa2 = 2,
    /// Explicit classical compatibility: suite 3 only; edge (3,3).
    Ed25519Compat = 3,
    /// Stateless hash-based root custody profile: suites 4, 1, 2 (plus ThresholdV1 over 1, 2);
    /// downward PQ edges (4,4), (4,1), (4,2), (1,1), (2,2), (2,1) (Spec 0022 §3.2.2).
    StatelessHash = 4,
}

impl ProfileId {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Default),
            2 => Some(Self::Cnsa2),
            3 => Some(Self::Ed25519Compat),
            4 => Some(Self::StatelessHash),
            _ => None,
        }
    }

    /// Suite identifier used for policy and trust commitment hashes (`p` in §4.A.2).
    pub const fn commitment_suite(self) -> SuiteId {
        match self {
            Self::Default => SuiteId::HybridEd25519MlDsa65,
            Self::Cnsa2 => SuiteId::Cnsa2MlDsa87,
            Self::Ed25519Compat => SuiteId::Ed25519Compat,
            Self::StatelessHash => SuiteId::SlhDsaShake256f,
        }
    }

    pub const fn allows_suite(self, suite: SuiteId) -> bool {
        match self {
            Self::Default => matches!(
                suite,
                SuiteId::HybridEd25519MlDsa65 | SuiteId::Cnsa2MlDsa87 | SuiteId::ThresholdV1
            ),
            Self::Cnsa2 => matches!(suite, SuiteId::Cnsa2MlDsa87),
            Self::Ed25519Compat => {
                matches!(suite, SuiteId::Ed25519Compat | SuiteId::ThresholdV1)
            }
            Self::StatelessHash => matches!(
                suite,
                SuiteId::SlhDsaShake256f
                    | SuiteId::HybridEd25519MlDsa65
                    | SuiteId::Cnsa2MlDsa87
                    | SuiteId::ThresholdV1
            ),
        }
    }

    pub const fn allows_edge(self, parent: SuiteId, child: SuiteId) -> bool {
        match self {
            Self::Default => matches!(
                (parent, child),
                (SuiteId::HybridEd25519MlDsa65, SuiteId::HybridEd25519MlDsa65)
                    | (SuiteId::Cnsa2MlDsa87, SuiteId::Cnsa2MlDsa87)
                    | (SuiteId::Cnsa2MlDsa87, SuiteId::HybridEd25519MlDsa65)
                    | (SuiteId::ThresholdV1, SuiteId::HybridEd25519MlDsa65)
                    | (SuiteId::ThresholdV1, SuiteId::Cnsa2MlDsa87)
                    | (SuiteId::ThresholdV1, SuiteId::ThresholdV1)
                    | (SuiteId::HybridEd25519MlDsa65, SuiteId::ThresholdV1)
                    | (SuiteId::Cnsa2MlDsa87, SuiteId::ThresholdV1)
            ),
            Self::Cnsa2 => matches!(
                (parent, child),
                (SuiteId::Cnsa2MlDsa87, SuiteId::Cnsa2MlDsa87)
            ),
            Self::Ed25519Compat => {
                matches!(
                    (parent, child),
                    (SuiteId::Ed25519Compat, SuiteId::Ed25519Compat)
                        | (SuiteId::ThresholdV1, SuiteId::Ed25519Compat)
                        | (SuiteId::Ed25519Compat, SuiteId::ThresholdV1)
                        | (SuiteId::ThresholdV1, SuiteId::ThresholdV1)
                )
            }
            Self::StatelessHash => matches!(
                (parent, child),
                (SuiteId::SlhDsaShake256f, SuiteId::SlhDsaShake256f)
                    | (SuiteId::SlhDsaShake256f, SuiteId::HybridEd25519MlDsa65)
                    | (SuiteId::SlhDsaShake256f, SuiteId::Cnsa2MlDsa87)
                    | (SuiteId::HybridEd25519MlDsa65, SuiteId::HybridEd25519MlDsa65)
                    | (SuiteId::Cnsa2MlDsa87, SuiteId::Cnsa2MlDsa87)
                    | (SuiteId::Cnsa2MlDsa87, SuiteId::HybridEd25519MlDsa65)
                    | (SuiteId::SlhDsaShake256f, SuiteId::ThresholdV1)
                    | (SuiteId::HybridEd25519MlDsa65, SuiteId::ThresholdV1)
                    | (SuiteId::Cnsa2MlDsa87, SuiteId::ThresholdV1)
                    | (SuiteId::ThresholdV1, SuiteId::HybridEd25519MlDsa65)
                    | (SuiteId::ThresholdV1, SuiteId::Cnsa2MlDsa87)
                    | (SuiteId::ThresholdV1, SuiteId::ThresholdV1)
            ),
        }
    }
}

/// Domain separation identifiers from Spec 0001 §4.A.1.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainId {
    KeyId = 1,
    RootGrant = 2,
    DelegationHop = 3,
    ActionPoP = 4,
    Revocation = 5,
    AuthReceipt = 6,
    ExecReceipt = 7,
    AuditCheckpoint = 8,
    HopDigest = 9,
    ChainDigest = 10,
    PolicyDigest = 11,
    RecordDigest = 12,
    Output = 13,
    Dispatch = 14,
    BundleDigest = 15,
    OrderDigest = 16,
    ThresholdShare = 17,
    EffectDigest = 18,
    CallArgs = 19,
    Reconcile = 20,
    Observations = 21,
    ObservationPoP = 22,
    ObservationPart = 23,
}

impl DomainId {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::KeyId),
            2 => Some(Self::RootGrant),
            3 => Some(Self::DelegationHop),
            4 => Some(Self::ActionPoP),
            5 => Some(Self::Revocation),
            6 => Some(Self::AuthReceipt),
            7 => Some(Self::ExecReceipt),
            8 => Some(Self::AuditCheckpoint),
            9 => Some(Self::HopDigest),
            10 => Some(Self::ChainDigest),
            11 => Some(Self::PolicyDigest),
            12 => Some(Self::RecordDigest),
            13 => Some(Self::Output),
            14 => Some(Self::Dispatch),
            15 => Some(Self::BundleDigest),
            16 => Some(Self::OrderDigest),
            17 => Some(Self::ThresholdShare),
            18 => Some(Self::EffectDigest),
            19 => Some(Self::CallArgs),
            20 => Some(Self::Reconcile),
            21 => Some(Self::Observations),
            22 => Some(Self::ObservationPoP),
            23 => Some(Self::ObservationPart),
            _ => None,
        }
    }

    /// The 11-byte application context `C(d) = "capgate/v1" | d`.
    pub const fn context_bytes(self) -> [u8; 11] {
        [
            b'c', b'a', b'p', b'g', b'a', b't', b'e', b'/', b'v', b'1', self as u8,
        ]
    }
}

/// Trust bundle key role.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrustRole {
    Root = 1,
    ReceiptSigner = 2,
}

impl TrustRole {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Root),
            2 => Some(Self::ReceiptSigner),
            _ => None,
        }
    }
}

/// Gateway enforcement mode.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnforcementMode {
    Enforced = 1,
    Cooperative = 2,
}

impl EnforcementMode {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Enforced),
            2 => Some(Self::Cooperative),
            _ => None,
        }
    }
}

/// Typed MCP filesystem call operation (Spec 0001 §4.D.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallOperation {
    ReadFile = 1,
    ListDirectory = 2,
    WriteFile = 3,
}

impl CallOperation {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::ReadFile),
            2 => Some(Self::ListDirectory),
            3 => Some(Self::WriteFile),
            _ => None,
        }
    }

    pub const fn required_mask(self) -> u64 {
        match self {
            Self::ReadFile => 1,
            Self::ListDirectory => 2,
            Self::WriteFile => 4,
        }
    }

    pub const fn tool_name(self) -> &'static str {
        match self {
            Self::ReadFile => "read_file",
            Self::ListDirectory => "list_directory",
            Self::WriteFile => "write_file",
        }
    }

    pub fn from_tool_name(name: &str) -> Option<Self> {
        match name {
            "read_file" => Some(Self::ReadFile),
            "list_directory" => Some(Self::ListDirectory),
            "write_file" => Some(Self::WriteFile),
            _ => None,
        }
    }

    /// Parse a comma-separated list of canonical operation names (`read_file`, `list_directory`,
    /// `write_file`) into a nonzero capability bitmask, rejecting empty items, duplicates,
    /// whitespace, and unrecognized names.
    pub fn parse_ops_mask(spec: &str) -> Result<u64, &'static str> {
        if spec.is_empty() {
            return Err("operations list must be non-empty");
        }
        let mut mask = 0u64;
        for item in spec.split(',') {
            let op = Self::from_tool_name(item).ok_or(
                "unknown operation name (expected read_file, list_directory, or write_file)",
            )?;
            let bit = op.required_mask();
            if mask & bit != 0 {
                return Err("duplicate operation in operations list");
            }
            mask |= bit;
        }
        Ok(mask)
    }
}

/// Evidence request kind in Auth records.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestKind {
    Action = 1,
    Revoke = 2,
}

impl RequestKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Action),
            2 => Some(Self::Revoke),
            _ => None,
        }
    }
}

/// Evaluator backend recorded in Auth receipts.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendId {
    ReferenceRust = 1,
    VerifiedRattleElf = 2,
}

impl BackendId {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::ReferenceRust),
            2 => Some(Self::VerifiedRattleElf),
            _ => None,
        }
    }
}

/// Terminal execution outcome recorded in Exec receipts.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExecOutcome {
    Succeeded = 1,
    Failed = 2,
    TimedOut = 3,
    NotExecuted = 4,
    Unknown = 5,
    PreconditionFailed = 6,
}

impl ExecOutcome {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Succeeded),
            2 => Some(Self::Failed),
            3 => Some(Self::TimedOut),
            4 => Some(Self::NotExecuted),
            5 => Some(Self::Unknown),
            6 => Some(Self::PreconditionFailed),
            _ => None,
        }
    }
}

/// Log record domain discriminator.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordDomain {
    Auth = 6,
    Exec = 7,
    Checkpoint = 8,
    Dispatch = 14,
    Reconcile = 20,
    Observations = 21,
}

impl RecordDomain {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            6 => Some(Self::Auth),
            7 => Some(Self::Exec),
            8 => Some(Self::Checkpoint),
            14 => Some(Self::Dispatch),
            20 => Some(Self::Reconcile),
            21 => Some(Self::Observations),
            _ => None,
        }
    }

    pub const fn domain_id(self) -> DomainId {
        match self {
            Self::Auth => DomainId::AuthReceipt,
            Self::Exec => DomainId::ExecReceipt,
            Self::Checkpoint => DomainId::AuditCheckpoint,
            Self::Dispatch => DomainId::Dispatch,
            Self::Reconcile => DomainId::Reconcile,
            Self::Observations => DomainId::Observations,
        }
    }
}

/// CPGE envelope message kind.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvelopeKind {
    EvaluateActionV1 = 1,
    RevokeV1 = 2,
    DecisionV1 = 3,
    EvaluateRawChainV2 = 4,
    ObligationsV2 = 5,
    EvaluateActionV2 = 6,
}

impl EnvelopeKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::EvaluateActionV1),
            2 => Some(Self::RevokeV1),
            3 => Some(Self::DecisionV1),
            4 => Some(Self::EvaluateRawChainV2),
            5 => Some(Self::ObligationsV2),
            6 => Some(Self::EvaluateActionV2),
            _ => None,
        }
    }

    pub const fn fixed_payload_len(self) -> Option<usize> {
        match self {
            Self::EvaluateActionV1 => Some(ACTION_BYTES),
            Self::RevokeV1 => Some(REVOKE_BYTES),
            Self::DecisionV1 => Some(DECISION_BYTES),
            Self::EvaluateRawChainV2 | Self::ObligationsV2 => None,
            Self::EvaluateActionV2 => Some(ACTION_V2_BYTES),
        }
    }
}

/// Decision kind in `DecisionFrameV1`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecisionKind {
    Deny = 0,
    Allow = 1,
    RevokedAck = 2,
}

impl DecisionKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Deny),
            1 => Some(Self::Allow),
            2 => Some(Self::RevokedAck),
            _ => None,
        }
    }
}

/// Reason code in `DecisionFrameV1` (exact ordering per Spec 0001 §4.C.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReasonCode {
    Ok = 0,
    Malformed = 1,
    Revoked = 2,
    Replay = 3,
    NotYetValid = 4,
    Expired = 5,
    CapDenied = 6,
    ResourceDenied = 7,
    Escalation = 8,
    RevocationApplied = 9,
    QuotaExceeded = 10,
}

impl ReasonCode {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::Malformed),
            2 => Some(Self::Revoked),
            3 => Some(Self::Replay),
            4 => Some(Self::NotYetValid),
            5 => Some(Self::Expired),
            6 => Some(Self::CapDenied),
            7 => Some(Self::ResourceDenied),
            8 => Some(Self::Escalation),
            9 => Some(Self::RevocationApplied),
            10 => Some(Self::QuotaExceeded),
            _ => None,
        }
    }
}

/// Build the canonical transcript bytes `T(s, d, P)` from Spec 0001 §4.A.1.
pub fn build_transcript(suite: SuiteId, domain: DomainId, payload: &[u8]) -> Vec<u8> {
    let ctx = domain.context_bytes();
    let mut out = Vec::with_capacity(CONTEXT_PREFIX.len() + 2 + 4 + ctx.len() + 8 + payload.len());
    out.extend_from_slice(CONTEXT_PREFIX);
    out.push(suite.as_u8());
    out.push(domain as u8);
    out.extend_from_slice(&(ctx.len() as u32).to_le_bytes());
    out.extend_from_slice(&ctx);
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    out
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
            assert_eq!(SuiteId::from_u8(id).is_some(), matches!(id, 1..=5));
            assert_eq!(ProfileId::from_u8(id).is_some(), matches!(id, 1..=4));
            assert_eq!(DomainId::from_u8(id).is_some(), matches!(id, 1..=23));
            assert_eq!(
                RecordDomain::from_u8(id).is_some(),
                matches!(id, 6..=8 | 14 | 20..=21)
            );
            assert_eq!(EnvelopeKind::from_u8(id).is_some(), matches!(id, 1..=6));
            assert_eq!(DecisionKind::from_u8(id).is_some(), matches!(id, 0..=2));
            assert_eq!(ReasonCode::from_u8(id).is_some(), matches!(id, 0..=10));
            assert_eq!(ExecOutcome::from_u8(id).is_some(), matches!(id, 1..=6));
        }
    }

    #[test]
    fn profile_edges_match_spec() {
        use ProfileId::*;
        use SuiteId::*;
        assert!(Default.allows_edge(HybridEd25519MlDsa65, HybridEd25519MlDsa65));
        assert!(Default.allows_edge(Cnsa2MlDsa87, Cnsa2MlDsa87));
        assert!(Default.allows_edge(Cnsa2MlDsa87, HybridEd25519MlDsa65));
        assert!(!Default.allows_edge(HybridEd25519MlDsa65, Cnsa2MlDsa87));
        assert!(!Default.allows_edge(HybridEd25519MlDsa65, SuiteId::Ed25519Compat));
        assert!(Cnsa2.allows_edge(Cnsa2MlDsa87, Cnsa2MlDsa87));
        assert!(!Cnsa2.allows_edge(Cnsa2MlDsa87, HybridEd25519MlDsa65));
        assert!(
            ProfileId::Ed25519Compat.allows_edge(SuiteId::Ed25519Compat, SuiteId::Ed25519Compat)
        );
        assert!(!ProfileId::Ed25519Compat.allows_edge(HybridEd25519MlDsa65, HybridEd25519MlDsa65));
        assert!(!Default.allows_suite(SlhDsaShake256f));
        assert!(!Cnsa2.allows_suite(SlhDsaShake256f));
        assert!(!ProfileId::Ed25519Compat.allows_suite(SlhDsaShake256f));
        assert!(StatelessHash.allows_suite(SlhDsaShake256f));
        assert!(StatelessHash.allows_edge(SlhDsaShake256f, SlhDsaShake256f));
        assert!(StatelessHash.allows_edge(SlhDsaShake256f, HybridEd25519MlDsa65));
        assert!(StatelessHash.allows_edge(SlhDsaShake256f, Cnsa2MlDsa87));
        assert!(!StatelessHash.allows_edge(HybridEd25519MlDsa65, SlhDsaShake256f));
        assert!(!StatelessHash.allows_edge(Cnsa2MlDsa87, SlhDsaShake256f));
        assert!(!StatelessHash.allows_edge(ThresholdV1, SlhDsaShake256f));
    }
}
