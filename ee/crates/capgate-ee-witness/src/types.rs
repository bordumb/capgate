//! Domain types, structured errors, and zero-payload PostgreSQL schema for the multi-deployment
//! RFC 9162 Merkle witness grid (`EE Spec 0005 §3.2`).

use capgate_protocol::{CanonicalName, Deployment};
use capgate_runtime::RuntimeError;
use std::collections::BTreeMap;

pub(crate) const WITNESS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ee_witness_deployments (
    deployment_digest BYTEA PRIMARY KEY,
    deployment_bytes BYTEA NOT NULL UNIQUE,
    trust_bundle_bytes BYTEA NOT NULL,
    max_silence_s BIGINT NOT NULL,
    registered_at BIGINT NOT NULL,
    last_checkpoint_at BIGINT
);

CREATE TABLE IF NOT EXISTS ee_witness_signer_history (
    deployment_digest BYTEA NOT NULL REFERENCES ee_witness_deployments(deployment_digest),
    kid BYTEA NOT NULL,
    revoked_cutoff BIGINT NOT NULL,
    PRIMARY KEY (deployment_digest, kid)
);

CREATE TABLE IF NOT EXISTS ee_witness_heads (
    deployment_digest BYTEA PRIMARY KEY REFERENCES ee_witness_deployments(deployment_digest),
    deployment_bytes BYTEA NOT NULL,
    log_index BIGINT NOT NULL,
    record_count BIGINT NOT NULL,
    recorded_at BIGINT NOT NULL,
    head_record_hash BYTEA NOT NULL,
    checkpoint_sig BYTEA NOT NULL,
    signed_checkpoint_bytes BYTEA NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS ee_witness_epochs (
    witness_epoch BIGINT PRIMARY KEY,
    witness_id TEXT NOT NULL,
    issued_at BIGINT NOT NULL,
    leaf_count BIGINT NOT NULL,
    root_hash BYTEA NOT NULL,
    signed_tree_head_bytes BYTEA NOT NULL
);

CREATE TABLE IF NOT EXISTS ee_witness_proofs (
    witness_epoch BIGINT NOT NULL REFERENCES ee_witness_epochs(witness_epoch),
    deployment_digest BYTEA NOT NULL REFERENCES ee_witness_deployments(deployment_digest),
    deployment_bytes BYTEA NOT NULL,
    leaf_index BIGINT NOT NULL,
    log_index BIGINT NOT NULL,
    head_record_hash BYTEA NOT NULL,
    proof_bytes BYTEA NOT NULL,
    PRIMARY KEY (witness_epoch, deployment_digest)
);

CREATE TABLE IF NOT EXISTS ee_witness_equivocations (
    alert_id BIGSERIAL PRIMARY KEY,
    deployment_digest BYTEA NOT NULL,
    deployment_bytes BYTEA NOT NULL,
    detected_at BIGINT NOT NULL,
    committed_log_index BIGINT NOT NULL,
    committed_head_hash BYTEA NOT NULL,
    committed_checkpoint_bytes BYTEA NOT NULL,
    conflicting_log_index BIGINT NOT NULL,
    conflicting_head_hash BYTEA NOT NULL,
    conflicting_checkpoint_bytes BYTEA NOT NULL
);

CREATE TABLE IF NOT EXISTS ee_witness_silence_alerts (
    alert_id BIGSERIAL PRIMARY KEY,
    witness_epoch BIGINT NOT NULL,
    deployment_digest BYTEA NOT NULL,
    deployment_bytes BYTEA NOT NULL,
    detected_at BIGINT NOT NULL,
    last_activity_at BIGINT NOT NULL,
    silence_elapsed_s BIGINT NOT NULL,
    max_silence_s BIGINT NOT NULL
);
"#;

/// Immutable alert persisted whenever a deployment attempts to roll back `log_index` or submit a
/// conflicting `head_record_hash` at an already-witnessed `log_index` (`EE Spec 0005 §3.2.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessEquivocationAlert {
    alert_id: u64,
    deployment_digest: [u8; 64],
    deployment: Deployment,
    detected_at: u64,
    committed_log_index: u64,
    committed_head_hash: [u8; 64],
    committed_checkpoint_bytes: Vec<u8>,
    conflicting_log_index: u64,
    conflicting_head_hash: [u8; 64],
    conflicting_checkpoint_bytes: Vec<u8>,
}

pub struct EquivocationAlertParts {
    pub alert_id: u64,
    pub deployment_digest: [u8; 64],
    pub deployment: Deployment,
    pub detected_at: u64,
    pub committed_log_index: u64,
    pub committed_head_hash: [u8; 64],
    pub committed_checkpoint_bytes: Vec<u8>,
    pub conflicting_log_index: u64,
    pub conflicting_head_hash: [u8; 64],
    pub conflicting_checkpoint_bytes: Vec<u8>,
}

impl WitnessEquivocationAlert {
    pub fn from_parts(p: EquivocationAlertParts) -> Self {
        Self {
            alert_id: p.alert_id,
            deployment_digest: p.deployment_digest,
            deployment: p.deployment,
            detected_at: p.detected_at,
            committed_log_index: p.committed_log_index,
            committed_head_hash: p.committed_head_hash,
            committed_checkpoint_bytes: p.committed_checkpoint_bytes,
            conflicting_log_index: p.conflicting_log_index,
            conflicting_head_hash: p.conflicting_head_hash,
            conflicting_checkpoint_bytes: p.conflicting_checkpoint_bytes,
        }
    }

    pub const fn alert_id(&self) -> u64 {
        self.alert_id
    }
    pub const fn deployment_digest(&self) -> &[u8; 64] {
        &self.deployment_digest
    }
    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub const fn detected_at(&self) -> u64 {
        self.detected_at
    }
    pub const fn committed_log_index(&self) -> u64 {
        self.committed_log_index
    }
    pub const fn committed_head_hash(&self) -> &[u8; 64] {
        &self.committed_head_hash
    }
    pub fn committed_checkpoint_bytes(&self) -> &[u8] {
        &self.committed_checkpoint_bytes
    }
    pub const fn conflicting_log_index(&self) -> u64 {
        self.conflicting_log_index
    }
    pub const fn conflicting_head_hash(&self) -> &[u8; 64] {
        &self.conflicting_head_hash
    }
    pub fn conflicting_checkpoint_bytes(&self) -> &[u8] {
        &self.conflicting_checkpoint_bytes
    }
}

/// Deterministic SLA alert emitted when `now - last_checkpoint_at > max_silence_s` (`EE Spec 0005 §3.2.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissedCheckpointAlert {
    alert_id: u64,
    witness_epoch: u64,
    deployment_digest: [u8; 64],
    deployment: Deployment,
    detected_at: u64,
    last_activity_at: u64,
    silence_elapsed_s: u64,
    max_silence_s: u64,
}

pub struct MissedCheckpointAlertParts {
    pub alert_id: u64,
    pub witness_epoch: u64,
    pub deployment_digest: [u8; 64],
    pub deployment: Deployment,
    pub detected_at: u64,
    pub last_activity_at: u64,
    pub silence_elapsed_s: u64,
    pub max_silence_s: u64,
}

impl MissedCheckpointAlert {
    pub fn from_parts(p: MissedCheckpointAlertParts) -> Self {
        Self {
            alert_id: p.alert_id,
            witness_epoch: p.witness_epoch,
            deployment_digest: p.deployment_digest,
            deployment: p.deployment,
            detected_at: p.detected_at,
            last_activity_at: p.last_activity_at,
            silence_elapsed_s: p.silence_elapsed_s,
            max_silence_s: p.max_silence_s,
        }
    }

    pub const fn alert_id(&self) -> u64 {
        self.alert_id
    }
    pub const fn witness_epoch(&self) -> u64 {
        self.witness_epoch
    }
    pub const fn deployment_digest(&self) -> &[u8; 64] {
        &self.deployment_digest
    }
    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub const fn detected_at(&self) -> u64 {
        self.detected_at
    }
    pub const fn last_activity_at(&self) -> u64 {
        self.last_activity_at
    }
    pub const fn silence_elapsed_s(&self) -> u64 {
        self.silence_elapsed_s
    }
    pub const fn max_silence_s(&self) -> u64 {
        self.max_silence_s
    }
}

/// Structured errors returned by the Merkle witness service (`HTTP 409` on committed equivocation).
#[derive(Debug)]
pub enum WitnessError {
    EquivocationDetected(Box<WitnessEquivocationAlert>),
    Runtime(RuntimeError),
}

impl From<RuntimeError> for WitnessError {
    fn from(e: RuntimeError) -> Self {
        Self::Runtime(e)
    }
}

impl From<capgate_protocol::ProtocolError> for WitnessError {
    fn from(e: capgate_protocol::ProtocolError) -> Self {
        Self::Runtime(RuntimeError::Protocol(e))
    }
}

impl From<capgate_crypto::CryptoError> for WitnessError {
    fn from(e: capgate_crypto::CryptoError) -> Self {
        Self::Runtime(RuntimeError::Crypto(e))
    }
}

impl core::fmt::Display for WitnessError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::EquivocationDetected(alert) => write!(
                f,
                "witness equivocation detected for {} (committed log_index={}, conflicting log_index={})",
                alert.deployment().audience.as_str(),
                alert.committed_log_index(),
                alert.conflicting_log_index()
            ),
            Self::Runtime(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for WitnessError {}

/// Outcome of submitting a signed `Checkpoint` record to the witness grid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessSubmitOutcome {
    deployment_digest: [u8; 64],
    log_index: u64,
    head_record_hash: [u8; 64],
    idempotent: bool,
}

impl WitnessSubmitOutcome {
    pub fn new(
        deployment_digest: [u8; 64],
        log_index: u64,
        head_record_hash: [u8; 64],
        idempotent: bool,
    ) -> Self {
        Self {
            deployment_digest,
            log_index,
            head_record_hash,
            idempotent,
        }
    }

    pub const fn deployment_digest(&self) -> &[u8; 64] {
        &self.deployment_digest
    }
    pub const fn log_index(&self) -> u64 {
        self.log_index
    }
    pub const fn head_record_hash(&self) -> &[u8; 64] {
        &self.head_record_hash
    }
    pub const fn idempotent(&self) -> bool {
        self.idempotent
    }
}

/// Sealed witness epoch artifact containing the signed RFC 9162 `WitnessTreeHead`, per-deployment
/// canonical `WitnessInclusionProof` bytes (`CPWP` v1), and any SLA silence alerts emitted.
#[derive(Debug, Clone)]
pub struct SealedWitnessEpoch {
    witness_id: CanonicalName,
    witness_epoch: u64,
    issued_at: u64,
    leaf_count: u32,
    root_hash: [u8; 64],
    signed_tree_head_bytes: Vec<u8>,
    proofs_by_deployment_digest: BTreeMap<[u8; 64], Vec<u8>>,
    silence_alerts: Vec<MissedCheckpointAlert>,
}

pub struct SealedWitnessEpochParts {
    pub witness_id: CanonicalName,
    pub witness_epoch: u64,
    pub issued_at: u64,
    pub leaf_count: u32,
    pub root_hash: [u8; 64],
    pub signed_tree_head_bytes: Vec<u8>,
    pub proofs_by_deployment_digest: BTreeMap<[u8; 64], Vec<u8>>,
    pub silence_alerts: Vec<MissedCheckpointAlert>,
}

impl SealedWitnessEpoch {
    pub fn from_parts(p: SealedWitnessEpochParts) -> Self {
        Self {
            witness_id: p.witness_id,
            witness_epoch: p.witness_epoch,
            issued_at: p.issued_at,
            leaf_count: p.leaf_count,
            root_hash: p.root_hash,
            signed_tree_head_bytes: p.signed_tree_head_bytes,
            proofs_by_deployment_digest: p.proofs_by_deployment_digest,
            silence_alerts: p.silence_alerts,
        }
    }

    pub fn witness_id(&self) -> &CanonicalName {
        &self.witness_id
    }
    pub const fn witness_epoch(&self) -> u64 {
        self.witness_epoch
    }
    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }
    pub const fn leaf_count(&self) -> u32 {
        self.leaf_count
    }
    pub const fn root_hash(&self) -> &[u8; 64] {
        &self.root_hash
    }
    pub fn signed_tree_head_bytes(&self) -> &[u8] {
        &self.signed_tree_head_bytes
    }
    pub fn proof_for_digest(&self, deployment_digest: &[u8; 64]) -> Option<&[u8]> {
        self.proofs_by_deployment_digest
            .get(deployment_digest)
            .map(Vec::as_slice)
    }
    pub fn proofs_by_deployment_digest(&self) -> &BTreeMap<[u8; 64], Vec<u8>> {
        &self.proofs_by_deployment_digest
    }
    pub fn silence_alerts(&self) -> &[MissedCheckpointAlert] {
        &self.silence_alerts
    }
}

/// Combined equivocation and missed-checkpoint silence alerts for `capgate-ee witness-alerts`.
#[derive(Debug, Clone, Default)]
pub struct WitnessAlertsReport {
    equivocations: Vec<WitnessEquivocationAlert>,
    silence_alerts: Vec<MissedCheckpointAlert>,
}

impl WitnessAlertsReport {
    pub fn new(
        equivocations: Vec<WitnessEquivocationAlert>,
        silence_alerts: Vec<MissedCheckpointAlert>,
    ) -> Self {
        Self {
            equivocations,
            silence_alerts,
        }
    }

    pub fn equivocations(&self) -> &[WitnessEquivocationAlert] {
        &self.equivocations
    }
    pub fn silence_alerts(&self) -> &[MissedCheckpointAlert] {
        &self.silence_alerts
    }
}
