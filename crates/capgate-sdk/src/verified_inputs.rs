//! Leaf carrier types shared between offline evidence verification (`evidence`) and
//! query/explanation views (`audit`) so neither module depends on the other.

use capgate_crypto::AuditVerificationReport;
use capgate_crypto::redaction::{JournalEntry, OmissionManifest};
use capgate_protocol::ObjectId;
use std::collections::BTreeMap;
use std::path::Path;

/// Optional `(witness_proof_and_key, release_manifest_and_publisher_key)` path pairs.
pub type ExternalProofPaths<'a> = (Option<(&'a Path, &'a Path)>, Option<(&'a Path, &'a Path)>);

pub struct Fingerprints {
    pub deployment: [u8; 64],
    pub journal: [u8; 64],
    pub sidecar: [u8; 64],
    pub history: [u8; 64],
    pub windows: [u8; 64],
    pub anchor: Option<[u8; 64]>,
    pub witness_proof: Option<[u8; 64]>,
    pub witness_key: Option<[u8; 64]>,
    pub release_manifest: Option<[u8; 64]>,
    pub publisher_key: Option<[u8; 64]>,
    pub omission_manifest: Option<[u8; 64]>,
    pub outputs: BTreeMap<ObjectId, [u8; 64]>,
    pub inputs: BTreeMap<ObjectId, [u8; 64]>,
    pub effects: BTreeMap<ObjectId, [u8; 64]>,
}

/// Redaction metadata carried into [`crate::audit::Investigation`] when an incident bundle was
/// verified against an [`OmissionManifest`] (`Spec 0027 §3.1`).
#[derive(Debug, Clone)]
pub struct RedactedAuditMeta {
    pub manifest: OmissionManifest,
    pub disclosed_actions_replayed: u64,
    pub withheld_actions_commitment_checked: u64,
    pub withheld_outputs_count: u64,
    pub withheld_verifications: Vec<String>,
    pub manifest_sha512: [u8; 64],
}

pub(crate) struct VerifiedInputs {
    pub(crate) report: AuditVerificationReport,
    pub(crate) entries: Vec<JournalEntry>,
    pub(crate) fingerprints: Fingerprints,
    pub(crate) executable_verified: bool,
    pub(crate) redacted: Option<RedactedAuditMeta>,
}
