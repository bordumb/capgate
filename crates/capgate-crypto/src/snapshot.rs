//! Canonical, `ReceiptSigner`-authenticated checkpoint projection snapshots for `O(tail)`
//! local `StateStore` reopen (`Spec 0027 §3.3`).
//!
//! Pure, zero-I/O encoding and verification so `capgate-crypto` stays portable and deterministic.

use crate::{
    CryptoError, DomainSigner, ValidatedEpoch, raw_sha512, sign_domain_verified, verify_domain,
};
use capgate_protocol::{
    CanonicalName, Deployment, DomainId, ExecOutcome, MAX_HOPS, MAX_QUOTA_SLOTS, ObjectId,
    ProtocolError, Reader, TrustRole, Writer,
};
use std::collections::{BTreeMap, BTreeSet};

pub const SNAPSHOT_FORMAT_VERSION: u16 = 1;
pub const SNAPSHOT_FORMAT_VERSION_V2: u16 = 2;
pub const SNAPSHOT_CONTEXT_PREFIX: &[u8] = b"capgate/state-snapshot/v1\0";
const MAX_SNAPSHOT_BLOB_BYTES: usize = 264 * 1024 * 1024;
const MAX_SNAPSHOT_ENTRIES: usize = 1_000_000;

/// Lifecycle state of a fast observation session persisted inside a checkpoint state snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SnapshotObservationState {
    Open = 1,
    CleanlyClosed = 2,
    UncleanlyClosed = 3,
}

impl SnapshotObservationState {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Open),
            2 => Some(Self::CleanlyClosed),
            3 => Some(Self::UncleanlyClosed),
            _ => None,
        }
    }
}

/// Active (non-settled) attempt phase persisted inside a checkpoint state snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotAttemptPhase {
    Pending,
    Claimed {
        executor: CanonicalName,
        started_at: u64,
    },
    Unresolved {
        executor: CanonicalName,
        started_at: u64,
        outcome: ExecOutcome,
    },
}

/// Construction fields for a validated [`SnapshotAttempt`].
pub struct SnapshotAttemptFields {
    pub auth_receipt_id: ObjectId,
    pub attempt_id: ObjectId,
    pub authorized_at: u64,
    pub phase: SnapshotAttemptPhase,
    pub reserved_cost: [u64; MAX_QUOTA_SLOTS],
    pub submission_bytes: Vec<u8>,
    pub call_bytes: Vec<u8>,
}

/// Active or unresolved attempt captured at `checkpoint_log_index`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotAttempt {
    auth_receipt_id: ObjectId,
    attempt_id: ObjectId,
    authorized_at: u64,
    phase: SnapshotAttemptPhase,
    reserved_cost: [u64; MAX_QUOTA_SLOTS],
    submission_bytes: Vec<u8>,
    call_bytes: Vec<u8>,
}

impl SnapshotAttempt {
    pub fn new(fields: SnapshotAttemptFields) -> Result<Self, CryptoError> {
        if let SnapshotAttemptPhase::Unresolved { outcome, .. } = &fields.phase
            && !matches!(outcome, ExecOutcome::Unknown | ExecOutcome::TimedOut)
        {
            return Err(CryptoError::LogVerificationFailed(
                "snapshot unresolved attempt must have Unknown or TimedOut outcome".into(),
            ));
        }
        Ok(Self {
            auth_receipt_id: fields.auth_receipt_id,
            attempt_id: fields.attempt_id,
            authorized_at: fields.authorized_at,
            phase: fields.phase,
            reserved_cost: fields.reserved_cost,
            submission_bytes: fields.submission_bytes,
            call_bytes: fields.call_bytes,
        })
    }

    pub const fn auth_receipt_id(&self) -> ObjectId {
        self.auth_receipt_id
    }
    pub const fn attempt_id(&self) -> ObjectId {
        self.attempt_id
    }
    pub const fn authorized_at(&self) -> u64 {
        self.authorized_at
    }
    pub const fn phase(&self) -> &SnapshotAttemptPhase {
        &self.phase
    }
    pub const fn reserved_cost(&self) -> [u64; MAX_QUOTA_SLOTS] {
        self.reserved_cost
    }
    pub fn submission_bytes(&self) -> &[u8] {
        &self.submission_bytes
    }
    pub fn call_bytes(&self) -> &[u8] {
        &self.call_bytes
    }
}

/// Cumulative quota counters per `tombstone_key` at `checkpoint_log_index`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotQuotaPool {
    tombstone_key: Vec<u8>,
    settled: [u64; MAX_QUOTA_SLOTS],
    reserved: [u64; MAX_QUOTA_SLOTS],
    released: [u64; MAX_QUOTA_SLOTS],
}

impl SnapshotQuotaPool {
    pub fn new(
        tombstone_key: Vec<u8>,
        settled: [u64; MAX_QUOTA_SLOTS],
        reserved: [u64; MAX_QUOTA_SLOTS],
        released: [u64; MAX_QUOTA_SLOTS],
    ) -> Self {
        Self {
            tombstone_key,
            settled,
            reserved,
            released,
        }
    }

    pub fn tombstone_key(&self) -> &[u8] {
        &self.tombstone_key
    }
    pub const fn settled(&self) -> [u64; MAX_QUOTA_SLOTS] {
        self.settled
    }
    pub const fn reserved(&self) -> [u64; MAX_QUOTA_SLOTS] {
        self.reserved
    }
    pub const fn released(&self) -> [u64; MAX_QUOTA_SLOTS] {
        self.released
    }
}

/// Active/locked quota reservation for an in-flight or unresolved receipt at `checkpoint_log_index`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotQuotaReceipt {
    auth_receipt_id: ObjectId,
    entries: Vec<(Vec<u8>, u8)>,
    cost: [u64; MAX_QUOTA_SLOTS],
    locked: bool,
}

impl SnapshotQuotaReceipt {
    pub fn new(
        auth_receipt_id: ObjectId,
        entries: Vec<(Vec<u8>, u8)>,
        cost: [u64; MAX_QUOTA_SLOTS],
        locked: bool,
    ) -> Result<Self, CryptoError> {
        if entries.len() > MAX_HOPS {
            return Err(CryptoError::LogVerificationFailed(
                "snapshot quota receipt exceeds MAX_HOPS".into(),
            ));
        }
        Ok(Self {
            auth_receipt_id,
            entries,
            cost,
            locked,
        })
    }

    pub const fn auth_receipt_id(&self) -> ObjectId {
        self.auth_receipt_id
    }
    pub fn entries(&self) -> &[(Vec<u8>, u8)] {
        &self.entries
    }
    pub const fn cost(&self) -> [u64; MAX_QUOTA_SLOTS] {
        self.cost
    }
    pub const fn locked(&self) -> bool {
        self.locked
    }
}

/// Fields used to construct a canonical [`CheckpointStateSnapshot`].
pub struct SnapshotFields {
    pub checkpoint_log_index: u64,
    pub checkpoint_recorded_at: u64,
    pub head_record_hash: [u8; 64],
    pub clock_hwm: u64,
    pub epoch_num: u64,
    pub policy_digest: [u8; 64],
    pub root_bindings: BTreeMap<Vec<u8>, Vec<u8>>,
    pub leaf_streams: BTreeMap<Vec<u8>, u64>,
    pub tombstones: BTreeSet<Vec<u8>>,
    pub component_owners: BTreeMap<Vec<u8>, [u8; 32]>,
    pub quota_pools: Vec<SnapshotQuotaPool>,
    pub quota_receipts: Vec<SnapshotQuotaReceipt>,
    pub active_attempts: Vec<SnapshotAttempt>,
    pub observation_sessions: BTreeMap<Vec<u8>, SnapshotObservationState>,
    pub unclosed_completed_sessions: u64,
}

/// Canonical active-state projection captured atomically at a signed `Checkpoint` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointStateSnapshot {
    checkpoint_log_index: u64,
    checkpoint_recorded_at: u64,
    head_record_hash: [u8; 64],
    clock_hwm: u64,
    epoch_num: u64,
    policy_digest: [u8; 64],
    root_bindings: BTreeMap<Vec<u8>, Vec<u8>>,
    leaf_streams: BTreeMap<Vec<u8>, u64>,
    tombstones: BTreeSet<Vec<u8>>,
    component_owners: BTreeMap<Vec<u8>, [u8; 32]>,
    quota_pools: Vec<SnapshotQuotaPool>,
    quota_receipts: Vec<SnapshotQuotaReceipt>,
    active_attempts: Vec<SnapshotAttempt>,
    observation_sessions: BTreeMap<Vec<u8>, SnapshotObservationState>,
    unclosed_completed_sessions: u64,
}

impl CheckpointStateSnapshot {
    pub fn new(mut fields: SnapshotFields) -> Result<Self, CryptoError> {
        if fields.checkpoint_log_index == 0 {
            return Err(CryptoError::LogVerificationFailed(
                "checkpoint snapshot log_index must be >= 1".into(),
            ));
        }
        if fields.clock_hwm < fields.checkpoint_recorded_at {
            return Err(CryptoError::LogVerificationFailed(
                "checkpoint snapshot clock_hwm precedes checkpoint_recorded_at".into(),
            ));
        }
        fields
            .quota_pools
            .sort_by(|a, b| a.tombstone_key.cmp(&b.tombstone_key));
        fields
            .quota_receipts
            .sort_by_key(SnapshotQuotaReceipt::auth_receipt_id);
        fields
            .active_attempts
            .sort_by_key(SnapshotAttempt::auth_receipt_id);
        ensure_unique_sorted(&fields.quota_pools, |p| p.tombstone_key.as_slice())?;
        ensure_unique_sorted(&fields.quota_receipts, |r| {
            r.auth_receipt_id.as_bytes().as_slice()
        })?;
        ensure_unique_sorted(&fields.active_attempts, |a| {
            a.auth_receipt_id.as_bytes().as_slice()
        })?;
        validate_snapshot_attempts_and_quotas(
            fields.checkpoint_recorded_at,
            &fields.active_attempts,
            &fields.quota_receipts,
        )?;
        Ok(Self {
            checkpoint_log_index: fields.checkpoint_log_index,
            checkpoint_recorded_at: fields.checkpoint_recorded_at,
            head_record_hash: fields.head_record_hash,
            clock_hwm: fields.clock_hwm,
            epoch_num: fields.epoch_num,
            policy_digest: fields.policy_digest,
            root_bindings: fields.root_bindings,
            leaf_streams: fields.leaf_streams,
            tombstones: fields.tombstones,
            component_owners: fields.component_owners,
            quota_pools: fields.quota_pools,
            quota_receipts: fields.quota_receipts,
            active_attempts: fields.active_attempts,
            observation_sessions: fields.observation_sessions,
            unclosed_completed_sessions: fields.unclosed_completed_sessions,
        })
    }

    pub const fn checkpoint_log_index(&self) -> u64 {
        self.checkpoint_log_index
    }
    pub const fn checkpoint_recorded_at(&self) -> u64 {
        self.checkpoint_recorded_at
    }
    pub const fn head_record_hash(&self) -> &[u8; 64] {
        &self.head_record_hash
    }
    pub const fn clock_hwm(&self) -> u64 {
        self.clock_hwm
    }
    pub const fn epoch_num(&self) -> u64 {
        self.epoch_num
    }
    pub const fn policy_digest(&self) -> &[u8; 64] {
        &self.policy_digest
    }
    pub const fn root_bindings(&self) -> &BTreeMap<Vec<u8>, Vec<u8>> {
        &self.root_bindings
    }
    pub const fn leaf_streams(&self) -> &BTreeMap<Vec<u8>, u64> {
        &self.leaf_streams
    }
    pub const fn tombstones(&self) -> &BTreeSet<Vec<u8>> {
        &self.tombstones
    }
    pub const fn component_owners(&self) -> &BTreeMap<Vec<u8>, [u8; 32]> {
        &self.component_owners
    }
    pub fn quota_pools(&self) -> &[SnapshotQuotaPool] {
        &self.quota_pools
    }
    pub fn quota_receipts(&self) -> &[SnapshotQuotaReceipt] {
        &self.quota_receipts
    }
    pub fn active_attempts(&self) -> &[SnapshotAttempt] {
        &self.active_attempts
    }
    pub const fn observation_sessions(&self) -> &BTreeMap<Vec<u8>, SnapshotObservationState> {
        &self.observation_sessions
    }
    pub const fn unclosed_completed_sessions(&self) -> u64 {
        self.unclosed_completed_sessions
    }

    pub fn encode(&self) -> Vec<u8> {
        let has_obs =
            !self.observation_sessions.is_empty() || self.unclosed_completed_sessions != 0;
        let mut w = Writer::new();
        w.write_u16(if has_obs {
            SNAPSHOT_FORMAT_VERSION_V2
        } else {
            SNAPSHOT_FORMAT_VERSION
        });
        w.write_u64(self.checkpoint_log_index);
        w.write_u64(self.checkpoint_recorded_at);
        w.write_bytes(&self.head_record_hash);
        w.write_u64(self.clock_hwm);
        w.write_u64(self.epoch_num);
        w.write_bytes(&self.policy_digest);
        encode_bytes_map(&mut w, &self.root_bindings);
        encode_u64_map(&mut w, &self.leaf_streams);
        encode_bytes_set(&mut w, &self.tombstones);
        encode_kid_map(&mut w, &self.component_owners);
        encode_quota_pools(&mut w, &self.quota_pools);
        encode_quota_receipts(&mut w, &self.quota_receipts);
        encode_active_attempts(&mut w, &self.active_attempts);
        if has_obs {
            encode_obs_sessions(&mut w, &self.observation_sessions);
            w.write_u64(self.unclosed_completed_sessions);
        }
        w.into_bytes()
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_SNAPSHOT_BLOB_BYTES {
            return Err(CryptoError::LogVerificationFailed(
                "checkpoint snapshot exceeds size limit".into(),
            ));
        }
        let mut r = Reader::new(bytes);
        let version = r.read_u16()?;
        if version != SNAPSHOT_FORMAT_VERSION && version != SNAPSHOT_FORMAT_VERSION_V2 {
            return Err(CryptoError::LogVerificationFailed(format!(
                "unsupported checkpoint snapshot version {version}"
            )));
        }
        let checkpoint_log_index = r.read_u64()?;
        let checkpoint_recorded_at = r.read_u64()?;
        let head_record_hash = r.read_array::<64>()?;
        let clock_hwm = r.read_u64()?;
        let epoch_num = r.read_u64()?;
        let policy_digest = r.read_array::<64>()?;
        let root_bindings = decode_bytes_map(&mut r, "snapshot.root_bindings")?;
        let leaf_streams = decode_u64_map(&mut r, "snapshot.leaf_streams")?;
        let tombstones = decode_bytes_set(&mut r, "snapshot.tombstones")?;
        let component_owners = decode_kid_map(&mut r, "snapshot.component_owners")?;
        let quota_pools = decode_quota_pools(&mut r)?;
        let quota_receipts = decode_quota_receipts(&mut r)?;
        let active_attempts = decode_active_attempts(&mut r)?;
        let (observation_sessions, unclosed_completed_sessions) =
            if version == SNAPSHOT_FORMAT_VERSION_V2 {
                (
                    decode_obs_sessions(&mut r, "snapshot.observation_sessions")?,
                    r.read_u64()?,
                )
            } else {
                (BTreeMap::new(), 0)
            };
        r.finish()?;
        Self::new(SnapshotFields {
            checkpoint_log_index,
            checkpoint_recorded_at,
            head_record_hash,
            clock_hwm,
            epoch_num,
            policy_digest,
            root_bindings,
            leaf_streams,
            tombstones,
            component_owners,
            quota_pools,
            quota_receipts,
            active_attempts,
            observation_sessions,
            unclosed_completed_sessions,
        })
    }
}

/// Authenticated checkpoint state snapshot envelope persisted in `checkpoint_snapshots`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCheckpointSnapshot {
    checkpoint_log_index: u64,
    head_record_hash: [u8; 64],
    policy_digest: [u8; 64],
    snapshot_bytes: Vec<u8>,
    snapshot_sha512: [u8; 64],
    signer_kid: [u8; 32],
    signature: Vec<u8>,
}

/// Borrowed raw fields read from SQLite `checkpoint_snapshots` for verification.
pub struct RawCheckpointSnapshot<'a> {
    pub checkpoint_log_index: u64,
    pub head_record_hash: [u8; 64],
    pub policy_digest: [u8; 64],
    pub snapshot_bytes: &'a [u8],
    pub snapshot_sha512: [u8; 64],
    pub signer_kid: [u8; 32],
    pub signature: &'a [u8],
}

impl SignedCheckpointSnapshot {
    pub fn sign(
        signer: &dyn DomainSigner,
        deployment: &Deployment,
        snapshot: &CheckpointStateSnapshot,
    ) -> Result<Self, CryptoError> {
        let snapshot_bytes = snapshot.encode();
        let snapshot_sha512 = raw_sha512(&snapshot_bytes);
        let payload = snapshot_signing_payload(
            deployment,
            snapshot.checkpoint_log_index(),
            snapshot.head_record_hash(),
            snapshot.policy_digest(),
            &snapshot_sha512,
        );
        let signature = sign_domain_verified(signer, DomainId::AuditCheckpoint, &payload)?;
        Ok(Self {
            checkpoint_log_index: snapshot.checkpoint_log_index(),
            head_record_hash: *snapshot.head_record_hash(),
            policy_digest: *snapshot.policy_digest(),
            snapshot_bytes,
            snapshot_sha512,
            signer_kid: signer.kid(),
            signature,
        })
    }

    pub const fn checkpoint_log_index(&self) -> u64 {
        self.checkpoint_log_index
    }
    pub const fn head_record_hash(&self) -> &[u8; 64] {
        &self.head_record_hash
    }
    pub const fn policy_digest(&self) -> &[u8; 64] {
        &self.policy_digest
    }
    pub fn snapshot_bytes(&self) -> &[u8] {
        &self.snapshot_bytes
    }
    pub const fn snapshot_sha512(&self) -> &[u8; 64] {
        &self.snapshot_sha512
    }
    pub const fn signer_kid(&self) -> &[u8; 32] {
        &self.signer_kid
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// Authenticate a persisted snapshot row against `deployment`, the checkpoint's `epoch`,
    /// `recorded_at`, and historical signer cutoffs, returning the decoded projection.
    pub fn verify_raw(
        raw: &RawCheckpointSnapshot<'_>,
        deployment: &Deployment,
        epoch: &ValidatedEpoch,
        checkpoint_recorded_at: u64,
        historical_revoked: &BTreeMap<[u8; 32], u64>,
    ) -> Result<CheckpointStateSnapshot, CryptoError> {
        if &raw.policy_digest != epoch.policy_digest().as_bytes() {
            return Err(CryptoError::PolicyMismatch(
                "checkpoint snapshot policy_digest disagrees with checkpoint epoch",
            ));
        }
        let actual_sha = raw_sha512(raw.snapshot_bytes);
        if actual_sha != raw.snapshot_sha512 {
            return Err(CryptoError::LogVerificationFailed(
                "checkpoint snapshot sha512 mismatch".into(),
            ));
        }
        let signer = epoch.lookup_key(
            &raw.signer_kid,
            TrustRole::ReceiptSigner,
            checkpoint_recorded_at,
        )?;
        if historical_revoked
            .get(&raw.signer_kid)
            .is_some_and(|cut| *cut != 0 && checkpoint_recorded_at >= *cut)
        {
            return Err(CryptoError::KeyRevoked {
                at: checkpoint_recorded_at,
            });
        }
        let payload = snapshot_signing_payload(
            deployment,
            raw.checkpoint_log_index,
            &raw.head_record_hash,
            &raw.policy_digest,
            &raw.snapshot_sha512,
        );
        verify_domain(
            &signer.key,
            DomainId::AuditCheckpoint,
            &payload,
            raw.signature,
        )?;
        let decoded = CheckpointStateSnapshot::decode_exact(raw.snapshot_bytes)?;
        if decoded.checkpoint_log_index != raw.checkpoint_log_index
            || decoded.head_record_hash != raw.head_record_hash
            || decoded.policy_digest != raw.policy_digest
            || decoded.epoch_num != epoch.policy().epoch
            || decoded.checkpoint_recorded_at != checkpoint_recorded_at
        {
            return Err(CryptoError::LogVerificationFailed(
                "checkpoint snapshot payload metadata disagrees with authenticated envelope".into(),
            ));
        }
        Ok(decoded)
    }
}

pub fn snapshot_signing_payload(
    deployment: &Deployment,
    checkpoint_log_index: u64,
    head_record_hash: &[u8; 64],
    policy_digest: &[u8; 64],
    snapshot_sha512: &[u8; 64],
) -> Vec<u8> {
    let mut w = Writer::with_capacity(280);
    w.write_bytes(SNAPSHOT_CONTEXT_PREFIX);
    w.write_blob(&deployment.to_bytes());
    w.write_u64(checkpoint_log_index);
    w.write_bytes(head_record_hash);
    w.write_bytes(policy_digest);
    w.write_bytes(snapshot_sha512);
    w.into_bytes()
}

/// Result of authenticating the checkpoint record and replaying `tail_records` from a verified snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailReplayReport {
    pub checkpoint_log_index: u64,
    pub tail_records_replayed: u64,
    pub head_log_index: u64,
    pub head_hash: [u8; 64],
    pub last_recorded_at: u64,
    pub last_epoch: u64,
    pub unclosed_observation_sessions: u64,
}

/// Encode a canonical `streams.stream_key` byte blob.
pub fn encode_stream_db_key(s: &crate::StreamKey) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_blob(&s.deployment_bytes);
    w.write_bytes(&s.root_kid);
    w.write_bytes(s.chain_id.as_bytes());
    w.write_bytes(&s.terminal_hop_digest);
    w.write_bytes(&s.leaf_kid);
    w.into_bytes()
}

/// Encode a canonical `tombstones.tombstone_key` byte blob.
pub fn encode_tombstone_db_key(t: &crate::TombstoneKey) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_blob(&t.deployment_bytes);
    w.write_bytes(&t.root_kid);
    w.write_bytes(t.chain_id.as_bytes());
    w.write_bytes(&t.parent_kid);
    w.write_bytes(&t.previous);
    w.write_bytes(t.revocation_id.as_bytes());
    w.into_bytes()
}

/// Decode a canonical `root_bindings.root_key` verifying it belongs to `deployment`.
pub fn decode_root_binding_key(
    bytes: &[u8],
    expected_dep_bytes: &[u8],
) -> Result<([u8; 32], ObjectId), CryptoError> {
    let mut r = Reader::new(bytes);
    let dep = r.read_blob(1024, "snapshot.root_key.deployment")?;
    if dep != expected_dep_bytes {
        return Err(CryptoError::BindingMismatch(
            "snapshot root_binding deployment mismatch",
        ));
    }
    let root_kid = r.read_array::<32>()?;
    let chain_id = ObjectId::decode(&mut r)?;
    r.finish()?;
    Ok((root_kid, chain_id))
}

/// Decode a canonical `streams.stream_key` verifying it belongs to `deployment`.
pub fn decode_stream_db_key(
    bytes: &[u8],
    expected_dep_bytes: &[u8],
) -> Result<crate::StreamKey, CryptoError> {
    let mut r = Reader::new(bytes);
    let dep = r.read_blob(1024, "snapshot.stream_key.deployment")?;
    if dep != expected_dep_bytes {
        return Err(CryptoError::BindingMismatch(
            "snapshot stream_key deployment mismatch",
        ));
    }
    let root_kid = r.read_array::<32>()?;
    let chain_id = ObjectId::decode(&mut r)?;
    let terminal_hop_digest = r.read_array::<64>()?;
    let leaf_kid = r.read_array::<32>()?;
    r.finish()?;
    Ok(crate::StreamKey {
        deployment_bytes: dep.to_vec(),
        root_kid,
        chain_id,
        terminal_hop_digest,
        leaf_kid,
    })
}

/// Decode a canonical `tombstones.tombstone_key` verifying it belongs to `deployment`.
pub fn decode_tombstone_db_key(
    bytes: &[u8],
    expected_dep_bytes: &[u8],
) -> Result<crate::TombstoneKey, CryptoError> {
    let mut r = Reader::new(bytes);
    let dep = r.read_blob(1024, "snapshot.tombstone_key.deployment")?;
    if dep != expected_dep_bytes {
        return Err(CryptoError::BindingMismatch(
            "snapshot tombstone_key deployment mismatch",
        ));
    }
    let root_kid = r.read_array::<32>()?;
    let chain_id = ObjectId::decode(&mut r)?;
    let parent_kid = r.read_array::<32>()?;
    let previous = r.read_array::<64>()?;
    let revocation_id = ObjectId::decode(&mut r)?;
    r.finish()?;
    Ok(crate::TombstoneKey {
        deployment_bytes: dep.to_vec(),
        root_kid,
        chain_id,
        parent_kid,
        previous,
        revocation_id,
    })
}

fn ensure_unique_sorted<'a, T>(
    items: &'a [T],
    key: impl Fn(&'a T) -> &'a [u8],
) -> Result<(), CryptoError> {
    for pair in items.windows(2) {
        if key(&pair[0]) >= key(&pair[1]) {
            return Err(CryptoError::LogVerificationFailed(
                "checkpoint snapshot entries must be strictly sorted and unique".into(),
            ));
        }
    }
    Ok(())
}

fn read_count(r: &mut Reader<'_>, field: &'static str) -> Result<usize, CryptoError> {
    let n = r.read_u32()? as usize;
    if n > MAX_SNAPSHOT_ENTRIES {
        return Err(CryptoError::Protocol(ProtocolError::LengthOutOfBounds {
            field,
            len: n,
        }));
    }
    Ok(n)
}

fn encode_bytes_map(w: &mut Writer, map: &BTreeMap<Vec<u8>, Vec<u8>>) {
    w.write_u32(map.len() as u32);
    for (k, v) in map {
        w.write_blob(k);
        w.write_blob(v);
    }
}

fn decode_bytes_map(
    r: &mut Reader<'_>,
    field: &'static str,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CryptoError> {
    let count = read_count(r, field)?;
    let mut out = BTreeMap::new();
    let mut prev: Option<Vec<u8>> = None;
    for _ in 0..count {
        let k = r.read_blob(4096, field)?.to_vec();
        if prev.as_ref().is_some_and(|p| p >= &k) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "{field} keys must be strictly ascending"
            )));
        }
        let v = r
            .read_blob(capgate_protocol::MAX_RECORD_BYTES, field)?
            .to_vec();
        prev = Some(k.clone());
        out.insert(k, v);
    }
    Ok(out)
}

fn encode_u64_map(w: &mut Writer, map: &BTreeMap<Vec<u8>, u64>) {
    w.write_u32(map.len() as u32);
    for (k, &v) in map {
        w.write_blob(k);
        w.write_u64(v);
    }
}

fn decode_u64_map(
    r: &mut Reader<'_>,
    field: &'static str,
) -> Result<BTreeMap<Vec<u8>, u64>, CryptoError> {
    let count = read_count(r, field)?;
    let mut out = BTreeMap::new();
    let mut prev: Option<Vec<u8>> = None;
    for _ in 0..count {
        let k = r.read_blob(4096, field)?.to_vec();
        if prev.as_ref().is_some_and(|p| p >= &k) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "{field} keys must be strictly ascending"
            )));
        }
        let v = r.read_u64()?;
        prev = Some(k.clone());
        out.insert(k, v);
    }
    Ok(out)
}

fn encode_bytes_set(w: &mut Writer, set: &BTreeSet<Vec<u8>>) {
    w.write_u32(set.len() as u32);
    for k in set {
        w.write_blob(k);
    }
}

fn decode_bytes_set(
    r: &mut Reader<'_>,
    field: &'static str,
) -> Result<BTreeSet<Vec<u8>>, CryptoError> {
    let count = read_count(r, field)?;
    let mut out = BTreeSet::new();
    let mut prev: Option<Vec<u8>> = None;
    for _ in 0..count {
        let k = r.read_blob(4096, field)?.to_vec();
        if prev.as_ref().is_some_and(|p| p >= &k) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "{field} entries must be strictly ascending"
            )));
        }
        prev = Some(k.clone());
        out.insert(k);
    }
    Ok(out)
}

fn encode_kid_map(w: &mut Writer, map: &BTreeMap<Vec<u8>, [u8; 32]>) {
    w.write_u32(map.len() as u32);
    for (k, kid) in map {
        w.write_blob(k);
        w.write_bytes(kid);
    }
}

fn encode_obs_sessions(w: &mut Writer, map: &BTreeMap<Vec<u8>, SnapshotObservationState>) {
    w.write_u32(map.len() as u32);
    for (k, st) in map {
        w.write_blob(k);
        w.write_u8(*st as u8);
    }
}

fn decode_obs_sessions(
    r: &mut Reader<'_>,
    field: &'static str,
) -> Result<BTreeMap<Vec<u8>, SnapshotObservationState>, CryptoError> {
    let count = read_count(r, field)?;
    let mut out = BTreeMap::new();
    let mut prev: Option<Vec<u8>> = None;
    for _ in 0..count {
        let k = r.read_blob(4096, field)?.to_vec();
        if prev.as_ref().is_some_and(|p| p >= &k) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "{field} keys must be strictly ascending"
            )));
        }
        let raw_st = r.read_u8()?;
        let st = SnapshotObservationState::from_u8(raw_st).ok_or_else(|| {
            CryptoError::LogVerificationFailed(format!(
                "invalid observation session state {raw_st}"
            ))
        })?;
        prev = Some(k.clone());
        out.insert(k, st);
    }
    Ok(out)
}

fn decode_kid_map(
    r: &mut Reader<'_>,
    field: &'static str,
) -> Result<BTreeMap<Vec<u8>, [u8; 32]>, CryptoError> {
    let count = read_count(r, field)?;
    let mut out = BTreeMap::new();
    let mut prev: Option<Vec<u8>> = None;
    for _ in 0..count {
        let k = r.read_blob(4096, field)?.to_vec();
        if prev.as_ref().is_some_and(|p| p >= &k) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "{field} keys must be strictly ascending"
            )));
        }
        let kid = r.read_array::<32>()?;
        prev = Some(k.clone());
        out.insert(k, kid);
    }
    Ok(out)
}

fn encode_quota_pools(w: &mut Writer, pools: &[SnapshotQuotaPool]) {
    w.write_u32(pools.len() as u32);
    for p in pools {
        w.write_blob(&p.tombstone_key);
        for slot in [p.settled, p.reserved, p.released] {
            for v in slot {
                w.write_u64(v);
            }
        }
    }
}

fn decode_quota_pools(r: &mut Reader<'_>) -> Result<Vec<SnapshotQuotaPool>, CryptoError> {
    let count = read_count(r, "snapshot.quota_pools")?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tk = r.read_blob(512, "snapshot.quota_pool.key")?.to_vec();
        let settled = [r.read_u64()?, r.read_u64()?];
        let reserved = [r.read_u64()?, r.read_u64()?];
        let released = [r.read_u64()?, r.read_u64()?];
        out.push(SnapshotQuotaPool::new(tk, settled, reserved, released));
    }
    Ok(out)
}

fn encode_quota_receipts(w: &mut Writer, receipts: &[SnapshotQuotaReceipt]) {
    w.write_u32(receipts.len() as u32);
    for rec in receipts {
        rec.auth_receipt_id.encode(w);
        w.write_u8(rec.entries.len() as u8);
        for (tk, mask) in &rec.entries {
            w.write_blob(tk);
            w.write_u8(*mask);
        }
        w.write_u64(rec.cost[0]);
        w.write_u64(rec.cost[1]);
        w.write_bool(rec.locked);
    }
}

fn decode_quota_receipts(r: &mut Reader<'_>) -> Result<Vec<SnapshotQuotaReceipt>, CryptoError> {
    let count = read_count(r, "snapshot.quota_receipts")?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let auth_receipt_id = ObjectId::decode(r)?;
        let ec = r.read_u8()? as usize;
        if ec > MAX_HOPS {
            return Err(CryptoError::LogVerificationFailed(
                "snapshot quota receipt hop count exceeds MAX_HOPS".into(),
            ));
        }
        let mut entries = Vec::with_capacity(ec);
        for _ in 0..ec {
            let tk = r.read_blob(512, "snapshot.quota_receipt.tk")?.to_vec();
            let mask = r.read_u8()?;
            entries.push((tk, mask));
        }
        let cost = [r.read_u64()?, r.read_u64()?];
        let locked = r.read_bool()?;
        out.push(SnapshotQuotaReceipt::new(
            auth_receipt_id,
            entries,
            cost,
            locked,
        )?);
    }
    Ok(out)
}

fn encode_active_attempts(w: &mut Writer, attempts: &[SnapshotAttempt]) {
    w.write_u32(attempts.len() as u32);
    for a in attempts {
        a.auth_receipt_id.encode(w);
        a.attempt_id.encode(w);
        w.write_u64(a.authorized_at);
        match &a.phase {
            SnapshotAttemptPhase::Pending => w.write_u8(1),
            SnapshotAttemptPhase::Claimed {
                executor,
                started_at,
            } => {
                w.write_u8(2);
                executor.encode(w);
                w.write_u64(*started_at);
            }
            SnapshotAttemptPhase::Unresolved {
                executor,
                started_at,
                outcome,
            } => {
                w.write_u8(3);
                executor.encode(w);
                w.write_u64(*started_at);
                w.write_u8(*outcome as u8);
            }
        }
        w.write_u64(a.reserved_cost[0]);
        w.write_u64(a.reserved_cost[1]);
        w.write_blob(&a.submission_bytes);
        w.write_blob(&a.call_bytes);
    }
}

fn decode_active_attempts(r: &mut Reader<'_>) -> Result<Vec<SnapshotAttempt>, CryptoError> {
    let count = read_count(r, "snapshot.active_attempts")?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let auth_receipt_id = ObjectId::decode(r)?;
        let attempt_id = ObjectId::decode(r)?;
        let authorized_at = r.read_u64()?;
        let phase = decode_attempt_phase(r)?;
        let reserved_cost = [r.read_u64()?, r.read_u64()?];
        let submission_bytes = r
            .read_blob(capgate_protocol::MAX_RECORD_BYTES, "snapshot.attempt.sub")?
            .to_vec();
        let call_bytes = r
            .read_blob(capgate_protocol::MAX_CALL_BYTES, "snapshot.attempt.call")?
            .to_vec();
        out.push(SnapshotAttempt::new(SnapshotAttemptFields {
            auth_receipt_id,
            attempt_id,
            authorized_at,
            phase,
            reserved_cost,
            submission_bytes,
            call_bytes,
        })?);
    }
    Ok(out)
}

fn decode_attempt_phase(r: &mut Reader<'_>) -> Result<SnapshotAttemptPhase, CryptoError> {
    let phase_tag = r.read_u8()?;
    match phase_tag {
        1 => Ok(SnapshotAttemptPhase::Pending),
        2 => Ok(SnapshotAttemptPhase::Claimed {
            executor: CanonicalName::decode(r)?,
            started_at: r.read_u64()?,
        }),
        3 => {
            let executor = CanonicalName::decode(r)?;
            let started_at = r.read_u64()?;
            let raw_out = r.read_u8()?;
            let outcome = ExecOutcome::from_u8(raw_out).ok_or(CryptoError::Protocol(
                ProtocolError::InvalidEnum {
                    field: "snapshot.attempt.outcome",
                    value: raw_out,
                },
            ))?;
            Ok(SnapshotAttemptPhase::Unresolved {
                executor,
                started_at,
                outcome,
            })
        }
        _ => Err(CryptoError::Protocol(ProtocolError::InvalidEnum {
            field: "snapshot.attempt.phase",
            value: phase_tag,
        })),
    }
}

fn validate_snapshot_attempts_and_quotas(
    checkpoint_recorded_at: u64,
    attempts: &[SnapshotAttempt],
    quota_receipts: &[SnapshotQuotaReceipt],
) -> Result<(), CryptoError> {
    let mut attempt_by_id = BTreeMap::new();
    for a in attempts {
        if a.authorized_at > checkpoint_recorded_at {
            return Err(CryptoError::LogVerificationFailed(
                "snapshot attempt authorized_at exceeds checkpoint_recorded_at".into(),
            ));
        }
        attempt_by_id.insert(a.auth_receipt_id, a);
    }
    let mut seen_quota_ids = BTreeSet::new();
    for qr in quota_receipts {
        let Some(att) = attempt_by_id.get(&qr.auth_receipt_id) else {
            return Err(CryptoError::LogVerificationFailed(
                "snapshot quota_receipt references unknown active attempt".into(),
            ));
        };
        let expect_locked = matches!(att.phase, SnapshotAttemptPhase::Unresolved { .. });
        if qr.cost != att.reserved_cost || qr.locked != expect_locked {
            return Err(CryptoError::LogVerificationFailed(
                "snapshot quota_receipt disagrees with active attempt cost or phase".into(),
            ));
        }
        seen_quota_ids.insert(qr.auth_receipt_id);
    }
    for a in attempts {
        if a.reserved_cost != [0; MAX_QUOTA_SLOTS] && !seen_quota_ids.contains(&a.auth_receipt_id) {
            return Err(CryptoError::LogVerificationFailed(
                "snapshot active attempt with nonzero reserved_cost missing quota_receipt".into(),
            ));
        }
    }
    Ok(())
}
