//! Schema 3 observation policy configuration and batched observation log records (`Spec 0038 §3.2–3.3`).
//!
//! Domain-blind by design (`Spec 0000 §5`): core contracts speak only of observations,
//! namespace IDs, and operation bitmasks—never files or searches.

use crate::{
    BackendId, Deployment, ExecOutcome, FILESYSTEM_OBSERVABLE_MASK, MAX_CALL_BYTES,
    MAX_CHAIN_BYTES, MAX_OBSERVABLE_ENTRIES, MAX_RECORD_BYTES, NAMESPACE_FILESYSTEM, ObjectId,
    PROTOCOL_VERSION, ProtocolError, Reader, RecordCommon, TypedToolCall, Writer,
};

/// Observation batch flag: session opened a fast observation log (`Spec 0038 §3.3`).
pub const OBSERVATION_FLAG_OPENED: u8 = 1;
/// Observation batch flag: session closed its observation log (`Spec 0038 §3.3`).
pub const OBSERVATION_FLAG_CLOSED: u8 = 2;
/// Observation batch flag: gateway-only recovery record after an unclean stop (`Spec 0038 §3.3`).
pub const OBSERVATION_FLAG_RECOVERED: u8 = 4;
/// Union of all defined observation batch flags.
pub const OBSERVATION_FLAGS_KNOWN: u8 =
    OBSERVATION_FLAG_OPENED | OBSERVATION_FLAG_CLOSED | OBSERVATION_FLAG_RECOVERED;

const OBSERVATION_REQUEST_TAG: u8 = 1;
const OBSERVATION_RESULT_TAG: u8 = 2;
const OBSERVATION_WITHHELD_TAG: u8 = 0;

/// Policy-pinned release rule governing whether observation bytes wait for durable batch save
/// (`Spec 0038 §3.2, §3.4`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObservationRelease {
    /// Save the signed single-entry observation record before releasing any bytes (`1`).
    Strict = 1,
    /// Append to the pending journal before releasing bytes and sign/save in batches (`2`).
    Fast = 2,
}

impl ObservationRelease {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Strict),
            2 => Some(Self::Fast),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Fast => "fast",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "strict" => Some(Self::Strict),
            "fast" => Some(Self::Fast),
            _ => None,
        }
    }
}

/// Validated `(namespace_id, op_mask)` entry permitted to use observation records (`Spec 0038 §3.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservableEntry {
    namespace_id: u16,
    op_mask: u64,
}

impl ObservableEntry {
    /// Construct a validated observable namespace/operation mask entry.
    ///
    /// Rejects zero masks and, for the built-in filesystem namespace (`namespace_id = 1`),
    /// rejects any bit outside `ReadFile | ListDirectory` (`0x03`).
    pub fn new(namespace_id: u16, op_mask: u64) -> Result<Self, ProtocolError> {
        if namespace_id == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "observable namespace_id must be non-zero",
            ));
        }
        if op_mask == 0 {
            return Err(ProtocolError::InvalidMask);
        }
        if namespace_id == NAMESPACE_FILESYSTEM && (op_mask & !FILESYSTEM_OBSERVABLE_MASK) != 0 {
            return Err(ProtocolError::InvalidPolicy(
                "filesystem observable mask permits only read_file and list_directory",
            ));
        }
        Ok(Self {
            namespace_id,
            op_mask,
        })
    }

    pub const fn namespace_id(self) -> u16 {
        self.namespace_id
    }

    pub const fn op_mask(self) -> u64 {
        self.op_mask
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let namespace_id = r.read_u16()?;
        let op_mask = r.read_u64()?;
        Self::new(namespace_id, op_mask)
    }

    pub fn encode(self, w: &mut Writer) {
        w.write_u16(self.namespace_id);
        w.write_u64(self.op_mask);
    }
}

/// Policy schema 3 observation configuration (`observation_release` + sorted unique `observable` table).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationPolicy {
    release: ObservationRelease,
    observable: Vec<ObservableEntry>,
}

impl ObservationPolicy {
    pub fn new(
        release: ObservationRelease,
        observable: Vec<ObservableEntry>,
    ) -> Result<Self, ProtocolError> {
        if observable.len() > MAX_OBSERVABLE_ENTRIES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "policy.observable",
                len: observable.len(),
            });
        }
        let mut prev_ns: Option<u16> = None;
        for entry in &observable {
            if let Some(prev) = prev_ns
                && entry.namespace_id <= prev
            {
                return Err(ProtocolError::InvalidPolicy(
                    "observable entries must be sorted and unique by namespace_id",
                ));
            }
            prev_ns = Some(entry.namespace_id);
        }
        Ok(Self {
            release,
            observable,
        })
    }

    /// Standard filesystem observation policy permitting `ReadFile | ListDirectory`.
    pub fn default_filesystem(release: ObservationRelease) -> Self {
        Self {
            release,
            observable: vec![ObservableEntry {
                namespace_id: NAMESPACE_FILESYSTEM,
                op_mask: FILESYSTEM_OBSERVABLE_MASK,
            }],
        }
    }

    pub const fn release(&self) -> ObservationRelease {
        self.release
    }

    pub fn observable(&self) -> &[ObservableEntry] {
        &self.observable
    }

    /// Returns `true` iff `(namespace_id, requested_caps)` is nonzero and fully covered by `observable`.
    pub fn covers(&self, namespace_id: u16, requested_caps: u64) -> bool {
        if requested_caps == 0 {
            return false;
        }
        self.observable
            .iter()
            .find(|e| e.namespace_id == namespace_id)
            .is_some_and(|e| (requested_caps & !e.op_mask) == 0)
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let rel_raw = r.read_u8()?;
        let release = ObservationRelease::from_u8(rel_raw).ok_or(ProtocolError::InvalidEnum {
            field: "policy.observation_release",
            value: rel_raw,
        })?;
        let count = r.read_u8()? as usize;
        if count > MAX_OBSERVABLE_ENTRIES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "policy.observable",
                len: count,
            });
        }
        let mut observable = Vec::with_capacity(count);
        for _ in 0..count {
            observable.push(ObservableEntry::decode(r)?);
        }
        Self::new(release, observable)
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u8(self.release as u8);
        w.write_u8(self.observable.len() as u8);
        for entry in &self.observable {
            entry.encode(w);
        }
    }
}

/// Canonical salted observation request opening:
/// `Request = 1:u8 | salt:b32 | issued_at:time | call:blob(Call)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationRequest {
    salt: [u8; 32],
    issued_at: u64,
    call: TypedToolCall,
    call_bytes: Vec<u8>,
}

impl ObservationRequest {
    pub fn new(salt: [u8; 32], issued_at: u64, call: TypedToolCall) -> Result<Self, ProtocolError> {
        if salt == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        let call_bytes = call.to_bytes();
        if call_bytes.len() > MAX_CALL_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observation.request.call",
                len: call_bytes.len(),
            });
        }
        Ok(Self {
            salt,
            issued_at,
            call,
            call_bytes,
        })
    }

    pub const fn salt(&self) -> &[u8; 32] {
        &self.salt
    }

    pub const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    pub const fn call(&self) -> &TypedToolCall {
        &self.call
    }

    pub fn call_bytes(&self) -> &[u8] {
        &self.call_bytes
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u8(OBSERVATION_REQUEST_TAG);
        w.write_bytes(&self.salt);
        w.write_u64(self.issued_at);
        w.write_blob(&self.call_bytes);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(1 + 32 + 8 + 4 + self.call_bytes.len());
        self.encode(&mut w);
        w.into_bytes()
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let tag = r.read_u8()?;
        if tag != OBSERVATION_REQUEST_TAG {
            return Err(ProtocolError::InvalidEnum {
                field: "observation.request.tag",
                value: tag,
            });
        }
        Self::decode_after_tag(r)
    }

    fn decode_after_tag(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let salt = r.read_array::<32>()?;
        let issued_at = r.read_u64()?;
        let raw_call = r.read_blob(MAX_CALL_BYTES, "observation.request.call")?;
        let call = TypedToolCall::decode_exact(raw_call)?;
        if salt == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        Ok(Self {
            salt,
            issued_at,
            call,
            call_bytes: raw_call.to_vec(),
        })
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let req = Self::decode(&mut r)?;
        r.finish()?;
        Ok(req)
    }
}

/// Canonical salted observation result opening:
/// `Result = 2:u8 | salt:b32 | decided_at:time | outcome:u8 | output_digest:b64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationResult {
    salt: [u8; 32],
    decided_at: u64,
    outcome: ExecOutcome,
    output_digest: [u8; 64],
}

impl ObservationResult {
    pub const WIRE_BYTES: usize = 1 + 32 + 8 + 1 + 64;

    pub fn new(
        salt: [u8; 32],
        decided_at: u64,
        outcome: ExecOutcome,
        output_digest: [u8; 64],
    ) -> Result<Self, ProtocolError> {
        if salt == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        if !matches!(outcome, ExecOutcome::Succeeded | ExecOutcome::Failed) {
            return Err(ProtocolError::InvalidPolicy(
                "observation result outcome must be Succeeded or Failed",
            ));
        }
        if outcome == ExecOutcome::Failed && output_digest != [0u8; 64] {
            return Err(ProtocolError::NonZeroReserved);
        }
        Ok(Self {
            salt,
            decided_at,
            outcome,
            output_digest,
        })
    }

    pub const fn salt(&self) -> &[u8; 32] {
        &self.salt
    }

    pub const fn decided_at(&self) -> u64 {
        self.decided_at
    }

    pub const fn outcome(&self) -> ExecOutcome {
        self.outcome
    }

    pub const fn output_digest(&self) -> &[u8; 64] {
        &self.output_digest
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u8(OBSERVATION_RESULT_TAG);
        w.write_bytes(&self.salt);
        w.write_u64(self.decided_at);
        w.write_u8(self.outcome as u8);
        w.write_bytes(&self.output_digest);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(Self::WIRE_BYTES);
        self.encode(&mut w);
        w.into_bytes()
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let tag = r.read_u8()?;
        if tag != OBSERVATION_RESULT_TAG {
            return Err(ProtocolError::InvalidEnum {
                field: "observation.result.tag",
                value: tag,
            });
        }
        let salt = r.read_array::<32>()?;
        let decided_at = r.read_u64()?;
        let out_raw = r.read_u8()?;
        let outcome = ExecOutcome::from_u8(out_raw).ok_or(ProtocolError::InvalidEnum {
            field: "observation.result.outcome",
            value: out_raw,
        })?;
        let output_digest = r.read_array::<64>()?;
        Self::new(salt, decided_at, outcome, output_digest)
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let res = Self::decode(&mut r)?;
        r.finish()?;
        Ok(res)
    }
}

/// One readable `(Request, Result)` pair inside `Observations` `openings`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationOpening {
    request: ObservationRequest,
    result: ObservationResult,
}

impl ObservationOpening {
    pub const fn new(request: ObservationRequest, result: ObservationResult) -> Self {
        Self { request, result }
    }

    pub const fn request(&self) -> &ObservationRequest {
        &self.request
    }

    pub const fn result(&self) -> &ObservationResult {
        &self.result
    }

    pub fn encode(&self, w: &mut Writer) {
        self.request.encode(w);
        self.result.encode(w);
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self, ProtocolError> {
        let request = ObservationRequest::decode(r)?;
        let result = ObservationResult::decode(r)?;
        Ok(Self { request, result })
    }
}

/// One opening slot inside a Spec 0027 redacted `Observations` record (`0:u8` when withheld).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedactedObservationSlot {
    Disclosed(Box<ObservationOpening>),
    Withheld,
}

/// Encode unredacted `openings = (Request | Result) * count`.
pub fn encode_observation_openings(openings: &[ObservationOpening]) -> Vec<u8> {
    let mut w = Writer::new();
    for entry in openings {
        entry.encode(&mut w);
    }
    w.into_bytes()
}

/// Decode unredacted `openings` requiring all `count` openings to be present (ordinary verification).
pub fn decode_observation_openings(
    bytes: &[u8],
    count: usize,
) -> Result<Vec<ObservationOpening>, ProtocolError> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        out.push(ObservationOpening::decode(&mut r)?);
    }
    r.finish()?;
    Ok(out)
}

/// Encode redacted `openings`, writing `0:u8` for each withheld entry so zero sensitive bytes remain.
pub fn encode_redacted_observation_openings(slots: &[RedactedObservationSlot]) -> Vec<u8> {
    let mut w = Writer::new();
    for slot in slots {
        match slot {
            RedactedObservationSlot::Disclosed(entry) => entry.encode(&mut w),
            RedactedObservationSlot::Withheld => w.write_u8(OBSERVATION_WITHHELD_TAG),
        }
    }
    w.into_bytes()
}

/// Decode `openings` for Spec 0027 redacted verification, distinguishing disclosed entries from `0:u8` withheld markers.
pub fn decode_redacted_observation_openings(
    bytes: &[u8],
    count: usize,
) -> Result<Vec<RedactedObservationSlot>, ProtocolError> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let tag = r.read_u8()?;
        match tag {
            OBSERVATION_WITHHELD_TAG => out.push(RedactedObservationSlot::Withheld),
            OBSERVATION_REQUEST_TAG => {
                let request = ObservationRequest::decode_after_tag(&mut r)?;
                let result = ObservationResult::decode(&mut r)?;
                out.push(RedactedObservationSlot::Disclosed(Box::new(
                    ObservationOpening { request, result },
                )));
            }
            other => {
                return Err(ProtocolError::InvalidEnum {
                    field: "observation.opening.tag",
                    value: other,
                });
            }
        }
    }
    r.finish()?;
    Ok(out)
}

/// Parameters for constructing a validated [`ObservationBatch`].
#[derive(Debug, Clone)]
pub struct ObservationBatchParams {
    pub deployment: Deployment,
    pub policy_digest: [u8; 64],
    pub chain_digest: [u8; 64],
    pub leaf_kid: [u8; 32],
    pub batch_id: ObjectId,
    pub first_seq: u64,
    pub flags: u8,
    pub request_digests: Vec<[u8; 64]>,
}

/// Leaf-signed observation batch header (`DomainId::ObservationPoP = 22`, `Spec 0038 §3.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationBatch {
    deployment: Deployment,
    policy_digest: [u8; 64],
    chain_digest: [u8; 64],
    leaf_kid: [u8; 32],
    batch_id: ObjectId,
    first_seq: u64,
    flags: u8,
    request_digests: Vec<[u8; 64]>,
}

impl ObservationBatch {
    pub fn new(params: ObservationBatchParams) -> Result<Self, ProtocolError> {
        if (params.flags & !OBSERVATION_FLAGS_KNOWN) != 0 {
            return Err(ProtocolError::NonZeroReserved);
        }
        if params.leaf_kid == [0u8; 32] {
            return Err(ProtocolError::ZeroId);
        }
        if params.first_seq == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "observation batch first_seq must be >= 1",
            ));
        }
        let count = params.request_digests.len();
        if count > usize::from(u16::MAX) {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observation.batch.count",
                len: count,
            });
        }
        if count == 0 && params.flags == 0 {
            return Err(ProtocolError::InvalidPolicy(
                "empty observation batch requires opened, closed, or recovered flag",
            ));
        }
        if count > 0 && params.first_seq.checked_add((count - 1) as u64).is_none() {
            return Err(ProtocolError::LengthOverflow);
        }
        Ok(Self {
            deployment: params.deployment,
            policy_digest: params.policy_digest,
            chain_digest: params.chain_digest,
            leaf_kid: params.leaf_kid,
            batch_id: params.batch_id,
            first_seq: params.first_seq,
            flags: params.flags,
            request_digests: params.request_digests,
        })
    }

    pub const fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub const fn policy_digest(&self) -> &[u8; 64] {
        &self.policy_digest
    }
    pub const fn chain_digest(&self) -> &[u8; 64] {
        &self.chain_digest
    }
    pub const fn leaf_kid(&self) -> &[u8; 32] {
        &self.leaf_kid
    }
    pub const fn batch_id(&self) -> ObjectId {
        self.batch_id
    }
    pub const fn first_seq(&self) -> u64 {
        self.first_seq
    }
    pub const fn flags(&self) -> u8 {
        self.flags
    }
    pub const fn is_opened(&self) -> bool {
        (self.flags & OBSERVATION_FLAG_OPENED) != 0
    }
    pub const fn is_closed(&self) -> bool {
        (self.flags & OBSERVATION_FLAG_CLOSED) != 0
    }
    pub const fn is_recovered(&self) -> bool {
        (self.flags & OBSERVATION_FLAG_RECOVERED) != 0
    }
    pub fn count(&self) -> usize {
        self.request_digests.len()
    }
    pub fn request_digests(&self) -> &[[u8; 64]] {
        &self.request_digests
    }

    pub fn encode(&self, w: &mut Writer) {
        w.write_u16(PROTOCOL_VERSION);
        self.deployment.encode(w);
        w.write_bytes(&self.policy_digest);
        w.write_bytes(&self.chain_digest);
        w.write_bytes(&self.leaf_kid);
        self.batch_id.encode(w);
        w.write_u64(self.first_seq);
        w.write_u8(self.flags);
        w.write_u16(self.request_digests.len() as u16);
        for d in &self.request_digests {
            w.write_bytes(d);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(256 + self.request_digests.len() * 64);
        self.encode(&mut w);
        w.into_bytes()
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        r.read_version()?;
        let deployment = Deployment::decode(&mut r)?;
        let policy_digest = r.read_array::<64>()?;
        let chain_digest = r.read_array::<64>()?;
        let leaf_kid = r.read_array::<32>()?;
        let batch_id = ObjectId::decode(&mut r)?;
        let first_seq = r.read_u64()?;
        let flags = r.read_u8()?;
        let count = r.read_u16()? as usize;
        if count.saturating_mul(64) > MAX_RECORD_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observation.batch.count",
                len: count,
            });
        }
        let mut request_digests = Vec::with_capacity(count);
        for _ in 0..count {
            request_digests.push(r.read_array::<64>()?);
        }
        r.finish()?;
        Self::new(ObservationBatchParams {
            deployment,
            policy_digest,
            chain_digest,
            leaf_kid,
            batch_id,
            first_seq,
            flags,
            request_digests,
        })
    }
}

/// Parameters for constructing a validated [`ObservationsRecordBody`].
#[derive(Debug, Clone)]
pub struct ObservationsRecordParams {
    pub common: RecordCommon,
    pub chain_bytes: Vec<u8>,
    pub batch_bytes: Vec<u8>,
    pub leaf_signature: Vec<u8>,
    pub result_digests: Vec<[u8; 64]>,
    pub backend: BackendId,
}

/// Gateway-signed observation log record body (`DomainId::Observations = 21`, `Spec 0038 §3.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationsRecordBody {
    common: RecordCommon,
    chain_bytes: Vec<u8>,
    batch_bytes: Vec<u8>,
    batch: ObservationBatch,
    leaf_signature: Vec<u8>,
    result_digests: Vec<[u8; 64]>,
    backend: BackendId,
}

impl ObservationsRecordBody {
    pub fn new(params: ObservationsRecordParams) -> Result<Self, ProtocolError> {
        if params.chain_bytes.len() > MAX_CHAIN_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observations.chain",
                len: params.chain_bytes.len(),
            });
        }
        if params.batch_bytes.len() > MAX_RECORD_BYTES {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observations.batch",
                len: params.batch_bytes.len(),
            });
        }
        let _ = crate::DelegationChain::decode_exact(&params.chain_bytes)?;
        let batch = ObservationBatch::decode_exact(&params.batch_bytes)?;
        if batch.deployment() != &params.common.deployment {
            return Err(ProtocolError::InvalidPolicy(
                "observation batch deployment disagrees with record header",
            ));
        }
        if batch.policy_digest() != &params.common.policy_digest {
            return Err(ProtocolError::InvalidPolicy(
                "observation batch policy_digest disagrees with record header",
            ));
        }
        if params.result_digests.len() != batch.count() {
            return Err(ProtocolError::LengthOutOfBounds {
                field: "observations.result_digests",
                len: params.result_digests.len(),
            });
        }
        if batch.is_recovered() {
            if !params.leaf_signature.is_empty() {
                return Err(ProtocolError::InvalidPolicy(
                    "recovered observation batch must have an empty leaf_signature",
                ));
            }
        } else if params.leaf_signature.is_empty() {
            return Err(ProtocolError::InvalidPolicy(
                "non-recovered observation batch requires a leaf_signature",
            ));
        }
        Ok(Self {
            common: params.common,
            chain_bytes: params.chain_bytes,
            batch_bytes: params.batch_bytes,
            batch,
            leaf_signature: params.leaf_signature,
            result_digests: params.result_digests,
            backend: params.backend,
        })
    }

    pub const fn common(&self) -> &RecordCommon {
        &self.common
    }
    pub fn chain_bytes(&self) -> &[u8] {
        &self.chain_bytes
    }
    pub fn batch_bytes(&self) -> &[u8] {
        &self.batch_bytes
    }
    pub const fn batch(&self) -> &ObservationBatch {
        &self.batch
    }
    pub fn leaf_signature(&self) -> &[u8] {
        &self.leaf_signature
    }
    pub fn result_digests(&self) -> &[[u8; 64]] {
        &self.result_digests
    }
    pub const fn backend(&self) -> BackendId {
        self.backend
    }

    pub fn encode(&self, w: &mut Writer) {
        self.common.encode(w);
        w.write_blob(&self.chain_bytes);
        w.write_blob(&self.batch_bytes);
        w.write_blob(&self.leaf_signature);
        for d in &self.result_digests {
            w.write_bytes(d);
        }
        w.write_u8(self.backend as u8);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(
            256 + self.chain_bytes.len()
                + self.batch_bytes.len()
                + self.leaf_signature.len()
                + self.result_digests.len() * 64,
        );
        self.encode(&mut w);
        w.into_bytes()
    }

    pub fn decode_exact(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(bytes);
        let common = RecordCommon::decode(&mut r)?;
        let chain_bytes = r.read_blob(MAX_CHAIN_BYTES, "observations.chain")?.to_vec();
        let batch_bytes = r
            .read_blob(MAX_RECORD_BYTES, "observations.batch")?
            .to_vec();
        let batch = ObservationBatch::decode_exact(&batch_bytes)?;
        let leaf_signature = r
            .read_blob(MAX_RECORD_BYTES, "observations.leaf_signature")?
            .to_vec();
        let count = batch.count();
        let mut result_digests = Vec::with_capacity(count);
        for _ in 0..count {
            result_digests.push(r.read_array::<64>()?);
        }
        let backend_raw = r.read_u8()?;
        let backend = BackendId::from_u8(backend_raw).ok_or(ProtocolError::InvalidEnum {
            field: "observations.backend",
            value: backend_raw,
        })?;
        r.finish()?;
        Self::new(ObservationsRecordParams {
            common,
            chain_bytes,
            batch_bytes,
            leaf_signature,
            result_digests,
            backend,
        })
    }
}
