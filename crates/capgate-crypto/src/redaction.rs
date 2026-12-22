//! Zero-I/O cryptographic omission manifests and canonical redacted JSONL record stubs
//! (`Spec 0027 §3.1`, `Spec 0010 §5`).
//!
//! Pure deterministic parsing and serialization with zero filesystem or `serde` dependencies so
//! native CLI, Rust SDK, enterprise compliance redactors (`EE Spec 0006`), and zero-import
//! WebAssembly (`Spec 0030`) share a single verification owner.

use crate::{AuditVerificationReport, CryptoError, raw_sha512};
use capgate_protocol::{
    BackendId, CanonicalName, DecisionKind, Deployment, HOST_FLAGS_ENFORCED_ALL, MAX_HOPS,
    MAX_QUOTA_SLOTS, MAX_RECORD_BYTES, ObjectId, ReasonCode, parse_lower_hex, to_hex,
};
use std::collections::BTreeSet;

/// Structured report returned by [`crate::verify_redacted_log_from_genesis`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedVerificationReport {
    pub report: AuditVerificationReport,
    pub derived_redacted_report: bool,
    pub disclosed_actions_replayed: u64,
    pub withheld_actions_commitment_checked: u64,
    pub withheld_outputs_count: u64,
    pub withheld_verifications: Vec<String>,
    pub manifest_sha512: [u8; 64],
}

pub const OMISSION_MANIFEST_VERSION: u16 = 1;
const MAX_MANIFEST_BYTES: usize = 32 * 1024 * 1024;
const MAX_JSONL_LINE_BYTES: usize = MAX_RECORD_BYTES * 2 + 64;
const MAX_OMISSION_REASON_BYTES: usize = 256;

/// Category of evidence withheld from a [`RedactedAuditBundle`](OmissionManifest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OmissionKind {
    ActionSubmission,
    OutputBytes,
    ObservationOpening,
}

impl OmissionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActionSubmission => "action_submission",
            Self::OutputBytes => "output_bytes",
            Self::ObservationOpening => "observation_opening",
        }
    }

    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        match s {
            "action_submission" => Ok(Self::ActionSubmission),
            "output_bytes" => Ok(Self::OutputBytes),
            "observation_opening" => Ok(Self::ObservationOpening),
            _ => Err(CryptoError::LogVerificationFailed(format!(
                "unknown omission kind '{s}'"
            ))),
        }
    }
}

/// Non-leaking metered hop reservation metadata carried on a withheld `Allow` action so
/// subsequent disclosed actions and verbatim `Exec`/`Reconcile` rows maintain exact quota state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmissionQuotaReservation {
    tombstone_key_bytes: Vec<u8>,
    slot_mask: u8,
    cost: [u64; MAX_QUOTA_SLOTS],
}

impl OmissionQuotaReservation {
    pub fn new(
        tombstone_key_bytes: Vec<u8>,
        slot_mask: u8,
        cost: [u64; MAX_QUOTA_SLOTS],
    ) -> Result<Self, CryptoError> {
        if tombstone_key_bytes.is_empty() || tombstone_key_bytes.len() > 512 {
            return Err(CryptoError::LogVerificationFailed(
                "invalid omission quota tombstone_key length".into(),
            ));
        }
        if slot_mask == 0 || (slot_mask & !0x03) != 0 {
            return Err(CryptoError::LogVerificationFailed(
                "invalid omission quota slot_mask".into(),
            ));
        }
        Ok(Self {
            tombstone_key_bytes,
            slot_mask,
            cost,
        })
    }

    pub fn tombstone_key_bytes(&self) -> &[u8] {
        &self.tombstone_key_bytes
    }
    pub const fn slot_mask(&self) -> u8 {
        self.slot_mask
    }
    pub const fn cost(&self) -> [u64; MAX_QUOTA_SLOTS] {
        self.cost
    }
}

/// Construction fields for a validated [`OmissionEntry`].
pub struct OmissionEntryFields {
    pub log_index: u64,
    pub record_hash: [u8; 64],
    pub receipt_id: ObjectId,
    pub kind: OmissionKind,
    pub action_digest: [u8; 64],
    pub chain_digest: [u8; 64],
    pub omitted_byte_len: u64,
    pub reason: String,
    pub decision: DecisionKind,
    pub reason_code: ReasonCode,
    pub backend: BackendId,
    pub host_flags: u8,
    pub stream_key_bytes: Option<Vec<u8>>,
    pub stream_seq_after: Option<u64>,
    pub reserved_quotas: Vec<OmissionQuotaReservation>,
    pub omitted_positions: Vec<u16>,
}

/// Single digest-pinned entry in [`OmissionManifest`]. Never permits withholding revocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmissionEntry {
    log_index: u64,
    record_hash: [u8; 64],
    receipt_id: ObjectId,
    kind: OmissionKind,
    action_digest: [u8; 64],
    chain_digest: [u8; 64],
    omitted_byte_len: u64,
    reason: String,
    decision: DecisionKind,
    reason_code: ReasonCode,
    backend: BackendId,
    host_flags: u8,
    stream_key_bytes: Option<Vec<u8>>,
    stream_seq_after: Option<u64>,
    reserved_quotas: Vec<OmissionQuotaReservation>,
    omitted_positions: Vec<u16>,
}

impl OmissionEntry {
    pub fn new(fields: OmissionEntryFields) -> Result<Self, CryptoError> {
        if fields.log_index == 0 {
            return Err(CryptoError::LogVerificationFailed(
                "omission log_index must be >= 1".into(),
            ));
        }
        if fields.decision == DecisionKind::RevokedAck {
            return Err(CryptoError::LogVerificationFailed(
                "withholding Revoke records is forbidden".into(),
            ));
        }
        if fields.reason.is_empty()
            || fields.reason.len() > MAX_OMISSION_REASON_BYTES
            || fields.reason.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(CryptoError::LogVerificationFailed(
                "omission reason must be non-empty printable UTF-8".into(),
            ));
        }
        validate_omission_backend_and_state(&fields)?;
        Ok(Self {
            log_index: fields.log_index,
            record_hash: fields.record_hash,
            receipt_id: fields.receipt_id,
            kind: fields.kind,
            action_digest: fields.action_digest,
            chain_digest: fields.chain_digest,
            omitted_byte_len: fields.omitted_byte_len,
            reason: fields.reason,
            decision: fields.decision,
            reason_code: fields.reason_code,
            backend: fields.backend,
            host_flags: fields.host_flags,
            stream_key_bytes: fields.stream_key_bytes,
            stream_seq_after: fields.stream_seq_after,
            reserved_quotas: fields.reserved_quotas,
            omitted_positions: fields.omitted_positions,
        })
    }

    pub const fn log_index(&self) -> u64 {
        self.log_index
    }
    pub const fn record_hash(&self) -> &[u8; 64] {
        &self.record_hash
    }
    pub const fn receipt_id(&self) -> ObjectId {
        self.receipt_id
    }
    pub const fn kind(&self) -> OmissionKind {
        self.kind
    }
    pub const fn action_digest(&self) -> &[u8; 64] {
        &self.action_digest
    }
    pub const fn chain_digest(&self) -> &[u8; 64] {
        &self.chain_digest
    }
    pub const fn omitted_byte_len(&self) -> u64 {
        self.omitted_byte_len
    }
    pub fn reason(&self) -> &str {
        &self.reason
    }
    pub const fn decision(&self) -> DecisionKind {
        self.decision
    }
    pub const fn reason_code(&self) -> ReasonCode {
        self.reason_code
    }
    pub const fn backend(&self) -> BackendId {
        self.backend
    }
    pub const fn host_flags(&self) -> u8 {
        self.host_flags
    }
    pub fn stream_key_bytes(&self) -> Option<&[u8]> {
        self.stream_key_bytes.as_deref()
    }
    pub const fn stream_seq_after(&self) -> Option<u64> {
        self.stream_seq_after
    }
    pub fn reserved_quotas(&self) -> &[OmissionQuotaReservation] {
        &self.reserved_quotas
    }
    pub fn omitted_positions(&self) -> &[u16] {
        &self.omitted_positions
    }
}

fn validate_omission_backend_and_state(fields: &OmissionEntryFields) -> Result<(), CryptoError> {
    validate_omission_positions(fields.kind, &fields.omitted_positions)?;
    match fields.backend {
        BackendId::VerifiedRattleElf if fields.host_flags != HOST_FLAGS_ENFORCED_ALL => {
            return Err(CryptoError::LogVerificationFailed(
                "withheld VerifiedRattleElf entry missing host_flags 0x07".into(),
            ));
        }
        BackendId::ReferenceRust if fields.host_flags != 0 => {
            return Err(CryptoError::LogVerificationFailed(
                "withheld ReferenceRust entry must have host_flags == 0".into(),
            ));
        }
        _ => {}
    }
    if fields.kind == OmissionKind::ActionSubmission && fields.decision == DecisionKind::Allow {
        let valid_stream = fields
            .stream_key_bytes
            .as_ref()
            .is_some_and(|k| !k.is_empty() && k.len() <= 512)
            && fields.stream_seq_after.is_some_and(|s| s >= 1);
        if !valid_stream {
            return Err(CryptoError::LogVerificationFailed(
                "withheld Allow action requires stream_key_bytes and stream_seq_after >= 1".into(),
            ));
        }
        if fields.reserved_quotas.len() > MAX_HOPS {
            return Err(CryptoError::LogVerificationFailed(
                "withheld Allow reserved_quotas exceeds MAX_HOPS".into(),
            ));
        }
        let mut seen = BTreeSet::new();
        for rq in &fields.reserved_quotas {
            if !seen.insert(rq.tombstone_key_bytes.as_slice()) {
                return Err(CryptoError::LogVerificationFailed(
                    "duplicate tombstone_key_hex in omission reserved_quotas".into(),
                ));
            }
        }
        return Ok(());
    }
    if fields.stream_key_bytes.is_some()
        || fields.stream_seq_after.is_some()
        || !fields.reserved_quotas.is_empty()
    {
        return Err(CryptoError::LogVerificationFailed(
            "stream/quota fields are only permitted on withheld ActionSubmission Allow entries"
                .into(),
        ));
    }
    Ok(())
}

fn validate_omission_positions(kind: OmissionKind, positions: &[u16]) -> Result<(), CryptoError> {
    if kind != OmissionKind::ObservationOpening {
        if !positions.is_empty() {
            return Err(CryptoError::LogVerificationFailed(
                "omitted_positions is permitted only on observation_opening omissions".into(),
            ));
        }
        return Ok(());
    }
    if positions.is_empty() {
        return Err(CryptoError::LogVerificationFailed(
            "observation_opening omission requires non-empty omitted_positions".into(),
        ));
    }
    if positions.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(CryptoError::LogVerificationFailed(
            "observation_opening omitted_positions must be strictly sorted and unique".into(),
        ));
    }
    Ok(())
}

/// Complete omission manifest (`omission-manifest.json`, `version = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmissionManifest {
    version: u16,
    deployment: Deployment,
    source_head_index: u64,
    source_head_record_hash: [u8; 64],
    verifier_version: String,
    omissions: Vec<OmissionEntry>,
    manifest_sha512: [u8; 64],
}

impl OmissionManifest {
    pub fn new(
        deployment: Deployment,
        source_head_index: u64,
        source_head_record_hash: [u8; 64],
        verifier_version: String,
        mut omissions: Vec<OmissionEntry>,
    ) -> Result<Self, CryptoError> {
        if source_head_index == 0 {
            return Err(CryptoError::LogVerificationFailed(
                "omission manifest source_head_index must be >= 1".into(),
            ));
        }
        if verifier_version.is_empty() || verifier_version.len() > 128 {
            return Err(CryptoError::LogVerificationFailed(
                "omission manifest verifier_version must be non-empty".into(),
            ));
        }
        omissions.sort_by_key(|e| (e.log_index, e.kind));
        for pair in omissions.windows(2) {
            if (pair[0].log_index, pair[0].kind) == (pair[1].log_index, pair[1].kind) {
                return Err(CryptoError::LogVerificationFailed(
                    "duplicate (log_index, kind) entry in omission manifest".into(),
                ));
            }
        }
        for e in &omissions {
            if e.log_index > source_head_index {
                return Err(CryptoError::LogVerificationFailed(
                    "omission entry log_index exceeds source_head_index".into(),
                ));
            }
        }
        let body = format_manifest_body_json(
            OMISSION_MANIFEST_VERSION,
            &deployment,
            source_head_index,
            &source_head_record_hash,
            &verifier_version,
            &omissions,
        );
        let manifest_sha512 = raw_sha512(body.as_bytes());
        Ok(Self {
            version: OMISSION_MANIFEST_VERSION,
            deployment,
            source_head_index,
            source_head_record_hash,
            verifier_version,
            omissions,
            manifest_sha512,
        })
    }

    pub const fn version(&self) -> u16 {
        self.version
    }
    pub const fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub const fn source_head_index(&self) -> u64 {
        self.source_head_index
    }
    pub const fn source_head_record_hash(&self) -> &[u8; 64] {
        &self.source_head_record_hash
    }
    pub fn verifier_version(&self) -> &str {
        &self.verifier_version
    }
    pub fn omissions(&self) -> &[OmissionEntry] {
        &self.omissions
    }
    pub const fn manifest_sha512(&self) -> &[u8; 64] {
        &self.manifest_sha512
    }

    pub fn to_canonical_json(&self) -> String {
        let body = format_manifest_body_json(
            self.version,
            &self.deployment,
            self.source_head_index,
            &self.source_head_record_hash,
            &self.verifier_version,
            &self.omissions,
        );
        let inner = body.strip_suffix('}').unwrap_or(&body);
        format!(
            "{inner},\"manifest_sha512\":\"{}\"}}\n",
            to_hex(&self.manifest_sha512)
        )
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.is_empty() || bytes.len() > MAX_MANIFEST_BYTES {
            return Err(CryptoError::LogVerificationFailed(
                "omission manifest empty or exceeds size limit".into(),
            ));
        }
        let text = core::str::from_utf8(bytes).map_err(|_| {
            CryptoError::LogVerificationFailed("omission manifest is not valid UTF-8".into())
        })?;
        let mut p = JsonParser::new(text);
        let root = p.parse_value()?;
        p.finish()?;
        let obj = root.as_object("manifest")?;
        obj.ensure_exact_keys(&[
            "version",
            "deployment",
            "source_head_index",
            "source_head_record_hash",
            "verifier_version",
            "omissions",
            "manifest_sha512",
        ])?;
        let version = obj.req_u64("version")?;
        if version != u64::from(OMISSION_MANIFEST_VERSION) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "unsupported omission manifest version {version}"
            )));
        }
        let deployment = parse_manifest_deployment(obj.req_object("deployment")?)?;
        let source_head_index = obj.req_u64("source_head_index")?;
        let source_head_record_hash = parse_hex_64(
            obj.req_str("source_head_record_hash")?,
            "source_head_record_hash",
        )?;
        let verifier_version = obj.req_str("verifier_version")?.to_owned();
        let omissions = parse_manifest_omissions(obj.req_array("omissions")?)?;
        let claimed_sha = parse_hex_64(obj.req_str("manifest_sha512")?, "manifest_sha512")?;
        let built = Self::new(
            deployment,
            source_head_index,
            source_head_record_hash,
            verifier_version,
            omissions,
        )?;
        if built.manifest_sha512 != claimed_sha {
            return Err(CryptoError::LogVerificationFailed(
                "omission manifest manifest_sha512 mismatch".into(),
            ));
        }
        Ok(built)
    }
}

fn parse_manifest_deployment(dep_obj: &JsonObject) -> Result<Deployment, CryptoError> {
    dep_obj.ensure_exact_keys(&["audience", "workspace"])?;
    Ok(Deployment {
        audience: CanonicalName::parse(dep_obj.req_str("audience")?)?,
        workspace: parse_object_id(dep_obj.req_str("workspace")?, "deployment.workspace")?,
    })
}

fn parse_manifest_omissions(
    omissions_arr: &[JsonValue],
) -> Result<Vec<OmissionEntry>, CryptoError> {
    let mut omissions = Vec::with_capacity(omissions_arr.len());
    let mut prev_key: Option<(u64, OmissionKind)> = None;
    for item in omissions_arr {
        let entry = parse_omission_entry(item)?;
        let k = (entry.log_index(), entry.kind());
        if prev_key.is_some_and(|p| p >= k) {
            return Err(CryptoError::LogVerificationFailed(
                "omission manifest entries must be strictly ordered by (log_index, kind)".into(),
            ));
        }
        prev_key = Some(k);
        omissions.push(entry);
    }
    Ok(omissions)
}

/// Hash-linked metadata stub emitted in `records.jsonl` for a withheld `Action` `Auth` record.
/// Carries zero `evidence`, `eval_request`, payload, or resource-path bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedRecordStub {
    log_index: u64,
    record_hash: [u8; 64],
    recorded_at: u64,
    policy_digest: [u8; 64],
    signer_kid: [u8; 32],
    previous_record_hash: [u8; 64],
    receipt_id: ObjectId,
}

impl RedactedRecordStub {
    pub fn new(
        log_index: u64,
        record_hash: [u8; 64],
        recorded_at: u64,
        policy_digest: [u8; 64],
        signer_kid: [u8; 32],
        previous_record_hash: [u8; 64],
        receipt_id: ObjectId,
    ) -> Result<Self, CryptoError> {
        if log_index == 0 {
            return Err(CryptoError::LogVerificationFailed(
                "redacted_record log_index must be >= 1".into(),
            ));
        }
        Ok(Self {
            log_index,
            record_hash,
            recorded_at,
            policy_digest,
            signer_kid,
            previous_record_hash,
            receipt_id,
        })
    }

    pub const fn log_index(&self) -> u64 {
        self.log_index
    }
    pub const fn record_hash(&self) -> &[u8; 64] {
        &self.record_hash
    }
    pub const fn recorded_at(&self) -> u64 {
        self.recorded_at
    }
    pub const fn policy_digest(&self) -> &[u8; 64] {
        &self.policy_digest
    }
    pub const fn signer_kid(&self) -> &[u8; 32] {
        &self.signer_kid
    }
    pub const fn previous_record_hash(&self) -> &[u8; 64] {
        &self.previous_record_hash
    }
    pub const fn receipt_id(&self) -> ObjectId {
        self.receipt_id
    }

    pub fn to_jsonl_line(&self) -> String {
        format!(
            "{{\"redacted_record\":{{\"log_index\":{},\"record_hash\":\"{}\",\"recorded_at\":{},\"policy_digest\":\"{}\",\"signer_kid\":\"{}\",\"previous_record_hash\":\"{}\",\"receipt_id\":\"{}\"}}}}\n",
            self.log_index,
            to_hex(&self.record_hash),
            self.recorded_at,
            to_hex(&self.policy_digest),
            to_hex(&self.signer_kid),
            to_hex(&self.previous_record_hash),
            to_hex(self.receipt_id.as_bytes()),
        )
    }

    fn parse_from_json_object(obj: &JsonObject) -> Result<Self, CryptoError> {
        obj.ensure_exact_keys(&[
            "log_index",
            "record_hash",
            "recorded_at",
            "policy_digest",
            "signer_kid",
            "previous_record_hash",
            "receipt_id",
        ])?;
        Self::new(
            obj.req_u64("log_index")?,
            parse_hex_64(obj.req_str("record_hash")?, "redacted_record.record_hash")?,
            obj.req_u64("recorded_at")?,
            parse_hex_64(
                obj.req_str("policy_digest")?,
                "redacted_record.policy_digest",
            )?,
            parse_hex_32(obj.req_str("signer_kid")?, "redacted_record.signer_kid")?,
            parse_hex_64(
                obj.req_str("previous_record_hash")?,
                "redacted_record.previous_record_hash",
            )?,
            parse_object_id(obj.req_str("receipt_id")?, "redacted_record.receipt_id")?,
        )
    }
}

/// One parsed line from a canonical `audit.jsonl` / `records.jsonl` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalEntry {
    Verbatim(Vec<u8>),
    Redacted(Box<RedactedRecordStub>),
}

/// Parse canonical LF-delimited `audit.jsonl` / `records.jsonl` bytes.
/// When `allow_redacted == false`, any `{"redacted_record":...}` line fails closed immediately.
pub fn parse_journal_entries(
    jsonl_bytes: &[u8],
    allow_redacted: bool,
) -> Result<Vec<JournalEntry>, CryptoError> {
    if jsonl_bytes.is_empty() {
        return Err(CryptoError::LogVerificationFailed(
            "audit JSONL is empty".into(),
        ));
    }
    if !jsonl_bytes.ends_with(b"\n") {
        return Err(CryptoError::LogVerificationFailed(
            "audit JSONL must end with LF".into(),
        ));
    }
    let mut entries = Vec::new();
    for (idx, line_bytes) in jsonl_bytes[..jsonl_bytes.len() - 1]
        .split(|&b| b == b'\n')
        .enumerate()
    {
        entries.push(parse_single_journal_line(
            line_bytes,
            idx + 1,
            allow_redacted,
        )?);
    }
    if entries.is_empty() {
        return Err(CryptoError::LogVerificationFailed(
            "audit JSONL is empty".into(),
        ));
    }
    Ok(entries)
}

fn parse_single_journal_line(
    line_bytes: &[u8],
    line_no: usize,
    allow_redacted: bool,
) -> Result<JournalEntry, CryptoError> {
    if line_bytes.len() > MAX_JSONL_LINE_BYTES {
        return Err(CryptoError::LogVerificationFailed(format!(
            "audit JSONL line {line_no} exceeds size limit"
        )));
    }
    if line_bytes.contains(&b'\r') {
        return Err(CryptoError::LogVerificationFailed(
            "CRLF forbidden in canonical JSONL (LF only)".into(),
        ));
    }
    let line = core::str::from_utf8(line_bytes).map_err(|_| {
        CryptoError::LogVerificationFailed("audit JSONL line is not valid UTF-8".into())
    })?;
    if let Some(hex) = line
        .strip_prefix("{\"record\":\"")
        .and_then(|s| s.strip_suffix("\"}"))
    {
        let rec = parse_lower_hex(hex).map_err(|e| {
            CryptoError::LogVerificationFailed(format!("audit JSONL line {line_no}: {e}"))
        })?;
        if rec.len() > MAX_RECORD_BYTES {
            return Err(CryptoError::LogVerificationFailed(
                "binary record exceeds MAX_RECORD_BYTES".into(),
            ));
        }
        return Ok(JournalEntry::Verbatim(rec));
    }
    if !line.starts_with("{\"redacted_record\":") {
        return Err(CryptoError::LogVerificationFailed(format!(
            "invalid canonical JSONL line {line_no}"
        )));
    }
    if !allow_redacted {
        return Err(CryptoError::LogVerificationFailed(
            "bundle contains redacted_record entries; pass --redacted with omission-manifest.json"
                .into(),
        ));
    }
    let mut p = JsonParser::new(line);
    let val = p.parse_value()?;
    p.finish()?;
    let outer = val.as_object("journal line")?;
    outer.ensure_exact_keys(&["redacted_record"])?;
    let stub = RedactedRecordStub::parse_from_json_object(outer.req_object("redacted_record")?)?;
    Ok(JournalEntry::Redacted(Box::new(stub)))
}

fn format_manifest_body_json(
    version: u16,
    deployment: &Deployment,
    source_head_index: u64,
    source_head_record_hash: &[u8; 64],
    verifier_version: &str,
    omissions: &[OmissionEntry],
) -> String {
    let mut out = String::new();
    out.push_str("{\"version\":");
    out.push_str(&version.to_string());
    out.push_str(",\"deployment\":{\"audience\":");
    push_json_str(&mut out, deployment.audience.as_str());
    out.push_str(",\"workspace\":\"");
    out.push_str(&to_hex(deployment.workspace.as_bytes()));
    out.push_str("\"},\"source_head_index\":");
    out.push_str(&source_head_index.to_string());
    out.push_str(",\"source_head_record_hash\":\"");
    out.push_str(&to_hex(source_head_record_hash));
    out.push_str("\",\"verifier_version\":");
    push_json_str(&mut out, verifier_version);
    out.push_str(",\"omissions\":[");
    for (i, e) in omissions.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        format_omission_entry_json(&mut out, e);
    }
    out.push_str("]}");
    out
}

fn format_omission_entry_json(out: &mut String, e: &OmissionEntry) {
    out.push_str("{\"log_index\":");
    out.push_str(&e.log_index.to_string());
    out.push_str(",\"record_hash\":\"");
    out.push_str(&to_hex(&e.record_hash));
    out.push_str("\",\"receipt_id\":\"");
    out.push_str(&to_hex(e.receipt_id.as_bytes()));
    out.push_str("\",\"kind\":\"");
    out.push_str(e.kind.as_str());
    out.push_str("\",\"action_digest\":\"");
    out.push_str(&to_hex(&e.action_digest));
    out.push_str("\",\"chain_digest\":\"");
    out.push_str(&to_hex(&e.chain_digest));
    out.push_str("\",\"omitted_byte_len\":");
    out.push_str(&e.omitted_byte_len.to_string());
    out.push_str(",\"reason\":");
    push_json_str(out, &e.reason);
    out.push_str(",\"decision\":\"");
    out.push_str(decision_str(e.decision));
    out.push_str("\",\"reason_code\":");
    out.push_str(&(e.reason_code as u8).to_string());
    out.push_str(",\"backend\":");
    out.push_str(&(e.backend as u8).to_string());
    out.push_str(",\"host_flags\":");
    out.push_str(&e.host_flags.to_string());
    if let Some(sk) = &e.stream_key_bytes {
        out.push_str(",\"stream_key_hex\":\"");
        out.push_str(&to_hex(sk));
        out.push('"');
    }
    if let Some(seq) = e.stream_seq_after {
        out.push_str(",\"stream_seq_after\":");
        out.push_str(&seq.to_string());
    }
    if !e.reserved_quotas.is_empty() {
        format_reserved_quotas_json(out, &e.reserved_quotas);
    }
    if !e.omitted_positions.is_empty() {
        format_omitted_positions_json(out, &e.omitted_positions);
    }
    out.push('}');
}

fn format_reserved_quotas_json(out: &mut String, quotas: &[OmissionQuotaReservation]) {
    out.push_str(",\"reserved_quotas\":[");
    for (j, rq) in quotas.iter().enumerate() {
        if j > 0 {
            out.push(',');
        }
        out.push_str("{\"tombstone_key_hex\":\"");
        out.push_str(&to_hex(&rq.tombstone_key_bytes));
        out.push_str("\",\"slot_mask\":");
        out.push_str(&rq.slot_mask.to_string());
        out.push_str(",\"cost\":[");
        out.push_str(&rq.cost[0].to_string());
        out.push(',');
        out.push_str(&rq.cost[1].to_string());
        out.push_str("]}");
    }
    out.push(']');
}

fn format_omitted_positions_json(out: &mut String, positions: &[u16]) {
    out.push_str(",\"omitted_positions\":[");
    for (j, &pos) in positions.iter().enumerate() {
        if j > 0 {
            out.push(',');
        }
        out.push_str(&pos.to_string());
    }
    out.push(']');
}

fn decision_str(d: DecisionKind) -> &'static str {
    match d {
        DecisionKind::Allow => "allow",
        DecisionKind::Deny => "deny",
        DecisionKind::RevokedAck => "revoked_ack",
    }
}

fn parse_decision_str(s: &str) -> Result<DecisionKind, CryptoError> {
    match s {
        "allow" => Ok(DecisionKind::Allow),
        "deny" => Ok(DecisionKind::Deny),
        _ => Err(CryptoError::LogVerificationFailed(format!(
            "invalid omission decision '{s}'"
        ))),
    }
}

fn parse_omission_entry(val: &JsonValue) -> Result<OmissionEntry, CryptoError> {
    let obj = val.as_object("omission")?;
    obj.ensure_allowed_keys(&[
        "log_index",
        "record_hash",
        "receipt_id",
        "kind",
        "action_digest",
        "chain_digest",
        "omitted_byte_len",
        "reason",
        "decision",
        "reason_code",
        "backend",
        "host_flags",
        "stream_key_hex",
        "stream_seq_after",
        "reserved_quotas",
        "omitted_positions",
    ])?;
    let (reason_code, backend, host_flags) = parse_omission_codes(obj)?;
    let stream_key_bytes = obj
        .opt_str("stream_key_hex")?
        .map(|hex| {
            parse_lower_hex(hex).map_err(|e| {
                CryptoError::LogVerificationFailed(format!("omission stream_key_hex: {e}"))
            })
        })
        .transpose()?;
    OmissionEntry::new(OmissionEntryFields {
        log_index: obj.req_u64("log_index")?,
        record_hash: parse_hex_64(obj.req_str("record_hash")?, "omission.record_hash")?,
        receipt_id: parse_object_id(obj.req_str("receipt_id")?, "omission.receipt_id")?,
        kind: OmissionKind::parse(obj.req_str("kind")?)?,
        action_digest: parse_hex_64(obj.req_str("action_digest")?, "omission.action_digest")?,
        chain_digest: parse_hex_64(obj.req_str("chain_digest")?, "omission.chain_digest")?,
        omitted_byte_len: obj.req_u64("omitted_byte_len")?,
        reason: obj.req_str("reason")?.to_owned(),
        decision: parse_decision_str(obj.req_str("decision")?)?,
        reason_code,
        backend,
        host_flags,
        stream_key_bytes,
        stream_seq_after: obj.opt_u64("stream_seq_after")?,
        reserved_quotas: parse_reserved_quotas(obj)?,
        omitted_positions: parse_omitted_positions(obj)?,
    })
}

fn parse_omission_codes(obj: &JsonObject) -> Result<(ReasonCode, BackendId, u8), CryptoError> {
    let rc_raw = u8::try_from(obj.req_u64("reason_code")?).map_err(|_| {
        CryptoError::LogVerificationFailed("omission reason_code out of u8 range".into())
    })?;
    let reason_code = ReasonCode::from_u8(rc_raw).ok_or_else(|| {
        CryptoError::LogVerificationFailed(format!("invalid omission reason_code {rc_raw}"))
    })?;
    let be_raw = u8::try_from(obj.req_u64("backend")?).map_err(|_| {
        CryptoError::LogVerificationFailed("omission backend out of u8 range".into())
    })?;
    let backend = BackendId::from_u8(be_raw).ok_or_else(|| {
        CryptoError::LogVerificationFailed(format!("invalid omission backend {be_raw}"))
    })?;
    let host_flags = u8::try_from(obj.req_u64("host_flags")?).map_err(|_| {
        CryptoError::LogVerificationFailed("omission host_flags out of u8 range".into())
    })?;
    Ok((reason_code, backend, host_flags))
}

fn parse_omitted_positions(obj: &JsonObject) -> Result<Vec<u16>, CryptoError> {
    let Some(arr) = obj.opt_array("omitted_positions")? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let raw = item.as_u64("omitted_positions[]")?;
        let pos = u16::try_from(raw).map_err(|_| {
            CryptoError::LogVerificationFailed("omitted_positions entry out of u16 range".into())
        })?;
        out.push(pos);
    }
    Ok(out)
}

fn parse_reserved_quotas(obj: &JsonObject) -> Result<Vec<OmissionQuotaReservation>, CryptoError> {
    let Some(arr) = obj.opt_array("reserved_quotas")? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let ro = item.as_object("reserved_quota")?;
        ro.ensure_exact_keys(&["tombstone_key_hex", "slot_mask", "cost"])?;
        let tk = parse_lower_hex(ro.req_str("tombstone_key_hex")?).map_err(|e| {
            CryptoError::LogVerificationFailed(format!("reserved_quota.tombstone_key_hex: {e}"))
        })?;
        let slot_mask = u8::try_from(ro.req_u64("slot_mask")?).map_err(|_| {
            CryptoError::LogVerificationFailed("reserved_quota.slot_mask out of u8 range".into())
        })?;
        let cost_arr = ro.req_array("cost")?;
        if cost_arr.len() != MAX_QUOTA_SLOTS {
            return Err(CryptoError::LogVerificationFailed(
                "reserved_quota.cost must have exactly 2 elements".into(),
            ));
        }
        let cost = [
            cost_arr[0].as_u64("cost[0]")?,
            cost_arr[1].as_u64("cost[1]")?,
        ];
        out.push(OmissionQuotaReservation::new(tk, slot_mask, cost)?);
    }
    Ok(out)
}

fn parse_hex_64(s: &str, label: &str) -> Result<[u8; 64], CryptoError> {
    let raw = parse_lower_hex(s)
        .map_err(|e| CryptoError::LogVerificationFailed(format!("{label}: {e}")))?;
    raw.try_into()
        .map_err(|_| CryptoError::LogVerificationFailed(format!("{label}: expected 64 bytes")))
}

fn parse_hex_32(s: &str, label: &str) -> Result<[u8; 32], CryptoError> {
    let raw = parse_lower_hex(s)
        .map_err(|e| CryptoError::LogVerificationFailed(format!("{label}: {e}")))?;
    raw.try_into()
        .map_err(|_| CryptoError::LogVerificationFailed(format!("{label}: expected 32 bytes")))
}

fn parse_object_id(s: &str, label: &str) -> Result<ObjectId, CryptoError> {
    let raw = parse_lower_hex(s)
        .map_err(|e| CryptoError::LogVerificationFailed(format!("{label}: {e}")))?;
    let arr: [u8; 16] = raw
        .try_into()
        .map_err(|_| CryptoError::LogVerificationFailed(format!("{label}: expected 16 bytes")))?;
    Ok(ObjectId::from_bytes(arr)?)
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// --- Minimal strict RFC 8259 JSON parser (zero external dependencies, duplicate-key rejecting) ---

enum JsonValue {
    Object(JsonObject),
    Array(Vec<JsonValue>),
    String(String),
    Number(u64),
}

struct JsonObject {
    fields: Vec<(String, JsonValue)>,
}

impl JsonValue {
    fn as_object(&self, label: &str) -> Result<&JsonObject, CryptoError> {
        match self {
            Self::Object(o) => Ok(o),
            _ => Err(CryptoError::LogVerificationFailed(format!(
                "expected JSON object for {label}"
            ))),
        }
    }

    fn as_u64(&self, label: &str) -> Result<u64, CryptoError> {
        match self {
            Self::Number(n) => Ok(*n),
            _ => Err(CryptoError::LogVerificationFailed(format!(
                "expected JSON unsigned integer for {label}"
            ))),
        }
    }
}

impl JsonObject {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        self.fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn ensure_exact_keys(&self, expected: &[&str]) -> Result<(), CryptoError> {
        if self.fields.len() != expected.len() {
            return Err(CryptoError::LogVerificationFailed(
                "unexpected or missing JSON object key".into(),
            ));
        }
        self.ensure_allowed_keys(expected)
    }

    fn ensure_allowed_keys(&self, allowed: &[&str]) -> Result<(), CryptoError> {
        for (k, _) in &self.fields {
            if !allowed.contains(&k.as_str()) {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "unrecognized JSON key '{k}'"
                )));
            }
        }
        Ok(())
    }

    fn req_str(&self, key: &str) -> Result<&str, CryptoError> {
        match self.get(key) {
            Some(JsonValue::String(s)) => Ok(s.as_str()),
            _ => Err(CryptoError::LogVerificationFailed(format!(
                "missing or invalid JSON string '{key}'"
            ))),
        }
    }

    fn opt_str(&self, key: &str) -> Result<Option<&str>, CryptoError> {
        match self.get(key) {
            None => Ok(None),
            Some(JsonValue::String(s)) => Ok(Some(s.as_str())),
            _ => Err(CryptoError::LogVerificationFailed(format!(
                "invalid JSON string '{key}'"
            ))),
        }
    }

    fn req_u64(&self, key: &str) -> Result<u64, CryptoError> {
        match self.get(key) {
            Some(JsonValue::Number(n)) => Ok(*n),
            _ => Err(CryptoError::LogVerificationFailed(format!(
                "missing or invalid JSON integer '{key}'"
            ))),
        }
    }

    fn opt_u64(&self, key: &str) -> Result<Option<u64>, CryptoError> {
        match self.get(key) {
            None => Ok(None),
            Some(JsonValue::Number(n)) => Ok(Some(*n)),
            _ => Err(CryptoError::LogVerificationFailed(format!(
                "invalid JSON integer '{key}'"
            ))),
        }
    }

    fn req_object(&self, key: &str) -> Result<&JsonObject, CryptoError> {
        match self.get(key) {
            Some(JsonValue::Object(o)) => Ok(o),
            _ => Err(CryptoError::LogVerificationFailed(format!(
                "missing or invalid JSON object '{key}'"
            ))),
        }
    }

    fn req_array(&self, key: &str) -> Result<&[JsonValue], CryptoError> {
        match self.get(key) {
            Some(JsonValue::Array(a)) => Ok(a.as_slice()),
            _ => Err(CryptoError::LogVerificationFailed(format!(
                "missing or invalid JSON array '{key}'"
            ))),
        }
    }

    fn opt_array(&self, key: &str) -> Result<Option<&[JsonValue]>, CryptoError> {
        match self.get(key) {
            None => Ok(None),
            Some(JsonValue::Array(a)) => Ok(Some(a.as_slice())),
            _ => Err(CryptoError::LogVerificationFailed(format!(
                "invalid JSON array '{key}'"
            ))),
        }
    }
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            src: text.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.src.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn finish(&mut self) -> Result<(), CryptoError> {
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err(CryptoError::LogVerificationFailed(
                "trailing bytes after JSON document".into(),
            ));
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<JsonValue, CryptoError> {
        self.skip_ws();
        let &b = self
            .src
            .get(self.pos)
            .ok_or_else(|| CryptoError::LogVerificationFailed("unexpected EOF in JSON".into()))?;
        match b {
            b'{' => self.parse_object().map(JsonValue::Object),
            b'[' => self.parse_array().map(JsonValue::Array),
            b'"' => self.parse_string().map(JsonValue::String),
            b'0'..=b'9' => self.parse_u64().map(JsonValue::Number),
            _ => Err(CryptoError::LogVerificationFailed(
                "unsupported JSON value token".into(),
            )),
        }
    }

    fn parse_object(&mut self) -> Result<JsonObject, CryptoError> {
        self.depth += 1;
        if self.depth > 16 {
            return Err(CryptoError::LogVerificationFailed(
                "JSON nesting depth exceeded".into(),
            ));
        }
        self.pos += 1; // '{'
        let mut fields: Vec<(String, JsonValue)> = Vec::new();
        self.skip_ws();
        if self.src.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonObject { fields });
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if fields.iter().any(|(k, _)| k == &key) {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "duplicate JSON key '{key}'"
                )));
            }
            self.skip_ws();
            if self.src.get(self.pos) != Some(&b':') {
                return Err(CryptoError::LogVerificationFailed(
                    "expected ':' in JSON".into(),
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            fields.push((key, val));
            self.skip_ws();
            match self.src.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonObject { fields });
                }
                _ => {
                    return Err(CryptoError::LogVerificationFailed(
                        "expected ',' or '}' in JSON object".into(),
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<Vec<JsonValue>, CryptoError> {
        self.depth += 1;
        if self.depth > 16 {
            return Err(CryptoError::LogVerificationFailed(
                "JSON nesting depth exceeded".into(),
            ));
        }
        self.pos += 1; // '['
        let mut out = Vec::new();
        self.skip_ws();
        if self.src.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(out);
        }
        loop {
            out.push(self.parse_value()?);
            self.skip_ws();
            match self.src.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(out);
                }
                _ => {
                    return Err(CryptoError::LogVerificationFailed(
                        "expected ',' or ']' in JSON array".into(),
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, CryptoError> {
        if self.src.get(self.pos) != Some(&b'"') {
            return Err(CryptoError::LogVerificationFailed(
                "expected '\"' starting JSON string".into(),
            ));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.src.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.src.get(self.pos).ok_or_else(|| {
                    CryptoError::LogVerificationFailed("truncated JSON escape".into())
                })?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => {
                        return Err(CryptoError::LogVerificationFailed(
                            "unsupported JSON escape".into(),
                        ));
                    }
                }
                continue;
            }
            if b < 0x20 {
                return Err(CryptoError::LogVerificationFailed(
                    "unescaped control character in JSON string".into(),
                ));
            }
            let tail = core::str::from_utf8(&self.src[self.pos..]).map_err(|_| {
                CryptoError::LogVerificationFailed("invalid UTF-8 in JSON string".into())
            })?;
            let ch = tail.chars().next().ok_or_else(|| {
                CryptoError::LogVerificationFailed("truncated JSON string".into())
            })?;
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(CryptoError::LogVerificationFailed(
            "unterminated JSON string".into(),
        ))
    }

    fn parse_u64(&mut self) -> Result<u64, CryptoError> {
        let start = self.pos;
        while self.src.get(self.pos).is_some_and(u8::is_ascii_digit) {
            self.pos += 1;
        }
        let slice = core::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| CryptoError::LogVerificationFailed("invalid JSON integer".into()))?;
        if slice.len() > 1 && slice.starts_with('0') {
            return Err(CryptoError::LogVerificationFailed(
                "leading zeros forbidden in JSON integer".into(),
            ));
        }
        slice
            .parse::<u64>()
            .map_err(|_| CryptoError::LogVerificationFailed("JSON integer out of u64 range".into()))
    }
}
