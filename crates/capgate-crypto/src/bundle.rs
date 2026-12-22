//! Zero-I/O pure-memory evidence bundle parser and verifier (`Spec 0030 §3.1`, `Spec 0000 §5`).
//!
//! Owns canonical `audit.jsonl`, `sidecar.bin`, `intervals.txt`, checkpoint anchor, RFC 9162
//! witness proof, Stage 2 release manifest, and `Spec 0027` omission-manifest verification with
//! zero `std::fs` or `libc` dependencies so native CLI, Rust SDK, and zero-import WebAssembly
//! share a single verification owner.

use crate::redaction::{JournalEntry, OmissionManifest, parse_journal_entries};
use crate::{
    AdapterCostVerifier, AuditVerificationReport, CryptoError, EpochInterval, ValidatedEpoch,
    VerifiedReleaseManifest, VerifyOptions, raw_sha512, replay_with_location,
    verify_redacted_log_from_genesis, verify_release_manifest,
};
use capgate_protocol::{
    Deployment, EncodedKey, MAX_RECORD_BYTES, ObjectId, ParsedRecord, PolicyRecord, ProfileId,
    ProtocolError, Reader, SuiteId, TrustBundle, parse_checkpoint_anchor, parse_lower_hex,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};

const MAX_SIDECAR_POLICY_BYTES: usize = 4096;
const MAX_SIDECAR_TRUST_BYTES: usize = 1_048_576;
const MAX_ANCHOR_BYTES: usize = 256;

/// Structured error returned by the pure zero-I/O bundle parser and verifier.
#[derive(Debug)]
pub enum BundleError {
    Protocol(ProtocolError),
    Crypto(CryptoError),
    Replay {
        record: u64,
        cause: CryptoError,
    },
    Evidence(String),
    Source {
        label: &'static str,
        cause: Box<BundleError>,
    },
    HistoryMismatch {
        epoch: u64,
    },
    InvalidInput(&'static str),
}

impl BundleError {
    /// Stable machine-readable error code for JSON and WASM verdicts.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Source { cause, .. } => cause.error_code(),
            Self::Protocol(_) => "protocol_error",
            Self::HistoryMismatch { .. } => "history_mismatch",
            Self::InvalidInput(_) => "invalid_input",
            Self::Evidence(_) => "evidence_invalid",
            Self::Replay { cause, .. } | Self::Crypto(cause) => crypto_error_code(cause),
        }
    }
}

fn crypto_error_code(cause: &CryptoError) -> &'static str {
    match cause {
        CryptoError::SignatureVerificationFailed => "signature_failed",
        CryptoError::SuiteRejectedByProfile(_) | CryptoError::EdgeRejectedByProfile { .. } => {
            "suite_rejected"
        }
        CryptoError::MissingAnchor => "missing_anchor",
        CryptoError::StrictVerdictUnavailable | CryptoError::StrictVerdictRejected(_) => {
            "strict_verdict_rejected"
        }
        CryptoError::GrantExpired { .. } => "grant_expired",
        CryptoError::GrantNotYetValid { .. } => "grant_not_yet_valid",
        CryptoError::UntrustedKey | CryptoError::KeyRoleMismatch => "untrusted_key",
        CryptoError::ReconstructedRequestMismatch { .. } => "reconstructed_request_mismatch",
        _ => "verification_failed",
    }
}

impl core::fmt::Display for BundleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "protocol error: {e}"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::Replay { record, cause } => write!(f, "record {record}: {cause}"),
            Self::Evidence(m) => write!(f, "invalid evidence: {m}"),
            Self::Source { label, cause } => write!(f, "{label}: {cause}"),
            Self::HistoryMismatch { epoch } => {
                write!(f, "sidecar epoch {epoch} does not match trusted history")
            }
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
        }
    }
}

impl std::error::Error for BundleError {}

impl From<ProtocolError> for BundleError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

impl From<CryptoError> for BundleError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

/// Verification enforcement switches matching `capgate verify-receipt`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BundleRequirements {
    pub strict_verdict: bool,
    pub require_anchor: bool,
    pub require_final_anchor: bool,
    pub redacted: bool,
    pub require_strict_read_log: bool,
}

/// Borrowed byte buffers representing one complete or redacted evidence bundle plus custody inputs.
#[derive(Debug, Clone, Copy)]
pub struct BundleBytesInput<'a> {
    pub deployment: &'a Deployment,
    pub jsonl: &'a [u8],
    pub sidecar: &'a [u8],
    pub trusted_history: &'a [u8],
    pub effective_intervals: &'a [u8],
    pub anchor: Option<&'a [u8]>,
    pub witness_proof: Option<(&'a [u8], &'a [u8])>,
    pub release_manifest: Option<(&'a [u8], &'a [u8])>,
    pub omission_manifest: Option<&'a [u8]>,
}

/// SHA-512 fingerprints over exact input buffers consumed during pure verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleFingerprints {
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
}

/// Explicit accounting of host-asserted fields versus cryptographically reproduced facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostAssertionsSummary {
    pub exec_outcomes_host_asserted: u64,
    pub reconciled_host_asserted: u64,
    pub outputs_verified_by_bytes: usize,
    pub effects_verified_by_bytes: usize,
    pub host_confinement_unverified_offline: bool,
}

/// Redaction metadata produced when `requirements.redacted == true`.
#[derive(Debug, Clone)]
pub struct RedactedBundleMeta {
    pub manifest: OmissionManifest,
    pub disclosed_actions_replayed: u64,
    pub withheld_actions_commitment_checked: u64,
    pub withheld_outputs_count: u64,
    pub withheld_verifications: Vec<String>,
    pub manifest_sha512: [u8; 64],
}

/// Complete structured verification verdict returned by [`verify_bundle_bytes`].
#[derive(Debug, Clone)]
pub struct VerifiedBundleOutcome {
    report: AuditVerificationReport,
    redacted: Option<RedactedBundleMeta>,
    executable_verified: bool,
    require_final_anchor: bool,
    fingerprints: BundleFingerprints,
}

impl VerifiedBundleOutcome {
    pub fn report(&self) -> &AuditVerificationReport {
        &self.report
    }

    pub fn redacted(&self) -> Option<&RedactedBundleMeta> {
        self.redacted.as_ref()
    }

    pub const fn executable_verified(&self) -> bool {
        self.executable_verified
    }

    pub const fn quota_completeness_certified(&self) -> bool {
        self.require_final_anchor
            && self.report.anchored
            && self.report.unanchored_suffix_records == 0
    }

    pub fn fingerprints(&self) -> &BundleFingerprints {
        &self.fingerprints
    }

    pub fn host_assertions(&self) -> HostAssertionsSummary {
        let r = &self.report;
        let exec_outcomes = r
            .succeeded_count
            .saturating_add(r.failed_count)
            .saturating_add(r.not_executed_count)
            .saturating_add(r.unknown_count)
            .saturating_add(r.precondition_failed_count);
        HostAssertionsSummary {
            exec_outcomes_host_asserted: exec_outcomes,
            reconciled_host_asserted: r.reconciled_count,
            outputs_verified_by_bytes: r.verified_output_ids.len(),
            effects_verified_by_bytes: r.verified_effect_ids.len(),
            host_confinement_unverified_offline: true,
        }
    }
}

/// Parse independently pinned epoch activation intervals (`intervals.txt`).
pub fn parse_effective_intervals(iv_bytes: &[u8]) -> Result<Vec<EpochInterval>, BundleError> {
    let iv_text = core::str::from_utf8(iv_bytes)
        .map_err(|_| BundleError::Evidence("effective intervals must be valid UTF-8".into()))?;
    if iv_text.contains('\r') {
        return Err(BundleError::Evidence(
            "CRLF forbidden in effective intervals (LF only)".into(),
        ));
    }
    let Some(body) = iv_text.strip_suffix('\n') else {
        return Err(BundleError::Evidence(
            "effective intervals must be non-empty and end with a trailing LF".into(),
        ));
    };
    if body.is_empty() {
        return Err(BundleError::Evidence(
            "effective intervals must be non-empty and end with a trailing LF".into(),
        ));
    }
    let mut intervals = Vec::new();
    for (lineno, line) in body.split('\n').enumerate() {
        intervals.push(parse_interval_line(lineno + 1, line)?);
    }
    Ok(intervals)
}

fn parse_interval_line(line_no: usize, line: &str) -> Result<EpochInterval, BundleError> {
    if line.is_empty() {
        return Err(BundleError::Evidence(format!(
            "line {line_no}: blank lines forbidden in effective intervals"
        )));
    }
    let fields: Vec<&str> = line.split(' ').collect();
    let [ep_s, dig_s, vf_s, vu_s] = fields.as_slice() else {
        return Err(BundleError::Evidence(format!(
            "line {line_no}: expected exactly 4 single-space-delimited fields (<epoch> <digest> <valid_from> <valid_until>)"
        )));
    };
    let epoch = parse_strict_u64(ep_s, "interval.epoch")?;
    let digest_raw = parse_lower_hex(dig_s).map_err(|e| BundleError::Evidence(e.to_string()))?;
    let policy_digest: [u8; 64] = digest_raw.try_into().map_err(|_| {
        BundleError::Evidence(format!("line {line_no}: policy_digest must be 64 bytes"))
    })?;
    let valid_from = parse_strict_u64(vf_s, "interval.valid_from")?;
    let valid_until = parse_strict_u64(vu_s, "interval.valid_until")?;
    Ok(EpochInterval {
        epoch,
        policy_digest,
        valid_from,
        valid_until,
    })
}

fn parse_strict_u64(s: &str, label: &str) -> Result<u64, BundleError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BundleError::Evidence(format!(
            "invalid {label}: expected unsigned decimal digits without sign"
        )));
    }
    s.parse::<u64>()
        .map_err(|_| BundleError::Evidence(format!("invalid {label}: integer overflow")))
}

fn read_framed_blob(
    reader: &mut impl Read,
    max_len: usize,
    label: &'static str,
) -> Result<Vec<u8>, BundleError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| BundleError::Source {
            label: "blob length",
            cause: Box::new(BundleError::Evidence(e.to_string())),
        })?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max_len {
        return Err(BundleError::Evidence(format!(
            "{label} exceeds {max_len}-byte limit"
        )));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| BundleError::Source {
            label,
            cause: Box::new(BundleError::Evidence(e.to_string())),
        })?;
    Ok(buf)
}

/// Stream-parse a length-framed epoch sidecar or trusted history (`sidecar.bin` / `history.bin`).
pub fn parse_sidecar_reader(file: impl Read) -> Result<BTreeMap<u64, ValidatedEpoch>, BundleError> {
    let mut r = BufReader::new(file);
    let mut history: BTreeMap<u64, ValidatedEpoch> = BTreeMap::new();
    loop {
        let filled = r
            .fill_buf()
            .map_err(|e| BundleError::Evidence(e.to_string()))?;
        if filled.is_empty() {
            break;
        }
        let policy = PolicyRecord::decode_exact(&read_framed_blob(
            &mut r,
            MAX_SIDECAR_POLICY_BYTES,
            "sidecar.policy",
        )?)?;
        let trust = TrustBundle::decode_exact(&read_framed_blob(
            &mut r,
            MAX_SIDECAR_TRUST_BYTES,
            "sidecar.trust",
        )?)?;
        let epoch = ValidatedEpoch::validate(policy, trust)?;
        insert_monotone_epoch(&mut history, epoch)?;
    }
    if history.is_empty() {
        return Err(BundleError::Evidence("sidecar bundle is empty".into()));
    }
    Ok(history)
}

fn insert_monotone_epoch(
    history: &mut BTreeMap<u64, ValidatedEpoch>,
    epoch: ValidatedEpoch,
) -> Result<(), BundleError> {
    let number = epoch.policy().epoch;
    if history
        .last_key_value()
        .is_some_and(|(&prev, _)| number <= prev)
    {
        return Err(BundleError::Evidence(
            "sidecar epochs must be strictly increasing".into(),
        ));
    }
    if history
        .last_key_value()
        .is_some_and(|(_, prev_ep)| epoch.policy().schema < prev_ep.policy().schema)
    {
        return Err(BundleError::Evidence(
            "sidecar policy schema cannot downgrade across epochs".into(),
        ));
    }
    history.insert(number, epoch);
    Ok(())
}

/// Stream-parse canonical LF-delimited verbatim `audit.jsonl` records.
pub fn parse_canonical_jsonl_reader(file: impl Read) -> Result<Vec<Vec<u8>>, BundleError> {
    const MAX_JSONL_LINE: usize = MAX_RECORD_BYTES * 2 + 32;
    let mut reader = BufReader::new(file);
    let mut records = Vec::new();
    loop {
        let mut raw_line = Vec::new();
        let read_n = reader
            .by_ref()
            .take(MAX_JSONL_LINE as u64 + 1)
            .read_until(b'\n', &mut raw_line)
            .map_err(|e| BundleError::Evidence(e.to_string()))?;
        if read_n == 0 {
            break;
        }
        records.push(decode_jsonl_record_line(raw_line, records.len() + 1)?);
    }
    if records.is_empty() {
        return Err(BundleError::Evidence("audit JSONL is empty".into()));
    }
    Ok(records)
}

fn decode_jsonl_record_line(mut raw_line: Vec<u8>, line_no: usize) -> Result<Vec<u8>, BundleError> {
    if raw_line.pop() != Some(b'\n') {
        return Err(BundleError::Evidence(
            "oversized or unterminated audit JSONL line".into(),
        ));
    }
    if raw_line.contains(&b'\r') {
        return Err(BundleError::Evidence(
            "CRLF forbidden in canonical JSONL (LF only)".into(),
        ));
    }
    let text = core::str::from_utf8(&raw_line)
        .map_err(|_| BundleError::Evidence("audit JSONL line not UTF-8".into()))?;
    let hex = text
        .strip_prefix("{\"record\":\"")
        .and_then(|s| s.strip_suffix("\"}"))
        .ok_or_else(|| BundleError::Evidence("invalid canonical JSONL line".into()))?;
    let rec = parse_lower_hex(hex)
        .map_err(|e| BundleError::Evidence(format!("audit JSONL line {line_no}: {e}")))?;
    if rec.len() > MAX_RECORD_BYTES {
        return Err(BundleError::Evidence(
            "binary record exceeds MAX_RECORD_BYTES".into(),
        ));
    }
    Ok(rec)
}

/// Decode an exact canonical [`EncodedKey`] from raw bytes with source labeling.
pub fn decode_exact_public_key(
    bytes: &[u8],
    label: &'static str,
) -> Result<EncodedKey, BundleError> {
    let mut r = Reader::new(bytes);
    let key = EncodedKey::decode(&mut r).map_err(|e| BundleError::Source {
        label,
        cause: Box::new(BundleError::Protocol(e)),
    })?;
    r.finish().map_err(|e| BundleError::Source {
        label,
        cause: Box::new(BundleError::Protocol(e)),
    })?;
    Ok(key)
}

/// Enforce that an external witness key suite satisfies every epoch profile in `trusted_hist`.
pub fn enforce_witness_suite_against_history(
    witness_suite: SuiteId,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<(), CryptoError> {
    for ep in trusted_hist.values() {
        match ep.policy().profile {
            ProfileId::Cnsa2 => {
                if witness_suite != SuiteId::Cnsa2MlDsa87 {
                    return Err(CryptoError::SuiteRejectedByProfile(witness_suite));
                }
            }
            ProfileId::Default | ProfileId::StatelessHash => {
                if witness_suite == SuiteId::Ed25519Compat {
                    return Err(CryptoError::SuiteRejectedByProfile(witness_suite));
                }
            }
            ProfileId::Ed25519Compat => {}
        }
    }
    Ok(())
}

/// Verify that every verbatim record's policy digest appears in `sidecar_hist` and that every
/// sidecar epoch matches `trusted_hist` byte-for-byte.
pub fn verify_sidecar_against_trusted_history(
    records: &[Vec<u8>],
    sidecar_hist: &BTreeMap<u64, ValidatedEpoch>,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<(), BundleError> {
    let sidecar_digests: BTreeSet<[u8; 64]> = sidecar_hist
        .values()
        .map(|ep| *ep.policy_digest().as_bytes())
        .collect();
    for (i, raw) in records.iter().enumerate() {
        let common = ParsedRecord::peek_header(raw)
            .and_then(|(_, body, _)| ParsedRecord::peek_common(&body))
            .map_err(|e| BundleError::Evidence(format!("audit.jsonl record {}: {e}", i + 1)))?;
        if !sidecar_digests.contains(&common.policy_digest) {
            return Err(BundleError::Evidence(format!(
                "record {}: referenced policy digest missing from sidecar",
                i + 1
            )));
        }
    }
    compare_sidecar_epochs(sidecar_hist, trusted_hist)
}

/// Verify that every verbatim or redacted journal entry's policy digest appears in `sidecar_hist`
/// and that every sidecar epoch matches `trusted_hist` byte-for-byte.
pub fn verify_redacted_sidecar_against_trusted_history(
    entries: &[JournalEntry],
    sidecar_hist: &BTreeMap<u64, ValidatedEpoch>,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<(), BundleError> {
    let sidecar_digests: BTreeSet<[u8; 64]> = sidecar_hist
        .values()
        .map(|ep| *ep.policy_digest().as_bytes())
        .collect();
    for (i, entry) in entries.iter().enumerate() {
        let policy_digest = match entry {
            JournalEntry::Verbatim(raw) => ParsedRecord::peek_header(raw)
                .and_then(|(_, body, _)| ParsedRecord::peek_common(&body))
                .map(|c| c.policy_digest)
                .map_err(|e| BundleError::Evidence(format!("audit.jsonl record {}: {e}", i + 1)))?,
            JournalEntry::Redacted(stub) => *stub.policy_digest(),
        };
        if !sidecar_digests.contains(&policy_digest) {
            return Err(BundleError::Evidence(format!(
                "record {}: referenced policy digest missing from sidecar",
                i + 1
            )));
        }
    }
    compare_sidecar_epochs(sidecar_hist, trusted_hist)
}

fn compare_sidecar_epochs(
    sidecar_hist: &BTreeMap<u64, ValidatedEpoch>,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<(), BundleError> {
    for (ep_num, sc_ep) in sidecar_hist {
        let tr_ep = trusted_hist.get(ep_num).ok_or_else(|| {
            BundleError::Evidence(format!(
                "sidecar epoch {ep_num} missing from trusted history"
            ))
        })?;
        if sc_ep.policy_bytes() != tr_ep.policy_bytes()
            || sc_ep.trust_bytes() != tr_ep.trust_bytes()
        {
            return Err(BundleError::HistoryMismatch { epoch: *ep_num });
        }
    }
    Ok(())
}

/// Parse an independent checkpoint anchor buffer and apply it to `opts`.
pub fn verify_anchor_bytes(
    bytes: &[u8],
    opts: &mut VerifyOptions,
) -> Result<[u8; 64], BundleError> {
    if bytes.len() > MAX_ANCHOR_BYTES {
        return Err(BundleError::InvalidInput("anchor exceeds 256-byte limit"));
    }
    let (idx, hash) = parse_checkpoint_anchor(bytes)?;
    opts.expected_checkpoint_index = Some(idx);
    opts.expected_checkpoint_hash = Some(hash);
    Ok(raw_sha512(bytes))
}

/// Verify an RFC 9162 witness inclusion proof against `witness_key`, profile constraints, and any
/// previously pinned checkpoint anchor in `opts`.
pub fn verify_witness_proof_bytes(
    proof_bytes: &[u8],
    key_bytes: &[u8],
    deployment: &Deployment,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
    opts: &mut VerifyOptions,
) -> Result<([u8; 64], [u8; 64]), BundleError> {
    let witness_key = decode_exact_public_key(key_bytes, "witness_key")?;
    enforce_witness_suite_against_history(witness_key.suite, trusted_hist)?;
    let verified =
        crate::witness::verify_witness_inclusion_proof(proof_bytes, &witness_key, deployment)?;
    if let (Some(exp_idx), Some(exp_hash)) = (
        opts.expected_checkpoint_index,
        opts.expected_checkpoint_hash,
    ) && (exp_idx != verified.log_index() || &exp_hash != verified.head_record_hash())
    {
        return Err(BundleError::Evidence(
            "supplied --anchor disagrees with verified --witness-proof checkpoint".into(),
        ));
    }
    opts.expected_checkpoint_index = Some(verified.log_index());
    opts.expected_checkpoint_hash = Some(*verified.head_record_hash());
    Ok((raw_sha512(proof_bytes), raw_sha512(key_bytes)))
}

/// Verify a publisher-signed Stage 2 release manifest against `publisher_key_bytes`.
pub fn verify_release_manifest_bytes(
    manifest_bytes: &[u8],
    publisher_key_bytes: &[u8],
) -> Result<(VerifiedReleaseManifest, [u8; 64], [u8; 64]), BundleError> {
    let publisher_key = decode_exact_public_key(publisher_key_bytes, "publisher_key")?;
    let verified = verify_release_manifest(manifest_bytes, &publisher_key)?;
    Ok((
        verified,
        raw_sha512(manifest_bytes),
        raw_sha512(publisher_key_bytes),
    ))
}

/// Verify a complete or redacted evidence bundle strictly from in-memory byte slices (`Spec 0030 §3.1`).
pub fn verify_bundle_bytes(
    input: &BundleBytesInput<'_>,
    requirements: BundleRequirements,
) -> Result<VerifiedBundleOutcome, BundleError> {
    verify_bundle_bytes_with_extras(
        input,
        requirements,
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    )
}

/// Verify an in-memory evidence bundle with optional supplied outputs, effects, and adapter cost verifiers.
pub fn verify_bundle_bytes_with_extras(
    input: &BundleBytesInput<'_>,
    requirements: BundleRequirements,
    supplied_outputs: BTreeMap<ObjectId, Vec<u8>>,
    supplied_effects: BTreeMap<ObjectId, Vec<u8>>,
    adapter_cost_verifiers: BTreeMap<u16, AdapterCostVerifier>,
) -> Result<VerifiedBundleOutcome, BundleError> {
    validate_bundle_flags(input, requirements)?;
    let sidecar_hist = parse_sidecar_labeled("sidecar.bin", input.sidecar)?;
    let trusted_hist = parse_sidecar_labeled("history.bin", input.trusted_history)?;
    let (opts, executable_verified, fingerprints) = build_bundle_verify_state(
        input,
        requirements,
        &trusted_hist,
        supplied_outputs,
        supplied_effects,
        adapter_cost_verifiers,
    )?;
    if requirements.redacted {
        return finish_redacted_bytes(
            input,
            &sidecar_hist,
            &trusted_hist,
            &opts,
            fingerprints,
            executable_verified,
            requirements.require_final_anchor,
        );
    }
    finish_verbatim_bytes(
        input,
        &sidecar_hist,
        &trusted_hist,
        &opts,
        fingerprints,
        executable_verified,
        requirements.require_final_anchor,
    )
}

fn validate_bundle_flags(
    input: &BundleBytesInput<'_>,
    requirements: BundleRequirements,
) -> Result<(), BundleError> {
    if input.omission_manifest.is_some() && !requirements.redacted {
        return Err(BundleError::InvalidInput(
            "--omission-manifest requires --redacted",
        ));
    }
    if input.release_manifest.is_some() && !requirements.strict_verdict {
        return Err(BundleError::InvalidInput(
            "--release-manifest and --publisher-key require --strict-verdict",
        ));
    }
    Ok(())
}

fn build_bundle_verify_state(
    input: &BundleBytesInput<'_>,
    requirements: BundleRequirements,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
    supplied_outputs: BTreeMap<ObjectId, Vec<u8>>,
    supplied_effects: BTreeMap<ObjectId, Vec<u8>>,
    adapter_cost_verifiers: BTreeMap<u16, AdapterCostVerifier>,
) -> Result<(VerifyOptions, bool, BundleFingerprints), BundleError> {
    let intervals = parse_effective_intervals(input.effective_intervals)?;
    let (strict_manifest, manifest_hashes) = match input.release_manifest {
        Some((m, k)) => {
            let (ver, mh, kh) = verify_release_manifest_bytes(m, k)?;
            (Some(ver), (Some(mh), Some(kh)))
        }
        None => (None, (None, None)),
    };
    let executable_verified = requirements.strict_verdict && strict_manifest.is_some();
    let mut opts = VerifyOptions {
        strict_verdict: requirements.strict_verdict,
        strict_manifest,
        require_anchor: requirements.require_anchor,
        require_final_anchor: requirements.require_final_anchor,
        require_strict_read_log: requirements.require_strict_read_log,
        effective_intervals: Some(intervals),
        supplied_outputs,
        supplied_effects,
        adapter_cost_verifiers,
        ..Default::default()
    };
    let anchor_hash = input
        .anchor
        .map(|a| verify_anchor_bytes(a, &mut opts))
        .transpose()?;
    let witness_hashes = match input.witness_proof {
        Some((wp, wk)) => {
            let (ph, kh) =
                verify_witness_proof_bytes(wp, wk, input.deployment, trusted_hist, &mut opts)?;
            (Some(ph), Some(kh))
        }
        None => (None, None),
    };
    let fingerprints = BundleFingerprints {
        deployment: raw_sha512(&input.deployment.to_bytes()),
        journal: raw_sha512(input.jsonl),
        sidecar: raw_sha512(input.sidecar),
        history: raw_sha512(input.trusted_history),
        windows: raw_sha512(input.effective_intervals),
        anchor: anchor_hash,
        witness_proof: witness_hashes.0,
        witness_key: witness_hashes.1,
        release_manifest: manifest_hashes.0,
        publisher_key: manifest_hashes.1,
        omission_manifest: None,
    };
    Ok((opts, executable_verified, fingerprints))
}

fn finish_verbatim_bytes(
    input: &BundleBytesInput<'_>,
    sidecar_hist: &BTreeMap<u64, ValidatedEpoch>,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
    opts: &VerifyOptions,
    fingerprints: BundleFingerprints,
    executable_verified: bool,
    require_final_anchor: bool,
) -> Result<VerifiedBundleOutcome, BundleError> {
    let records =
        parse_canonical_jsonl_reader(input.jsonl).map_err(|cause| BundleError::Source {
            label: "audit.jsonl",
            cause: Box::new(cause),
        })?;
    verify_sidecar_against_trusted_history(&records, sidecar_hist, trusted_hist)?;
    let report = replay_with_location(&records, input.deployment, trusted_hist, opts).map_err(
        |failure| match failure.record {
            Some(record) => BundleError::Replay {
                record,
                cause: failure.cause,
            },
            None => BundleError::Crypto(failure.cause),
        },
    )?;
    Ok(VerifiedBundleOutcome {
        report,
        redacted: None,
        executable_verified,
        require_final_anchor,
        fingerprints,
    })
}

fn parse_sidecar_labeled(
    label: &'static str,
    bytes: &[u8],
) -> Result<BTreeMap<u64, ValidatedEpoch>, BundleError> {
    parse_sidecar_reader(bytes).map_err(|cause| BundleError::Source {
        label,
        cause: Box::new(cause),
    })
}

fn finish_redacted_bytes(
    input: &BundleBytesInput<'_>,
    sidecar_hist: &BTreeMap<u64, ValidatedEpoch>,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
    opts: &VerifyOptions,
    mut fingerprints: BundleFingerprints,
    executable_verified: bool,
    require_final_anchor: bool,
) -> Result<VerifiedBundleOutcome, BundleError> {
    let manifest_raw = input.omission_manifest.ok_or(BundleError::InvalidInput(
        "redacted verification requires omission_manifest bytes",
    ))?;
    let entries = parse_journal_entries(input.jsonl, true)?;
    let manifest_hash = raw_sha512(manifest_raw);
    let manifest = OmissionManifest::from_json_bytes(manifest_raw)?;
    verify_redacted_sidecar_against_trusted_history(&entries, sidecar_hist, trusted_hist)?;
    let redacted_report = verify_redacted_log_from_genesis(
        &entries,
        &manifest,
        input.deployment,
        trusted_hist,
        opts,
    )?;
    fingerprints.omission_manifest = Some(manifest_hash);
    Ok(VerifiedBundleOutcome {
        report: redacted_report.report,
        redacted: Some(RedactedBundleMeta {
            manifest,
            disclosed_actions_replayed: redacted_report.disclosed_actions_replayed,
            withheld_actions_commitment_checked: redacted_report
                .withheld_actions_commitment_checked,
            withheld_outputs_count: redacted_report.withheld_outputs_count,
            withheld_verifications: redacted_report.withheld_verifications,
            manifest_sha512: redacted_report.manifest_sha512,
        }),
        executable_verified,
        require_final_anchor,
        fingerprints,
    })
}
