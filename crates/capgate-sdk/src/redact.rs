//! File-backed producer and policy hook for `Spec 0027 §3.1` redacted audit bundles
//! (`records.jsonl`, `sidecar.bin`, `omission-manifest.json`).

use crate::{
    ReceiptBundle, SdkError, VerificationRequirements,
    evidence::{parse_sidecar, read_input, write_private_custody_file},
};
use capgate_crypto::redaction::{
    JournalEntry, OmissionEntry, OmissionEntryFields, OmissionKind, OmissionManifest,
    OmissionQuotaReservation, RedactedRecordStub, parse_journal_entries,
};
use capgate_crypto::snapshot::{encode_stream_db_key, encode_tombstone_db_key};
use capgate_crypto::{
    EpochInterval, RedactedVerificationReport, StreamKey, TombstoneKey, ValidatedEpoch,
    VerifyOptions, digest_slot, terminal_hop_digest, verify_redacted_log_from_genesis,
};
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, DecisionFrameV1, DecisionKind, Deployment, DomainId,
    EnvelopeKind, EvaluateActionRequestV1, EvaluateActionRequestV2, ObjectId,
    ObservationsRecordBody, ParsedRecord, ReasonCode, RecordDomain, RedactedObservationSlot,
    RequestKind, ResourceScope, TrustRole, decode_envelope, decode_observation_openings,
    encode_redacted_observation_openings, to_hex,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Policy decision for a single `RequestKind::Action` `Auth` record during bundle redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedactionDecision {
    Disclose,
    Withhold { reason: String },
}

/// Authenticated context passed to a redaction policy predicate for one `Action` record.
pub struct ActionRedactionContext<'a> {
    pub log_index: u64,
    pub receipt_id: ObjectId,
    pub submission: &'a ActionSubmission,
    pub decision: &'a DecisionFrameV1,
    pub raw_evidence_bytes: &'a [u8],
}

/// Standard OSS redaction filter matching `capgate audit redact` flags (`Spec 0027 §3.1`).
#[derive(Debug, Clone, Default)]
pub struct RedactionFilter {
    pub keep_paths: Vec<ResourceScope>,
    pub keep_receipts: BTreeSet<ObjectId>,
    pub withhold_all_payloads: bool,
}

impl RedactionFilter {
    pub fn decide(&self, ctx: &ActionRedactionContext<'_>) -> RedactionDecision {
        let call = ctx.submission.action().call();
        let has_payload = call.write_bytes().is_some()
            || call
                .adapter_v2()
                .is_some_and(|a| !a.adapter_body().is_empty());
        if self.withhold_all_payloads && has_payload {
            return RedactionDecision::Withhold {
                reason: "withhold_all_payloads".into(),
            };
        }
        if self.keep_receipts.contains(&ctx.receipt_id) {
            return RedactionDecision::Disclose;
        }
        if !self.keep_paths.is_empty() || !self.keep_receipts.is_empty() {
            let res = call.resource();
            let path_kept = self.keep_paths.iter().any(|p| p.contains(res));
            if !path_kept {
                return RedactionDecision::Withhold {
                    reason: "outside_keep_filter".into(),
                };
            }
            if has_payload {
                return RedactionDecision::Withhold {
                    reason: "default_payload_withhold".into(),
                };
            }
            return RedactionDecision::Disclose;
        }
        if has_payload {
            return RedactionDecision::Withhold {
                reason: "default_payload_withhold".into(),
            };
        }
        RedactionDecision::Disclose
    }

    /// Redact a single observation entry using the same path/payload filter as `Auth` records.
    pub fn decide_observation(&self, call: &capgate_protocol::TypedToolCall) -> RedactionDecision {
        let has_payload = call.write_bytes().is_some()
            || call
                .adapter_v2()
                .is_some_and(|a| !a.adapter_body().is_empty());
        if self.withhold_all_payloads && has_payload {
            return RedactionDecision::Withhold {
                reason: "withhold_all_payloads".into(),
            };
        }
        if !self.keep_paths.is_empty() || !self.keep_receipts.is_empty() {
            let res = call.resource();
            let path_kept = self.keep_paths.iter().any(|p| p.contains(res));
            if !path_kept {
                return RedactionDecision::Withhold {
                    reason: "outside_keep_filter".into(),
                };
            }
        }
        RedactionDecision::Disclose
    }
}

/// Summary returned after producing and self-verifying a redacted audit bundle.
#[derive(Debug, Clone)]
pub struct RedactionSummary {
    pub record_count: u64,
    pub head_hash: [u8; 64],
    pub disclosed_actions_replayed: u64,
    pub withheld_actions_commitment_checked: u64,
    pub manifest_sha512: [u8; 64],
    pub verifier_report: RedactedVerificationReport,
}

/// Source paths for redacting a verified bundle into `out_dir`.
pub struct RedactSourcePaths<'a> {
    pub jsonl: &'a Path,
    pub sidecar: &'a Path,
    pub trusted_history: &'a Path,
    pub effective_intervals: &'a Path,
    pub anchor: Option<&'a Path>,
    pub require_final_anchor: bool,
}

/// Verify a source bundle from genesis, apply `filter`, emit `<out_dir>/{records.jsonl, sidecar.bin,
/// omission-manifest.json}`, and self-verify the emitted redacted bundle before returning.
pub fn redact_audit_bundle(
    src: &RedactSourcePaths<'_>,
    deployment: &Deployment,
    out_dir: &Path,
    filter: &RedactionFilter,
) -> Result<RedactionSummary, SdkError> {
    redact_bundle_with_policies(
        src,
        deployment,
        out_dir,
        |ctx| filter.decide(ctx),
        |call| filter.decide_observation(call),
    )
}

/// Verify a source bundle from genesis, apply a custom `policy` predicate (composable by
/// enterprise compliance redactors such as `EE Spec 0006`), emit `<out_dir>/{records.jsonl,
/// sidecar.bin, omission-manifest.json}`, and self-verify the output before returning.
pub fn redact_bundle_with_policy(
    src: &RedactSourcePaths<'_>,
    deployment: &Deployment,
    out_dir: &Path,
    policy: impl FnMut(&ActionRedactionContext<'_>) -> RedactionDecision,
) -> Result<RedactionSummary, SdkError> {
    redact_bundle_with_policies(src, deployment, out_dir, policy, |_| {
        RedactionDecision::Disclose
    })
}

fn redact_bundle_with_policies(
    src: &RedactSourcePaths<'_>,
    deployment: &Deployment,
    out_dir: &Path,
    mut policy: impl FnMut(&ActionRedactionContext<'_>) -> RedactionDecision,
    mut obs_policy: impl FnMut(&capgate_protocol::TypedToolCall) -> RedactionDecision,
) -> Result<RedactionSummary, SdkError> {
    let full_report = verify_redact_source_bundle(src, deployment)?;
    let raw_jsonl = read_input(src.jsonl)?;
    let sidecar_bytes = read_input(src.sidecar)?;
    let trusted_hist = parse_sidecar(capgate_files::open_regular(src.trusted_history)?)?;
    let intervals = crate::load_effective_intervals(src.effective_intervals)?;
    let entries = parse_journal_entries(&raw_jsonl, false)?;
    let policies_by_digest: BTreeMap<[u8; 64], &ValidatedEpoch> = trusted_hist
        .values()
        .map(|ep| (*ep.policy_digest().as_bytes(), ep))
        .collect();
    let (redacted_jsonl, omissions) = build_redacted_stream(
        &entries,
        deployment,
        &policies_by_digest,
        &mut policy,
        &mut obs_policy,
    )?;
    let manifest = OmissionManifest::new(
        deployment.clone(),
        full_report.record_count,
        full_report.head_hash,
        env!("CARGO_PKG_VERSION").to_owned(),
        omissions,
    )?;
    let manifest_json = manifest.to_canonical_json();
    let anchor = load_redact_anchor(src.anchor)?;
    let verifier_report = self_verify_redacted_bundle(
        redacted_jsonl.as_bytes(),
        manifest_json.as_bytes(),
        deployment,
        &trusted_hist,
        intervals,
        anchor,
        src.require_final_anchor,
    )?;
    write_redacted_dir(
        out_dir,
        redacted_jsonl.as_bytes(),
        &sidecar_bytes,
        manifest_json.as_bytes(),
    )?;
    Ok(RedactionSummary {
        record_count: verifier_report.report.record_count,
        head_hash: verifier_report.report.head_hash,
        disclosed_actions_replayed: verifier_report.disclosed_actions_replayed,
        withheld_actions_commitment_checked: verifier_report.withheld_actions_commitment_checked,
        manifest_sha512: verifier_report.manifest_sha512,
        verifier_report,
    })
}

fn verify_redact_source_bundle(
    src: &RedactSourcePaths<'_>,
    deployment: &Deployment,
) -> Result<capgate_crypto::AuditVerificationReport, SdkError> {
    let bundle = ReceiptBundle {
        jsonl: src.jsonl,
        sidecar: src.sidecar,
        trusted_history: src.trusted_history,
        effective_intervals: src.effective_intervals,
        anchor: src.anchor,
    };
    bundle.verify(
        deployment,
        VerificationRequirements {
            require_anchor: src.anchor.is_some(),
            require_final_anchor: src.require_final_anchor,
            ..Default::default()
        },
    )
}

fn load_redact_anchor(path: Option<&Path>) -> Result<Option<(u64, [u8; 64])>, SdkError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let raw = read_input(path)?;
    Ok(Some(capgate_protocol::parse_checkpoint_anchor(&raw)?))
}

fn self_verify_redacted_bundle(
    redacted_jsonl: &[u8],
    manifest_json: &[u8],
    deployment: &Deployment,
    trusted_hist: &BTreeMap<u64, ValidatedEpoch>,
    intervals: Vec<EpochInterval>,
    anchor: Option<(u64, [u8; 64])>,
    require_final_anchor: bool,
) -> Result<RedactedVerificationReport, SdkError> {
    let parsed_redacted = parse_journal_entries(redacted_jsonl, true)?;
    let parsed_manifest = OmissionManifest::from_json_bytes(manifest_json)?;
    let self_opts = VerifyOptions {
        expected_checkpoint_index: anchor.map(|(idx, _)| idx),
        expected_checkpoint_hash: anchor.map(|(_, h)| h),
        require_anchor: anchor.is_some(),
        require_final_anchor,
        effective_intervals: Some(intervals),
        ..Default::default()
    };
    Ok(verify_redacted_log_from_genesis(
        &parsed_redacted,
        &parsed_manifest,
        deployment,
        trusted_hist,
        &self_opts,
    )?)
}

fn build_redacted_stream(
    entries: &[JournalEntry],
    deployment: &Deployment,
    policies: &BTreeMap<[u8; 64], &ValidatedEpoch>,
    policy: &mut impl FnMut(&ActionRedactionContext<'_>) -> RedactionDecision,
    obs_policy: &mut impl FnMut(&capgate_protocol::TypedToolCall) -> RedactionDecision,
) -> Result<(String, Vec<OmissionEntry>), SdkError> {
    let mut out_jsonl = String::new();
    let mut omissions = Vec::new();
    for entry in entries {
        let JournalEntry::Verbatim(raw) = entry else {
            return Err(SdkError::InvalidInput(
                "cannot re-redact an already redacted bundle",
            ));
        };
        let (domain, body, _) = ParsedRecord::peek_header(raw)?;
        if domain == RecordDomain::Observations {
            redact_observations_record(
                raw,
                &body,
                policies,
                obs_policy,
                &mut out_jsonl,
                &mut omissions,
            )?;
            continue;
        }
        if domain != RecordDomain::Auth {
            out_jsonl.push_str(&format!("{{\"record\":\"{}\"}}\n", to_hex(raw)));
            continue;
        }
        redact_auth_record(
            raw,
            &body,
            deployment,
            policies,
            policy,
            &mut out_jsonl,
            &mut omissions,
        )?;
    }
    Ok((out_jsonl, omissions))
}

fn redact_auth_record(
    raw: &[u8],
    body: &[u8],
    deployment: &Deployment,
    policies: &BTreeMap<[u8; 64], &ValidatedEpoch>,
    policy: &mut impl FnMut(&ActionRedactionContext<'_>) -> RedactionDecision,
    out_jsonl: &mut String,
    omissions: &mut Vec<OmissionEntry>,
) -> Result<(), SdkError> {
    let auth = AuthRecordBody::decode_exact(body)?;
    if auth.request_kind != RequestKind::Action {
        out_jsonl.push_str(&format!("{{\"record\":\"{}\"}}\n", to_hex(raw)));
        return Ok(());
    }
    let sub = ActionSubmission::decode_exact(&auth.evidence)?;
    let (_, dec_payload) = decode_envelope(&auth.decision)?;
    let dec = DecisionFrameV1::decode_exact(dec_payload)?;
    let ctx = ActionRedactionContext {
        log_index: auth.common.log_index,
        receipt_id: auth.receipt_id,
        submission: &sub,
        decision: &dec,
        raw_evidence_bytes: &auth.evidence,
    };
    match policy(&ctx) {
        RedactionDecision::Disclose => {
            out_jsonl.push_str(&format!("{{\"record\":\"{}\"}}\n", to_hex(raw)));
        }
        RedactionDecision::Withhold { reason } => {
            let record_hash = compute_verified_record_hash(raw, &auth.common, policies)?;
            let stub = RedactedRecordStub::new(
                auth.common.log_index,
                record_hash,
                auth.common.recorded_at,
                auth.common.policy_digest,
                auth.common.signer_kid,
                auth.common.previous_record_hash,
                auth.receipt_id,
            )?;
            let omission =
                build_action_omission(&auth, &sub, &dec, deployment, record_hash, reason)?;
            out_jsonl.push_str(&stub.to_jsonl_line());
            omissions.push(omission);
        }
    }
    Ok(())
}

fn compute_verified_record_hash(
    raw: &[u8],
    common: &capgate_protocol::RecordCommon,
    policies: &BTreeMap<[u8; 64], &ValidatedEpoch>,
) -> Result<[u8; 64], SdkError> {
    let ep = policies
        .get(&common.policy_digest)
        .ok_or_else(|| SdkError::Evidence("record references unknown policy_digest".into()))?;
    let signer = ep.lookup_key(
        &common.signer_kid,
        TrustRole::ReceiptSigner,
        common.recorded_at,
    )?;
    Ok(capgate_crypto::compute_record_hash(signer.key.suite, raw)?.into_bytes())
}

fn redact_observations_record(
    raw: &[u8],
    body: &[u8],
    policies: &BTreeMap<[u8; 64], &ValidatedEpoch>,
    obs_policy: &mut impl FnMut(&capgate_protocol::TypedToolCall) -> RedactionDecision,
    out_jsonl: &mut String,
    omissions: &mut Vec<OmissionEntry>,
) -> Result<(), SdkError> {
    let obs = ObservationsRecordBody::decode_exact(body)?;
    let common = obs.common();
    let ep = policies
        .get(&common.policy_digest)
        .ok_or_else(|| SdkError::Evidence("record references unknown policy_digest".into()))?;
    let signer = ep.lookup_key(
        &common.signer_kid,
        TrustRole::ReceiptSigner,
        common.recorded_at,
    )?;
    let parsed = ParsedRecord::finish_with_suite(raw, signer.key.suite)?;
    let openings_bytes = parsed
        .openings
        .as_deref()
        .ok_or_else(|| SdkError::Evidence("Observations record missing openings".into()))?;
    let openings = decode_observation_openings(openings_bytes, obs.batch().count())?;
    let (slots, omitted_positions, omitted_bytes, first_reason) =
        filter_observation_openings(openings, obs_policy);
    if omitted_positions.is_empty() {
        out_jsonl.push_str(&format!("{{\"record\":\"{}\"}}\n", to_hex(raw)));
        return Ok(());
    }
    let redacted_openings = encode_redacted_observation_openings(&slots);
    let (redacted_raw, prefix_len) =
        ParsedRecord::encode_observations_raw(&parsed.body, &parsed.signature, &redacted_openings)?;
    let record_hash = digest_slot(
        signer.key.suite,
        DomainId::RecordDigest,
        &redacted_raw[..prefix_len],
    )
    .into_bytes();
    out_jsonl.push_str(&format!("{{\"record\":\"{}\"}}\n", to_hex(&redacted_raw)));
    omissions.push(build_observation_omission(
        &obs,
        record_hash,
        omitted_bytes,
        first_reason,
        omitted_positions,
    )?);
    Ok(())
}

fn filter_observation_openings(
    openings: Vec<capgate_protocol::ObservationOpening>,
    obs_policy: &mut impl FnMut(&capgate_protocol::TypedToolCall) -> RedactionDecision,
) -> (Vec<RedactedObservationSlot>, Vec<u16>, u64, Option<String>) {
    let mut slots = Vec::with_capacity(openings.len());
    let mut omitted_positions = Vec::new();
    let mut omitted_bytes = 0u64;
    let mut first_reason: Option<String> = None;
    for (idx, opening) in openings.into_iter().enumerate() {
        match obs_policy(opening.request().call()) {
            RedactionDecision::Disclose => {
                slots.push(RedactedObservationSlot::Disclosed(Box::new(opening)));
            }
            RedactionDecision::Withhold { reason } => {
                omitted_positions.push(idx as u16);
                omitted_bytes += (opening.request().to_bytes().len()
                    + capgate_protocol::ObservationResult::WIRE_BYTES)
                    as u64;
                if first_reason.is_none() {
                    first_reason = Some(reason);
                }
                slots.push(RedactedObservationSlot::Withheld);
            }
        }
    }
    (slots, omitted_positions, omitted_bytes, first_reason)
}

fn build_observation_omission(
    obs: &ObservationsRecordBody,
    record_hash: [u8; 64],
    omitted_bytes: u64,
    first_reason: Option<String>,
    omitted_positions: Vec<u16>,
) -> Result<OmissionEntry, SdkError> {
    Ok(OmissionEntry::new(OmissionEntryFields {
        log_index: obs.common().log_index,
        record_hash,
        receipt_id: obs.batch().batch_id(),
        kind: OmissionKind::ObservationOpening,
        action_digest: [0u8; 64],
        chain_digest: *obs.batch().chain_digest(),
        omitted_byte_len: omitted_bytes,
        reason: first_reason.unwrap_or_else(|| "redacted_observation".into()),
        decision: DecisionKind::Allow,
        reason_code: ReasonCode::Ok,
        backend: obs.backend(),
        host_flags: 0,
        stream_key_bytes: None,
        stream_seq_after: None,
        reserved_quotas: Vec::new(),
        omitted_positions,
    })?)
}

fn build_action_omission(
    auth: &AuthRecordBody,
    sub: &ActionSubmission,
    dec: &DecisionFrameV1,
    deployment: &Deployment,
    record_hash: [u8; 64],
    reason: String,
) -> Result<OmissionEntry, SdkError> {
    let (env_kind, action_digest, chain_digest, req_cost) =
        decode_eval_request_meta(&auth.eval_request)?;
    let (stream_key_bytes, stream_seq_after, reserved_quotas) =
        collect_allow_omission_state(sub, dec, deployment, env_kind, req_cost)?;
    Ok(OmissionEntry::new(OmissionEntryFields {
        log_index: auth.common.log_index,
        record_hash,
        receipt_id: auth.receipt_id,
        kind: OmissionKind::ActionSubmission,
        action_digest,
        chain_digest,
        omitted_byte_len: auth.evidence.len() as u64,
        reason,
        decision: dec.decision,
        reason_code: dec.reason,
        backend: auth.backend,
        host_flags: auth.host_flags,
        stream_key_bytes,
        stream_seq_after,
        reserved_quotas,
        omitted_positions: Vec::new(),
    })?)
}

type EvalRequestMeta = (EnvelopeKind, [u8; 64], [u8; 64], [u64; 2]);

fn decode_eval_request_meta(eval_request: &[u8]) -> Result<EvalRequestMeta, SdkError> {
    let (env_kind, req_payload) = decode_envelope(eval_request)?;
    match env_kind {
        EnvelopeKind::EvaluateActionV1 => {
            let req = EvaluateActionRequestV1::decode_exact(req_payload)?;
            Ok((
                env_kind,
                *req.action_digest().as_bytes(),
                *req.chain_digest().as_bytes(),
                [0u64; 2],
            ))
        }
        EnvelopeKind::EvaluateActionV2 => {
            let req = EvaluateActionRequestV2::decode_exact(req_payload)?;
            Ok((
                env_kind,
                *req.action_digest().as_bytes(),
                *req.chain_digest().as_bytes(),
                *req.req_cost(),
            ))
        }
        _ => Err(SdkError::Evidence(
            "unexpected eval_request envelope on Action Auth record".into(),
        )),
    }
}

type AllowOmissionState = (Option<Vec<u8>>, Option<u64>, Vec<OmissionQuotaReservation>);

fn collect_allow_omission_state(
    sub: &ActionSubmission,
    dec: &DecisionFrameV1,
    deployment: &Deployment,
    env_kind: EnvelopeKind,
    req_cost: [u64; 2],
) -> Result<AllowOmissionState, SdkError> {
    if dec.decision != DecisionKind::Allow {
        return Ok((None, None, Vec::new()));
    }
    let hops = sub.chain().hops();
    let root_kid = hops[0].body().parent_kid;
    let sk = StreamKey {
        deployment_bytes: deployment.to_bytes(),
        root_kid,
        chain_id: sub.action().chain_id(),
        terminal_hop_digest: terminal_hop_digest(sub.chain()),
        leaf_kid: *sub.action().leaf_kid(),
    };
    let mut rqs = Vec::new();
    if env_kind == EnvelopeKind::EvaluateActionV2 {
        for hop_rec in hops {
            if hop_rec.quotas().is_empty() {
                continue;
            }
            let mask = hop_rec
                .quotas()
                .iter()
                .fold(0u8, |acc, q| acc | (1u8 << q.slot_id()));
            let tk = TombstoneKey::from_hop(deployment, root_kid, hop_rec.body());
            rqs.push(OmissionQuotaReservation::new(
                encode_tombstone_db_key(&tk),
                mask,
                req_cost,
            )?);
        }
    }
    Ok((Some(encode_stream_db_key(&sk)), Some(dec.next_seq), rqs))
}

fn write_redacted_dir(
    out_dir: &Path,
    records_jsonl: &[u8],
    sidecar_bytes: &[u8],
    manifest_json: &[u8],
) -> Result<(), SdkError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(out_dir)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new().create(out_dir)?;
    }
    let write_all = || -> Result<(), SdkError> {
        write_private_custody_file(&out_dir.join("records.jsonl"), records_jsonl)?;
        write_private_custody_file(&out_dir.join("sidecar.bin"), sidecar_bytes)?;
        write_private_custody_file(&out_dir.join("omission-manifest.json"), manifest_json)?;
        #[cfg(unix)]
        if let Ok(dir_fd) = std::fs::File::open(out_dir) {
            let _ = dir_fd.sync_all();
        }
        Ok(())
    };
    if let Err(err) = write_all() {
        let _ = std::fs::remove_dir_all(out_dir);
        return Err(err);
    }
    Ok(())
}
