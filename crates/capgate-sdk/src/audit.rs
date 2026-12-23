//! Offline views over verified v1 history. Never include submitted contents
//! or key material in an event. A caller can inspect originals by log index.
pub use crate::verified_inputs::{ExternalProofPaths, Fingerprints, RedactedAuditMeta};
use crate::{ReceiptBundle, SdkError, VerificationRequirements, verified_inputs::VerifiedInputs};
use capgate_crypto::redaction::{JournalEntry, OmissionKind};
use capgate_crypto::{AuditVerificationReport, TombstoneKey};
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, CallOperation, DecisionFrameV1, DecisionKind, Deployment,
    DispatchRecordBody, EnvelopeKind, EvaluateActionRequestV1, EvaluateActionRequestV2,
    ExecOutcome, ExecRecordBody, NAMESPACE_FILESYSTEM, ObjectId, ParsedRecord, ReasonCode,
    ReconcileRecordBody, RecordDomain, RequestKind, ResourceScope, RevokeSubmission,
    decode_envelope,
};
use sha2::{Digest, Sha512};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

impl ReceiptBundle<'_> {
    /// Replay the complete log before building any index or applying a query.
    /// Output bytes are supplied independently and verified against signed digests.
    pub fn investigate(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        outputs: BTreeMap<ObjectId, Vec<u8>>,
    ) -> Result<Investigation, SdkError> {
        self.investigate_with_inputs(deployment, requirements, outputs, BTreeMap::new())
    }

    /// Replay the complete log and additionally verify caller-signed `write_file` input payloads
    /// against independently supplied candidate files (without claiming post-write disk storage).
    pub fn investigate_with_inputs(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        outputs: BTreeMap<ObjectId, Vec<u8>>,
        supplied_inputs: BTreeMap<ObjectId, Vec<u8>>,
    ) -> Result<Investigation, SdkError> {
        self.investigate_with_effects(
            deployment,
            requirements,
            outputs,
            supplied_inputs,
            BTreeMap::new(),
        )
    }

    /// Replay the complete log and additionally verify both caller-signed inputs and host/adapter-signed
    /// post-mutation `effect_digest` commitments against supplied candidate files (Spec 0019 §2.E).
    pub fn investigate_with_effects(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        outputs: BTreeMap<ObjectId, Vec<u8>>,
        supplied_inputs: BTreeMap<ObjectId, Vec<u8>>,
        supplied_effects: BTreeMap<ObjectId, Vec<u8>>,
    ) -> Result<Investigation, SdkError> {
        self.investigate_with_release_manifest(
            deployment,
            requirements,
            None,
            outputs,
            supplied_inputs,
            supplied_effects,
        )
    }

    /// Replay the complete log for forensic investigation with an optional
    /// `(release_manifest_path, publisher_key_path)` pair for `--strict-verdict` (`Spec 0020 §3.3`).
    pub fn investigate_with_release_manifest(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        release_manifest: Option<(&Path, &Path)>,
        outputs: BTreeMap<ObjectId, Vec<u8>>,
        supplied_inputs: BTreeMap<ObjectId, Vec<u8>>,
        supplied_effects: BTreeMap<ObjectId, Vec<u8>>,
    ) -> Result<Investigation, SdkError> {
        let mut verified = self.verify_inputs_with_release_manifest(
            deployment,
            requirements,
            release_manifest,
            outputs,
            supplied_effects,
        )?;
        verified.fingerprints.inputs = supplied_inputs
            .iter()
            .map(|(&k, v)| (k, Sha512::digest(v).into()))
            .collect();
        Investigation::from_verified_with_inputs(deployment, verified, &supplied_inputs)
    }

    /// Replay the complete log for forensic investigation with optional `(witness_proof, witness_key)`
    /// and `(release_manifest, publisher_key)` pairs (`EE Spec 0005 §3.1`, `Spec 0020 §3.3`).
    pub fn investigate_with_external_proofs(
        &self,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        external_proofs: ExternalProofPaths<'_>,
        outputs: BTreeMap<ObjectId, Vec<u8>>,
        supplied_inputs: BTreeMap<ObjectId, Vec<u8>>,
        supplied_effects: BTreeMap<ObjectId, Vec<u8>>,
    ) -> Result<Investigation, SdkError> {
        let mut verified = self.verify_inputs_with_external_proofs(
            deployment,
            requirements,
            external_proofs,
            outputs,
            supplied_effects,
        )?;
        verified.fingerprints.inputs = supplied_inputs
            .iter()
            .map(|(&k, v)| (k, Sha512::digest(v).into()))
            .collect();
        Investigation::from_verified_with_inputs(deployment, verified, &supplied_inputs)
    }

    /// Replay a redacted audit bundle (`Spec 0027 §3.1`) paired with `omission-manifest.json`
    /// for offline incident explanation.
    pub fn investigate_redacted_with_external_proofs(
        &self,
        omission_manifest: &Path,
        deployment: &Deployment,
        requirements: VerificationRequirements,
        external_proofs: ExternalProofPaths<'_>,
        supplied: SuppliedEvidenceBytes,
    ) -> Result<Investigation, SdkError> {
        let mut verified = self.verify_redacted_inputs_with_external_proofs(
            omission_manifest,
            deployment,
            requirements,
            external_proofs,
            supplied.outputs,
            supplied.effects,
        )?;
        verified.fingerprints.inputs = supplied
            .inputs
            .iter()
            .map(|(&k, v)| (k, Sha512::digest(v).into()))
            .collect();
        Investigation::from_verified_with_inputs(deployment, verified, &supplied.inputs)
    }
}

/// Independently supplied output, write-input, and post-mutation effect candidate bytes for audit.
#[derive(Default)]
pub struct SuppliedEvidenceBytes {
    pub outputs: BTreeMap<ObjectId, Vec<u8>>,
    pub inputs: BTreeMap<ObjectId, Vec<u8>>,
    pub effects: BTreeMap<ObjectId, Vec<u8>>,
}

/// Local lookup identifier. Match the permanent tombstone identity, not a
/// revocation ID alone, even when sibling issuers choose identical IDs.
pub type GrantId = [u8; 64];

fn grant_id(deployment: &Deployment, root: [u8; 32], hop: &capgate_protocol::HopBody) -> GrantId {
    TombstoneKey::from_hop(deployment, root, hop).grant_id()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Denied(ReasonCode),
    Pending,
    Claimed {
        index: u64,
        attempt: ObjectId,
    },
    Reported {
        index: u64,
        attempt: ObjectId,
        outcome: ExecOutcome,
        output_verified: bool,
    },
    Reconciled {
        index: u64,
        attempt: ObjectId,
        outcome: ExecOutcome,
        output_verified: bool,
    },
}

pub(crate) enum EvalRequest {
    V1(Box<EvaluateActionRequestV1>),
    V2(Box<EvaluateActionRequestV2>),
}

pub struct Action {
    pub index: u64,
    pub recorded_at: u64,
    pub policy: [u8; 64],
    pub receipt: ObjectId,
    pub operation_id: ObjectId,
    pub leaf: [u8; 32],
    pub chain: ObjectId,
    pub namespace_id: u16,
    pub operation: Option<CallOperation>,
    pub requested_caps: u64,
    pub operation_label: String,
    pub grants: Vec<GrantId>,
    pub progress: Progress,
    pub decision: DecisionKind,
    pub reason: ReasonCode,
    pub input_verified: bool,
    pub effect_digest: Option<[u8; 64]>,
    pub effect_verified: bool,
    issued_at: u64,
    pop_signature_len: usize,
    submission_sha512: [u8; 64],
    write_content_sha512: Option<[u8; 64]>,
    pub(crate) request: EvalRequest,
}

impl Action {
    pub fn resource(&self) -> &ResourceScope {
        match &self.request {
            EvalRequest::V1(r) => r.req_resource(),
            EvalRequest::V2(r) => r.req_resource(),
        }
    }
    pub fn prior_sequence(&self) -> u64 {
        match &self.request {
            EvalRequest::V1(r) => r.state_seq(),
            EvalRequest::V2(r) => r.state_seq(),
        }
    }
    pub fn action_seq(&self) -> u64 {
        match &self.request {
            EvalRequest::V1(r) => r.action_seq(),
            EvalRequest::V2(r) => r.action_seq(),
        }
    }
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }
    pub fn pop_signature_len(&self) -> usize {
        self.pop_signature_len
    }
    pub fn submission_sha512(&self) -> &[u8; 64] {
        &self.submission_sha512
    }
    pub fn write_content_sha512(&self) -> Option<&[u8; 64]> {
        self.write_content_sha512.as_ref()
    }
    pub fn effect_digest(&self) -> Option<&[u8; 64]> {
        self.effect_digest.as_ref()
    }
    pub fn previously_revoked(&self) -> bool {
        match &self.request {
            EvalRequest::V1(r) => r.state_revoked(),
            EvalRequest::V2(r) => r.state_revoked(),
        }
    }
    pub fn leaf_scope(&self) -> &ResourceScope {
        match &self.request {
            EvalRequest::V1(r) => r.hop_scopes()[r.hop_count() as usize - 1]
                .as_ref()
                .expect("validated active hop"),
            EvalRequest::V2(r) => r.hop_includes()[r.hop_count() as usize - 1]
                .as_ref()
                .expect("validated active hop"),
        }
    }

    pub fn req_cost(&self) -> [u64; capgate_protocol::MAX_QUOTA_SLOTS] {
        match &self.request {
            EvalRequest::V1(_) => [0; capgate_protocol::MAX_QUOTA_SLOTS],
            EvalRequest::V2(r) => *r.req_cost(),
        }
    }

    pub fn leaf_excludes(&self) -> Vec<ResourceScope> {
        match &self.request {
            EvalRequest::V1(_) => Vec::new(),
            EvalRequest::V2(r) => {
                let i = r.hop_count() as usize - 1;
                let cnt = r.hop_exclude_counts()[i] as usize;
                (0..cnt).filter_map(|j| r.hop_excludes()[i][j]).collect()
            }
        }
    }

    pub fn leaf_quotas(&self) -> Vec<capgate_protocol::QuotaLimit> {
        match &self.request {
            EvalRequest::V1(_) => Vec::new(),
            EvalRequest::V2(r) => {
                let i = r.hop_count() as usize - 1;
                let mut out = Vec::new();
                for s in 0..capgate_protocol::MAX_QUOTA_SLOTS {
                    if r.hop_quota_active()[i][s]
                        && let Ok(ql) = capgate_protocol::QuotaLimit::new(
                            s as u8,
                            r.hop_quota_per_call()[i][s],
                            r.hop_quota_total()[i][s],
                        )
                    {
                        out.push(ql);
                    }
                }
                out
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventKind {
    Authorization(ObjectId),
    RedactedAuthorization {
        receipt: ObjectId,
        decision: DecisionKind,
        reason: ReasonCode,
    },
    Dispatch {
        receipt: ObjectId,
        attempt: ObjectId,
    },
    Outcome {
        receipt: ObjectId,
        attempt: ObjectId,
        outcome: ExecOutcome,
        output_verified: bool,
    },
    Reconcile {
        receipt: ObjectId,
        attempt: ObjectId,
        resolved_outcome: ExecOutcome,
        output_verified: bool,
    },
    Revocation {
        receipt: ObjectId,
        order: ObjectId,
        grant: GrantId,
    },
    Checkpoint,
    Observation {
        batch_id: ObjectId,
        entry_index: u16,
        seq: u64,
        chain: ObjectId,
        leaf: [u8; 32],
        operation_label: String,
        resource: Option<ResourceScope>,
        decided_at: u64,
        outcome: Option<ExecOutcome>,
        recovered: bool,
        withheld: bool,
    },
    ObservationSessionMarker {
        batch_id: ObjectId,
        chain: ObjectId,
        leaf: [u8; 32],
        flags: u8,
    },
}

pub struct Event {
    pub index: u64,
    pub recorded_at: u64,
    pub kind: EventKind,
    pub covered: bool,
    pub record_sha512: [u8; 64],
}

#[derive(Default)]
pub struct Query {
    pub receipt: Option<ObjectId>,
    pub operation_id: Option<ObjectId>,
    pub grant: Option<GrantId>,
    pub operation: Option<CallOperation>,
    pub resource: Option<ResourceScope>,
    /// Optional secondary namespace match when a bare path filter matches either `FsPath` or `ResourcePath`.
    pub resource_alt: Option<ResourceScope>,
    /// Half-open range of recorded times. Matching actions retain their
    /// complete lifecycle and relevant revocations outside the range.
    pub since: Option<u64>,
    pub until: Option<u64>,
}

/// Metadata view for an `Action` authorization whose submission was withheld via `OmissionManifest`.
#[derive(Debug, Clone)]
pub struct RedactedActionInfo {
    pub index: u64,
    pub recorded_at: u64,
    pub receipt: ObjectId,
    pub decision: DecisionKind,
    pub reason: ReasonCode,
    pub omitted_reason: String,
    pub action_digest: [u8; 64],
    pub chain_digest: [u8; 64],
    pub omitted_byte_len: u64,
    pub progress: Progress,
    pub effect_digest: Option<[u8; 64]>,
    pub effect_verified: bool,
}

pub struct Investigation {
    deployment: Deployment,
    report: AuditVerificationReport,
    inputs: Fingerprints,
    executable_verified: bool,
    redacted: Option<RedactedAuditMeta>,
    events: Vec<Event>,
    actions: BTreeMap<ObjectId, Action>,
    redacted_actions: BTreeMap<ObjectId, RedactedActionInfo>,
    verified_inputs: BTreeSet<ObjectId>,
    raw_submissions: BTreeMap<ObjectId, Vec<u8>>,
}

impl Investigation {
    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub fn inputs(&self) -> &Fingerprints {
        &self.inputs
    }
    pub fn report(&self) -> &AuditVerificationReport {
        &self.report
    }
    pub const fn executable_verified(&self) -> bool {
        self.executable_verified
    }
    pub fn redacted(&self) -> Option<&RedactedAuditMeta> {
        self.redacted.as_ref()
    }
    pub fn redacted_action(&self, receipt: ObjectId) -> Option<&RedactedActionInfo> {
        self.redacted_actions.get(&receipt)
    }
    pub fn verified_input_ids(&self) -> &BTreeSet<ObjectId> {
        &self.verified_inputs
    }
    pub fn verified_effect_ids(&self) -> &BTreeSet<ObjectId> {
        &self.report.verified_effect_ids
    }
    /// Explicit opt-in accessor returning the verified raw `ActionSubmission` bytes for `receipt`
    /// so authorized SDK investigators can inspect caller-signed originals without re-parsing JSONL.
    pub fn verified_action_submission(&self, receipt: ObjectId) -> Option<&[u8]> {
        self.raw_submissions.get(&receipt).map(Vec::as_slice)
    }
    pub fn latest_checkpoint(&self) -> Option<u64> {
        self.events
            .iter()
            .rev()
            .find(|e| e.kind == EventKind::Checkpoint)
            .map(|e| e.index)
    }
    pub fn action(&self, receipt: ObjectId) -> Option<&Action> {
        self.actions.get(&receipt)
    }
    pub fn actions(&self) -> impl Iterator<Item = &Action> {
        self.events.iter().filter_map(|event| match event.kind {
            EventKind::Authorization(receipt) => self.action(receipt),
            _ => None,
        })
    }

    pub fn timeline(&self, query: &Query) -> Result<Vec<&Event>, SdkError> {
        if query.since.zip(query.until).is_some_and(|(a, b)| a >= b) {
            return Err(SdkError::InvalidTimeRange);
        }
        let in_range =
            |at| query.since.is_none_or(|t| at >= t) && query.until.is_none_or(|t| at < t);
        let (receipts, grants) = self.collect_matching_receipts_and_grants(query, &in_range);
        let no_action_filter =
            query.resource.is_none() && query.operation.is_none() && query.operation_id.is_none();
        Ok(self
            .events
            .iter()
            .filter(|event| {
                event_included_in_timeline(
                    event,
                    query,
                    &receipts,
                    &grants,
                    no_action_filter,
                    &in_range,
                )
            })
            .collect())
    }

    fn collect_matching_receipts_and_grants(
        &self,
        query: &Query,
        in_range: &dyn Fn(u64) -> bool,
    ) -> (BTreeSet<ObjectId>, BTreeSet<GrantId>) {
        let mut receipts = BTreeSet::new();
        let mut grants = BTreeSet::new();
        for event in &self.events {
            if !in_range(event.recorded_at) {
                continue;
            }
            let Some(id) = event_action_receipt(&event.kind) else {
                continue;
            };
            if let Some(action) = self.actions.get(&id) {
                if action_matches_query(action, id, query) {
                    receipts.insert(id);
                    grants.extend(action.grants.iter().copied());
                }
            } else if self.redacted_actions.contains_key(&id)
                && query.receipt.is_none_or(|r| r == id)
                && query.operation_id.is_none()
                && query.grant.is_none()
                && query.resource.is_none()
                && query.operation.is_none()
            {
                receipts.insert(id);
            }
        }
        (receipts, grants)
    }

    pub(crate) fn from_verified_with_inputs(
        deployment: &Deployment,
        input: VerifiedInputs,
        supplied_inputs: &BTreeMap<ObjectId, Vec<u8>>,
    ) -> Result<Self, SdkError> {
        let covered = input.report.record_count - input.report.unanchored_suffix_records;
        let omission_by_idx: BTreeMap<u64, _> = input
            .redacted
            .as_ref()
            .map(|r| {
                r.manifest
                    .omissions()
                    .iter()
                    .filter(|o| o.kind() == OmissionKind::ActionSubmission)
                    .map(|o| (o.log_index(), o.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let mut audit = Self {
            deployment: deployment.clone(),
            report: input.report,
            inputs: input.fingerprints,
            executable_verified: input.executable_verified,
            redacted: input.redacted,
            actions: BTreeMap::new(),
            redacted_actions: BTreeMap::new(),
            events: Vec::with_capacity(input.entries.len()),
            verified_inputs: BTreeSet::new(),
            raw_submissions: BTreeMap::new(),
        };
        for entry in input.entries {
            match entry {
                JournalEntry::Verbatim(raw) => {
                    audit.push_verbatim_entry(deployment, &raw, covered, supplied_inputs)?;
                }
                JournalEntry::Redacted(stub) => {
                    audit.push_redacted_stub_entry(&stub, covered, &omission_by_idx)?;
                }
            }
        }
        if audit.verified_inputs.len() != supplied_inputs.len() {
            return Err(SdkError::InvalidInput(
                "supplied write input receipt missing from verified journal",
            ));
        }
        Ok(audit)
    }

    fn push_verbatim_entry(
        &mut self,
        deployment: &Deployment,
        raw: &[u8],
        covered: u64,
        supplied_inputs: &BTreeMap<ObjectId, Vec<u8>>,
    ) -> Result<(), SdkError> {
        let (domain, body, _) = ParsedRecord::peek_header(raw)?;
        let common = ParsedRecord::peek_common(&body)?;
        let index = common.log_index;
        let rec_sha: [u8; 64] = Sha512::digest(raw).into();
        if domain == RecordDomain::Observations {
            return self.push_observations_events(
                raw,
                &body,
                index,
                common.recorded_at,
                index <= covered,
                rec_sha,
            );
        }
        let kind = self.decode_record_event(deployment, domain, &body, index, supplied_inputs)?;
        self.events.push(Event {
            index,
            recorded_at: common.recorded_at,
            kind,
            covered: index <= covered,
            record_sha512: rec_sha,
        });
        Ok(())
    }

    fn push_observations_events(
        &mut self,
        raw: &[u8],
        body: &[u8],
        index: u64,
        recorded_at: u64,
        covered: bool,
        record_sha512: [u8; 64],
    ) -> Result<(), SdkError> {
        let obs = capgate_protocol::ObservationsRecordBody::decode_exact(body)?;
        let batch = obs.batch();
        let chain = capgate_protocol::DelegationChain::decode_exact(obs.chain_bytes())?;
        let chain_id = chain.hops()[0].body().chain_id;
        let leaf = *batch.leaf_kid();
        if batch.count() == 0 {
            self.events.push(Event {
                index,
                recorded_at,
                kind: EventKind::ObservationSessionMarker {
                    batch_id: batch.batch_id(),
                    chain: chain_id,
                    leaf,
                    flags: batch.flags(),
                },
                covered,
                record_sha512,
            });
            return Ok(());
        }
        let slots = decode_verified_observation_slots(raw, batch.count())?;
        for (i, slot) in slots.into_iter().enumerate() {
            self.events.push(Event {
                index,
                recorded_at,
                kind: build_observation_event_kind(batch, chain_id, leaf, i, recorded_at, slot),
                covered,
                record_sha512,
            });
        }
        if batch.is_closed() || batch.is_opened() {
            self.events.push(Event {
                index,
                recorded_at,
                kind: EventKind::ObservationSessionMarker {
                    batch_id: batch.batch_id(),
                    chain: chain_id,
                    leaf,
                    flags: batch.flags(),
                },
                covered,
                record_sha512,
            });
        }
        Ok(())
    }

    fn push_redacted_stub_entry(
        &mut self,
        stub: &capgate_crypto::redaction::RedactedRecordStub,
        covered: u64,
        omission_by_idx: &BTreeMap<u64, capgate_crypto::redaction::OmissionEntry>,
    ) -> Result<(), SdkError> {
        let index = stub.log_index();
        let om = omission_by_idx.get(&index).ok_or(SdkError::InvalidInput(
            "redacted record missing verified omission entry",
        ))?;
        let progress = if om.decision() == DecisionKind::Allow {
            Progress::Pending
        } else if om.decision() == DecisionKind::Deny {
            Progress::Denied(om.reason_code())
        } else {
            return Err(SdkError::InvalidInput("unexpected redacted revocation"));
        };
        self.redacted_actions.insert(
            stub.receipt_id(),
            RedactedActionInfo {
                index,
                recorded_at: stub.recorded_at(),
                receipt: stub.receipt_id(),
                decision: om.decision(),
                reason: om.reason_code(),
                omitted_reason: om.reason().to_owned(),
                action_digest: *om.action_digest(),
                chain_digest: *om.chain_digest(),
                omitted_byte_len: om.omitted_byte_len(),
                progress,
                effect_digest: None,
                effect_verified: false,
            },
        );
        self.events.push(Event {
            index,
            recorded_at: stub.recorded_at(),
            kind: EventKind::RedactedAuthorization {
                receipt: stub.receipt_id(),
                decision: om.decision(),
                reason: om.reason_code(),
            },
            covered: index <= covered,
            record_sha512: *stub.record_hash(),
        });
        Ok(())
    }

    fn decode_record_event(
        &mut self,
        deployment: &Deployment,
        domain: RecordDomain,
        body: &[u8],
        index: u64,
        supplied_inputs: &BTreeMap<ObjectId, Vec<u8>>,
    ) -> Result<EventKind, SdkError> {
        match domain {
            RecordDomain::Auth => self.authorization(
                deployment,
                AuthRecordBody::decode_exact(body)?,
                supplied_inputs,
            ),
            RecordDomain::Dispatch => {
                let claim = DispatchRecordBody::decode_exact(body)?;
                let (receipt, attempt) = (claim.auth_receipt_id, claim.attempt_id);
                self.set_progress(receipt, Progress::Claimed { index, attempt })?;
                Ok(EventKind::Dispatch { receipt, attempt })
            }
            RecordDomain::Exec => {
                self.record_exec_event(ExecRecordBody::decode_exact(body)?, index)
            }
            RecordDomain::Reconcile => {
                self.record_reconcile_event(ReconcileRecordBody::decode_exact(body)?, index)
            }
            RecordDomain::Checkpoint | RecordDomain::Observations => Ok(EventKind::Checkpoint),
        }
    }

    fn record_exec_event(
        &mut self,
        exec: ExecRecordBody,
        index: u64,
    ) -> Result<EventKind, SdkError> {
        let (receipt, attempt, outcome) = (exec.auth_receipt_id, exec.attempt_id, exec.outcome);
        let output_verified = self.report.verified_output_ids.contains(&receipt);
        let effect_verified = self.report.verified_effect_ids.contains(&receipt);
        if let Some(act) = self.actions.get_mut(&receipt) {
            act.effect_digest = exec.effect_digest;
            act.effect_verified = effect_verified;
        } else if let Some(ract) = self.redacted_actions.get_mut(&receipt) {
            ract.effect_digest = exec.effect_digest;
            ract.effect_verified = effect_verified;
        }
        self.set_progress(
            receipt,
            Progress::Reported {
                index,
                attempt,
                outcome,
                output_verified,
            },
        )?;
        Ok(EventKind::Outcome {
            receipt,
            attempt,
            outcome,
            output_verified,
        })
    }

    fn record_reconcile_event(
        &mut self,
        rec: ReconcileRecordBody,
        index: u64,
    ) -> Result<EventKind, SdkError> {
        let receipt = rec.auth_receipt_id();
        let attempt = rec.attempt_id();
        let resolved_outcome = rec.resolved_outcome();
        let output_verified = self.report.verified_output_ids.contains(&receipt);
        let effect_verified = self.report.verified_effect_ids.contains(&receipt);
        if let Some(act) = self.actions.get_mut(&receipt)
            && rec.effect_digest().is_some()
        {
            act.effect_digest = rec.effect_digest().copied();
            act.effect_verified = effect_verified;
        } else if let Some(ract) = self.redacted_actions.get_mut(&receipt)
            && rec.effect_digest().is_some()
        {
            ract.effect_digest = rec.effect_digest().copied();
            ract.effect_verified = effect_verified;
        }
        self.set_progress(
            receipt,
            Progress::Reconciled {
                index,
                attempt,
                outcome: resolved_outcome,
                output_verified,
            },
        )?;
        Ok(EventKind::Reconcile {
            receipt,
            attempt,
            resolved_outcome,
            output_verified,
        })
    }

    fn set_progress(&mut self, receipt: ObjectId, progress: Progress) -> Result<(), SdkError> {
        if let Some(act) = self.actions.get_mut(&receipt) {
            act.progress = progress;
            return Ok(());
        }
        if let Some(ract) = self.redacted_actions.get_mut(&receipt) {
            ract.progress = progress;
            return Ok(());
        }
        Err(SdkError::InvalidInput("missing verified authorization"))
    }

    fn authorization(
        &mut self,
        deployment: &Deployment,
        auth: AuthRecordBody,
        supplied_inputs: &BTreeMap<ObjectId, Vec<u8>>,
    ) -> Result<EventKind, SdkError> {
        let receipt = auth.receipt_id;
        if auth.request_kind == RequestKind::Revoke {
            if supplied_inputs.contains_key(&receipt) {
                return Err(SdkError::InvalidInput(
                    "supplied write input targets a revocation receipt",
                ));
            }
            let rev = RevokeSubmission::decode_exact(&auth.evidence)?;
            let hops = rev.target_chain().hops();
            let grant = grant_id(
                deployment,
                hops[0].body().parent_kid,
                hops[rev.order().index as usize].body(),
            );
            return Ok(EventKind::Revocation {
                receipt,
                order: rev.order().order_id,
                grant,
            });
        }
        let sub = ActionSubmission::decode_exact(&auth.evidence)?;
        let call = sub.action().call();
        let submission_sha512: [u8; 64] = Sha512::digest(&auth.evidence).into();
        let pop_signature_len = sub.signature().len();
        let issued_at = sub.action().issued_at();
        let write_content_sha512 = call.write_bytes().map(|wb| Sha512::digest(wb).into());
        let mut input_verified = false;
        if let Some(candidate) = supplied_inputs.get(&receipt) {
            let Some(wb) = call.write_bytes() else {
                return Err(SdkError::InvalidInput(
                    "--input-for applies only to write_file authorization receipts",
                ));
            };
            if candidate.as_slice() != wb {
                return Err(SdkError::InvalidInput(
                    "supplied write input bytes do not match signed submission",
                ));
            }
            input_verified = true;
            self.verified_inputs.insert(receipt);
        }
        let hops = sub.chain().hops();
        let mut grants: Vec<GrantId> = hops
            .iter()
            .map(|hop| grant_id(deployment, hops[0].body().parent_kid, hop.body()))
            .collect();
        let mut seen_grants: BTreeSet<GrantId> = grants.iter().copied().collect();
        for hop in hops {
            for dep in hop.dependencies() {
                let gid = TombstoneKey::from_dependency(deployment, dep).grant_id();
                if seen_grants.insert(gid) {
                    grants.push(gid);
                }
            }
        }
        let (req_kind, payload) = decode_envelope(&auth.eval_request)?;
        let request = match req_kind {
            EnvelopeKind::EvaluateActionV1 => {
                EvalRequest::V1(Box::new(EvaluateActionRequestV1::decode_exact(payload)?))
            }
            EnvelopeKind::EvaluateActionV2 => {
                EvalRequest::V2(Box::new(EvaluateActionRequestV2::decode_exact(payload)?))
            }
            _ => {
                return Err(SdkError::InvalidInput(
                    "unexpected action eval_request kind",
                ));
            }
        };
        let (_, payload) = decode_envelope(&auth.decision)?;
        let decision = DecisionFrameV1::decode_exact(payload)?;
        let progress = match decision.decision {
            DecisionKind::Allow => Progress::Pending,
            DecisionKind::Deny => Progress::Denied(decision.reason),
            DecisionKind::RevokedAck => {
                return Err(SdkError::InvalidInput("unexpected action decision"));
            }
        };
        self.actions.insert(
            receipt,
            Action {
                index: auth.common.log_index,
                recorded_at: auth.common.recorded_at,
                policy: auth.common.policy_digest,
                receipt,
                operation_id: sub.action().action_id(),
                leaf: *sub.action().leaf_kid(),
                chain: sub.action().chain_id(),
                namespace_id: call.namespace_id(),
                operation: call.operation_opt(),
                requested_caps: call.requested_caps(),
                operation_label: call.operation_label().into_owned(),
                grants,
                progress,
                input_verified,
                effect_digest: None,
                effect_verified: false,
                issued_at,
                pop_signature_len,
                submission_sha512,
                write_content_sha512,
                request,
                decision: decision.decision,
                reason: decision.reason,
            },
        );
        self.raw_submissions.insert(receipt, auth.evidence);
        Ok(EventKind::Authorization(receipt))
    }
}

fn event_action_receipt(kind: &EventKind) -> Option<ObjectId> {
    match kind {
        EventKind::Authorization(id)
        | EventKind::RedactedAuthorization { receipt: id, .. }
        | EventKind::Dispatch { receipt: id, .. }
        | EventKind::Outcome { receipt: id, .. }
        | EventKind::Reconcile { receipt: id, .. } => Some(*id),
        EventKind::Revocation { .. }
        | EventKind::Checkpoint
        | EventKind::Observation { .. }
        | EventKind::ObservationSessionMarker { .. } => None,
    }
}

fn action_matches_query(action: &Action, id: ObjectId, query: &Query) -> bool {
    query.receipt.is_none_or(|r| r == id)
        && query
            .operation_id
            .is_none_or(|oid| oid == action.operation_id)
        && query.grant.is_none_or(|g| action.grants.contains(&g))
        && query.resource.as_ref().is_none_or(|scope| {
            scope.contains(action.resource())
                || query
                    .resource_alt
                    .as_ref()
                    .is_some_and(|alt| alt.contains(action.resource()))
        })
        && query.operation.is_none_or(|op| {
            action.namespace_id == NAMESPACE_FILESYSTEM && action.operation == Some(op)
        })
}

fn event_included_in_timeline(
    event: &Event,
    query: &Query,
    receipts: &BTreeSet<ObjectId>,
    grants: &BTreeSet<GrantId>,
    no_action_filter: bool,
    in_range: &dyn Fn(u64) -> bool,
) -> bool {
    if let Some(id) = event_action_receipt(&event.kind) {
        return receipts.contains(&id);
    }
    match &event.kind {
        &EventKind::Revocation { receipt, grant, .. } => {
            grants.contains(&grant)
                || (no_action_filter
                    && in_range(event.recorded_at)
                    && query.grant.is_none_or(|g| g == grant)
                    && query.receipt.is_none_or(|r| r == receipt))
        }
        EventKind::Checkpoint => {
            no_action_filter
                && query.receipt.is_none()
                && query.grant.is_none()
                && in_range(event.recorded_at)
        }
        EventKind::Observation {
            operation_label,
            resource,
            decided_at,
            withheld,
            ..
        } => {
            query.receipt.is_none()
                && query.operation_id.is_none()
                && query.grant.is_none()
                && in_range(*decided_at)
                && query
                    .operation
                    .is_none_or(|op| !*withheld && operation_label == op.tool_name())
                && query.resource.as_ref().is_none_or(|scope| {
                    resource.as_ref().is_some_and(|r| {
                        scope.contains(r)
                            || query
                                .resource_alt
                                .as_ref()
                                .is_some_and(|alt| alt.contains(r))
                    })
                })
        }
        EventKind::ObservationSessionMarker { .. } => {
            no_action_filter
                && query.receipt.is_none()
                && query.grant.is_none()
                && in_range(event.recorded_at)
        }
        _ => false,
    }
}

fn build_observation_event_kind(
    batch: &capgate_protocol::ObservationBatch,
    chain_id: ObjectId,
    leaf: [u8; 32],
    entry_index: usize,
    recorded_at: u64,
    slot: capgate_protocol::RedactedObservationSlot,
) -> EventKind {
    match slot {
        capgate_protocol::RedactedObservationSlot::Disclosed(op) => {
            let call = op.request().call();
            EventKind::Observation {
                batch_id: batch.batch_id(),
                entry_index: entry_index as u16,
                seq: batch.first_seq() + entry_index as u64,
                chain: chain_id,
                leaf,
                operation_label: call.operation_label().into_owned(),
                resource: Some(*call.resource()),
                decided_at: op.result().decided_at(),
                outcome: Some(op.result().outcome()),
                recovered: batch.is_recovered(),
                withheld: false,
            }
        }
        capgate_protocol::RedactedObservationSlot::Withheld => EventKind::Observation {
            batch_id: batch.batch_id(),
            entry_index: entry_index as u16,
            seq: batch.first_seq() + entry_index as u64,
            chain: chain_id,
            leaf,
            operation_label: "withheld".into(),
            resource: None,
            decided_at: recorded_at,
            outcome: None,
            recovered: batch.is_recovered(),
            withheld: true,
        },
    }
}

fn decode_verified_observation_slots(
    raw: &[u8],
    count: usize,
) -> Result<Vec<capgate_protocol::RedactedObservationSlot>, SdkError> {
    const SUITES: [capgate_protocol::SuiteId; 4] = [
        capgate_protocol::SuiteId::HybridEd25519MlDsa65,
        capgate_protocol::SuiteId::Cnsa2MlDsa87,
        capgate_protocol::SuiteId::Ed25519Compat,
        capgate_protocol::SuiteId::SlhDsaShake256f,
    ];
    for suite in SUITES {
        if let Ok(parsed) = ParsedRecord::finish_with_suite(raw, suite)
            && let Some(openings) = parsed.openings
            && let Ok(slots) =
                capgate_protocol::decode_redacted_observation_openings(&openings, count)
        {
            return Ok(slots);
        }
    }
    Err(SdkError::Evidence(
        "failed to decode verified observation openings".into(),
    ))
}
