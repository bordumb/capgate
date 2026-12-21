//! Offline verification rebuilds decisions independently of the live gateway.
//! Only authenticated records advance the replay state.
use super::history::ReplayHistory;
use super::*;
use capgate_protocol::{CanonicalName, RecordCommon, TypedToolCall, decode_read_slice_output};

struct RecordChain {
    prev_hash: [u8; 64],
    last_recorded_at: u64,
    last_epoch: Option<u64>,
}

struct AuthenticatedRecord<'a> {
    domain: RecordDomain,
    body: Vec<u8>,
    common: RecordCommon,
    epoch: &'a ValidatedEpoch,
    signer_suite: SuiteId,
    hash: [u8; 64],
}

impl RecordChain {
    fn authenticate<'a>(
        &mut self,
        raw: &[u8],
        expected_index: u64,
        deployment: &Deployment,
        history: &ReplayHistory<'a>,
    ) -> Result<AuthenticatedRecord<'a>, CryptoError> {
        let (domain, body, _) = ParsedRecord::peek_header(raw)?;
        let common = ParsedRecord::peek_common(&body)?;

        if common.deployment != *deployment {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: deployment mismatch"
            )));
        }
        if common.log_index != expected_index {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: expected log_index {expected_index}, got {}",
                common.log_index
            )));
        }
        if common.recorded_at < self.last_recorded_at {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: non-monotone recorded_at"
            )));
        }
        let prev_recorded_at = self.last_recorded_at;

        if common.previous_record_hash != self.prev_hash {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: previous_record_hash mismatch"
            )));
        }

        let epoch = history.epoch_at(&common)?;
        if let Some(prev_ep) = self.last_epoch {
            if epoch.policy().epoch < prev_ep {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: policy epoch regressed"
                )));
            }
            // Reject advancing policy epoch at the exact same recorded_at second (P1-3c/3d):
            // uses Option so epoch 0 is never confused with the no-previous-record sentinel.
            if epoch.policy().epoch > prev_ep && common.recorded_at <= prev_recorded_at {
                return Err(CryptoError::SameSecondEpoch {
                    record: expected_index,
                    previous: prev_ep,
                    next: epoch.policy().epoch,
                    recorded_at: prev_recorded_at,
                });
            }
        }
        history.check_window(&common, epoch)?;

        let signer_entry = epoch.lookup_key(
            &common.signer_kid,
            TrustRole::ReceiptSigner,
            common.recorded_at,
        )?;
        history.check_cutoff(&common.signer_kid, common.recorded_at)?;
        let signer_suite = signer_entry.key.suite;
        let parsed = ParsedRecord::finish_with_suite(raw, signer_suite)?;
        verify_domain(
            &signer_entry.key,
            domain.domain_id(),
            &parsed.body,
            &parsed.signature,
        )?;
        let record_hash = digest_slot(signer_suite, DomainId::RecordDigest, raw).into_bytes();

        self.prev_hash = record_hash;
        self.last_recorded_at = common.recorded_at;
        self.last_epoch = Some(epoch.policy().epoch);
        Ok(AuthenticatedRecord {
            domain,
            body: parsed.body,
            common,
            epoch,
            signer_suite,
            hash: record_hash,
        })
    }
}

// Only unfinished authorizations retain their signed submission. A dispatch
// binds all three fields together for the eventual terminal record.
struct PendingAllow {
    verified: VerifiedAction,
    reserved_cost: [u64; MAX_QUOTA_SLOTS],
    dispatched: Option<DispatchClaim>,
}
struct DispatchClaim {
    attempt: ObjectId,
    at: u64,
    executor: CanonicalName,
}

#[derive(Default)]
struct Replay {
    // All records have already been checked against one deployment.
    root_bindings: BTreeMap<([u8; 32], ObjectId), Vec<u8>>,
    streams: BTreeMap<StreamKey, u64>,
    tombstones: BTreeSet<TombstoneKey>,
    action_ids: BTreeSet<(StreamKey, ObjectId)>,
    order_ids: BTreeSet<([u8; 32], ObjectId)>,
    used_receipt_ids: BTreeSet<ObjectId>,
    used_attempt_ids: BTreeSet<ObjectId>,
    pending: BTreeMap<ObjectId, PendingAllow>,
    quota_settled: BTreeMap<TombstoneKey, [u64; MAX_QUOTA_SLOTS]>,
    quota_reserved: BTreeMap<TombstoneKey, [u64; MAX_QUOTA_SLOTS]>,
    quota_released: BTreeMap<TombstoneKey, [u64; MAX_QUOTA_SLOTS]>,
    verified_output_ids: BTreeSet<ObjectId>,
    verified_effect_ids: BTreeSet<ObjectId>,
    checkpoints_verified: u64,
    anchor_seen_at: Option<u64>,
    backends_seen: BTreeSet<u8>,
    host_assertions: Vec<String>,
    allowed_count: u64,
    denied_count: u64,
    revoked_count: u64,
    succeeded_count: u64,
    failed_count: u64,
    not_executed_count: u64,
    unknown_count: u64,
    precondition_failed_count: u64,
}

pub(super) fn verify_log_inner(
    records: &[Vec<u8>],
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
    options: &VerifyOptions,
    current: &mut Option<u64>,
) -> Result<AuditVerificationReport, CryptoError> {
    if options.strict_verdict {
        return Err(CryptoError::StrictVerdictUnavailable);
    }
    if records.is_empty() {
        return Err(CryptoError::LogVerificationFailed("empty log".into()));
    }

    let mut trust =
        ReplayHistory::new(deployment, history, options.effective_intervals.as_deref())?;
    let mut chain = RecordChain {
        prev_hash: [0; 64],
        last_recorded_at: 0,
        last_epoch: None,
    };
    let mut replay = Replay::default();
    for (i, raw) in records.iter().enumerate() {
        let index = (i as u64)
            .checked_add(1)
            .ok_or_else(|| CryptoError::LogVerificationFailed("log index overflow".into()))?;
        *current = Some(index);
        let record = chain.authenticate(raw, index, deployment, &trust)?;
        match record.domain {
            RecordDomain::Auth => replay.authorize(&record, &mut trust)?,
            RecordDomain::Dispatch => replay.dispatch(&record, &mut trust)?,
            RecordDomain::Exec => replay.execute(&record, options)?,
            RecordDomain::Checkpoint => replay.checkpoint(&record, options)?,
        }
    }
    *current = None;
    replay.finish(records.len() as u64, chain.prev_hash, options)
}

impl Replay {
    fn authorize(
        &mut self,
        record: &AuthenticatedRecord<'_>,
        trust: &mut ReplayHistory<'_>,
    ) -> Result<(), CryptoError> {
        let expected_index = record.common.log_index;
        let auth = AuthRecordBody::decode_exact(&record.body)?;
        if !self.used_receipt_ids.insert(auth.receipt_id) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: duplicate receipt_id"
            )));
        }
        self.backends_seen.insert(auth.backend as u8);
        if auth.backend == BackendId::VerifiedRattleElf
            && auth.host_flags != HOST_FLAGS_ENFORCED_ALL
        {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: verified backend missing host_flags 0x07"
            )));
        }
        self.host_assertions.push(format!(
            "record {expected_index}: backend={} host_flags=0x{:02x}",
            auth.backend as u8, auth.host_flags
        ));

        match auth.request_kind {
            RequestKind::Action => self.action(&auth, record.epoch, trust),
            RequestKind::Revoke => self.revoke(&auth, record.epoch, trust),
        }
    }

    fn bind_root(
        &mut self,
        key: ([u8; 32], ObjectId),
        signed: &[u8],
        index: u64,
        context: &str,
    ) -> Result<(), CryptoError> {
        let existing = self
            .root_bindings
            .entry(key)
            .or_insert_with(|| signed.to_vec());
        if existing.as_slice() != signed {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index}: conflicting root grant {context}"
            )));
        }
        Ok(())
    }

    fn action(
        &mut self,
        auth: &AuthRecordBody,
        epoch: &ValidatedEpoch,
        trust: &mut ReplayHistory<'_>,
    ) -> Result<(), CryptoError> {
        let common = &auth.common;
        let expected_index = common.log_index;
        let sub = ActionSubmission::decode_exact(&auth.evidence)?;
        let verified = verify_action_submission(&sub, epoch, common.recorded_at)?;
        trust.check_action(&verified, epoch)?;
        let root_key = (verified.chain().root_kid, verified.chain().chain_id);
        let hop0_bytes = sub.chain().hops()[0].raw_signed();
        self.bind_root(root_key, hop0_bytes, expected_index, "for lineage")?;
        let aid_key = (verified.stream().clone(), sub.action().action_id());
        if !self.action_ids.insert(aid_key) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: duplicate accepted action_id"
            )));
        }
        let state_seq = *self.streams.get(verified.stream()).unwrap_or(&0);
        let state_revoked = verified
            .chain()
            .tombstones
            .iter()
            .any(|t| self.tombstones.contains(t));
        let (req_cost, expected_req) = if verified.requires_v2_eval() {
            let call = sub.action().call();
            let cost = if call.namespace_id() == NAMESPACE_FILESYSTEM {
                derive_filesystem_cost(call)
            } else {
                let (kind, rp) = decode_envelope(&auth.eval_request)?;
                if kind != EnvelopeKind::EvaluateActionV2 {
                    return Err(CryptoError::ReconstructedRequestMismatch {
                        record: expected_index,
                    });
                }
                let sent_v2 = EvaluateActionRequestV2::decode_exact(rp)?;
                let c = *sent_v2.req_cost();
                self.host_assertions.push(format!(
                    "record {expected_index}: adapter_cost ns={} cost=[{}, {}]",
                    call.namespace_id(),
                    c[0],
                    c[1]
                ));
                c
            };
            let used = self.hop_quota_used(&verified, None, expected_index)?;
            let env = verified.build_eval_envelope_v2(state_seq, state_revoked, cost, used)?;
            (cost, env)
        } else {
            (
                [0u64; MAX_QUOTA_SLOTS],
                verified.build_eval_envelope(state_seq, state_revoked)?,
            )
        };
        if auth.eval_request != expected_req {
            return Err(CryptoError::ReconstructedRequestMismatch {
                record: expected_index,
            });
        }
        let dec = verify_decision_response(&auth.eval_request, &auth.decision)?;
        match dec.decision {
            DecisionKind::Allow => {
                self.reserve_quota(&verified, req_cost, expected_index)?;
                self.streams.insert(verified.stream().clone(), dec.next_seq);
                self.pending.insert(
                    auth.receipt_id,
                    PendingAllow {
                        verified,
                        reserved_cost: req_cost,
                        dispatched: None,
                    },
                );
                self.allowed_count += 1;
            }
            DecisionKind::Deny => {
                self.denied_count += 1;
            }
            DecisionKind::RevokedAck => {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: unexpected REVOKED_ACK for action"
                )));
            }
        }
        Ok(())
    }

    fn revoke(
        &mut self,
        auth: &AuthRecordBody,
        epoch: &ValidatedEpoch,
        trust: &mut ReplayHistory<'_>,
    ) -> Result<(), CryptoError> {
        let common = &auth.common;
        let expected_index = common.log_index;
        let sub = RevokeSubmission::decode_exact(&auth.evidence)?;
        let verified = verify_revoke_submission(&sub, epoch, common.recorded_at)?;
        trust.check_revoke(&verified, epoch, common.recorded_at)?;
        let root_key = (*verified.root_kid(), verified.chain_id());
        let hop0_bytes = sub.target_chain().hops()[0].raw_signed();
        self.bind_root(root_key, hop0_bytes, expected_index, "in revoke")?;
        if !verified.signed_by_root()
            && verified
                .issuer_prefix_tombstones()
                .iter()
                .any(|t| self.tombstones.contains(t))
        {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: intermediate revoker prefix is revoked"
            )));
        }
        let oid_key = (*verified.issuer_kid(), sub.order().order_id);
        if !self.order_ids.insert(oid_key) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: duplicate order_id"
            )));
        }
        let already_rev = self.tombstones.contains(verified.target_tombstone());
        let expected_req = verified.build_eval_envelope(already_rev)?;
        if auth.eval_request != expected_req {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: reconstructed CPGE revoke mismatch"
            )));
        }
        let dec = verify_decision_response(&auth.eval_request, &auth.decision)?;
        if dec.decision != DecisionKind::RevokedAck {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: expected REVOKED_ACK"
            )));
        }
        self.tombstones.insert(verified.target_tombstone().clone());
        self.revoked_count += 1;
        Ok(())
    }

    fn dispatch(
        &mut self,
        record: &AuthenticatedRecord<'_>,
        trust: &mut ReplayHistory<'_>,
    ) -> Result<(), CryptoError> {
        let common = &record.common;
        let expected_index = common.log_index;
        let epoch = record.epoch;
        let d = DispatchRecordBody::decode_exact(&record.body)?;
        let (reserved_cost, prev_seq) = {
            let entry = self.pending.get(&d.auth_receipt_id).ok_or_else(|| {
                CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: Dispatch without pending ALLOW"
                ))
            })?;
            if entry.dispatched.is_some() {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: duplicate Dispatch for auth"
                )));
            }
            if !self.used_attempt_ids.insert(d.attempt_id) {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: duplicate attempt_id"
                )));
            }
            let disp_verified =
                verify_action_submission(entry.verified.submission(), epoch, common.recorded_at)?;
            trust.check_action(&disp_verified, epoch)?;
            if entry
                .verified
                .chain()
                .tombstones
                .iter()
                .any(|t| self.tombstones.contains(t))
            {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: Dispatch after target was revoked"
                )));
            }
            let reserved_cost = entry.reserved_cost;
            let prev_seq = entry.verified.submission().action().seq() - 1;
            let disp_dec = if disp_verified.requires_v2_eval() {
                let used =
                    self.hop_quota_used(&disp_verified, Some(reserved_cost), expected_index)?;
                let disp_req =
                    disp_verified.build_eval_envelope_v2(prev_seq, false, reserved_cost, used)?;
                let (_, rp) = decode_envelope(&disp_req)?;
                let eval_req = EvaluateActionRequestV2::decode_exact(rp)?;
                evaluate_action_v2(&eval_req)
            } else {
                let disp_req = disp_verified.build_eval_envelope(prev_seq, false)?;
                let (_, rp) = decode_envelope(&disp_req)?;
                let eval_req = EvaluateActionRequestV1::decode_exact(rp)?;
                evaluate_action(&eval_req)
            };
            if disp_dec.decision != DecisionKind::Allow {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: Dispatch no longer eligible ({:?})",
                    disp_dec.reason
                )));
            }
            (reserved_cost, prev_seq)
        };
        let _ = (reserved_cost, prev_seq);
        let entry = self.pending.get_mut(&d.auth_receipt_id).ok_or_else(|| {
            CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: Dispatch without pending ALLOW"
            ))
        })?;
        entry.dispatched = Some(DispatchClaim {
            attempt: d.attempt_id,
            at: common.recorded_at,
            executor: d.executor_id,
        });
        Ok(())
    }

    fn execute(
        &mut self,
        record: &AuthenticatedRecord<'_>,
        options: &VerifyOptions,
    ) -> Result<(), CryptoError> {
        let common = &record.common;
        let expected_index = common.log_index;
        let signer_suite = record.signer_suite;
        let e = ExecRecordBody::decode_exact(&record.body)?;
        if CanonicalDigest64::from_slot(signer_suite.hash_alg(), e.output_digest).is_none() {
            return Err(CryptoError::Protocol(ProtocolError::InvalidPadding));
        }
        if let Some(eff) = e.effect_digest {
            if record.epoch.policy().schema < SCHEMA_VERSION_V2 {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: effect_digest requires policy schema >= 2"
                )));
            }
            if CanonicalDigest64::from_slot(
                record.epoch.policy().profile.commitment_suite().hash_alg(),
                eff,
            )
            .is_none()
            {
                return Err(CryptoError::Protocol(ProtocolError::InvalidPadding));
            }
            self.host_assertions.push(format!(
                "record {expected_index}: effect_digest={}",
                capgate_protocol::to_hex(&eff)
            ));
        }
        if let Some(supplied_eff) = options.supplied_effects.get(&e.auth_receipt_id) {
            let Some(committed_eff) = e.effect_digest else {
                return Err(CryptoError::UnmatchedEffect(e.auth_receipt_id));
            };
            let computed = compute_effect_digest(record.epoch.policy().profile, supplied_eff);
            if committed_eff != *computed.as_bytes() {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: supplied effect digest mismatch"
                )));
            }
            self.verified_effect_ids.insert(e.auth_receipt_id);
        }
        let entry = self.pending.remove(&e.auth_receipt_id).ok_or_else(|| {
            CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: Exec without pending ALLOW"
            ))
        })?;
        match (entry.dispatched, e.outcome) {
            (None, ExecOutcome::NotExecuted) => {
                if !self.used_attempt_ids.insert(e.attempt_id) {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: duplicate attempt_id on NotExecuted"
                    )));
                }
                self.release_quota(&entry.verified, entry.reserved_cost, expected_index)?;
                self.not_executed_count += 1;
            }
            (Some(claim), outcome) if outcome != ExecOutcome::NotExecuted => {
                if e.attempt_id != claim.attempt
                    || e.started_at != claim.at
                    || e.executor_id != claim.executor
                {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: Exec fields mismatch Dispatch"
                    )));
                }
                match outcome {
                    ExecOutcome::Succeeded => {
                        self.verify_output(
                            &e,
                            entry.verified.submission().action().call(),
                            signer_suite,
                            options,
                        )?;
                        self.settle_quota(&entry.verified, entry.reserved_cost, expected_index)?;
                        self.succeeded_count += 1;
                    }
                    ExecOutcome::PreconditionFailed => {
                        if entry
                            .verified
                            .submission()
                            .action()
                            .call()
                            .expected_pre_state()
                            .is_none()
                        {
                            return Err(CryptoError::LogVerificationFailed(format!(
                                "record {expected_index}: PreconditionFailed requires expected_pre_state on call"
                            )));
                        }
                        self.release_quota(&entry.verified, entry.reserved_cost, expected_index)?;
                        self.precondition_failed_count += 1;
                    }
                    ExecOutcome::Failed | ExecOutcome::TimedOut => self.failed_count += 1,
                    ExecOutcome::Unknown => self.unknown_count += 1,
                    ExecOutcome::NotExecuted => unreachable!(),
                }
            }
            _ => {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: invalid Dispatch/Exec pairing"
                )));
            }
        }
        Ok(())
    }

    fn verify_output(
        &mut self,
        e: &ExecRecordBody,
        call: &TypedToolCall,
        signer_suite: SuiteId,
        options: &VerifyOptions,
    ) -> Result<(), CryptoError> {
        const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
        let expected_index = e.common.log_index;
        let output = options.supplied_outputs.get(&e.auth_receipt_id);
        match call.operation_opt() {
            Some(CallOperation::WriteFile) => {
                if output.is_some() {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: writes have no verifiable supplied output"
                    )));
                }
                let empty_hash = compute_output_digest(signer_suite, &[]);
                if e.output_digest != *empty_hash.as_bytes() {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: write success must hash empty bytes"
                    )));
                }
            }
            Some(CallOperation::ListDirectory) => {
                if let Some(bytes) = output {
                    validate_directory_output_bytes(bytes).map_err(|_| {
                        CryptoError::LogVerificationFailed(format!(
                            "record {expected_index}: invalid directory output encoding"
                        ))
                    })?;
                }
            }
            Some(CallOperation::ReadFile) => {
                if let (Some(slice), Some(bytes)) = (call.read_slice(), output) {
                    decode_read_slice_output(bytes, slice, MAX_FILE_BYTES).map_err(|_| {
                        CryptoError::LogVerificationFailed(format!(
                            "record {expected_index}: invalid read_slice output encoding"
                        ))
                    })?;
                }
            }
            None => {}
        }
        if let Some(bytes) = output {
            let expected = compute_output_digest(signer_suite, bytes);
            if e.output_digest != *expected.as_bytes() {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: supplied output digest mismatch"
                )));
            }
            self.verified_output_ids.insert(e.auth_receipt_id);
        }
        Ok(())
    }

    fn checkpoint(
        &mut self,
        record: &AuthenticatedRecord<'_>,
        options: &VerifyOptions,
    ) -> Result<(), CryptoError> {
        let common = &record.common;
        let expected_index = common.log_index;
        let record_hash = record.hash;
        let cp = CheckpointRecordBody::decode_exact(&record.body)?;
        self.checkpoints_verified += 1;
        if let (Some(exp_idx), Some(exp_hash)) = (
            options.expected_checkpoint_index,
            options.expected_checkpoint_hash,
        ) && cp.common.log_index == exp_idx
        {
            if record_hash == exp_hash {
                self.anchor_seen_at = Some(expected_index);
            } else {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: checkpoint fork vs trusted anchor"
                )));
            }
        }
        Ok(())
    }

    fn finish(
        self,
        record_count: u64,
        prev_hash: [u8; 64],
        options: &VerifyOptions,
    ) -> Result<AuditVerificationReport, CryptoError> {
        // Reject any supplied output or effect that did not match a verified Exec record.
        for id in options.supplied_outputs.keys() {
            if !self.verified_output_ids.contains(id) {
                return Err(CryptoError::UnmatchedOutput(*id));
            }
        }
        for id in options.supplied_effects.keys() {
            if !self.verified_effect_ids.contains(id) {
                return Err(CryptoError::UnmatchedEffect(*id));
            }
        }

        let anchored = match (
            options.expected_checkpoint_index,
            options.expected_checkpoint_hash,
        ) {
            (Some(_), Some(_)) => {
                if self.anchor_seen_at.is_none() {
                    return Err(CryptoError::MissingAnchor);
                }
                true
            }
            (None, None) => {
                if options.require_anchor || options.require_final_anchor {
                    return Err(CryptoError::LogVerificationFailed(
                        "trusted checkpoint anchor required".into(),
                    ));
                }
                false
            }
            _ => {
                return Err(CryptoError::LogVerificationFailed(
                    "incomplete anchor specification".into(),
                ));
            }
        };
        let unanchored_suffix_records = self
            .anchor_seen_at
            .map(|i| record_count - i)
            .unwrap_or(record_count);
        if options.require_final_anchor && unanchored_suffix_records != 0 {
            return Err(CryptoError::LogVerificationFailed(format!(
                "log has {unanchored_suffix_records} unanchored trailing record(s)"
            )));
        }

        Ok(AuditVerificationReport {
            record_count,
            head_hash: prev_hash,
            allowed_count: self.allowed_count,
            denied_count: self.denied_count,
            revoked_count: self.revoked_count,
            succeeded_count: self.succeeded_count,
            failed_count: self.failed_count,
            not_executed_count: self.not_executed_count,
            unknown_count: self.unknown_count,
            precondition_failed_count: self.precondition_failed_count,
            verified_output_ids: self.verified_output_ids,
            verified_effect_ids: self.verified_effect_ids,
            quota_settled: self.quota_settled,
            quota_reserved: self.quota_reserved,
            quota_released: self.quota_released,
            pending_auth_ids: self.pending.into_keys().collect(),
            checkpoints_verified: self.checkpoints_verified,
            anchored,
            unanchored_suffix_records,
            backends_seen: self.backends_seen,
            host_assertions: self.host_assertions,
        })
    }

    fn hop_quota_used(
        &self,
        verified: &VerifiedAction,
        exclude_cost: Option<[u64; MAX_QUOTA_SLOTS]>,
        record_index: u64,
    ) -> Result<[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS], CryptoError> {
        let mut out = [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS];
        for (i, hop_rec) in verified.submission().chain().hops().iter().enumerate() {
            if hop_rec.quotas().is_empty() {
                continue;
            }
            let tk = &verified.chain().tombstones[i];
            let settled = self.quota_settled.get(tk).copied().unwrap_or([0; 2]);
            let reserved = self.quota_reserved.get(tk).copied().unwrap_or([0; 2]);
            for q in hop_rec.quotas() {
                let s = q.slot_id() as usize;
                let total = settled[s].checked_add(reserved[s]).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {record_index}: quota total overflow"
                    ))
                })?;
                out[i][s] = if let Some(ex) = exclude_cost {
                    total.checked_sub(ex[s]).ok_or_else(|| {
                        CryptoError::LogVerificationFailed(format!(
                            "record {record_index}: quota reservation underflow"
                        ))
                    })?
                } else {
                    total
                };
            }
        }
        Ok(out)
    }

    fn reserve_quota(
        &mut self,
        verified: &VerifiedAction,
        cost: [u64; MAX_QUOTA_SLOTS],
        record_index: u64,
    ) -> Result<(), CryptoError> {
        for (i, hop_rec) in verified.submission().chain().hops().iter().enumerate() {
            if hop_rec.quotas().is_empty() {
                continue;
            }
            let entry = self
                .quota_reserved
                .entry(verified.chain().tombstones[i].clone())
                .or_insert([0; MAX_QUOTA_SLOTS]);
            for q in hop_rec.quotas() {
                let s = q.slot_id() as usize;
                entry[s] = entry[s].checked_add(cost[s]).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {record_index}: quota reservation overflow"
                    ))
                })?;
            }
        }
        Ok(())
    }

    fn settle_quota(
        &mut self,
        verified: &VerifiedAction,
        cost: [u64; MAX_QUOTA_SLOTS],
        record_index: u64,
    ) -> Result<(), CryptoError> {
        for (i, hop_rec) in verified.submission().chain().hops().iter().enumerate() {
            if hop_rec.quotas().is_empty() {
                continue;
            }
            let tk = &verified.chain().tombstones[i];
            let res = self.quota_reserved.get_mut(tk).ok_or_else(|| {
                CryptoError::LogVerificationFailed(format!(
                    "record {record_index}: missing quota reservation on settle"
                ))
            })?;
            let set = self
                .quota_settled
                .entry(tk.clone())
                .or_insert([0; MAX_QUOTA_SLOTS]);
            for q in hop_rec.quotas() {
                let s = q.slot_id() as usize;
                res[s] = res[s].checked_sub(cost[s]).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {record_index}: quota reservation underflow on settle"
                    ))
                })?;
                set[s] = set[s].checked_add(cost[s]).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {record_index}: settled quota overflow"
                    ))
                })?;
            }
        }
        Ok(())
    }

    fn release_quota(
        &mut self,
        verified: &VerifiedAction,
        cost: [u64; MAX_QUOTA_SLOTS],
        record_index: u64,
    ) -> Result<(), CryptoError> {
        for (i, hop_rec) in verified.submission().chain().hops().iter().enumerate() {
            if hop_rec.quotas().is_empty() {
                continue;
            }
            let tk = &verified.chain().tombstones[i];
            let res = self.quota_reserved.get_mut(tk).ok_or_else(|| {
                CryptoError::LogVerificationFailed(format!(
                    "record {record_index}: missing quota reservation on release"
                ))
            })?;
            let rel = self
                .quota_released
                .entry(tk.clone())
                .or_insert([0; MAX_QUOTA_SLOTS]);
            for q in hop_rec.quotas() {
                let s = q.slot_id() as usize;
                res[s] = res[s].checked_sub(cost[s]).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {record_index}: quota reservation underflow on release"
                    ))
                })?;
                rel[s] = rel[s].checked_add(cost[s]).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {record_index}: released quota overflow"
                    ))
                })?;
            }
        }
        Ok(())
    }
}
