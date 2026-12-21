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
    verified_output_ids: BTreeSet<ObjectId>,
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
        let expected_req = verified.build_eval_envelope(state_seq, state_revoked)?;
        if auth.eval_request != expected_req {
            return Err(CryptoError::ReconstructedRequestMismatch {
                record: expected_index,
            });
        }
        let dec = verify_decision_response(&auth.eval_request, &auth.decision)?;
        match dec.decision {
            DecisionKind::Allow => {
                self.streams.insert(verified.stream().clone(), dec.next_seq);
                self.pending.insert(
                    auth.receipt_id,
                    PendingAllow {
                        verified,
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
        let entry = self.pending.get_mut(&d.auth_receipt_id).ok_or_else(|| {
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
        let disp_req = disp_verified
            .build_eval_envelope(entry.verified.submission().action().seq() - 1, false)?;
        let (_, rp) = decode_envelope(&disp_req)?;
        let eval_req = EvaluateActionRequestV1::decode_exact(rp)?;
        let disp_dec = evaluate_action(&eval_req);
        if disp_dec.decision != DecisionKind::Allow {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: Dispatch no longer eligible ({:?})",
                disp_dec.reason
            )));
        }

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
                        self.succeeded_count += 1;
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
        match call.operation() {
            CallOperation::WriteFile => {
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
            CallOperation::ListDirectory => {
                if let Some(bytes) = output {
                    validate_directory_output_bytes(bytes).map_err(|_| {
                        CryptoError::LogVerificationFailed(format!(
                            "record {expected_index}: invalid directory output encoding"
                        ))
                    })?;
                }
            }
            CallOperation::ReadFile => {
                if let (Some(slice), Some(bytes)) = (call.read_slice(), output) {
                    decode_read_slice_output(bytes, slice, MAX_FILE_BYTES).map_err(|_| {
                        CryptoError::LogVerificationFailed(format!(
                            "record {expected_index}: invalid read_slice output encoding"
                        ))
                    })?;
                }
            }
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
        // Reject any supplied output that did not match a Succeeded Exec record.
        for id in options.supplied_outputs.keys() {
            if !self.verified_output_ids.contains(id) {
                return Err(CryptoError::UnmatchedOutput(*id));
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
            verified_output_ids: self.verified_output_ids,
            pending_auth_ids: self.pending.into_keys().collect(),
            checkpoints_verified: self.checkpoints_verified,
            anchored,
            unanchored_suffix_records,
            backends_seen: self.backends_seen,
            host_assertions: self.host_assertions,
        })
    }
}
