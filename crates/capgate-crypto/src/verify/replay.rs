//! Offline verification rebuilds decisions independently of the live gateway.
//! Only authenticated records advance the replay state.
use super::history::ReplayHistory;
use super::*;
use capgate_protocol::{
    CanonicalName, FILESYSTEM_OBSERVABLE_MASK, ObservationRelease, RecordCommon, SCHEMA_VERSION_V3,
    TypedToolCall, decode_read_slice_output,
};

/// Lifecycle state of one fast observation session (`StreamKey`) during log replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ObservationSessionState {
    Open,
    CleanlyClosed,
    UncleanlyClosed,
}

pub(super) fn permitted_observable_mask(namespace_id: u16, options: &VerifyOptions) -> u64 {
    if namespace_id == NAMESPACE_FILESYSTEM {
        FILESYSTEM_OBSERVABLE_MASK
    } else {
        options
            .observable_adapters
            .get(&namespace_id)
            .copied()
            .unwrap_or(0)
    }
}

/// Validate that every schema 3 policy in `history` only declares permitted observable operations,
/// and return `true` if any policy in `history` permitted `fast`.
pub(super) fn validate_history_observation_policies(
    history: &BTreeMap<u64, ValidatedEpoch>,
    options: &VerifyOptions,
) -> Result<bool, CryptoError> {
    let mut any_fast = false;
    for epoch in history.values() {
        let pol = epoch.policy();
        if pol.schema < SCHEMA_VERSION_V3 {
            continue;
        }
        let Some(obs) = pol.observation.as_ref() else {
            return Err(CryptoError::PolicyMismatch(
                "schema 3 policy missing observation configuration",
            ));
        };
        if obs.release() == ObservationRelease::Fast {
            any_fast = true;
        }
        for entry in obs.observable() {
            let allowed_mask = permitted_observable_mask(entry.namespace_id(), options);
            if allowed_mask == 0 || (entry.op_mask() & !allowed_mask) != 0 {
                return Err(CryptoError::PolicyMismatch(
                    "policy observable table lists an operation not permitted as an observation",
                ));
            }
        }
    }
    Ok(any_fast)
}

pub(super) struct RecordChain {
    pub(super) prev_hash: [u8; 64],
    pub(super) last_recorded_at: u64,
    pub(super) last_epoch: Option<u64>,
}

pub(super) struct AuthenticatedRecord<'a> {
    pub(super) domain: RecordDomain,
    pub(super) body: Vec<u8>,
    pub(super) openings: Option<Vec<u8>>,
    pub(super) common: RecordCommon,
    pub(super) epoch: &'a ValidatedEpoch,
    pub(super) signer_suite: SuiteId,
    pub(super) hash: [u8; 64],
}

impl RecordChain {
    pub(super) fn authenticate<'a>(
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
        let record_hash =
            digest_slot(signer_suite, DomainId::RecordDigest, parsed.hash_input()).into_bytes();

        self.prev_hash = record_hash;
        self.last_recorded_at = common.recorded_at;
        self.last_epoch = Some(epoch.policy().epoch);
        Ok(AuthenticatedRecord {
            domain,
            body: parsed.body,
            openings: parsed.openings,
            common,
            epoch,
            signer_suite,
            hash: record_hash,
        })
    }
}

// Only unfinished authorizations retain their signed submission. A dispatch
// binds all three fields together for the eventual terminal record.
pub(super) struct PendingAllow {
    pub(super) verified: VerifiedAction,
    pub(super) reserved_cost: [u64; MAX_QUOTA_SLOTS],
    pub(super) dispatched: Option<DispatchClaim>,
}
pub(super) struct DispatchClaim {
    pub(super) attempt: ObjectId,
    pub(super) at: u64,
    pub(super) executor: CanonicalName,
}
pub(super) struct UnresolvedAttempt {
    pub(super) verified: VerifiedAction,
    pub(super) reserved_cost: [u64; MAX_QUOTA_SLOTS],
    pub(super) attempt: ObjectId,
    pub(super) executor: CanonicalName,
    pub(super) prior_outcome: ExecOutcome,
}

#[derive(Default)]
pub(super) struct Replay {
    // All records have already been checked against one deployment.
    pub(super) root_bindings: BTreeMap<([u8; 32], ObjectId), Vec<u8>>,
    pub(super) streams: BTreeMap<StreamKey, u64>,
    pub(super) tombstone_times: BTreeMap<TombstoneKey, u64>,
    pub(super) action_ids: BTreeSet<(StreamKey, ObjectId)>,
    pub(super) order_ids: BTreeSet<([u8; 32], ObjectId)>,
    pub(super) used_receipt_ids: BTreeSet<ObjectId>,
    pub(super) used_attempt_ids: BTreeSet<ObjectId>,
    pub(super) pending: BTreeMap<ObjectId, PendingAllow>,
    pub(super) unresolved: BTreeMap<ObjectId, UnresolvedAttempt>,
    pub(super) active_root_hops: BTreeMap<TombstoneKey, RootHopSummary>,
    pub(super) quota_meta: BTreeMap<TombstoneKey, MeteredHopMeta>,
    pub(super) quota_settled: BTreeMap<TombstoneKey, [u64; MAX_QUOTA_SLOTS]>,
    pub(super) quota_reserved: BTreeMap<TombstoneKey, [u64; MAX_QUOTA_SLOTS]>,
    pub(super) quota_released: BTreeMap<TombstoneKey, [u64; MAX_QUOTA_SLOTS]>,
    pub(super) verified_output_ids: BTreeSet<ObjectId>,
    pub(super) verified_effect_ids: BTreeSet<ObjectId>,
    pub(super) checkpoints_verified: u64,
    pub(super) anchor_seen_at: Option<u64>,
    pub(super) backends_seen: BTreeSet<u8>,
    pub(super) host_assertions: Vec<String>,
    pub(super) allowed_count: u64,
    pub(super) denied_count: u64,
    pub(super) revoked_count: u64,
    pub(super) succeeded_count: u64,
    pub(super) failed_count: u64,
    pub(super) not_executed_count: u64,
    pub(super) unknown_count: u64,
    pub(super) precondition_failed_count: u64,
    pub(super) reconciled_count: u64,
    pub(super) strict_observations: u64,
    pub(super) fast_observations: u64,
    pub(super) recovered_observations: u64,
    pub(super) recovered_after_revocation_observations: u64,
    pub(super) observation_sessions: BTreeMap<StreamKey, ObservationSessionState>,
    pub(super) unclosed_completed_sessions: u64,
    pub(super) any_policy_permitted_fast: bool,
}

pub(super) fn verify_log_inner(
    records: &[Vec<u8>],
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
    options: &VerifyOptions,
    current: &mut Option<u64>,
) -> Result<AuditVerificationReport, CryptoError> {
    if options.strict_verdict && options.strict_manifest.is_none() {
        return Err(CryptoError::StrictVerdictUnavailable);
    }
    if records.is_empty() {
        return Err(CryptoError::LogVerificationFailed("empty log".into()));
    }

    let any_fast = validate_history_observation_policies(history, options)?;
    let mut trust =
        ReplayHistory::new(deployment, history, options.effective_intervals.as_deref())?;
    let mut chain = RecordChain {
        prev_hash: [0; 64],
        last_recorded_at: 0,
        last_epoch: None,
    };
    let mut replay = Replay {
        any_policy_permitted_fast: any_fast,
        ..Default::default()
    };
    for (i, raw) in records.iter().enumerate() {
        let index = (i as u64)
            .checked_add(1)
            .ok_or_else(|| CryptoError::LogVerificationFailed("log index overflow".into()))?;
        *current = Some(index);
        let record = chain.authenticate(raw, index, deployment, &trust)?;
        match record.domain {
            RecordDomain::Auth => replay.authorize(&record, &mut trust, options)?,
            RecordDomain::Dispatch => replay.dispatch(&record, &mut trust)?,
            RecordDomain::Exec => replay.execute(&record, options)?,
            RecordDomain::Reconcile => replay.reconcile(&record, options)?,
            RecordDomain::Checkpoint => replay.checkpoint(&record, options)?,
            RecordDomain::Observations => {
                let _ = replay.verify_observations(&record, &mut trust, options, None)?;
            }
        }
    }
    *current = None;
    replay.finish(
        records.len() as u64,
        chain.prev_hash,
        chain.last_epoch,
        options,
    )
}

impl Replay {
    pub(super) fn authorize(
        &mut self,
        record: &AuthenticatedRecord<'_>,
        trust: &mut ReplayHistory<'_>,
        options: &VerifyOptions,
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
        if options.strict_verdict {
            verify_strict_auth_backend(&auth, expected_index, options)?;
        }
        self.host_assertions.push(format!(
            "record {expected_index}: backend={} host_flags=0x{:02x}",
            auth.backend as u8, auth.host_flags
        ));

        match auth.request_kind {
            RequestKind::Action => self.action(&auth, record.epoch, trust, options),
            RequestKind::Revoke => self.revoke(&auth, record.epoch, trust),
        }
    }

    pub(super) fn bind_root(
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
        options: &VerifyOptions,
    ) -> Result<(), CryptoError> {
        let expected_index = auth.common.log_index;
        let sub = ActionSubmission::decode_exact(&auth.evidence)?;
        let verified = verify_action_submission(&sub, epoch, auth.common.recorded_at)?;
        trust.check_action(&verified, epoch)?;
        let root_key = (verified.chain().root_kid, verified.chain().chain_id);
        self.bind_root(
            root_key,
            sub.chain().hops()[0].raw_signed(),
            expected_index,
            "for lineage",
        )?;
        if !self
            .action_ids
            .insert((verified.stream().clone(), sub.action().action_id()))
        {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: duplicate accepted action_id"
            )));
        }
        let (req_cost, expected_req) =
            self.reconstruct_action_eval_req(auth, &verified, expected_index, options)?;
        if auth.eval_request != expected_req {
            return Err(CryptoError::ReconstructedRequestMismatch {
                record: expected_index,
            });
        }
        let dec = verify_decision_response(&auth.eval_request, &auth.decision)?;
        self.apply_action_decision(auth.receipt_id, verified, req_cost, &dec, expected_index)
    }

    fn reconstruct_action_eval_req(
        &mut self,
        auth: &AuthRecordBody,
        verified: &VerifiedAction,
        expected_index: u64,
        options: &VerifyOptions,
    ) -> Result<([u64; MAX_QUOTA_SLOTS], Vec<u8>), CryptoError> {
        let state_seq = *self.streams.get(verified.stream()).unwrap_or(&0);
        let state_revoked = verified
            .chain()
            .revocation_tombstones()
            .iter()
            .any(|t| self.tombstone_times.contains_key(t));
        if !verified.requires_v2_eval() {
            return Ok((
                [0u64; MAX_QUOTA_SLOTS],
                verified.build_eval_envelope(state_seq, state_revoked)?,
            ));
        }
        let call = verified.submission().action().call();
        let cost = self.resolve_v2_call_cost(auth, call, expected_index, options)?;
        let used = self.hop_quota_used(verified, None, expected_index)?;
        let env = verified.build_eval_envelope_v2(state_seq, state_revoked, cost, used)?;
        Ok((cost, env))
    }

    fn resolve_v2_call_cost(
        &mut self,
        auth: &AuthRecordBody,
        call: &TypedToolCall,
        expected_index: u64,
        options: &VerifyOptions,
    ) -> Result<[u64; MAX_QUOTA_SLOTS], CryptoError> {
        let ns = call.namespace_id();
        if ns == NAMESPACE_FILESYSTEM {
            return Ok(derive_filesystem_cost(call));
        }
        if let Some(verifier) = options.adapter_cost_verifiers.get(&ns) {
            return verifier(call).map_err(|msg| {
                CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: adapter_cost verifier failed for ns={ns}: {msg}"
                ))
            });
        }
        let (kind, rp) = decode_envelope(&auth.eval_request)?;
        if kind != EnvelopeKind::EvaluateActionV2 {
            return Err(CryptoError::ReconstructedRequestMismatch {
                record: expected_index,
            });
        }
        let c = *EvaluateActionRequestV2::decode_exact(rp)?.req_cost();
        self.host_assertions.push(format!(
            "record {expected_index}: adapter_cost ns={ns} cost=[{}, {}]",
            c[0], c[1]
        ));
        Ok(c)
    }

    fn apply_action_decision(
        &mut self,
        receipt_id: ObjectId,
        verified: VerifiedAction,
        req_cost: [u64; MAX_QUOTA_SLOTS],
        dec: &capgate_protocol::DecisionFrameV1,
        expected_index: u64,
    ) -> Result<(), CryptoError> {
        match dec.decision {
            DecisionKind::Allow => {
                if let (Some(root_tk), Some(hop0)) = (
                    verified.chain().tombstones.first(),
                    verified.submission().chain().hops().first(),
                ) {
                    self.active_root_hops
                        .entry(root_tk.clone())
                        .or_insert_with(|| RootHopSummary {
                            namespace_id: hop0.namespace_id(),
                            scope: hop0.body().scope,
                            excludes: hop0.excludes().to_vec(),
                            quotas: hop0.quotas().to_vec(),
                            mask: hop0.body().mask,
                            not_before: hop0.body().not_before,
                            exp: hop0.body().exp,
                        });
                }
                self.reserve_quota(&verified, req_cost, expected_index)?;
                self.streams.insert(verified.stream().clone(), dec.next_seq);
                self.pending.insert(
                    receipt_id,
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
                .any(|t| self.tombstone_times.contains_key(t))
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
        let already_rev = self
            .tombstone_times
            .contains_key(verified.target_tombstone());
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
        self.tombstone_times
            .entry(verified.target_tombstone().clone())
            .or_insert(common.recorded_at);
        self.revoked_count += 1;
        Ok(())
    }

    pub(super) fn dispatch(
        &mut self,
        record: &AuthenticatedRecord<'_>,
        trust: &mut ReplayHistory<'_>,
    ) -> Result<(), CryptoError> {
        let common = &record.common;
        let expected_index = common.log_index;
        let d = DispatchRecordBody::decode_exact(&record.body)?;
        self.verify_dispatch_eligibility(
            &d,
            record.epoch,
            common.recorded_at,
            expected_index,
            trust,
        )?;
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

    fn verify_dispatch_eligibility(
        &mut self,
        d: &DispatchRecordBody,
        epoch: &ValidatedEpoch,
        recorded_at: u64,
        expected_index: u64,
        trust: &mut ReplayHistory<'_>,
    ) -> Result<(), CryptoError> {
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
            verify_action_submission(entry.verified.submission(), epoch, recorded_at)?;
        trust.check_action(&disp_verified, epoch)?;
        if entry
            .verified
            .chain()
            .revocation_tombstones()
            .iter()
            .any(|t| self.tombstone_times.contains_key(t))
        {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: Dispatch after target was revoked"
            )));
        }
        let disp_dec =
            self.eval_dispatch_decision(&disp_verified, entry.reserved_cost, expected_index)?;
        if disp_dec.decision != DecisionKind::Allow {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: Dispatch no longer eligible ({:?})",
                disp_dec.reason
            )));
        }
        Ok(())
    }

    fn eval_dispatch_decision(
        &self,
        disp_verified: &VerifiedAction,
        reserved_cost: [u64; MAX_QUOTA_SLOTS],
        expected_index: u64,
    ) -> Result<capgate_protocol::DecisionFrameV1, CryptoError> {
        let prev_seq = disp_verified.submission().action().seq() - 1;
        if disp_verified.requires_v2_eval() {
            let used = self.hop_quota_used(disp_verified, Some(reserved_cost), expected_index)?;
            let disp_req =
                disp_verified.build_eval_envelope_v2(prev_seq, false, reserved_cost, used)?;
            let (_, rp) = decode_envelope(&disp_req)?;
            Ok(evaluate_action_v2(&EvaluateActionRequestV2::decode_exact(
                rp,
            )?))
        } else {
            let disp_req = disp_verified.build_eval_envelope(prev_seq, false)?;
            let (_, rp) = decode_envelope(&disp_req)?;
            Ok(evaluate_action(&EvaluateActionRequestV1::decode_exact(rp)?))
        }
    }

    pub(super) fn execute(
        &mut self,
        record: &AuthenticatedRecord<'_>,
        options: &VerifyOptions,
    ) -> Result<(), CryptoError> {
        let expected_index = record.common.log_index;
        let e = ExecRecordBody::decode_exact(&record.body)?;
        self.verify_effect_slot(
            e.auth_receipt_id,
            e.output_digest,
            e.effect_digest,
            matches!(e.outcome, ExecOutcome::Unknown | ExecOutcome::TimedOut),
            record,
            options,
        )?;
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
                self.apply_claimed_exec(
                    &e,
                    entry.verified,
                    entry.reserved_cost,
                    claim,
                    record.signer_suite,
                    options,
                )?;
            }
            _ => {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: invalid Dispatch/Exec pairing"
                )));
            }
        }
        Ok(())
    }

    pub(super) fn verify_effect_slot(
        &mut self,
        auth_receipt_id: ObjectId,
        output_digest: [u8; 64],
        effect_digest: Option<[u8; 64]>,
        may_reconcile_later: bool,
        record: &AuthenticatedRecord<'_>,
        options: &VerifyOptions,
    ) -> Result<(), CryptoError> {
        let expected_index = record.common.log_index;
        if CanonicalDigest64::from_slot(record.signer_suite.hash_alg(), output_digest).is_none() {
            return Err(CryptoError::Protocol(ProtocolError::InvalidPadding));
        }
        if let Some(eff) = effect_digest {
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
        if let Some(supplied_eff) = options.supplied_effects.get(&auth_receipt_id) {
            if let Some(committed_eff) = effect_digest {
                let computed = compute_effect_digest(record.epoch.policy().profile, supplied_eff);
                if committed_eff != *computed.as_bytes() {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: supplied effect digest mismatch"
                    )));
                }
                self.verified_effect_ids.insert(auth_receipt_id);
            } else if !may_reconcile_later {
                return Err(CryptoError::UnmatchedEffect(auth_receipt_id));
            }
        }
        Ok(())
    }

    fn apply_claimed_exec(
        &mut self,
        e: &ExecRecordBody,
        verified: VerifiedAction,
        reserved_cost: [u64; MAX_QUOTA_SLOTS],
        claim: DispatchClaim,
        signer_suite: SuiteId,
        options: &VerifyOptions,
    ) -> Result<(), CryptoError> {
        let expected_index = e.common.log_index;
        if e.attempt_id != claim.attempt
            || e.started_at != claim.at
            || e.executor_id != claim.executor
        {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: Exec fields mismatch Dispatch"
            )));
        }
        match e.outcome {
            ExecOutcome::Succeeded => {
                self.verify_output_digest(
                    e.auth_receipt_id,
                    &e.output_digest,
                    expected_index,
                    verified.submission().action().call(),
                    signer_suite,
                    options,
                )?;
                self.settle_quota(&verified, reserved_cost, expected_index)?;
                self.succeeded_count += 1;
            }
            ExecOutcome::PreconditionFailed => {
                if verified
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
                self.release_quota(&verified, reserved_cost, expected_index)?;
                self.precondition_failed_count += 1;
            }
            ExecOutcome::Failed => {
                self.release_quota(&verified, reserved_cost, expected_index)?;
                self.failed_count += 1;
            }
            ExecOutcome::TimedOut | ExecOutcome::Unknown => {
                if e.outcome == ExecOutcome::TimedOut {
                    self.failed_count += 1;
                } else {
                    self.unknown_count += 1;
                }
                self.unresolved.insert(
                    e.auth_receipt_id,
                    UnresolvedAttempt {
                        verified,
                        reserved_cost,
                        attempt: claim.attempt,
                        executor: claim.executor,
                        prior_outcome: e.outcome,
                    },
                );
            }
            ExecOutcome::NotExecuted => {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: invalid NotExecuted on claimed attempt"
                )));
            }
        }
        Ok(())
    }

    pub(super) fn reconcile(
        &mut self,
        record: &AuthenticatedRecord<'_>,
        options: &VerifyOptions,
    ) -> Result<(), CryptoError> {
        let expected_index = record.common.log_index;
        if record.epoch.policy().schema < SCHEMA_VERSION_V2 {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: Reconcile record requires policy schema >= 2"
            )));
        }
        let rec = ReconcileRecordBody::decode_exact(&record.body)?;
        self.verify_effect_slot(
            rec.auth_receipt_id(),
            *rec.output_digest(),
            rec.effect_digest().copied(),
            false,
            record,
            options,
        )?;
        let unres = self.unresolved.remove(&rec.auth_receipt_id()).ok_or_else(|| {
            CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: Reconcile without prior unresolved Unknown/TimedOut Exec"
            ))
        })?;
        if rec.attempt_id() != unres.attempt || rec.executor_id() != &unres.executor {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {expected_index}: Reconcile attempt/executor mismatch"
            )));
        }
        self.apply_reconciled_outcome(&rec, unres, expected_index, record.signer_suite, options)
    }

    fn apply_reconciled_outcome(
        &mut self,
        rec: &ReconcileRecordBody,
        unres: UnresolvedAttempt,
        expected_index: u64,
        signer_suite: SuiteId,
        options: &VerifyOptions,
    ) -> Result<(), CryptoError> {
        self.host_assertions.push(format!(
            "record {expected_index}: reconcile outcome={:?}",
            rec.resolved_outcome()
        ));
        if unres.prior_outcome == ExecOutcome::Unknown {
            self.unknown_count = self.unknown_count.saturating_sub(1);
        } else {
            self.failed_count = self.failed_count.saturating_sub(1);
        }
        match rec.resolved_outcome() {
            ExecOutcome::Succeeded => {
                let call = unres.verified.submission().action().call();
                self.verify_output_digest(
                    rec.auth_receipt_id(),
                    rec.output_digest(),
                    expected_index,
                    call,
                    signer_suite,
                    options,
                )?;
                self.settle_quota(&unres.verified, unres.reserved_cost, expected_index)?;
                self.succeeded_count += 1;
            }
            ExecOutcome::Failed => {
                self.release_quota(&unres.verified, unres.reserved_cost, expected_index)?;
                self.failed_count += 1;
            }
            _ => {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: invalid Reconcile outcome"
                )));
            }
        }
        self.reconciled_count += 1;
        Ok(())
    }

    pub(super) fn verify_output_digest(
        &mut self,
        auth_receipt_id: ObjectId,
        output_digest: &[u8; 64],
        expected_index: u64,
        call: &TypedToolCall,
        signer_suite: SuiteId,
        options: &VerifyOptions,
    ) -> Result<(), CryptoError> {
        const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
        let output = options.supplied_outputs.get(&auth_receipt_id);
        match call.operation_opt() {
            Some(CallOperation::WriteFile) => {
                if output.is_some() {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {expected_index}: writes have no verifiable supplied output"
                    )));
                }
                let empty_hash = compute_output_digest(signer_suite, &[]);
                if output_digest != empty_hash.as_bytes() {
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
            if output_digest != expected.as_bytes() {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {expected_index}: supplied output digest mismatch"
                )));
            }
            self.verified_output_ids.insert(auth_receipt_id);
        }
        Ok(())
    }

    pub(super) fn checkpoint(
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

    pub(super) fn finish_report(
        self,
        record_count: u64,
        prev_hash: [u8; 64],
        highest_activated_epoch: Option<u64>,
        options: &VerifyOptions,
    ) -> Result<AuditVerificationReport, CryptoError> {
        self.finish(record_count, prev_hash, highest_activated_epoch, options)
    }

    fn finish(
        self,
        record_count: u64,
        prev_hash: [u8; 64],
        highest_activated_epoch: Option<u64>,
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

        let still_open_sessions = self
            .observation_sessions
            .values()
            .filter(|&&st| st == ObservationSessionState::Open)
            .count() as u64;
        let unclosed_observation_sessions = self
            .unclosed_completed_sessions
            .saturating_add(still_open_sessions);
        if options.require_strict_read_log
            && (self.any_policy_permitted_fast
                || self.fast_observations > 0
                || self.recovered_observations > 0
                || unclosed_observation_sessions > 0)
        {
            return Err(CryptoError::LogVerificationFailed(format!(
                "strict read log required: any_policy_permitted_fast={} fast={} recovered={} unclosed_sessions={}",
                self.any_policy_permitted_fast,
                self.fast_observations,
                self.recovered_observations,
                unclosed_observation_sessions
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
            reconciled_count: self.reconciled_count,
            verified_output_ids: self.verified_output_ids,
            verified_effect_ids: self.verified_effect_ids,
            highest_activated_epoch,
            stream_heads: self.streams,
            active_root_hops: self.active_root_hops,
            quota_meta: self.quota_meta,
            quota_settled: self.quota_settled,
            quota_reserved: self.quota_reserved,
            quota_released: self.quota_released,
            pending_auth_ids: self.pending.into_keys().collect(),
            checkpoints_verified: self.checkpoints_verified,
            anchored,
            unanchored_suffix_records,
            backends_seen: self.backends_seen,
            host_assertions: self.host_assertions,
            strict_observations: self.strict_observations,
            fast_observations: self.fast_observations,
            recovered_observations: self.recovered_observations,
            recovered_after_revocation_observations: self.recovered_after_revocation_observations,
            unclosed_observation_sessions,
            any_policy_permitted_fast: self.any_policy_permitted_fast,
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
            let tk = verified.chain().tombstones[i].clone();
            self.quota_meta.entry(tk.clone()).or_insert_with(|| {
                let mut max_per_call = [None; MAX_QUOTA_SLOTS];
                let mut ceiling = [None; MAX_QUOTA_SLOTS];
                for q in hop_rec.quotas() {
                    let s = q.slot_id() as usize;
                    max_per_call[s] = Some(q.max_per_call());
                    ceiling[s] = Some(q.max_total());
                }
                MeteredHopMeta {
                    namespace_id: hop_rec.namespace_id(),
                    hop_index: hop_rec.body().index,
                    max_per_call,
                    ceiling,
                }
            });
            let settled = self.quota_settled.get(&tk).copied().unwrap_or([0; 2]);
            let entry = self
                .quota_reserved
                .entry(tk)
                .or_insert([0; MAX_QUOTA_SLOTS]);
            for q in hop_rec.quotas() {
                let s = q.slot_id() as usize;
                entry[s] = entry[s].checked_add(cost[s]).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {record_index}: quota reservation overflow"
                    ))
                })?;
                let total = settled[s].checked_add(entry[s]).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {record_index}: quota total overflow"
                    ))
                })?;
                if total > q.max_total() {
                    return Err(CryptoError::LogVerificationFailed(format!(
                        "record {record_index}: cumulative quota {total} exceeds hop ceiling {}",
                        q.max_total()
                    )));
                }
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

fn verify_strict_auth_backend(
    auth: &AuthRecordBody,
    expected_index: u64,
    options: &VerifyOptions,
) -> Result<(), CryptoError> {
    let manifest = options
        .strict_manifest
        .as_ref()
        .ok_or(CryptoError::StrictVerdictUnavailable)?;
    if auth.backend != BackendId::VerifiedRattleElf {
        return Err(CryptoError::StrictVerdictRejected(format!(
            "record {expected_index}: backend {:?} is not VerifiedRattleElf",
            auth.backend
        )));
    }
    if auth.host_flags != HOST_FLAGS_ENFORCED_ALL {
        return Err(CryptoError::StrictVerdictRejected(format!(
            "record {expected_index}: missing enforced host_flags 0x07"
        )));
    }
    if auth.elf_sha256 == [0u8; 32] || auth.elf_sha512 == [0u8; 64] {
        return Err(CryptoError::StrictVerdictRejected(format!(
            "record {expected_index}: zero ELF digest under strict_verdict"
        )));
    }
    if !manifest.matches_elf(&auth.elf_sha256, &auth.elf_sha512) {
        return Err(CryptoError::StrictVerdictRejected(format!(
            "record {expected_index}: recorded ELF digest does not match verified release manifest"
        )));
    }
    let (eval_kind, _) = decode_envelope(&auth.eval_request)?;
    if !manifest.supports_cpge_kind(eval_kind) {
        return Err(CryptoError::StrictVerdictRejected(format!(
            "record {expected_index}: release manifest does not cover CPGE kind {}",
            eval_kind as u8
        )));
    }
    Ok(())
}
