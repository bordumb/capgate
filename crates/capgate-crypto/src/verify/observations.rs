//! Offline replay verification for `RecordDomain::Observations` (`Spec 0038 §3.3, §3.6, §5`).
//!
//! Shared identically across full genesis verification, bounded tail verification, and
//! Spec 0027 redacted verification (per-entry opening omission).

use super::history::ReplayHistory;
use super::replay::{
    AuthenticatedRecord, ObservationSessionState, Replay, permitted_observable_mask,
};
use super::*;
use capgate_protocol::{
    ActionRequestFields, ActionRequestV2Fields, BackendId, CanonicalDigest64, DecisionKind,
    DelegationChain, DomainId, EvaluateActionRequestV1, EvaluateActionRequestV2, ExecOutcome,
    MAX_QUOTA_SLOTS, ObjectId, ObservationBatch, ObservationOpening, ObservationPolicy,
    ObservationRelease, ObservationsRecordBody, RedactedObservationSlot, SCHEMA_VERSION_V3,
    TypedToolCall, decode_observation_openings, decode_redacted_observation_openings,
    evaluate_action, evaluate_action_v2,
};
use std::collections::{BTreeMap, BTreeSet};

/// Summary emitted by [`Replay::verify_observations`] when verifying a redacted batch.
pub(super) struct ObservationReplayOutcome {
    pub(super) disclosed_entries: u64,
    pub(super) withheld_entries: u64,
    pub(super) withheld_notes: Vec<String>,
}

impl Replay {
    /// Verify one `RecordDomain::Observations` record (unredacted when `omitted_positions` is
    /// `None`, or Spec 0027 redacted when `Some`), advancing stream sequence, root bindings,
    /// observation counts, and session lifecycle state.
    pub(super) fn verify_observations(
        &mut self,
        record: &AuthenticatedRecord<'_>,
        trust: &mut ReplayHistory<'_>,
        options: &VerifyOptions,
        omitted_positions: Option<&BTreeSet<u16>>,
    ) -> Result<ObservationReplayOutcome, CryptoError> {
        let index = record.common.log_index;
        let (obs_policy, obs_body, chain, slots, verified_chain) =
            self.validate_observations_header(record, options, omitted_positions)?;
        let batch = obs_body.batch();
        let stream_key = stream_key_for(record, &verified_chain);
        self.advance_observation_session_state(&stream_key, obs_policy, batch, index)?;
        self.check_batch_first_seq(&stream_key, batch.first_seq(), index)?;
        let earliest_rev = self.check_batch_revocation_gate(&verified_chain, batch, index)?;
        let ctx = BatchReplayCtx {
            record,
            obs_policy,
            obs_body: &obs_body,
            chain: &chain,
            verified_chain: &verified_chain,
            stream_key: &stream_key,
            earliest_rev,
            options,
        };
        let outcome = self.replay_batch_entries(&ctx, &slots, trust)?;
        if batch.count() > 0 {
            let final_seq = batch.first_seq() + (batch.count() as u64 - 1);
            self.streams.insert(stream_key, final_seq);
            record_active_root_hop(&mut self.active_root_hops, &verified_chain, &chain);
        }
        Ok(outcome)
    }

    fn validate_observations_header<'a>(
        &mut self,
        record: &'a AuthenticatedRecord<'_>,
        options: &VerifyOptions,
        omitted_positions: Option<&BTreeSet<u16>>,
    ) -> Result<
        (
            &'a ObservationPolicy,
            ObservationsRecordBody,
            DelegationChain,
            Vec<RedactedObservationSlot>,
            VerifiedChain,
        ),
        CryptoError,
    > {
        let index = record.common.log_index;
        if options.strict_verdict {
            return Err(CryptoError::StrictVerdictRejected(format!(
                "record {index}: Observations record is not evaluated by VerifiedRattleElf"
            )));
        }
        let obs_policy = require_schema3_observation_policy(record.epoch, index)?;
        let obs_body = ObservationsRecordBody::decode_exact(&record.body)?;
        if obs_body.backend() != BackendId::ReferenceRust {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index}: Observations record requires ReferenceRust backend"
            )));
        }
        if !self.used_receipt_ids.insert(obs_body.batch().batch_id()) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index}: duplicate observation batch_id"
            )));
        }
        self.backends_seen.insert(obs_body.backend() as u8);
        let chain = DelegationChain::decode_exact(obs_body.chain_bytes())?;
        if chain.hops().iter().any(|h| !h.quotas().is_empty()) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index}: grants with quotas cannot use observation batches"
            )));
        }
        let slots =
            decode_opening_slots(record, obs_body.batch().count(), omitted_positions, index)?;
        let verified_chain =
            verify_batch_chain_and_leaf_sig(record, &obs_body, &chain, &slots, index)?;
        self.bind_root(
            (verified_chain.root_kid, verified_chain.chain_id),
            chain.hops()[0].raw_signed(),
            index,
            "in observations",
        )?;
        Ok((obs_policy, obs_body, chain, slots, verified_chain))
    }

    fn check_batch_first_seq(
        &self,
        stream_key: &StreamKey,
        first_seq: u64,
        index: u64,
    ) -> Result<(), CryptoError> {
        let expected_first = self
            .streams
            .get(stream_key)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| {
                CryptoError::LogVerificationFailed(format!("record {index}: stream seq overflow"))
            })?;
        if first_seq != expected_first {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index} entry 0: expected first_seq {expected_first}, got {first_seq}"
            )));
        }
        Ok(())
    }

    fn check_batch_revocation_gate(
        &self,
        verified_chain: &VerifiedChain,
        batch: &ObservationBatch,
        index: u64,
    ) -> Result<Option<u64>, CryptoError> {
        let earliest_rev = verified_chain
            .revocation_tombstones()
            .iter()
            .filter_map(|t| self.tombstone_times.get(t).copied())
            .min();
        if earliest_rev.is_some() && !batch.is_recovered() {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index} entry 0: non-recovered observation batch after revocation"
            )));
        }
        Ok(earliest_rev)
    }

    fn advance_observation_session_state(
        &mut self,
        stream_key: &StreamKey,
        obs_policy: &ObservationPolicy,
        batch: &ObservationBatch,
        index: u64,
    ) -> Result<(), CryptoError> {
        if obs_policy.release() == ObservationRelease::Strict {
            if batch.flags() != 0 || batch.count() != 1 {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {index}: strict observation record must have count=1 and flags=0"
                )));
            }
            return Ok(());
        }
        self.advance_fast_session_state(stream_key, batch, index)
    }

    fn advance_fast_session_state(
        &mut self,
        stream_key: &StreamKey,
        batch: &ObservationBatch,
        index: u64,
    ) -> Result<(), CryptoError> {
        let prev = self.observation_sessions.get(stream_key).copied();
        if batch.is_opened() {
            if batch.is_recovered() {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {index}: recovered batch cannot set opened flag"
                )));
            }
            if prev == Some(ObservationSessionState::Open) {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {index}: observation session already open for stream"
                )));
            }
            let next = if batch.is_closed() {
                ObservationSessionState::CleanlyClosed
            } else {
                ObservationSessionState::Open
            };
            self.observation_sessions.insert(stream_key.clone(), next);
            return Ok(());
        }
        if prev != Some(ObservationSessionState::Open) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index}: fast observation batch without an opened session"
            )));
        }
        if batch.is_closed() {
            let next = if batch.is_recovered() {
                self.unclosed_completed_sessions += 1;
                ObservationSessionState::UncleanlyClosed
            } else {
                ObservationSessionState::CleanlyClosed
            };
            self.observation_sessions.insert(stream_key.clone(), next);
        }
        Ok(())
    }

    fn replay_batch_entries(
        &mut self,
        ctx: &BatchReplayCtx<'_>,
        slots: &[RedactedObservationSlot],
        trust: &mut ReplayHistory<'_>,
    ) -> Result<ObservationReplayOutcome, CryptoError> {
        let mut last_decided_at: Option<u64> = None;
        let mut outcome = ObservationReplayOutcome {
            disclosed_entries: 0,
            withheld_entries: 0,
            withheld_notes: Vec::new(),
        };
        for (i, slot) in slots.iter().enumerate() {
            self.replay_single_slot(ctx, i, slot, &mut last_decided_at, trust, &mut outcome)?;
        }
        Ok(outcome)
    }

    fn replay_single_slot(
        &mut self,
        ctx: &BatchReplayCtx<'_>,
        entry_idx: usize,
        slot: &RedactedObservationSlot,
        last_decided_at: &mut Option<u64>,
        trust: &mut ReplayHistory<'_>,
        outcome: &mut ObservationReplayOutcome,
    ) -> Result<(), CryptoError> {
        let index = ctx.record.common.log_index;
        let batch = ctx.obs_body.batch();
        let (req_digest, res_digest_raw, action_id) =
            self.register_entry_digests(ctx, entry_idx, index)?;
        match slot {
            RedactedObservationSlot::Withheld => {
                if ctx.earliest_rev.is_some() {
                    self.recovered_after_revocation_observations += 1;
                }
                self.count_observation_entry(ctx.obs_policy.release(), batch.is_recovered());
                self.allowed_count += 1;
                outcome.withheld_entries += 1;
                outcome.withheld_notes.push(format!(
                    "record {index} entry {entry_idx}: observation opening withheld; salted request/result digests pinned by batch and gateway signatures"
                ));
            }
            RedactedObservationSlot::Disclosed(opening) => {
                let entry = DisclosedEntryInput {
                    entry_idx,
                    entry_seq: batch.first_seq() + entry_idx as u64,
                    action_id,
                    req_digest,
                    res_digest_raw: &res_digest_raw,
                    opening,
                };
                self.verify_disclosed_entry(ctx, entry, last_decided_at, trust)?;
                outcome.disclosed_entries += 1;
            }
        }
        Ok(())
    }

    fn register_entry_digests(
        &mut self,
        ctx: &BatchReplayCtx<'_>,
        entry_idx: usize,
        index: u64,
    ) -> Result<(CanonicalDigest64, [u8; 64], ObjectId), CryptoError> {
        let req_raw = ctx.obs_body.batch().request_digests()[entry_idx];
        let res_raw = ctx.obs_body.result_digests()[entry_idx];
        let req_digest =
            CanonicalDigest64::from_slot(ctx.verified_chain.leaf_key.suite.hash_alg(), req_raw)
                .ok_or(CryptoError::Protocol(ProtocolError::InvalidPadding))?;
        if CanonicalDigest64::from_slot(ctx.record.signer_suite.hash_alg(), res_raw).is_none() {
            return Err(CryptoError::Protocol(ProtocolError::InvalidPadding));
        }
        let action_id = derive_observation_action_id(&req_raw, index, entry_idx)?;
        if !self.action_ids.insert((ctx.stream_key.clone(), action_id)) {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index} entry {entry_idx}: duplicate observation action_id"
            )));
        }
        Ok((req_digest, res_raw, action_id))
    }

    fn verify_disclosed_entry(
        &mut self,
        ctx: &BatchReplayCtx<'_>,
        entry: DisclosedEntryInput<'_>,
        last_decided_at: &mut Option<u64>,
        trust: &mut ReplayHistory<'_>,
    ) -> Result<(), CryptoError> {
        let index = ctx.record.common.log_index;
        let decided_at = check_opening_digests_and_times(ctx, &entry, last_decided_at, index)?;
        if ctx.earliest_rev.is_some() {
            self.recovered_after_revocation_observations += 1;
        }
        trust.check_chain_at(
            ctx.verified_chain,
            ctx.chain.hops(),
            ctx.record.epoch,
            decided_at,
        )?;
        let call = entry.opening.request().call();
        verify_observable_call(ctx, call, index, entry.entry_idx)?;
        evaluate_observation_entry(ctx, &entry, call, decided_at, index)?;
        self.record_observation_outcome(ctx, &entry, call, index)
    }

    fn record_observation_outcome(
        &mut self,
        ctx: &BatchReplayCtx<'_>,
        entry: &DisclosedEntryInput<'_>,
        call: &TypedToolCall,
        index: u64,
    ) -> Result<(), CryptoError> {
        let res = entry.opening.result();
        if CanonicalDigest64::from_slot(ctx.record.signer_suite.hash_alg(), *res.output_digest())
            .is_none()
        {
            return Err(CryptoError::Protocol(ProtocolError::InvalidPadding));
        }
        if res.outcome() == ExecOutcome::Succeeded {
            self.verify_output_digest(
                entry.action_id,
                res.output_digest(),
                index,
                call,
                ctx.record.signer_suite,
                ctx.options,
            )?;
            self.succeeded_count += 1;
        } else {
            self.failed_count += 1;
        }
        self.allowed_count += 1;
        self.count_observation_entry(
            ctx.obs_policy.release(),
            ctx.obs_body.batch().is_recovered(),
        );
        Ok(())
    }

    fn count_observation_entry(&mut self, release: ObservationRelease, recovered: bool) {
        if recovered {
            self.recovered_observations += 1;
        } else {
            match release {
                ObservationRelease::Strict => self.strict_observations += 1,
                ObservationRelease::Fast => self.fast_observations += 1,
            }
        }
    }
}

struct DisclosedEntryInput<'a> {
    entry_idx: usize,
    entry_seq: u64,
    action_id: ObjectId,
    req_digest: CanonicalDigest64,
    res_digest_raw: &'a [u8; 64],
    opening: &'a ObservationOpening,
}

struct BatchReplayCtx<'a> {
    record: &'a AuthenticatedRecord<'a>,
    obs_policy: &'a ObservationPolicy,
    obs_body: &'a ObservationsRecordBody,
    chain: &'a DelegationChain,
    verified_chain: &'a VerifiedChain,
    stream_key: &'a StreamKey,
    earliest_rev: Option<u64>,
    options: &'a VerifyOptions,
}

fn stream_key_for(record: &AuthenticatedRecord<'_>, verified_chain: &VerifiedChain) -> StreamKey {
    StreamKey {
        deployment_bytes: record.epoch.policy().deployment.to_bytes(),
        root_kid: verified_chain.root_kid,
        chain_id: verified_chain.chain_id,
        terminal_hop_digest: verified_chain.terminal_hop_digest,
        leaf_kid: verified_chain.leaf_kid,
    }
}

fn check_opening_digests_and_times(
    ctx: &BatchReplayCtx<'_>,
    entry: &DisclosedEntryInput<'_>,
    last_decided_at: &mut Option<u64>,
    index: u64,
) -> Result<u64, CryptoError> {
    let entry_idx = entry.entry_idx;
    let req = entry.opening.request();
    let res = entry.opening.result();
    let expected_req = digest_slot(
        ctx.verified_chain.leaf_key.suite,
        DomainId::ObservationPart,
        &req.to_bytes(),
    );
    if expected_req != entry.req_digest {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index} entry {entry_idx}: request_digest mismatch"
        )));
    }
    let expected_res = digest_slot(
        ctx.record.signer_suite,
        DomainId::ObservationPart,
        &res.to_bytes(),
    );
    if expected_res.as_bytes() != entry.res_digest_raw {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index} entry {entry_idx}: result_digest mismatch"
        )));
    }
    let decided_at = res.decided_at();
    if decided_at > ctx.record.common.recorded_at {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index} entry {entry_idx}: decided_at exceeds record recorded_at"
        )));
    }
    if last_decided_at.is_some_and(|prev| decided_at < prev) {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index} entry {entry_idx}: non-monotone decided_at within batch"
        )));
    }
    *last_decided_at = Some(decided_at);
    if decided_at.abs_diff(req.issued_at()) > ctx.record.epoch.policy().skew {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index} entry {entry_idx}: issued_at outside policy clock skew"
        )));
    }
    if let Some(t_rev) = ctx.earliest_rev
        && decided_at > t_rev
    {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index} entry {entry_idx}: recovered observation decided_at {decided_at} exceeds revocation time {t_rev}"
        )));
    }
    Ok(decided_at)
}

fn require_schema3_observation_policy(
    epoch: &ValidatedEpoch,
    index: u64,
) -> Result<&ObservationPolicy, CryptoError> {
    if epoch.policy().schema < SCHEMA_VERSION_V3 {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: Observations record requires policy schema >= 3"
        )));
    }
    epoch.policy().observation.as_ref().ok_or_else(|| {
        CryptoError::LogVerificationFailed(format!(
            "record {index}: schema 3 policy missing observation configuration"
        ))
    })
}

fn verify_batch_chain_and_leaf_sig(
    record: &AuthenticatedRecord<'_>,
    obs_body: &ObservationsRecordBody,
    chain: &DelegationChain,
    slots: &[RedactedObservationSlot],
    index: u64,
) -> Result<VerifiedChain, CryptoError> {
    let batch = obs_body.batch();
    let check_at = if batch.is_recovered() {
        let earliest_disclosed = slots.iter().find_map(|s| match s {
            RedactedObservationSlot::Disclosed(op) => Some(op.request().issued_at()),
            RedactedObservationSlot::Withheld => None,
        });
        let candidate = earliest_disclosed.unwrap_or_else(|| {
            chain
                .hops()
                .iter()
                .map(|h| h.body().not_before)
                .max()
                .unwrap_or(0)
        });
        candidate.min(record.common.recorded_at)
    } else {
        record.common.recorded_at
    };
    let verified_chain = verify_chain(chain, record.epoch, check_at)?;
    if batch.chain_digest() != verified_chain.chain_digest.as_bytes() {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: observation batch chain_digest mismatch"
        )));
    }
    if batch.leaf_kid() != &verified_chain.leaf_kid {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: observation batch leaf_kid mismatch"
        )));
    }
    if !batch.is_recovered() {
        verify_domain(
            &verified_chain.leaf_key,
            DomainId::ObservationPoP,
            obs_body.batch_bytes(),
            obs_body.leaf_signature(),
        )?;
    }
    Ok(verified_chain)
}

fn decode_opening_slots(
    record: &AuthenticatedRecord<'_>,
    count: usize,
    omitted_positions: Option<&BTreeSet<u16>>,
    index: u64,
) -> Result<Vec<RedactedObservationSlot>, CryptoError> {
    let openings_bytes = record.openings.as_deref().ok_or_else(|| {
        CryptoError::LogVerificationFailed(format!(
            "record {index}: Observations record missing openings blob"
        ))
    })?;
    match omitted_positions {
        None => {
            let openings = decode_observation_openings(openings_bytes, count).map_err(|e| {
                CryptoError::LogVerificationFailed(format!(
                    "record {index}: invalid or incomplete observation openings: {e}"
                ))
            })?;
            Ok(openings
                .into_iter()
                .map(|o| RedactedObservationSlot::Disclosed(Box::new(o)))
                .collect())
        }
        Some(expected_omitted) => {
            let slots =
                decode_redacted_observation_openings(openings_bytes, count).map_err(|e| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {index}: invalid redacted observation openings: {e}"
                    ))
                })?;
            let actual_omitted: BTreeSet<u16> = slots
                .iter()
                .enumerate()
                .filter_map(|(i, s)| {
                    matches!(s, RedactedObservationSlot::Withheld).then_some(i as u16)
                })
                .collect();
            if &actual_omitted != expected_omitted {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {index}: withheld observation positions disagree with omission manifest"
                )));
            }
            Ok(slots)
        }
    }
}

fn derive_observation_action_id(
    req_digest_raw: &[u8; 64],
    index: u64,
    entry_idx: usize,
) -> Result<ObjectId, CryptoError> {
    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&req_digest_raw[..16]);
    ObjectId::from_bytes(id_bytes).map_err(|_| {
        CryptoError::LogVerificationFailed(format!(
            "record {index} entry {entry_idx}: derived zero action_id"
        ))
    })
}

fn verify_observable_call(
    ctx: &BatchReplayCtx<'_>,
    call: &TypedToolCall,
    index: u64,
    entry_idx: usize,
) -> Result<(), CryptoError> {
    if call.schema() != ctx.record.epoch.policy().call_schema() {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index} entry {entry_idx}: observation call schema mismatch"
        )));
    }
    if let Some(adapter) = call.adapter_v2() {
        let expected_args = digest_slot(
            ctx.verified_chain.leaf_key.suite,
            DomainId::CallArgs,
            adapter.adapter_body(),
        );
        if adapter.args_digest() != expected_args.as_bytes() {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index} entry {entry_idx}: adapter call args_digest mismatch"
            )));
        }
        if let Some(pre) = adapter.expected_pre_state()
            && CanonicalDigest64::from_slot(
                ctx.record
                    .epoch
                    .policy()
                    .profile
                    .commitment_suite()
                    .hash_alg(),
                *pre,
            )
            .is_none()
        {
            return Err(CryptoError::Protocol(ProtocolError::InvalidPadding));
        }
    }
    let ns = call.namespace_id();
    let caps = call.requested_caps();
    let allowed_mask = permitted_observable_mask(ns, ctx.options);
    if !ctx.obs_policy.covers(ns, caps) || (caps & !allowed_mask) != 0 {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index} entry {entry_idx}: operation (ns={ns}, caps=0x{caps:x}) is not permitted in an observation batch"
        )));
    }
    Ok(())
}

fn evaluate_observation_entry(
    ctx: &BatchReplayCtx<'_>,
    entry: &DisclosedEntryInput<'_>,
    call: &TypedToolCall,
    decided_at: u64,
    index: u64,
) -> Result<(), CryptoError> {
    let hops = ctx.chain.hops();
    let uses_v2 =
        hops.iter().any(capgate_protocol::ParsedSignedHop::is_v2) || call.adapter_v2().is_some();
    let dec = if uses_v2 {
        eval_observation_v2(ctx, entry, call, decided_at)?
    } else {
        eval_observation_v1(ctx, entry, call, decided_at)?
    };
    if dec.decision != DecisionKind::Allow {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index} entry {}: evaluator denied observation ({:?})",
            entry.entry_idx, dec.reason
        )));
    }
    Ok(())
}

fn eval_observation_v2(
    ctx: &BatchReplayCtx<'_>,
    entry: &DisclosedEntryInput<'_>,
    call: &TypedToolCall,
    decided_at: u64,
) -> Result<capgate_protocol::DecisionFrameV1, CryptoError> {
    let hops = ctx.chain.hops();
    let mut fields = ActionRequestV2Fields {
        hop_count: hops.len() as u8,
        hash_alg: ctx.verified_chain.leaf_key.suite.hash_alg(),
        req_namespace_id: call.namespace_id(),
        state_revoked: false,
        now_unix_s: decided_at,
        state_seq: entry.entry_seq - 1,
        action_seq: entry.entry_seq,
        requested_caps: call.requested_caps(),
        req_cost: [0u64; MAX_QUOTA_SLOTS],
        req_resource: *call.resource(),
        hop_namespaces: [0; MAX_HOPS],
        hop_caps: [0; MAX_HOPS],
        hop_not_before: [0; MAX_HOPS],
        hop_exp_s: [0; MAX_HOPS],
        hop_includes: core::array::from_fn(|_| None),
        hop_exclude_counts: [0; MAX_HOPS],
        hop_excludes: [[None; MAX_HOP_EXCLUDES]; MAX_HOPS],
        hop_quota_active: [[false; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_per_call: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_total: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        action_digest: entry.req_digest,
        chain_digest: ctx.verified_chain.chain_digest,
    };
    for (i, hop_rec) in hops.iter().enumerate() {
        let h = hop_rec.body();
        fields.hop_namespaces[i] = hop_rec.namespace_id();
        fields.hop_caps[i] = h.mask;
        fields.hop_not_before[i] = h.not_before;
        fields.hop_exp_s[i] = h.exp;
        fields.hop_includes[i] = Some(h.scope);
        fields.hop_exclude_counts[i] = hop_rec.excludes().len() as u8;
        for (j, ex) in hop_rec.excludes().iter().enumerate() {
            fields.hop_excludes[i][j] = Some(*ex);
        }
    }
    Ok(evaluate_action_v2(&EvaluateActionRequestV2::new(fields)?))
}

fn eval_observation_v1(
    ctx: &BatchReplayCtx<'_>,
    entry: &DisclosedEntryInput<'_>,
    call: &TypedToolCall,
    decided_at: u64,
) -> Result<capgate_protocol::DecisionFrameV1, CryptoError> {
    let hops = ctx.chain.hops();
    let mut hop_caps = [0u64; MAX_HOPS];
    let mut hop_nb = [0u64; MAX_HOPS];
    let mut hop_exp = [0u64; MAX_HOPS];
    let mut hop_scopes = [None; MAX_HOPS];
    for (i, hop_rec) in hops.iter().enumerate() {
        let h = hop_rec.body();
        hop_caps[i] = h.mask;
        hop_nb[i] = h.not_before;
        hop_exp[i] = h.exp;
        hop_scopes[i] = Some(h.scope);
    }
    let req = EvaluateActionRequestV1::new(ActionRequestFields {
        hop_count: hops.len() as u8,
        hash_alg: ctx.verified_chain.leaf_key.suite.hash_alg(),
        now_unix_s: decided_at,
        state_seq: entry.entry_seq - 1,
        state_revoked: false,
        action_seq: entry.entry_seq,
        requested_caps: call.requested_caps(),
        req_resource: *call.resource(),
        hop_caps,
        hop_not_before: hop_nb,
        hop_exp_s: hop_exp,
        hop_scopes,
        action_digest: entry.req_digest,
        chain_digest: ctx.verified_chain.chain_digest,
    })?;
    Ok(evaluate_action(&req))
}

fn record_active_root_hop(
    active_root_hops: &mut BTreeMap<TombstoneKey, RootHopSummary>,
    verified_chain: &VerifiedChain,
    chain: &DelegationChain,
) {
    if let (Some(root_tk), Some(hop0)) = (verified_chain.tombstones.first(), chain.hops().first()) {
        active_root_hops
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
}
