//! Pure zero-I/O genesis-to-head verifier for redacted audit bundles (`Spec 0027 §3.1`).

use super::history::ReplayHistory;
use super::replay::{
    AuthenticatedRecord, DispatchClaim, RecordChain, Replay, validate_history_observation_policies,
};
use super::*;
use crate::redaction::{
    JournalEntry, OmissionEntry, OmissionKind, OmissionManifest, RedactedRecordStub,
    RedactedVerificationReport,
};
use crate::snapshot::{decode_stream_db_key, decode_tombstone_db_key};
use capgate_protocol::RecordCommon;

struct RedactedPending {
    quotas: Vec<(TombstoneKey, u8, [u64; MAX_QUOTA_SLOTS])>,
    dispatched: Option<DispatchClaim>,
}

struct RedactedUnresolved {
    quotas: Vec<(TombstoneKey, u8, [u64; MAX_QUOTA_SLOTS])>,
    attempt: ObjectId,
    executor: capgate_protocol::CanonicalName,
    prior_outcome: ExecOutcome,
}

struct RedactedState<'a> {
    dep_bytes: Vec<u8>,
    action_omissions: BTreeMap<u64, &'a OmissionEntry>,
    output_omissions: BTreeMap<u64, &'a OmissionEntry>,
    observation_omissions: BTreeMap<u64, &'a OmissionEntry>,
    consumed_actions: BTreeSet<u64>,
    consumed_outputs: BTreeSet<u64>,
    consumed_observations: BTreeSet<u64>,
    pending: BTreeMap<ObjectId, RedactedPending>,
    unresolved: BTreeMap<ObjectId, RedactedUnresolved>,
    disclosed_actions_replayed: u64,
    withheld_actions_commitment_checked: u64,
    withheld_verifications: Vec<String>,
}

pub(super) fn verify_redacted_log_inner(
    entries: &[JournalEntry],
    manifest: &OmissionManifest,
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
    options: &VerifyOptions,
) -> Result<RedactedVerificationReport, CryptoError> {
    validate_redacted_inputs(entries, manifest, deployment, options)?;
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
    let mut rstate = build_redacted_state(deployment, manifest)?;

    for (i, entry) in entries.iter().enumerate() {
        let index = (i as u64)
            .checked_add(1)
            .ok_or_else(|| CryptoError::LogVerificationFailed("log index overflow".into()))?;
        let mut ctx = RedactedRunCtx {
            chain: &mut chain,
            replay: &mut replay,
            trust: &mut trust,
            rstate: &mut rstate,
            options,
        };
        match entry {
            JournalEntry::Verbatim(raw) => {
                process_verbatim_entry(raw, index, deployment, &mut ctx)?
            }
            JournalEntry::Redacted(stub) => {
                process_redacted_stub(stub, index, deployment, &mut ctx)?
            }
        }
    }

    finalize_redacted_report(
        entries.len() as u64,
        chain,
        replay,
        rstate,
        manifest,
        options,
    )
}

fn validate_redacted_inputs(
    entries: &[JournalEntry],
    manifest: &OmissionManifest,
    deployment: &Deployment,
    options: &VerifyOptions,
) -> Result<(), CryptoError> {
    if options.strict_verdict && options.strict_manifest.is_none() {
        return Err(CryptoError::StrictVerdictUnavailable);
    }
    if options.effective_intervals.is_none() {
        return Err(CryptoError::MissingIntervals);
    }
    if entries.is_empty() {
        return Err(CryptoError::LogVerificationFailed("empty log".into()));
    }
    if manifest.deployment() != deployment {
        return Err(CryptoError::BindingMismatch(
            "omission manifest deployment mismatch",
        ));
    }
    if manifest.source_head_index() != entries.len() as u64 {
        return Err(CryptoError::LogVerificationFailed(
            "omission manifest source_head_index disagrees with journal record count".into(),
        ));
    }
    Ok(())
}

fn build_redacted_state<'a>(
    deployment: &Deployment,
    manifest: &'a OmissionManifest,
) -> Result<RedactedState<'a>, CryptoError> {
    let mut action_omissions = BTreeMap::new();
    let mut output_omissions = BTreeMap::new();
    let mut observation_omissions = BTreeMap::new();
    for entry in manifest.omissions() {
        match entry.kind() {
            OmissionKind::ActionSubmission => {
                if action_omissions.insert(entry.log_index(), entry).is_some() {
                    return Err(CryptoError::LogVerificationFailed(
                        "duplicate action_submission omission".into(),
                    ));
                }
            }
            OmissionKind::OutputBytes => {
                if output_omissions.insert(entry.log_index(), entry).is_some() {
                    return Err(CryptoError::LogVerificationFailed(
                        "duplicate output_bytes omission".into(),
                    ));
                }
            }
            OmissionKind::ObservationOpening => {
                if observation_omissions
                    .insert(entry.log_index(), entry)
                    .is_some()
                {
                    return Err(CryptoError::LogVerificationFailed(
                        "duplicate observation_opening omission".into(),
                    ));
                }
            }
        }
    }
    Ok(RedactedState {
        dep_bytes: deployment.to_bytes(),
        action_omissions,
        output_omissions,
        observation_omissions,
        consumed_actions: BTreeSet::new(),
        consumed_outputs: BTreeSet::new(),
        consumed_observations: BTreeSet::new(),
        pending: BTreeMap::new(),
        unresolved: BTreeMap::new(),
        disclosed_actions_replayed: 0,
        withheld_actions_commitment_checked: 0,
        withheld_verifications: Vec::new(),
    })
}

struct RedactedRunCtx<'a, 'm, 'h> {
    chain: &'a mut RecordChain,
    replay: &'a mut Replay,
    trust: &'a mut ReplayHistory<'h>,
    rstate: &'a mut RedactedState<'m>,
    options: &'a VerifyOptions,
}

fn process_verbatim_entry(
    raw: &[u8],
    index: u64,
    deployment: &Deployment,
    ctx: &mut RedactedRunCtx<'_, '_, '_>,
) -> Result<(), CryptoError> {
    if ctx.rstate.action_omissions.contains_key(&index) {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: omission manifest declares action_submission withheld for a verbatim record"
        )));
    }
    let record = ctx.chain.authenticate(raw, index, deployment, ctx.trust)?;
    match record.domain {
        RecordDomain::Auth => {
            let auth = AuthRecordBody::decode_exact(&record.body)?;
            ctx.replay.authorize(&record, ctx.trust, ctx.options)?;
            if auth.request_kind == RequestKind::Action {
                ctx.rstate.disclosed_actions_replayed += 1;
            }
        }
        RecordDomain::Dispatch => {
            let d = DispatchRecordBody::decode_exact(&record.body)?;
            if let Some(rp) = ctx.rstate.pending.get_mut(&d.auth_receipt_id) {
                apply_redacted_dispatch(&d, record.common.recorded_at, index, ctx.replay, rp)?;
            } else {
                ctx.replay.dispatch(&record, ctx.trust)?;
            }
        }
        RecordDomain::Exec => {
            process_verbatim_exec(&record, index, ctx.replay, ctx.rstate, ctx.options)?;
        }
        RecordDomain::Reconcile => {
            process_verbatim_reconcile(&record, index, ctx.replay, ctx.rstate, ctx.options)?;
        }
        RecordDomain::Checkpoint => {
            ctx.replay.checkpoint(&record, ctx.options)?;
        }
        RecordDomain::Observations => {
            process_verbatim_observations(&record, index, ctx)?;
        }
    }
    Ok(())
}

fn process_verbatim_observations(
    record: &AuthenticatedRecord<'_>,
    index: u64,
    ctx: &mut RedactedRunCtx<'_, '_, '_>,
) -> Result<(), CryptoError> {
    let omitted = if let Some(&om) = ctx.rstate.observation_omissions.get(&index) {
        let obs_body = capgate_protocol::ObservationsRecordBody::decode_exact(&record.body)?;
        if om.record_hash() != &record.hash || om.receipt_id() != obs_body.batch().batch_id() {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index}: observation_opening omission disagrees with signed Observations record"
            )));
        }
        ctx.rstate.consumed_observations.insert(index);
        Some(
            om.omitted_positions()
                .iter()
                .copied()
                .collect::<BTreeSet<u16>>(),
        )
    } else {
        None
    };
    let outcome =
        ctx.replay
            .verify_observations(record, ctx.trust, ctx.options, omitted.as_ref())?;
    ctx.rstate.disclosed_actions_replayed += outcome.disclosed_entries;
    ctx.rstate.withheld_actions_commitment_checked += outcome.withheld_entries;
    ctx.rstate
        .withheld_verifications
        .extend(outcome.withheld_notes);
    Ok(())
}

fn process_redacted_stub(
    stub: &RedactedRecordStub,
    index: u64,
    deployment: &Deployment,
    ctx: &mut RedactedRunCtx<'_, '_, '_>,
) -> Result<(), CryptoError> {
    if ctx.options.strict_verdict {
        return Err(CryptoError::StrictVerdictUnavailable);
    }
    let om = ctx
        .rstate
        .action_omissions
        .get(&index)
        .copied()
        .ok_or_else(|| {
            CryptoError::LogVerificationFailed(format!(
                "record {index}: redacted_record missing matching action_submission omission entry"
            ))
        })?;
    if stub.log_index() != index
        || stub.record_hash() != om.record_hash()
        || stub.receipt_id() != om.receipt_id()
    {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: redacted_record disagrees with omission manifest entry"
        )));
    }
    let epoch_num = check_stub_chain_and_epoch(stub, index, deployment, ctx.chain, ctx.trust)?;
    if !ctx.replay.used_receipt_ids.insert(stub.receipt_id()) {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: duplicate receipt_id on redacted record"
        )));
    }
    ctx.replay.backends_seen.insert(om.backend() as u8);
    apply_omission_state_transition(om, index, ctx.replay, ctx.rstate)?;
    ctx.chain.prev_hash = *stub.record_hash();
    ctx.chain.last_recorded_at = stub.recorded_at();
    ctx.chain.last_epoch = Some(epoch_num);
    ctx.rstate.consumed_actions.insert(index);
    ctx.rstate.withheld_actions_commitment_checked += 1;
    ctx.rstate.withheld_verifications.push(format!(
        "record {index}: ActionSubmission withheld (reason={}; receipt={}); AuthRecordBody signature, ActionPoP, and evaluator replay withheld; record_hash transitively pinned by hash chain",
        om.reason(),
        capgate_protocol::to_hex(stub.receipt_id().as_bytes())
    ));
    Ok(())
}

fn check_stub_chain_and_epoch(
    stub: &RedactedRecordStub,
    index: u64,
    deployment: &Deployment,
    chain: &RecordChain,
    trust: &ReplayHistory<'_>,
) -> Result<u64, CryptoError> {
    if *stub.previous_record_hash() != chain.prev_hash {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: redacted_record previous_record_hash mismatch"
        )));
    }
    if stub.recorded_at() < chain.last_recorded_at {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: redacted_record non-monotone recorded_at"
        )));
    }
    let synthetic_common = RecordCommon {
        deployment: deployment.clone(),
        log_index: index,
        recorded_at: stub.recorded_at(),
        policy_digest: *stub.policy_digest(),
        signer_kid: *stub.signer_kid(),
        previous_record_hash: *stub.previous_record_hash(),
    };
    let epoch = trust.epoch_at(&synthetic_common)?;
    if let Some(prev_ep) = chain.last_epoch {
        if epoch.policy().epoch < prev_ep {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index}: policy epoch regressed on redacted record"
            )));
        }
        if epoch.policy().epoch > prev_ep && stub.recorded_at() <= chain.last_recorded_at {
            return Err(CryptoError::SameSecondEpoch {
                record: index,
                previous: prev_ep,
                next: epoch.policy().epoch,
                recorded_at: chain.last_recorded_at,
            });
        }
    }
    trust.check_window(&synthetic_common, epoch)?;
    let _ = epoch.lookup_key(
        stub.signer_kid(),
        TrustRole::ReceiptSigner,
        stub.recorded_at(),
    )?;
    trust.check_cutoff(stub.signer_kid(), stub.recorded_at())?;
    Ok(epoch.policy().epoch)
}

fn apply_omission_state_transition(
    om: &OmissionEntry,
    index: u64,
    replay: &mut Replay,
    rstate: &mut RedactedState<'_>,
) -> Result<(), CryptoError> {
    match om.decision() {
        DecisionKind::Allow => apply_withheld_allow(om, index, replay, rstate),
        DecisionKind::Deny => {
            replay.denied_count += 1;
            Ok(())
        }
        DecisionKind::RevokedAck => Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: withholding Revoke records is forbidden"
        ))),
    }
}

fn apply_withheld_allow(
    om: &OmissionEntry,
    index: u64,
    replay: &mut Replay,
    rstate: &mut RedactedState<'_>,
) -> Result<(), CryptoError> {
    let sk_bytes = om.stream_key_bytes().ok_or_else(|| {
        CryptoError::LogVerificationFailed(format!(
            "record {index}: withheld Allow missing stream_key_hex"
        ))
    })?;
    let next_seq = om.stream_seq_after().ok_or_else(|| {
        CryptoError::LogVerificationFailed(format!(
            "record {index}: withheld Allow missing stream_seq_after"
        ))
    })?;
    let sk = decode_stream_db_key(sk_bytes, &rstate.dep_bytes)?;
    let prev_seq = *replay.streams.get(&sk).unwrap_or(&0);
    if next_seq != prev_seq + 1 {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: withheld Allow stream_seq_after {next_seq} disagrees with prior sequence {prev_seq}"
        )));
    }
    replay.streams.insert(sk, next_seq);
    let quotas = reserve_withheld_quotas(om, index, &rstate.dep_bytes, replay)?;
    rstate.pending.insert(
        om.receipt_id(),
        RedactedPending {
            quotas,
            dispatched: None,
        },
    );
    replay.allowed_count += 1;
    Ok(())
}

type RedactedQuotaList = Vec<(TombstoneKey, u8, [u64; MAX_QUOTA_SLOTS])>;

fn reserve_withheld_quotas(
    om: &OmissionEntry,
    index: u64,
    dep_bytes: &[u8],
    replay: &mut Replay,
) -> Result<RedactedQuotaList, CryptoError> {
    let mut quotas = Vec::with_capacity(om.reserved_quotas().len());
    for rq in om.reserved_quotas() {
        let tk = decode_tombstone_db_key(rq.tombstone_key_bytes(), dep_bytes)?;
        let settled = replay.quota_settled.get(&tk).copied().unwrap_or([0; 2]);
        let ceiling = replay.quota_meta.get(&tk).map(|m| m.ceiling);
        let entry = replay
            .quota_reserved
            .entry(tk.clone())
            .or_insert([0; MAX_QUOTA_SLOTS]);
        add_masked_quota(entry, settled, ceiling, rq.slot_mask(), rq.cost(), index)?;
        quotas.push((tk, rq.slot_mask(), rq.cost()));
    }
    Ok(quotas)
}

fn add_masked_quota(
    entry: &mut [u64; MAX_QUOTA_SLOTS],
    settled: [u64; MAX_QUOTA_SLOTS],
    ceiling: Option<[Option<u64>; MAX_QUOTA_SLOTS]>,
    slot_mask: u8,
    cost: [u64; MAX_QUOTA_SLOTS],
    index: u64,
) -> Result<(), CryptoError> {
    for (s, &c) in cost.iter().enumerate() {
        if (slot_mask & (1u8 << s)) == 0 {
            continue;
        }
        entry[s] = entry[s].checked_add(c).ok_or_else(|| {
            CryptoError::LogVerificationFailed(format!(
                "record {index}: redacted quota reserve overflow"
            ))
        })?;
        if let Some(max_total) = ceiling.and_then(|cl| cl[s]) {
            let total = settled[s].checked_add(entry[s]).ok_or_else(|| {
                CryptoError::LogVerificationFailed(format!(
                    "record {index}: redacted quota total overflow"
                ))
            })?;
            if total > max_total {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {index}: redacted quota {total} exceeds hop ceiling {max_total}"
                )));
            }
        }
    }
    Ok(())
}

fn apply_redacted_dispatch(
    d: &DispatchRecordBody,
    recorded_at: u64,
    index: u64,
    replay: &mut Replay,
    rp: &mut RedactedPending,
) -> Result<(), CryptoError> {
    if rp.dispatched.is_some() {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: duplicate Dispatch for withheld ALLOW"
        )));
    }
    if !replay.used_attempt_ids.insert(d.attempt_id) {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: duplicate attempt_id on Dispatch for withheld ALLOW"
        )));
    }
    rp.dispatched = Some(DispatchClaim {
        attempt: d.attempt_id,
        at: recorded_at,
        executor: d.executor_id.clone(),
    });
    Ok(())
}

fn process_verbatim_exec(
    record: &AuthenticatedRecord<'_>,
    index: u64,
    replay: &mut Replay,
    rstate: &mut RedactedState<'_>,
    options: &VerifyOptions,
) -> Result<(), CryptoError> {
    let e = ExecRecordBody::decode_exact(&record.body)?;
    check_output_omission_binding(index, &record.hash, e.auth_receipt_id, rstate)?;
    let Some(rp) = rstate.pending.remove(&e.auth_receipt_id) else {
        return replay.execute(record, options);
    };
    replay.verify_effect_slot(
        e.auth_receipt_id,
        e.output_digest,
        e.effect_digest,
        matches!(e.outcome, ExecOutcome::Unknown | ExecOutcome::TimedOut),
        record,
        options,
    )?;
    if e.outcome == ExecOutcome::Succeeded {
        verify_withheld_supplied_output(
            record.signer_suite,
            e.auth_receipt_id,
            &e.output_digest,
            index,
            replay,
            options,
        )?;
    }
    match (rp.dispatched, e.outcome) {
        (None, ExecOutcome::NotExecuted) => {
            if !replay.used_attempt_ids.insert(e.attempt_id) {
                return Err(CryptoError::LogVerificationFailed(format!(
                    "record {index}: duplicate attempt_id on NotExecuted"
                )));
            }
            adjust_redacted_quotas(&rp.quotas, false, index, replay)?;
            replay.not_executed_count += 1;
            Ok(())
        }
        (Some(claim), outcome) if outcome != ExecOutcome::NotExecuted => {
            apply_withheld_claimed_exec(&e, claim, rp.quotas, index, replay, rstate)
        }
        _ => Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: invalid Dispatch/Exec pairing for withheld ALLOW"
        ))),
    }
}

fn verify_withheld_supplied_output(
    signer_suite: SuiteId,
    auth_receipt_id: ObjectId,
    output_digest: &[u8; 64],
    index: u64,
    replay: &mut Replay,
    options: &VerifyOptions,
) -> Result<(), CryptoError> {
    if let Some(supplied) = options.supplied_outputs.get(&auth_receipt_id) {
        let expected = compute_output_digest(signer_suite, supplied);
        if output_digest != expected.as_bytes() {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index}: supplied output digest mismatch"
            )));
        }
        replay.verified_output_ids.insert(auth_receipt_id);
    }
    Ok(())
}

fn apply_withheld_claimed_exec(
    e: &ExecRecordBody,
    claim: DispatchClaim,
    quotas: RedactedQuotaList,
    index: u64,
    replay: &mut Replay,
    rstate: &mut RedactedState<'_>,
) -> Result<(), CryptoError> {
    if e.attempt_id != claim.attempt || e.started_at != claim.at || e.executor_id != claim.executor
    {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: Exec fields mismatch Dispatch"
        )));
    }
    match e.outcome {
        ExecOutcome::Succeeded => {
            adjust_redacted_quotas(&quotas, true, index, replay)?;
            replay.succeeded_count += 1;
        }
        ExecOutcome::Failed => {
            adjust_redacted_quotas(&quotas, false, index, replay)?;
            replay.failed_count += 1;
        }
        ExecOutcome::PreconditionFailed => {
            adjust_redacted_quotas(&quotas, false, index, replay)?;
            replay.precondition_failed_count += 1;
        }
        ExecOutcome::TimedOut | ExecOutcome::Unknown => {
            if e.outcome == ExecOutcome::TimedOut {
                replay.failed_count += 1;
            } else {
                replay.unknown_count += 1;
            }
            rstate.unresolved.insert(
                e.auth_receipt_id,
                RedactedUnresolved {
                    quotas,
                    attempt: claim.attempt,
                    executor: claim.executor,
                    prior_outcome: e.outcome,
                },
            );
        }
        ExecOutcome::NotExecuted => {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index}: invalid NotExecuted on claimed withheld ALLOW"
            )));
        }
    }
    Ok(())
}

fn process_verbatim_reconcile(
    record: &AuthenticatedRecord<'_>,
    index: u64,
    replay: &mut Replay,
    rstate: &mut RedactedState<'_>,
    options: &VerifyOptions,
) -> Result<(), CryptoError> {
    let rec = ReconcileRecordBody::decode_exact(&record.body)?;
    check_output_omission_binding(index, &record.hash, rec.auth_receipt_id(), rstate)?;
    let Some(unres) = rstate.unresolved.remove(&rec.auth_receipt_id()) else {
        return replay.reconcile(record, options);
    };
    if record.epoch.policy().schema < SCHEMA_VERSION_V2 {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: Reconcile record requires policy schema >= 2"
        )));
    }
    replay.verify_effect_slot(
        rec.auth_receipt_id(),
        *rec.output_digest(),
        rec.effect_digest().copied(),
        false,
        record,
        options,
    )?;
    if rec.attempt_id() != unres.attempt || rec.executor_id() != &unres.executor {
        return Err(CryptoError::LogVerificationFailed(format!(
            "record {index}: Reconcile attempt/executor mismatch"
        )));
    }
    apply_withheld_reconcile_outcome(&rec, unres, index, record.signer_suite, replay, options)
}

fn apply_withheld_reconcile_outcome(
    rec: &ReconcileRecordBody,
    unres: RedactedUnresolved,
    index: u64,
    signer_suite: SuiteId,
    replay: &mut Replay,
    options: &VerifyOptions,
) -> Result<(), CryptoError> {
    if unres.prior_outcome == ExecOutcome::Unknown {
        replay.unknown_count = replay.unknown_count.saturating_sub(1);
    } else {
        replay.failed_count = replay.failed_count.saturating_sub(1);
    }
    match rec.resolved_outcome() {
        ExecOutcome::Succeeded => {
            verify_withheld_supplied_output(
                signer_suite,
                rec.auth_receipt_id(),
                rec.output_digest(),
                index,
                replay,
                options,
            )?;
            adjust_redacted_quotas(&unres.quotas, true, index, replay)?;
            replay.succeeded_count += 1;
        }
        ExecOutcome::Failed => {
            adjust_redacted_quotas(&unres.quotas, false, index, replay)?;
            replay.failed_count += 1;
        }
        _ => {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index}: invalid Reconcile outcome"
            )));
        }
    }
    replay.reconciled_count += 1;
    Ok(())
}

fn check_output_omission_binding(
    index: u64,
    record_hash: &[u8; 64],
    receipt_id: ObjectId,
    rstate: &mut RedactedState<'_>,
) -> Result<(), CryptoError> {
    if let Some(&om) = rstate.output_omissions.get(&index) {
        if om.record_hash() != record_hash || om.receipt_id() != receipt_id {
            return Err(CryptoError::LogVerificationFailed(format!(
                "record {index}: output_bytes omission disagrees with signed Exec/Reconcile record"
            )));
        }
        rstate.consumed_outputs.insert(index);
        rstate.withheld_verifications.push(format!(
            "record {index}: output bytes withheld (reason={}; receipt={})",
            om.reason(),
            capgate_protocol::to_hex(receipt_id.as_bytes())
        ));
    }
    Ok(())
}

fn adjust_redacted_quotas(
    quotas: &[(TombstoneKey, u8, [u64; MAX_QUOTA_SLOTS])],
    settle: bool,
    index: u64,
    replay: &mut Replay,
) -> Result<(), CryptoError> {
    for (tk, mask, cost) in quotas {
        let res = replay.quota_reserved.get_mut(tk).ok_or_else(|| {
            CryptoError::LogVerificationFailed(format!(
                "record {index}: missing redacted quota reservation"
            ))
        })?;
        let target = if settle {
            replay.quota_settled.entry(tk.clone()).or_insert([0; 2])
        } else {
            replay.quota_released.entry(tk.clone()).or_insert([0; 2])
        };
        for (s, &c) in cost.iter().enumerate() {
            if (mask & (1u8 << s)) != 0 {
                res[s] = res[s].checked_sub(c).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {index}: redacted quota reservation underflow"
                    ))
                })?;
                target[s] = target[s].checked_add(c).ok_or_else(|| {
                    CryptoError::LogVerificationFailed(format!(
                        "record {index}: redacted quota counter overflow"
                    ))
                })?;
            }
        }
    }
    Ok(())
}

fn finalize_redacted_report(
    record_count: u64,
    chain: RecordChain,
    replay: Replay,
    rstate: RedactedState<'_>,
    manifest: &OmissionManifest,
    options: &VerifyOptions,
) -> Result<RedactedVerificationReport, CryptoError> {
    if rstate.consumed_actions.len() != rstate.action_omissions.len() {
        return Err(CryptoError::LogVerificationFailed(
            "omission manifest contains unmatched action_submission entry".into(),
        ));
    }
    if rstate.consumed_outputs.len() != rstate.output_omissions.len() {
        return Err(CryptoError::LogVerificationFailed(
            "omission manifest contains unmatched output_bytes entry".into(),
        ));
    }
    if rstate.consumed_observations.len() != rstate.observation_omissions.len() {
        return Err(CryptoError::LogVerificationFailed(
            "omission manifest contains unmatched observation_opening entry".into(),
        ));
    }
    if &chain.prev_hash != manifest.source_head_record_hash() {
        return Err(CryptoError::LogVerificationFailed(
            "omission manifest source_head_record_hash disagrees with verified log head".into(),
        ));
    }
    let mut pending_ids: Vec<ObjectId> = replay.pending.keys().copied().collect();
    pending_ids.extend(rstate.pending.keys().copied());
    pending_ids.sort();
    let mut report =
        replay.finish_report(record_count, chain.prev_hash, chain.last_epoch, options)?;
    report.pending_auth_ids = pending_ids;
    Ok(RedactedVerificationReport {
        report,
        derived_redacted_report: true,
        disclosed_actions_replayed: rstate.disclosed_actions_replayed,
        withheld_actions_commitment_checked: rstate.withheld_actions_commitment_checked,
        withheld_outputs_count: rstate.consumed_outputs.len() as u64,
        withheld_verifications: rstate.withheld_verifications,
        manifest_sha512: *manifest.manifest_sha512(),
    })
}
