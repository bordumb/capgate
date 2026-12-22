//! Bounded `O(tail)` cryptographic replay starting from a verified [`CheckpointStateSnapshot`]
//! (`Spec 0027 §3.3`). Reuses the exact `RecordChain` and `Replay` state machine from genesis replay.

use super::history::ReplayHistory;
use super::replay::{DispatchClaim, PendingAllow, RecordChain, Replay, UnresolvedAttempt};
use super::*;
use crate::snapshot::{
    CheckpointStateSnapshot, SnapshotAttempt, SnapshotAttemptPhase, TailReplayReport,
    decode_root_binding_key, decode_stream_db_key, decode_tombstone_db_key,
};

/// Verify `checkpoint_record` at `snapshot.checkpoint_log_index()` and cryptographically replay
/// only `tail_records` (`checkpoint_log_index + 1 ..= head`) seeded from `snapshot`.
pub(super) fn verify_log_tail_inner(
    checkpoint_record: &[u8],
    tail_records: &[Vec<u8>],
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
    snapshot: &CheckpointStateSnapshot,
    options: &VerifyOptions,
) -> Result<TailReplayReport, CryptoError> {
    if options.effective_intervals.is_none() {
        return Err(CryptoError::MissingIntervals);
    }
    let mut trust =
        ReplayHistory::new(deployment, history, options.effective_intervals.as_deref())?;
    trust.merge_component_owners(snapshot.component_owners())?;
    verify_checkpoint_anchor_record(checkpoint_record, deployment, snapshot, &trust)?;

    let mut chain = RecordChain {
        prev_hash: *snapshot.head_record_hash(),
        last_recorded_at: snapshot.checkpoint_recorded_at(),
        last_epoch: Some(snapshot.epoch_num()),
    };
    let mut replay = seed_replay_from_snapshot(deployment, snapshot, &mut trust)?;

    for (offset, raw) in tail_records.iter().enumerate() {
        let index = snapshot
            .checkpoint_log_index()
            .checked_add(offset as u64 + 1)
            .ok_or_else(|| CryptoError::LogVerificationFailed("log index overflow".into()))?;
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

    let head_log_index = snapshot
        .checkpoint_log_index()
        .checked_add(tail_records.len() as u64)
        .ok_or_else(|| CryptoError::LogVerificationFailed("log index overflow".into()))?;
    Ok(TailReplayReport {
        checkpoint_log_index: snapshot.checkpoint_log_index(),
        tail_records_replayed: tail_records.len() as u64,
        head_log_index,
        head_hash: chain.prev_hash,
        last_recorded_at: chain.last_recorded_at,
        last_epoch: chain.last_epoch.unwrap_or(snapshot.epoch_num()),
    })
}

fn verify_checkpoint_anchor_record(
    raw: &[u8],
    deployment: &Deployment,
    snapshot: &CheckpointStateSnapshot,
    trust: &ReplayHistory<'_>,
) -> Result<(), CryptoError> {
    let (domain, body, _) = ParsedRecord::peek_header(raw)?;
    if domain != RecordDomain::Checkpoint {
        return Err(CryptoError::LogVerificationFailed(
            "snapshot checkpoint_log_index does not reference a Checkpoint record".into(),
        ));
    }
    let common = ParsedRecord::peek_common(&body)?;
    if common.deployment != *deployment
        || common.log_index != snapshot.checkpoint_log_index()
        || common.recorded_at != snapshot.checkpoint_recorded_at()
        || common.policy_digest != *snapshot.policy_digest()
    {
        return Err(CryptoError::LogVerificationFailed(
            "checkpoint record header disagrees with signed snapshot".into(),
        ));
    }
    let epoch = trust.epoch_at(&common)?;
    if epoch.policy().epoch != snapshot.epoch_num() {
        return Err(CryptoError::LogVerificationFailed(
            "checkpoint record epoch disagrees with signed snapshot".into(),
        ));
    }
    trust.check_window(&common, epoch)?;
    let signer = epoch.lookup_key(
        &common.signer_kid,
        TrustRole::ReceiptSigner,
        common.recorded_at,
    )?;
    trust.check_cutoff(&common.signer_kid, common.recorded_at)?;
    let parsed = ParsedRecord::finish_with_suite(raw, signer.key.suite)?;
    verify_domain(
        &signer.key,
        domain.domain_id(),
        &parsed.body,
        &parsed.signature,
    )?;
    let cp = CheckpointRecordBody::decode_exact(&parsed.body)?;
    if cp.record_count.checked_add(1) != Some(snapshot.checkpoint_log_index()) {
        return Err(CryptoError::LogVerificationFailed(
            "checkpoint record_count disagrees with checkpoint_log_index".into(),
        ));
    }
    let digest = digest_slot(signer.key.suite, DomainId::RecordDigest, raw).into_bytes();
    if &digest != snapshot.head_record_hash() {
        return Err(CryptoError::LogVerificationFailed(
            "checkpoint record digest disagrees with signed snapshot head_record_hash".into(),
        ));
    }
    Ok(())
}

fn seed_replay_from_snapshot(
    deployment: &Deployment,
    snapshot: &CheckpointStateSnapshot,
    trust: &mut ReplayHistory<'_>,
) -> Result<Replay, CryptoError> {
    let dep_bytes = deployment.to_bytes();
    let mut replay = Replay::default();
    for (rk, hop0) in snapshot.root_bindings() {
        let key = decode_root_binding_key(rk, &dep_bytes)?;
        replay.root_bindings.insert(key, hop0.clone());
    }
    for (sk, &seq) in snapshot.leaf_streams() {
        let stream = decode_stream_db_key(sk, &dep_bytes)?;
        replay.streams.insert(stream, seq);
    }
    for tk in snapshot.tombstones() {
        let key = decode_tombstone_db_key(tk, &dep_bytes)?;
        replay.tombstone_times.insert(key, 0);
    }
    for pool in snapshot.quota_pools() {
        let key = decode_tombstone_db_key(pool.tombstone_key(), &dep_bytes)?;
        replay.quota_settled.insert(key.clone(), pool.settled());
        replay.quota_reserved.insert(key.clone(), pool.reserved());
        replay.quota_released.insert(key, pool.released());
    }
    seed_active_attempts(&mut replay, snapshot, trust)?;
    Ok(replay)
}

fn seed_active_attempts(
    replay: &mut Replay,
    snapshot: &CheckpointStateSnapshot,
    trust: &mut ReplayHistory<'_>,
) -> Result<(), CryptoError> {
    for attempt in snapshot.active_attempts() {
        seed_single_attempt(replay, attempt, trust)?;
    }
    Ok(())
}

fn seed_single_attempt(
    replay: &mut Replay,
    attempt: &SnapshotAttempt,
    trust: &mut ReplayHistory<'_>,
) -> Result<(), CryptoError> {
    let sub = ActionSubmission::decode_exact(attempt.submission_bytes())?;
    let epoch = trust
        .epoch_by_digest(sub.action().policy_digest())
        .ok_or_else(|| {
            CryptoError::LogVerificationFailed(
                "snapshot active attempt references unknown policy epoch".into(),
            )
        })?;
    let verified = verify_action_submission(&sub, epoch, attempt.authorized_at())?;
    trust.check_action(&verified, epoch)?;
    insert_seeded_attempt(replay, attempt, verified);
    Ok(())
}

fn insert_seeded_attempt(replay: &mut Replay, attempt: &SnapshotAttempt, verified: VerifiedAction) {
    let rid = attempt.auth_receipt_id();
    let reserved_cost = attempt.reserved_cost();
    replay.used_receipt_ids.insert(rid);
    match attempt.phase() {
        SnapshotAttemptPhase::Pending => {
            let pending = PendingAllow {
                verified,
                reserved_cost,
                dispatched: None,
            };
            replay.pending.insert(rid, pending);
        }
        SnapshotAttemptPhase::Claimed {
            executor,
            started_at,
        } => {
            replay.used_attempt_ids.insert(attempt.attempt_id());
            let claim = DispatchClaim {
                attempt: attempt.attempt_id(),
                at: *started_at,
                executor: executor.clone(),
            };
            replay.pending.insert(
                rid,
                PendingAllow {
                    verified,
                    reserved_cost,
                    dispatched: Some(claim),
                },
            );
        }
        SnapshotAttemptPhase::Unresolved {
            executor, outcome, ..
        } => {
            replay.used_attempt_ids.insert(attempt.attempt_id());
            let unres = UnresolvedAttempt {
                verified,
                reserved_cost,
                attempt: attempt.attempt_id(),
                executor: executor.clone(),
                prior_outcome: *outcome,
            };
            replay.unresolved.insert(rid, unres);
        }
    }
}
