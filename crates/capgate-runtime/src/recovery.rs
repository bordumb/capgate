//! Reconcile incomplete attempts without redispatch.
use super::*;

impl<S: StateBackend> Gateway<S> {
    /// Crash recovery (§4.D.2 item 5): cancel `PENDING` as `NotExecuted`, mark `CLAIMED` as `Unknown`
    /// using the stored `executor_id` and `started_at`, validating signer and persisting clock HWM
    /// under a serialized write transaction.
    pub fn recover_incomplete(&mut self) -> Result<(u64, u64), RuntimeError> {
        let rows = self.store.incomplete_attempts()?;
        let gw_key = Arc::clone(&self.gateway_key);
        let clock = self.clock.clone();
        let default_exec = CanonicalName::parse(self.executor.executor_id())?;
        let mut canceled = 0u64;
        let mut unknown = 0u64;
        self.maybe_auto_checkpoint()?;

        for row in rows {
            if matches!(row.phase, AttemptPhase::Pending) {
                canceled += 1;
            } else {
                unknown += 1;
            }
            let exec_fallback = default_exec.clone();
            let checkpointed = self.store.with_write_tx(TxCommitKind::Event, |tx| {
                recover_row_in_tx(tx, &gw_key, &clock, row, exec_fallback)
            })?;
            if checkpointed {
                self.checkpoint_required_for_admission = false;
            } else {
                self.persist_checkpoint_halt()?;
            }
            self.fast_observations.invalidate_write_caches();
        }
        Ok((canceled, unknown))
    }
}

fn recover_row_in_tx(
    tx: &mut dyn StateWriteTx,
    gw_key: &Arc<dyn DomainSigner>,
    clock: &AnchoredClock,
    row: IncompleteAttempt,
    default_exec: CanonicalName,
) -> Result<bool, RuntimeError> {
    let (expected_state, executor_id, started_at, outcome) =
        recovery_step_for_phase(row.phase, default_exec);
    let gw_kid = gw_key.kid();
    let ctx = tx.head_context(gw_kid, None)?;
    let now = sample_and_verify_head(clock, &ctx, gw_kid)?;
    let current = tx.load_attempt(row.auth_receipt_id)?;
    if current.attempt_id != row.attempt_id || current.state != expected_state {
        return Err(RuntimeError::State(
            "attempt changed during recovery".into(),
        ));
    }
    let common = next_record_common_from_head(&ctx, gw_kid, now)?;
    let log_index = common.log_index;
    let body = ExecRecordBody {
        common,
        auth_receipt_id: row.auth_receipt_id,
        attempt_id: row.attempt_id,
        executor_id,
        started_at,
        outcome,
        output_digest: [0; 64],
        effect_digest: None,
    }
    .to_bytes();
    let (rec_bytes, rec_hash) = sign_log_record(gw_key, RecordDomain::Exec, &body)?;
    tx.commit_attempt_step(AttemptTxCommit::CompleteExec {
        auth_receipt_id: row.auth_receipt_id,
        outcome,
        log_index,
        record_bytes: &rec_bytes,
        record_hash: rec_hash.as_bytes(),
        now,
    })?;
    maybe_auto_checkpoint_in_tx(
        tx,
        gw_key.as_ref(),
        &ctx.epoch,
        ctx.non_checkpoint_since_last + 1,
        log_index,
        rec_hash.into_bytes(),
        now,
    )
}

fn recovery_step_for_phase(
    phase: AttemptPhase,
    default_exec: CanonicalName,
) -> (StoredAttemptState, CanonicalName, u64, ExecOutcome) {
    match phase {
        AttemptPhase::Pending => (
            StoredAttemptState::Pending,
            default_exec,
            0,
            ExecOutcome::NotExecuted,
        ),
        AttemptPhase::Claimed {
            executor,
            started_at,
        } => (
            StoredAttemptState::Claimed {
                executor: executor.clone(),
                started_at,
            },
            executor,
            started_at,
            ExecOutcome::Unknown,
        ),
    }
}
