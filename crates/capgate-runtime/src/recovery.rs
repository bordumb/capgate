//! Reconcile incomplete attempts without redispatch.
use super::*;

impl Gateway {
    /// Crash recovery (§4.D.2 item 5): cancel `PENDING` as `NotExecuted`, mark `CLAIMED` as `Unknown`
    /// using the stored `executor_id` and `started_at`, validating signer and persisting clock HWM
    /// under `BEGIN IMMEDIATE`.
    pub fn recover_incomplete(&mut self) -> Result<(u64, u64), RuntimeError> {
        let rows = self.store.incomplete_attempts()?;
        let gw_kid = self.gateway_key.kid();
        let exec_id_str = self.executor.executor_id().to_string();
        let mut canceled = 0u64;
        let mut unknown = 0u64;
        self.maybe_auto_checkpoint()?;

        for row in rows {
            let tx = self
                .store
                .conn_mut()
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            let epoch = load_current_epoch(&tx)?;

            let hwm = load_clock_hwm(&tx)?;
            let now = self.clock.sample_checked(hwm, epoch.policy().skew)?;
            ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
            epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
            trust::check_signer(&tx, gw_kid, now)?;

            if attempts::load(&tx, row.auth_receipt_id)? != row {
                return Err(RuntimeError::State(
                    "attempt changed during recovery".into(),
                ));
            }
            let (executor_id, started_at, outcome) = match row.phase {
                AttemptPhase::Pending => {
                    canceled += 1;
                    (
                        CanonicalName::parse(&exec_id_str)?,
                        0,
                        ExecOutcome::NotExecuted,
                    )
                }
                AttemptPhase::Claimed {
                    executor,
                    started_at,
                } => {
                    unknown += 1;
                    (executor, started_at, ExecOutcome::Unknown)
                }
            };
            let common = next_record_common(&tx, &epoch, gw_kid, now)?;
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
            let (rec_bytes, rec_hash) =
                sign_log_record(&self.gateway_key, RecordDomain::Exec, &body)?;
            insert_log_row(
                &tx,
                log_index,
                RecordDomain::Exec,
                &rec_bytes,
                rec_hash.as_bytes(),
            )?;
            attempts::finish(&tx, row.auth_receipt_id, outcome)?;
            if outcome == ExecOutcome::NotExecuted {
                quotas::release(&tx, row.auth_receipt_id)?;
            } else {
                quotas::lock_terminal(&tx, row.auth_receipt_id)?;
            }
            tx.execute(
                "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
                params![now as i64],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
            // Recovery can start at a checkpoint that covered the authorization
            // but not this outcome. Only a checkpoint covering the outcome counts.
            let checkpointed = commit_log_event(tx, &self.gateway_key, &epoch, now)?;
            self.checkpoint_required_for_admission = !checkpointed;
        }
        Ok((canceled, unknown))
    }
}
