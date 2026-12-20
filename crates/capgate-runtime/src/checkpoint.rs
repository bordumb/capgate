//! Atomic log commits, checkpoint intervals and durable admission debt.
use super::*;

impl Gateway {
    /// Block admission until a signed checkpoint commits, independently of exports.
    pub fn persist_checkpoint_halt(&mut self) -> Result<(), RuntimeError> {
        self.checkpoint_required_for_admission = true;
        self.store.mark_checkpoint_required()
    }

    /// Finalize a required clean-exit checkpoint (shared across submit, submit-revoke, mcp-proxy,
    /// and shutdown); on ANY failure (including counting pending records) marks session/durable
    /// checkpoint debt and surfaces BOTH errors (P1-5c).
    pub fn finalize_checkpoint_or_halt(&mut self) -> Result<(), RuntimeError> {
        let pending = match self.store.non_checkpoint_since_last() {
            Ok(n) => n,
            Err(cnt_err) => {
                if let Err(debt_err) = self.persist_checkpoint_halt() {
                    return Err(RuntimeError::State(format!(
                        "checkpoint count failed ({cnt_err}); persisting checkpoint debt also failed ({debt_err})"
                    )));
                }
                return Err(cnt_err);
            }
        };
        if pending == 0 && !self.checkpoint_required_for_admission {
            return Ok(());
        }
        match self.append_checkpoint() {
            Ok(_) => Ok(()),
            Err(cp_err) => {
                if let Err(debt_err) = self.persist_checkpoint_halt() {
                    return Err(RuntimeError::State(format!(
                        "checkpoint failed ({cp_err}); persisting checkpoint debt also failed ({debt_err})"
                    )));
                }
                Err(cp_err)
            }
        }
    }

    /// Append a signed `AuditCheckpoint` committing the current log head.
    pub fn append_checkpoint(&mut self) -> Result<(u64, [u8; 64]), RuntimeError> {
        let gw_kid = self.gateway_key.kid();
        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        let epoch = load_current_epoch(&tx)?;
        let revs = load_historical_revocations(&tx)?;
        let hwm = load_clock_hwm(&tx)?;
        let now = self.clock.sample_checked(hwm, epoch.policy().skew)?;
        ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
        ensure_not_retroactively_revoked(&revs, &gw_kid, now)?;

        let checkpoint = append_checkpoint_in_tx(&tx, &self.gateway_key, &epoch, now)?;
        #[cfg(test)]
        recovery_tests::boundary("checkpoint");
        tx.commit()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        #[cfg(test)]
        recovery_tests::boundary("checkpointed");
        self.checkpoint_required_for_admission = false;
        Ok(checkpoint)
    }

    pub(super) fn maybe_auto_checkpoint(&mut self) -> Result<(), RuntimeError> {
        if self.store.non_checkpoint_since_last()? >= AUTO_CHECKPOINT_INTERVAL {
            self.append_checkpoint()?;
        }
        Ok(())
    }
}
pub(super) fn next_record_common(
    tx: &rusqlite::Transaction<'_>,
    epoch: &capgate_crypto::ValidatedEpoch,
    signer_kid: [u8; 32],
    recorded_at: u64,
) -> Result<RecordCommon, RuntimeError> {
    let (prev_idx, previous_record_hash) = log_head(tx)?;
    let log_index = prev_idx
        .checked_add(1)
        .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
    Ok(RecordCommon {
        deployment: epoch.policy().deployment.clone(),
        log_index,
        recorded_at,
        policy_digest: *epoch.policy_digest().as_bytes(),
        signer_kid,
        previous_record_hash,
    })
}

/// Commit a log event and any checkpoint due with it. The result reports whether
/// the committed head is a checkpoint, so recovery can update admission atomically.
pub(super) fn commit_log_event(
    tx: rusqlite::Transaction<'_>,
    gateway_key: &KeyPair,
    epoch: &capgate_crypto::ValidatedEpoch,
    now: u64,
) -> Result<bool, RuntimeError> {
    let checkpointed = non_checkpoint_since_last_tx(&tx)? >= AUTO_CHECKPOINT_INTERVAL;
    if checkpointed {
        append_checkpoint_in_tx(&tx, gateway_key, epoch, now)?;
    }
    #[cfg(test)]
    recovery_tests::boundary("before");
    tx.commit()
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    #[cfg(test)]
    recovery_tests::boundary("after");
    Ok(checkpointed)
}

pub(super) fn append_checkpoint_in_tx(
    tx: &rusqlite::Transaction<'_>,
    gateway_key: &KeyPair,
    epoch: &capgate_crypto::ValidatedEpoch,
    now: u64,
) -> Result<(u64, [u8; 64]), RuntimeError> {
    let gw_kid = gateway_key.kid();
    let (prev_idx, prev_hash) = log_head(tx)?;
    let log_index = prev_idx
        .checked_add(1)
        .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
    let body = CheckpointRecordBody {
        common: RecordCommon {
            deployment: epoch.policy().deployment.clone(),
            log_index,
            recorded_at: now,
            policy_digest: *epoch.policy_digest().as_bytes(),
            signer_kid: gw_kid,
            previous_record_hash: prev_hash,
        },
        record_count: prev_idx,
        head_record_hash: prev_hash,
    }
    .to_bytes();
    let (rec_bytes, rec_hash) = sign_log_record(gateway_key, RecordDomain::Checkpoint, &body)?;
    insert_log_row(
        tx,
        log_index,
        RecordDomain::Checkpoint,
        &rec_bytes,
        rec_hash.as_bytes(),
    )?;
    tx.execute(
        "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
        params![now as i64],
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
    Ok((log_index, rec_hash.into_bytes()))
}
