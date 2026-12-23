//! Atomic log commits, checkpoint intervals and durable admission debt.
use super::*;

impl<S: StateBackend> Gateway<S> {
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
                    return Err(RuntimeError::CheckpointDebt {
                        source: Box::new(cnt_err),
                        debt: Box::new(debt_err),
                    });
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
                    return Err(RuntimeError::CheckpointDebt {
                        source: Box::new(cp_err),
                        debt: Box::new(debt_err),
                    });
                }
                Err(cp_err)
            }
        }
    }

    /// Append a signed `AuditCheckpoint` committing the current log head.
    pub fn append_checkpoint(&mut self) -> Result<(u64, [u8; 64]), RuntimeError> {
        let _ = self.flush_pending_observations()?;
        let gw_key = Arc::clone(&self.gateway_key);
        let clock = self.clock.clone();
        let gw_kid = gw_key.kid();
        let checkpoint = self.store.with_write_tx(TxCommitKind::Checkpoint, |tx| {
            let ctx = tx.head_context(gw_kid, None)?;
            let now = sample_and_verify_head(&clock, &ctx, gw_kid)?;
            build_and_commit_checkpoint(
                tx,
                gw_key.as_ref(),
                &ctx.epoch,
                ctx.prev_log_index,
                ctx.prev_record_hash,
                now,
            )
        })?;
        self.checkpoint_required_for_admission = false;
        self.fast_observations.invalidate_write_caches();
        self.fast_observations.cached_head = Some(checkpoint);
        Ok(checkpoint)
    }

    pub(super) fn maybe_auto_checkpoint(&mut self) -> Result<(), RuntimeError> {
        if self.store.non_checkpoint_since_last()? >= AUTO_CHECKPOINT_INTERVAL {
            self.append_checkpoint()?;
        }
        Ok(())
    }
}

pub(super) fn sample_and_verify_head(
    clock: &AnchoredClock,
    ctx: &TxHeadContext,
    gw_kid: [u8; 32],
) -> Result<u64, RuntimeError> {
    let now = clock.sample_checked(ctx.clock_hwm, ctx.epoch.policy().skew)?;
    if now < ctx.active_window.0 || now >= ctx.active_window.1 {
        return Err(RuntimeError::Epoch(EpochError::InactiveCurrent));
    }
    ctx.epoch
        .lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
    ensure_not_retroactively_revoked(&ctx.trust.revoked, &gw_kid, now)?;
    Ok(now)
}

pub(super) fn next_record_common_from_head(
    ctx: &TxHeadContext,
    signer_kid: [u8; 32],
    recorded_at: u64,
) -> Result<RecordCommon, RuntimeError> {
    let log_index = ctx
        .prev_log_index
        .checked_add(1)
        .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
    Ok(RecordCommon {
        deployment: ctx.epoch.policy().deployment.clone(),
        log_index,
        recorded_at,
        policy_digest: *ctx.epoch.policy_digest().as_bytes(),
        signer_kid,
        previous_record_hash: ctx.prev_record_hash,
    })
}

pub(super) fn maybe_auto_checkpoint_head_in_tx(
    tx: &mut dyn StateWriteTx,
    gateway_key: &dyn DomainSigner,
    epoch: &capgate_crypto::ValidatedEpoch,
    non_checkpoint_after_event: u64,
    prev_log_index: u64,
    prev_record_hash: [u8; 64],
    now: u64,
) -> Result<Option<(u64, [u8; 64])>, RuntimeError> {
    if non_checkpoint_after_event >= AUTO_CHECKPOINT_INTERVAL {
        let head = build_and_commit_checkpoint(
            tx,
            gateway_key,
            epoch,
            prev_log_index,
            prev_record_hash,
            now,
        )?;
        return Ok(Some(head));
    }
    Ok(None)
}

pub(super) fn maybe_auto_checkpoint_in_tx(
    tx: &mut dyn StateWriteTx,
    gateway_key: &dyn DomainSigner,
    epoch: &capgate_crypto::ValidatedEpoch,
    non_checkpoint_after_event: u64,
    prev_log_index: u64,
    prev_record_hash: [u8; 64],
    now: u64,
) -> Result<bool, RuntimeError> {
    Ok(maybe_auto_checkpoint_head_in_tx(
        tx,
        gateway_key,
        epoch,
        non_checkpoint_after_event,
        prev_log_index,
        prev_record_hash,
        now,
    )?
    .is_some())
}

fn build_and_commit_checkpoint(
    tx: &mut dyn StateWriteTx,
    gateway_key: &dyn DomainSigner,
    epoch: &capgate_crypto::ValidatedEpoch,
    prev_idx: u64,
    prev_hash: [u8; 64],
    now: u64,
) -> Result<(u64, [u8; 64]), RuntimeError> {
    let log_index = prev_idx
        .checked_add(1)
        .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
    let body = CheckpointRecordBody {
        common: RecordCommon {
            deployment: epoch.policy().deployment.clone(),
            log_index,
            recorded_at: now,
            policy_digest: *epoch.policy_digest().as_bytes(),
            signer_kid: gateway_key.kid(),
            previous_record_hash: prev_hash,
        },
        record_count: prev_idx,
        head_record_hash: prev_hash,
    }
    .to_bytes();
    let (rec_bytes, rec_hash) = sign_log_record(gateway_key, RecordDomain::Checkpoint, &body)?;
    tx.commit_checkpoint(log_index, &rec_bytes, rec_hash.as_bytes(), now)?;
    tx.commit_checkpoint_snapshot(gateway_key, epoch, log_index, rec_hash.as_bytes(), now)?;
    Ok((log_index, rec_hash.into_bytes()))
}
