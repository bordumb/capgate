//! `StateWriteTx` implementation over a head-locked PostgreSQL transaction (`EE Spec 0001 §4.3`).

use crate::queries::{
    any_tombstone_set, append_log_and_advance_head, bind_or_verify_root, load_component_owners,
    load_epoch_and_window, load_stored_attempt, load_stream_seq, load_trust_snapshot,
    lock_deployment_head, lock_terminal_quota, lookup_replayed_action, lookup_replayed_revoke,
    quota_for_chain, record_hop_components, reserve_quota, settle_or_release_quota,
    tombstone_exists,
};
use crate::schema::{encode_u64_le, pg_err, stream_db_key, tombstone_db_key};
use capgate_crypto::{CryptoError, VerifiedAction};
use capgate_protocol::{
    CanonicalName, DecisionKind, DelegationChain, Deployment, ExecOutcome, MAX_HOPS,
    MAX_QUOTA_SLOTS, ObjectId, RecordDomain,
};
use capgate_runtime::{
    ActionTxCommit, ActionTxPrep, AttemptError, AttemptTxCommit, RevokePrep, RevokeStage,
    RevokeTxCommit, RuntimeError, StateWriteTx, StoredAttempt, TxHeadContext, random_object_id,
};
use postgres::Transaction;

pub(crate) struct CellPgWriteTx<'a> {
    pub tx: std::cell::RefCell<Transaction<'a>>,
    pub dep_bytes: Vec<u8>,
    pub replica_id: ObjectId,
    pub lock_head_for_update: bool,
}

impl StateWriteTx for CellPgWriteTx<'_> {
    fn head_context(
        &self,
        signer_kid: [u8; 32],
        chain: Option<&DelegationChain>,
    ) -> Result<TxHeadContext, RuntimeError> {
        let mut tx = self.tx.borrow_mut();
        let head = lock_deployment_head(&mut tx, &self.dep_bytes, self.lock_head_for_update)?;
        let (epoch, active_window) =
            load_epoch_and_window(&mut *tx, &self.dep_bytes, head.current_epoch)?;
        let trust = load_trust_snapshot(&mut *tx, &self.dep_bytes, signer_kid, &epoch, chain)?;
        let component_owners = match chain {
            Some(c) => load_component_owners(&mut tx, &self.dep_bytes, c.hops())?,
            None => std::collections::BTreeMap::new(),
        };
        Ok(TxHeadContext {
            epoch,
            active_window,
            clock_hwm: head.clock_hwm,
            prev_log_index: head.prev_log_index,
            prev_record_hash: head.prev_record_hash,
            non_checkpoint_since_last: head.non_checkpoint_since_last,
            trust,
            component_owners,
        })
    }

    fn prepare_action(
        &mut self,
        deployment: &Deployment,
        verified: &VerifiedAction,
        submission_bytes: &[u8],
    ) -> Result<ActionTxPrep, RuntimeError> {
        let _ = deployment;
        let mut tx = self.tx.borrow_mut();
        let sub = verified.submission();
        bind_or_verify_root(
            &mut tx,
            &self.dep_bytes,
            &verified.chain().root_kid,
            verified.chain().chain_id,
            sub.chain().hops()[0].raw_signed(),
            "conflicting root grant for lineage",
        )?;
        let sk = stream_db_key(verified.stream());
        if let Some((receipt_id, decision)) = lookup_replayed_action(
            &mut tx,
            &self.dep_bytes,
            &sk,
            sub.action().action_id(),
            submission_bytes,
        )? {
            return Ok(ActionTxPrep::Replayed {
                receipt_id,
                decision,
            });
        }
        let state_seq = load_stream_seq(&mut *tx, &self.dep_bytes, &sk)?;
        let state_revoked = any_tombstone_set(
            &mut tx,
            &self.dep_bytes,
            verified.chain().revocation_tombstones(),
        )?;
        let hop_quota_used = if verified.requires_v2_eval() {
            quota_for_chain(&mut tx, &self.dep_bytes, verified, None)?
        } else {
            [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS]
        };
        Ok(ActionTxPrep::Fresh {
            state_seq,
            state_revoked,
            hop_quota_used,
        })
    }

    fn commit_action(&mut self, commit: ActionTxCommit<'_>) -> Result<(), RuntimeError> {
        let mut tx = self.tx.borrow_mut();
        let sub = commit.verified.submission();
        let sk = stream_db_key(commit.verified.stream());
        append_log_and_advance_head(
            &mut tx,
            &self.dep_bytes,
            commit.log_index,
            RecordDomain::Auth,
            commit.record_bytes,
            commit.record_hash,
            commit.now,
        )?;
        record_hop_components(&mut tx, &self.dep_bytes, sub.chain().hops())?;
        if commit.decision.decision == DecisionKind::Allow {
            reserve_quota(
                &mut tx,
                &self.dep_bytes,
                commit.auth_receipt_id,
                commit.verified,
                commit.req_cost,
            )?;
        }
        persist_pg_action_rows(&mut tx, &self.dep_bytes, self.replica_id, &sk, &commit)
    }

    fn load_attempt(&self, auth_receipt_id: ObjectId) -> Result<StoredAttempt, RuntimeError> {
        let mut tx = self.tx.borrow_mut();
        load_stored_attempt(&mut tx, &self.dep_bytes, auth_receipt_id)
    }

    fn check_dispatch_state(
        &self,
        verified: &VerifiedAction,
        reserved_cost: [u64; MAX_QUOTA_SLOTS],
    ) -> Result<(bool, [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS]), RuntimeError> {
        let mut tx = self.tx.borrow_mut();
        let revoked = any_tombstone_set(
            &mut tx,
            &self.dep_bytes,
            verified.chain().revocation_tombstones(),
        )?;
        let used = if verified.requires_v2_eval() {
            quota_for_chain(&mut tx, &self.dep_bytes, verified, Some(reserved_cost))?
        } else {
            [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS]
        };
        Ok((revoked, used))
    }

    fn commit_attempt_step(&mut self, step: AttemptTxCommit<'_>) -> Result<(), RuntimeError> {
        let mut tx = self.tx.borrow_mut();
        match step {
            AttemptTxCommit::ClaimDispatch {
                auth_receipt_id,
                executor_id,
                started_at,
                log_index,
                record_bytes,
                record_hash,
                now,
            } => commit_pg_claim_dispatch(
                &mut tx,
                &self.dep_bytes,
                auth_receipt_id,
                executor_id,
                started_at,
                (log_index, record_bytes, record_hash),
                now,
            ),
            AttemptTxCommit::CompleteExec {
                auth_receipt_id,
                outcome,
                log_index,
                record_bytes,
                record_hash,
                now,
            } => commit_pg_complete_exec(
                &mut tx,
                &self.dep_bytes,
                auth_receipt_id,
                outcome,
                (log_index, record_bytes, record_hash),
                now,
            ),
            AttemptTxCommit::CompleteReconcile {
                auth_receipt_id,
                resolved_outcome,
                log_index,
                record_bytes,
                record_hash,
                now,
            } => commit_pg_complete_reconcile(
                &mut tx,
                &self.dep_bytes,
                auth_receipt_id,
                resolved_outcome,
                (log_index, record_bytes, record_hash),
                now,
            ),
        }
    }

    fn prepare_revoke(&mut self, stage: RevokeStage<'_>) -> Result<RevokePrep, RuntimeError> {
        let mut tx = self.tx.borrow_mut();
        match stage {
            RevokeStage::CheckReplay {
                sub, revoke_bytes, ..
            } => {
                let res = lookup_replayed_revoke(&mut tx, &self.dep_bytes, sub, revoke_bytes)?;
                Ok(RevokePrep::Replayed(res))
            }
            RevokeStage::BindAndCheck {
                verified,
                hop0_bytes,
                now,
                ..
            } => {
                if !verified.signed_by_root()
                    && any_tombstone_set(
                        &mut tx,
                        &self.dep_bytes,
                        verified.issuer_prefix_tombstones(),
                    )?
                {
                    return Err(RuntimeError::Crypto(CryptoError::KeyRevoked { at: now }));
                }
                bind_or_verify_root(
                    &mut tx,
                    &self.dep_bytes,
                    verified.root_kid(),
                    verified.chain_id(),
                    hop0_bytes,
                    "conflicting root grant in revoke",
                )?;
                let tk = tombstone_db_key(verified.target_tombstone());
                Ok(RevokePrep::TargetAlreadyRevoked(tombstone_exists(
                    &mut tx,
                    &self.dep_bytes,
                    &tk,
                )?))
            }
        }
    }

    fn commit_revoke(&mut self, commit: RevokeTxCommit<'_>) -> Result<(), RuntimeError> {
        let mut tx = self.tx.borrow_mut();
        let sub = commit.verified.submission();
        let tk = tombstone_db_key(commit.verified.target_tombstone());
        append_log_and_advance_head(
            &mut tx,
            &self.dep_bytes,
            commit.log_index,
            RecordDomain::Auth,
            commit.record_bytes,
            commit.record_hash,
            commit.now,
        )?;
        record_hop_components(&mut tx, &self.dep_bytes, sub.target_chain().hops())?;
        let dep_slice = self.dep_bytes.as_slice();
        tx.execute(
            "INSERT INTO tombstones (deployment_bytes, tombstone_key) \
             VALUES ($1, $2) ON CONFLICT DO NOTHING",
            &[&dep_slice, &tk.as_slice()],
        )
        .map_err(pg_err)?;
        let ikid = sub.order().issuer_kid.as_slice();
        let oid = sub.order().order_id.as_bytes().as_slice();
        tx.execute(
            "INSERT INTO order_ids (deployment_bytes, issuer_kid, order_id, submission_bytes, auth_record) \
             VALUES ($1, $2, $3, $4, $5)",
            &[
                &dep_slice,
                &ikid,
                &oid,
                &commit.revoke_bytes,
                &commit.record_bytes,
            ],
        )
        .map_err(pg_err)?;
        Ok(())
    }

    fn commit_checkpoint(
        &mut self,
        log_index: u64,
        record_bytes: &[u8],
        record_hash: &[u8; 64],
        now: u64,
    ) -> Result<(), RuntimeError> {
        let mut tx = self.tx.borrow_mut();
        append_log_and_advance_head(
            &mut tx,
            &self.dep_bytes,
            log_index,
            RecordDomain::Checkpoint,
            record_bytes,
            record_hash,
            now,
        )
    }
}

fn persist_pg_action_rows(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    replica_id: ObjectId,
    sk: &[u8],
    commit: &ActionTxCommit<'_>,
) -> Result<(), RuntimeError> {
    let sub = commit.verified.submission();
    let action_id = sub.action().action_id();
    let aid = action_id.as_bytes().as_slice();
    tx.execute(
        "INSERT INTO action_ids (deployment_bytes, stream_key, action_id, submission_bytes, auth_record) \
         VALUES ($1, $2, $3, $4, $5)",
        &[&dep_bytes, &sk, &aid, &commit.submission_bytes, &commit.record_bytes],
    )
    .map_err(pg_err)?;
    if commit.decision.decision == DecisionKind::Allow {
        let next_seq = encode_u64_le(commit.decision.next_seq);
        tx.execute(
            "INSERT INTO streams (deployment_bytes, stream_key, seq) VALUES ($1, $2, $3) \
             ON CONFLICT (deployment_bytes, stream_key) DO UPDATE SET seq = EXCLUDED.seq",
            &[&dep_bytes, &sk, &next_seq.as_slice()],
        )
        .map_err(pg_err)?;
        let attempt_id = random_object_id()?;
        let rid = commit.auth_receipt_id.as_bytes().as_slice();
        let atid = attempt_id.as_bytes().as_slice();
        let rep = replica_id.as_bytes().as_slice();
        let cbytes = sub.action().call_bytes();
        tx.execute(
            "INSERT INTO attempts \
             (deployment_bytes, auth_receipt_id, attempt_id, replica_id, status, submission_bytes, call_bytes) \
             VALUES ($1, $2, $3, $4, 'PENDING', $5, $6)",
            &[&dep_bytes, &rid, &atid, &rep, &commit.submission_bytes, &cbytes],
        )
        .map_err(pg_err)?;
    }
    Ok(())
}

fn commit_pg_claim_dispatch(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    auth_receipt_id: ObjectId,
    executor_id: &CanonicalName,
    started_at: u64,
    rec: (u64, &[u8], &[u8; 64]),
    now: u64,
) -> Result<(), RuntimeError> {
    append_log_and_advance_head(
        tx,
        dep_bytes,
        rec.0,
        RecordDomain::Dispatch,
        rec.1,
        rec.2,
        now,
    )?;
    let rid = auth_receipt_id.as_bytes().as_slice();
    let exec_str = executor_id.as_str();
    let start_le = encode_u64_le(started_at);
    let changed = tx
        .execute(
            "UPDATE attempts SET status = 'CLAIMED', executor_id = $3, started_at = $4 \
             WHERE deployment_bytes = $1 AND auth_receipt_id = $2 AND status = 'PENDING'",
            &[&dep_bytes, &rid, &exec_str, &start_le.as_slice()],
        )
        .map_err(pg_err)?;
    if changed != 1 {
        return Err(RuntimeError::Attempt(AttemptError::NotPending));
    }
    Ok(())
}

fn commit_pg_complete_exec(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    auth_receipt_id: ObjectId,
    outcome: ExecOutcome,
    rec: (u64, &[u8], &[u8; 64]),
    now: u64,
) -> Result<(), RuntimeError> {
    append_log_and_advance_head(tx, dep_bytes, rec.0, RecordDomain::Exec, rec.1, rec.2, now)?;
    let rid = auth_receipt_id.as_bytes().as_slice();
    let out_i16 = i16::from(outcome as u8);
    let changed = tx
        .execute(
            "UPDATE attempts SET status = 'TERMINAL', terminal_outcome = $3 \
             WHERE deployment_bytes = $1 AND auth_receipt_id = $2 AND status IN ('PENDING', 'CLAIMED')",
            &[&dep_bytes, &rid, &out_i16],
        )
        .map_err(pg_err)?;
    if changed != 1 {
        return Err(RuntimeError::Attempt(AttemptError::MissingIncomplete));
    }
    match outcome {
        ExecOutcome::Succeeded => settle_or_release_quota(tx, dep_bytes, auth_receipt_id, true)?,
        ExecOutcome::NotExecuted | ExecOutcome::PreconditionFailed | ExecOutcome::Failed => {
            settle_or_release_quota(tx, dep_bytes, auth_receipt_id, false)?;
        }
        ExecOutcome::TimedOut | ExecOutcome::Unknown => {
            lock_terminal_quota(tx, dep_bytes, auth_receipt_id)?;
        }
    }
    Ok(())
}

fn commit_pg_complete_reconcile(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    auth_receipt_id: ObjectId,
    resolved_outcome: ExecOutcome,
    rec: (u64, &[u8], &[u8; 64]),
    now: u64,
) -> Result<(), RuntimeError> {
    append_log_and_advance_head(
        tx,
        dep_bytes,
        rec.0,
        RecordDomain::Reconcile,
        rec.1,
        rec.2,
        now,
    )?;
    let rid = auth_receipt_id.as_bytes().as_slice();
    let out_i16 = i16::from(resolved_outcome as u8);
    let changed = tx
        .execute(
            "UPDATE attempts SET terminal_outcome = $3, reconciled = TRUE \
             WHERE deployment_bytes = $1 AND auth_receipt_id = $2 \
               AND status = 'TERMINAL' AND reconciled = FALSE",
            &[&dep_bytes, &rid, &out_i16],
        )
        .map_err(pg_err)?;
    if changed != 1 {
        return Err(RuntimeError::Conflict("attempt cannot be reconciled"));
    }
    match resolved_outcome {
        ExecOutcome::Succeeded => settle_or_release_quota(tx, dep_bytes, auth_receipt_id, true)?,
        ExecOutcome::Failed => settle_or_release_quota(tx, dep_bytes, auth_receipt_id, false)?,
        _ => {
            return Err(RuntimeError::State(
                "invalid resolved_outcome for Reconcile commit".into(),
            ));
        }
    }
    Ok(())
}
