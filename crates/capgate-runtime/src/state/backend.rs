//! SQLite WAL implementation of [`StateWriteTx`] and [`StateBackend`] for [`StateStore`].

use super::*;
use crate::ActionResult;
use crate::adapter::{
    ActionTxCommit, ActionTxPrep, AttemptTxCommit, BackendAdmissionState, ObservationsTxCommit,
    QuotaPoolCounts, RevokePrep, RevokeStage, RevokeTxCommit, StateBackend, StateWriteTx,
    StoredAttempt, TxCommitKind, TxHeadContext,
};
use capgate_crypto::VerifiedAction;
use capgate_protocol::{DelegationChain, ExecOutcome, MAX_HOPS, MAX_QUOTA_SLOTS, ParsedRecord};

struct SqliteWriteTx<'a> {
    tx: rusqlite::Transaction<'a>,
    obs_action_ids: &'a ObsActionIndex,
    staged_obs_actions: Vec<(Vec<u8>, Vec<ObjectId>)>,
}

impl StateWriteTx for SqliteWriteTx<'_> {
    fn head_context(
        &self,
        signer_kid: [u8; 32],
        chain: Option<&DelegationChain>,
    ) -> Result<TxHeadContext, RuntimeError> {
        build_head_context(&self.tx, signer_kid, chain)
    }

    fn prepare_action(
        &mut self,
        deployment: &Deployment,
        verified: &VerifiedAction,
        submission_bytes: &[u8],
    ) -> Result<ActionTxPrep, RuntimeError> {
        let sub = verified.submission();
        bind_or_verify_root_grant(
            &self.tx,
            deployment,
            &verified.chain().root_kid,
            verified.chain().chain_id,
            sub.chain().hops()[0].raw_signed(),
            "conflicting root grant for lineage",
        )?;
        let sk = stream_db_key(verified.stream());
        if let Some((receipt_id, decision)) =
            lookup_replayed_action(&self.tx, &sk, sub.action().action_id(), submission_bytes)?
        {
            return Ok(ActionTxPrep::Replayed {
                receipt_id,
                decision,
            });
        }
        if self.obs_action_ids.contains(&sk, sub.action().action_id()) {
            return Err(RuntimeError::ActionIdReuse);
        }
        let (state_seq, state_revoked) =
            load_action_stream_state(&self.tx, &sk, verified.chain().revocation_tombstones())?;
        let hop_quota_used = if verified.requires_v2_eval() {
            quotas::for_chain(&self.tx, verified, None)?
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
        let sub = commit.verified.submission();
        let sk = stream_db_key(commit.verified.stream());
        insert_log_row(
            &self.tx,
            commit.log_index,
            RecordDomain::Auth,
            commit.record_bytes,
            commit.record_hash,
        )?;
        ownership::record_hops(&self.tx, sub.chain().hops())?;
        if commit.decision.decision == DecisionKind::Allow {
            quotas::reserve(
                &self.tx,
                commit.auth_receipt_id,
                commit.verified,
                commit.req_cost,
            )?;
        }
        persist_action_rows(&self.tx, &sk, &commit)
    }

    fn load_attempt(&self, auth_receipt_id: ObjectId) -> Result<StoredAttempt, RuntimeError> {
        attempts::load_stored(&self.tx, auth_receipt_id)
    }

    fn check_dispatch_state(
        &self,
        verified: &VerifiedAction,
        reserved_cost: [u64; MAX_QUOTA_SLOTS],
    ) -> Result<(bool, [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS]), RuntimeError> {
        let revoked = any_tombstone_set(&self.tx, verified.chain().revocation_tombstones())?;
        let used = if verified.requires_v2_eval() {
            quotas::for_chain(&self.tx, verified, Some(reserved_cost))?
        } else {
            [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS]
        };
        Ok((revoked, used))
    }

    fn commit_attempt_step(&mut self, step: AttemptTxCommit<'_>) -> Result<(), RuntimeError> {
        match step {
            AttemptTxCommit::ClaimDispatch {
                auth_receipt_id,
                executor_id,
                started_at,
                log_index,
                record_bytes,
                record_hash,
                now,
            } => commit_claim_dispatch(
                &self.tx,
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
            } => commit_complete_exec(
                &self.tx,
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
            } => commit_complete_reconcile(
                &self.tx,
                auth_receipt_id,
                resolved_outcome,
                (log_index, record_bytes, record_hash),
                now,
            ),
        }
    }

    fn prepare_revoke(&mut self, stage: RevokeStage<'_>) -> Result<RevokePrep, RuntimeError> {
        match stage {
            RevokeStage::CheckReplay {
                deployment,
                sub,
                revoke_bytes,
            } => {
                let dep_bytes = deployment.to_bytes();
                let res = lookup_replayed_revoke(&self.tx, &dep_bytes, sub, revoke_bytes)?;
                Ok(RevokePrep::Replayed(res))
            }
            RevokeStage::BindAndCheck {
                deployment,
                verified,
                hop0_bytes,
                now,
            } => {
                if !verified.signed_by_root()
                    && any_tombstone_set(&self.tx, verified.issuer_prefix_tombstones())?
                {
                    return Err(RuntimeError::Crypto(
                        capgate_crypto::CryptoError::KeyRevoked { at: now },
                    ));
                }
                bind_or_verify_root_grant(
                    &self.tx,
                    deployment,
                    verified.root_kid(),
                    verified.chain_id(),
                    hop0_bytes,
                    "conflicting root grant in revoke",
                )?;
                let tk = tombstone_db_key(verified.target_tombstone());
                Ok(RevokePrep::TargetAlreadyRevoked(tombstone_exists(
                    &self.tx, &tk,
                )?))
            }
        }
    }

    fn commit_revoke(&mut self, commit: RevokeTxCommit<'_>) -> Result<(), RuntimeError> {
        let sub = commit.verified.submission();
        let dep_bytes = commit.deployment.to_bytes();
        let tk = tombstone_db_key(commit.verified.target_tombstone());
        insert_log_row(
            &self.tx,
            commit.log_index,
            RecordDomain::Auth,
            commit.record_bytes,
            commit.record_hash,
        )?;
        ownership::record_hops(&self.tx, sub.target_chain().hops())?;
        self.tx
            .execute(
                "INSERT OR IGNORE INTO tombstones (tombstone_key) VALUES (?1)",
                params![tk],
            )
            .map_err(sql_err)?;
        self.tx
            .execute(
                "INSERT INTO order_ids (deployment, issuer_kid, order_id, submission_bytes, auth_record) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    dep_bytes,
                    sub.order().issuer_kid.as_slice(),
                    sub.order().order_id.as_bytes().as_slice(),
                    commit.revoke_bytes,
                    commit.record_bytes,
                ],
            )
            .map_err(sql_err)?;
        advance_clock_hwm(&self.tx, commit.now)
    }

    fn commit_checkpoint(
        &mut self,
        log_index: u64,
        record_bytes: &[u8],
        record_hash: &[u8; 64],
        now: u64,
    ) -> Result<(), RuntimeError> {
        insert_log_row(
            &self.tx,
            log_index,
            RecordDomain::Checkpoint,
            record_bytes,
            record_hash,
        )?;
        advance_clock_hwm(&self.tx, now)
    }

    fn commit_checkpoint_snapshot(
        &mut self,
        gateway_key: &dyn capgate_crypto::DomainSigner,
        epoch: &ValidatedEpoch,
        checkpoint_log_index: u64,
        head_record_hash: &[u8; 64],
        now: u64,
    ) -> Result<(), RuntimeError> {
        snapshots::persist_checkpoint_snapshot(
            &self.tx,
            gateway_key,
            epoch,
            checkpoint_log_index,
            head_record_hash,
            now,
        )
    }

    fn prepare_observation_stream(
        &mut self,
        deployment: &Deployment,
        verified: &capgate_crypto::VerifiedChain,
        hop0_bytes: &[u8],
    ) -> Result<(u64, bool), RuntimeError> {
        bind_or_verify_root_grant(
            &self.tx,
            deployment,
            &verified.root_kid,
            verified.chain_id,
            hop0_bytes,
            "conflicting root grant for observation lineage",
        )?;
        let sk = stream_db_key(&StreamKey {
            deployment_bytes: deployment.to_bytes(),
            root_kid: verified.root_kid,
            chain_id: verified.chain_id,
            terminal_hop_digest: verified.terminal_hop_digest,
            leaf_kid: verified.leaf_kid,
        });
        load_action_stream_state(&self.tx, &sk, verified.revocation_tombstones())
    }

    fn commit_observations(
        &mut self,
        commit: ObservationsTxCommit<'_>,
    ) -> Result<(), RuntimeError> {
        let sk = stream_db_key(commit.stream_key);
        insert_log_row(
            &self.tx,
            commit.log_index,
            RecordDomain::Observations,
            commit.record_bytes,
            commit.record_hash,
        )?;
        ownership::record_hops(&self.tx, commit.hops)?;
        if let Some(final_seq) = commit.final_seq {
            self.tx
                .execute(
                    "INSERT INTO streams (stream_key, seq) VALUES (?1, ?2) \
                     ON CONFLICT(stream_key) DO UPDATE SET seq = excluded.seq",
                    params![sk, final_seq as i64],
                )
                .map_err(sql_err)?;
        }
        if !commit.action_ids.is_empty() {
            let packed =
                pack_unique_observation_ids(&self.tx, self.obs_action_ids, &sk, commit.action_ids)?;
            self.tx
                .execute(
                    "INSERT INTO observation_action_ids (log_index, stream_key, action_ids) \
                     VALUES (?1, ?2, ?3)",
                    params![commit.log_index as i64, sk.as_slice(), packed.as_slice()],
                )
                .map_err(sql_err)?;
            self.staged_obs_actions
                .push((sk.clone(), commit.action_ids.to_vec()));
        }
        record_observation_session_state(&self.tx, &sk, commit.batch_flags)?;
        advance_clock_hwm(&self.tx, commit.now)
    }
}

fn pack_unique_observation_ids(
    tx: &rusqlite::Transaction<'_>,
    obs_index: &ObsActionIndex,
    stream_key: &[u8],
    action_ids: &[ObjectId],
) -> Result<Vec<u8>, RuntimeError> {
    let mut batch_seen = std::collections::HashSet::with_capacity(action_ids.len());
    let mut packed = Vec::with_capacity(action_ids.len() * 16);
    let mut check_stmt = tx
        .prepare("SELECT EXISTS(SELECT 1 FROM action_ids WHERE stream_key = ?1 AND action_id = ?2)")
        .map_err(sql_err)?;
    for &aid in action_ids {
        if obs_index.contains(stream_key, aid) || !batch_seen.insert(aid) {
            return Err(RuntimeError::ActionIdReuse);
        }
        let exists_in_actions: bool = check_stmt
            .query_row(params![stream_key, aid.as_bytes().as_slice()], |r| r.get(0))
            .map_err(sql_err)?;
        if exists_in_actions {
            return Err(RuntimeError::ActionIdReuse);
        }
        packed.extend_from_slice(aid.as_bytes());
    }
    Ok(packed)
}

fn record_observation_session_state(
    tx: &rusqlite::Transaction<'_>,
    stream_key: &[u8],
    batch_flags: u8,
) -> Result<(), RuntimeError> {
    let opened = (batch_flags & capgate_protocol::OBSERVATION_FLAG_OPENED) != 0;
    let closed = (batch_flags & capgate_protocol::OBSERVATION_FLAG_CLOSED) != 0;
    let recovered = (batch_flags & capgate_protocol::OBSERVATION_FLAG_RECOVERED) != 0;
    if !opened && !closed {
        return Ok(());
    }
    let (next_state, inc_unclean): (i64, i64) = if opened && closed {
        (2, 0)
    } else if opened {
        (1, 0)
    } else if recovered {
        (3, 1)
    } else {
        (2, 0)
    };
    tx.execute(
        "INSERT INTO observation_sessions (stream_key, state, unclean_closes) \
         VALUES (?1, ?2, ?3) \
         ON CONFLICT(stream_key) DO UPDATE SET \
         state = excluded.state, \
         unclean_closes = observation_sessions.unclean_closes + excluded.unclean_closes",
        params![stream_key, next_state, inc_unclean],
    )
    .map_err(sql_err)?;
    Ok(())
}

impl StateBackend for StateStore {
    fn with_write_tx<T>(
        &mut self,
        kind: TxCommitKind,
        f: impl FnOnce(&mut dyn StateWriteTx) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let (value, staged_obs_actions) = {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sql_err)?;
            let mut wrap = SqliteWriteTx {
                tx,
                obs_action_ids: &self.obs_action_ids,
                staged_obs_actions: Vec::new(),
            };
            let value = f(&mut wrap)?;
            let SqliteWriteTx {
                tx,
                staged_obs_actions,
                ..
            } = wrap;
            #[cfg(test)]
            crate::recovery_tests::boundary(match kind {
                TxCommitKind::Event => "before",
                TxCommitKind::Checkpoint => "checkpoint",
            });
            tx.commit().map_err(sql_err)?;
            (value, staged_obs_actions)
        };
        for (sk, ids) in staged_obs_actions {
            for id in ids {
                self.obs_action_ids.insert(&sk, id);
            }
        }
        #[cfg(test)]
        crate::recovery_tests::boundary(match kind {
            TxCommitKind::Event => "after",
            TxCommitKind::Checkpoint => "checkpointed",
        });
        let _ = kind;
        Ok(value)
    }

    fn current_epoch(&self) -> Result<ValidatedEpoch, RuntimeError> {
        self.current_epoch()
    }

    fn verify_live_signer_at(
        &self,
        epoch: &ValidatedEpoch,
        signer_kid: [u8; 32],
        now: u64,
    ) -> Result<(), RuntimeError> {
        ensure_epoch_active_at(&self.conn, epoch.policy().epoch, now)?;
        epoch.lookup_key(&signer_kid, TrustRole::ReceiptSigner, now)?;
        trust::check_signer(&self.conn, signer_kid, now)
    }

    fn clock_high_water(&self) -> Result<u64, RuntimeError> {
        self.clock_high_water()
    }

    fn active_epoch_window(&self) -> Result<(u64, u64), RuntimeError> {
        let epoch = load_current_epoch(&self.conn)?;
        load_active_window(&self.conn, epoch.policy().epoch)
    }

    fn read_head_context(
        &self,
        signer_kid: [u8; 32],
        chain: Option<&DelegationChain>,
    ) -> Result<Option<TxHeadContext>, RuntimeError> {
        Ok(Some(build_head_context(&self.conn, signer_kid, chain)?))
    }

    fn lookup_replayed_revoke(
        &self,
        deployment: &Deployment,
        sub: &RevokeSubmission,
        revoke_bytes: &[u8],
    ) -> Result<Option<ActionResult>, RuntimeError> {
        lookup_replayed_revoke(&self.conn, &deployment.to_bytes(), sub, revoke_bytes)
    }

    fn admission_state(&self) -> Result<BackendAdmissionState, RuntimeError> {
        let non_cp = self.non_checkpoint_since_last()?;
        Ok(BackendAdmissionState {
            workspace_binding: self.workspace_binding()?,
            export_halted: self.is_export_halted()?,
            reopen_checkpoint_required: self.is_checkpoint_required()? || non_cp > 0,
            explicit_checkpoint_halt: false,
            non_checkpoint_since_last: non_cp,
            has_incomplete_attempts: self.has_incomplete_attempts()?,
        })
    }

    fn incomplete_attempts(&self) -> Result<Vec<IncompleteAttempt>, RuntimeError> {
        self.incomplete_attempts()
    }

    fn terminal_outcome(&self, auth_receipt_id: ObjectId) -> Result<ExecOutcome, RuntimeError> {
        self.terminal_outcome(auth_receipt_id)
    }

    fn next_seq_for_stream(
        &self,
        chain_bytes: &[u8],
        leaf_kid: &[u8; 32],
    ) -> Result<u64, RuntimeError> {
        self.next_seq_for_stream(chain_bytes, leaf_kid)
    }

    fn visit_log_records_after(
        &self,
        cursor: u64,
        visit: &mut crate::adapter::LogRecordVisitor<'_>,
    ) -> Result<(), RuntimeError> {
        StateStore::visit_log_records_after(self, cursor, visit)
    }

    fn quota_usage(&self, tombstone: &TombstoneKey) -> Result<QuotaPoolCounts, RuntimeError> {
        self.quota_usage(tombstone)
    }

    fn has_any_tombstone(&self, tombstones: &[TombstoneKey]) -> Result<bool, RuntimeError> {
        StateStore::has_any_tombstone(self, tombstones)
    }

    fn verify_chain_liveness_at(
        &self,
        epoch: &ValidatedEpoch,
        chain: &DelegationChain,
        now: u64,
    ) -> Result<(), RuntimeError> {
        StateStore::verify_chain_liveness_at(self, epoch, chain, now)
    }

    fn non_checkpoint_since_last(&self) -> Result<u64, RuntimeError> {
        StateStore::non_checkpoint_since_last(self)
    }

    fn mark_checkpoint_required(&mut self) -> Result<(), RuntimeError> {
        StateStore::mark_checkpoint_required(self)
    }

    fn current_log_index(&self) -> Result<u64, RuntimeError> {
        StateStore::current_log_index(self)
    }

    fn load_log_records(&self) -> Result<Vec<Vec<u8>>, RuntimeError> {
        StateStore::load_log_records(self)
    }

    fn local_db_path(&self) -> Option<&Path> {
        Some(self.db_path())
    }

    fn ensure_not_backend_path(&self, candidate: &Path) -> Result<(), RuntimeError> {
        self.ensure_not_store_path(candidate)
    }

    fn lock_lease(&self) -> Option<std::sync::Arc<crate::state::DbInodeLock>> {
        Some(StateStore::lock_lease(self))
    }
}

fn sql_err(e: rusqlite::Error) -> RuntimeError {
    RuntimeError::State(e.to_string())
}

fn build_head_context(
    conn: &rusqlite::Connection,
    signer_kid: [u8; 32],
    chain: Option<&DelegationChain>,
) -> Result<TxHeadContext, RuntimeError> {
    let epoch = load_current_epoch(conn)?;
    let active_window = load_active_window(conn, epoch.policy().epoch)?;
    let clock_hwm = load_clock_hwm(conn)?;
    let (prev_log_index, prev_record_hash) = log_head(conn)?;
    let non_checkpoint_since_last = non_checkpoint_since_last_tx(conn)?;
    let (trust, component_owners) = match chain {
        Some(c) => (
            trust::for_chain(conn, signer_kid, &epoch, c)?,
            ownership::for_hops(conn, c.hops())?,
        ),
        None => (trust::for_signer(conn, signer_kid)?, BTreeMap::new()),
    };
    Ok(TxHeadContext {
        epoch,
        active_window,
        clock_hwm,
        prev_log_index,
        prev_record_hash,
        non_checkpoint_since_last,
        trust,
        component_owners,
    })
}

fn advance_clock_hwm(tx: &rusqlite::Transaction<'_>, now: u64) -> Result<(), RuntimeError> {
    tx.execute(
        "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
        params![now as i64],
    )
    .map_err(sql_err)?;
    Ok(())
}

fn bind_or_verify_root_grant(
    tx: &rusqlite::Transaction<'_>,
    deployment: &Deployment,
    root_kid: &[u8; 32],
    chain_id: ObjectId,
    hop0: &[u8],
    conflict_msg: &'static str,
) -> Result<(), RuntimeError> {
    let root_key = crate::root_binding_key(deployment, root_kid, chain_id);
    let existing_root: Option<Vec<u8>> = tx
        .query_row(
            "SELECT hop0_bytes FROM root_bindings WHERE root_key = ?1",
            params![root_key],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)?;
    match existing_root {
        Some(existing) if existing.as_slice() != hop0 => Err(RuntimeError::Conflict(conflict_msg)),
        None => {
            tx.execute(
                "INSERT INTO root_bindings (root_key, hop0_bytes) VALUES (?1, ?2)",
                params![root_key, hop0],
            )
            .map_err(sql_err)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn authenticate_cached_auth_record(
    tx: &rusqlite::Connection,
    orig_rec: &[u8],
    expected_kind: RequestKind,
    submission_bytes: &[u8],
) -> Result<(ObjectId, DecisionFrameV1), RuntimeError> {
    let (_, raw_body, _) = ParsedRecord::peek_header(orig_rec)?;
    let common = ParsedRecord::peek_common(&raw_body)?;
    let stored_log: Vec<u8> = tx
        .query_row(
            "SELECT record_bytes FROM log WHERE log_index = ?1",
            params![common.log_index as i64],
            |r| r.get(0),
        )
        .map_err(|_| {
            RuntimeError::State("cached auth_record references missing signed log row".into())
        })?;
    if stored_log.as_slice() != orig_rec {
        return Err(RuntimeError::State(
            "cached auth_record disagrees with signed log record_bytes".into(),
        ));
    }
    let (_, body) = attempts::authenticate_stored_log_record(
        tx,
        common.log_index,
        orig_rec,
        RecordDomain::Auth,
    )?;
    let auth = AuthRecordBody::decode_exact(&body)?;
    if auth.request_kind != expected_kind || auth.evidence.as_slice() != submission_bytes {
        return Err(RuntimeError::State(
            "cached auth_record kind or evidence disagrees with submission".into(),
        ));
    }
    let (_, dp) = decode_envelope(&auth.decision)?;
    Ok((auth.receipt_id, DecisionFrameV1::decode_exact(dp)?))
}

fn lookup_replayed_action(
    tx: &rusqlite::Transaction<'_>,
    sk: &[u8],
    action_id: ObjectId,
    submission_bytes: &[u8],
) -> Result<Option<(ObjectId, DecisionFrameV1)>, RuntimeError> {
    let existing: Option<(Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT submission_bytes, auth_record FROM action_ids WHERE stream_key = ?1 AND action_id = ?2",
            params![sk, action_id.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql_err)?;
    let Some((orig_sub, orig_rec)) = existing else {
        return Ok(None);
    };
    if orig_sub != submission_bytes {
        return Err(RuntimeError::ActionIdReuse);
    }
    Ok(Some(authenticate_cached_auth_record(
        tx,
        &orig_rec,
        RequestKind::Action,
        submission_bytes,
    )?))
}

fn load_action_stream_state(
    tx: &rusqlite::Transaction<'_>,
    sk: &[u8],
    tombstones: &[TombstoneKey],
) -> Result<(u64, bool), RuntimeError> {
    let state_seq: u64 = tx
        .query_row(
            "SELECT seq FROM streams WHERE stream_key = ?1",
            params![sk],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .map_err(sql_err)?
        .map(|v| v as u64)
        .unwrap_or(0);
    let state_revoked = any_tombstone_set(tx, tombstones)?;
    Ok((state_seq, state_revoked))
}

fn tombstone_exists(tx: &rusqlite::Transaction<'_>, tk: &[u8]) -> Result<bool, RuntimeError> {
    tx.query_row(
        "SELECT 1 FROM tombstones WHERE tombstone_key = ?1",
        params![tk],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .map(|opt| opt.is_some())
    .map_err(sql_err)
}

fn any_tombstone_set(
    tx: &rusqlite::Transaction<'_>,
    tombstones: &[TombstoneKey],
) -> Result<bool, RuntimeError> {
    for t in tombstones {
        if tombstone_exists(tx, &tombstone_db_key(t))? {
            return Ok(true);
        }
    }
    Ok(false)
}

impl StateStore {
    /// Check whether any tombstone in `tombstones` is permanently recorded in SQLite.
    pub fn has_any_tombstone(&self, tombstones: &[TombstoneKey]) -> Result<bool, RuntimeError> {
        has_any_tombstone_conn(&self.conn, tombstones)
    }

    /// Verify that `chain` remains live under `epoch`, historical trust cutoffs, and permanent
    /// tombstones at unix time `now`.
    pub fn verify_chain_liveness_at(
        &self,
        epoch: &ValidatedEpoch,
        chain: &DelegationChain,
        now: u64,
    ) -> Result<(), RuntimeError> {
        ensure_epoch_active_at(&self.conn, epoch.policy().epoch, now)?;
        let trust_snap = trust::for_chain(&self.conn, [0u8; 32], epoch, chain)?;
        check_chain_live_against_revs(&self.conn, epoch, &trust_snap.revoked, chain, now)
    }
}

fn has_any_tombstone_conn(
    conn: &Connection,
    tombstones: &[TombstoneKey],
) -> Result<bool, RuntimeError> {
    for t in tombstones {
        let exists = conn
            .query_row(
                "SELECT 1 FROM tombstones WHERE tombstone_key = ?1",
                params![tombstone_db_key(t)],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(sql_err)?
            .is_some();
        if exists {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check_chain_live_against_revs(
    conn: &Connection,
    epoch: &ValidatedEpoch,
    revs: &BTreeMap<[u8; 32], u64>,
    chain: &DelegationChain,
    now: u64,
) -> Result<(), RuntimeError> {
    let check_at = chain
        .hops()
        .iter()
        .map(|h| h.body().not_before)
        .max()
        .unwrap_or(0);
    let verified = capgate_crypto::verify_chain(chain, epoch, check_at)?;
    check_root_live_at(epoch, revs, &verified.root_kid, now)?;
    for dtk in verified.dependency_tombstones() {
        check_root_live_at(epoch, revs, &dtk.root_kid, now)?;
    }
    for h in chain.hops() {
        for ekid in capgate_crypto::expand_key_kids(&h.body().child) {
            ensure_not_retroactively_revoked(revs, &ekid, now)?;
        }
    }
    if has_any_tombstone_conn(conn, verified.revocation_tombstones())? {
        return Err(RuntimeError::Conflict("delegation chain has been revoked"));
    }
    Ok(())
}

fn check_root_live_at(
    epoch: &ValidatedEpoch,
    revs: &BTreeMap<[u8; 32], u64>,
    root_kid: &[u8; 32],
    now: u64,
) -> Result<(), RuntimeError> {
    let entry = epoch.lookup_key(root_kid, TrustRole::Root, now)?;
    ensure_not_retroactively_revoked(revs, root_kid, now)?;
    for ekid in capgate_crypto::expand_key_kids(&entry.key) {
        ensure_not_retroactively_revoked(revs, &ekid, now)?;
    }
    Ok(())
}

/// Read-only SQLite WAL authority validator for `LocalWorkspaceRevisionAdapter`, enforcing
/// originating worker grant liveness and authenticated reviewer chain lookup even when invoked
/// directly through `Gateway::submit_action`.
pub(crate) fn verify_readonly_sqlite_session_decision(
    db_path: &Path,
    expected_bound_dep: Option<&Deployment>,
    idempotency_key: &[u8; 32],
    worker_chain: &DelegationChain,
    require_worker_liveness: bool,
) -> Result<Option<DelegationChain>, RuntimeError> {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags).map_err(sql_err)?;
    let epoch = load_current_epoch(&conn)?;
    let hwm = load_clock_hwm(&conn)?;
    if let Some(dep) = expected_bound_dep
        && &epoch.policy().deployment != dep
    {
        return Err(RuntimeError::Conflict(
            "session bound state deployment disagrees with gateway SQLite store",
        ));
    }
    let claimed =
        lookup_claimed_attempt_by_idk(&conn, &epoch.policy().deployment, idempotency_key)?;
    let eval_now = claimed.as_ref().map_or(hwm, |(_, started_at, issued_at)| {
        hwm.max(*started_at).max(*issued_at)
    });
    if require_worker_liveness {
        ensure_epoch_active_at(&conn, epoch.policy().epoch, eval_now)?;
        let (revs, _, _) = load_historical_trust_invariants(&conn)?;
        check_chain_live_against_revs(&conn, &epoch, &revs, worker_chain, eval_now)?;
    }
    Ok(claimed.map(|(rev_chain, _, _)| rev_chain))
}

fn lookup_claimed_attempt_by_idk(
    conn: &Connection,
    deployment: &Deployment,
    idempotency_key: &[u8; 32],
) -> Result<Option<(DelegationChain, u64, u64)>, RuntimeError> {
    let mut stmt = conn
        .prepare(
            "SELECT auth_receipt_id, attempt_id, submission_bytes, COALESCE(started_at, 0) \
             FROM attempts WHERE status = 'CLAIMED'",
        )
        .map_err(sql_err)?;
    let mut rows = stmt.query([]).map_err(sql_err)?;
    while let Some(row) = rows.next().map_err(sql_err)? {
        let rid_raw: Vec<u8> = row.get(0).map_err(sql_err)?;
        let aid_raw: Vec<u8> = row.get(1).map_err(sql_err)?;
        let rid = ObjectId::from_bytes(rid_raw.try_into().map_err(|_| {
            RuntimeError::State("corrupt auth_receipt_id length in attempts".into())
        })?)?;
        let aid =
            ObjectId::from_bytes(aid_raw.try_into().map_err(|_| {
                RuntimeError::State("corrupt attempt_id length in attempts".into())
            })?)?;
        if &crate::adapter::derive_idempotency_key(deployment, rid, aid) == idempotency_key {
            let sub_bytes: Vec<u8> = row.get(2).map_err(sql_err)?;
            let started_at = row.get::<_, i64>(3).map_err(sql_err)? as u64;
            let sub = ActionSubmission::decode_exact(&sub_bytes)?;
            return Ok(Some((
                sub.chain().clone(),
                started_at,
                sub.action().issued_at(),
            )));
        }
    }
    Ok(None)
}

fn persist_action_rows(
    tx: &rusqlite::Transaction<'_>,
    sk: &[u8],
    commit: &ActionTxCommit<'_>,
) -> Result<(), RuntimeError> {
    let sub = commit.verified.submission();
    advance_clock_hwm(tx, commit.now)?;
    tx.execute(
        "INSERT INTO action_ids (stream_key, action_id, submission_bytes, auth_record) VALUES (?1, ?2, ?3, ?4)",
        params![
            sk,
            sub.action().action_id().as_bytes().as_slice(),
            commit.submission_bytes,
            commit.record_bytes,
        ],
    )
    .map_err(sql_err)?;
    if commit.decision.decision == DecisionKind::Allow {
        tx.execute(
            "INSERT INTO streams (stream_key, seq) VALUES (?1, ?2) \
             ON CONFLICT(stream_key) DO UPDATE SET seq = excluded.seq",
            params![sk, commit.decision.next_seq as i64],
        )
        .map_err(sql_err)?;
        let attempt_id = crate::random_object_id()?;
        tx.execute(
            "INSERT INTO attempts (auth_receipt_id, attempt_id, status, submission_bytes, call_bytes) \
             VALUES (?1, ?2, 'PENDING', ?3, ?4)",
            params![
                commit.auth_receipt_id.as_bytes().as_slice(),
                attempt_id.as_bytes().as_slice(),
                commit.submission_bytes,
                sub.action().call_bytes(),
            ],
        )
        .map_err(sql_err)?;
        attempts::record_authorized_at(tx, commit.auth_receipt_id, commit.now)?;
    }
    Ok(())
}

fn commit_claim_dispatch(
    tx: &rusqlite::Transaction<'_>,
    auth_receipt_id: ObjectId,
    executor_id: &capgate_protocol::CanonicalName,
    started_at: u64,
    rec: (u64, &[u8], &[u8; 64]),
    now: u64,
) -> Result<(), RuntimeError> {
    insert_log_row(tx, rec.0, RecordDomain::Dispatch, rec.1, rec.2)?;
    let changed = tx
        .execute(
            "UPDATE attempts SET status = 'CLAIMED', executor_id = ?2, started_at = ?3 \
             WHERE auth_receipt_id = ?1 AND status = 'PENDING'",
            params![
                auth_receipt_id.as_bytes().as_slice(),
                executor_id.as_str(),
                started_at as i64,
            ],
        )
        .map_err(sql_err)?;
    if changed != 1 {
        return Err(RuntimeError::Attempt(crate::AttemptError::NotPending));
    }
    advance_clock_hwm(tx, now)
}

fn commit_complete_exec(
    tx: &rusqlite::Transaction<'_>,
    auth_receipt_id: ObjectId,
    outcome: ExecOutcome,
    rec: (u64, &[u8], &[u8; 64]),
    now: u64,
) -> Result<(), RuntimeError> {
    insert_log_row(tx, rec.0, RecordDomain::Exec, rec.1, rec.2)?;
    attempts::finish(tx, auth_receipt_id, outcome, rec.0)?;
    match outcome {
        ExecOutcome::Succeeded => quotas::settle(tx, auth_receipt_id)?,
        ExecOutcome::NotExecuted | ExecOutcome::PreconditionFailed | ExecOutcome::Failed => {
            quotas::release(tx, auth_receipt_id)?;
        }
        ExecOutcome::TimedOut | ExecOutcome::Unknown => {
            quotas::lock_terminal(tx, auth_receipt_id)?;
        }
    }
    advance_clock_hwm(tx, now)
}

fn commit_complete_reconcile(
    tx: &rusqlite::Transaction<'_>,
    auth_receipt_id: ObjectId,
    resolved_outcome: ExecOutcome,
    rec: (u64, &[u8], &[u8; 64]),
    now: u64,
) -> Result<(), RuntimeError> {
    insert_log_row(tx, rec.0, RecordDomain::Reconcile, rec.1, rec.2)?;
    attempts::record_reconciled_in_tx(tx, auth_receipt_id, resolved_outcome, rec.0)?;
    match resolved_outcome {
        ExecOutcome::Succeeded => quotas::settle(tx, auth_receipt_id)?,
        ExecOutcome::Failed => quotas::release(tx, auth_receipt_id)?,
        _ => {
            return Err(RuntimeError::State(
                "invalid resolved_outcome for Reconcile commit".into(),
            ));
        }
    }
    advance_clock_hwm(tx, now)
}

fn lookup_replayed_revoke(
    tx: &rusqlite::Connection,
    dep_bytes: &[u8],
    sub: &RevokeSubmission,
    revoke_bytes: &[u8],
) -> Result<Option<ActionResult>, RuntimeError> {
    let existing_order: Option<(Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT submission_bytes, auth_record FROM order_ids WHERE deployment = ?1 AND issuer_kid = ?2 AND order_id = ?3",
            params![
                dep_bytes,
                sub.order().issuer_kid.as_slice(),
                sub.order().order_id.as_bytes().as_slice(),
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql_err)?;
    let Some((orig_sub, orig_rec)) = existing_order else {
        return Ok(None);
    };
    if orig_sub != revoke_bytes {
        return Err(RuntimeError::OrderIdReuse);
    }
    let (auth_receipt_id, dec) =
        authenticate_cached_auth_record(tx, &orig_rec, RequestKind::Revoke, revoke_bytes)?;
    Ok(Some(ActionResult {
        auth_receipt_id,
        decision: dec,
        replayed: true,
        outcome: None,
        output: None,
    }))
}
