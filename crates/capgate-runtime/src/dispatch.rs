//! Claim under current policy, then record the separate execution outcome.
use super::*;
use capgate_crypto::ValidatedEpoch;

impl Gateway {
    /// Transaction 2: recheck eligibility under lock and bind persisted bytes before claiming.
    pub(super) fn claim_dispatch_tx(
        &mut self,
        auth_receipt_id: ObjectId,
        input: &ParsedAction<'_>,
    ) -> Result<Option<AuthorizedInvocation>, RuntimeError> {
        let sub = &input.submission;
        // Recheck workspace root identity before every dispatch (even with exports disabled).
        self.ensure_workspace_unmoved_and_outside(&[self.store.db_path()])?;
        let gw_kid = self.gateway_key.kid();
        let exec_mode = self.executor.mode();
        let ns = sub.action().call().namespace_id();
        let exec_id_str = if ns == capgate_protocol::NAMESPACE_FILESYSTEM {
            self.executor.executor_id().to_string()
        } else {
            self.adapters
                .get(&ns)
                .ok_or_else(|| {
                    RuntimeError::Executor(format!("unregistered adapter namespace_id {ns}"))
                })?
                .executor_id()
                .to_string()
        };

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        let epoch = load_current_epoch(&tx)?;
        let trust_state = trust::for_chain(&tx, gw_kid, &epoch, sub.chain())?;
        if epoch.policy().mode != exec_mode {
            return Err(RuntimeError::Conflict(
                "executor mode does not match active policy mode",
            ));
        }
        let now = self
            .clock
            .sample_checked(load_clock_hwm(&tx)?, epoch.policy().skew)?;
        ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
        ensure_not_retroactively_revoked(&trust_state.revoked, &gw_kid, now)?;

        let attempt_id = attempts::pending_id(
            &tx,
            auth_receipt_id,
            input.original,
            sub.action().call_bytes(),
        )?;
        let eligible =
            check_dispatch_eligibility(&tx, auth_receipt_id, sub, &epoch, &trust_state, now)?;
        let common = next_record_common(&tx, &epoch, gw_kid, now)?;
        let log_index = common.log_index;
        let exec_id = CanonicalName::parse(&exec_id_str)?;

        if !eligible {
            let body = build_not_executed_record(common, auth_receipt_id, attempt_id, exec_id);
            let (rec_bytes, rec_hash) =
                sign_log_record(&self.gateway_key, RecordDomain::Exec, &body)?;
            insert_log_row(
                &tx,
                log_index,
                RecordDomain::Exec,
                &rec_bytes,
                rec_hash.as_bytes(),
            )?;
            attempts::finish(&tx, auth_receipt_id, ExecOutcome::NotExecuted)?;
            quotas::release(&tx, auth_receipt_id)?;
            tx.execute(
                "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
                params![now as i64],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
            commit_log_event(tx, &self.gateway_key, &epoch, now)?;
            return Ok(None);
        }

        let body = build_dispatch_record(common, auth_receipt_id, attempt_id, exec_id);
        let (rec_bytes, rec_hash) =
            sign_log_record(&self.gateway_key, RecordDomain::Dispatch, &body)?;
        insert_log_row(
            &tx,
            log_index,
            RecordDomain::Dispatch,
            &rec_bytes,
            rec_hash.as_bytes(),
        )?;
        tx.execute(
            "UPDATE attempts SET status = 'CLAIMED', executor_id = ?2, started_at = ?3 WHERE auth_receipt_id = ?1",
            params![auth_receipt_id.as_bytes().as_slice(), exec_id_str, now as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
            params![now as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        commit_log_event(tx, &self.gateway_key, &epoch, now)?;

        // Build invocation strictly from the verified submission's immutable call.
        let call = sub.action().call().clone();
        Ok(Some(AuthorizedInvocation::new_for_epoch(
            auth_receipt_id,
            attempt_id,
            epoch.policy().deployment.clone(),
            epoch.policy().profile,
            epoch.policy().schema,
            call,
        )))
    }

    /// Transaction 3: persist terminal execution outcome using stored `executor_id` and `started_at`.
    pub(super) fn record_exec_outcome_tx(
        &mut self,
        auth_receipt_id: ObjectId,
        outcome: ExecOutcome,
        output_bytes: Option<&[u8]>,
        effect_digest: Option<[u8; 64]>,
    ) -> Result<(), RuntimeError> {
        let gw_kid = self.gateway_key.kid();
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

        let attempt = attempts::load(&tx, auth_receipt_id)?;
        let attempt_id = attempt.attempt_id;
        let AttemptPhase::Claimed {
            executor,
            started_at,
        } = attempt.phase
        else {
            return Err(RuntimeError::Conflict("attempt has not been claimed"));
        };

        let output_digest = match (outcome, output_bytes) {
            (ExecOutcome::Succeeded, Some(bytes)) => {
                compute_output_digest(self.gateway_key.suite(), bytes).into_bytes()
            }
            _ => [0u8; 64],
        };
        let committed_effect = if epoch.policy().schema >= capgate_protocol::SCHEMA_VERSION_V2
            && matches!(
                outcome,
                ExecOutcome::Succeeded | ExecOutcome::PreconditionFailed
            ) {
            effect_digest
        } else {
            None
        };
        let (prev_idx, prev_hash) = log_head(&tx)?;
        let log_index = prev_idx
            .checked_add(1)
            .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
        let body = ExecRecordBody {
            common: RecordCommon {
                deployment: epoch.policy().deployment.clone(),
                log_index,
                recorded_at: now,
                policy_digest: *epoch.policy_digest().as_bytes(),
                signer_kid: gw_kid,
                previous_record_hash: prev_hash,
            },
            auth_receipt_id,
            attempt_id,
            executor_id: executor,
            started_at,
            outcome,
            output_digest,
            effect_digest: committed_effect,
        }
        .to_bytes();
        let (rec_bytes, rec_hash) = sign_log_record(&self.gateway_key, RecordDomain::Exec, &body)?;
        insert_log_row(
            &tx,
            log_index,
            RecordDomain::Exec,
            &rec_bytes,
            rec_hash.as_bytes(),
        )?;
        attempts::finish(&tx, auth_receipt_id, outcome)?;
        match outcome {
            ExecOutcome::Succeeded => quotas::settle(&tx, auth_receipt_id)?,
            ExecOutcome::NotExecuted | ExecOutcome::PreconditionFailed => {
                quotas::release(&tx, auth_receipt_id)?;
            }
            ExecOutcome::Failed | ExecOutcome::TimedOut | ExecOutcome::Unknown => {
                quotas::lock_terminal(&tx, auth_receipt_id)?;
            }
        }
        tx.execute(
            "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
            params![now as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        commit_log_event(tx, &self.gateway_key, &epoch, now)?;
        Ok(())
    }
}

fn check_dispatch_eligibility(
    tx: &rusqlite::Transaction<'_>,
    auth_receipt_id: ObjectId,
    sub: &ActionSubmission,
    epoch: &ValidatedEpoch,
    trust_state: &trust::Trust,
    now: u64,
) -> Result<bool, RuntimeError> {
    let disp_comp_owners = ownership::for_hops(tx, sub.chain().hops())?;
    let Ok(verified) = verify_action_submission(sub, epoch, now) else {
        return Ok(false);
    };
    let root_ok = epoch
        .lookup_key(&verified.chain().root_kid, TrustRole::Root, now)
        .is_ok_and(|re| {
            capgate_crypto::expand_key_kids(&re.key).iter().all(|rkid| {
                ensure_not_retroactively_revoked(&trust_state.revoked, rkid, now).is_ok()
            })
        });
    let expanded_hop_kids: Vec<[u8; 32]> = sub
        .chain()
        .hops()
        .iter()
        .flat_map(|h| capgate_crypto::expand_key_kids(&h.body().child))
        .collect();
    if !root_ok
        || ensure_delegated_kids_valid(
            &trust_state.revoked,
            &trust_state.trusted,
            &expanded_hop_kids,
            now,
        )
        .is_err()
        || ensure_delegated_components_valid(&disp_comp_owners, sub.chain().hops()).is_err()
    {
        return Ok(false);
    }
    for t in &verified.chain().tombstones {
        let hit: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM tombstones WHERE tombstone_key = ?1",
                params![tombstone_db_key(t)],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        if hit.is_some() {
            return Ok(false);
        }
    }
    if verified.requires_v2_eval() {
        let reserved_cost = quotas::reserved_for_receipt(tx, auth_receipt_id)?;
        let used = quotas::for_chain(tx, &verified, Some(reserved_cost))?;
        let check_env =
            verified.build_eval_envelope_v2(sub.action().seq() - 1, false, reserved_cost, used)?;
        let (_, rp) = decode_envelope(&check_env)?;
        let req = capgate_protocol::EvaluateActionRequestV2::decode_exact(rp)?;
        return Ok(capgate_protocol::evaluate_action_v2(&req).decision == DecisionKind::Allow);
    }
    let check_env = verified.build_eval_envelope(sub.action().seq() - 1, false)?;
    let (_, rp) = decode_envelope(&check_env)?;
    let req = capgate_protocol::EvaluateActionRequestV1::decode_exact(rp)?;
    Ok(capgate_protocol::evaluate_action(&req).decision == DecisionKind::Allow)
}

fn build_not_executed_record(
    common: RecordCommon,
    auth_receipt_id: ObjectId,
    attempt_id: ObjectId,
    executor_id: CanonicalName,
) -> Vec<u8> {
    ExecRecordBody {
        common,
        auth_receipt_id,
        attempt_id,
        executor_id,
        started_at: 0,
        outcome: ExecOutcome::NotExecuted,
        output_digest: [0u8; 64],
        effect_digest: None,
    }
    .to_bytes()
}

fn build_dispatch_record(
    common: RecordCommon,
    auth_receipt_id: ObjectId,
    attempt_id: ObjectId,
    executor_id: CanonicalName,
) -> Vec<u8> {
    DispatchRecordBody {
        common,
        auth_receipt_id,
        attempt_id,
        executor_id,
    }
    .to_bytes()
}
