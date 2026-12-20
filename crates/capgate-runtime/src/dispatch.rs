//! Claim under current policy, then record the separate execution outcome.
use super::*;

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
        let exec_id_str = self.executor.executor_id().to_string();

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        let epoch = load_current_epoch(&tx)?;
        let revs = load_historical_revocations(&tx)?;
        let trusted_kids = load_historical_trusted_kids(&tx)?;
        if epoch.policy().mode != exec_mode {
            return Err(RuntimeError::Conflict(
                "executor mode does not match active policy mode",
            ));
        }
        let hwm = load_clock_hwm(&tx)?;
        let now = self.clock.sample_checked(hwm, epoch.policy().skew)?;
        ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
        ensure_not_retroactively_revoked(&revs, &gw_kid, now)?;

        let attempt_id = attempts::pending_id(
            &tx,
            auth_receipt_id,
            input.original,
            sub.action().call_bytes(),
        )?;

        let mut eligible = true;
        let disp_comp_owners = ownership::for_hops(&tx, sub.chain().hops())?;
        if let Ok(verified) = verify_action_submission(sub, &epoch, now) {
            if ensure_not_retroactively_revoked(&revs, &verified.chain().root_kid, now).is_err()
                || ensure_delegated_kids_valid(
                    &revs,
                    &trusted_kids,
                    &verified.chain().hop_kids,
                    now,
                )
                .is_err()
                || ensure_delegated_components_valid(&disp_comp_owners, sub.chain().hops()).is_err()
            {
                eligible = false;
            }
            for t in &verified.chain().tombstones {
                let tk = tombstone_db_key(t);
                let hit: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM tombstones WHERE tombstone_key = ?1",
                        params![tk],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| RuntimeError::State(e.to_string()))?;
                if hit.is_some() {
                    eligible = false;
                    break;
                }
            }
            if eligible {
                let check_env = verified.build_eval_envelope(sub.action().seq() - 1, false)?;
                let (_, rp) = decode_envelope(&check_env)?;
                let req = capgate_protocol::EvaluateActionRequestV1::decode_exact(rp)?;
                if capgate_protocol::evaluate_action(&req).decision != DecisionKind::Allow {
                    eligible = false;
                }
            }
        } else {
            eligible = false;
        }

        let (prev_idx, prev_hash) = log_head(&tx)?;
        let log_index = prev_idx
            .checked_add(1)
            .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
        let exec_id = CanonicalName::parse(&exec_id_str)?;

        if !eligible {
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
                executor_id: exec_id,
                started_at: 0,
                outcome: ExecOutcome::NotExecuted,
                output_digest: [0u8; 64],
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
            tx.execute(
                "UPDATE attempts SET status = 'TERMINAL' WHERE auth_receipt_id = ?1",
                params![auth_receipt_id.as_bytes().as_slice()],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
            tx.execute(
                "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
                params![now as i64],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
            commit_log_event(tx, &self.gateway_key, &epoch, now)?;
            return Ok(None);
        }

        let body = DispatchRecordBody {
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
            executor_id: exec_id,
        }
        .to_bytes();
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
        Ok(Some(AuthorizedInvocation::new(
            auth_receipt_id,
            attempt_id,
            call,
        )))
    }

    /// Transaction 3: persist terminal execution outcome using stored `executor_id` and `started_at`.
    pub(super) fn record_exec_outcome_tx(
        &mut self,
        auth_receipt_id: ObjectId,
        outcome: ExecOutcome,
        output_bytes: Option<&[u8]>,
    ) -> Result<(), RuntimeError> {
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

        let attempt = attempts::load(&tx, auth_receipt_id)?;
        let attempt_id = attempt.attempt_id;
        let attempts::Phase::Claimed {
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
        tx.execute(
            "UPDATE attempts SET status = 'TERMINAL' WHERE auth_receipt_id = ?1",
            params![auth_receipt_id.as_bytes().as_slice()],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
            params![now as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        commit_log_event(tx, &self.gateway_key, &epoch, now)?;
        Ok(())
    }
}
