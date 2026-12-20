//! Action admission, signed authorization and pending attempt creation.
use super::*;

impl Gateway {
    /// Principal-bound action submission (§4.A.3:103): requires the authenticated channel peer
    /// `peer_kid` to equal `Action.leaf_kid` before ANY state lookup, retry retrieval, or output
    /// delivery so captured signed submissions cannot retrieve receipts or outputs.
    pub fn submit_action_as(
        &mut self,
        peer_kid: &[u8; 32],
        submission_bytes: &[u8],
    ) -> Result<ActionResult, RuntimeError> {
        let sub = ParsedAction::parse(submission_bytes)?;
        if sub.submission.action().leaf_kid() != peer_kid {
            return Err(RuntimeError::WrongPrincipal);
        }
        self.ensure_admitting_and_catchup()?;
        self.submit_parsed_action(&sub)
    }

    /// Transaction 1 + 2 + Execution + Transaction 3 for a signed `ActionSubmission`.
    pub fn submit_action(&mut self, submission_bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        self.ensure_admitting_and_catchup()?;
        self.submit_parsed_action(&ParsedAction::parse(submission_bytes)?)
    }

    fn submit_parsed_action(
        &mut self,
        sub: &ParsedAction<'_>,
    ) -> Result<ActionResult, RuntimeError> {
        let (auth_receipt_id, decision, replayed) = self.authorize_parsed_action_tx(sub)?;

        if replayed || decision.decision != DecisionKind::Allow {
            return Ok(ActionResult {
                auth_receipt_id,
                replayed,
                outcome: if replayed && decision.decision == DecisionKind::Allow {
                    Some(self.store.terminal_outcome(auth_receipt_id)?)
                } else {
                    None
                },
                decision,
                output: None,
            });
        }

        let uncertain = |source| RuntimeError::ExecutionUncertain {
            receipt: Box::new(ActionResult {
                auth_receipt_id,
                decision: decision.clone(),
                replayed: false,
                outcome: None,
                output: None,
            }),
            source: Box::new(source),
        };
        let claimed = self
            .claim_dispatch_tx(auth_receipt_id, sub)
            .map_err(uncertain)?;
        let Some(invocation) = claimed else {
            return Ok(ActionResult {
                auth_receipt_id,
                decision,
                replayed: false,
                outcome: Some(ExecOutcome::NotExecuted),
                output: None,
            });
        };

        let exec_result = invocation.execute_with_timeout_leased(
            &self.executor,
            DEFAULT_EXEC_TIMEOUT,
            self.store.lock_lease(),
        );
        let (outcome, output) = match exec_result {
            Ok(bytes) => (ExecOutcome::Succeeded, Some(bytes)),
            Err(ExecutionTimeoutError::Failed(_)) => (ExecOutcome::Failed, None),
            Err(ExecutionTimeoutError::TimedOut(handle)) => {
                self.inflight_worker = Some(handle);
                (ExecOutcome::Unknown, None)
            }
        };
        self.record_exec_outcome_tx(auth_receipt_id, outcome, output.as_deref())
            .map_err(uncertain)?;

        Ok(ActionResult {
            auth_receipt_id,
            decision,
            replayed: false,
            outcome: Some(outcome),
            output,
        })
    }

    /// Authorize an action solely from raw `submission_bytes` inside one `BEGIN IMMEDIATE` txn.
    pub fn authorize_action_tx(
        &mut self,
        submission_bytes: &[u8],
    ) -> Result<(ObjectId, DecisionFrameV1, bool), RuntimeError> {
        self.ensure_admitting_and_catchup()?;
        self.authorize_parsed_action_tx(&ParsedAction::parse(submission_bytes)?)
    }

    fn authorize_parsed_action_tx(
        &mut self,
        input: &ParsedAction<'_>,
    ) -> Result<(ObjectId, DecisionFrameV1, bool), RuntimeError> {
        let sub = &input.submission;
        let submission_bytes = input.original;
        let gw_kid = self.gateway_key.kid();
        let exec_mode = self.executor.mode();

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        // Load all mutable inputs strictly AFTER acquiring BEGIN IMMEDIATE.
        let epoch = load_current_epoch(&tx)?;
        let trust::Trust {
            revoked: revs,
            trusted: trusted_kids,
        } = trust::for_chain(&tx, gw_kid, sub.chain())?;
        let comp_owners = ownership::for_hops(&tx, sub.chain().hops())?;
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
        let verified: VerifiedAction = verify_action_submission(sub, &epoch, now)?;
        ensure_not_retroactively_revoked(&revs, &verified.chain().root_kid, now)?;
        ensure_delegated_kids_valid(&revs, &trusted_kids, &verified.chain().hop_kids, now)?;
        ensure_delegated_components_valid(&comp_owners, sub.chain().hops())?;

        // Check/bind root grant for (deployment, root_kid, chain_id).
        let root_key = root_binding_key(
            &epoch.policy().deployment,
            &verified.chain().root_kid,
            verified.chain().chain_id,
        );
        let hop0 = sub.chain().hops()[0].raw_signed();
        let existing_root: Option<Vec<u8>> = tx
            .query_row(
                "SELECT hop0_bytes FROM root_bindings WHERE root_key = ?1",
                params![root_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        match existing_root {
            Some(existing) if existing.as_slice() != hop0 => {
                return Err(RuntimeError::Conflict("conflicting root grant for lineage"));
            }
            None => {
                tx.execute(
                    "INSERT INTO root_bindings (root_key, hop0_bytes) VALUES (?1, ?2)",
                    params![root_key, hop0],
                )
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            }
            _ => {}
        }

        // Check exact retry / ID reuse on (stream, action_id).
        let sk = stream_db_key(verified.stream());
        let existing_action: Option<(Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT submission_bytes, auth_record FROM action_ids WHERE stream_key = ?1 AND action_id = ?2",
                params![sk, sub.action().action_id().as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        if let Some((orig_sub, orig_rec)) = existing_action {
            if orig_sub != submission_bytes {
                return Err(RuntimeError::ActionIdReuse);
            }
            let (_, body, _) = capgate_protocol::ParsedRecord::peek_header(&orig_rec)?;
            let auth = AuthRecordBody::decode_exact(&body)?;
            let (_, dp) = decode_envelope(&auth.decision)?;
            let dec = DecisionFrameV1::decode_exact(dp)?;
            return Ok((auth.receipt_id, dec, true));
        }

        let state_seq: u64 = tx
            .query_row(
                "SELECT seq FROM streams WHERE stream_key = ?1",
                params![sk],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?
            .map(|v| v as u64)
            .unwrap_or(0);

        let mut state_revoked = false;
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
                state_revoked = true;
                break;
            }
        }

        let common = next_record_common(&tx, &epoch, gw_kid, now)?;
        let log_index = common.log_index;
        let auth_receipt_id = random_object_id()?;
        let start = Instant::now();
        let eval_req = verified.build_eval_envelope(state_seq, state_revoked)?;
        let job = AuthJob {
            backend: self.backend.clone(),
            signer: Arc::clone(&self.gateway_key),
            common,
            receipt_id: auth_receipt_id,
            request_kind: RequestKind::Action,
            evidence: submission_bytes.to_vec(),
            eval_request: eval_req,
        };
        let (dec, rec_bytes, rec_hash) = run_auth_job(
            &mut self.inflight_worker,
            start,
            DEFAULT_AUTH_SIGN_DEADLINE,
            move || job.run(),
        )?;
        insert_log_row(
            &tx,
            log_index,
            RecordDomain::Auth,
            &rec_bytes,
            rec_hash.as_bytes(),
        )?;
        ownership::record_hops(&tx, sub.chain().hops())?;

        tx.execute(
            "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
            params![now as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;

        tx.execute(
            "INSERT INTO action_ids (stream_key, action_id, submission_bytes, auth_record) VALUES (?1, ?2, ?3, ?4)",
            params![
                sk,
                sub.action().action_id().as_bytes().as_slice(),
                submission_bytes,
                rec_bytes,
            ],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;

        if dec.decision == DecisionKind::Allow {
            tx.execute(
                "INSERT INTO streams (stream_key, seq) VALUES (?1, ?2) \
                 ON CONFLICT(stream_key) DO UPDATE SET seq = excluded.seq",
                params![sk, dec.next_seq as i64],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
            let attempt_id = random_object_id()?;
            tx.execute(
                "INSERT INTO attempts (auth_receipt_id, attempt_id, status, submission_bytes, call_bytes) \
                 VALUES (?1, ?2, 'PENDING', ?3, ?4)",
                params![
                    auth_receipt_id.as_bytes().as_slice(),
                    attempt_id.as_bytes().as_slice(),
                    submission_bytes,
                    sub.action().call_bytes(),
                ],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        }

        commit_log_event(tx, &self.gateway_key, &epoch, now)?;
        Ok((auth_receipt_id, dec, false))
    }
}
/// Keep exact evidence paired with the value parsed from it through both
/// transactions. Dispatch still compares the persisted bytes before claiming.
pub(super) struct ParsedAction<'a> {
    pub(super) original: &'a [u8],
    pub(super) submission: ActionSubmission,
}

impl<'a> ParsedAction<'a> {
    pub(super) fn parse(original: &'a [u8]) -> Result<Self, RuntimeError> {
        Ok(Self {
            original,
            submission: ActionSubmission::decode_exact(original)?,
        })
    }
}
