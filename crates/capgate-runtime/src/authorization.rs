//! Action admission, signed authorization and pending attempt creation.
use super::*;
use capgate_crypto::{TombstoneKey, ValidatedEpoch};
use std::collections::BTreeMap;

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

        let exec_result = invocation.execute_v2_with_timeout_leased(
            &self.executor,
            &self.adapters,
            DEFAULT_EXEC_TIMEOUT,
            self.store.lock_lease(),
        );
        let (outcome, output, effect_digest) = match exec_result {
            Ok(AdapterExecOutcome::Succeeded {
                output,
                effect_digest,
            }) => (ExecOutcome::Succeeded, Some(output), effect_digest),
            Ok(AdapterExecOutcome::PreconditionFailed {
                observed_effect_digest,
            }) => (
                ExecOutcome::PreconditionFailed,
                None,
                observed_effect_digest,
            ),
            Ok(AdapterExecOutcome::ConfirmedNoEffect(_))
            | Err(ExecutionTimeoutError::Failed(_)) => (ExecOutcome::Failed, None, None),
            Ok(AdapterExecOutcome::Uncertain(_)) => (ExecOutcome::Unknown, None, None),
            Err(ExecutionTimeoutError::TimedOut(handle)) => {
                self.inflight_worker = Some(handle);
                (ExecOutcome::Unknown, None, None)
            }
        };
        self.record_exec_outcome_tx(auth_receipt_id, outcome, output.as_deref(), effect_digest)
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
        let trust_state = trust::for_chain(&tx, gw_kid, &epoch, sub.chain())?;
        let comp_owners = ownership::for_hops(&tx, sub.chain().hops())?;
        if epoch.policy().mode != exec_mode {
            return Err(RuntimeError::Conflict(
                "executor mode does not match active policy mode",
            ));
        }
        let now = self
            .clock
            .sample_checked(load_clock_hwm(&tx)?, epoch.policy().skew)?;
        ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
        let verified =
            verify_action_against_snapshot(sub, &epoch, &gw_kid, &trust_state, &comp_owners, now)?;

        bind_or_verify_root_grant(
            &tx,
            &epoch.policy().deployment,
            &verified.chain().root_kid,
            verified.chain().chain_id,
            sub.chain().hops()[0].raw_signed(),
            "conflicting root grant for lineage",
        )?;

        let sk = stream_db_key(verified.stream());
        if let Some((receipt_id, dec)) =
            lookup_replayed_action(&tx, &sk, sub.action().action_id(), submission_bytes)?
        {
            return Ok((receipt_id, dec, true));
        }

        let (state_seq, state_revoked) =
            load_action_stream_state(&tx, &sk, &verified.chain().tombstones)?;
        let common = next_record_common(&tx, &epoch, gw_kid, now)?;
        let log_index = common.log_index;
        let auth_receipt_id = random_object_id()?;
        let (req_cost, eval_req) = if verified.requires_v2_eval() {
            let call = sub.action().call();
            let ns = call.namespace_id();
            let cost = if ns == capgate_protocol::NAMESPACE_FILESYSTEM {
                capgate_protocol::derive_filesystem_cost(call)
            } else {
                let adapter = self.adapters.get(&ns).ok_or_else(|| {
                    RuntimeError::Executor(format!("unregistered adapter namespace_id {ns}"))
                })?;
                adapter.derive_cost(call)?
            };
            let used = quotas::for_chain(&tx, &verified, None)?;
            let env = verified.build_eval_envelope_v2(state_seq, state_revoked, cost, used)?;
            (cost, env)
        } else {
            let ns = sub.action().call().namespace_id();
            if ns != capgate_protocol::NAMESPACE_FILESYSTEM {
                return Err(RuntimeError::Executor(format!(
                    "unregistered adapter namespace_id {ns}"
                )));
            }
            (
                [0u64; capgate_protocol::MAX_QUOTA_SLOTS],
                verified.build_eval_envelope(state_seq, state_revoked)?,
            )
        };
        let start = Instant::now();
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
        if dec.decision == DecisionKind::Allow {
            quotas::reserve(&tx, auth_receipt_id, &verified, req_cost)?;
        }
        persist_action_state_rows(
            &tx,
            &sk,
            sub,
            submission_bytes,
            auth_receipt_id,
            &dec,
            &rec_bytes,
            now,
        )?;
        commit_log_event(tx, &self.gateway_key, &epoch, now)?;
        Ok((auth_receipt_id, dec, false))
    }
}

fn verify_action_against_snapshot(
    sub: &ActionSubmission,
    epoch: &ValidatedEpoch,
    gw_kid: &[u8; 32],
    trust_state: &trust::Trust,
    comp_owners: &BTreeMap<Vec<u8>, [u8; 32]>,
    now: u64,
) -> Result<VerifiedAction, RuntimeError> {
    epoch.lookup_key(gw_kid, TrustRole::ReceiptSigner, now)?;
    ensure_not_retroactively_revoked(&trust_state.revoked, gw_kid, now)?;
    let verified = verify_action_submission(sub, epoch, now)?;
    let root_entry = epoch.lookup_key(&verified.chain().root_kid, TrustRole::Root, now)?;
    for rkid in capgate_crypto::expand_key_kids(&root_entry.key) {
        ensure_not_retroactively_revoked(&trust_state.revoked, &rkid, now)?;
    }
    let expanded_hop_kids: Vec<[u8; 32]> = sub
        .chain()
        .hops()
        .iter()
        .flat_map(|h| capgate_crypto::expand_key_kids(&h.body().child))
        .collect();
    ensure_delegated_kids_valid(
        &trust_state.revoked,
        &trust_state.trusted,
        &expanded_hop_kids,
        now,
    )?;
    ensure_delegated_components_valid(comp_owners, sub.chain().hops())?;
    Ok(verified)
}

pub(super) fn bind_or_verify_root_grant(
    tx: &rusqlite::Transaction<'_>,
    deployment: &Deployment,
    root_kid: &[u8; 32],
    chain_id: ObjectId,
    hop0: &[u8],
    conflict_msg: &'static str,
) -> Result<(), RuntimeError> {
    let root_key = root_binding_key(deployment, root_kid, chain_id);
    let existing_root: Option<Vec<u8>> = tx
        .query_row(
            "SELECT hop0_bytes FROM root_bindings WHERE root_key = ?1",
            params![root_key],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    match existing_root {
        Some(existing) if existing.as_slice() != hop0 => Err(RuntimeError::Conflict(conflict_msg)),
        None => {
            tx.execute(
                "INSERT INTO root_bindings (root_key, hop0_bytes) VALUES (?1, ?2)",
                params![root_key, hop0],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn lookup_replayed_action(
    tx: &rusqlite::Transaction<'_>,
    sk: &[u8],
    action_id: ObjectId,
    submission_bytes: &[u8],
) -> Result<Option<(ObjectId, DecisionFrameV1)>, RuntimeError> {
    let existing_action: Option<(Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT submission_bytes, auth_record FROM action_ids WHERE stream_key = ?1 AND action_id = ?2",
            params![sk, action_id.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let Some((orig_sub, orig_rec)) = existing_action else {
        return Ok(None);
    };
    if orig_sub != submission_bytes {
        return Err(RuntimeError::ActionIdReuse);
    }
    let (_, body, _) = capgate_protocol::ParsedRecord::peek_header(&orig_rec)?;
    let auth = AuthRecordBody::decode_exact(&body)?;
    let (_, dp) = decode_envelope(&auth.decision)?;
    let dec = DecisionFrameV1::decode_exact(dp)?;
    Ok(Some((auth.receipt_id, dec)))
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
        .map_err(|e| RuntimeError::State(e.to_string()))?
        .map(|v| v as u64)
        .unwrap_or(0);
    let mut state_revoked = false;
    for t in tombstones {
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
    Ok((state_seq, state_revoked))
}

#[allow(clippy::too_many_arguments)]
fn persist_action_state_rows(
    tx: &rusqlite::Transaction<'_>,
    sk: &[u8],
    sub: &ActionSubmission,
    submission_bytes: &[u8],
    auth_receipt_id: ObjectId,
    dec: &DecisionFrameV1,
    rec_bytes: &[u8],
    now: u64,
) -> Result<(), RuntimeError> {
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
    Ok(())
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
