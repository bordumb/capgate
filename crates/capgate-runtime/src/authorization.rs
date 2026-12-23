//! Action admission, signed authorization and pending attempt creation.
use super::*;
use capgate_crypto::ValidatedEpoch;
use std::collections::BTreeMap;

/// Phase 2 external adapter execution handle returned after Phase 1 commits
/// `Authorization` + `DispatchClaimed` and quota reservation (`Spec 0035 §3.3`).
pub(crate) struct DeferredAction {
    pub auth_receipt_id: ObjectId,
    pub decision: DecisionFrameV1,
    invocation: AuthorizedInvocation,
    adapter: Arc<dyn ResourceAdapter>,
    lock_lease: Option<Arc<crate::state::DbInodeLock>>,
}

/// Result of Phase 2 execution before Phase 3 commits the terminal `Exec` record.
pub(crate) struct DeferredExecResult {
    pub auth_receipt_id: ObjectId,
    pub decision: DecisionFrameV1,
    pub outcome: ExecOutcome,
    pub output: Option<Vec<u8>>,
    pub effect_digest: Option<[u8; 64]>,
    pub timed_out_worker: Option<std::thread::JoinHandle<()>>,
}

impl DeferredAction {
    /// Execute the claimed external adapter call **outside** the serialized gateway mutex.
    pub fn execute(self) -> DeferredExecResult {
        let exec_result = self.invocation.execute_adapter_with_timeout_leased(
            self.adapter,
            DEFAULT_EXEC_TIMEOUT,
            self.lock_lease,
        );
        let (outcome, output, effect_digest, timed_out_worker) = match exec_result {
            Ok(AdapterExecOutcome::Succeeded {
                output,
                effect_digest,
            }) => (ExecOutcome::Succeeded, Some(output), effect_digest, None),
            Ok(AdapterExecOutcome::PreconditionFailed {
                observed_effect_digest,
            }) => (
                ExecOutcome::PreconditionFailed,
                None,
                observed_effect_digest,
                None,
            ),
            Ok(AdapterExecOutcome::ConfirmedNoEffect(_)) => (ExecOutcome::Failed, None, None, None),
            Ok(AdapterExecOutcome::Uncertain(_)) | Err(ExecutionTimeoutError::Failed(_)) => {
                (ExecOutcome::Unknown, None, None, None)
            }
            Err(ExecutionTimeoutError::TimedOut(handle)) => {
                (ExecOutcome::Unknown, None, None, Some(handle))
            }
        };
        DeferredExecResult {
            auth_receipt_id: self.auth_receipt_id,
            decision: self.decision,
            outcome,
            output,
            effect_digest,
            timed_out_worker,
        }
    }
}

/// Phase 1 outcome for a principal-bound action submitted over [`crate::GatewayServer`].
pub(crate) enum PreparedAction {
    Immediate(ActionResult),
    Deferred(Box<DeferredAction>),
}

impl<S: StateBackend> Gateway<S> {
    /// Phase 1 of three-phase non-blocking action execution (`Spec 0035 §3.3`):
    /// validates `peer_kid`, runs `Authorization` + `DispatchClaimed`, and either completes
    /// fast local filesystem/denied/replayed requests inline or returns [`PreparedAction::Deferred`]
    /// so external adapters run outside the gateway mutex.
    pub(crate) fn prepare_action_as(
        &mut self,
        peer_kid: &[u8; 32],
        submission_bytes: &[u8],
    ) -> Result<PreparedAction, RuntimeError> {
        let sub = ParsedAction::parse(submission_bytes)?;
        if sub.submission.action().leaf_kid() != peer_kid {
            return Err(RuntimeError::WrongPrincipal);
        }
        self.ensure_admitting_and_catchup()?;
        let (auth_receipt_id, decision, replayed) = self.authorize_parsed_action_tx(&sub)?;
        if replayed || decision.decision != DecisionKind::Allow {
            return self.finish_non_executing_action(auth_receipt_id, decision, replayed);
        }
        self.claim_and_prepare_action(auth_receipt_id, decision, &sub)
    }

    fn finish_non_executing_action(
        &self,
        auth_receipt_id: ObjectId,
        decision: DecisionFrameV1,
        replayed: bool,
    ) -> Result<PreparedAction, RuntimeError> {
        if replayed
            && decision.decision == DecisionKind::Allow
            && self.inflight_attempts.contains(&auth_receipt_id)
        {
            return Err(RuntimeError::Conflict(
                "authorized action is already executing in flight",
            ));
        }
        let outcome = if replayed && decision.decision == DecisionKind::Allow {
            Some(self.store.terminal_outcome(auth_receipt_id)?)
        } else {
            None
        };
        Ok(PreparedAction::Immediate(ActionResult {
            auth_receipt_id,
            decision,
            replayed,
            outcome,
            output: None,
        }))
    }

    fn claim_and_prepare_action(
        &mut self,
        auth_receipt_id: ObjectId,
        decision: DecisionFrameV1,
        sub: &ParsedAction,
    ) -> Result<PreparedAction, RuntimeError> {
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
        let Some(invocation) = self
            .claim_dispatch_tx(auth_receipt_id, sub)
            .map_err(&uncertain)?
        else {
            return Ok(PreparedAction::Immediate(ActionResult {
                auth_receipt_id,
                decision,
                replayed: false,
                outcome: Some(ExecOutcome::NotExecuted),
                output: None,
            }));
        };
        let ns = invocation.namespace_id();
        if ns == capgate_protocol::NAMESPACE_FILESYSTEM {
            let (outcome, output, effect_digest) = self.run_claimed_invocation(invocation);
            self.record_exec_outcome_tx(auth_receipt_id, outcome, output.as_deref(), effect_digest)
                .map_err(uncertain)?;
            return Ok(PreparedAction::Immediate(ActionResult {
                auth_receipt_id,
                decision,
                replayed: false,
                outcome: Some(outcome),
                output,
            }));
        }
        let adapter = self.adapters.get(&ns).map(Arc::clone).ok_or_else(|| {
            uncertain(RuntimeError::Executor(format!(
                "unregistered adapter namespace_id {ns}"
            )))
        })?;
        self.inflight_attempts.insert(auth_receipt_id);
        Ok(PreparedAction::Deferred(Box::new(DeferredAction {
            auth_receipt_id,
            decision,
            invocation,
            adapter,
            lock_lease: self.store.lock_lease(),
        })))
    }

    /// Phase 3 of three-phase non-blocking action execution (`Spec 0035 §3.3`):
    /// commits the terminal `Exec` record and clears the in-flight marker.
    pub(crate) fn complete_deferred_action(
        &mut self,
        res: DeferredExecResult,
    ) -> Result<ActionResult, RuntimeError> {
        self.inflight_attempts.remove(&res.auth_receipt_id);
        if let Some(handle) = res.timed_out_worker {
            self.inflight_worker = Some(handle);
        }
        let uncertain = |source| RuntimeError::ExecutionUncertain {
            receipt: Box::new(ActionResult {
                auth_receipt_id: res.auth_receipt_id,
                decision: res.decision.clone(),
                replayed: false,
                outcome: None,
                output: None,
            }),
            source: Box::new(source),
        };
        self.record_exec_outcome_tx(
            res.auth_receipt_id,
            res.outcome,
            res.output.as_deref(),
            res.effect_digest,
        )
        .map_err(uncertain)?;
        Ok(ActionResult {
            auth_receipt_id: res.auth_receipt_id,
            decision: res.decision,
            replayed: false,
            outcome: Some(res.outcome),
            output: res.output,
        })
    }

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
        let Some(invocation) = self
            .claim_dispatch_tx(auth_receipt_id, sub)
            .map_err(&uncertain)?
        else {
            return Ok(ActionResult {
                auth_receipt_id,
                decision,
                replayed: false,
                outcome: Some(ExecOutcome::NotExecuted),
                output: None,
            });
        };

        let (outcome, output, effect_digest) = self.run_claimed_invocation(invocation);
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

    fn run_claimed_invocation(
        &mut self,
        invocation: AuthorizedInvocation,
    ) -> (ExecOutcome, Option<Vec<u8>>, Option<[u8; 64]>) {
        let exec_result = invocation.execute_v2_with_timeout_leased(
            &self.executor,
            &self.adapters,
            DEFAULT_EXEC_TIMEOUT,
            self.store.lock_lease(),
        );
        match exec_result {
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
            Ok(AdapterExecOutcome::ConfirmedNoEffect(_)) => (ExecOutcome::Failed, None, None),
            Ok(AdapterExecOutcome::Uncertain(_)) | Err(ExecutionTimeoutError::Failed(_)) => {
                (ExecOutcome::Unknown, None, None)
            }
            Err(ExecutionTimeoutError::TimedOut(handle)) => {
                self.inflight_worker = Some(handle);
                (ExecOutcome::Unknown, None, None)
            }
        }
    }

    /// Authorize an action solely from raw `submission_bytes` inside one serialized write txn.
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
        // Causal ordering (Spec 0038 §3.4): save any pending fast observations before any
        // denial, write, external adapter call, or outbound connection is committed.
        let _ = self.flush_pending_observations()?;
        let gw_key = Arc::clone(&self.gateway_key);
        let exec_mode = self.executor.mode();
        let clock = self.clock.clone();
        let backend = self.backend.clone();
        let adapters = &self.adapters;
        let inflight_worker = &mut self.inflight_worker;

        let res = self.store.with_write_tx(TxCommitKind::Event, |tx| {
            let mut env = ActionAuthEnv {
                gw_key: &gw_key,
                clock: &clock,
                exec_mode,
                backend,
                adapters,
                inflight_worker,
            };
            authorize_action_in_tx(tx, &mut env, input)
        })?;
        if res.1.decision == DecisionKind::Allow && !res.2 {
            let chain = input.submission.chain();
            let act = input.submission.action();
            if let Some(hop0) = chain.hops().first() {
                let sk = capgate_crypto::StreamKey {
                    deployment_bytes: act.deployment().to_bytes(),
                    root_kid: hop0.body().parent_kid,
                    chain_id: hop0.body().chain_id,
                    terminal_hop_digest: capgate_crypto::terminal_hop_digest(chain),
                    leaf_kid: *act.leaf_kid(),
                };
                self.fast_observations
                    .advance_stream_seq(&sk, res.1.next_seq + 1);
            }
        }
        self.fast_observations.invalidate_write_caches();
        self.fast_observations.cached_clock_hwm = None;
        Ok(res)
    }
}

struct ActionAuthEnv<'a> {
    gw_key: &'a Arc<dyn DomainSigner>,
    clock: &'a AnchoredClock,
    exec_mode: capgate_protocol::EnforcementMode,
    backend: EvaluatorBackend,
    adapters: &'a BTreeMap<u16, Arc<dyn ResourceAdapter>>,
    inflight_worker: &'a mut Option<std::thread::JoinHandle<()>>,
}

fn authorize_action_in_tx(
    tx: &mut dyn StateWriteTx,
    env: &mut ActionAuthEnv<'_>,
    input: &ParsedAction<'_>,
) -> Result<(ObjectId, DecisionFrameV1, bool), RuntimeError> {
    let sub = &input.submission;
    let gw_kid = env.gw_key.kid();
    let ctx = tx.head_context(gw_kid, Some(sub.chain()))?;
    if ctx.epoch.policy().mode != env.exec_mode {
        return Err(RuntimeError::Conflict(
            "executor mode does not match active policy mode",
        ));
    }
    let now = sample_and_verify_head(env.clock, &ctx, gw_kid)?;
    let verified =
        verify_action_against_snapshot(sub, &ctx.epoch, &ctx.trust, &ctx.component_owners, now)?;
    match tx.prepare_action(&ctx.epoch.policy().deployment, &verified, input.original)? {
        ActionTxPrep::Replayed {
            receipt_id,
            decision,
        } => Ok((receipt_id, decision, true)),
        ActionTxPrep::Fresh {
            state_seq,
            state_revoked,
            hop_quota_used,
        } => evaluate_and_commit_fresh_action(
            tx,
            env,
            &ctx,
            &verified,
            input.original,
            (state_seq, state_revoked, hop_quota_used),
            now,
        ),
    }
}

fn evaluate_and_commit_fresh_action(
    tx: &mut dyn StateWriteTx,
    env: &mut ActionAuthEnv<'_>,
    ctx: &TxHeadContext,
    verified: &VerifiedAction,
    submission_bytes: &[u8],
    state: (
        u64,
        bool,
        [[u64; capgate_protocol::MAX_QUOTA_SLOTS]; capgate_protocol::MAX_HOPS],
    ),
    now: u64,
) -> Result<(ObjectId, DecisionFrameV1, bool), RuntimeError> {
    let (req_cost, eval_req) =
        build_action_eval_request(env.adapters, verified, state.0, state.1, state.2)?;
    let common = next_record_common_from_head(ctx, env.gw_key.kid(), now)?;
    let log_index = common.log_index;
    let auth_receipt_id = random_object_id()?;
    let job = AuthJob {
        backend: env.backend.clone(),
        signer: Arc::clone(env.gw_key),
        common,
        receipt_id: auth_receipt_id,
        request_kind: RequestKind::Action,
        evidence: submission_bytes.to_vec(),
        eval_request: eval_req,
    };
    let (dec, rec_bytes, rec_hash) = run_auth_job(
        env.inflight_worker,
        Instant::now(),
        DEFAULT_AUTH_SIGN_DEADLINE,
        move || job.run(),
    )?;
    tx.commit_action(ActionTxCommit {
        verified,
        submission_bytes,
        auth_receipt_id,
        decision: &dec,
        req_cost,
        log_index,
        record_bytes: &rec_bytes,
        record_hash: rec_hash.as_bytes(),
        now,
    })?;
    maybe_auto_checkpoint_in_tx(
        tx,
        env.gw_key.as_ref(),
        &ctx.epoch,
        ctx.non_checkpoint_since_last + 1,
        log_index,
        rec_hash.into_bytes(),
        now,
    )?;
    Ok((auth_receipt_id, dec, false))
}

fn build_action_eval_request(
    adapters: &BTreeMap<u16, Arc<dyn ResourceAdapter>>,
    verified: &VerifiedAction,
    state_seq: u64,
    state_revoked: bool,
    hop_quota_used: [[u64; capgate_protocol::MAX_QUOTA_SLOTS]; capgate_protocol::MAX_HOPS],
) -> Result<([u64; capgate_protocol::MAX_QUOTA_SLOTS], Vec<u8>), RuntimeError> {
    let call = verified.submission().action().call();
    let ns = call.namespace_id();
    if verified.requires_v2_eval() {
        let cost = if ns == capgate_protocol::NAMESPACE_FILESYSTEM {
            capgate_protocol::derive_filesystem_cost(call)
        } else {
            let adapter = adapters.get(&ns).ok_or_else(|| {
                RuntimeError::Executor(format!("unregistered adapter namespace_id {ns}"))
            })?;
            adapter.derive_cost(call)?
        };
        let env =
            verified.build_eval_envelope_v2(state_seq, state_revoked, cost, hop_quota_used)?;
        Ok((cost, env))
    } else {
        if ns != capgate_protocol::NAMESPACE_FILESYSTEM {
            return Err(RuntimeError::Executor(format!(
                "unregistered adapter namespace_id {ns}"
            )));
        }
        Ok((
            [0u64; capgate_protocol::MAX_QUOTA_SLOTS],
            verified.build_eval_envelope(state_seq, state_revoked)?,
        ))
    }
}

fn verify_action_against_snapshot(
    sub: &ActionSubmission,
    epoch: &ValidatedEpoch,
    trust_state: &TrustSnapshot,
    comp_owners: &BTreeMap<Vec<u8>, [u8; 32]>,
    now: u64,
) -> Result<VerifiedAction, RuntimeError> {
    let verified = verify_action_submission(sub, epoch, now)?;
    let root_entry = epoch.lookup_key(&verified.chain().root_kid, TrustRole::Root, now)?;
    for rkid in capgate_crypto::expand_key_kids(&root_entry.key) {
        ensure_not_retroactively_revoked(&trust_state.revoked, &rkid, now)?;
    }
    for dep_tk in verified.chain().dependency_tombstones() {
        let dep_root = epoch.lookup_key(&dep_tk.root_kid, TrustRole::Root, now)?;
        for rkid in capgate_crypto::expand_key_kids(&dep_root.key) {
            ensure_not_retroactively_revoked(&trust_state.revoked, &rkid, now)?;
        }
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
