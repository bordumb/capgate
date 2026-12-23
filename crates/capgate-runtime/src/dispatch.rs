//! Claim under current policy, record the separate execution outcome, and reconcile uncertain
//! attempts via `RecordDomain::Reconcile` (`Spec 0001 §4.D`, `Spec 0016 §3.3`, `Spec 0019 §2.C`).
use super::*;

impl<S: StateBackend> Gateway<S> {
    fn resolve_executor_name(&self, ns: u16) -> Result<CanonicalName, RuntimeError> {
        let raw = if ns == capgate_protocol::NAMESPACE_FILESYSTEM {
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
        Ok(CanonicalName::parse(&raw)?)
    }

    /// Transaction 2 (public test/driver entry point): recheck eligibility under lock before claiming.
    pub fn claim_dispatch_action_tx(
        &mut self,
        auth_receipt_id: ObjectId,
        submission_bytes: &[u8],
    ) -> Result<Option<AuthorizedInvocation>, RuntimeError> {
        self.claim_dispatch_tx(auth_receipt_id, &ParsedAction::parse(submission_bytes)?)
    }

    /// Transaction 2: recheck eligibility under lock and bind persisted bytes before claiming.
    pub(super) fn claim_dispatch_tx(
        &mut self,
        auth_receipt_id: ObjectId,
        input: &ParsedAction<'_>,
    ) -> Result<Option<AuthorizedInvocation>, RuntimeError> {
        let _ = self.check_store_and_workspace()?;
        let sub = &input.submission;
        let gw_key = Arc::clone(&self.gateway_key);
        let exec_mode = self.executor.mode();
        let clock = self.clock.clone();
        let exec_id = self.resolve_executor_name(sub.action().call().namespace_id())?;
        let res = self.store.with_write_tx(TxCommitKind::Event, |tx| {
            claim_dispatch_in_tx(
                tx,
                &gw_key,
                &clock,
                exec_mode,
                exec_id,
                auth_receipt_id,
                input,
            )
        })?;
        self.fast_observations.invalidate_write_caches();
        Ok(res)
    }

    /// Transaction 3: persist terminal execution outcome using stored `executor_id` and `started_at`.
    pub(super) fn record_exec_outcome_tx(
        &mut self,
        auth_receipt_id: ObjectId,
        outcome: ExecOutcome,
        output_bytes: Option<&[u8]>,
        effect_digest: Option<[u8; 64]>,
    ) -> Result<(), RuntimeError> {
        let gw_key = Arc::clone(&self.gateway_key);
        let clock = self.clock.clone();
        self.store.with_write_tx(TxCommitKind::Event, |tx| {
            record_exec_outcome_in_tx(
                tx,
                &gw_key,
                &clock,
                auth_receipt_id,
                outcome,
                output_bytes,
                effect_digest,
            )
        })?;
        self.fast_observations.invalidate_write_caches();
        Ok(())
    }

    /// Reconcile a terminal `Unknown` or `TimedOut` attempt under `Policy.schema >= 2` by querying
    /// [`ResourceAdapter::reconcile`] with its deterministic `idempotency_key` and appending a
    /// signed [`RecordDomain::Reconcile`] record when resolved (`Succeeded` settles locked quota;
    /// `ConfirmedNoEffect` releases locked quota; `StillUncertain` / `ProviderConflict` keep quota locked).
    pub fn reconcile_attempt(
        &mut self,
        auth_receipt_id: ObjectId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        self.check_worker_idle()?;
        let admission = self.check_store_and_workspace()?;
        if self.export_failed || admission.export_halted {
            return Err(RuntimeError::AuditHalted);
        }
        if self.checkpoint_required_for_admission || admission.explicit_checkpoint_halt {
            return Err(RuntimeError::CheckpointRequired);
        }
        let _ = self.flush_pending_observations()?;
        let target = self.load_reconcile_target(auth_receipt_id)?;
        let idk = derive_idempotency_key(&target.deployment, auth_receipt_id, target.attempt_id);
        let ns = target.call.namespace_id();
        let outcome = if ns == capgate_protocol::NAMESPACE_FILESYSTEM {
            self.executor
                .reconcile(&idk, &target.call, target.profile)?
        } else {
            let adapter = self.adapters.get(&ns).ok_or_else(|| {
                RuntimeError::Executor(format!("unregistered adapter namespace_id {ns}"))
            })?;
            adapter.reconcile(&idk, &target.call, target.profile)?
        };
        let (resolved_outcome, output_digest, effect_digest) = match &outcome {
            AdapterReconcileOutcome::Succeeded {
                output,
                effect_digest,
            } => {
                let out_dig = match output.as_deref() {
                    Some(bytes) => {
                        compute_output_digest(self.gateway_key.suite(), bytes).into_bytes()
                    }
                    None => [0u8; 64],
                };
                (ExecOutcome::Succeeded, out_dig, *effect_digest)
            }
            AdapterReconcileOutcome::ConfirmedNoEffect => (ExecOutcome::Failed, [0u8; 64], None),
            AdapterReconcileOutcome::StillUncertain | AdapterReconcileOutcome::ProviderConflict => {
                return Ok(outcome);
            }
        };
        self.commit_reconcile_tx(
            auth_receipt_id,
            resolved_outcome,
            output_digest,
            effect_digest,
        )?;
        Ok(outcome)
    }

    fn load_reconcile_target(
        &mut self,
        auth_receipt_id: ObjectId,
    ) -> Result<ReconcileTarget, RuntimeError> {
        let gw_kid = self.gateway_key.kid();
        self.store.with_write_tx(TxCommitKind::Event, |tx| {
            let ctx = tx.head_context(gw_kid, None)?;
            if ctx.epoch.policy().schema < SCHEMA_VERSION_V2 {
                return Err(RuntimeError::Conflict(
                    "reconcile_attempt requires policy schema >= 2",
                ));
            }
            let attempt = tx.load_attempt(auth_receipt_id)?;
            verify_attempt_awaiting_reconcile(&attempt)?;
            let sub = ActionSubmission::decode_exact(&attempt.submission_bytes)?;
            Ok(ReconcileTarget {
                attempt_id: attempt.attempt_id,
                deployment: ctx.epoch.policy().deployment.clone(),
                profile: ctx.epoch.policy().profile,
                call: sub.action().call().clone(),
            })
        })
    }

    fn commit_reconcile_tx(
        &mut self,
        auth_receipt_id: ObjectId,
        resolved_outcome: ExecOutcome,
        output_digest: [u8; 64],
        effect_digest: Option<[u8; 64]>,
    ) -> Result<(), RuntimeError> {
        let gw_key = Arc::clone(&self.gateway_key);
        let clock = self.clock.clone();
        self.store.with_write_tx(TxCommitKind::Event, |tx| {
            commit_reconcile_in_tx(
                tx,
                &gw_key,
                &clock,
                auth_receipt_id,
                resolved_outcome,
                output_digest,
                effect_digest,
            )
        })?;
        self.fast_observations.invalidate_write_caches();
        Ok(())
    }
}

fn claim_dispatch_in_tx(
    tx: &mut dyn StateWriteTx,
    gw_key: &Arc<dyn DomainSigner>,
    clock: &AnchoredClock,
    exec_mode: capgate_protocol::EnforcementMode,
    exec_id: CanonicalName,
    auth_receipt_id: ObjectId,
    input: &ParsedAction<'_>,
) -> Result<Option<AuthorizedInvocation>, RuntimeError> {
    let sub = &input.submission;
    let gw_kid = gw_key.kid();
    let ctx = tx.head_context(gw_kid, Some(sub.chain()))?;
    if ctx.epoch.policy().mode != exec_mode {
        return Err(RuntimeError::Conflict(
            "executor mode does not match active policy mode",
        ));
    }
    let now = sample_and_verify_head(clock, &ctx, gw_kid)?;
    let attempt = load_verified_pending_attempt(tx, auth_receipt_id, input)?;
    let eligible = check_dispatch_eligibility(tx, sub, &ctx, attempt.reserved_cost, now)?;
    let common = next_record_common_from_head(&ctx, gw_kid, now)?;
    let log_index = common.log_index;
    if !eligible {
        return cancel_ineligible_attempt(
            tx,
            gw_key,
            &ctx,
            common,
            auth_receipt_id,
            attempt.attempt_id,
            (exec_id, now),
        );
    }
    let body = build_dispatch_record(common, auth_receipt_id, attempt.attempt_id, exec_id.clone());
    let (rec_bytes, rec_hash) = sign_log_record(gw_key, RecordDomain::Dispatch, &body)?;
    tx.commit_attempt_step(AttemptTxCommit::ClaimDispatch {
        auth_receipt_id,
        executor_id: &exec_id,
        started_at: now,
        log_index,
        record_bytes: &rec_bytes,
        record_hash: rec_hash.as_bytes(),
        now,
    })?;
    let cp_cnt = ctx.non_checkpoint_since_last + 1;
    maybe_auto_checkpoint_in_tx(
        tx,
        gw_key.as_ref(),
        &ctx.epoch,
        cp_cnt,
        log_index,
        rec_hash.into_bytes(),
        now,
    )?;
    let pol = ctx.epoch.policy();
    Ok(Some(AuthorizedInvocation::new_for_epoch(
        auth_receipt_id,
        attempt.attempt_id,
        pol.deployment.clone(),
        pol.profile,
        pol.schema,
        sub.action().call().clone(),
    )))
}

fn load_verified_pending_attempt(
    tx: &dyn StateWriteTx,
    auth_receipt_id: ObjectId,
    input: &ParsedAction<'_>,
) -> Result<StoredAttempt, RuntimeError> {
    let attempt = tx.load_attempt(auth_receipt_id)?;
    if attempt.state != StoredAttemptState::Pending {
        return Err(RuntimeError::Attempt(AttemptError::NotPending));
    }
    if attempt.submission_bytes.as_slice() != input.original
        || attempt.call_bytes.as_slice() != input.submission.action().call_bytes()
    {
        return Err(RuntimeError::Attempt(AttemptError::EvidenceMismatch));
    }
    Ok(attempt)
}

fn cancel_ineligible_attempt(
    tx: &mut dyn StateWriteTx,
    gw_key: &Arc<dyn DomainSigner>,
    ctx: &TxHeadContext,
    common: RecordCommon,
    auth_receipt_id: ObjectId,
    attempt_id: ObjectId,
    exec_now: (CanonicalName, u64),
) -> Result<Option<AuthorizedInvocation>, RuntimeError> {
    let log_index = common.log_index;
    let (exec_id, now) = exec_now;
    let body = build_not_executed_record(common, auth_receipt_id, attempt_id, exec_id);
    let (rec_bytes, rec_hash) = sign_log_record(gw_key, RecordDomain::Exec, &body)?;
    tx.commit_attempt_step(AttemptTxCommit::CompleteExec {
        auth_receipt_id,
        outcome: ExecOutcome::NotExecuted,
        log_index,
        record_bytes: &rec_bytes,
        record_hash: rec_hash.as_bytes(),
        now,
    })?;
    maybe_auto_checkpoint_in_tx(
        tx,
        gw_key.as_ref(),
        &ctx.epoch,
        ctx.non_checkpoint_since_last + 1,
        log_index,
        rec_hash.into_bytes(),
        now,
    )?;
    Ok(None)
}

fn record_exec_outcome_in_tx(
    tx: &mut dyn StateWriteTx,
    gw_key: &Arc<dyn DomainSigner>,
    clock: &AnchoredClock,
    auth_receipt_id: ObjectId,
    outcome: ExecOutcome,
    output_bytes: Option<&[u8]>,
    effect_digest: Option<[u8; 64]>,
) -> Result<(), RuntimeError> {
    let gw_kid = gw_key.kid();
    let ctx = tx.head_context(gw_kid, None)?;
    let now = sample_and_verify_head(clock, &ctx, gw_kid)?;
    let attempt = tx.load_attempt(auth_receipt_id)?;
    let StoredAttemptState::Claimed {
        executor,
        started_at,
    } = attempt.state
    else {
        return Err(RuntimeError::Conflict("attempt has not been claimed"));
    };
    let (output_digest, committed_effect) = compute_exec_digests(
        gw_key.suite(),
        ctx.epoch.policy().schema,
        outcome,
        output_bytes,
        effect_digest,
    );
    let common = next_record_common_from_head(&ctx, gw_kid, now)?;
    let log_index = common.log_index;
    let body = ExecRecordBody {
        common,
        auth_receipt_id,
        attempt_id: attempt.attempt_id,
        executor_id: executor,
        started_at,
        outcome,
        output_digest,
        effect_digest: committed_effect,
    }
    .to_bytes();
    let (rec_bytes, rec_hash) = sign_log_record(gw_key, RecordDomain::Exec, &body)?;
    tx.commit_attempt_step(AttemptTxCommit::CompleteExec {
        auth_receipt_id,
        outcome,
        log_index,
        record_bytes: &rec_bytes,
        record_hash: rec_hash.as_bytes(),
        now,
    })?;
    let cp_cnt = ctx.non_checkpoint_since_last + 1;
    maybe_auto_checkpoint_in_tx(
        tx,
        gw_key.as_ref(),
        &ctx.epoch,
        cp_cnt,
        log_index,
        rec_hash.into_bytes(),
        now,
    )?;
    Ok(())
}

fn compute_exec_digests(
    signer_suite: capgate_protocol::SuiteId,
    schema: u16,
    outcome: ExecOutcome,
    output_bytes: Option<&[u8]>,
    effect_digest: Option<[u8; 64]>,
) -> ([u8; 64], Option<[u8; 64]>) {
    let out_dig = match (outcome, output_bytes) {
        (ExecOutcome::Succeeded, Some(bytes)) => {
            compute_output_digest(signer_suite, bytes).into_bytes()
        }
        _ => [0u8; 64],
    };
    let eff = if schema >= SCHEMA_VERSION_V2
        && matches!(
            outcome,
            ExecOutcome::Succeeded | ExecOutcome::PreconditionFailed
        ) {
        effect_digest
    } else {
        None
    };
    (out_dig, eff)
}

fn commit_reconcile_in_tx(
    tx: &mut dyn StateWriteTx,
    gw_key: &Arc<dyn DomainSigner>,
    clock: &AnchoredClock,
    auth_receipt_id: ObjectId,
    resolved_outcome: ExecOutcome,
    output_digest: [u8; 64],
    effect_digest: Option<[u8; 64]>,
) -> Result<(), RuntimeError> {
    let gw_kid = gw_key.kid();
    let ctx = tx.head_context(gw_kid, None)?;
    if ctx.epoch.policy().schema < SCHEMA_VERSION_V2 {
        return Err(RuntimeError::Conflict(
            "reconcile_attempt requires policy schema >= 2",
        ));
    }
    let now = sample_and_verify_head(clock, &ctx, gw_kid)?;
    let attempt = tx.load_attempt(auth_receipt_id)?;
    let executor_id = verify_attempt_awaiting_reconcile(&attempt)?;
    validate_reconcile_digests(
        gw_key.suite(),
        ctx.epoch.policy().profile,
        output_digest,
        effect_digest,
    )?;
    let common = next_record_common_from_head(&ctx, gw_kid, now)?;
    let log_index = common.log_index;
    let body = ReconcileRecordBody::new(
        common,
        auth_receipt_id,
        attempt.attempt_id,
        executor_id,
        resolved_outcome,
        output_digest,
        effect_digest,
    )?
    .to_bytes();
    let (rec_bytes, rec_hash) = sign_log_record(gw_key, RecordDomain::Reconcile, &body)?;
    tx.commit_attempt_step(AttemptTxCommit::CompleteReconcile {
        auth_receipt_id,
        resolved_outcome,
        log_index,
        record_bytes: &rec_bytes,
        record_hash: rec_hash.as_bytes(),
        now,
    })?;
    maybe_auto_checkpoint_in_tx(
        tx,
        gw_key.as_ref(),
        &ctx.epoch,
        ctx.non_checkpoint_since_last + 1,
        log_index,
        rec_hash.into_bytes(),
        now,
    )?;
    Ok(())
}

fn validate_reconcile_digests(
    signer_suite: capgate_protocol::SuiteId,
    profile: capgate_protocol::ProfileId,
    output_digest: [u8; 64],
    effect_digest: Option<[u8; 64]>,
) -> Result<(), RuntimeError> {
    if CanonicalDigest64::from_slot(signer_suite.hash_alg(), output_digest).is_none() {
        return Err(RuntimeError::Protocol(ProtocolError::InvalidPadding));
    }
    if let Some(eff) = effect_digest
        && CanonicalDigest64::from_slot(profile.commitment_suite().hash_alg(), eff).is_none()
    {
        return Err(RuntimeError::Protocol(ProtocolError::InvalidPadding));
    }
    Ok(())
}

struct ReconcileTarget {
    attempt_id: ObjectId,
    deployment: Deployment,
    profile: capgate_protocol::ProfileId,
    call: capgate_protocol::TypedToolCall,
}

fn verify_attempt_awaiting_reconcile(
    attempt: &StoredAttempt,
) -> Result<CanonicalName, RuntimeError> {
    match &attempt.state {
        StoredAttemptState::Terminal {
            executor: Some(exec),
            outcome: ExecOutcome::Unknown | ExecOutcome::TimedOut,
            reconciled: false,
            ..
        } => Ok(exec.clone()),
        StoredAttemptState::Terminal {
            reconciled: true, ..
        } => Err(RuntimeError::Conflict(
            "attempt has already been reconciled",
        )),
        _ => Err(RuntimeError::Conflict(
            "reconcile_attempt requires a terminal Unknown or TimedOut attempt",
        )),
    }
}

fn check_dispatch_eligibility(
    tx: &dyn StateWriteTx,
    sub: &ActionSubmission,
    ctx: &TxHeadContext,
    reserved_cost: [u64; capgate_protocol::MAX_QUOTA_SLOTS],
    now: u64,
) -> Result<bool, RuntimeError> {
    let Ok(verified) = verify_action_submission(sub, &ctx.epoch, now) else {
        return Ok(false);
    };
    if !dispatch_keys_still_trusted(sub, &verified, ctx, now) {
        return Ok(false);
    }
    let (revoked, used) = tx.check_dispatch_state(&verified, reserved_cost)?;
    if revoked {
        return Ok(false);
    }
    let prev_seq = sub.action().seq() - 1;
    if verified.requires_v2_eval() {
        let check_env = verified.build_eval_envelope_v2(prev_seq, false, reserved_cost, used)?;
        let (_, rp) = decode_envelope(&check_env)?;
        let req = capgate_protocol::EvaluateActionRequestV2::decode_exact(rp)?;
        return Ok(capgate_protocol::evaluate_action_v2(&req).decision == DecisionKind::Allow);
    }
    let check_env = verified.build_eval_envelope(prev_seq, false)?;
    let (_, rp) = decode_envelope(&check_env)?;
    let req = capgate_protocol::EvaluateActionRequestV1::decode_exact(rp)?;
    Ok(capgate_protocol::evaluate_action(&req).decision == DecisionKind::Allow)
}

fn dispatch_keys_still_trusted(
    sub: &ActionSubmission,
    verified: &VerifiedAction,
    ctx: &TxHeadContext,
    now: u64,
) -> bool {
    let root_ok = ctx
        .epoch
        .lookup_key(&verified.chain().root_kid, TrustRole::Root, now)
        .is_ok_and(|re| {
            capgate_crypto::expand_key_kids(&re.key)
                .iter()
                .all(|rkid| ensure_not_retroactively_revoked(&ctx.trust.revoked, rkid, now).is_ok())
        });
    let dep_roots_ok = verified.chain().dependency_tombstones().iter().all(|dtk| {
        ctx.epoch
            .lookup_key(&dtk.root_kid, TrustRole::Root, now)
            .is_ok_and(|re| {
                capgate_crypto::expand_key_kids(&re.key).iter().all(|rkid| {
                    ensure_not_retroactively_revoked(&ctx.trust.revoked, rkid, now).is_ok()
                })
            })
    });
    let expanded_hop_kids: Vec<[u8; 32]> = sub
        .chain()
        .hops()
        .iter()
        .flat_map(|h| capgate_crypto::expand_key_kids(&h.body().child))
        .collect();
    root_ok
        && dep_roots_ok
        && ensure_delegated_kids_valid(
            &ctx.trust.revoked,
            &ctx.trust.trusted,
            &expanded_hop_kids,
            now,
        )
        .is_ok()
        && ensure_delegated_components_valid(&ctx.component_owners, sub.chain().hops()).is_ok()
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
