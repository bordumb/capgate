//! Issuer binding and durable grant revocation.
use super::*;

impl<S: StateBackend> Gateway<S> {
    /// Principal-bound revocation submission (§4.A.4:119, Spec 0018): requires the authenticated
    /// channel peer `peer_kid` to equal `Order.issuer_kid` (or to be an authenticated member key
    /// inside a `ThresholdV1` quorum issuer) BEFORE checking `order_ids` for exact retry lookup.
    pub fn submit_revoke_as(
        &mut self,
        peer_kid: &[u8; 32],
        revoke_bytes: &[u8],
    ) -> Result<ActionResult, RuntimeError> {
        let sub = ParsedRevoke::parse(revoke_bytes)?;
        if !self.peer_matches_revoke_issuer(peer_kid, &sub.submission)? {
            return Err(RuntimeError::WrongPrincipal);
        }
        self.ensure_admitting_and_catchup()?;
        self.submit_parsed_revoke(&sub)
    }

    fn peer_matches_revoke_issuer(
        &self,
        peer_kid: &[u8; 32],
        sub: &RevokeSubmission,
    ) -> Result<bool, RuntimeError> {
        let issuer_kid = &sub.order().issuer_kid;
        if issuer_kid == peer_kid {
            return Ok(true);
        }
        let hops = sub.target_chain().hops();
        let idx = sub.order().index as usize;
        let epoch = self.store.current_epoch()?;
        let candidate_key = if issuer_kid == &hops[0].body().parent_kid {
            epoch
                .entries()
                .iter()
                .find(|e| {
                    e.role == TrustRole::Root && &capgate_crypto::key_id(&e.key) == issuer_kid
                })
                .map(|e| &e.key)
        } else if idx > 0
            && idx < hops.len()
            && issuer_kid == &hops[idx].body().parent_kid
            && &capgate_crypto::key_id(&hops[idx - 1].body().child) == issuer_kid
        {
            Some(&hops[idx - 1].body().child)
        } else {
            None
        };
        if let Some(key) = candidate_key
            && key.suite == capgate_protocol::SuiteId::ThresholdV1
        {
            let tp = capgate_crypto::decode_canonical_threshold_key(key)?;
            return Ok(tp
                .members()
                .iter()
                .any(|m| &capgate_crypto::key_id(m) == peer_kid));
        }
        Ok(false)
    }

    /// Submit a signed `RevokeSubmission` in a single serialized write transaction.
    pub fn submit_revoke(&mut self, revoke_bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        self.ensure_admitting_and_catchup()?;
        self.submit_parsed_revoke(&ParsedRevoke::parse(revoke_bytes)?)
    }

    /// Execute a revocation write transaction concurrently with an in-flight `authorize_action_tx`
    /// (`Tx1`) before `claim_dispatch_action_tx` (`Tx2`) runs.
    pub fn authorize_revoke_tx(
        &mut self,
        revoke_bytes: &[u8],
    ) -> Result<ActionResult, RuntimeError> {
        let _ = self.check_store_and_workspace()?;
        self.submit_parsed_revoke(&ParsedRevoke::parse(revoke_bytes)?)
    }

    fn submit_parsed_revoke(
        &mut self,
        input: &ParsedRevoke<'_>,
    ) -> Result<ActionResult, RuntimeError> {
        let gw_key = Arc::clone(&self.gateway_key);
        let clock = self.clock.clone();
        let backend = self.backend.clone();
        // Verify authentication, trust cutoffs, and replay BEFORE stopping any fast streams or
        // stealing unsaved entries (`Spec 0038 §3.4` + anti-DoS).
        if let Some(ctx) = self
            .store
            .read_head_context(gw_key.kid(), Some(input.submission.target_chain()))?
        {
            let now = sample_and_verify_head(&clock, &ctx, gw_key.kid())?;
            if let Some(replayed) = self.store.lookup_replayed_revoke(
                &ctx.epoch.policy().deployment,
                &input.submission,
                input.original,
            )? {
                return Ok(replayed);
            }
            let _ = verify_revoke_against_snapshot(&input.submission, &ctx, now)?;
        }
        let prepared = self.stop_and_prepare_fast_batches_for_revoke(input)?;
        let inflight_worker = &mut self.inflight_worker;

        let tx_res = self.store.with_write_tx(TxCommitKind::Event, |tx| {
            for item in &prepared.to_commit {
                for signed in &item.batches {
                    let ctx = tx.head_context(gw_key.kid(), Some(&item.handle.chain))?;
                    let now = sample_and_verify_head(&clock, &ctx, gw_key.kid())?;
                    let _ = crate::observations::session::commit_presigned_batch_in_tx(
                        tx,
                        gw_key.as_ref(),
                        &ctx,
                        &item.handle,
                        signed,
                        now,
                    )?;
                }
            }
            submit_revoke_in_tx(tx, &gw_key, &clock, backend, inflight_worker, input)
        });
        let res = match tx_res {
            Ok(res) => res,
            Err(err) => {
                // Never leave a live stream running with stolen entries and an advanced next_seq;
                // halt affected streams and preserve their pending journals on disk for recovery.
                for item in &prepared.to_commit {
                    item.handle.mark_halted(err.to_string());
                }
                self.fast_observations.invalidate_write_caches();
                return Err(err);
            }
        };
        self.finalize_fast_batches_after_revoke(prepared);
        self.fast_observations.invalidate_write_caches();
        Ok(res)
    }

    fn stop_and_prepare_fast_batches_for_revoke(
        &mut self,
        input: &ParsedRevoke<'_>,
    ) -> Result<PreparedRevokeBatches, RuntimeError> {
        let epoch = self.store.current_epoch()?;
        let target_tk = revoke_target_tombstone(&epoch.policy().deployment, &input.submission);
        #[cfg(test)]
        let skip_stop = self
            .fast_observations
            .fault_knobs
            .skip_in_memory_revoke_stop;
        #[cfg(not(test))]
        let skip_stop = false;
        if !skip_stop && let Some(ref tk) = target_tk {
            let _ = self.fast_observations.stop_matching_tombstone(tk);
        }
        let mut to_commit = Vec::new();
        let gw_suite = self.gateway_key.suite();
        #[cfg(test)]
        let fail_sign = self.fast_observations.fault_knobs.fail_leaf_batch_signing;
        for handle in self.fast_observations.all_handles() {
            let is_target = target_tk
                .as_ref()
                .is_some_and(|tk| handle.matches_tombstone(tk));
            if let Some(item) = prepare_single_stream_for_revoke(
                &epoch,
                gw_suite,
                handle,
                is_target,
                #[cfg(test)]
                fail_sign,
            ) {
                to_commit.push(item);
            }
        }
        Ok(PreparedRevokeBatches { to_commit })
    }

    fn finalize_fast_batches_after_revoke(&self, prepared: PreparedRevokeBatches) {
        for item in prepared.to_commit {
            for p in item.journals {
                let _ = std::fs::remove_file(p);
            }
            if item.close_stream {
                item.handle.mark_closed_and_stop_worker();
            } else {
                item.handle.cvar.notify_all();
            }
        }
    }
}

struct RevokeStreamCommit {
    handle: Arc<crate::observations::session::FastStreamHandle>,
    batches: Vec<crate::observations::session::PreSignedBatch>,
    journals: Vec<std::path::PathBuf>,
    close_stream: bool,
}

struct PreparedRevokeBatches {
    to_commit: Vec<RevokeStreamCommit>,
}

fn prepare_single_stream_for_revoke(
    epoch: &capgate_crypto::ValidatedEpoch,
    gw_suite: capgate_protocol::SuiteId,
    handle: Arc<crate::observations::session::FastStreamHandle>,
    is_target: bool,
    #[cfg(test)] fail_sign: bool,
) -> Option<RevokeStreamCommit> {
    let (entries, journals, first_seq) = handle.steal_all_unsaved();
    if entries.is_empty() && (!is_target || handle.is_halted()) {
        return None;
    }
    let chunks = crate::observations::session::split_fast_chunks(&handle.chain, &entries, gw_suite);
    let total = chunks.len();
    let mut seq_cursor = first_seq;
    let mut batches = Vec::with_capacity(total);
    for (i, chunk) in chunks.into_iter().enumerate() {
        let flags = if is_target && i + 1 == total {
            capgate_protocol::OBSERVATION_FLAG_CLOSED
        } else {
            0
        };
        let chunk_len = chunk.len() as u64;
        match crate::observations::session::pre_sign_batch(
            epoch,
            &handle,
            chunk.to_vec(),
            seq_cursor,
            flags,
            #[cfg(test)]
            fail_sign,
        ) {
            Ok(signed) => {
                batches.push(signed);
                seq_cursor += chunk_len;
            }
            Err(e) => {
                handle.mark_halted(e.to_string());
                return None;
            }
        }
    }
    Some(RevokeStreamCommit {
        handle,
        batches,
        journals,
        close_stream: is_target,
    })
}

fn revoke_target_tombstone(
    dep: &Deployment,
    sub: &RevokeSubmission,
) -> Option<capgate_crypto::TombstoneKey> {
    let hops = sub.target_chain().hops();
    let hop0 = hops.first()?;
    let target = hops.get(sub.order().index as usize)?;
    Some(capgate_crypto::TombstoneKey::from_hop(
        dep,
        hop0.body().parent_kid,
        target.body(),
    ))
}

fn submit_revoke_in_tx(
    tx: &mut dyn StateWriteTx,
    gw_key: &Arc<dyn DomainSigner>,
    clock: &AnchoredClock,
    backend: EvaluatorBackend,
    inflight_worker: &mut Option<std::thread::JoinHandle<()>>,
    input: &ParsedRevoke<'_>,
) -> Result<ActionResult, RuntimeError> {
    let sub = &input.submission;
    let revoke_bytes = input.original;
    let gw_kid = gw_key.kid();
    let ctx = tx.head_context(gw_kid, Some(sub.target_chain()))?;
    let now = sample_and_verify_head(clock, &ctx, gw_kid)?;
    let dep = &ctx.epoch.policy().deployment;
    if let RevokePrep::Replayed(Some(replayed)) = tx.prepare_revoke(RevokeStage::CheckReplay {
        deployment: dep,
        sub,
        revoke_bytes,
    })? {
        return Ok(replayed);
    }
    let verified = verify_revoke_against_snapshot(sub, &ctx, now)?;
    let RevokePrep::TargetAlreadyRevoked(already_rev) =
        tx.prepare_revoke(RevokeStage::BindAndCheck {
            deployment: dep,
            verified: &verified,
            hop0_bytes: sub.target_chain().hops()[0].raw_signed(),
            now,
        })?
    else {
        return Err(RuntimeError::State("unexpected RevokePrep variant".into()));
    };
    commit_fresh_revoke(
        tx,
        gw_key,
        backend,
        inflight_worker,
        (&ctx, &verified, revoke_bytes),
        (already_rev, now),
    )
}

fn commit_fresh_revoke(
    tx: &mut dyn StateWriteTx,
    gw_key: &Arc<dyn DomainSigner>,
    backend: EvaluatorBackend,
    inflight_worker: &mut Option<std::thread::JoinHandle<()>>,
    target: (&TxHeadContext, &capgate_crypto::VerifiedRevocation, &[u8]),
    state: (bool, u64),
) -> Result<ActionResult, RuntimeError> {
    let (ctx, verified, revoke_bytes) = target;
    let (already_rev, now) = state;
    let common = next_record_common_from_head(ctx, gw_key.kid(), now)?;
    let log_index = common.log_index;
    let auth_receipt_id = random_object_id()?;
    let job = AuthJob {
        backend,
        signer: Arc::clone(gw_key),
        common,
        receipt_id: auth_receipt_id,
        request_kind: RequestKind::Revoke,
        evidence: revoke_bytes.to_vec(),
        eval_request: verified.build_eval_envelope(already_rev)?,
    };
    let (dec, rec_bytes, rec_hash) = run_auth_job(
        inflight_worker,
        Instant::now(),
        DEFAULT_AUTH_SIGN_DEADLINE,
        move || job.run(),
    )?;
    tx.commit_revoke(crate::adapter::RevokeTxCommit {
        deployment: &ctx.epoch.policy().deployment,
        verified,
        revoke_bytes,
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
    Ok(ActionResult {
        auth_receipt_id,
        decision: dec,
        replayed: false,
        outcome: None,
        output: None,
    })
}

fn verify_revoke_against_snapshot(
    sub: &RevokeSubmission,
    ctx: &TxHeadContext,
    now: u64,
) -> Result<capgate_crypto::VerifiedRevocation, RuntimeError> {
    let verified = verify_revoke_submission(sub, &ctx.epoch, now)?;
    ensure_delegated_components_valid(&ctx.component_owners, sub.target_chain().hops())?;
    for hop in sub.target_chain().hops() {
        for ekid in capgate_crypto::expand_key_kids(&hop.body().child) {
            if ctx.trust.trusted.contains(&ekid) {
                return Err(RuntimeError::Crypto(
                    capgate_crypto::CryptoError::InvalidDelegation(
                        "revocation target-chain key collides with historically trusted root or receipt key",
                    ),
                ));
            }
        }
    }
    let root_entry = ctx
        .epoch
        .lookup_key(verified.root_kid(), TrustRole::Root, now)?;
    for rkid in capgate_crypto::expand_key_kids(&root_entry.key) {
        ensure_not_retroactively_revoked(&ctx.trust.revoked, &rkid, now)?;
    }
    if !verified.signed_by_root() {
        ensure_delegated_kids_valid(
            &ctx.trust.revoked,
            &ctx.trust.trusted,
            &[sub.order().issuer_kid],
            now,
        )?;
        let target_idx = sub.order().index as usize;
        let prefix_hops = &sub.target_chain().hops()[..target_idx];
        let prefix_kids: Vec<[u8; 32]> = prefix_hops
            .iter()
            .flat_map(|h| capgate_crypto::expand_key_kids(&h.body().child))
            .collect();
        ensure_delegated_kids_valid(&ctx.trust.revoked, &ctx.trust.trusted, &prefix_kids, now)?;
        check_revoke_prefix_dep_cutoffs(prefix_hops, &ctx.epoch, &ctx.trust.revoked, now)?;
    }
    Ok(verified)
}

fn check_revoke_prefix_dep_cutoffs(
    prefix_hops: &[capgate_protocol::ParsedSignedHop],
    epoch: &capgate_crypto::ValidatedEpoch,
    revoked_cutoffs: &std::collections::BTreeMap<[u8; 32], u64>,
    now: u64,
) -> Result<(), RuntimeError> {
    for hop in prefix_hops {
        for dep in hop.dependencies() {
            let dep_root = epoch.lookup_key(dep.root_kid(), TrustRole::Root, now)?;
            for rkid in capgate_crypto::expand_key_kids(&dep_root.key) {
                ensure_not_retroactively_revoked(revoked_cutoffs, &rkid, now)?;
            }
        }
    }
    Ok(())
}

struct ParsedRevoke<'a> {
    original: &'a [u8],
    submission: RevokeSubmission,
}

impl<'a> ParsedRevoke<'a> {
    fn parse(original: &'a [u8]) -> Result<Self, RuntimeError> {
        Ok(Self {
            original,
            submission: RevokeSubmission::decode_exact(original)?,
        })
    }
}
