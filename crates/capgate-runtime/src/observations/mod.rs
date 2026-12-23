//! Strict and batched schema 3 observation admission, execution, signing, and durable commits
//! (`Spec 0038 §3.3–§3.4, §5`).
//!
//! Strictly crate-internal (`pub(crate)`): reachable ONLY through [`crate::InProcessPort`] for
//! embedded sessions, never through Unix socket listeners.

pub mod pending_journal;
pub(crate) mod pending_recovery;
pub(crate) mod session;

pub use pending_journal::pending_observations_dir;

/// Summary returned by [`Gateway::recover_pending_observations`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PendingRecoveryReport {
    pub recovered_batches: u64,
    pub recovered_entries: u64,
    pub closed_empty_sessions: u64,
    pub skipped_duplicate_entries: u64,
    pub mismatched_journals: Vec<std::path::PathBuf>,
}

use super::*;
use capgate_crypto::{
    StreamKey, ValidatedEpoch, VerifiedChain, compute_observation_part_digest, random_nonce_32,
    sign_observation_batch, sign_observations_record, verify_chain,
};
use capgate_protocol::{
    ActionRequestFields, ActionRequestV2Fields, BackendId, CanonicalDigest64, DelegationChain,
    EvaluateActionRequestV1, EvaluateActionRequestV2, FILESYSTEM_OBSERVABLE_MASK, MAX_HOP_EXCLUDES,
    MAX_HOPS, MAX_QUOTA_SLOTS, NAMESPACE_FILESYSTEM, ObservationBatch, ObservationBatchParams,
    ObservationOpening, ObservationPolicy, ObservationRelease, ObservationRequest,
    ObservationResult, ObservationsRecordBody, ObservationsRecordParams, SCHEMA_VERSION_V3,
    TypedToolCall, encode_observation_openings, evaluate_action, evaluate_action_v2,
};

/// Result of attempting an embedded observation open on [`Gateway`].
#[derive(Debug)]
pub enum ObservationOutcome {
    /// Allowed, executed, signed, and durably saved (and exported in strict mode).
    Recorded {
        batch_id: ObjectId,
        seq: u64,
        outcome: ExecOutcome,
        output: Option<Vec<u8>>,
    },
    /// Not eligible for observation recording (schema < 3, wrong release mode, non-observable op,
    /// metered grant, non-`ReferenceRust` evaluator, or evaluator denied): caller must fall back
    /// to an individual signed `ActionSubmission` so denials and non-observations match 1:1.
    FallbackIndividual,
}

impl<S: StateBackend> Gateway<S> {
    /// Execute and durably record a single strict-mode observation (`Policy.schema == 3`,
    /// `release == Strict`, `count == 1`, `flags == 0`) inside one serialized write transaction.
    ///
    /// Returns [`ObservationOutcome::FallbackIndividual`] without modifying state when the call
    /// is denied or ineligible, so callers record the exact standard individual `Auth` denial.
    pub(crate) fn submit_strict_observation(
        &mut self,
        peer_kid: &[u8; 32],
        leaf_signer: &dyn DomainSigner,
        chain: &DelegationChain,
        call: TypedToolCall,
    ) -> Result<ObservationOutcome, RuntimeError> {
        if leaf_signer.kid() != *peer_kid {
            return Err(RuntimeError::WrongPrincipal);
        }
        if !matches!(self.backend, EvaluatorBackend::ReferenceRust) {
            return Ok(ObservationOutcome::FallbackIndividual);
        }
        if chain.hops().iter().any(|h| !h.quotas().is_empty()) {
            return Ok(ObservationOutcome::FallbackIndividual);
        }
        self.ensure_admitting_and_catchup()?;
        let gw_key = Arc::clone(&self.gateway_key);
        let clock = self.clock.clone();
        let executor = &self.executor;
        let adapters = &self.adapters;
        let outcome = self.store.with_write_tx(TxCommitKind::Event, |tx| {
            run_strict_observation_tx(
                tx,
                StrictObsEnv {
                    gw_key: gw_key.as_ref(),
                    clock: &clock,
                    executor,
                    adapters,
                },
                peer_kid,
                leaf_signer,
                chain,
                call,
            )
        })?;
        if matches!(outcome, ObservationOutcome::Recorded { .. }) {
            self.fast_observations.invalidate_write_caches();
        }
        Ok(outcome)
    }

    /// Save a leaf-signed `OPENED` (0-entry) batch for a fast-mode session (`Spec 0038 §3.4`),
    /// returning `(log_index, record_hash, next_seq)`.
    pub(crate) fn commit_fast_opened_marker(
        &mut self,
        peer_kid: &[u8; 32],
        leaf_signer: &dyn DomainSigner,
        chain: &DelegationChain,
    ) -> Result<(u64, [u8; 64], u64), RuntimeError> {
        if leaf_signer.kid() != *peer_kid {
            return Err(RuntimeError::WrongPrincipal);
        }
        self.ensure_admitting_and_catchup()?;
        let gw_key = Arc::clone(&self.gateway_key);
        let clock = self.clock.clone();
        let res = self.store.with_write_tx(TxCommitKind::Event, |tx| {
            commit_fast_opened_tx(tx, gw_key.as_ref(), &clock, peer_kid, leaf_signer, chain)
        })?;
        self.fast_observations.invalidate_write_caches();
        Ok(res)
    }
}

fn commit_fast_opened_tx(
    tx: &mut dyn StateWriteTx,
    gw_key: &dyn DomainSigner,
    clock: &AnchoredClock,
    peer_kid: &[u8; 32],
    leaf_signer: &dyn DomainSigner,
    chain: &DelegationChain,
) -> Result<(u64, [u8; 64], u64), RuntimeError> {
    let gw_kid = gw_key.kid();
    let ctx = tx.head_context(gw_kid, Some(chain))?;
    if ctx.epoch.policy().schema < SCHEMA_VERSION_V3
        || ctx
            .epoch
            .policy()
            .observation
            .as_ref()
            .map(ObservationPolicy::release)
            != Some(ObservationRelease::Fast)
    {
        return Err(RuntimeError::Conflict(
            "active policy does not permit fast observations",
        ));
    }
    let now = sample_and_verify_head(clock, &ctx, gw_kid)?;
    let verified =
        verify_chain_against_snapshot(chain, &ctx.epoch, &ctx.trust, &ctx.component_owners, now)?;
    if &verified.leaf_kid != peer_kid || &verified.leaf_key != leaf_signer.public_key() {
        return Err(RuntimeError::WrongPrincipal);
    }
    let dep = &ctx.epoch.policy().deployment;
    let (state_seq, state_revoked) =
        tx.prepare_observation_stream(dep, &verified, chain.hops()[0].raw_signed())?;
    if state_revoked {
        return Err(RuntimeError::Conflict("delegation chain has been revoked"));
    }
    persist_empty_fast_marker(
        tx,
        &ctx,
        gw_key,
        leaf_signer,
        (chain, &verified),
        (state_seq + 1, now),
    )
}

fn persist_empty_fast_marker(
    tx: &mut dyn StateWriteTx,
    ctx: &TxHeadContext,
    gw_key: &dyn DomainSigner,
    leaf_signer: &dyn DomainSigner,
    chain_pair: (&DelegationChain, &VerifiedChain),
    timing: (u64, u64),
) -> Result<(u64, [u8; 64], u64), RuntimeError> {
    let (chain, verified) = chain_pair;
    let (first_seq, now) = timing;
    let dep = &ctx.epoch.policy().deployment;
    let batch = ObservationBatch::new(ObservationBatchParams {
        deployment: dep.clone(),
        policy_digest: *ctx.epoch.policy_digest().as_bytes(),
        chain_digest: *verified.chain_digest.as_bytes(),
        leaf_kid: verified.leaf_kid,
        batch_id: random_object_id()?,
        first_seq,
        flags: capgate_protocol::OBSERVATION_FLAG_OPENED,
        request_digests: Vec::new(),
    })?;
    let leaf_sig = sign_observation_batch(leaf_signer, &batch)?;
    let common = next_record_common_from_head(ctx, gw_key.kid(), now)?;
    let log_index = common.log_index;
    let body = ObservationsRecordBody::new(ObservationsRecordParams {
        common,
        chain_bytes: chain.raw().to_vec(),
        batch_bytes: batch.to_bytes(),
        leaf_signature: leaf_sig,
        result_digests: Vec::new(),
        backend: BackendId::ReferenceRust,
    })?;
    let (rec_bytes, rec_hash) = sign_observations_record(gw_key, &body, &[])?;
    let stream_key = stream_key_for_chain(dep, verified);
    tx.commit_observations(ObservationsTxCommit {
        stream_key: &stream_key,
        hops: chain.hops(),
        action_ids: &[],
        final_seq: None,
        batch_flags: capgate_protocol::OBSERVATION_FLAG_OPENED,
        log_index,
        record_bytes: &rec_bytes,
        record_hash: rec_hash.as_bytes(),
        now,
    })?;
    let hash_bytes = rec_hash.into_bytes();
    let cp = maybe_auto_checkpoint_head_in_tx(
        tx,
        gw_key,
        &ctx.epoch,
        ctx.non_checkpoint_since_last + 1,
        log_index,
        hash_bytes,
        now,
    )?;
    let (head_idx, head_hash) = cp.unwrap_or((log_index, hash_bytes));
    Ok((head_idx, head_hash, first_seq))
}

struct StrictObsEnv<'a> {
    gw_key: &'a dyn DomainSigner,
    clock: &'a AnchoredClock,
    executor: &'a WorkspaceExecutor,
    adapters: &'a BTreeMap<u16, Arc<dyn ResourceAdapter>>,
}

fn run_strict_observation_tx(
    tx: &mut dyn StateWriteTx,
    env: StrictObsEnv<'_>,
    peer_kid: &[u8; 32],
    leaf_signer: &dyn DomainSigner,
    chain: &DelegationChain,
    call: TypedToolCall,
) -> Result<ObservationOutcome, RuntimeError> {
    let gw_kid = env.gw_key.kid();
    let ctx = tx.head_context(gw_kid, Some(chain))?;
    if ctx.epoch.policy().mode != env.executor.mode() {
        return Err(RuntimeError::Conflict(
            "executor mode does not match active policy mode",
        ));
    }
    if strict_policy_if_eligible(&ctx.epoch, env.adapters, &call).is_none() {
        return Ok(ObservationOutcome::FallbackIndividual);
    }
    let now = sample_and_verify_head(env.clock, &ctx, gw_kid)?;
    let Ok(verified) =
        verify_chain_against_snapshot(chain, &ctx.epoch, &ctx.trust, &ctx.component_owners, now)
    else {
        return Ok(ObservationOutcome::FallbackIndividual);
    };
    if &verified.leaf_kid != peer_kid || &verified.leaf_key != leaf_signer.public_key() {
        return Err(RuntimeError::WrongPrincipal);
    }
    execute_and_commit_strict_tx(tx, env, &ctx, leaf_signer, (chain, &verified), call, now)
}

fn execute_and_commit_strict_tx(
    tx: &mut dyn StateWriteTx,
    env: StrictObsEnv<'_>,
    ctx: &TxHeadContext,
    leaf_signer: &dyn DomainSigner,
    chain_pair: (&DelegationChain, &VerifiedChain),
    call: TypedToolCall,
    now: u64,
) -> Result<ObservationOutcome, RuntimeError> {
    let (chain, verified) = chain_pair;
    let dep = &ctx.epoch.policy().deployment;
    let (state_seq, state_revoked) =
        tx.prepare_observation_stream(dep, verified, chain.hops()[0].raw_signed())?;
    let next_seq = state_seq
        .checked_add(1)
        .ok_or_else(|| RuntimeError::State("observation stream sequence overflow".into()))?;
    let req = ObservationRequest::new(random_nonzero_salt_32()?, now, call.clone())?;
    let req_digest = compute_observation_part_digest(leaf_signer.suite(), &req.to_bytes());
    let dec = eval_observation_decision(
        chain,
        verified,
        &call,
        (state_seq, next_seq, state_revoked, now),
        req_digest,
    )?;
    if dec.decision != DecisionKind::Allow {
        return Ok(ObservationOutcome::FallbackIndividual);
    }
    let (outcome, output) = execute_observable_call(
        env.executor,
        env.adapters,
        &call,
        ctx.epoch.policy().profile,
    )?;
    let out_digest = output.as_deref().map_or([0u8; 64], |b| {
        compute_output_digest(env.gw_key.suite(), b).into_bytes()
    });
    let res = ObservationResult::new(random_nonzero_salt_32()?, now, outcome, out_digest)?;
    let batch_id = commit_single_strict_batch(
        tx,
        ctx,
        env.gw_key,
        leaf_signer,
        (chain, verified),
        (next_seq, now),
        (req, res, req_digest),
    )?;
    Ok(ObservationOutcome::Recorded {
        batch_id,
        seq: next_seq,
        outcome,
        output,
    })
}

fn commit_single_strict_batch(
    tx: &mut dyn StateWriteTx,
    ctx: &TxHeadContext,
    gw_key: &dyn DomainSigner,
    leaf_signer: &dyn DomainSigner,
    chain_pair: (&DelegationChain, &VerifiedChain),
    timing: (u64, u64),
    parts: (ObservationRequest, ObservationResult, CanonicalDigest64),
) -> Result<ObjectId, RuntimeError> {
    let (chain, verified) = chain_pair;
    let (seq, now) = timing;
    let (req, res, req_digest) = parts;
    let batch_id = random_object_id()?;
    let (rec_bytes, rec_hash, log_index) = sign_single_strict_record(
        ctx,
        gw_key,
        leaf_signer,
        chain_pair,
        (batch_id, seq, now),
        (req, res, req_digest),
    )?;
    let action_id = derive_action_id_from_digest(req_digest.as_bytes())?;
    let stream_key = stream_key_for_chain(&ctx.epoch.policy().deployment, verified);
    tx.commit_observations(ObservationsTxCommit {
        stream_key: &stream_key,
        hops: chain.hops(),
        action_ids: &[action_id],
        final_seq: Some(seq),
        batch_flags: 0,
        log_index,
        record_bytes: &rec_bytes,
        record_hash: rec_hash.as_bytes(),
        now,
    })?;
    maybe_auto_checkpoint_in_tx(
        tx,
        gw_key,
        &ctx.epoch,
        ctx.non_checkpoint_since_last + 1,
        log_index,
        rec_hash.into_bytes(),
        now,
    )?;
    Ok(batch_id)
}

fn sign_single_strict_record(
    ctx: &TxHeadContext,
    gw_key: &dyn DomainSigner,
    leaf_signer: &dyn DomainSigner,
    (chain, verified): (&DelegationChain, &VerifiedChain),
    (batch_id, seq, now): (ObjectId, u64, u64),
    (req, res, req_digest): (ObservationRequest, ObservationResult, CanonicalDigest64),
) -> Result<(Vec<u8>, CanonicalDigest64, u64), RuntimeError> {
    let res_digest = compute_observation_part_digest(gw_key.suite(), &res.to_bytes()).into_bytes();
    let batch = ObservationBatch::new(ObservationBatchParams {
        deployment: ctx.epoch.policy().deployment.clone(),
        policy_digest: *ctx.epoch.policy_digest().as_bytes(),
        chain_digest: *verified.chain_digest.as_bytes(),
        leaf_kid: verified.leaf_kid,
        batch_id,
        first_seq: seq,
        flags: 0,
        request_digests: vec![*req_digest.as_bytes()],
    })?;
    let leaf_sig = sign_observation_batch(leaf_signer, &batch)?;
    let common = next_record_common_from_head(ctx, gw_key.kid(), now)?;
    let log_index = common.log_index;
    let body = ObservationsRecordBody::new(ObservationsRecordParams {
        common,
        chain_bytes: chain.raw().to_vec(),
        batch_bytes: batch.to_bytes(),
        leaf_signature: leaf_sig,
        result_digests: vec![res_digest],
        backend: BackendId::ReferenceRust,
    })?;
    let openings_bytes = encode_observation_openings(&[ObservationOpening::new(req, res)]);
    let (rec_bytes, rec_hash) = sign_observations_record(gw_key, &body, &openings_bytes)?;
    Ok((rec_bytes, rec_hash, log_index))
}

pub(crate) fn strict_policy_if_eligible<'a>(
    epoch: &'a ValidatedEpoch,
    adapters: &BTreeMap<u16, Arc<dyn ResourceAdapter>>,
    call: &TypedToolCall,
) -> Option<&'a ObservationPolicy> {
    let policy = epoch.policy();
    if policy.schema < SCHEMA_VERSION_V3 || call.schema() != policy.call_schema() {
        return None;
    }
    let obs = policy.observation.as_ref()?;
    if obs.release() != ObservationRelease::Strict {
        return None;
    }
    if !is_call_observable(obs, adapters, call) {
        return None;
    }
    Some(obs)
}

pub(crate) fn is_call_observable(
    obs: &ObservationPolicy,
    adapters: &BTreeMap<u16, Arc<dyn ResourceAdapter>>,
    call: &TypedToolCall,
) -> bool {
    let ns = call.namespace_id();
    let caps = call.requested_caps();
    if !obs.covers(ns, caps) {
        return false;
    }
    let allowed_mask = if ns == NAMESPACE_FILESYSTEM {
        FILESYSTEM_OBSERVABLE_MASK
    } else {
        adapters
            .get(&ns)
            .map_or(0, |adapter| adapter.observable_op_mask())
    };
    allowed_mask != 0 && (caps & !allowed_mask) == 0
}

pub(crate) fn execute_observable_call(
    executor: &WorkspaceExecutor,
    adapters: &BTreeMap<u16, Arc<dyn ResourceAdapter>>,
    call: &TypedToolCall,
    profile: capgate_protocol::ProfileId,
) -> Result<(ExecOutcome, Option<Vec<u8>>), RuntimeError> {
    let ns = call.namespace_id();
    let res = if ns == NAMESPACE_FILESYSTEM {
        executor.execute_filesystem_call(call, profile, true)
    } else {
        let adapter = adapters.get(&ns).ok_or_else(|| {
            RuntimeError::Executor(format!("unregistered adapter namespace_id {ns}"))
        })?;
        let idk = random_nonce_32()?;
        adapter.execute(&idk, call, profile)
    };
    match res {
        AdapterExecOutcome::Succeeded { output, .. } => Ok((ExecOutcome::Succeeded, Some(output))),
        AdapterExecOutcome::ConfirmedNoEffect(_)
        | AdapterExecOutcome::PreconditionFailed { .. } => Ok((ExecOutcome::Failed, None)),
        AdapterExecOutcome::Uncertain(e) => Err(e),
    }
}

pub(crate) fn verify_chain_against_snapshot(
    chain: &DelegationChain,
    epoch: &ValidatedEpoch,
    trust_state: &TrustSnapshot,
    comp_owners: &BTreeMap<Vec<u8>, [u8; 32]>,
    now: u64,
) -> Result<VerifiedChain, RuntimeError> {
    let verified = verify_chain(chain, epoch, now)?;
    let root_entry = epoch.lookup_key(&verified.root_kid, TrustRole::Root, now)?;
    for rkid in capgate_crypto::expand_key_kids(&root_entry.key) {
        ensure_not_retroactively_revoked(&trust_state.revoked, &rkid, now)?;
    }
    for dep_tk in verified.dependency_tombstones() {
        let dep_root = epoch.lookup_key(&dep_tk.root_kid, TrustRole::Root, now)?;
        for rkid in capgate_crypto::expand_key_kids(&dep_root.key) {
            ensure_not_retroactively_revoked(&trust_state.revoked, &rkid, now)?;
        }
    }
    let expanded: Vec<[u8; 32]> = chain
        .hops()
        .iter()
        .flat_map(|h| capgate_crypto::expand_key_kids(&h.body().child))
        .collect();
    ensure_delegated_kids_valid(&trust_state.revoked, &trust_state.trusted, &expanded, now)?;
    ensure_delegated_components_valid(comp_owners, chain.hops())?;
    Ok(verified)
}

pub(crate) fn eval_observation_decision(
    chain: &DelegationChain,
    verified: &VerifiedChain,
    call: &TypedToolCall,
    state: (u64, u64, bool, u64),
    req_digest: CanonicalDigest64,
) -> Result<DecisionFrameV1, RuntimeError> {
    let hops = chain.hops();
    let uses_v2 =
        hops.iter().any(capgate_protocol::ParsedSignedHop::is_v2) || call.adapter_v2().is_some();
    if uses_v2 {
        eval_observation_v2(hops, verified, call, state, req_digest)
    } else {
        eval_observation_v1(hops, verified, call, state, req_digest)
    }
}

fn eval_observation_v2(
    hops: &[capgate_protocol::ParsedSignedHop],
    verified: &VerifiedChain,
    call: &TypedToolCall,
    state: (u64, u64, bool, u64),
    req_digest: CanonicalDigest64,
) -> Result<DecisionFrameV1, RuntimeError> {
    let (state_seq, action_seq, state_revoked, now) = state;
    let mut fields = ActionRequestV2Fields {
        hop_count: hops.len() as u8,
        hash_alg: verified.leaf_key.suite.hash_alg(),
        req_namespace_id: call.namespace_id(),
        state_revoked,
        now_unix_s: now,
        state_seq,
        action_seq,
        requested_caps: call.requested_caps(),
        req_cost: [0u64; MAX_QUOTA_SLOTS],
        req_resource: *call.resource(),
        hop_namespaces: [0; MAX_HOPS],
        hop_caps: [0; MAX_HOPS],
        hop_not_before: [0; MAX_HOPS],
        hop_exp_s: [0; MAX_HOPS],
        hop_includes: core::array::from_fn(|_| None),
        hop_exclude_counts: [0; MAX_HOPS],
        hop_excludes: [[None; MAX_HOP_EXCLUDES]; MAX_HOPS],
        hop_quota_active: [[false; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_per_call: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_total: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        action_digest: req_digest,
        chain_digest: verified.chain_digest,
    };
    for (i, hop_rec) in hops.iter().enumerate() {
        let h = hop_rec.body();
        fields.hop_namespaces[i] = hop_rec.namespace_id();
        fields.hop_caps[i] = h.mask;
        fields.hop_not_before[i] = h.not_before;
        fields.hop_exp_s[i] = h.exp;
        fields.hop_includes[i] = Some(h.scope);
        fields.hop_exclude_counts[i] = hop_rec.excludes().len() as u8;
        for (j, ex) in hop_rec.excludes().iter().enumerate() {
            fields.hop_excludes[i][j] = Some(*ex);
        }
    }
    Ok(evaluate_action_v2(&EvaluateActionRequestV2::new(fields)?))
}

fn eval_observation_v1(
    hops: &[capgate_protocol::ParsedSignedHop],
    verified: &VerifiedChain,
    call: &TypedToolCall,
    state: (u64, u64, bool, u64),
    req_digest: CanonicalDigest64,
) -> Result<DecisionFrameV1, RuntimeError> {
    let (state_seq, action_seq, state_revoked, now) = state;
    let mut hop_caps = [0u64; MAX_HOPS];
    let mut hop_nb = [0u64; MAX_HOPS];
    let mut hop_exp = [0u64; MAX_HOPS];
    let mut hop_scopes = [None; MAX_HOPS];
    for (i, hop_rec) in hops.iter().enumerate() {
        let h = hop_rec.body();
        hop_caps[i] = h.mask;
        hop_nb[i] = h.not_before;
        hop_exp[i] = h.exp;
        hop_scopes[i] = Some(h.scope);
    }
    let req = EvaluateActionRequestV1::new(ActionRequestFields {
        hop_count: hops.len() as u8,
        hash_alg: verified.leaf_key.suite.hash_alg(),
        now_unix_s: now,
        state_seq,
        state_revoked,
        action_seq,
        requested_caps: call.requested_caps(),
        req_resource: *call.resource(),
        hop_caps,
        hop_not_before: hop_nb,
        hop_exp_s: hop_exp,
        hop_scopes,
        action_digest: req_digest,
        chain_digest: verified.chain_digest,
    })?;
    Ok(evaluate_action(&req))
}

pub(crate) fn stream_key_for_chain(dep: &Deployment, verified: &VerifiedChain) -> StreamKey {
    StreamKey {
        deployment_bytes: dep.to_bytes(),
        root_kid: verified.root_kid,
        chain_id: verified.chain_id,
        terminal_hop_digest: verified.terminal_hop_digest,
        leaf_kid: verified.leaf_kid,
    }
}

pub(crate) fn derive_action_id_from_digest(digest: &[u8; 64]) -> Result<ObjectId, RuntimeError> {
    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(&digest[..16]);
    ObjectId::from_bytes(id_bytes)
        .map_err(|_| RuntimeError::State("derived zero observation action_id".into()))
}

pub(crate) fn random_nonzero_salt_32() -> Result<[u8; 32], RuntimeError> {
    loop {
        let salt = random_nonce_32()?;
        if salt != [0u8; 32] {
            return Ok(salt);
        }
    }
}
