//! Fast-mode batched observation session manager, background batch signer/flusher,
//! backpressure control, causal ordering flush, and atomic revocation cutoff
//! (`Spec 0038 §3.4`).
//!
//! Strict lock hierarchy (deadlock-free by construction):
//!   Lock 1 (outer): `Arc<Mutex<Gateway>>`
//!   Lock 2 (inner): `Arc<Mutex<FastBatchState>>`
//! Code holding Lock 2 NEVER acquires Lock 1. Leaf signing runs with NO locks held on the
//! background worker, and inside bounded helper calls during explicit causal/revocation flushes.

use super::pending_journal::{
    PendingJournalEntry, PendingJournalHeader, PendingJournalWriter, pending_observations_dir,
};
use super::{
    ObservationOutcome, derive_action_id_from_digest, eval_observation_decision,
    execute_observable_call, is_call_observable, random_nonzero_salt_32, stream_key_for_chain,
};
use crate::*;
use capgate_crypto::{
    StreamKey, TombstoneKey, ValidatedEpoch, VerifiedChain, compute_observation_part_digest,
    sign_observation_batch, sign_observations_record,
};
use capgate_protocol::{
    BackendId, DelegationChain, MAX_RECORD_BYTES, OBSERVATION_FLAG_CLOSED, ObservationBatch,
    ObservationBatchParams, ObservationOpening, ObservationRelease, ObservationRequest,
    ObservationResult, ObservationsRecordBody, ObservationsRecordParams, SCHEMA_VERSION_V3,
    TypedToolCall, encode_observation_openings,
};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Observer callback invoked synchronously under the gateway lock after a committed call.
pub type GatewayObserver = Arc<dyn Fn(&Gateway) + Send + Sync>;

pub(crate) const FAST_FLUSH_AGE: Duration = Duration::from_millis(100);
pub(crate) const FAST_FLUSH_COUNT: usize = 256;
pub(crate) const FAST_FLUSH_BYTE_BUDGET: usize = 235_000;
pub(crate) const FAST_BACKPRESSURE_ENTRIES: usize = 512;
pub(crate) const FAST_BACKPRESSURE_AGE: Duration = Duration::from_secs(1);

/// Fault-injection toggles used strictly by §7 unit-test negative controls.
#[cfg(test)]
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct FastFaultKnobs {
    pub skip_in_memory_revoke_stop: bool,
    pub release_before_journal_append: bool,
    pub skip_flush_before_other_action: bool,
    pub fail_leaf_batch_signing: bool,
}

/// Snapshot of one drained batch ready to sign and commit.
pub(crate) struct DrainedBatch {
    pub batch_gen: u64,
    pub first_seq: u64,
    pub entries: Vec<PendingJournalEntry>,
    pub journal_path: Option<PathBuf>,
}

struct ActiveBatch {
    first_seq: u64,
    entries: Vec<PendingJournalEntry>,
    first_entry_at: Instant,
    est_bytes: usize,
    journal: Option<PendingJournalWriter>,
}

struct InFlightBatch {
    batch_gen: u64,
    entries: Vec<PendingJournalEntry>,
    first_entry_at: Instant,
    journal_path: Option<PathBuf>,
}

pub(crate) struct FastBatchState {
    next_seq: u64,
    last_decided_at: Option<u64>,
    next_batch_gen: u64,
    committed_batch_gen: u64,
    active: Option<ActiveBatch>,
    flushing: Option<InFlightBatch>,
    stop_opens: bool,
    stop_worker: bool,
    closed_in_log: bool,
    halted: Option<String>,
}

impl FastBatchState {
    fn total_unsaved(&self) -> usize {
        let a = self.active.as_ref().map_or(0, |b| b.entries.len());
        let f = self.flushing.as_ref().map_or(0, |b| b.entries.len());
        a + f
    }

    fn oldest_unsaved_at(&self) -> Option<Instant> {
        match (&self.flushing, &self.active) {
            (Some(f), Some(a)) => Some(f.first_entry_at.min(a.first_entry_at)),
            (Some(f), None) => Some(f.first_entry_at),
            (None, Some(a)) => Some(a.first_entry_at),
            (None, None) => None,
        }
    }

    fn should_backpressure(&self, now: Instant) -> bool {
        if self.total_unsaved() >= FAST_BACKPRESSURE_ENTRIES {
            return true;
        }
        self.oldest_unsaved_at()
            .is_some_and(|t| now.saturating_duration_since(t) > FAST_BACKPRESSURE_AGE)
    }

    fn active_ready_to_flush(&self, now: Instant) -> bool {
        let Some(ref active) = self.active else {
            return false;
        };
        active.entries.len() >= FAST_FLUSH_COUNT
            || active.est_bytes >= FAST_FLUSH_BYTE_BUDGET
            || now.saturating_duration_since(active.first_entry_at) >= FAST_FLUSH_AGE
    }
}

/// Shared state for one active embedded fast-mode observation stream.
pub(crate) struct FastStreamHandle {
    pub stream_key: StreamKey,
    pub chain: DelegationChain,
    pub verified: VerifiedChain,
    pub hop_child_kids: Vec<Vec<[u8; 32]>>,
    pub leaf_signer: Arc<dyn DomainSigner>,
    pub journal_dir: Option<PathBuf>,
    pub state: Mutex<FastBatchState>,
    pub cvar: Condvar,
}

impl FastStreamHandle {
    pub(crate) fn new(
        stream_key: StreamKey,
        chain: DelegationChain,
        verified: VerifiedChain,
        leaf_signer: Arc<dyn DomainSigner>,
        journal_dir: Option<PathBuf>,
        first_seq: u64,
    ) -> Self {
        let hop_child_kids = chain
            .hops()
            .iter()
            .map(|h| capgate_crypto::expand_key_kids(&h.body().child))
            .collect();
        Self {
            stream_key,
            chain,
            verified,
            hop_child_kids,
            leaf_signer,
            journal_dir,
            state: Mutex::new(FastBatchState {
                next_seq: first_seq,
                last_decided_at: None,
                next_batch_gen: 1,
                committed_batch_gen: 0,
                active: None,
                flushing: None,
                stop_opens: false,
                stop_worker: false,
                closed_in_log: false,
                halted: None,
            }),
            cvar: Condvar::new(),
        }
    }

    /// Block new opens while `>= 512` entries are unsaved or oldest unsaved entry is `> 1 s` old.
    pub(crate) fn wait_backpressure(&self) -> Result<bool, RuntimeError> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| RuntimeError::State("fast batch mutex poisoned".into()))?;
        loop {
            if st.halted.is_some() {
                return Err(RuntimeError::AuditHalted);
            }
            if st.stop_opens {
                return Ok(false);
            }
            let now = Instant::now();
            if !st.should_backpressure(now) {
                return Ok(true);
            }
            self.cvar.notify_all();
            let (guard, _) = self
                .cvar
                .wait_timeout(st, Duration::from_millis(5))
                .map_err(|_| RuntimeError::State("fast batch condvar poisoned".into()))?;
            st = guard;
        }
    }

    /// Immediately stop new opens on this stream (called synchronously on revocation or close).
    pub(crate) fn stop_new_opens(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.stop_opens = true;
            self.cvar.notify_all();
        }
    }

    /// Mark this stream halted (`EACCES` on every subsequent open/read) while keeping journals.
    pub(crate) fn mark_halted(&self, reason: String) {
        if let Ok(mut st) = self.state.lock() {
            if st.halted.is_none() {
                st.halted = Some(reason);
            }
            st.stop_opens = true;
            self.cvar.notify_all();
        }
    }

    pub(crate) fn is_halted(&self) -> bool {
        self.state.lock().map_or(true, |st| st.halted.is_some())
    }

    pub(crate) fn mark_closed_and_stop_worker(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.closed_in_log = true;
            st.stop_worker = true;
            self.cvar.notify_all();
        }
    }

    pub(crate) fn stop_worker(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.stop_worker = true;
            self.cvar.notify_all();
        }
    }

    pub(crate) fn matches_tombstone(&self, target: &TombstoneKey) -> bool {
        self.verified.revocation_tombstones().contains(target)
    }

    /// Take the `active` batch into `flushing` for the background signer thread.
    pub(crate) fn take_active_for_worker(&self) -> Option<DrainedBatch> {
        let mut st = self.state.lock().ok()?;
        if st.flushing.is_some() {
            return None;
        }
        let active = st.active.take()?;
        let batch_gen = st.next_batch_gen;
        st.next_batch_gen += 1;
        let journal_path = active.journal.map(|w| w.path().to_path_buf());
        let cloned = active.entries.clone();
        st.flushing = Some(InFlightBatch {
            batch_gen,
            entries: active.entries,
            first_entry_at: active.first_entry_at,
            journal_path: journal_path.clone(),
        });
        Some(DrainedBatch {
            batch_gen,
            first_seq: active.first_seq,
            entries: cloned,
            journal_path,
        })
    }

    /// Steal ALL unsaved entries (both `flushing` and `active`) synchronously while holding
    /// the outer `Gateway` lock. Deadlock-free because the background worker checks `batch_gen`
    /// after acquiring the `Gateway` lock and discards stolen work.
    pub(crate) fn steal_all_unsaved(&self) -> (Vec<PendingJournalEntry>, Vec<PathBuf>, u64) {
        let Ok(mut st) = self.state.lock() else {
            return (Vec::new(), Vec::new(), 0);
        };
        let mut entries = Vec::new();
        let mut journals = Vec::new();
        if let Some(f) = st.flushing.take() {
            entries.extend(f.entries);
            if let Some(p) = f.journal_path {
                journals.push(p);
            }
            st.committed_batch_gen = st.committed_batch_gen.max(f.batch_gen);
        }
        if let Some(a) = st.active.take() {
            entries.extend(a.entries);
            if let Some(w) = a.journal {
                journals.push(w.path().to_path_buf());
            }
            let next = st.next_batch_gen;
            st.next_batch_gen += 1;
            st.committed_batch_gen = st.committed_batch_gen.max(next);
        }
        let first_seq = entries
            .first()
            .map_or(st.next_seq, PendingJournalEntry::seq);
        (entries, journals, first_seq)
    }

    /// Restore stolen entries if a synchronous flush failed (preserving journals for recovery).
    pub(crate) fn mark_worker_commit_done(&self, batch_gen: u64) {
        if let Ok(mut st) = self.state.lock() {
            if st
                .flushing
                .as_ref()
                .is_some_and(|f| f.batch_gen == batch_gen)
            {
                st.flushing = None;
            }
            st.committed_batch_gen = st.committed_batch_gen.max(batch_gen);
            self.cvar.notify_all();
        }
    }

    pub(crate) fn is_batch_gen_stale(&self, batch_gen: u64) -> bool {
        self.state
            .lock()
            .map_or(true, |st| batch_gen <= st.committed_batch_gen)
    }
}

/// Pre-signed observation batch ready for atomic SQLite commit.
pub(crate) struct PreSignedBatch {
    pub batch_bytes: Vec<u8>,
    pub leaf_signature: Vec<u8>,
    pub req_digests_count: usize,
    pub action_ids: Vec<ObjectId>,
    pub first_seq: u64,
    pub flags: u8,
    pub entries: Vec<PendingJournalEntry>,
}

/// Sign an observation batch with the session's leaf key (callable with NO locks held).
pub(crate) fn pre_sign_batch(
    epoch: &ValidatedEpoch,
    handle: &FastStreamHandle,
    entries: Vec<PendingJournalEntry>,
    first_seq: u64,
    flags: u8,
    #[cfg(test)] fail_signing: bool,
) -> Result<PreSignedBatch, RuntimeError> {
    #[cfg(test)]
    if fail_signing {
        return Err(RuntimeError::State(
            "injected leaf batch signing failure".into(),
        ));
    }
    let leaf_suite = handle.leaf_signer.suite();
    let mut req_digests = Vec::with_capacity(entries.len());
    let mut action_ids = Vec::with_capacity(entries.len());
    for entry in &entries {
        let req_d =
            compute_observation_part_digest(leaf_suite, &entry.opening().request().to_bytes())
                .into_bytes();
        action_ids.push(derive_action_id_from_digest(&req_d)?);
        req_digests.push(req_d);
    }
    let batch = ObservationBatch::new(ObservationBatchParams {
        deployment: epoch.policy().deployment.clone(),
        policy_digest: *epoch.policy_digest().as_bytes(),
        chain_digest: *handle.verified.chain_digest.as_bytes(),
        leaf_kid: handle.verified.leaf_kid,
        batch_id: random_object_id()?,
        first_seq,
        flags,
        request_digests: req_digests,
    })?;
    let leaf_signature = sign_observation_batch(handle.leaf_signer.as_ref(), &batch)?;
    Ok(PreSignedBatch {
        batch_bytes: batch.to_bytes(),
        leaf_signature,
        req_digests_count: entries.len(),
        action_ids,
        first_seq,
        flags,
        entries,
    })
}

pub(crate) type LogHead = (u64, [u8; 64]);

/// Commit a pre-signed observation batch inside an existing `StateWriteTx`, returning
/// `(log_index, record_hash, optional_auto_checkpoint_head)`.
pub(crate) fn commit_presigned_batch_in_tx(
    tx: &mut dyn StateWriteTx,
    gw_key: &dyn DomainSigner,
    ctx: &TxHeadContext,
    handle: &FastStreamHandle,
    signed: &PreSignedBatch,
    now: u64,
) -> Result<(u64, [u8; 64], Option<LogHead>), RuntimeError> {
    let mut res_digests = Vec::with_capacity(signed.entries.len());
    let mut openings = Vec::with_capacity(signed.entries.len());
    for entry in &signed.entries {
        let res_d =
            compute_observation_part_digest(gw_key.suite(), &entry.opening().result().to_bytes())
                .into_bytes();
        res_digests.push(res_d);
        openings.push(entry.opening().clone());
    }
    let common = next_record_common_from_head(ctx, gw_key.kid(), now)?;
    let log_index = common.log_index;
    let body = ObservationsRecordBody::new(ObservationsRecordParams {
        common,
        chain_bytes: handle.chain.raw().to_vec(),
        batch_bytes: signed.batch_bytes.clone(),
        leaf_signature: signed.leaf_signature.clone(),
        result_digests: res_digests,
        backend: BackendId::ReferenceRust,
    })?;
    let openings_bytes = encode_observation_openings(&openings);
    let (rec_bytes, rec_hash) = sign_observations_record(gw_key, &body, &openings_bytes)?;
    let final_seq = (signed.req_digests_count > 0)
        .then_some(signed.first_seq + signed.req_digests_count as u64 - 1);
    tx.commit_observations(ObservationsTxCommit {
        stream_key: &handle.stream_key,
        hops: handle.chain.hops(),
        action_ids: &signed.action_ids,
        final_seq,
        batch_flags: signed.flags,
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
    Ok((log_index, hash_bytes, cp))
}

type AdmittedFastOpen = (Arc<ValidatedEpoch>, u64, u64, ObservationRequest);

/// Fast-mode coordinator owned by [`Gateway`].
#[derive(Default)]
pub(crate) struct FastObservationCoordinator {
    streams: BTreeMap<StreamKey, Arc<FastStreamHandle>>,
    pub(crate) cached_head: Option<(u64, [u8; 64])>,
    pub(crate) cached_epoch: Option<(Arc<ValidatedEpoch>, (u64, u64))>,
    pub(crate) cached_clock_hwm: Option<u64>,
    pub(crate) cached_trust: Option<Arc<crate::adapter::TrustSnapshot>>,
    pub(crate) clean_tombstone_streams: std::collections::BTreeSet<StreamKey>,
    #[cfg(test)]
    pub(crate) fault_knobs: FastFaultKnobs,
}

impl FastObservationCoordinator {
    pub(crate) fn invalidate_write_caches(&mut self) {
        self.cached_head = None;
        self.cached_clock_hwm = None;
        self.clean_tombstone_streams.clear();
    }

    pub(crate) fn invalidate_all_caches(&mut self) {
        self.cached_head = None;
        self.cached_epoch = None;
        self.cached_clock_hwm = None;
        self.cached_trust = None;
        self.clean_tombstone_streams.clear();
    }

    pub(crate) fn next_seq_override(&self, chain_bytes: &[u8], leaf_kid: &[u8; 32]) -> Option<u64> {
        let mut max_seq: Option<u64> = None;
        for h in self.streams.values() {
            if h.chain.raw() == chain_bytes
                && &h.verified.leaf_kid == leaf_kid
                && let Ok(st) = h.state.lock()
            {
                max_seq = Some(max_seq.map_or(st.next_seq, |m| m.max(st.next_seq)));
            }
        }
        max_seq
    }

    pub(crate) fn stop_all_streams(&self) {
        for h in self.streams.values() {
            h.stop_new_opens();
        }
    }
    pub(crate) fn is_any_halted(&self) -> bool {
        self.streams.values().any(|s| s.is_halted())
    }

    /// Synchronize a fast stream's `next_seq` after an interleaved individual `Allow` action
    /// advanced the same stream's SQLite counter (`Spec 0038 §3.4`).
    pub(crate) fn advance_stream_seq(&self, sk: &StreamKey, next_unused_seq: u64) {
        if let Some(handle) = self.streams.get(sk)
            && let Ok(mut st) = handle.state.lock()
        {
            st.next_seq = st.next_seq.max(next_unused_seq);
        }
    }

    pub(crate) fn get(&self, sk: &StreamKey) -> Option<Arc<FastStreamHandle>> {
        self.streams.get(sk).map(Arc::clone)
    }

    pub(crate) fn insert(&mut self, handle: Arc<FastStreamHandle>) {
        self.streams.insert(handle.stream_key.clone(), handle);
    }

    pub(crate) fn all_handles(&self) -> Vec<Arc<FastStreamHandle>> {
        self.streams.values().map(Arc::clone).collect()
    }

    pub(crate) fn stop_matching_tombstone(
        &self,
        target: &TombstoneKey,
    ) -> Vec<Arc<FastStreamHandle>> {
        let mut matched = Vec::new();
        for h in self.streams.values() {
            if h.matches_tombstone(target) {
                h.stop_new_opens();
                matched.push(Arc::clone(h));
            }
        }
        matched
    }
}

impl<S: StateBackend> Gateway<S> {
    /// True if any embedded fast observation stream halted due to a signing, save, or export error.
    pub fn is_observation_halted(&self) -> bool {
        self.fast_observations.is_any_halted()
    }

    /// Return the next unused sequence number for `(chain_bytes, leaf_kid)`, accounting for both
    /// persisted SQLite records and unsaved in-memory fast observations (`Spec 0038 §3.4`).
    pub(crate) fn next_seq_for_stream(
        &self,
        chain_bytes: &[u8],
        leaf_kid: &[u8; 32],
    ) -> Result<u64, RuntimeError> {
        let db_seq = self.store.next_seq_for_stream(chain_bytes, leaf_kid)?;
        Ok(self
            .fast_observations
            .next_seq_override(chain_bytes, leaf_kid)
            .map_or(db_seq, |fast_seq| db_seq.max(fast_seq)))
    }

    /// Close all active fast observation batches cleanly and stop running sessions from opening
    /// new files across a policy mode rotation (`Spec 0038 §3.2 item 5`).
    pub fn prepare_for_policy_rotation(&mut self) -> Result<(), RuntimeError> {
        self.fast_observations.stop_all_streams();
        for handle in self.fast_observations.all_handles() {
            self.close_fast_stream(&handle)?;
        }
        self.fast_observations.invalidate_all_caches();
        Ok(())
    }

    /// Ensure an embedded fast observation stream is registered and its `OPENED` marker has been
    /// durably committed, returning its shared handle for backpressure checks and background flushing.
    pub(crate) fn ensure_fast_stream(
        &mut self,
        peer_kid: &[u8; 32],
        leaf_signer: Arc<dyn DomainSigner>,
        chain: &DelegationChain,
    ) -> Result<Arc<FastStreamHandle>, RuntimeError> {
        let (epoch, window) = self.cached_or_load_epoch_window()?;
        let now = self
            .clock
            .sample_checked(self.store.clock_high_water()?, epoch.policy().skew)?;
        let verified = capgate_crypto::verify_chain(chain, &epoch, now)?;
        if &verified.leaf_kid != peer_kid || &verified.leaf_key != leaf_signer.public_key() {
            return Err(RuntimeError::WrongPrincipal);
        }
        let sk = stream_key_for_chain(&epoch.policy().deployment, &verified);
        if let Some(existing) = self.fast_observations.get(&sk) {
            return Ok(existing);
        }
        let (idx, hash, first_seq) =
            self.commit_fast_opened_marker(peer_kid, leaf_signer.as_ref(), chain)?;
        self.fast_observations.cached_head = Some((idx, hash));
        self.fast_observations.cached_epoch = Some((epoch, window));
        let journal_dir = self.store.local_db_path().map(pending_observations_dir);
        let handle = Arc::new(FastStreamHandle::new(
            sk,
            chain.clone(),
            verified,
            leaf_signer,
            journal_dir,
            first_seq,
        ));
        self.fast_observations.insert(Arc::clone(&handle));
        Ok(handle)
    }

    /// Execute one fast-mode observation open under the gateway lock: check policy, clock,
    /// revocations, expiry, and evaluator (`ALLOW`), read the resource, append a hash-chained
    /// pending journal line (OS write, no `fsync`), and ONLY THEN release output bytes.
    pub(crate) fn execute_fast_open(
        &mut self,
        handle: &Arc<FastStreamHandle>,
        call: TypedToolCall,
    ) -> Result<ObservationOutcome, RuntimeError> {
        let Some((epoch, now, seq, req)) = self.admit_fast_open(handle, &call)? else {
            return Ok(ObservationOutcome::FallbackIndividual);
        };
        let (outcome, output) = execute_observable_call(
            &self.executor,
            &self.adapters,
            &call,
            epoch.policy().profile,
        )?;
        let out_digest = output.as_deref().map_or([0u8; 64], |b| {
            compute_output_digest(self.gateway_key.suite(), b).into_bytes()
        });
        let res = ObservationResult::new(random_nonzero_salt_32()?, now, outcome, out_digest)?;
        let entry = PendingJournalEntry::new(seq, ObservationOpening::new(req, res))?;
        self.append_fast_entry_to_buffer(handle, entry)?;
        Ok(ObservationOutcome::Recorded {
            batch_id: ObjectId::from_bytes([1; 16])?,
            seq,
            outcome,
            output,
        })
    }

    fn admit_fast_open(
        &mut self,
        handle: &Arc<FastStreamHandle>,
        call: &TypedToolCall,
    ) -> Result<Option<AdmittedFastOpen>, RuntimeError> {
        let Some((epoch, now, seq)) = self.check_fast_open_preconditions(handle, call)? else {
            return Ok(None);
        };
        let req = ObservationRequest::new(random_nonzero_salt_32()?, now, call.clone())?;
        let req_digest =
            compute_observation_part_digest(handle.leaf_signer.suite(), &req.to_bytes());
        let dec = eval_observation_decision(
            &handle.chain,
            &handle.verified,
            call,
            (seq - 1, seq, false, now),
            req_digest,
        )?;
        Ok((dec.decision == DecisionKind::Allow).then_some((epoch, now, seq, req)))
    }

    fn check_fast_open_preconditions(
        &mut self,
        handle: &Arc<FastStreamHandle>,
        call: &TypedToolCall,
    ) -> Result<Option<(Arc<ValidatedEpoch>, u64, u64)>, RuntimeError> {
        let Some((seq, last_decided_at, skip_stop)) =
            self.check_fast_stream_handle_ready(handle)?
        else {
            return Ok(None);
        };
        let (epoch, window) = self.cached_or_load_epoch_window()?;
        if !is_fast_epoch_eligible(&epoch, &self.adapters, call) {
            return Ok(None);
        }
        let hwm = self.cached_or_load_clock_hwm()?;
        let now = self.clock.sample_checked(hwm, epoch.policy().skew)?;
        if last_decided_at.is_some_and(|prev| now < prev) {
            return Err(RuntimeError::Clock(
                "clock moved backward within fast observation batch",
            ));
        }
        if now < window.0 || now >= window.1 {
            return Err(RuntimeError::Epoch(EpochError::InactiveCurrent));
        }
        let trust = self.cached_or_load_trust_snapshot(&handle.chain)?;
        if !chain_liveness_valid_at(handle, &epoch, &trust, now) {
            return Ok(None);
        }
        if !skip_stop
            && !self
                .fast_observations
                .clean_tombstone_streams
                .contains(&handle.stream_key)
        {
            if self
                .store
                .has_any_tombstone(handle.verified.revocation_tombstones())?
            {
                handle.stop_new_opens();
                return Ok(None);
            }
            self.fast_observations
                .clean_tombstone_streams
                .insert(handle.stream_key.clone());
        }
        self.fast_observations.cached_clock_hwm = Some(hwm.max(now));
        Ok(Some((epoch, now, seq)))
    }

    fn check_fast_stream_handle_ready(
        &self,
        handle: &Arc<FastStreamHandle>,
    ) -> Result<Option<(u64, Option<u64>, bool)>, RuntimeError> {
        if !matches!(self.backend, EvaluatorBackend::ReferenceRust)
            || handle.chain.hops().iter().any(|h| !h.quotas().is_empty())
        {
            return Ok(None);
        }
        if handle.is_halted() || self.export_failed {
            return Err(RuntimeError::AuditHalted);
        }
        #[cfg(test)]
        let skip_stop = self
            .fast_observations
            .fault_knobs
            .skip_in_memory_revoke_stop;
        #[cfg(not(test))]
        let skip_stop = false;
        let (stop_or_closed, seq, last_decided_at) = {
            let st = handle
                .state
                .lock()
                .map_err(|_| RuntimeError::State("fast batch mutex poisoned".into()))?;
            (
                st.stop_opens || st.closed_in_log,
                st.next_seq,
                st.last_decided_at,
            )
        };
        if !skip_stop && stop_or_closed {
            return Ok(None);
        }
        Ok(Some((seq, last_decided_at, skip_stop)))
    }

    fn append_fast_entry_to_buffer(
        &mut self,
        handle: &Arc<FastStreamHandle>,
        entry: PendingJournalEntry,
    ) -> Result<(), RuntimeError> {
        let head = self.current_head_pair()?;
        let entry_est = 144
            + entry.opening().request().to_bytes().len()
            + entry.opening().result().to_bytes().len();
        #[cfg(test)]
        let skip_journal = self
            .fast_observations
            .fault_knobs
            .release_before_journal_append;
        #[cfg(not(test))]
        let skip_journal = false;

        let mut st = handle
            .state
            .lock()
            .map_err(|_| RuntimeError::State("fast batch mutex poisoned".into()))?;
        if st.halted.is_some() {
            return Err(RuntimeError::AuditHalted);
        }
        let bgen = st.next_batch_gen;
        let active = match st.active.as_mut() {
            Some(a) => a,
            None => {
                let fresh = open_active_batch(handle, head, entry.seq(), bgen, skip_journal)?;
                st.active.insert(fresh)
            }
        };
        let decided_at = entry.opening().request().issued_at();
        if !skip_journal && let Some(ref mut writer) = active.journal {
            writer.append(&entry)?;
        }
        active.entries.push(entry);
        active.est_bytes += entry_est;
        let notify =
            active.entries.len() >= FAST_FLUSH_COUNT || active.est_bytes >= FAST_FLUSH_BYTE_BUDGET;
        st.last_decided_at = Some(st.last_decided_at.map_or(decided_at, |p| p.max(decided_at)));
        st.next_seq = st
            .next_seq
            .checked_add(1)
            .ok_or_else(|| RuntimeError::State("fast observation seq overflow".into()))?;
        if notify {
            handle.cvar.notify_all();
        }
        Ok(())
    }

    /// Commit one pre-signed worker batch under the gateway lock (called by background flusher).
    pub(crate) fn commit_worker_presigned_batch(
        &mut self,
        handle: &Arc<FastStreamHandle>,
        batch_gen: u64,
        journal_path: Option<PathBuf>,
        signed: PreSignedBatch,
    ) -> Result<bool, RuntimeError> {
        if handle.is_batch_gen_stale(batch_gen) {
            return Ok(false);
        }
        let gw_key = Arc::clone(&self.gateway_key);
        let clock = self.clock.clone();
        let (log_idx, rec_hash, cp) = self.store.with_write_tx(TxCommitKind::Event, |tx| {
            let ctx = tx.head_context(gw_key.kid(), Some(&handle.chain))?;
            let now = sample_and_verify_head(&clock, &ctx, gw_key.kid())?;
            commit_presigned_batch_in_tx(tx, gw_key.as_ref(), &ctx, handle, &signed, now)
        })?;
        if let Some(cp_head) = cp {
            self.checkpoint_required_for_admission = false;
            self.fast_observations.cached_head = Some(cp_head);
        } else {
            self.fast_observations.cached_head = Some((log_idx, rec_hash));
        }
        self.fast_observations.cached_clock_hwm = None;
        if let Some(p) = journal_path {
            let _ = std::fs::remove_file(p);
        }
        handle.mark_worker_commit_done(batch_gen);
        Ok(true)
    }

    /// Synchronously flush all unsaved pending observations across every active fast stream
    /// BEFORE saving any other record (`Spec 0038 §3.4` causal ordering).
    pub(crate) fn flush_pending_observations(&mut self) -> Result<usize, RuntimeError> {
        #[cfg(test)]
        if self
            .fast_observations
            .fault_knobs
            .skip_flush_before_other_action
        {
            return Ok(0);
        }
        let handles = self.fast_observations.all_handles();
        let mut flushed_batches = 0usize;
        for handle in handles {
            flushed_batches += self.flush_one_stream(&handle, false)?;
        }
        Ok(flushed_batches)
    }

    /// Close one fast observation stream cleanly, saving its final leaf-signed batch with
    /// `OBSERVATION_FLAG_CLOSED` even if 0 entries remain (`Spec 0038 §3.4 item 6`).
    pub(crate) fn close_fast_stream(
        &mut self,
        handle: &Arc<FastStreamHandle>,
    ) -> Result<(), RuntimeError> {
        handle.stop_new_opens();
        let already_closed = handle.state.lock().map_or(true, |st| st.closed_in_log);
        if already_closed || handle.is_halted() {
            return Ok(());
        }
        let _ = self.flush_one_stream(handle, true)?;
        if let Ok(mut st) = handle.state.lock() {
            st.closed_in_log = true;
            st.stop_worker = true;
            handle.cvar.notify_all();
        }
        Ok(())
    }

    pub(crate) fn flush_one_stream(
        &mut self,
        handle: &Arc<FastStreamHandle>,
        close_flag: bool,
    ) -> Result<usize, RuntimeError> {
        let (entries, journals, first_seq) = handle.steal_all_unsaved();
        if entries.is_empty() && !close_flag {
            return Ok(0);
        }
        let chunks = split_fast_chunks(&handle.chain, &entries, self.gateway_key.suite());
        let total = chunks.len();
        let mut seq_cursor = first_seq;
        let epoch = self.store.current_epoch()?;
        for (i, chunk) in chunks.into_iter().enumerate() {
            let flags = if close_flag && i + 1 == total {
                OBSERVATION_FLAG_CLOSED
            } else {
                0
            };
            self.sign_and_commit_flush_chunk(&epoch, handle, chunk, seq_cursor, flags)?;
            seq_cursor += chunk.len() as u64;
        }
        for p in journals {
            let _ = std::fs::remove_file(p);
        }
        handle.cvar.notify_all();
        Ok(total)
    }

    fn sign_and_commit_flush_chunk(
        &mut self,
        epoch: &ValidatedEpoch,
        handle: &Arc<FastStreamHandle>,
        chunk: &[PendingJournalEntry],
        first_seq: u64,
        flags: u8,
    ) -> Result<(), RuntimeError> {
        #[cfg(test)]
        let fail_sign = self.fast_observations.fault_knobs.fail_leaf_batch_signing;
        let signed = pre_sign_batch(
            epoch,
            handle,
            chunk.to_vec(),
            first_seq,
            flags,
            #[cfg(test)]
            fail_sign,
        )
        .inspect_err(|e| handle.mark_halted(e.to_string()))?;
        let gw_key = Arc::clone(&self.gateway_key);
        let clock = self.clock.clone();
        let (log_idx, rec_hash, cp) = self
            .store
            .with_write_tx(TxCommitKind::Event, |tx| {
                let ctx = tx.head_context(gw_key.kid(), Some(&handle.chain))?;
                let now = sample_and_verify_head(&clock, &ctx, gw_key.kid())?;
                commit_presigned_batch_in_tx(tx, gw_key.as_ref(), &ctx, handle, &signed, now)
            })
            .inspect_err(|e| handle.mark_halted(e.to_string()))?;
        if let Some(cp_head) = cp {
            self.checkpoint_required_for_admission = false;
            self.fast_observations.cached_head = Some(cp_head);
        } else {
            self.fast_observations.cached_head = Some((log_idx, rec_hash));
        }
        self.fast_observations.cached_clock_hwm = None;
        Ok(())
    }

    pub(crate) fn cached_or_load_epoch_window(
        &mut self,
    ) -> Result<(Arc<ValidatedEpoch>, (u64, u64)), RuntimeError> {
        if let Some((ref ep, win)) = self.fast_observations.cached_epoch {
            return Ok((Arc::clone(ep), win));
        }
        let live_epoch = Arc::new(self.store.current_epoch()?);
        let win = self.store.active_epoch_window()?;
        self.fast_observations.cached_epoch = Some((Arc::clone(&live_epoch), win));
        Ok((live_epoch, win))
    }

    fn cached_or_load_trust_snapshot(
        &mut self,
        chain: &DelegationChain,
    ) -> Result<Arc<crate::adapter::TrustSnapshot>, RuntimeError> {
        if let Some(ref trust) = self.fast_observations.cached_trust {
            return Ok(Arc::clone(trust));
        }
        let trust = Arc::new(
            match self
                .store
                .read_head_context(self.gateway_key.kid(), Some(chain))?
            {
                Some(ctx) => ctx.trust,
                None => crate::adapter::TrustSnapshot::default(),
            },
        );
        self.fast_observations.cached_trust = Some(Arc::clone(&trust));
        Ok(trust)
    }

    fn cached_or_load_clock_hwm(&mut self) -> Result<u64, RuntimeError> {
        if let Some(hwm) = self.fast_observations.cached_clock_hwm {
            return Ok(hwm);
        }
        let hwm = self.store.clock_high_water()?;
        self.fast_observations.cached_clock_hwm = Some(hwm);
        Ok(hwm)
    }

    fn current_head_pair(&mut self) -> Result<(u64, [u8; 64]), RuntimeError> {
        if let Some(pair) = self.fast_observations.cached_head {
            return Ok(pair);
        }
        let mut last = (0u64, [0u8; 64]);
        self.store.visit_log_records_after(0, &mut |idx, _, hash| {
            last = (idx, *hash);
            Ok(std::ops::ControlFlow::Continue(()))
        })?;
        self.fast_observations.cached_head = Some(last);
        Ok(last)
    }
}

fn is_fast_epoch_eligible(
    epoch: &ValidatedEpoch,
    adapters: &BTreeMap<u16, Arc<dyn ResourceAdapter>>,
    call: &TypedToolCall,
) -> bool {
    let policy = epoch.policy();
    if policy.schema < SCHEMA_VERSION_V3 || call.schema() != policy.call_schema() {
        return false;
    }
    let Some(obs) = policy.observation.as_ref() else {
        return false;
    };
    obs.release() == ObservationRelease::Fast && is_call_observable(obs, adapters, call)
}

fn key_not_retroactively_revoked(
    revoked: &BTreeMap<[u8; 32], u64>,
    key: &capgate_protocol::EncodedKey,
    now: u64,
) -> bool {
    if revoked.is_empty() {
        return true;
    }
    capgate_crypto::expand_key_kids(key)
        .iter()
        .all(|rkid| ensure_not_retroactively_revoked(revoked, rkid, now).is_ok())
}

fn chain_liveness_valid_at(
    handle: &FastStreamHandle,
    epoch: &ValidatedEpoch,
    trust: &crate::adapter::TrustSnapshot,
    now: u64,
) -> bool {
    let Ok(root_entry) = epoch.lookup_key(&handle.verified.root_kid, TrustRole::Root, now) else {
        return false;
    };
    if !key_not_retroactively_revoked(&trust.revoked, &root_entry.key, now) {
        return false;
    }
    for (hop, kids) in handle.chain.hops().iter().zip(&handle.hop_child_kids) {
        if now < hop.body().not_before || now >= hop.body().exp {
            return false;
        }
        if ensure_delegated_kids_valid(&trust.revoked, &trust.trusted, kids, now).is_err() {
            return false;
        }
    }
    for dep in handle.verified.dependency_tombstones() {
        let Ok(dep_root) = epoch.lookup_key(&dep.root_kid, TrustRole::Root, now) else {
            return false;
        };
        if !key_not_retroactively_revoked(&trust.revoked, &dep_root.key, now) {
            return false;
        }
    }
    true
}

pub(crate) fn split_fast_chunks<'a>(
    chain: &DelegationChain,
    entries: &'a [PendingJournalEntry],
    gw_suite: capgate_protocol::SuiteId,
) -> Vec<&'a [PendingJournalEntry]> {
    if entries.is_empty() {
        return vec![&entries[0..0]];
    }
    let base = 1024 + chain.raw().len() + gw_suite.fixed_signature_len().unwrap_or(8192) + 8192;
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < entries.len() {
        let mut acc = base;
        let mut end = start;
        while end < entries.len() {
            let e = &entries[end];
            let sz = 144
                + e.opening().request().to_bytes().len()
                + e.opening().result().to_bytes().len();
            if end > start && acc + sz > MAX_RECORD_BYTES {
                break;
            }
            acc += sz;
            end += 1;
        }
        chunks.push(&entries[start..end]);
        start = end;
    }
    chunks
}

/// Spawn the background batch signer/flusher thread for an embedded fast observation stream.
#[cfg(unix)]
pub(crate) fn spawn_fast_batch_worker(
    gateway: Arc<Mutex<Gateway>>,
    export_cfg: Option<crate::ServerExportConfig>,
    observer: Option<GatewayObserver>,
    handle: Arc<FastStreamHandle>,
) -> Result<std::thread::JoinHandle<()>, RuntimeError> {
    std::thread::Builder::new()
        .name("capgate-obs-batch".into())
        .spawn(move || run_fast_batch_worker(gateway, export_cfg, observer, handle))
        .map_err(|e| RuntimeError::State(format!("spawn fast observation worker: {e}")))
}

#[cfg(unix)]
fn run_fast_batch_worker(
    gateway: Arc<Mutex<Gateway>>,
    export_cfg: Option<crate::ServerExportConfig>,
    observer: Option<GatewayObserver>,
    handle: Arc<FastStreamHandle>,
) {
    while let Some(drained) = wait_for_next_worker_batch(&handle) {
        if process_one_worker_batch(
            &gateway,
            export_cfg.as_ref(),
            observer.as_ref(),
            &handle,
            drained,
        )
        .is_err()
        {
            break;
        }
    }
}

#[cfg(unix)]
fn process_one_worker_batch(
    gateway: &Arc<Mutex<Gateway>>,
    export_cfg: Option<&crate::ServerExportConfig>,
    observer: Option<&GatewayObserver>,
    handle: &Arc<FastStreamHandle>,
    drained: DrainedBatch,
) -> Result<(), RuntimeError> {
    let epoch = gateway
        .lock()
        .ok()
        .and_then(|gw| gw.store().current_epoch().ok())
        .ok_or_else(|| RuntimeError::State("failed to read epoch in observation worker".into()))
        .inspect_err(|e| handle.mark_halted(e.to_string()))?;
    #[cfg(test)]
    let fail_sign = gateway
        .lock()
        .is_ok_and(|gw| gw.fast_observations.fault_knobs.fail_leaf_batch_signing);
    let signed = pre_sign_batch(
        &epoch,
        handle,
        drained.entries,
        drained.first_seq,
        0,
        #[cfg(test)]
        fail_sign,
    )
    .inspect_err(|e| {
        handle.mark_halted(e.to_string());
        if let (Ok(gw), Some(obs)) = (gateway.lock(), observer) {
            obs(&gw);
        }
    })?;
    commit_worker_batch_under_lock(
        gateway,
        export_cfg,
        observer,
        handle,
        drained.batch_gen,
        drained.journal_path,
        signed,
    )
}

#[cfg(unix)]
fn commit_worker_batch_under_lock(
    gateway: &Arc<Mutex<Gateway>>,
    export_cfg: Option<&crate::ServerExportConfig>,
    observer: Option<&GatewayObserver>,
    handle: &Arc<FastStreamHandle>,
    batch_gen: u64,
    journal_path: Option<PathBuf>,
    signed: PreSignedBatch,
) -> Result<(), RuntimeError> {
    let paths = export_cfg.map(|c| crate::operations::ExportPaths {
        jsonl: &c.jsonl_path,
        sidecar: &c.sidecar_path,
    });
    let mut gw = gateway
        .lock()
        .map_err(|_| RuntimeError::State("gateway mutex poisoned".into()))
        .inspect_err(|e| handle.mark_halted(e.to_string()))?;
    let res = match gw.commit_worker_presigned_batch(handle, batch_gen, journal_path, signed) {
        Ok(true) => crate::operations::export(&mut gw, paths).map(|_| ()),
        Ok(false) => Ok(()),
        Err(e) => Err(e),
    };
    if let Err(ref e) = res {
        handle.mark_halted(e.to_string());
    }
    if let Some(obs) = observer {
        obs(&gw);
    }
    res
}

fn open_active_batch(
    handle: &FastStreamHandle,
    head: (u64, [u8; 64]),
    first_seq: u64,
    bgen: u64,
    skip_journal: bool,
) -> Result<ActiveBatch, RuntimeError> {
    let journal = if let (Some(dir), false) = (&handle.journal_dir, skip_journal) {
        let fname = format!(
            "{bgen:08}-{}.obs.journal",
            capgate_protocol::to_hex(&random_object_id()?.as_bytes()[..4])
        );
        let hdr = PendingJournalHeader::new(
            head.0,
            head.1,
            handle.chain.raw().to_vec(),
            handle.verified.leaf_kid,
            first_seq,
        )?;
        Some(PendingJournalWriter::create(dir, &fname, &hdr)?)
    } else {
        None
    };
    Ok(ActiveBatch {
        first_seq,
        entries: Vec::new(),
        first_entry_at: Instant::now(),
        est_bytes: 1024 + handle.chain.raw().len() + 8192,
        journal,
    })
}

#[cfg(unix)]
fn wait_for_next_worker_batch(handle: &Arc<FastStreamHandle>) -> Option<DrainedBatch> {
    let mut st = handle.state.lock().ok()?;
    loop {
        if st.stop_worker || st.halted.is_some() {
            return None;
        }
        let now = Instant::now();
        if st.flushing.is_none() && st.active_ready_to_flush(now) {
            drop(st);
            if let Some(drained) = handle.take_active_for_worker() {
                return Some(drained);
            }
            st = handle.state.lock().ok()?;
            continue;
        }
        let wait = st
            .active
            .as_ref()
            .map(|a| FAST_FLUSH_AGE.saturating_sub(now.saturating_duration_since(a.first_entry_at)))
            .unwrap_or(Duration::from_millis(50))
            .max(Duration::from_millis(2));
        let (guard, _) = handle.cvar.wait_timeout(st, wait).ok()?;
        st = guard;
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
