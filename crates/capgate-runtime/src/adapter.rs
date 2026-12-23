//! Narrow, domain-blind extension seams for non-filesystem resource connectors and fleet state
//! backends (Spec 0000 §5, Spec 0012, Spec 0016 §3.3, Spec 0019 §2.F).

use crate::RuntimeError;
use crate::state::IncompleteAttempt;
use capgate_crypto::{
    TombstoneKey, ValidatedEpoch, VerifiedAction, VerifiedRevocation, raw_sha512,
};
use capgate_protocol::{
    CanonicalName, DecisionFrameV1, DelegationChain, Deployment, ExecOutcome, MAX_HOPS,
    MAX_QUOTA_SLOTS, ObjectId, ProfileId, RevokeSubmission, TypedToolCall, Writer,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

/// Cumulative per-hop (`TombstoneKey`) quota slot accounting across slots `0..MAX_QUOTA_SLOTS`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuotaPoolCounts {
    pub settled: [u64; MAX_QUOTA_SLOTS],
    pub reserved: [u64; MAX_QUOTA_SLOTS],
    pub released: [u64; MAX_QUOTA_SLOTS],
}

impl QuotaPoolCounts {
    /// Active debit against `max_total`: `settled + reserved` (checked).
    pub fn active_used(&self) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        let mut out = [0u64; MAX_QUOTA_SLOTS];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.settled[i]
                .checked_add(self.reserved[i])
                .ok_or_else(|| RuntimeError::State("quota pool active total overflow".into()))?;
        }
        Ok(out)
    }
}

/// Execution result returned by a [`ResourceAdapter`] between `Tx2` (`Dispatch`) and `Tx3` (`Exec`).
#[derive(Debug)]
pub enum AdapterExecOutcome {
    /// Target operation succeeded; `Tx3` settles any reserved quota units.
    Succeeded {
        output: Vec<u8>,
        effect_digest: Option<[u8; 64]>,
    },
    /// Atomic `expected_pre_state` compare-and-swap failed with zero target mutation;
    /// `Tx3` records `ExecOutcome::PreconditionFailed` and releases reserved quota units.
    PreconditionFailed {
        observed_effect_digest: Option<[u8; 64]>,
    },
    /// Authoritative failure before target mutation; `Tx3` records `ExecOutcome::Failed` and
    /// releases reserved quota units.
    ConfirmedNoEffect(RuntimeError),
    /// Indeterminate execution (timeout, transport drop, post-mutation I/O error, ambiguous reply);
    /// `Tx3` records `ExecOutcome::Unknown` and keeps reserved quota units locked until reconciled.
    Uncertain(RuntimeError),
}

/// Post-crash or post-timeout reconciliation status queried by `(idempotency_key, call, profile)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterReconcileOutcome {
    /// Provider confirms the operation succeeded under `idempotency_key` with matching `call`;
    /// gateway computes `output_digest` under its `ReceiptSigner` suite, appends
    /// `RecordDomain::Reconcile(Succeeded)`, and settles the locked reservation.
    Succeeded {
        output: Option<Vec<u8>>,
        effect_digest: Option<[u8; 64]>,
    },
    /// Provider confirms zero target mutation occurred for `idempotency_key`;
    /// gateway appends `RecordDomain::Reconcile(Failed)` and releases the locked reservation.
    ConfirmedNoEffect,
    /// Provider state remains indeterminate; gateway appends no record and keeps quota locked.
    StillUncertain,
    /// Provider recorded `idempotency_key` against conflicting parameters or ambiguous state;
    /// gateway appends no record and keeps quota locked permanently for operator investigation.
    ProviderConflict,
}

/// Domain-blind resource execution and deterministic metering contract (Spec 0016 §3.3, Spec 0019 §2.F).
pub trait ResourceAdapter: Send + Sync {
    /// Positive namespace identifier (`1` = built-in workspace filesystem, `>= 2` = external connectors).
    fn namespace_id(&self) -> u16;

    /// Canonical executor identifier recorded in signed `Dispatch`, `Exec`, and `Reconcile` log entries.
    fn executor_id(&self) -> &str;

    /// Deterministically derive `[slot_0, slot_1]` cost strictly from the validated `TypedToolCall`.
    /// Callers never supply cost headers or flags.
    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError>;

    /// Execute `call` under `idempotency_key`, enforcing any `call.expected_pre_state()` atomically.
    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome;

    /// Reconcile an `Unknown` or `TimedOut` execution from `(idempotency_key, call, profile)`.
    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let _ = (idempotency_key, call, profile);
        Ok(AdapterReconcileOutcome::StillUncertain)
    }

    /// Bitmask of local read-only operations on this adapter that may use schema 3 observation
    /// records when also listed in the active policy's `observable` table (`Spec 0038 §5`).
    /// Defaults to `0` (no operations observable).
    fn observable_op_mask(&self) -> u64 {
        0
    }
}

/// Admission health snapshot reported by a [`StateBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendAdmissionState {
    pub workspace_binding: Option<(u64, u64)>,
    pub export_halted: bool,
    pub reopen_checkpoint_required: bool,
    pub explicit_checkpoint_halt: bool,
    pub non_checkpoint_since_last: u64,
    pub has_incomplete_attempts: bool,
}

/// Historical trust-role and retroactive cutoff snapshot for keys referenced in a transaction.
#[derive(Debug, Clone, Default)]
pub struct TrustSnapshot {
    pub revoked: BTreeMap<[u8; 32], u64>,
    pub trusted: BTreeSet<[u8; 32]>,
}

/// Serialized deployment head snapshot read after acquiring a write transaction lock.
#[derive(Debug, Clone)]
pub struct TxHeadContext {
    pub epoch: ValidatedEpoch,
    pub active_window: (u64, u64),
    pub clock_hwm: u64,
    pub prev_log_index: u64,
    pub prev_record_hash: [u8; 64],
    pub non_checkpoint_since_last: u64,
    pub trust: TrustSnapshot,
    pub component_owners: BTreeMap<Vec<u8>, [u8; 32]>,
}

/// Result of binding root lineage and checking `action_ids` inside `Tx1`.
pub enum ActionTxPrep {
    Replayed {
        receipt_id: ObjectId,
        decision: DecisionFrameV1,
    },
    Fresh {
        state_seq: u64,
        state_revoked: bool,
        hop_quota_used: [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    },
}

/// Inputs committed atomically at the end of `Tx1` (`Auth`).
pub struct ActionTxCommit<'a> {
    pub verified: &'a VerifiedAction,
    pub submission_bytes: &'a [u8],
    pub auth_receipt_id: ObjectId,
    pub decision: &'a DecisionFrameV1,
    pub req_cost: [u64; MAX_QUOTA_SLOTS],
    pub log_index: u64,
    pub record_bytes: &'a [u8],
    pub record_hash: &'a [u8; 64],
    pub now: u64,
}

/// Durable attempt lifecycle state inspected inside `Tx2`, `Tx3`, `Reconcile`, and startup recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredAttemptState {
    Pending,
    Claimed {
        executor: CanonicalName,
        started_at: u64,
    },
    Terminal {
        executor: Option<CanonicalName>,
        started_at: Option<u64>,
        outcome: ExecOutcome,
        reconciled: bool,
    },
}

/// Full stored attempt row returned by [`StateWriteTx::load_attempt`].
#[derive(Debug, Clone)]
pub struct StoredAttempt {
    pub auth_receipt_id: ObjectId,
    pub attempt_id: ObjectId,
    pub state: StoredAttemptState,
    pub submission_bytes: Vec<u8>,
    pub call_bytes: Vec<u8>,
    pub reserved_cost: [u64; MAX_QUOTA_SLOTS],
}

/// Atomic state transition applied to an attempt row + signed log + quota pool.
pub enum AttemptTxCommit<'a> {
    ClaimDispatch {
        auth_receipt_id: ObjectId,
        executor_id: &'a CanonicalName,
        started_at: u64,
        log_index: u64,
        record_bytes: &'a [u8],
        record_hash: &'a [u8; 64],
        now: u64,
    },
    CompleteExec {
        auth_receipt_id: ObjectId,
        outcome: ExecOutcome,
        log_index: u64,
        record_bytes: &'a [u8],
        record_hash: &'a [u8; 64],
        now: u64,
    },
    CompleteReconcile {
        auth_receipt_id: ObjectId,
        resolved_outcome: ExecOutcome,
        log_index: u64,
        record_bytes: &'a [u8],
        record_hash: &'a [u8; 64],
        now: u64,
    },
}

/// Two-phase revocation lookup preserving retry-after-freshness-expiry (Spec 0001 §4.A.4).
pub enum RevokeStage<'a> {
    CheckReplay {
        deployment: &'a Deployment,
        sub: &'a RevokeSubmission,
        revoke_bytes: &'a [u8],
    },
    BindAndCheck {
        deployment: &'a Deployment,
        verified: &'a VerifiedRevocation,
        hop0_bytes: &'a [u8],
        now: u64,
    },
}

/// Parameters committed atomically by [`StateWriteTx::commit_revoke`].
pub struct RevokeTxCommit<'a> {
    pub deployment: &'a Deployment,
    pub verified: &'a VerifiedRevocation,
    pub revoke_bytes: &'a [u8],
    pub log_index: u64,
    pub record_bytes: &'a [u8],
    pub record_hash: &'a [u8; 64],
    pub now: u64,
}

/// Inputs committed atomically for one `RecordDomain::Observations` record (`Spec 0038 §3.3`).
pub struct ObservationsTxCommit<'a> {
    pub stream_key: &'a capgate_crypto::StreamKey,
    pub hops: &'a [capgate_protocol::ParsedSignedHop],
    pub action_ids: &'a [ObjectId],
    pub final_seq: Option<u64>,
    pub batch_flags: u8,
    pub log_index: u64,
    pub record_bytes: &'a [u8],
    pub record_hash: &'a [u8; 64],
    pub now: u64,
}

/// Result returned by [`StateWriteTx::prepare_revoke`].
pub enum RevokePrep {
    Replayed(Option<crate::ActionResult>),
    TargetAlreadyRevoked(bool),
}

/// Distinguishes ordinary event commits from explicit `append_checkpoint` commits for crash tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxCommitKind {
    Event,
    Checkpoint,
}

/// Operations executed while holding the serialized deployment write lock (`BEGIN IMMEDIATE` in
/// single-host SQLite; `SELECT ... FROM deployment_heads FOR UPDATE` in fleet backends).
pub trait StateWriteTx {
    fn head_context(
        &self,
        signer_kid: [u8; 32],
        chain: Option<&DelegationChain>,
    ) -> Result<TxHeadContext, RuntimeError>;

    fn prepare_action(
        &mut self,
        deployment: &Deployment,
        verified: &VerifiedAction,
        submission_bytes: &[u8],
    ) -> Result<ActionTxPrep, RuntimeError>;

    fn commit_action(&mut self, commit: ActionTxCommit<'_>) -> Result<(), RuntimeError>;

    fn load_attempt(&self, auth_receipt_id: ObjectId) -> Result<StoredAttempt, RuntimeError>;

    fn check_dispatch_state(
        &self,
        verified: &VerifiedAction,
        reserved_cost: [u64; MAX_QUOTA_SLOTS],
    ) -> Result<(bool, [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS]), RuntimeError>;

    fn commit_attempt_step(&mut self, step: AttemptTxCommit<'_>) -> Result<(), RuntimeError>;

    fn prepare_revoke(&mut self, stage: RevokeStage<'_>) -> Result<RevokePrep, RuntimeError>;

    fn commit_revoke(&mut self, commit: RevokeTxCommit<'_>) -> Result<(), RuntimeError>;

    fn commit_checkpoint(
        &mut self,
        log_index: u64,
        record_bytes: &[u8],
        record_hash: &[u8; 64],
        now: u64,
    ) -> Result<(), RuntimeError>;

    /// Persist a `ReceiptSigner`-authenticated checkpoint state projection snapshot atomically
    /// inside the same write transaction as `commit_checkpoint` (`Spec 0027 §3.3`).
    fn commit_checkpoint_snapshot(
        &mut self,
        _gateway_key: &dyn capgate_crypto::DomainSigner,
        _epoch: &ValidatedEpoch,
        _checkpoint_log_index: u64,
        _head_record_hash: &[u8; 64],
        _now: u64,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Bind root lineage and read `(state_seq, state_revoked)` for an observation stream inside
    /// the serialized write transaction (`Spec 0038 §3.3`).
    fn prepare_observation_stream(
        &mut self,
        _deployment: &Deployment,
        _verified: &capgate_crypto::VerifiedChain,
        _hop0_bytes: &[u8],
    ) -> Result<(u64, bool), RuntimeError> {
        Err(RuntimeError::State(
            "observation records are not supported by this state backend".into(),
        ))
    }

    /// Atomically persist one signed `RecordDomain::Observations` record, advancing stream
    /// sequence, action IDs, component ownership, and clock high-water mark (`Spec 0038 §3.3`).
    fn commit_observations(
        &mut self,
        _commit: ObservationsTxCommit<'_>,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::State(
            "observation records are not supported by this state backend".into(),
        ))
    }
}

/// Streaming visitor invoked by [`StateBackend::visit_log_records_after`].
pub type LogRecordVisitor<'a> =
    dyn FnMut(u64, &[u8], &[u8; 64]) -> Result<std::ops::ControlFlow<()>, RuntimeError> + 'a;

/// Transactional deployment state seam implemented by embedded single-host `StateStore` in core
/// and multi-replica fleet state backends in downstream extensions (Spec 0012, Spec 0019 §2.F).
pub trait StateBackend {
    fn with_write_tx<T>(
        &mut self,
        kind: TxCommitKind,
        f: impl FnOnce(&mut dyn StateWriteTx) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError>;

    fn current_epoch(&self) -> Result<ValidatedEpoch, RuntimeError>;

    fn verify_live_signer_at(
        &self,
        epoch: &ValidatedEpoch,
        signer_kid: [u8; 32],
        now: u64,
    ) -> Result<(), RuntimeError>;

    fn clock_high_water(&self) -> Result<u64, RuntimeError>;

    /// Read-only query of the active policy epoch's `[valid_from, valid_until)` window.
    fn active_epoch_window(&self) -> Result<(u64, u64), RuntimeError> {
        Ok((0, u64::MAX))
    }

    /// Read-only snapshot of head context for pre-tx validation without opening a write transaction.
    fn read_head_context(
        &self,
        _signer_kid: [u8; 32],
        _chain: Option<&DelegationChain>,
    ) -> Result<Option<TxHeadContext>, RuntimeError> {
        Ok(None)
    }

    /// Read-only lookup of a previously committed revocation order for idempotent replay detection.
    fn lookup_replayed_revoke(
        &self,
        _deployment: &Deployment,
        _sub: &RevokeSubmission,
        _revoke_bytes: &[u8],
    ) -> Result<Option<crate::ActionResult>, RuntimeError> {
        Ok(None)
    }

    fn admission_state(&self) -> Result<BackendAdmissionState, RuntimeError>;

    fn incomplete_attempts(&self) -> Result<Vec<IncompleteAttempt>, RuntimeError>;

    fn terminal_outcome(&self, auth_receipt_id: ObjectId) -> Result<ExecOutcome, RuntimeError>;

    fn next_seq_for_stream(
        &self,
        chain_bytes: &[u8],
        leaf_kid: &[u8; 32],
    ) -> Result<u64, RuntimeError>;

    fn visit_log_records_after(
        &self,
        cursor: u64,
        visit: &mut LogRecordVisitor<'_>,
    ) -> Result<(), RuntimeError>;

    fn quota_usage(&self, tombstone: &TombstoneKey) -> Result<QuotaPoolCounts, RuntimeError> {
        let _ = tombstone;
        Ok(QuotaPoolCounts::default())
    }

    fn has_any_tombstone(&self, tombstones: &[TombstoneKey]) -> Result<bool, RuntimeError> {
        let _ = tombstones;
        Ok(false)
    }

    fn verify_chain_liveness_at(
        &self,
        epoch: &ValidatedEpoch,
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
        let _ = epoch.lookup_key(&verified.root_kid, capgate_protocol::TrustRole::Root, now)?;
        for dtk in verified.dependency_tombstones() {
            let _ = epoch.lookup_key(&dtk.root_kid, capgate_protocol::TrustRole::Root, now)?;
        }
        if self.has_any_tombstone(verified.revocation_tombstones())? {
            return Err(RuntimeError::Conflict("delegation chain has been revoked"));
        }
        Ok(())
    }

    fn non_checkpoint_since_last(&self) -> Result<u64, RuntimeError> {
        Ok(self.admission_state()?.non_checkpoint_since_last)
    }

    fn mark_checkpoint_required(&mut self) -> Result<(), RuntimeError> {
        Ok(())
    }

    fn current_log_index(&self) -> Result<u64, RuntimeError> {
        let mut last = 0u64;
        self.visit_log_records_after(0, &mut |idx, _, _| {
            last = idx;
            Ok(std::ops::ControlFlow::Continue(()))
        })?;
        Ok(last)
    }

    fn load_log_records(&self) -> Result<Vec<Vec<u8>>, RuntimeError> {
        let mut records = Vec::new();
        self.visit_log_records_after(0, &mut |_, bytes, _| {
            records.push(bytes.to_vec());
            Ok(std::ops::ControlFlow::Continue(()))
        })?;
        Ok(records)
    }

    fn local_db_path(&self) -> Option<&Path> {
        None
    }

    fn ensure_not_backend_path(&self, _candidate: &Path) -> Result<(), RuntimeError> {
        Ok(())
    }

    fn lock_lease(&self) -> Option<Arc<crate::state::DbInodeLock>> {
        None
    }
}

/// Deterministically derive a 32-byte adapter idempotency key from `(deployment, auth_receipt_id, attempt_id)`.
pub fn derive_idempotency_key(
    deployment: &Deployment,
    auth_receipt_id: ObjectId,
    attempt_id: ObjectId,
) -> [u8; 32] {
    let mut w = Writer::new();
    w.write_bytes(b"capgate/idempotency/v1\0");
    w.write_blob(&deployment.to_bytes());
    w.write_bytes(auth_receipt_id.as_bytes());
    w.write_bytes(attempt_id.as_bytes());
    let digest = raw_sha512(&w.into_bytes());
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    key
}
