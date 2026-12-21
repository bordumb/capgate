//! Narrow, domain-blind extension seams for non-filesystem resource connectors and fleet state
//! backends (Spec 0000 §5, Spec 0016 §3.3, Spec 0019 §2.F).

use crate::RuntimeError;
use crate::state::IncompleteAttempt;
use capgate_crypto::{TombstoneKey, ValidatedEpoch, raw_sha512};
use capgate_protocol::{Deployment, MAX_QUOTA_SLOTS, ObjectId, ProfileId, TypedToolCall, Writer};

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
    /// Authoritative failure before target mutation; `Tx3` records `ExecOutcome::Failed`.
    ConfirmedNoEffect(RuntimeError),
    /// Indeterminate execution (timeout, transport drop, ambiguous upstream reply);
    /// `Tx3` records `ExecOutcome::Unknown` and keeps reserved quota units locked.
    Uncertain(RuntimeError),
}

/// Post-crash or post-timeout reconciliation status queried by `idempotency_key` alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterReconcileOutcome {
    Succeeded {
        output_digest: [u8; 64],
        effect_digest: Option<[u8; 64]>,
    },
    ConfirmedNoEffect,
    StillUnknown,
}

/// Domain-blind resource execution and deterministic metering contract (Spec 0016 §3.3, Spec 0019 §2.F).
pub trait ResourceAdapter: Send + Sync {
    /// Positive namespace identifier (`1` = built-in workspace filesystem, `>= 2` = external connectors).
    fn namespace_id(&self) -> u16;

    /// Canonical executor identifier recorded in signed `Dispatch` and `Exec` log entries.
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

    /// Reconcile an `Unknown` execution solely from its deterministic `idempotency_key`.
    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let _ = idempotency_key;
        Ok(AdapterReconcileOutcome::StillUnknown)
    }
}

/// Transactional deployment state inspection seam implemented by embedded single-host `StateStore`
/// in core and multi-replica fleet state backends in downstream extensions (Spec 0012, Spec 0019 §2.F).
pub trait StateBackend {
    fn current_epoch(&self) -> Result<ValidatedEpoch, RuntimeError>;
    fn clock_high_water(&self) -> Result<u64, RuntimeError>;
    fn incomplete_attempts(&self) -> Result<Vec<IncompleteAttempt>, RuntimeError>;
    fn next_seq_for_stream(
        &self,
        chain_bytes: &[u8],
        leaf_kid: &[u8; 32],
    ) -> Result<u64, RuntimeError>;
    fn quota_usage(&self, tombstone: &TombstoneKey) -> Result<QuotaPoolCounts, RuntimeError>;
    fn current_log_index(&self) -> Result<u64, RuntimeError>;
    fn load_log_records(&self) -> Result<Vec<Vec<u8>>, RuntimeError>;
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
