//! Gateway runtime orchestrating strict ingress, durable WAL authorization/dispatch/outcome
//! transactions, crash recovery, bound filesystem execution, and checkpoint export (Spec 0001 §4.D).

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;
#[cfg(test)]
mod recovery_tests;

mod authorization;
mod checkpoint;
mod dispatch;
mod error;
mod publication;
mod recovery;
mod revocation;
mod worker;

use authorization::ParsedAction;
use checkpoint::{commit_log_event, next_record_common};
pub use error::{AttemptError, EpochError, ErrorCode, RuntimeError, SidecarError};
use worker::{AuthJob, run_auth_job};
pub mod adapter;
pub mod classifier;
pub mod executor;
mod files;
pub mod ipc;
pub mod mcp;
pub mod operations;
pub mod state;
#[cfg(unix)]
pub mod transport;

pub use adapter::{
    AdapterExecOutcome, AdapterReconcileOutcome, QuotaPoolCounts, ResourceAdapter, StateBackend,
    derive_idempotency_key,
};
pub use classifier::*;
pub use executor::*;
pub use ipc::*;
pub use mcp::{
    MAX_MULTIPLEXED_PRINCIPALS, McpSession, MultiplexedMcpSession, MultiplexedPrincipal,
};
pub use operations::*;
pub use state::*;
#[cfg(unix)]
pub use transport::*;

use capgate_crypto::{
    CryptoError, KeyPair, VerifiedAction, compute_output_digest, sign_log_record,
    verify_action_submission, verify_revoke_submission,
};
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, CanonicalName, CheckpointRecordBody, DecisionFrameV1,
    DecisionKind, Deployment, DispatchRecordBody, ExecOutcome, ExecRecordBody, ObjectId,
    ProtocolError, RecordCommon, RecordDomain, RequestKind, RevokeSubmission, TrustRole,
    decode_envelope,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

pub const AUTO_CHECKPOINT_INTERVAL: u64 = 1024;
/// Bounded deadline covering evaluator execution + auth record signing inside `BEGIN IMMEDIATE` (§4.D.2 item 3).
pub const DEFAULT_AUTH_SIGN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Compatibility entry point for existing gateway consumers.
pub fn random_object_id() -> Result<ObjectId, RuntimeError> {
    capgate_crypto::random_object_id().map_err(|_| RuntimeError::RandomFailure)
}

/// Result of submitting an action or revocation through the gateway.
#[derive(Debug, Clone)]
pub struct ActionResult {
    pub auth_receipt_id: ObjectId,
    pub decision: DecisionFrameV1,
    pub replayed: bool,
    pub outcome: Option<ExecOutcome>,
    pub output: Option<Vec<u8>>,
}

/// Stateful single-writer Capgate gateway with private fields to enforce invariants.
pub struct Gateway {
    store: StateStore,
    backend: EvaluatorBackend,
    gateway_key: Arc<KeyPair>,
    executor: WorkspaceExecutor,
    adapters: BTreeMap<u16, Arc<dyn ResourceAdapter>>,
    clock: AnchoredClock,
    export_failed: bool,
    // Ordinary live events may accumulate until the next checkpoint. Reopened
    // tails, recovery outcomes and failed finalizations must be covered first.
    checkpoint_required_for_admission: bool,
    inflight_worker: Option<std::thread::JoinHandle<()>>,
}

impl Gateway {
    pub fn new(
        store: StateStore,
        backend: EvaluatorBackend,
        gateway_key: KeyPair,
        executor: WorkspaceExecutor,
        clock: AnchoredClock,
    ) -> Result<Self, RuntimeError> {
        let epoch = store.current_epoch()?;
        if epoch.policy().mode != executor.mode() {
            return Err(RuntimeError::Conflict(
                "executor mode does not match pinned policy mode",
            ));
        }
        #[cfg(unix)]
        {
            let expected_ws = store.workspace_binding()?.ok_or(RuntimeError::Conflict(
                "state store is missing provisioned workspace root binding",
            ))?;
            let actual_ws = executor.root_identity()?;
            if actual_ws != expected_ws {
                return Err(RuntimeError::WorkspaceChanged);
            }
            // Also verify the live pathname so rename+replacement between open() and Gateway::new() fails closed on Linux.
            executor.verify_live_root_path(expected_ws)?;
            ensure_not_inside_workspace_identity(store.db_path(), expected_ws)?;
        }
        ensure_outside_workspace_dir(store.db_path(), executor.root_path())?;
        let halted = store.is_export_halted()?;
        // Derive admission debt from EITHER explicit checkpoint_debt OR any uncheckpointed tail
        // (closes upgraded legacy DBs where required=0 after a double failure, P1-5f).
        let checkpoint_required_for_admission =
            store.is_checkpoint_required()? || store.non_checkpoint_since_last()? > 0;
        let mut gw = Self {
            store,
            backend,
            gateway_key: Arc::new(gateway_key),
            executor,
            adapters: BTreeMap::new(),
            clock,
            export_failed: halted,
            checkpoint_required_for_admission,
            inflight_worker: None,
        };
        if halted {
            gw.reconcile_stored_alias_pins()?;
        }
        Ok(gw)
    }

    pub fn store(&self) -> &StateStore {
        &self.store
    }

    /// Register a domain-blind [`ResourceAdapter`] for `namespace_id >= 2` (Spec 0019 §2.F).
    pub fn register_adapter(
        &mut self,
        adapter: Arc<dyn ResourceAdapter>,
    ) -> Result<(), RuntimeError> {
        let ns = adapter.namespace_id();
        if ns <= capgate_protocol::NAMESPACE_FILESYSTEM {
            return Err(RuntimeError::Conflict(
                "namespace_id 0 and 1 (filesystem) cannot be overridden by custom adapters",
            ));
        }
        CanonicalName::parse(adapter.executor_id())?;
        if self.adapters.contains_key(&ns) {
            return Err(RuntimeError::Conflict(
                "duplicate ResourceAdapter registered for namespace_id",
            ));
        }
        self.adapters.insert(ns, adapter);
        Ok(())
    }

    /// Public key of the gateway's active receipt signer (for mutual IPC authentication).
    pub fn gateway_public_key(&self) -> capgate_protocol::EncodedKey {
        self.gateway_key.public_key()
    }

    /// Verify a candidate path (e.g. a Unix socket) is outside the active workspace and store files.
    pub(crate) fn validate_socket_path(&self, socket_path: &Path) -> Result<(), RuntimeError> {
        self.store.ensure_not_store_path(socket_path)?;
        self.ensure_workspace_unmoved_and_outside(&[socket_path])?;
        Ok(())
    }

    fn check_worker_idle(&mut self) -> Result<(), RuntimeError> {
        if let Some(handle) = self.inflight_worker.take() {
            if !handle.is_finished() {
                self.inflight_worker = Some(handle);
                return Err(RuntimeError::Conflict(
                    "previous timed-out worker is still running; refusing overlapping work",
                ));
            }
            let _ = handle.join();
        }
        Ok(())
    }

    fn ensure_workspace_unmoved_and_outside(&self, targets: &[&Path]) -> Result<(), RuntimeError> {
        #[cfg(unix)]
        {
            let expected_ws = self
                .store
                .workspace_binding()?
                .ok_or(RuntimeError::Conflict(
                    "state store is missing provisioned workspace root binding",
                ))?;
            let actual_ws = self.executor.root_identity()?;
            if actual_ws != expected_ws {
                return Err(RuntimeError::WorkspaceChanged);
            }
            // On Linux, root_identity() fstats the pinned FD; also verify the live pathname!
            self.executor.verify_live_root_path(expected_ws)?;
            for t in targets {
                ensure_not_inside_workspace_identity(t, expected_ws)?;
            }
        }
        for t in targets {
            ensure_outside_workspace_dir(t, self.executor.root_path())?;
        }
        Ok(())
    }

    fn ensure_admitting(&self) -> Result<(), RuntimeError> {
        self.ensure_workspace_unmoved_and_outside(&[self.store.db_path()])?;
        if self.export_failed || self.store.is_export_halted()? {
            return Err(RuntimeError::AuditHalted);
        }
        if self.checkpoint_required_for_admission {
            return Err(RuntimeError::CheckpointRequired);
        }
        if self.store.has_incomplete_attempts()? {
            return Err(RuntimeError::PendingAttempts);
        }
        Ok(())
    }

    fn ensure_admitting_and_catchup(&mut self) -> Result<(), RuntimeError> {
        self.check_worker_idle()?;
        self.ensure_admitting()?;
        self.maybe_auto_checkpoint()
    }

    /// Clean shutdown helper: refuse clean exit if a timed-out worker is still active, otherwise
    /// finalize any outstanding checkpoint requirement or uncheckpointed events.
    pub fn shutdown(mut self) -> Result<(), RuntimeError> {
        self.check_worker_idle()?;
        self.finalize_checkpoint_or_halt()
    }
}
pub(crate) fn root_binding_key(
    deployment: &Deployment,
    root_kid: &[u8; 32],
    chain_id: ObjectId,
) -> Vec<u8> {
    let mut w = capgate_protocol::Writer::new();
    w.write_blob(&deployment.to_bytes());
    w.write_bytes(root_kid);
    w.write_bytes(chain_id.as_bytes());
    w.into_bytes()
}
