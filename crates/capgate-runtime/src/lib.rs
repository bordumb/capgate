//! Gateway runtime orchestrating strict ingress, durable WAL authorization/dispatch/outcome
//! transactions, crash recovery, bound filesystem execution, and checkpoint export (Spec 0001 §4.D).

#[cfg(test)]
#[path = "../tests/integration/common.rs"]
mod common;
#[cfg(test)]
mod recovery_tests;

mod authorization;
mod checkpoint;
pub mod cursor_line;
mod dispatch;
mod error;
pub(crate) mod observation_session;
pub(crate) mod observations;
pub mod pending_journal;
mod pending_recovery;
mod publication;
mod recovery;
mod revocation;
mod worker;

use authorization::ParsedAction;
use checkpoint::{
    maybe_auto_checkpoint_in_tx, next_record_common_from_head, sample_and_verify_head,
};
pub use error::{AttemptError, EpochError, ErrorCode, RuntimeError, SidecarError};
use worker::{AuthJob, run_auth_job};
pub mod adapter;
pub mod classifier;
pub mod executor;
mod files;
#[cfg(unix)]
pub mod in_process;
pub mod ipc;
pub mod local_session;
pub mod mcp;
pub mod operations;
pub mod state;
#[cfg(unix)]
pub mod transport;

pub use adapter::{
    ActionTxCommit, ActionTxPrep, AdapterExecOutcome, AdapterReconcileOutcome, AttemptTxCommit,
    BackendAdmissionState, LogRecordVisitor, ObservationsTxCommit, QuotaPoolCounts,
    ResourceAdapter, RevokePrep, RevokeStage, RevokeTxCommit, StateBackend, StateWriteTx,
    StoredAttempt, StoredAttemptState, TrustSnapshot, TxCommitKind, TxHeadContext,
    derive_idempotency_key,
};
pub use capgate_files::HostContainmentCapabilities;
pub use classifier::*;
pub use executor::*;
#[cfg(unix)]
pub use in_process::{GatewayObserver, InProcessPort};
pub use ipc::*;
pub use mcp::{
    MAX_MULTIPLEXED_PRINCIPALS, McpSession, MultiplexedMcpSession, MultiplexedPrincipal,
};
pub use observations::ObservationOutcome;
pub use operations::*;
pub use pending_journal::pending_observations_dir;
pub use pending_recovery::PendingRecoveryReport;
pub use state::*;
#[cfg(unix)]
pub use transport::*;

use capgate_crypto::{
    CryptoError, DomainSigner, KeyPair, VerifiedAction, compute_output_digest, sign_log_record,
    verify_action_submission, verify_revoke_submission,
};
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, CanonicalDigest64, CanonicalName, CheckpointRecordBody,
    DecisionFrameV1, DecisionKind, Deployment, DispatchRecordBody, ExecOutcome, ExecRecordBody,
    ObjectId, ProtocolError, ReconcileRecordBody, RecordCommon, RecordDomain, RequestKind,
    RevokeSubmission, SCHEMA_VERSION_V2, TrustRole, decode_envelope,
};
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

/// Shared receipt-signer handle wrapping any [`DomainSigner`] (`From<KeyPair>` and
/// `From<Arc<dyn DomainSigner>>`).
#[derive(Clone)]
pub struct GatewaySigner(Arc<dyn DomainSigner>);

impl GatewaySigner {
    pub fn new(signer: Arc<dyn DomainSigner>) -> Self {
        Self(signer)
    }

    pub fn into_arc(self) -> Arc<dyn DomainSigner> {
        self.0
    }
}

impl From<KeyPair> for GatewaySigner {
    fn from(kp: KeyPair) -> Self {
        Self(Arc::new(kp))
    }
}

impl From<Arc<dyn DomainSigner>> for GatewaySigner {
    fn from(signer: Arc<dyn DomainSigner>) -> Self {
        Self(signer)
    }
}

impl DomainSigner for GatewaySigner {
    fn public_key(&self) -> &capgate_protocol::EncodedKey {
        self.0.public_key()
    }

    fn kid(&self) -> [u8; 32] {
        self.0.kid()
    }

    fn suite(&self) -> capgate_protocol::SuiteId {
        self.0.suite()
    }

    fn sign_domain(
        &self,
        domain: capgate_protocol::DomainId,
        payload: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.0.sign_domain(domain, payload)
    }

    fn sign_channel_auth(&self, role_tag: &[u8], payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.0.sign_channel_auth(role_tag, payload)
    }
}

/// Stateful Capgate gateway generic over a transactional [`StateBackend`] (defaulting to
/// embedded single-writer SQLite [`StateStore`]).
pub struct Gateway<S: StateBackend = StateStore> {
    store: S,
    backend: EvaluatorBackend,
    gateway_key: Arc<dyn DomainSigner>,
    executor: WorkspaceExecutor,
    adapters: BTreeMap<u16, Arc<dyn ResourceAdapter>>,
    clock: AnchoredClock,
    export_failed: bool,
    // Ordinary live events may accumulate until the next checkpoint. Reopened
    // tails, recovery outcomes and failed finalizations must be covered first.
    checkpoint_required_for_admission: bool,
    inflight_worker: Option<std::thread::JoinHandle<()>>,
    /// Live Phase 2 non-filesystem adapter attempts currently executing outside the gateway mutex.
    /// Strictly in-memory; never persisted so crash recovery remains fail-closed (`Spec 0035 §3.3`).
    inflight_attempts: std::collections::BTreeSet<ObjectId>,
    /// Pending observation journal files preserved intact because they did not follow from the
    /// last saved log record during startup recovery (`Spec 0038 §3.5`).
    mismatched_observation_journals: Vec<std::path::PathBuf>,
    /// Embedded fast-mode observation streams and causal/revocation flush state (`Spec 0038 §3.4`).
    pub(crate) fast_observations: observation_session::FastObservationCoordinator,
}

impl Gateway<StateStore> {
    pub fn new(
        store: StateStore,
        backend: EvaluatorBackend,
        gateway_key: impl Into<GatewaySigner>,
        executor: WorkspaceExecutor,
        clock: AnchoredClock,
    ) -> Result<Self, RuntimeError> {
        #[cfg(unix)]
        if store.workspace_binding()?.is_none() {
            return Err(RuntimeError::Conflict(
                "state store is missing provisioned workspace root binding",
            ));
        }
        let mut gw = Self::with_backend(store, backend, gateway_key, executor, clock)?;
        if gw.export_failed {
            gw.reconcile_stored_alias_pins()?;
        }
        Ok(gw)
    }
}

impl<S: StateBackend> Gateway<S> {
    /// Construct a gateway backed by any transactional [`StateBackend`] implementation and any
    /// [`DomainSigner`] (accepts [`KeyPair`] or `Arc<dyn DomainSigner>`).
    pub fn with_backend(
        store: S,
        backend: EvaluatorBackend,
        gateway_key: impl Into<GatewaySigner>,
        executor: WorkspaceExecutor,
        clock: AnchoredClock,
    ) -> Result<Self, RuntimeError> {
        Self::with_signer(
            store,
            backend,
            gateway_key.into().into_arc(),
            executor,
            clock,
        )
    }

    /// Construct a gateway backed by any transactional [`StateBackend`] and an explicit
    /// `Arc<dyn DomainSigner>`.
    pub fn with_signer(
        store: S,
        backend: EvaluatorBackend,
        gateway_key: Arc<dyn DomainSigner>,
        executor: WorkspaceExecutor,
        clock: AnchoredClock,
    ) -> Result<Self, RuntimeError> {
        let epoch = store.current_epoch()?;
        if epoch.policy().mode != executor.mode() {
            return Err(RuntimeError::Conflict(
                "executor mode does not match pinned policy mode",
            ));
        }
        let admission = store.admission_state()?;
        #[cfg(unix)]
        if let Some(expected_ws) = admission.workspace_binding {
            let actual_ws = executor.root_identity()?;
            if actual_ws != expected_ws {
                return Err(RuntimeError::WorkspaceChanged);
            }
            executor.verify_live_root_path(expected_ws)?;
            if let Some(db_path) = store.local_db_path() {
                ensure_not_inside_workspace_identity(db_path, expected_ws)?;
            }
        }
        if let Some(db_path) = store.local_db_path() {
            ensure_outside_workspace_dir(db_path, executor.root_path())?;
        }
        let checkpoint_required_for_admission =
            admission.reopen_checkpoint_required || admission.explicit_checkpoint_halt;
        Ok(Self {
            store,
            backend,
            gateway_key,
            executor,
            adapters: BTreeMap::new(),
            clock,
            export_failed: admission.export_halted,
            checkpoint_required_for_admission,
            inflight_worker: None,
            inflight_attempts: std::collections::BTreeSet::new(),
            mismatched_observation_journals: Vec::new(),
            fast_observations: observation_session::FastObservationCoordinator::default(),
        })
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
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

    /// Shared signer handle used by `GatewayServer` workers to sign IPC frames outside the mutex.
    pub(crate) fn gateway_signer(&self) -> Arc<dyn DomainSigner> {
        Arc::clone(&self.gateway_key)
    }

    /// Public key of the gateway's active receipt signer (for mutual IPC authentication).
    pub fn gateway_public_key(&self) -> capgate_protocol::EncodedKey {
        self.gateway_key.public_key().clone()
    }

    /// Verify active policy epoch, clock monotonicity, and receipt signer authority for an IPC handshake.
    pub(crate) fn verify_channel_epoch(
        &self,
    ) -> Result<(capgate_crypto::ValidatedEpoch, u64), RuntimeError> {
        let epoch = self.store.current_epoch()?;
        let now = self
            .clock
            .sample_checked(self.store.clock_high_water()?, epoch.policy().skew)?;
        self.store
            .verify_live_signer_at(&epoch, self.gateway_key.kid(), now)?;
        Ok((epoch, now))
    }

    /// Verify a candidate path (e.g. a Unix socket) is outside the active workspace and backend files.
    pub(crate) fn validate_socket_path(&self, socket_path: &Path) -> Result<(), RuntimeError> {
        self.store.ensure_not_backend_path(socket_path)?;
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
        let admission = self.store.admission_state()?;
        #[cfg(unix)]
        if let Some(expected_ws) = admission.workspace_binding {
            let actual_ws = self.executor.root_identity()?;
            if actual_ws != expected_ws {
                return Err(RuntimeError::WorkspaceChanged);
            }
            self.executor.verify_live_root_path(expected_ws)?;
            for t in targets {
                ensure_not_inside_workspace_identity(t, expected_ws)?;
            }
        }
        let _ = admission;
        for t in targets {
            ensure_outside_workspace_dir(t, self.executor.root_path())?;
        }
        Ok(())
    }

    fn check_store_and_workspace(&self) -> Result<BackendAdmissionState, RuntimeError> {
        if let Some(db_path) = self.store.local_db_path() {
            self.ensure_workspace_unmoved_and_outside(&[db_path])?;
        } else {
            self.ensure_workspace_unmoved_and_outside(&[])?;
        }
        self.store.admission_state()
    }

    fn ensure_admitting(&self) -> Result<(), RuntimeError> {
        let admission = self.check_store_and_workspace()?;
        if self.export_failed || admission.export_halted {
            return Err(RuntimeError::AuditHalted);
        }
        if self.checkpoint_required_for_admission || admission.explicit_checkpoint_halt {
            return Err(RuntimeError::CheckpointRequired);
        }
        if admission.has_incomplete_attempts {
            if self.inflight_attempts.is_empty() {
                return Err(RuntimeError::PendingAttempts);
            }
            let incomplete = self.store.incomplete_attempts()?;
            if incomplete
                .iter()
                .any(|att| !self.inflight_attempts.contains(&att.auth_receipt_id))
            {
                return Err(RuntimeError::PendingAttempts);
            }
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
