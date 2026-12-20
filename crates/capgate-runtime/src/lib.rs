//! Gateway runtime orchestrating strict ingress, durable WAL authorization/dispatch/outcome
//! transactions, crash recovery, bound filesystem execution, and checkpoint export (Spec 0001 §4.D).

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;
#[cfg(test)]
mod recovery_tests;

pub mod classifier;
pub mod executor;
mod files;
pub mod ipc;
pub mod mcp;
pub mod operations;
pub mod state;
#[cfg(unix)]
pub mod transport;

pub use classifier::*;
pub use executor::*;
pub use ipc::*;
pub use mcp::McpSession;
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
    ProtocolError, RecordCommon, RecordDomain, RequestKind, RevokeSubmission, ToolCallRecord,
    TrustRole, decode_envelope,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

pub const AUTO_CHECKPOINT_INTERVAL: u64 = 1024;
/// Bounded deadline covering evaluator execution + auth record signing inside `BEGIN IMMEDIATE` (§4.D.2 item 3).
pub const DEFAULT_AUTH_SIGN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Clone)]
pub enum RuntimeError {
    Protocol(ProtocolError),
    Crypto(CryptoError),
    Json(JsonError),
    State(String),
    Filesystem(String),
    Mcp(String),
    ExportPreflight(Box<RuntimeError>),
    /// The request may have reached the gateway, but no trustworthy result arrived.
    SubmissionUncertain(Box<RuntimeError>),
    CommittedExport {
        receipt: Box<ActionResult>,
        source: Box<RuntimeError>,
    },
    /// The checkpoint is durable. Its publication failed after the log commit.
    Publication {
        index: u64,
        hash: Box<[u8; 64]>,
        exports_published: bool,
        detail: String,
    },
    Clock(&'static str),
    Backend(String),
    Executor(String),
    Conflict(&'static str),
    AuditHalted,
    RandomFailure,
}

impl From<ProtocolError> for RuntimeError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}
impl From<CryptoError> for RuntimeError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}
impl From<JsonError> for RuntimeError {
    fn from(e: JsonError) -> Self {
        Self::Json(e)
    }
}

impl core::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "protocol error: {e}"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::Json(e) => write!(f, "json error: {e}"),
            Self::Mcp(m) => f.write_str(m),
            Self::ExportPreflight(source) => write!(f, "export preflight failed: {source}"),
            Self::SubmissionUncertain(source) => write!(
                f,
                "submission outcome unknown, reconcile before retrying: {source}"
            ),
            Self::CommittedExport { receipt, source } => write!(
                f,
                "committed receipt_id={} but export failed: {source}",
                capgate_protocol::to_hex(receipt.auth_receipt_id.as_bytes())
            ),
            Self::Filesystem(m) => f.write_str(m),
            Self::Publication {
                index,
                exports_published,
                detail,
                ..
            } => write!(
                f,
                "checkpoint {index} committed (exports published={exports_published}): {detail}"
            ),
            Self::State(m) => write!(f, "state error: {m}"),
            Self::Clock(m) => write!(f, "clock error: {m}"),
            Self::Backend(m) => write!(f, "backend error: {m}"),
            Self::Executor(m) => write!(f, "executor error: {m}"),
            Self::Conflict(m) => write!(f, "conflict: {m}"),
            Self::AuditHalted => write!(
                f,
                "admissions halted due to unrecoverable audit export failure"
            ),
            Self::RandomFailure => write!(f, "CSPRNG failure"),
        }
    }
}

impl std::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ExportPreflight(source)
            | Self::SubmissionUncertain(source)
            | Self::CommittedExport { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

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

fn auth_record_common(
    tx: &rusqlite::Transaction<'_>,
    epoch: &capgate_crypto::ValidatedEpoch,
    signer_kid: [u8; 32],
    recorded_at: u64,
) -> Result<RecordCommon, RuntimeError> {
    let (prev_idx, previous_record_hash) = log_head(tx)?;
    let log_index = prev_idx
        .checked_add(1)
        .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
    Ok(RecordCommon {
        deployment: epoch.policy().deployment.clone(),
        log_index,
        recorded_at,
        policy_digest: *epoch.policy_digest().as_bytes(),
        signer_kid,
        previous_record_hash,
    })
}

// No database or executor handles cross this boundary. A late result can only
// be discarded, never committed or dispatched by the worker.
struct AuthJob {
    backend: EvaluatorBackend,
    signer: Arc<KeyPair>,
    common: RecordCommon,
    receipt_id: ObjectId,
    request_kind: RequestKind,
    evidence: Vec<u8>,
    eval_request: Vec<u8>,
}

impl AuthJob {
    fn run(
        self,
    ) -> Result<
        (
            DecisionFrameV1,
            Vec<u8>,
            capgate_protocol::CanonicalDigest64,
        ),
        RuntimeError,
    > {
        let result = self.backend.evaluate(&self.eval_request)?;
        let (_, dp) = decode_envelope(&result.response_env)?;
        let decision = DecisionFrameV1::decode_exact(dp)?;
        let body = AuthRecordBody {
            common: self.common,
            receipt_id: self.receipt_id,
            request_kind: self.request_kind,
            evidence: self.evidence,
            eval_request: self.eval_request,
            decision: result.response_env,
            backend: result.backend_id,
            elf_sha256: result.elf_sha256,
            elf_sha512: result.elf_sha512,
            host_flags: result.host_flags,
        }
        .to_bytes();
        let (record, hash) = sign_log_record(&self.signer, RecordDomain::Auth, &body)?;
        Ok((decision, record, hash))
    }
}

fn run_auth_job<T: Send + 'static>(
    inflight: &mut Option<std::thread::JoinHandle<()>>,
    start: Instant,
    budget: Duration,
    job: impl FnOnce() -> Result<T, RuntimeError> + Send + 'static,
) -> Result<T, RuntimeError> {
    let timeout = || {
        RuntimeError::Backend("authorization evaluation/signing exceeded bounded deadline".into())
    };
    if start.elapsed() >= budget {
        return Err(timeout());
    }
    let (sender, receiver) = mpsc::sync_channel(1);
    let handle = std::thread::Builder::new()
        .name("capgate-auth".into())
        .spawn(move || {
            let _ = sender.send(job());
        })
        .map_err(|e| RuntimeError::Backend(format!("start authorization worker: {e}")))?;
    match receiver.recv_timeout(budget.saturating_sub(start.elapsed())) {
        Ok(result) if start.elapsed() < budget => result,
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(RuntimeError::Backend(
            "authorization worker exited without a result".into(),
        )),
        _ => {
            *inflight = Some(handle);
            Err(timeout())
        }
    }
}

/// Stateful single-writer Capgate gateway with private fields to enforce invariants.
pub struct Gateway {
    store: StateStore,
    backend: EvaluatorBackend,
    gateway_key: Arc<KeyPair>,
    executor: WorkspaceExecutor,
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
                return Err(RuntimeError::Conflict(
                    "workspace directory identity does not match provisioned binding",
                ));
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

    /// Reconcile stored export pins on a halted store before accepting recovery:
    /// - Verifies every pinned path stays outside the store and bound workspace BEFORE probing
    ///   (preserving original pins on redirection).
    /// - Preserves pins and propagates errors on transient I/O failures (e.g., `EACCES`).
    /// - Handles both paired pins `(Some, Some)` and lone pins `(Some, None)` / `(None, Some)`.
    /// - Clears ONLY the offending slot for confirmed impossible pairs (`PairAlias`) or
    ///   definitively unusable paths (`ENAMETOOLONG`, `ENOTDIR`, companion alias), keeping
    ///   `export_halted = true`.
    pub fn reconcile_stored_alias_pins(&mut self) -> Result<(), RuntimeError> {
        if !self.store.is_export_halted()? {
            return Ok(());
        }
        let (pin_j, pin_s) = self.store.pinned_export_paths()?;
        let reserved = self.store.reserved_companion_paths();
        match (pin_j, pin_s) {
            (None, None) => Ok(()),
            (Some(pj), None) => {
                let jp = bytes_to_path(&pj);
                self.store.ensure_not_store_path(&jp)?;
                self.ensure_workspace_unmoved_and_outside(&[&jp])?;
                ensure_no_parent_symlink_or_nondir(&jp)?;
                ensure_single_link_if_exists(&jp)?;
                match canonical_export_path_classified(&jp) {
                    Ok(cj) => {
                        self.store.ensure_not_store_path(&cj)?;
                        self.ensure_workspace_unmoved_and_outside(&[&cj])?;
                        match probe_single_not_companion(&cj, &reserved) {
                            Ok(()) => Ok(()),
                            Err(SingleProbeError::Unusable(_)) => {
                                self.store.set_export_halted(true, None, None)
                            }
                            Err(SingleProbeError::Transient(e)) => Err(e),
                        }
                    }
                    Err(CanonError::MissingDir(_)) => Ok(()),
                    Err(CanonError::ChangedLeaf(_)) => Err(RuntimeError::Conflict(
                        "pinned export path changed to a symlink, directory, or non-regular file",
                    )),
                    Err(CanonError::Unusable(_)) => self.store.set_export_halted(true, None, None),
                    Err(CanonError::Transient(e)) => Err(e),
                }
            }
            (None, Some(ps)) => {
                let sp = bytes_to_path(&ps);
                self.store.ensure_not_store_path(&sp)?;
                self.ensure_workspace_unmoved_and_outside(&[&sp])?;
                ensure_no_parent_symlink_or_nondir(&sp)?;
                ensure_single_link_if_exists(&sp)?;
                match canonical_export_path_classified(&sp) {
                    Ok(cs) => {
                        self.store.ensure_not_store_path(&cs)?;
                        self.ensure_workspace_unmoved_and_outside(&[&cs])?;
                        match probe_single_not_companion(&cs, &reserved) {
                            Ok(()) => Ok(()),
                            Err(SingleProbeError::Unusable(_)) => {
                                self.store.set_export_halted(true, None, None)
                            }
                            Err(SingleProbeError::Transient(e)) => Err(e),
                        }
                    }
                    Err(CanonError::MissingDir(_)) => Ok(()),
                    Err(CanonError::ChangedLeaf(_)) => Err(RuntimeError::Conflict(
                        "pinned export path changed to a symlink, directory, or non-regular file",
                    )),
                    Err(CanonError::Unusable(_)) => self.store.set_export_halted(true, None, None),
                    Err(CanonError::Transient(e)) => Err(e),
                }
            }
            (Some(pj), Some(ps)) => {
                let jp = bytes_to_path(&pj);
                let sp = bytes_to_path(&ps);
                self.store.ensure_not_store_path(&jp)?;
                self.store.ensure_not_store_path(&sp)?;
                self.ensure_workspace_unmoved_and_outside(&[&jp, &sp])?;
                ensure_no_parent_symlink_or_nondir(&jp)?;
                ensure_no_parent_symlink_or_nondir(&sp)?;
                ensure_single_link_if_exists(&jp)?;
                ensure_single_link_if_exists(&sp)?;
                let res_j = canonical_export_path_classified(&jp);
                let res_s = canonical_export_path_classified(&sp);
                if let Ok(ref cj) = res_j {
                    self.store.ensure_not_store_path(cj)?;
                    self.ensure_workspace_unmoved_and_outside(&[cj.as_path()])?;
                }
                if let Ok(ref cs) = res_s {
                    self.store.ensure_not_store_path(cs)?;
                    self.ensure_workspace_unmoved_and_outside(&[cs.as_path()])?;
                }
                match (res_j, res_s) {
                    (Err(CanonError::ChangedLeaf(_)), _) | (_, Err(CanonError::ChangedLeaf(_))) => {
                        Err(RuntimeError::Conflict(
                            "pinned export path changed to a symlink, directory, or non-regular file",
                        ))
                    }
                    (Err(CanonError::Transient(e)), _) | (_, Err(CanonError::Transient(e))) => {
                        Err(e)
                    }
                    (Ok(cj), Ok(cs)) => match probe_distinct_export_files(&cj, &cs, &reserved) {
                        Ok(()) => Ok(()),
                        Err(ProbeError::PairAlias(_)) => {
                            // Preserve the original JSONL pin bytes when clearing the impossible sidecar pin.
                            self.store.set_export_halted(true, Some(&pj), None)
                        }
                        Err(ProbeError::UnusableJsonl(_)) => {
                            self.store.set_export_halted(true, None, Some(&ps))
                        }
                        Err(ProbeError::UnusableSidecar(_)) => {
                            self.store.set_export_halted(true, Some(&pj), None)
                        }
                        Err(ProbeError::Transient(e)) => Err(e),
                    },
                    (j_r, s_r) => {
                        let next_j = match j_r {
                            Err(CanonError::Unusable(_)) => None,
                            _ => Some(pj.as_slice()),
                        };
                        let next_s = match s_r {
                            Err(CanonError::Unusable(_)) => None,
                            _ => Some(ps.as_slice()),
                        };
                        if next_j.is_none() || next_s.is_none() {
                            self.store.set_export_halted(true, next_j, next_s)?;
                        }
                        Ok(())
                    }
                }
            }
        }
    }

    pub fn store(&self) -> &StateStore {
        &self.store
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
                return Err(RuntimeError::Conflict(
                    "bound workspace root directory changed or moved since gateway open",
                ));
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

    /// Validate export targets before recovery/dispatch (no writes or halts performed).
    pub fn validate_export_targets(
        &self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<(), RuntimeError> {
        self.store.ensure_not_store_path(jsonl_path)?;
        self.store.ensure_not_store_path(sidecar_path)?;
        self.ensure_workspace_unmoved_and_outside(&[jsonl_path, sidecar_path])?;
        let canon_j = canonical_export_path(jsonl_path)?;
        let canon_s = canonical_export_path(sidecar_path)?;
        self.store.ensure_not_store_path(&canon_j)?;
        self.store.ensure_not_store_path(&canon_s)?;
        self.ensure_workspace_unmoved_and_outside(&[&canon_j, &canon_s])?;
        ensure_distinct_export_files(&canon_j, &canon_s)?;
        self.store
            .preflight_jsonl_export(&canon_j)
            .map_err(ExportPreflightError::into_runtime)?;
        self.store
            .validate_existing_sidecar_for_deployment(&canon_s)?;
        let s_parent = canon_s.parent().unwrap_or_else(|| Path::new("."));
        let sp_meta = std::fs::symlink_metadata(s_parent)
            .map_err(|e| RuntimeError::State(format!("stat sidecar parent: {e}")))?;
        if !sp_meta.file_type().is_dir() {
            return Err(RuntimeError::State(
                "sidecar parent path is not a directory".into(),
            ));
        }
        match std::fs::symlink_metadata(&canon_s) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.file_type().is_file() {
                    return Err(RuntimeError::State(
                        "sidecar destination must be an ordinary non-symlink file".into(),
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    if m.nlink() != 1 {
                        return Err(RuntimeError::State(
                            "sidecar destination must not have multiple hard links".into(),
                        ));
                    }
                    if (m.permissions().mode() & 0o777) != 0o600 {
                        return Err(RuntimeError::State(
                            "sidecar destination must have exact mode 0600".into(),
                        ));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(RuntimeError::State(format!("stat sidecar: {e}"))),
        }
        // Kernel create_new probe catches Unicode case-folding / NFC-NFD aliases (élog/Élog,
        // café0.db/CAFÉ0.DB-journal) and path errors (ENAMETOOLONG) before dispatch.
        probe_distinct_export_files(&canon_j, &canon_s, &self.store.reserved_companion_paths())
            .map_err(ProbeError::into_runtime)?;
        if self.export_failed || self.store.is_export_halted()? {
            let (pin_j, pin_s) = self.store.pinned_export_paths()?;
            if let Some(ref pj) = pin_j
                && !matches_pinned_path(pj, &canon_j)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned JSONL path".into(),
                ));
            }
            if let Some(ref ps) = pin_s
                && !matches_pinned_path(ps, &canon_s)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned sidecar path".into(),
                ));
            }
        }
        Ok(())
    }

    /// Validate export targets before recovery/dispatch, and if an existing JSONL export has a
    /// confirmed prefix/content conflict, durably halt admissions and pin the destination pair
    /// until reconciled (§4.D.2).
    pub fn preflight_exports_or_halt(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<(), RuntimeError> {
        self.store.ensure_not_store_path(jsonl_path)?;
        self.store.ensure_not_store_path(sidecar_path)?;
        self.ensure_workspace_unmoved_and_outside(&[jsonl_path, sidecar_path])?;
        let canon_j = canonical_export_path(jsonl_path)?;
        let canon_s = canonical_export_path(sidecar_path)?;
        self.store.ensure_not_store_path(&canon_j)?;
        self.store.ensure_not_store_path(&canon_s)?;
        self.ensure_workspace_unmoved_and_outside(&[&canon_j, &canon_s])?;
        ensure_distinct_export_files(&canon_j, &canon_s)?;
        if let Err(err) = self.store.preflight_jsonl_export(&canon_j) {
            match err {
                ExportPreflightError::PrefixConflict(e) => {
                    // Check existing pins FIRST before halting so a failed preflight(B, other)
                    // on a JSONL-only halt for A never fills an empty sidecar slot!
                    if self.export_failed || self.store.is_export_halted()? {
                        let (pin_j, pin_s) = self.store.pinned_export_paths()?;
                        if let Some(ref pj) = pin_j
                            && !matches_pinned_path(pj, &canon_j)
                        {
                            return Err(RuntimeError::State(
                                "halted export recovery must reconcile the original pinned JSONL path".into(),
                            ));
                        }
                        if let Some(ref ps) = pin_s
                            && !matches_pinned_path(ps, &canon_s)
                        {
                            return Err(RuntimeError::State(
                                "halted export recovery must reconcile the original pinned sidecar path".into(),
                            ));
                        }
                    }
                    let cj_b = path_to_bytes(&canon_j);
                    let cs_b = path_to_bytes(&canon_s);
                    let sidecar_pin = if self
                        .store
                        .validate_existing_sidecar_for_deployment(&canon_s)
                        .is_ok()
                    {
                        Some(cs_b.as_slice())
                    } else {
                        None
                    };
                    self.halt_with_error(Some(&cj_b), sidecar_pin)?;
                    return Err(e);
                }
                ExportPreflightError::InvalidTarget(e) => return Err(e),
            }
        }
        self.validate_export_targets(jsonl_path, sidecar_path)
    }

    pub fn sync_jsonl_export(&mut self, export_path: &Path) -> Result<u64, RuntimeError> {
        self.store.ensure_not_store_path(export_path)?;
        // Reject paths inside the workspace (including missing descendants) BEFORE pinning.
        self.ensure_workspace_unmoved_and_outside(&[export_path])?;
        let norm_j = normalize_export_path_lossless(export_path)?;
        let norm_j_b = path_to_bytes(&norm_j);
        // Check existing pins BEFORE halting or updating any pin.
        if self.export_failed || self.store.is_export_halted()? {
            let (pin_j, _) = self.store.pinned_export_paths()?;
            if let Some(ref pj) = pin_j
                && !matches_pinned_path(pj, &norm_j)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned JSONL path".into(),
                ));
            }
        }
        // Classify the ORIGINAL path first so final symlinks are never followed by normalization.
        let canon = match canonical_export_path_classified(export_path) {
            Ok(p) => p,
            Err(err) => {
                let pin = match err {
                    CanonError::MissingDir(_) | CanonError::Transient(_) => {
                        Some(norm_j_b.as_slice())
                    }
                    CanonError::ChangedLeaf(_) | CanonError::Unusable(_) => None,
                };
                self.halt_with_error(pin, None)?;
                return Err(err.into_runtime());
            }
        };
        self.store.ensure_not_store_path(&canon)?;
        ensure_outside_workspace_dir(&canon, self.executor.root_path())?;
        let canon_b = path_to_bytes(&canon);
        if let Err(probe_err) =
            probe_single_not_companion(&canon, &self.store.reserved_companion_paths())
        {
            match probe_err {
                SingleProbeError::Unusable(e) => {
                    // Keep admission halted without pinning an unusable target (e.g. companion alias or ENAMETOOLONG).
                    self.halt_with_error(None, None)?;
                    return Err(e);
                }
                SingleProbeError::Transient(e) => {
                    // Preserve existing pins (or pin intended path if unset) on transient I/O errors.
                    self.halt_with_error(Some(&canon_b), None)?;
                    return Err(e);
                }
            }
        }
        if self.export_failed || self.store.is_export_halted()? {
            let (pin_j, _) = self.store.pinned_export_paths()?;
            if let Some(ref pj) = pin_j
                && !matches_pinned_path(pj, &canon)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned JSONL path".into(),
                ));
            }
        }
        match self.store.sync_jsonl_export(&canon) {
            Ok(count) => Ok(count),
            Err(e) => {
                self.halt_with_error(Some(&canon_b), None)?;
                Err(e)
            }
        }
    }

    fn halt_with_error(
        &mut self,
        jsonl_pin: Option<&[u8]>,
        sidecar_pin: Option<&[u8]>,
    ) -> Result<(), RuntimeError> {
        self.export_failed = true;
        let (existing_j, existing_s) = self.store.pinned_export_paths()?;
        // Never replace an existing pin with a different path until the first conflict is reconciled.
        let jp = existing_j.as_deref().or(jsonl_pin);
        let sp = existing_s.as_deref().or(sidecar_pin);
        self.store.set_export_halted(true, jp, sp)
    }

    /// Block admission until a signed checkpoint commits, independently of exports.
    pub fn persist_checkpoint_halt(&mut self) -> Result<(), RuntimeError> {
        self.checkpoint_required_for_admission = true;
        self.store.mark_checkpoint_required()
    }

    /// Finalize a required clean-exit checkpoint (shared across submit, submit-revoke, mcp-proxy,
    /// and shutdown); on ANY failure (including counting pending records) marks session/durable
    /// checkpoint debt and surfaces BOTH errors (P1-5c).
    pub fn finalize_checkpoint_or_halt(&mut self) -> Result<(), RuntimeError> {
        let pending = match self.store.non_checkpoint_since_last() {
            Ok(n) => n,
            Err(cnt_err) => {
                if let Err(debt_err) = self.persist_checkpoint_halt() {
                    return Err(RuntimeError::State(format!(
                        "checkpoint count failed ({cnt_err}); persisting checkpoint debt also failed ({debt_err})"
                    )));
                }
                return Err(cnt_err);
            }
        };
        if pending == 0 && !self.checkpoint_required_for_admission {
            return Ok(());
        }
        match self.append_checkpoint() {
            Ok(_) => Ok(()),
            Err(cp_err) => {
                if let Err(debt_err) = self.persist_checkpoint_halt() {
                    return Err(RuntimeError::State(format!(
                        "checkpoint failed ({cp_err}); persisting checkpoint debt also failed ({debt_err})"
                    )));
                }
                Err(cp_err)
            }
        }
    }

    fn ensure_admitting(&self) -> Result<(), RuntimeError> {
        self.ensure_workspace_unmoved_and_outside(&[self.store.db_path()])?;
        if self.export_failed || self.store.is_export_halted()? {
            return Err(RuntimeError::AuditHalted);
        }
        if self.checkpoint_required_for_admission {
            return Err(RuntimeError::Conflict(
                "pending required checkpoint must succeed before admitting new work",
            ));
        }
        if self.store.has_incomplete_attempts()? {
            return Err(RuntimeError::Conflict(
                "incomplete PENDING/CLAIMED attempts exist; run recover_incomplete before admitting new work",
            ));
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

    /// Principal-bound action submission (§4.A.3:103): requires the authenticated channel peer
    /// `peer_kid` to equal `Action.leaf_kid` before ANY state lookup, retry retrieval, or output
    /// delivery so captured signed submissions cannot retrieve receipts or outputs.
    pub fn submit_action_as(
        &mut self,
        peer_kid: &[u8; 32],
        submission_bytes: &[u8],
    ) -> Result<ActionResult, RuntimeError> {
        let sub = ActionSubmission::decode_exact(submission_bytes)?;
        if sub.action().leaf_kid() != peer_kid {
            return Err(RuntimeError::Conflict(
                "authenticated peer does not match action leaf_kid",
            ));
        }
        self.ensure_admitting_and_catchup()?;
        self.submit_parsed_action(&sub)
    }

    /// Transaction 1 + 2 + Execution + Transaction 3 for a signed `ActionSubmission`.
    pub fn submit_action(&mut self, submission_bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        self.ensure_admitting_and_catchup()?;
        self.submit_parsed_action(&ActionSubmission::decode_exact(submission_bytes)?)
    }

    fn submit_parsed_action(
        &mut self,
        sub: &ActionSubmission,
    ) -> Result<ActionResult, RuntimeError> {
        let (auth_receipt_id, decision, replayed) = self.authorize_parsed_action_tx(sub)?;

        if replayed || decision.decision != DecisionKind::Allow {
            return Ok(ActionResult {
                auth_receipt_id,
                decision,
                replayed,
                outcome: None,
                output: None,
            });
        }

        let claimed = self.claim_dispatch_tx(auth_receipt_id, sub)?;
        let Some(invocation) = claimed else {
            return Ok(ActionResult {
                auth_receipt_id,
                decision,
                replayed: false,
                outcome: Some(ExecOutcome::NotExecuted),
                output: None,
            });
        };

        let exec_result = invocation.execute_with_timeout_leased(
            &self.executor,
            DEFAULT_EXEC_TIMEOUT,
            self.store.lock_lease(),
        );
        let (outcome, output) = match exec_result {
            Ok(bytes) => {
                self.record_exec_outcome_tx(auth_receipt_id, ExecOutcome::Succeeded, Some(&bytes))?;
                (ExecOutcome::Succeeded, Some(bytes))
            }
            Err(ExecutionTimeoutError::Failed(_)) => {
                self.record_exec_outcome_tx(auth_receipt_id, ExecOutcome::Failed, None)?;
                (ExecOutcome::Failed, None)
            }
            Err(ExecutionTimeoutError::TimedOut(handle)) => {
                self.inflight_worker = Some(handle);
                self.record_exec_outcome_tx(auth_receipt_id, ExecOutcome::Unknown, None)?;
                (ExecOutcome::Unknown, None)
            }
        };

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
        self.authorize_parsed_action_tx(&ActionSubmission::decode_exact(submission_bytes)?)
    }

    fn authorize_parsed_action_tx(
        &mut self,
        sub: &ActionSubmission,
    ) -> Result<(ObjectId, DecisionFrameV1, bool), RuntimeError> {
        let submission_bytes = sub.encode();
        let gw_kid = self.gateway_key.kid();
        let exec_mode = self.executor.mode();

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        // Load all mutable inputs strictly AFTER acquiring BEGIN IMMEDIATE.
        let epoch = load_current_epoch(&tx)?;
        let revs = load_historical_revocations(&tx)?;
        let trusted_kids = load_historical_trusted_kids(&tx)?;
        let comp_owners = ownership::for_hops(&tx, sub.chain().hops())?;
        if epoch.policy().mode != exec_mode {
            return Err(RuntimeError::Conflict(
                "executor mode does not match active policy mode",
            ));
        }
        let hwm = load_clock_hwm(&tx)?;
        let now = self.clock.sample_checked(hwm, epoch.policy().skew)?;
        ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
        ensure_not_retroactively_revoked(&revs, &gw_kid, now)?;
        let verified: VerifiedAction = verify_action_submission(sub, &epoch, now)?;
        ensure_not_retroactively_revoked(&revs, &verified.chain().root_kid, now)?;
        ensure_delegated_kids_valid(&revs, &trusted_kids, &verified.chain().hop_kids, now)?;
        ensure_delegated_components_valid(&comp_owners, sub.chain().hops())?;

        // Check/bind root grant for (deployment, root_kid, chain_id).
        let root_key = root_binding_key(
            &epoch.policy().deployment,
            &verified.chain().root_kid,
            verified.chain().chain_id,
        );
        let hop0 = sub.chain().hops()[0].raw_signed();
        let existing_root: Option<Vec<u8>> = tx
            .query_row(
                "SELECT hop0_bytes FROM root_bindings WHERE root_key = ?1",
                params![root_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        match existing_root {
            Some(existing) if existing.as_slice() != hop0 => {
                return Err(RuntimeError::Conflict("conflicting root grant for lineage"));
            }
            None => {
                tx.execute(
                    "INSERT INTO root_bindings (root_key, hop0_bytes) VALUES (?1, ?2)",
                    params![root_key, hop0],
                )
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            }
            _ => {}
        }

        // Check exact retry / ID reuse on (stream, action_id).
        let sk = stream_db_key(verified.stream());
        let existing_action: Option<(Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT submission_bytes, auth_record FROM action_ids WHERE stream_key = ?1 AND action_id = ?2",
                params![sk, sub.action().action_id().as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        if let Some((orig_sub, orig_rec)) = existing_action {
            if orig_sub != submission_bytes {
                return Err(RuntimeError::Conflict(
                    "action_id reused with different signed bytes",
                ));
            }
            let (_, body, _) = capgate_protocol::ParsedRecord::peek_header(&orig_rec)?;
            let auth = AuthRecordBody::decode_exact(&body)?;
            let (_, dp) = decode_envelope(&auth.decision)?;
            let dec = DecisionFrameV1::decode_exact(dp)?;
            return Ok((auth.receipt_id, dec, true));
        }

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
        for t in &verified.chain().tombstones {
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

        let common = auth_record_common(&tx, &epoch, gw_kid, now)?;
        let log_index = common.log_index;
        let auth_receipt_id = random_object_id()?;
        let start = Instant::now();
        let eval_req = verified.build_eval_envelope(state_seq, state_revoked)?;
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

        commit_log_event(tx, &self.gateway_key, &epoch, now)?;
        Ok((auth_receipt_id, dec, false))
    }

    /// Transaction 2: recheck eligibility under lock and bind persisted bytes before claiming.
    fn claim_dispatch_tx(
        &mut self,
        auth_receipt_id: ObjectId,
        sub: &ActionSubmission,
    ) -> Result<Option<AuthorizedInvocation>, RuntimeError> {
        // Recheck workspace root identity before every dispatch (even with exports disabled).
        self.ensure_workspace_unmoved_and_outside(&[self.store.db_path()])?;
        let gw_kid = self.gateway_key.kid();
        let exec_mode = self.executor.mode();
        let exec_id_str = self.executor.executor_id().to_string();

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        let epoch = load_current_epoch(&tx)?;
        let revs = load_historical_revocations(&tx)?;
        let trusted_kids = load_historical_trusted_kids(&tx)?;
        if epoch.policy().mode != exec_mode {
            return Err(RuntimeError::Conflict(
                "executor mode does not match active policy mode",
            ));
        }
        let hwm = load_clock_hwm(&tx)?;
        let now = self.clock.sample_checked(hwm, epoch.policy().skew)?;
        ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
        ensure_not_retroactively_revoked(&revs, &gw_kid, now)?;

        let (att_b, status, stored_sub, stored_call): (Vec<u8>, String, Vec<u8>, Vec<u8>) = tx
            .query_row(
                "SELECT attempt_id, status, submission_bytes, call_bytes FROM attempts WHERE auth_receipt_id = ?1",
                params![auth_receipt_id.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let attempt_arr: [u8; 16] = att_b
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt attempt_id".into()))?;
        let attempt_id = ObjectId::from_bytes(attempt_arr)?;
        if status != "PENDING" {
            return Err(RuntimeError::Conflict("attempt is no longer pending"));
        }
        if stored_sub != sub.encode() || stored_call.as_slice() != sub.action().call_bytes() {
            return Err(RuntimeError::Conflict(
                "persisted attempt bytes do not match verified submission",
            ));
        }

        let mut eligible = true;
        let disp_comp_owners = ownership::for_hops(&tx, sub.chain().hops())?;
        if let Ok(verified) = verify_action_submission(sub, &epoch, now) {
            if ensure_not_retroactively_revoked(&revs, &verified.chain().root_kid, now).is_err()
                || ensure_delegated_kids_valid(
                    &revs,
                    &trusted_kids,
                    &verified.chain().hop_kids,
                    now,
                )
                .is_err()
                || ensure_delegated_components_valid(&disp_comp_owners, sub.chain().hops()).is_err()
            {
                eligible = false;
            }
            for t in &verified.chain().tombstones {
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
                    eligible = false;
                    break;
                }
            }
            if eligible {
                let check_env = verified.build_eval_envelope(sub.action().seq() - 1, false)?;
                let (_, rp) = decode_envelope(&check_env)?;
                let req = capgate_protocol::EvaluateActionRequestV1::decode_exact(rp)?;
                if capgate_protocol::evaluate_action(&req).decision != DecisionKind::Allow {
                    eligible = false;
                }
            }
        } else {
            eligible = false;
        }

        let (prev_idx, prev_hash) = log_head(&tx)?;
        let log_index = prev_idx
            .checked_add(1)
            .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
        let exec_id = CanonicalName::parse(&exec_id_str)?;

        if !eligible {
            let body = ExecRecordBody {
                common: RecordCommon {
                    deployment: epoch.policy().deployment.clone(),
                    log_index,
                    recorded_at: now,
                    policy_digest: *epoch.policy_digest().as_bytes(),
                    signer_kid: gw_kid,
                    previous_record_hash: prev_hash,
                },
                auth_receipt_id,
                attempt_id,
                executor_id: exec_id,
                started_at: 0,
                outcome: ExecOutcome::NotExecuted,
                output_digest: [0u8; 64],
            }
            .to_bytes();
            let (rec_bytes, rec_hash) =
                sign_log_record(&self.gateway_key, RecordDomain::Exec, &body)?;
            insert_log_row(
                &tx,
                log_index,
                RecordDomain::Exec,
                &rec_bytes,
                rec_hash.as_bytes(),
            )?;
            tx.execute(
                "UPDATE attempts SET status = 'TERMINAL' WHERE auth_receipt_id = ?1",
                params![auth_receipt_id.as_bytes().as_slice()],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
            tx.execute(
                "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
                params![now as i64],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
            commit_log_event(tx, &self.gateway_key, &epoch, now)?;
            return Ok(None);
        }

        let body = DispatchRecordBody {
            common: RecordCommon {
                deployment: epoch.policy().deployment.clone(),
                log_index,
                recorded_at: now,
                policy_digest: *epoch.policy_digest().as_bytes(),
                signer_kid: gw_kid,
                previous_record_hash: prev_hash,
            },
            auth_receipt_id,
            attempt_id,
            executor_id: exec_id,
        }
        .to_bytes();
        let (rec_bytes, rec_hash) =
            sign_log_record(&self.gateway_key, RecordDomain::Dispatch, &body)?;
        insert_log_row(
            &tx,
            log_index,
            RecordDomain::Dispatch,
            &rec_bytes,
            rec_hash.as_bytes(),
        )?;
        tx.execute(
            "UPDATE attempts SET status = 'CLAIMED', executor_id = ?2, started_at = ?3 WHERE auth_receipt_id = ?1",
            params![auth_receipt_id.as_bytes().as_slice(), exec_id_str, now as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
            params![now as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        commit_log_event(tx, &self.gateway_key, &epoch, now)?;

        // Build invocation strictly from the verified submission's immutable call.
        let call = ToolCallRecord::decode_exact(sub.action().call_bytes())?;
        Ok(Some(AuthorizedInvocation::new(
            auth_receipt_id,
            attempt_id,
            call,
        )))
    }

    /// Transaction 3: persist terminal execution outcome using stored `executor_id` and `started_at`.
    fn record_exec_outcome_tx(
        &mut self,
        auth_receipt_id: ObjectId,
        outcome: ExecOutcome,
        output_bytes: Option<&[u8]>,
    ) -> Result<(), RuntimeError> {
        let gw_kid = self.gateway_key.kid();
        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        let epoch = load_current_epoch(&tx)?;
        let revs = load_historical_revocations(&tx)?;
        let hwm = load_clock_hwm(&tx)?;
        let now = self.clock.sample_checked(hwm, epoch.policy().skew)?;
        ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
        ensure_not_retroactively_revoked(&revs, &gw_kid, now)?;

        let (att_b, stored_exec_id, started_at): (Vec<u8>, String, i64) = tx
            .query_row(
                "SELECT attempt_id, executor_id, started_at FROM attempts WHERE auth_receipt_id = ?1 AND status = 'CLAIMED'",
                params![auth_receipt_id.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let attempt_arr: [u8; 16] = att_b
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt attempt_id".into()))?;
        let attempt_id = ObjectId::from_bytes(attempt_arr)?;

        let output_digest = match (outcome, output_bytes) {
            (ExecOutcome::Succeeded, Some(bytes)) => {
                compute_output_digest(self.gateway_key.suite(), bytes).into_bytes()
            }
            _ => [0u8; 64],
        };
        let (prev_idx, prev_hash) = log_head(&tx)?;
        let log_index = prev_idx
            .checked_add(1)
            .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
        let body = ExecRecordBody {
            common: RecordCommon {
                deployment: epoch.policy().deployment.clone(),
                log_index,
                recorded_at: now,
                policy_digest: *epoch.policy_digest().as_bytes(),
                signer_kid: gw_kid,
                previous_record_hash: prev_hash,
            },
            auth_receipt_id,
            attempt_id,
            executor_id: CanonicalName::parse(&stored_exec_id)?,
            started_at: started_at as u64,
            outcome,
            output_digest,
        }
        .to_bytes();
        let (rec_bytes, rec_hash) = sign_log_record(&self.gateway_key, RecordDomain::Exec, &body)?;
        insert_log_row(
            &tx,
            log_index,
            RecordDomain::Exec,
            &rec_bytes,
            rec_hash.as_bytes(),
        )?;
        tx.execute(
            "UPDATE attempts SET status = 'TERMINAL' WHERE auth_receipt_id = ?1",
            params![auth_receipt_id.as_bytes().as_slice()],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
            params![now as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        commit_log_event(tx, &self.gateway_key, &epoch, now)?;
        Ok(())
    }

    /// Principal-bound revocation submission (§4.A.4:119): requires the authenticated channel peer
    /// `peer_kid` to equal `Order.issuer_kid` BEFORE checking `order_ids` for exact retry lookup.
    pub fn submit_revoke_as(
        &mut self,
        peer_kid: &[u8; 32],
        revoke_bytes: &[u8],
    ) -> Result<ActionResult, RuntimeError> {
        let sub = RevokeSubmission::decode_exact(revoke_bytes)?;
        if &sub.order().issuer_kid != peer_kid {
            return Err(RuntimeError::Conflict(
                "authenticated peer does not match revocation issuer_kid",
            ));
        }
        self.ensure_admitting_and_catchup()?;
        self.submit_parsed_revoke(&sub)
    }

    /// Submit a signed `RevokeSubmission` in a single `BEGIN IMMEDIATE` transaction.
    pub fn submit_revoke(&mut self, revoke_bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        self.ensure_admitting_and_catchup()?;
        self.submit_parsed_revoke(&RevokeSubmission::decode_exact(revoke_bytes)?)
    }

    fn submit_parsed_revoke(
        &mut self,
        sub: &RevokeSubmission,
    ) -> Result<ActionResult, RuntimeError> {
        let revoke_bytes = sub.encode();
        let gw_kid = self.gateway_key.kid();

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        let epoch = load_current_epoch(&tx)?;
        let revs = load_historical_revocations(&tx)?;
        let trusted_kids = load_historical_trusted_kids(&tx)?;
        let hwm = load_clock_hwm(&tx)?;
        let now = self.clock.sample_checked(hwm, epoch.policy().skew)?;
        ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
        ensure_not_retroactively_revoked(&revs, &gw_kid, now)?;

        let dep_bytes = epoch.policy().deployment.to_bytes();
        let existing_order: Option<(Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT submission_bytes, auth_record FROM order_ids WHERE deployment = ?1 AND issuer_kid = ?2 AND order_id = ?3",
                params![
                    dep_bytes,
                    sub.order().issuer_kid.as_slice(),
                    sub.order().order_id.as_bytes().as_slice(),
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        if let Some((orig_sub, orig_rec)) = existing_order {
            if orig_sub != revoke_bytes {
                return Err(RuntimeError::Conflict(
                    "order_id reused with different signed bytes",
                ));
            }
            let (_, body, _) = capgate_protocol::ParsedRecord::peek_header(&orig_rec)?;
            let auth = AuthRecordBody::decode_exact(&body)?;
            let (_, dp) = decode_envelope(&auth.decision)?;
            let dec = DecisionFrameV1::decode_exact(dp)?;
            return Ok(ActionResult {
                auth_receipt_id: auth.receipt_id,
                decision: dec,
                replayed: true,
                outcome: None,
                output: None,
            });
        }

        let verified = verify_revoke_submission(sub, &epoch, now)?;
        let rev_comp_owners = ownership::for_hops(&tx, sub.target_chain().hops())?;
        ensure_delegated_components_valid(&rev_comp_owners, sub.target_chain().hops())?;
        // Check historical trust-role exclusion on ALL target hops before commit (P1-H2);
        // keep time and revocation-cutoff checks scoped to the issuer prefix only.
        for hop in sub.target_chain().hops() {
            let hkid = capgate_crypto::key_id(&hop.body().child);
            if trusted_kids.contains(&hkid) {
                return Err(RuntimeError::Crypto(
                    capgate_crypto::CryptoError::InvalidDelegation(
                        "revocation target-chain key collides with historically trusted root or receipt key",
                    ),
                ));
            }
        }
        ensure_not_retroactively_revoked(&revs, verified.root_kid(), now)?;
        if !verified.signed_by_root() {
            ensure_delegated_kids_valid(&revs, &trusted_kids, &[sub.order().issuer_kid], now)?;
            let target_idx = sub.order().index as usize;
            let prefix_kids: Vec<[u8; 32]> = sub
                .target_chain()
                .hops()
                .iter()
                .take(target_idx)
                .map(|h| capgate_crypto::key_id(&h.body().child))
                .collect();
            ensure_delegated_kids_valid(&revs, &trusted_kids, &prefix_kids, now)?;
        }
        if !verified.signed_by_root() {
            for t in verified.issuer_prefix_tombstones() {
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
                    return Err(RuntimeError::Crypto(CryptoError::KeyRevoked { at: now }));
                }
            }
        }

        let root_key = root_binding_key(
            &epoch.policy().deployment,
            verified.root_kid(),
            verified.chain_id(),
        );
        let hop0 = sub.target_chain().hops()[0].raw_signed();
        let existing_root: Option<Vec<u8>> = tx
            .query_row(
                "SELECT hop0_bytes FROM root_bindings WHERE root_key = ?1",
                params![root_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        match existing_root {
            Some(existing) if existing.as_slice() != hop0 => {
                return Err(RuntimeError::Conflict("conflicting root grant in revoke"));
            }
            None => {
                tx.execute(
                    "INSERT INTO root_bindings (root_key, hop0_bytes) VALUES (?1, ?2)",
                    params![root_key, hop0],
                )
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            }
            _ => {}
        }

        let tk = tombstone_db_key(verified.target_tombstone());
        let already_rev = tx
            .query_row(
                "SELECT 1 FROM tombstones WHERE tombstone_key = ?1",
                params![tk],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?
            .is_some();

        let common = auth_record_common(&tx, &epoch, gw_kid, now)?;
        let log_index = common.log_index;
        let auth_receipt_id = random_object_id()?;
        let start = Instant::now();
        let eval_req = verified.build_eval_envelope(already_rev)?;
        let job = AuthJob {
            backend: self.backend.clone(),
            signer: Arc::clone(&self.gateway_key),
            common,
            receipt_id: auth_receipt_id,
            request_kind: RequestKind::Revoke,
            evidence: revoke_bytes.to_vec(),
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
        ownership::record_hops(&tx, sub.target_chain().hops())?;
        tx.execute(
            "INSERT OR IGNORE INTO tombstones (tombstone_key) VALUES (?1)",
            params![tk],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "INSERT INTO order_ids (deployment, issuer_kid, order_id, submission_bytes, auth_record) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                dep_bytes,
                sub.order().issuer_kid.as_slice(),
                sub.order().order_id.as_bytes().as_slice(),
                revoke_bytes,
                rec_bytes,
            ],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
            params![now as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        commit_log_event(tx, &self.gateway_key, &epoch, now)?;

        Ok(ActionResult {
            auth_receipt_id,
            decision: dec,
            replayed: false,
            outcome: None,
            output: None,
        })
    }

    /// Crash recovery (§4.D.2 item 5): cancel `PENDING` as `NotExecuted`, mark `CLAIMED` as `Unknown`
    /// using the stored `executor_id` and `started_at`, validating signer and persisting clock HWM
    /// under `BEGIN IMMEDIATE`.
    pub fn recover_incomplete(&mut self) -> Result<(u64, u64), RuntimeError> {
        let rows = self.store.list_incomplete_attempts()?;
        let gw_kid = self.gateway_key.kid();
        let exec_id_str = self.executor.executor_id().to_string();
        let mut canceled = 0u64;
        let mut unknown = 0u64;
        self.maybe_auto_checkpoint()?;

        for row in rows {
            let tx = self
                .store
                .conn_mut()
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            let epoch = load_current_epoch(&tx)?;
            let revs = load_historical_revocations(&tx)?;
            let hwm = load_clock_hwm(&tx)?;
            let now = self.clock.sample_checked(hwm, epoch.policy().skew)?;
            ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
            epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
            ensure_not_retroactively_revoked(&revs, &gw_kid, now)?;

            let cur: Option<(String, Option<String>, Option<i64>)> = tx
                .query_row(
                    "SELECT status, executor_id, started_at FROM attempts WHERE auth_receipt_id = ?1",
                    params![row.auth_receipt_id.as_bytes().as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            let Some((status, stored_exec, stored_start)) = cur else {
                return Err(RuntimeError::State(
                    "incomplete attempt row vanished during recovery".into(),
                ));
            };
            if status != row.status {
                return Err(RuntimeError::State(
                    "attempt status changed unexpectedly during recovery".into(),
                ));
            }
            let (prev_idx, prev_hash) = log_head(&tx)?;
            let log_index = prev_idx
                .checked_add(1)
                .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;

            let body = match status.as_str() {
                "PENDING" => {
                    canceled += 1;
                    ExecRecordBody {
                        common: RecordCommon {
                            deployment: epoch.policy().deployment.clone(),
                            log_index,
                            recorded_at: now,
                            policy_digest: *epoch.policy_digest().as_bytes(),
                            signer_kid: gw_kid,
                            previous_record_hash: prev_hash,
                        },
                        auth_receipt_id: row.auth_receipt_id,
                        attempt_id: row.attempt_id,
                        executor_id: CanonicalName::parse(&exec_id_str)?,
                        started_at: 0,
                        outcome: ExecOutcome::NotExecuted,
                        output_digest: [0u8; 64],
                    }
                    .to_bytes()
                }
                "CLAIMED" => {
                    unknown += 1;
                    let eid = stored_exec.ok_or_else(|| {
                        RuntimeError::State("claimed attempt missing executor_id".into())
                    })?;
                    let sat = stored_start.ok_or_else(|| {
                        RuntimeError::State("claimed attempt missing started_at".into())
                    })?;
                    ExecRecordBody {
                        common: RecordCommon {
                            deployment: epoch.policy().deployment.clone(),
                            log_index,
                            recorded_at: now,
                            policy_digest: *epoch.policy_digest().as_bytes(),
                            signer_kid: gw_kid,
                            previous_record_hash: prev_hash,
                        },
                        auth_receipt_id: row.auth_receipt_id,
                        attempt_id: row.attempt_id,
                        executor_id: CanonicalName::parse(&eid)?,
                        started_at: sat as u64,
                        outcome: ExecOutcome::Unknown,
                        output_digest: [0u8; 64],
                    }
                    .to_bytes()
                }
                other => {
                    return Err(RuntimeError::State(format!(
                        "unexpected attempt status '{other}' during recovery"
                    )));
                }
            };
            let (rec_bytes, rec_hash) =
                sign_log_record(&self.gateway_key, RecordDomain::Exec, &body)?;
            insert_log_row(
                &tx,
                log_index,
                RecordDomain::Exec,
                &rec_bytes,
                rec_hash.as_bytes(),
            )?;
            tx.execute(
                "UPDATE attempts SET status = 'TERMINAL' WHERE auth_receipt_id = ?1",
                params![row.auth_receipt_id.as_bytes().as_slice()],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
            tx.execute(
                "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
                params![now as i64],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
            // Recovery can start at a checkpoint that covered the authorization
            // but not this outcome. Only a checkpoint covering the outcome counts.
            let checkpointed = commit_log_event(tx, &self.gateway_key, &epoch, now)?;
            self.checkpoint_required_for_admission = !checkpointed;
        }
        Ok((canceled, unknown))
    }

    /// Append a signed `AuditCheckpoint` committing the current log head.
    pub fn append_checkpoint(&mut self) -> Result<(u64, [u8; 64]), RuntimeError> {
        let gw_kid = self.gateway_key.kid();
        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        let epoch = load_current_epoch(&tx)?;
        let revs = load_historical_revocations(&tx)?;
        let hwm = load_clock_hwm(&tx)?;
        let now = self.clock.sample_checked(hwm, epoch.policy().skew)?;
        ensure_epoch_active_at(&tx, epoch.policy().epoch, now)?;
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
        ensure_not_retroactively_revoked(&revs, &gw_kid, now)?;

        let checkpoint = append_checkpoint_in_tx(&tx, &self.gateway_key, &epoch, now)?;
        #[cfg(test)]
        recovery_tests::boundary("checkpoint");
        tx.commit()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        #[cfg(test)]
        recovery_tests::boundary("checkpointed");
        self.checkpoint_required_for_admission = false;
        Ok(checkpoint)
    }

    /// Export audit JSONL and sidecar bundle; rejects symlinks/aliases before writing,
    /// requires halted recovery to reconcile pinned destination(s), persists halt errors without
    /// swallowing them, writes sidecar atomically (`0600`), and clears halt ONLY once both succeed.
    pub fn export_bundle(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<u64, RuntimeError> {
        #[cfg(test)]
        if recovery_tests::publication::BREAK_EXPORT.replace(false) {
            std::fs::create_dir(sidecar_path).unwrap();
        }

        use std::io::Write;
        self.store.ensure_not_store_path(jsonl_path)?;
        self.store.ensure_not_store_path(sidecar_path)?;
        // Reject paths inside the workspace (including missing descendants) BEFORE pinning.
        self.ensure_workspace_unmoved_and_outside(&[jsonl_path, sidecar_path])?;
        self.reconcile_stored_alias_pins()?;
        let norm_j = normalize_export_path_lossless(jsonl_path)?;
        let norm_s = normalize_export_path_lossless(sidecar_path)?;
        let norm_j_b = path_to_bytes(&norm_j);
        let norm_s_b = path_to_bytes(&norm_s);
        // Check existing pins FIRST before ANY alias check or pin mutation so an unrelated
        // export_bundle(B, B) cannot populate an empty sidecar slot after a JSONL-only halt!
        if self.export_failed || self.store.is_export_halted()? {
            let (pin_j, pin_s) = self.store.pinned_export_paths()?;
            if let Some(ref pj) = pin_j
                && !matches_pinned_path(pj, &norm_j)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned JSONL path".into(),
                ));
            }
            if let Some(ref ps) = pin_s
                && !matches_pinned_path(ps, &norm_s)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned sidecar path".into(),
                ));
            }
        }
        // When JSONL and sidecar alias each other (e.g. export_bundle(A, A) or casebundle/CASEBUNDLE),
        // validate A before pinning: pin ONLY the JSONL path if A is usable (or recoverable missing dir /
        // transient I/O) so admission stays halted while allowing recovery with (A, A.sidecar).
        if let Err(e) = ensure_distinct_export_files(&norm_j, &norm_s) {
            let pin_bytes: Option<Vec<u8>> = match canonical_export_path_classified(jsonl_path) {
                Ok(cj) => {
                    match probe_single_not_companion(&cj, &self.store.reserved_companion_paths()) {
                        Ok(()) | Err(SingleProbeError::Transient(_)) => Some(path_to_bytes(&cj)),
                        Err(SingleProbeError::Unusable(_)) => None,
                    }
                }
                Err(CanonError::MissingDir(_)) | Err(CanonError::Transient(_)) => {
                    Some(norm_j_b.clone())
                }
                Err(CanonError::ChangedLeaf(_)) | Err(CanonError::Unusable(_)) => None,
            };
            self.halt_with_error(pin_bytes.as_deref(), None)?;
            return Err(e);
        }
        // Classify the ORIGINAL paths first so final symlinks are never followed by normalization.
        let canon_jsonl = match canonical_export_path_classified(jsonl_path) {
            Ok(p) => p,
            Err(err) => {
                let pj = match err {
                    CanonError::MissingDir(_) | CanonError::Transient(_) => {
                        Some(norm_j_b.as_slice())
                    }
                    CanonError::ChangedLeaf(_) | CanonError::Unusable(_) => None,
                };
                let ps = if !matches!(
                    canonical_export_path_classified(sidecar_path),
                    Err(CanonError::ChangedLeaf(_) | CanonError::Unusable(_))
                ) {
                    Some(norm_s_b.as_slice())
                } else {
                    None
                };
                self.halt_with_error(pj, ps)?;
                return Err(err.into_runtime());
            }
        };
        let canon_sidecar = match canonical_export_path_classified(sidecar_path) {
            Ok(p) => p,
            Err(err) => {
                let cj_b = path_to_bytes(&canon_jsonl);
                let pj = if !matches!(
                    canonical_export_path_classified(&canon_jsonl),
                    Err(CanonError::ChangedLeaf(_) | CanonError::Unusable(_))
                ) {
                    Some(cj_b.as_slice())
                } else {
                    None
                };
                let ps = match err {
                    CanonError::MissingDir(_) | CanonError::Transient(_) => {
                        Some(norm_s_b.as_slice())
                    }
                    CanonError::ChangedLeaf(_) | CanonError::Unusable(_) => None,
                };
                self.halt_with_error(pj, ps)?;
                return Err(err.into_runtime());
            }
        };
        self.store.ensure_not_store_path(&canon_jsonl)?;
        self.store.ensure_not_store_path(&canon_sidecar)?;
        ensure_outside_workspace_dir(&canon_jsonl, self.executor.root_path())?;
        ensure_outside_workspace_dir(&canon_sidecar, self.executor.root_path())?;
        let cj_b = path_to_bytes(&canon_jsonl);
        let cs_b = path_to_bytes(&canon_sidecar);
        if let Err(probe_err) = probe_distinct_export_files(
            &canon_jsonl,
            &canon_sidecar,
            &self.store.reserved_companion_paths(),
        ) {
            match &probe_err {
                ProbeError::PairAlias(_) => {
                    let (pin_j, pin_s) = self.store.pinned_export_paths()?;
                    self.export_failed = true;
                    // If an impossible missing-dir pair (élog/Élog) was pinned, clear ONLY sidecar_pin.
                    if pin_j.as_deref() == Some(cj_b.as_slice())
                        && pin_s.as_deref() == Some(cs_b.as_slice())
                    {
                        self.store.set_export_halted(true, Some(&cj_b), None)?;
                    } else {
                        self.halt_with_error(Some(&cj_b), None)?;
                    }
                }
                ProbeError::UnusableJsonl(_) => {
                    let (pin_j, pin_s) = self.store.pinned_export_paths()?;
                    self.export_failed = true;
                    // Clear ONLY if this exact unusable path was provisionally pinned; keep any valid sidecar_pin!
                    let next_j = if pin_j.as_deref() == Some(cj_b.as_slice()) {
                        None
                    } else {
                        pin_j.as_deref()
                    };
                    self.store
                        .set_export_halted(true, next_j, pin_s.as_deref())?;
                }
                ProbeError::UnusableSidecar(_) => {
                    let (pin_j, pin_s) = self.store.pinned_export_paths()?;
                    self.export_failed = true;
                    let next_s = if pin_s.as_deref() == Some(cs_b.as_slice()) {
                        None
                    } else {
                        pin_s.as_deref()
                    };
                    self.store
                        .set_export_halted(true, pin_j.as_deref(), next_s)?;
                }
                ProbeError::Transient(_) => {
                    // Never erase existing pins on transient I/O errors (e.g., EACCES on 0500 dir).
                    self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                }
            }
            return Err(probe_err.into_runtime());
        }
        if let Err(e) = ensure_distinct_export_files(&canon_jsonl, &canon_sidecar) {
            self.halt_with_error(Some(&cj_b), None)?;
            return Err(e);
        }

        if self.export_failed || self.store.is_export_halted()? {
            let (pin_j, pin_s) = self.store.pinned_export_paths()?;
            if let Some(ref pj) = pin_j
                && !matches_pinned_path(pj, &canon_jsonl)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned JSONL path".into(),
                ));
            }
            if let Some(ref ps) = pin_s
                && !matches_pinned_path(ps, &canon_sidecar)
            {
                return Err(RuntimeError::State(
                    "halted export recovery must reconcile the original pinned sidecar path".into(),
                ));
            }
        }

        let count = match self.store.sync_jsonl_export(&canon_jsonl) {
            Ok(c) => c,
            Err(e) => {
                self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                return Err(e);
            }
        };
        // Re-check distinctness now that canon_jsonl exists on disk: on case-insensitive APFS,
        // sidecar "CASEBUNDLE" will now stat the same inode as "casebundle" BEFORE rename.
        if let Err(e) = ensure_distinct_export_files(&canon_jsonl, &canon_sidecar) {
            self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
            return Err(e);
        }
        // Check existing sidecar destination mode/type/nlink before renaming over it; halt on failure!
        match std::fs::symlink_metadata(&canon_sidecar) {
            Ok(m) => {
                let bad = if m.file_type().is_symlink() || !m.file_type().is_file() {
                    Some("sidecar destination must be an ordinary non-symlink file")
                } else {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::{MetadataExt, PermissionsExt};
                        if m.nlink() != 1 {
                            Some("sidecar destination must not have multiple hard links")
                        } else if (m.permissions().mode() & 0o777) != 0o600 {
                            Some("sidecar destination must have exact mode 0600")
                        } else {
                            None
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        None
                    }
                };
                if let Some(msg) = bad {
                    self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                    return Err(RuntimeError::State(msg.into()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                return Err(RuntimeError::State(format!("stat sidecar: {e}")));
            }
        }
        if let Err(e) = self
            .store
            .validate_existing_sidecar_for_deployment(&canon_sidecar)
        {
            self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
            return Err(e);
        }
        #[cfg(test)]
        recovery_tests::boundary("jsonl");
        let sidecar = match self.store.load_sidecar_bytes() {
            Ok(b) => b,
            Err(e) => {
                self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                return Err(e);
            }
        };

        let sidecar_parent = canon_sidecar.parent().unwrap_or_else(|| Path::new("."));
        let jsonl_parent = canon_jsonl.parent().unwrap_or_else(|| Path::new("."));
        let (tmp_path, mut tmp_file) = match create_unique_sidecar_temp(sidecar_parent) {
            Ok(pair) => pair,
            Err(e) => {
                self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
                return Err(e);
            }
        };
        // Only unlink tmp_path now that create_new succeeded for THIS invocation.
        let res = tmp_file
            .write_all(&sidecar)
            .and_then(|()| tmp_file.sync_all())
            .and_then(|()| {
                drop(tmp_file);
                #[cfg(test)]
                recovery_tests::boundary("sidecar");
                std::fs::rename(&tmp_path, &canon_sidecar)
            })
            .and_then(|()| sync_dir_fsync(sidecar_parent))
            .and_then(|()| {
                if jsonl_parent != sidecar_parent {
                    sync_dir_fsync(jsonl_parent)
                } else {
                    Ok(())
                }
            });
        if let Err(e) = res {
            let _ = std::fs::remove_file(&tmp_path);
            self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
            return Err(RuntimeError::State(format!("write sidecar: {e}")));
        }
        if let Err(e) = ensure_distinct_export_files(&canon_jsonl, &canon_sidecar) {
            self.halt_with_error(Some(&cj_b), Some(&cs_b))?;
            return Err(e);
        }
        self.store.set_export_halted(false, None, None)?;
        self.export_failed = false;
        Ok(count)
    }

    fn maybe_auto_checkpoint(&mut self) -> Result<(), RuntimeError> {
        if self.store.non_checkpoint_since_last()? >= AUTO_CHECKPOINT_INTERVAL {
            self.append_checkpoint()?;
        }
        Ok(())
    }
}

fn create_unique_sidecar_temp(
    parent: &Path,
) -> Result<(std::path::PathBuf, std::fs::File), RuntimeError> {
    for _ in 0..16 {
        let id_hex: String = random_object_id()?
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let tmp_path = parent.join(format!(
            ".capgate-sidecar-{}-{id_hex}.tmp",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&tmp_path) {
            Ok(f) => return Ok((tmp_path, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(RuntimeError::State(format!("create sidecar temp: {e}"))),
        }
    }
    Err(RuntimeError::State(
        "exhausted retries creating unique sidecar temp file".into(),
    ))
}

/// Commit a log event and any checkpoint due with it. The result reports whether
/// the committed head is a checkpoint, so recovery can update admission atomically.
fn commit_log_event(
    tx: rusqlite::Transaction<'_>,
    gateway_key: &KeyPair,
    epoch: &capgate_crypto::ValidatedEpoch,
    now: u64,
) -> Result<bool, RuntimeError> {
    let checkpointed = non_checkpoint_since_last_tx(&tx)? >= AUTO_CHECKPOINT_INTERVAL;
    if checkpointed {
        append_checkpoint_in_tx(&tx, gateway_key, epoch, now)?;
    }
    #[cfg(test)]
    recovery_tests::boundary("before");
    tx.commit()
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    #[cfg(test)]
    recovery_tests::boundary("after");
    Ok(checkpointed)
}

fn append_checkpoint_in_tx(
    tx: &rusqlite::Transaction<'_>,
    gateway_key: &KeyPair,
    epoch: &capgate_crypto::ValidatedEpoch,
    now: u64,
) -> Result<(u64, [u8; 64]), RuntimeError> {
    let gw_kid = gateway_key.kid();
    let (prev_idx, prev_hash) = log_head(tx)?;
    let log_index = prev_idx
        .checked_add(1)
        .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
    let body = CheckpointRecordBody {
        common: RecordCommon {
            deployment: epoch.policy().deployment.clone(),
            log_index,
            recorded_at: now,
            policy_digest: *epoch.policy_digest().as_bytes(),
            signer_kid: gw_kid,
            previous_record_hash: prev_hash,
        },
        record_count: prev_idx,
        head_record_hash: prev_hash,
    }
    .to_bytes();
    let (rec_bytes, rec_hash) = sign_log_record(gateway_key, RecordDomain::Checkpoint, &body)?;
    insert_log_row(
        tx,
        log_index,
        RecordDomain::Checkpoint,
        &rec_bytes,
        rec_hash.as_bytes(),
    )?;
    tx.execute(
        "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
        params![now as i64],
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
    Ok((log_index, rec_hash.into_bytes()))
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

#[cfg(test)]
mod deadline_tests {
    use super::*;

    #[test]
    fn late_auth_result_cannot_reach_the_transaction() {
        let mut inflight = None;
        let (release, blocked) = mpsc::channel();
        let result = run_auth_job(
            &mut inflight,
            Instant::now(),
            Duration::from_millis(50),
            move || {
                // A watchdog keeps a regression from hanging the test process.
                blocked.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok(42)
            },
        );
        assert!(matches!(result, Err(RuntimeError::Backend(ref s)) if s.contains("deadline")));
        let worker = inflight.unwrap();
        assert!(!worker.is_finished());
        release.send(()).unwrap();
        worker.join().unwrap();
    }
}
