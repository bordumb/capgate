//! Gateway runtime orchestrating strict ingress, durable WAL authorization/dispatch/outcome
//! transactions, crash recovery, bound filesystem execution, and checkpoint export (Spec 0001 §4.D).

pub mod classifier;
pub mod executor;
pub mod ipc;
pub mod state;

pub use classifier::*;
pub use executor::*;
pub use ipc::*;
pub use state::*;

use capgate_crypto::{
    CryptoError, KeyPair, VerifiedAction, build_action_eval_envelope, build_revoke_eval_envelope,
    compute_output_digest, sign_log_record, verify_action_submission, verify_revoke_submission,
};
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, CanonicalName, CheckpointRecordBody, DecisionFrameV1,
    DecisionKind, Deployment, DispatchRecordBody, ExecOutcome, ExecRecordBody, ObjectId,
    ProtocolError, RecordCommon, RecordDomain, RequestKind, RevokeSubmission, ToolCallRecord,
    TrustRole, decode_envelope,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use std::path::Path;

pub const AUTO_CHECKPOINT_INTERVAL: u64 = 1024;

#[derive(Debug, Clone)]
pub enum RuntimeError {
    Protocol(ProtocolError),
    Crypto(CryptoError),
    Json(JsonError),
    State(String),
    Clock(&'static str),
    Backend(String),
    Executor(String),
    Conflict(&'static str),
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
            Self::State(m) => write!(f, "state error: {m}"),
            Self::Clock(m) => write!(f, "clock error: {m}"),
            Self::Backend(m) => write!(f, "backend error: {m}"),
            Self::Executor(m) => write!(f, "executor error: {m}"),
            Self::Conflict(m) => write!(f, "conflict: {m}"),
            Self::RandomFailure => write!(f, "CSPRNG failure"),
        }
    }
}

impl std::error::Error for RuntimeError {}

pub fn random_object_id() -> Result<ObjectId, RuntimeError> {
    loop {
        let mut buf = [0u8; 16];
        getrandom::fill(&mut buf).map_err(|_| RuntimeError::RandomFailure)?;
        if buf != [0u8; 16] {
            return Ok(ObjectId::from_bytes(buf).expect("non-zero checked"));
        }
    }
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

/// Stateful single-writer Capgate gateway combining durable SQLite state, evaluator backend,
/// receipt signing key, monotonic-anchored clock, and bound filesystem executor.
pub struct Gateway {
    pub store: StateStore,
    pub backend: EvaluatorBackend,
    pub gateway_key: KeyPair,
    pub executor: WorkspaceExecutor,
    pub clock: AnchoredClock,
    non_checkpoint_since_cp: u64,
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
        if epoch.policy.mode != executor.mode() {
            return Err(RuntimeError::Conflict(
                "executor mode does not match pinned policy mode",
            ));
        }
        Ok(Self {
            store,
            backend,
            gateway_key,
            executor,
            clock,
            non_checkpoint_since_cp: 0,
        })
    }

    /// Transaction 1 + 2 + Execution + Transaction 3 for a signed `ActionSubmission`.
    pub fn submit_action(&mut self, submission_bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        let sub = ActionSubmission::decode_exact(submission_bytes)?;
        let (auth_receipt_id, decision, replayed, invocation_opt) =
            self.authorize_action_tx(&sub, submission_bytes)?;

        if replayed || decision.decision != DecisionKind::Allow {
            return Ok(ActionResult {
                auth_receipt_id,
                decision,
                replayed,
                outcome: None,
                output: None,
            });
        }

        // Transaction 2: recheck and claim dispatch before any external effect.
        let claimed = self.claim_dispatch_tx(auth_receipt_id, &sub)?;
        let Some(invocation) = claimed else {
            return Ok(ActionResult {
                auth_receipt_id,
                decision,
                replayed: false,
                outcome: Some(ExecOutcome::NotExecuted),
                output: None,
            });
        };

        // Execute outside DB lock using the immutable consumed handle.
        let exec_result = invocation.execute(&self.executor);

        // Transaction 3: persist terminal outcome atomically.
        let (outcome, output) = match exec_result {
            Ok(bytes) => {
                self.record_exec_outcome_tx(auth_receipt_id, ExecOutcome::Succeeded, Some(&bytes))?;
                (ExecOutcome::Succeeded, Some(bytes))
            }
            Err(_) => {
                self.record_exec_outcome_tx(auth_receipt_id, ExecOutcome::Failed, None)?;
                (ExecOutcome::Failed, None)
            }
        };
        let _ = invocation_opt;
        self.maybe_auto_checkpoint()?;

        Ok(ActionResult {
            auth_receipt_id,
            decision,
            replayed: false,
            outcome: Some(outcome),
            output,
        })
    }

    /// Authorize an action inside a single `BEGIN IMMEDIATE` transaction (without executing yet).
    pub fn authorize_action_tx(
        &mut self,
        sub: &ActionSubmission,
        submission_bytes: &[u8],
    ) -> Result<(ObjectId, DecisionFrameV1, bool, Option<ObjectId>), RuntimeError> {
        let epoch = self.store.current_epoch()?;
        let hwm = self.store.clock_high_water()?;
        let now = self.clock.sample_checked(hwm, epoch.policy.skew)?;

        let gw_kid = self.gateway_key.kid();
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;
        let verified: VerifiedAction = verify_action_submission(sub, &epoch, now, true)?;

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        // Check/bind root grant for (deployment, root_kid, chain_id).
        let root_key = root_binding_key(
            &epoch.policy.deployment,
            &verified.chain.root_kid,
            verified.chain.chain_id,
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
        let sk = stream_db_key(&verified.stream);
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
            return Ok((auth.receipt_id, dec, true, None));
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
        for t in &verified.chain.tombstones {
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

        let eval_req = build_action_eval_envelope(sub, &verified, now, state_seq, state_revoked)?;
        let backend_res = self.backend.evaluate(&eval_req)?;
        let (_, dp) = decode_envelope(&backend_res.response_env)?;
        let dec = DecisionFrameV1::decode_exact(dp)?;

        let (prev_idx, prev_hash) = log_head(&tx)?;
        let log_index = prev_idx
            .checked_add(1)
            .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
        let auth_receipt_id = random_object_id()?;
        let body = AuthRecordBody {
            common: RecordCommon {
                deployment: epoch.policy.deployment.clone(),
                log_index,
                recorded_at: now,
                policy_digest: *epoch.policy_digest.as_bytes(),
                signer_kid: gw_kid,
                previous_record_hash: prev_hash,
            },
            receipt_id: auth_receipt_id,
            request_kind: RequestKind::Action,
            evidence: submission_bytes.to_vec(),
            eval_request: eval_req,
            decision: backend_res.response_env,
            backend: backend_res.backend_id,
            elf_sha256: backend_res.elf_sha256,
            elf_sha512: backend_res.elf_sha512,
            host_flags: backend_res.host_flags,
        }
        .to_bytes();
        let (rec_bytes, rec_hash) = sign_log_record(&self.gateway_key, RecordDomain::Auth, &body)?;
        insert_log_row(
            &tx,
            log_index,
            RecordDomain::Auth,
            &rec_bytes,
            rec_hash.as_bytes(),
        )?;

        // Persist clock high-water mark on every recorded event (including denials).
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

        let mut attempt_opt = None;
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
            attempt_opt = Some(attempt_id);
        }

        tx.commit()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        self.non_checkpoint_since_cp += 1;
        Ok((auth_receipt_id, dec, false, attempt_opt))
    }

    /// Transaction 2: recheck eligibility and claim pending attempt (or emit `NotExecuted`).
    fn claim_dispatch_tx(
        &mut self,
        auth_receipt_id: ObjectId,
        sub: &ActionSubmission,
    ) -> Result<Option<AuthorizedInvocation>, RuntimeError> {
        let epoch = self.store.current_epoch()?;
        let hwm = self.store.clock_high_water()?;
        let now = self.clock.sample_checked(hwm, epoch.policy.skew)?;
        let gw_kid = self.gateway_key.kid();
        let signer_ok = epoch
            .lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)
            .is_ok();
        if !signer_ok {
            return Err(RuntimeError::Crypto(CryptoError::KeyNotValidAt { at: now }));
        }

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let row: (Vec<u8>, String, Vec<u8>) = tx
            .query_row(
                "SELECT attempt_id, status, call_bytes FROM attempts WHERE auth_receipt_id = ?1",
                params![auth_receipt_id.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let attempt_arr: [u8; 16] = row
            .0
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt attempt_id".into()))?;
        let attempt_id = ObjectId::from_bytes(attempt_arr)?;
        if row.1 != "PENDING" {
            return Err(RuntimeError::Conflict("attempt is no longer pending"));
        }

        // Recheck action authority, policy, freshness, grant windows, and tombstones.
        let mut eligible = true;
        if let Ok(verified) = verify_action_submission(sub, &epoch, now, true) {
            for t in &verified.chain.tombstones {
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
                let check_env =
                    build_action_eval_envelope(sub, &verified, now, sub.action().seq() - 1, false)?;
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
        let exec_id = CanonicalName::parse(self.executor.executor_id())?;

        if !eligible {
            let body = ExecRecordBody {
                common: RecordCommon {
                    deployment: epoch.policy.deployment.clone(),
                    log_index,
                    recorded_at: now,
                    policy_digest: *epoch.policy_digest.as_bytes(),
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
            tx.commit()
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            self.non_checkpoint_since_cp += 1;
            return Ok(None);
        }

        let body = DispatchRecordBody {
            common: RecordCommon {
                deployment: epoch.policy.deployment.clone(),
                log_index,
                recorded_at: now,
                policy_digest: *epoch.policy_digest.as_bytes(),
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
            params![
                auth_receipt_id.as_bytes().as_slice(),
                self.executor.executor_id(),
                now as i64,
            ],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.execute(
            "UPDATE meta SET clock_hwm = MAX(clock_hwm, ?1) WHERE id = 1",
            params![now as i64],
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        self.non_checkpoint_since_cp += 1;

        let call = ToolCallRecord::decode_exact(&row.2)?;
        Ok(Some(AuthorizedInvocation::new(
            auth_receipt_id,
            attempt_id,
            call,
        )))
    }

    /// Transaction 3: persist terminal execution outcome.
    fn record_exec_outcome_tx(
        &mut self,
        auth_receipt_id: ObjectId,
        outcome: ExecOutcome,
        output_bytes: Option<&[u8]>,
    ) -> Result<(), RuntimeError> {
        let epoch = self.store.current_epoch()?;
        let hwm = self.store.clock_high_water()?;
        let now = self.clock.sample_checked(hwm, epoch.policy.skew)?;
        let gw_kid = self.gateway_key.kid();
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let (att_b, started_at): (Vec<u8>, i64) = tx
            .query_row(
                "SELECT attempt_id, started_at FROM attempts WHERE auth_receipt_id = ?1 AND status = 'CLAIMED'",
                params![auth_receipt_id.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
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
                deployment: epoch.policy.deployment.clone(),
                log_index,
                recorded_at: now,
                policy_digest: *epoch.policy_digest.as_bytes(),
                signer_kid: gw_kid,
                previous_record_hash: prev_hash,
            },
            auth_receipt_id,
            attempt_id,
            executor_id: CanonicalName::parse(self.executor.executor_id())?,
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
        tx.commit()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        self.non_checkpoint_since_cp += 1;
        Ok(())
    }

    /// Submit a signed `RevokeSubmission` in a single `BEGIN IMMEDIATE` transaction.
    pub fn submit_revoke(&mut self, revoke_bytes: &[u8]) -> Result<ActionResult, RuntimeError> {
        let sub = RevokeSubmission::decode_exact(revoke_bytes)?;
        let epoch = self.store.current_epoch()?;
        let hwm = self.store.clock_high_water()?;
        let now = self.clock.sample_checked(hwm, epoch.policy.skew)?;
        let gw_kid = self.gateway_key.kid();
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;

        // Check exact order replay FIRST (even after freshness expires per §4.A.4!).
        let dep_bytes = epoch.policy.deployment.to_bytes();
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

        let verified = verify_revoke_submission(&sub, &epoch, now, true)?;
        if !verified.signed_by_root {
            for t in &verified.issuer_prefix_tombstones {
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

        // Bind root grant for (deployment, root_kid, chain_id).
        let root_key = root_binding_key(
            &epoch.policy.deployment,
            &verified.root_kid,
            verified.chain_id,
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

        let tk = tombstone_db_key(&verified.target_tombstone);
        let already_rev = tx
            .query_row(
                "SELECT 1 FROM tombstones WHERE tombstone_key = ?1",
                params![tk],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?
            .is_some();

        let eval_req = build_revoke_eval_envelope(&verified, already_rev)?;
        let backend_res = self.backend.evaluate(&eval_req)?;
        let (_, dp) = decode_envelope(&backend_res.response_env)?;
        let dec = DecisionFrameV1::decode_exact(dp)?;

        let (prev_idx, prev_hash) = log_head(&tx)?;
        let log_index = prev_idx
            .checked_add(1)
            .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
        let auth_receipt_id = random_object_id()?;
        let body = AuthRecordBody {
            common: RecordCommon {
                deployment: epoch.policy.deployment.clone(),
                log_index,
                recorded_at: now,
                policy_digest: *epoch.policy_digest.as_bytes(),
                signer_kid: gw_kid,
                previous_record_hash: prev_hash,
            },
            receipt_id: auth_receipt_id,
            request_kind: RequestKind::Revoke,
            evidence: revoke_bytes.to_vec(),
            eval_request: eval_req,
            decision: backend_res.response_env,
            backend: backend_res.backend_id,
            elf_sha256: backend_res.elf_sha256,
            elf_sha512: backend_res.elf_sha512,
            host_flags: backend_res.host_flags,
        }
        .to_bytes();
        let (rec_bytes, rec_hash) = sign_log_record(&self.gateway_key, RecordDomain::Auth, &body)?;
        insert_log_row(
            &tx,
            log_index,
            RecordDomain::Auth,
            &rec_bytes,
            rec_hash.as_bytes(),
        )?;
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
        tx.commit()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        self.non_checkpoint_since_cp += 1;
        self.maybe_auto_checkpoint()?;

        Ok(ActionResult {
            auth_receipt_id,
            decision: dec,
            replayed: false,
            outcome: None,
            output: None,
        })
    }

    /// Crash recovery (§4.D.2 item 5): cancel `PENDING` as `NotExecuted`, mark `CLAIMED` as `Unknown`.
    pub fn recover_incomplete(&mut self) -> Result<(u64, u64), RuntimeError> {
        let rows = self.store.list_incomplete_attempts()?;
        let mut canceled = 0u64;
        let mut unknown = 0u64;
        for row in rows {
            if row.status == "PENDING" {
                let epoch = self.store.current_epoch()?;
                let hwm = self.store.clock_high_water()?;
                let now = self.clock.sample_checked(hwm, epoch.policy.skew)?;
                let gw_kid = self.gateway_key.kid();
                let tx = self
                    .store
                    .conn_mut()
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| RuntimeError::State(e.to_string()))?;
                let (prev_idx, prev_hash) = log_head(&tx)?;
                let log_index = prev_idx
                    .checked_add(1)
                    .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
                let body = ExecRecordBody {
                    common: RecordCommon {
                        deployment: epoch.policy.deployment.clone(),
                        log_index,
                        recorded_at: now,
                        policy_digest: *epoch.policy_digest.as_bytes(),
                        signer_kid: gw_kid,
                        previous_record_hash: prev_hash,
                    },
                    auth_receipt_id: row.auth_receipt_id,
                    attempt_id: row.attempt_id,
                    executor_id: CanonicalName::parse(self.executor.executor_id())?,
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
                    params![row.auth_receipt_id.as_bytes().as_slice()],
                )
                .map_err(|e| RuntimeError::State(e.to_string()))?;
                tx.commit()
                    .map_err(|e| RuntimeError::State(e.to_string()))?;
                canceled += 1;
            } else if row.status == "CLAIMED" {
                self.record_exec_outcome_tx(row.auth_receipt_id, ExecOutcome::Unknown, None)?;
                unknown += 1;
            }
        }
        Ok((canceled, unknown))
    }

    /// Append a signed `AuditCheckpoint` committing the current log head.
    pub fn append_checkpoint(&mut self) -> Result<(u64, [u8; 64]), RuntimeError> {
        let epoch = self.store.current_epoch()?;
        let hwm = self.store.clock_high_water()?;
        let now = self.clock.sample_checked(hwm, epoch.policy.skew)?;
        let gw_kid = self.gateway_key.kid();
        epoch.lookup_key(&gw_kid, TrustRole::ReceiptSigner, now)?;

        let tx = self
            .store
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let (prev_idx, prev_hash) = log_head(&tx)?;
        let log_index = prev_idx
            .checked_add(1)
            .ok_or_else(|| RuntimeError::State("log_index overflow".into()))?;
        let body = CheckpointRecordBody {
            common: RecordCommon {
                deployment: epoch.policy.deployment.clone(),
                log_index,
                recorded_at: now,
                policy_digest: *epoch.policy_digest.as_bytes(),
                signer_kid: gw_kid,
                previous_record_hash: prev_hash,
            },
            record_count: prev_idx,
            head_record_hash: prev_hash,
        }
        .to_bytes();
        let (rec_bytes, rec_hash) =
            sign_log_record(&self.gateway_key, RecordDomain::Checkpoint, &body)?;
        insert_log_row(
            &tx,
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
        tx.commit()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        self.non_checkpoint_since_cp = 0;
        Ok((log_index, rec_hash.into_bytes()))
    }

    /// Export audit JSONL and sidecar bundle.
    pub fn export_bundle(
        &mut self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<u64, RuntimeError> {
        let count = self.store.sync_jsonl_export(jsonl_path)?;
        let sidecar = self.store.load_sidecar_bytes()?;
        std::fs::write(sidecar_path, sidecar)
            .map_err(|e| RuntimeError::State(format!("write sidecar: {e}")))?;
        Ok(count)
    }

    fn maybe_auto_checkpoint(&mut self) -> Result<(), RuntimeError> {
        if self.non_checkpoint_since_cp >= AUTO_CHECKPOINT_INTERVAL {
            self.append_checkpoint()?;
        }
        Ok(())
    }
}

fn root_binding_key(deployment: &Deployment, root_kid: &[u8; 32], chain_id: ObjectId) -> Vec<u8> {
    let mut w = capgate_protocol::Writer::new();
    w.write_blob(&deployment.to_bytes());
    w.write_bytes(root_kid);
    w.write_bytes(chain_id.as_bytes());
    w.into_bytes()
}
