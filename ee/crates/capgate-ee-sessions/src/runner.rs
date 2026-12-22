//! Multi-UID Linux runner supervisor and fleet tombstone kill-switch (`EE Spec 0006 §3.1`).
//!
//! Coordinates exclusive host UID leasing (`ee_runner_uid_slots`), OIDC PoP + `DelegationChain`
//! admission against `PostgresStateBackend`, quarantine-before-reuse teardown, and continuous
//! hash-linked revocation tailing (`verify_event_stream_continuity`) across active sessions.

use crate::oidc::{OidcIssuerPolicy, OidcPrincipalVerifier};
use crate::runner_pool::{
    MountContract, RealHostRunnerOps, RunnerCursorStatus, RunnerHandleGate, RunnerIsolationOps,
    RunnerStatusReport, RunnerUidPool, SessionDirPaths, UidSlotEntry, UidSlotState,
};
use crate::supervisor::{
    SESSION_SCHEMA_SQL, SessionMode, StagedEditRights, load_session_row_for_update,
    lock_deployment_head_for_share, validate_leaf_grant_for_session, verify_clock_and_epoch_bounds,
    verify_issuer_or_root_pop,
};
use capgate_crypto::snapshot::encode_tombstone_db_key;
use capgate_crypto::{
    KeyPair, TombstoneKey, ValidatedEpoch, digest_slot, expand_key_kids, key_id,
    terminal_hop_digest, verify_domain,
};
use capgate_ee_postgres::{PostgresStateBackend, PostgresTlsMode, connect_postgres_checked};
use capgate_protocol::{
    AuthRecordBody, CanonicalName, DecisionFrameV1, DecisionKind, DelegationChain, Deployment,
    DomainId, EncodedKey, EnvelopeKind, MatchMode, ObjectId, ParsedRecord, PolicyRecord, Reader,
    RecordDomain, RequestKind, ResourceScope, RevokeSubmission, ScopeKind, TrustBundle, TrustRole,
    decode_envelope,
};
use capgate_runtime::cursor_line::render_committed_log_cursor_line;
use capgate_runtime::{AnchoredClock, RuntimeError, random_object_id};
use capgate_sdk::verify_event_stream_continuity;
use postgres::{Client, IsolationLevel, Transaction};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAX_RUNNER_CLOCK_SKEW_S: u64 = 60;
const RUNNER_POLL_BATCH_LIMIT: i64 = 256;

const RUNNER_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ee_runner_uid_slots (
    runner_host TEXT NOT NULL,
    uid BIGINT NOT NULL,
    state TEXT NOT NULL,
    session_id BYTEA,
    quarantine_reason TEXT,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (runner_host, uid)
);

CREATE TABLE IF NOT EXISTS ee_runner_kill_cursors (
    runner_host TEXT NOT NULL,
    deployment_bytes BYTEA NOT NULL,
    last_checked_log_index BIGINT NOT NULL,
    last_record_hash BYTEA NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (runner_host, deployment_bytes)
);
"#;

/// Validated parameters for admitting an OIDC-bound multi-UID runner session.
pub struct RunnerAdmitParams<'a> {
    deployment: &'a Deployment,
    workspace_name: CanonicalName,
    principal_id: CanonicalName,
    chain_bytes: &'a [u8],
    edit_scope: Option<ResourceScope>,
    edit_rights: Option<StagedEditRights>,
    base_revision: u64,
    base_manifest_digest: [u8; 64],
    mode: SessionMode,
    lease_expires_at: u64,
    oidc_assertion: &'a str,
    require_enforced: bool,
}

impl<'a> RunnerAdmitParams<'a> {
    pub fn read_only(
        deployment: &'a Deployment,
        workspace_name: CanonicalName,
        principal_id: CanonicalName,
        chain_bytes: &'a [u8],
        oidc_assertion: &'a str,
        lease_expires_at: u64,
        require_enforced: bool,
    ) -> Result<Self, RuntimeError> {
        if workspace_name.as_str().len() > 32 {
            return Err(RuntimeError::Conflict(
                "runner workspace_name must be <= 32 bytes",
            ));
        }
        Ok(Self {
            deployment,
            workspace_name,
            principal_id,
            chain_bytes,
            edit_scope: None,
            edit_rights: None,
            base_revision: 0,
            base_manifest_digest: [0u8; 64],
            mode: SessionMode::ReadOnly,
            lease_expires_at,
            oidc_assertion,
            require_enforced,
        })
    }

    pub fn with_staged_review(
        mut self,
        edit_scope: ResourceScope,
        edit_rights: StagedEditRights,
        base_revision: u64,
        base_manifest_digest: [u8; 64],
    ) -> Result<Self, RuntimeError> {
        if edit_scope.kind() != ScopeKind::FsPath
            || edit_scope.match_mode() != MatchMode::PrefixSubtree
        {
            return Err(RuntimeError::Conflict(
                "StagedReview edit_scope must be a canonical FsPath PrefixSubtree",
            ));
        }
        if base_revision == 0 {
            return Err(RuntimeError::Conflict(
                "StagedReview requires base_revision > 0",
            ));
        }
        self.mode = SessionMode::StagedReview;
        self.edit_scope = Some(edit_scope);
        self.edit_rights = Some(edit_rights);
        self.base_revision = base_revision;
        self.base_manifest_digest = base_manifest_digest;
        Ok(self)
    }
}

/// Active multi-UID session admission record returned by [`MultiUidRunnerSupervisor::admit`].
#[derive(Debug, Clone)]
pub struct AdmittedRunnerSession {
    pub session_id: ObjectId,
    pub runner_host: String,
    pub leased_uid: u32,
    pub principal_id: CanonicalName,
    pub workspace_name: CanonicalName,
    pub leaf_kid: [u8; 32],
    pub mount_dir: PathBuf,
    pub scratch_dir: PathBuf,
    pub mount_contract: MountContract,
    pub handle_gate: RunnerHandleGate,
    pub verified_roles: Vec<CanonicalName>,
}

/// Outcome of tearing down or draining a runner session and updating its UID slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerTeardownOutcome {
    pub session_id: ObjectId,
    pub leased_uid: u32,
    pub slot_state: UidSlotState,
    pub terminated_by_revocation: bool,
}

/// Outcome of polling PostgreSQL's hash-linked log & trust tables for fleet revocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetRevocationPollReport {
    pub checked_from_index: u64,
    pub checked_to_index: u64,
    pub last_record_hash: [u8; 64],
    pub revoked_sessions: Vec<RunnerTeardownOutcome>,
    pub reaped_sessions: Vec<RunnerTeardownOutcome>,
}

struct ActiveRunnerEntry {
    deployment: Deployment,
    leased_uid: u32,
    handle_gate: RunnerHandleGate,
    dirs: SessionDirPaths,
    watched_tombstones: BTreeSet<Vec<u8>>,
    watched_kids: BTreeSet<[u8; 32]>,
}

/// Shared-host multi-UID runner supervisor backed by PostgreSQL (`EE Spec 0006 §3.1`).
pub struct MultiUidRunnerSupervisor {
    conn_str: String,
    tls_mode: PostgresTlsMode,
    runner_host: CanonicalName,
    uid_pool: RunnerUidPool,
    runtime_root: PathBuf,
    oidc_policy: OidcIssuerPolicy,
    ops: Arc<dyn RunnerIsolationOps>,
    clock: AnchoredClock,
    active: Mutex<BTreeMap<ObjectId, ActiveRunnerEntry>>,
}

impl MultiUidRunnerSupervisor {
    pub fn initialize(
        conn_str: &str,
        runner_host: CanonicalName,
        uid_pool: RunnerUidPool,
        runtime_root: PathBuf,
        oidc_policy: OidcIssuerPolicy,
    ) -> Result<Self, RuntimeError> {
        Self::initialize_with_ops(
            conn_str,
            PostgresTlsMode::DisableLoopbackOnly,
            runner_host,
            uid_pool,
            runtime_root,
            oidc_policy,
            Arc::new(RealHostRunnerOps::new()),
        )
    }

    pub fn initialize_with_ops(
        conn_str: &str,
        tls_mode: PostgresTlsMode,
        runner_host: CanonicalName,
        uid_pool: RunnerUidPool,
        runtime_root: PathBuf,
        oidc_policy: OidcIssuerPolicy,
        ops: Arc<dyn RunnerIsolationOps>,
    ) -> Result<Self, RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, &tls_mode)?;
        init_runner_schema_and_seed_slots(&mut client, runner_host.as_str(), uid_pool)?;
        let hwm = query_runner_clock_hwm(&mut client, runner_host.as_str())?;
        let clock = AnchoredClock::from_system_checked(hwm)?;
        let sup = Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
            runner_host,
            uid_pool,
            runtime_root,
            oidc_policy,
            ops,
            clock,
            active: Mutex::new(BTreeMap::new()),
        };
        sup.rehydrate_active_slots_on_startup()?;
        Ok(sup)
    }

    pub fn runner_host(&self) -> &CanonicalName {
        &self.runner_host
    }

    pub fn uid_pool(&self) -> RunnerUidPool {
        self.uid_pool
    }

    /// Sample monotonic server time anchored against durable runner slot/cursor timestamps.
    pub fn sample_server_now(&self) -> Result<u64, RuntimeError> {
        let mut client = self.connect()?;
        let hwm = query_runner_clock_hwm(&mut client, self.runner_host.as_str())?;
        self.clock.sample_checked(hwm, MAX_RUNNER_CLOCK_SKEW_S)
    }

    /// Admit an OIDC-bound session, atomically leasing one exclusive `Available` UID (`PoolExhausted`
    /// if none remain), provisioning `0700` mount/scratch dirs, and registering its handle gate.
    pub fn admit(
        &self,
        params: RunnerAdmitParams<'_>,
        now: u64,
    ) -> Result<AdmittedRunnerSession, RuntimeError> {
        let verdict = self.ops.host_mode_verdict(params.require_enforced)?;
        let mount_contract = MountContract::from_verdict(&verdict);
        let chain = DelegationChain::decode_exact(params.chain_bytes)?;
        let last = chain
            .hops()
            .last()
            .ok_or(RuntimeError::Conflict("empty runner delegation chain"))?;
        validate_leaf_grant_for_session(last, params.mode, params.edit_scope.as_ref())?;
        if params.lease_expires_at <= now || params.lease_expires_at > last.body().exp {
            return Err(RuntimeError::Conflict(
                "runner lease_expires_at must fall within (now, leaf_grant.exp]",
            ));
        }
        let leaf_pub = last.body().child.clone();
        let leaf_kid = key_id(&leaf_pub);
        let session_id = random_object_id()?;
        let (leased_uid, verified_roles) =
            self.admit_in_postgres(session_id, &params, &chain, &leaf_pub, &leaf_kid, now)?;
        let (dirs, handle_gate) = self.provision_and_register_active(
            params.deployment,
            &chain,
            session_id,
            leased_uid,
            now,
        )?;
        Ok(AdmittedRunnerSession {
            session_id,
            runner_host: self.runner_host.as_str().to_owned(),
            leased_uid,
            principal_id: params.principal_id,
            workspace_name: params.workspace_name,
            leaf_kid,
            mount_dir: dirs.mount_dir,
            scratch_dir: dirs.scratch_dir,
            mount_contract,
            handle_gate,
            verified_roles,
        })
    }

    fn provision_and_register_active(
        &self,
        deployment: &Deployment,
        chain: &DelegationChain,
        session_id: ObjectId,
        leased_uid: u32,
        now: u64,
    ) -> Result<(SessionDirPaths, RunnerHandleGate), RuntimeError> {
        let dirs = match self
            .ops
            .prepare_session_dirs(&self.runtime_root, session_id, leased_uid)
        {
            Ok(d) => d,
            Err(err) => {
                let _ = self
                    .drain_and_release_slot(deployment, session_id, leased_uid, None, now, false);
                return Err(err);
            }
        };
        let handle_gate = RunnerHandleGate::new(session_id, leased_uid);
        let entry = ActiveRunnerEntry {
            deployment: deployment.clone(),
            leased_uid,
            handle_gate: handle_gate.clone(),
            dirs: dirs.clone(),
            watched_tombstones: collect_watched_tombstones(deployment, chain),
            watched_kids: collect_watched_kids(chain),
        };
        self.active
            .lock()
            .map_err(|_| RuntimeError::State("runner active session lock poisoned".into()))?
            .insert(session_id, entry);
        Ok((dirs, handle_gate))
    }

    fn admit_in_postgres(
        &self,
        session_id: ObjectId,
        params: &RunnerAdmitParams<'_>,
        chain: &DelegationChain,
        leaf_pub: &EncodedKey,
        leaf_kid: &[u8; 32],
        now: u64,
    ) -> Result<(u32, Vec<CanonicalName>), RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .start()
            .map_err(|e| RuntimeError::State(format!("runner admit tx: {e}")))?;
        lock_runner_host_xact(&mut tx, self.runner_host.as_str())?;
        lock_deployment_head_for_share(&mut tx, params.deployment)?;
        let hwm = PostgresStateBackend::verify_active_delegation_chain_in_tx(
            &mut tx,
            params.deployment,
            chain,
            now,
        )?;
        let verified = OidcPrincipalVerifier::verify_session_admission(
            &self.oidc_policy,
            params.oidc_assertion,
            params.deployment,
            chain,
            leaf_kid,
            params.lease_expires_at,
            (now, hwm),
        )?;
        if &params.principal_id != verified.subject() {
            return Err(RuntimeError::WrongPrincipal);
        }
        let leased_uid =
            lease_available_uid_in_tx(&mut tx, self.runner_host.as_str(), session_id, now)?;
        let row_target = RunnerRowTarget {
            session_id,
            runner_host: self.runner_host.as_str(),
            leased_uid,
        };
        let row_identity = RunnerRowIdentity {
            chain,
            leaf_pub,
            leaf_kid,
            verified: &verified,
        };
        insert_runner_session_row(&mut tx, &row_target, params, &row_identity)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit runner admit: {e}")))?;
        Ok((leased_uid, verified.verified_roles().to_vec()))
    }

    /// Operator-authorized teardown (`runner-teardown`) requiring issuer/root proof-of-possession.
    pub fn teardown_authorized(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        operator_key: &KeyPair,
        now: u64,
    ) -> Result<RunnerTeardownOutcome, RuntimeError> {
        let leased_uid = {
            let mut client = self.connect()?;
            let mut tx = client
                .transaction()
                .map_err(|e| RuntimeError::State(format!("runner teardown auth tx: {e}")))?;
            let _ = verify_clock_and_epoch_bounds(&mut tx, deployment, now)?;
            let row = load_session_row_for_update(&mut tx, deployment, session_id)?;
            verify_issuer_or_root_pop(deployment, session_id, &row.chain_bytes, operator_key, now)?;
            tx.commit()
                .map_err(|e| RuntimeError::State(format!("commit runner auth check: {e}")))?;
            row.leased_uid
                .ok_or(RuntimeError::Conflict("session has no leased runner UID"))?
        };
        self.teardown_session(deployment, session_id, Some(leased_uid), now, false)
    }

    /// Quarantine-before-reuse teardown (`Active -> Draining -> Available | Quarantined`).
    ///
    /// Flips any live handle gate to `Revoked` (`EACCES`) immediately, transitions the slot to
    /// `Draining`, verifies unmount + zero-process UID sweep + `0700` scratch wipe, and ONLY
    /// returns the UID to `Available` when all three checks succeed.
    pub fn teardown_session(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        known_uid: Option<u32>,
        now: u64,
        by_revocation: bool,
    ) -> Result<RunnerTeardownOutcome, RuntimeError> {
        let local_entry = self
            .active
            .lock()
            .map_err(|_| RuntimeError::State("runner active session lock poisoned".into()))?
            .remove(&session_id);
        let (uid, dirs) = match local_entry {
            Some(entry) => {
                entry.handle_gate.revoke_now();
                (entry.leased_uid, Some(entry.dirs))
            }
            None => {
                let uid = match known_uid {
                    Some(u) => u,
                    None => self.lookup_session_uid(deployment, session_id)?,
                };
                (uid, None)
            }
        };
        self.drain_and_release_slot(
            deployment,
            session_id,
            uid,
            dirs.as_ref(),
            now,
            by_revocation,
        )
    }

    fn drain_and_release_slot(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        uid: u32,
        dirs: Option<&SessionDirPaths>,
        now: u64,
        by_revocation: bool,
    ) -> Result<RunnerTeardownOutcome, RuntimeError> {
        let now_i64 =
            i64::try_from(now).map_err(|_| RuntimeError::Conflict("timestamp overflow"))?;
        self.mark_slot_draining(uid, session_id, now_i64)?;
        let default_dirs = default_session_dirs(&self.runtime_root, session_id, uid);
        let target_dirs = dirs.unwrap_or(&default_dirs);
        let faults = run_teardown_verification_checks(self.ops.as_ref(), target_dirs, uid);
        let final_state = if faults.is_empty() {
            UidSlotState::Available
        } else {
            UidSlotState::Quarantined {
                reason: faults.join("; "),
                last_session_id: Some(session_id),
            }
        };
        self.finalize_slot_and_session(
            deployment,
            session_id,
            uid,
            &final_state,
            now_i64,
            by_revocation,
        )?;
        Ok(RunnerTeardownOutcome {
            session_id,
            leased_uid: uid,
            slot_state: final_state,
            terminated_by_revocation: by_revocation,
        })
    }

    /// Explicit operator remediation for a `Quarantined` UID slot: re-verifies unmount, zero
    /// live UID processes, and scratch wipe before allowing `Quarantined -> Available`.
    pub fn remediate_quarantined_uid(
        &self,
        uid: u32,
        now: u64,
    ) -> Result<UidSlotState, RuntimeError> {
        if !self.uid_pool.contains_uid(uid) {
            return Err(RuntimeError::Conflict(
                "UID outside configured RunnerUidPool",
            ));
        }
        let now_i64 =
            i64::try_from(now).map_err(|_| RuntimeError::Conflict("timestamp overflow"))?;
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("remediate uid tx: {e}")))?;
        lock_runner_host_xact(&mut tx, self.runner_host.as_str())?;
        let row = tx
            .query_opt(
                "SELECT state, session_id FROM ee_runner_uid_slots \
                 WHERE runner_host = $1 AND uid = $2 FOR UPDATE",
                &[&self.runner_host.as_str(), &i64::from(uid)],
            )
            .map_err(|e| RuntimeError::State(format!("query quarantined slot: {e}")))?
            .ok_or(RuntimeError::Conflict("unknown runner UID slot"))?;
        let state: String = row.get(0);
        if state != "QUARANTINED" {
            return Err(RuntimeError::Conflict(
                "remediate_quarantined_uid applies only to QUARANTINED slots",
            ));
        }
        let sid_opt = decode_opt_object_id(row.get::<_, Option<Vec<u8>>>(1))?;
        let dirs = sid_opt
            .map(|sid| default_session_dirs(&self.runtime_root, sid, uid))
            .unwrap_or_else(|| SessionDirPaths {
                mount_dir: self.runtime_root.join(format!("uid-{uid}-remediate-mnt")),
                scratch_dir: self
                    .runtime_root
                    .join(format!("uid-{uid}-remediate-scratch")),
            });
        let faults = run_teardown_verification_checks(self.ops.as_ref(), &dirs, uid);
        let next_state = apply_remediation_in_tx(
            &mut tx,
            self.runner_host.as_str(),
            uid,
            sid_opt,
            &faults,
            now_i64,
        )?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit remediate uid: {e}")))?;
        Ok(next_state)
    }

    /// Tail PostgreSQL's committed hash-linked `log` (verified via `verify_event_stream_continuity`)
    /// plus `tombstones` and `historical_trust` cutoffs; immediately cut off open handles (`EACCES`)
    /// and drive teardown for any active session whose hop, `Hop.version = 3` dependency, or key
    /// has been revoked on any replica (`EE Spec 0006 §3.1.3`).
    pub fn poll_fleet_revocations(
        &self,
        deployment: &Deployment,
        now: u64,
    ) -> Result<FleetRevocationPollReport, RuntimeError> {
        let mut client = self.connect()?;
        let dep_bytes = deployment.to_bytes();
        let snap = read_revocation_poll_snapshot(
            &mut client,
            self.runner_host.as_str(),
            deployment,
            &dep_bytes,
            now,
        )?;
        let reaped_sessions = self.sync_active_slots_for_poll(deployment, now, snap.clock_hwm)?;
        let affected = self.find_and_cutoff_revoked_sessions(deployment, &snap)?;
        let mut revoked_sessions = Vec::with_capacity(affected.len());
        for (sid, uid) in affected {
            let outcome = self.teardown_session(deployment, sid, Some(uid), now, true)?;
            revoked_sessions.push(outcome);
        }
        advance_kill_cursor_cas(
            &mut client,
            self.runner_host.as_str(),
            &dep_bytes,
            snap.from_index,
            snap.to_index,
            &snap.final_hash,
            now,
        )?;
        Ok(FleetRevocationPollReport {
            checked_from_index: snap.from_index,
            checked_to_index: snap.to_index,
            last_record_hash: snap.final_hash,
            revoked_sessions,
            reaped_sessions,
        })
    }

    fn rehydrate_active_slots_on_startup(&self) -> Result<(), RuntimeError> {
        let mut client = self.connect()?;
        let rows = query_active_runner_slots_joined(&mut client, self.runner_host.as_str())?;
        let mut guard = self
            .active
            .lock()
            .map_err(|_| RuntimeError::State("runner active session lock poisoned".into()))?;
        for row in rows {
            if let Some(meta) = row.session
                && meta.status == "ACTIVE"
                && !guard.contains_key(&meta.session_id)
            {
                let entry = build_active_entry_from_db(
                    &self.runtime_root,
                    row.uid,
                    meta.session_id,
                    meta.deployment,
                    &meta.chain_bytes,
                )?;
                guard.insert(meta.session_id, entry);
            }
        }
        Ok(())
    }

    fn sync_active_slots_for_poll(
        &self,
        deployment: &Deployment,
        now: u64,
        clock_hwm: u64,
    ) -> Result<Vec<RunnerTeardownOutcome>, RuntimeError> {
        let mut client = self.connect()?;
        let rows = query_active_runner_slots_joined(&mut client, self.runner_host.as_str())?;
        let mut reaped = Vec::new();
        for row in rows {
            match row.session {
                None => {
                    let out = self.drain_orphan_uid_slot(row.uid, row.slot_session_id, now)?;
                    reaped.push(out);
                }
                Some(meta) if &meta.deployment == deployment => {
                    if let Some(out) =
                        self.reconcile_deployment_slot(row.uid, meta, now, clock_hwm)?
                    {
                        reaped.push(out);
                    }
                }
                Some(_) => {}
            }
        }
        Ok(reaped)
    }

    fn reconcile_deployment_slot(
        &self,
        uid: u32,
        meta: JoinedActiveSession,
        now: u64,
        clock_hwm: u64,
    ) -> Result<Option<RunnerTeardownOutcome>, RuntimeError> {
        if meta.status != "ACTIVE" {
            let out =
                self.teardown_session(&meta.deployment, meta.session_id, Some(uid), now, false)?;
            return Ok(Some(out));
        }
        if now >= meta.lease_expires_at {
            if clock_hwm >= meta.lease_expires_at {
                self.mark_session_expired_in_db(meta.session_id, meta.lease_expires_at)?;
            }
            let out =
                self.teardown_session(&meta.deployment, meta.session_id, Some(uid), now, false)?;
            return Ok(Some(out));
        }
        let mut guard = self
            .active
            .lock()
            .map_err(|_| RuntimeError::State("runner active session lock poisoned".into()))?;
        if let std::collections::btree_map::Entry::Vacant(slot) = guard.entry(meta.session_id) {
            let entry = build_active_entry_from_db(
                &self.runtime_root,
                uid,
                meta.session_id,
                meta.deployment,
                &meta.chain_bytes,
            )?;
            slot.insert(entry);
        }
        Ok(None)
    }

    fn mark_session_expired_in_db(
        &self,
        session_id: ObjectId,
        lease_expires_at: u64,
    ) -> Result<(), RuntimeError> {
        let mut client = self.connect()?;
        let exp_i64 = i64::try_from(lease_expires_at)
            .map_err(|_| RuntimeError::Conflict("lease_expires_at overflow"))?;
        client
            .execute(
                "UPDATE ee_fleet_sessions \
                 SET status = 'EXPIRED', terminal_at = COALESCE(terminal_at, $2) \
                 WHERE session_id = $1 AND status = 'ACTIVE'",
                &[&session_id.as_bytes().as_slice(), &exp_i64],
            )
            .map_err(|e| RuntimeError::State(format!("mark runner session expired: {e}")))?;
        Ok(())
    }

    fn drain_orphan_uid_slot(
        &self,
        uid: u32,
        slot_sid: Option<ObjectId>,
        now: u64,
    ) -> Result<RunnerTeardownOutcome, RuntimeError> {
        let sid = match slot_sid {
            Some(id) => id,
            None => random_object_id()?,
        };
        if let Some(entry) = self
            .active
            .lock()
            .map_err(|_| RuntimeError::State("runner active session lock poisoned".into()))?
            .remove(&sid)
        {
            entry.handle_gate.revoke_now();
        }
        let now_i64 =
            i64::try_from(now).map_err(|_| RuntimeError::Conflict("timestamp overflow"))?;
        self.mark_slot_draining(uid, sid, now_i64)?;
        let dirs = default_session_dirs(&self.runtime_root, sid, uid);
        let faults = run_teardown_verification_checks(self.ops.as_ref(), &dirs, uid);
        let final_state = if faults.is_empty() {
            UidSlotState::Available
        } else {
            UidSlotState::Quarantined {
                reason: faults.join("; "),
                last_session_id: slot_sid,
            }
        };
        self.update_orphan_slot_state(uid, slot_sid, &final_state, now_i64)?;
        Ok(RunnerTeardownOutcome {
            session_id: sid,
            leased_uid: uid,
            slot_state: final_state,
            terminated_by_revocation: false,
        })
    }

    fn update_orphan_slot_state(
        &self,
        uid: u32,
        slot_sid: Option<ObjectId>,
        final_state: &UidSlotState,
        now_i64: i64,
    ) -> Result<(), RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("finalize orphan slot tx: {e}")))?;
        lock_runner_host_xact(&mut tx, self.runner_host.as_str())?;
        match final_state {
            UidSlotState::Available => {
                tx.execute(
                    "UPDATE ee_runner_uid_slots \
                     SET state = 'AVAILABLE', session_id = NULL, quarantine_reason = NULL, updated_at = $3 \
                     WHERE runner_host = $1 AND uid = $2",
                    &[&self.runner_host.as_str(), &i64::from(uid), &now_i64],
                )
                .map_err(|e| RuntimeError::State(format!("release orphan UID slot: {e}")))?;
            }
            UidSlotState::Quarantined { reason, .. } => {
                let sid_bytes = slot_sid.map(|s| s.as_bytes().to_vec());
                tx.execute(
                    "UPDATE ee_runner_uid_slots \
                     SET state = 'QUARANTINED', session_id = $3, quarantine_reason = $4, updated_at = $5 \
                     WHERE runner_host = $1 AND uid = $2",
                    &[
                        &self.runner_host.as_str(),
                        &i64::from(uid),
                        &sid_bytes,
                        &reason.as_str(),
                        &now_i64,
                    ],
                )
                .map_err(|e| RuntimeError::State(format!("quarantine orphan UID slot: {e}")))?;
            }
            _ => {}
        }
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit orphan slot update: {e}")))
    }

    fn find_and_cutoff_revoked_sessions(
        &self,
        deployment: &Deployment,
        snap: &RevocationPollSnapshot,
    ) -> Result<Vec<(ObjectId, u32)>, RuntimeError> {
        let guard = self
            .active
            .lock()
            .map_err(|_| RuntimeError::State("runner active session lock poisoned".into()))?;
        let mut affected = Vec::new();
        for (&sid, entry) in guard.iter() {
            if &entry.deployment != deployment {
                continue;
            }
            let tombstone_hit = entry
                .watched_tombstones
                .iter()
                .any(|tk| snap.tombstones.contains(tk));
            let cutoff_hit = entry.watched_kids.iter().any(|kid| {
                snap.cutoffs
                    .get(kid)
                    .is_some_and(|&cutoff| snap.effective_now >= cutoff)
            });
            if tombstone_hit || cutoff_hit {
                entry.handle_gate.revoke_now();
                affected.push((sid, entry.leased_uid));
            }
        }
        Ok(affected)
    }

    /// Return the full slot table (including any `Quarantined` reasons) and fleet revocation cursors.
    pub fn status(&self) -> Result<RunnerStatusReport, RuntimeError> {
        let mut client = self.connect()?;
        let slots = load_all_uid_slots(&mut client, self.runner_host.as_str())?;
        let cursors = load_all_kill_cursors(&mut client, self.runner_host.as_str())?;
        Ok(RunnerStatusReport {
            runner_host: self.runner_host.as_str().to_owned(),
            uid_min: self.uid_pool.uid_min(),
            uid_max: self.uid_pool.uid_max(),
            supervisor_uid: self.uid_pool.supervisor_uid(),
            slots,
            cursors,
        })
    }

    fn mark_slot_draining(
        &self,
        uid: u32,
        session_id: ObjectId,
        now_i64: i64,
    ) -> Result<(), RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("mark slot draining tx: {e}")))?;
        lock_runner_host_xact(&mut tx, self.runner_host.as_str())?;
        tx.execute(
            "UPDATE ee_runner_uid_slots \
             SET state = 'DRAINING', session_id = $3, updated_at = $4 \
             WHERE runner_host = $1 AND uid = $2",
            &[
                &self.runner_host.as_str(),
                &i64::from(uid),
                &session_id.as_bytes().as_slice(),
                &now_i64,
            ],
        )
        .map_err(|e| RuntimeError::State(format!("mark slot draining: {e}")))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit slot draining: {e}")))
    }

    fn finalize_slot_and_session(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
        uid: u32,
        final_state: &UidSlotState,
        now_i64: i64,
        by_revocation: bool,
    ) -> Result<(), RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("finalize runner teardown tx: {e}")))?;
        lock_runner_host_xact(&mut tx, self.runner_host.as_str())?;
        match final_state {
            UidSlotState::Available => {
                tx.execute(
                    "UPDATE ee_runner_uid_slots \
                     SET state = 'AVAILABLE', session_id = NULL, quarantine_reason = NULL, updated_at = $3 \
                     WHERE runner_host = $1 AND uid = $2",
                    &[&self.runner_host.as_str(), &i64::from(uid), &now_i64],
                )
                .map_err(|e| RuntimeError::State(format!("release UID slot: {e}")))?;
            }
            UidSlotState::Quarantined { reason, .. } => {
                tx.execute(
                    "UPDATE ee_runner_uid_slots \
                     SET state = 'QUARANTINED', session_id = $3, quarantine_reason = $4, updated_at = $5 \
                     WHERE runner_host = $1 AND uid = $2",
                    &[
                        &self.runner_host.as_str(),
                        &i64::from(uid),
                        &session_id.as_bytes().as_slice(),
                        &reason.as_str(),
                        &now_i64,
                    ],
                )
                .map_err(|e| RuntimeError::State(format!("quarantine UID slot: {e}")))?;
            }
            _ => {}
        }
        let dep = deployment.to_bytes();
        tx.execute(
            "UPDATE ee_fleet_sessions \
             SET status = CASE WHEN status IN ('APPLIED', 'DISCARDED') THEN status ELSE 'REVOKED' END, \
                 terminal_at = COALESCE(terminal_at, $3), \
                 terminated_by_revocation = terminated_by_revocation OR $4 \
             WHERE session_id = $1 AND deployment_bytes = $2",
            &[
                &session_id.as_bytes().as_slice(),
                &dep.as_slice(),
                &now_i64,
                &by_revocation,
            ],
        )
        .map_err(|e| RuntimeError::State(format!("update fleet session teardown: {e}")))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit runner teardown: {e}")))
    }

    fn lookup_session_uid(
        &self,
        deployment: &Deployment,
        session_id: ObjectId,
    ) -> Result<u32, RuntimeError> {
        let mut client = self.connect()?;
        let dep = deployment.to_bytes();
        let row = client
            .query_opt(
                "SELECT leased_uid FROM ee_fleet_sessions \
                 WHERE session_id = $1 AND deployment_bytes = $2",
                &[&session_id.as_bytes().as_slice(), &dep.as_slice()],
            )
            .map_err(|e| RuntimeError::State(format!("lookup runner session uid: {e}")))?
            .ok_or(RuntimeError::Conflict("unknown runner session_id"))?;
        let raw = row
            .get::<_, Option<i64>>(0)
            .ok_or(RuntimeError::Conflict("session has no leased runner UID"))?;
        u32::try_from(raw).map_err(|_| RuntimeError::State("corrupt leased_uid".into()))
    }

    fn connect(&self) -> Result<Client, RuntimeError> {
        connect_postgres_checked(&self.conn_str, &self.tls_mode)
    }
}

struct RevocationPollSnapshot {
    from_index: u64,
    to_index: u64,
    final_hash: [u8; 64],
    clock_hwm: u64,
    effective_now: u64,
    tombstones: BTreeSet<Vec<u8>>,
    cutoffs: BTreeMap<[u8; 32], u64>,
}

struct JoinedActiveSession {
    session_id: ObjectId,
    deployment: Deployment,
    chain_bytes: Vec<u8>,
    status: String,
    lease_expires_at: u64,
}

struct JoinedActiveSlotRow {
    uid: u32,
    slot_session_id: Option<ObjectId>,
    session: Option<JoinedActiveSession>,
}

fn query_active_runner_slots_joined(
    client: &mut Client,
    runner_host: &str,
) -> Result<Vec<JoinedActiveSlotRow>, RuntimeError> {
    let rows = client
        .query(
            "SELECT s.uid, s.session_id, f.deployment_bytes, f.chain_bytes, \
                    f.status, f.lease_expires_at \
             FROM ee_runner_uid_slots s \
             LEFT JOIN ee_fleet_sessions f ON f.session_id = s.session_id \
             WHERE s.runner_host = $1 AND s.state = 'ACTIVE' \
             ORDER BY s.uid ASC",
            &[&runner_host],
        )
        .map_err(|e| RuntimeError::State(format!("query active runner slots: {e}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let uid = u32::try_from(r.get::<_, i64>(0))
            .map_err(|_| RuntimeError::State("corrupt active runner uid".into()))?;
        let slot_session_id = decode_opt_object_id(r.get::<_, Option<Vec<u8>>>(1))?;
        let dep_opt: Option<Vec<u8>> = r.get(2);
        let session = match (slot_session_id, dep_opt) {
            (Some(sid), Some(dep_raw)) => {
                let mut rd = Reader::new(&dep_raw);
                let deployment = Deployment::decode(&mut rd)?;
                rd.finish()?;
                let chain_bytes: Vec<u8> = r.get(3);
                let status: String = r.get(4);
                let lease_expires_at = u64::try_from(r.get::<_, i64>(5))
                    .map_err(|_| RuntimeError::State("negative lease_expires_at".into()))?;
                Some(JoinedActiveSession {
                    session_id: sid,
                    deployment,
                    chain_bytes,
                    status,
                    lease_expires_at,
                })
            }
            _ => None,
        };
        out.push(JoinedActiveSlotRow {
            uid,
            slot_session_id,
            session,
        });
    }
    Ok(out)
}

fn build_active_entry_from_db(
    runtime_root: &Path,
    leased_uid: u32,
    session_id: ObjectId,
    deployment: Deployment,
    chain_bytes: &[u8],
) -> Result<ActiveRunnerEntry, RuntimeError> {
    let chain = DelegationChain::decode_exact(chain_bytes)?;
    Ok(ActiveRunnerEntry {
        watched_tombstones: collect_watched_tombstones(&deployment, &chain),
        watched_kids: collect_watched_kids(&chain),
        deployment,
        leased_uid,
        handle_gate: RunnerHandleGate::new(session_id, leased_uid),
        dirs: default_session_dirs(runtime_root, session_id, leased_uid),
    })
}

fn init_runner_schema_and_seed_slots(
    client: &mut Client,
    runner_host: &str,
    pool: RunnerUidPool,
) -> Result<(), RuntimeError> {
    let mut tx = client
        .transaction()
        .map_err(|e| RuntimeError::State(format!("runner schema tx: {e}")))?;
    tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572115)")
        .map_err(|e| RuntimeError::State(format!("runner schema lock: {e}")))?;
    tx.batch_execute(SESSION_SCHEMA_SQL)
        .map_err(|e| RuntimeError::State(format!("session schema init: {e}")))?;
    tx.batch_execute(RUNNER_SCHEMA_SQL)
        .map_err(|e| RuntimeError::State(format!("runner schema init: {e}")))?;
    for uid in pool.iter_uids() {
        tx.execute(
            "INSERT INTO ee_runner_uid_slots \
             (runner_host, uid, state, session_id, quarantine_reason, updated_at) \
             VALUES ($1, $2, 'AVAILABLE', NULL, NULL, 0) \
             ON CONFLICT (runner_host, uid) DO NOTHING",
            &[&runner_host, &i64::from(uid)],
        )
        .map_err(|e| RuntimeError::State(format!("seed runner UID slot {uid}: {e}")))?;
    }
    tx.commit()
        .map_err(|e| RuntimeError::State(format!("commit runner schema: {e}")))
}

fn lock_runner_host_xact(tx: &mut Transaction<'_>, runner_host: &str) -> Result<(), RuntimeError> {
    let digest: [u8; 64] = Sha512::new()
        .chain_update(b"capgate/ee/runner-host-lock/v1\0")
        .chain_update(runner_host.as_bytes())
        .finalize()
        .into();
    let lock_key = i64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&lock_key])
        .map_err(|e| RuntimeError::State(format!("runner host advisory lock: {e}")))?;
    Ok(())
}

fn lease_available_uid_in_tx(
    tx: &mut Transaction<'_>,
    runner_host: &str,
    session_id: ObjectId,
    now: u64,
) -> Result<u32, RuntimeError> {
    let row = tx
        .query_opt(
            "SELECT uid FROM ee_runner_uid_slots \
             WHERE runner_host = $1 AND state = 'AVAILABLE' \
             ORDER BY uid ASC LIMIT 1 FOR UPDATE",
            &[&runner_host],
        )
        .map_err(|e| RuntimeError::State(format!("select available UID slot: {e}")))?
        .ok_or(RuntimeError::Conflict(
            "runner UID pool exhausted (PoolExhausted); refusing to share a UID",
        ))?;
    let uid_i64: i64 = row.get(0);
    let uid = u32::try_from(uid_i64)
        .map_err(|_| RuntimeError::State("corrupt uid in ee_runner_uid_slots".into()))?;
    if uid == 0 {
        return Err(RuntimeError::Conflict(
            "corrupt UID 0 slot in ee_runner_uid_slots; refusing root lease",
        ));
    }
    let now_i64 = i64::try_from(now).map_err(|_| RuntimeError::Conflict("timestamp overflow"))?;
    tx.execute(
        "UPDATE ee_runner_uid_slots \
         SET state = 'ACTIVE', session_id = $3, quarantine_reason = NULL, updated_at = $4 \
         WHERE runner_host = $1 AND uid = $2",
        &[
            &runner_host,
            &uid_i64,
            &session_id.as_bytes().as_slice(),
            &now_i64,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("lease UID slot: {e}")))?;
    Ok(uid)
}

struct RunnerRowTarget<'a> {
    session_id: ObjectId,
    runner_host: &'a str,
    leased_uid: u32,
}

struct RunnerRowIdentity<'a> {
    chain: &'a DelegationChain,
    leaf_pub: &'a EncodedKey,
    leaf_kid: &'a [u8; 32],
    verified: &'a crate::oidc::VerifiedOidcIdentity,
}

fn insert_runner_session_row(
    tx: &mut Transaction<'_>,
    target: &RunnerRowTarget<'_>,
    params: &RunnerAdmitParams<'_>,
    identity: &RunnerRowIdentity<'_>,
) -> Result<(), RuntimeError> {
    let dep = params.deployment.to_bytes();
    let pub_bytes = identity.leaf_pub.to_bytes();
    let term_hop = terminal_hop_digest(identity.chain);
    let scope_txt = params.edit_scope.map(|s| s.path_str().to_owned());
    let rights_i64 = i64::from(params.edit_rights.map_or(0, StagedEditRights::bits));
    let base_i64 = i64::try_from(params.base_revision)
        .map_err(|_| RuntimeError::Conflict("base_revision overflow"))?;
    let exp_i64 = i64::try_from(params.lease_expires_at)
        .map_err(|_| RuntimeError::Conflict("lease_expires_at overflow"))?;
    let roles_strs: Vec<&str> = identity
        .verified
        .verified_roles()
        .iter()
        .map(CanonicalName::as_str)
        .collect();
    let roles_json = serde_json::to_string(&roles_strs)
        .map_err(|_| RuntimeError::Conflict("failed to serialize verified OIDC roles"))?;
    tx.execute(
        "INSERT INTO ee_fleet_sessions \
         (session_id, deployment_bytes, workspace_name, principal_id, leaf_kid, \
          leaf_pub_bytes, chain_bytes, terminal_hop_digest, edit_scope, edit_rights_v1, \
          base_revision, base_manifest_digest, session_mode, lease_expires_at, edit_count, \
          status, oidc_iss, oidc_sub, oidc_roles_json, leased_uid, runner_host, \
          terminated_by_revocation) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 0, \
                 'ACTIVE', $15, $16, $17, $18, $19, FALSE)",
        &[
            &target.session_id.as_bytes().as_slice(),
            &dep.as_slice(),
            &params.workspace_name.as_str(),
            &params.principal_id.as_str(),
            &identity.leaf_kid.as_slice(),
            &pub_bytes.as_slice(),
            &params.chain_bytes,
            &term_hop.as_slice(),
            &scope_txt,
            &rights_i64,
            &base_i64,
            &params.base_manifest_digest.as_slice(),
            &params.mode.as_str(),
            &exp_i64,
            &identity.verified.issuer(),
            &identity.verified.subject().as_str(),
            &roles_json.as_str(),
            &i64::from(target.leased_uid),
            &target.runner_host,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("insert runner fleet session: {e}")))?;
    Ok(())
}

fn read_revocation_poll_snapshot(
    client: &mut Client,
    runner_host: &str,
    deployment: &Deployment,
    dep_bytes: &[u8],
    now: u64,
) -> Result<RevocationPollSnapshot, RuntimeError> {
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(|e| RuntimeError::State(format!("runner poll snapshot tx: {e}")))?;
    let hwm = verify_clock_and_epoch_bounds(&mut tx, deployment, now)?;
    let (from_idx, start_hash) = load_kill_cursor_in_tx(&mut tx, runner_host, dep_bytes)?;
    let epochs = load_runner_epochs_by_digest(&mut tx, deployment, dep_bytes)?;
    let cutoffs = load_merged_runner_cutoffs(&mut tx, dep_bytes, &epochs)?;
    let prior_recorded_at = load_prior_row_recorded_at(&mut tx, dep_bytes, from_idx)?;
    let (to_idx, final_hash, mut tombstones) = tail_and_verify_log_rows(
        &mut tx,
        deployment,
        dep_bytes,
        &epochs,
        &cutoffs,
        (from_idx, start_hash, prior_recorded_at),
    )?;
    load_tombstone_table_into(&mut tx, dep_bytes, &mut tombstones)?;
    tx.commit()
        .map_err(|e| RuntimeError::State(format!("commit runner poll snapshot: {e}")))?;
    Ok(RevocationPollSnapshot {
        from_index: from_idx,
        to_index: to_idx,
        final_hash,
        clock_hwm: hwm,
        effective_now: now.max(hwm),
        tombstones,
        cutoffs,
    })
}

fn load_merged_runner_cutoffs(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    epochs: &BTreeMap<[u8; 64], ValidatedEpoch>,
) -> Result<BTreeMap<[u8; 32], u64>, RuntimeError> {
    let mut cutoffs = load_historical_cutoffs_in_tx(tx, dep_bytes)?;
    for ep in epochs.values() {
        merge_single_epoch_cutoffs(ep, &mut cutoffs);
    }
    Ok(cutoffs)
}

fn merge_single_epoch_cutoffs(ep: &ValidatedEpoch, cutoffs: &mut BTreeMap<[u8; 32], u64>) {
    for entry in &ep.trust().entries {
        if entry.revoked_at == 0 {
            continue;
        }
        for kid in expand_key_kids(&entry.key) {
            cutoffs
                .entry(kid)
                .and_modify(|cur| *cur = (*cur).min(entry.revoked_at))
                .or_insert(entry.revoked_at);
        }
    }
}

fn load_prior_row_recorded_at(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    prior_idx: u64,
) -> Result<u64, RuntimeError> {
    if prior_idx == 0 {
        return Ok(0);
    }
    let idx_i64 =
        i64::try_from(prior_idx).map_err(|_| RuntimeError::State("prior_idx overflow".into()))?;
    let row = tx
        .query_opt(
            "SELECT record_bytes FROM log WHERE deployment_bytes = $1 AND log_index = $2",
            &[&dep_bytes, &idx_i64],
        )
        .map_err(|e| RuntimeError::State(format!("query prior log row: {e}")))?
        .ok_or_else(|| {
            RuntimeError::State("runner kill cursor references missing prior log row".into())
        })?;
    let (_, body, _) = ParsedRecord::peek_header(row.get(0))?;
    let common = ParsedRecord::peek_common(&body)?;
    Ok(common.recorded_at)
}

type TailedRevocations = (u64, [u8; 64], BTreeSet<Vec<u8>>);

fn tail_and_verify_log_rows(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    dep_bytes: &[u8],
    epochs: &BTreeMap<[u8; 64], ValidatedEpoch>,
    cutoffs: &BTreeMap<[u8; 32], u64>,
    (start_idx, start_hash, start_recorded_at): (u64, [u8; 64], u64),
) -> Result<TailedRevocations, RuntimeError> {
    let mut cur_idx = start_idx;
    let mut cur_hash = start_hash;
    let mut prev_recorded_at = start_recorded_at;
    let mut rev_tombstones = BTreeSet::new();
    loop {
        let cur_i64 =
            i64::try_from(cur_idx).map_err(|_| RuntimeError::State("log_index overflow".into()))?;
        let rows = tx
            .query(
                "SELECT log_index, record_bytes, record_hash \
                 FROM log WHERE deployment_bytes = $1 AND log_index > $2 \
                 ORDER BY log_index ASC LIMIT $3",
                &[&dep_bytes, &cur_i64, &RUNNER_POLL_BATCH_LIMIT],
            )
            .map_err(|e| RuntimeError::State(format!("query log for kill-switch: {e}")))?;
        if rows.is_empty() {
            break;
        }
        let mut segments: Vec<(EncodedKey, String)> = Vec::new();
        for row in &rows {
            let verified = verify_single_log_row(
                deployment,
                epochs,
                cutoffs,
                row,
                (cur_idx, cur_hash, prev_recorded_at),
            )?;
            if let Some(tk) = verified.rev_tombstone {
                rev_tombstones.insert(tk);
            }
            append_runner_signer_segment(&mut segments, verified.signer, &verified.cursor_line);
            cur_idx = verified.log_index;
            cur_hash = verified.record_hash;
            prev_recorded_at = verified.recorded_at;
        }
        for (signer_pub, seg_ndjson) in &segments {
            verify_event_stream_continuity(seg_ndjson, deployment, signer_pub).map_err(|e| {
                RuntimeError::State(format!("runner cursor continuity check failed: {e}"))
            })?;
        }
        if (rows.len() as i64) < RUNNER_POLL_BATCH_LIMIT {
            break;
        }
    }
    Ok((cur_idx, cur_hash, rev_tombstones))
}

fn load_runner_epochs_by_digest(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    dep_bytes: &[u8],
) -> Result<BTreeMap<[u8; 64], ValidatedEpoch>, RuntimeError> {
    let rows = tx
        .query(
            "SELECT policy_bytes, trust_bytes, policy_digest \
             FROM epochs WHERE deployment_bytes = $1 ORDER BY epoch ASC",
            &[&dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("load epochs for runner kill-switch: {e}")))?;
    let mut by_digest = BTreeMap::new();
    for r in rows {
        let validated = ValidatedEpoch::validate(
            PolicyRecord::decode_exact(r.get(0))?,
            TrustBundle::decode_exact(r.get(1))?,
        )?;
        let stored_digest: [u8; 64] = r
            .get::<_, &[u8]>(2)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt 64-byte policy_digest".into()))?;
        if &validated.policy().deployment != deployment
            || validated.policy_digest().as_bytes() != &stored_digest
        {
            return Err(RuntimeError::State("corrupt epoch row in postgres".into()));
        }
        by_digest.insert(stored_digest, validated);
    }
    Ok(by_digest)
}

fn append_runner_signer_segment(
    segments: &mut Vec<(EncodedKey, String)>,
    signer: &EncodedKey,
    line: &str,
) {
    if let Some((last_key, buf)) = segments.last_mut()
        && last_key == signer
    {
        buf.push_str(line);
        if !line.ends_with('\n') {
            buf.push('\n');
        }
        return;
    }
    let mut buf = String::with_capacity(line.len() + 1);
    buf.push_str(line);
    if !line.ends_with('\n') {
        buf.push('\n');
    }
    segments.push((signer.clone(), buf));
}

struct VerifiedRunnerLogRow<'a> {
    log_index: u64,
    record_hash: [u8; 64],
    recorded_at: u64,
    signer: &'a EncodedKey,
    cursor_line: String,
    rev_tombstone: Option<Vec<u8>>,
}

fn verify_single_log_row<'a>(
    deployment: &Deployment,
    epochs: &'a BTreeMap<[u8; 64], ValidatedEpoch>,
    cutoffs: &BTreeMap<[u8; 32], u64>,
    row: &postgres::Row,
    (prev_idx, prev_hash, prev_recorded_at): (u64, [u8; 64], u64),
) -> Result<VerifiedRunnerLogRow<'a>, RuntimeError> {
    let idx = u64::try_from(row.get::<_, i64>(0))
        .map_err(|_| RuntimeError::State("negative log_index in postgres".into()))?;
    let rec_bytes: &[u8] = row.get(1);
    let rec_hash: [u8; 64] = row
        .get::<_, &[u8]>(2)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt log.record_hash".into()))?;
    let expected_idx = prev_idx
        .checked_add(1)
        .ok_or_else(|| RuntimeError::State("log_index overflow during kill-switch poll".into()))?;
    if idx != expected_idx {
        return Err(RuntimeError::State(
            "non-contiguous log_index gap detected by runner kill-switch".into(),
        ));
    }
    let (domain, body, _) = ParsedRecord::peek_header(rec_bytes)?;
    let common = ParsedRecord::peek_common(&body)?;
    if &common.deployment != deployment
        || common.log_index != idx
        || common.previous_record_hash != prev_hash
    {
        return Err(RuntimeError::State(
            "hash-chain discontinuity detected by runner kill-switch".into(),
        ));
    }
    if common.recorded_at < prev_recorded_at {
        return Err(RuntimeError::State(
            "non-monotone recorded_at detected by runner kill-switch".into(),
        ));
    }
    let (signer, parsed) =
        verify_row_signer_and_sig(epochs, cutoffs, &common, domain, rec_bytes, &rec_hash)?;
    let rev_tombstone = extract_allowed_revoke_tombstone(deployment, domain, &parsed.body)?
        .map(|tk| encode_tombstone_db_key(&tk));
    let cursor_line = render_committed_log_cursor_line(idx, rec_bytes, &rec_hash)?;
    Ok(VerifiedRunnerLogRow {
        log_index: idx,
        record_hash: rec_hash,
        recorded_at: common.recorded_at,
        signer,
        cursor_line,
        rev_tombstone,
    })
}

fn verify_row_signer_and_sig<'a>(
    epochs: &'a BTreeMap<[u8; 64], ValidatedEpoch>,
    cutoffs: &BTreeMap<[u8; 32], u64>,
    common: &capgate_protocol::RecordCommon,
    domain: RecordDomain,
    rec_bytes: &[u8],
    rec_hash: &[u8; 64],
) -> Result<(&'a EncodedKey, ParsedRecord), RuntimeError> {
    let epoch = epochs
        .get(&common.policy_digest)
        .ok_or_else(|| RuntimeError::State("unknown policy_digest in runner kill-switch".into()))?;
    let signer = &epoch
        .lookup_key(
            &common.signer_kid,
            TrustRole::ReceiptSigner,
            common.recorded_at,
        )?
        .key;
    for kid in expand_key_kids(signer) {
        if cutoffs.get(&kid).is_some_and(|&c| common.recorded_at >= c) {
            return Err(RuntimeError::State(
                "runner log row signed by retroactively revoked ReceiptSigner".into(),
            ));
        }
    }
    let parsed = ParsedRecord::finish_with_suite(rec_bytes, signer.suite)?;
    verify_domain(signer, domain.domain_id(), &parsed.body, &parsed.signature)
        .map_err(|e| RuntimeError::State(format!("runner log signature failed: {e}")))?;
    let computed = digest_slot(signer.suite, DomainId::RecordDigest, parsed.hash_input());
    if computed.as_bytes() != rec_hash {
        return Err(RuntimeError::State(
            "runner log record_hash mismatch".into(),
        ));
    }
    Ok((signer, parsed))
}

fn extract_allowed_revoke_tombstone(
    deployment: &Deployment,
    domain: RecordDomain,
    body: &[u8],
) -> Result<Option<TombstoneKey>, RuntimeError> {
    if domain != RecordDomain::Auth {
        return Ok(None);
    }
    let auth = AuthRecordBody::decode_exact(body)?;
    if auth.request_kind != RequestKind::Revoke {
        return Ok(None);
    }
    let (kind, payload) = decode_envelope(&auth.decision)?;
    if kind != EnvelopeKind::DecisionV1 {
        return Ok(None);
    }
    let frame = DecisionFrameV1::decode_exact(payload)?;
    if frame.decision != DecisionKind::RevokedAck {
        return Ok(None);
    }
    let sub = RevokeSubmission::decode_exact(&auth.evidence)?;
    let hops = sub.target_chain().hops();
    let idx = sub.order().index as usize;
    let target = hops
        .get(idx)
        .ok_or_else(|| RuntimeError::State("corrupt revoke target index in log".into()))?;
    let root_kid = hops[0].body().parent_kid;
    Ok(Some(TombstoneKey::from_hop(
        deployment,
        root_kid,
        target.body(),
    )))
}

fn load_tombstone_table_into(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    out: &mut BTreeSet<Vec<u8>>,
) -> Result<(), RuntimeError> {
    let rows = tx
        .query(
            "SELECT tombstone_key FROM tombstones WHERE deployment_bytes = $1",
            &[&dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("query tombstones for kill-switch: {e}")))?;
    for r in rows {
        out.insert(r.get(0));
    }
    Ok(())
}

fn load_historical_cutoffs_in_tx(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
) -> Result<BTreeMap<[u8; 32], u64>, RuntimeError> {
    let rows = tx
        .query(
            "SELECT kid, cutoff FROM historical_trust WHERE deployment_bytes = $1",
            &[&dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("query historical_trust: {e}")))?;
    let mut out = BTreeMap::new();
    for r in rows {
        let kid: [u8; 32] = r
            .get::<_, &[u8]>(0)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt historical_trust.kid".into()))?;
        let cutoff_bytes: [u8; 8] = r
            .get::<_, &[u8]>(1)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt historical_trust.cutoff".into()))?;
        let cutoff = u64::from_le_bytes(cutoff_bytes);
        if cutoff != 0 {
            out.insert(kid, cutoff);
        }
    }
    Ok(out)
}

fn load_kill_cursor_in_tx(
    tx: &mut Transaction<'_>,
    runner_host: &str,
    dep_bytes: &[u8],
) -> Result<(u64, [u8; 64]), RuntimeError> {
    let opt = tx
        .query_opt(
            "SELECT last_checked_log_index, last_record_hash \
             FROM ee_runner_kill_cursors \
             WHERE runner_host = $1 AND deployment_bytes = $2",
            &[&runner_host, &dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("query ee_runner_kill_cursors: {e}")))?;
    let Some(row) = opt else {
        return Ok((0, [0u8; 64]));
    };
    let idx = u64::try_from(row.get::<_, i64>(0))
        .map_err(|_| RuntimeError::State("negative last_checked_log_index".into()))?;
    let hash: [u8; 64] = row
        .get::<_, &[u8]>(1)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt last_record_hash".into()))?;
    Ok((idx, hash))
}

fn advance_kill_cursor_cas(
    client: &mut Client,
    runner_host: &str,
    dep_bytes: &[u8],
    prev_idx: u64,
    new_idx: u64,
    new_hash: &[u8; 64],
    now: u64,
) -> Result<(), RuntimeError> {
    let prev_i64 = i64::try_from(prev_idx).map_err(|_| RuntimeError::Conflict("index overflow"))?;
    let new_i64 = i64::try_from(new_idx).map_err(|_| RuntimeError::Conflict("index overflow"))?;
    let now_i64 = i64::try_from(now).map_err(|_| RuntimeError::Conflict("timestamp overflow"))?;
    let mut tx = client
        .transaction()
        .map_err(|e| RuntimeError::State(format!("advance kill cursor tx: {e}")))?;
    lock_runner_host_xact(&mut tx, runner_host)?;
    let updated = tx
        .execute(
            "INSERT INTO ee_runner_kill_cursors \
             (runner_host, deployment_bytes, last_checked_log_index, last_record_hash, updated_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (runner_host, deployment_bytes) DO UPDATE \
             SET last_checked_log_index = EXCLUDED.last_checked_log_index, \
                 last_record_hash = EXCLUDED.last_record_hash, \
                 updated_at = GREATEST(ee_runner_kill_cursors.updated_at, EXCLUDED.updated_at) \
             WHERE ee_runner_kill_cursors.last_checked_log_index = $6",
            &[
                &runner_host,
                &dep_bytes,
                &new_i64,
                &new_hash.as_slice(),
                &now_i64,
                &prev_i64,
            ],
        )
        .map_err(|e| RuntimeError::State(format!("advance ee_runner_kill_cursors: {e}")))?;
    if updated == 0 {
        return Err(RuntimeError::Conflict(
            "concurrent runner kill-switch cursor modification detected",
        ));
    }
    tx.commit()
        .map_err(|e| RuntimeError::State(format!("commit kill cursor: {e}")))
}

fn load_all_uid_slots(
    client: &mut Client,
    runner_host: &str,
) -> Result<Vec<UidSlotEntry>, RuntimeError> {
    let rows = client
        .query(
            "SELECT uid, state, session_id, quarantine_reason, updated_at \
             FROM ee_runner_uid_slots WHERE runner_host = $1 ORDER BY uid ASC",
            &[&runner_host],
        )
        .map_err(|e| RuntimeError::State(format!("query ee_runner_uid_slots: {e}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let uid = u32::try_from(r.get::<_, i64>(0))
            .map_err(|_| RuntimeError::State("corrupt uid".into()))?;
        let raw_state: &str = r.get(1);
        let sid_opt = decode_opt_object_id(r.get::<_, Option<Vec<u8>>>(2))?;
        let reason_opt: Option<String> = r.get(3);
        let updated_at = u64::try_from(r.get::<_, i64>(4))
            .map_err(|_| RuntimeError::State("negative slot updated_at".into()))?;
        out.push(UidSlotEntry {
            uid,
            state: UidSlotState::from_db(raw_state, sid_opt, reason_opt)?,
            updated_at,
        });
    }
    Ok(out)
}

fn load_all_kill_cursors(
    client: &mut Client,
    runner_host: &str,
) -> Result<Vec<RunnerCursorStatus>, RuntimeError> {
    let rows = client
        .query(
            "SELECT deployment_bytes, last_checked_log_index, last_record_hash, updated_at \
             FROM ee_runner_kill_cursors WHERE runner_host = $1 ORDER BY deployment_bytes ASC",
            &[&runner_host],
        )
        .map_err(|e| RuntimeError::State(format!("query runner kill cursors: {e}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let dep_raw: &[u8] = r.get(0);
        let mut rd = Reader::new(dep_raw);
        let dep = Deployment::decode(&mut rd)?;
        rd.finish()?;
        let idx = u64::try_from(r.get::<_, i64>(1))
            .map_err(|_| RuntimeError::State("negative cursor index".into()))?;
        let hash: [u8; 64] = r
            .get::<_, &[u8]>(2)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt cursor hash".into()))?;
        let updated_at = u64::try_from(r.get::<_, i64>(3))
            .map_err(|_| RuntimeError::State("negative cursor updated_at".into()))?;
        out.push(RunnerCursorStatus {
            deployment_audience: dep.audience.as_str().to_owned(),
            deployment_workspace: dep.workspace,
            last_checked_log_index: idx,
            last_record_hash: hash,
            updated_at,
        });
    }
    Ok(out)
}

fn query_runner_clock_hwm(client: &mut Client, runner_host: &str) -> Result<u64, RuntimeError> {
    let row = client
        .query_one(
            "SELECT GREATEST(\
                COALESCE((SELECT MAX(updated_at) FROM ee_runner_uid_slots WHERE runner_host = $1), 0),\
                COALESCE((SELECT MAX(updated_at) FROM ee_runner_kill_cursors WHERE runner_host = $1), 0)\
             )",
            &[&runner_host],
        )
        .map_err(|e| RuntimeError::State(format!("query runner clock hwm: {e}")))?;
    u64::try_from(row.get::<_, i64>(0))
        .map_err(|_| RuntimeError::State("negative runner clock hwm".into()))
}

fn collect_watched_tombstones(
    deployment: &Deployment,
    chain: &DelegationChain,
) -> BTreeSet<Vec<u8>> {
    let mut out = BTreeSet::new();
    let Some(first) = chain.hops().first() else {
        return out;
    };
    let root_kid = first.body().parent_kid;
    for hop in chain.hops() {
        let tk = TombstoneKey::from_hop(deployment, root_kid, hop.body());
        out.insert(encode_tombstone_db_key(&tk));
        for dep in hop.dependencies() {
            let dep_tk = TombstoneKey::from_dependency(deployment, dep);
            out.insert(encode_tombstone_db_key(&dep_tk));
        }
    }
    out
}

fn collect_watched_kids(chain: &DelegationChain) -> BTreeSet<[u8; 32]> {
    let mut out = BTreeSet::new();
    if let Some(first) = chain.hops().first() {
        out.insert(first.body().parent_kid);
    }
    for hop in chain.hops() {
        for kid in expand_key_kids(&hop.body().child) {
            out.insert(kid);
        }
        for dep in hop.dependencies() {
            out.insert(*dep.root_kid());
            out.insert(*dep.parent_kid());
        }
    }
    out
}

fn apply_remediation_in_tx(
    tx: &mut Transaction<'_>,
    runner_host: &str,
    uid: u32,
    sid_opt: Option<ObjectId>,
    faults: &[String],
    now_i64: i64,
) -> Result<UidSlotState, RuntimeError> {
    if faults.is_empty() {
        tx.execute(
            "UPDATE ee_runner_uid_slots \
             SET state = 'AVAILABLE', session_id = NULL, quarantine_reason = NULL, updated_at = $3 \
             WHERE runner_host = $1 AND uid = $2",
            &[&runner_host, &i64::from(uid), &now_i64],
        )
        .map_err(|e| RuntimeError::State(format!("release remediated slot: {e}")))?;
        return Ok(UidSlotState::Available);
    }
    let reason = faults.join("; ");
    tx.execute(
        "UPDATE ee_runner_uid_slots \
         SET quarantine_reason = $3, updated_at = $4 \
         WHERE runner_host = $1 AND uid = $2",
        &[&runner_host, &i64::from(uid), &reason, &now_i64],
    )
    .map_err(|e| RuntimeError::State(format!("update quarantined reason: {e}")))?;
    Ok(UidSlotState::Quarantined {
        reason,
        last_session_id: sid_opt,
    })
}

fn run_teardown_verification_checks(
    ops: &dyn RunnerIsolationOps,
    dirs: &SessionDirPaths,
    uid: u32,
) -> Vec<String> {
    let mut faults = Vec::new();
    if let Err(err) = ops.verify_unmount(&dirs.mount_dir, uid) {
        faults.push(format!("unmount: {err}"));
    }
    if let Err(err) = ops.sweep_uid_processes(uid) {
        faults.push(format!("uid_sweep: {err}"));
    }
    if let Err(err) = ops.wipe_scratch_dir(&dirs.scratch_dir) {
        faults.push(format!("scratch_wipe: {err}"));
    }
    faults
}

fn default_session_dirs(runtime_root: &Path, session_id: ObjectId, uid: u32) -> SessionDirPaths {
    let base = runtime_root.join(format!(
        "uid-{uid}-{}",
        capgate_protocol::to_hex(session_id.as_bytes())
    ));
    SessionDirPaths {
        mount_dir: base.join("mnt"),
        scratch_dir: base.join("scratch"),
    }
}

fn decode_opt_object_id(raw: Option<Vec<u8>>) -> Result<Option<ObjectId>, RuntimeError> {
    let Some(bytes) = raw else {
        return Ok(None);
    };
    let arr: [u8; 16] = bytes
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt 16-byte session_id in runner slot".into()))?;
    Ok(Some(ObjectId::from_bytes(arr)?))
}
