//! Enterprise Edition multi-replica PostgreSQL `StateBackend` (`EE Spec 0001 §4.3`).
//!
//! Serializes per-deployment write transactions (`Tx1`, `Tx2`, `Tx3`, `Reconcile`, `Revoke`,
//! `Checkpoint`) through `SELECT ... FROM deployment_heads WHERE deployment_bytes = $1 FOR UPDATE`,
//! enforces cross-replica monotonic `clock_hwm` and non-multiplicative ancestor quota pools, and
//! replays/exports 100% open canonical evidence verifiable by Apache-2.0 `capgate verify-receipt`.

mod ephemeral;
mod export;
mod queries;
mod schema;
mod tls;
mod tx;

pub use ephemeral::EphemeralPostgresCluster;
pub use export::VerifiedDeploymentForensics;
pub use tls::{
    PostgresTlsMode, connect_postgres_checked, parse_pem_or_der_certificates,
    parse_pem_or_der_pkcs8_private_key,
};

use capgate_crypto::{
    CryptoError, EpochInterval, StreamKey, TombstoneKey, ValidatedEpoch, expand_key_kids, key_id,
    owned_base_components, terminal_hop_digest, verify_chain,
};
use capgate_protocol::{
    CanonicalName, DelegationChain, Deployment, ExecOutcome, ObjectId, TrustRole,
    carve_out_rule_contains,
};
use capgate_runtime::{
    AttemptError, AttemptPhase, BackendAdmissionState, EpochError, IncompleteAttempt,
    LogRecordVisitor, QuotaPoolCounts, RuntimeError, StateBackend, StateWriteTx, TxCommitKind,
    random_object_id,
};
use export::{
    export_verified_bundle, inspect_deployment_forensics_snapshot, list_deployments_sorted,
    load_and_verify_from_genesis, load_epochs_and_intervals,
};
use postgres::Client;
use queries::{
    any_tombstone_set, load_component_owners, load_epoch_and_window, load_pool_counts,
    load_stream_seq, load_trust_snapshot, record_single_component,
};
use schema::{
    SCHEMA_SQL, decode_fixed, decode_u64_le, encode_u64_le, from_pg_i64, pg_err, stream_db_key,
    to_pg_i64, tombstone_db_key,
};
use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::Path;
use tx::CellPgWriteTx;

/// Configuration options for [`PostgresStateBackend`].
#[derive(Debug, Clone)]
pub struct PostgresBackendOptions {
    replica_id: ObjectId,
    lock_head_for_update: bool,
    tls_mode: PostgresTlsMode,
}

impl PostgresBackendOptions {
    /// Default production replica configuration with fresh `replica_id`, mandatory
    /// `SELECT ... FOR UPDATE` deployment-head serialization, and fail-closed loopback check unless
    /// upgraded via [`Self::with_tls_mode`].
    pub fn production() -> Result<Self, RuntimeError> {
        Ok(Self {
            replica_id: random_object_id()?,
            lock_head_for_update: true,
            tls_mode: PostgresTlsMode::DisableLoopbackOnly,
        })
    }

    /// Reconnect with a pinned `replica_id` so startup crash recovery reconciles any incomplete
    /// `PENDING` / `CLAIMED` attempts owned by that replica before admitting new work.
    pub fn for_replica(replica_id: ObjectId) -> Self {
        Self {
            replica_id,
            lock_head_for_update: true,
            tls_mode: PostgresTlsMode::DisableLoopbackOnly,
        }
    }

    /// Negative-control test constructor omitting `FOR UPDATE` on `deployment_heads` to prove the
    /// multi-replica contention audit gate fails when head serialization is removed (`EE Spec 0001 §5`).
    pub fn without_head_lock_for_fault_test(replica_id: ObjectId) -> Self {
        Self {
            replica_id,
            lock_head_for_update: false,
            tls_mode: PostgresTlsMode::DisableLoopbackOnly,
        }
    }

    /// Attach an explicit [`PostgresTlsMode`] (`DisableLoopbackOnly` or `Require`).
    pub fn with_tls_mode(mut self, tls_mode: PostgresTlsMode) -> Self {
        self.tls_mode = tls_mode;
        self
    }

    pub fn replica_id(&self) -> ObjectId {
        self.replica_id
    }

    pub fn tls_mode(&self) -> &PostgresTlsMode {
        &self.tls_mode
    }
}

/// Active-active multi-replica PostgreSQL [`StateBackend`] for one [`Deployment`].
pub struct PostgresStateBackend {
    client: RefCell<Client>,
    deployment: Deployment,
    dep_bytes: Vec<u8>,
    replica_id: ObjectId,
    lock_head_for_update: bool,
}

impl PostgresStateBackend {
    /// Initialize schema tables and provision a fresh deployment at genesis (`log_index = 0`) with
    /// its initial [`ValidatedEpoch`] and half-open `[valid_from, valid_until)` window under
    /// [`PostgresTlsMode::DisableLoopbackOnly`].
    pub fn provision(
        conn_str: &str,
        epoch: &ValidatedEpoch,
        valid_from: u64,
        valid_until: u64,
    ) -> Result<Self, RuntimeError> {
        Self::provision_with_tls(
            conn_str,
            epoch,
            valid_from,
            valid_until,
            &PostgresTlsMode::DisableLoopbackOnly,
        )
    }

    /// Initialize schema tables and provision a fresh deployment under an explicit [`PostgresTlsMode`].
    pub fn provision_with_tls(
        conn_str: &str,
        epoch: &ValidatedEpoch,
        valid_from: u64,
        valid_until: u64,
        tls_mode: &PostgresTlsMode,
    ) -> Result<Self, RuntimeError> {
        if valid_from >= valid_until {
            return Err(RuntimeError::Epoch(EpochError::InvalidBounds));
        }
        let mut client = connect_postgres_checked(conn_str, tls_mode)?;
        {
            let mut ddl_tx = client.transaction().map_err(pg_err)?;
            ddl_tx
                .batch_execute("SELECT pg_advisory_xact_lock(4855490659958572108)")
                .map_err(pg_err)?;
            ddl_tx.batch_execute(SCHEMA_SQL).map_err(pg_err)?;
            ddl_tx.commit().map_err(pg_err)?;
        }
        let deployment = epoch.policy().deployment.clone();
        let dep_bytes = deployment.to_bytes();
        provision_genesis_tx(&mut client, &dep_bytes, epoch, valid_from, valid_until)?;
        let opts = PostgresBackendOptions::production()?;
        Ok(Self {
            client: RefCell::new(client),
            deployment,
            dep_bytes,
            replica_id: opts.replica_id,
            lock_head_for_update: opts.lock_head_for_update,
        })
    }

    /// Connect a stateless gateway replica to an existing provisioned PostgreSQL deployment,
    /// replaying and verifying the signed log from genesis before admitting requests.
    pub fn connect_replica(conn_str: &str, deployment: Deployment) -> Result<Self, RuntimeError> {
        Self::connect_replica_with_options(
            conn_str,
            deployment,
            PostgresBackendOptions::production()?,
        )
    }

    /// Connect a gateway replica with explicit [`PostgresBackendOptions`] (e.g., pinned `replica_id`
    /// for crash recovery or fault-injected lock omission test).
    pub fn connect_replica_with_options(
        conn_str: &str,
        deployment: Deployment,
        options: PostgresBackendOptions,
    ) -> Result<Self, RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, &options.tls_mode)?;
        let _ = load_and_verify_from_genesis(&mut client, &deployment)?;
        let dep_bytes = deployment.to_bytes();
        Ok(Self {
            client: RefCell::new(client),
            deployment,
            dep_bytes,
            replica_id: options.replica_id,
            lock_head_for_update: options.lock_head_for_update,
        })
    }

    pub fn replica_id(&self) -> ObjectId {
        self.replica_id
    }

    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }

    /// Activate a strictly increasing policy/trust epoch under the deployment head lock.
    pub fn activate_epoch(
        &mut self,
        next: &ValidatedEpoch,
        valid_from: u64,
        valid_until: u64,
    ) -> Result<(), RuntimeError> {
        if next.policy().deployment != self.deployment {
            return Err(RuntimeError::Conflict(
                "next epoch deployment does not match provisioned deployment",
            ));
        }
        if valid_from >= valid_until {
            return Err(RuntimeError::Epoch(EpochError::InvalidBounds));
        }
        let mut client = self.client.borrow_mut();
        activate_epoch_tx(&mut client, &self.dep_bytes, next, valid_from, valid_until)
    }

    /// Return all stored `[valid_from, valid_until)` epoch activation intervals for custody packing.
    pub fn epoch_intervals(&self) -> Result<Vec<EpochInterval>, RuntimeError> {
        let mut client = self.client.borrow_mut();
        let (_, intervals) = load_epochs_and_intervals(&mut *client, &self.dep_bytes)?;
        Ok(intervals)
    }

    /// Replay-verify from genesis and export canonical `audit.jsonl` and `sidecar.bin` files
    /// consumable directly by Apache-2.0 `capgate verify-receipt` and `capgate audit explain`.
    pub fn export_bundle(
        &self,
        jsonl_path: &Path,
        sidecar_path: &Path,
    ) -> Result<u64, RuntimeError> {
        let mut client = self.client.borrow_mut();
        export_verified_bundle(&mut client, &self.deployment, jsonl_path, sidecar_path)
    }

    /// Cryptographically verify a parent `DelegationChain` against the deployment's active
    /// PostgreSQL epoch, retroactive `historical_trust` cutoffs, RFC 10073 `component_owners`,
    /// live `tombstones`, and `policy.ttl_limit` inside a `REPEATABLE READ` snapshot.
    pub fn verify_parent_chain_for_escalation(
        conn_str: &str,
        deployment: &Deployment,
        parent_chain: &DelegationChain,
        requested_window: (u64, u64),
        now: u64,
    ) -> Result<(), RuntimeError> {
        Self::verify_parent_chain_for_escalation_with_tls(
            conn_str,
            &PostgresTlsMode::DisableLoopbackOnly,
            deployment,
            parent_chain,
            requested_window,
            now,
        )
    }

    pub fn verify_parent_chain_for_escalation_with_tls(
        conn_str: &str,
        tls_mode: &PostgresTlsMode,
        deployment: &Deployment,
        parent_chain: &DelegationChain,
        requested_window: (u64, u64),
        now: u64,
    ) -> Result<(), RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, tls_mode)?;
        verify_escalation_parent_in_snapshot(
            &mut client,
            deployment,
            parent_chain,
            Some(requested_window),
            now,
        )
    }

    /// Cryptographically verify an active leaf `DelegationChain` against the deployment's active
    /// PostgreSQL epoch, monotonic `clock_hwm`, full hop-by-hop attenuation, active `[not_before, exp)`
    /// bounds, retroactive `historical_trust` cutoffs, RFC 10073 `component_owners`, and live
    /// `tombstones` inside a `REPEATABLE READ` snapshot.
    pub fn verify_active_delegation_chain(
        conn_str: &str,
        deployment: &Deployment,
        chain: &DelegationChain,
        now: u64,
    ) -> Result<(), RuntimeError> {
        Self::verify_active_delegation_chain_with_tls(
            conn_str,
            &PostgresTlsMode::DisableLoopbackOnly,
            deployment,
            chain,
            now,
        )
    }

    pub fn verify_active_delegation_chain_with_tls(
        conn_str: &str,
        tls_mode: &PostgresTlsMode,
        deployment: &Deployment,
        chain: &DelegationChain,
        now: u64,
    ) -> Result<(), RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, tls_mode)?;
        verify_escalation_parent_in_snapshot(&mut client, deployment, chain, None, now)
    }

    /// Verify an active leaf `DelegationChain` inside an already-open caller PostgreSQL transaction
    /// (preventing TOCTOU races across admission checks and row insertion), returning `clock_hwm`.
    pub fn verify_active_delegation_chain_in_tx(
        tx: &mut postgres::Transaction<'_>,
        deployment: &Deployment,
        chain: &DelegationChain,
        now: u64,
    ) -> Result<u64, RuntimeError> {
        verify_chain_in_open_tx(tx, deployment, chain, None, now)
    }

    /// Read the deployment's current monotonic `clock_hwm` from PostgreSQL.
    pub fn read_deployment_clock_hwm(
        conn_str: &str,
        deployment: &Deployment,
    ) -> Result<u64, RuntimeError> {
        Self::read_deployment_clock_hwm_with_tls(
            conn_str,
            &PostgresTlsMode::DisableLoopbackOnly,
            deployment,
        )
    }

    pub fn read_deployment_clock_hwm_with_tls(
        conn_str: &str,
        tls_mode: &PostgresTlsMode,
        deployment: &Deployment,
    ) -> Result<u64, RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, tls_mode)?;
        let dep_bytes = deployment.to_bytes();
        let row = client
            .query_opt(
                "SELECT clock_hwm FROM deployment_heads WHERE deployment_bytes = $1",
                &[&dep_bytes.as_slice()],
            )
            .map_err(pg_err)?
            .ok_or_else(|| RuntimeError::State("unprovisioned deployment in postgres".into()))?;
        decode_u64_le(row.get(0), "deployment_heads.clock_hwm")
    }

    /// List all provisioned deployments in deterministic `(audience, workspace)` order.
    pub fn list_provisioned_deployments_with_tls(
        conn_str: &str,
        tls_mode: &PostgresTlsMode,
    ) -> Result<Vec<Deployment>, RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, tls_mode)?;
        list_deployments_sorted(&mut client)
    }

    /// Replay-verify a deployment from genesis and summarize epoch, quota, and unresolved attempt
    /// metrics for `capgate-ee fleet-report` (`EE Spec 0005 §3.3.2`).
    pub fn inspect_deployment_forensics_with_tls(
        conn_str: &str,
        tls_mode: &PostgresTlsMode,
        deployment: &Deployment,
    ) -> Result<VerifiedDeploymentForensics, RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, tls_mode)?;
        inspect_deployment_forensics_snapshot(&mut client, deployment)
    }
}

impl StateBackend for PostgresStateBackend {
    fn with_write_tx<T>(
        &mut self,
        _kind: TxCommitKind,
        f: impl FnOnce(&mut dyn StateWriteTx) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let mut client = self.client.borrow_mut();
        let tx = client.transaction().map_err(pg_err)?;
        let mut wrap = CellPgWriteTx {
            tx: RefCell::new(tx),
            dep_bytes: self.dep_bytes.clone(),
            replica_id: self.replica_id,
            lock_head_for_update: self.lock_head_for_update,
        };
        let value = f(&mut wrap)?;
        wrap.tx.into_inner().commit().map_err(pg_err)?;
        Ok(value)
    }

    fn current_epoch(&self) -> Result<ValidatedEpoch, RuntimeError> {
        let mut client = self.client.borrow_mut();
        let dep = self.dep_bytes.as_slice();
        let row = client
            .query_one(
                "SELECT current_epoch FROM deployment_heads WHERE deployment_bytes = $1",
                &[&dep],
            )
            .map_err(pg_err)?;
        let ep_num = from_pg_i64(row.get(0), "current_epoch")?;
        let (epoch, _) = load_epoch_and_window(&mut *client, dep, ep_num)?;
        Ok(epoch)
    }

    fn verify_live_signer_at(
        &self,
        epoch: &ValidatedEpoch,
        signer_kid: [u8; 32],
        now: u64,
    ) -> Result<(), RuntimeError> {
        let mut client = self.client.borrow_mut();
        let (_, window) =
            load_epoch_and_window(&mut *client, &self.dep_bytes, epoch.policy().epoch)?;
        if now < window.0 || now >= window.1 {
            return Err(RuntimeError::Epoch(EpochError::InactiveCurrent));
        }
        epoch.lookup_key(&signer_kid, TrustRole::ReceiptSigner, now)?;
        let trust = load_trust_snapshot(&mut *client, &self.dep_bytes, signer_kid, epoch, None)?;
        if let Some(&cutoff) = trust.revoked.get(&signer_kid)
            && now >= cutoff
        {
            return Err(RuntimeError::Crypto(CryptoError::KeyRevoked { at: cutoff }));
        }
        Ok(())
    }

    fn clock_high_water(&self) -> Result<u64, RuntimeError> {
        let mut client = self.client.borrow_mut();
        let dep = self.dep_bytes.as_slice();
        let row = client
            .query_one(
                "SELECT clock_hwm FROM deployment_heads WHERE deployment_bytes = $1",
                &[&dep],
            )
            .map_err(pg_err)?;
        decode_u64_le(row.get(0), "clock_hwm")
    }

    fn admission_state(&self) -> Result<BackendAdmissionState, RuntimeError> {
        let mut client = self.client.borrow_mut();
        let dep = self.dep_bytes.as_slice();
        let rep = self.replica_id.as_bytes().as_slice();
        let row = client
            .query_one(
                "SELECT non_checkpoint_since_last, checkpoint_required, export_halted \
                 FROM deployment_heads WHERE deployment_bytes = $1",
                &[&dep],
            )
            .map_err(pg_err)?;
        let inc_row = client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM attempts \
                 WHERE deployment_bytes = $1 AND replica_id = $2 AND status IN ('PENDING', 'CLAIMED'))",
                &[&dep, &rep],
            )
            .map_err(pg_err)?;
        let cp_req: bool = row.get(1);
        Ok(BackendAdmissionState {
            workspace_binding: None,
            export_halted: row.get(2),
            reopen_checkpoint_required: cp_req,
            explicit_checkpoint_halt: cp_req,
            non_checkpoint_since_last: from_pg_i64(row.get(0), "non_checkpoint_since_last")?,
            has_incomplete_attempts: inc_row.get(0),
        })
    }

    fn incomplete_attempts(&self) -> Result<Vec<IncompleteAttempt>, RuntimeError> {
        let mut client = self.client.borrow_mut();
        let dep = self.dep_bytes.as_slice();
        let rep = self.replica_id.as_bytes().as_slice();
        let rows = client
            .query(
                "SELECT auth_receipt_id, attempt_id, status, executor_id, started_at \
                 FROM attempts WHERE deployment_bytes = $1 AND replica_id = $2 \
                 AND status IN ('PENDING', 'CLAIMED') ORDER BY auth_receipt_id ASC",
                &[&dep, &rep],
            )
            .map_err(pg_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(decode_incomplete_row(&r)?);
        }
        Ok(out)
    }

    fn terminal_outcome(&self, auth_receipt_id: ObjectId) -> Result<ExecOutcome, RuntimeError> {
        let mut client = self.client.borrow_mut();
        let dep = self.dep_bytes.as_slice();
        let rid = auth_receipt_id.as_bytes().as_slice();
        let row = client
            .query_opt(
                "SELECT terminal_outcome FROM attempts \
                 WHERE deployment_bytes = $1 AND auth_receipt_id = $2 AND status = 'TERMINAL'",
                &[&dep, &rid],
            )
            .map_err(pg_err)?
            .ok_or(RuntimeError::Attempt(AttemptError::Missing))?;
        let raw: Option<i16> = row.get(0);
        raw.and_then(|v| u8::try_from(v).ok())
            .and_then(ExecOutcome::from_u8)
            .ok_or(RuntimeError::Attempt(AttemptError::InvalidShape))
    }

    fn next_seq_for_stream(
        &self,
        chain_bytes: &[u8],
        leaf_kid: &[u8; 32],
    ) -> Result<u64, RuntimeError> {
        let chain = DelegationChain::decode_exact(chain_bytes)?;
        let last = chain
            .hops()
            .last()
            .ok_or_else(|| RuntimeError::State("empty chain".into()))?;
        if &key_id(&last.body().child) != leaf_kid {
            return Err(RuntimeError::WrongPrincipal);
        }
        let sk = stream_db_key(&StreamKey {
            deployment_bytes: self.dep_bytes.clone(),
            root_kid: chain.hops()[0].body().parent_kid,
            chain_id: chain.hops()[0].body().chain_id,
            terminal_hop_digest: terminal_hop_digest(&chain),
            leaf_kid: *leaf_kid,
        });
        let mut client = self.client.borrow_mut();
        let seq = load_stream_seq(&mut *client, &self.dep_bytes, &sk)?;
        seq.checked_add(1)
            .ok_or_else(|| RuntimeError::State("stream sequence exhausted".into()))
    }

    fn visit_log_records_after(
        &self,
        cursor: u64,
        visit: &mut LogRecordVisitor<'_>,
    ) -> Result<(), RuntimeError> {
        let mut client = self.client.borrow_mut();
        let dep = self.dep_bytes.as_slice();
        let cur_i64 = to_pg_i64(cursor, "cursor")?;
        let rows = client
            .query(
                "SELECT log_index, record_bytes, record_hash FROM log \
                 WHERE deployment_bytes = $1 AND log_index > $2 ORDER BY log_index ASC",
                &[&dep, &cur_i64],
            )
            .map_err(pg_err)?;
        for row in rows {
            let idx = from_pg_i64(row.get(0), "log.log_index")?;
            let bytes: &[u8] = row.get(1);
            let hash: [u8; 64] = decode_fixed(row.get(2), "log.record_hash")?;
            if let ControlFlow::Break(()) = visit(idx, bytes, &hash)? {
                break;
            }
        }
        Ok(())
    }

    fn quota_usage(&self, tombstone: &TombstoneKey) -> Result<QuotaPoolCounts, RuntimeError> {
        let mut client = self.client.borrow_mut();
        load_pool_counts(&mut *client, &self.dep_bytes, &tombstone_db_key(tombstone))
    }

    fn mark_checkpoint_required(&mut self) -> Result<(), RuntimeError> {
        let mut client = self.client.borrow_mut();
        let dep = self.dep_bytes.as_slice();
        client
            .execute(
                "UPDATE deployment_heads SET checkpoint_required = TRUE WHERE deployment_bytes = $1",
                &[&dep],
            )
            .map_err(pg_err)?;
        Ok(())
    }
}

fn decode_incomplete_row(r: &postgres::Row) -> Result<IncompleteAttempt, RuntimeError> {
    let auth_receipt_id = ObjectId::from_bytes(decode_fixed(r.get(0), "auth_receipt_id")?)?;
    let attempt_id = ObjectId::from_bytes(decode_fixed(r.get(1), "attempt_id")?)?;
    let status: &str = r.get(2);
    let exec_opt: Option<String> = r.get(3);
    let start_opt: Option<Vec<u8>> = r.get(4);
    let phase = match (status, exec_opt, start_opt) {
        ("PENDING", None, None) => AttemptPhase::Pending,
        ("CLAIMED", Some(raw_exec), Some(raw_start)) => AttemptPhase::Claimed {
            executor: CanonicalName::parse(&raw_exec)
                .map_err(|_| RuntimeError::Attempt(AttemptError::InvalidShape))?,
            started_at: decode_u64_le(&raw_start, "attempts.started_at")?,
        },
        _ => return Err(RuntimeError::Attempt(AttemptError::InvalidShape)),
    };
    Ok(IncompleteAttempt {
        auth_receipt_id,
        attempt_id,
        phase,
    })
}

fn provision_genesis_tx(
    client: &mut Client,
    dep_bytes: &[u8],
    epoch: &ValidatedEpoch,
    valid_from: u64,
    valid_until: u64,
) -> Result<(), RuntimeError> {
    let mut tx = client.transaction().map_err(pg_err)?;
    let existing = tx
        .query_opt(
            "SELECT 1 FROM deployment_heads WHERE deployment_bytes = $1",
            &[&dep_bytes],
        )
        .map_err(pg_err)?;
    if existing.is_some() {
        return Err(RuntimeError::Conflict(
            "deployment is already provisioned in postgres",
        ));
    }
    let aud = epoch.policy().deployment.audience.as_str();
    let ws = epoch.policy().deployment.workspace.as_bytes().as_slice();
    let ep_i64 = to_pg_i64(epoch.policy().epoch, "epoch")?;
    let zero_u64 = encode_u64_le(0);
    let zero_hash = [0u8; 64];
    tx.execute(
        "INSERT INTO deployment_heads \
         (deployment_bytes, audience, workspace_id, current_epoch, clock_hwm, log_index, \
          head_record_hash, non_checkpoint_since_last, checkpoint_required, export_halted) \
         VALUES ($1, $2, $3, $4, $5, 0, $6, 0, FALSE, FALSE)",
        &[
            &dep_bytes,
            &aud,
            &ws,
            &ep_i64,
            &zero_u64.as_slice(),
            &zero_hash.as_slice(),
        ],
    )
    .map_err(pg_err)?;
    insert_epoch_and_trust(&mut tx, dep_bytes, epoch, valid_from, valid_until)?;
    tx.commit().map_err(pg_err)
}

fn activate_epoch_tx(
    client: &mut Client,
    dep_bytes: &[u8],
    next: &ValidatedEpoch,
    valid_from: u64,
    valid_until: u64,
) -> Result<(), RuntimeError> {
    let mut tx = client.transaction().map_err(pg_err)?;
    let row = tx
        .query_one(
            "SELECT current_epoch, clock_hwm FROM deployment_heads WHERE deployment_bytes = $1 FOR UPDATE",
            &[&dep_bytes],
        )
        .map_err(pg_err)?;
    let cur_ep = from_pg_i64(row.get(0), "current_epoch")?;
    let hwm = decode_u64_le(row.get(1), "clock_hwm")?;
    if next.policy().epoch <= cur_ep {
        return Err(RuntimeError::Epoch(EpochError::NonIncreasing));
    }
    if hwm >= valid_from {
        return Err(RuntimeError::Epoch(EpochError::EventOverlap));
    }
    insert_epoch_and_trust(&mut tx, dep_bytes, next, valid_from, valid_until)?;
    let next_i64 = to_pg_i64(next.policy().epoch, "epoch")?;
    tx.execute(
        "UPDATE deployment_heads SET current_epoch = $2 WHERE deployment_bytes = $1",
        &[&dep_bytes, &next_i64],
    )
    .map_err(pg_err)?;
    tx.commit().map_err(pg_err)
}

fn insert_epoch_and_trust(
    tx: &mut postgres::Transaction<'_>,
    dep_bytes: &[u8],
    epoch: &ValidatedEpoch,
    valid_from: u64,
    valid_until: u64,
) -> Result<(), RuntimeError> {
    let ep_i64 = to_pg_i64(epoch.policy().epoch, "epoch")?;
    let pol_bytes = epoch.policy_bytes();
    let tr_bytes = epoch.trust_bytes();
    let pol_digest = epoch.policy_digest();
    let pol_dig = pol_digest.as_bytes().as_slice();
    let vf = encode_u64_le(valid_from);
    let vu = encode_u64_le(valid_until);
    tx.execute(
        "INSERT INTO epochs \
         (deployment_bytes, epoch, policy_bytes, trust_bytes, policy_digest, valid_from, valid_until) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        &[
            &dep_bytes,
            &ep_i64,
            &pol_bytes,
            &tr_bytes,
            &pol_dig,
            &vf.as_slice(),
            &vu.as_slice(),
        ],
    )
    .map_err(pg_err)?;
    for entry in &epoch.trust().entries {
        let ekid = key_id(&entry.key);
        let cutoff = encode_u64_le(entry.revoked_at);
        tx.execute(
            "INSERT INTO historical_trust (deployment_bytes, kid, cutoff) VALUES ($1, $2, $3) \
             ON CONFLICT (deployment_bytes, kid) DO UPDATE SET cutoff = EXCLUDED.cutoff",
            &[&dep_bytes, &ekid.as_slice(), &cutoff.as_slice()],
        )
        .map_err(pg_err)?;
        let zero = encode_u64_le(0);
        for mkid in expand_key_kids(&entry.key) {
            if mkid != ekid {
                tx.execute(
                    "INSERT INTO historical_trust (deployment_bytes, kid, cutoff) \
                     VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                    &[&dep_bytes, &mkid.as_slice(), &zero.as_slice()],
                )
                .map_err(pg_err)?;
            }
        }
        for (component, owner_kid) in owned_base_components(&entry.key) {
            record_single_component(tx, dep_bytes, &component, &owner_kid)?;
        }
    }
    Ok(())
}

fn verify_escalation_parent_in_snapshot(
    client: &mut Client,
    deployment: &Deployment,
    parent_chain: &DelegationChain,
    requested_window: Option<(u64, u64)>,
    now: u64,
) -> Result<(), RuntimeError> {
    let mut tx = client
        .build_transaction()
        .isolation_level(postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(pg_err)?;
    let _ = verify_chain_in_open_tx(&mut tx, deployment, parent_chain, requested_window, now)?;
    tx.commit().map_err(pg_err)
}

fn verify_chain_in_open_tx(
    tx: &mut postgres::Transaction<'_>,
    deployment: &Deployment,
    parent_chain: &DelegationChain,
    requested_window: Option<(u64, u64)>,
    now: u64,
) -> Result<u64, RuntimeError> {
    let dep_bytes = deployment.to_bytes();
    let dep_slice = dep_bytes.as_slice();
    let head = tx
        .query_opt(
            "SELECT current_epoch, clock_hwm FROM deployment_heads WHERE deployment_bytes = $1",
            &[&dep_slice],
        )
        .map_err(pg_err)?
        .ok_or_else(|| RuntimeError::State("unprovisioned deployment in postgres".into()))?;
    let ep_num = from_pg_i64(head.get(0), "current_epoch")?;
    let hwm = decode_u64_le(head.get(1), "deployment_heads.clock_hwm")?;
    if now < hwm {
        return Err(RuntimeError::Clock(
            "clock rollback below deployment clock_hwm",
        ));
    }
    let (epoch, window) = load_epoch_and_window(tx, dep_slice, ep_num)?;
    if now < window.0 || now >= window.1 {
        return Err(RuntimeError::Epoch(EpochError::InactiveCurrent));
    }
    let (max_nb, min_exp) = verify_chain_narrowing_and_active_windows(parent_chain, now)?;
    if let Some((req_nb, req_exp)) = requested_window {
        if req_exp <= req_nb || req_exp - req_nb > epoch.policy().ttl_limit {
            return Err(RuntimeError::Conflict(
                "requested escalation window exceeds policy ttl_limit",
            ));
        }
        if req_nb < max_nb || req_exp > min_exp || req_exp <= now {
            return Err(RuntimeError::Conflict(
                "requested escalation window exceeds parent chain active bounds",
            ));
        }
    }
    let verified = verify_chain(parent_chain, &epoch, now)?;
    verify_parent_trust_and_tombstones(tx, dep_slice, &epoch, parent_chain, &verified, now)?;
    Ok(hwm)
}

fn verify_chain_narrowing_and_active_windows(
    chain: &DelegationChain,
    now: u64,
) -> Result<(u64, u64), RuntimeError> {
    let hops = chain.hops();
    let Some(first) = hops.first() else {
        return Err(RuntimeError::Conflict("empty delegation chain"));
    };
    let root_ns = first.namespace_id();
    let mut eff_caps = first.body().mask;
    if eff_caps == 0 {
        return Err(RuntimeError::Conflict("zero capability mask in chain"));
    }
    let mut max_nb = first.body().not_before;
    let mut min_exp = first.body().exp;
    let mut parent_inc = first.body().scope;
    let mut parent_ex = first.excludes();
    let mut parent_quotas = first.quotas();

    for hop in &hops[1..] {
        let b = hop.body();
        if hop.namespace_id() != root_ns
            || b.mask == 0
            || (b.mask & !eff_caps) != 0
            || b.not_before < max_nb
            || b.exp > min_exp
            || !carve_out_rule_contains(&parent_inc, parent_ex, &b.scope, hop.excludes())
            || !quotas_narrow_parent(parent_quotas, hop.quotas())
        {
            return Err(RuntimeError::Conflict(
                "delegation chain violates monotonic hop-by-hop attenuation",
            ));
        }
        eff_caps &= b.mask;
        max_nb = b.not_before;
        min_exp = b.exp;
        parent_inc = b.scope;
        parent_ex = hop.excludes();
        parent_quotas = hop.quotas();
    }
    if now < max_nb || now >= min_exp {
        return Err(RuntimeError::Conflict(
            "delegation chain is inactive or expired at current timestamp",
        ));
    }
    Ok((max_nb, min_exp))
}

fn quotas_narrow_parent(
    parent_quotas: &[capgate_protocol::QuotaLimit],
    child_quotas: &[capgate_protocol::QuotaLimit],
) -> bool {
    parent_quotas.iter().all(|pq| {
        child_quotas.iter().any(|cq| {
            cq.slot_id() == pq.slot_id()
                && cq.max_per_call() <= pq.max_per_call()
                && cq.max_total() <= pq.max_total()
        })
    })
}

fn verify_parent_trust_and_tombstones(
    tx: &mut postgres::Transaction<'_>,
    dep_slice: &[u8],
    epoch: &ValidatedEpoch,
    parent_chain: &DelegationChain,
    verified: &capgate_crypto::VerifiedChain,
    now: u64,
) -> Result<(), RuntimeError> {
    let snap = load_trust_snapshot(tx, dep_slice, verified.root_kid, epoch, Some(parent_chain))?;
    verify_root_and_dep_root_cutoffs(epoch, verified, &snap.revoked, now)?;
    for h in parent_chain.hops() {
        for kid in expand_key_kids(&h.body().child) {
            if snap.trusted.contains(&kid) {
                return Err(RuntimeError::Conflict(
                    "delegated key overlaps historical trusted key",
                ));
            }
            if let Some(&cut) = snap.revoked.get(&kid)
                && now >= cut
            {
                return Err(RuntimeError::Crypto(CryptoError::KeyRevoked { at: cut }));
            }
        }
    }
    let owners = load_component_owners(tx, dep_slice, parent_chain.hops())?;
    for h in parent_chain.hops() {
        for (comp, owner_kid) in owned_base_components(&h.body().child) {
            if let Some(existing) = owners.get(&comp)
                && existing != &owner_kid
            {
                return Err(RuntimeError::Epoch(EpochError::ConflictingOwner));
            }
        }
    }
    if any_tombstone_set(tx, dep_slice, verified.revocation_tombstones())? {
        return Err(RuntimeError::Crypto(CryptoError::KeyRevoked { at: now }));
    }
    Ok(())
}

fn verify_root_and_dep_root_cutoffs(
    epoch: &ValidatedEpoch,
    verified: &capgate_crypto::VerifiedChain,
    revoked_cutoffs: &std::collections::BTreeMap<[u8; 32], u64>,
    now: u64,
) -> Result<(), RuntimeError> {
    check_trusted_root_entry_cutoffs(epoch, &verified.root_kid, revoked_cutoffs, now)?;
    for dep_tk in verified.dependency_tombstones() {
        check_trusted_root_entry_cutoffs(epoch, &dep_tk.root_kid, revoked_cutoffs, now)?;
    }
    Ok(())
}

fn check_trusted_root_entry_cutoffs(
    epoch: &ValidatedEpoch,
    root_kid: &[u8; 32],
    revoked_cutoffs: &std::collections::BTreeMap<[u8; 32], u64>,
    now: u64,
) -> Result<(), RuntimeError> {
    let entry = epoch.lookup_key(root_kid, TrustRole::Root, now)?;
    for rkid in expand_key_kids(&entry.key) {
        if let Some(&cut) = revoked_cutoffs.get(&rkid)
            && now >= cut
        {
            return Err(RuntimeError::Crypto(CryptoError::KeyRevoked { at: cut }));
        }
    }
    Ok(())
}
