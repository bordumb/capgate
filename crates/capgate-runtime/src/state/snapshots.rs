//! SQLite persistence and `O(tail)` startup verification for `ReceiptSigner`-authenticated
//! checkpoint state snapshots (`Spec 0027 §3.3`).

use super::*;
use capgate_crypto::snapshot::{
    CheckpointStateSnapshot, RawCheckpointSnapshot, SignedCheckpointSnapshot, SnapshotAttempt,
    SnapshotAttemptFields, SnapshotAttemptPhase, SnapshotFields, SnapshotObservationState,
};
use capgate_crypto::{DomainSigner, verify_log_tail_from_snapshot};
use capgate_protocol::{CanonicalName, ExecOutcome, ParsedRecord, ReconcileRecordBody};
use rusqlite::types::ValueRef;

pub(super) const CREATE_SNAPSHOT_TABLES: &str = r#"
CREATE TABLE IF NOT EXISTS checkpoint_snapshots (
    checkpoint_log_index INTEGER PRIMARY KEY,
    head_record_hash BLOB NOT NULL CHECK(length(head_record_hash) = 64),
    policy_digest BLOB NOT NULL CHECK(length(policy_digest) = 64),
    snapshot_bytes BLOB NOT NULL,
    snapshot_sha512 BLOB NOT NULL CHECK(length(snapshot_sha512) = 64),
    signer_kid BLOB NOT NULL CHECK(length(signer_kid) = 32),
    signature BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS attempt_log_refs (
    auth_receipt_id BLOB PRIMARY KEY,
    exec_log_index INTEGER NOT NULL,
    reconcile_log_index INTEGER
);
CREATE TABLE IF NOT EXISTS observation_sessions (
    stream_key BLOB PRIMARY KEY,
    state INTEGER NOT NULL CHECK(state IN (1, 2, 3)),
    unclean_closes INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS observation_action_ids (
    log_index INTEGER PRIMARY KEY,
    stream_key BLOB NOT NULL,
    action_ids BLOB NOT NULL
);
"#;

fn storage(e: rusqlite::Error) -> RuntimeError {
    RuntimeError::State(format!("checkpoint snapshot: {e}"))
}

/// Atomically serialize, sign, and persist the active state projection at `checkpoint_log_index`
/// inside the active `BEGIN IMMEDIATE` checkpoint transaction. Uses indexed primary-key range
/// queries exclusively so live `submit_action` auto-checkpoints perform zero table fullscans.
pub(super) fn persist_checkpoint_snapshot(
    tx: &rusqlite::Transaction<'_>,
    gateway_key: &dyn DomainSigner,
    epoch: &ValidatedEpoch,
    checkpoint_log_index: u64,
    head_record_hash: &[u8; 64],
    now: u64,
) -> Result<(), RuntimeError> {
    let snapshot = capture_snapshot_state(tx, epoch, checkpoint_log_index, head_record_hash, now)?;
    let signed =
        SignedCheckpointSnapshot::sign(gateway_key, &epoch.policy().deployment, &snapshot)?;
    write_signed_snapshot_row(tx, &signed)
}

fn capture_snapshot_state(
    tx: &rusqlite::Transaction<'_>,
    epoch: &ValidatedEpoch,
    checkpoint_log_index: u64,
    head_record_hash: &[u8; 64],
    now: u64,
) -> Result<CheckpointStateSnapshot, RuntimeError> {
    let clock_hwm = load_clock_hwm(tx)?;
    let root_bindings = read_bytes_map(
        tx,
        "SELECT root_key, hop0_bytes FROM root_bindings WHERE root_key >= X'' ORDER BY root_key",
    )?;
    let leaf_streams = read_u64_map(
        tx,
        "SELECT stream_key, seq FROM streams WHERE stream_key >= X'' ORDER BY stream_key",
    )?;
    let tombstones = read_bytes_set(
        tx,
        "SELECT tombstone_key FROM tombstones WHERE tombstone_key >= X'' ORDER BY tombstone_key",
    )?;
    let component_owners = ownership::snapshot_all(tx)?;
    let (quota_pools, quota_receipts) = quotas::snapshot_all(tx)?;
    let active_attempts = collect_active_attempts(tx)?;
    let (observation_sessions, unclosed_completed_sessions) = read_observation_sessions(tx)?;

    Ok(CheckpointStateSnapshot::new(SnapshotFields {
        checkpoint_log_index,
        checkpoint_recorded_at: now,
        head_record_hash: *head_record_hash,
        clock_hwm,
        epoch_num: epoch.policy().epoch,
        policy_digest: *epoch.policy_digest().as_bytes(),
        root_bindings,
        leaf_streams,
        tombstones,
        component_owners,
        quota_pools,
        quota_receipts,
        active_attempts,
        observation_sessions,
        unclosed_completed_sessions,
    })?)
}

fn write_signed_snapshot_row(
    tx: &rusqlite::Transaction<'_>,
    signed: &SignedCheckpointSnapshot,
) -> Result<(), RuntimeError> {
    tx.execute(
        "DELETE FROM checkpoint_snapshots WHERE checkpoint_log_index >= 0",
        [],
    )
    .map_err(storage)?;
    tx.execute(
        "INSERT INTO checkpoint_snapshots \
         (checkpoint_log_index, head_record_hash, policy_digest, snapshot_bytes, snapshot_sha512, signer_kid, signature) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            signed.checkpoint_log_index() as i64,
            signed.head_record_hash().as_slice(),
            signed.policy_digest().as_slice(),
            signed.snapshot_bytes(),
            signed.snapshot_sha512().as_slice(),
            signed.signer_kid().as_slice(),
            signed.signature(),
        ],
    )
    .map_err(storage)?;
    Ok(())
}

/// Attempt bounded `O(tail)` startup verification using the persisted signed snapshot.
///
/// Returns `Ok(None)` **only** when `checkpoint_snapshots` does not exist or contains zero rows
/// (allowing clean fallback to full genesis replay for fresh or pre-snapshot databases). Any
/// persisted snapshot that is corrupted, forged, or inconsistent with `log` or durable tables
/// fails closed with `Err(RuntimeError)`.
pub(super) fn try_open_from_snapshot(
    conn: &Connection,
    deployment: &Deployment,
) -> Result<Option<u64>, RuntimeError> {
    let Some(row) = load_single_snapshot_row(conn)? else {
        return Ok(None);
    };
    let history = load_all_epochs(conn, deployment)?;
    let (revs, _, _) = load_historical_trust_invariants(conn)?;
    let intervals = load_verified_epoch_intervals(conn, &history)?;
    let meta = load_meta_checked(conn, deployment, &history)?;

    let checkpoint_raw =
        load_checkpoint_record(conn, row.checkpoint_log_index, &row.head_record_hash)?;
    let (cp_epoch, cp_recorded_at) =
        resolve_checkpoint_epoch(&checkpoint_raw, &row.policy_digest, &history)?;
    let raw_snap = RawCheckpointSnapshot {
        checkpoint_log_index: row.checkpoint_log_index,
        head_record_hash: row.head_record_hash,
        policy_digest: row.policy_digest,
        snapshot_bytes: &row.snapshot_bytes,
        snapshot_sha512: row.snapshot_sha512,
        signer_kid: row.signer_kid,
        signature: &row.signature,
    };
    let snapshot = SignedCheckpointSnapshot::verify_raw(
        &raw_snap,
        deployment,
        cp_epoch,
        cp_recorded_at,
        &revs,
    )?;

    let (tail_records, tail_cache) = load_tail_records(conn, snapshot.checkpoint_log_index())?;
    let options = VerifyOptions {
        effective_intervals: Some(intervals),
        ..Default::default()
    };
    let tail_report = verify_log_tail_from_snapshot(
        &checkpoint_raw,
        &tail_records,
        deployment,
        &history,
        &snapshot,
        &options,
    )
    .map_err(RuntimeError::Replay)?;

    if meta.epoch < tail_report.last_epoch || meta.clock_hwm < tail_report.last_recorded_at {
        return Err(RuntimeError::State(
            "meta epoch or clock_hwm is behind verified snapshot/tail state".into(),
        ));
    }

    verify_tail_cached_columns(&tail_records, &tail_cache, &history)?;
    seed_temp_tables_from_snapshot(conn, deployment, &snapshot, &tail_records)?;
    reconcile_durable_state(conn, deployment, &snapshot, &tail_records)?;
    Ok(Some(tail_report.tail_records_replayed))
}

struct StoredSnapshotRow {
    checkpoint_log_index: u64,
    head_record_hash: [u8; 64],
    policy_digest: [u8; 64],
    snapshot_bytes: Vec<u8>,
    snapshot_sha512: [u8; 64],
    signer_kid: [u8; 32],
    signature: Vec<u8>,
}

fn load_single_snapshot_row(conn: &Connection) -> Result<Option<StoredSnapshotRow>, RuntimeError> {
    let table_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'checkpoint_snapshots')",
            [],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if !table_exists {
        return Ok(None);
    }
    let mut stmt = conn
        .prepare(
            "SELECT checkpoint_log_index, head_record_hash, policy_digest, snapshot_bytes, \
             snapshot_sha512, signer_kid, signature FROM checkpoint_snapshots \
             WHERE checkpoint_log_index >= 0 ORDER BY checkpoint_log_index ASC",
        )
        .map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    let Some(first) = rows.next().map_err(storage)? else {
        return Ok(None);
    };
    let idx_i: i64 = first.get(0).map_err(storage)?;
    let checkpoint_log_index = u64::try_from(idx_i)
        .map_err(|_| RuntimeError::State("negative checkpoint_log_index in snapshot".into()))?;
    let row = StoredSnapshotRow {
        checkpoint_log_index,
        head_record_hash: first.get(1).map_err(storage)?,
        policy_digest: first.get(2).map_err(storage)?,
        snapshot_bytes: first.get(3).map_err(storage)?,
        snapshot_sha512: first.get(4).map_err(storage)?,
        signer_kid: first.get(5).map_err(storage)?,
        signature: first.get(6).map_err(storage)?,
    };
    if rows.next().map_err(storage)?.is_some() {
        return Err(RuntimeError::State(
            "corrupt checkpoint_snapshots table: multiple snapshot rows present".into(),
        ));
    }
    Ok(Some(row))
}

struct CheckedMeta {
    epoch: u64,
    clock_hwm: u64,
}

fn load_meta_checked(
    conn: &Connection,
    deployment: &Deployment,
    history: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<CheckedMeta, RuntimeError> {
    let (dep, epoch, clock_hwm, provisioned): (Vec<u8>, i64, i64, i64) = conn
        .query_row(
            "SELECT deployment, current_epoch, clock_hwm, provisioned FROM meta WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(storage)?;
    if provisioned != 1 || dep != deployment.to_bytes() {
        return Err(RuntimeError::State(
            "meta.deployment disagrees with expected deployment".into(),
        ));
    }
    let Some((&latest, _)) = history.last_key_value() else {
        return Err(RuntimeError::State("store has no policy epochs".into()));
    };
    if epoch as u64 != latest {
        return Err(RuntimeError::State(
            "meta.current_epoch disagrees with latest epoch in epochs table".into(),
        ));
    }
    Ok(CheckedMeta {
        epoch: latest,
        clock_hwm: clock_hwm as u64,
    })
}

fn load_checkpoint_record(
    conn: &Connection,
    checkpoint_log_index: u64,
    expected_hash: &[u8; 64],
) -> Result<Vec<u8>, RuntimeError> {
    let row: Option<(i64, Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT domain, record_bytes, record_hash FROM log WHERE log_index = ?1",
            params![checkpoint_log_index as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(storage)?;
    let (domain, raw, cached_hash) = row.ok_or_else(|| {
        RuntimeError::State("checkpoint snapshot references missing log record".into())
    })?;
    if domain != RecordDomain::Checkpoint as u8 as i64
        || cached_hash.as_slice() != expected_hash.as_slice()
    {
        return Err(RuntimeError::State(
            "checkpoint snapshot disagrees with log record domain or hash".into(),
        ));
    }
    Ok(raw)
}

fn resolve_checkpoint_epoch<'a>(
    checkpoint_raw: &[u8],
    snapshot_policy_digest: &[u8; 64],
    history: &'a BTreeMap<u64, ValidatedEpoch>,
) -> Result<(&'a ValidatedEpoch, u64), RuntimeError> {
    let (_, body, _) = ParsedRecord::peek_header(checkpoint_raw)?;
    let common = ParsedRecord::peek_common(&body)?;
    if &common.policy_digest != snapshot_policy_digest {
        return Err(RuntimeError::State(
            "checkpoint record policy_digest disagrees with snapshot".into(),
        ));
    }
    let epoch = history
        .values()
        .find(|ep| ep.policy_digest().as_bytes() == snapshot_policy_digest)
        .ok_or_else(|| {
            RuntimeError::State("checkpoint snapshot references unknown policy epoch".into())
        })?;
    Ok((epoch, common.recorded_at))
}

type TailCacheRow = (i64, [u8; 64]);
type LoadedTail = (Vec<Vec<u8>>, Vec<TailCacheRow>);
type EvidencePair = (Vec<u8>, Vec<u8>);
type TailActionMap = BTreeMap<(Vec<u8>, ObjectId), EvidencePair>;
type TailOrderMap = BTreeMap<([u8; 32], ObjectId), EvidencePair>;
type UnresolvedAttemptRow = ([u8; 16], Option<String>, Option<i64>, Vec<u8>, Vec<u8>);

fn load_tail_records(
    conn: &Connection,
    checkpoint_log_index: u64,
) -> Result<LoadedTail, RuntimeError> {
    let mut stmt = conn
        .prepare(
            "SELECT log_index, domain, record_bytes, record_hash FROM log \
             WHERE log_index > ?1 ORDER BY log_index ASC",
        )
        .map_err(storage)?;
    let mut rows = stmt
        .query(params![checkpoint_log_index as i64])
        .map_err(storage)?;
    let mut records = Vec::new();
    let mut cache = Vec::new();
    let mut expected_idx = checkpoint_log_index
        .checked_add(1)
        .ok_or_else(|| RuntimeError::State("log index overflow".into()))?;
    while let Some(row) = rows.next().map_err(storage)? {
        let idx = row.get::<_, i64>(0).map_err(storage)?;
        if idx != expected_idx as i64 {
            return Err(RuntimeError::State(
                "tail log indices after checkpoint are not contiguous".into(),
            ));
        }
        records.push(row.get(2).map_err(storage)?);
        cache.push((row.get(1).map_err(storage)?, row.get(3).map_err(storage)?));
        expected_idx = expected_idx
            .checked_add(1)
            .ok_or_else(|| RuntimeError::State("log index overflow".into()))?;
    }
    Ok((records, cache))
}

fn verify_tail_cached_columns(
    tail_records: &[Vec<u8>],
    tail_cache: &[(i64, [u8; 64])],
    history: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<(), RuntimeError> {
    let policies: BTreeMap<_, _> = history
        .values()
        .map(|ep| (*ep.policy_digest().as_bytes(), ep))
        .collect();
    for (raw, (cached_domain, cached_hash)) in tail_records.iter().zip(tail_cache) {
        let (domain, body, _) = ParsedRecord::peek_header(raw)?;
        let common = ParsedRecord::peek_common(&body)?;
        if *cached_domain != domain as u8 as i64 {
            return Err(RuntimeError::State(format!(
                "cached tail log.domain disagrees at index {}",
                common.log_index
            )));
        }
        let epoch = policies.get(&common.policy_digest).ok_or_else(|| {
            RuntimeError::State("tail record references unknown policy digest".into())
        })?;
        let signer = epoch.lookup_key(
            &common.signer_kid,
            TrustRole::ReceiptSigner,
            common.recorded_at,
        )?;
        let digest = capgate_crypto::compute_record_hash(signer.key.suite, raw)?;
        if digest.as_bytes() != cached_hash {
            return Err(RuntimeError::State(format!(
                "cached tail log.record_hash disagrees at index {}",
                common.log_index
            )));
        }
    }
    Ok(())
}

fn seed_temp_tables_from_snapshot(
    conn: &Connection,
    deployment: &Deployment,
    snapshot: &CheckpointStateSnapshot,
    tail_records: &[Vec<u8>],
) -> Result<(), RuntimeError> {
    attempts::set_snapshot_anchor(conn, snapshot.checkpoint_log_index())?;
    for attempt in snapshot.active_attempts() {
        attempts::record_authorized_at(conn, attempt.auth_receipt_id(), attempt.authorized_at())?;
        if let SnapshotAttemptPhase::Unresolved { outcome, .. } = attempt.phase() {
            attempts::record_outcome(conn, attempt.auth_receipt_id(), *outcome)?;
        }
    }
    for raw in tail_records {
        let (domain, body, _) = ParsedRecord::peek_header(raw)?;
        match domain {
            RecordDomain::Auth => {
                let auth = AuthRecordBody::decode_exact(&body)?;
                attempts::record_action_allow_authorized_at(conn, &auth)?;
            }
            RecordDomain::Exec => {
                let exec = ExecRecordBody::decode_exact(&body)?;
                attempts::record_outcome(conn, exec.auth_receipt_id, exec.outcome)?;
            }
            RecordDomain::Reconcile => {
                let rec = ReconcileRecordBody::decode_exact(&body)?;
                attempts::record_reconciled(conn, rec.auth_receipt_id(), rec.resolved_outcome())?;
            }
            RecordDomain::Dispatch | RecordDomain::Checkpoint | RecordDomain::Observations => {}
        }
    }
    ownership::init_from_snapshot(conn, snapshot.component_owners(), tail_records)?;
    quotas::init_from_snapshot(conn, deployment, snapshot, tail_records)
}

#[derive(Clone, PartialEq, Eq)]
enum TailAttemptState {
    Pending {
        submission: Vec<u8>,
        call: Vec<u8>,
    },
    Claimed {
        attempt: ObjectId,
        executor: CanonicalName,
        started_at: u64,
        submission: Vec<u8>,
        call: Vec<u8>,
    },
    Terminal {
        attempt: ObjectId,
        executor: Option<CanonicalName>,
        started_at: Option<u64>,
        submission: Vec<u8>,
        call: Vec<u8>,
    },
}

struct TailDelta {
    roots: BTreeMap<Vec<u8>, Vec<u8>>,
    streams: BTreeMap<Vec<u8>, u64>,
    tombstones: BTreeSet<Vec<u8>>,
    obs_sessions: BTreeMap<Vec<u8>, SnapshotObservationState>,
    unclosed_completed_sessions: u64,
    tail_actions: TailActionMap,
    tail_obs_actions: BTreeMap<u64, (Vec<u8>, Vec<u8>)>,
    tail_orders: TailOrderMap,
    active_and_tail_attempts: BTreeMap<ObjectId, TailAttemptState>,
    touched_attempts: BTreeSet<ObjectId>,
}

fn reconcile_durable_state(
    conn: &Connection,
    deployment: &Deployment,
    snapshot: &CheckpointStateSnapshot,
    tail_records: &[Vec<u8>],
) -> Result<(), RuntimeError> {
    let mut delta = TailDelta {
        roots: snapshot.root_bindings().clone(),
        streams: snapshot.leaf_streams().clone(),
        tombstones: snapshot.tombstones().clone(),
        obs_sessions: snapshot.observation_sessions().clone(),
        unclosed_completed_sessions: snapshot.unclosed_completed_sessions(),
        tail_actions: BTreeMap::new(),
        tail_obs_actions: BTreeMap::new(),
        tail_orders: BTreeMap::new(),
        active_and_tail_attempts: seed_delta_attempts(snapshot),
        touched_attempts: BTreeSet::new(),
    };
    apply_tail_records_to_delta(deployment, tail_records, &mut delta)?;
    check_durable_lineages(conn, &delta)?;
    check_tail_submissions(conn, deployment, &delta)?;
    check_tail_obs_actions(conn, snapshot.checkpoint_log_index(), &delta)?;
    check_attempts_and_incomplete_index(conn, &delta)
}

fn seed_delta_attempts(snapshot: &CheckpointStateSnapshot) -> BTreeMap<ObjectId, TailAttemptState> {
    let mut out = BTreeMap::new();
    for a in snapshot.active_attempts() {
        let state = match a.phase() {
            SnapshotAttemptPhase::Pending => TailAttemptState::Pending {
                submission: a.submission_bytes().to_vec(),
                call: a.call_bytes().to_vec(),
            },
            SnapshotAttemptPhase::Claimed {
                executor,
                started_at,
            } => TailAttemptState::Claimed {
                attempt: a.attempt_id(),
                executor: executor.clone(),
                started_at: *started_at,
                submission: a.submission_bytes().to_vec(),
                call: a.call_bytes().to_vec(),
            },
            SnapshotAttemptPhase::Unresolved {
                executor,
                started_at,
                ..
            } => TailAttemptState::Terminal {
                attempt: a.attempt_id(),
                executor: Some(executor.clone()),
                started_at: Some(*started_at),
                submission: a.submission_bytes().to_vec(),
                call: a.call_bytes().to_vec(),
            },
        };
        out.insert(a.auth_receipt_id(), state);
    }
    out
}

fn apply_tail_records_to_delta(
    deployment: &Deployment,
    tail_records: &[Vec<u8>],
    delta: &mut TailDelta,
) -> Result<(), RuntimeError> {
    for raw in tail_records {
        let (domain, body, _) = ParsedRecord::peek_header(raw)?;
        match domain {
            RecordDomain::Auth => {
                apply_tail_auth(deployment, raw, AuthRecordBody::decode_exact(&body)?, delta)?;
            }
            RecordDomain::Dispatch => {
                apply_tail_dispatch(DispatchRecordBody::decode_exact(&body)?, delta)?;
            }
            RecordDomain::Exec => {
                apply_tail_exec(&ExecRecordBody::decode_exact(&body)?, delta)?;
            }
            RecordDomain::Reconcile => {
                let rec = ReconcileRecordBody::decode_exact(&body)?;
                delta.touched_attempts.insert(rec.auth_receipt_id());
            }
            RecordDomain::Checkpoint => {}
            RecordDomain::Observations => {
                apply_tail_observations(
                    deployment,
                    &capgate_protocol::ObservationsRecordBody::decode_exact(&body)?,
                    delta,
                )?;
            }
        }
    }
    Ok(())
}

fn apply_tail_observations(
    deployment: &Deployment,
    obs: &capgate_protocol::ObservationsRecordBody,
    delta: &mut TailDelta,
) -> Result<(), RuntimeError> {
    let chain = capgate_protocol::DelegationChain::decode_exact(obs.chain_bytes())?;
    let root = &chain.hops()[0];
    let batch = obs.batch();
    let root_key =
        crate::root_binding_key(deployment, &root.body().parent_kid, root.body().chain_id);
    delta
        .roots
        .entry(root_key)
        .or_insert_with(|| root.raw_signed().to_vec());
    let stream = stream_db_key(&StreamKey {
        deployment_bytes: deployment.to_bytes(),
        root_kid: root.body().parent_kid,
        chain_id: root.body().chain_id,
        terminal_hop_digest: capgate_crypto::terminal_hop_digest(&chain),
        leaf_kid: *batch.leaf_kid(),
    });
    if batch.count() > 0 {
        let mut packed = Vec::with_capacity(batch.request_digests().len() * 16);
        for req_digest in batch.request_digests() {
            packed.extend_from_slice(&req_digest[..16]);
        }
        delta
            .tail_obs_actions
            .insert(obs.common().log_index, (stream.clone(), packed));
        let final_seq = batch.first_seq() + (batch.count() as u64 - 1);
        delta.streams.insert(stream.clone(), final_seq);
    }
    if batch.is_opened() || batch.is_closed() {
        let next_state = if batch.is_opened() && batch.is_closed() {
            SnapshotObservationState::CleanlyClosed
        } else if batch.is_opened() {
            SnapshotObservationState::Open
        } else if batch.is_recovered() {
            delta.unclosed_completed_sessions = delta.unclosed_completed_sessions.saturating_add(1);
            SnapshotObservationState::UncleanlyClosed
        } else {
            SnapshotObservationState::CleanlyClosed
        };
        delta.obs_sessions.insert(stream, next_state);
    }
    Ok(())
}

fn apply_tail_auth(
    deployment: &Deployment,
    raw: &[u8],
    auth: AuthRecordBody,
    delta: &mut TailDelta,
) -> Result<(), RuntimeError> {
    let (_, payload) = decode_envelope(&auth.decision)?;
    let decision = DecisionFrameV1::decode_exact(payload)?;
    match auth.request_kind {
        RequestKind::Action => apply_tail_action_auth(deployment, raw, auth, &decision, delta),
        RequestKind::Revoke => apply_tail_revoke_auth(deployment, raw, auth, &decision, delta),
    }
}

fn apply_tail_action_auth(
    deployment: &Deployment,
    raw: &[u8],
    auth: AuthRecordBody,
    decision: &DecisionFrameV1,
    delta: &mut TailDelta,
) -> Result<(), RuntimeError> {
    let sub = ActionSubmission::decode_exact(&auth.evidence)?;
    let root = &sub.chain().hops()[0];
    let action = sub.action();
    let rk = crate::root_binding_key(deployment, &root.body().parent_kid, action.chain_id());
    delta
        .roots
        .entry(rk)
        .or_insert_with(|| root.raw_signed().to_vec());
    let sk = stream_db_key(&StreamKey {
        deployment_bytes: deployment.to_bytes(),
        root_kid: root.body().parent_kid,
        chain_id: action.chain_id(),
        terminal_hop_digest: capgate_crypto::terminal_hop_digest(sub.chain()),
        leaf_kid: *action.leaf_kid(),
    });
    if decision.decision == DecisionKind::Allow {
        delta.streams.insert(sk.clone(), decision.next_seq);
        delta.active_and_tail_attempts.insert(
            auth.receipt_id,
            TailAttemptState::Pending {
                submission: auth.evidence.clone(),
                call: action.call_bytes().to_vec(),
            },
        );
        delta.touched_attempts.insert(auth.receipt_id);
    }
    delta
        .tail_actions
        .insert((sk, action.action_id()), (auth.evidence, raw.to_vec()));
    Ok(())
}

fn apply_tail_revoke_auth(
    deployment: &Deployment,
    raw: &[u8],
    auth: AuthRecordBody,
    decision: &DecisionFrameV1,
    delta: &mut TailDelta,
) -> Result<(), RuntimeError> {
    let sub = RevokeSubmission::decode_exact(&auth.evidence)?;
    let root = &sub.target_chain().hops()[0];
    let order = sub.order();
    let rk = crate::root_binding_key(deployment, &root.body().parent_kid, order.chain_id);
    delta
        .roots
        .entry(rk)
        .or_insert_with(|| root.raw_signed().to_vec());
    delta.tail_orders.insert(
        (order.issuer_kid, order.order_id),
        (auth.evidence.clone(), raw.to_vec()),
    );
    if decision.decision == DecisionKind::RevokedAck {
        let target = sub
            .target_chain()
            .hops()
            .get(order.index as usize)
            .ok_or_else(|| RuntimeError::State("revocation target out of bounds in tail".into()))?;
        delta.tombstones.insert(tombstone_db_key(&TombstoneKey {
            deployment_bytes: deployment.to_bytes(),
            root_kid: root.body().parent_kid,
            chain_id: order.chain_id,
            parent_kid: target.body().parent_kid,
            previous: target.body().previous,
            revocation_id: target.body().revocation_id,
        }));
    }
    Ok(())
}

fn apply_tail_dispatch(d: DispatchRecordBody, delta: &mut TailDelta) -> Result<(), RuntimeError> {
    let prev = delta
        .active_and_tail_attempts
        .remove(&d.auth_receipt_id)
        .ok_or_else(|| RuntimeError::State("tail dispatch references unknown attempt".into()))?;
    let TailAttemptState::Pending { submission, call } = prev else {
        return Err(RuntimeError::State(
            "tail dispatch transitions non-pending attempt".into(),
        ));
    };
    delta.active_and_tail_attempts.insert(
        d.auth_receipt_id,
        TailAttemptState::Claimed {
            attempt: d.attempt_id,
            executor: d.executor_id,
            started_at: d.common.recorded_at,
            submission,
            call,
        },
    );
    delta.touched_attempts.insert(d.auth_receipt_id);
    Ok(())
}

fn apply_tail_exec(exec: &ExecRecordBody, delta: &mut TailDelta) -> Result<(), RuntimeError> {
    let prev = delta
        .active_and_tail_attempts
        .remove(&exec.auth_receipt_id)
        .ok_or_else(|| RuntimeError::State("tail exec references unknown attempt".into()))?;
    let next = match (prev, exec.outcome) {
        (TailAttemptState::Pending { submission, call }, ExecOutcome::NotExecuted) => {
            TailAttemptState::Terminal {
                attempt: exec.attempt_id,
                executor: None,
                started_at: None,
                submission,
                call,
            }
        }
        (
            TailAttemptState::Claimed {
                attempt,
                executor,
                started_at,
                submission,
                call,
            },
            outcome,
        ) if outcome != ExecOutcome::NotExecuted => TailAttemptState::Terminal {
            attempt,
            executor: Some(executor),
            started_at: Some(started_at),
            submission,
            call,
        },
        _ => {
            return Err(RuntimeError::State(
                "tail exec transition disagrees with attempt state".into(),
            ));
        }
    };
    delta
        .active_and_tail_attempts
        .insert(exec.auth_receipt_id, next);
    delta.touched_attempts.insert(exec.auth_receipt_id);
    Ok(())
}

fn check_durable_lineages(conn: &Connection, delta: &TailDelta) -> Result<(), RuntimeError> {
    let actual_roots = read_bytes_map(
        conn,
        "SELECT root_key, hop0_bytes FROM root_bindings WHERE root_key >= X'' ORDER BY root_key",
    )?;
    if actual_roots != delta.roots {
        return Err(RuntimeError::State(
            "root_bindings disagrees with verified checkpoint snapshot + tail".into(),
        ));
    }
    let actual_streams = read_u64_map(
        conn,
        "SELECT stream_key, seq FROM streams WHERE stream_key >= X'' ORDER BY stream_key",
    )?;
    if actual_streams != delta.streams {
        return Err(RuntimeError::State(
            "streams disagrees with verified checkpoint snapshot + tail".into(),
        ));
    }
    let actual_tombstones = read_bytes_set(
        conn,
        "SELECT tombstone_key FROM tombstones WHERE tombstone_key >= X'' ORDER BY tombstone_key",
    )?;
    if actual_tombstones != delta.tombstones {
        return Err(RuntimeError::State(
            "tombstones disagrees with verified checkpoint snapshot + tail".into(),
        ));
    }
    let (actual_obs, actual_unclean) = read_observation_sessions(conn)?;
    if actual_obs != delta.obs_sessions || actual_unclean != delta.unclosed_completed_sessions {
        return Err(RuntimeError::State(
            "observation_sessions disagrees with verified checkpoint snapshot + tail".into(),
        ));
    }
    Ok(())
}

fn read_observation_sessions(
    conn: &Connection,
) -> Result<(BTreeMap<Vec<u8>, SnapshotObservationState>, u64), RuntimeError> {
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'observation_sessions')",
            [],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if !exists {
        return Ok((BTreeMap::new(), 0));
    }
    let mut stmt = conn
        .prepare(
            "SELECT stream_key, state, unclean_closes FROM observation_sessions \
             WHERE stream_key >= X'' ORDER BY stream_key",
        )
        .map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    let mut map = BTreeMap::new();
    let mut total_unclean = 0u64;
    while let Some(row) = rows.next().map_err(storage)? {
        let sk: Vec<u8> = row.get(0).map_err(storage)?;
        let st_raw: i64 = row.get(1).map_err(storage)?;
        let unclean_raw: i64 = row.get(2).map_err(storage)?;
        let st = u8::try_from(st_raw)
            .ok()
            .and_then(SnapshotObservationState::from_u8)
            .ok_or_else(|| {
                RuntimeError::State("invalid state in observation_sessions table".into())
            })?;
        let unclean = u64::try_from(unclean_raw).map_err(|_| {
            RuntimeError::State("negative unclean_closes in observation_sessions table".into())
        })?;
        total_unclean = total_unclean.saturating_add(unclean);
        map.insert(sk, st);
    }
    Ok((map, total_unclean))
}

fn check_tail_obs_actions(
    conn: &Connection,
    checkpoint_log_index: u64,
    delta: &TailDelta,
) -> Result<(), RuntimeError> {
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'observation_action_ids')",
            [],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if !exists {
        if delta.tail_obs_actions.is_empty() {
            return Ok(());
        }
        return Err(RuntimeError::State(
            "tail observation_action_ids table missing".into(),
        ));
    }
    let mut stmt = conn
        .prepare(
            "SELECT log_index, stream_key, action_ids FROM observation_action_ids \
             WHERE log_index > ?1 ORDER BY log_index ASC",
        )
        .map_err(storage)?;
    let mut rows = stmt
        .query(params![checkpoint_log_index as i64])
        .map_err(storage)?;
    let mut expected = delta.tail_obs_actions.iter();
    while let Some(row) = rows.next().map_err(storage)? {
        let idx = u64::try_from(row.get::<_, i64>(0).map_err(storage)?).map_err(|_| {
            RuntimeError::State("invalid log_index in tail observation_action_ids".into())
        })?;
        let actual_stream: Vec<u8> = row.get(1).map_err(storage)?;
        let actual_ids: Vec<u8> = row.get(2).map_err(storage)?;
        let Some((&exp_idx, (exp_stream, exp_ids))) = expected.next() else {
            return Err(RuntimeError::State(
                "unexpected tail observation_action_ids row missing from signed log".into(),
            ));
        };
        if idx != exp_idx || &actual_stream != exp_stream || &actual_ids != exp_ids {
            return Err(RuntimeError::State(
                "tail observation_action_ids bytes disagree with signed log".into(),
            ));
        }
    }
    if expected.next().is_some() {
        return Err(RuntimeError::State(
            "tail observation_action_ids row missing".into(),
        ));
    }
    Ok(())
}

fn check_tail_submissions(
    conn: &Connection,
    deployment: &Deployment,
    delta: &TailDelta,
) -> Result<(), RuntimeError> {
    for ((sk, aid), (sub, rec)) in &delta.tail_actions {
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT submission_bytes, auth_record FROM action_ids WHERE stream_key = ?1 AND action_id = ?2",
                params![sk, aid.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(storage)?;
        let Some((actual_sub, actual_rec)) = row else {
            return Err(RuntimeError::State("tail action_ids row missing".into()));
        };
        if &actual_sub != sub || &actual_rec != rec {
            return Err(RuntimeError::State(
                "tail action_ids bytes disagree with signed log".into(),
            ));
        }
    }
    let dep_bytes = deployment.to_bytes();
    for ((issuer, oid), (sub, rec)) in &delta.tail_orders {
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT submission_bytes, auth_record FROM order_ids WHERE deployment = ?1 AND issuer_kid = ?2 AND order_id = ?3",
                params![dep_bytes.as_slice(), issuer.as_slice(), oid.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(storage)?;
        let Some((actual_sub, actual_rec)) = row else {
            return Err(RuntimeError::State("tail order_ids row missing".into()));
        };
        if &actual_sub != sub || &actual_rec != rec {
            return Err(RuntimeError::State(
                "tail order_ids bytes disagree with signed log".into(),
            ));
        }
    }
    Ok(())
}

fn check_attempts_and_incomplete_index(
    conn: &Connection,
    delta: &TailDelta,
) -> Result<(), RuntimeError> {
    attempts::ensure_index_present(conn)?;
    for &rid in &delta.touched_attempts {
        if let Some(expected) = delta.active_and_tail_attempts.get(&rid) {
            verify_single_attempt_row(conn, rid, expected)?;
        }
    }
    let expected_incomplete: BTreeSet<ObjectId> = delta
        .active_and_tail_attempts
        .iter()
        .filter_map(|(&rid, st)| {
            matches!(
                st,
                TailAttemptState::Pending { .. } | TailAttemptState::Claimed { .. }
            )
            .then_some(rid)
        })
        .collect();
    let mut actual_incomplete = BTreeSet::new();
    let mut stmt = conn
        .prepare(
            "SELECT auth_receipt_id FROM attempts INDEXED BY capgate_incomplete_attempts \
             WHERE status IN ('PENDING','CLAIMED') ORDER BY auth_receipt_id",
        )
        .map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let rid = ObjectId::from_bytes(row.get(0).map_err(storage)?)?;
        actual_incomplete.insert(rid);
        if let Some(expected) = delta.active_and_tail_attempts.get(&rid) {
            verify_single_attempt_row(conn, rid, expected)?;
        }
    }
    if actual_incomplete != expected_incomplete {
        return Err(RuntimeError::State(
            "incomplete attempts index disagrees with verified checkpoint snapshot + tail".into(),
        ));
    }
    Ok(())
}

type ExpectedAttemptCols<'a> = (
    &'static str,
    Option<ObjectId>,
    Option<&'a str>,
    Option<u64>,
    &'a [u8],
    &'a [u8],
);

fn expected_attempt_columns(expected: &TailAttemptState) -> ExpectedAttemptCols<'_> {
    match expected {
        TailAttemptState::Pending { submission, call } => {
            ("PENDING", None, None, None, submission, call)
        }
        TailAttemptState::Claimed {
            attempt,
            executor,
            started_at,
            submission,
            call,
        } => (
            "CLAIMED",
            Some(*attempt),
            Some(executor.as_str()),
            Some(*started_at),
            submission,
            call,
        ),
        TailAttemptState::Terminal {
            attempt,
            executor,
            started_at,
            submission,
            call,
        } => (
            "TERMINAL",
            Some(*attempt),
            executor.as_ref().map(CanonicalName::as_str),
            *started_at,
            submission,
            call,
        ),
    }
}

fn verify_single_attempt_row(
    conn: &Connection,
    rid: ObjectId,
    expected: &TailAttemptState,
) -> Result<(), RuntimeError> {
    let mut stmt = conn
        .prepare(
            "SELECT attempt_id, status, submission_bytes, call_bytes, executor_id, started_at \
             FROM attempts WHERE auth_receipt_id = ?1",
        )
        .map_err(storage)?;
    let mut rows = stmt.query([rid.as_bytes().as_slice()]).map_err(storage)?;
    let row = rows
        .next()
        .map_err(storage)?
        .ok_or_else(|| RuntimeError::State("expected attempts row missing".into()))?;
    let actual_id = ObjectId::from_bytes(row.get("attempt_id").map_err(storage)?)?;
    let actual_exec: Option<String> = row.get("executor_id").map_err(storage)?;
    let actual_start: Option<i64> = row.get("started_at").map_err(storage)?;
    let (exp_status, exp_id, exp_exec, exp_start, exp_sub, exp_call) =
        expected_attempt_columns(expected);
    if exp_id.is_some_and(|e| e != actual_id)
        || row.get_ref("status").map_err(storage)? != ValueRef::Text(exp_status.as_bytes())
        || row.get_ref("submission_bytes").map_err(storage)? != ValueRef::Blob(exp_sub)
        || row.get_ref("call_bytes").map_err(storage)? != ValueRef::Blob(exp_call)
        || actual_exec.as_deref() != exp_exec
        || actual_start.map(|v| v as u64) != exp_start
    {
        return Err(RuntimeError::State(
            "attempts row disagrees with verified checkpoint snapshot + tail".into(),
        ));
    }
    Ok(())
}

fn collect_active_attempts(
    tx: &rusqlite::Transaction<'_>,
) -> Result<Vec<SnapshotAttempt>, RuntimeError> {
    let mut out = Vec::new();
    let mut stmt = tx
        .prepare(
            "SELECT auth_receipt_id, attempt_id, status, executor_id, started_at, submission_bytes, call_bytes \
             FROM attempts INDEXED BY capgate_incomplete_attempts \
             WHERE status IN ('PENDING','CLAIMED') ORDER BY auth_receipt_id",
        )
        .map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let rid = ObjectId::from_bytes(row.get(0).map_err(storage)?)?;
        let aid = ObjectId::from_bytes(row.get(1).map_err(storage)?)?;
        let status: String = row.get(2).map_err(storage)?;
        let exec_raw: Option<String> = row.get(3).map_err(storage)?;
        let start_raw: Option<i64> = row.get(4).map_err(storage)?;
        let sub: Vec<u8> = row.get(5).map_err(storage)?;
        let call: Vec<u8> = row.get(6).map_err(storage)?;
        let phase = match (status.as_str(), exec_raw, start_raw) {
            ("PENDING", None, None) => SnapshotAttemptPhase::Pending,
            ("CLAIMED", Some(e), Some(s)) => SnapshotAttemptPhase::Claimed {
                executor: CanonicalName::parse(&e)?,
                started_at: u64::try_from(s)
                    .map_err(|_| RuntimeError::Attempt(crate::AttemptError::NegativeStart))?,
            },
            _ => return Err(RuntimeError::Attempt(crate::AttemptError::InvalidShape)),
        };
        let authorized_at = attempts::lookup_authorized_at(tx, rid)?;
        let reserved_cost = quotas::reserved_for_receipt(tx, rid)?;
        out.push(SnapshotAttempt::new(SnapshotAttemptFields {
            auth_receipt_id: rid,
            attempt_id: aid,
            authorized_at,
            phase,
            reserved_cost,
            submission_bytes: sub,
            call_bytes: call,
        })?);
    }
    collect_unresolved_attempts(tx, &mut out)?;
    Ok(out)
}

fn collect_unresolved_attempts(
    tx: &rusqlite::Transaction<'_>,
    out: &mut Vec<SnapshotAttempt>,
) -> Result<(), RuntimeError> {
    let mut u_stmt = tx
        .prepare(
            "SELECT receipt FROM temp.unresolved_attempts WHERE receipt >= X'' ORDER BY receipt",
        )
        .map_err(storage)?;
    let mut u_rows = u_stmt.query([]).map_err(storage)?;
    while let Some(u_row) = u_rows.next().map_err(storage)? {
        let rid = ObjectId::from_bytes(u_row.get(0).map_err(storage)?)?;
        let (aid_raw, exec_raw, start_raw, sub, call): UnresolvedAttemptRow = tx
            .query_row(
                "SELECT attempt_id, executor_id, started_at, submission_bytes, call_bytes \
                 FROM attempts WHERE auth_receipt_id = ?1",
                [rid.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(storage)?;
        let raw_out: u8 = tx
            .query_row(
                "SELECT outcome FROM temp.receipt_outcomes WHERE receipt = ?1",
                [rid.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .map_err(storage)?;
        let outcome = ExecOutcome::from_u8(raw_out)
            .ok_or(RuntimeError::Attempt(crate::AttemptError::InvalidOutcome))?;
        let (Some(exec_s), Some(start_i)) = (exec_raw, start_raw) else {
            return Err(RuntimeError::Attempt(crate::AttemptError::InvalidShape));
        };
        let phase = SnapshotAttemptPhase::Unresolved {
            executor: CanonicalName::parse(&exec_s)?,
            started_at: u64::try_from(start_i)
                .map_err(|_| RuntimeError::Attempt(crate::AttemptError::NegativeStart))?,
            outcome,
        };
        let authorized_at = attempts::lookup_authorized_at(tx, rid)?;
        let reserved_cost = quotas::reserved_for_receipt(tx, rid)?;
        out.push(SnapshotAttempt::new(SnapshotAttemptFields {
            auth_receipt_id: rid,
            attempt_id: ObjectId::from_bytes(aid_raw)?,
            authorized_at,
            phase,
            reserved_cost,
            submission_bytes: sub,
            call_bytes: call,
        })?);
    }
    Ok(())
}

fn read_bytes_map(
    conn: &Connection,
    sql: &str,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, RuntimeError> {
    let mut stmt = conn.prepare(sql).map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    let mut out = BTreeMap::new();
    while let Some(row) = rows.next().map_err(storage)? {
        out.insert(row.get(0).map_err(storage)?, row.get(1).map_err(storage)?);
    }
    Ok(out)
}

fn read_u64_map(conn: &Connection, sql: &str) -> Result<BTreeMap<Vec<u8>, u64>, RuntimeError> {
    let mut stmt = conn.prepare(sql).map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    let mut out = BTreeMap::new();
    while let Some(row) = rows.next().map_err(storage)? {
        let v: i64 = row.get(1).map_err(storage)?;
        out.insert(row.get(0).map_err(storage)?, v as u64);
    }
    Ok(out)
}

fn read_bytes_set(conn: &Connection, sql: &str) -> Result<BTreeSet<Vec<u8>>, RuntimeError> {
    let mut stmt = conn.prepare(sql).map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    let mut out = BTreeSet::new();
    while let Some(row) = rows.next().map_err(storage)? {
        out.insert(row.get(0).map_err(storage)?);
    }
    Ok(out)
}
