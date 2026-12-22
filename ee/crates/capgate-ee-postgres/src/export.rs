//! Cryptographic genesis replay verification, projection table reconciliation, and canonical open
//! evidence export (`audit.jsonl`, `sidecar.bin`) for `PostgresStateBackend` (`EE Spec 0001 §4.3`).

use crate::schema::{
    decode_fixed, decode_metered_entries, decode_pair_le, decode_u64_le, from_pg_i64, pg_err,
    stream_db_key, tombstone_db_key,
};
use capgate_crypto::{
    AuditVerificationReport, CryptoError, EpochInterval, StreamKey, TombstoneKey, ValidatedEpoch,
    VerifyOptions, expand_key_kids, terminal_hop_digest, verify_log_from_genesis,
};
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, CanonicalName, DecisionFrameV1, DecisionKind, Deployment,
    ExecOutcome, MAX_QUOTA_SLOTS, ObjectId, ParsedRecord, PolicyRecord, RecordDomain, RequestKind,
    RevokeSubmission, TrustBundle, Writer, decode_envelope, to_hex,
};
use capgate_runtime::{QuotaPoolCounts, RuntimeError, random_object_id};
use postgres::{Client, GenericClient, IsolationLevel, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

pub(crate) struct VerifiedFleetHistory {
    pub epochs: BTreeMap<u64, ValidatedEpoch>,
    pub records: Vec<Vec<u8>>,
}

struct HeadSnapshot {
    current_epoch: u64,
    clock_hwm: u64,
    expected_index: u64,
    expected_head: [u8; 64],
    non_checkpoint_since_last: u64,
}

pub(crate) fn load_and_verify_from_genesis(
    client: &mut Client,
    deployment: &Deployment,
) -> Result<VerifiedFleetHistory, RuntimeError> {
    let dep_bytes = deployment.to_bytes();
    let dep_slice = dep_bytes.as_slice();
    let mut snap_tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(pg_err)?;

    let head = load_head_snapshot(&mut snap_tx, dep_slice)?;
    let (epochs, intervals) = load_epochs_and_intervals(&mut snap_tx, dep_slice)?;
    if epochs.last_key_value().map(|(&k, _)| k) != Some(head.current_epoch) {
        return Err(RuntimeError::State(
            "postgres deployment_heads.current_epoch disagrees with latest epoch".into(),
        ));
    }
    let cutoffs = verify_pg_historical_trust(&mut snap_tx, dep_slice, &epochs)?;
    let records = load_ordered_records(&mut snap_tx, dep_slice)?;
    if records.len() as u64 != head.expected_index {
        return Err(RuntimeError::State(
            "postgres log count disagrees with deployment_heads.log_index".into(),
        ));
    }
    if records.is_empty() {
        verify_empty_pg_projections(&mut snap_tx, dep_slice, &head)?;
        snap_tx.commit().map_err(pg_err)?;
        return Ok(VerifiedFleetHistory { epochs, records });
    }
    let opts = VerifyOptions {
        effective_intervals: Some(intervals),
        ..Default::default()
    };
    let report = verify_log_from_genesis(&records, deployment, &epochs, &opts)?;
    if report.head_hash != head.expected_head {
        return Err(RuntimeError::State(
            "postgres deployment_heads.head_record_hash disagrees with verified log".into(),
        ));
    }
    verify_pg_projections_match_log(
        &mut snap_tx,
        dep_slice,
        deployment,
        &records,
        &cutoffs,
        &report,
        &head,
    )?;
    snap_tx.commit().map_err(pg_err)?;
    Ok(VerifiedFleetHistory { epochs, records })
}

fn load_head_snapshot(
    tx: &mut Transaction<'_>,
    dep_slice: &[u8],
) -> Result<HeadSnapshot, RuntimeError> {
    let row = tx
        .query_opt(
            "SELECT current_epoch, clock_hwm, log_index, head_record_hash, non_checkpoint_since_last \
             FROM deployment_heads WHERE deployment_bytes = $1",
            &[&dep_slice],
        )
        .map_err(pg_err)?
        .ok_or_else(|| RuntimeError::State("unprovisioned deployment in postgres".into()))?;
    Ok(HeadSnapshot {
        current_epoch: from_pg_i64(row.get(0), "deployment_heads.current_epoch")?,
        clock_hwm: decode_u64_le(row.get(1), "deployment_heads.clock_hwm")?,
        expected_index: from_pg_i64(row.get(2), "deployment_heads.log_index")?,
        expected_head: decode_fixed(row.get(3), "head_record_hash")?,
        non_checkpoint_since_last: from_pg_i64(row.get(4), "non_checkpoint_since_last")?,
    })
}

pub(crate) fn load_epochs_and_intervals<C: GenericClient>(
    client: &mut C,
    dep_slice: &[u8],
) -> Result<(BTreeMap<u64, ValidatedEpoch>, Vec<EpochInterval>), RuntimeError> {
    let rows = client
        .query(
            "SELECT epoch, policy_bytes, trust_bytes, policy_digest, valid_from, valid_until \
             FROM epochs WHERE deployment_bytes = $1 ORDER BY epoch ASC",
            &[&dep_slice],
        )
        .map_err(pg_err)?;
    if rows.is_empty() {
        return Err(RuntimeError::State(
            "no epochs stored for deployment".into(),
        ));
    }
    let mut epochs = BTreeMap::new();
    let mut intervals = Vec::with_capacity(rows.len());
    for row in rows {
        let ep_num = from_pg_i64(row.get(0), "epochs.epoch")?;
        let policy = PolicyRecord::decode_exact(row.get(1))?;
        let trust = TrustBundle::decode_exact(row.get(2))?;
        let validated = ValidatedEpoch::validate(policy, trust)?;
        let stored_digest: [u8; 64] = decode_fixed(row.get(3), "epochs.policy_digest")?;
        if validated.policy().epoch != ep_num
            || validated.policy_digest().as_bytes() != &stored_digest
        {
            return Err(RuntimeError::State("corrupt epoch row in postgres".into()));
        }
        let valid_from = decode_u64_le(row.get(4), "epochs.valid_from")?;
        let valid_until = decode_u64_le(row.get(5), "epochs.valid_until")?;
        intervals.push(EpochInterval {
            epoch: ep_num,
            policy_digest: stored_digest,
            valid_from,
            valid_until,
        });
        epochs.insert(ep_num, validated);
    }
    Ok((epochs, intervals))
}

fn verify_pg_historical_trust(
    tx: &mut Transaction<'_>,
    dep_slice: &[u8],
    epochs: &BTreeMap<u64, ValidatedEpoch>,
) -> Result<BTreeMap<[u8; 32], u64>, RuntimeError> {
    let rows = tx
        .query(
            "SELECT kid, cutoff FROM historical_trust WHERE deployment_bytes = $1",
            &[&dep_slice],
        )
        .map_err(pg_err)?;
    let mut present = BTreeSet::new();
    let mut cutoffs = BTreeMap::new();
    for r in rows {
        let kid: [u8; 32] = decode_fixed(r.get(0), "historical_trust.kid")?;
        let cutoff = decode_u64_le(r.get(1), "historical_trust.cutoff")?;
        present.insert(kid);
        if cutoff != 0 {
            cutoffs.insert(kid, cutoff);
        }
    }
    for ep in epochs.values() {
        for entry in ep.entries() {
            verify_single_trust_entry(entry, &present, &cutoffs)?;
            fold_entry_member_cutoffs(entry, &mut cutoffs);
        }
    }
    Ok(cutoffs)
}

fn fold_entry_member_cutoffs(
    entry: &capgate_protocol::TrustEntry,
    cutoffs: &mut BTreeMap<[u8; 32], u64>,
) {
    let entry_kid = capgate_crypto::key_id(&entry.key);
    let mut earliest = cutoffs.get(&entry_kid).copied();
    for mkid in expand_key_kids(&entry.key) {
        if let Some(&mc) = cutoffs.get(&mkid) {
            earliest = Some(earliest.map_or(mc, |e| e.min(mc)));
        }
    }
    if let Some(cut) = earliest {
        cutoffs.insert(entry_kid, cut);
    }
}

fn verify_single_trust_entry(
    entry: &capgate_protocol::TrustEntry,
    present: &BTreeSet<[u8; 32]>,
    cutoffs: &BTreeMap<[u8; 32], u64>,
) -> Result<(), RuntimeError> {
    for kid in expand_key_kids(&entry.key) {
        if !present.contains(&kid) {
            return Err(RuntimeError::State(
                "missing historical_trust row for epoch trust entry".into(),
            ));
        }
    }
    if entry.revoked_at == 0 {
        return Ok(());
    }
    let Some(&stored_cut) = cutoffs.get(&capgate_crypto::key_id(&entry.key)) else {
        return Err(RuntimeError::State(
            "missing revoked_at cutoff in historical_trust".into(),
        ));
    };
    if stored_cut > entry.revoked_at {
        return Err(RuntimeError::State(
            "historical_trust cutoff weaker than trust bundle".into(),
        ));
    }
    Ok(())
}

fn load_ordered_records(
    tx: &mut Transaction<'_>,
    dep_slice: &[u8],
) -> Result<Vec<Vec<u8>>, RuntimeError> {
    let rows = tx
        .query(
            "SELECT log_index, record_bytes FROM log \
             WHERE deployment_bytes = $1 ORDER BY log_index ASC",
            &[&dep_slice],
        )
        .map_err(pg_err)?;
    let mut records = Vec::with_capacity(rows.len());
    for (idx, row) in rows.into_iter().enumerate() {
        let log_index = from_pg_i64(row.get(0), "log.log_index")?;
        if log_index != (idx as u64) + 1 {
            return Err(RuntimeError::State(
                "non-contiguous log_index in postgres".into(),
            ));
        }
        records.push(row.get(1));
    }
    Ok(records)
}

fn verify_empty_pg_projections(
    tx: &mut Transaction<'_>,
    dep_slice: &[u8],
    head: &HeadSnapshot,
) -> Result<(), RuntimeError> {
    if head.expected_head != [0u8; 64] || head.clock_hwm != 0 || head.non_checkpoint_since_last != 0
    {
        return Err(RuntimeError::State(
            "non-zero deployment_heads metadata on empty postgres log".into(),
        ));
    }
    let row = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM root_bindings WHERE deployment_bytes = $1) \
                 OR EXISTS(SELECT 1 FROM streams WHERE deployment_bytes = $1) \
                 OR EXISTS(SELECT 1 FROM action_ids WHERE deployment_bytes = $1) \
                 OR EXISTS(SELECT 1 FROM order_ids WHERE deployment_bytes = $1) \
                 OR EXISTS(SELECT 1 FROM tombstones WHERE deployment_bytes = $1) \
                 OR EXISTS(SELECT 1 FROM meter_pools WHERE deployment_bytes = $1) \
                 OR EXISTS(SELECT 1 FROM meter_reservations WHERE deployment_bytes = $1) \
                 OR EXISTS(SELECT 1 FROM attempts WHERE deployment_bytes = $1)",
            &[&dep_slice],
        )
        .map_err(pg_err)?;
    if row.get::<_, bool>(0) {
        return Err(RuntimeError::State(
            "projection rows exist in postgres while signed log is empty".into(),
        ));
    }
    Ok(())
}

struct ReconstructedLogState {
    streams: BTreeMap<Vec<u8>, u64>,
    tombstones: BTreeSet<Vec<u8>>,
    max_recorded_at: u64,
    non_cp_tail: u64,
}

fn verify_pg_projections_match_log(
    tx: &mut Transaction<'_>,
    dep_slice: &[u8],
    deployment: &Deployment,
    records: &[Vec<u8>],
    cutoffs: &BTreeMap<[u8; 32], u64>,
    report: &AuditVerificationReport,
    head: &HeadSnapshot,
) -> Result<(), RuntimeError> {
    let expected = reconstruct_log_projections(deployment, records, cutoffs)?;
    if head.clock_hwm < expected.max_recorded_at {
        return Err(RuntimeError::State(
            "postgres clock_hwm is behind signed log recorded_at".into(),
        ));
    }
    if head.non_checkpoint_since_last != expected.non_cp_tail {
        return Err(RuntimeError::State(
            "postgres non_checkpoint_since_last disagrees with signed log".into(),
        ));
    }
    verify_streams_and_tombstones(tx, dep_slice, &expected)?;
    verify_meter_tables(tx, dep_slice, deployment, report)
}

fn reconstruct_log_projections(
    deployment: &Deployment,
    records: &[Vec<u8>],
    cutoffs: &BTreeMap<[u8; 32], u64>,
) -> Result<ReconstructedLogState, RuntimeError> {
    let mut state = ReconstructedLogState {
        streams: BTreeMap::new(),
        tombstones: BTreeSet::new(),
        max_recorded_at: 0,
        non_cp_tail: 0,
    };
    let dep_bytes = deployment.to_bytes();
    for raw in records {
        let (domain, body, _) = ParsedRecord::peek_header(raw)?;
        let common = ParsedRecord::peek_common(&body)?;
        check_cutoff(cutoffs, &common.signer_kid, common.recorded_at)?;
        state.max_recorded_at = state.max_recorded_at.max(common.recorded_at);
        if domain == RecordDomain::Checkpoint {
            state.non_cp_tail = 0;
            continue;
        }
        state.non_cp_tail += 1;
        if domain == RecordDomain::Auth {
            project_auth_record(&mut state, &dep_bytes, &body, cutoffs)?;
        }
    }
    Ok(state)
}

fn project_auth_record(
    state: &mut ReconstructedLogState,
    dep_bytes: &[u8],
    body: &[u8],
    cutoffs: &BTreeMap<[u8; 32], u64>,
) -> Result<(), RuntimeError> {
    let auth = AuthRecordBody::decode_exact(body)?;
    let at = auth.common.recorded_at;
    let (_, dp) = decode_envelope(&auth.decision)?;
    let dec = DecisionFrameV1::decode_exact(dp)?;
    match auth.request_kind {
        RequestKind::Action => {
            let sub = ActionSubmission::decode_exact(&auth.evidence)?;
            check_chain_cutoffs(cutoffs, sub.chain(), at)?;
            if dec.decision == DecisionKind::Allow {
                let root = &sub.chain().hops()[0];
                let sk = stream_db_key(&StreamKey {
                    deployment_bytes: dep_bytes.to_vec(),
                    root_kid: root.body().parent_kid,
                    chain_id: sub.action().chain_id(),
                    terminal_hop_digest: terminal_hop_digest(sub.chain()),
                    leaf_kid: *sub.action().leaf_kid(),
                });
                state.streams.insert(sk, dec.next_seq);
            }
        }
        RequestKind::Revoke => {
            let sub = RevokeSubmission::decode_exact(&auth.evidence)?;
            check_revoke_cutoffs(cutoffs, &sub, at)?;
            if dec.decision == DecisionKind::RevokedAck {
                let root = &sub.target_chain().hops()[0];
                let target = sub
                    .target_chain()
                    .hops()
                    .get(sub.order().index as usize)
                    .ok_or_else(|| RuntimeError::State("invalid revoke index in log".into()))?;
                state.tombstones.insert(tombstone_db_key(&TombstoneKey {
                    deployment_bytes: dep_bytes.to_vec(),
                    root_kid: root.body().parent_kid,
                    chain_id: sub.order().chain_id,
                    parent_kid: target.body().parent_kid,
                    previous: target.body().previous,
                    revocation_id: target.body().revocation_id,
                }));
            }
        }
    }
    Ok(())
}

fn check_chain_cutoffs(
    cutoffs: &BTreeMap<[u8; 32], u64>,
    chain: &capgate_protocol::DelegationChain,
    at: u64,
) -> Result<(), RuntimeError> {
    check_cutoff(cutoffs, &chain.hops()[0].body().parent_kid, at)?;
    for h in chain.hops() {
        for kid in expand_key_kids(&h.body().child) {
            check_cutoff(cutoffs, &kid, at)?;
        }
        for dep in h.dependencies() {
            check_cutoff(cutoffs, dep.root_kid(), at)?;
        }
    }
    Ok(())
}

fn check_revoke_cutoffs(
    cutoffs: &BTreeMap<[u8; 32], u64>,
    sub: &RevokeSubmission,
    at: u64,
) -> Result<(), RuntimeError> {
    let hops = sub.target_chain().hops();
    let root_kid = hops[0].body().parent_kid;
    check_cutoff(cutoffs, &root_kid, at)?;
    check_cutoff(cutoffs, &sub.order().issuer_kid, at)?;
    if sub.order().issuer_kid != root_kid {
        let idx = sub.order().index as usize;
        for h in hops.iter().take(idx) {
            for kid in expand_key_kids(&h.body().child) {
                check_cutoff(cutoffs, &kid, at)?;
            }
            for dep in h.dependencies() {
                check_cutoff(cutoffs, dep.root_kid(), at)?;
            }
        }
    }
    Ok(())
}

fn check_cutoff(
    cutoffs: &BTreeMap<[u8; 32], u64>,
    kid: &[u8; 32],
    at: u64,
) -> Result<(), RuntimeError> {
    if let Some(&cutoff) = cutoffs.get(kid)
        && at >= cutoff
    {
        return Err(RuntimeError::Crypto(CryptoError::KeyRevoked { at: cutoff }));
    }
    Ok(())
}

fn verify_streams_and_tombstones(
    tx: &mut Transaction<'_>,
    dep_slice: &[u8],
    expected: &ReconstructedLogState,
) -> Result<(), RuntimeError> {
    let s_rows = tx
        .query(
            "SELECT stream_key, seq FROM streams WHERE deployment_bytes = $1",
            &[&dep_slice],
        )
        .map_err(pg_err)?;
    let mut db_streams = BTreeMap::new();
    for r in s_rows {
        let sk: Vec<u8> = r.get(0);
        let seq = decode_u64_le(r.get(1), "streams.seq")?;
        db_streams.insert(sk, seq);
    }
    if db_streams != expected.streams {
        return Err(RuntimeError::State(
            "postgres streams projection disagrees with verified log".into(),
        ));
    }
    let t_rows = tx
        .query(
            "SELECT tombstone_key FROM tombstones WHERE deployment_bytes = $1",
            &[&dep_slice],
        )
        .map_err(pg_err)?;
    let db_tombstones: BTreeSet<Vec<u8>> = t_rows.into_iter().map(|r| r.get(0)).collect();
    if db_tombstones != expected.tombstones {
        return Err(RuntimeError::State(
            "postgres tombstones projection disagrees with verified log".into(),
        ));
    }
    Ok(())
}

fn verify_meter_tables(
    tx: &mut Transaction<'_>,
    dep_slice: &[u8],
    _deployment: &Deployment,
    report: &AuditVerificationReport,
) -> Result<(), RuntimeError> {
    let expected_pools = expected_meter_pools_from_report(report);
    let p_rows = tx
        .query(
            "SELECT tombstone_key, settled, reserved, released \
             FROM meter_pools WHERE deployment_bytes = $1",
            &[&dep_slice],
        )
        .map_err(pg_err)?;
    let mut db_pools = BTreeMap::new();
    for r in p_rows {
        let tk: Vec<u8> = r.get(0);
        let counts = QuotaPoolCounts {
            settled: decode_pair_le(r.get(1), "meter_pools.settled")?,
            reserved: decode_pair_le(r.get(2), "meter_pools.reserved")?,
            released: decode_pair_le(r.get(3), "meter_pools.released")?,
        };
        if counts != QuotaPoolCounts::default() {
            db_pools.insert(tk, counts);
        }
    }
    if db_pools != expected_pools {
        return Err(RuntimeError::State(
            "postgres meter_pools projection disagrees with verified log".into(),
        ));
    }
    verify_active_reservations_table(tx, dep_slice, &expected_pools)
}

fn expected_meter_pools_from_report(
    report: &AuditVerificationReport,
) -> BTreeMap<Vec<u8>, QuotaPoolCounts> {
    let mut keys = BTreeSet::new();
    keys.extend(report.quota_settled.keys().cloned());
    keys.extend(report.quota_reserved.keys().cloned());
    keys.extend(report.quota_released.keys().cloned());
    let mut out = BTreeMap::new();
    for tk in keys {
        let counts = QuotaPoolCounts {
            settled: report.quota_settled.get(&tk).copied().unwrap_or_default(),
            reserved: report.quota_reserved.get(&tk).copied().unwrap_or_default(),
            released: report.quota_released.get(&tk).copied().unwrap_or_default(),
        };
        if counts != QuotaPoolCounts::default() {
            out.insert(tombstone_db_key(&tk), counts);
        }
    }
    out
}

fn verify_active_reservations_table(
    tx: &mut Transaction<'_>,
    dep_slice: &[u8],
    expected_pools: &BTreeMap<Vec<u8>, QuotaPoolCounts>,
) -> Result<(), RuntimeError> {
    let r_rows = tx
        .query(
            "SELECT entries_blob, cost FROM meter_reservations WHERE deployment_bytes = $1",
            &[&dep_slice],
        )
        .map_err(pg_err)?;
    let mut summed: BTreeMap<Vec<u8>, [u64; MAX_QUOTA_SLOTS]> = BTreeMap::new();
    for r in r_rows {
        let entries = decode_metered_entries(r.get(0))?;
        let cost = decode_pair_le(r.get(1), "meter_reservations.cost")?;
        accumulate_reservation_row(&mut summed, entries, cost)?;
    }
    summed.retain(|_, v| *v != [0, 0]);
    let exp_reserved: BTreeMap<Vec<u8>, [u64; MAX_QUOTA_SLOTS]> = expected_pools
        .iter()
        .filter(|(_, c)| c.reserved != [0, 0])
        .map(|(k, c)| (k.clone(), c.reserved))
        .collect();
    if summed != exp_reserved {
        return Err(RuntimeError::State(
            "postgres meter_reservations rows disagree with verified log".into(),
        ));
    }
    Ok(())
}

fn accumulate_reservation_row(
    summed: &mut BTreeMap<Vec<u8>, [u64; MAX_QUOTA_SLOTS]>,
    entries: Vec<crate::schema::MeteredHopEntry>,
    cost: [u64; MAX_QUOTA_SLOTS],
) -> Result<(), RuntimeError> {
    for e in entries {
        let slot_sum = summed.entry(e.tombstone_bytes).or_default();
        for (s, &c) in cost.iter().enumerate() {
            if !e.active[s] {
                continue;
            }
            slot_sum[s] = slot_sum[s]
                .checked_add(c)
                .ok_or_else(|| RuntimeError::State("reservation sum overflow".into()))?;
        }
    }
    Ok(())
}

pub(crate) fn export_verified_bundle(
    client: &mut Client,
    deployment: &Deployment,
    jsonl_path: &Path,
    sidecar_path: &Path,
) -> Result<u64, RuntimeError> {
    let hist = load_and_verify_from_genesis(client, deployment)?;
    let mut jsonl_buf = String::new();
    for raw in &hist.records {
        jsonl_buf.push_str("{\"record\":\"");
        jsonl_buf.push_str(&to_hex(raw));
        jsonl_buf.push_str("\"}\n");
    }
    let mut sidecar_writer = Writer::new();
    for ep in hist.epochs.values() {
        sidecar_writer.write_blob(ep.policy_bytes());
        sidecar_writer.write_blob(ep.trust_bytes());
    }
    write_private_atomic(jsonl_path, jsonl_buf.as_bytes())?;
    write_private_atomic(sidecar_path, &sidecar_writer.into_bytes())?;
    Ok(hist.records.len() as u64)
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), RuntimeError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("export");
    let nonce = random_object_id()?;
    let tmp = parent.join(format!(".{stem}.ee-tmp-{}", to_hex(nonce.as_bytes())));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| RuntimeError::Filesystem(format!("open export temp: {e}")))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(RuntimeError::Filesystem(format!("write export temp: {e}")));
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(RuntimeError::Filesystem(format!("rename export: {e}")));
    }
    sync_parent_dir(parent)
}

/// Snapshot-isolated genesis-replayed deployment health summary for `EE Spec 0005 §3.3.2`.
#[derive(Debug, Clone)]
pub struct VerifiedDeploymentForensics {
    deployment: Deployment,
    current_epoch: u64,
    epoch_versions: Vec<u64>,
    record_count: u64,
    head_record_hash: [u8; 64],
    checkpoint_required: bool,
    export_halted: bool,
    locked_unknown_attempts: u64,
    in_flight_attempts: u64,
    replay_report: Option<AuditVerificationReport>,
}

impl VerifiedDeploymentForensics {
    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub const fn current_epoch(&self) -> u64 {
        self.current_epoch
    }
    pub fn epoch_versions(&self) -> &[u64] {
        &self.epoch_versions
    }
    pub const fn record_count(&self) -> u64 {
        self.record_count
    }
    pub const fn head_record_hash(&self) -> &[u8; 64] {
        &self.head_record_hash
    }
    pub const fn checkpoint_required(&self) -> bool {
        self.checkpoint_required
    }
    pub const fn export_halted(&self) -> bool {
        self.export_halted
    }
    pub const fn locked_unknown_attempts(&self) -> u64 {
        self.locked_unknown_attempts
    }
    pub const fn in_flight_attempts(&self) -> u64 {
        self.in_flight_attempts
    }
    pub fn replay_report(&self) -> Option<&AuditVerificationReport> {
        self.replay_report.as_ref()
    }
}

pub(crate) fn list_deployments_sorted(
    client: &mut Client,
) -> Result<Vec<Deployment>, RuntimeError> {
    let exists: bool = client
        .query_one(
            "SELECT to_regclass('deployment_heads')::TEXT IS NOT NULL",
            &[],
        )
        .map_err(pg_err)?
        .get(0);
    if !exists {
        return Ok(Vec::new());
    }
    let rows = client
        .query(
            "SELECT audience, workspace_id FROM deployment_heads ORDER BY audience ASC, workspace_id ASC",
            &[],
        )
        .map_err(pg_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let aud = CanonicalName::parse(r.get(0))?;
        let ws = ObjectId::from_bytes(decode_fixed(r.get(1), "deployment_heads.workspace_id")?)?;
        out.push(Deployment {
            audience: aud,
            workspace: ws,
        });
    }
    Ok(out)
}

pub(crate) fn inspect_deployment_forensics_snapshot(
    client: &mut Client,
    deployment: &Deployment,
) -> Result<VerifiedDeploymentForensics, RuntimeError> {
    let hist = load_and_verify_from_genesis(client, deployment)?;
    let dep_bytes = deployment.to_bytes();
    let dep_slice = dep_bytes.as_slice();
    let mut snap_tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(pg_err)?;
    let row = snap_tx
        .query_opt(
            "SELECT current_epoch, log_index, head_record_hash, checkpoint_required, export_halted \
             FROM deployment_heads WHERE deployment_bytes = $1",
            &[&dep_slice],
        )
        .map_err(pg_err)?
        .ok_or_else(|| RuntimeError::State("unprovisioned deployment in postgres".into()))?;
    let current_epoch = from_pg_i64(row.get(0), "deployment_heads.current_epoch")?;
    let record_count = from_pg_i64(row.get(1), "deployment_heads.log_index")?;
    let head_record_hash = decode_fixed(row.get(2), "head_record_hash")?;
    let checkpoint_required: bool = row.get(3);
    let export_halted: bool = row.get(4);
    let (_, intervals) = load_epochs_and_intervals(&mut snap_tx, dep_slice)?;
    let (locked_unknown_attempts, in_flight_attempts) =
        count_unresolved_attempts(&mut snap_tx, dep_slice)?;
    snap_tx.commit().map_err(pg_err)?;
    let replay_report = if hist.records.is_empty() {
        None
    } else {
        let opts = VerifyOptions {
            effective_intervals: Some(intervals),
            ..Default::default()
        };
        Some(verify_log_from_genesis(
            &hist.records,
            deployment,
            &hist.epochs,
            &opts,
        )?)
    };
    Ok(VerifiedDeploymentForensics {
        deployment: deployment.clone(),
        current_epoch,
        epoch_versions: hist.epochs.keys().copied().collect(),
        record_count,
        head_record_hash,
        checkpoint_required,
        export_halted,
        locked_unknown_attempts,
        in_flight_attempts,
        replay_report,
    })
}

fn count_unresolved_attempts(
    tx: &mut Transaction<'_>,
    dep_slice: &[u8],
) -> Result<(u64, u64), RuntimeError> {
    let timed_out = i16::from(ExecOutcome::TimedOut as u8);
    let unknown = i16::from(ExecOutcome::Unknown as u8);
    let locked_cnt: i64 = tx
        .query_one(
            "SELECT COUNT(*) FROM attempts \
             WHERE deployment_bytes = $1 AND status = 'TERMINAL' \
               AND terminal_outcome IN ($2, $3) AND NOT reconciled",
            &[&dep_slice, &timed_out, &unknown],
        )
        .map_err(pg_err)?
        .get(0);
    let inflight_cnt: i64 = tx
        .query_one(
            "SELECT COUNT(*) FROM attempts \
             WHERE deployment_bytes = $1 AND status IN ('PENDING', 'CLAIMED')",
            &[&dep_slice],
        )
        .map_err(pg_err)?
        .get(0);
    Ok((
        from_pg_i64(locked_cnt, "locked_unknown_attempts")?,
        from_pg_i64(inflight_cnt, "in_flight_attempts")?,
    ))
}

fn sync_parent_dir(parent: &Path) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        let dir = std::fs::File::open(parent)
            .map_err(|e| RuntimeError::Filesystem(format!("open export parent dir: {e}")))?;
        dir.sync_all()
            .map_err(|e| RuntimeError::Filesystem(format!("fsync export parent dir: {e}")))?;
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}
