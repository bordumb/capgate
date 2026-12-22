//! Crash-resumable hash-linked SIEM cursor shipper (`EE Spec 0005 §3.3.1`).
//!
//! Reads committed log records after `ee_siem_cursors.last_acked_log_index`, renders payload-free
//! `Spec 0017 §3` JSON cursor frames, verifies `previous_record_hash == cursor.last_record_hash`
//! AND `capgate_sdk::verify_event_stream_continuity` BEFORE any network I/O, ships batches to
//! loopback-HTTP or verified TLS 1.3 sinks, and advances `ee_siem_cursors` strictly after HTTP `2xx`.

use crate::types::{
    SIEM_SCHEMA_SQL, SiemShipReport, SiemShipReportParts, SiemSinkConfig, SiemSinkTransport,
    SiemWireFormat,
};
use capgate_crypto::{
    EpochInterval, ValidatedEpoch, digest_slot, expand_key_kids, key_id, verify_domain,
};
use capgate_ee_broker::parse_json_no_duplicate_keys;
use capgate_ee_postgres::{PostgresTlsMode, connect_postgres_checked};
use capgate_protocol::{
    CanonicalName, Deployment, DomainId, EncodedKey, ParsedRecord, PolicyRecord, RecordCommon,
    TrustBundle, TrustRole, to_hex,
};
use capgate_runtime::cursor_line::render_committed_log_cursor_line;
use capgate_runtime::{AnchoredClock, RuntimeError};
use capgate_sdk::verify_event_stream_continuity;
use postgres::{Client, IsolationLevel, Transaction};
use rustls::{ClientConnection, StreamOwned};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpStream;

const MAX_SIEM_RESP_BYTES: usize = 64 * 1024;
const MAX_SIEM_CLOCK_SKEW_S: u64 = 60;

struct RawLogRow {
    log_index: u64,
    record_bytes: Vec<u8>,
    record_hash: [u8; 64],
}

struct VerifiedCursorBatch {
    from_index: u64,
    to_index: u64,
    final_hash: [u8; 64],
    ndjson_lines: Vec<String>,
}

struct DeploymentTrustSnapshot {
    epochs_by_digest: BTreeMap<[u8; 64], ValidatedEpoch>,
    intervals: Vec<EpochInterval>,
    cutoffs: BTreeMap<[u8; 32], u64>,
}

struct PriorRowAnchor {
    recorded_at: u64,
    epoch: Option<u64>,
}

/// Durable PostgreSQL-backed SIEM cursor shipper.
pub struct SiemCursorShipper {
    conn_str: String,
    tls_mode: PostgresTlsMode,
    clock: AnchoredClock,
}

impl SiemCursorShipper {
    pub fn initialize(conn_str: &str) -> Result<Self, RuntimeError> {
        Self::initialize_with_tls(conn_str, PostgresTlsMode::DisableLoopbackOnly)
    }

    pub fn initialize_with_tls(
        conn_str: &str,
        tls_mode: PostgresTlsMode,
    ) -> Result<Self, RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, &tls_mode)?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("SIEM schema tx: {e}")))?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572113)")
            .map_err(|e| RuntimeError::State(format!("SIEM schema lock: {e}")))?;
        tx.batch_execute(SIEM_SCHEMA_SQL)
            .map_err(|e| RuntimeError::State(format!("SIEM schema init: {e}")))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("SIEM schema commit: {e}")))?;
        let hwm = query_siem_clock_hwm(&mut client)?;
        let clock = AnchoredClock::from_system_checked(hwm)?;
        Ok(Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
            clock,
        })
    }

    /// Sample monotonic server time anchored against durable `ee_siem_cursors.updated_at` HWM.
    pub fn sample_server_now(&self) -> Result<u64, RuntimeError> {
        let mut client = self.connect()?;
        let hwm = query_siem_clock_hwm(&mut client)?;
        self.clock.sample_checked(hwm, MAX_SIEM_CLOCK_SKEW_S)
    }

    /// Read the durable `(last_acked_log_index, last_record_hash)` cursor for `(deployment, sink_id)`.
    pub fn read_cursor(
        &self,
        deployment: &Deployment,
        sink_id: &CanonicalName,
    ) -> Result<(u64, [u8; 64]), RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(|e| RuntimeError::State(format!("read SIEM cursor tx: {e}")))?;
        let cursor = load_cursor_in_tx(&mut tx, &deployment.to_bytes(), sink_id.as_str())?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit read SIEM cursor: {e}")))?;
        Ok(cursor)
    }

    /// Ship all unacknowledged committed log records for `(deployment, sink)` in ordered batches of
    /// `batch_size` (`1..=512`), advancing `ee_siem_cursors` only after each batch's `2xx` ack.
    pub fn ship_until_caught_up(
        &self,
        deployment: &Deployment,
        sink: &SiemSinkConfig,
        batch_size: usize,
        now: u64,
    ) -> Result<SiemShipReport, RuntimeError> {
        let limit = batch_size.clamp(1, 512);
        let mut client = self.connect()?;
        let dep_bytes = deployment.to_bytes();
        let (initial_idx, initial_hash) =
            read_cursor_snapshot(&mut client, &dep_bytes, sink.sink_id().as_str())?;
        let mut cur_idx = initial_idx;
        let mut cur_hash = initial_hash;
        let mut records_shipped = 0u64;
        let mut batches_shipped = 0u64;
        loop {
            let Some(batch) = load_and_verify_next_batch(
                &mut client,
                deployment,
                &dep_bytes,
                sink.sink_id().as_str(),
                (cur_idx, cur_hash),
                limit,
            )?
            else {
                break;
            };
            deliver_batch_to_sink(sink, deployment, &batch)?;
            advance_cursor_cas(
                &mut client,
                &dep_bytes,
                sink.sink_id().as_str(),
                cur_idx,
                batch.to_index,
                &batch.final_hash,
                now,
            )?;
            records_shipped += batch.ndjson_lines.len() as u64;
            batches_shipped += 1;
            cur_idx = batch.to_index;
            cur_hash = batch.final_hash;
        }
        Ok(SiemShipReport::from_parts(SiemShipReportParts {
            sink_id: sink.sink_id().clone(),
            previous_acked_log_index: initial_idx,
            new_acked_log_index: cur_idx,
            records_shipped,
            batches_shipped,
            last_record_hash: cur_hash,
        }))
    }

    fn connect(&self) -> Result<Client, RuntimeError> {
        connect_postgres_checked(&self.conn_str, &self.tls_mode)
    }
}

fn query_siem_clock_hwm(client: &mut Client) -> Result<u64, RuntimeError> {
    let row = client
        .query_one(
            "SELECT COALESCE(MAX(updated_at), 0) FROM ee_siem_cursors",
            &[],
        )
        .map_err(|e| RuntimeError::State(format!("query SIEM clock hwm: {e}")))?;
    u64::try_from(row.get::<_, i64>(0))
        .map_err(|_| RuntimeError::State("negative updated_at in ee_siem_cursors".into()))
}

fn read_cursor_snapshot(
    client: &mut Client,
    dep_bytes: &[u8],
    sink_id: &str,
) -> Result<(u64, [u8; 64]), RuntimeError> {
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(|e| RuntimeError::State(format!("SIEM snapshot tx: {e}")))?;
    let cur = load_cursor_in_tx(&mut tx, dep_bytes, sink_id)?;
    tx.commit()
        .map_err(|e| RuntimeError::State(format!("SIEM snapshot commit: {e}")))?;
    Ok(cur)
}

fn load_cursor_in_tx(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    sink_id: &str,
) -> Result<(u64, [u8; 64]), RuntimeError> {
    let opt = tx
        .query_opt(
            "SELECT last_acked_log_index, last_record_hash \
             FROM ee_siem_cursors WHERE deployment_bytes = $1 AND sink_id = $2",
            &[&dep_bytes, &sink_id],
        )
        .map_err(|e| RuntimeError::State(format!("query ee_siem_cursors: {e}")))?;
    let Some(row) = opt else {
        return Ok((0, [0u8; 64]));
    };
    let idx = u64::try_from(row.get::<_, i64>(0))
        .map_err(|_| RuntimeError::State("negative last_acked_log_index".into()))?;
    let hash: [u8; 64] = row
        .get::<_, &[u8]>(1)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt 64-byte last_record_hash".into()))?;
    if idx == 0 && hash != [0u8; 64] {
        return Err(RuntimeError::State(
            "corrupt genesis cursor in ee_siem_cursors".into(),
        ));
    }
    Ok((idx, hash))
}

fn load_and_verify_next_batch(
    client: &mut Client,
    deployment: &Deployment,
    dep_bytes: &[u8],
    sink_id: &str,
    (expected_cur_idx, expected_cur_hash): (u64, [u8; 64]),
    limit: usize,
) -> Result<Option<VerifiedCursorBatch>, RuntimeError> {
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(|e| RuntimeError::State(format!("SIEM batch read tx: {e}")))?;
    let (db_idx, db_hash) = load_cursor_in_tx(&mut tx, dep_bytes, sink_id)?;
    if db_idx != expected_cur_idx || db_hash != expected_cur_hash {
        return Err(RuntimeError::Conflict(
            "concurrent SIEM cursor modification detected during shipping",
        ));
    }
    let trust = load_deployment_trust_snapshot(&mut tx, deployment, dep_bytes)?;
    let prior = load_prior_row_anchor(&mut tx, dep_bytes, expected_cur_idx, &trust)?;
    let rows = load_log_rows_after(&mut tx, dep_bytes, expected_cur_idx, limit)?;
    tx.commit()
        .map_err(|e| RuntimeError::State(format!("commit SIEM batch snapshot: {e}")))?;
    if rows.is_empty() {
        return Ok(None);
    }
    Ok(Some(render_and_verify_cursor_batch(
        deployment,
        &trust,
        (expected_cur_idx, expected_cur_hash),
        prior,
        &rows,
    )?))
}

fn load_deployment_trust_snapshot(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    dep_bytes: &[u8],
) -> Result<DeploymentTrustSnapshot, RuntimeError> {
    let (epochs_by_digest, intervals) = load_validated_siem_epochs(tx, deployment, dep_bytes)?;
    let cutoffs = load_verified_siem_cutoffs(tx, dep_bytes, &epochs_by_digest)?;
    Ok(DeploymentTrustSnapshot {
        epochs_by_digest,
        intervals,
        cutoffs,
    })
}

type ValidatedSiemEpochs = (BTreeMap<[u8; 64], ValidatedEpoch>, Vec<EpochInterval>);

fn load_validated_siem_epochs(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    dep_bytes: &[u8],
) -> Result<ValidatedSiemEpochs, RuntimeError> {
    let rows = tx
        .query(
            "SELECT epoch, policy_bytes, trust_bytes, policy_digest, valid_from, valid_until \
             FROM epochs WHERE deployment_bytes = $1 ORDER BY epoch ASC",
            &[&dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("load epochs for SIEM: {e}")))?;
    if rows.is_empty() {
        return Err(RuntimeError::State(
            "unprovisioned deployment for SIEM shipping".into(),
        ));
    }
    let mut by_digest = BTreeMap::new();
    let mut intervals = Vec::with_capacity(rows.len());
    let mut prev_ep: Option<u64> = None;
    for r in rows {
        let ep_num = u64::try_from(r.get::<_, i64>(0))
            .map_err(|_| RuntimeError::State("negative epoch in postgres".into()))?;
        if prev_ep.is_some_and(|p| ep_num <= p) {
            return Err(RuntimeError::State(
                "non-increasing epochs in postgres".into(),
            ));
        }
        prev_ep = Some(ep_num);
        let validated = ValidatedEpoch::validate(
            PolicyRecord::decode_exact(r.get(1))?,
            TrustBundle::decode_exact(r.get(2))?,
        )?;
        let stored_digest: [u8; 64] = r
            .get::<_, &[u8]>(3)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt 64-byte policy_digest".into()))?;
        if validated.policy().epoch != ep_num
            || &validated.policy().deployment != deployment
            || validated.policy_digest().as_bytes() != &stored_digest
        {
            return Err(RuntimeError::State("corrupt epoch row in postgres".into()));
        }
        let valid_from = decode_pg_u64_le(r.get(4), "epochs.valid_from")?;
        let valid_until = decode_pg_u64_le(r.get(5), "epochs.valid_until")?;
        if by_digest.insert(stored_digest, validated).is_some() {
            return Err(RuntimeError::State(
                "duplicate policy_digest in epochs".into(),
            ));
        }
        intervals.push(EpochInterval {
            epoch: ep_num,
            policy_digest: stored_digest,
            valid_from,
            valid_until,
        });
    }
    Ok((by_digest, intervals))
}

fn load_verified_siem_cutoffs(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    epochs: &BTreeMap<[u8; 64], ValidatedEpoch>,
) -> Result<BTreeMap<[u8; 32], u64>, RuntimeError> {
    let rows = tx
        .query(
            "SELECT kid, cutoff FROM historical_trust WHERE deployment_bytes = $1",
            &[&dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("load historical_trust for SIEM: {e}")))?;
    let mut present = BTreeSet::new();
    let mut cutoffs = BTreeMap::new();
    for r in rows {
        let kid: [u8; 32] = r
            .get::<_, &[u8]>(0)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt 32-byte historical_trust.kid".into()))?;
        let cutoff = decode_pg_u64_le(r.get(1), "historical_trust.cutoff")?;
        present.insert(kid);
        if cutoff != 0 {
            cutoffs.insert(kid, cutoff);
        }
    }
    for ep in epochs.values() {
        for entry in ep.entries() {
            verify_and_fold_siem_trust_entry(entry, &present, &mut cutoffs)?;
        }
    }
    Ok(cutoffs)
}

fn verify_and_fold_siem_trust_entry(
    entry: &capgate_protocol::TrustEntry,
    present: &BTreeSet<[u8; 32]>,
    cutoffs: &mut BTreeMap<[u8; 32], u64>,
) -> Result<(), RuntimeError> {
    let entry_kid = key_id(&entry.key);
    let mut earliest = cutoffs.get(&entry_kid).copied();
    for mkid in expand_key_kids(&entry.key) {
        if !present.contains(&mkid) {
            return Err(RuntimeError::State(
                "missing historical_trust row for epoch trust entry".into(),
            ));
        }
        if let Some(&mc) = cutoffs.get(&mkid) {
            earliest = Some(earliest.map_or(mc, |e| e.min(mc)));
        }
    }
    if entry.revoked_at != 0 {
        let stored_cut = cutoffs.get(&entry_kid).copied().ok_or_else(|| {
            RuntimeError::State("missing revoked_at cutoff in historical_trust".into())
        })?;
        if stored_cut > entry.revoked_at {
            return Err(RuntimeError::State(
                "historical_trust cutoff weaker than trust bundle".into(),
            ));
        }
        earliest = Some(earliest.map_or(entry.revoked_at, |e| e.min(entry.revoked_at)));
    }
    if let Some(cut) = earliest {
        cutoffs.insert(entry_kid, cut);
    }
    Ok(())
}

fn decode_pg_u64_le(raw: &[u8], label: &'static str) -> Result<u64, RuntimeError> {
    let bytes: [u8; 8] = raw
        .try_into()
        .map_err(|_| RuntimeError::State(format!("corrupt 8-byte {label}")))?;
    Ok(u64::from_le_bytes(bytes))
}

fn load_prior_row_anchor(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    cur_idx: u64,
    trust: &DeploymentTrustSnapshot,
) -> Result<PriorRowAnchor, RuntimeError> {
    if cur_idx == 0 {
        return Ok(PriorRowAnchor {
            recorded_at: 0,
            epoch: None,
        });
    }
    let idx_i64 =
        i64::try_from(cur_idx).map_err(|_| RuntimeError::Conflict("log_index overflow"))?;
    let row = tx
        .query_opt(
            "SELECT record_bytes FROM log WHERE deployment_bytes = $1 AND log_index = $2",
            &[&dep_bytes, &idx_i64],
        )
        .map_err(|e| RuntimeError::State(format!("query prior SIEM anchor row: {e}")))?
        .ok_or_else(|| {
            RuntimeError::State("missing prior committed log row for SIEM cursor".into())
        })?;
    let raw: &[u8] = row.get(0);
    let (_, body, _) = ParsedRecord::peek_header(raw)?;
    let common = ParsedRecord::peek_common(&body)?;
    let ep = trust
        .epochs_by_digest
        .get(&common.policy_digest)
        .ok_or_else(|| RuntimeError::State("unknown policy_digest in prior SIEM row".into()))?;
    Ok(PriorRowAnchor {
        recorded_at: common.recorded_at,
        epoch: Some(ep.policy().epoch),
    })
}

fn load_log_rows_after(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    after_idx: u64,
    limit: usize,
) -> Result<Vec<RawLogRow>, RuntimeError> {
    let after_i64 =
        i64::try_from(after_idx).map_err(|_| RuntimeError::Conflict("log_index overflow"))?;
    let lim_i64 = i64::try_from(limit).unwrap_or(512);
    let rows = tx
        .query(
            "SELECT log_index, record_bytes, record_hash FROM log \
             WHERE deployment_bytes = $1 AND log_index > $2 \
             ORDER BY log_index ASC LIMIT $3",
            &[&dep_bytes, &after_i64, &lim_i64],
        )
        .map_err(|e| RuntimeError::State(format!("load log batch for SIEM: {e}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let log_index = u64::try_from(r.get::<_, i64>(0))
            .map_err(|_| RuntimeError::State("negative log_index in log".into()))?;
        let record_hash: [u8; 64] = r
            .get::<_, &[u8]>(2)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt 64-byte record_hash in log".into()))?;
        out.push(RawLogRow {
            log_index,
            record_bytes: r.get(1),
            record_hash,
        });
    }
    Ok(out)
}

fn render_and_verify_cursor_batch(
    deployment: &Deployment,
    trust: &DeploymentTrustSnapshot,
    (prev_acked_idx, prev_acked_hash): (u64, [u8; 64]),
    mut chain_state: PriorRowAnchor,
    rows: &[RawLogRow],
) -> Result<VerifiedCursorBatch, RuntimeError> {
    let mut expected_idx = prev_acked_idx
        .checked_add(1)
        .ok_or(RuntimeError::Conflict("log_index overflow"))?;
    let from_index = expected_idx;
    let mut expected_prev = prev_acked_hash;
    let mut lines = Vec::with_capacity(rows.len());
    let mut segments: Vec<(EncodedKey, String)> = Vec::new();
    for row in rows {
        if row.log_index != expected_idx {
            return Err(RuntimeError::State(format!(
                "SIEM log gap: expected log_index {expected_idx}, found {}",
                row.log_index
            )));
        }
        let signer = verify_row_cryptography_and_linkage(
            row,
            deployment,
            trust,
            &expected_prev,
            &mut chain_state,
        )?;
        let line =
            render_committed_log_cursor_line(expected_idx, &row.record_bytes, &row.record_hash)?;
        append_signer_segment(&mut segments, signer, &line);
        lines.push(line);
        expected_prev = row.record_hash;
        expected_idx += 1;
    }
    for (signer_pub, seg_ndjson) in &segments {
        verify_event_stream_continuity(seg_ndjson, deployment, signer_pub).map_err(|e| {
            RuntimeError::State(format!("SIEM batch failed continuity self-check: {e}"))
        })?;
    }
    Ok(VerifiedCursorBatch {
        from_index,
        to_index: expected_idx - 1,
        final_hash: expected_prev,
        ndjson_lines: lines,
    })
}

fn verify_row_cryptography_and_linkage<'a>(
    row: &RawLogRow,
    deployment: &Deployment,
    trust: &'a DeploymentTrustSnapshot,
    expected_prev: &[u8; 64],
    chain_state: &mut PriorRowAnchor,
) -> Result<&'a EncodedKey, RuntimeError> {
    let (domain, body, _) = ParsedRecord::peek_header(&row.record_bytes)?;
    let common = ParsedRecord::peek_common(&body)?;
    if &common.deployment != deployment || common.log_index != row.log_index {
        return Err(RuntimeError::State(
            "SIEM log record deployment or log_index mismatch".into(),
        ));
    }
    if &common.previous_record_hash != expected_prev {
        return Err(RuntimeError::State(format!(
            "SIEM log hash-chain break at log_index {}: previous_record_hash disagrees with cursor",
            row.log_index
        )));
    }
    if common.recorded_at < chain_state.recorded_at {
        return Err(RuntimeError::State(format!(
            "SIEM log non-monotone recorded_at at log_index {}",
            row.log_index
        )));
    }
    let (epoch, signer_key) = resolve_siem_row_signer(&common, trust, chain_state)?;
    let parsed = ParsedRecord::finish_with_suite(&row.record_bytes, signer_key.suite)?;
    verify_domain(
        signer_key,
        domain.domain_id(),
        &parsed.body,
        &parsed.signature,
    )
    .map_err(|e| RuntimeError::State(format!("SIEM row signature verification failed: {e}")))?;
    let computed = digest_slot(signer_key.suite, DomainId::RecordDigest, &row.record_bytes);
    if computed.as_bytes() != &row.record_hash {
        return Err(RuntimeError::State(format!(
            "SIEM log record_hash mismatch at log_index {}",
            row.log_index
        )));
    }
    chain_state.recorded_at = common.recorded_at;
    chain_state.epoch = Some(epoch.policy().epoch);
    Ok(signer_key)
}

fn resolve_siem_row_signer<'a>(
    common: &RecordCommon,
    trust: &'a DeploymentTrustSnapshot,
    chain_state: &PriorRowAnchor,
) -> Result<(&'a ValidatedEpoch, &'a EncodedKey), RuntimeError> {
    let epoch = trust
        .epochs_by_digest
        .get(&common.policy_digest)
        .ok_or_else(|| RuntimeError::State("unknown policy_digest in SIEM log row".into()))?;
    verify_epoch_progression_and_window(common, epoch, &trust.intervals, chain_state)?;
    let signer_entry = epoch
        .lookup_key(
            &common.signer_kid,
            TrustRole::ReceiptSigner,
            common.recorded_at,
        )
        .map_err(|e| RuntimeError::State(format!("SIEM row ReceiptSigner invalid: {e}")))?;
    if !signer_entry.key.suite.is_base_suite() {
        return Err(RuntimeError::State(
            "SIEM row ReceiptSigner uses non-base suite".into(),
        ));
    }
    if trust
        .cutoffs
        .get(&common.signer_kid)
        .is_some_and(|&cut| cut != 0 && common.recorded_at >= cut)
    {
        return Err(RuntimeError::State(
            "SIEM row ReceiptSigner revoked by historical_trust cutoff".into(),
        ));
    }
    Ok((epoch, &signer_entry.key))
}

fn verify_epoch_progression_and_window(
    common: &RecordCommon,
    epoch: &ValidatedEpoch,
    intervals: &[EpochInterval],
    chain_state: &PriorRowAnchor,
) -> Result<(), RuntimeError> {
    let cur_ep = epoch.policy().epoch;
    if let Some(prev_ep) = chain_state.epoch {
        if cur_ep < prev_ep {
            return Err(RuntimeError::State(
                "SIEM log policy epoch regressed".into(),
            ));
        }
        if cur_ep > prev_ep && common.recorded_at <= chain_state.recorded_at {
            return Err(RuntimeError::State(
                "SIEM log policy epoch advanced without monotonic timestamp".into(),
            ));
        }
    }
    let next = intervals.partition_point(|iv| iv.valid_until <= common.recorded_at);
    let active = intervals
        .get(next)
        .filter(|iv| iv.valid_from <= common.recorded_at)
        .ok_or_else(|| {
            RuntimeError::State("SIEM log recorded_at outside effective intervals".into())
        })?;
    if active.epoch != cur_ep || active.policy_digest != common.policy_digest {
        return Err(RuntimeError::State(
            "SIEM log epoch inactive at recorded_at".into(),
        ));
    }
    Ok(())
}

fn append_signer_segment(
    segments: &mut Vec<(EncodedKey, String)>,
    signer: &EncodedKey,
    line: &str,
) {
    if let Some((last_key, buf)) = segments.last_mut()
        && last_key == signer
    {
        buf.push_str(line);
        return;
    }
    segments.push((signer.clone(), line.to_owned()));
}

fn deliver_batch_to_sink(
    sink: &SiemSinkConfig,
    deployment: &Deployment,
    batch: &VerifiedCursorBatch,
) -> Result<(), RuntimeError> {
    let (content_type, body) = encode_wire_batch(sink.format(), &batch.ndjson_lines)?;
    let auth_line = match (sink.format(), sink.auth_token_str()) {
        (SiemWireFormat::SplunkHec, Some(tok)) => format!("Authorization: Splunk {tok}\r\n"),
        (SiemWireFormat::Ndjson, Some(tok)) => format!("Authorization: Bearer {tok}\r\n"),
        (_, None) => String::new(),
    };
    let host = sink.transport().host_header_value();
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {host}\r\n{auth_line}Content-Type: {content_type}\r\nContent-Length: {}\r\nX-Capgate-Sink-Id: {}\r\nX-Capgate-Audience: {}\r\nX-Capgate-Workspace: {}\r\nX-Capgate-From-Index: {}\r\nX-Capgate-To-Index: {}\r\nConnection: close\r\n\r\n",
        sink.request_path(),
        body.len(),
        sink.sink_id().as_str(),
        deployment.audience.as_str(),
        to_hex(deployment.workspace.as_bytes()),
        batch.from_index,
        batch.to_index,
    );
    send_and_verify_sink_2xx(sink, head.as_bytes(), &body)
}

fn encode_wire_batch(
    format: SiemWireFormat,
    lines: &[String],
) -> Result<(&'static str, Vec<u8>), RuntimeError> {
    match format {
        SiemWireFormat::Ndjson => {
            let mut out = String::new();
            for line in lines {
                out.push_str(line);
            }
            Ok(("application/x-ndjson", out.into_bytes()))
        }
        SiemWireFormat::SplunkHec => {
            let mut out = Vec::new();
            for line in lines {
                let parsed = parse_json_no_duplicate_keys(line.trim_end().as_bytes())?;
                let wrapped = serde_json::to_vec(&json!({ "event": parsed }))
                    .map_err(|_| RuntimeError::Conflict("serialize Splunk HEC frame"))?;
                out.extend_from_slice(&wrapped);
                out.push(b'\n');
            }
            Ok(("application/json", out))
        }
    }
}

fn send_and_verify_sink_2xx(
    sink: &SiemSinkConfig,
    head: &[u8],
    body: &[u8],
) -> Result<(), RuntimeError> {
    match sink.transport() {
        SiemSinkTransport::LoopbackHttp(addr) => {
            let mut tcp = TcpStream::connect_timeout(addr, sink.timeout())
                .map_err(|e| RuntimeError::Executor(format!("SIEM sink connect: {e}")))?;
            tcp.set_read_timeout(Some(sink.timeout())).ok();
            tcp.set_write_timeout(Some(sink.timeout())).ok();
            exchange_framed_http_2xx(&mut tcp, head, body)
        }
        SiemSinkTransport::VerifiedTls {
            addr,
            server_name,
            tls_config,
        } => {
            let tcp = TcpStream::connect_timeout(addr, sink.timeout())
                .map_err(|e| RuntimeError::Executor(format!("SIEM TLS sink connect: {e}")))?;
            tcp.set_read_timeout(Some(sink.timeout())).ok();
            tcp.set_write_timeout(Some(sink.timeout())).ok();
            let conn = ClientConnection::new(tls_config.clone(), server_name.clone())
                .map_err(|e| RuntimeError::Executor(format!("SIEM TLS handshake init: {e}")))?;
            let mut tls_stream = StreamOwned::new(conn, tcp);
            exchange_framed_http_2xx(&mut tls_stream, head, body)
        }
    }
}

fn exchange_framed_http_2xx(
    stream: &mut (impl Read + Write),
    head: &[u8],
    body: &[u8],
) -> Result<(), RuntimeError> {
    stream
        .write_all(head)
        .and_then(|()| stream.write_all(body))
        .and_then(|()| stream.flush())
        .map_err(|e| RuntimeError::Executor(format!("SIEM sink write: {e}")))?;
    let mut head_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !head_buf.ends_with(b"\r\n\r\n") {
        if head_buf.len() >= 16 * 1024 {
            return Err(RuntimeError::Conflict("SIEM response headers too large"));
        }
        let n = stream
            .read(&mut byte)
            .map_err(|e| RuntimeError::Executor(format!("SIEM sink header read: {e}")))?;
        if n == 0 {
            return Err(RuntimeError::Executor(
                "SIEM sink closed before HTTP headers".into(),
            ));
        }
        head_buf.push(byte[0]);
    }
    let (code, body_len) = parse_siem_resp_headers(&head_buf[..head_buf.len() - 4])?;
    if body_len > MAX_SIEM_RESP_BYTES {
        return Err(RuntimeError::Conflict("SIEM sink response body too large"));
    }
    let mut resp_body = vec![0u8; body_len];
    stream
        .read_exact(&mut resp_body)
        .map_err(|e| RuntimeError::Executor(format!("SIEM sink body read: {e}")))?;
    if !(200..=299).contains(&code) {
        return Err(RuntimeError::Executor(format!(
            "SIEM sink rejected batch with HTTP {code}; cursor preserved"
        )));
    }
    Ok(())
}

fn parse_siem_resp_headers(raw_head: &[u8]) -> Result<(u16, usize), RuntimeError> {
    let head_str = core::str::from_utf8(raw_head)
        .map_err(|_| RuntimeError::Executor("non-UTF8 SIEM response headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let code = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| RuntimeError::Executor("invalid SIEM HTTP status line".into()))?;
    let mut content_len: Option<usize> = None;
    for line in lines {
        apply_siem_resp_header(line, &mut content_len)?;
    }
    let len = content_len.ok_or(RuntimeError::Conflict(
        "SIEM response missing Content-Length",
    ))?;
    Ok((code, len))
}

fn apply_siem_resp_header(line: &str, content_len: &mut Option<usize>) -> Result<(), RuntimeError> {
    let Some((k, v)) = line.split_once(':') else {
        return Ok(());
    };
    if k.eq_ignore_ascii_case("transfer-encoding") {
        return Err(RuntimeError::Conflict(
            "Transfer-Encoding forbidden in SIEM response",
        ));
    }
    if !k.eq_ignore_ascii_case("content-length") {
        return Ok(());
    }
    if content_len.is_some() {
        return Err(RuntimeError::Conflict(
            "duplicate Content-Length in SIEM response",
        ));
    }
    *content_len = Some(
        v.trim()
            .parse::<usize>()
            .map_err(|_| RuntimeError::Conflict("invalid SIEM Content-Length"))?,
    );
    Ok(())
}

fn advance_cursor_cas(
    client: &mut Client,
    dep_bytes: &[u8],
    sink_id: &str,
    expected_prev_idx: u64,
    new_idx: u64,
    new_hash: &[u8; 64],
    now: u64,
) -> Result<(), RuntimeError> {
    let prev_i64 =
        i64::try_from(expected_prev_idx).map_err(|_| RuntimeError::Conflict("cursor overflow"))?;
    let new_i64 = i64::try_from(new_idx).map_err(|_| RuntimeError::Conflict("cursor overflow"))?;
    let now_i64 = i64::try_from(now).map_err(|_| RuntimeError::Conflict("timestamp overflow"))?;
    let updated = if expected_prev_idx == 0 {
        client
            .execute(
                "INSERT INTO ee_siem_cursors \
                 (deployment_bytes, sink_id, last_acked_log_index, last_record_hash, updated_at) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
                &[
                    &dep_bytes,
                    &sink_id,
                    &new_i64,
                    &new_hash.as_slice(),
                    &now_i64,
                ],
            )
            .map_err(|e| RuntimeError::State(format!("insert ee_siem_cursors: {e}")))?
    } else {
        client
            .execute(
                "UPDATE ee_siem_cursors \
                 SET last_acked_log_index = $3, last_record_hash = $4, updated_at = $5 \
                 WHERE deployment_bytes = $1 AND sink_id = $2 AND last_acked_log_index = $6",
                &[
                    &dep_bytes,
                    &sink_id,
                    &new_i64,
                    &new_hash.as_slice(),
                    &now_i64,
                    &prev_i64,
                ],
            )
            .map_err(|e| RuntimeError::State(format!("update ee_siem_cursors: {e}")))?
    };
    if updated != 1 {
        return Err(RuntimeError::Conflict(
            "SIEM cursor CAS conflict during cursor advance",
        ));
    }
    Ok(())
}
