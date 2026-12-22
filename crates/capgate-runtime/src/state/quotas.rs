//! Connection-local projection of per-hop (`TombstoneKey`) subtree quota pools and active
//! in-flight receipt reservations (Spec 0016 §3.2, Spec 0019 §2.C).
//!
//! The signed log remains authoritative; `rebuild` reconstructs both `temp.quota_pools` and
//! `temp.quota_receipts` from genesis on every `StateStore` open and participates in SQLite
//! `BEGIN IMMEDIATE` transactions so rollbacks and crashes never drift from signed evidence.

use super::{RuntimeError, tombstone_db_key};
use crate::adapter::QuotaPoolCounts;
use capgate_crypto::{TombstoneKey, VerifiedAction};
use capgate_protocol::{
    ActionSubmission, AuthRecordBody, DecisionFrameV1, DecisionKind, Deployment, EnvelopeKind,
    EvaluateActionRequestV2, ExecOutcome, ExecRecordBody, MAX_HOPS, MAX_QUOTA_SLOTS, ObjectId,
    ParsedRecord, Reader, ReconcileRecordBody, RecordDomain, RequestKind, Writer, decode_envelope,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::BTreeMap;

type HopQuotaEntry = (Vec<u8>, u8);
type ReceiptReservation = (Vec<HopQuotaEntry>, [u64; MAX_QUOTA_SLOTS], bool);

fn storage(e: rusqlite::Error) -> RuntimeError {
    RuntimeError::State(format!("quota pools: {e}"))
}

fn encode_pair(pair: [u64; MAX_QUOTA_SLOTS]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&pair[0].to_le_bytes());
    out[8..].copy_from_slice(&pair[1].to_le_bytes());
    out
}

fn decode_pair(bytes: &[u8]) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
    ]: [u8; 16] = bytes
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt 16-byte quota pair".into()))?;
    Ok([
        u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]),
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
    ])
}

fn encode_entries(entries: &[HopQuotaEntry]) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_u8(entries.len() as u8);
    for (tk, mask) in entries {
        w.write_blob(tk);
        w.write_u8(*mask);
    }
    w.into_bytes()
}

fn decode_entries(bytes: &[u8]) -> Result<Vec<HopQuotaEntry>, RuntimeError> {
    let mut r = Reader::new(bytes);
    let count = r.read_u8()? as usize;
    if count > MAX_HOPS {
        return Err(RuntimeError::State(
            "corrupt quota_receipts hop count".into(),
        ));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tk = r.read_blob(512, "quota.tombstone_key")?.to_vec();
        let mask = r.read_u8()?;
        out.push((tk, mask));
    }
    r.finish()?;
    Ok(out)
}

fn apply_reserve(
    counts: &mut QuotaPoolCounts,
    mask: u8,
    cost: [u64; MAX_QUOTA_SLOTS],
) -> Result<(), RuntimeError> {
    for (s, &c) in cost.iter().enumerate() {
        if (mask & (1u8 << s)) != 0 {
            counts.reserved[s] = counts.reserved[s]
                .checked_add(c)
                .ok_or_else(|| RuntimeError::State("quota reservation overflow".into()))?;
        }
    }
    Ok(())
}

fn apply_settle(
    counts: &mut QuotaPoolCounts,
    mask: u8,
    cost: [u64; MAX_QUOTA_SLOTS],
) -> Result<(), RuntimeError> {
    for (s, &c) in cost.iter().enumerate() {
        if (mask & (1u8 << s)) != 0 {
            counts.reserved[s] = counts.reserved[s].checked_sub(c).ok_or_else(|| {
                RuntimeError::State("quota reservation underflow on settle".into())
            })?;
            counts.settled[s] = counts.settled[s]
                .checked_add(c)
                .ok_or_else(|| RuntimeError::State("quota settled overflow".into()))?;
        }
    }
    Ok(())
}

fn apply_release(
    counts: &mut QuotaPoolCounts,
    mask: u8,
    cost: [u64; MAX_QUOTA_SLOTS],
) -> Result<(), RuntimeError> {
    for (s, &c) in cost.iter().enumerate() {
        if (mask & (1u8 << s)) != 0 {
            counts.reserved[s] = counts.reserved[s].checked_sub(c).ok_or_else(|| {
                RuntimeError::State("quota reservation underflow on release".into())
            })?;
            counts.released[s] = counts.released[s]
                .checked_add(c)
                .ok_or_else(|| RuntimeError::State("quota released overflow".into()))?;
        }
    }
    Ok(())
}

fn create_tables(conn: &Connection) -> Result<(), RuntimeError> {
    conn.execute_batch(
        "DROP TABLE IF EXISTS temp.quota_pools;
         DROP TABLE IF EXISTS temp.quota_receipts;
         CREATE TEMP TABLE quota_pools (
             tombstone_key BLOB PRIMARY KEY,
             settled BLOB NOT NULL CHECK(length(settled) = 16),
             reserved BLOB NOT NULL CHECK(length(reserved) = 16),
             released BLOB NOT NULL CHECK(length(released) = 16)
         ) WITHOUT ROWID;
         CREATE TEMP TABLE quota_receipts (
             auth_receipt_id BLOB PRIMARY KEY,
             entries_blob BLOB NOT NULL,
             cost BLOB NOT NULL CHECK(length(cost) = 16),
             locked INTEGER NOT NULL DEFAULT 0 CHECK(locked IN (0, 1))
         ) WITHOUT ROWID;",
    )
    .map_err(storage)
}

/// Rebuild `temp.quota_pools` and `temp.quota_receipts` from the verified signed log in `conn`.
pub(super) fn rebuild(conn: &Connection, deployment: &Deployment) -> Result<(), RuntimeError> {
    create_tables(conn)?;
    let mut pools: BTreeMap<Vec<u8>, QuotaPoolCounts> = BTreeMap::new();
    let mut active_receipts: BTreeMap<ObjectId, ReceiptReservation> = BTreeMap::new();

    let mut stmt = conn
        .prepare("SELECT record_bytes FROM log ORDER BY log_index ASC")
        .map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let raw: Vec<u8> = row.get(0).map_err(storage)?;
        let (domain, body, _) = ParsedRecord::peek_header(&raw)?;
        match domain {
            RecordDomain::Auth => {
                rebuild_auth_row(&body, deployment, &mut pools, &mut active_receipts)?;
            }
            RecordDomain::Exec => {
                rebuild_exec_row(&body, &mut pools, &mut active_receipts)?;
            }
            RecordDomain::Reconcile => {
                rebuild_reconcile_row(&body, &mut pools, &mut active_receipts)?;
            }
            RecordDomain::Dispatch | RecordDomain::Checkpoint | RecordDomain::Observations => {}
        }
    }

    for (tk, counts) in &pools {
        write_pool_row(conn, tk, counts)?;
    }
    write_receipt_rows(conn, &active_receipts)?;
    Ok(())
}

/// Initialize `temp.quota_pools` and `temp.quota_receipts` from a verified checkpoint snapshot
/// plus only the trailing uncheckpointed records (`O(tail)`).
pub(super) fn init_from_snapshot(
    conn: &Connection,
    deployment: &Deployment,
    snapshot: &capgate_crypto::snapshot::CheckpointStateSnapshot,
    tail_records: &[Vec<u8>],
) -> Result<(), RuntimeError> {
    create_tables(conn)?;
    let mut pools: BTreeMap<Vec<u8>, QuotaPoolCounts> = BTreeMap::new();
    for p in snapshot.quota_pools() {
        pools.insert(
            p.tombstone_key().to_vec(),
            QuotaPoolCounts {
                settled: p.settled(),
                reserved: p.reserved(),
                released: p.released(),
            },
        );
    }
    let mut active_receipts: BTreeMap<ObjectId, ReceiptReservation> = BTreeMap::new();
    for r in snapshot.quota_receipts() {
        active_receipts.insert(
            r.auth_receipt_id(),
            (r.entries().to_vec(), r.cost(), r.locked()),
        );
    }
    for raw in tail_records {
        let (domain, body, _) = ParsedRecord::peek_header(raw)?;
        match domain {
            RecordDomain::Auth => {
                rebuild_auth_row(&body, deployment, &mut pools, &mut active_receipts)?;
            }
            RecordDomain::Exec => {
                rebuild_exec_row(&body, &mut pools, &mut active_receipts)?;
            }
            RecordDomain::Reconcile => {
                rebuild_reconcile_row(&body, &mut pools, &mut active_receipts)?;
            }
            RecordDomain::Dispatch | RecordDomain::Checkpoint | RecordDomain::Observations => {}
        }
    }
    for (tk, counts) in &pools {
        write_pool_row(conn, tk, counts)?;
    }
    write_receipt_rows(conn, &active_receipts)
}

fn write_receipt_rows(
    conn: &Connection,
    active_receipts: &BTreeMap<ObjectId, ReceiptReservation>,
) -> Result<(), RuntimeError> {
    for (receipt_id, (entries, cost, locked)) in active_receipts {
        let blob = encode_entries(entries);
        let cost_blob = encode_pair(*cost);
        conn.execute(
            "INSERT INTO temp.quota_receipts (auth_receipt_id, entries_blob, cost, locked) VALUES (?1, ?2, ?3, ?4)",
            params![
                receipt_id.as_bytes().as_slice(),
                blob,
                cost_blob.as_slice(),
                i64::from(*locked),
            ],
        )
        .map_err(storage)?;
    }
    Ok(())
}

/// Export all quota pools and active reservations via indexed PK range queries (zero FullscanStep).
pub(super) fn snapshot_all(
    conn: &Connection,
) -> Result<
    (
        Vec<capgate_crypto::snapshot::SnapshotQuotaPool>,
        Vec<capgate_crypto::snapshot::SnapshotQuotaReceipt>,
    ),
    RuntimeError,
> {
    let mut pools = Vec::new();
    let mut p_stmt = conn
        .prepare(
            "SELECT tombstone_key, settled, reserved, released FROM temp.quota_pools \
             WHERE tombstone_key >= X'' ORDER BY tombstone_key",
        )
        .map_err(storage)?;
    let mut p_rows = p_stmt.query([]).map_err(storage)?;
    while let Some(row) = p_rows.next().map_err(storage)? {
        let tk: Vec<u8> = row.get(0).map_err(storage)?;
        let s: Vec<u8> = row.get(1).map_err(storage)?;
        let r: Vec<u8> = row.get(2).map_err(storage)?;
        let rel: Vec<u8> = row.get(3).map_err(storage)?;
        pools.push(capgate_crypto::snapshot::SnapshotQuotaPool::new(
            tk,
            decode_pair(&s)?,
            decode_pair(&r)?,
            decode_pair(&rel)?,
        ));
    }
    let mut receipts = Vec::new();
    let mut r_stmt = conn
        .prepare(
            "SELECT auth_receipt_id, entries_blob, cost, locked FROM temp.quota_receipts \
             WHERE auth_receipt_id >= X'' ORDER BY auth_receipt_id",
        )
        .map_err(storage)?;
    let mut r_rows = r_stmt.query([]).map_err(storage)?;
    while let Some(row) = r_rows.next().map_err(storage)? {
        let rid = ObjectId::from_bytes(row.get(0).map_err(storage)?)?;
        let entries_raw: Vec<u8> = row.get(1).map_err(storage)?;
        let cost_raw: Vec<u8> = row.get(2).map_err(storage)?;
        let locked: i64 = row.get(3).map_err(storage)?;
        receipts.push(capgate_crypto::snapshot::SnapshotQuotaReceipt::new(
            rid,
            decode_entries(&entries_raw)?,
            decode_pair(&cost_raw)?,
            locked != 0,
        )?);
    }
    Ok((pools, receipts))
}

fn rebuild_auth_row(
    body: &[u8],
    deployment: &Deployment,
    pools: &mut BTreeMap<Vec<u8>, QuotaPoolCounts>,
    active_receipts: &mut BTreeMap<ObjectId, ReceiptReservation>,
) -> Result<(), RuntimeError> {
    let auth = AuthRecordBody::decode_exact(body)?;
    if auth.request_kind != RequestKind::Action {
        return Ok(());
    }
    let (_, dp) = decode_envelope(&auth.decision)?;
    if DecisionFrameV1::decode_exact(dp)?.decision != DecisionKind::Allow {
        return Ok(());
    }
    let (env_kind, req_payload) = decode_envelope(&auth.eval_request)?;
    if env_kind != EnvelopeKind::EvaluateActionV2 {
        return Ok(());
    }
    let cost = *EvaluateActionRequestV2::decode_exact(req_payload)?.req_cost();
    let sub = ActionSubmission::decode_exact(&auth.evidence)?;
    let root_kid = sub.chain().hops()[0].body().parent_kid;
    let mut entries = Vec::new();
    for hop_rec in sub.chain().hops() {
        if hop_rec.quotas().is_empty() {
            continue;
        }
        let mask = hop_rec
            .quotas()
            .iter()
            .fold(0u8, |acc, q| acc | (1u8 << q.slot_id()));
        let tk = tombstone_db_key(&TombstoneKey::from_hop(
            deployment,
            root_kid,
            hop_rec.body(),
        ));
        apply_reserve(pools.entry(tk.clone()).or_default(), mask, cost)?;
        entries.push((tk, mask));
    }
    active_receipts.insert(auth.receipt_id, (entries, cost, false));
    Ok(())
}

fn rebuild_exec_row(
    body: &[u8],
    pools: &mut BTreeMap<Vec<u8>, QuotaPoolCounts>,
    active_receipts: &mut BTreeMap<ObjectId, ReceiptReservation>,
) -> Result<(), RuntimeError> {
    let exec = ExecRecordBody::decode_exact(body)?;
    if matches!(exec.outcome, ExecOutcome::TimedOut | ExecOutcome::Unknown) {
        if let Some(entry) = active_receipts.get_mut(&exec.auth_receipt_id) {
            entry.2 = true;
        }
        return Ok(());
    }
    let Some((entries, cost, _)) = active_receipts.remove(&exec.auth_receipt_id) else {
        return Ok(());
    };
    for (tk, mask) in entries {
        let pool = pools
            .get_mut(&tk)
            .ok_or_else(|| RuntimeError::State("missing quota pool on exec replay".into()))?;
        match exec.outcome {
            ExecOutcome::Succeeded => apply_settle(pool, mask, cost)?,
            ExecOutcome::NotExecuted | ExecOutcome::PreconditionFailed | ExecOutcome::Failed => {
                apply_release(pool, mask, cost)?;
            }
            ExecOutcome::TimedOut | ExecOutcome::Unknown => unreachable!(),
        }
    }
    Ok(())
}

fn rebuild_reconcile_row(
    body: &[u8],
    pools: &mut BTreeMap<Vec<u8>, QuotaPoolCounts>,
    active_receipts: &mut BTreeMap<ObjectId, ReceiptReservation>,
) -> Result<(), RuntimeError> {
    let rec = ReconcileRecordBody::decode_exact(body)?;
    let Some((entries, cost, locked)) = active_receipts.remove(&rec.auth_receipt_id()) else {
        return Ok(());
    };
    if !locked {
        return Err(RuntimeError::State(
            "reconcile record targets a receipt that was not locked as Unknown/TimedOut".into(),
        ));
    }
    for (tk, mask) in entries {
        let pool = pools
            .get_mut(&tk)
            .ok_or_else(|| RuntimeError::State("missing quota pool on reconcile replay".into()))?;
        match rec.resolved_outcome() {
            ExecOutcome::Succeeded => apply_settle(pool, mask, cost)?,
            ExecOutcome::Failed => apply_release(pool, mask, cost)?,
            _ => {
                return Err(RuntimeError::State(
                    "invalid resolved_outcome in Reconcile record".into(),
                ));
            }
        }
    }
    Ok(())
}

fn load_pool_row(conn: &Connection, tk: &[u8]) -> Result<QuotaPoolCounts, RuntimeError> {
    let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT settled, reserved, released FROM temp.quota_pools WHERE tombstone_key = ?1",
            params![tk],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(storage)?;
    match row {
        Some((s, r, rel)) => Ok(QuotaPoolCounts {
            settled: decode_pair(&s)?,
            reserved: decode_pair(&r)?,
            released: decode_pair(&rel)?,
        }),
        None => Ok(QuotaPoolCounts::default()),
    }
}

fn write_pool_row(
    conn: &Connection,
    tk: &[u8],
    counts: &QuotaPoolCounts,
) -> Result<(), RuntimeError> {
    let s = encode_pair(counts.settled);
    let r = encode_pair(counts.reserved);
    let rel = encode_pair(counts.released);
    conn.execute(
        "INSERT INTO temp.quota_pools (tombstone_key, settled, reserved, released)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(tombstone_key) DO UPDATE SET
             settled = excluded.settled,
             reserved = excluded.reserved,
             released = excluded.released",
        params![tk, s.as_slice(), r.as_slice(), rel.as_slice()],
    )
    .map_err(storage)?;
    Ok(())
}

pub(crate) fn usage(
    conn: &Connection,
    tombstone: &TombstoneKey,
) -> Result<QuotaPoolCounts, RuntimeError> {
    load_pool_row(conn, &tombstone_db_key(tombstone))
}

/// Load `[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS]` active usage (`settled + reserved`, optionally
/// excluding `exclude_self` during `Tx2` dispatch recheck) for `verified`.
pub(crate) fn for_chain(
    conn: &Connection,
    verified: &VerifiedAction,
    exclude_self: Option<[u64; MAX_QUOTA_SLOTS]>,
) -> Result<[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS], RuntimeError> {
    let mut out = [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS];
    for (i, hop_rec) in verified.submission().chain().hops().iter().enumerate() {
        if hop_rec.quotas().is_empty() {
            continue;
        }
        let tk = tombstone_db_key(&verified.chain().tombstones[i]);
        let active = load_pool_row(conn, &tk)?.active_used()?;
        for q in hop_rec.quotas() {
            let s = q.slot_id() as usize;
            out[i][s] = if let Some(ex) = exclude_self {
                active[s].checked_sub(ex[s]).ok_or_else(|| {
                    RuntimeError::State("quota reservation underflow on dispatch recheck".into())
                })?
            } else {
                active[s]
            };
        }
    }
    Ok(out)
}

/// Record `Tx1` reservation across all metered hops in `verified` when `verified.requires_v2_eval()`.
pub(crate) fn reserve(
    tx: &Transaction<'_>,
    auth_receipt_id: ObjectId,
    verified: &VerifiedAction,
    cost: [u64; MAX_QUOTA_SLOTS],
) -> Result<(), RuntimeError> {
    if !verified.requires_v2_eval() {
        return Ok(());
    }
    let mut entries = Vec::new();
    for (i, hop_rec) in verified.submission().chain().hops().iter().enumerate() {
        if hop_rec.quotas().is_empty() {
            continue;
        }
        let mut mask = 0u8;
        for q in hop_rec.quotas() {
            mask |= 1u8 << q.slot_id();
        }
        let tk = tombstone_db_key(&verified.chain().tombstones[i]);
        let mut counts = load_pool_row(tx, &tk)?;
        apply_reserve(&mut counts, mask, cost)?;
        write_pool_row(tx, &tk, &counts)?;
        entries.push((tk, mask));
    }
    let blob = encode_entries(&entries);
    let cost_blob = encode_pair(cost);
    tx.execute(
        "INSERT INTO temp.quota_receipts (auth_receipt_id, entries_blob, cost) VALUES (?1, ?2, ?3)",
        params![
            auth_receipt_id.as_bytes().as_slice(),
            blob,
            cost_blob.as_slice()
        ],
    )
    .map_err(storage)?;
    Ok(())
}

/// Read the `Tx1` committed `req_cost` for `auth_receipt_id` during `Tx2` dispatch recheck.
pub(crate) fn reserved_for_receipt(
    conn: &Connection,
    auth_receipt_id: ObjectId,
) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
    let cost_bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT cost FROM temp.quota_receipts WHERE auth_receipt_id = ?1",
            params![auth_receipt_id.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    match cost_bytes {
        Some(raw) => decode_pair(&raw),
        None => Ok([0u64; MAX_QUOTA_SLOTS]),
    }
}

type ReceiptQuotaEntry = (Vec<HopQuotaEntry>, [u64; MAX_QUOTA_SLOTS]);

fn take_receipt_entry(
    tx: &Transaction<'_>,
    auth_receipt_id: ObjectId,
) -> Result<Option<ReceiptQuotaEntry>, RuntimeError> {
    let row: Option<(Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT entries_blob, cost FROM temp.quota_receipts WHERE auth_receipt_id = ?1",
            params![auth_receipt_id.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(storage)?;
    let Some((entries_blob, cost_blob)) = row else {
        return Ok(None);
    };
    tx.execute(
        "DELETE FROM temp.quota_receipts WHERE auth_receipt_id = ?1",
        params![auth_receipt_id.as_bytes().as_slice()],
    )
    .map_err(storage)?;
    Ok(Some((
        decode_entries(&entries_blob)?,
        decode_pair(&cost_blob)?,
    )))
}

/// Convert active or reconciled reservation for `auth_receipt_id` into `settled` (`ExecOutcome::Succeeded`).
pub(crate) fn settle(tx: &Transaction<'_>, auth_receipt_id: ObjectId) -> Result<(), RuntimeError> {
    let Some((entries, cost)) = take_receipt_entry(tx, auth_receipt_id)? else {
        return Ok(());
    };
    for (tk, mask) in entries {
        let mut counts = load_pool_row(tx, &tk)?;
        apply_settle(&mut counts, mask, cost)?;
        write_pool_row(tx, &tk, &counts)?;
    }
    Ok(())
}

/// Release active or reconciled reservation for `auth_receipt_id` into `released`
/// (`NotExecuted | PreconditionFailed | Failed`).
pub(crate) fn release(tx: &Transaction<'_>, auth_receipt_id: ObjectId) -> Result<(), RuntimeError> {
    let Some((entries, cost)) = take_receipt_entry(tx, auth_receipt_id)? else {
        return Ok(());
    };
    for (tk, mask) in entries {
        let mut counts = load_pool_row(tx, &tk)?;
        apply_release(&mut counts, mask, cost)?;
        write_pool_row(tx, &tk, &counts)?;
    }
    Ok(())
}

/// Mark an `Unknown` or `TimedOut` receipt reservation as locked in `temp.quota_receipts` so its
/// `reserved` units remain held until a post-uncertainty `RecordDomain::Reconcile` settles or releases them.
pub(crate) fn lock_terminal(
    tx: &Transaction<'_>,
    auth_receipt_id: ObjectId,
) -> Result<(), RuntimeError> {
    tx.execute(
        "UPDATE temp.quota_receipts SET locked = 1 WHERE auth_receipt_id = ?1",
        params![auth_receipt_id.as_bytes().as_slice()],
    )
    .map_err(storage)?;
    Ok(())
}
