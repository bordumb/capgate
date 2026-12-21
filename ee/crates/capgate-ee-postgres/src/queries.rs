//! Transactional PostgreSQL row queries and mutations for `PostgresStateBackend`.

use crate::schema::{
    MeteredHopEntry, collect_metered_hops, decode_fixed, decode_metered_entries, decode_pair_le,
    decode_u64_le, encode_metered_entries, encode_pair_le, encode_u64_le, from_pg_i64, pg_err,
    to_pg_i64, tombstone_db_key,
};
use capgate_crypto::{
    TombstoneKey, ValidatedEpoch, VerifiedAction, expand_key_kids, key_id, owned_base_components,
};
use capgate_protocol::{
    AuthRecordBody, CanonicalName, DecisionFrameV1, DelegationChain, ExecOutcome, MAX_HOPS,
    MAX_QUOTA_SLOTS, ObjectId, ParsedRecord, ParsedSignedHop, PolicyRecord, RecordDomain,
    RevokeSubmission, TrustBundle, TrustRole, decode_envelope,
};
use capgate_runtime::{
    ActionResult, AttemptError, EpochError, QuotaPoolCounts, RuntimeError, StoredAttempt,
    StoredAttemptState, TrustSnapshot,
};
use postgres::{GenericClient, Transaction};
use std::collections::BTreeMap;

pub(crate) struct LockedHead {
    pub current_epoch: u64,
    pub clock_hwm: u64,
    pub prev_log_index: u64,
    pub prev_record_hash: [u8; 64],
    pub non_checkpoint_since_last: u64,
}

pub(crate) fn lock_deployment_head(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    lock_for_update: bool,
) -> Result<LockedHead, RuntimeError> {
    let sql = if lock_for_update {
        "SELECT current_epoch, clock_hwm, log_index, head_record_hash, non_checkpoint_since_last \
         FROM deployment_heads WHERE deployment_bytes = $1 FOR UPDATE"
    } else {
        "SELECT current_epoch, clock_hwm, log_index, head_record_hash, non_checkpoint_since_last \
         FROM deployment_heads WHERE deployment_bytes = $1"
    };
    let row = tx
        .query_opt(sql, &[&dep_bytes])
        .map_err(pg_err)?
        .ok_or_else(|| RuntimeError::State("unprovisioned deployment in postgres".into()))?;
    Ok(LockedHead {
        current_epoch: from_pg_i64(row.get(0), "current_epoch")?,
        clock_hwm: decode_u64_le(row.get(1), "clock_hwm")?,
        prev_log_index: from_pg_i64(row.get(2), "log_index")?,
        prev_record_hash: decode_fixed(row.get(3), "head_record_hash")?,
        non_checkpoint_since_last: from_pg_i64(row.get(4), "non_checkpoint_since_last")?,
    })
}

pub(crate) fn load_epoch_and_window<C: GenericClient>(
    client: &mut C,
    dep_bytes: &[u8],
    epoch_num: u64,
) -> Result<(ValidatedEpoch, (u64, u64)), RuntimeError> {
    let ep_i64 = to_pg_i64(epoch_num, "epoch")?;
    let row = client
        .query_opt(
            "SELECT policy_bytes, trust_bytes, valid_from, valid_until \
             FROM epochs WHERE deployment_bytes = $1 AND epoch = $2",
            &[&dep_bytes, &ep_i64],
        )
        .map_err(pg_err)?
        .ok_or_else(|| RuntimeError::State("missing active epoch in postgres".into()))?;
    let policy = PolicyRecord::decode_exact(row.get(0))?;
    let trust = TrustBundle::decode_exact(row.get(1))?;
    let validated = ValidatedEpoch::validate(policy, trust)?;
    let from = decode_u64_le(row.get(2), "valid_from")?;
    let until = decode_u64_le(row.get(3), "valid_until")?;
    Ok((validated, (from, until)))
}

pub(crate) fn load_trust_snapshot<C: GenericClient>(
    client: &mut C,
    dep_bytes: &[u8],
    signer_kid: [u8; 32],
    epoch: &ValidatedEpoch,
    chain: Option<&DelegationChain>,
) -> Result<TrustSnapshot, RuntimeError> {
    let mut keys = vec![signer_kid];
    if let Some(c) = chain {
        collect_chain_trust_keys(epoch, c, &mut keys);
    }
    let mut snap = TrustSnapshot::default();
    for kid in keys {
        let kid_slice = kid.as_slice();
        if let Some(row) = client
            .query_opt(
                "SELECT cutoff FROM historical_trust WHERE deployment_bytes = $1 AND kid = $2",
                &[&dep_bytes, &kid_slice],
            )
            .map_err(pg_err)?
        {
            snap.trusted.insert(kid);
            let cutoff = decode_u64_le(row.get(0), "cutoff")?;
            if cutoff != 0 {
                snap.revoked.insert(kid, cutoff);
            }
        }
    }
    Ok(snap)
}

fn collect_chain_trust_keys(
    epoch: &ValidatedEpoch,
    chain: &DelegationChain,
    keys: &mut Vec<[u8; 32]>,
) {
    let hops = chain.hops();
    push_root_with_members(epoch, hops[0].body().parent_kid, keys);
    for h in hops {
        keys.extend(expand_key_kids(&h.body().child));
        for dep in h.dependencies() {
            push_root_with_members(epoch, *dep.root_kid(), keys);
        }
    }
}

fn push_root_with_members(epoch: &ValidatedEpoch, root_kid: [u8; 32], keys: &mut Vec<[u8; 32]>) {
    keys.push(root_kid);
    if let Some(re) = epoch
        .entries()
        .iter()
        .find(|e| e.role == TrustRole::Root && key_id(&e.key) == root_kid)
    {
        keys.extend(expand_key_kids(&re.key));
    }
}

pub(crate) fn load_component_owners(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    hops: &[ParsedSignedHop],
) -> Result<BTreeMap<Vec<u8>, [u8; 32]>, RuntimeError> {
    let mut owners = BTreeMap::new();
    for hop in hops {
        for (component, _) in owned_base_components(&hop.body().child) {
            if owners.contains_key(&component) {
                continue;
            }
            let comp_slice = component.as_slice();
            if let Some(row) = tx
                .query_opt(
                    "SELECT owner_kid FROM component_owners WHERE deployment_bytes = $1 AND component = $2",
                    &[&dep_bytes, &comp_slice],
                )
                .map_err(pg_err)?
            {
                owners.insert(component, decode_fixed(row.get(0), "owner_kid")?);
            }
        }
    }
    Ok(owners)
}

pub(crate) fn record_hop_components(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    hops: &[ParsedSignedHop],
) -> Result<(), RuntimeError> {
    for hop in hops {
        for (component, owner_kid) in owned_base_components(&hop.body().child) {
            record_single_component(tx, dep_bytes, &component, &owner_kid)?;
        }
    }
    Ok(())
}

pub(crate) fn record_single_component<C: GenericClient>(
    client: &mut C,
    dep_bytes: &[u8],
    component: &[u8],
    owner_kid: &[u8; 32],
) -> Result<(), RuntimeError> {
    let owner_slice = owner_kid.as_slice();
    let changed = client
        .execute(
            "INSERT INTO component_owners (deployment_bytes, component, owner_kid) \
             VALUES ($1, $2, $3) ON CONFLICT (deployment_bytes, component) DO NOTHING",
            &[&dep_bytes, &component, &owner_slice],
        )
        .map_err(pg_err)?;
    if changed == 0 {
        let row = client
            .query_one(
                "SELECT owner_kid FROM component_owners WHERE deployment_bytes = $1 AND component = $2",
                &[&dep_bytes, &component],
            )
            .map_err(pg_err)?;
        let existing: [u8; 32] = decode_fixed(row.get(0), "owner_kid")?;
        if &existing != owner_kid {
            return Err(RuntimeError::Epoch(EpochError::ConflictingOwner));
        }
    }
    Ok(())
}

pub(crate) fn bind_or_verify_root(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    root_kid: &[u8; 32],
    chain_id: ObjectId,
    hop0: &[u8],
    conflict_msg: &'static str,
) -> Result<(), RuntimeError> {
    let rkid = root_kid.as_slice();
    let cid = chain_id.as_bytes().as_slice();
    let existing = tx
        .query_opt(
            "SELECT hop0_bytes FROM root_bindings \
             WHERE deployment_bytes = $1 AND root_kid = $2 AND chain_id = $3",
            &[&dep_bytes, &rkid, &cid],
        )
        .map_err(pg_err)?;
    match existing {
        Some(row) => {
            let stored: &[u8] = row.get(0);
            if stored != hop0 {
                return Err(RuntimeError::Conflict(conflict_msg));
            }
            Ok(())
        }
        None => {
            tx.execute(
                "INSERT INTO root_bindings (deployment_bytes, root_kid, chain_id, hop0_bytes) \
                 VALUES ($1, $2, $3, $4)",
                &[&dep_bytes, &rkid, &cid, &hop0],
            )
            .map_err(pg_err)?;
            Ok(())
        }
    }
}

pub(crate) fn lookup_replayed_action(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    sk: &[u8],
    action_id: ObjectId,
    submission_bytes: &[u8],
) -> Result<Option<(ObjectId, DecisionFrameV1)>, RuntimeError> {
    let aid = action_id.as_bytes().as_slice();
    let Some(row) = tx
        .query_opt(
            "SELECT submission_bytes, auth_record FROM action_ids \
             WHERE deployment_bytes = $1 AND stream_key = $2 AND action_id = $3",
            &[&dep_bytes, &sk, &aid],
        )
        .map_err(pg_err)?
    else {
        return Ok(None);
    };
    let orig_sub: &[u8] = row.get(0);
    if orig_sub != submission_bytes {
        return Err(RuntimeError::ActionIdReuse);
    }
    let orig_rec: &[u8] = row.get(1);
    let (_, body, _) = ParsedRecord::peek_header(orig_rec)?;
    let auth = AuthRecordBody::decode_exact(&body)?;
    let (_, dp) = decode_envelope(&auth.decision)?;
    Ok(Some((auth.receipt_id, DecisionFrameV1::decode_exact(dp)?)))
}

pub(crate) fn lookup_replayed_revoke(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    sub: &RevokeSubmission,
    revoke_bytes: &[u8],
) -> Result<Option<ActionResult>, RuntimeError> {
    let ikid = sub.order().issuer_kid.as_slice();
    let oid = sub.order().order_id.as_bytes().as_slice();
    let Some(row) = tx
        .query_opt(
            "SELECT submission_bytes, auth_record FROM order_ids \
             WHERE deployment_bytes = $1 AND issuer_kid = $2 AND order_id = $3",
            &[&dep_bytes, &ikid, &oid],
        )
        .map_err(pg_err)?
    else {
        return Ok(None);
    };
    let orig_sub: &[u8] = row.get(0);
    if orig_sub != revoke_bytes {
        return Err(RuntimeError::OrderIdReuse);
    }
    let orig_rec: &[u8] = row.get(1);
    let (_, body, _) = ParsedRecord::peek_header(orig_rec)?;
    let auth = AuthRecordBody::decode_exact(&body)?;
    let (_, dp) = decode_envelope(&auth.decision)?;
    Ok(Some(ActionResult {
        auth_receipt_id: auth.receipt_id,
        decision: DecisionFrameV1::decode_exact(dp)?,
        replayed: true,
        outcome: None,
        output: None,
    }))
}

pub(crate) fn any_tombstone_set(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    tombstones: &[TombstoneKey],
) -> Result<bool, RuntimeError> {
    for t in tombstones {
        let tk = tombstone_db_key(t);
        if tombstone_exists(tx, dep_bytes, &tk)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn tombstone_exists(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    tk: &[u8],
) -> Result<bool, RuntimeError> {
    Ok(tx
        .query_opt(
            "SELECT 1 FROM tombstones WHERE deployment_bytes = $1 AND tombstone_key = $2",
            &[&dep_bytes, &tk],
        )
        .map_err(pg_err)?
        .is_some())
}

pub(crate) fn load_stream_seq<C: GenericClient>(
    client: &mut C,
    dep_bytes: &[u8],
    sk: &[u8],
) -> Result<u64, RuntimeError> {
    match client
        .query_opt(
            "SELECT seq FROM streams WHERE deployment_bytes = $1 AND stream_key = $2",
            &[&dep_bytes, &sk],
        )
        .map_err(pg_err)?
    {
        Some(row) => decode_u64_le(row.get(0), "stream.seq"),
        None => Ok(0),
    }
}

pub(crate) fn append_log_and_advance_head(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    log_index: u64,
    domain: RecordDomain,
    record_bytes: &[u8],
    record_hash: &[u8; 64],
    now: u64,
) -> Result<(), RuntimeError> {
    let idx_i64 = to_pg_i64(log_index, "log_index")?;
    let dom_i16 = i16::from(domain as u8);
    let hash_slice = record_hash.as_slice();
    tx.execute(
        "INSERT INTO log (deployment_bytes, log_index, domain, record_bytes, record_hash) \
         VALUES ($1, $2, $3, $4, $5)",
        &[&dep_bytes, &idx_i64, &dom_i16, &record_bytes, &hash_slice],
    )
    .map_err(pg_err)?;

    let row = tx
        .query_one(
            "SELECT clock_hwm, non_checkpoint_since_last FROM deployment_heads WHERE deployment_bytes = $1",
            &[&dep_bytes],
        )
        .map_err(pg_err)?;
    let prev_hwm = decode_u64_le(row.get(0), "clock_hwm")?;
    let next_hwm = encode_u64_le(prev_hwm.max(now));
    let prev_non_cp = from_pg_i64(row.get(1), "non_checkpoint_since_last")?;
    let is_cp = domain == RecordDomain::Checkpoint;
    let next_non_cp = if is_cp {
        0i64
    } else {
        to_pg_i64(prev_non_cp + 1, "non_checkpoint_since_last")?
    };
    let next_hwm_slice = next_hwm.as_slice();
    tx.execute(
        "UPDATE deployment_heads \
         SET log_index = $2, head_record_hash = $3, clock_hwm = $4, \
             non_checkpoint_since_last = $5, \
             checkpoint_required = CASE WHEN $6 THEN FALSE ELSE checkpoint_required END \
         WHERE deployment_bytes = $1",
        &[
            &dep_bytes,
            &idx_i64,
            &hash_slice,
            &next_hwm_slice,
            &next_non_cp,
            &is_cp,
        ],
    )
    .map_err(pg_err)?;
    Ok(())
}

pub(crate) fn load_pool_counts<C: GenericClient>(
    client: &mut C,
    dep_bytes: &[u8],
    tk: &[u8],
) -> Result<QuotaPoolCounts, RuntimeError> {
    let Some(row) = client
        .query_opt(
            "SELECT settled, reserved, released FROM meter_pools \
             WHERE deployment_bytes = $1 AND tombstone_key = $2",
            &[&dep_bytes, &tk],
        )
        .map_err(pg_err)?
    else {
        return Ok(QuotaPoolCounts::default());
    };
    Ok(QuotaPoolCounts {
        settled: decode_pair_le(row.get(0), "meter_pools.settled")?,
        reserved: decode_pair_le(row.get(1), "meter_pools.reserved")?,
        released: decode_pair_le(row.get(2), "meter_pools.released")?,
    })
}

pub(crate) fn save_pool_counts(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    tk: &[u8],
    counts: &QuotaPoolCounts,
) -> Result<(), RuntimeError> {
    let s = encode_pair_le(counts.settled);
    let r = encode_pair_le(counts.reserved);
    let rel = encode_pair_le(counts.released);
    tx.execute(
        "INSERT INTO meter_pools (deployment_bytes, tombstone_key, settled, reserved, released) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (deployment_bytes, tombstone_key) \
         DO UPDATE SET settled = EXCLUDED.settled, reserved = EXCLUDED.reserved, released = EXCLUDED.released",
        &[&dep_bytes, &tk, &s.as_slice(), &r.as_slice(), &rel.as_slice()],
    )
    .map_err(pg_err)?;
    Ok(())
}

pub(crate) fn quota_for_chain(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    verified: &VerifiedAction,
    exclude_own_reservation: Option<[u64; MAX_QUOTA_SLOTS]>,
) -> Result<[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS], RuntimeError> {
    let mut used = [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS];
    for (i, (hop, tk)) in verified
        .submission()
        .chain()
        .hops()
        .iter()
        .zip(verified.chain().tombstones.iter())
        .enumerate()
    {
        if hop.quotas().is_empty() {
            continue;
        }
        let counts = load_pool_counts(tx, dep_bytes, &tombstone_db_key(tk))?;
        for q in hop.quotas() {
            let s = q.slot_id() as usize;
            let mut res = counts.reserved[s];
            if let Some(own) = exclude_own_reservation {
                res = res.checked_sub(own[s]).ok_or_else(|| {
                    RuntimeError::State("meter_pools reserved underflow on dispatch recheck".into())
                })?;
            }
            used[i][s] = counts.settled[s]
                .checked_add(res)
                .ok_or_else(|| RuntimeError::State("meter_pools usage overflow".into()))?;
        }
    }
    Ok(used)
}

pub(crate) fn reserve_quota(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    auth_receipt_id: ObjectId,
    verified: &VerifiedAction,
    cost: [u64; MAX_QUOTA_SLOTS],
) -> Result<(), RuntimeError> {
    if !verified.requires_v2_eval() {
        return Ok(());
    }
    let entries = collect_metered_hops(verified);
    if entries.is_empty() {
        return Ok(());
    }
    for e in &entries {
        let mut counts = load_pool_counts(tx, dep_bytes, &e.tombstone_bytes)?;
        for (s, &unit_cost) in cost.iter().enumerate() {
            if e.active[s] {
                counts.reserved[s] = counts.reserved[s]
                    .checked_add(unit_cost)
                    .ok_or_else(|| RuntimeError::State("meter reservation overflow".into()))?;
            }
        }
        save_pool_counts(tx, dep_bytes, &e.tombstone_bytes, &counts)?;
    }
    let entries_blob = encode_metered_entries(&entries);
    let cost_blob = encode_pair_le(cost);
    let rid = auth_receipt_id.as_bytes().as_slice();
    tx.execute(
        "INSERT INTO meter_reservations (deployment_bytes, auth_receipt_id, entries_blob, cost, locked) \
         VALUES ($1, $2, $3, $4, FALSE)",
        &[&dep_bytes, &rid, &entries_blob.as_slice(), &cost_blob.as_slice()],
    )
    .map_err(pg_err)?;
    Ok(())
}

pub(crate) fn settle_or_release_quota(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    auth_receipt_id: ObjectId,
    settle: bool,
) -> Result<(), RuntimeError> {
    let Some((entries, cost)) = take_meter_reservation(tx, dep_bytes, auth_receipt_id)? else {
        return Ok(());
    };
    for e in &entries {
        let mut counts = load_pool_counts(tx, dep_bytes, &e.tombstone_bytes)?;
        for (s, &unit_cost) in cost.iter().enumerate() {
            if !e.active[s] {
                continue;
            }
            counts.reserved[s] = counts.reserved[s]
                .checked_sub(unit_cost)
                .ok_or_else(|| RuntimeError::State("meter reservation underflow".into()))?;
            let target = if settle {
                &mut counts.settled[s]
            } else {
                &mut counts.released[s]
            };
            *target = target
                .checked_add(unit_cost)
                .ok_or_else(|| RuntimeError::State("meter counter overflow".into()))?;
        }
        save_pool_counts(tx, dep_bytes, &e.tombstone_bytes, &counts)?;
    }
    Ok(())
}

pub(crate) fn lock_terminal_quota(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    auth_receipt_id: ObjectId,
) -> Result<(), RuntimeError> {
    let rid = auth_receipt_id.as_bytes().as_slice();
    tx.execute(
        "UPDATE meter_reservations SET locked = TRUE \
         WHERE deployment_bytes = $1 AND auth_receipt_id = $2",
        &[&dep_bytes, &rid],
    )
    .map_err(pg_err)?;
    Ok(())
}

type PgMeterReservation = (Vec<MeteredHopEntry>, [u64; MAX_QUOTA_SLOTS]);

fn take_meter_reservation(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    auth_receipt_id: ObjectId,
) -> Result<Option<PgMeterReservation>, RuntimeError> {
    let rid = auth_receipt_id.as_bytes().as_slice();
    let Some(row) = tx
        .query_opt(
            "DELETE FROM meter_reservations \
             WHERE deployment_bytes = $1 AND auth_receipt_id = $2 \
             RETURNING entries_blob, cost",
            &[&dep_bytes, &rid],
        )
        .map_err(pg_err)?
    else {
        return Ok(None);
    };
    Ok(Some((
        decode_metered_entries(row.get(0))?,
        decode_pair_le(row.get(1), "meter_reservations.cost")?,
    )))
}

pub(crate) fn load_reserved_for_receipt(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    auth_receipt_id: ObjectId,
) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
    let rid = auth_receipt_id.as_bytes().as_slice();
    match tx
        .query_opt(
            "SELECT cost FROM meter_reservations WHERE deployment_bytes = $1 AND auth_receipt_id = $2",
            &[&dep_bytes, &rid],
        )
        .map_err(pg_err)?
    {
        Some(row) => decode_pair_le(row.get(0), "meter_reservations.cost"),
        None => Ok([0u64; MAX_QUOTA_SLOTS]),
    }
}

pub(crate) fn load_stored_attempt(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    id: ObjectId,
) -> Result<StoredAttempt, RuntimeError> {
    let rid = id.as_bytes().as_slice();
    let row = tx
        .query_opt(
            "SELECT auth_receipt_id, attempt_id, status, executor_id, started_at, \
                    terminal_outcome, reconciled, submission_bytes, call_bytes \
             FROM attempts WHERE deployment_bytes = $1 AND auth_receipt_id = $2",
            &[&dep_bytes, &rid],
        )
        .map_err(pg_err)?
        .ok_or(RuntimeError::Attempt(AttemptError::Missing))?;
    let auth_receipt_id = ObjectId::from_bytes(decode_fixed(row.get(0), "auth_receipt_id")?)?;
    let attempt_id = ObjectId::from_bytes(decode_fixed(row.get(1), "attempt_id")?)?;
    let status: &str = row.get(2);
    let exec_opt: Option<String> = row.get(3);
    let started_opt: Option<Vec<u8>> = row.get(4);
    let outcome_opt: Option<i16> = row.get(5);
    let reconciled: bool = row.get(6);
    let submission_bytes: Vec<u8> = row.get(7);
    let call_bytes: Vec<u8> = row.get(8);
    let state = parse_attempt_state(status, exec_opt, started_opt, outcome_opt, reconciled)?;
    let reserved_cost = load_reserved_for_receipt(tx, dep_bytes, auth_receipt_id)?;
    Ok(StoredAttempt {
        auth_receipt_id,
        attempt_id,
        state,
        submission_bytes,
        call_bytes,
        reserved_cost,
    })
}

fn parse_attempt_state(
    status: &str,
    exec_opt: Option<String>,
    started_opt: Option<Vec<u8>>,
    outcome_opt: Option<i16>,
    reconciled: bool,
) -> Result<StoredAttemptState, RuntimeError> {
    match status {
        "PENDING" if exec_opt.is_none() && started_opt.is_none() => Ok(StoredAttemptState::Pending),
        "CLAIMED" => {
            let raw_exec = exec_opt.ok_or(RuntimeError::Attempt(AttemptError::InvalidShape))?;
            let raw_start = started_opt.ok_or(RuntimeError::Attempt(AttemptError::InvalidShape))?;
            Ok(StoredAttemptState::Claimed {
                executor: CanonicalName::parse(&raw_exec)
                    .map_err(|_| RuntimeError::Attempt(AttemptError::InvalidShape))?,
                started_at: decode_u64_le(&raw_start, "attempts.started_at")?,
            })
        }
        "TERMINAL" => {
            let raw_code = outcome_opt.ok_or(RuntimeError::Attempt(AttemptError::InvalidShape))?;
            let code = u8::try_from(raw_code)
                .ok()
                .and_then(ExecOutcome::from_u8)
                .ok_or(RuntimeError::Attempt(AttemptError::InvalidShape))?;
            let executor = match exec_opt {
                Some(raw) => Some(
                    CanonicalName::parse(&raw)
                        .map_err(|_| RuntimeError::Attempt(AttemptError::InvalidShape))?,
                ),
                None => None,
            };
            let started_at = match started_opt {
                Some(raw) => Some(decode_u64_le(&raw, "attempts.started_at")?),
                None => None,
            };
            Ok(StoredAttemptState::Terminal {
                executor,
                started_at,
                outcome: code,
                reconciled,
            })
        }
        _ => Err(RuntimeError::Attempt(AttemptError::InvalidShape)),
    }
}
