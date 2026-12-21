//! PostgreSQL schema DDL and canonical key/value encodings for `PostgresStateBackend`
//! (`EE Spec 0001 §4.3`). Zero provider-specific columns exist in any fleet table.

use capgate_crypto::{StreamKey, TombstoneKey, VerifiedAction};
use capgate_protocol::{MAX_QUOTA_SLOTS, ProtocolError, Reader, Writer};
use capgate_runtime::RuntimeError;

pub(crate) const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS deployment_heads (
    deployment_bytes BYTEA PRIMARY KEY,
    audience TEXT NOT NULL,
    workspace_id BYTEA NOT NULL,
    current_epoch BIGINT NOT NULL,
    clock_hwm BYTEA NOT NULL,
    log_index BIGINT NOT NULL,
    head_record_hash BYTEA NOT NULL,
    non_checkpoint_since_last BIGINT NOT NULL,
    checkpoint_required BOOLEAN NOT NULL,
    export_halted BOOLEAN NOT NULL
);

CREATE TABLE IF NOT EXISTS epochs (
    deployment_bytes BYTEA NOT NULL,
    epoch BIGINT NOT NULL,
    policy_bytes BYTEA NOT NULL,
    trust_bytes BYTEA NOT NULL,
    policy_digest BYTEA NOT NULL,
    valid_from BYTEA NOT NULL,
    valid_until BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, epoch),
    UNIQUE (deployment_bytes, policy_digest)
);

CREATE TABLE IF NOT EXISTS historical_trust (
    deployment_bytes BYTEA NOT NULL,
    kid BYTEA NOT NULL,
    cutoff BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, kid)
);

CREATE TABLE IF NOT EXISTS component_owners (
    deployment_bytes BYTEA NOT NULL,
    component BYTEA NOT NULL,
    owner_kid BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, component)
);

CREATE TABLE IF NOT EXISTS root_bindings (
    deployment_bytes BYTEA NOT NULL,
    root_kid BYTEA NOT NULL,
    chain_id BYTEA NOT NULL,
    hop0_bytes BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, root_kid, chain_id)
);

CREATE TABLE IF NOT EXISTS streams (
    deployment_bytes BYTEA NOT NULL,
    stream_key BYTEA NOT NULL,
    seq BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, stream_key)
);

CREATE TABLE IF NOT EXISTS tombstones (
    deployment_bytes BYTEA NOT NULL,
    tombstone_key BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, tombstone_key)
);

CREATE TABLE IF NOT EXISTS action_ids (
    deployment_bytes BYTEA NOT NULL,
    stream_key BYTEA NOT NULL,
    action_id BYTEA NOT NULL,
    submission_bytes BYTEA NOT NULL,
    auth_record BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, stream_key, action_id)
);

CREATE TABLE IF NOT EXISTS order_ids (
    deployment_bytes BYTEA NOT NULL,
    issuer_kid BYTEA NOT NULL,
    order_id BYTEA NOT NULL,
    submission_bytes BYTEA NOT NULL,
    auth_record BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, issuer_kid, order_id)
);

CREATE TABLE IF NOT EXISTS attempts (
    deployment_bytes BYTEA NOT NULL,
    auth_receipt_id BYTEA NOT NULL,
    attempt_id BYTEA NOT NULL,
    replica_id BYTEA NOT NULL,
    status TEXT NOT NULL,
    executor_id TEXT,
    started_at BYTEA,
    terminal_outcome SMALLINT,
    reconciled BOOLEAN NOT NULL DEFAULT FALSE,
    submission_bytes BYTEA NOT NULL,
    call_bytes BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, auth_receipt_id)
);

CREATE TABLE IF NOT EXISTS meter_pools (
    deployment_bytes BYTEA NOT NULL,
    tombstone_key BYTEA NOT NULL,
    settled BYTEA NOT NULL,
    reserved BYTEA NOT NULL,
    released BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, tombstone_key)
);

CREATE TABLE IF NOT EXISTS meter_reservations (
    deployment_bytes BYTEA NOT NULL,
    auth_receipt_id BYTEA NOT NULL,
    entries_blob BYTEA NOT NULL,
    cost BYTEA NOT NULL,
    locked BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (deployment_bytes, auth_receipt_id)
);

CREATE TABLE IF NOT EXISTS log (
    deployment_bytes BYTEA NOT NULL,
    log_index BIGINT NOT NULL,
    domain SMALLINT NOT NULL,
    record_bytes BYTEA NOT NULL,
    record_hash BYTEA NOT NULL,
    PRIMARY KEY (deployment_bytes, log_index)
);
"#;

#[derive(Clone, Debug)]
pub(crate) struct MeteredHopEntry {
    pub tombstone_bytes: Vec<u8>,
    pub active: [bool; MAX_QUOTA_SLOTS],
}

pub(crate) fn pg_err(err: postgres::Error) -> RuntimeError {
    RuntimeError::State(format!("postgres state error: {err}"))
}

pub(crate) fn to_pg_i64(val: u64, label: &'static str) -> Result<i64, RuntimeError> {
    i64::try_from(val).map_err(|_| RuntimeError::State(format!("{label} exceeds i64::MAX")))
}

pub(crate) fn from_pg_i64(val: i64, label: &'static str) -> Result<u64, RuntimeError> {
    u64::try_from(val).map_err(|_| RuntimeError::State(format!("negative {label} in postgres")))
}

pub(crate) fn encode_u64_le(val: u64) -> [u8; 8] {
    val.to_le_bytes()
}

pub(crate) fn decode_u64_le(raw: &[u8], label: &'static str) -> Result<u64, RuntimeError> {
    let arr: [u8; 8] = raw
        .try_into()
        .map_err(|_| RuntimeError::State(format!("corrupt 8-byte {label} in postgres")))?;
    Ok(u64::from_le_bytes(arr))
}

pub(crate) fn encode_pair_le(pair: [u64; MAX_QUOTA_SLOTS]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&pair[0].to_le_bytes());
    out[8..].copy_from_slice(&pair[1].to_le_bytes());
    out
}

pub(crate) fn decode_pair_le(
    raw: &[u8],
    label: &'static str,
) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
    let arr: [u8; 16] = raw
        .try_into()
        .map_err(|_| RuntimeError::State(format!("corrupt 16-byte {label} in postgres")))?;
    let a = u64::from_le_bytes([
        arr[0], arr[1], arr[2], arr[3], arr[4], arr[5], arr[6], arr[7],
    ]);
    let b = u64::from_le_bytes([
        arr[8], arr[9], arr[10], arr[11], arr[12], arr[13], arr[14], arr[15],
    ]);
    Ok([a, b])
}

pub(crate) fn decode_fixed<const N: usize>(
    raw: &[u8],
    label: &'static str,
) -> Result<[u8; N], RuntimeError> {
    raw.try_into()
        .map_err(|_| RuntimeError::State(format!("corrupt {N}-byte {label} in postgres")))
}

pub(crate) fn stream_db_key(key: &StreamKey) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_blob(&key.deployment_bytes);
    w.write_bytes(&key.root_kid);
    w.write_bytes(key.chain_id.as_bytes());
    w.write_bytes(&key.terminal_hop_digest);
    w.write_bytes(&key.leaf_kid);
    w.into_bytes()
}

pub(crate) fn tombstone_db_key(key: &TombstoneKey) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_blob(&key.deployment_bytes);
    w.write_bytes(&key.root_kid);
    w.write_bytes(key.chain_id.as_bytes());
    w.write_bytes(&key.parent_kid);
    w.write_bytes(&key.previous);
    w.write_bytes(key.revocation_id.as_bytes());
    w.into_bytes()
}

pub(crate) fn collect_metered_hops(verified: &VerifiedAction) -> Vec<MeteredHopEntry> {
    let mut out = Vec::new();
    for (hop, tk) in verified
        .submission()
        .chain()
        .hops()
        .iter()
        .zip(verified.chain().tombstones.iter())
    {
        let mut active = [false; MAX_QUOTA_SLOTS];
        for q in hop.quotas() {
            active[q.slot_id() as usize] = true;
        }
        if active.iter().any(|&a| a) {
            out.push(MeteredHopEntry {
                tombstone_bytes: tombstone_db_key(tk),
                active,
            });
        }
    }
    out
}

pub(crate) fn encode_metered_entries(entries: &[MeteredHopEntry]) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_u8(entries.len() as u8);
    for e in entries {
        w.write_blob(&e.tombstone_bytes);
        w.write_bool(e.active[0]);
        w.write_bool(e.active[1]);
    }
    w.into_bytes()
}

pub(crate) fn decode_metered_entries(raw: &[u8]) -> Result<Vec<MeteredHopEntry>, RuntimeError> {
    let parse = || -> Result<Vec<MeteredHopEntry>, ProtocolError> {
        let mut r = Reader::new(raw);
        let cnt = r.read_u8()? as usize;
        let mut out = Vec::with_capacity(cnt);
        for _ in 0..cnt {
            let tombstone_bytes = r.read_blob(512, "tombstone_bytes")?.to_vec();
            let a0 = r.read_bool()?;
            let a1 = r.read_bool()?;
            out.push(MeteredHopEntry {
                tombstone_bytes,
                active: [a0, a1],
            });
        }
        r.finish()?;
        Ok(out)
    };
    parse().map_err(|e| RuntimeError::State(format!("corrupt meter_reservations row: {e}")))
}
