//! Cryptographic genesis replay verification and canonical open evidence export (`audit.jsonl`,
//! `sidecar.bin`) for `PostgresStateBackend` (`EE Spec 0001 §4.3` rule 2).

use crate::schema::{decode_fixed, decode_u64_le, from_pg_i64, pg_err};
use capgate_crypto::{EpochInterval, ValidatedEpoch, VerifyOptions, verify_log_from_genesis};
use capgate_protocol::{Deployment, PolicyRecord, TrustBundle, Writer, to_hex};
use capgate_runtime::RuntimeError;
use postgres::Client;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

pub(crate) struct VerifiedFleetHistory {
    pub epochs: BTreeMap<u64, ValidatedEpoch>,
    pub records: Vec<Vec<u8>>,
}

pub(crate) fn load_and_verify_from_genesis(
    client: &mut Client,
    deployment: &Deployment,
) -> Result<VerifiedFleetHistory, RuntimeError> {
    let dep_bytes = deployment.to_bytes();
    let dep_slice = dep_bytes.as_slice();
    let head_row = client
        .query_opt(
            "SELECT log_index, head_record_hash FROM deployment_heads WHERE deployment_bytes = $1",
            &[&dep_slice],
        )
        .map_err(pg_err)?
        .ok_or_else(|| RuntimeError::State("unprovisioned deployment in postgres".into()))?;
    let expected_index = from_pg_i64(head_row.get(0), "deployment_heads.log_index")?;
    let expected_head: [u8; 64] = decode_fixed(head_row.get(1), "head_record_hash")?;

    let (epochs, intervals) = load_epochs_and_intervals(client, dep_slice)?;
    let records = load_ordered_records(client, dep_slice)?;
    if records.len() as u64 != expected_index {
        return Err(RuntimeError::State(
            "postgres log count disagrees with deployment_heads.log_index".into(),
        ));
    }
    if records.is_empty() {
        if expected_head != [0u8; 64] {
            return Err(RuntimeError::State(
                "non-zero head_record_hash on empty postgres log".into(),
            ));
        }
        return Ok(VerifiedFleetHistory { epochs, records });
    }
    let opts = VerifyOptions {
        effective_intervals: Some(intervals),
        ..Default::default()
    };
    let report = verify_log_from_genesis(&records, deployment, &epochs, &opts)?;
    if report.head_hash != expected_head {
        return Err(RuntimeError::State(
            "postgres deployment_heads.head_record_hash disagrees with verified log".into(),
        ));
    }
    Ok(VerifiedFleetHistory { epochs, records })
}

pub(crate) fn load_epochs_and_intervals(
    client: &mut Client,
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

fn load_ordered_records(
    client: &mut Client,
    dep_slice: &[u8],
) -> Result<Vec<Vec<u8>>, RuntimeError> {
    let rows = client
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
        .ok_or_else(|| RuntimeError::Filesystem("export path missing parent directory".into()))?;
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("export");
    let tmp = parent.join(format!(".{stem}.ee-tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| RuntimeError::Filesystem(format!("open export temp: {e}")))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| RuntimeError::Filesystem(format!("write export temp: {e}")))?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| RuntimeError::Filesystem(format!("rename export: {e}")))
}
