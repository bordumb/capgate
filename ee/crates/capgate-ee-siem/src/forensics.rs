//! Multi-deployment fleet forensic aggregator (`capgate-ee fleet-report`, `EE Spec 0005 §3.3.2`).

use crate::types::{
    DeploymentForensicEntry, DeploymentForensicParts, FleetForensicReport, FleetQuotaPoolEntry,
    SiemLagEntry,
};
use capgate_crypto::AuditVerificationReport;
use capgate_crypto::witness::compute_witness_deployment_digest;
use capgate_ee_postgres::{
    PostgresStateBackend, PostgresTlsMode, VerifiedDeploymentForensics, connect_postgres_checked,
};
use capgate_protocol::{Deployment, to_hex};
use capgate_runtime::RuntimeError;
use postgres::Client;

struct OptionalForensicTables {
    witness_epochs: bool,
    witness_proofs: bool,
    witness_heads: bool,
    witness_equivocations: bool,
    witness_silence: bool,
    siem_cursors: bool,
}

struct DeploymentWitnessMetrics {
    latest_epoch: Option<u64>,
    witnessed_log_index: Option<u64>,
    equivocations: u64,
    silence_alerts: u64,
}

/// Generate a deterministic multi-deployment [`FleetForensicReport`] across all provisioned
/// deployments in PostgreSQL.
pub fn generate_fleet_forensic_report(
    conn_str: &str,
    tls_mode: &PostgresTlsMode,
) -> Result<FleetForensicReport, RuntimeError> {
    let deployments =
        PostgresStateBackend::list_provisioned_deployments_with_tls(conn_str, tls_mode)?;
    let mut client = connect_postgres_checked(conn_str, tls_mode)?;
    let tables = detect_optional_tables(&mut client)?;
    let (global_epoch, global_equivs, global_silences) =
        query_global_witness_totals(&mut client, &tables)?;
    let mut entries = Vec::with_capacity(deployments.len());
    for dep in &deployments {
        entries.push(build_deployment_entry(
            conn_str,
            tls_mode,
            &mut client,
            &tables,
            dep,
        )?);
    }
    Ok(FleetForensicReport::new(
        global_epoch,
        global_equivs,
        global_silences,
        entries,
    ))
}

fn detect_optional_tables(client: &mut Client) -> Result<OptionalForensicTables, RuntimeError> {
    Ok(OptionalForensicTables {
        witness_epochs: table_exists(client, "ee_witness_epochs")?,
        witness_proofs: table_exists(client, "ee_witness_proofs")?,
        witness_heads: table_exists(client, "ee_witness_heads")?,
        witness_equivocations: table_exists(client, "ee_witness_equivocations")?,
        witness_silence: table_exists(client, "ee_witness_silence_alerts")?,
        siem_cursors: table_exists(client, "ee_siem_cursors")?,
    })
}

fn table_exists(client: &mut Client, name: &str) -> Result<bool, RuntimeError> {
    let row = client
        .query_one("SELECT to_regclass($1)::TEXT IS NOT NULL", &[&name])
        .map_err(|e| RuntimeError::State(format!("probe table {name}: {e}")))?;
    Ok(row.get(0))
}

fn query_global_witness_totals(
    client: &mut Client,
    tables: &OptionalForensicTables,
) -> Result<(u64, u64, u64), RuntimeError> {
    let epoch = if tables.witness_epochs {
        let v: i64 = client
            .query_one(
                "SELECT COALESCE(MAX(witness_epoch), 0) FROM ee_witness_epochs",
                &[],
            )
            .map_err(|e| RuntimeError::State(format!("query global witness epoch: {e}")))?
            .get(0);
        u64::try_from(v).unwrap_or(0)
    } else {
        0
    };
    let equivs = if tables.witness_equivocations {
        let v: i64 = client
            .query_one("SELECT COUNT(*) FROM ee_witness_equivocations", &[])
            .map_err(|e| RuntimeError::State(format!("query global equivocations: {e}")))?
            .get(0);
        u64::try_from(v).unwrap_or(0)
    } else {
        0
    };
    let silences = if tables.witness_silence {
        let v: i64 = client
            .query_one("SELECT COUNT(*) FROM ee_witness_silence_alerts", &[])
            .map_err(|e| RuntimeError::State(format!("query global silence alerts: {e}")))?
            .get(0);
        u64::try_from(v).unwrap_or(0)
    } else {
        0
    };
    Ok((epoch, equivs, silences))
}

fn build_deployment_entry(
    conn_str: &str,
    tls_mode: &PostgresTlsMode,
    client: &mut Client,
    tables: &OptionalForensicTables,
    dep: &Deployment,
) -> Result<DeploymentForensicEntry, RuntimeError> {
    let dep_bytes = dep.to_bytes();
    let dep_digest = compute_witness_deployment_digest(dep);
    let w_metrics = query_deployment_witness_metrics(client, tables, &dep_digest)?;
    match PostgresStateBackend::inspect_deployment_forensics_with_tls(conn_str, tls_mode, dep) {
        Ok(inspected) => build_healthy_entry(client, tables, &dep_bytes, inspected, w_metrics),
        Err(err) => {
            let siem_sinks = query_siem_lag_entries(client, tables, &dep_bytes, 0)?;
            Ok(DeploymentForensicEntry::from_parts(
                DeploymentForensicParts {
                    deployment: dep.clone(),
                    verification_healthy: false,
                    verification_error: Some(err.to_string()),
                    current_epoch: 0,
                    epoch_versions: Vec::new(),
                    record_count: 0,
                    head_record_hash: [0u8; 64],
                    checkpoint_required: false,
                    export_halted: true,
                    locked_unknown_attempts: 0,
                    in_flight_attempts: 0,
                    quota_pools: Vec::new(),
                    latest_witness_epoch: w_metrics.latest_epoch,
                    witnessed_log_index: w_metrics.witnessed_log_index,
                    unwitnessed_lag_records: 0,
                    equivocation_alerts: w_metrics.equivocations,
                    silence_alerts: w_metrics.silence_alerts,
                    siem_sinks,
                },
            ))
        }
    }
}

fn build_healthy_entry(
    client: &mut Client,
    tables: &OptionalForensicTables,
    dep_bytes: &[u8],
    inspected: VerifiedDeploymentForensics,
    w_metrics: DeploymentWitnessMetrics,
) -> Result<DeploymentForensicEntry, RuntimeError> {
    let record_count = inspected.record_count();
    let siem_sinks = query_siem_lag_entries(client, tables, dep_bytes, record_count)?;
    let quota_pools = inspected
        .replay_report()
        .map(extract_quota_pools)
        .unwrap_or_default();
    let unwitnessed_lag = match w_metrics.witnessed_log_index {
        Some(wit_idx) => record_count.saturating_sub(wit_idx),
        None => record_count,
    };
    Ok(DeploymentForensicEntry::from_parts(
        DeploymentForensicParts {
            deployment: inspected.deployment().clone(),
            verification_healthy: true,
            verification_error: None,
            current_epoch: inspected.current_epoch(),
            epoch_versions: inspected.epoch_versions().to_vec(),
            record_count,
            head_record_hash: *inspected.head_record_hash(),
            checkpoint_required: inspected.checkpoint_required(),
            export_halted: inspected.export_halted(),
            locked_unknown_attempts: inspected.locked_unknown_attempts(),
            in_flight_attempts: inspected.in_flight_attempts(),
            quota_pools,
            latest_witness_epoch: w_metrics.latest_epoch,
            witnessed_log_index: w_metrics.witnessed_log_index,
            unwitnessed_lag_records: unwitnessed_lag,
            equivocation_alerts: w_metrics.equivocations,
            silence_alerts: w_metrics.silence_alerts,
            siem_sinks,
        },
    ))
}

fn extract_quota_pools(report: &AuditVerificationReport) -> Vec<FleetQuotaPoolEntry> {
    report
        .quota_meta
        .iter()
        .map(|(tk, meta)| {
            FleetQuotaPoolEntry::new(
                to_hex(&tk.grant_id()),
                meta.namespace_id,
                report.quota_settled.get(tk).copied().unwrap_or([0; 2]),
                report.quota_reserved.get(tk).copied().unwrap_or([0; 2]),
                report.quota_released.get(tk).copied().unwrap_or([0; 2]),
                meta.ceiling,
            )
        })
        .collect()
}

fn query_deployment_witness_metrics(
    client: &mut Client,
    tables: &OptionalForensicTables,
    dep_digest: &[u8; 64],
) -> Result<DeploymentWitnessMetrics, RuntimeError> {
    let mut latest_epoch = None;
    let mut witnessed_log_index = None;
    if tables.witness_proofs
        && let Some(row) = client
            .query_opt(
                "SELECT witness_epoch, log_index FROM ee_witness_proofs \
                 WHERE deployment_digest = $1 ORDER BY witness_epoch DESC LIMIT 1",
                &[&dep_digest.as_slice()],
            )
            .map_err(|e| RuntimeError::State(format!("query deployment witness proof: {e}")))?
    {
        latest_epoch = u64::try_from(row.get::<_, i64>(0)).ok();
        witnessed_log_index = u64::try_from(row.get::<_, i64>(1)).ok();
    }
    if witnessed_log_index.is_none()
        && tables.witness_heads
        && let Some(row) = client
            .query_opt(
                "SELECT log_index FROM ee_witness_heads WHERE deployment_digest = $1",
                &[&dep_digest.as_slice()],
            )
            .map_err(|e| RuntimeError::State(format!("query deployment witness head: {e}")))?
    {
        witnessed_log_index = u64::try_from(row.get::<_, i64>(0)).ok();
    }
    let equivocations = count_by_digest(
        client,
        tables.witness_equivocations,
        "ee_witness_equivocations",
        dep_digest,
    )?;
    let silence_alerts = count_by_digest(
        client,
        tables.witness_silence,
        "ee_witness_silence_alerts",
        dep_digest,
    )?;
    Ok(DeploymentWitnessMetrics {
        latest_epoch,
        witnessed_log_index,
        equivocations,
        silence_alerts,
    })
}

fn count_by_digest(
    client: &mut Client,
    exists: bool,
    table: &str,
    dep_digest: &[u8; 64],
) -> Result<u64, RuntimeError> {
    if !exists {
        return Ok(0);
    }
    let sql = format!("SELECT COUNT(*) FROM {table} WHERE deployment_digest = $1");
    let v: i64 = client
        .query_one(&sql, &[&dep_digest.as_slice()])
        .map_err(|e| RuntimeError::State(format!("count {table}: {e}")))?
        .get(0);
    Ok(u64::try_from(v).unwrap_or(0))
}

fn query_siem_lag_entries(
    client: &mut Client,
    tables: &OptionalForensicTables,
    dep_bytes: &[u8],
    record_count: u64,
) -> Result<Vec<SiemLagEntry>, RuntimeError> {
    if !tables.siem_cursors {
        return Ok(Vec::new());
    }
    let rows = client
        .query(
            "SELECT sink_id, last_acked_log_index FROM ee_siem_cursors \
             WHERE deployment_bytes = $1 ORDER BY sink_id ASC",
            &[&dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("query SIEM cursors for fleet report: {e}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let sink_id: String = r.get(0);
        let acked = u64::try_from(r.get::<_, i64>(1)).unwrap_or(0);
        out.push(SiemLagEntry::new(
            sink_id,
            acked,
            record_count.saturating_sub(acked),
        ));
    }
    Ok(out)
}
