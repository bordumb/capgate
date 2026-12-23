//! Reconcile durable projections independently of live gateway transitions.
//! SQLite supplies the evidence. Only a full verification from genesis lets
//! that evidence define the expected rows and populate the outcome cache.
use super::*;
use capgate_crypto::AuditVerificationReport;
use capgate_protocol::{CanonicalName, ExecOutcome, ParsedRecord, ReconcileRecordBody};
use rusqlite::{Row, types::ValueRef};
use std::rc::Rc;

mod projections;
use projections::Projections;

pub(super) fn verify_log_consistency(
    conn: &Connection,
    deployment: &Deployment,
) -> Result<u64, RuntimeError> {
    let history = load_all_epochs(conn, deployment)?;
    // Cross-epoch ownership and the activation schedule apply even at genesis.
    load_historical_trust_invariants(conn)?;
    let intervals = load_verified_epoch_intervals(conn, &history)?;
    let meta = Metadata::load(conn, deployment, &history)?;
    let log = StoredLog::load(conn)?;
    if log.records.is_empty() {
        meta.check_genesis(conn)?;
        return Ok(0);
    }

    let options = VerifyOptions {
        effective_intervals: Some(intervals),
        ..Default::default()
    };
    let report = verify_log_from_genesis(&log.records, deployment, &history, &options)
        .map_err(RuntimeError::Replay)?;
    if report.record_count != log.records.len() as u64 {
        return Err(RuntimeError::State(
            "replayed record count disagrees with SQLite log count".into(),
        ));
    }
    let expected = log.project(conn, deployment, &history, &meta)?;
    expected.reconcile(conn, deployment, &report)?;
    Ok(report.record_count)
}

fn storage(e: rusqlite::Error) -> RuntimeError {
    RuntimeError::State(e.to_string())
}

struct Metadata {
    epoch: u64,
    clock_hwm: u64,
}

impl Metadata {
    fn load(
        conn: &Connection,
        deployment: &Deployment,
        history: &BTreeMap<u64, ValidatedEpoch>,
    ) -> Result<Self, RuntimeError> {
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
        // Epoch ordering is unsigned, unlike SQLite MAX().
        let Some((&latest, _)) = history.last_key_value() else {
            return Err(RuntimeError::State("store has no policy epochs".into()));
        };
        if epoch as u64 != latest {
            return Err(RuntimeError::State(
                "meta.current_epoch disagrees with latest epoch in epochs table".into(),
            ));
        }
        Ok(Self {
            epoch: latest,
            clock_hwm: clock_hwm as u64,
        })
    }

    fn check_genesis(&self, conn: &Connection) -> Result<(), RuntimeError> {
        let populated: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM root_bindings) OR EXISTS(SELECT 1 FROM streams)
                OR EXISTS(SELECT 1 FROM action_ids) OR EXISTS(SELECT 1 FROM order_ids)
                OR EXISTS(SELECT 1 FROM tombstones) OR EXISTS(SELECT 1 FROM attempts)",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        let obs_populated: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'observation_action_ids')",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?
            && conn
                .query_row("SELECT EXISTS(SELECT 1 FROM observation_action_ids)", [], |r| {
                    r.get(0)
                })
                .map_err(storage)?;
        if populated || obs_populated {
            return Err(RuntimeError::State(
                "state rows exist but signed log is empty (possible log loss)".into(),
            ));
        }
        if self.clock_hwm != 0 {
            return Err(RuntimeError::State(
                "nonzero meta.clock_hwm with empty signed log (possible log loss)".into(),
            ));
        }
        Ok(())
    }
}

// Keep a single copy of each record, in the layout the offline verifier consumes.
// The cached columns are untrusted and must agree with the authenticated bytes.
struct StoredLog {
    records: Vec<Vec<u8>>,
    cache: Vec<(i64, [u8; 64])>,
}

impl StoredLog {
    fn load(conn: &Connection) -> Result<Self, RuntimeError> {
        let mut stmt = conn.prepare(
            "SELECT log_index, domain, record_bytes, record_hash FROM log ORDER BY log_index ASC"
        ).map_err(storage)?;
        let mut rows = stmt.query([]).map_err(storage)?;
        let mut records = Vec::new();
        let mut cache = Vec::new();
        while let Some(row) = rows.next().map_err(storage)? {
            if row.get::<_, i64>(0).map_err(storage)? != records.len() as i64 + 1 {
                return Err(RuntimeError::State(
                    "signed log indices are not contiguous 1..=N".into(),
                ));
            }
            records.push(row.get(2).map_err(storage)?);
            cache.push((row.get(1).map_err(storage)?, row.get(3).map_err(storage)?));
        }
        Ok(Self { records, cache })
    }

    fn project<'a>(
        &'a self,
        conn: &Connection,
        deployment: &Deployment,
        history: &BTreeMap<u64, ValidatedEpoch>,
        meta: &Metadata,
    ) -> Result<Projections<'a>, RuntimeError> {
        let policies: BTreeMap<_, _> = history
            .values()
            .map(|ep| (*ep.policy_digest().as_bytes(), ep))
            .collect();
        let mut expected = Projections::default();
        for (raw, (cached_domain, cached_hash)) in self.records.iter().zip(&self.cache) {
            let (domain, body, _) = ParsedRecord::peek_header(raw)?;
            let common = ParsedRecord::peek_common(&body)?;
            let index = common.log_index;
            if *cached_domain != domain as u8 as i64 {
                return Err(RuntimeError::State(format!(
                    "cached log.domain disagrees with signed record at index {index}"
                )));
            }
            let epoch = policies.get(&common.policy_digest).ok_or_else(|| {
                RuntimeError::State("signed record references unknown policy digest".into())
            })?;
            let signer = epoch.lookup_key(
                &common.signer_kid,
                TrustRole::ReceiptSigner,
                common.recorded_at,
            )?;
            let digest = capgate_crypto::compute_record_hash(signer.key.suite, raw)?;
            if digest.as_bytes() != cached_hash {
                return Err(RuntimeError::State(format!(
                    "cached log.record_hash disagrees with signed record at index {index}"
                )));
            }
            if meta.epoch < epoch.policy().epoch {
                return Err(RuntimeError::State(
                    "meta.current_epoch is behind signed log epoch".into(),
                ));
            }
            if meta.clock_hwm < common.recorded_at {
                return Err(RuntimeError::State(
                    "meta.clock_hwm is behind signed log recorded_at".into(),
                ));
            }
            match domain {
                RecordDomain::Auth => {
                    let auth = AuthRecordBody::decode_exact(&body)?;
                    attempts::record_action_allow_authorized_at(conn, &auth)?;
                    expected.authorize(deployment, raw, auth)?
                }
                RecordDomain::Dispatch => {
                    expected.dispatch(DispatchRecordBody::decode_exact(&body)?)?
                }
                RecordDomain::Exec => {
                    let exec = ExecRecordBody::decode_exact(&body)?;
                    expected.complete(&exec)?;
                    attempts::record_outcome(conn, exec.auth_receipt_id, exec.outcome)?;
                }
                RecordDomain::Reconcile => {
                    let rec = ReconcileRecordBody::decode_exact(&body)?;
                    expected.reconcile_attempt(&rec)?;
                    attempts::record_reconciled(
                        conn,
                        rec.auth_receipt_id(),
                        rec.resolved_outcome(),
                    )?;
                }
                RecordDomain::Checkpoint => {}
                RecordDomain::Observations => {
                    let obs = capgate_protocol::ObservationsRecordBody::decode_exact(&body)?;
                    expected.observations(deployment, &obs)?;
                }
            }
        }
        Ok(expected)
    }
}
