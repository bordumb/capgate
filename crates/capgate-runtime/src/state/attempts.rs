//! Live incomplete attempts. Offline log replay derives its own expected rows.
use super::{AttemptRow, StateStore};
use crate::{CanonicalName, ExecOutcome, ObjectId, RuntimeError};
use rusqlite::{Connection, Row};

#[derive(Debug, PartialEq, Eq)]
pub enum AttemptPhase {
    Pending,
    Claimed {
        executor: CanonicalName,
        started_at: u64,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct IncompleteAttempt {
    pub auth_receipt_id: ObjectId,
    pub attempt_id: ObjectId,
    pub phase: AttemptPhase,
}

fn storage(e: rusqlite::Error) -> RuntimeError {
    RuntimeError::State(format!("attempt row: {e}"))
}

/// Ensure the partial index exists without full-scanning `attempts` (used when a signed
/// checkpoint snapshot already reconciles the active `PENDING`/`CLAIMED` set).
pub(super) fn ensure_index_present(conn: &Connection) -> Result<(), RuntimeError> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS capgate_incomplete_attempts ON attempts(auth_receipt_id)
         WHERE status IN ('PENDING','CLAIMED')",
    )
    .map_err(storage)
}

/// SQLite maintains this partial index with each attempt transition. On
/// upgrade, compare against the table independently reconciled during replay.
pub(super) fn prepare_index(conn: &Connection) -> Result<(), RuntimeError> {
    ensure_index_present(conn)?;
    let receipts = |sql: &str| -> Result<Vec<[u8; 16]>, RuntimeError> {
        conn.prepare(sql)
            .map_err(storage)?
            .query_map([], |row| row.get(0))
            .map_err(storage)?
            .collect::<Result<_, _>>()
            .map_err(storage)
    };
    let expected = receipts(
        "SELECT auth_receipt_id FROM attempts NOT INDEXED
         WHERE status IN ('PENDING','CLAIMED') ORDER BY auth_receipt_id",
    )?;
    let indexed = receipts(
        "SELECT auth_receipt_id FROM attempts INDEXED BY capgate_incomplete_attempts
         WHERE status IN ('PENDING','CLAIMED') ORDER BY auth_receipt_id",
    )?;
    if expected != indexed {
        return Err(RuntimeError::Attempt(crate::AttemptError::IndexMismatch));
    }
    Ok(())
}

fn decode(row: &Row<'_>) -> Result<IncompleteAttempt, RuntimeError> {
    let status: String = row.get("status").map_err(storage)?;
    let executor: Option<String> = row.get("executor_id").map_err(storage)?;
    let started_at: Option<i64> = row.get("started_at").map_err(storage)?;
    let phase = match (status.as_str(), executor, started_at) {
        ("PENDING", None, None) => AttemptPhase::Pending,
        ("CLAIMED", Some(name), Some(started_at)) => AttemptPhase::Claimed {
            executor: CanonicalName::parse(&name)?,
            started_at: u64::try_from(started_at)
                .map_err(|_| RuntimeError::Attempt(crate::AttemptError::NegativeStart))?,
        },
        _ => {
            return Err(RuntimeError::Attempt(crate::AttemptError::InvalidShape));
        }
    };
    Ok(IncompleteAttempt {
        auth_receipt_id: ObjectId::from_bytes(row.get("auth_receipt_id").map_err(storage)?)?,
        attempt_id: ObjectId::from_bytes(row.get("attempt_id").map_err(storage)?)?,
        phase,
    })
}

impl StateStore {
    pub fn has_incomplete_attempts(&self) -> Result<bool, RuntimeError> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM attempts INDEXED BY capgate_incomplete_attempts
             WHERE status IN ('PENDING','CLAIMED'))",
                [],
                |row| row.get(0),
            )
            .map_err(storage)
    }

    pub fn incomplete_attempts(&self) -> Result<Vec<IncompleteAttempt>, RuntimeError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT auth_receipt_id, attempt_id, status, executor_id, started_at \
             FROM attempts WHERE status IN ('PENDING','CLAIMED')",
            )
            .map_err(storage)?;
        let mut rows = stmt.query([]).map_err(storage)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(storage)? {
            out.push(decode(row)?);
        }
        Ok(out)
    }

    /// Preserve the original public row shape only at the API boundary.
    pub fn list_incomplete_attempts(&self) -> Result<Vec<AttemptRow>, RuntimeError> {
        let mut stmt = self.conn.prepare(
            "SELECT auth_receipt_id, attempt_id, status, executor_id, started_at, submission_bytes, call_bytes
             FROM attempts WHERE status IN ('PENDING','CLAIMED')"
        ).map_err(storage)?;
        let mut rows = stmt.query([]).map_err(storage)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(storage)? {
            let attempt = decode(row)?;
            let (status, executor_id, started_at) = match attempt.phase {
                AttemptPhase::Pending => ("PENDING", None, None),
                AttemptPhase::Claimed {
                    executor,
                    started_at,
                } => (
                    "CLAIMED",
                    Some(executor.as_str().to_owned()),
                    Some(started_at),
                ),
            };
            out.push(AttemptRow {
                auth_receipt_id: attempt.auth_receipt_id,
                attempt_id: attempt.attempt_id,
                status: status.into(),
                executor_id,
                started_at,
                submission_bytes: row.get("submission_bytes").map_err(storage)?,
                call_bytes: row.get("call_bytes").map_err(storage)?,
            });
        }
        Ok(out)
    }
}

// Only terminal outcomes are replayable. Output bytes never enter this projection.
pub(super) fn init_outcomes(conn: &Connection) -> Result<(), RuntimeError> {
    conn.execute_batch(
        "CREATE TEMP TABLE receipt_outcomes (
            receipt BLOB PRIMARY KEY, outcome INTEGER NOT NULL CHECK(outcome BETWEEN 1 AND 6)
        ) WITHOUT ROWID;
        CREATE TEMP TABLE reconciled_receipts (
            receipt BLOB PRIMARY KEY
        ) WITHOUT ROWID;
        CREATE TEMP TABLE unresolved_attempts (
            receipt BLOB PRIMARY KEY
        ) WITHOUT ROWID;
        CREATE TEMP TABLE snapshot_anchor (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            checkpoint_log_index INTEGER NOT NULL
        );",
    )
    .map_err(storage)
}

pub(super) fn record_outcome(
    conn: &Connection,
    id: ObjectId,
    outcome: ExecOutcome,
) -> Result<(), RuntimeError> {
    conn.execute(
        "INSERT OR REPLACE INTO temp.receipt_outcomes VALUES (?1,?2)",
        rusqlite::params![id.as_bytes().as_slice(), outcome as u8],
    )
    .map_err(storage)?;
    if matches!(outcome, ExecOutcome::Unknown | ExecOutcome::TimedOut) {
        conn.execute(
            "INSERT OR IGNORE INTO temp.unresolved_attempts VALUES (?1)",
            rusqlite::params![id.as_bytes().as_slice()],
        )
        .map_err(storage)?;
    }
    Ok(())
}

pub(crate) fn record_reconciled(
    conn: &Connection,
    id: ObjectId,
    resolved_outcome: ExecOutcome,
) -> Result<(), RuntimeError> {
    conn.execute(
        "INSERT OR IGNORE INTO temp.reconciled_receipts VALUES (?1)",
        rusqlite::params![id.as_bytes().as_slice()],
    )
    .map_err(storage)?;
    conn.execute(
        "INSERT OR REPLACE INTO temp.receipt_outcomes VALUES (?1,?2)",
        rusqlite::params![id.as_bytes().as_slice(), resolved_outcome as u8],
    )
    .map_err(storage)?;
    conn.execute(
        "DELETE FROM temp.unresolved_attempts WHERE receipt = ?1",
        rusqlite::params![id.as_bytes().as_slice()],
    )
    .map_err(storage)?;
    Ok(())
}

pub(crate) fn record_reconciled_in_tx(
    tx: &rusqlite::Transaction<'_>,
    id: ObjectId,
    resolved_outcome: ExecOutcome,
    reconcile_log_index: u64,
) -> Result<(), RuntimeError> {
    record_reconciled(tx, id, resolved_outcome)?;
    tx.execute(
        "UPDATE attempt_log_refs SET reconcile_log_index = ?2 WHERE auth_receipt_id = ?1",
        rusqlite::params![id.as_bytes().as_slice(), reconcile_log_index as i64],
    )
    .map_err(storage)?;
    Ok(())
}

pub(crate) fn load_stored(
    conn: &Connection,
    id: ObjectId,
) -> Result<crate::adapter::StoredAttempt, RuntimeError> {
    use crate::adapter::StoredAttempt;
    let mut stmt = conn
        .prepare(
            "SELECT auth_receipt_id, attempt_id, status, executor_id, started_at, submission_bytes, call_bytes
             FROM attempts WHERE auth_receipt_id = ?1",
        )
        .map_err(storage)?;
    let mut rows = stmt.query([id.as_bytes()]).map_err(storage)?;
    let row = rows
        .next()
        .map_err(storage)?
        .ok_or(RuntimeError::Attempt(crate::AttemptError::Missing))?;
    let auth_receipt_id = ObjectId::from_bytes(row.get("auth_receipt_id").map_err(storage)?)?;
    let attempt_id = ObjectId::from_bytes(row.get("attempt_id").map_err(storage)?)?;
    let status: String = row.get("status").map_err(storage)?;
    let executor_raw: Option<String> = row.get("executor_id").map_err(storage)?;
    let started_raw: Option<i64> = row.get("started_at").map_err(storage)?;
    let submission_bytes: Vec<u8> = row.get("submission_bytes").map_err(storage)?;
    let call_bytes: Vec<u8> = row.get("call_bytes").map_err(storage)?;
    let state = decode_stored_state(conn, auth_receipt_id, &status, executor_raw, started_raw)?;
    let reserved_cost = super::quotas::reserved_for_receipt(conn, auth_receipt_id)?;
    Ok(StoredAttempt {
        auth_receipt_id,
        attempt_id,
        state,
        submission_bytes,
        call_bytes,
        reserved_cost,
    })
}

fn decode_stored_state(
    conn: &Connection,
    id: ObjectId,
    status: &str,
    executor_raw: Option<String>,
    started_raw: Option<i64>,
) -> Result<crate::adapter::StoredAttemptState, RuntimeError> {
    use crate::adapter::StoredAttemptState;
    let executor = executor_raw
        .as_deref()
        .map(CanonicalName::parse)
        .transpose()?;
    let started_at = started_raw
        .map(|v| {
            u64::try_from(v).map_err(|_| RuntimeError::Attempt(crate::AttemptError::NegativeStart))
        })
        .transpose()?;
    match (status, executor, started_at) {
        ("PENDING", None, None) => Ok(StoredAttemptState::Pending),
        ("CLAIMED", Some(executor), Some(started_at)) => Ok(StoredAttemptState::Claimed {
            executor,
            started_at,
        }),
        ("TERMINAL", executor, started_at) => {
            let (outcome, reconciled) = authenticated_terminal_outcome(conn, id)?;
            Ok(StoredAttemptState::Terminal {
                executor,
                started_at,
                outcome,
                reconciled,
            })
        }
        _ => Err(RuntimeError::Attempt(crate::AttemptError::InvalidShape)),
    }
}

pub(crate) fn finish(
    tx: &rusqlite::Transaction<'_>,
    id: ObjectId,
    outcome: ExecOutcome,
    exec_log_index: u64,
) -> Result<(), RuntimeError> {
    let changed=tx.execute(
        "UPDATE attempts SET status = 'TERMINAL' WHERE auth_receipt_id = ?1 AND status IN ('PENDING','CLAIMED')",
        [id.as_bytes().as_slice()],
    ).map_err(storage)?;
    if changed != 1 {
        return Err(RuntimeError::Attempt(
            crate::AttemptError::MissingIncomplete,
        ));
    }
    tx.execute(
        "INSERT OR REPLACE INTO attempt_log_refs (auth_receipt_id, exec_log_index, reconcile_log_index) VALUES (?1, ?2, NULL)",
        rusqlite::params![id.as_bytes().as_slice(), exec_log_index as i64],
    )
    .map_err(storage)?;
    record_outcome(tx, id, outcome)
}

fn authenticated_terminal_outcome(
    conn: &Connection,
    id: ObjectId,
) -> Result<(ExecOutcome, bool), RuntimeError> {
    use rusqlite::OptionalExtension;
    if let Some(raw_out) = conn
        .query_row(
            "SELECT outcome FROM temp.receipt_outcomes WHERE receipt = ?1",
            [id.as_bytes().as_slice()],
            |r| r.get::<_, u8>(0),
        )
        .optional()
        .map_err(storage)?
    {
        let outcome = ExecOutcome::from_u8(raw_out)
            .ok_or(RuntimeError::Attempt(crate::AttemptError::InvalidOutcome))?;
        let reconciled = conn
            .query_row(
                "SELECT 1 FROM temp.reconciled_receipts WHERE receipt = ?1",
                [id.as_bytes().as_slice()],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(storage)?
            .is_some();
        return Ok((outcome, reconciled));
    }
    load_signed_outcome_from_log_ref(conn, id)
}

pub(super) fn set_snapshot_anchor(
    conn: &Connection,
    checkpoint_log_index: u64,
) -> Result<(), RuntimeError> {
    conn.execute(
        "INSERT OR REPLACE INTO temp.snapshot_anchor (id, checkpoint_log_index) VALUES (1, ?1)",
        rusqlite::params![checkpoint_log_index as i64],
    )
    .map_err(storage)?;
    Ok(())
}

fn load_signed_outcome_from_log_ref(
    conn: &Connection,
    id: ObjectId,
) -> Result<(ExecOutcome, bool), RuntimeError> {
    use capgate_protocol::{ExecRecordBody, ParsedRecord, ReconcileRecordBody, RecordDomain};
    let anchor_idx: i64 = conn
        .query_row(
            "SELECT checkpoint_log_index FROM temp.snapshot_anchor WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .map_err(storage)?;
    let (exec_idx, rec_idx): (i64, Option<i64>) = conn
        .query_row(
            "SELECT exec_log_index, reconcile_log_index FROM attempt_log_refs WHERE auth_receipt_id = ?1",
            [id.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(storage)?;
    let (target_idx, expect_reconcile) = match rec_idx {
        Some(ri) => (ri, true),
        None => (exec_idx, false),
    };
    if target_idx > anchor_idx {
        return Err(RuntimeError::Attempt(crate::AttemptError::InvalidOutcome));
    }
    let raw: Vec<u8> = conn
        .query_row(
            "SELECT record_bytes FROM log WHERE log_index = ?1",
            [target_idx],
            |r| r.get(0),
        )
        .map_err(storage)?;
    let (domain, body, _) = ParsedRecord::peek_header(&raw)?;
    let common = ParsedRecord::peek_common(&body)?;
    verify_log_record_signature(conn, &raw, domain, &common)?;
    if expect_reconcile {
        if domain != RecordDomain::Reconcile {
            return Err(RuntimeError::Attempt(crate::AttemptError::InvalidOutcome));
        }
        let rec = ReconcileRecordBody::decode_exact(&body)?;
        if rec.auth_receipt_id() != id {
            return Err(RuntimeError::Attempt(crate::AttemptError::EvidenceMismatch));
        }
        Ok((rec.resolved_outcome(), true))
    } else {
        if domain != RecordDomain::Exec {
            return Err(RuntimeError::Attempt(crate::AttemptError::InvalidOutcome));
        }
        let exec = ExecRecordBody::decode_exact(&body)?;
        if exec.auth_receipt_id != id {
            return Err(RuntimeError::Attempt(crate::AttemptError::EvidenceMismatch));
        }
        Ok((exec.outcome, false))
    }
}

fn verify_log_record_signature(
    conn: &Connection,
    raw: &[u8],
    domain: capgate_protocol::RecordDomain,
    common: &capgate_protocol::RecordCommon,
) -> Result<(), RuntimeError> {
    let (p_bytes, t_bytes): (Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT policy_bytes, trust_bytes FROM epochs WHERE policy_digest = ?1",
            [common.policy_digest.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(storage)?;
    let epoch = capgate_crypto::ValidatedEpoch::validate(
        capgate_protocol::PolicyRecord::decode_exact(&p_bytes)?,
        capgate_protocol::TrustBundle::decode_exact(&t_bytes)?,
    )?;
    let signer = epoch.lookup_key(
        &common.signer_kid,
        capgate_protocol::TrustRole::ReceiptSigner,
        common.recorded_at,
    )?;
    let parsed = capgate_protocol::ParsedRecord::finish_with_suite(raw, signer.key.suite)?;
    capgate_crypto::verify_domain(
        &signer.key,
        domain.domain_id(),
        &parsed.body,
        &parsed.signature,
    )?;
    Ok(())
}

impl StateStore {
    pub(crate) fn terminal_outcome(&self, id: ObjectId) -> Result<ExecOutcome, RuntimeError> {
        let status: String = self
            .conn
            .query_row(
                "SELECT status FROM attempts WHERE auth_receipt_id = ?1",
                [id.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .map_err(storage)?;
        if status != "TERMINAL" {
            return Err(RuntimeError::Attempt(crate::AttemptError::InvalidShape));
        }
        Ok(authenticated_terminal_outcome(&self.conn, id)?.0)
    }
}
