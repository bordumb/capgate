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

/// SQLite maintains this partial index with each attempt transition. On
/// upgrade, compare against the table independently reconciled during replay.
pub(super) fn prepare_index(conn: &Connection) -> Result<(), RuntimeError> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS capgate_incomplete_attempts ON attempts(auth_receipt_id)
         WHERE status IN ('PENDING','CLAIMED')",
    )
    .map_err(storage)?;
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
        ) WITHOUT ROWID;",
    )
    .map_err(storage)
}

pub(super) fn record_outcome(
    conn: &Connection,
    id: ObjectId,
    outcome: ExecOutcome,
) -> Result<(), RuntimeError> {
    conn.execute(
        "INSERT INTO temp.receipt_outcomes VALUES (?1,?2)",
        rusqlite::params![id.as_bytes().as_slice(), outcome as u8],
    )
    .map_err(storage)?;
    Ok(())
}

pub(crate) fn record_reconciled(
    conn: &Connection,
    id: ObjectId,
    resolved_outcome: ExecOutcome,
) -> Result<(), RuntimeError> {
    conn.execute(
        "INSERT INTO temp.reconciled_receipts VALUES (?1)",
        rusqlite::params![id.as_bytes().as_slice()],
    )
    .map_err(storage)?;
    conn.execute(
        "UPDATE temp.receipt_outcomes SET outcome = ?2 WHERE receipt = ?1",
        rusqlite::params![id.as_bytes().as_slice(), resolved_outcome as u8],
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
    use rusqlite::OptionalExtension;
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
            let raw_out: u8 = conn
                .query_row(
                    "SELECT outcome FROM temp.receipt_outcomes WHERE receipt = ?1",
                    [id.as_bytes().as_slice()],
                    |r| r.get(0),
                )
                .map_err(storage)?;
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
    record_outcome(tx, id, outcome)
}

impl StateStore {
    pub(crate) fn terminal_outcome(&self, id: ObjectId) -> Result<ExecOutcome, RuntimeError> {
        let value: u8 = self
            .conn
            .query_row(
                "SELECT outcome FROM temp.receipt_outcomes JOIN attempts ON auth_receipt_id=receipt
             WHERE receipt=?1 AND status='TERMINAL'",
                [id.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .map_err(storage)?;
        ExecOutcome::from_u8(value)
            .ok_or(RuntimeError::Attempt(crate::AttemptError::InvalidOutcome))
    }
}
