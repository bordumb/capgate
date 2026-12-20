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
        return Err(RuntimeError::State(
            "incomplete attempt index disagrees with replay".into(),
        ));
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
                .map_err(|_| RuntimeError::State("negative attempt start time".into()))?,
        },
        _ => {
            return Err(RuntimeError::State(
                "inconsistent incomplete attempt".into(),
            ));
        }
    };
    Ok(IncompleteAttempt {
        auth_receipt_id: ObjectId::from_bytes(row.get("auth_receipt_id").map_err(storage)?)?,
        attempt_id: ObjectId::from_bytes(row.get("attempt_id").map_err(storage)?)?,
        phase,
    })
}

pub(crate) fn load(conn: &Connection, id: ObjectId) -> Result<IncompleteAttempt, RuntimeError> {
    let mut stmt = conn
        .prepare(
            "SELECT auth_receipt_id, attempt_id, status, executor_id, started_at \
             FROM attempts WHERE auth_receipt_id = ?1",
        )
        .map_err(storage)?;
    let mut rows = stmt.query([id.as_bytes()]).map_err(storage)?;
    decode(
        rows.next()
            .map_err(storage)?
            .ok_or_else(|| RuntimeError::State("missing attempt".into()))?,
    )
}

pub(crate) fn pending_id(
    conn: &Connection,
    id: ObjectId,
    submission: &[u8],
    call: &[u8],
) -> Result<ObjectId, RuntimeError> {
    use rusqlite::types::ValueRef;
    let mut stmt = conn.prepare(
        "SELECT auth_receipt_id, attempt_id, status, executor_id, started_at, submission_bytes, call_bytes
         FROM attempts WHERE auth_receipt_id = ?1"
    ).map_err(storage)?;
    let mut rows = stmt.query([id.as_bytes()]).map_err(storage)?;
    let row = rows
        .next()
        .map_err(storage)?
        .ok_or_else(|| RuntimeError::State("missing attempt".into()))?;
    let attempt = decode(row)?;
    if attempt.phase != AttemptPhase::Pending {
        return Err(RuntimeError::Conflict("attempt is no longer pending"));
    }
    if row.get_ref("submission_bytes").map_err(storage)? != ValueRef::Blob(submission)
        || row.get_ref("call_bytes").map_err(storage)? != ValueRef::Blob(call)
    {
        return Err(RuntimeError::Conflict(
            "persisted attempt bytes do not match verified submission",
        ));
    }
    Ok(attempt.attempt_id)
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
        receipt BLOB PRIMARY KEY, outcome INTEGER NOT NULL CHECK(outcome BETWEEN 1 AND 5)
    ) WITHOUT ROWID",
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
        return Err(RuntimeError::State("missing incomplete attempt".into()));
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
            .ok_or_else(|| RuntimeError::State("invalid stored outcome".into()))
    }
}
