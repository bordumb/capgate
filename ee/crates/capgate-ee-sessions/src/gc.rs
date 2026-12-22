//! Deterministic retention-bounded fleet session & staged overlay garbage collection
//! (`EE Spec 0003 §3.4`).
//!
//! Purges only terminal (`EXPIRED`, `REVOKED`, `DISCARDED`) sessions past
//! `terminal_at + retention_grace_s <= now` inside a serialized PostgreSQL transaction, while
//! refusing to delete active/frozen/applied sessions, sessions inside `retention_grace_s`, or
//! sessions referenced by any unresolved (`PENDING`, `CLAIMED`, or unreconciled `Unknown` /
//! `TimedOut`) `ReviewedWorkspaceAdapter` gateway attempt.

use crate::governance::{NAMESPACE_REVIEWED_WORKSPACE, ReviewedWorkspaceCall};
use crate::supervisor::{FleetSessionSupervisor, SessionStatus, verify_clock_and_epoch_bounds};
use capgate_protocol::{Deployment, ExecOutcome, ObjectId, TypedToolCall};
use capgate_runtime::RuntimeError;
use postgres::Transaction;
use std::collections::BTreeSet;

/// Auditable summary returned by [`FleetSessionSupervisor::purge_expired_sessions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPurgeReport {
    purged_sessions: Vec<ObjectId>,
    purged_staged_entries: u64,
    retained_within_grace: Vec<ObjectId>,
    retained_due_to_unresolved_attempt: Vec<ObjectId>,
    retained_active_or_applied: u64,
}

impl SessionPurgeReport {
    pub fn purged_sessions(&self) -> &[ObjectId] {
        &self.purged_sessions
    }
    pub fn purged_staged_entries(&self) -> u64 {
        self.purged_staged_entries
    }
    pub fn retained_within_grace(&self) -> &[ObjectId] {
        &self.retained_within_grace
    }
    pub fn retained_due_to_unresolved_attempt(&self) -> &[ObjectId] {
        &self.retained_due_to_unresolved_attempt
    }
    pub fn retained_active_or_applied(&self) -> u64 {
        self.retained_active_or_applied
    }
}

struct OptionalGcTables {
    staged_entries: bool,
    frozen_reviews: bool,
    review_escalations: bool,
    approval_votes: bool,
    approval_requests: bool,
    routed_approvals: bool,
    approval_outbox: bool,
    approval_rate_events: bool,
}

impl FleetSessionSupervisor {
    /// Purge terminal (`EXPIRED`, `REVOKED`, `DISCARDED`) sessions and their staged overlays past
    /// `terminal_at + retention_grace_s <= now` inside a serialized PostgreSQL transaction (`EE Spec 0003 §3.4`).
    pub fn purge_expired_sessions(
        &self,
        deployment: &Deployment,
        now: u64,
        retention_grace_s: u64,
    ) -> Result<SessionPurgeReport, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("session purge tx: {e}")))?;
        let dep = deployment.to_bytes();
        lock_deployment_head(&mut tx, &dep)?;
        let _ = verify_clock_and_epoch_bounds(&mut tx, deployment, now)?;
        expire_overdue_sessions_in_tx(&mut tx, &dep, now)?;
        let locked_by_attempt = load_unresolved_publication_sessions(&mut tx, &dep)?;
        let report = sweep_terminal_sessions_in_tx(
            &mut tx,
            &dep,
            &locked_by_attempt,
            now,
            retention_grace_s,
        )?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit session purge: {e}")))?;
        Ok(report)
    }
}

fn lock_deployment_head(tx: &mut Transaction<'_>, dep_bytes: &[u8]) -> Result<(), RuntimeError> {
    let _ = tx
        .query_opt(
            "SELECT clock_hwm FROM deployment_heads WHERE deployment_bytes = $1 FOR UPDATE",
            &[&dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("lock deployment_heads for GC: {e}")))?
        .ok_or_else(|| RuntimeError::State("unprovisioned deployment in postgres".into()))?;
    Ok(())
}

fn expire_overdue_sessions_in_tx(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    now: u64,
) -> Result<(), RuntimeError> {
    let now_i64 = i64::try_from(now).map_err(|_| RuntimeError::Conflict("timestamp overflow"))?;
    tx.execute(
        "UPDATE ee_fleet_sessions \
         SET status = 'EXPIRED', terminal_at = COALESCE(terminal_at, lease_expires_at) \
         WHERE deployment_bytes = $1 AND status IN ('ACTIVE', 'FROZEN') AND lease_expires_at <= $2",
        &[&dep_bytes, &now_i64],
    )
    .map_err(|e| RuntimeError::State(format!("expire overdue fleet sessions: {e}")))?;
    Ok(())
}

fn load_unresolved_publication_sessions(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
) -> Result<BTreeSet<ObjectId>, RuntimeError> {
    let timed_out = i16::from(ExecOutcome::TimedOut as u8);
    let unknown = i16::from(ExecOutcome::Unknown as u8);
    let rows = tx
        .query(
            "SELECT call_bytes FROM attempts \
             WHERE deployment_bytes = $1 \
               AND (status IN ('PENDING', 'CLAIMED') \
                    OR (status = 'TERMINAL' AND terminal_outcome IN ($2, $3) AND NOT reconciled))",
            &[&dep_bytes, &timed_out, &unknown],
        )
        .map_err(|e| RuntimeError::State(format!("query unresolved gateway attempts: {e}")))?;
    let mut locked = BTreeSet::new();
    for r in rows {
        let call_bytes: &[u8] = r.get(0);
        if let Some(sid) = extract_publication_session_id(call_bytes)? {
            locked.insert(sid);
        }
    }
    Ok(locked)
}

fn extract_publication_session_id(call_bytes: &[u8]) -> Result<Option<ObjectId>, RuntimeError> {
    let call = TypedToolCall::decode_exact(call_bytes)?;
    if call.namespace_id() != NAMESPACE_REVIEWED_WORKSPACE {
        return Ok(None);
    }
    let ad = call
        .adapter_v2()
        .ok_or_else(|| RuntimeError::State("corrupt namespace-4 call in attempts".into()))?;
    let parsed = ReviewedWorkspaceCall::decode_exact(ad.adapter_body())?;
    Ok(Some(parsed.session_id()))
}

fn detect_optional_gc_tables(tx: &mut Transaction<'_>) -> Result<OptionalGcTables, RuntimeError> {
    Ok(OptionalGcTables {
        staged_entries: table_exists_in_tx(tx, "ee_staged_entries")?,
        frozen_reviews: table_exists_in_tx(tx, "ee_frozen_reviews")?,
        review_escalations: table_exists_in_tx(tx, "ee_review_escalations")?,
        approval_votes: table_exists_in_tx(tx, "ee_approval_votes")?,
        approval_requests: table_exists_in_tx(tx, "ee_approval_requests")?,
        routed_approvals: table_exists_in_tx(tx, "ee_routed_approvals")?,
        approval_outbox: table_exists_in_tx(tx, "ee_approval_outbox")?,
        approval_rate_events: table_exists_in_tx(tx, "ee_approval_rate_events")?,
    })
}

fn table_exists_in_tx(tx: &mut Transaction<'_>, table_name: &str) -> Result<bool, RuntimeError> {
    let row = tx
        .query_one("SELECT to_regclass($1)::TEXT IS NOT NULL", &[&table_name])
        .map_err(|e| RuntimeError::State(format!("probe table {table_name}: {e}")))?;
    Ok(row.get(0))
}

fn sweep_terminal_sessions_in_tx(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    locked_by_attempt: &BTreeSet<ObjectId>,
    now: u64,
    retention_grace_s: u64,
) -> Result<SessionPurgeReport, RuntimeError> {
    let tables = detect_optional_gc_tables(tx)?;
    let rows = tx
        .query(
            "SELECT session_id, status, lease_expires_at, terminal_at, leaf_kid \
             FROM ee_fleet_sessions WHERE deployment_bytes = $1 ORDER BY session_id ASC FOR UPDATE",
            &[&dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("scan sessions for GC: {e}")))?;
    let mut rep = SessionPurgeReport {
        purged_sessions: Vec::new(),
        purged_staged_entries: 0,
        retained_within_grace: Vec::new(),
        retained_due_to_unresolved_attempt: Vec::new(),
        retained_active_or_applied: 0,
    };
    for r in rows {
        classify_or_purge_row(
            tx,
            dep_bytes,
            &r,
            &tables,
            locked_by_attempt,
            (now, retention_grace_s),
            &mut rep,
        )?;
    }
    Ok(rep)
}

fn classify_or_purge_row(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    r: &postgres::Row,
    tables: &OptionalGcTables,
    locked_by_attempt: &BTreeSet<ObjectId>,
    (now, retention_grace_s): (u64, u64),
    rep: &mut SessionPurgeReport,
) -> Result<(), RuntimeError> {
    let sid_arr: [u8; 16] = r
        .get::<_, &[u8]>(0)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt session_id in GC".into()))?;
    let sid = ObjectId::from_bytes(sid_arr)?;
    let status = SessionStatus::parse_db(r.get(1))?;
    let leaf_kid: [u8; 32] = r
        .get::<_, &[u8]>(4)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt leaf_kid in GC".into()))?;
    if locked_by_attempt.contains(&sid) {
        rep.retained_due_to_unresolved_attempt.push(sid);
        return Ok(());
    }
    match status {
        SessionStatus::Active | SessionStatus::Frozen | SessionStatus::Applied => {
            rep.retained_active_or_applied += 1;
        }
        SessionStatus::Expired | SessionStatus::Revoked | SessionStatus::Discarded => {
            let term_at = decode_row_terminal_timestamp(r)?;
            let eligible = term_at
                .checked_add(retention_grace_s)
                .is_some_and(|elig| elig <= now);
            if !eligible {
                rep.retained_within_grace.push(sid);
            } else {
                rep.purged_staged_entries += purge_single_session_rows(tx, sid, tables)?;
                purge_unreferenced_leaf_routed_approvals(tx, dep_bytes, &leaf_kid, now, tables)?;
                rep.purged_sessions.push(sid);
            }
        }
    }
    Ok(())
}

fn decode_row_terminal_timestamp(r: &postgres::Row) -> Result<u64, RuntimeError> {
    let lease_exp = u64::try_from(r.get::<_, i64>(2))
        .map_err(|_| RuntimeError::State("negative lease_expires_at in GC".into()))?;
    match r.get::<_, Option<i64>>(3) {
        Some(raw) => {
            u64::try_from(raw).map_err(|_| RuntimeError::State("negative terminal_at in GC".into()))
        }
        None => Ok(lease_exp),
    }
}

fn purge_single_session_rows(
    tx: &mut Transaction<'_>,
    session_id: ObjectId,
    tables: &OptionalGcTables,
) -> Result<u64, RuntimeError> {
    let sid = session_id.as_bytes().as_slice();
    let mut staged_deleted = 0u64;
    if tables.staged_entries {
        staged_deleted = tx
            .execute(
                "DELETE FROM ee_staged_entries WHERE session_id = $1",
                &[&sid],
            )
            .map_err(|e| RuntimeError::State(format!("purge ee_staged_entries: {e}")))?;
    }
    if tables.frozen_reviews {
        tx.execute(
            "DELETE FROM ee_frozen_reviews WHERE session_id = $1",
            &[&sid],
        )
        .map_err(|e| RuntimeError::State(format!("purge ee_frozen_reviews: {e}")))?;
    }
    purge_escalation_and_approval_rows(tx, sid, tables)?;
    tx.execute(
        "DELETE FROM ee_fleet_sessions WHERE session_id = $1",
        &[&sid],
    )
    .map_err(|e| RuntimeError::State(format!("purge ee_fleet_sessions: {e}")))?;
    Ok(staged_deleted)
}

fn purge_escalation_and_approval_rows(
    tx: &mut Transaction<'_>,
    sid: &[u8],
    tables: &OptionalGcTables,
) -> Result<(), RuntimeError> {
    if !tables.review_escalations {
        return Ok(());
    }
    if tables.approval_votes {
        tx.execute(
            "DELETE FROM ee_approval_votes \
             WHERE request_id IN (SELECT request_id FROM ee_review_escalations WHERE session_id = $1)",
            &[&sid],
        )
        .map_err(|e| RuntimeError::State(format!("purge ee_approval_votes: {e}")))?;
    }
    if tables.routed_approvals {
        tx.execute(
            "DELETE FROM ee_routed_approvals \
             WHERE request_id IN (SELECT request_id FROM ee_review_escalations WHERE session_id = $1)",
            &[&sid],
        )
        .map_err(|e| RuntimeError::State(format!("purge ee_routed_approvals: {e}")))?;
    }
    if tables.approval_outbox {
        tx.execute(
            "DELETE FROM ee_approval_outbox \
             WHERE request_id IN (SELECT request_id FROM ee_review_escalations WHERE session_id = $1)",
            &[&sid],
        )
        .map_err(|e| RuntimeError::State(format!("purge ee_approval_outbox: {e}")))?;
    }
    if tables.approval_requests {
        tx.execute(
            "DELETE FROM ee_approval_requests \
             WHERE request_id IN (SELECT request_id FROM ee_review_escalations WHERE session_id = $1)",
            &[&sid],
        )
        .map_err(|e| RuntimeError::State(format!("purge ee_approval_requests: {e}")))?;
    }
    tx.execute(
        "DELETE FROM ee_review_escalations WHERE session_id = $1",
        &[&sid],
    )
    .map_err(|e| RuntimeError::State(format!("purge ee_review_escalations: {e}")))?;
    Ok(())
}

fn purge_unreferenced_leaf_routed_approvals(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    leaf_kid: &[u8; 32],
    now: u64,
    tables: &OptionalGcTables,
) -> Result<(), RuntimeError> {
    let still_referenced: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM ee_fleet_sessions WHERE deployment_bytes = $1 AND leaf_kid = $2)",
            &[&dep_bytes, &leaf_kid.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("check remaining leaf_kid sessions: {e}")))?
        .get(0);
    if still_referenced {
        return Ok(());
    }
    if tables.approval_rate_events {
        tx.execute(
            "DELETE FROM ee_approval_rate_events WHERE deployment_bytes = $1 AND requester_leaf_kid = $2",
            &[&dep_bytes, &leaf_kid.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("purge ee_approval_rate_events: {e}")))?;
    }
    if !tables.routed_approvals || !tables.approval_requests {
        return Ok(());
    }
    let eligible_ids = collect_purgeable_routed_request_ids(tx, dep_bytes, leaf_kid, now, tables)?;
    for rid in &eligible_ids {
        delete_single_routed_request_cascade(tx, rid.as_slice(), tables)?;
    }
    Ok(())
}

fn collect_purgeable_routed_request_ids(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    leaf_kid: &[u8; 32],
    now: u64,
    tables: &OptionalGcTables,
) -> Result<Vec<[u8; 16]>, RuntimeError> {
    let now_i64 = i64::try_from(now).map_err(|_| RuntimeError::Conflict("timestamp overflow"))?;
    let sql = if tables.approval_outbox {
        "SELECT r.request_id FROM ee_routed_approvals r \
         JOIN ee_approval_requests a ON a.request_id = r.request_id \
         WHERE r.deployment_bytes = $1 AND r.requester_leaf_kid = $2 \
           AND (a.status IN ('APPROVED', 'DENIED', 'EXPIRED') OR r.expires_at <= $3) \
           AND NOT EXISTS (SELECT 1 FROM ee_approval_outbox o WHERE o.request_id = r.request_id AND o.acked_at IS NULL)"
    } else {
        "SELECT r.request_id FROM ee_routed_approvals r \
         JOIN ee_approval_requests a ON a.request_id = r.request_id \
         WHERE r.deployment_bytes = $1 AND r.requester_leaf_kid = $2 \
           AND (a.status IN ('APPROVED', 'DENIED', 'EXPIRED') OR r.expires_at <= $3)"
    };
    let rows = tx
        .query(sql, &[&dep_bytes, &leaf_kid.as_slice(), &now_i64])
        .map_err(|e| RuntimeError::State(format!("query purgeable routed approvals: {e}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let rid: [u8; 16] = row
            .get::<_, &[u8]>(0)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt routed request_id in GC".into()))?;
        out.push(rid);
    }
    Ok(out)
}

fn delete_single_routed_request_cascade(
    tx: &mut Transaction<'_>,
    rid: &[u8],
    tables: &OptionalGcTables,
) -> Result<(), RuntimeError> {
    if tables.approval_votes {
        tx.execute(
            "DELETE FROM ee_approval_votes WHERE request_id = $1",
            &[&rid],
        )
        .map_err(|e| RuntimeError::State(format!("purge routed ee_approval_votes: {e}")))?;
    }
    if tables.approval_outbox {
        tx.execute(
            "DELETE FROM ee_approval_outbox WHERE request_id = $1",
            &[&rid],
        )
        .map_err(|e| RuntimeError::State(format!("purge routed ee_approval_outbox: {e}")))?;
    }
    tx.execute(
        "DELETE FROM ee_approval_requests WHERE request_id = $1",
        &[&rid],
    )
    .map_err(|e| RuntimeError::State(format!("purge routed ee_approval_requests: {e}")))?;
    tx.execute(
        "DELETE FROM ee_routed_approvals WHERE request_id = $1",
        &[&rid],
    )
    .map_err(|e| RuntimeError::State(format!("purge routed ee_routed_approvals: {e}")))?;
    Ok(())
}
