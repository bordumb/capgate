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
use capgate_protocol::{Deployment, ObjectId, TypedToolCall};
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
    let rows = tx
        .query(
            "SELECT call_bytes FROM attempts \
             WHERE deployment_bytes = $1 \
               AND (status IN ('PENDING', 'CLAIMED') \
                    OR (terminal_outcome IN (3, 4) AND NOT reconciled))",
            &[&dep_bytes],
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
    let ad = call.adapter_v2().ok_or(RuntimeError::State(
        "corrupt namespace-4 call in attempts".into(),
    ))?;
    let parsed = ReviewedWorkspaceCall::decode_exact(ad.adapter_body())?;
    Ok(Some(parsed.session_id()))
}

fn sweep_terminal_sessions_in_tx(
    tx: &mut Transaction<'_>,
    dep_bytes: &[u8],
    locked_by_attempt: &BTreeSet<ObjectId>,
    now: u64,
    retention_grace_s: u64,
) -> Result<SessionPurgeReport, RuntimeError> {
    let rows = tx
        .query(
            "SELECT session_id, status, lease_expires_at, terminal_at \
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
        let sid_arr: [u8; 16] = r
            .get::<_, &[u8]>(0)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt session_id in GC".into()))?;
        let sid = ObjectId::from_bytes(sid_arr)?;
        let status = SessionStatus::parse_db(r.get(1))?;
        if locked_by_attempt.contains(&sid) {
            rep.retained_due_to_unresolved_attempt.push(sid);
            continue;
        }
        match status {
            SessionStatus::Active | SessionStatus::Frozen | SessionStatus::Applied => {
                rep.retained_active_or_applied += 1;
            }
            SessionStatus::Expired | SessionStatus::Revoked | SessionStatus::Discarded => {
                let lease_exp = r.get::<_, i64>(2) as u64;
                let term_at = r.get::<_, Option<i64>>(3).map_or(lease_exp, |v| v as u64);
                let eligible = term_at
                    .checked_add(retention_grace_s)
                    .is_some_and(|elig| elig <= now);
                if !eligible {
                    rep.retained_within_grace.push(sid);
                } else {
                    rep.purged_staged_entries += purge_single_session_rows(tx, sid)?;
                    rep.purged_sessions.push(sid);
                }
            }
        }
    }
    Ok(rep)
}

fn purge_single_session_rows(
    tx: &mut Transaction<'_>,
    session_id: ObjectId,
) -> Result<u64, RuntimeError> {
    let sid = session_id.as_bytes().as_slice();
    let staged_deleted = tx
        .execute(
            "DELETE FROM ee_staged_entries WHERE session_id = $1",
            &[&sid],
        )
        .map_err(|e| RuntimeError::State(format!("purge ee_staged_entries: {e}")))?;
    let _ = tx.execute(
        "DELETE FROM ee_frozen_reviews WHERE session_id = $1",
        &[&sid],
    );
    let _ = tx.execute(
        "DELETE FROM ee_review_escalations WHERE session_id = $1",
        &[&sid],
    );
    tx.execute(
        "DELETE FROM ee_fleet_sessions WHERE session_id = $1",
        &[&sid],
    )
    .map_err(|e| RuntimeError::State(format!("purge ee_fleet_sessions: {e}")))?;
    Ok(staged_deleted)
}
