//! Connection-local projection of component ownership. The signed log and epoch
//! history remain authoritative. A crash discards the projection completely.
use super::{RuntimeError, load_historical_trust_invariants, load_recorded_delegated_identities};
use capgate_crypto::{component_keys, key_id};
use capgate_protocol::{EncodedKey, ParsedSignedHop};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::BTreeMap;

type Owners = BTreeMap<Vec<u8>, [u8; 32]>;

fn storage(e: rusqlite::Error) -> RuntimeError {
    RuntimeError::State(format!("component ownership: {e}"))
}

pub(super) fn merge(owners: &mut Owners, delegated: Owners) -> Result<(), RuntimeError> {
    for (component, kid) in delegated {
        if owners
            .insert(component, kid)
            .is_some_and(|prev| prev != kid)
        {
            return Err(RuntimeError::State(
                "existing history reuses a component public key across key IDs".into(),
            ));
        }
    }
    Ok(())
}

/// Called only on a fresh store or after independent replay succeeds. A TEMP
/// table participates in the writer's transactions but never survives a reopen.
pub(super) fn rebuild(conn: &Connection) -> Result<(), RuntimeError> {
    let (revs, roles, mut expected) = load_historical_trust_invariants(conn)?;
    super::trust::rebuild(conn, &revs, &roles)?;
    let (_, delegated) = load_recorded_delegated_identities(conn)?;
    merge(&mut expected, delegated)?;
    conn.execute_batch(
        "CREATE TEMP TABLE component_owners (
            component BLOB PRIMARY KEY, kid BLOB NOT NULL CHECK(length(kid) = 32)
        ) WITHOUT ROWID",
    )
    .map_err(storage)?;
    for (component, kid) in &expected {
        insert(conn, component, kid)?;
    }
    reconcile(conn, &expected)
}

fn reconcile(conn: &Connection, expected: &Owners) -> Result<(), RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT component, kid FROM temp.component_owners ORDER BY component")
        .map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    let mut owners = expected.iter();
    while let Some(row) = rows.next().map_err(storage)? {
        let component: Vec<u8> = row.get(0).map_err(storage)?;
        let kid: [u8; 32] = row.get(1).map_err(storage)?;
        if owners.next() != Some((&component, &kid)) {
            return Err(RuntimeError::State(
                "component ownership disagrees with replay".into(),
            ));
        }
    }
    if owners.next().is_some() {
        return Err(RuntimeError::State(
            "missing component ownership after replay".into(),
        ));
    }
    Ok(())
}

fn insert(conn: &Connection, component: &[u8], kid: &[u8; 32]) -> Result<(), RuntimeError> {
    let changed = conn
        .prepare(
            "INSERT INTO temp.component_owners(component,kid) VALUES (?1,?2)
         ON CONFLICT(component) DO NOTHING",
        )
        .map_err(storage)?
        .execute(params![component, kid])
        .map_err(storage)?;
    if changed == 0 && lookup(conn, component)? != Some(*kid) {
        return Err(RuntimeError::State(
            "conflicting component ownership".into(),
        ));
    }
    Ok(())
}

pub(crate) fn record_hops(
    tx: &Transaction<'_>,
    hops: &[ParsedSignedHop],
) -> Result<(), RuntimeError> {
    record(tx, hops.iter().map(|hop| &hop.body().child))
}

pub(super) fn record<'a>(
    tx: &Transaction<'_>,
    keys: impl Iterator<Item = &'a EncodedKey>,
) -> Result<(), RuntimeError> {
    for key in keys {
        let kid = key_id(key);
        for component in component_keys(key) {
            insert(tx, &component, &kid)?;
        }
    }
    Ok(())
}

fn lookup(conn: &Connection, component: &[u8]) -> Result<Option<[u8; 32]>, RuntimeError> {
    conn.prepare("SELECT kid FROM temp.component_owners WHERE component = ?1")
        .map_err(storage)?
        .query_row([component], |row| row.get(0))
        .optional()
        .map_err(storage)
}

/// Keep storage errors separate from eligibility failures. Dispatch must
/// propagate a failed lookup even when the request is otherwise ineligible.
pub(crate) fn for_hops(
    conn: &Connection,
    hops: &[ParsedSignedHop],
) -> Result<Owners, RuntimeError> {
    let mut owners = Owners::new();
    for hop in hops {
        for component in component_keys(&hop.body().child) {
            if let Some(kid) = lookup(conn, &component)? {
                owners.insert(component, kid);
            }
        }
    }
    Ok(owners)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery_tests::{SPAWN_OR_REOPEN, open, private_dir, setup};
    use capgate_protocol::ActionSubmission;

    #[test]
    fn rollback_discards_new_owners_and_reconciliation_rejects_disagreement() {
        let _guard = SPAWN_OR_REOPEN.lock().unwrap();
        let dir = private_dir();
        let (_, bytes) = setup(&dir, 300);
        let sub = ActionSubmission::decode_exact(&bytes).unwrap();
        let hops = sub.chain().hops();
        let mut gw = open(&dir);
        let conn = gw.store.conn_mut();
        let (_, _, expected) = load_historical_trust_invariants(conn).unwrap();
        {
            let tx = conn.transaction().unwrap();
            record(&tx, hops.iter().map(|h| &h.body().child)).unwrap();
            assert!(!for_hops(&tx, hops).unwrap().is_empty());
            assert!(reconcile(&tx, &expected).is_err());
        }
        assert!(for_hops(conn, hops).unwrap().is_empty());
        reconcile(conn, &expected).unwrap();
        conn.execute("UPDATE temp.component_owners SET kid=zeroblob(32)", [])
            .unwrap();
        assert!(reconcile(conn, &expected).is_err());
        conn.execute("DELETE FROM temp.component_owners", [])
            .unwrap();
        assert!(reconcile(conn, &expected).is_err());
        drop(gw);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn interrupted_index_write_rolls_back_authorization_and_dispatch_rechecks_ownership() {
        let _guard = SPAWN_OR_REOPEN.lock().unwrap();
        let dir = private_dir();
        let (_, bytes) = setup(&dir, 300);
        let mut gw = open(&dir);
        gw.store
            .conn_mut()
            .execute_batch(
                "CREATE TEMP TRIGGER abort_projection BEFORE INSERT ON component_owners
             BEGIN SELECT RAISE(ABORT,'interrupted update'); END;",
            )
            .unwrap();
        assert!(gw.submit_action(&bytes).is_err());
        assert!(gw.store().load_log_records().unwrap().is_empty());
        assert!(gw.store().list_incomplete_attempts().unwrap().is_empty());
        gw.store
            .conn_mut()
            .execute_batch("DROP TRIGGER temp.abort_projection")
            .unwrap();
        let (id, _, retry) = gw.authorize_action_tx(&bytes).unwrap();
        assert!(!retry);
        let parsed = crate::ParsedAction::parse(&bytes).unwrap();
        let owners = for_hops(gw.store.conn_mut(), parsed.submission.chain().hops()).unwrap();
        assert_eq!(owners.len(), 1);
        gw.store
            .conn_mut()
            .execute(
                "UPDATE temp.component_owners SET kid=zeroblob(32) WHERE component=?1",
                [owners.keys().next().unwrap()],
            )
            .unwrap();
        assert!(gw.claim_dispatch_tx(id, &parsed).unwrap().is_none());
        assert!(!dir.join("ws/output").exists());
        drop(gw);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
