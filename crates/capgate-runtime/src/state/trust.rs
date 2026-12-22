//! Connection-local historical trust. Values are little-endian blobs because
//! revocation timestamps are unsigned and may exceed SQLite's signed range.
use super::*;
use capgate_protocol::DelegationChain;

type Kid = [u8; 32];

fn storage(e: rusqlite::Error) -> RuntimeError {
    RuntimeError::State(format!("historical trust: {e}"))
}

pub(super) fn rebuild(
    conn: &Connection,
    revs: &BTreeMap<Kid, u64>,
    roles: &BTreeMap<Kid, TrustRole>,
) -> Result<(), RuntimeError> {
    conn.execute_batch(
        "CREATE TEMP TABLE historical_trust (
        kid BLOB PRIMARY KEY, cutoff BLOB NOT NULL CHECK(length(cutoff)=8)
    ) WITHOUT ROWID",
    )
    .map_err(storage)?;
    for kid in roles.keys() {
        record(conn, kid, revs.get(kid).copied().unwrap_or(0))?;
    }
    let snapshot = lookup(conn, roles.keys().copied())?;
    if &snapshot.revoked != revs || !snapshot.trusted.iter().eq(roles.keys()) {
        return Err(RuntimeError::State(
            "historical trust disagrees with replay".into(),
        ));
    }
    Ok(())
}

// Rotation rejects a cleared or relaxed cutoff before reaching this write.
fn record(conn: &Connection, kid: &Kid, cutoff: u64) -> Result<(), RuntimeError> {
    conn.execute(
        "INSERT INTO temp.historical_trust(kid,cutoff) VALUES(?1,?2)
        ON CONFLICT(kid) DO UPDATE SET cutoff=excluded.cutoff",
        params![kid, cutoff.to_le_bytes()],
    )
    .map_err(storage)?;
    Ok(())
}

pub(super) fn rotate(
    tx: &rusqlite::Transaction<'_>,
    next: &ValidatedEpoch,
) -> Result<(), RuntimeError> {
    for entry in &next.trust().entries {
        let entry_kid = capgate_crypto::key_id(&entry.key);
        record(tx, &entry_kid, entry.revoked_at)?;
        for mkid in capgate_crypto::expand_key_kids(&entry.key) {
            if mkid != entry_kid {
                tx.execute(
                    "INSERT INTO temp.historical_trust(kid,cutoff) VALUES(?1,?2)
                     ON CONFLICT(kid) DO NOTHING",
                    params![mkid, 0u64.to_le_bytes()],
                )
                .map_err(storage)?;
            }
        }
    }
    Ok(())
}

pub(crate) type Trust = crate::adapter::TrustSnapshot;

fn lookup(conn: &Connection, keys: impl IntoIterator<Item = Kid>) -> Result<Trust, RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT cutoff FROM temp.historical_trust WHERE kid=?1")
        .map_err(storage)?;
    let mut trust = Trust::default();
    for kid in keys {
        let raw: Option<[u8; 8]> = stmt
            .query_row([kid], |r| r.get(0))
            .optional()
            .map_err(storage)?;
        if let Some(raw) = raw {
            trust.trusted.insert(kid);
            let cutoff = u64::from_le_bytes(raw);
            if cutoff != 0 {
                trust.revoked.insert(kid, cutoff);
            }
        }
    }
    Ok(trust)
}

pub(crate) fn for_chain(
    conn: &Connection,
    signer: Kid,
    epoch: &ValidatedEpoch,
    chain: &DelegationChain,
) -> Result<Trust, RuntimeError> {
    let hops = chain.hops();
    let root_kid = hops[0].body().parent_kid;
    let mut keys = Vec::new();
    keys.push(signer);
    keys.push(root_kid);
    if let Some(root_entry) = epoch
        .entries()
        .iter()
        .find(|e| e.role == TrustRole::Root && capgate_crypto::key_id(&e.key) == root_kid)
    {
        keys.extend(capgate_crypto::expand_key_kids(&root_entry.key));
    }
    for h in hops {
        keys.extend(capgate_crypto::expand_key_kids(&h.body().child));
        for dep in h.dependencies() {
            let dkid = *dep.root_kid();
            keys.push(dkid);
            if let Some(dre) = epoch
                .entries()
                .iter()
                .find(|e| e.role == TrustRole::Root && capgate_crypto::key_id(&e.key) == dkid)
            {
                keys.extend(capgate_crypto::expand_key_kids(&dre.key));
            }
        }
    }
    lookup(conn, keys)
}

pub(crate) fn for_signer(conn: &Connection, signer: Kid) -> Result<Trust, RuntimeError> {
    lookup(conn, [signer])
}

pub(crate) fn check_signer(conn: &Connection, signer: Kid, now: u64) -> Result<(), RuntimeError> {
    ensure_not_retroactively_revoked(&lookup(conn, [signer])?.revoked, &signer, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_cutoffs_survive_rollback_and_lookup_failure_is_fatal() {
        let mut conn = Connection::open_in_memory().unwrap();
        let kid = [1; 32];
        rebuild(
            &conn,
            &BTreeMap::from([(kid, u64::MAX)]),
            &BTreeMap::from([(kid, TrustRole::Root)]),
        )
        .unwrap();
        {
            let tx = conn.transaction().unwrap();
            record(&tx, &kid, 5).unwrap();
            assert!(check_signer(&tx, kid, 5).is_err());
        }
        check_signer(&conn, kid, 5).unwrap();
        assert!(check_signer(&conn, kid, u64::MAX).is_err());
        conn.execute_batch("DROP TABLE temp.historical_trust")
            .unwrap();
        assert!(check_signer(&conn, kid, 1).is_err());
    }
}
