//! Log ordering, checkpoint debt and stream counters.
use super::*;

impl StateStore {
    /// Confirm `(index, hash)` matches an existing `Checkpoint` record in THIS store's log.
    pub fn verify_anchor_matches_log(
        &self,
        index: u64,
        hash: &[u8; 64],
    ) -> Result<(), RuntimeError> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT record_hash FROM log WHERE log_index = ?1 AND domain = 8",
                params![index as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        match row {
            Some(stored) if stored.as_slice() == hash.as_slice() => Ok(()),
            _ => Err(RuntimeError::State(
                "existing anchor does not match any checkpoint in this store; refusing overwrite"
                    .into(),
            )),
        }
    }

    pub fn is_checkpoint_required(&self) -> Result<bool, RuntimeError> {
        let v: Option<i64> = self
            .conn
            .query_row(
                "SELECT required FROM checkpoint_debt WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(v.unwrap_or(0) != 0)
    }

    /// Crate-private mark-only helper (P1-5d): clearing `checkpoint_debt` is only allowed
    /// atomically inside a successful `append_checkpoint` transaction.
    pub(crate) fn mark_checkpoint_required(&mut self) -> Result<(), RuntimeError> {
        self.conn
            .execute(
                "INSERT INTO checkpoint_debt (id, required) VALUES (1, 1) \
                 ON CONFLICT(id) DO UPDATE SET required = 1",
                [],
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(())
    }

    pub fn clock_high_water(&self) -> Result<u64, RuntimeError> {
        load_clock_hwm(&self.conn)
    }

    /// Return the next unused action sequence (`last_seq + 1`, or `1` if unseen) for the given
    /// delegation chain and leaf key id. Enables durable resume across `mcp-proxy` restarts.
    pub fn next_seq_for_stream(
        &self,
        chain_bytes: &[u8],
        leaf_kid: &[u8; 32],
    ) -> Result<u64, RuntimeError> {
        let chain = capgate_protocol::DelegationChain::decode_exact(chain_bytes)?;
        self.next_seq_for_chain(&chain, leaf_kid)
    }

    pub(crate) fn next_seq_for_chain(
        &self,
        chain: &capgate_protocol::DelegationChain,
        leaf_kid: &[u8; 32],
    ) -> Result<u64, RuntimeError> {
        let hop0 = chain
            .hops()
            .first()
            .ok_or_else(|| RuntimeError::State("empty delegation chain".into()))?;
        let epoch = self.current_epoch()?;
        let sk = stream_db_key(&StreamKey {
            deployment_bytes: epoch.policy().deployment.to_bytes(),
            root_kid: hop0.body().parent_kid,
            chain_id: hop0.body().chain_id,
            terminal_hop_digest: capgate_crypto::terminal_hop_digest(chain),
            leaf_kid: *leaf_kid,
        });
        let seq: Option<i64> = self
            .conn
            .query_row(
                "SELECT seq FROM streams WHERE stream_key = ?1",
                params![sk],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let next = seq
            .map(|v| (v as u64).checked_add(1))
            .unwrap_or(Some(1))
            .ok_or_else(|| RuntimeError::State("stream sequence exhausted".into()))?;
        Ok(next)
    }

    pub fn load_log_records(&self) -> Result<Vec<Vec<u8>>, RuntimeError> {
        load_log_records_conn(&self.conn)
    }

    /// Return the current committed SQLite `log_index` head (`0` when the log is empty).
    pub fn current_log_index(&self) -> Result<u64, RuntimeError> {
        let max_idx: Option<i64> = self
            .conn
            .query_row("SELECT MAX(log_index) FROM log", [], |r| r.get(0))
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(max_idx.unwrap_or(0) as u64)
    }

    /// Stream committed log rows strictly after `cursor` in ascending `log_index` order
    /// without materializing the full log in memory.
    pub fn visit_log_records_after(
        &self,
        cursor: u64,
        mut visit: impl FnMut(u64, &[u8], &[u8; 64]) -> Result<std::ops::ControlFlow<()>, RuntimeError>,
    ) -> Result<(), RuntimeError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT log_index, record_bytes, record_hash FROM log WHERE log_index > ?1 ORDER BY log_index ASC",
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let mut rows = stmt
            .query(params![cursor as i64])
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| RuntimeError::State(e.to_string()))?
        {
            let log_index =
                row.get::<_, i64>(0)
                    .map_err(|e| RuntimeError::State(e.to_string()))? as u64;
            let record_bytes = row
                .get_ref(1)
                .map_err(|e| RuntimeError::State(e.to_string()))?
                .as_bytes()
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            let hash_bytes = row
                .get_ref(2)
                .map_err(|e| RuntimeError::State(e.to_string()))?
                .as_bytes()
                .map_err(|e| RuntimeError::State(e.to_string()))?;
            let record_hash: [u8; 64] = hash_bytes
                .try_into()
                .map_err(|_| RuntimeError::State("corrupt log record_hash length".into()))?;
            if visit(log_index, record_bytes, &record_hash)?.is_break() {
                break;
            }
        }
        Ok(())
    }

    /// Return committed log rows strictly after `cursor` in ascending `log_index` order.
    pub fn log_records_after(&self, cursor: u64) -> Result<Vec<CommittedLogRow>, RuntimeError> {
        let mut out = Vec::new();
        self.visit_log_records_after(cursor, |log_index, record_bytes, record_hash| {
            out.push(CommittedLogRow {
                log_index,
                record_bytes: record_bytes.to_vec(),
                record_hash: *record_hash,
            });
            Ok(std::ops::ControlFlow::Continue(()))
        })?;
        Ok(out)
    }

    pub fn non_checkpoint_since_last(&self) -> Result<u64, RuntimeError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM log WHERE log_index > COALESCE((SELECT MAX(log_index) FROM log WHERE domain = 8), 0)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        Ok(count as u64)
    }
}

pub struct CommittedLogRow {
    pub log_index: u64,
    pub record_bytes: Vec<u8>,
    pub record_hash: [u8; 64],
}
pub(crate) fn load_clock_hwm(conn: &Connection) -> Result<u64, RuntimeError> {
    let v: i64 = conn
        .query_row("SELECT clock_hwm FROM meta WHERE id = 1", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    Ok(v as u64)
}

fn load_log_records_conn(conn: &Connection) -> Result<Vec<Vec<u8>>, RuntimeError> {
    let mut stmt = conn
        .prepare("SELECT record_bytes FROM log ORDER BY log_index ASC")
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| RuntimeError::State(e.to_string()))?);
    }
    Ok(out)
}

pub(crate) fn stream_db_key(s: &StreamKey) -> Vec<u8> {
    let mut w = capgate_protocol::Writer::new();
    w.write_blob(&s.deployment_bytes);
    w.write_bytes(&s.root_kid);
    w.write_bytes(s.chain_id.as_bytes());
    w.write_bytes(&s.terminal_hop_digest);
    w.write_bytes(&s.leaf_kid);
    w.into_bytes()
}

pub(crate) fn tombstone_db_key(t: &TombstoneKey) -> Vec<u8> {
    let mut w = capgate_protocol::Writer::new();
    w.write_blob(&t.deployment_bytes);
    w.write_bytes(&t.root_kid);
    w.write_bytes(t.chain_id.as_bytes());
    w.write_bytes(&t.parent_kid);
    w.write_bytes(&t.previous);
    w.write_bytes(t.revocation_id.as_bytes());
    w.into_bytes()
}

const HEAD_POLICY: &str = "SELECT policy_bytes, trust_bytes FROM epochs WHERE policy_digest = ?1";

pub(crate) fn log_head(tx: &rusqlite::Transaction<'_>) -> Result<(u64, [u8; 64]), RuntimeError> {
    let row: Option<(i64, i64, Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT log_index, domain, record_bytes, record_hash FROM log ORDER BY log_index DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    match row {
        None => Ok((0, [0u8; 64])),
        Some((idx, db_domain, raw, h)) => {
            let hash: [u8; 64] = h
                .try_into()
                .map_err(|_| RuntimeError::State("corrupt log head hash".into()))?;
            let (domain, body, _) = capgate_protocol::ParsedRecord::peek_header(&raw)?;
            if db_domain != domain as u8 as i64 {
                return Err(RuntimeError::State(
                    "cached log head domain disagrees with signed record".into(),
                ));
            }
            let common = capgate_protocol::ParsedRecord::peek_common(&body)?;
            let (p_bytes, t_bytes): (Vec<u8>, Vec<u8>) = tx
                .query_row(HEAD_POLICY, params![common.policy_digest.as_slice()], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .map_err(|e| RuntimeError::State(format!("lookup log head epoch: {e}")))?;
            let ep = ValidatedEpoch::validate(
                PolicyRecord::decode_exact(&p_bytes)?,
                TrustBundle::decode_exact(&t_bytes)?,
            )?;
            let signer = ep.lookup_key(
                &common.signer_kid,
                TrustRole::ReceiptSigner,
                common.recorded_at,
            )?;
            let expected = digest_slot(
                signer.key.suite,
                capgate_protocol::DomainId::RecordDigest,
                &raw,
            )
            .into_bytes();
            if hash != expected {
                return Err(RuntimeError::State(
                    "cached log head hash disagrees with signed record".into(),
                ));
            }
            Ok((idx as u64, hash))
        }
    }
}

pub(crate) fn non_checkpoint_since_last_tx(
    tx: &rusqlite::Transaction<'_>,
) -> Result<u64, RuntimeError> {
    let count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM log WHERE log_index > COALESCE((SELECT MAX(log_index) FROM log WHERE domain = 8), 0)",
            [],
            |r| r.get(0),
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    Ok(count as u64)
}

pub(crate) fn insert_log_row(
    tx: &rusqlite::Transaction<'_>,
    log_index: u64,
    domain: RecordDomain,
    record_bytes: &[u8],
    record_hash: &[u8; 64],
) -> Result<(), RuntimeError> {
    tx.execute(
        "INSERT INTO log (log_index, domain, record_bytes, record_hash) VALUES (?1, ?2, ?3, ?4)",
        params![
            log_index as i64,
            domain as u8 as i64,
            record_bytes,
            record_hash.as_slice()
        ],
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
    // Set checkpoint debt atomically for non-checkpoint records and clear it on EVERY
    // checkpoint path (both manual append_checkpoint and auto maybe_checkpoint_in_tx, P1-5e).
    let debt_val = i64::from(domain != RecordDomain::Checkpoint);
    tx.execute(
        "INSERT INTO checkpoint_debt (id, required) VALUES (1, ?1) \
         ON CONFLICT(id) DO UPDATE SET required = excluded.required",
        params![debt_val],
    )
    .map_err(|e| RuntimeError::State(e.to_string()))?;
    Ok(())
}

#[test]
fn digest_lookup_uses_index_on_upgrade_and_new_epochs() {
    use rusqlite::StatementStatus;
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(SCHEMA_SQL).unwrap();
    let insert = |i: i64| {
        conn.execute(
            "INSERT INTO epochs VALUES(?1,x'01',x'02',?2)",
            params![i, i.to_le_bytes()],
        )
        .unwrap();
    };
    for n in 1..=100 {
        insert(n);
    }
    let steps = |n: i64| {
        let mut stmt = conn.prepare(HEAD_POLICY).unwrap();
        let policy: Vec<u8> = stmt.query_row([n.to_le_bytes()], |row| row.get(0)).unwrap();
        assert_eq!(policy, [1]);
        stmt.get_status(StatementStatus::FullscanStep)
    };
    assert!(steps(100) >= 99);
    prepare_lookup_indexes(&conn).unwrap();
    assert_eq!(steps(100), 0);
    insert(101);
    assert_eq!(steps(101), 0);
}
