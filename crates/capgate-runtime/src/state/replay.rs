//! Independent reconciliation of signed evidence with every durable projection.
use super::*;
/// Full genesis-to-head replay reconciliation checking metadata (`current_epoch`, `clock_hwm`),
/// every cached `(log.domain, log.record_hash)`, and exact row-by-row equality for `root_bindings`,
/// `streams`, `tombstones`, `action_ids`, `order_ids`, and `attempts`.
pub(super) fn verify_log_consistency(
    conn: &Connection,
    expected_deployment: &Deployment,
) -> Result<(), RuntimeError> {
    let history = load_all_epochs(conn, expected_deployment)?;
    // Validate cross-epoch role exclusivity & component ownership even on an empty log (P1-F).
    let _ = load_historical_trust_invariants(conn)?;
    // Validate the persisted effective-window schedule even on an empty log (P1-3d).
    let persisted_intervals = load_verified_epoch_intervals(conn, &history)?;
    let (meta_dep, meta_epoch, clock_hwm, provisioned): (Vec<u8>, i64, i64, i64) = conn
        .query_row(
            "SELECT deployment, current_epoch, clock_hwm, provisioned FROM meta WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    if provisioned != 1 || meta_dep != expected_deployment.to_bytes() {
        return Err(RuntimeError::State(
            "meta.deployment disagrees with expected deployment".into(),
        ));
    }
    // Compare using unsigned u64 epoch ordering (SQLite MAX() is signed i64).
    let Some((&max_epoch_u64, _)) = history.last_key_value() else {
        return Err(RuntimeError::State("store has no policy epochs".into()));
    };
    let meta_epoch_u64 = meta_epoch as u64;
    if meta_epoch_u64 != max_epoch_u64 || !history.contains_key(&meta_epoch_u64) {
        return Err(RuntimeError::State(
            "meta.current_epoch disagrees with latest epoch in epochs table".into(),
        ));
    }

    let (log_count, min_idx, max_idx): (i64, Option<i64>, Option<i64>) = conn
        .query_row(
            "SELECT COUNT(*), MIN(log_index), MAX(log_index) FROM log",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    if log_count > 0 && (min_idx != Some(1) || max_idx != Some(log_count)) {
        return Err(RuntimeError::State(
            "signed log indices are not contiguous 1..=N".into(),
        ));
    }

    let roots_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM root_bindings", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let streams_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM streams", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let actions_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM action_ids", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let orders_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM order_ids", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let tomb_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM tombstones", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;
    let attempts_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM attempts", [], |r| r.get(0))
        .map_err(|e| RuntimeError::State(e.to_string()))?;

    if log_count == 0 {
        if roots_cnt + streams_cnt + actions_cnt + orders_cnt + tomb_cnt + attempts_cnt > 0 {
            return Err(RuntimeError::State(
                "state rows exist but signed log is empty (possible log loss)".into(),
            ));
        }
        if clock_hwm != 0 {
            return Err(RuntimeError::State(
                "nonzero meta.clock_hwm with empty signed log (possible log loss)".into(),
            ));
        }
        return Ok(());
    }

    let mut log_rows: Vec<(i64, i64, Vec<u8>, Vec<u8>)> = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT log_index, domain, record_bytes, record_hash FROM log ORDER BY log_index ASC")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            log_rows.push(r.map_err(|e| RuntimeError::State(e.to_string()))?);
        }
    }
    let records: Vec<Vec<u8>> = log_rows.iter().map(|(_, _, b, _)| b.clone()).collect();
    let opts = VerifyOptions {
        effective_intervals: Some(persisted_intervals),
        ..Default::default()
    };
    let report = verify_log_from_genesis(&records, expected_deployment, &history, &opts)
        .map_err(|e| RuntimeError::State(format!("startup log replay failed: {e}")))?;

    let policy_by_digest: BTreeMap<[u8; 64], &ValidatedEpoch> = history
        .values()
        .map(|ep| (*ep.policy_digest().as_bytes(), ep))
        .collect();
    let dep_bytes = expected_deployment.to_bytes();

    #[derive(Debug)]
    struct ExpectedAttempt {
        status: &'static str,
        attempt_id: Option<Vec<u8>>,
        submission_bytes: Vec<u8>,
        call_bytes: Vec<u8>,
        executor_id: Option<String>,
        started_at: Option<u64>,
    }

    type ActionMap = BTreeMap<(Vec<u8>, Vec<u8>), (Vec<u8>, Vec<u8>)>;
    type OrderMap = BTreeMap<(Vec<u8>, Vec<u8>, Vec<u8>), (Vec<u8>, Vec<u8>)>;

    let mut expected_roots: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut expected_streams: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    let mut expected_tombstones: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut expected_actions: ActionMap = BTreeMap::new();
    let mut expected_orders: OrderMap = BTreeMap::new();
    let mut expected_attempts: BTreeMap<Vec<u8>, ExpectedAttempt> = BTreeMap::new();
    let mut max_recorded_at = 0u64;
    let mut last_log_epoch = 0u64;

    for (db_idx, db_domain, raw, db_hash) in &log_rows {
        let (domain, body, _) = capgate_protocol::ParsedRecord::peek_header(raw)?;
        let common = capgate_protocol::ParsedRecord::peek_common(&body)?;
        if *db_domain != domain as u8 as i64 {
            return Err(RuntimeError::State(format!(
                "cached log.domain disagrees with signed record at index {db_idx}"
            )));
        }
        let epoch = policy_by_digest
            .get(&common.policy_digest)
            .copied()
            .ok_or_else(|| {
                RuntimeError::State("signed record references unknown policy digest".into())
            })?;
        let signer = epoch.lookup_key(
            &common.signer_kid,
            TrustRole::ReceiptSigner,
            common.recorded_at,
        )?;
        let exp_hash = digest_slot(
            signer.key.suite,
            capgate_protocol::DomainId::RecordDigest,
            raw,
        )
        .into_bytes();
        if db_hash.as_slice() != exp_hash.as_slice() {
            return Err(RuntimeError::State(format!(
                "cached log.record_hash disagrees with signed record at index {db_idx}"
            )));
        }
        max_recorded_at = max_recorded_at.max(common.recorded_at);
        last_log_epoch = last_log_epoch.max(epoch.policy().epoch);

        match domain {
            RecordDomain::Auth => {
                let auth = AuthRecordBody::decode_exact(&body)?;
                let (_, dp) = decode_envelope(&auth.decision)?;
                let dec = DecisionFrameV1::decode_exact(dp)?;
                match auth.request_kind {
                    capgate_protocol::RequestKind::Action => {
                        let sub = ActionSubmission::decode_exact(&auth.evidence)?;
                        let hop0 = &sub.chain().hops()[0];
                        let rk = crate::root_binding_key(
                            expected_deployment,
                            &hop0.body().parent_kid,
                            sub.action().chain_id(),
                        );
                        expected_roots.insert(rk, hop0.raw_signed().to_vec());
                        let sk = stream_db_key(&StreamKey {
                            deployment_bytes: dep_bytes.clone(),
                            root_kid: hop0.body().parent_kid,
                            chain_id: sub.action().chain_id(),
                            leaf_kid: *sub.action().leaf_kid(),
                        });
                        expected_actions.insert(
                            (sk.clone(), sub.action().action_id().as_bytes().to_vec()),
                            (auth.evidence.clone(), raw.clone()),
                        );
                        if dec.decision == DecisionKind::Allow {
                            expected_streams.insert(sk, dec.next_seq);
                            expected_attempts.insert(
                                auth.receipt_id.as_bytes().to_vec(),
                                ExpectedAttempt {
                                    status: "PENDING",
                                    attempt_id: None,
                                    submission_bytes: auth.evidence,
                                    call_bytes: sub.action().call_bytes().to_vec(),
                                    executor_id: None,
                                    started_at: None,
                                },
                            );
                        }
                    }
                    RequestKind::Revoke => {
                        let sub = RevokeSubmission::decode_exact(&auth.evidence)?;
                        let hop0 = &sub.target_chain().hops()[0];
                        let rk = crate::root_binding_key(
                            expected_deployment,
                            &hop0.body().parent_kid,
                            sub.order().chain_id,
                        );
                        expected_roots.insert(rk, hop0.raw_signed().to_vec());
                        expected_orders.insert(
                            (
                                dep_bytes.clone(),
                                sub.order().issuer_kid.to_vec(),
                                sub.order().order_id.as_bytes().to_vec(),
                            ),
                            (auth.evidence.clone(), raw.clone()),
                        );
                        if dec.decision == DecisionKind::RevokedAck {
                            let target_idx = sub.order().index as usize;
                            let target_hop =
                                sub.target_chain().hops().get(target_idx).ok_or_else(|| {
                                    RuntimeError::State(
                                        "revocation target index out of bounds during replay"
                                            .into(),
                                    )
                                })?;
                            let tk = tombstone_db_key(&TombstoneKey {
                                deployment_bytes: dep_bytes.clone(),
                                root_kid: hop0.body().parent_kid,
                                chain_id: sub.order().chain_id,
                                parent_kid: target_hop.body().parent_kid,
                                previous: target_hop.body().previous,
                                revocation_id: target_hop.body().revocation_id,
                            });
                            expected_tombstones.insert(tk);
                        }
                    }
                }
            }
            RecordDomain::Dispatch => {
                let disp = DispatchRecordBody::decode_exact(&body)?;
                let att = expected_attempts
                    .get_mut(disp.auth_receipt_id.as_bytes().as_slice())
                    .ok_or_else(|| {
                        RuntimeError::State("dispatch references unknown ALLOW receipt".into())
                    })?;
                if att.status != "PENDING" {
                    return Err(RuntimeError::State(
                        "duplicate or invalid dispatch transition in log".into(),
                    ));
                }
                att.status = "CLAIMED";
                att.attempt_id = Some(disp.attempt_id.as_bytes().to_vec());
                att.executor_id = Some(disp.executor_id.as_str().to_string());
                att.started_at = Some(common.recorded_at);
            }
            RecordDomain::Exec => {
                let exec = ExecRecordBody::decode_exact(&body)?;
                // Populate only from signed evidence. A failed reconciliation drops this connection.
                attempts::record_outcome(conn, exec.auth_receipt_id, exec.outcome)?;
                let att = expected_attempts
                    .get_mut(exec.auth_receipt_id.as_bytes().as_slice())
                    .ok_or_else(|| {
                        RuntimeError::State("exec references unknown ALLOW receipt".into())
                    })?;
                match att.status {
                    "PENDING" => {
                        att.status = "TERMINAL";
                        att.attempt_id = Some(exec.attempt_id.as_bytes().to_vec());
                        att.executor_id = None;
                        att.started_at = None;
                    }
                    "CLAIMED" => {
                        if att.attempt_id.as_deref() != Some(exec.attempt_id.as_bytes().as_slice())
                            || att.executor_id.as_deref() != Some(exec.executor_id.as_str())
                            || att.started_at != Some(exec.started_at)
                        {
                            return Err(RuntimeError::State(
                                "exec record disagrees with claimed dispatch metadata".into(),
                            ));
                        }
                        att.status = "TERMINAL";
                    }
                    _ => {
                        return Err(RuntimeError::State(
                            "duplicate terminal exec record in log".into(),
                        ));
                    }
                }
            }
            RecordDomain::Checkpoint => {}
        }
    }

    if (meta_epoch as u64) < last_log_epoch {
        return Err(RuntimeError::State(
            "meta.current_epoch is behind signed log epoch".into(),
        ));
    }
    if (clock_hwm as u64) < max_recorded_at {
        return Err(RuntimeError::State(
            "meta.clock_hwm is behind signed log recorded_at".into(),
        ));
    }

    // Reconcile root_bindings.
    if roots_cnt as usize != expected_roots.len() {
        return Err(RuntimeError::State(
            "root_bindings count disagrees with signed log".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare("SELECT root_key, hop0_bytes FROM root_bindings")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let (rk, hop0) = r.map_err(|e| RuntimeError::State(e.to_string()))?;
            let Some(exp_hop0) = expected_roots.get(&rk) else {
                return Err(RuntimeError::State(
                    "unexpected root_bindings row missing from signed log".into(),
                ));
            };
            if exp_hop0 != &hop0 {
                return Err(RuntimeError::State(
                    "root_bindings hop0_bytes disagrees with signed log".into(),
                ));
            }
        }
    }

    // Reconcile action_ids.
    if report.record_count as i64 != log_count {
        return Err(RuntimeError::State(
            "replayed record count disagrees with SQLite log count".into(),
        ));
    }
    if actions_cnt as u64 != report.allowed_count + report.denied_count
        || actions_cnt as usize != expected_actions.len()
    {
        return Err(RuntimeError::State(
            "action_ids count disagrees with signed log".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare("SELECT stream_key, action_id, submission_bytes, auth_record FROM action_ids")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let (sk, aid, sub_b, rec_b) = r.map_err(|e| RuntimeError::State(e.to_string()))?;
            let Some((exp_sub, exp_rec)) = expected_actions.get(&(sk, aid)) else {
                return Err(RuntimeError::State(
                    "unexpected action_ids row missing from signed log".into(),
                ));
            };
            if exp_sub != &sub_b || exp_rec != &rec_b {
                return Err(RuntimeError::State(
                    "action_ids bytes disagree with signed log".into(),
                ));
            }
        }
    }

    // Reconcile order_ids.
    if orders_cnt as u64 != report.revoked_count || orders_cnt as usize != expected_orders.len() {
        return Err(RuntimeError::State(
            "order_ids count disagrees with signed log".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare(
                "SELECT deployment, issuer_kid, order_id, submission_bytes, auth_record FROM order_ids",
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let (dep, ikid, oid, sub_b, rec_b) =
                r.map_err(|e| RuntimeError::State(e.to_string()))?;
            let Some((exp_sub, exp_rec)) = expected_orders.get(&(dep, ikid, oid)) else {
                return Err(RuntimeError::State(
                    "unexpected order_ids row missing from signed log".into(),
                ));
            };
            if exp_sub != &sub_b || exp_rec != &rec_b {
                return Err(RuntimeError::State(
                    "order_ids bytes disagree with signed log".into(),
                ));
            }
        }
    }

    // Reconcile tombstones (exact set equality; repeated ACKs may share one tombstone).
    if tomb_cnt as usize != expected_tombstones.len() {
        return Err(RuntimeError::State(
            "tombstones count disagrees with signed log".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare("SELECT tombstone_key FROM tombstones")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let tk = r.map_err(|e| RuntimeError::State(e.to_string()))?;
            if !expected_tombstones.contains(&tk) {
                return Err(RuntimeError::State(
                    "unexpected tombstone row missing from signed log".into(),
                ));
            }
        }
    }

    // Reconcile streams.
    if streams_cnt as usize != expected_streams.len() {
        return Err(RuntimeError::State(
            "streams count disagrees with signed log".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare("SELECT stream_key, seq FROM streams")
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let (sk, seq) = r.map_err(|e| RuntimeError::State(e.to_string()))?;
            let Some(&exp_seq) = expected_streams.get(&sk) else {
                return Err(RuntimeError::State(
                    "unexpected stream row missing from signed log".into(),
                ));
            };
            if seq as u64 != exp_seq {
                return Err(RuntimeError::State(
                    "stream sequence disagrees with signed log".into(),
                ));
            }
        }
    }

    // Reconcile attempts row-by-row (status, attempt_id, bytes, executor_id, started_at).
    if attempts_cnt as u64 != report.allowed_count
        || attempts_cnt as usize != expected_attempts.len()
    {
        return Err(RuntimeError::State(
            "attempts count disagrees with signed log ALLOW records".into(),
        ));
    }
    {
        let mut stmt = conn
            .prepare(
                "SELECT auth_receipt_id, attempt_id, status, submission_bytes, call_bytes, executor_id, started_at FROM attempts",
            )
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                ))
            })
            .map_err(|e| RuntimeError::State(e.to_string()))?;
        for r in rows {
            let (rid, att_id, status, sub_b, call_b, exec_id, started_at) =
                r.map_err(|e| RuntimeError::State(e.to_string()))?;
            let Some(exp) = expected_attempts.get(&rid) else {
                return Err(RuntimeError::State(
                    "unexpected attempts row missing from signed log".into(),
                ));
            };
            if status != exp.status
                || sub_b != exp.submission_bytes
                || call_b != exp.call_bytes
                || exec_id != exp.executor_id
                || started_at.map(|v| v as u64) != exp.started_at
            {
                return Err(RuntimeError::State(
                    "attempts row disagrees with signed log replay".into(),
                ));
            }
            if let Some(ref exp_att_id) = exp.attempt_id {
                if &att_id != exp_att_id {
                    return Err(RuntimeError::State(
                        "attempts attempt_id disagrees with signed log".into(),
                    ));
                }
            } else {
                let arr: [u8; 16] = att_id
                    .try_into()
                    .map_err(|_| RuntimeError::State("corrupt pending attempt_id".into()))?;
                let _ = ObjectId::from_bytes(arr)?;
            }
        }
    }
    Ok(())
}
