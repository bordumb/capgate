//! Expected SQLite rows reconstructed only from signed evidence.
use super::*;

// An allowed submission appears in two tables. Share the original evidence
// across both checks, retaining no extra copy of the enclosing signed record.
struct Evidence<'a> {
    submission: Rc<Vec<u8>>,
    record: &'a [u8],
}

struct ExpectedAttempt {
    submission: Rc<Vec<u8>>,
    call: Vec<u8>,
    phase: Phase,
}

#[derive(PartialEq)]
struct Claim {
    attempt: ObjectId,
    executor: CanonicalName,
    started_at: u64,
}

// A pre-dispatch cancellation has a signed attempt ID but never had a
// persisted executor or start time. A completed claim retains both.
enum Phase {
    Pending,
    Claimed(Claim),
    NotExecuted(ObjectId),
    Completed {
        claim: Claim,
        outcome: ExecOutcome,
        reconciled: bool,
    },
}

#[derive(Default)]
pub(super) struct Projections<'a> {
    roots: BTreeMap<Vec<u8>, Vec<u8>>,
    streams: BTreeMap<Vec<u8>, u64>,
    tombstones: BTreeSet<Vec<u8>>,
    obs_sessions: BTreeMap<Vec<u8>, (u8, u64)>,
    obs_actions: BTreeMap<u64, (Vec<u8>, Vec<u8>)>,
    seen_obs_actions: BTreeSet<(Vec<u8>, ObjectId)>,
    actions: BTreeMap<(Vec<u8>, ObjectId), Evidence<'a>>,
    orders: BTreeMap<([u8; 32], ObjectId), Evidence<'a>>,
    attempts: BTreeMap<ObjectId, ExpectedAttempt>,
}

impl<'a> Projections<'a> {
    pub(super) fn authorize(
        &mut self,
        deployment: &Deployment,
        record: &'a [u8],
        auth: AuthRecordBody,
    ) -> Result<(), RuntimeError> {
        let (_, payload) = decode_envelope(&auth.decision)?;
        let decision = DecisionFrameV1::decode_exact(payload)?;
        let evidence = Evidence {
            submission: Rc::new(auth.evidence),
            record,
        };
        match auth.request_kind {
            RequestKind::Action => {
                let sub = ActionSubmission::decode_exact(&evidence.submission)?;
                let root = &sub.chain().hops()[0];
                let action = sub.action();
                let root_key =
                    crate::root_binding_key(deployment, &root.body().parent_kid, action.chain_id());
                self.roots
                    .entry(root_key)
                    .or_insert_with(|| root.raw_signed().to_vec());
                let stream = stream_db_key(&StreamKey {
                    deployment_bytes: deployment.to_bytes(),
                    root_kid: root.body().parent_kid,
                    chain_id: action.chain_id(),
                    terminal_hop_digest: capgate_crypto::terminal_hop_digest(sub.chain()),
                    leaf_kid: *action.leaf_kid(),
                });
                if decision.decision == DecisionKind::Allow {
                    self.streams.insert(stream.clone(), decision.next_seq);
                    self.attempts.insert(
                        auth.receipt_id,
                        ExpectedAttempt {
                            phase: Phase::Pending,
                            submission: Rc::clone(&evidence.submission),
                            call: action.call_bytes().to_vec(),
                        },
                    );
                }
                self.actions.insert((stream, action.action_id()), evidence);
            }
            RequestKind::Revoke => {
                let sub = RevokeSubmission::decode_exact(&evidence.submission)?;
                let root = &sub.target_chain().hops()[0];
                let order = sub.order();
                let root_key =
                    crate::root_binding_key(deployment, &root.body().parent_kid, order.chain_id);
                self.roots
                    .entry(root_key)
                    .or_insert_with(|| root.raw_signed().to_vec());
                self.orders
                    .insert((order.issuer_kid, order.order_id), evidence);
                if decision.decision == DecisionKind::RevokedAck {
                    let target = sub
                        .target_chain()
                        .hops()
                        .get(order.index as usize)
                        .ok_or_else(|| {
                            RuntimeError::State(
                                "revocation target index out of bounds during replay".into(),
                            )
                        })?;
                    self.tombstones.insert(tombstone_db_key(&TombstoneKey {
                        deployment_bytes: deployment.to_bytes(),
                        root_kid: root.body().parent_kid,
                        chain_id: order.chain_id,
                        parent_kid: target.body().parent_kid,
                        previous: target.body().previous,
                        revocation_id: target.body().revocation_id,
                    }));
                }
            }
        }
        Ok(())
    }

    pub(super) fn observations(
        &mut self,
        deployment: &Deployment,
        obs: &capgate_protocol::ObservationsRecordBody,
    ) -> Result<(), RuntimeError> {
        let chain = capgate_protocol::DelegationChain::decode_exact(obs.chain_bytes())?;
        let root = &chain.hops()[0];
        let batch = obs.batch();
        let root_key =
            crate::root_binding_key(deployment, &root.body().parent_kid, root.body().chain_id);
        self.roots
            .entry(root_key)
            .or_insert_with(|| root.raw_signed().to_vec());
        let stream = stream_db_key(&StreamKey {
            deployment_bytes: deployment.to_bytes(),
            root_kid: root.body().parent_kid,
            chain_id: root.body().chain_id,
            terminal_hop_digest: capgate_crypto::terminal_hop_digest(&chain),
            leaf_kid: *batch.leaf_kid(),
        });
        if batch.count() > 0 {
            self.record_observation_actions(obs.common().log_index, &stream, batch)?;
            let final_seq = batch.first_seq() + (batch.count() as u64 - 1);
            self.streams.insert(stream.clone(), final_seq);
        }
        self.record_observation_session_state(stream, batch);
        Ok(())
    }

    fn record_observation_actions(
        &mut self,
        log_index: u64,
        stream: &[u8],
        batch: &capgate_protocol::ObservationBatch,
    ) -> Result<(), RuntimeError> {
        let mut packed = Vec::with_capacity(batch.request_digests().len() * 16);
        for req_digest in batch.request_digests() {
            let mut raw_id = [0u8; 16];
            raw_id.copy_from_slice(&req_digest[..16]);
            let action_id = ObjectId::from_bytes(raw_id)?;
            if !self.seen_obs_actions.insert((stream.to_vec(), action_id)) {
                return Err(RuntimeError::State(
                    "duplicate observation action_id in signed log".into(),
                ));
            }
            packed.extend_from_slice(action_id.as_bytes());
        }
        self.obs_actions
            .insert(log_index, (stream.to_vec(), packed));
        Ok(())
    }

    fn record_observation_session_state(
        &mut self,
        stream: Vec<u8>,
        batch: &capgate_protocol::ObservationBatch,
    ) {
        if !batch.is_opened() && !batch.is_closed() {
            return;
        }
        let (next_st, inc_unclean): (u8, u64) = if batch.is_opened() && batch.is_closed() {
            (2, 0)
        } else if batch.is_opened() {
            (1, 0)
        } else if batch.is_recovered() {
            (3, 1)
        } else {
            (2, 0)
        };
        let entry = self.obs_sessions.entry(stream).or_insert((0, 0));
        entry.0 = next_st;
        entry.1 = entry.1.saturating_add(inc_unclean);
    }

    pub(super) fn dispatch(&mut self, dispatch: DispatchRecordBody) -> Result<(), RuntimeError> {
        let attempt = self
            .attempts
            .get_mut(&dispatch.auth_receipt_id)
            .ok_or_else(|| {
                RuntimeError::State("dispatch references unknown ALLOW receipt".into())
            })?;
        if !matches!(attempt.phase, Phase::Pending) {
            return Err(RuntimeError::State(
                "duplicate or invalid dispatch transition in log".into(),
            ));
        }
        attempt.phase = Phase::Claimed(Claim {
            attempt: dispatch.attempt_id,
            executor: dispatch.executor_id,
            started_at: dispatch.common.recorded_at,
        });
        Ok(())
    }

    pub(super) fn complete(&mut self, exec: &ExecRecordBody) -> Result<(), RuntimeError> {
        let attempt = self
            .attempts
            .get_mut(&exec.auth_receipt_id)
            .ok_or_else(|| RuntimeError::State("exec references unknown ALLOW receipt".into()))?;
        attempt.phase = match &attempt.phase {
            Phase::Pending if exec.outcome == ExecOutcome::NotExecuted => {
                Phase::NotExecuted(exec.attempt_id)
            }
            Phase::Claimed(claim) if exec.outcome != ExecOutcome::NotExecuted => {
                let completed = Claim {
                    attempt: exec.attempt_id,
                    executor: exec.executor_id.clone(),
                    started_at: exec.started_at,
                };
                if claim != &completed {
                    return Err(RuntimeError::State(
                        "exec record disagrees with claimed dispatch metadata".into(),
                    ));
                }
                Phase::Completed {
                    claim: completed,
                    outcome: exec.outcome,
                    reconciled: false,
                }
            }
            _ => {
                return Err(RuntimeError::State(
                    "invalid terminal exec transition in log".into(),
                ));
            }
        };
        Ok(())
    }

    pub(super) fn reconcile_attempt(
        &mut self,
        rec: &capgate_protocol::ReconcileRecordBody,
    ) -> Result<(), RuntimeError> {
        let attempt = self
            .attempts
            .get_mut(&rec.auth_receipt_id())
            .ok_or_else(|| {
                RuntimeError::State("reconcile references unknown ALLOW receipt".into())
            })?;
        match &mut attempt.phase {
            Phase::Completed {
                claim,
                outcome,
                reconciled,
            } if !*reconciled
                && matches!(*outcome, ExecOutcome::Unknown | ExecOutcome::TimedOut) =>
            {
                if claim.attempt != rec.attempt_id() || &claim.executor != rec.executor_id() {
                    return Err(RuntimeError::State(
                        "reconcile record disagrees with claimed dispatch metadata".into(),
                    ));
                }
                *outcome = rec.resolved_outcome();
                *reconciled = true;
                Ok(())
            }
            _ => Err(RuntimeError::State(
                "invalid or duplicate reconcile transition in log".into(),
            )),
        }
    }

    // Each checked row consumes one expected key. Unexpected, duplicate and
    // missing rows fail even when the total number of rows happens to match.
    pub(super) fn reconcile(
        mut self,
        conn: &Connection,
        deployment: &Deployment,
        report: &AuditVerificationReport,
    ) -> Result<(), RuntimeError> {
        let obs_total =
            report.strict_observations + report.fast_observations + report.recovered_observations;
        let expected_attempts = report.allowed_count.saturating_sub(obs_total);
        if self.actions.len() as u64 != expected_attempts + report.denied_count {
            return Err(RuntimeError::State(
                "action_ids count disagrees with signed log".into(),
            ));
        }
        if self.seen_obs_actions.len() as u64 != obs_total {
            return Err(RuntimeError::State(
                "observation_action_ids count disagrees with signed log".into(),
            ));
        }
        if self
            .seen_obs_actions
            .iter()
            .any(|k| self.actions.contains_key(k))
        {
            return Err(RuntimeError::State(
                "observation action_id collides with action_ids in signed log".into(),
            ));
        }
        if self.orders.len() as u64 != report.revoked_count {
            return Err(RuntimeError::State(
                "order_ids count disagrees with signed log".into(),
            ));
        }
        if self.attempts.len() as u64 != expected_attempts {
            return Err(RuntimeError::State(
                "attempts count disagrees with signed log ALLOW records".into(),
            ));
        }
        self.check_lineages(conn)?;
        self.check_submissions(conn, deployment)?;
        self.check_observation_action_ids(conn)?;
        self.check_attempts(conn)
    }

    fn check_lineages(&mut self, conn: &Connection) -> Result<(), RuntimeError> {
        for_rows(
            conn,
            "SELECT root_key, hop0_bytes FROM root_bindings",
            |row| {
                let key = row.get::<_, Vec<u8>>(0).map_err(storage)?;
                let root = self.roots.remove(&key).ok_or_else(|| {
                    RuntimeError::State(
                        "unexpected root_bindings row missing from signed log".into(),
                    )
                })?;
                if row.get_ref(1).map_err(storage)? != ValueRef::Blob(&root) {
                    return Err(RuntimeError::State(
                        "root_bindings hop0_bytes disagrees with signed log".into(),
                    ));
                }
                Ok(())
            },
        )?;
        if !self.roots.is_empty() {
            return Err(RuntimeError::State(
                "root_bindings count disagrees with signed log".into(),
            ));
        }
        for_rows(conn, "SELECT stream_key, seq FROM streams", |row| {
            let key = row.get::<_, Vec<u8>>(0).map_err(storage)?;
            let seq = row.get::<_, i64>(1).map_err(storage)? as u64;
            if self.streams.remove(&key) != Some(seq) {
                return Err(RuntimeError::State(
                    "stream sequence disagrees with signed log".into(),
                ));
            }
            Ok(())
        })?;
        if !self.streams.is_empty() {
            return Err(RuntimeError::State(
                "streams count disagrees with signed log".into(),
            ));
        }
        for_rows(conn, "SELECT tombstone_key FROM tombstones", |row| {
            let key = row.get::<_, Vec<u8>>(0).map_err(storage)?;
            if !self.tombstones.remove(&key) {
                return Err(RuntimeError::State(
                    "unexpected tombstone row missing from signed log".into(),
                ));
            }
            Ok(())
        })?;
        if !self.tombstones.is_empty() {
            return Err(RuntimeError::State(
                "tombstones count disagrees with signed log".into(),
            ));
        }
        self.check_observation_sessions(conn)
    }

    fn check_observation_sessions(&mut self, conn: &Connection) -> Result<(), RuntimeError> {
        let obs_table_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'observation_sessions')",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if obs_table_exists {
            for_rows(
                conn,
                "SELECT stream_key, state, unclean_closes FROM observation_sessions",
                |row| {
                    let key: Vec<u8> = row.get(0).map_err(storage)?;
                    let st =
                        u8::try_from(row.get::<_, i64>(1).map_err(storage)?).map_err(|_| {
                            RuntimeError::State("invalid state in observation_sessions".into())
                        })?;
                    let unc =
                        u64::try_from(row.get::<_, i64>(2).map_err(storage)?).map_err(|_| {
                            RuntimeError::State(
                                "invalid unclean_closes in observation_sessions".into(),
                            )
                        })?;
                    if self.obs_sessions.remove(&key) != Some((st, unc)) {
                        return Err(RuntimeError::State(
                            "observation_sessions disagrees with signed log".into(),
                        ));
                    }
                    Ok(())
                },
            )?;
        }
        if !self.obs_sessions.is_empty() {
            return Err(RuntimeError::State(
                "observation_sessions count disagrees with signed log".into(),
            ));
        }
        Ok(())
    }

    fn check_observation_action_ids(&mut self, conn: &Connection) -> Result<(), RuntimeError> {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'observation_action_ids')",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if exists {
            for_rows(
                conn,
                "SELECT log_index, stream_key, action_ids FROM observation_action_ids",
                |row| {
                    let idx =
                        u64::try_from(row.get::<_, i64>(0).map_err(storage)?).map_err(|_| {
                            RuntimeError::State(
                                "invalid log_index in observation_action_ids".into(),
                            )
                        })?;
                    let (exp_stream, exp_ids) = self.obs_actions.remove(&idx).ok_or_else(|| {
                        RuntimeError::State(
                            "unexpected observation_action_ids row missing from signed log".into(),
                        )
                    })?;
                    if row.get_ref(1).map_err(storage)? != ValueRef::Blob(&exp_stream)
                        || row.get_ref(2).map_err(storage)? != ValueRef::Blob(&exp_ids)
                    {
                        return Err(RuntimeError::State(
                            "observation_action_ids bytes disagree with signed log".into(),
                        ));
                    }
                    Ok(())
                },
            )?;
        }
        if !self.obs_actions.is_empty() {
            return Err(RuntimeError::State(
                "observation_action_ids count disagrees with signed log".into(),
            ));
        }
        Ok(())
    }

    fn check_submissions(
        &mut self,
        conn: &Connection,
        deployment: &Deployment,
    ) -> Result<(), RuntimeError> {
        for_rows(
            conn,
            "SELECT stream_key, action_id, submission_bytes, auth_record FROM action_ids",
            |row| {
                let stream = row.get(0).map_err(storage)?;
                let id = ObjectId::from_bytes(row.get(1).map_err(storage)?)?;
                let evidence = self.actions.remove(&(stream, id)).ok_or_else(|| {
                    RuntimeError::State("unexpected action_ids row missing from signed log".into())
                })?;
                if !evidence.matches(row)? {
                    return Err(RuntimeError::State(
                        "action_ids bytes disagree with signed log".into(),
                    ));
                }
                Ok(())
            },
        )?;
        if !self.actions.is_empty() {
            return Err(RuntimeError::State(
                "action_ids count disagrees with signed log".into(),
            ));
        }
        let dep = deployment.to_bytes();
        for_rows(
            conn,
            "SELECT deployment, issuer_kid, order_id, submission_bytes, auth_record FROM order_ids",
            |row| {
                let issuer = row.get(1).map_err(storage)?;
                let id = ObjectId::from_bytes(row.get(2).map_err(storage)?)?;
                let evidence = self.orders.remove(&(issuer, id)).ok_or_else(|| {
                    RuntimeError::State("unexpected order_ids row missing from signed log".into())
                })?;
                if row.get_ref(0).map_err(storage)? != ValueRef::Blob(&dep)
                    || !evidence.matches(row)?
                {
                    return Err(RuntimeError::State(
                        "order_ids bytes disagree with signed log".into(),
                    ));
                }
                Ok(())
            },
        )?;
        if !self.orders.is_empty() {
            return Err(RuntimeError::State(
                "order_ids count disagrees with signed log".into(),
            ));
        }
        Ok(())
    }

    fn check_attempts(&mut self, conn: &Connection) -> Result<(), RuntimeError> {
        for_rows(
            conn,
            "SELECT auth_receipt_id, attempt_id, status, submission_bytes, call_bytes, executor_id, started_at FROM attempts",
            |row| {
                let receipt = ObjectId::from_bytes(row.get(0).map_err(storage)?)?;
                let expected = self.attempts.remove(&receipt).ok_or_else(|| {
                    RuntimeError::State("unexpected attempts row missing from signed log".into())
                })?;
                expected.check(row)
            },
        )?;
        if !self.attempts.is_empty() {
            return Err(RuntimeError::State(
                "attempts count disagrees with signed log ALLOW records".into(),
            ));
        }
        Ok(())
    }
}

impl Evidence<'_> {
    fn matches(&self, row: &Row<'_>) -> Result<bool, RuntimeError> {
        Ok(
            row.get_ref("submission_bytes").map_err(storage)? == ValueRef::Blob(&self.submission)
                && row.get_ref("auth_record").map_err(storage)? == ValueRef::Blob(self.record),
        )
    }
}

impl ExpectedAttempt {
    fn check(&self, row: &Row<'_>) -> Result<(), RuntimeError> {
        // Pending IDs are not yet signed. Require a well-formed ID even then.
        let id = ObjectId::from_bytes(row.get("attempt_id").map_err(storage)?)?;
        let (status, signed_id, claim) = match &self.phase {
            Phase::Pending => ("PENDING", None, None),
            Phase::Claimed(c) => ("CLAIMED", Some(c.attempt), Some(c)),
            Phase::NotExecuted(id) => ("TERMINAL", Some(*id), None),
            Phase::Completed { claim: c, .. } => ("TERMINAL", Some(c.attempt), Some(c)),
        };
        if signed_id.is_some_and(|expected| expected != id) {
            return Err(RuntimeError::State(
                "attempts attempt_id disagrees with signed log".into(),
            ));
        }
        let executor: Option<String> = row.get("executor_id").map_err(storage)?;
        let started: Option<i64> = row.get("started_at").map_err(storage)?;
        if row.get_ref("status").map_err(storage)? != ValueRef::Text(status.as_bytes())
            || row.get_ref("submission_bytes").map_err(storage)? != ValueRef::Blob(&self.submission)
            || row.get_ref("call_bytes").map_err(storage)? != ValueRef::Blob(&self.call)
            || executor.as_deref() != claim.map(|c| c.executor.as_str())
            || started.map(|t| t as u64) != claim.map(|c| c.started_at)
        {
            return Err(RuntimeError::State(
                "attempts row disagrees with signed log replay".into(),
            ));
        }
        Ok(())
    }
}

fn for_rows(
    conn: &Connection,
    sql: &str,
    mut check: impl FnMut(&Row<'_>) -> Result<(), RuntimeError>,
) -> Result<(), RuntimeError> {
    let mut stmt = conn.prepare(sql).map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        check(row)?;
    }
    Ok(())
}
