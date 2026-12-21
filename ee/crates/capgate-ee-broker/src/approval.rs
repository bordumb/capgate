//! Networked PostgreSQL-backed dynamic access & threshold approval coordinator
//! (`Specs 0006, 0009, 0016, 0018`, `EE Spec 0001 §4.1`).
//!
//! Stores pending escalation intents in isolated `ee_approval_*` tables (never polluting
//! `PostgresStateBackend` core tables) and produces standard `SuiteId::ThresholdV1` attenuated
//! `DelegationChain` artifacts verifiable offline by pure Apache-2.0 `capgate verify-receipt`.

use capgate_crypto::{KeyPair, decode_canonical_threshold_key, key_id};
use capgate_protocol::{DelegationChain, Deployment, EncodedKey, ObjectId, SuiteId};
use capgate_runtime::{RuntimeError, random_object_id};
use capgate_sdk::{
    GrantV2Params, assemble_threshold_intent, prepare_threshold_attenuation_v2,
    sign_threshold_intent_share,
};
use postgres::{Client, NoTls};

const APPROVAL_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ee_approval_requests (
    request_id BYTEA PRIMARY KEY,
    deployment_bytes BYTEA NOT NULL,
    threshold_pub_bytes BYTEA NOT NULL,
    intent_bytes BYTEA NOT NULL,
    justification_sha512 BYTEA NOT NULL,
    quorum_k SMALLINT NOT NULL,
    member_count SMALLINT NOT NULL,
    expires_at BIGINT NOT NULL,
    status TEXT NOT NULL,
    assembled_chain BYTEA
);

CREATE TABLE IF NOT EXISTS ee_approval_votes (
    request_id BYTEA NOT NULL,
    member_kid BYTEA NOT NULL,
    approved BOOLEAN NOT NULL,
    share_bytes BYTEA,
    decided_at BIGINT NOT NULL,
    PRIMARY KEY (request_id, member_kid)
);
"#;

/// Lifecycle state of a networked dynamic escalation / disclosure approval request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalState {
    Pending {
        approvals: usize,
        rejections: usize,
        required_k: u8,
    },
    Approved {
        chain_bytes: Vec<u8>,
    },
    FinalDenied {
        rejections: usize,
    },
    Expired,
}

/// Networked multi-party approval router backed by PostgreSQL.
pub struct ThresholdApprovalCoordinator {
    conn_str: String,
}

impl ThresholdApprovalCoordinator {
    pub fn initialize(conn_str: &str) -> Result<Self, RuntimeError> {
        let mut client = Client::connect(conn_str, NoTls)
            .map_err(|e| RuntimeError::State(format!("approval db connect: {e}")))?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("approval schema tx: {e}")))?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572110)")
            .map_err(|e| RuntimeError::State(format!("approval schema lock: {e}")))?;
        tx.batch_execute(APPROVAL_SCHEMA_SQL)
            .map_err(|e| RuntimeError::State(format!("approval schema init: {e}")))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("approval schema commit: {e}")))?;
        Ok(Self {
            conn_str: conn_str.to_owned(),
        })
    }

    /// Submit a bounded child-grant escalation request against a `ThresholdV1` parent chain.
    pub fn submit_escalation(
        &self,
        deployment: &Deployment,
        parent_chain_bytes: &[u8],
        child_pub: &EncodedKey,
        requested_grant: GrantV2Params,
        justification_sha512: [u8; 64],
        expires_at: u64,
    ) -> Result<ObjectId, RuntimeError> {
        let (threshold_pub, k, n, intent_bytes) = prepare_validated_escalation(
            deployment,
            parent_chain_bytes,
            child_pub,
            requested_grant,
        )?;
        let req_id = random_object_id()?;
        let mut client = self.connect()?;
        let rid = req_id.as_bytes().as_slice();
        let dep = deployment.to_bytes();
        let tpub = threshold_pub.to_bytes();
        let jsha = justification_sha512.as_slice();
        let k_i16 = i16::from(k);
        let n_i16 = i16::from(n);
        let exp_i64 = i64::try_from(expires_at)
            .map_err(|_| RuntimeError::Conflict("expires_at exceeds i64::MAX"))?;
        client
            .execute(
                "INSERT INTO ee_approval_requests \
                 (request_id, deployment_bytes, threshold_pub_bytes, intent_bytes, \
                  justification_sha512, quorum_k, member_count, expires_at, status) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'PENDING')",
                &[
                    &rid,
                    &dep.as_slice(),
                    &tpub.as_slice(),
                    &intent_bytes.as_slice(),
                    &jsha,
                    &k_i16,
                    &n_i16,
                    &exp_i64,
                ],
            )
            .map_err(|e| RuntimeError::State(format!("insert approval request: {e}")))?;
        Ok(req_id)
    }

    /// Record an affirmative detached `ThresholdShare` vote from an authorized quorum member.
    pub fn record_approval(
        &self,
        request_id: ObjectId,
        member_key: &KeyPair,
        now: u64,
    ) -> Result<ApprovalState, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("approval tx: {e}")))?;
        let req = load_locked_request(&mut tx, request_id, now)?;
        if let Some(terminal) = req.terminal_state {
            tx.commit()
                .map_err(|e| RuntimeError::State(format!("commit expired: {e}")))?;
            return Ok(terminal);
        }
        ensure_member_in_quorum(&req.threshold_pub, &member_key.kid())?;
        let share = sign_threshold_intent_share(&req.intent_bytes, member_key)
            .map_err(|_| RuntimeError::Conflict("failed to sign threshold approval share"))?;
        insert_member_vote(
            &mut tx,
            request_id,
            &member_key.kid(),
            true,
            Some(&share),
            now,
        )?;
        let state = evaluate_quorum_progress(&mut tx, request_id, &req)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit approval vote: {e}")))?;
        Ok(state)
    }

    /// Record a negative vote from an authorized quorum member, finalizing as `FinalDenied`
    /// immediately when `rejections > n - k` makes quorum mathematically impossible (`Spec 0016`).
    pub fn record_rejection(
        &self,
        request_id: ObjectId,
        member_kid: &[u8; 32],
        now: u64,
    ) -> Result<ApprovalState, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("rejection tx: {e}")))?;
        let req = load_locked_request(&mut tx, request_id, now)?;
        if let Some(terminal) = req.terminal_state {
            tx.commit()
                .map_err(|e| RuntimeError::State(format!("commit expired: {e}")))?;
            return Ok(terminal);
        }
        ensure_member_in_quorum(&req.threshold_pub, member_kid)?;
        insert_member_vote(&mut tx, request_id, member_kid, false, None, now)?;
        let state = evaluate_quorum_progress(&mut tx, request_id, &req)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit rejection vote: {e}")))?;
        Ok(state)
    }

    fn connect(&self) -> Result<Client, RuntimeError> {
        Client::connect(&self.conn_str, NoTls)
            .map_err(|e| RuntimeError::State(format!("approval db connect: {e}")))
    }
}

trait ConflictDetailExt {
    fn with_detail<E>(self, _detail: E) -> Self;
}

impl ConflictDetailExt for RuntimeError {
    fn with_detail<E>(self, _detail: E) -> Self {
        self
    }
}

fn prepare_validated_escalation(
    deployment: &Deployment,
    parent_chain_bytes: &[u8],
    child_pub: &EncodedKey,
    requested_grant: GrantV2Params,
) -> Result<(EncodedKey, u8, u8, Vec<u8>), RuntimeError> {
    let parent_chain = DelegationChain::decode_exact(parent_chain_bytes)?;
    let last = parent_chain
        .hops()
        .last()
        .ok_or(RuntimeError::Conflict("empty parent chain"))?;
    if &parent_chain.hops()[0].body().deployment != deployment {
        return Err(RuntimeError::Conflict(
            "escalation parent chain deployment mismatch",
        ));
    }
    let threshold_pub = last.body().child.clone();
    if threshold_pub.suite != SuiteId::ThresholdV1 {
        return Err(RuntimeError::Conflict(
            "parent chain leaf must be a ThresholdV1 quorum key",
        ));
    }
    let tp = decode_canonical_threshold_key(&threshold_pub)?;
    let intent_bytes = prepare_threshold_attenuation_v2(
        &threshold_pub,
        parent_chain_bytes,
        child_pub,
        requested_grant,
    )
    .map_err(|e| {
        RuntimeError::Conflict("requested escalation violates parent narrowing").with_detail(e)
    })?;
    Ok((
        threshold_pub,
        tp.threshold(),
        tp.members().len() as u8,
        intent_bytes,
    ))
}

struct LockedApprovalReq {
    threshold_pub: EncodedKey,
    intent_bytes: Vec<u8>,
    k: u8,
    n: u8,
    terminal_state: Option<ApprovalState>,
}

fn load_locked_request(
    tx: &mut postgres::Transaction<'_>,
    request_id: ObjectId,
    now: u64,
) -> Result<LockedApprovalReq, RuntimeError> {
    let rid = request_id.as_bytes().as_slice();
    let row = tx
        .query_opt(
            "SELECT threshold_pub_bytes, intent_bytes, quorum_k, member_count, \
                    expires_at, status, assembled_chain \
             FROM ee_approval_requests WHERE request_id = $1 FOR UPDATE",
            &[&rid],
        )
        .map_err(|e| RuntimeError::State(format!("query approval request: {e}")))?
        .ok_or(RuntimeError::Conflict("unknown approval request_id"))?;
    let tpub_raw: &[u8] = row.get(0);
    let mut r = capgate_protocol::Reader::new(tpub_raw);
    let threshold_pub = EncodedKey::decode(&mut r)?;
    r.finish()?;
    let intent_bytes: Vec<u8> = row.get(1);
    let k = row.get::<_, i16>(2) as u8;
    let n = row.get::<_, i16>(3) as u8;
    let exp = row.get::<_, i64>(4) as u64;
    let status: &str = row.get(5);
    let chain_opt: Option<Vec<u8>> = row.get(6);
    let terminal_state = match status {
        "APPROVED" => Some(ApprovalState::Approved {
            chain_bytes: chain_opt.unwrap_or_default(),
        }),
        "DENIED" => Some(ApprovalState::FinalDenied {
            rejections: count_rejections(tx, request_id)?,
        }),
        "EXPIRED" => Some(ApprovalState::Expired),
        "PENDING" if now >= exp => {
            tx.execute(
                "UPDATE ee_approval_requests SET status = 'EXPIRED' WHERE request_id = $1",
                &[&rid],
            )
            .map_err(|e| RuntimeError::State(format!("expire approval request: {e}")))?;
            Some(ApprovalState::Expired)
        }
        _ => None,
    };
    Ok(LockedApprovalReq {
        threshold_pub,
        intent_bytes,
        k,
        n,
        terminal_state,
    })
}

fn ensure_member_in_quorum(
    threshold_pub: &EncodedKey,
    member_kid: &[u8; 32],
) -> Result<(), RuntimeError> {
    let tp = decode_canonical_threshold_key(threshold_pub)?;
    if !tp.members().iter().any(|m| &key_id(m) == member_kid) {
        return Err(RuntimeError::WrongPrincipal);
    }
    Ok(())
}

fn insert_member_vote(
    tx: &mut postgres::Transaction<'_>,
    request_id: ObjectId,
    member_kid: &[u8; 32],
    approved: bool,
    share_bytes: Option<&[u8]>,
    now: u64,
) -> Result<(), RuntimeError> {
    let rid = request_id.as_bytes().as_slice();
    let mkid = member_kid.as_slice();
    if let Some(existing) = tx
        .query_opt(
            "SELECT approved FROM ee_approval_votes WHERE request_id = $1 AND member_kid = $2",
            &[&rid, &mkid],
        )
        .map_err(|e| RuntimeError::State(format!("lookup approval vote: {e}")))?
    {
        let prev_approved: bool = existing.get(0);
        if prev_approved != approved {
            return Err(RuntimeError::Conflict(
                "quorum member cannot change an already-recorded vote",
            ));
        }
        return Ok(());
    }
    let now_i64 = i64::try_from(now).unwrap_or(i64::MAX);
    tx.execute(
        "INSERT INTO ee_approval_votes (request_id, member_kid, approved, share_bytes, decided_at) \
         VALUES ($1, $2, $3, $4, $5)",
        &[&rid, &mkid, &approved, &share_bytes, &now_i64],
    )
    .map_err(|e| RuntimeError::State(format!("insert approval vote: {e}")))?;
    Ok(())
}

fn count_rejections(
    tx: &mut postgres::Transaction<'_>,
    request_id: ObjectId,
) -> Result<usize, RuntimeError> {
    let rid = request_id.as_bytes().as_slice();
    let row = tx
        .query_one(
            "SELECT COUNT(*) FROM ee_approval_votes WHERE request_id = $1 AND approved = FALSE",
            &[&rid],
        )
        .map_err(|e| RuntimeError::State(format!("count rejections: {e}")))?;
    Ok(row.get::<_, i64>(0) as usize)
}

fn evaluate_quorum_progress(
    tx: &mut postgres::Transaction<'_>,
    request_id: ObjectId,
    req: &LockedApprovalReq,
) -> Result<ApprovalState, RuntimeError> {
    let rid = request_id.as_bytes().as_slice();
    let rows = tx
        .query(
            "SELECT approved, share_bytes FROM ee_approval_votes WHERE request_id = $1",
            &[&rid],
        )
        .map_err(|e| RuntimeError::State(format!("load votes: {e}")))?;
    let mut shares: Vec<Vec<u8>> = Vec::new();
    let mut rejections = 0usize;
    for r in rows {
        let app: bool = r.get(0);
        if app {
            if let Some(s) = r.get::<_, Option<Vec<u8>>>(1) {
                shares.push(s);
            }
        } else {
            rejections += 1;
        }
    }
    if shares.len() >= req.k as usize {
        let selected = &shares[..req.k as usize];
        let chain_bytes = assemble_threshold_intent(&req.intent_bytes, selected)
            .map_err(|_| RuntimeError::State("failed to assemble threshold grant".into()))?;
        let _ = DelegationChain::decode_exact(&chain_bytes)?;
        tx.execute(
            "UPDATE ee_approval_requests SET status = 'APPROVED', assembled_chain = $2 \
             WHERE request_id = $1",
            &[&rid, &chain_bytes.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("mark approved: {e}")))?;
        return Ok(ApprovalState::Approved { chain_bytes });
    }
    if rejections > (req.n - req.k) as usize {
        tx.execute(
            "UPDATE ee_approval_requests SET status = 'DENIED' WHERE request_id = $1",
            &[&rid],
        )
        .map_err(|e| RuntimeError::State(format!("mark denied: {e}")))?;
        return Ok(ApprovalState::FinalDenied { rejections });
    }
    Ok(ApprovalState::Pending {
        approvals: shares.len(),
        rejections,
        required_k: req.k,
    })
}
