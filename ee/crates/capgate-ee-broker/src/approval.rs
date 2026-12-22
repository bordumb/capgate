//! Networked PostgreSQL-backed dynamic access & threshold approval coordinator
//! (`Specs 0006, 0009, 0016, 0018`, `EE Spec 0001 §4.1`).
//!
//! Stores pending escalation intents in isolated `ee_approval_*` tables (never polluting
//! `PostgresStateBackend` core tables), verifies parent chain signatures, tombstones, and TTL
//! bounds against the deployment's active PostgreSQL epoch, enforces anti-self-approval across
//! `kid`s and RFC 10073 base components, requires cryptographic private-key proof on both approval
//! and rejection votes, and produces standard `SuiteId::ThresholdV1` attenuated `DelegationChain`
//! artifacts verifiable offline by pure Apache-2.0 `capgate verify-receipt`.

use capgate_crypto::{
    DomainSigner, decode_canonical_threshold_key, expand_key_kids, key_id, owned_base_components,
};
use capgate_ee_postgres::{PostgresStateBackend, PostgresTlsMode, connect_postgres_checked};
use capgate_protocol::{
    DelegationChain, Deployment, EncodedKey, ObjectId, Reader, SuiteId, Writer,
};
use capgate_runtime::{EpochError, RuntimeError, random_object_id};
use capgate_sdk::{
    GrantV2Params, assemble_threshold_intent, prepare_threshold_attenuation_v2,
    sign_threshold_intent_share,
};
use postgres::Client;
use std::collections::BTreeSet;

pub(crate) const APPROVAL_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ee_approval_requests (
    request_id BYTEA PRIMARY KEY,
    deployment_bytes BYTEA NOT NULL,
    threshold_pub_bytes BYTEA NOT NULL,
    intent_bytes BYTEA NOT NULL,
    forbidden_principals BYTEA NOT NULL,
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
    tls_mode: PostgresTlsMode,
}

struct PreparedEscalation {
    threshold_pub: EncodedKey,
    k: u8,
    n: u8,
    intent_bytes: Vec<u8>,
    forbidden_blob: Vec<u8>,
}

impl ThresholdApprovalCoordinator {
    pub fn initialize(conn_str: &str) -> Result<Self, RuntimeError> {
        Self::initialize_with_tls(conn_str, PostgresTlsMode::DisableLoopbackOnly)
    }

    pub fn initialize_with_tls(
        conn_str: &str,
        tls_mode: PostgresTlsMode,
    ) -> Result<Self, RuntimeError> {
        let mut client = connect_postgres_checked(conn_str, &tls_mode)?;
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
            tls_mode,
        })
    }

    /// Submit a bounded child-grant escalation request against an active, cryptographically
    /// verified, unrevoked `ThresholdV1` parent chain (`sla_window = (now, expires_at)`).
    pub fn submit_escalation(
        &self,
        deployment: &Deployment,
        parent_chain_bytes: &[u8],
        child_pub: &EncodedKey,
        requested_grant: GrantV2Params,
        justification_sha512: [u8; 64],
        sla_window: (u64, u64),
    ) -> Result<ObjectId, RuntimeError> {
        self.submit_escalation_with_excluded_keys(
            (deployment, parent_chain_bytes, child_pub),
            requested_grant,
            justification_sha512,
            sla_window,
            &[],
        )
    }

    /// Submit a bounded child-grant escalation request while also prohibiting any custodian key
    /// overlapping `extra_forbidden_keys` (such as the authoring leaf of a frozen workspace review)
    /// from supplying one of the `k` quorum approval shares (`EE Spec 0002 §3.4`).
    pub fn submit_escalation_with_excluded_keys(
        &self,
        lineage: (&Deployment, &[u8], &EncodedKey),
        requested_grant: GrantV2Params,
        justification_sha512: [u8; 64],
        sla_window: (u64, u64),
        extra_forbidden_keys: &[EncodedKey],
    ) -> Result<ObjectId, RuntimeError> {
        let (deployment, parent_chain_bytes, child_pub) = lineage;
        let (now, expires_at) = sla_window;
        if expires_at <= now {
            return Err(RuntimeError::Conflict(
                "approval expires_at must exceed now",
            ));
        }
        let prep = prepare_validated_escalation(
            (&self.conn_str, &self.tls_mode, deployment),
            (parent_chain_bytes, child_pub, extra_forbidden_keys),
            requested_grant,
            now,
        )?;
        let req_id = random_object_id()?;
        self.insert_pending_request(req_id, deployment, &prep, &justification_sha512, expires_at)?;
        Ok(req_id)
    }

    fn insert_pending_request(
        &self,
        req_id: ObjectId,
        deployment: &Deployment,
        prep: &PreparedEscalation,
        justification_sha512: &[u8; 64],
        expires_at: u64,
    ) -> Result<(), RuntimeError> {
        let mut client = self.connect()?;
        let rid = req_id.as_bytes().as_slice();
        let dep = deployment.to_bytes();
        let tpub = prep.threshold_pub.to_bytes();
        let jsha = justification_sha512.as_slice();
        let k_i16 = i16::from(prep.k);
        let n_i16 = i16::from(prep.n);
        let exp_i64 = i64::try_from(expires_at)
            .map_err(|_| RuntimeError::Conflict("expires_at exceeds i64::MAX"))?;
        client
            .execute(
                "INSERT INTO ee_approval_requests \
                 (request_id, deployment_bytes, threshold_pub_bytes, intent_bytes, \
                  forbidden_principals, justification_sha512, quorum_k, member_count, expires_at, status) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'PENDING')",
                &[
                    &rid,
                    &dep.as_slice(),
                    &tpub.as_slice(),
                    &prep.intent_bytes.as_slice(),
                    &prep.forbidden_blob.as_slice(),
                    &jsha,
                    &k_i16,
                    &n_i16,
                    &exp_i64,
                ],
            )
            .map_err(|e| RuntimeError::State(format!("insert approval request: {e}")))?;
        Ok(())
    }

    /// Record an affirmative detached `ThresholdShare` vote using any [`DomainSigner`] (local key
    /// or external KMS/HSM custodian signer).
    pub fn record_approval<S: DomainSigner + ?Sized>(
        &self,
        request_id: ObjectId,
        member_signer: &S,
        now: u64,
    ) -> Result<ApprovalState, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("approval tx: {e}")))?;
        let req = load_locked_request(&mut tx, request_id, now)?;
        let member_kid = member_signer.kid();
        ensure_member_in_quorum(&req.threshold_pub, &member_kid)?;
        ensure_not_self_approver(&req.forbidden_principals, member_signer.public_key())?;
        let share = sign_threshold_intent_share(&req.intent_bytes, member_signer)
            .map_err(|_| RuntimeError::WrongPrincipal)?;
        if let Some(terminal) = resolve_terminal_state(&mut tx, request_id, &req, now)? {
            tx.commit()
                .map_err(|e| RuntimeError::State(format!("commit terminal approval: {e}")))?;
            return Ok(terminal);
        }
        insert_member_vote(&mut tx, request_id, &member_kid, true, Some(&share), now)?;
        let state = evaluate_quorum_progress(&mut tx, request_id, &req)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit approval vote: {e}")))?;
        Ok(state)
    }

    /// Record an authenticated negative vote using any [`DomainSigner`] (local key or external KMS
    /// custodian signer), finalizing as `FinalDenied` immediately when `rejections > n - k`.
    pub fn record_rejection<S: DomainSigner + ?Sized>(
        &self,
        request_id: ObjectId,
        member_signer: &S,
        now: u64,
    ) -> Result<ApprovalState, RuntimeError> {
        let mut client = self.connect()?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("rejection tx: {e}")))?;
        let req = load_locked_request(&mut tx, request_id, now)?;
        let member_kid = member_signer.kid();
        ensure_member_in_quorum(&req.threshold_pub, &member_kid)?;
        let _proof = sign_threshold_intent_share(&req.intent_bytes, member_signer)
            .map_err(|_| RuntimeError::WrongPrincipal)?;
        if let Some(terminal) = resolve_terminal_state(&mut tx, request_id, &req, now)? {
            tx.commit()
                .map_err(|e| RuntimeError::State(format!("commit terminal rejection: {e}")))?;
            return Ok(terminal);
        }
        insert_member_vote(&mut tx, request_id, &member_kid, false, None, now)?;
        let state = evaluate_quorum_progress(&mut tx, request_id, &req)?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("commit rejection vote: {e}")))?;
        Ok(state)
    }

    fn connect(&self) -> Result<Client, RuntimeError> {
        connect_postgres_checked(&self.conn_str, &self.tls_mode)
    }
}

fn prepare_validated_escalation(
    target_db: (&str, &PostgresTlsMode, &Deployment),
    principals: (&[u8], &EncodedKey, &[EncodedKey]),
    requested_grant: GrantV2Params,
    now: u64,
) -> Result<PreparedEscalation, RuntimeError> {
    let (conn_str, tls_mode, deployment) = target_db;
    let (parent_chain_bytes, child_pub, extra_forbidden_keys) = principals;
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
    PostgresStateBackend::verify_parent_chain_for_escalation_with_tls(
        conn_str,
        tls_mode,
        deployment,
        &parent_chain,
        (requested_grant.not_before, requested_grant.exp),
        now,
    )?;
    let tp = decode_canonical_threshold_key(&threshold_pub)?;
    let forbidden = collect_forbidden_principals(&parent_chain, child_pub, extra_forbidden_keys);
    let eligible = tp
        .members()
        .iter()
        .filter(|m| !principal_overlaps(&forbidden, m))
        .count();
    if eligible < tp.threshold() as usize {
        return Err(RuntimeError::WrongPrincipal);
    }
    let intent_bytes = prepare_threshold_attenuation_v2(
        &threshold_pub,
        parent_chain_bytes,
        child_pub,
        requested_grant,
    )
    .map_err(|_| RuntimeError::Conflict("requested escalation violates parent narrowing"))?;
    Ok(PreparedEscalation {
        threshold_pub,
        k: tp.threshold(),
        n: tp.members().len() as u8,
        intent_bytes,
        forbidden_blob: encode_forbidden_principals(&forbidden),
    })
}

pub(crate) struct ForbiddenPrincipals {
    pub(crate) kids: BTreeSet<[u8; 32]>,
    pub(crate) components: BTreeSet<Vec<u8>>,
}

pub(crate) fn collect_forbidden_principals(
    parent_chain: &DelegationChain,
    child_pub: &EncodedKey,
    extra_forbidden_keys: &[EncodedKey],
) -> ForbiddenPrincipals {
    let mut kids = BTreeSet::new();
    let mut components = BTreeSet::new();
    let mut add_key = |key: &EncodedKey| {
        for k in expand_key_kids(key) {
            kids.insert(k);
        }
        for (comp, owner) in owned_base_components(key) {
            components.insert(comp);
            kids.insert(owner);
        }
    };
    add_key(child_pub);
    for extra in extra_forbidden_keys {
        add_key(extra);
    }
    let hops = parent_chain.hops();
    for hop in &hops[..hops.len().saturating_sub(1)] {
        add_key(&hop.body().child);
    }
    ForbiddenPrincipals { kids, components }
}

pub(crate) fn principal_overlaps(forbidden: &ForbiddenPrincipals, candidate: &EncodedKey) -> bool {
    if expand_key_kids(candidate)
        .iter()
        .any(|k| forbidden.kids.contains(k))
    {
        return true;
    }
    owned_base_components(candidate)
        .iter()
        .any(|(comp, owner)| forbidden.components.contains(comp) || forbidden.kids.contains(owner))
}

pub(crate) fn encode_forbidden_principals(f: &ForbiddenPrincipals) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_u32(f.kids.len() as u32);
    for k in &f.kids {
        w.write_bytes(k);
    }
    w.write_u32(f.components.len() as u32);
    for c in &f.components {
        w.write_blob(c);
    }
    w.into_bytes()
}

fn decode_forbidden_principals(raw: &[u8]) -> Result<ForbiddenPrincipals, RuntimeError> {
    let mut r = Reader::new(raw);
    let kid_cnt = r.read_u32()? as usize;
    let mut kids = BTreeSet::new();
    for _ in 0..kid_cnt {
        kids.insert(r.read_array::<32>()?);
    }
    let comp_cnt = r.read_u32()? as usize;
    let mut components = BTreeSet::new();
    for _ in 0..comp_cnt {
        components.insert(r.read_blob(8192, "forbidden.component")?.to_vec());
    }
    r.finish()?;
    Ok(ForbiddenPrincipals { kids, components })
}

pub(crate) fn ensure_not_self_approver(
    forbidden: &ForbiddenPrincipals,
    member_pub: &EncodedKey,
) -> Result<(), RuntimeError> {
    if principal_overlaps(forbidden, member_pub) {
        return Err(RuntimeError::WrongPrincipal);
    }
    Ok(())
}

pub(crate) struct LockedApprovalReq {
    pub(crate) threshold_pub: EncodedKey,
    pub(crate) intent_bytes: Vec<u8>,
    pub(crate) forbidden_principals: ForbiddenPrincipals,
    pub(crate) k: u8,
    pub(crate) n: u8,
    pub(crate) hwm: u64,
    pub(crate) exp: u64,
    pub(crate) status: String,
    pub(crate) chain_opt: Option<Vec<u8>>,
}

pub(crate) fn load_locked_request(
    tx: &mut postgres::Transaction<'_>,
    request_id: ObjectId,
    now: u64,
) -> Result<LockedApprovalReq, RuntimeError> {
    let rid = request_id.as_bytes().as_slice();
    let row = tx
        .query_opt(
            "SELECT deployment_bytes, threshold_pub_bytes, intent_bytes, forbidden_principals, \
                    quorum_k, member_count, expires_at, status, assembled_chain \
             FROM ee_approval_requests WHERE request_id = $1 FOR UPDATE",
            &[&rid],
        )
        .map_err(|e| RuntimeError::State(format!("query approval request: {e}")))?
        .ok_or(RuntimeError::Conflict("unknown approval request_id"))?;
    let dep_bytes: &[u8] = row.get(0);
    let hwm = verify_approval_clock_and_epoch_bounds(tx, dep_bytes, now)?;
    let mut r = Reader::new(row.get(1));
    let threshold_pub = EncodedKey::decode(&mut r)?;
    r.finish()?;
    let intent_bytes: Vec<u8> = row.get(2);
    let forbidden_principals = decode_forbidden_principals(row.get(3))?;
    let k = row.get::<_, i16>(4) as u8;
    let n = row.get::<_, i16>(5) as u8;
    let exp = row.get::<_, i64>(6) as u64;
    let status: String = row.get(7);
    let chain_opt: Option<Vec<u8>> = row.get(8);
    Ok(LockedApprovalReq {
        threshold_pub,
        intent_bytes,
        forbidden_principals,
        k,
        n,
        hwm,
        exp,
        status,
        chain_opt,
    })
}

fn verify_approval_clock_and_epoch_bounds(
    tx: &mut postgres::Transaction<'_>,
    dep_bytes: &[u8],
    now: u64,
) -> Result<u64, RuntimeError> {
    let row = tx
        .query_opt(
            "SELECT dh.clock_hwm, ep.valid_from, ep.valid_until \
             FROM deployment_heads dh \
             JOIN epochs ep ON ep.deployment_bytes = dh.deployment_bytes AND ep.epoch = dh.current_epoch \
             WHERE dh.deployment_bytes = $1",
            &[&dep_bytes],
        )
        .map_err(|e| RuntimeError::State(format!("query deployment clock/epoch bounds: {e}")))?
        .ok_or_else(|| RuntimeError::State("unprovisioned deployment in postgres".into()))?;
    let dec = |col: usize| -> Result<u64, RuntimeError> {
        let raw: [u8; 8] = row
            .get::<_, &[u8]>(col)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt u64 timestamp in postgres".into()))?;
        Ok(u64::from_le_bytes(raw))
    };
    let hwm = dec(0)?;
    if now < hwm {
        return Err(RuntimeError::Clock(
            "clock rollback below deployment clock_hwm",
        ));
    }
    if now < dec(1)? || now >= dec(2)? {
        return Err(RuntimeError::Epoch(EpochError::InactiveCurrent));
    }
    Ok(hwm)
}

pub(crate) fn resolve_terminal_state(
    tx: &mut postgres::Transaction<'_>,
    request_id: ObjectId,
    req: &LockedApprovalReq,
    now: u64,
) -> Result<Option<ApprovalState>, RuntimeError> {
    let rid = request_id.as_bytes().as_slice();
    match req.status.as_str() {
        "APPROVED" => Ok(Some(ApprovalState::Approved {
            chain_bytes: req.chain_opt.clone().unwrap_or_default(),
        })),
        "DENIED" => Ok(Some(ApprovalState::FinalDenied {
            rejections: count_rejections(tx, request_id)?,
        })),
        "EXPIRED" => Ok(Some(ApprovalState::Expired)),
        "PENDING" if req.hwm >= req.exp => {
            tx.execute(
                "UPDATE ee_approval_requests SET status = 'EXPIRED' WHERE request_id = $1",
                &[&rid],
            )
            .map_err(|e| RuntimeError::State(format!("expire approval request: {e}")))?;
            Ok(Some(ApprovalState::Expired))
        }
        "PENDING" if now >= req.exp => Ok(Some(ApprovalState::Expired)),
        _ => Ok(None),
    }
}

pub(crate) fn ensure_member_in_quorum(
    threshold_pub: &EncodedKey,
    member_kid: &[u8; 32],
) -> Result<(), RuntimeError> {
    let tp = decode_canonical_threshold_key(threshold_pub)?;
    if !tp.members().iter().any(|m| &key_id(m) == member_kid) {
        return Err(RuntimeError::WrongPrincipal);
    }
    Ok(())
}

pub(crate) fn insert_member_vote(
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

pub(crate) fn evaluate_quorum_progress(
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
        if r.get::<_, bool>(0) {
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
