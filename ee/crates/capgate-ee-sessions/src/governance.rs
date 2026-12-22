//! `ThresholdV1` multi-reviewer workspace change governance, `ReviewedWorkspaceAdapter`
//! (`namespace_id = 4`), and accepted-head CAS guard for outbound releases (`EE Spec 0002 §3.4`).

use crate::manifest::{
    FrozenCandidateManifest, MAX_ENTRIES, decode_verified_manifest_header,
    encode_canonical_snapshot, snapshot_sha512,
};
use crate::supervisor::{LoadedSessionRow, SessionStatus, load_session_row_for_update};
use crate::workspace::{build_merged_candidate_tree, insert_published_tree};
use capgate_crypto::{AdapterCostVerifier, DomainSigner, compute_effect_digest};
use capgate_ee_broker::{ApprovalState, SecretlessHttpBrokerAdapter, ThresholdApprovalCoordinator};
use capgate_ee_postgres::{PostgresStateBackend, PostgresTlsMode, connect_postgres_checked};
use capgate_protocol::{
    ActionSubmission, AdapterCallV2, CanonicalName, DelegationChain, Deployment, EncodedKey,
    MatchMode, ObjectId, ProfileId, ProtocolError, QuotaLimit, Reader, ResourceScope, SuiteId,
    TypedToolCall, Writer, to_hex,
};
use capgate_runtime::{
    AdapterExecOutcome, AdapterReconcileOutcome, ResourceAdapter, RuntimeError,
    derive_idempotency_key,
};
use capgate_sdk::{GrantV2Params, decode_threshold_attenuation_hop};
use postgres::{Client, Transaction};
use sha2::{Digest, Sha512};
use std::sync::Arc;

pub const NAMESPACE_REVIEWED_WORKSPACE: u16 = 4;
const EERW_MAGIC: &[u8; 4] = b"EERW";
const EERW_VERSION: u16 = 1;

const REVIEW_ESCALATION_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ee_review_escalations (
    request_id BYTEA PRIMARY KEY,
    deployment_bytes BYTEA NOT NULL,
    workspace_name TEXT NOT NULL,
    session_id BYTEA NOT NULL,
    review_digest BYTEA NOT NULL,
    publication_op SMALLINT NOT NULL
);
"#;

/// Reviewed workspace publication decision (`Apply` = `op_bit 1`, `Discard` = `op_bit 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewPublicationOp {
    Apply,
    Discard,
}

impl ReviewPublicationOp {
    pub fn op_bit(self) -> u8 {
        match self {
            Self::Apply => 1,
            Self::Discard => 2,
        }
    }

    pub fn mask(self) -> u64 {
        1u64 << self.op_bit()
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Discard => "discard",
        }
    }

    fn from_u8(raw: u8) -> Result<Self, ProtocolError> {
        match raw {
            1 => Ok(Self::Apply),
            2 => Ok(Self::Discard),
            _ => Err(ProtocolError::InvalidEnum {
                field: "eerw.op",
                value: raw,
            }),
        }
    }
}

/// Construct the canonical exact `ResourceScope` (`<= 128` bytes) for a single-use reviewed
/// workspace publication grant (`workspaces/<ws>/revisions/<session_hex>/<review_128_hex>/<op>`).
pub fn review_publication_resource(
    workspace_name: &CanonicalName,
    session_id: ObjectId,
    review_digest: &[u8; 64],
    op: ReviewPublicationOp,
) -> Result<ResourceScope, ProtocolError> {
    let path = format!(
        "workspaces/{}/revisions/{}/{}/{}",
        workspace_name.as_str(),
        to_hex(session_id.as_bytes()),
        to_hex(&review_digest[..16]),
        op.slug(),
    );
    ResourceScope::parse_resource(MatchMode::Exact, &path)
}

/// Canonical wire payload carried inside `AdapterCallV2.adapter_body()` for `NAMESPACE_REVIEWED_WORKSPACE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewedWorkspaceCall {
    workspace_name: CanonicalName,
    session_id: ObjectId,
    review_digest: [u8; 64],
    changed_count: u64,
    op: ReviewPublicationOp,
}

impl ReviewedWorkspaceCall {
    pub fn new(
        workspace_name: CanonicalName,
        session_id: ObjectId,
        review_digest: [u8; 64],
        changed_count: u64,
        op: ReviewPublicationOp,
    ) -> Result<Self, ProtocolError> {
        if workspace_name.as_str().len() > 32 {
            return Err(ProtocolError::InvalidName);
        }
        if changed_count == 0 || changed_count > MAX_ENTRIES as u64 {
            return Err(ProtocolError::InvalidPolicy(
                "reviewed workspace changed_count out of bounds",
            ));
        }
        Ok(Self {
            workspace_name,
            session_id,
            review_digest,
            changed_count,
            op,
        })
    }

    pub fn from_manifest(
        manifest: &FrozenCandidateManifest,
        op: ReviewPublicationOp,
    ) -> Result<Self, ProtocolError> {
        Self::new(
            manifest.workspace_name().clone(),
            manifest.session_id(),
            *manifest.review_digest(),
            manifest.changes().len() as u64,
            op,
        )
    }

    pub fn workspace_name(&self) -> &CanonicalName {
        &self.workspace_name
    }
    pub fn session_id(&self) -> ObjectId {
        self.session_id
    }
    pub fn review_digest(&self) -> &[u8; 64] {
        &self.review_digest
    }
    pub fn changed_count(&self) -> u64 {
        self.changed_count
    }
    pub fn op(&self) -> ReviewPublicationOp {
        self.op
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(EERW_MAGIC);
        w.write_u16(EERW_VERSION);
        w.write_u8(self.op.op_bit());
        w.write_blob(self.workspace_name.as_str().as_bytes());
        w.write_bytes(self.session_id.as_bytes());
        w.write_bytes(&self.review_digest);
        w.write_u64(self.changed_count);
        w.into_bytes()
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(raw);
        if &r.read_array::<4>()? != EERW_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        if r.read_u16()? != EERW_VERSION {
            return Err(ProtocolError::UnsupportedVersion(0));
        }
        let op = ReviewPublicationOp::from_u8(r.read_u8()?)?;
        let ws = CanonicalName::from_bytes(r.read_blob(32, "eerw.workspace")?)?;
        let sid = ObjectId::from_bytes(r.read_array::<16>()?)?;
        let rdig = r.read_array::<64>()?;
        let cnt = r.read_u64()?;
        r.finish()?;
        Self::new(ws, sid, rdig, cnt, op)
    }
}

/// Coordinates `ThresholdV1` `k`-of-`n` multi-reviewer approvals over frozen workspace manifests,
/// prohibiting author self-approval (`EE Spec 0002 §3.4`).
pub struct ThresholdChangeGovernor {
    conn_str: String,
    tls_mode: PostgresTlsMode,
    coordinator: ThresholdApprovalCoordinator,
}

impl ThresholdChangeGovernor {
    pub fn initialize(conn_str: &str) -> Result<Self, RuntimeError> {
        Self::initialize_with_tls(conn_str, PostgresTlsMode::DisableLoopbackOnly)
    }

    pub fn initialize_with_tls(
        conn_str: &str,
        tls_mode: PostgresTlsMode,
    ) -> Result<Self, RuntimeError> {
        let coordinator =
            ThresholdApprovalCoordinator::initialize_with_tls(conn_str, tls_mode.clone())?;
        let mut client = connect_postgres_checked(conn_str, &tls_mode)?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("governor schema tx: {e}")))?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(4855490659958572113)")
            .map_err(|e| RuntimeError::State(format!("governor schema lock: {e}")))?;
        tx.batch_execute(REVIEW_ESCALATION_SCHEMA_SQL)
            .map_err(|e| RuntimeError::State(format!("governor schema init: {e}")))?;
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("governor schema commit: {e}")))?;
        Ok(Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
            coordinator,
        })
    }

    /// Submit a frozen candidate manifest for `ThresholdV1` `k`-of-`n` reviewer quorum approval.
    /// Automatically excludes every principal and RFC 10073 component key in the session's
    /// authoring chain so an author can never self-approve (`Spec 0007`, `EE Spec 0002 §3.4`).
    pub fn submit_review_escalation(
        &self,
        deployment: &Deployment,
        reviewer_parent_chain_bytes: &[u8],
        publisher_pub: &EncodedKey,
        manifest: &FrozenCandidateManifest,
        op: ReviewPublicationOp,
        sla_window: (u64, u64),
    ) -> Result<ObjectId, RuntimeError> {
        if manifest.deployment() != deployment {
            return Err(RuntimeError::Conflict("manifest deployment mismatch"));
        }
        let author_keys = self.load_verified_frozen_author_keys(deployment, manifest)?;
        let exact_scope = review_publication_resource(
            manifest.workspace_name(),
            manifest.session_id(),
            manifest.review_digest(),
            op,
        )?;
        let changed = manifest.changes().len() as u64;
        let (now, expires_at) = sla_window;
        let requested = GrantV2Params {
            namespace_id: NAMESPACE_REVIEWED_WORKSPACE,
            scope: exact_scope,
            excludes: Vec::new(),
            quotas: vec![
                QuotaLimit::new(0, 1, 1)?,
                QuotaLimit::new(1, changed, changed)?,
            ],
            mask: op.mask(),
            can_delegate: false,
            not_before: now,
            exp: expires_at,
        };
        let req_id = self.coordinator.submit_escalation_with_excluded_keys(
            (deployment, reviewer_parent_chain_bytes, publisher_pub),
            requested,
            *manifest.review_digest(),
            sla_window,
            &author_keys,
        )?;
        self.record_review_escalation_link(deployment, manifest, op, req_id)?;
        Ok(req_id)
    }

    fn record_review_escalation_link(
        &self,
        deployment: &Deployment,
        manifest: &FrozenCandidateManifest,
        op: ReviewPublicationOp,
        req_id: ObjectId,
    ) -> Result<(), RuntimeError> {
        let mut client = connect_postgres_checked(&self.conn_str, &self.tls_mode)?;
        let dep = deployment.to_bytes();
        let op_i16 = i16::from(op.op_bit());
        client
            .execute(
                "INSERT INTO ee_review_escalations \
                 (request_id, deployment_bytes, workspace_name, session_id, review_digest, publication_op) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &req_id.as_bytes().as_slice(),
                    &dep.as_slice(),
                    &manifest.workspace_name().as_str(),
                    &manifest.session_id().as_bytes().as_slice(),
                    &manifest.review_digest().as_slice(),
                    &op_i16,
                ],
            )
            .map_err(|e| RuntimeError::State(format!("record review escalation: {e}")))?;
        Ok(())
    }

    /// Record a detached `ThresholdV1` reviewer approval share **only after** verifying that the
    /// stored `ThresholdIntent` in PostgreSQL matches the exact `(expected_review_digest, expected_op)`
    /// inspected by the reviewer (never blindly signing untrusted DB `intent_bytes`).
    /// Record a detached `ThresholdV1` reviewer approval share **only after** verifying that the
    /// stored `ThresholdIntent` in PostgreSQL matches the exact `(expected_review_digest, expected_op)`
    /// inspected by the reviewer (never blindly signing untrusted DB `intent_bytes`).
    pub fn record_reviewer_approval<S: DomainSigner + ?Sized>(
        &self,
        request_id: ObjectId,
        expected: (&[u8; 64], ReviewPublicationOp),
        reviewer_signer: &S,
        now: u64,
    ) -> Result<ApprovalState, RuntimeError> {
        self.verify_reviewer_intent_matches_expected(request_id, expected.0, expected.1)?;
        self.coordinator
            .record_approval(request_id, reviewer_signer, now)
    }

    /// Record an authenticated reviewer rejection **only after** verifying that the stored
    /// `ThresholdIntent` matches the exact `(expected_review_digest, expected_op)` inspected.
    pub fn record_reviewer_rejection<S: DomainSigner + ?Sized>(
        &self,
        request_id: ObjectId,
        expected: (&[u8; 64], ReviewPublicationOp),
        reviewer_signer: &S,
        now: u64,
    ) -> Result<ApprovalState, RuntimeError> {
        self.verify_reviewer_intent_matches_expected(request_id, expected.0, expected.1)?;
        self.coordinator
            .record_rejection(request_id, reviewer_signer, now)
    }

    fn verify_reviewer_intent_matches_expected(
        &self,
        request_id: ObjectId,
        expected_review_digest: &[u8; 64],
        expected_op: ReviewPublicationOp,
    ) -> Result<(), RuntimeError> {
        let mut client = connect_postgres_checked(&self.conn_str, &self.tls_mode)?;
        let rid = request_id.as_bytes().as_slice();
        let row = client
            .query_opt(
                "SELECT re.deployment_bytes, re.workspace_name, re.session_id, re.review_digest, \
                        re.publication_op, ar.intent_bytes, ar.justification_sha512, \
                        fr.changed_count, fr.canonical_manifest_bytes \
                 FROM ee_review_escalations re \
                 JOIN ee_approval_requests ar ON ar.request_id = re.request_id \
                 JOIN ee_frozen_reviews fr ON fr.session_id = re.session_id \
                 WHERE re.request_id = $1",
                &[&rid],
            )
            .map_err(|e| RuntimeError::State(format!("query review escalation intent: {e}")))?
            .ok_or(RuntimeError::Conflict(
                "unknown review escalation request_id",
            ))?;
        verify_decoded_review_intent(&row, expected_review_digest, expected_op)
    }

    fn load_verified_frozen_author_keys(
        &self,
        deployment: &Deployment,
        manifest: &FrozenCandidateManifest,
    ) -> Result<Vec<EncodedKey>, RuntimeError> {
        let mut client = connect_postgres_checked(&self.conn_str, &self.tls_mode)?;
        let mut tx = client
            .transaction()
            .map_err(|e| RuntimeError::State(format!("governor tx: {e}")))?;
        let sess = load_session_row_for_update(&mut tx, deployment, manifest.session_id())?;
        if sess.status != SessionStatus::Frozen
            || sess.frozen_review_digest.as_ref() != Some(manifest.review_digest())
        {
            return Err(RuntimeError::Conflict(
                "session is not frozen with matching review_digest",
            ));
        }
        let author_chain = DelegationChain::decode_exact(&sess.chain_bytes)?;
        let mut excluded: Vec<EncodedKey> = author_chain
            .hops()
            .iter()
            .filter(|h| h.body().child.suite != SuiteId::ThresholdV1)
            .map(|h| h.body().child.clone())
            .collect();
        excluded.push(sess.leaf_pub);
        tx.commit()
            .map_err(|e| RuntimeError::State(format!("governor tx commit: {e}")))?;
        Ok(excluded)
    }
}

fn verify_decoded_review_intent(
    row: &postgres::Row,
    expected_review_digest: &[u8; 64],
    expected_op: ReviewPublicationOp,
) -> Result<(), RuntimeError> {
    let dep_bytes: &[u8] = row.get(0);
    let ws_col: &str = row.get(1);
    let sid_col: &[u8] = row.get(2);
    let rdig: &[u8] = row.get(3);
    let op_raw = row.get::<_, i16>(4);
    let intent_bytes: &[u8] = row.get(5);
    let just_sha: &[u8] = row.get(6);
    let changed_col = u64::try_from(row.get::<_, i64>(7))
        .map_err(|_| RuntimeError::State("corrupt changed_count".into()))?;
    let canonical_manifest_bytes: &[u8] = row.get(8);
    let (man_dep, man_ws, man_sid, man_changed) =
        decode_verified_manifest_header(canonical_manifest_bytes, expected_review_digest)?;
    let man_dep_bytes = man_dep.to_bytes();
    if dep_bytes != man_dep_bytes.as_slice()
        || ws_col != man_ws.as_str()
        || sid_col != man_sid.as_bytes().as_slice()
        || changed_col != man_changed
        || rdig != expected_review_digest.as_slice()
        || just_sha != expected_review_digest.as_slice()
        || op_raw != i16::from(expected_op.op_bit())
    {
        return Err(RuntimeError::Conflict(
            "stored review escalation disagrees with hash-verified manifest or expected op",
        ));
    }
    let (_, _, body, ext_opt) = decode_threshold_attenuation_hop(intent_bytes)
        .map_err(|_| RuntimeError::Conflict("stored review intent failed decoding"))?;
    let Some(ext) = ext_opt else {
        return Err(RuntimeError::Conflict(
            "stored review intent lacks HopV2Ext",
        ));
    };
    let exp_scope =
        review_publication_resource(&man_ws, man_sid, expected_review_digest, expected_op)?;
    let exp_quotas = [
        QuotaLimit::new(0, 1, 1)?,
        QuotaLimit::new(1, man_changed, man_changed)?,
    ];
    if body.deployment != man_dep
        || ext.namespace_id() != NAMESPACE_REVIEWED_WORKSPACE
        || !ext.excludes().is_empty()
        || ext.quotas() != exp_quotas
        || body.mask != expected_op.mask()
        || body.can_delegate
        || body.scope != exp_scope
    {
        return Err(RuntimeError::Conflict(
            "stored review ThresholdIntent disagrees with hash-verified manifest parameters",
        ));
    }
    Ok(())
}

/// Domain-blind `ResourceAdapter` (`namespace_id = 4`) executing reviewed workspace `Apply` and
/// `Discard` transitions through `Gateway<PostgresStateBackend>` (`EE Spec 0002 §3.4`).
pub struct ReviewedWorkspaceAdapter {
    conn_str: String,
    tls_mode: PostgresTlsMode,
    deployment: Deployment,
}

impl ReviewedWorkspaceAdapter {
    pub fn new(conn_str: &str, deployment: Deployment) -> Self {
        Self::new_with_tls(conn_str, PostgresTlsMode::DisableLoopbackOnly, deployment)
    }

    pub fn new_with_tls(conn_str: &str, tls_mode: PostgresTlsMode, deployment: Deployment) -> Self {
        Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
            deployment,
        }
    }

    /// Pure vendor-independent cost schedule callback (`[1, changed_count]`) for offline replay.
    pub fn cost_verifier() -> AdapterCostVerifier {
        Arc::new(|call| {
            let parsed = parse_reviewed_call(call).map_err(|e| e.to_string())?;
            Ok([1, parsed.changed_count])
        })
    }
}

impl ResourceAdapter for ReviewedWorkspaceAdapter {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_REVIEWED_WORKSPACE
    }

    fn executor_id(&self) -> &str {
        "ee-reviewed-workspace"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        let parsed = parse_reviewed_call(call)?;
        Ok([1, parsed.changed_count])
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let parsed = match parse_reviewed_call(call) {
            Ok(p) => p,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        let now = match PostgresStateBackend::read_deployment_clock_hwm_with_tls(
            &self.conn_str,
            &self.tls_mode,
            &self.deployment,
        ) {
            Ok(t) => t,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        let Ok(mut client) = connect_postgres_checked(&self.conn_str, &self.tls_mode) else {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(
                "reviewed workspace db connect failed".into(),
            ));
        };
        let call_sha: [u8; 64] = Sha512::digest(call.to_bytes()).into();
        execute_publication_tx(
            (&self.conn_str, &self.tls_mode),
            &mut client,
            &self.deployment,
            (idempotency_key, &call_sha, call.expected_pre_state()),
            &parsed,
            profile,
            now,
        )
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        _profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let _ = parse_reviewed_call(call)?;
        let Ok(mut client) = connect_postgres_checked(&self.conn_str, &self.tls_mode) else {
            return Ok(AdapterReconcileOutcome::StillUncertain);
        };
        let Ok(opt) = client.query_opt(
            "SELECT call_sha512, output_bytes, effect_digest \
             FROM ee_workspace_publications WHERE idempotency_key = $1",
            &[&idempotency_key.as_slice()],
        ) else {
            return Ok(AdapterReconcileOutcome::StillUncertain);
        };
        let Some(row) = opt else {
            return Ok(AdapterReconcileOutcome::ConfirmedNoEffect);
        };
        let expected_sha: [u8; 64] = Sha512::digest(call.to_bytes()).into();
        if row.get::<_, &[u8]>(0) != expected_sha.as_slice() {
            return Ok(AdapterReconcileOutcome::ProviderConflict);
        }
        let out_bytes: Vec<u8> = row.get(1);
        let eff_opt = match row.get::<_, Option<Vec<u8>>>(2) {
            Some(v) => Some(
                v.try_into()
                    .map_err(|_| RuntimeError::Executor("corrupt effect_digest".into()))?,
            ),
            None => None,
        };
        Ok(AdapterReconcileOutcome::Succeeded {
            output: Some(out_bytes),
            effect_digest: eff_opt,
        })
    }
}

fn parse_reviewed_call(call: &TypedToolCall) -> Result<ReviewedWorkspaceCall, RuntimeError> {
    let ad = call.adapter_v2().ok_or_else(|| {
        RuntimeError::Executor("expected AdapterCallV2 for reviewed workspace".into())
    })?;
    if ad.namespace_id() != NAMESPACE_REVIEWED_WORKSPACE {
        return Err(RuntimeError::Executor(
            "wrong namespace_id for reviewed workspace".into(),
        ));
    }
    let parsed = ReviewedWorkspaceCall::decode_exact(ad.adapter_body())?;
    if ad.op_bit() != parsed.op.op_bit() {
        return Err(RuntimeError::Executor(
            "op_bit disagrees with ReviewedWorkspaceCall op".into(),
        ));
    }
    let expected_res = review_publication_resource(
        &parsed.workspace_name,
        parsed.session_id,
        &parsed.review_digest,
        parsed.op,
    )?;
    if call.resource() != &expected_res {
        return Err(RuntimeError::Executor(
            "target resource disagrees with ReviewedWorkspaceCall identity".into(),
        ));
    }
    if parsed.op == ReviewPublicationOp::Apply && call.expected_pre_state().is_none() {
        return Err(RuntimeError::Executor(
            "ReviewedWorkspaceCall Apply requires expected_pre_state".into(),
        ));
    }
    if parsed.op == ReviewPublicationOp::Discard && call.expected_pre_state().is_some() {
        return Err(RuntimeError::Executor(
            "ReviewedWorkspaceCall Discard forbids expected_pre_state".into(),
        ));
    }
    Ok(parsed)
}

fn execute_publication_tx(
    db: (&str, &PostgresTlsMode),
    client: &mut Client,
    deployment: &Deployment,
    idem: (&[u8; 32], &[u8; 64], Option<&[u8; 64]>),
    parsed: &ReviewedWorkspaceCall,
    profile: ProfileId,
    now: u64,
) -> AdapterExecOutcome {
    let Ok(mut tx) = client.transaction() else {
        return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(
            "failed to open workspace publication tx".into(),
        ));
    };
    if let Ok(Some(existing)) = tx.query_opt(
        "SELECT call_sha512, output_bytes, effect_digest \
         FROM ee_workspace_publications WHERE idempotency_key = $1",
        &[&idem.0.as_slice()],
    ) {
        return replay_existing_publication(&existing, idem.1);
    }
    let outcome = match parsed.op {
        ReviewPublicationOp::Apply => {
            apply_frozen_review_in_tx(db, &mut tx, deployment, idem, parsed, profile, now)
        }
        ReviewPublicationOp::Discard => {
            discard_frozen_review_in_tx(&mut tx, deployment, (idem.0, idem.1), parsed, now)
        }
    };
    match outcome {
        Ok(exec_out) => match tx.commit() {
            Ok(()) => exec_out,
            Err(e) => AdapterExecOutcome::Uncertain(RuntimeError::Executor(format!(
                "workspace publication commit uncertain: {e}"
            ))),
        },
        Err(e) => AdapterExecOutcome::ConfirmedNoEffect(e),
    }
}

fn replay_existing_publication(
    existing: &postgres::Row,
    call_sha: &[u8; 64],
) -> AdapterExecOutcome {
    if existing.get::<_, &[u8]>(0) != call_sha.as_slice() {
        return AdapterExecOutcome::Uncertain(RuntimeError::Executor(
            "workspace publication idempotency conflict".into(),
        ));
    }
    let out: Vec<u8> = existing.get(1);
    let eff = existing
        .get::<_, Option<Vec<u8>>>(2)
        .and_then(|v| v.try_into().ok());
    AdapterExecOutcome::Succeeded {
        output: out,
        effect_digest: eff,
    }
}

fn apply_frozen_review_in_tx(
    db: (&str, &PostgresTlsMode),
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    idem: (&[u8; 32], &[u8; 64], Option<&[u8; 64]>),
    parsed: &ReviewedWorkspaceCall,
    profile: ProfileId,
    now: u64,
) -> Result<AdapterExecOutcome, RuntimeError> {
    let dep = deployment.to_bytes();
    let (cur_rev, cur_eff) = lock_workspace_head(tx, &dep, parsed.workspace_name.as_str())?;
    let sess = load_verified_frozen_session(tx, deployment, idem.0, parsed)?;
    // Recheck live originating authoring grant & lease BEFORE inspecting CAS or mutating head!
    if now >= sess.lease_expires_at {
        return Err(RuntimeError::Conflict(
            "originating authoring session lease expired before publication",
        ));
    }
    let author_chain = DelegationChain::decode_exact(&sess.chain_bytes)?;
    PostgresStateBackend::verify_active_delegation_chain_with_tls(
        db.0,
        db.1,
        deployment,
        &author_chain,
        now,
    )?;

    let expected_pre = idem
        .2
        .ok_or(RuntimeError::Conflict("missing expected_pre_state"))?;
    if expected_pre != &cur_eff || sess.base_revision != cur_rev {
        return Ok(AdapterExecOutcome::PreconditionFailed {
            observed_effect_digest: Some(cur_eff),
        });
    }
    commit_applied_revision(tx, &dep, &sess, (idem.0, idem.1), cur_rev, profile, now)
}

fn commit_applied_revision(
    tx: &mut Transaction<'_>,
    dep: &[u8],
    sess: &LoadedSessionRow,
    idem: (&[u8; 32], &[u8; 64]),
    cur_rev: u64,
    profile: ProfileId,
    now: u64,
) -> Result<AdapterExecOutcome, RuntimeError> {
    let next_rev = cur_rev
        .checked_add(1)
        .ok_or(RuntimeError::Conflict("revision overflow"))?;
    let cand_tree = build_merged_candidate_tree(tx, dep, sess)?;
    insert_published_tree(tx, dep, sess.workspace_name.as_str(), next_rev, &cand_tree)?;
    let snap_bytes = encode_canonical_snapshot(&cand_tree);
    let next_man = snapshot_sha512(&cand_tree);
    let next_eff = compute_effect_digest(profile, &snap_bytes).into_bytes();
    let next_i64 = next_rev as i64;
    tx.execute(
        "UPDATE ee_managed_workspaces \
         SET head_revision = $3, head_manifest_digest = $4, head_effect_digest = $5 \
         WHERE deployment_bytes = $1 AND workspace_name = $2",
        &[
            &dep,
            &sess.workspace_name.as_str(),
            &next_i64,
            &next_man.as_slice(),
            &next_eff.as_slice(),
        ],
    )
    .map_err(|e| RuntimeError::State(format!("advance workspace head: {e}")))?;
    finalize_session_publication(tx, sess.session_id, SessionStatus::Applied, now)?;
    let mut out_bytes = serde_json::json!({
        "workspace": sess.workspace_name.as_str(),
        "decision": "apply",
        "from_revision": cur_rev,
        "to_revision": next_rev,
    })
    .to_string()
    .into_bytes();
    out_bytes.push(b'\n');
    record_publication_idem(tx, idem.0, idem.1, &out_bytes, Some(&next_eff))?;
    Ok(AdapterExecOutcome::Succeeded {
        output: out_bytes,
        effect_digest: Some(next_eff),
    })
}

fn discard_frozen_review_in_tx(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    idem: (&[u8; 32], &[u8; 64]),
    parsed: &ReviewedWorkspaceCall,
    now: u64,
) -> Result<AdapterExecOutcome, RuntimeError> {
    let sess = load_verified_frozen_session(tx, deployment, idem.0, parsed)?;
    finalize_session_publication(tx, sess.session_id, SessionStatus::Discarded, now)?;
    let mut out_bytes = serde_json::json!({
        "workspace": sess.workspace_name.as_str(),
        "decision": "discard",
        "base_revision": sess.base_revision,
    })
    .to_string()
    .into_bytes();
    out_bytes.push(b'\n');
    record_publication_idem(tx, idem.0, idem.1, &out_bytes, None)?;
    Ok(AdapterExecOutcome::Succeeded {
        output: out_bytes,
        effect_digest: None,
    })
}

fn lock_workspace_head(
    tx: &mut Transaction<'_>,
    dep: &[u8],
    workspace_name: &str,
) -> Result<(u64, [u8; 64]), RuntimeError> {
    let row = tx
        .query_opt(
            "SELECT head_revision, head_effect_digest \
             FROM ee_managed_workspaces \
             WHERE deployment_bytes = $1 AND workspace_name = $2 FOR UPDATE",
            &[&dep, &workspace_name],
        )
        .map_err(|e| RuntimeError::State(format!("lock managed workspace: {e}")))?
        .ok_or(RuntimeError::Conflict("unknown managed workspace"))?;
    let rev = row.get::<_, i64>(0) as u64;
    let eff: [u8; 64] = row
        .get::<_, &[u8]>(1)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt head_effect_digest".into()))?;
    Ok((rev, eff))
}

fn load_verified_frozen_session(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    idempotency_key: &[u8; 32],
    parsed: &ReviewedWorkspaceCall,
) -> Result<LoadedSessionRow, RuntimeError> {
    let sess = load_session_row_for_update(tx, deployment, parsed.session_id)?;
    if sess.workspace_name != parsed.workspace_name {
        return Err(RuntimeError::Conflict("session workspace_name mismatch"));
    }
    if sess.status != SessionStatus::Frozen {
        return Err(RuntimeError::Conflict(
            "session is not in FROZEN reviewable state (already decided, active, or torn down)",
        ));
    }
    if sess.frozen_review_digest.as_ref() != Some(&parsed.review_digest) {
        return Err(RuntimeError::Conflict(
            "frozen_review_digest disagrees with ReviewedWorkspaceCall",
        ));
    }
    let fr = tx
        .query_opt(
            "SELECT changed_count FROM ee_frozen_reviews WHERE session_id = $1",
            &[&parsed.session_id.as_bytes().as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("query frozen review: {e}")))?
        .ok_or(RuntimeError::Conflict("missing frozen review record"))?;
    if fr.get::<_, i64>(0) as u64 != parsed.changed_count {
        return Err(RuntimeError::Conflict(
            "frozen review changed_count disagrees with ReviewedWorkspaceCall",
        ));
    }
    let claimed_chain = load_claimed_attempt_chain_bytes(tx, deployment, idempotency_key)?;
    verify_disjoint_quorum_approval(tx, deployment, parsed, &claimed_chain)?;
    Ok(sess)
}

fn load_claimed_attempt_chain_bytes(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    idempotency_key: &[u8; 32],
) -> Result<Vec<u8>, RuntimeError> {
    let dep = deployment.to_bytes();
    let rows = tx
        .query(
            "SELECT auth_receipt_id, attempt_id, submission_bytes \
             FROM attempts WHERE deployment_bytes = $1 AND status = 'CLAIMED'",
            &[&dep.as_slice()],
        )
        .map_err(|e| RuntimeError::State(format!("query claimed attempt: {e}")))?;
    for r in rows {
        let rid_arr: [u8; 16] = r
            .get::<_, &[u8]>(0)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt auth_receipt_id".into()))?;
        let aid_arr: [u8; 16] = r
            .get::<_, &[u8]>(1)
            .try_into()
            .map_err(|_| RuntimeError::State("corrupt attempt_id".into()))?;
        let rid = ObjectId::from_bytes(rid_arr)?;
        let aid = ObjectId::from_bytes(aid_arr)?;
        if &derive_idempotency_key(deployment, rid, aid) == idempotency_key {
            let sub = ActionSubmission::decode_exact(r.get(2))?;
            return Ok(sub.chain().raw().to_vec());
        }
    }
    Err(RuntimeError::WrongPrincipal)
}

fn verify_disjoint_quorum_approval(
    tx: &mut Transaction<'_>,
    deployment: &Deployment,
    parsed: &ReviewedWorkspaceCall,
    claimed_chain_bytes: &[u8],
) -> Result<(), RuntimeError> {
    let dep = deployment.to_bytes();
    let op_i16 = i16::from(parsed.op.op_bit());
    let approved = tx
        .query_opt(
            "SELECT 1 FROM ee_review_escalations re \
             JOIN ee_approval_requests ar ON ar.request_id = re.request_id \
             WHERE re.deployment_bytes = $1 AND re.workspace_name = $2 \
               AND re.session_id = $3 AND re.review_digest = $4 \
               AND re.publication_op = $5 AND ar.status = 'APPROVED' \
               AND ar.assembled_chain = $6 LIMIT 1",
            &[
                &dep.as_slice(),
                &parsed.workspace_name.as_str(),
                &parsed.session_id.as_bytes().as_slice(),
                &parsed.review_digest.as_slice(),
                &op_i16,
                &claimed_chain_bytes,
            ],
        )
        .map_err(|e| RuntimeError::State(format!("verify disjoint review quorum: {e}")))?;
    if approved.is_none() {
        return Err(RuntimeError::WrongPrincipal);
    }
    Ok(())
}

fn finalize_session_publication(
    tx: &mut Transaction<'_>,
    session_id: ObjectId,
    terminal: SessionStatus,
    now: u64,
) -> Result<(), RuntimeError> {
    let sid = session_id.as_bytes().as_slice();
    let now_i64 =
        i64::try_from(now).map_err(|_| RuntimeError::Conflict("publication timestamp overflow"))?;
    tx.execute(
        "UPDATE ee_fleet_sessions \
         SET status = $2, terminal_at = COALESCE(terminal_at, $3) \
         WHERE session_id = $1",
        &[&sid, &terminal.as_str(), &now_i64],
    )
    .map_err(|e| RuntimeError::State(format!("finalize session status: {e}")))?;
    tx.execute(
        "DELETE FROM ee_staged_entries WHERE session_id = $1",
        &[&sid],
    )
    .map_err(|e| RuntimeError::State(format!("clear staged overlay: {e}")))?;
    Ok(())
}

fn record_publication_idem(
    tx: &mut Transaction<'_>,
    idk: &[u8; 32],
    call_sha: &[u8; 64],
    output_bytes: &[u8],
    effect_digest: Option<&[u8; 64]>,
) -> Result<(), RuntimeError> {
    let eff_slice = effect_digest.map(|a| a.as_slice());
    tx.execute(
        "INSERT INTO ee_workspace_publications \
         (idempotency_key, call_sha512, output_bytes, effect_digest) \
         VALUES ($1, $2, $3, $4)",
        &[
            &idk.as_slice(),
            &call_sha.as_slice(),
            &output_bytes,
            &eff_slice,
        ],
    )
    .map_err(|e| RuntimeError::State(format!("record workspace publication: {e}")))?;
    Ok(())
}

fn lock_workspace_head_for_share(
    tx: &mut Transaction<'_>,
    dep: &[u8],
    workspace_name: &str,
) -> Result<(u64, [u8; 64]), RuntimeError> {
    let row = tx
        .query_opt(
            "SELECT head_revision, head_effect_digest \
             FROM ee_managed_workspaces \
             WHERE deployment_bytes = $1 AND workspace_name = $2 FOR SHARE",
            &[&dep, &workspace_name],
        )
        .map_err(|e| RuntimeError::State(format!("lock managed workspace for share: {e}")))?
        .ok_or(RuntimeError::Conflict("unknown managed workspace"))?;
    let rev = row.get::<_, i64>(0) as u64;
    let eff: [u8; 64] = row
        .get::<_, &[u8]>(1)
        .try_into()
        .map_err(|_| RuntimeError::State("corrupt head_effect_digest".into()))?;
    Ok((rev, eff))
}

/// Composes any [`ResourceAdapter`] (`SecretlessHttpBrokerAdapter`, `RowMeteredSqlAdapter`, etc.)
/// with a live managed-workspace accepted-head CAS check (`Spec 0000 §6`, `Spec 0007`, `EE Spec 0002 §2`),
/// holding a PostgreSQL `FOR SHARE` row lock on `ee_managed_workspaces` across `inner.execute(...)`
/// so concurrent workspace head transitions cannot race downstream dispatch!
pub struct AcceptedHeadGuardAdapter<A: ResourceAdapter> {
    conn_str: String,
    tls_mode: PostgresTlsMode,
    deployment: Deployment,
    workspace_name: CanonicalName,
    inner: A,
}

/// Type alias preserving convenience naming for HTTP release brokers (`namespace_id = 2`).
pub type AcceptedHeadHttpGuardAdapter = AcceptedHeadGuardAdapter<SecretlessHttpBrokerAdapter>;

impl<A: ResourceAdapter> AcceptedHeadGuardAdapter<A> {
    pub fn new(
        conn_str: &str,
        deployment: Deployment,
        workspace_name: CanonicalName,
        inner: A,
    ) -> Self {
        Self::new_with_tls(
            conn_str,
            PostgresTlsMode::DisableLoopbackOnly,
            deployment,
            workspace_name,
            inner,
        )
    }

    pub fn new_with_tls(
        conn_str: &str,
        tls_mode: PostgresTlsMode,
        deployment: Deployment,
        workspace_name: CanonicalName,
        inner: A,
    ) -> Self {
        Self {
            conn_str: conn_str.to_owned(),
            tls_mode,
            deployment,
            workspace_name,
            inner,
        }
    }
}

fn strip_consumed_head_pre_state(call: &TypedToolCall) -> Result<TypedToolCall, RuntimeError> {
    let Some(ad) = call.adapter_v2() else {
        return Ok(call.clone());
    };
    if ad.expected_pre_state().is_none() {
        return Ok(call.clone());
    }
    let stripped = AdapterCallV2::new(
        ad.namespace_id(),
        ad.op_bit(),
        *ad.target(),
        None,
        *ad.args_digest(),
        ad.adapter_body().to_vec(),
    )?;
    Ok(TypedToolCall::new_adapter_v2(stripped)?)
}

impl<A: ResourceAdapter> ResourceAdapter for AcceptedHeadGuardAdapter<A> {
    fn namespace_id(&self) -> u16 {
        self.inner.namespace_id()
    }

    fn executor_id(&self) -> &str {
        self.inner.executor_id()
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError> {
        self.inner.derive_cost(call)
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let inner_call = match strip_consumed_head_pre_state(call) {
            Ok(c) => c,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        let Some(expected_head) = call.expected_pre_state() else {
            return self.inner.execute(idempotency_key, &inner_call, profile);
        };
        let Ok(mut client) = connect_postgres_checked(&self.conn_str, &self.tls_mode) else {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(
                "head guard db connect failed".into(),
            ));
        };
        let Ok(mut tx) = client.transaction() else {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Executor(
                "head guard tx failed".into(),
            ));
        };
        let dep = self.deployment.to_bytes();
        let (_, cur_eff) =
            match lock_workspace_head_for_share(&mut tx, &dep, self.workspace_name.as_str()) {
                Ok(v) => v,
                Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
            };
        if &cur_eff != expected_head {
            return AdapterExecOutcome::PreconditionFailed {
                observed_effect_digest: Some(cur_eff),
            };
        }
        let outcome = self.inner.execute(idempotency_key, &inner_call, profile);
        let _ = tx.commit();
        outcome
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let inner_call = strip_consumed_head_pre_state(call)?;
        self.inner.reconcile(idempotency_key, &inner_call, profile)
    }
}
