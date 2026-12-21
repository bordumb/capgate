//! `LocalWorkspaceRevisionAdapter` (`namespace_id = 4`) executing reviewed `apply` / `discard`
//! transitions as canonical `Policy.schema = 2` `AdapterCallV2` gateway receipts with
//! `expected_pre_state` compare-and-swap and `effect_digest` post-state commitments (`Spec 0023 §3.1.3`).

use super::snapshot::write_regular_file_exact;
use super::store::{
    LedgerDecisionRecord, LocalSessionLifecycle, LocalSessionStore, LocalSessionView,
    StoredSessionRecord,
};
use crate::{
    ActionResult, AdapterExecOutcome, AdapterReconcileOutcome, Gateway, ResourceAdapter,
    RuntimeError, StateBackend, random_object_id,
};
use capgate_crypto::{
    KeyPair, ValidatedEpoch, component_keys, compute_effect_digest, digest_slot, key_id,
    policy_digest, verify_chain,
};
use capgate_protocol::{
    ActionBody, AdapterCallV2, CanonicalName, DelegationChain, DomainId, MAX_QUOTA_SLOTS,
    MatchMode, ObjectId, ProfileId, ProtocolError, Reader, ResourceScope, SCHEMA_VERSION_V2,
    SuiteId, TypedToolCall, Writer, to_hex,
};
use std::collections::BTreeSet;

pub const NAMESPACE_LOCAL_WORKSPACE_REVISION: u16 = 4;
pub const OP_BIT_WORKSPACE_APPLY: u8 = 0;
pub const OP_BIT_WORKSPACE_DISCARD: u8 = 1;
const CALL_MAGIC: &[u8; 5] = b"CGWR\x01";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRevisionCallPayload {
    op_bit: u8,
    workspace_name: CanonicalName,
    session_id: ObjectId,
    review_id: ObjectId,
    base_revision: u64,
    candidate_sha512: [u8; 64],
    changed_paths: u32,
    changed_bytes: u64,
}

impl WorkspaceRevisionCallPayload {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(CALL_MAGIC);
        w.write_u8(self.op_bit);
        w.write_blob(self.workspace_name.as_str().as_bytes());
        w.write_bytes(self.session_id.as_bytes());
        w.write_bytes(self.review_id.as_bytes());
        w.write_u64(self.base_revision);
        w.write_bytes(&self.candidate_sha512);
        w.write_u32(self.changed_paths);
        w.write_u64(self.changed_bytes);
        w.into_bytes()
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = Reader::new(raw);
        if r.read_exact(5)? != CALL_MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }
        let op_bit = r.read_u8()?;
        if op_bit != OP_BIT_WORKSPACE_APPLY && op_bit != OP_BIT_WORKSPACE_DISCARD {
            return Err(ProtocolError::InvalidEnum {
                field: "workspace_revision.op_bit",
                value: op_bit,
            });
        }
        let ws_raw = r.read_blob(128, "workspace_revision.workspace")?;
        let ws_str = core::str::from_utf8(ws_raw)
            .map_err(|_| ProtocolError::InvalidPolicy("non-UTF-8 workspace name"))?;
        let workspace_name = CanonicalName::parse(ws_str)?;
        let session_id = ObjectId::from_bytes(r.read_array::<16>()?)?;
        let review_id = ObjectId::from_bytes(r.read_array::<16>()?)?;
        let base_revision = r.read_u64()?;
        let candidate_sha512 = r.read_array::<64>()?;
        let changed_paths = r.read_u32()?;
        let changed_bytes = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            op_bit,
            workspace_name,
            session_id,
            review_id,
            base_revision,
            candidate_sha512,
            changed_paths,
            changed_bytes,
        })
    }
}

/// Pure deterministic `[slot_0, slot_1]` cost schedule for `namespace_id = 4` (`[1, changed_bytes]`
/// on `apply`, `[1, 0]` on `discard`), suitable for both live gateway execution and offline
/// `AdapterCostVerifier` audit replay.
pub fn derive_local_workspace_revision_cost(
    call: &TypedToolCall,
) -> Result<[u64; MAX_QUOTA_SLOTS], ProtocolError> {
    if call.namespace_id() != NAMESPACE_LOCAL_WORKSPACE_REVISION {
        return Err(ProtocolError::InvalidPolicy(
            "unexpected namespace_id for LocalWorkspaceRevisionAdapter",
        ));
    }
    let adapter = call
        .adapter_v2()
        .ok_or(ProtocolError::InvalidPolicy("missing AdapterCallV2"))?;
    let payload = WorkspaceRevisionCallPayload::decode_exact(adapter.adapter_body())?;
    if payload.op_bit != adapter.op_bit() {
        return Err(ProtocolError::InvalidPolicy(
            "AdapterCallV2 op_bit disagrees with payload op_bit",
        ));
    }
    let expected_res = format!("workspaces/{}", payload.workspace_name.as_str());
    if call.resource().match_mode() != MatchMode::Exact
        || call.resource().path_str() != expected_res
    {
        return Err(ProtocolError::InvalidScope(
            "workspace revision call resource does not match workspaces/<name>",
        ));
    }
    match payload.op_bit {
        OP_BIT_WORKSPACE_APPLY => {
            if adapter.expected_pre_state().is_none() {
                return Err(ProtocolError::InvalidPolicy(
                    "workspace revision apply requires expected_pre_state CAS digest",
                ));
            }
            Ok([1, payload.changed_bytes])
        }
        OP_BIT_WORKSPACE_DISCARD => {
            if adapter.expected_pre_state().is_some() {
                return Err(ProtocolError::InvalidPolicy(
                    "workspace revision discard forbids expected_pre_state",
                ));
            }
            Ok([1, 0])
        }
        other => Err(ProtocolError::InvalidEnum {
            field: "workspace_revision.op_bit",
            value: other,
        }),
    }
}

/// Domain-clean [`ResourceAdapter`] publishing reviewed local workspace snapshots (`namespace_id = 4`).
pub struct LocalWorkspaceRevisionAdapter {
    store: LocalSessionStore,
}

impl LocalWorkspaceRevisionAdapter {
    pub const fn new(store: LocalSessionStore) -> Self {
        Self { store }
    }
}

impl ResourceAdapter for LocalWorkspaceRevisionAdapter {
    fn namespace_id(&self) -> u16 {
        NAMESPACE_LOCAL_WORKSPACE_REVISION
    }

    fn executor_id(&self) -> &str {
        "local-workspace-revision"
    }

    fn derive_cost(&self, call: &TypedToolCall) -> Result<[u64; MAX_QUOTA_SLOTS], RuntimeError> {
        Ok(derive_local_workspace_revision_cost(call)?)
    }

    fn execute(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let payload = match call
            .adapter_v2()
            .ok_or(ProtocolError::InvalidPolicy("missing adapter_v2"))
            .and_then(|a| WorkspaceRevisionCallPayload::decode_exact(a.adapter_body()))
        {
            Ok(p) => p,
            Err(err) => return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Protocol(err)),
        };
        if let Ok(Some(replayed)) = self
            .store
            .read_ledger_entry(&payload.workspace_name, idempotency_key)
        {
            if replayed.op_bit == payload.op_bit
                && replayed.session_id == payload.session_id
                && replayed.review_id == payload.review_id
            {
                return AdapterExecOutcome::Succeeded {
                    output: replayed.output_bytes,
                    effect_digest: Some(replayed.effect_digest),
                };
            }
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Conflict(
                "idempotency key conflict in workspace revision ledger",
            ));
        }
        match payload.op_bit {
            OP_BIT_WORKSPACE_APPLY => self.execute_apply(idempotency_key, call, &payload, profile),
            OP_BIT_WORKSPACE_DISCARD => self.execute_discard(idempotency_key, &payload, profile),
            _ => AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Conflict(
                "unsupported workspace revision op_bit",
            )),
        }
    }

    fn reconcile(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        _profile: ProfileId,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        let adapter = call
            .adapter_v2()
            .ok_or_else(|| RuntimeError::Filesystem("missing adapter_v2".into()))?;
        let payload = WorkspaceRevisionCallPayload::decode_exact(adapter.adapter_body())?;
        match self
            .store
            .read_ledger_entry(&payload.workspace_name, idempotency_key)?
        {
            Some(entry)
                if entry.op_bit == payload.op_bit
                    && entry.session_id == payload.session_id
                    && entry.review_id == payload.review_id =>
            {
                Ok(AdapterReconcileOutcome::Succeeded {
                    output: Some(entry.output_bytes),
                    effect_digest: Some(entry.effect_digest),
                })
            }
            Some(_) => Ok(AdapterReconcileOutcome::ProviderConflict),
            None => Ok(AdapterReconcileOutcome::ConfirmedNoEffect),
        }
    }
}

impl LocalWorkspaceRevisionAdapter {
    fn execute_apply(
        &self,
        idempotency_key: &[u8; 32],
        call: &TypedToolCall,
        payload: &WorkspaceRevisionCallPayload,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let (head, base_snap, _) = match self
            .store
            .load_workspace_head(&payload.workspace_name, profile)
        {
            Ok(v) => v,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        let observed = *head.effect_digest();
        let req_pre = call
            .adapter_v2()
            .and_then(AdapterCallV2::expected_pre_state);
        if req_pre != Some(&observed) || head.revision() != payload.base_revision {
            return AdapterExecOutcome::PreconditionFailed {
                observed_effect_digest: Some(observed),
            };
        }
        let (mut rec, cand_snap, cand_raw) = match self.validate_frozen_target(payload, &base_snap)
        {
            Ok(v) => v,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        let next_rev = head.revision().saturating_add(1);
        if let Err(e) =
            self.commit_next_revision(&payload.workspace_name, next_rev, &cand_snap, &cand_raw)
        {
            return AdapterExecOutcome::Uncertain(e);
        }
        self.persist_applied_decision(
            idempotency_key,
            payload,
            (head.revision(), next_rev),
            &mut rec,
            &cand_raw,
            profile,
        )
    }

    fn persist_applied_decision(
        &self,
        idempotency_key: &[u8; 32],
        payload: &WorkspaceRevisionCallPayload,
        (prev_rev, next_rev): (u64, u64),
        rec: &mut StoredSessionRecord,
        cand_raw: &[u8],
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let new_eff = *compute_effect_digest(profile, cand_raw).as_bytes();
        let out_bytes = format!(
            "applied review={} workspace={} r{}->r{}\n",
            to_hex(payload.review_id.as_bytes()),
            payload.workspace_name.as_str(),
            prev_rev,
            next_rev
        )
        .into_bytes();
        rec.status = LocalSessionLifecycle::Applied;
        rec.published_revision = Some(next_rev);
        if let Err(e) = self
            .store
            .write_ledger_entry(
                &payload.workspace_name,
                idempotency_key,
                &LedgerDecisionRecord {
                    op_bit: OP_BIT_WORKSPACE_APPLY,
                    session_id: payload.session_id,
                    review_id: payload.review_id,
                    resulting_revision: next_rev,
                    effect_digest: new_eff,
                    output_bytes: out_bytes.clone(),
                },
            )
            .and_then(|()| self.store.save_session_record(rec))
        {
            return AdapterExecOutcome::Uncertain(e);
        }
        AdapterExecOutcome::Succeeded {
            output: out_bytes,
            effect_digest: Some(new_eff),
        }
    }

    fn execute_discard(
        &self,
        idempotency_key: &[u8; 32],
        payload: &WorkspaceRevisionCallPayload,
        profile: ProfileId,
    ) -> AdapterExecOutcome {
        let (head, _, _) = match self
            .store
            .load_workspace_head(&payload.workspace_name, profile)
        {
            Ok(v) => v,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        let mut rec = match self.store.read_session_record(payload.session_id) {
            Ok(r) => r,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        if rec.workspace_name != payload.workspace_name
            || rec.review_id != Some(payload.review_id)
            || rec.status != LocalSessionLifecycle::Frozen
        {
            return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Conflict(
                "discard requires a Frozen session matching workspace and review_id",
            ));
        }
        let observed = *head.effect_digest();
        let out_bytes = format!(
            "discarded review={} workspace={} head=r{}\n",
            to_hex(payload.review_id.as_bytes()),
            payload.workspace_name.as_str(),
            head.revision()
        )
        .into_bytes();
        rec.status = LocalSessionLifecycle::Discarded;
        if let Err(e) = self
            .store
            .write_ledger_entry(
                &payload.workspace_name,
                idempotency_key,
                &LedgerDecisionRecord {
                    op_bit: OP_BIT_WORKSPACE_DISCARD,
                    session_id: payload.session_id,
                    review_id: payload.review_id,
                    resulting_revision: head.revision(),
                    effect_digest: observed,
                    output_bytes: out_bytes.clone(),
                },
            )
            .and_then(|()| self.store.save_session_record(&rec))
        {
            return AdapterExecOutcome::Uncertain(e);
        }
        AdapterExecOutcome::Succeeded {
            output: out_bytes,
            effect_digest: Some(observed),
        }
    }

    fn validate_frozen_target(
        &self,
        payload: &WorkspaceRevisionCallPayload,
        base_snap: &super::snapshot::WorkspaceTreeSnapshot,
    ) -> Result<
        (
            StoredSessionRecord,
            super::snapshot::WorkspaceTreeSnapshot,
            Vec<u8>,
        ),
        RuntimeError,
    > {
        let rec = self.store.read_session_record(payload.session_id)?;
        if rec.workspace_name != payload.workspace_name
            || rec.status != LocalSessionLifecycle::Frozen
            || rec.review_id != Some(payload.review_id)
            || rec.candidate_sha512 != Some(payload.candidate_sha512)
        {
            return Err(RuntimeError::Conflict(
                "apply requires a Frozen session matching workspace, review_id, and candidate digest",
            ));
        }
        let (manifest, cand_snap, cand_raw) = self.store.verify_frozen_artifacts(&rec)?;
        let rendered = manifest.render_escaped_diff(base_snap, &cand_snap);
        manifest.verify_diff_completeness(&rendered)?;
        Ok((rec, cand_snap, cand_raw))
    }

    fn commit_next_revision(
        &self,
        workspace: &CanonicalName,
        next_rev: u64,
        cand_snap: &super::snapshot::WorkspaceTreeSnapshot,
        cand_raw: &[u8],
    ) -> Result<(), RuntimeError> {
        use sha2::{Digest, Sha512};
        let snap_path = self.store.revision_snapshot_path(workspace, next_rev);
        let tree_path = self.store.revision_tree_path(workspace, next_rev);
        write_regular_file_exact(&snap_path, cand_raw, 0o600)?;
        cand_snap.materialize_to(&tree_path, false)?;
        let sha: [u8; 64] = Sha512::digest(cand_raw).into();
        self.store.write_head_atomic(workspace, next_rev, &sha)
    }
}

/// Parameters for executing a reviewed `apply` or `discard` decision through a local `Gateway`.
pub struct SessionDecisionParams<'a> {
    pub session_id: ObjectId,
    pub expected_review_id: Option<ObjectId>,
    pub op_bit: u8,
    pub reviewer_chain_bytes: &'a [u8],
    pub reviewer_key: &'a KeyPair,
    pub now: u64,
}

/// Verify disjoint reviewer authority + live unrevoked worker grant, construct and sign the
/// canonical `Policy.schema = 2` `AdapterCallV2` (`namespace_id = 4`), and execute it through `gw`.
pub fn submit_reviewed_session_decision<S: StateBackend>(
    store: &LocalSessionStore,
    gw: &mut Gateway<S>,
    params: SessionDecisionParams<'_>,
) -> Result<(LocalSessionView, ActionResult), RuntimeError> {
    let epoch = gw.store().current_epoch()?;
    if epoch.policy().schema < SCHEMA_VERSION_V2 {
        return Err(RuntimeError::Conflict(
            "session apply/discard requires Policy.schema = 2",
        ));
    }
    let rec = store.read_session_record(params.session_id)?;
    if rec.status != LocalSessionLifecycle::Frozen {
        return Err(RuntimeError::Conflict(
            "session must be Frozen before apply or discard (discarded or applied reviews cannot be reused)",
        ));
    }
    verify_disjoint_reviewer(params.reviewer_key, &rec)?;
    if params.op_bit == OP_BIT_WORKSPACE_APPLY {
        verify_originating_worker_unrevoked(gw.store(), &epoch, &rec)?;
    }
    let call = build_decision_tool_call(
        store,
        &rec,
        params.expected_review_id,
        params.op_bit,
        params.reviewer_key.suite(),
    )?;
    let rev_chain = DelegationChain::decode_exact(params.reviewer_chain_bytes)?;
    let seq = gw
        .store()
        .next_seq_for_stream(params.reviewer_chain_bytes, &params.reviewer_key.kid())?;
    let sub_bytes = sign_decision_submission(
        &rev_chain,
        params.reviewer_key,
        &epoch,
        seq,
        params.now,
        call,
    )?;
    let res = gw.submit_action(&sub_bytes)?;
    let mut updated = store.read_session_record(params.session_id)?;
    if res.outcome == Some(capgate_protocol::ExecOutcome::Succeeded) {
        updated.decision_receipt_id = Some(res.auth_receipt_id);
        store.save_session_record(&updated)?;
    }
    Ok((updated.to_view(), res))
}

fn verify_disjoint_reviewer(
    reviewer_key: &KeyPair,
    rec: &StoredSessionRecord,
) -> Result<(), RuntimeError> {
    let rev_pub = reviewer_key.public_key();
    if reviewer_key.kid() == key_id(&rec.worker_leaf_pub) {
        return Err(RuntimeError::Conflict(
            "self-approval forbidden: reviewer key must be disjoint from session worker leaf key",
        ));
    }
    let worker_comps: BTreeSet<Vec<u8>> =
        component_keys(&rec.worker_leaf_pub).into_iter().collect();
    if component_keys(&rev_pub)
        .iter()
        .any(|c| worker_comps.contains(c))
    {
        return Err(RuntimeError::Conflict(
            "self-approval forbidden: reviewer shares cryptographic component key with worker leaf",
        ));
    }
    Ok(())
}

fn verify_originating_worker_unrevoked<S: StateBackend>(
    backend: &S,
    epoch: &ValidatedEpoch,
    rec: &StoredSessionRecord,
) -> Result<(), RuntimeError> {
    let worker_chain = DelegationChain::decode_exact(&rec.worker_chain_bytes)?;
    let check_at = worker_chain
        .hops()
        .iter()
        .map(|h| h.body().not_before)
        .max()
        .unwrap_or(0);
    let verified_worker = verify_chain(&worker_chain, epoch, check_at)?;
    if backend.has_any_tombstone(verified_worker.revocation_tombstones())? {
        return Err(RuntimeError::Conflict(
            "originating worker session grant has been revoked; refusing apply",
        ));
    }
    Ok(())
}

fn build_decision_tool_call(
    store: &LocalSessionStore,
    rec: &StoredSessionRecord,
    expected_review_id: Option<ObjectId>,
    op_bit: u8,
    leaf_suite: SuiteId,
) -> Result<TypedToolCall, RuntimeError> {
    let review_id = rec
        .review_id
        .ok_or(RuntimeError::Conflict("frozen session missing review_id"))?;
    if let Some(exp) = expected_review_id
        && exp != review_id
    {
        return Err(RuntimeError::Conflict(
            "supplied --review ID disagrees with frozen session review_id",
        ));
    }
    let (manifest, _, _) = store.verify_frozen_artifacts(rec)?;
    let payload = WorkspaceRevisionCallPayload {
        op_bit,
        workspace_name: rec.workspace_name.clone(),
        session_id: rec.session_id,
        review_id,
        base_revision: rec.base_revision,
        candidate_sha512: *manifest.candidate_sha512(),
        changed_paths: manifest.changes().len() as u32,
        changed_bytes: manifest.changed_bytes(),
    };
    let resource = ResourceScope::parse_resource(
        MatchMode::Exact,
        &format!("workspaces/{}", rec.workspace_name.as_str()),
    )?;
    let pre_state = (op_bit == OP_BIT_WORKSPACE_APPLY).then_some(rec.base_effect_digest);
    let body_bytes = payload.to_bytes();
    let args_digest = digest_slot(leaf_suite, DomainId::CallArgs, &body_bytes).into_bytes();
    let adapter = AdapterCallV2::new(
        NAMESPACE_LOCAL_WORKSPACE_REVISION,
        op_bit,
        resource,
        pre_state,
        args_digest,
        body_bytes,
    )?;
    Ok(TypedToolCall::new_adapter_v2(adapter)?)
}

fn sign_decision_submission(
    chain: &DelegationChain,
    key: &KeyPair,
    epoch: &ValidatedEpoch,
    seq: u64,
    now: u64,
    call: TypedToolCall,
) -> Result<Vec<u8>, RuntimeError> {
    let last = chain
        .hops()
        .last()
        .ok_or(RuntimeError::Conflict("empty reviewer delegation chain"))?;
    let chain_digest = digest_slot(key.suite(), DomainId::ChainDigest, chain.raw());
    let body = ActionBody::from_typed(
        epoch.policy().deployment.clone(),
        policy_digest(epoch.policy()).into_bytes(),
        last.body().chain_id,
        chain_digest,
        key.kid(),
        seq,
        random_object_id()?,
        now,
        call,
    )?;
    let action_bytes = body.to_bytes();
    let sig = key.sign_domain(DomainId::ActionPoP, &action_bytes)?;
    let mut w = Writer::new();
    w.write_blob(chain.raw());
    w.write_blob(&action_bytes);
    w.write_bytes(&sig);
    Ok(w.into_bytes())
}
