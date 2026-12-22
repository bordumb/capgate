//! `LocalWorkspaceRevisionAdapter` (`namespace_id = 4`) executing reviewed `apply` / `discard`
//! transitions as canonical `Policy.schema = 2` `AdapterCallV2` gateway receipts with
//! `expected_pre_state` compare-and-swap and `effect_digest` post-state commitments (`Spec 0023 §3.1.3`).

use super::store::{
    LedgerDecisionRecord, LocalSessionLifecycle, LocalSessionStore, LocalSessionView,
    StoredSessionRecord, write_atomic_private,
};
use crate::{
    ActionResult, AdapterExecOutcome, AdapterReconcileOutcome, Gateway, ResourceAdapter,
    RuntimeError, StateBackend, random_object_id,
    state::backend::verify_readonly_sqlite_session_decision,
};
use capgate_crypto::{
    KeyPair, ValidatedEpoch, compute_effect_digest, digest_slot, expand_key_kids,
    owned_base_components, policy_digest,
};
use capgate_protocol::{
    ActionBody, AdapterCallV2, CanonicalName, DelegationChain, DomainId, EncodedKey,
    MAX_QUOTA_SLOTS, MatchMode, ObjectId, ProfileId, ProtocolError, Reader, ResourceScope,
    SCHEMA_VERSION_V2, SuiteId, TypedToolCall, Writer, to_hex,
};
use sha2::{Digest, Sha512};
use std::collections::BTreeSet;
use std::path::PathBuf;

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

/// Typed inputs for constructing a canonical [`WorkspaceRevisionCallPayload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRevisionCallSpec {
    pub op_bit: u8,
    pub workspace_name: CanonicalName,
    pub session_id: ObjectId,
    pub review_id: ObjectId,
    pub base_revision: u64,
    pub candidate_sha512: [u8; 64],
    pub changed_paths: u32,
    pub changed_bytes: u64,
}

impl WorkspaceRevisionCallPayload {
    pub fn from_spec(spec: WorkspaceRevisionCallSpec) -> Self {
        Self {
            op_bit: spec.op_bit,
            workspace_name: spec.workspace_name,
            session_id: spec.session_id,
            review_id: spec.review_id,
            base_revision: spec.base_revision,
            candidate_sha512: spec.candidate_sha512,
            changed_paths: spec.changed_paths,
            changed_bytes: spec.changed_bytes,
        }
    }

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
    state_db_path: Option<PathBuf>,
}

impl LocalWorkspaceRevisionAdapter {
    pub const fn new(store: LocalSessionStore) -> Self {
        Self {
            store,
            state_db_path: None,
        }
    }

    pub const fn with_sqlite_state(store: LocalSessionStore, state_db_path: PathBuf) -> Self {
        Self {
            store,
            state_db_path: Some(state_db_path),
        }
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
        let _lock = match self.store.lock_exclusive() {
            Ok(g) => g,
            Err(e) => return AdapterExecOutcome::ConfirmedNoEffect(e),
        };
        let payload = match call
            .adapter_v2()
            .ok_or(ProtocolError::InvalidPolicy("missing adapter_v2"))
            .and_then(|a| WorkspaceRevisionCallPayload::decode_exact(a.adapter_body()))
        {
            Ok(p) => p,
            Err(err) => return AdapterExecOutcome::ConfirmedNoEffect(RuntimeError::Protocol(err)),
        };
        if let Some(replayed_outcome) = self.check_committed_replay(idempotency_key, &payload) {
            return replayed_outcome;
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
        let _lock = self.store.lock_exclusive()?;
        let adapter = call
            .adapter_v2()
            .ok_or_else(|| RuntimeError::Filesystem("missing adapter_v2".into()))?;
        let payload = WorkspaceRevisionCallPayload::decode_exact(adapter.adapter_body())?;
        let Some(entry) = self
            .store
            .read_ledger_entry(&payload.workspace_name, idempotency_key)?
        else {
            return Ok(AdapterReconcileOutcome::ConfirmedNoEffect);
        };
        if entry.op_bit != payload.op_bit
            || entry.session_id != payload.session_id
            || entry.review_id != payload.review_id
        {
            return Ok(AdapterReconcileOutcome::ProviderConflict);
        }
        self.reconcile_matching_entry(idempotency_key, &payload, entry)
    }
}

impl LocalWorkspaceRevisionAdapter {
    fn check_committed_replay(
        &self,
        idempotency_key: &[u8; 32],
        payload: &WorkspaceRevisionCallPayload,
    ) -> Option<AdapterExecOutcome> {
        let entry = self
            .store
            .read_ledger_entry(&payload.workspace_name, idempotency_key)
            .ok()??;
        if entry.op_bit != payload.op_bit
            || entry.session_id != payload.session_id
            || entry.review_id != payload.review_id
        {
            return Some(AdapterExecOutcome::ConfirmedNoEffect(
                RuntimeError::Conflict("idempotency key conflict in workspace revision ledger"),
            ));
        }
        if entry.op_bit == OP_BIT_WORKSPACE_APPLY {
            let committed = self
                .store
                .is_apply_key_committed(
                    &payload.workspace_name,
                    entry.resulting_revision,
                    idempotency_key,
                )
                .unwrap_or(false);
            if !committed {
                let _ = self
                    .store
                    .remove_ledger_entry(&payload.workspace_name, idempotency_key);
                return None;
            }
            let _ = self.heal_session_status(
                payload.session_id,
                LocalSessionLifecycle::Applied,
                Some(entry.resulting_revision),
            );
        } else {
            let _ = self.heal_session_status(
                payload.session_id,
                LocalSessionLifecycle::Discarded,
                None,
            );
        }
        Some(AdapterExecOutcome::Succeeded {
            output: entry.output_bytes,
            effect_digest: Some(entry.effect_digest),
        })
    }

    fn reconcile_matching_entry(
        &self,
        idempotency_key: &[u8; 32],
        payload: &WorkspaceRevisionCallPayload,
        entry: LedgerDecisionRecord,
    ) -> Result<AdapterReconcileOutcome, RuntimeError> {
        if entry.op_bit == OP_BIT_WORKSPACE_APPLY {
            if !self.store.is_apply_key_committed(
                &payload.workspace_name,
                entry.resulting_revision,
                idempotency_key,
            )? {
                self.store
                    .remove_ledger_entry(&payload.workspace_name, idempotency_key)?;
                self.store.clean_uncommitted_revision_artifacts(
                    &payload.workspace_name,
                    entry.resulting_revision,
                )?;
                return Ok(AdapterReconcileOutcome::ConfirmedNoEffect);
            }
            self.heal_session_status(
                payload.session_id,
                LocalSessionLifecycle::Applied,
                Some(entry.resulting_revision),
            )?;
        } else {
            self.heal_session_status(payload.session_id, LocalSessionLifecycle::Discarded, None)?;
        }
        Ok(AdapterReconcileOutcome::Succeeded {
            output: Some(entry.output_bytes),
            effect_digest: Some(entry.effect_digest),
        })
    }

    fn heal_session_status(
        &self,
        session_id: ObjectId,
        target: LocalSessionLifecycle,
        published_rev: Option<u64>,
    ) -> Result<(), RuntimeError> {
        let mut rec = self.store.read_session_record(session_id)?;
        if rec.status != target
            || (published_rev.is_some() && rec.published_revision != published_rev)
        {
            rec.status = target;
            if let Some(r) = published_rev {
                rec.published_revision = Some(r);
            }
            self.store.save_session_record(&rec)?;
        }
        Ok(())
    }

    fn verify_live_adapter_authority(
        &self,
        idempotency_key: &[u8; 32],
        rec: &StoredSessionRecord,
        require_worker_liveness: bool,
    ) -> Result<(), RuntimeError> {
        let worker_chain = DelegationChain::decode_exact(&rec.worker_chain_bytes)?;
        match &self.state_db_path {
            Some(db_path) => {
                if let Some(rev_chain) = verify_readonly_sqlite_session_decision(
                    db_path,
                    rec.bound_state_deployment.as_ref(),
                    idempotency_key,
                    &worker_chain,
                    require_worker_liveness,
                )? {
                    verify_disjoint_reviewer_chains(&worker_chain, &rev_chain, None)?;
                }
                Ok(())
            }
            None => {
                if rec.bound_state_deployment.is_some() {
                    return Err(RuntimeError::Conflict(
                        "session requires bound gateway SQLite state for live revocation check",
                    ));
                }
                Ok(())
            }
        }
    }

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
        if let Err(e) = self.verify_live_adapter_authority(idempotency_key, &rec, true) {
            return AdapterExecOutcome::ConfirmedNoEffect(e);
        }
        let next_rev = head.revision().saturating_add(1);
        self.stage_and_commit_apply(StagedApplyInput {
            idempotency_key,
            payload,
            prev_rev: head.revision(),
            next_rev,
            rec: &mut rec,
            cand_snap: &cand_snap,
            cand_raw: &cand_raw,
            profile,
        })
    }

    fn stage_and_commit_apply(&self, input: StagedApplyInput<'_>) -> AdapterExecOutcome {
        let new_eff = *compute_effect_digest(input.profile, input.cand_raw).as_bytes();
        let out_bytes = format!(
            "applied review={} workspace={} r{}->r{}\n",
            to_hex(input.payload.review_id.as_bytes()),
            input.payload.workspace_name.as_str(),
            input.prev_rev,
            input.next_rev
        )
        .into_bytes();
        if let Err(e) = self.stage_apply_artifacts(&input, new_eff, &out_bytes) {
            return AdapterExecOutcome::ConfirmedNoEffect(e);
        }
        if let Err(e) = self.commit_head_point(
            &input.payload.workspace_name,
            input.next_rev,
            input.cand_raw,
            input.idempotency_key,
        ) {
            return AdapterExecOutcome::Uncertain(e);
        }
        input.rec.status = LocalSessionLifecycle::Applied;
        input.rec.published_revision = Some(input.next_rev);
        let _ = self.store.save_session_record(input.rec);
        AdapterExecOutcome::Succeeded {
            output: out_bytes,
            effect_digest: Some(new_eff),
        }
    }

    fn stage_apply_artifacts(
        &self,
        input: &StagedApplyInput<'_>,
        new_eff: [u8; 64],
        out_bytes: &[u8],
    ) -> Result<(), RuntimeError> {
        let ws = &input.payload.workspace_name;
        self.store
            .clean_uncommitted_revision_artifacts(ws, input.next_rev)?;
        write_atomic_private(
            &self.store.revision_snapshot_path(ws, input.next_rev),
            input.cand_raw,
        )?;
        input
            .cand_snap
            .materialize_to(&self.store.revision_tree_path(ws, input.next_rev), false)?;
        self.store.write_ledger_entry(
            ws,
            input.idempotency_key,
            &LedgerDecisionRecord {
                op_bit: OP_BIT_WORKSPACE_APPLY,
                session_id: input.payload.session_id,
                review_id: input.payload.review_id,
                resulting_revision: input.next_rev,
                effect_digest: new_eff,
                output_bytes: out_bytes.to_vec(),
            },
        )
    }

    fn commit_head_point(
        &self,
        workspace: &CanonicalName,
        next_rev: u64,
        cand_raw: &[u8],
        idempotency_key: &[u8; 32],
    ) -> Result<(), RuntimeError> {
        let (_, mut committed) = self.store.load_committed_apply_keys(workspace)?;
        committed.push((next_rev, *idempotency_key));
        let sha: [u8; 64] = Sha512::digest(cand_raw).into();
        self.store
            .write_head_atomic(workspace, next_rev, &sha, &committed)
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
        if let Err(e) = self.verify_live_adapter_authority(idempotency_key, &rec, false) {
            return AdapterExecOutcome::ConfirmedNoEffect(e);
        }
        let observed = *head.effect_digest();
        let out_bytes = format!(
            "discarded review={} workspace={} head=r{}\n",
            to_hex(payload.review_id.as_bytes()),
            payload.workspace_name.as_str(),
            head.revision()
        )
        .into_bytes();
        if let Err(e) = self.store.write_ledger_entry(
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
        ) {
            return AdapterExecOutcome::Uncertain(e);
        }
        rec.status = LocalSessionLifecycle::Discarded;
        let _ = self.store.save_session_record(&rec);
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
}

struct StagedApplyInput<'a> {
    idempotency_key: &'a [u8; 32],
    payload: &'a WorkspaceRevisionCallPayload,
    prev_rev: u64,
    next_rev: u64,
    rec: &'a mut StoredSessionRecord,
    cand_snap: &'a super::snapshot::WorkspaceTreeSnapshot,
    cand_raw: &'a [u8],
    profile: ProfileId,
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
    let worker_chain = DelegationChain::decode_exact(&rec.worker_chain_bytes)?;
    let rev_chain = DelegationChain::decode_exact(params.reviewer_chain_bytes)?;
    verify_disjoint_reviewer_chains(&worker_chain, &rev_chain, Some(params.reviewer_key))?;
    if params.op_bit == OP_BIT_WORKSPACE_APPLY {
        let _ = capgate_crypto::verify_chain(&worker_chain, &epoch, params.now)?;
        let _ = capgate_crypto::verify_chain_time_window(&worker_chain, params.now)?;
        gw.store()
            .verify_chain_liveness_at(&epoch, &worker_chain, params.now)?;
    }
    let call = build_decision_tool_call(
        store,
        &rec,
        params.expected_review_id,
        params.op_bit,
        params.reviewer_key.suite(),
    )?;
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
        let _guard = store.lock_exclusive()?;
        updated = store.read_session_record(params.session_id)?;
        updated.decision_receipt_id = Some(res.auth_receipt_id);
        store.save_session_record(&updated)?;
    }
    Ok((updated.to_view(), res))
}

fn collect_chain_delegated_identities(
    chain: &DelegationChain,
    extra_key: Option<&EncodedKey>,
) -> (BTreeSet<[u8; 32]>, BTreeSet<Vec<u8>>) {
    let mut kids = BTreeSet::new();
    let mut comps = BTreeSet::new();
    for hop in chain.hops() {
        for ekid in expand_key_kids(&hop.body().child) {
            kids.insert(ekid);
        }
        for (comp, _) in owned_base_components(&hop.body().child) {
            comps.insert(comp);
        }
    }
    if let Some(k) = extra_key {
        for ekid in expand_key_kids(k) {
            kids.insert(ekid);
        }
        for (comp, _) in owned_base_components(k) {
            comps.insert(comp);
        }
    }
    (kids, comps)
}

fn verify_disjoint_reviewer_chains(
    worker_chain: &DelegationChain,
    reviewer_chain: &DelegationChain,
    reviewer_key: Option<&KeyPair>,
) -> Result<(), RuntimeError> {
    let (worker_kids, worker_comps) = collect_chain_delegated_identities(worker_chain, None);
    let rev_pub = reviewer_key.map(KeyPair::public_key);
    let (rev_kids, rev_comps) =
        collect_chain_delegated_identities(reviewer_chain, rev_pub.as_ref());
    if !worker_kids.is_disjoint(&rev_kids) {
        return Err(RuntimeError::Conflict(
            "self-approval forbidden: reviewer delegation lineage overlaps session worker delegation lineage",
        ));
    }
    if !worker_comps.is_disjoint(&rev_comps) {
        return Err(RuntimeError::Conflict(
            "self-approval forbidden: reviewer delegation lineage shares cryptographic component key with worker lineage",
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
