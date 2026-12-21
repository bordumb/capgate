//! Stage 2 raw-chain obligation derivation & full-transcript host verification (`Spec 0020 §3.2`).

use crate::{
    CryptoError, ValidatedEpoch, check_freshness, component_keys, dependencies_are_subset,
    digest_slot, expand_key_kids, key_id, policy_digest, validate_edge_for_profile,
    validate_key_for_profile, verify_domain,
};
use capgate_protocol::{
    ActionBody, ActionRequestFields, ActionRequestV2Fields, ActionSubmission, CanonicalDigest64,
    DecisionFrameV1, DomainId, EncodedKey, EnvelopeKind, EvaluateActionRequestV1,
    EvaluateActionRequestV2, MAX_HOP_EXCLUDES, MAX_HOPS, MAX_QUOTA_SLOTS, PROTOCOL_VERSION,
    ParsedSignedHop, PolicyRecord, ProtocolError, Reader, SCHEMA_VERSION_V2, SuiteId, TrustEntry,
    TrustRole, evaluate_envelope,
    stage2::{EvaluateRawChainV2, ObligationSpan, ObligationsV2, SignatureObligation},
    verify_decision_response,
};
use std::collections::BTreeSet;

/// Output returned after all Stage 2 obligations, nonces, lineages, and transcripts verify (`Spec 0020 §3.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStage2Output {
    request_kind: EnvelopeKind,
    request_env: Vec<u8>,
    decision_env: Vec<u8>,
    decision: DecisionFrameV1,
    obligations_verified: usize,
}

impl VerifiedStage2Output {
    pub const fn request_kind(&self) -> EnvelopeKind {
        self.request_kind
    }
    pub fn request_env(&self) -> &[u8] {
        &self.request_env
    }
    pub fn decision_env(&self) -> &[u8] {
        &self.decision_env
    }
    pub const fn decision(&self) -> &DecisionFrameV1 {
        &self.decision
    }
    pub const fn obligations_verified(&self) -> usize {
        self.obligations_verified
    }
}

struct PlannedObligation {
    obligation: SignatureObligation,
    signer_key: EncodedKey,
    sig_len: usize,
}

struct Stage2Plan {
    items: Vec<PlannedObligation>,
    inner_req_env: Vec<u8>,
    inner_dec_env: Vec<u8>,
}

/// Derive a canonical Stage 2 `ObligationsV2` (`CPGE kind = 5`) response envelope from a canonical
/// `EvaluateRawChainV2` (`CPGE kind = 4`) request envelope (`Spec 0020 §3.2`).
pub fn derive_stage2_obligations(raw_req_env: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let req = EvaluateRawChainV2::decode_envelope(raw_req_env)?;
    let plan = build_stage2_plan(&req, None)?;
    let obligations = plan.items.into_iter().map(|p| p.obligation).collect();
    let resp = ObligationsV2::new(
        *req.nonce(),
        plan.inner_req_env,
        plan.inner_dec_env,
        obligations,
    )?;
    Ok(resp.encode_envelope()?)
}

/// Verify a Stage 2 `ObligationsV2` (`CPGE kind = 5`) response against its originating
/// `EvaluateRawChainV2` (`CPGE kind = 4`) request and trusted `ValidatedEpoch`, passing full
/// transcripts `T(suite, domain, body)` over the immutable `Submission` slices into `verify_domain`
/// (`Spec 0020 §3.2`).
pub fn verify_stage2_obligations(
    raw_req_env: &[u8],
    raw_resp_env: &[u8],
    epoch: &ValidatedEpoch,
) -> Result<VerifiedStage2Output, CryptoError> {
    let req = EvaluateRawChainV2::decode_envelope(raw_req_env)?;
    let resp = ObligationsV2::decode_envelope(raw_resp_env)?;
    if resp.nonce() != req.nonce() {
        return Err(CryptoError::BindingMismatch("Stage 2 nonce mismatch"));
    }
    let plan = build_stage2_plan(&req, Some(epoch))?;
    if resp.obligations().len() != plan.items.len() {
        return Err(CryptoError::BindingMismatch(
            "Stage 2 obligation count mismatch",
        ));
    }
    let sub_bytes = req.submission_bytes();
    for (got, expected) in resp.obligations().iter().zip(plan.items.iter()) {
        verify_single_obligation(sub_bytes, got, expected)?;
    }
    if resp.request_env() != plan.inner_req_env.as_slice() {
        return Err(CryptoError::BindingMismatch(
            "Stage 2 normalized inner request mismatch",
        ));
    }
    if resp.decision_env() != plan.inner_dec_env.as_slice() {
        return Err(CryptoError::BindingMismatch(
            "Stage 2 provisional decision mismatch",
        ));
    }
    let decision = verify_decision_response(resp.request_env(), resp.decision_env())?;
    Ok(VerifiedStage2Output {
        request_kind: resp.request_kind(),
        request_env: plan.inner_req_env,
        decision_env: plan.inner_dec_env,
        decision,
        obligations_verified: plan.items.len(),
    })
}

fn verify_single_obligation(
    sub_bytes: &[u8],
    got: &SignatureObligation,
    expected: &PlannedObligation,
) -> Result<(), CryptoError> {
    if got != &expected.obligation {
        return Err(CryptoError::BindingMismatch(
            "Stage 2 obligation metadata, span, or digest mismatch",
        ));
    }
    let body_start = got.body_offset() as usize;
    let body_end = body_start
        .checked_add(got.body_length() as usize)
        .ok_or(ProtocolError::LengthOverflow)?;
    let sig_start = got.signature_offset() as usize;
    let sig_end = sig_start
        .checked_add(expected.sig_len)
        .ok_or(ProtocolError::LengthOverflow)?;
    if body_end != sig_start || sig_end > sub_bytes.len() {
        return Err(CryptoError::BindingMismatch(
            "Stage 2 obligation slice out of bounds",
        ));
    }
    let body_slice = &sub_bytes[body_start..body_end];
    let sig_slice = &sub_bytes[sig_start..sig_end];
    let recomputed = digest_slot(expected.signer_key.suite, got.domain(), body_slice);
    if recomputed != got.digest() {
        return Err(CryptoError::BindingMismatch(
            "Stage 2 obligation digest D(suite, domain, body) mismatch",
        ));
    }
    // Always verify over the full transcript T(suite, domain, body) — never a prehashed digest.
    verify_domain(&expected.signer_key, got.domain(), body_slice, sig_slice)
}

fn build_stage2_plan(
    req: &EvaluateRawChainV2,
    epoch_opt: Option<&ValidatedEpoch>,
) -> Result<Stage2Plan, CryptoError> {
    let policy = req.policy();
    let root_entry = resolve_stage2_anchor(req, epoch_opt)?;
    validate_key_for_profile(req.anchor(), policy.profile)?;

    let mut r = Reader::new(req.submission_bytes());
    let chain_len = r.read_u32()? as usize;
    let chain_end = 4usize
        .checked_add(chain_len)
        .ok_or(ProtocolError::LengthOverflow)?;
    if r.read_u16()? != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(0).into());
    }
    let hop_count = r.read_u8()? as usize;
    let hops = req.submission().chain().hops();
    if hop_count != hops.len() {
        return Err(CryptoError::InvalidDelegation("Stage 2 hop count mismatch"));
    }

    let (mut items, leaf_key, leaf_kid) =
        extract_hop_obligations(req, &mut r, hops, epoch_opt, root_entry)?;
    if r.position() != chain_end {
        return Err(CryptoError::BindingMismatch(
            "Stage 2 chain span end mismatch",
        ));
    }
    let (leaf_ob, action_digest) = extract_leaf_obligation(req, r, &leaf_key, leaf_kid, policy)?;
    items.push(leaf_ob);

    let chain_digest = digest_slot(
        leaf_key.suite,
        DomainId::ChainDigest,
        req.submission().chain().raw(),
    );
    let inner_req_env =
        build_stage2_inner_eval_request(req, leaf_key.suite, action_digest, chain_digest)?;
    let inner_dec_env = evaluate_envelope(&inner_req_env)?;
    Ok(Stage2Plan {
        items,
        inner_req_env,
        inner_dec_env,
    })
}

fn resolve_stage2_anchor<'a>(
    req: &EvaluateRawChainV2,
    epoch_opt: Option<&'a ValidatedEpoch>,
) -> Result<Option<&'a TrustEntry>, CryptoError> {
    let Some(epoch) = epoch_opt else {
        return Ok(None);
    };
    if req.policy_bytes() != epoch.policy_bytes() {
        return Err(CryptoError::PolicyMismatch(
            "Stage 2 request policy bytes disagree with trusted epoch",
        ));
    }
    let anchor_kid = key_id(req.anchor());
    let entry = epoch.lookup_key(&anchor_kid, TrustRole::Root, req.now())?;
    if &entry.key != req.anchor() {
        return Err(CryptoError::UntrustedKey);
    }
    Ok(Some(entry))
}

struct HopLineageState {
    prev_issuer: EncodedKey,
    prev_kid: [u8; 32],
    prev_digest: [u8; 64],
    seen_kids: BTreeSet<[u8; 32]>,
    seen_rev_ids: BTreeSet<capgate_protocol::ObjectId>,
    seen_components: BTreeSet<Vec<u8>>,
}

struct HopExtractCtx<'a> {
    policy: &'a PolicyRecord,
    sub_bytes: &'a [u8],
    hops: &'a [ParsedSignedHop],
    epoch_opt: Option<&'a ValidatedEpoch>,
    root_entry: Option<&'a TrustEntry>,
}

fn extract_hop_obligations(
    req: &EvaluateRawChainV2,
    r: &mut Reader<'_>,
    hops: &[ParsedSignedHop],
    epoch_opt: Option<&ValidatedEpoch>,
    root_entry: Option<&TrustEntry>,
) -> Result<(Vec<PlannedObligation>, EncodedKey, [u8; 32]), CryptoError> {
    let mut st = init_hop_lineage_state(req.anchor(), epoch_opt);
    let mut items = Vec::with_capacity(hops.len() + 1);
    let ctx = HopExtractCtx {
        policy: req.policy(),
        sub_bytes: req.submission_bytes(),
        hops,
        epoch_opt,
        root_entry,
    };
    for (i, hop_rec) in hops.iter().enumerate() {
        let planned = extract_single_hop_obligation(&ctx, r, i, hop_rec, &mut st)?;
        items.push(planned);
    }
    Ok((items, st.prev_issuer, st.prev_kid))
}

fn init_hop_lineage_state(
    anchor: &EncodedKey,
    epoch_opt: Option<&ValidatedEpoch>,
) -> HopLineageState {
    let anchor_kid = key_id(anchor);
    let mut seen_kids: BTreeSet<[u8; 32]> = expand_key_kids(anchor).into_iter().collect();
    seen_kids.insert(anchor_kid);
    let seen_components: BTreeSet<Vec<u8>> = match epoch_opt {
        Some(ep) => ep
            .entries()
            .iter()
            .flat_map(|e| component_keys(&e.key))
            .collect(),
        None => component_keys(anchor).into_iter().collect(),
    };
    HopLineageState {
        prev_issuer: anchor.clone(),
        prev_kid: anchor_kid,
        prev_digest: [0u8; 64],
        seen_kids,
        seen_rev_ids: BTreeSet::new(),
        seen_components,
    }
}

fn extract_single_hop_obligation(
    ctx: &HopExtractCtx<'_>,
    r: &mut Reader<'_>,
    i: usize,
    hop_rec: &ParsedSignedHop,
    st: &mut HopLineageState,
) -> Result<PlannedObligation, CryptoError> {
    let hop_start = r.position();
    let body_len = r.read_u32()? as usize;
    let body_offset = r.position() as u32;
    let body_slice = r.read_exact(body_len)?;
    let sig_offset = r.position() as u32;
    let sig_bytes = r.read_signature_for_suite(st.prev_issuer.suite)?;
    let hop_end = r.position();

    validate_stage2_hop(
        ctx.policy,
        ctx.hops,
        i,
        hop_rec,
        st,
        ctx.epoch_opt,
        ctx.root_entry,
    )?;
    if hop_rec.body_bytes() != body_slice || hop_rec.signature() != sig_bytes.as_slice() {
        return Err(CryptoError::BindingMismatch("Stage 2 hop slice mismatch"));
    }
    let domain = if i == 0 {
        DomainId::RootGrant
    } else {
        DomainId::DelegationHop
    };
    let digest = digest_slot(st.prev_issuer.suite, domain, body_slice);
    let obligation = SignatureObligation::new(
        i as u8,
        domain,
        st.prev_issuer.suite,
        st.prev_kid,
        ObligationSpan {
            body_offset,
            body_length: body_len as u32,
            signature_offset: sig_offset,
        },
        digest,
    )?;
    let planned = PlannedObligation {
        obligation,
        signer_key: st.prev_issuer.clone(),
        sig_len: sig_bytes.len(),
    };
    st.prev_digest = digest_slot(
        st.prev_issuer.suite,
        DomainId::HopDigest,
        &ctx.sub_bytes[hop_start..hop_end],
    )
    .into_bytes();
    st.prev_issuer = hop_rec.body().child.clone();
    st.prev_kid = key_id(&st.prev_issuer);
    Ok(planned)
}

fn validate_stage2_hop(
    policy: &PolicyRecord,
    hops: &[ParsedSignedHop],
    i: usize,
    hop_rec: &ParsedSignedHop,
    st: &mut HopLineageState,
    epoch_opt: Option<&ValidatedEpoch>,
    root_entry: Option<&TrustEntry>,
) -> Result<(), CryptoError> {
    let h = hop_rec.body();
    if hop_rec.is_v2() && policy.schema < SCHEMA_VERSION_V2 {
        return Err(CryptoError::PolicyMismatch(
            "v2/v3 delegation hop requires policy schema >= 2",
        ));
    }
    if i > 0 && !dependencies_are_subset(hops[i - 1].dependencies(), hop_rec.dependencies()) {
        return Err(CryptoError::InvalidDelegation(
            "child hop cannot drop parent cross-branch revocation dependency",
        ));
    }
    if let Some(ep) = epoch_opt
        && hop_rec
            .dependencies()
            .iter()
            .any(|d| !ep.is_root_kid(d.root_kid()))
    {
        return Err(CryptoError::UntrustedKey);
    }
    if h.index as usize != i || h.chain_id != hops[0].body().chain_id {
        return Err(CryptoError::InvalidDelegation(
            "hop index or chain_id mismatch",
        ));
    }
    if h.deployment != policy.deployment || !st.seen_rev_ids.insert(h.revocation_id) {
        return Err(CryptoError::InvalidDelegation(
            "hop deployment mismatch or duplicate revocation_id",
        ));
    }
    if h.parent_kid != st.prev_kid || h.parent_suite != st.prev_issuer.suite {
        return Err(CryptoError::InvalidDelegation("parent key/suite mismatch"));
    }
    validate_key_for_profile(&h.child, policy.profile)?;
    validate_edge_for_profile(policy.profile, &st.prev_issuer, &h.child)?;
    if (h.child.suite == SuiteId::ThresholdV1 && !h.can_delegate)
        || (i > 0 && !hops[i - 1].body().can_delegate)
        || h.previous != st.prev_digest
    {
        return Err(CryptoError::InvalidDelegation(
            "delegation authority or previous digest mismatch",
        ));
    }
    validate_stage2_hop_windows_and_keys(policy, h, st, epoch_opt, root_entry)
}

fn validate_stage2_hop_windows_and_keys(
    policy: &PolicyRecord,
    h: &capgate_protocol::HopBody,
    st: &mut HopLineageState,
    epoch_opt: Option<&ValidatedEpoch>,
    root_entry: Option<&TrustEntry>,
) -> Result<(), CryptoError> {
    if let Some(root) = root_entry
        && (h.not_before < root.valid_from || h.exp > root.valid_until)
    {
        return Err(CryptoError::InvalidDelegation(
            "grant exceeds root validity interval",
        ));
    }
    if h.exp.saturating_sub(h.not_before) > policy.ttl_limit {
        return Err(CryptoError::InvalidDelegation(
            "grant exceeds policy ttl_limit",
        ));
    }
    for ekid in expand_key_kids(&h.child) {
        if let Some(ep) = epoch_opt
            && ep.is_trusted_kid(&ekid)
        {
            return Err(CryptoError::InvalidDelegation(
                "cannot delegate to a root or receipt key",
            ));
        }
        if !st.seen_kids.insert(ekid) {
            return Err(CryptoError::InvalidDelegation(
                "repeated key in delegation chain",
            ));
        }
    }
    for comp in component_keys(&h.child) {
        if !st.seen_components.insert(comp) {
            return Err(CryptoError::InvalidDelegation(
                "component public key reused in delegation chain (RFC 10073 §9.3)",
            ));
        }
    }
    Ok(())
}

fn extract_leaf_obligation(
    req: &EvaluateRawChainV2,
    mut r: Reader<'_>,
    leaf_key: &EncodedKey,
    leaf_kid: [u8; 32],
    policy: &PolicyRecord,
) -> Result<(PlannedObligation, CanonicalDigest64), CryptoError> {
    if !leaf_key.suite.is_base_suite() {
        return Err(CryptoError::KeyRoleMismatch);
    }
    let act_len = r.read_u32()? as usize;
    let body_offset = r.position() as u32;
    let body_slice = r.read_exact(act_len)?;
    let sig_offset = r.position() as u32;
    let sig_bytes = r.read_signature_for_suite(leaf_key.suite)?;
    r.finish()?;
    if req.submission().action_bytes() != body_slice
        || req.submission().signature() != sig_bytes.as_slice()
    {
        return Err(CryptoError::BindingMismatch(
            "Stage 2 ActionPoP slice mismatch",
        ));
    }
    validate_stage2_action_bindings(req.submission(), leaf_key.suite, leaf_kid, policy)?;
    check_freshness(
        req.now(),
        req.submission().action().issued_at(),
        policy.skew,
    )?;

    let action_digest = digest_slot(leaf_key.suite, DomainId::ActionPoP, body_slice);
    let obligation = SignatureObligation::new(
        u8::MAX,
        DomainId::ActionPoP,
        leaf_key.suite,
        leaf_kid,
        ObligationSpan {
            body_offset,
            body_length: act_len as u32,
            signature_offset: sig_offset,
        },
        action_digest,
    )?;
    Ok((
        PlannedObligation {
            obligation,
            signer_key: leaf_key.clone(),
            sig_len: sig_bytes.len(),
        },
        action_digest,
    ))
}

fn validate_stage2_action_bindings(
    sub: &ActionSubmission,
    leaf_suite: SuiteId,
    leaf_kid: [u8; 32],
    policy: &PolicyRecord,
) -> Result<(), CryptoError> {
    let a: &ActionBody = sub.action();
    let expected_pol_digest = policy_digest(policy);
    let expected_chain_digest = digest_slot(leaf_suite, DomainId::ChainDigest, sub.chain().raw());
    if a.deployment() != &policy.deployment {
        return Err(CryptoError::BindingMismatch("action deployment mismatch"));
    }
    if a.policy_digest() != expected_pol_digest.as_bytes() {
        return Err(CryptoError::PolicyMismatch("action policy_digest mismatch"));
    }
    if a.call().schema() != policy.schema {
        return Err(CryptoError::PolicyMismatch("action call schema mismatch"));
    }
    if let Some(adapter) = a.call().adapter_v2() {
        let expected_args = digest_slot(leaf_suite, DomainId::CallArgs, adapter.adapter_body());
        if adapter.args_digest() != expected_args.as_bytes() {
            return Err(CryptoError::BindingMismatch(
                "adapter call args_digest mismatch",
            ));
        }
        if let Some(pre) = adapter.expected_pre_state()
            && CanonicalDigest64::from_slot(policy.profile.commitment_suite().hash_alg(), *pre)
                .is_none()
        {
            return Err(CryptoError::Protocol(ProtocolError::InvalidPadding));
        }
    }
    if a.chain_id() != sub.chain().hops()[0].body().chain_id
        || a.chain_digest() != expected_chain_digest
        || a.leaf_kid() != &leaf_kid
    {
        return Err(CryptoError::BindingMismatch(
            "action chain_id, chain_digest, or leaf_kid mismatch",
        ));
    }
    Ok(())
}

fn build_stage2_inner_eval_request(
    req: &EvaluateRawChainV2,
    leaf_suite: SuiteId,
    action_digest: CanonicalDigest64,
    chain_digest: CanonicalDigest64,
) -> Result<Vec<u8>, CryptoError> {
    if !req.requires_v2_eval() {
        return build_stage2_v1_eval_request(req, leaf_suite, action_digest, chain_digest);
    }
    build_stage2_v2_eval_request(req, leaf_suite, action_digest, chain_digest)
}

fn build_stage2_v1_eval_request(
    req: &EvaluateRawChainV2,
    leaf_suite: SuiteId,
    action_digest: CanonicalDigest64,
    chain_digest: CanonicalDigest64,
) -> Result<Vec<u8>, CryptoError> {
    let hops = req.submission().chain().hops();
    let call = req.submission().action().call();
    let mut hop_caps = [0u64; MAX_HOPS];
    let mut hop_not_before = [0u64; MAX_HOPS];
    let mut hop_exp_s = [0u64; MAX_HOPS];
    let mut hop_scopes = core::array::from_fn(|_| None);
    for (i, hop_rec) in hops.iter().enumerate() {
        let h = hop_rec.body();
        hop_caps[i] = h.mask;
        hop_not_before[i] = h.not_before;
        hop_exp_s[i] = h.exp;
        hop_scopes[i] = Some(h.scope);
    }
    let v1 = EvaluateActionRequestV1::new(ActionRequestFields {
        hop_count: hops.len() as u8,
        hash_alg: leaf_suite.hash_alg(),
        now_unix_s: req.now(),
        state_seq: req.leaf_seq(),
        state_revoked: req.revoked(),
        action_seq: req.submission().action().seq(),
        requested_caps: call.requested_caps(),
        req_resource: *call.resource(),
        hop_caps,
        hop_not_before,
        hop_exp_s,
        hop_scopes,
        action_digest,
        chain_digest,
    })?;
    Ok(v1.encode_envelope())
}

fn build_stage2_v2_eval_request(
    req: &EvaluateRawChainV2,
    leaf_suite: SuiteId,
    action_digest: CanonicalDigest64,
    chain_digest: CanonicalDigest64,
) -> Result<Vec<u8>, CryptoError> {
    let hops = req.submission().chain().hops();
    let call = req.submission().action().call();
    let mut fields = ActionRequestV2Fields {
        hop_count: hops.len() as u8,
        hash_alg: leaf_suite.hash_alg(),
        req_namespace_id: call.namespace_id(),
        state_revoked: req.revoked(),
        now_unix_s: req.now(),
        state_seq: req.leaf_seq(),
        action_seq: req.submission().action().seq(),
        requested_caps: call.requested_caps(),
        req_cost: *req.req_cost(),
        req_resource: *call.resource(),
        hop_namespaces: [0; MAX_HOPS],
        hop_caps: [0; MAX_HOPS],
        hop_not_before: [0; MAX_HOPS],
        hop_exp_s: [0; MAX_HOPS],
        hop_includes: core::array::from_fn(|_| None),
        hop_exclude_counts: [0; MAX_HOPS],
        hop_excludes: [[None; MAX_HOP_EXCLUDES]; MAX_HOPS],
        hop_quota_active: [[false; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_per_call: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_total: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        action_digest,
        chain_digest,
    };
    populate_stage2_v2_hops(&mut fields, hops, req.hop_quota_used());
    Ok(EvaluateActionRequestV2::new(fields)?.encode_envelope())
}

fn populate_stage2_v2_hops(
    fields: &mut ActionRequestV2Fields,
    hops: &[ParsedSignedHop],
    hop_quota_used: &[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
) {
    for (i, hop_rec) in hops.iter().enumerate() {
        let h = hop_rec.body();
        fields.hop_namespaces[i] = hop_rec.namespace_id();
        fields.hop_caps[i] = h.mask;
        fields.hop_not_before[i] = h.not_before;
        fields.hop_exp_s[i] = h.exp;
        fields.hop_includes[i] = Some(h.scope);
        let exs = hop_rec.excludes();
        fields.hop_exclude_counts[i] = exs.len() as u8;
        for (j, ex) in exs.iter().enumerate() {
            fields.hop_excludes[i][j] = Some(*ex);
        }
        for q in hop_rec.quotas() {
            let s = q.slot_id() as usize;
            fields.hop_quota_active[i][s] = true;
            fields.hop_quota_per_call[i][s] = q.max_per_call();
            fields.hop_quota_total[i][s] = q.max_total();
            fields.hop_quota_used[i][s] = hop_quota_used[i][s];
        }
    }
}
