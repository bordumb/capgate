//! Server-pinned resource-ownership routing policy (`OwnershipRoutingPolicy`), authenticated
//! requester escalation submissions, and redacted notification outbox events (`EE Spec 0004 §3.1`).

use crate::vault::SecretlessVault;
use crate::webauthn::parse_json_no_duplicate_keys;
use capgate_crypto::{KeyPair, decode_canonical_threshold_key, key_id, verify_broker_record};
use capgate_protocol::{
    CanonicalName, DelegationChain, Deployment, EncodedKey, MAX_QUOTA_SLOTS, MatchMode, ObjectId,
    QuotaLimit, Reader, ResourceScope, ScopeKind, SuiteId, Writer, carve_out_rule_contains,
    parse_lower_hex, to_hex,
};
use capgate_runtime::RuntimeError;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

const ROUTED_SUBMIT_POP_ROLE: &[u8] = b"capgate/ee/approval-submit/v1";
const MAX_UNTRUSTED_NOTE_BYTES: usize = 512;
const POLICY_ROOT_KEYS: &[&str] = &["audience", "workspace", "rate_limits", "rules"];
const RATE_LIMIT_KEYS: &[&str] = &[
    "max_pending_per_principal",
    "window_s",
    "max_requests_per_window",
];
const RULE_KEYS: &[&str] = &[
    "rule_id",
    "namespace_id",
    "scope",
    "excludes",
    "allowed_ops_mask",
    "issuing_parent_chain_hex",
    "require_webauthn_step_up",
    "max_duration_s",
    "max_quota",
];
const QUOTA_ITEM_KEYS: &[&str] = &["slot", "max_per_call", "max_total"];

/// PostgreSQL sliding-window and per-principal pending escalation bounds (`EE Spec 0004 §3.1.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalRateLimits {
    max_pending_per_principal: usize,
    window_s: u64,
    max_requests_per_window: usize,
}

impl ApprovalRateLimits {
    pub fn new(
        max_pending_per_principal: usize,
        window_s: u64,
        max_requests_per_window: usize,
    ) -> Result<Self, RuntimeError> {
        if max_pending_per_principal == 0 || window_s == 0 || max_requests_per_window == 0 {
            return Err(RuntimeError::Conflict(
                "ApprovalRateLimits requires positive pending, window_s, and max_requests_per_window bounds",
            ));
        }
        Ok(Self {
            max_pending_per_principal,
            window_s,
            max_requests_per_window,
        })
    }

    pub const fn max_pending_per_principal(self) -> usize {
        self.max_pending_per_principal
    }
    pub const fn window_s(self) -> u64 {
        self.window_s
    }
    pub const fn max_requests_per_window(self) -> usize {
        self.max_requests_per_window
    }
}

/// Single server-pinned ownership rule mapping `(namespace_id, scope \ excludes, allowed_ops_mask)`
/// to an authoritative `ThresholdV1` issuing parent branch (`EE Spec 0004 §3.1.1`).
#[derive(Debug, Clone)]
pub struct OwnershipRoutingRule {
    rule_id: CanonicalName,
    namespace_id: u16,
    scope: ResourceScope,
    excludes: Vec<ResourceScope>,
    allowed_ops_mask: u64,
    issuing_parent_chain_bytes: Vec<u8>,
    required_threshold_key: EncodedKey,
    require_webauthn_step_up: bool,
    max_duration_s: u64,
    max_quota: [Option<(u64, u64)>; MAX_QUOTA_SLOTS],
}

/// Parameters for constructing a validated [`OwnershipRoutingRule`].
pub struct OwnershipRuleSpec {
    pub rule_id: CanonicalName,
    pub namespace_id: u16,
    pub scope: ResourceScope,
    pub excludes: Vec<ResourceScope>,
    pub allowed_ops_mask: u64,
    pub issuing_parent_chain_bytes: Vec<u8>,
    pub require_webauthn_step_up: bool,
    pub max_duration_s: u64,
    pub max_quota: [Option<(u64, u64)>; MAX_QUOTA_SLOTS],
}

impl OwnershipRoutingRule {
    pub fn new(spec: OwnershipRuleSpec) -> Result<Self, RuntimeError> {
        if spec.allowed_ops_mask == 0 || spec.max_duration_s == 0 {
            return Err(RuntimeError::Conflict(
                "OwnershipRoutingRule requires non-zero allowed_ops_mask and max_duration_s > 0",
            ));
        }
        for slot in spec.max_quota.into_iter().flatten() {
            if slot.0 == 0 || slot.1 == 0 || slot.0 > slot.1 {
                return Err(RuntimeError::Conflict(
                    "OwnershipRoutingRule quota ceiling requires 0 < max_per_call <= max_total",
                ));
            }
        }
        let parent_chain = DelegationChain::decode_exact(&spec.issuing_parent_chain_bytes)?;
        let last = parent_chain
            .hops()
            .last()
            .ok_or(RuntimeError::Conflict("empty issuing_parent_chain"))?;
        let leaf = last.body();
        if !leaf.can_delegate || leaf.child.suite != SuiteId::ThresholdV1 {
            return Err(RuntimeError::Conflict(
                "issuing_parent_chain leaf must be a delegating ThresholdV1 quorum key",
            ));
        }
        let _ = decode_canonical_threshold_key(&leaf.child)?;
        if last.namespace_id() != spec.namespace_id || (spec.allowed_ops_mask & !leaf.mask) != 0 {
            return Err(RuntimeError::Conflict(
                "OwnershipRoutingRule namespace_id or allowed_ops_mask exceeds issuing_parent_chain",
            ));
        }
        if !carve_out_rule_contains(&leaf.scope, last.excludes(), &spec.scope, &spec.excludes) {
            return Err(RuntimeError::Conflict(
                "OwnershipRoutingRule scope/excludes exceed issuing_parent_chain leaf scope",
            ));
        }
        let required_threshold_key = leaf.child.clone();
        Ok(Self {
            rule_id: spec.rule_id,
            namespace_id: spec.namespace_id,
            scope: spec.scope,
            excludes: spec.excludes,
            allowed_ops_mask: spec.allowed_ops_mask,
            issuing_parent_chain_bytes: spec.issuing_parent_chain_bytes,
            required_threshold_key,
            require_webauthn_step_up: spec.require_webauthn_step_up,
            max_duration_s: spec.max_duration_s,
            max_quota: spec.max_quota,
        })
    }

    pub fn rule_id(&self) -> &CanonicalName {
        &self.rule_id
    }
    pub fn namespace_id(&self) -> u16 {
        self.namespace_id
    }
    pub fn scope(&self) -> &ResourceScope {
        &self.scope
    }
    pub fn excludes(&self) -> &[ResourceScope] {
        &self.excludes
    }
    pub fn allowed_ops_mask(&self) -> u64 {
        self.allowed_ops_mask
    }
    pub fn issuing_parent_chain_bytes(&self) -> &[u8] {
        &self.issuing_parent_chain_bytes
    }
    pub fn required_threshold_key(&self) -> &EncodedKey {
        &self.required_threshold_key
    }
    pub fn require_webauthn_step_up(&self) -> bool {
        self.require_webauthn_step_up
    }
    pub fn max_duration_s(&self) -> u64 {
        self.max_duration_s
    }
    pub fn max_quota(&self) -> &[Option<(u64, u64)>; MAX_QUOTA_SLOTS] {
        &self.max_quota
    }

    pub fn quotas_within_ceiling(&self, requested: &[QuotaLimit]) -> bool {
        for (slot, ceil_opt) in self.max_quota.iter().enumerate() {
            let found = requested.iter().find(|q| q.slot_id() as usize == slot);
            match (ceil_opt, found) {
                (Some((max_pc, max_tot)), Some(q)) => {
                    if q.max_per_call() > *max_pc || q.max_total() > *max_tot {
                        return false;
                    }
                }
                (Some(_), None) => return false,
                (None, _) => {}
            }
        }
        true
    }
}

/// Server-pinned ownership routing table for an enterprise deployment (`EE Spec 0004 §3.1.1`).
#[derive(Debug, Clone)]
pub struct OwnershipRoutingPolicy {
    deployment: Deployment,
    rate_limits: ApprovalRateLimits,
    rules: Vec<OwnershipRoutingRule>,
}

impl OwnershipRoutingPolicy {
    pub fn new(
        deployment: Deployment,
        rate_limits: ApprovalRateLimits,
        rules: Vec<OwnershipRoutingRule>,
    ) -> Result<Self, RuntimeError> {
        if rules.is_empty() {
            return Err(RuntimeError::Conflict(
                "OwnershipRoutingPolicy requires at least one rule",
            ));
        }
        let mut seen = BTreeSet::new();
        for r in &rules {
            let chain = DelegationChain::decode_exact(&r.issuing_parent_chain_bytes)?;
            if chain.hops()[0].body().deployment != deployment {
                return Err(RuntimeError::Conflict(
                    "OwnershipRoutingRule issuing_parent_chain deployment mismatch",
                ));
            }
            if !seen.insert(r.rule_id.clone()) {
                return Err(RuntimeError::Conflict(
                    "duplicate rule_id in OwnershipRoutingPolicy",
                ));
            }
        }
        Ok(Self {
            deployment,
            rate_limits,
            rules,
        })
    }

    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }
    pub fn rate_limits(&self) -> ApprovalRateLimits {
        self.rate_limits
    }
    pub fn rules(&self) -> &[OwnershipRoutingRule] {
        &self.rules
    }

    /// Resolve the single narrowest matching rule covering `(namespace_id, target_scope, op_mask)`.
    /// Rejects unmapped targets (`0` matches) and ambiguous specificity ties (`>= 2` rules at top
    /// `(is_exact, path_len)`) fail-closed (`EE Spec 0004 §3.1.1`).
    pub fn resolve_narrowest_rule(
        &self,
        namespace_id: u16,
        target_scope: &ResourceScope,
        op_mask: u64,
    ) -> Result<&OwnershipRoutingRule, RuntimeError> {
        if op_mask == 0 {
            return Err(RuntimeError::Conflict("requested op_mask must be non-zero"));
        }
        let mut best: Option<(&OwnershipRoutingRule, (bool, usize))> = None;
        let mut tied = false;
        for rule in &self.rules {
            if rule.namespace_id != namespace_id
                || (op_mask & !rule.allowed_ops_mask) != 0
                || !carve_out_rule_contains(&rule.scope, &rule.excludes, target_scope, &[])
            {
                continue;
            }
            let rank = (
                rule.scope.match_mode() == MatchMode::Exact,
                rule.scope.path_str().len(),
            );
            match best {
                None => best = Some((rule, rank)),
                Some((_, best_rank)) if rank > best_rank => {
                    best = Some((rule, rank));
                    tied = false;
                }
                Some((_, best_rank)) if rank == best_rank => {
                    tied = true;
                }
                Some(_) => {}
            }
        }
        let (winner, _) = best.ok_or(RuntimeError::Conflict(
            "no OwnershipRoutingPolicy rule covers requested target resource and operations",
        ))?;
        if tied {
            return Err(RuntimeError::Conflict(
                "ambiguous OwnershipRoutingPolicy rule tie for requested target",
            ));
        }
        Ok(winner)
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, RuntimeError> {
        let rules_json: Vec<Value> = self.rules.iter().map(encode_rule_json).collect();
        let doc = json!({
            "audience": self.deployment.audience.as_str(),
            "workspace": to_hex(self.deployment.workspace.as_bytes()),
            "rate_limits": {
                "max_pending_per_principal": self.rate_limits.max_pending_per_principal,
                "window_s": self.rate_limits.window_s,
                "max_requests_per_window": self.rate_limits.max_requests_per_window,
            },
            "rules": rules_json,
        });
        serde_json::to_vec_pretty(&doc)
            .map_err(|_| RuntimeError::Conflict("failed to serialize OwnershipRoutingPolicy"))
    }

    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, RuntimeError> {
        let doc = parse_json_no_duplicate_keys(raw)
            .map_err(|_| RuntimeError::Conflict("invalid JSON in OwnershipRoutingPolicy"))?;
        let _ = require_allowed_keys(&doc, POLICY_ROOT_KEYS)?;
        let audience = CanonicalName::parse(req_str(&doc, "audience")?)?;
        let ws_raw = parse_lower_hex(req_str(&doc, "workspace")?)?;
        let ws_arr: [u8; 16] = ws_raw
            .try_into()
            .map_err(|_| RuntimeError::Conflict("workspace must be 32 lowercase hex chars"))?;
        let deployment = Deployment {
            audience,
            workspace: ObjectId::from_bytes(ws_arr)?,
        };
        let rl_val = doc
            .get("rate_limits")
            .ok_or(RuntimeError::Conflict("missing rate_limits"))?;
        let _ = require_allowed_keys(rl_val, RATE_LIMIT_KEYS)?;
        let rate_limits = ApprovalRateLimits::new(
            usize::try_from(req_u64(rl_val, "max_pending_per_principal")?)
                .map_err(|_| RuntimeError::Conflict("pending limit overflow"))?,
            req_u64(rl_val, "window_s")?,
            usize::try_from(req_u64(rl_val, "max_requests_per_window")?)
                .map_err(|_| RuntimeError::Conflict("window limit overflow"))?,
        )?;
        let arr = doc
            .get("rules")
            .and_then(Value::as_array)
            .ok_or(RuntimeError::Conflict("missing rules array"))?;
        let mut rules = Vec::with_capacity(arr.len());
        for item in arr {
            rules.push(parse_rule_json(item)?);
        }
        Self::new(deployment, rate_limits, rules)
    }
}

fn encode_rule_json(r: &OwnershipRoutingRule) -> Value {
    let mut quotas = Vec::new();
    for (slot, opt) in r.max_quota.iter().enumerate() {
        if let Some((pc, tot)) = opt {
            quotas.push(json!({ "slot": slot, "max_per_call": pc, "max_total": tot }));
        }
    }
    let excludes: Vec<String> = r.excludes.iter().map(format_prefixed_scope).collect();
    json!({
        "rule_id": r.rule_id.as_str(),
        "namespace_id": r.namespace_id,
        "scope": format_prefixed_scope(&r.scope),
        "excludes": excludes,
        "allowed_ops_mask": r.allowed_ops_mask,
        "issuing_parent_chain_hex": to_hex(&r.issuing_parent_chain_bytes),
        "require_webauthn_step_up": r.require_webauthn_step_up,
        "max_duration_s": r.max_duration_s,
        "max_quota": quotas,
    })
}

fn format_prefixed_scope(sc: &ResourceScope) -> String {
    let kind = match sc.kind() {
        ScopeKind::FsPath => "fs",
        ScopeKind::ResourcePath => "resource",
    };
    let mode = match sc.match_mode() {
        MatchMode::PrefixSubtree => "prefix",
        MatchMode::Exact => "exact",
        MatchMode::SegmentName => "segment_name",
        MatchMode::SegmentPrefix => "segment_prefix",
        MatchMode::WholeTree => "whole_tree",
    };
    format!("{kind}:{mode}:{}", sc.path_str())
}

fn parse_rule_json(val: &Value) -> Result<OwnershipRoutingRule, RuntimeError> {
    let _ = require_allowed_keys(val, RULE_KEYS)?;
    let rule_id = CanonicalName::parse(req_str(val, "rule_id")?)?;
    let namespace_id = u16::try_from(req_u64(val, "namespace_id")?)
        .map_err(|_| RuntimeError::Conflict("namespace_id exceeds u16"))?;
    let scope = parse_prefixed_scope(req_str(val, "scope")?)?;
    let mut excludes = Vec::new();
    if let Some(ex_val) = val.get("excludes") {
        let ex_arr = ex_val
            .as_array()
            .ok_or(RuntimeError::Conflict("excludes must be array"))?;
        for e in ex_arr {
            let s = e
                .as_str()
                .ok_or(RuntimeError::Conflict("exclude entry must be string"))?;
            excludes.push(parse_prefixed_scope(s)?);
        }
    }
    let allowed_ops_mask = req_u64(val, "allowed_ops_mask")?;
    let issuing_parent_chain_bytes = parse_lower_hex(req_str(val, "issuing_parent_chain_hex")?)?;
    let require_webauthn_step_up = val
        .get("require_webauthn_step_up")
        .and_then(Value::as_bool)
        .ok_or(RuntimeError::Conflict(
            "missing boolean require_webauthn_step_up",
        ))?;
    let max_duration_s = req_u64(val, "max_duration_s")?;
    let max_quota = parse_rule_quotas(val.get("max_quota"))?;
    OwnershipRoutingRule::new(OwnershipRuleSpec {
        rule_id,
        namespace_id,
        scope,
        excludes,
        allowed_ops_mask,
        issuing_parent_chain_bytes,
        require_webauthn_step_up,
        max_duration_s,
        max_quota,
    })
}

fn parse_prefixed_scope(spec: &str) -> Result<ResourceScope, RuntimeError> {
    if let Some(p) = spec.strip_prefix("fs:exact:") {
        return Ok(ResourceScope::parse_fs(MatchMode::Exact, p)?);
    }
    if let Some(p) = spec.strip_prefix("fs:prefix:") {
        return Ok(ResourceScope::parse_fs(MatchMode::PrefixSubtree, p)?);
    }
    if let Some(p) = spec.strip_prefix("resource:exact:") {
        return Ok(ResourceScope::parse_resource(MatchMode::Exact, p)?);
    }
    if let Some(p) = spec.strip_prefix("resource:prefix:") {
        return Ok(ResourceScope::parse_resource(MatchMode::PrefixSubtree, p)?);
    }
    Err(RuntimeError::Conflict(
        "scope must use explicit fs:prefix:|fs:exact:|resource:prefix:|resource:exact: prefix",
    ))
}

fn parse_rule_quotas(
    opt_val: Option<&Value>,
) -> Result<[Option<(u64, u64)>; MAX_QUOTA_SLOTS], RuntimeError> {
    let mut out = [None; MAX_QUOTA_SLOTS];
    let Some(val) = opt_val else {
        return Ok(out);
    };
    let arr = val
        .as_array()
        .ok_or(RuntimeError::Conflict("max_quota must be array"))?;
    for entry in arr {
        let _ = require_allowed_keys(entry, QUOTA_ITEM_KEYS)?;
        let slot = usize::try_from(req_u64(entry, "slot")?)
            .ok()
            .filter(|&i| i < MAX_QUOTA_SLOTS)
            .ok_or(RuntimeError::Conflict("max_quota slot out of range"))?;
        if out[slot].is_some() {
            return Err(RuntimeError::Conflict("duplicate slot in max_quota"));
        }
        out[slot] = Some((
            req_u64(entry, "max_per_call")?,
            req_u64(entry, "max_total")?,
        ));
    }
    Ok(out)
}

fn require_allowed_keys<'a>(
    val: &'a Value,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, RuntimeError> {
    let obj = val
        .as_object()
        .ok_or(RuntimeError::Conflict("expected JSON object"))?;
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(RuntimeError::Conflict(
                "unknown or forbidden JSON field in approval payload",
            ));
        }
    }
    Ok(obj)
}

fn req_str<'a>(val: &'a Value, key: &'static str) -> Result<&'a str, RuntimeError> {
    val.get(key)
        .and_then(Value::as_str)
        .ok_or(RuntimeError::Conflict("missing string field"))
}

fn req_u64(val: &Value, key: &'static str) -> Result<u64, RuntimeError> {
    val.get(key)
        .and_then(Value::as_u64)
        .ok_or(RuntimeError::Conflict("missing u64 field"))
}

/// Authenticated requester escalation payload (`EE Spec 0004 §3.1.1`).
/// Carries **zero** approver-selection fields: ownership routing is strictly server-pinned.
#[derive(Debug, Clone)]
pub struct RoutedEscalationRequest {
    originating_chain_bytes: Vec<u8>,
    namespace_id: u16,
    target_scope: ResourceScope,
    op_mask: u64,
    requested_quotas: Vec<QuotaLimit>,
    requested_duration_s: u64,
    call_digest: [u8; 64],
    untrusted_note: String,
    issued_at: u64,
    requester_pop_sig: Vec<u8>,
}

/// Inputs signed by the caller's originating session `leaf_key` when requesting escalation.
pub struct EscalationRequestInput {
    pub originating_chain_bytes: Vec<u8>,
    pub namespace_id: u16,
    pub target_scope: ResourceScope,
    pub op_mask: u64,
    pub requested_quotas: Vec<QuotaLimit>,
    pub requested_duration_s: u64,
    pub call_digest: [u8; 64],
    pub untrusted_note: String,
    pub issued_at: u64,
}

impl RoutedEscalationRequest {
    pub fn sign_with_leaf(
        input: EscalationRequestInput,
        leaf_key: &KeyPair,
    ) -> Result<Self, RuntimeError> {
        if input.op_mask == 0
            || input.requested_duration_s == 0
            || input.untrusted_note.len() > MAX_UNTRUSTED_NOTE_BYTES
        {
            return Err(RuntimeError::Conflict(
                "invalid escalation op_mask, requested_duration_s, or untrusted_note length",
            ));
        }
        let chain = DelegationChain::decode_exact(&input.originating_chain_bytes)?;
        let last = chain
            .hops()
            .last()
            .ok_or(RuntimeError::Conflict("empty originating chain"))?;
        if leaf_key.kid() != key_id(&last.body().child) {
            return Err(RuntimeError::WrongPrincipal);
        }
        let transcript = build_escalation_pop_transcript(&EscalationTranscriptParts {
            orig_chain: &input.originating_chain_bytes,
            ns: input.namespace_id,
            target: &input.target_scope,
            op_mask: input.op_mask,
            quotas: &input.requested_quotas,
            dur_s: input.requested_duration_s,
            call_digest: &input.call_digest,
            note: &input.untrusted_note,
            issued_at: input.issued_at,
        });
        let sig = leaf_key.sign_broker_record(ROUTED_SUBMIT_POP_ROLE, &transcript)?;
        Ok(Self {
            originating_chain_bytes: input.originating_chain_bytes,
            namespace_id: input.namespace_id,
            target_scope: input.target_scope,
            op_mask: input.op_mask,
            requested_quotas: input.requested_quotas,
            requested_duration_s: input.requested_duration_s,
            call_digest: input.call_digest,
            untrusted_note: input.untrusted_note,
            issued_at: input.issued_at,
            requester_pop_sig: sig,
        })
    }

    pub fn verify_leaf_pop(&self) -> Result<(DelegationChain, EncodedKey), RuntimeError> {
        if self.op_mask == 0
            || self.requested_duration_s == 0
            || self.untrusted_note.len() > MAX_UNTRUSTED_NOTE_BYTES
        {
            return Err(RuntimeError::Conflict(
                "invalid escalation op_mask, duration, or note length",
            ));
        }
        let chain = DelegationChain::decode_exact(&self.originating_chain_bytes)?;
        let last = chain
            .hops()
            .last()
            .ok_or(RuntimeError::Conflict("empty originating chain"))?;
        let leaf_pub = last.body().child.clone();
        let transcript = build_escalation_pop_transcript(&EscalationTranscriptParts {
            orig_chain: &self.originating_chain_bytes,
            ns: self.namespace_id,
            target: &self.target_scope,
            op_mask: self.op_mask,
            quotas: &self.requested_quotas,
            dur_s: self.requested_duration_s,
            call_digest: &self.call_digest,
            note: &self.untrusted_note,
            issued_at: self.issued_at,
        });
        verify_broker_record(
            &leaf_pub,
            ROUTED_SUBMIT_POP_ROLE,
            &transcript,
            &self.requester_pop_sig,
        )?;
        Ok((chain, leaf_pub))
    }

    pub fn originating_chain_bytes(&self) -> &[u8] {
        &self.originating_chain_bytes
    }
    pub fn namespace_id(&self) -> u16 {
        self.namespace_id
    }
    pub fn target_scope(&self) -> &ResourceScope {
        &self.target_scope
    }
    pub fn op_mask(&self) -> u64 {
        self.op_mask
    }
    pub fn requested_quotas(&self) -> &[QuotaLimit] {
        &self.requested_quotas
    }
    pub fn requested_duration_s(&self) -> u64 {
        self.requested_duration_s
    }
    pub fn call_digest(&self) -> &[u8; 64] {
        &self.call_digest
    }
    pub fn untrusted_note(&self) -> &str {
        &self.untrusted_note
    }
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_blob(&self.originating_chain_bytes);
        w.write_u16(self.namespace_id);
        self.target_scope.encode(&mut w);
        w.write_u64(self.op_mask);
        w.write_u8(self.requested_quotas.len() as u8);
        for q in &self.requested_quotas {
            q.encode(&mut w);
        }
        w.write_u64(self.requested_duration_s);
        w.write_bytes(&self.call_digest);
        w.write_blob(self.untrusted_note.as_bytes());
        w.write_u64(self.issued_at);
        w.write_blob(&self.requester_pop_sig);
        w.into_bytes()
    }

    pub fn decode_exact(raw: &[u8]) -> Result<Self, RuntimeError> {
        let mut r = Reader::new(raw);
        let originating_chain_bytes = r.read_blob(65_536, "esc.orig_chain")?.to_vec();
        let namespace_id = r.read_u16()?;
        let target_scope = ResourceScope::decode(&mut r)?;
        let op_mask = r.read_u64()?;
        let q_cnt = r.read_u8()? as usize;
        if q_cnt > MAX_QUOTA_SLOTS {
            return Err(RuntimeError::Conflict("too many requested_quotas"));
        }
        let mut requested_quotas = Vec::with_capacity(q_cnt);
        for _ in 0..q_cnt {
            requested_quotas.push(QuotaLimit::decode(&mut r)?);
        }
        let requested_duration_s = r.read_u64()?;
        let call_digest = r.read_array::<64>()?;
        let note_raw = r.read_blob(MAX_UNTRUSTED_NOTE_BYTES, "esc.note")?;
        let untrusted_note = core::str::from_utf8(note_raw)
            .map_err(|_| RuntimeError::Conflict("non-UTF8 untrusted_note"))?
            .to_owned();
        let issued_at = r.read_u64()?;
        let requester_pop_sig = r.read_blob(65_536, "esc.pop_sig")?.to_vec();
        r.finish()?;
        let req = Self {
            originating_chain_bytes,
            namespace_id,
            target_scope,
            op_mask,
            requested_quotas,
            requested_duration_s,
            call_digest,
            untrusted_note,
            issued_at,
            requester_pop_sig,
        };
        let _ = req.verify_leaf_pop()?;
        Ok(req)
    }
}

struct EscalationTranscriptParts<'a> {
    orig_chain: &'a [u8],
    ns: u16,
    target: &'a ResourceScope,
    op_mask: u64,
    quotas: &'a [QuotaLimit],
    dur_s: u64,
    call_digest: &'a [u8; 64],
    note: &'a str,
    issued_at: u64,
}

fn build_escalation_pop_transcript(p: &EscalationTranscriptParts<'_>) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_blob(p.orig_chain);
    w.write_u16(p.ns);
    p.target.encode(&mut w);
    w.write_u64(p.op_mask);
    w.write_u8(p.quotas.len() as u8);
    for q in p.quotas {
        q.encode(&mut w);
    }
    w.write_u64(p.dur_s);
    w.write_bytes(p.call_digest);
    w.write_blob(p.note.as_bytes());
    w.write_u64(p.issued_at);
    w.into_bytes()
}

/// Redact vault secrets (raw + hex + Base64/Base64url) and neutralize control characters, HTML/Slack
/// `<`/`>`/`@` mention tokens, and Markdown formatting from untrusted requester notes before writing
/// into `ee_routed_approvals` or `ee_approval_outbox` (`EE Spec 0004 §3.1.2`).
pub fn escape_and_redact_untrusted_note(raw_note: &str, vault: Option<&SecretlessVault>) -> String {
    if let Some(v) = vault
        && v.contains_any_secret_encoding(raw_note)
    {
        return "[UNTRUSTED-NOTE-REDACTED:VAULT-SECRET-DETECTED]".to_owned();
    }
    let scrubbed = match vault {
        Some(v) => String::from_utf8_lossy(&v.redact_output(raw_note.as_bytes())).into_owned(),
        None => raw_note.to_owned(),
    };
    let mut out = String::with_capacity(scrubbed.len() + 16);
    out.push_str("[UNTRUSTED] ");
    for ch in scrubbed.chars().take(256) {
        match ch {
            '\0'..='\x1f' | '\x7f' => out.push(' '),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '@' => out.push_str("(at)"),
            '`' => out.push('\''),
            other => out.push(other),
        }
    }
    out
}

/// Redacted notification event read from `ee_approval_outbox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxNotificationEvent {
    cursor_id: u64,
    request_id: ObjectId,
    event_state: String,
    payload_json: String,
}

impl OutboxNotificationEvent {
    pub fn new(
        cursor_id: u64,
        request_id: ObjectId,
        event_state: String,
        payload_json: String,
    ) -> Self {
        Self {
            cursor_id,
            request_id,
            event_state,
            payload_json,
        }
    }

    pub fn cursor_id(&self) -> u64 {
        self.cursor_id
    }
    pub fn request_id(&self) -> ObjectId {
        self.request_id
    }
    pub fn event_state(&self) -> &str {
        &self.event_state
    }
    pub fn payload_json(&self) -> &str {
        &self.payload_json
    }
}
