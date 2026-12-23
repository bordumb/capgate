//! Offline review of a proposed single-leaf constraint (`Spec 0008` & `Spec 0022 §3.1`).
//! No grant issuance, signatures, mutation of live state, or prediction of future task success.
mod comparison;
mod filesystem;
mod tasks;
pub mod units;

use crate::{
    SdkError,
    audit::{Action, EvalRequest, GrantId, Progress},
    public_key_id,
};
use capgate_crypto::digest_slot;
use capgate_protocol::{
    ActionRequestFields, ActionRequestV2Fields, CallOperation, CanonicalName, DecisionKind,
    DelegationChain, Deployment, DomainId, EvaluateActionRequestV1, EvaluateActionRequestV2,
    ExecOutcome, MAX_HOP_EXCLUDES, MAX_HOPS, MAX_QUOTA_SLOTS, MatchMode, NAMESPACE_FILESYSTEM,
    ObjectId, ParsedSignedHop, QuotaLimit, ReasonCode, ResourceScope, ScopeKind,
    carve_out_rule_contains, evaluate_action, evaluate_action_v2, to_hex,
    validate_canonical_excludes,
};
pub use comparison::{Change, Comparison};
pub use filesystem::{InventoryCarveOut, extras, synthesize_carve_outs};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, HashSet};
pub use tasks::Task;
pub use units::UnitCatalog;

pub fn digest(bytes: &[u8]) -> String {
    to_hex(&Sha512::digest(bytes))
}

struct Example<'a> {
    action: &'a Action,
    task: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionSummary {
    pub held_out_selected: bool,
    pub training_tasks: usize,
    pub held_out_tasks: usize,
    pub selected_actions: usize,
    pub other_partition_actions: usize,
    pub unmapped_actions: usize,
    pub uncovered_index_range: Option<(u64, u64)>,
}

impl PartitionSummary {
    pub const fn selected_label(&self) -> &'static str {
        if self.held_out_selected {
            "held-out"
        } else {
            "training"
        }
    }
}

pub struct Dataset<'a> {
    deployment: Deployment,
    subject: CanonicalName,
    tasks: BTreeMap<u64, Task>,
    examples: Vec<Example<'a>>,
    outside: usize,
    partition: PartitionSummary,
    mapping: String,
    uncovered_actions: Vec<u64>,
}

const READ_LIST: u64 =
    CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
const ALL_V1_OPS: u64 = READ_LIST | CallOperation::WriteFile.required_mask();

/// Selector for `policy suggest` across both `FsPath` (`namespace_id = 1`) and `ResourcePath` (`namespace_id >= 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuggestTarget {
    Filesystem(CallOperation),
    DomainOp { namespace_id: u16, op_bit: u8 },
}

impl SuggestTarget {
    pub const fn namespace_id(self) -> u16 {
        match self {
            Self::Filesystem(_) => NAMESPACE_FILESYSTEM,
            Self::DomainOp { namespace_id, .. } => namespace_id,
        }
    }

    pub const fn required_mask(self) -> u64 {
        match self {
            Self::Filesystem(op) => op.required_mask(),
            Self::DomainOp { op_bit, .. } => 1u64 << op_bit,
        }
    }

    pub fn label(self) -> String {
        match self {
            Self::Filesystem(op) => op.tool_name().to_owned(),
            Self::DomainOp {
                namespace_id,
                op_bit,
            } => format!("ns{namespace_id}:op{op_bit}"),
        }
    }
}

/// Optional options for `Dataset::suggest_v2` (`Spec 0022 §3.1.2`).
#[derive(Debug, Clone, Default)]
pub struct SuggestOptions<'a> {
    pub include_writes: bool,
    pub synthesize_carve_outs: bool,
    pub synthesize_quotas: bool,
    pub inventory: Option<&'a str>,
    pub within_grant_chain: Option<&'a [u8]>,
}

/// Ceiling extracted from an optional `--within-grant <CHAIN>` constraint (`Spec 0022 §3.1.2`).
#[derive(Debug, Clone)]
struct AuthorityCeiling {
    namespace_id: u16,
    include: ResourceScope,
    excludes: Vec<ResourceScope>,
    mask: u64,
    quotas: Vec<QuotaLimit>,
}

/// Proposal artifact supporting both `format = 2` (v1 filesystem) and `format = 3` (schema-v2 domain-blind
/// carve-outs and 2-slot quota limits, `Spec 0022 §3.1.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    format_version: u8,
    subject: CanonicalName,
    baseline: String,
    namespace_id: u16,
    operation: Option<CallOperation>,
    op_bit: u8,
    mask: u64,
    scope: ResourceScope,
    excludes: Vec<ResourceScope>,
    quotas: Vec<QuotaLimit>,
}

impl Proposal {
    pub const fn format_version(&self) -> u8 {
        self.format_version
    }
    pub fn subject(&self) -> &CanonicalName {
        &self.subject
    }
    pub const fn namespace_id(&self) -> u16 {
        self.namespace_id
    }
    pub fn scope(&self) -> &ResourceScope {
        &self.scope
    }
    pub fn excludes(&self) -> &[ResourceScope] {
        &self.excludes
    }
    pub fn quotas(&self) -> &[QuotaLimit] {
        &self.quotas
    }
    pub fn operation(&self) -> CallOperation {
        self.operation.unwrap_or(CallOperation::ReadFile)
    }
    pub const fn operation_opt(&self) -> Option<CallOperation> {
        self.operation
    }
    pub const fn op_bit(&self) -> u8 {
        self.op_bit
    }
    pub fn operation_label(&self) -> String {
        if let Some(op) = self.operation {
            op.tool_name().to_owned()
        } else {
            format!("ns{}:op{}", self.namespace_id, self.op_bit)
        }
    }
    pub fn leaf_mask(&self) -> u64 {
        self.mask
    }
    pub fn baseline(&self) -> &str {
        &self.baseline
    }

    /// A deliberately closed, canonical subset of TOML. These fields are
    /// protocol ASCII names and paths and cannot contain quotes or escapes.
    pub fn encode(&self) -> String {
        if self.format_version == 2 {
            let mode = format_match_mode(self.scope.match_mode());
            return format!(
                "format = 2\nsubject = \"{}\"\nbaseline = \"{}\"\noperation = \"{}\"\nleaf_mask = \"{}\"\nkind = \"{}\"\nmatch = \"{}\"\nscope = \"{}\"\n",
                self.subject.as_str(),
                self.baseline,
                self.operation
                    .unwrap_or(CallOperation::ReadFile)
                    .tool_name(),
                self.mask,
                self.scope.kind() as u8,
                mode,
                self.scope.path_str()
            );
        }
        let mut out = format!(
            "format = 3\nsubject = \"{}\"\nbaseline = \"{}\"\nnamespace_id = \"{}\"\nop_bit = \"{}\"\nleaf_mask = \"{}\"\nkind = \"{}\"\nmatch = \"{}\"\nscope = \"{}\"\nexclude_count = \"{}\"\n",
            self.subject.as_str(),
            self.baseline,
            self.namespace_id,
            self.op_bit,
            self.mask,
            self.scope.kind() as u8,
            format_match_mode(self.scope.match_mode()),
            self.scope.path_str(),
            self.excludes.len(),
        );
        for (idx, ex) in self.excludes.iter().enumerate() {
            out.push_str(&format!(
                "exclude_{idx}_match = \"{}\"\nexclude_{idx}_scope = \"{}\"\n",
                format_match_mode(ex.match_mode()),
                ex.path_str()
            ));
        }
        out.push_str(&format!("quota_count = \"{}\"\n", self.quotas.len()));
        for ql in &self.quotas {
            out.push_str(&format!(
                "quota_slot_{}_max_per_call = \"{}\"\nquota_slot_{}_max_total = \"{}\"\n",
                ql.slot_id(),
                ql.max_per_call(),
                ql.slot_id(),
                ql.max_total()
            ));
        }
        out
    }

    pub fn parse(text: &str) -> Result<Self, SdkError> {
        Self::parse_with_options(text, false)
    }

    pub fn parse_with_options(text: &str, include_writes: bool) -> Result<Self, SdkError> {
        let mut lines = text.split_terminator('\n');
        let header = lines.next().ok_or_else(bad_proposal)?;
        let p = match header {
            "format = 2" => parse_format_2_proposal(&mut lines, include_writes)?,
            "format = 3" => parse_format_3_proposal(&mut lines, include_writes)?,
            _ => return Err(bad_proposal()),
        };
        if p.encode() != text {
            return Err(bad_proposal());
        }
        Ok(p)
    }
}

fn format_match_mode(m: MatchMode) -> &'static str {
    match m {
        MatchMode::Exact => "exact",
        MatchMode::PrefixSubtree => "prefix",
        MatchMode::SegmentName => "segment_name",
        MatchMode::SegmentPrefix => "segment_prefix",
        MatchMode::WholeTree => "whole_tree",
    }
}

fn bad_proposal() -> SdkError {
    SdkError::InvalidInput("expected canonical format 2 or format 3 proposal")
}

fn next_proposal_field<'a>(
    lines: &mut core::str::SplitTerminator<'a, char>,
    name: &str,
) -> Result<&'a str, SdkError> {
    lines
        .next()
        .and_then(|l| {
            l.strip_prefix(name)?
                .strip_prefix(" = \"")?
                .strip_suffix('"')
        })
        .ok_or_else(bad_proposal)
}

fn parse_format_2_proposal<'a>(
    lines: &mut core::str::SplitTerminator<'a, char>,
    include_writes: bool,
) -> Result<Proposal, SdkError> {
    let subject = CanonicalName::parse(next_proposal_field(lines, "subject")?)?;
    let baseline = next_proposal_field(lines, "baseline")?.to_owned();
    if capgate_protocol::parse_lower_hex(&baseline)?.len() != 64 {
        return Err(bad_proposal());
    }
    let (operation, mask) = parse_proposal_operation_and_mask(lines, include_writes)?;
    let scope = parse_proposal_scope(lines)?;
    if scope.kind() != ScopeKind::FsPath {
        return Err(bad_proposal());
    }
    Ok(Proposal {
        format_version: 2,
        subject,
        baseline,
        namespace_id: NAMESPACE_FILESYSTEM,
        operation: Some(operation),
        op_bit: op_to_bit(operation),
        mask,
        scope,
        excludes: Vec::new(),
        quotas: Vec::new(),
    })
}

fn parse_format_3_proposal<'a>(
    lines: &mut core::str::SplitTerminator<'a, char>,
    include_writes: bool,
) -> Result<Proposal, SdkError> {
    let subject = CanonicalName::parse(next_proposal_field(lines, "subject")?)?;
    let baseline = next_proposal_field(lines, "baseline")?.to_owned();
    if capgate_protocol::parse_lower_hex(&baseline)?.len() != 64 {
        return Err(bad_proposal());
    }
    let namespace_id: u16 = next_proposal_field(lines, "namespace_id")?
        .parse()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(bad_proposal)?;
    let op_bit: u8 = next_proposal_field(lines, "op_bit")?
        .parse()
        .ok()
        .filter(|&b| b < 64)
        .ok_or_else(bad_proposal)?;
    let mask: u64 = next_proposal_field(lines, "leaf_mask")?
        .parse()
        .map_err(|_| bad_proposal())?;
    let operation = validate_format_3_ops(namespace_id, op_bit, mask, include_writes)?;
    let scope = parse_proposal_scope(lines)?;
    let expected_kind = expected_scope_kind(namespace_id);
    if scope.kind() != expected_kind {
        return Err(bad_proposal());
    }
    let excludes = parse_format_3_excludes(lines, &scope)?;
    let quotas = parse_format_3_quotas(lines)?;
    Ok(Proposal {
        format_version: 3,
        subject,
        baseline,
        namespace_id,
        operation,
        op_bit,
        mask,
        scope,
        excludes,
        quotas,
    })
}

fn validate_format_3_ops(
    namespace_id: u16,
    op_bit: u8,
    mask: u64,
    include_writes: bool,
) -> Result<Option<CallOperation>, SdkError> {
    if mask == 0 || (mask & (1u64 << op_bit)) == 0 {
        return Err(bad_proposal());
    }
    if namespace_id == NAMESPACE_FILESYSTEM {
        let op = match op_bit {
            0 => CallOperation::ReadFile,
            1 => CallOperation::ListDirectory,
            2 => CallOperation::WriteFile,
            _ => return Err(bad_proposal()),
        };
        let allowed_mask = if include_writes {
            ALL_V1_OPS
        } else {
            READ_LIST
        };
        if (!include_writes && op == CallOperation::WriteFile) || (mask & !allowed_mask) != 0 {
            return Err(bad_proposal());
        }
        Ok(Some(op))
    } else {
        Ok(None)
    }
}

fn parse_format_3_excludes<'a>(
    lines: &mut core::str::SplitTerminator<'a, char>,
    include: &ResourceScope,
) -> Result<Vec<ResourceScope>, SdkError> {
    let ex_count: usize = next_proposal_field(lines, "exclude_count")?
        .parse()
        .ok()
        .filter(|&n| n <= MAX_HOP_EXCLUDES)
        .ok_or_else(bad_proposal)?;
    let mut excludes = Vec::with_capacity(ex_count);
    for idx in 0..ex_count {
        let m_field = format!("exclude_{idx}_match");
        let s_field = format!("exclude_{idx}_scope");
        let mode = match next_proposal_field(lines, &m_field)? {
            "exact" => MatchMode::Exact,
            "prefix" => MatchMode::PrefixSubtree,
            "segment_name" => MatchMode::SegmentName,
            "segment_prefix" => MatchMode::SegmentPrefix,
            _ => return Err(bad_proposal()),
        };
        let raw_path = next_proposal_field(lines, &s_field)?;
        excludes.push(ResourceScope::parse_with_kind(
            include.kind(),
            mode,
            raw_path,
        )?);
    }
    validate_canonical_excludes(include, &excludes).map_err(|_| bad_proposal())?;
    Ok(excludes)
}

fn parse_format_3_quotas<'a>(
    lines: &mut core::str::SplitTerminator<'a, char>,
) -> Result<Vec<QuotaLimit>, SdkError> {
    let q_count: usize = next_proposal_field(lines, "quota_count")?
        .parse()
        .ok()
        .filter(|&n| n <= MAX_QUOTA_SLOTS)
        .ok_or_else(bad_proposal)?;
    let mut quotas = Vec::with_capacity(q_count);
    let mut prev_slot: Option<u8> = None;
    for _ in 0..q_count {
        let per_line = lines.next().ok_or_else(bad_proposal)?;
        let (slot, max_per_call) = parse_quota_line(per_line, "_max_per_call")?;
        if let Some(prev) = prev_slot
            && slot <= prev
        {
            return Err(bad_proposal());
        }
        prev_slot = Some(slot);
        let tot_field = format!("quota_slot_{slot}_max_total");
        let max_total: u64 = next_proposal_field(lines, &tot_field)?
            .parse()
            .map_err(|_| bad_proposal())?;
        quotas.push(QuotaLimit::new(slot, max_per_call, max_total).map_err(|_| bad_proposal())?);
    }
    Ok(quotas)
}

fn parse_quota_line(line: &str, suffix: &str) -> Result<(u8, u64), SdkError> {
    let rest = line.strip_prefix("quota_slot_").ok_or_else(bad_proposal)?;
    let (lhs, val_q) = rest.split_once(" = \"").ok_or_else(bad_proposal)?;
    let slot_str = lhs.strip_suffix(suffix).ok_or_else(bad_proposal)?;
    let val_str = val_q.strip_suffix('"').ok_or_else(bad_proposal)?;
    let slot: u8 = slot_str
        .parse()
        .ok()
        .filter(|&s| usize::from(s) < MAX_QUOTA_SLOTS)
        .ok_or_else(bad_proposal)?;
    let val: u64 = val_str.parse().map_err(|_| bad_proposal())?;
    Ok((slot, val))
}

fn expected_scope_kind(namespace_id: u16) -> ScopeKind {
    if namespace_id == NAMESPACE_FILESYSTEM {
        ScopeKind::FsPath
    } else {
        ScopeKind::ResourcePath
    }
}

const fn op_to_bit(op: CallOperation) -> u8 {
    match op {
        CallOperation::ReadFile => 0,
        CallOperation::ListDirectory => 1,
        CallOperation::WriteFile => 2,
    }
}

fn parse_proposal_operation_and_mask<'a>(
    lines: &mut core::str::SplitTerminator<'a, char>,
    include_writes: bool,
) -> Result<(CallOperation, u64), SdkError> {
    let operation = CallOperation::from_tool_name(next_proposal_field(lines, "operation")?)
        .ok_or_else(bad_proposal)?;
    if !include_writes && operation == CallOperation::WriteFile {
        return Err(bad_proposal());
    }
    let allowed_mask = if include_writes {
        ALL_V1_OPS
    } else {
        READ_LIST
    };
    let mask = next_proposal_field(lines, "leaf_mask")?
        .parse::<u64>()
        .map_err(|_| bad_proposal())?;
    if mask & operation.required_mask() == 0 || mask & !allowed_mask != 0 {
        return Err(bad_proposal());
    }
    Ok((operation, mask))
}

fn parse_proposal_scope<'a>(
    lines: &mut core::str::SplitTerminator<'a, char>,
) -> Result<ResourceScope, SdkError> {
    let kind = next_proposal_field(lines, "kind")?
        .parse::<u8>()
        .ok()
        .and_then(ScopeKind::from_u8)
        .ok_or_else(bad_proposal)?;
    let mode = match next_proposal_field(lines, "match")? {
        "exact" => MatchMode::Exact,
        "prefix" => MatchMode::PrefixSubtree,
        "whole_tree" => MatchMode::WholeTree,
        _ => return Err(bad_proposal()),
    };
    let raw_scope = next_proposal_field(lines, "scope")?;
    Ok(ResourceScope::parse_with_kind(kind, mode, raw_scope)?)
}

/// Empirical 2-slot quota demand summary synthesized from recorded history (`Spec 0022 §3.1.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthesizedSlotQuota {
    pub slot: u8,
    pub max_per_call: u64,
    pub max_settled: u64,
    pub max_unresolved_reserved: u64,
    pub max_total: u64,
    pub headroom: u64,
}

pub struct Suggestion {
    pub proposal: Proposal,
    pub current: ResourceScope,
    pub operations: usize,
    pub distinct: HashSet<ResourceScope>,
    pub excluded: BTreeMap<&'static str, Vec<u64>>,
    pub carve_out: Option<InventoryCarveOut>,
    pub quota_demand: Vec<SynthesizedSlotQuota>,
    pub unresolved_reservation_indices: Vec<u64>,
}

pub struct Difference<'a> {
    pub action: &'a Action,
    pub session: &'a str,
    pub change: Change,
    pub hypothetical: Option<ReasonCode>,
    pub independent: bool,
    pub simulated_leaf_quota_before: [u64; MAX_QUOTA_SLOTS],
}

pub struct Simulation<'a> {
    pub comparison: Comparison,
    pub rows: Vec<Difference<'a>>,
    pub wider: bool,
    pub new_deny_by_reason: BTreeMap<String, usize>,
}

fn leaf(a: &Action) -> usize {
    match &a.request {
        EvalRequest::V1(r) => r.hop_count() as usize - 1,
        EvalRequest::V2(r) => r.hop_count() as usize - 1,
    }
}

fn leaf_caps(a: &Action) -> u64 {
    let i = leaf(a);
    match &a.request {
        EvalRequest::V1(r) => r.hop_caps()[i],
        EvalRequest::V2(r) => r.hop_caps()[i],
    }
}

// Pin the policy and the shape of the complete standing constraint, without
// treating renewed validity windows or session IDs as authorization rules.
fn baseline(a: &Action) -> String {
    match &a.request {
        EvalRequest::V1(r) => {
            let mut hash = Sha512::new()
                .chain_update(b"capgate/policy/baseline/v2\0")
                .chain_update(a.policy);
            for i in 0..=leaf(a) {
                let s = r.hop_scopes()[i].unwrap();
                hash.update(r.hop_caps()[i].to_le_bytes());
                hash.update(s.to_fixed_bytes());
            }
            to_hex(&hash.finalize())
        }
        EvalRequest::V2(r) => {
            let mut hash = Sha512::new()
                .chain_update(b"capgate/policy/baseline/v2-ext\0")
                .chain_update(a.policy)
                .chain_update(r.req_namespace_id().to_le_bytes());
            for i in 0..=leaf(a) {
                let s = r.hop_includes()[i].unwrap();
                hash.update(r.hop_namespaces()[i].to_le_bytes());
                hash.update(r.hop_caps()[i].to_le_bytes());
                hash.update(s.to_fixed_bytes());
                let ex_cnt = r.hop_exclude_counts()[i] as usize;
                hash.update([ex_cnt as u8]);
                for j in 0..ex_cnt {
                    hash.update(r.hop_excludes()[i][j].unwrap().to_fixed_bytes());
                }
                for s_idx in 0..MAX_QUOTA_SLOTS {
                    hash.update([u8::from(r.hop_quota_active()[i][s_idx])]);
                    hash.update(r.hop_quota_per_call()[i][s_idx].to_le_bytes());
                    hash.update(r.hop_quota_total()[i][s_idx].to_le_bytes());
                }
            }
            to_hex(&hash.finalize())
        }
    }
}

fn hypothetical(
    a: &Action,
    p: &Proposal,
    sim_hop_quota_used: Option<[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS]>,
) -> Result<(bool, ReasonCode), SdkError> {
    let i = leaf(a);
    match &a.request {
        EvalRequest::V1(r) if p.format_version == 2 => hypothetical_v1(a, r, p),
        EvalRequest::V1(r) => {
            let lifted = lift_v1_request_to_v2(r)?;
            hypothetical_v2(&lifted, i, p, sim_hop_quota_used)
        }
        EvalRequest::V2(r) => hypothetical_v2(r, i, p, sim_hop_quota_used),
    }
}

fn lift_v1_request_to_v2(r: &EvaluateActionRequestV1) -> Result<EvaluateActionRequestV2, SdkError> {
    let hop_count = r.hop_count() as usize;
    let mut hop_namespaces = [0u16; MAX_HOPS];
    for ns in hop_namespaces.iter_mut().take(hop_count) {
        *ns = NAMESPACE_FILESYSTEM;
    }
    Ok(EvaluateActionRequestV2::new(ActionRequestV2Fields {
        hop_count: r.hop_count(),
        hash_alg: r.hash_alg(),
        req_namespace_id: NAMESPACE_FILESYSTEM,
        state_revoked: r.state_revoked(),
        now_unix_s: r.now_unix_s(),
        state_seq: r.state_seq(),
        action_seq: r.action_seq(),
        requested_caps: r.requested_caps(),
        req_cost: [0; MAX_QUOTA_SLOTS],
        req_resource: *r.req_resource(),
        hop_namespaces,
        hop_caps: *r.hop_caps(),
        hop_not_before: *r.hop_not_before(),
        hop_exp_s: *r.hop_exp_s(),
        hop_includes: *r.hop_scopes(),
        hop_exclude_counts: [0; MAX_HOPS],
        hop_excludes: [[None; MAX_HOP_EXCLUDES]; MAX_HOPS],
        hop_quota_active: [[false; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_per_call: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_total: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        hop_quota_used: [[0; MAX_QUOTA_SLOTS]; MAX_HOPS],
        action_digest: r.action_digest(),
        chain_digest: r.chain_digest(),
    })?)
}

fn hypothetical_v1(
    a: &Action,
    r: &EvaluateActionRequestV1,
    p: &Proposal,
) -> Result<(bool, ReasonCode), SdkError> {
    let i = leaf(a);
    let mut caps = *r.hop_caps();
    let mut scopes = *r.hop_scopes();
    for ancestor in 0..i.max(1) {
        let anc_scope = scopes[ancestor].ok_or(SdkError::ProposalExceedsAuthority)?;
        if p.mask & !caps[ancestor] != 0 || !anc_scope.contains(&p.scope) {
            return Err(SdkError::ProposalExceedsAuthority);
        }
    }
    caps[i] = p.mask;
    scopes[i] = Some(p.scope);
    let request = EvaluateActionRequestV1::new(ActionRequestFields {
        hop_count: r.hop_count(),
        hash_alg: r.hash_alg(),
        now_unix_s: r.now_unix_s(),
        state_seq: r.state_seq(),
        state_revoked: r.state_revoked(),
        action_seq: r.action_seq(),
        requested_caps: r.requested_caps(),
        req_resource: *r.req_resource(),
        hop_caps: caps,
        hop_not_before: *r.hop_not_before(),
        hop_exp_s: *r.hop_exp_s(),
        hop_scopes: scopes,
        action_digest: r.action_digest(),
        chain_digest: r.chain_digest(),
    })?;
    let decision = evaluate_action(&request);
    Ok((decision.decision == DecisionKind::Allow, decision.reason))
}

fn hypothetical_v2(
    r: &EvaluateActionRequestV2,
    i: usize,
    p: &Proposal,
    sim_hop_quota_used: Option<[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS]>,
) -> Result<(bool, ReasonCode), SdkError> {
    if p.namespace_id != r.req_namespace_id() {
        return Err(SdkError::InvalidInput(
            "proposal namespace_id disagrees with recorded request namespace_id",
        ));
    }
    let leaf_ex = merge_leaf_excludes_v2(
        p.format_version,
        &p.scope,
        &p.excludes,
        &r.hop_excludes()[i],
        r.hop_exclude_counts()[i] as usize,
    )?;
    verify_ancestors_contain_v2(r, i, p, &leaf_ex)?;
    let mut q_active = *r.hop_quota_active();
    let mut q_per_call = *r.hop_quota_per_call();
    let mut q_total = *r.hop_quota_total();
    let mut q_used = *r.hop_quota_used();
    apply_proposal_quotas_v2(
        r,
        i,
        p,
        sim_hop_quota_used,
        QuotaView {
            active: &mut q_active,
            per_call: &mut q_per_call,
            total: &mut q_total,
            used: &mut q_used,
        },
    )?;
    let request =
        build_hypothetical_v2_request(r, i, p, &leaf_ex, (q_active, q_per_call, q_total, q_used))?;
    let decision = evaluate_action_v2(&request);
    Ok((decision.decision == DecisionKind::Allow, decision.reason))
}

#[allow(clippy::type_complexity)]
fn build_hypothetical_v2_request(
    r: &EvaluateActionRequestV2,
    i: usize,
    p: &Proposal,
    leaf_ex: &[ResourceScope],
    quotas: (
        [[bool; MAX_QUOTA_SLOTS]; MAX_HOPS],
        [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
        [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
        [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    ),
) -> Result<EvaluateActionRequestV2, SdkError> {
    let mut caps = *r.hop_caps();
    let mut includes = *r.hop_includes();
    let mut ex_counts = *r.hop_exclude_counts();
    let mut excludes = *r.hop_excludes();
    caps[i] = p.mask;
    includes[i] = Some(p.scope);
    ex_counts[i] = leaf_ex.len() as u8;
    excludes[i] = core::array::from_fn(|j| leaf_ex.get(j).copied());
    Ok(EvaluateActionRequestV2::new(ActionRequestV2Fields {
        hop_count: r.hop_count(),
        hash_alg: r.hash_alg(),
        req_namespace_id: r.req_namespace_id(),
        state_revoked: r.state_revoked(),
        now_unix_s: r.now_unix_s(),
        state_seq: r.state_seq(),
        action_seq: r.action_seq(),
        requested_caps: r.requested_caps(),
        req_cost: *r.req_cost(),
        req_resource: *r.req_resource(),
        hop_namespaces: *r.hop_namespaces(),
        hop_caps: caps,
        hop_not_before: *r.hop_not_before(),
        hop_exp_s: *r.hop_exp_s(),
        hop_includes: includes,
        hop_exclude_counts: ex_counts,
        hop_excludes: excludes,
        hop_quota_active: quotas.0,
        hop_quota_per_call: quotas.1,
        hop_quota_total: quotas.2,
        hop_quota_used: quotas.3,
        action_digest: r.action_digest(),
        chain_digest: r.chain_digest(),
    })?)
}

struct QuotaView<'a> {
    active: &'a mut [[bool; MAX_QUOTA_SLOTS]; MAX_HOPS],
    per_call: &'a mut [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    total: &'a mut [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    used: &'a mut [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
}

fn apply_proposal_quotas_v2(
    r: &EvaluateActionRequestV2,
    i: usize,
    p: &Proposal,
    sim_hop_quota_used: Option<[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS]>,
    qv: QuotaView<'_>,
) -> Result<(), SdkError> {
    apply_ancestor_simulated_usage(
        i,
        sim_hop_quota_used.as_ref(),
        &mut *qv.used,
        r.hop_quota_active(),
    );
    if p.format_version < 3 {
        apply_simulated_quota_usage_only(i, sim_hop_quota_used.map(|m| m[i]), qv);
        return Ok(());
    }
    qv.active[i] = [false; MAX_QUOTA_SLOTS];
    qv.per_call[i] = [0; MAX_QUOTA_SLOTS];
    qv.total[i] = [0; MAX_QUOTA_SLOTS];
    qv.used[i] = [0; MAX_QUOTA_SLOTS];
    let sim_used = sim_hop_quota_used.map_or(r.hop_quota_used()[i], |m| m[i]);
    for ql in &p.quotas {
        let s = usize::from(ql.slot_id());
        ensure_slot_within_ancestors(r, i, s, ql)?;
        qv.active[i][s] = true;
        qv.per_call[i][s] = ql.max_per_call();
        qv.total[i][s] = ql.max_total();
        qv.used[i][s] = sim_used[s];
    }
    ensure_no_dropped_active_slots(r, i, &qv)
}

fn apply_ancestor_simulated_usage(
    leaf_idx: usize,
    sim_hop_quota_used: Option<&[[u64; MAX_QUOTA_SLOTS]; MAX_HOPS]>,
    used: &mut [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS],
    active: &[[bool; MAX_QUOTA_SLOTS]; MAX_HOPS],
) {
    let Some(sim_all) = sim_hop_quota_used else {
        return;
    };
    for h in 0..leaf_idx {
        for (s, &u) in sim_all[h].iter().enumerate() {
            used[h][s] = if active[h][s] { u } else { 0 };
        }
    }
}

fn apply_simulated_quota_usage_only(
    i: usize,
    sim_leaf_quota_used: Option<[u64; MAX_QUOTA_SLOTS]>,
    qv: QuotaView<'_>,
) {
    let Some(sim_used) = sim_leaf_quota_used else {
        return;
    };
    for (s, &used_s) in sim_used.iter().enumerate() {
        if qv.active[i][s] {
            qv.used[i][s] = used_s;
        }
    }
}

fn ensure_slot_within_ancestors(
    r: &EvaluateActionRequestV2,
    i: usize,
    s: usize,
    ql: &QuotaLimit,
) -> Result<(), SdkError> {
    for ancestor in 0..i {
        if r.hop_quota_active()[ancestor][s]
            && (ql.max_per_call() > r.hop_quota_per_call()[ancestor][s]
                || ql.max_total() > r.hop_quota_total()[ancestor][s])
        {
            return Err(SdkError::ProposalExceedsAuthority);
        }
    }
    Ok(())
}

fn ensure_no_dropped_active_slots(
    r: &EvaluateActionRequestV2,
    i: usize,
    qv: &QuotaView<'_>,
) -> Result<(), SdkError> {
    if i == 0 {
        for s in 0..MAX_QUOTA_SLOTS {
            if r.hop_quota_active()[0][s]
                && (!qv.active[0][s]
                    || qv.per_call[0][s] > r.hop_quota_per_call()[0][s]
                    || qv.total[0][s] > r.hop_quota_total()[0][s])
            {
                return Err(SdkError::ProposalExceedsAuthority);
            }
        }
        return Ok(());
    }
    for ancestor in 0..i {
        if (0..MAX_QUOTA_SLOTS).any(|s| r.hop_quota_active()[ancestor][s] && !qv.active[i][s]) {
            return Err(SdkError::ProposalExceedsAuthority);
        }
    }
    Ok(())
}

fn merge_leaf_excludes_v2(
    format_version: u8,
    scope: &ResourceScope,
    proposal_excludes: &[ResourceScope],
    leaf_excludes: &[Option<ResourceScope>],
    orig_ex_cnt: usize,
) -> Result<Vec<ResourceScope>, SdkError> {
    if format_version >= 3 {
        validate_canonical_excludes(scope, proposal_excludes)
            .map_err(|_| SdkError::ProposalExceedsAuthority)?;
        return Ok(proposal_excludes.to_vec());
    }
    let mut narrowed = Vec::new();
    for cell in leaf_excludes.iter().take(orig_ex_cnt) {
        let ex = cell.ok_or(SdkError::ProposalExceedsAuthority)?;
        if scope.contains(&ex) && scope != &ex {
            narrowed.push(ex);
        } else if ex.contains(scope) {
            return Err(SdkError::ProposalExceedsAuthority);
        }
    }
    validate_canonical_excludes(scope, &narrowed)
        .map_err(|_| SdkError::ProposalExceedsAuthority)?;
    Ok(narrowed)
}

fn verify_ancestors_contain_v2(
    r: &EvaluateActionRequestV2,
    i: usize,
    p: &Proposal,
    leaf_ex: &[ResourceScope],
) -> Result<(), SdkError> {
    for ancestor in 0..i.max(1) {
        let anc_inc = r.hop_includes()[ancestor].ok_or(SdkError::ProposalExceedsAuthority)?;
        let mut anc_ex = Vec::with_capacity(r.hop_exclude_counts()[ancestor] as usize);
        for j in 0..r.hop_exclude_counts()[ancestor] as usize {
            anc_ex.push(r.hop_excludes()[ancestor][j].ok_or(SdkError::ProposalExceedsAuthority)?);
        }
        if p.mask & !r.hop_caps()[ancestor] != 0
            || !carve_out_rule_contains(&anc_inc, &anc_ex, &p.scope, leaf_ex)
        {
            return Err(SdkError::ProposalExceedsAuthority);
        }
    }
    Ok(())
}

fn extract_authority_ceiling(
    raw_chain: &[u8],
    expected_deployment: &Deployment,
) -> Result<AuthorityCeiling, SdkError> {
    let chain = DelegationChain::decode_exact(raw_chain)?;
    let hops = chain.hops();
    let first = hops.first().ok_or(SdkError::ProposalExceedsAuthority)?;
    if &first.body().deployment != expected_deployment {
        return Err(SdkError::ProposalExceedsAuthority);
    }
    let ns = first.namespace_id();
    let mut seen_rev_ids = HashSet::from([first.body().revocation_id]);
    let mut effective_quotas: [Option<QuotaLimit>; MAX_QUOTA_SLOTS] = [None; MAX_QUOTA_SLOTS];
    merge_hop_quotas_monotonic(&mut effective_quotas, first.quotas())?;

    for idx in 1..hops.len() {
        validate_ceiling_hop_edge(
            &hops[idx - 1],
            &hops[idx],
            expected_deployment,
            ns,
            &mut seen_rev_ids,
        )?;
        merge_hop_quotas_monotonic(&mut effective_quotas, hops[idx].quotas())?;
    }
    let last = hops.last().ok_or(SdkError::ProposalExceedsAuthority)?;
    Ok(AuthorityCeiling {
        namespace_id: ns,
        include: last.body().scope,
        excludes: last.excludes().to_vec(),
        mask: last.body().mask,
        quotas: effective_quotas.into_iter().flatten().collect(),
    })
}

fn validate_ceiling_hop_edge(
    parent: &ParsedSignedHop,
    child: &ParsedSignedHop,
    expected_deployment: &Deployment,
    expected_ns: u16,
    seen_rev_ids: &mut HashSet<ObjectId>,
) -> Result<(), SdkError> {
    let pb = parent.body();
    let cb = child.body();
    let expected_prev =
        digest_slot(pb.parent_suite, DomainId::HopDigest, parent.raw_signed()).into_bytes();
    if &cb.deployment != expected_deployment
        || cb.chain_id != pb.chain_id
        || !seen_rev_ids.insert(cb.revocation_id)
        || !pb.can_delegate
        || cb.parent_kid != public_key_id(&pb.child)
        || cb.parent_suite != pb.child.suite
        || cb.previous != expected_prev
        || child.namespace_id() != expected_ns
        || (cb.mask & !pb.mask) != 0
        || cb.not_before < pb.not_before
        || cb.exp > pb.exp
        || !carve_out_rule_contains(&pb.scope, parent.excludes(), &cb.scope, child.excludes())
        || !parent
            .dependencies()
            .iter()
            .all(|d| child.dependencies().contains(d))
    {
        return Err(SdkError::ProposalExceedsAuthority);
    }
    Ok(())
}

fn merge_hop_quotas_monotonic(
    effective: &mut [Option<QuotaLimit>; MAX_QUOTA_SLOTS],
    hop_quotas: &[QuotaLimit],
) -> Result<(), SdkError> {
    for (slot, eff) in effective.iter_mut().enumerate() {
        let child_q = hop_quotas.iter().find(|q| usize::from(q.slot_id()) == slot);
        match (*eff, child_q) {
            (Some(_), None) => return Err(SdkError::ProposalExceedsAuthority),
            (Some(pq), Some(cq))
                if cq.max_per_call() > pq.max_per_call() || cq.max_total() > pq.max_total() =>
            {
                return Err(SdkError::ProposalExceedsAuthority);
            }
            (_, Some(cq)) => *eff = Some(*cq),
            (None, None) => {}
        }
    }
    Ok(())
}

fn action_matches_target(a: &Action, target: SuggestTarget) -> bool {
    match target {
        SuggestTarget::Filesystem(op) => {
            a.namespace_id == NAMESPACE_FILESYSTEM && a.operation == Some(op)
        }
        SuggestTarget::DomainOp {
            namespace_id,
            op_bit,
        } => a.namespace_id == namespace_id && a.requested_caps == (1u64 << op_bit),
    }
}

#[derive(Default, Clone, Copy)]
struct LineageQuotaAccumulator {
    settled: [u64; MAX_QUOTA_SLOTS],
    unresolved: [u64; MAX_QUOTA_SLOTS],
}

impl Dataset<'_> {
    pub fn tasks(&self) -> impl Iterator<Item = &Task> {
        self.tasks.values()
    }
    pub fn outside(&self) -> usize {
        self.outside
    }
    pub fn partition(&self) -> PartitionSummary {
        self.partition
    }
    pub fn mapping_digest(&self) -> &str {
        &self.mapping
    }
    pub fn uncovered_actions(&self) -> &[u64] {
        &self.uncovered_actions
    }

    pub fn suggest(&self, operation: CallOperation) -> Result<Suggestion, SdkError> {
        self.suggest_with_options(operation, false)
    }

    pub fn suggest_with_options(
        &self,
        operation: CallOperation,
        include_writes: bool,
    ) -> Result<Suggestion, SdkError> {
        self.suggest_v2(
            SuggestTarget::Filesystem(operation),
            &SuggestOptions {
                include_writes,
                synthesize_carve_outs: false,
                synthesize_quotas: false,
                inventory: None,
                within_grant_chain: None,
            },
        )
    }

    /// Synthesize a least-privilege single-leaf `Proposal` across `FsPath` (`namespace_id = 1`) or
    /// `ResourcePath` (`namespace_id >= 2`), optionally synthesizing `Include \ {Excludes}` carve-outs
    /// from `--inventory`, empirical 2-slot `QuotaLimit` bounds, and intersecting against `--within-grant` (`Spec 0022 §3.1.2`).
    pub fn suggest_v2(
        &self,
        target: SuggestTarget,
        opts: &SuggestOptions<'_>,
    ) -> Result<Suggestion, SdkError> {
        let ceiling = self.validate_suggest_preconditions(target, opts)?;
        let first = self.examples[0].action;
        let expected = baseline(first);
        let acc = self.collect_suggest_demand(target, &expected)?;
        let (scope, carve_out, excludes) = resolve_suggested_scope_and_excludes(
            target,
            first,
            &acc.demand.distinct,
            opts,
            ceiling.as_ref(),
        )?;
        let quota_demand = synthesize_slot_quotas(
            first,
            &acc.max_per_call,
            &acc.lineage_totals,
            ceiling.as_ref(),
            opts.synthesize_quotas,
        )?;
        let quotas: Vec<QuotaLimit> = quota_demand
            .iter()
            .map(|sq| QuotaLimit::new(sq.slot, sq.max_per_call, sq.max_total))
            .collect::<Result<Vec<_>, _>>()?;
        let proposal = build_suggested_proposal(
            ProposalBuildMeta {
                subject: self.subject.clone(),
                baseline: expected,
                target,
                first,
                ceiling: ceiling.as_ref(),
                opts,
            },
            scope,
            excludes,
            quotas,
        )?;
        verify_proposal_against_ceiling_and_first(&proposal, ceiling.as_ref(), first)?;
        Ok(Suggestion {
            proposal,
            current: *first.leaf_scope(),
            operations: acc.demand.operations(),
            distinct: acc.demand.distinct,
            excluded: acc.excluded,
            carve_out,
            quota_demand,
            unresolved_reservation_indices: acc.unresolved_indices,
        })
    }

    fn validate_suggest_preconditions(
        &self,
        target: SuggestTarget,
        opts: &SuggestOptions<'_>,
    ) -> Result<Option<AuthorityCeiling>, SdkError> {
        if let SuggestTarget::Filesystem(CallOperation::WriteFile) = target
            && !opts.include_writes
        {
            return Err(SdkError::InvalidInput(
                "writes are outside suggestion scope (pass --include-writes to size write roles)",
            ));
        }
        let ceiling = opts
            .within_grant_chain
            .map(|raw| extract_authority_ceiling(raw, &self.deployment))
            .transpose()?;
        let first = self.examples[0].action;
        if first.namespace_id != target.namespace_id() {
            return Err(SdkError::InvalidInput(
                "recorded actions do not match requested suggestion namespace_id",
            ));
        }
        if let Some(c) = &ceiling
            && c.namespace_id != target.namespace_id()
        {
            return Err(SdkError::ProposalExceedsAuthority);
        }
        Ok(ceiling)
    }

    fn collect_suggest_demand(
        &self,
        target: SuggestTarget,
        expected: &str,
    ) -> Result<CollectedSuggestDemand, SdkError> {
        let mut acc = CollectedSuggestDemand {
            demand: comparison::Demand::new(),
            excluded: BTreeMap::new(),
            max_per_call: [0u64; MAX_QUOTA_SLOTS],
            lineage_totals: BTreeMap::new(),
            seen_quota_ops: HashSet::new(),
            unresolved_indices: Vec::new(),
        };
        if !self.uncovered_actions.is_empty() {
            acc.excluded
                .insert("unanchored", self.uncovered_actions.clone());
        }
        for e in &self.examples {
            let a = e.action;
            if baseline(a) != expected {
                return Err(SdkError::InvalidInput(
                    "mixed authority, select one standing policy and grant shape",
                ));
            }
            if let Some(tag) = classify_action_for_suggest(
                e.task,
                a,
                target,
                self.tasks[&e.task].completed,
                &mut acc,
            ) {
                acc.excluded.entry(tag).or_default().push(a.index);
            }
        }
        Ok(acc)
    }

    pub fn simulate(&self, p: &Proposal) -> Result<Simulation<'_>, SdkError> {
        self.simulate_with_options(p, false)
    }

    pub fn simulate_with_options(
        &self,
        p: &Proposal,
        include_writes: bool,
    ) -> Result<Simulation<'_>, SdkError> {
        if self.subject != p.subject {
            return Err(SdkError::InvalidInput("proposal subject differs"));
        }
        let mut state = SimulationAccumulator::default();
        for e in &self.examples {
            let a = e.action;
            if baseline(a) != p.baseline {
                return Err(SdkError::BaselineChanged);
            }
            state.observe_action(
                e.task,
                a,
                self.tasks[&e.task].session.as_str(),
                p,
                include_writes,
            )?;
        }
        Ok(state.into_simulation())
    }
}

struct CollectedSuggestDemand {
    demand: comparison::Demand<(ObjectId, [u8; 32], GrantId, ObjectId), ResourceScope>,
    excluded: BTreeMap<&'static str, Vec<u64>>,
    max_per_call: [u64; MAX_QUOTA_SLOTS],
    lineage_totals: BTreeMap<(u64, GrantId), LineageQuotaAccumulator>,
    seen_quota_ops: HashSet<(u64, GrantId, ObjectId)>,
    unresolved_indices: Vec<u64>,
}

#[derive(Default)]
struct SimulationAccumulator<'a> {
    comparison: Comparison,
    rows: Vec<Difference<'a>>,
    wider: bool,
    new_deny_by_reason: BTreeMap<String, usize>,
    sim_quota_by_grant: BTreeMap<(u64, GrantId), [u64; MAX_QUOTA_SLOTS]>,
    seen_settled_ops: HashSet<(u64, GrantId, ObjectId)>,
}

impl<'a> SimulationAccumulator<'a> {
    fn observe_action(
        &mut self,
        task_id: u64,
        a: &'a Action,
        session: &'a str,
        p: &Proposal,
        include_writes: bool,
    ) -> Result<(), SdkError> {
        self.wider |= proposal_expands_leaf(a, p);
        let leaf_idx = leaf(a);
        let hop_quota_before = self.load_hop_quota_before(task_id, a, leaf_idx);
        let quota_before = hop_quota_before[leaf_idx];
        let skipped_write = !include_writes
            && a.namespace_id == NAMESPACE_FILESYSTEM
            && a.operation == Some(CallOperation::WriteFile);
        let result = if skipped_write {
            None
        } else {
            Some(hypothetical(a, p, Some(hop_quota_before))?)
        };
        if let Some((true, _)) = result {
            advance_simulated_quota(
                task_id,
                a,
                leaf_idx,
                &mut self.sim_quota_by_grant,
                &mut self.seen_settled_ops,
            );
        }
        let independent =
            self.comparison.first_divergence.is_some() || self.comparison.incomparable != 0;
        let change = self.comparison.observe(
            a.index,
            a.decision == DecisionKind::Allow,
            result.map(|v| v.0),
        );
        if change == Change::NewDeny
            && let Some((_, reason)) = result
        {
            *self
                .new_deny_by_reason
                .entry(format!("{reason:?}"))
                .or_insert(0) += 1;
        }
        self.rows.push(Difference {
            action: a,
            session,
            change,
            hypothetical: result.map(|v| v.1),
            independent,
            simulated_leaf_quota_before: quota_before,
        });
        Ok(())
    }

    fn load_hop_quota_before(
        &self,
        task_id: u64,
        a: &Action,
        leaf_idx: usize,
    ) -> [[u64; MAX_QUOTA_SLOTS]; MAX_HOPS] {
        let mut hop_used = [[0u64; MAX_QUOTA_SLOTS]; MAX_HOPS];
        for (h, slot) in hop_used.iter_mut().enumerate().take(leaf_idx + 1) {
            if let Some(&gid) = a.grants.get(h)
                && let Some(&u) = self.sim_quota_by_grant.get(&(task_id, gid))
            {
                *slot = u;
            }
        }
        hop_used
    }

    fn into_simulation(self) -> Simulation<'a> {
        Simulation {
            comparison: self.comparison,
            rows: self.rows,
            wider: self.wider,
            new_deny_by_reason: self.new_deny_by_reason,
        }
    }
}

fn leaf_grant_id(a: &Action) -> GrantId {
    a.grants.get(leaf(a)).copied().unwrap_or([0u8; 64])
}

fn classify_action_for_suggest(
    task_id: u64,
    a: &Action,
    target: SuggestTarget,
    task_completed: bool,
    acc: &mut CollectedSuggestDemand,
) -> Option<&'static str> {
    if !action_matches_target(a, target) {
        return Some("different_operation");
    }
    match a.progress {
        Progress::Denied(_) => Some("denied"),
        Progress::Pending => {
            record_unresolved_quota_exposure(task_id, a, acc);
            Some("pending")
        }
        Progress::Claimed { .. } => {
            record_unresolved_quota_exposure(task_id, a, acc);
            Some("claimed")
        }
        Progress::Reported { outcome, .. } | Progress::Reconciled { outcome, .. } => {
            classify_reported_outcome(task_id, a, outcome, task_completed, acc)
        }
    }
}

fn classify_reported_outcome(
    task_id: u64,
    a: &Action,
    outcome: ExecOutcome,
    task_completed: bool,
    acc: &mut CollectedSuggestDemand,
) -> Option<&'static str> {
    match outcome {
        ExecOutcome::Failed => Some("failed"),
        ExecOutcome::TimedOut => {
            record_unresolved_quota_exposure(task_id, a, acc);
            Some("timed_out")
        }
        ExecOutcome::NotExecuted => Some("cancelled"),
        ExecOutcome::PreconditionFailed => Some("precondition_failed"),
        ExecOutcome::Unknown => {
            record_unresolved_quota_exposure(task_id, a, acc);
            Some("unknown")
        }
        ExecOutcome::Succeeded if !task_completed => Some("incomplete_task"),
        ExecOutcome::Succeeded => record_succeeded_demand(task_id, a, acc),
    }
}

fn record_succeeded_demand(
    task_id: u64,
    a: &Action,
    acc: &mut CollectedSuggestDemand,
) -> Option<&'static str> {
    let lgid = leaf_grant_id(a);
    let op_key = (a.chain, a.leaf, lgid, a.operation_id);
    if !acc.demand.record(op_key, *a.resource()) {
        return Some("retry");
    }
    let cost = a.req_cost();
    let entry = acc.lineage_totals.entry((task_id, lgid)).or_default();
    for (s, &c) in cost.iter().enumerate() {
        acc.max_per_call[s] = acc.max_per_call[s].max(c);
        entry.settled[s] = entry.settled[s].saturating_add(c);
    }
    None
}

fn record_unresolved_quota_exposure(task_id: u64, a: &Action, acc: &mut CollectedSuggestDemand) {
    let cost = a.req_cost();
    if cost == [0; MAX_QUOTA_SLOTS] {
        return;
    }
    let lgid = leaf_grant_id(a);
    acc.unresolved_indices.push(a.index);
    if acc.seen_quota_ops.insert((task_id, lgid, a.operation_id)) {
        let entry = acc.lineage_totals.entry((task_id, lgid)).or_default();
        for (s, &c) in cost.iter().enumerate() {
            entry.unresolved[s] = entry.unresolved[s].saturating_add(c);
        }
    }
}

fn resolve_suggested_scope_and_excludes(
    target: SuggestTarget,
    first: &Action,
    distinct: &HashSet<ResourceScope>,
    opts: &SuggestOptions<'_>,
    ceiling: Option<&AuthorityCeiling>,
) -> Result<(ResourceScope, Option<InventoryCarveOut>, Vec<ResourceScope>), SdkError> {
    let scope = filesystem::cover(distinct)?;
    if !first.leaf_scope().contains(&scope) {
        return Err(SdkError::InvalidInput("no common authorized scope"));
    }
    let ceiling_excludes = merge_mandatory_excludes(first, ceiling)?;
    let carve_out = build_suggestion_carve_out(target, &scope, distinct, opts, &ceiling_excludes)?;
    let excludes = carve_out.as_ref().map_or_else(
        || narrow_existing_excludes(&scope, &ceiling_excludes),
        |c| Ok(c.excludes.clone()),
    )?;
    Ok((scope, carve_out, excludes))
}

fn merge_mandatory_excludes(
    first: &Action,
    ceiling: Option<&AuthorityCeiling>,
) -> Result<Vec<ResourceScope>, SdkError> {
    let mut all = first.leaf_excludes();
    if let Some(c) = ceiling {
        all.extend_from_slice(&c.excludes);
    }
    Ok(all)
}

fn narrow_existing_excludes(
    scope: &ResourceScope,
    raw_excludes: &[ResourceScope],
) -> Result<Vec<ResourceScope>, SdkError> {
    let mut relevant = Vec::new();
    for ex in raw_excludes {
        if scope.contains(ex) && scope != ex {
            relevant.push(*ex);
        } else if ex.contains(scope) {
            return Err(SdkError::ProposalExceedsAuthority);
        }
    }
    filesystem::canonicalize_exclude_set(scope, relevant)
}

fn build_suggestion_carve_out(
    target: SuggestTarget,
    scope: &ResourceScope,
    distinct: &HashSet<ResourceScope>,
    opts: &SuggestOptions<'_>,
    ceiling_excludes: &[ResourceScope],
) -> Result<Option<InventoryCarveOut>, SdkError> {
    let Some(inv) = opts.inventory else {
        return Ok(None);
    };
    let listing_mode = match target {
        SuggestTarget::Filesystem(CallOperation::ListDirectory) => Some(true),
        SuggestTarget::Filesystem(CallOperation::ReadFile) => Some(false),
        SuggestTarget::Filesystem(CallOperation::WriteFile) if opts.synthesize_carve_outs => {
            Some(false)
        }
        SuggestTarget::Filesystem(CallOperation::WriteFile) => {
            return Err(SdkError::InvalidInput("unsupported inventory operation"));
        }
        SuggestTarget::DomainOp { .. } => Some(false),
    };
    if !opts.synthesize_carve_outs {
        let extra = match target {
            SuggestTarget::Filesystem(op) => extras(op, scope, distinct, inv)?,
            SuggestTarget::DomainOp { .. } => {
                synthesize_carve_outs(scope, distinct, inv, listing_mode, ceiling_excludes)?
                    .uncarved_additional
            }
        };
        return Ok(Some(InventoryCarveOut {
            remaining_additional: extra.clone(),
            uncarved_additional: extra,
            excludes: Vec::new(),
        }));
    }
    Ok(Some(synthesize_carve_outs(
        scope,
        distinct,
        inv,
        listing_mode,
        ceiling_excludes,
    )?))
}

fn synthesize_slot_quotas(
    first: &Action,
    max_per_call: &[u64; MAX_QUOTA_SLOTS],
    lineage_totals: &BTreeMap<(u64, GrantId), LineageQuotaAccumulator>,
    ceiling: Option<&AuthorityCeiling>,
    force_synthesize: bool,
) -> Result<Vec<SynthesizedSlotQuota>, SdkError> {
    let existing_leaf = first.leaf_quotas();
    let has_recorded_quotas = !existing_leaf.is_empty()
        || ceiling.is_some_and(|c| !c.quotas.is_empty())
        || force_synthesize;
    if !has_recorded_quotas {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for (slot, &slot_per_call) in max_per_call.iter().enumerate() {
        if let Some(sq) = synthesize_single_slot_quota(
            slot,
            slot_per_call,
            lineage_totals,
            &existing_leaf,
            ceiling,
        )? {
            out.push(sq);
        }
    }
    Ok(out)
}

fn synthesize_single_slot_quota(
    slot: usize,
    slot_per_call: u64,
    lineage_totals: &BTreeMap<(u64, GrantId), LineageQuotaAccumulator>,
    existing_leaf: &[QuotaLimit],
    ceiling: Option<&AuthorityCeiling>,
) -> Result<Option<SynthesizedSlotQuota>, SdkError> {
    let slot_u8 = slot as u8;
    let max_settled = lineage_totals
        .values()
        .map(|acc| acc.settled[slot])
        .max()
        .unwrap_or(0);
    let max_unresolved = lineage_totals
        .values()
        .map(|acc| acc.unresolved[slot])
        .max()
        .unwrap_or(0);
    let max_combined = lineage_totals
        .values()
        .map(|acc| acc.settled[slot].saturating_add(acc.unresolved[slot]))
        .max()
        .unwrap_or(0);
    let existing_slot = existing_leaf
        .iter()
        .find(|q| usize::from(q.slot_id()) == slot);
    let ceiling_slot =
        ceiling.and_then(|c| c.quotas.iter().find(|q| usize::from(q.slot_id()) == slot));
    if slot_per_call == 0 && max_combined == 0 {
        return Ok(ceiling_slot
            .or(existing_slot)
            .map(|req_q| SynthesizedSlotQuota {
                slot: slot_u8,
                max_per_call: 1.min(req_q.max_per_call()),
                max_settled: 0,
                max_unresolved_reserved: 0,
                max_total: 1.min(req_q.max_total()),
                headroom: 0,
            }));
    }
    let per_call = slot_per_call.max(1);
    let total = max_combined.max(per_call);
    for bound in [ceiling_slot, existing_slot].into_iter().flatten() {
        if per_call > bound.max_per_call() || total > bound.max_total() {
            return Err(SdkError::ProposalExceedsAuthority);
        }
    }
    Ok(Some(SynthesizedSlotQuota {
        slot: slot_u8,
        max_per_call: per_call,
        max_settled,
        max_unresolved_reserved: max_unresolved,
        max_total: total,
        headroom: 0,
    }))
}

struct ProposalBuildMeta<'a> {
    subject: CanonicalName,
    baseline: String,
    target: SuggestTarget,
    first: &'a Action,
    ceiling: Option<&'a AuthorityCeiling>,
    opts: &'a SuggestOptions<'a>,
}

fn build_suggested_proposal(
    meta: ProposalBuildMeta<'_>,
    scope: ResourceScope,
    excludes: Vec<ResourceScope>,
    quotas: Vec<QuotaLimit>,
) -> Result<Proposal, SdkError> {
    let ceiling_mask = meta.ceiling.map_or(u64::MAX, |c| c.mask);
    match meta.target {
        SuggestTarget::Filesystem(op) => {
            build_filesystem_proposal(meta, op, ceiling_mask, scope, excludes, quotas)
        }
        SuggestTarget::DomainOp {
            namespace_id,
            op_bit,
        } => build_domain_op_proposal(
            meta,
            namespace_id,
            op_bit,
            ceiling_mask,
            scope,
            excludes,
            quotas,
        ),
    }
}

fn build_filesystem_proposal(
    meta: ProposalBuildMeta<'_>,
    op: CallOperation,
    ceiling_mask: u64,
    scope: ResourceScope,
    excludes: Vec<ResourceScope>,
    quotas: Vec<QuotaLimit>,
) -> Result<Proposal, SdkError> {
    let allowed_mask = if meta.opts.include_writes {
        ALL_V1_OPS
    } else {
        READ_LIST
    };
    let mask = leaf_caps(meta.first) & allowed_mask & ceiling_mask;
    if (mask & op.required_mask()) == 0 {
        return Err(SdkError::ProposalExceedsAuthority);
    }
    let needs_v3 = !excludes.is_empty()
        || !quotas.is_empty()
        || meta.opts.synthesize_carve_outs
        || meta.opts.synthesize_quotas
        || meta.ceiling.is_some();
    Ok(Proposal {
        format_version: if needs_v3 { 3 } else { 2 },
        subject: meta.subject,
        baseline: meta.baseline,
        namespace_id: NAMESPACE_FILESYSTEM,
        operation: Some(op),
        op_bit: op_to_bit(op),
        mask,
        scope,
        excludes,
        quotas,
    })
}

fn build_domain_op_proposal(
    meta: ProposalBuildMeta<'_>,
    namespace_id: u16,
    op_bit: u8,
    ceiling_mask: u64,
    scope: ResourceScope,
    excludes: Vec<ResourceScope>,
    quotas: Vec<QuotaLimit>,
) -> Result<Proposal, SdkError> {
    let req = 1u64 << op_bit;
    let (operation, mask) = if namespace_id == NAMESPACE_FILESYSTEM {
        let op = match op_bit {
            0 => CallOperation::ReadFile,
            1 => CallOperation::ListDirectory,
            2 if meta.opts.include_writes => CallOperation::WriteFile,
            _ => return Err(SdkError::InvalidInput("unsupported filesystem op_bit")),
        };
        let allowed = if meta.opts.include_writes {
            ALL_V1_OPS
        } else {
            READ_LIST
        };
        (Some(op), leaf_caps(meta.first) & allowed & ceiling_mask)
    } else {
        (None, leaf_caps(meta.first) & ceiling_mask & req)
    };
    if (mask & req) == 0 {
        return Err(SdkError::ProposalExceedsAuthority);
    }
    Ok(Proposal {
        format_version: 3,
        subject: meta.subject,
        baseline: meta.baseline,
        namespace_id,
        operation,
        op_bit,
        mask,
        scope,
        excludes,
        quotas,
    })
}

fn verify_proposal_against_ceiling_and_first(
    proposal: &Proposal,
    ceiling: Option<&AuthorityCeiling>,
    first: &Action,
) -> Result<(), SdkError> {
    if let Some(c) = ceiling {
        if (proposal.mask & !c.mask) != 0
            || !carve_out_rule_contains(
                &c.include,
                &c.excludes,
                &proposal.scope,
                &proposal.excludes,
            )
        {
            return Err(SdkError::ProposalExceedsAuthority);
        }
        for cq in &c.quotas {
            let Some(pq) = proposal.quotas.iter().find(|q| q.slot_id() == cq.slot_id()) else {
                return Err(SdkError::ProposalExceedsAuthority);
            };
            if pq.max_per_call() > cq.max_per_call() || pq.max_total() > cq.max_total() {
                return Err(SdkError::ProposalExceedsAuthority);
            }
        }
    }
    let _ = hypothetical(first, proposal, Some([[0; MAX_QUOTA_SLOTS]; MAX_HOPS]))?;
    Ok(())
}

fn proposal_expands_leaf(a: &Action, p: &Proposal) -> bool {
    let cur_inc = a.leaf_scope();
    let cur_ex = a.leaf_excludes();
    if !carve_out_rule_contains(cur_inc, &cur_ex, &p.scope, &p.excludes)
        || (p.mask & !leaf_caps(a)) != 0
    {
        return true;
    }
    for cq in a.leaf_quotas() {
        match p.quotas.iter().find(|q| q.slot_id() == cq.slot_id()) {
            None if p.format_version >= 3 => return true,
            Some(pq)
                if pq.max_per_call() > cq.max_per_call() || pq.max_total() > cq.max_total() =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Update simulated per-(session, GrantId) 2-slot `(settled + unresolved_reserved)` pools across
/// every active own hop (`0..=leaf_idx`) along the action's recorded execution lifecycle (`Spec 0019 §2.C`, `Spec 0022 §3.1.3`):
/// - `Succeeded`, `Pending`, `Claimed`, `Unknown`, `TimedOut`, and counterfactual `NewAllow`
///   (`Progress::Denied(_)`, whose execution outcome is unknown) hold the reservation.
/// - `Failed` (`ConfirmedNoEffect`), `NotExecuted`, `PreconditionFailed`, and `Reconciled(Failed)` release it.
fn advance_simulated_quota(
    task_id: u64,
    a: &Action,
    leaf_idx: usize,
    sim_quota_by_grant: &mut BTreeMap<(u64, GrantId), [u64; MAX_QUOTA_SLOTS]>,
    seen_settled_ops: &mut HashSet<(u64, GrantId, ObjectId)>,
) {
    let cost = a.req_cost();
    if cost == [0; MAX_QUOTA_SLOTS] {
        return;
    }
    let retains_charge = match a.progress {
        Progress::Denied(_) | Progress::Pending | Progress::Claimed { .. } => true,
        Progress::Reported { outcome, .. } | Progress::Reconciled { outcome, .. } => {
            matches!(
                outcome,
                ExecOutcome::Succeeded | ExecOutcome::Unknown | ExecOutcome::TimedOut
            )
        }
    };
    if !retains_charge {
        return;
    }
    let lgid = leaf_grant_id(a);
    if !seen_settled_ops.insert((task_id, lgid, a.operation_id)) {
        return;
    }
    for &gid in a.grants.iter().take(leaf_idx + 1) {
        let pool = sim_quota_by_grant
            .entry((task_id, gid))
            .or_insert([0; MAX_QUOTA_SLOTS]);
        for (p_slot, &c) in pool.iter_mut().zip(cost.iter()) {
            *p_slot = p_slot.saturating_add(c);
        }
    }
}
