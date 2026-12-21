//! Offline review of a proposed single-leaf constraint. No grant issuance,
//! signatures, mutation of live state or prediction of future task success.
mod comparison;
mod filesystem;
mod tasks;
use crate::{
    SdkError,
    audit::{Action, EvalRequest, Progress},
};
use capgate_protocol::{
    ActionRequestFields, ActionRequestV2Fields, CallOperation, CanonicalName, DecisionKind,
    EvaluateActionRequestV1, EvaluateActionRequestV2, ExecOutcome, MAX_QUOTA_SLOTS, MatchMode,
    NAMESPACE_FILESYSTEM, ReasonCode, ResourceScope, carve_out_rule_contains, evaluate_action,
    evaluate_action_v2, to_hex, validate_canonical_excludes,
};
pub use comparison::{Change, Comparison};
pub use filesystem::extras;
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, HashSet};
pub use tasks::Task;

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
    subject: CanonicalName,
    tasks: BTreeMap<u64, Task>,
    examples: Vec<Example<'a>>,
    outside: usize,
    partition: PartitionSummary,
    mapping: String,
}

const READ_LIST: u64 =
    CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
const ALL_V1_OPS: u64 = READ_LIST | CallOperation::WriteFile.required_mask();

pub struct Proposal {
    subject: CanonicalName,
    baseline: String,
    operation: CallOperation,
    mask: u64,
    scope: ResourceScope,
}

impl Proposal {
    pub fn subject(&self) -> &CanonicalName {
        &self.subject
    }
    pub fn scope(&self) -> &ResourceScope {
        &self.scope
    }
    pub fn operation(&self) -> CallOperation {
        self.operation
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
        let mode = match self.scope.match_mode() {
            MatchMode::Exact => "exact",
            MatchMode::PrefixSubtree => "prefix",
        };
        format!(
            "format = 2\nsubject = \"{}\"\nbaseline = \"{}\"\noperation = \"{}\"\nleaf_mask = \"{}\"\nkind = \"{}\"\nmatch = \"{}\"\nscope = \"{}\"\n",
            self.subject.as_str(),
            self.baseline,
            self.operation.tool_name(),
            self.mask,
            self.scope.kind() as u8,
            mode,
            self.scope.path_str()
        )
    }
    pub fn parse(text: &str) -> Result<Self, SdkError> {
        Self::parse_with_options(text, false)
    }

    pub fn parse_with_options(text: &str, include_writes: bool) -> Result<Self, SdkError> {
        let mut lines = text.split_terminator('\n');
        if lines.next() != Some("format = 2") {
            return Err(bad_proposal());
        }
        let subject = CanonicalName::parse(next_proposal_field(&mut lines, "subject")?)?;
        let baseline = next_proposal_field(&mut lines, "baseline")?.to_owned();
        if capgate_protocol::parse_lower_hex(&baseline)?.len() != 64 {
            return Err(bad_proposal());
        }
        let (operation, mask) = parse_proposal_operation_and_mask(&mut lines, include_writes)?;
        let scope = parse_proposal_scope(&mut lines)?;
        let p = Self {
            subject,
            baseline,
            operation,
            mask,
            scope,
        };
        if p.encode() != text {
            return Err(bad_proposal());
        }
        Ok(p)
    }
}

fn bad_proposal() -> SdkError {
    SdkError::InvalidInput("expected canonical format 2 proposal")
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
        .and_then(capgate_protocol::ScopeKind::from_u8)
        .ok_or_else(bad_proposal)?;
    let mode = match next_proposal_field(lines, "match")? {
        "exact" => MatchMode::Exact,
        "prefix" => MatchMode::PrefixSubtree,
        _ => return Err(bad_proposal()),
    };
    let raw_scope = next_proposal_field(lines, "scope")?;
    Ok(match kind {
        capgate_protocol::ScopeKind::FsPath => ResourceScope::parse_fs(mode, raw_scope)?,
        capgate_protocol::ScopeKind::ResourcePath => {
            ResourceScope::parse_resource(mode, raw_scope)?
        }
    })
}

pub struct Suggestion {
    pub proposal: Proposal,
    pub current: ResourceScope,
    pub operations: usize,
    pub distinct: HashSet<ResourceScope>,
    pub excluded: BTreeMap<&'static str, Vec<u64>>,
}
pub struct Difference<'a> {
    pub action: &'a Action,
    pub session: &'a str,
    pub change: Change,
    pub hypothetical: Option<ReasonCode>,
    pub independent: bool,
}
pub struct Simulation<'a> {
    pub comparison: Comparison,
    pub rows: Vec<Difference<'a>>,
    pub wider: bool,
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

fn hypothetical(a: &Action, p: &Proposal) -> Result<(bool, ReasonCode), SdkError> {
    let i = leaf(a);
    match &a.request {
        EvalRequest::V1(r) => hypothetical_v1(a, r, p),
        EvalRequest::V2(r) => hypothetical_v2(r, i, p),
    }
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
) -> Result<(bool, ReasonCode), SdkError> {
    let mut caps = *r.hop_caps();
    let mut includes = *r.hop_includes();
    let mut ex_counts = *r.hop_exclude_counts();
    let mut excludes = *r.hop_excludes();
    let narrowed_leaf_ex = narrow_leaf_excludes_v2(&p.scope, &excludes[i], ex_counts[i] as usize)?;
    verify_ancestors_contain_v2(r, i, p, &narrowed_leaf_ex)?;
    caps[i] = p.mask;
    includes[i] = Some(p.scope);
    ex_counts[i] = narrowed_leaf_ex.len() as u8;
    excludes[i] = core::array::from_fn(|j| narrowed_leaf_ex.get(j).copied());
    let request = EvaluateActionRequestV2::new(ActionRequestV2Fields {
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
        hop_quota_active: *r.hop_quota_active(),
        hop_quota_per_call: *r.hop_quota_per_call(),
        hop_quota_total: *r.hop_quota_total(),
        hop_quota_used: *r.hop_quota_used(),
        action_digest: r.action_digest(),
        chain_digest: r.chain_digest(),
    })?;
    let decision = evaluate_action_v2(&request);
    Ok((decision.decision == DecisionKind::Allow, decision.reason))
}

fn narrow_leaf_excludes_v2(
    scope: &ResourceScope,
    leaf_excludes: &[Option<ResourceScope>],
    orig_ex_cnt: usize,
) -> Result<Vec<ResourceScope>, SdkError> {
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
    narrowed_leaf_ex: &[ResourceScope],
) -> Result<(), SdkError> {
    for ancestor in 0..i.max(1) {
        let anc_inc = r.hop_includes()[ancestor].ok_or(SdkError::ProposalExceedsAuthority)?;
        let mut anc_ex = Vec::with_capacity(r.hop_exclude_counts()[ancestor] as usize);
        for j in 0..r.hop_exclude_counts()[ancestor] as usize {
            anc_ex.push(r.hop_excludes()[ancestor][j].ok_or(SdkError::ProposalExceedsAuthority)?);
        }
        if p.mask & !r.hop_caps()[ancestor] != 0
            || !carve_out_rule_contains(&anc_inc, &anc_ex, &p.scope, narrowed_leaf_ex)
        {
            return Err(SdkError::ProposalExceedsAuthority);
        }
    }
    Ok(())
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
    pub fn suggest(&self, operation: CallOperation) -> Result<Suggestion, SdkError> {
        self.suggest_with_options(operation, false)
    }

    pub fn suggest_with_options(
        &self,
        operation: CallOperation,
        include_writes: bool,
    ) -> Result<Suggestion, SdkError> {
        if !include_writes && operation == CallOperation::WriteFile {
            return Err(SdkError::InvalidInput(
                "writes are outside suggestion scope (pass --include-writes to size write roles)",
            ));
        }
        let first = self.examples[0].action;
        if first.namespace_id != NAMESPACE_FILESYSTEM {
            return Err(SdkError::InvalidInput(
                "non-filesystem namespace outside filesystem policy suggestion scope",
            ));
        }
        let expected = baseline(first);
        let mut demand = comparison::Demand::new();
        let mut excluded = BTreeMap::<_, Vec<u64>>::new();
        for e in &self.examples {
            let a = e.action;
            if baseline(a) != expected {
                return Err(SdkError::InvalidInput(
                    "mixed authority, select one standing policy and grant shape",
                ));
            }
            let reason = match a.progress {
                _ if a.namespace_id != NAMESPACE_FILESYSTEM || a.operation != Some(operation) => {
                    "different_operation"
                }
                Progress::Denied(_) => "denied",
                Progress::Pending => "pending",
                Progress::Claimed { .. } => "claimed",
                Progress::Reported { outcome, .. } | Progress::Reconciled { outcome, .. } => {
                    match outcome {
                        ExecOutcome::Failed => "failed",
                        ExecOutcome::TimedOut => "timed_out",
                        ExecOutcome::NotExecuted => "cancelled",
                        ExecOutcome::PreconditionFailed => "precondition_failed",
                        ExecOutcome::Unknown => "unknown",
                        ExecOutcome::Succeeded if !self.tasks[&e.task].completed => {
                            "incomplete_task"
                        }
                        ExecOutcome::Succeeded => {
                            if demand.record((a.chain, a.leaf, a.operation_id), *a.resource()) {
                                continue;
                            }
                            "retry"
                        }
                    }
                }
            };
            excluded.entry(reason).or_default().push(a.index);
        }
        let scope = filesystem::cover(&demand.distinct)?;
        if !first.leaf_scope().contains(&scope) {
            return Err(SdkError::InvalidInput("no common authorized scope"));
        }
        let allowed_mask = if include_writes {
            ALL_V1_OPS
        } else {
            READ_LIST
        };
        let proposal = Proposal {
            subject: self.subject.clone(),
            baseline: expected,
            mask: leaf_caps(first) & allowed_mask,
            operation,
            scope,
        };
        hypothetical(first, &proposal)?;
        Ok(Suggestion {
            proposal,
            current: *first.leaf_scope(),
            operations: demand.operations(),
            distinct: demand.distinct,
            excluded,
        })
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
        let mut comparison = Comparison::default();
        let mut rows = Vec::new();
        let mut wider = false;
        for e in &self.examples {
            let a = e.action;
            if baseline(a) != p.baseline {
                return Err(SdkError::BaselineChanged);
            }
            wider |= !a.leaf_scope().contains(&p.scope) || p.mask & !leaf_caps(a) != 0;
            let result = if !include_writes && a.operation == Some(CallOperation::WriteFile) {
                None
            } else {
                Some(hypothetical(a, p)?)
            };
            let independent = comparison.first_divergence.is_some() || comparison.incomparable != 0;
            let change = comparison.observe(
                a.index,
                a.decision == DecisionKind::Allow,
                result.map(|v| v.0),
            );
            rows.push(Difference {
                action: a,
                session: self.tasks[&e.task].session.as_str(),
                change,
                hypothetical: result.map(|v| v.1),
                independent,
            });
        }
        Ok(Simulation {
            comparison,
            rows,
            wider,
        })
    }
}
