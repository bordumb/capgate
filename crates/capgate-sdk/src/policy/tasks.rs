use super::{Dataset, Example, PartitionSummary, digest};
use crate::{SdkError, audit::Investigation};
use capgate_protocol::{CanonicalName, parse_lower_hex, to_hex};
use std::collections::{BTreeMap, BTreeSet};

pub struct Task {
    pub session: CanonicalName,
    pub variant: CanonicalName,
    pub completed: bool,
    pub first: u64,
    pub last: u64,
    pub from: u64,
    pub until: u64,
    leaf: [u8; 32],
    held_out: bool,
}

fn number(v: &str) -> Result<u64, SdkError> {
    v.parse()
        .ok()
        .filter(|n: &u64| n.to_string() == v)
        .ok_or(SdkError::InvalidInput("noncanonical task bound"))
}

fn parse(
    text: &str,
    audit: &Investigation,
    subject: &CanonicalName,
) -> Result<BTreeMap<u64, Task>, SdkError> {
    let mut lines = text
        .strip_suffix('\n')
        .ok_or(SdkError::InvalidInput("task map must end in LF"))?
        .split('\n');
    if lines.next() != Some(to_hex(&audit.inputs().journal).as_str()) {
        return Err(SdkError::InvalidInput("task map does not pin this journal"));
    }
    let mut tasks = BTreeMap::new();
    let mut sessions = BTreeSet::new();
    let mut prev = 0;
    for line in lines {
        let fields: Vec<_> = line.split(' ').collect();
        let [
            role,
            session,
            variant,
            leaf,
            first,
            last,
            from,
            until,
            result,
            set,
        ] = fields.as_slice()
        else {
            return Err(SdkError::InvalidInput("expected ten task fields"));
        };
        let role = CanonicalName::parse(role)?;
        if !sessions.insert(*session) {
            return Err(SdkError::InvalidInput("duplicate task session"));
        }
        let t = Task {
            session: CanonicalName::parse(session)?,
            variant: CanonicalName::parse(variant)?,
            leaf: parse_lower_hex(leaf)?
                .try_into()
                .map_err(|_| SdkError::InvalidInput("invalid principal"))?,
            first: number(first)?,
            last: number(last)?,
            from: number(from)?,
            until: number(until)?,
            completed: match *result {
                "passed" => true,
                "incomplete" => false,
                _ => return Err(SdkError::InvalidInput("expected passed or incomplete")),
            },
            held_out: match *set {
                "training" => false,
                "held-out" => true,
                _ => return Err(SdkError::InvalidInput("expected training or held-out")),
            },
        };
        if t.first <= prev
            || t.last < t.first
            || t.last > audit.report().record_count
            || t.until <= t.from
        {
            return Err(SdkError::InvalidInput(
                "overlapping, unordered or invalid task range",
            ));
        }
        prev = t.last;
        // Apply selection only after validating the shared range and session namespace.
        if role == *subject {
            tasks.insert(t.first, t);
        }
    }
    Ok(tasks)
}

impl<'a> Dataset<'a> {
    /// Select mapped tasks requiring an anchored journal with zero unanchored suffix records (`Spec 0008`).
    pub fn select(
        audit: &'a Investigation,
        subject: CanonicalName,
        mapping: &str,
        held_out: bool,
    ) -> Result<Self, SdkError> {
        Self::select_inner(audit, subject, mapping, held_out, false)
    }

    /// Select mapped tasks over the anchored prefix while excluding and disclosing any unanchored
    /// suffix records (`Spec 0022 §3.1.1`). Still requires at least one independent checkpoint anchor,
    /// fails closed if any mapped task straddles the checkpoint anchor boundary, and omits tasks
    /// situated in the unanchored suffix from `selection`.
    pub fn select_anchored_prefix(
        audit: &'a Investigation,
        subject: CanonicalName,
        mapping: &str,
        held_out: bool,
    ) -> Result<Self, SdkError> {
        Self::select_inner(audit, subject, mapping, held_out, true)
    }

    fn select_inner(
        audit: &'a Investigation,
        subject: CanonicalName,
        mapping: &str,
        held_out: bool,
        allow_unanchored_suffix: bool,
    ) -> Result<Self, SdkError> {
        if audit.redacted().is_some() {
            return Err(SdkError::InvalidInput(
                "policy suggest and policy simulate require an unredacted audit bundle",
            ));
        }
        let (anchored_head, uncovered_index_range) =
            anchored_head_and_uncovered(audit, allow_unanchored_suffix)?;
        let tasks = parse(mapping, audit, &subject)?;
        let tally = partition_actions_by_tasks(audit, &tasks, held_out, anchored_head)?;
        if tally.seen.len() != tasks.len() || tasks.is_empty() {
            return Err(SdkError::NoTaskEvidence);
        }
        let (anchored_tasks, training_tasks, held_out_tasks) =
            filter_anchored_tasks(tasks, anchored_head, held_out, tally.examples.is_empty())?;
        let partition = PartitionSummary {
            held_out_selected: held_out,
            training_tasks,
            held_out_tasks,
            selected_actions: tally.examples.len(),
            other_partition_actions: tally.other_partition_actions,
            unmapped_actions: tally.unmapped_actions,
            uncovered_index_range,
        };
        Ok(Self {
            deployment: audit.deployment().clone(),
            subject,
            tasks: anchored_tasks
                .into_iter()
                .filter(|(_, t)| t.held_out == held_out)
                .collect(),
            examples: tally.examples,
            outside: tally.unmapped_actions
                + tally.other_partition_actions
                + tally.uncovered_actions.len(),
            partition,
            mapping: digest(mapping.as_bytes()),
            uncovered_actions: tally.uncovered_actions,
        })
    }
}

fn anchored_head_and_uncovered(
    audit: &Investigation,
    allow_unanchored_suffix: bool,
) -> Result<(u64, Option<(u64, u64)>), SdkError> {
    let rep = audit.report();
    if !rep.anchored || (!allow_unanchored_suffix && rep.unanchored_suffix_records != 0) {
        return Err(SdkError::Evidence(format!(
            "final anchor required, {} records uncovered",
            rep.unanchored_suffix_records
        )));
    }
    let anchored_head = rep.record_count - rep.unanchored_suffix_records;
    let range =
        (rep.unanchored_suffix_records > 0).then_some((anchored_head + 1, rep.record_count));
    Ok((anchored_head, range))
}

fn filter_anchored_tasks(
    tasks: BTreeMap<u64, Task>,
    anchored_head: u64,
    held_out: bool,
    empty_examples: bool,
) -> Result<(BTreeMap<u64, Task>, usize, usize), SdkError> {
    for t in tasks.values() {
        if t.first <= anchored_head && t.last > anchored_head {
            return Err(SdkError::InvalidInput(
                "mapped task straddles checkpoint anchor boundary",
            ));
        }
    }
    let anchored_tasks: BTreeMap<u64, Task> = tasks
        .into_iter()
        .filter(|(_, t)| t.last <= anchored_head)
        .collect();
    let training_tasks = anchored_tasks.values().filter(|t| !t.held_out).count();
    let held_out_tasks = anchored_tasks.values().filter(|t| t.held_out).count();
    if empty_examples {
        return Err(SdkError::EmptyTaskPartition {
            partition: if held_out { "held-out" } else { "training" },
            other_partition_tasks: if held_out {
                training_tasks
            } else {
                held_out_tasks
            },
        });
    }
    Ok((anchored_tasks, training_tasks, held_out_tasks))
}

struct TaskActionTally<'a> {
    examples: Vec<Example<'a>>,
    uncovered_actions: Vec<u64>,
    seen: BTreeSet<u64>,
    unmapped_actions: usize,
    other_partition_actions: usize,
}

fn partition_actions_by_tasks<'a>(
    audit: &'a Investigation,
    tasks: &BTreeMap<u64, Task>,
    held_out: bool,
    anchored_head: u64,
) -> Result<TaskActionTally<'a>, SdkError> {
    let mut examples = Vec::new();
    let mut uncovered_actions = Vec::new();
    let mut seen = BTreeSet::new();
    let mut unmapped_actions = 0;
    let mut other_partition_actions = 0;
    for action in audit.actions() {
        let Some((_, t)) = tasks
            .range(..=action.index)
            .next_back()
            .filter(|(_, t)| action.index <= t.last)
        else {
            if action.index > anchored_head {
                uncovered_actions.push(action.index);
            } else {
                unmapped_actions += 1;
            }
            continue;
        };
        if action.leaf != t.leaf || !(t.from..t.until).contains(&action.recorded_at) {
            return Err(SdkError::UnmappedPrincipal {
                record: action.index,
            });
        }
        seen.insert(t.first);
        if action.index > anchored_head {
            if t.held_out == held_out {
                uncovered_actions.push(action.index);
            } else {
                other_partition_actions += 1;
            }
            continue;
        }
        if t.held_out == held_out {
            examples.push(Example {
                action,
                task: t.first,
            });
        } else {
            other_partition_actions += 1;
        }
    }
    Ok(TaskActionTally {
        examples,
        uncovered_actions,
        seen,
        unmapped_actions,
        other_partition_actions,
    })
}
