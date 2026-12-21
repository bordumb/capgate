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
    /// The operator controls the independent mapping and completion evidence.
    /// Never infer either from caller labels or a successful read.
    pub fn select(
        audit: &'a Investigation,
        subject: CanonicalName,
        mapping: &str,
        held_out: bool,
    ) -> Result<Self, SdkError> {
        if !audit.report().anchored || audit.report().unanchored_suffix_records != 0 {
            return Err(SdkError::Evidence(format!(
                "final anchor required, {} records uncovered",
                audit.report().unanchored_suffix_records
            )));
        }
        let tasks = parse(mapping, audit, &subject)?;
        let training_tasks = tasks.values().filter(|t| !t.held_out).count();
        let held_out_tasks = tasks.values().filter(|t| t.held_out).count();
        let mut examples = Vec::new();
        let mut seen = BTreeSet::new();
        let mut unmapped_actions = 0;
        let mut other_partition_actions = 0;
        for action in audit.actions() {
            let Some((_, t)) = tasks
                .range(..=action.index)
                .next_back()
                .filter(|(_, t)| action.index <= t.last)
            else {
                unmapped_actions += 1;
                continue;
            };
            if action.leaf != t.leaf || !(t.from..t.until).contains(&action.recorded_at) {
                return Err(SdkError::UnmappedPrincipal {
                    record: action.index,
                });
            }
            seen.insert(t.first);
            if t.held_out == held_out {
                examples.push(Example {
                    action,
                    task: t.first,
                });
            } else {
                other_partition_actions += 1;
            }
        }
        if seen.len() != tasks.len() || tasks.is_empty() {
            return Err(SdkError::NoTaskEvidence);
        }
        if examples.is_empty() {
            return Err(SdkError::EmptyTaskPartition {
                partition: if held_out { "held-out" } else { "training" },
                other_partition_tasks: if held_out {
                    training_tasks
                } else {
                    held_out_tasks
                },
            });
        }
        let partition = PartitionSummary {
            held_out_selected: held_out,
            training_tasks,
            held_out_tasks,
            selected_actions: examples.len(),
            other_partition_actions,
            unmapped_actions,
        };
        Ok(Self {
            subject,
            tasks: tasks
                .into_iter()
                .filter(|(_, t)| t.held_out == held_out)
                .collect(),
            examples,
            outside: unmapped_actions + other_partition_actions,
            partition,
            mapping: digest(mapping.as_bytes()),
        })
    }
}
