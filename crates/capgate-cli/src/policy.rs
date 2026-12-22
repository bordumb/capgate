//! Review-only policy adapter (`Spec 0008` & `Spec 0022 §3.1`).
//! The sole file creation is an explicit, exclusive proposal destination.
//! Output is local, path disclosure opt-in.
use super::{CliResult, args::ParsedArgs, audit};
use capgate_protocol::{CallOperation, CanonicalName, MatchMode, NAMESPACE_FILESYSTEM, to_hex};
use capgate_sdk::{
    UnitCatalog,
    policy::{Dataset, Proposal, SuggestOptions, SuggestTarget, digest},
    read_input,
};
use serde_json::{Value, json};
use std::{fs::OpenOptions, io::Write, path::Path};

fn save(path: &Path, bytes: &[u8]) -> CliResult<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn load_unit_catalog(p: &ParsedArgs) -> CliResult<UnitCatalog> {
    match p.opt_path("--unit-catalog") {
        Some(path) => {
            let raw = read_input(path)?;
            Ok(UnitCatalog::parse(std::str::from_utf8(&raw)?)?)
        }
        None => Ok(UnitCatalog::new()),
    }
}

fn parse_suggest_target(p: &ParsedArgs) -> CliResult<(SuggestTarget, bool)> {
    let ns_opt = p.opt_number("--namespace")?;
    let op_bit_opt = p.opt_number("--op-bit")?;
    let op_name_opt = p.opt("--operation");

    if op_name_opt.is_some() && op_bit_opt.is_some() {
        return Err("specify either --operation or --op-bit, not both".into());
    }
    if let Some(ns_u64) = ns_opt {
        let namespace_id = u16::try_from(ns_u64)
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("--namespace must be in 1..=65535 (got {ns_u64})"))?;
        if namespace_id != NAMESPACE_FILESYSTEM && op_name_opt.is_some() {
            return Err(
                "--operation applies only to --namespace 1; use --op-bit for external namespaces"
                    .into(),
            );
        }
        if let Some(bit_u64) = op_bit_opt {
            let op_bit = u8::try_from(bit_u64)
                .ok()
                .filter(|&b| b < 64)
                .ok_or_else(|| format!("--op-bit must be in 0..=63 (got {bit_u64})"))?;
            return Ok((
                SuggestTarget::DomainOp {
                    namespace_id,
                    op_bit,
                },
                true,
            ));
        }
        if namespace_id == NAMESPACE_FILESYSTEM {
            let op = CallOperation::from_tool_name(op_name_opt.unwrap_or("read_file"))
                .ok_or("unsupported operation")?;
            return Ok((SuggestTarget::Filesystem(op), false));
        }
        return Err("missing --op-bit for external --namespace".into());
    }
    if let Some(bit_u64) = op_bit_opt {
        let op_bit = u8::try_from(bit_u64)
            .ok()
            .filter(|&b| b < 64)
            .ok_or_else(|| format!("--op-bit must be in 0..=63 (got {bit_u64})"))?;
        return Ok((
            SuggestTarget::DomainOp {
                namespace_id: NAMESPACE_FILESYSTEM,
                op_bit,
            },
            true,
        ));
    }
    let op = CallOperation::from_tool_name(op_name_opt.unwrap_or("read_file"))
        .ok_or("unsupported operation")?;
    Ok((SuggestTarget::Filesystem(op), false))
}

fn format_candidate_quotas_json(
    suggestion: &capgate_sdk::policy::Suggestion,
    units: &UnitCatalog,
) -> Vec<Value> {
    let ns = suggestion.proposal.namespace_id();
    suggestion
        .quota_demand
        .iter()
        .map(|sq| {
            json!({
                "slot": sq.slot,
                "unit": units.unit_label(ns, sq.slot),
                "max_per_call": sq.max_per_call,
                "max_settled": sq.max_settled,
                "max_unresolved_reserved": sq.max_unresolved_reserved,
                "max_total": sq.max_total,
                "headroom": sq.headroom,
            })
        })
        .collect()
}

fn format_suggestion_json(
    suggestion: &capgate_sdk::policy::Suggestion,
    units: &UnitCatalog,
    paths: bool,
    include_writes: bool,
    inventory_bytes: Option<&[u8]>,
    within_grant_bytes: Option<&[u8]>,
    encoded_bytes: &str,
) -> Value {
    let proposal = &suggestion.proposal;
    let candidate_excludes: Vec<Value> = proposal
        .excludes()
        .iter()
        .map(|ex| json!({"match": format!("{:?}", ex.match_mode()), "scope": paths.then_some(ex.path_str())}))
        .collect();
    let candidate_quotas = format_candidate_quotas_json(suggestion, units);
    let (additional_objects, additional_paths, uncarved_objects) = match &suggestion.carve_out {
        Some(co) => (
            Some(co.remaining_additional.len()),
            paths.then(|| co.remaining_additional.clone()),
            Some(co.uncarved_additional.len()),
        ),
        None => (None, None, None),
    };
    json!({
        "format_version": proposal.format_version(),
        "namespace_id": proposal.namespace_id(),
        "operation": proposal.operation_label(),
        "candidate_leaf_mask": proposal.leaf_mask(),
        "successful_operations": suggestion.operations,
        "distinct": suggestion.distinct.len(),
        "current_match": format!("{:?}", suggestion.current.match_mode()),
        "current_scope": paths.then_some(suggestion.current.path_str()),
        "candidate_match": format!("{:?}", proposal.scope().match_mode()),
        "candidate_scope": paths.then_some(proposal.scope().path_str()),
        "candidate_excludes": candidate_excludes,
        "candidate_quotas": candidate_quotas,
        "unresolved_reservation_indices": suggestion.unresolved_reservation_indices,
        "no_exact_single_scope": suggestion.distinct.len() > 1,
        "future_descendants": proposal.scope().match_mode() == MatchMode::PrefixSubtree,
        "additional_objects": additional_objects,
        "uncarved_additional_objects": uncarved_objects,
        "additional_paths": additional_paths,
        "inventory_sha512": inventory_bytes.map(digest),
        "within_grant_sha512": within_grant_bytes.map(digest),
        "baseline": proposal.baseline(),
        "candidate_sha512": digest(encoded_bytes.as_bytes()),
        "excluded_by_log_index": suggestion.excluded,
        "write_effects_included": include_writes,
        "requires_separate_review_and_grant": true,
    })
}

fn suggest(
    set: &Dataset<'_>,
    p: &ParsedArgs,
    units: &UnitCatalog,
    report: &mut Value,
) -> CliResult<()> {
    let (target, explicit_v2_target) = parse_suggest_target(p)?;
    let include_writes = p.has("--include-writes");
    let inventory_bytes = p.opt_path("--inventory").map(read_input).transpose()?;
    let inventory_str = inventory_bytes
        .as_deref()
        .map(std::str::from_utf8)
        .transpose()?;
    let within_grant_bytes = p.opt_path("--within-grant").map(read_input).transpose()?;
    let synthesize_carve_outs =
        p.has("--carve-outs") || explicit_v2_target || within_grant_bytes.is_some();
    let synthesize_quotas = p.has("--quotas")
        || explicit_v2_target
        || within_grant_bytes.is_some()
        || p.opt_path("--unit-catalog").is_some();

    let suggestion = set.suggest_v2(
        target,
        &SuggestOptions {
            include_writes,
            synthesize_carve_outs,
            synthesize_quotas,
            inventory: inventory_str,
            within_grant_chain: within_grant_bytes.as_deref(),
        },
    )?;
    let bytes = suggestion.proposal.encode();
    report["suggestion"] = format_suggestion_json(
        &suggestion,
        units,
        p.has("--show-paths"),
        include_writes,
        inventory_bytes.as_deref(),
        within_grant_bytes.as_deref(),
        &bytes,
    );
    save(p.path("--out")?, bytes.as_bytes())
}

fn format_simulation_row(
    row: &capgate_sdk::policy::Difference<'_>,
    slot_units: [&str; 2],
    show_paths: bool,
) -> Value {
    let a = row.action;
    json!({
        "session": row.session,
        "index": a.index,
        "receipt": to_hex(a.receipt.as_bytes()),
        "namespace_id": a.namespace_id,
        "operation": a.operation_label.as_str(),
        "path": show_paths.then_some(a.resource().path_str()),
        "req_cost": a.req_cost(),
        "simulated_quota_before": row.simulated_leaf_quota_before,
        "quota_units": slot_units,
        "recorded": format!("{:?}", a.decision),
        "recorded_reason": format!("{:?}", a.reason),
        "hypothetical_reason": row.hypothetical.map(|r| format!("{r:?}")),
        "change": format!("{:?}", row.change),
        "independent_comparison": row.independent,
    })
}

fn simulate(
    set: &Dataset<'_>,
    p: &ParsedArgs,
    proposal: &Proposal,
    units: &UnitCatalog,
    report: &mut Value,
) -> CliResult<()> {
    let include_writes = p.has("--include-writes");
    let show_paths = p.has("--show-paths");
    let sim = set.simulate_with_options(proposal, include_writes)?;
    let c = sim.comparison;
    let slot_units = units.slot_labels(proposal.namespace_id());
    let rows: Vec<Value> = sim
        .rows
        .iter()
        .map(|row| format_simulation_row(row, slot_units, show_paths))
        .collect();
    let candidate_quotas: Vec<Value> = proposal
        .quotas()
        .iter()
        .map(|ql| {
            json!({
                "slot": ql.slot_id(),
                "unit": units.unit_label(proposal.namespace_id(), ql.slot_id()),
                "max_per_call": ql.max_per_call(),
                "max_total": ql.max_total(),
            })
        })
        .collect();
    report["simulation"] = json!({
        "hypothetical": true,
        "format_version": proposal.format_version(),
        "namespace_id": proposal.namespace_id(),
        "candidate_leaf_mask": proposal.leaf_mask(),
        "candidate_quotas": candidate_quotas,
        "first_divergence": c.first_divergence,
        "task_completion": "unknown",
        "same_allow": c.same_allow,
        "same_deny": c.same_deny,
        "new_allow": c.new_allow,
        "new_deny": c.new_deny,
        "new_deny_by_reason": sim.new_deny_by_reason,
        "incomparable": c.incomparable,
        "expands_leaf_authority": sim.wider,
        "write_effects_included": include_writes,
        "baseline": proposal.baseline(),
        "candidate_sha512": digest(proposal.encode().as_bytes()),
        "decisions": rows,
    });
    Ok(())
}

pub(super) fn run(rest: &[String]) -> CliResult<()> {
    let (cmd, flags) = rest
        .split_first()
        .ok_or("expected policy suggest or simulate")?;
    if let Some(mode) = super::help::detect_help_mode(flags) {
        let _ = super::help::render_command_help(&["policy", cmd.as_str()], mode)?;
        return Ok(());
    }
    let mut values = vec!["--home", "--evidence", "--trust", "--unit-catalog"];
    let mut switches = vec!["--show-paths", "--include-writes"];
    match cmd.as_str() {
        "suggest" => {
            values.extend([
                "--subject",
                "--out",
                "--inventory",
                "--operation",
                "--namespace",
                "--op-bit",
                "--within-grant",
            ]);
            switches.extend(["--carve-outs", "--quotas", "--allow-unanchored-suffix"]);
        }
        "simulate" => values.push("--candidate"),
        _ => return Err("expected policy suggest or simulate".into()),
    }
    let p = ParsedArgs::parse(flags, &values, &switches)?;
    let home = p
        .opt_path("--home")
        .map(super::home::DeploymentHome::open)
        .transpose()?;
    super::home::reject_home_conflicts(&p, &["--evidence", "--trust"])?;
    let include_writes = p.has("--include-writes");
    let units = super::home::resolve_unit_catalog(p.opt_path("--unit-catalog"), home.as_ref())?;
    let candidate = p
        .opt_path("--candidate")
        .map(|f| -> CliResult<_> {
            Ok(Proposal::parse_with_options(
                std::str::from_utf8(&read_input(f)?)?,
                include_writes,
            )?)
        })
        .transpose()?;
    let role = match &candidate {
        Some(prop) => prop.subject().clone(),
        None => CanonicalName::parse(p.req("--subject")?)?,
    };
    let (evidence_dir, trust_dir) = match home.as_ref() {
        Some(h) => (h.audit_dir(), h.custody_dir()),
        None => (
            p.path("--evidence")?.to_path_buf(),
            p.path("--trust")?.to_path_buf(),
        ),
    };
    let audit = audit::load(&evidence_dir, &trust_dir, false, Default::default())?;
    let mapping = read_input(&trust_dir.join("tasks.txt"))?;
    let allow_unanchored = candidate.is_none() && p.has("--allow-unanchored-suffix");
    let set = if allow_unanchored {
        Dataset::select_anchored_prefix(&audit, role, std::str::from_utf8(&mapping)?, false)?
    } else {
        Dataset::select(
            &audit,
            role,
            std::str::from_utf8(&mapping)?,
            candidate.is_some(),
        )?
    };
    let tasks = set
        .tasks()
        .map(|t| {
            json!({
                "session": t.session.as_str(),
                "variant": t.variant.as_str(),
                "range_inclusive": [t.first, t.last],
                "role_window": [t.from, t.until],
                "independent_pass": t.completed,
            })
        })
        .collect::<Vec<_>>();
    let part = set.partition();
    let uncovered_range = part
        .uncovered_index_range
        .map(|(lo, hi)| json!([lo, hi]))
        .unwrap_or(Value::Null);
    let mut report = json!({
        "format": "capgate-policy-1",
        "version": env!("CARGO_PKG_VERSION"),
        "inputs_sha512": audit::fingerprints(&audit),
        "subject_mapping_sha512": set.mapping_digest(),
        "selection": tasks,
        "outside_selection": set.outside(),
        "partition": {
            "selected": part.selected_label(),
            "training_tasks": part.training_tasks,
            "held_out_tasks": part.held_out_tasks,
            "selected_actions": part.selected_actions,
            "other_partition_actions": part.other_partition_actions,
            "unmapped_actions": part.unmapped_actions,
            "uncovered_index_range": uncovered_range,
        },
        "policy_changed": false,
        "limits": "Only selected recorded tasks. Missing variants and future behavior unknown. Recheck authority and policy before use.",
    });
    match candidate {
        Some(proposal) => simulate(&set, &p, &proposal, &units, &mut report)?,
        None => suggest(&set, &p, &units, &mut report)?,
    }
    writeln!(
        std::io::stdout().lock(),
        "{}",
        serde_json::to_string_pretty(&report)?
    )?;
    Ok(())
}
