//! Review-only policy adapter. The sole file creation is an explicit,
//! exclusive proposal destination. Output is local, path disclosure opt-in.
use super::{CliResult, args::ParsedArgs, audit};
use capgate_protocol::{CallOperation, CanonicalName, MatchMode, to_hex};
use capgate_sdk::{
    policy::{Dataset, Proposal, digest, extras},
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

fn suggest(set: &Dataset<'_>, p: &ParsedArgs, report: &mut Value) -> CliResult<()> {
    let operation = CallOperation::from_tool_name(p.opt("--operation").unwrap_or("read_file"))
        .ok_or("unsupported operation")?;
    let include_writes = p.has("--include-writes");
    let suggestion = set.suggest_with_options(operation, include_writes)?;
    let proposal = suggestion.proposal;
    let paths = p.has("--show-paths");
    let inventory = p.opt_path("--inventory").map(read_input).transpose()?;
    let extra = inventory
        .as_ref()
        .map(|bytes| -> CliResult<_> {
            Ok(extras(
                operation,
                proposal.scope(),
                &suggestion.distinct,
                std::str::from_utf8(bytes)?,
            )?)
        })
        .transpose()?;
    let bytes = proposal.encode();
    report["suggestion"] = json!({
        "operation":operation.tool_name(),"candidate_leaf_mask":proposal.leaf_mask(),"successful_operations":suggestion.operations,"distinct":suggestion.distinct.len(),
        "current_match":format!("{:?}",suggestion.current.match_mode()),"current_scope":paths.then_some(suggestion.current.path_str()),
        "candidate_match":format!("{:?}",proposal.scope().match_mode()),"candidate_scope":paths.then_some(proposal.scope().path_str()),
        "no_exact_single_scope":suggestion.distinct.len()>1,"future_descendants":proposal.scope().match_mode()==MatchMode::PrefixSubtree,
        "additional_objects":extra.as_ref().map(Vec::len),"additional_paths":extra.filter(|_|paths),
        "inventory_sha512":inventory.map(|v|digest(&v)),"baseline":proposal.baseline(),"candidate_sha512":digest(bytes.as_bytes()),
        "excluded_by_log_index":suggestion.excluded,"write_effects_included":include_writes,"requires_separate_review_and_grant":true
    });
    save(p.path("--out")?, bytes.as_bytes())
}

fn simulate(
    set: &Dataset<'_>,
    p: &ParsedArgs,
    proposal: &Proposal,
    report: &mut Value,
) -> CliResult<()> {
    let include_writes = p.has("--include-writes");
    let sim = set.simulate_with_options(proposal, include_writes)?;
    let c = sim.comparison;
    let rows=sim.rows.iter().map(|row|{
        let a=row.action;
        json!({"session":row.session,"index":a.index,"receipt":to_hex(a.receipt.as_bytes()),"operation":a.operation_label.as_str(),
        "path":p.has("--show-paths").then_some(a.resource().path_str()),"recorded":format!("{:?}",a.decision),
        "recorded_reason":format!("{:?}",a.reason),"hypothetical_reason":row.hypothetical.map(|r|format!("{r:?}")),
        "change":format!("{:?}",row.change),"independent_comparison":row.independent})
    }).collect::<Vec<_>>();
    report["simulation"] = json!({
        "hypothetical":true,"candidate_leaf_mask":proposal.leaf_mask(),"first_divergence":c.first_divergence,"task_completion":"unknown",
        "same_allow":c.same_allow,"same_deny":c.same_deny,"new_allow":c.new_allow,"new_deny":c.new_deny,
        "incomparable":c.incomparable,"expands_leaf_authority":sim.wider,"write_effects_included":include_writes,
        "baseline":proposal.baseline(),"candidate_sha512":digest(proposal.encode().as_bytes()),"decisions":rows
    });
    Ok(())
}

pub(super) fn run(rest: &[String]) -> CliResult<()> {
    let (cmd, flags) = rest
        .split_first()
        .ok_or("expected policy suggest or simulate")?;
    if super::help::is_help(flags) {
        return match cmd.as_str() {
            "suggest" => super::help::print_help(
                "Usage: capgate policy suggest --evidence DIR --trust DIR --subject ROLE --out FILE [--inventory FILE] [--operation TOOL] [--include-writes] [--show-paths]",
            ),
            "simulate" => super::help::print_help(
                "Usage: capgate policy simulate --evidence DIR --trust DIR --candidate FILE [--include-writes] [--show-paths]",
            ),
            _ => Err("expected policy suggest or simulate".into()),
        };
    }
    let mut values = vec!["--evidence", "--trust"];
    match cmd.as_str() {
        "suggest" => values.extend(["--subject", "--out", "--inventory", "--operation"]),
        "simulate" => values.push("--candidate"),
        _ => return Err("expected policy suggest or simulate".into()),
    }
    let p = ParsedArgs::parse(flags, &values, &["--show-paths", "--include-writes"])?;
    let include_writes = p.has("--include-writes");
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
    let trust = p.path("--trust")?;
    let audit = audit::load(p.path("--evidence")?, trust, false, Default::default())?;
    let mapping = read_input(&trust.join("tasks.txt"))?;
    let set = Dataset::select(
        &audit,
        role,
        std::str::from_utf8(&mapping)?,
        candidate.is_some(),
    )?;
    let tasks=set.tasks().map(|t|json!({"session":t.session.as_str(),"variant":t.variant.as_str(),"range_inclusive":[t.first,t.last],
        "role_window":[t.from,t.until],"independent_pass":t.completed})).collect::<Vec<_>>();
    let part = set.partition();
    let mut report = json!({"format":"capgate-policy-1","version":env!("CARGO_PKG_VERSION"),"inputs_sha512":audit::fingerprints(&audit),
        "subject_mapping_sha512":set.mapping_digest(),"selection":tasks,"outside_selection":set.outside(),
        "partition":{"selected":part.selected_label(),"training_tasks":part.training_tasks,"held_out_tasks":part.held_out_tasks,
            "selected_actions":part.selected_actions,"other_partition_actions":part.other_partition_actions,"unmapped_actions":part.unmapped_actions},
        "policy_changed":false,
        "limits":"Only selected recorded tasks. Missing variants and future behavior unknown. Recheck authority and policy before use."});
    match candidate {
        Some(proposal) => simulate(&set, &p, &proposal, &mut report)?,
        None => suggest(&set, &p, &mut report)?,
    }
    writeln!(
        std::io::stdout().lock(),
        "{}",
        serde_json::to_string_pretty(&report)?
    )?;
    Ok(())
}
