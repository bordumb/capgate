//! CLI handler for `capgate audit merge-enclaves` (`Spec 0023 §3.2`).

use super::{
    CliResult,
    args::ParsedArgs,
    audit::{
        load_deployment_from_custody, resolve_custody_intervals_path, resolve_evidence_jsonl_path,
        resolve_optional_anchor_path, verify_independent_history_file,
    },
    policy::load_unit_catalog,
};
use capgate_protocol::{CanonicalName, MAX_QUOTA_SLOTS, NAMESPACE_FILESYSTEM, to_hex};
use capgate_runtime::local_session::{
    NAMESPACE_LOCAL_WORKSPACE_REVISION, derive_local_workspace_revision_cost,
};
use capgate_sdk::{
    AdapterCostVerifier, EnclaveBundleInput, EnclaveMergeReport, MissionAuthority, ReceiptBundle,
    UnitCatalog, VerificationRequirements, load_mission_trust_keys, read_input,
    verify_and_merge_enclaves_with_options,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) fn run_merge_enclaves(flags: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(
        flags,
        &[
            "--mission-trust",
            "--mission-grant",
            "--namespace",
            "--unit-catalog",
        ],
        &["--mission-quota", "--enclave", "--trust", "--label"],
        &[
            "--require-final-anchor",
            "--require-anchor",
            "--allow-host-asserted-costs",
            "--json",
        ],
    )?;
    let mission = parse_mission_authority(&p)?;
    let units = load_unit_catalog(&p)?;
    let resolved = resolve_enclave_dirs(&p)?;
    let inputs: Vec<EnclaveBundleInput<'_>> = resolved
        .iter()
        .map(|item| EnclaveBundleInput {
            label: item.label.clone(),
            deployment: item.deployment.clone(),
            bundle: ReceiptBundle {
                jsonl: &item.jsonl,
                sidecar: &item.sidecar,
                trusted_history: &item.history,
                effective_intervals: &item.intervals,
                anchor: item.anchor.as_deref(),
            },
        })
        .collect();
    let reqs = VerificationRequirements {
        strict_verdict: false,
        require_anchor: p.has("--require-anchor") || p.has("--require-final-anchor"),
        require_final_anchor: p.has("--require-final-anchor"),
        require_strict_read_log: false,
    };
    let report = verify_and_merge_enclaves_with_options(
        &mission,
        &inputs,
        reqs,
        default_cli_cost_verifiers(),
        p.has("--allow-host-asserted-costs"),
    )?;
    print_merge_report(&report, &units, p.has("--json"))
}

fn default_cli_cost_verifiers() -> BTreeMap<u16, AdapterCostVerifier> {
    let mut map: BTreeMap<u16, AdapterCostVerifier> = BTreeMap::new();
    map.insert(
        NAMESPACE_LOCAL_WORKSPACE_REVISION,
        Arc::new(|call| derive_local_workspace_revision_cost(call).map_err(|e| e.to_string())),
    );
    map
}

struct ResolvedEnclavePaths {
    label: CanonicalName,
    deployment: capgate_protocol::Deployment,
    jsonl: PathBuf,
    sidecar: PathBuf,
    history: PathBuf,
    intervals: PathBuf,
    anchor: Option<PathBuf>,
}

fn parse_mission_authority(p: &ParsedArgs) -> CliResult<MissionAuthority> {
    let trust_keys = load_mission_trust_keys(p.path("--mission-trust")?)?;
    let quota_specs = p.multi("--mission-quota");
    match p.opt_path("--mission-grant") {
        Some(grant_path) => {
            if !quota_specs.is_empty() || p.opt("--namespace").is_some() {
                return Err(
                    "--mission-grant cannot be combined with --mission-quota or --namespace".into(),
                );
            }
            let grant_bytes = read_input(grant_path)?;
            Ok(MissionAuthority::from_mission_grant(
                trust_keys,
                &grant_bytes,
            )?)
        }
        None => {
            if quota_specs.is_empty() {
                return Err(
                    "specify either --mission-grant PATH or one or more --mission-quota SLOT:TOTAL"
                        .into(),
                );
            }
            let ns_u64 = p
                .opt_number("--namespace")?
                .unwrap_or(u64::from(NAMESPACE_FILESYSTEM));
            let ns = u16::try_from(ns_u64)
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| format!("--namespace must be in 1..=65535 (got {ns_u64})"))?;
            let ceiling = parse_mission_ceilings(quota_specs)?;
            Ok(MissionAuthority::from_pinned_envelope(
                trust_keys, ns, ceiling,
            )?)
        }
    }
}

fn parse_mission_ceilings(specs: &[String]) -> CliResult<[Option<u64>; MAX_QUOTA_SLOTS]> {
    let mut ceiling = [None; MAX_QUOTA_SLOTS];
    for spec in specs {
        let parts: Vec<&str> = spec.split(':').collect();
        let (slot_str, total_str) = match parts.as_slice() {
            [s, tot] => (*s, *tot),
            [s, _per_call, tot] => (*s, *tot),
            _ => {
                return Err(format!(
                    "invalid --mission-quota '{spec}': expected SLOT:MAX_TOTAL or SLOT:MAX_PER_CALL:MAX_TOTAL"
                )
                .into());
            }
        };
        let slot: usize = slot_str
            .parse::<usize>()
            .ok()
            .filter(|&s| s < MAX_QUOTA_SLOTS)
            .ok_or_else(|| format!("invalid --mission-quota slot in '{spec}' (expected 0..=1)"))?;
        if ceiling[slot].is_some() {
            return Err(format!("duplicate --mission-quota for slot {slot}").into());
        }
        let total = total_str
            .parse::<u64>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| format!("invalid --mission-quota ceiling in '{spec}'"))?;
        ceiling[slot] = Some(total);
    }
    Ok(ceiling)
}

fn resolve_enclave_dirs(p: &ParsedArgs) -> CliResult<Vec<ResolvedEnclavePaths>> {
    let enclaves = p.multi("--enclave");
    let trusts = p.multi("--trust");
    let labels = p.multi("--label");
    if enclaves.is_empty() {
        return Err("at least one --enclave DIR and --trust DIR pair is required".into());
    }
    if enclaves.len() != trusts.len() {
        return Err("--enclave and --trust counts must match 1-for-1".into());
    }
    if !labels.is_empty() && labels.len() != enclaves.len() {
        return Err("--label count must match --enclave count when supplied".into());
    }
    let mut seen_evidence = BTreeSet::new();
    let mut seen_custody = BTreeSet::new();
    let mut out = Vec::with_capacity(enclaves.len());
    for i in 0..enclaves.len() {
        let label_raw = labels
            .get(i)
            .cloned()
            .unwrap_or_else(|| format!("enclave-{}", i + 1));
        let label = CanonicalName::parse(&label_raw)?;
        let item = resolve_single_enclave(
            label,
            Path::new(&enclaves[i]),
            Path::new(&trusts[i]),
            &mut seen_evidence,
            &mut seen_custody,
        )?;
        out.push(item);
    }
    Ok(out)
}

fn resolve_single_enclave(
    label: CanonicalName,
    ev_dir: &Path,
    tr_dir: &Path,
    seen_evidence: &mut BTreeSet<PathBuf>,
    seen_custody: &mut BTreeSet<PathBuf>,
) -> CliResult<ResolvedEnclavePaths> {
    let ev_root = ev_dir.canonicalize()?;
    let tr_root = tr_dir.canonicalize()?;
    if ev_root.starts_with(&tr_root) || tr_root.starts_with(&ev_root) {
        return Err("supply disjoint independent custody inputs for every enclave".into());
    }
    if !seen_evidence.insert(ev_root.clone()) || !seen_custody.insert(tr_root.clone()) {
        return Err("duplicate enclave evidence or custody directory supplied".into());
    }
    let history = tr_root.join("history.bin");
    let sidecar = ev_root.join("sidecar.bin");
    verify_independent_history_file(&history, &sidecar)?;
    let deployment = load_deployment_from_custody(&tr_root)?;
    let jsonl = resolve_evidence_jsonl_path(&ev_root)?;
    let intervals = resolve_custody_intervals_path(&tr_root)?;
    let anchor = resolve_optional_anchor_path(&tr_root)?;
    Ok(ResolvedEnclavePaths {
        label,
        deployment,
        jsonl,
        sidecar,
        history,
        intervals,
        anchor,
    })
}

fn format_merge_json(report: &EnclaveMergeReport, units: &UnitCatalog) -> Value {
    let slot_units = units.slot_labels(report.namespace_id());
    let enclave_rows: Vec<Value> = report
        .enclaves()
        .iter()
        .map(|e| {
            json!({
                "label": e.label().as_str(),
                "audience": e.deployment().audience.as_str(),
                "workspace": to_hex(e.deployment().workspace.as_bytes()),
                "records": e.record_count(),
                "head": to_hex(e.head_hash()),
                "highest_activated_epoch": e.highest_activated_epoch(),
                "anchored": e.anchored(),
                "unanchored_suffix": e.unanchored_suffix_records(),
                "streams": e.stream_count(),
                "root_grants": e.root_grant_count(),
                "allocated_ceiling": [e.allocated_ceiling()[0].to_string(), e.allocated_ceiling()[1].to_string()],
                "settled": [e.settled()[0].to_string(), e.settled()[1].to_string()],
                "reserved": [e.reserved()[0].to_string(), e.reserved()[1].to_string()],
                "released": [e.released()[0].to_string(), e.released()[1].to_string()],
                "host_assertions": e.host_assertions(),
            })
        })
        .collect();
    json!({
        "format": "capgate-enclave-merge-1",
        "namespace_id": report.namespace_id(),
        "quota_units": slot_units,
        "costs_independently_verified": report.costs_independently_verified(),
        "total_host_assertions": report.total_host_assertions(),
        "mission_ceiling": report.mission_ceiling(),
        "allocated_ceiling_sum": [
            report.allocated_ceiling_sum()[0].to_string(),
            report.allocated_ceiling_sum()[1].to_string(),
        ],
        "settled_sum": [
            report.settled_sum()[0].to_string(),
            report.settled_sum()[1].to_string(),
        ],
        "reserved_sum": [
            report.reserved_sum()[0].to_string(),
            report.reserved_sum()[1].to_string(),
        ],
        "active_sum": [
            report.active_sum()[0].to_string(),
            report.active_sum()[1].to_string(),
        ],
        "released_sum": [
            report.released_sum()[0].to_string(),
            report.released_sum()[1].to_string(),
        ],
        "total_unanchored_suffix_records": report.total_unanchored_suffix_records(),
        "cross_enclave_wall_clock_order": report.cross_enclave_wall_clock_order(),
        "enclaves": enclave_rows,
    })
}

fn print_merge_report(
    report: &EnclaveMergeReport,
    units: &UnitCatalog,
    machine: bool,
) -> CliResult<()> {
    let mut out = std::io::stdout().lock();
    if machine {
        writeln!(out, "{}", format_merge_json(report, units))?;
        return Ok(());
    }
    let slot_units = units.slot_labels(report.namespace_id());
    writeln!(
        out,
        "MERGED enclaves={} namespace={} costs_verified={} host_assertions={} total_unanchored_suffix={} cross_enclave_wall_clock_order=false",
        report.enclaves().len(),
        report.namespace_id(),
        report.costs_independently_verified(),
        report.total_host_assertions(),
        report.total_unanchored_suffix_records(),
    )?;
    for (s, unit) in slot_units.iter().enumerate() {
        let ceil =
            report.mission_ceiling()[s].map_or_else(|| "unbounded".to_owned(), |v| v.to_string());
        writeln!(
            out,
            "  slot_{s} ({unit}): mission_ceiling={ceil} allocated={} settled={} reserved={} active={} released={}",
            report.allocated_ceiling_sum()[s],
            report.settled_sum()[s],
            report.reserved_sum()[s],
            report.active_sum()[s],
            report.released_sum()[s],
        )?;
    }
    for e in report.enclaves() {
        writeln!(
            out,
            "  enclave={} audience={} records={} highest_epoch={:?} anchored={} unanchored_suffix={}",
            e.label().as_str(),
            e.deployment().audience.as_str(),
            e.record_count(),
            e.highest_activated_epoch(),
            e.anchored(),
            e.unanchored_suffix_records(),
        )?;
    }
    Ok(())
}
