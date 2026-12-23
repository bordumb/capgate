use super::CliResult;
use super::args::ParsedArgs;
use super::policy::load_unit_catalog;
use capgate_protocol::to_hex;
use capgate_sdk::{ReceiptBundle, UnitCatalog, VerificationRequirements};
use serde_json::json;

pub(super) fn verify_receipt(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse_with_multi(
        rest,
        &[
            "--jsonl",
            "--sidecar",
            "--trusted-history",
            "--effective-intervals",
            "--audience",
            "--workspace",
            "--anchor",
            "--witness-proof",
            "--witness-key",
            "--release-manifest",
            "--publisher-key",
            "--unit-catalog",
            "--omission-manifest",
        ],
        &["--connector"],
        &[
            "--strict-verdict",
            "--require-anchor",
            "--require-final-anchor",
            "--require-strict-read-log",
            "--check-host-claim",
            "--redacted",
            "--json",
        ],
    )?;
    if p.has("--check-host-claim") {
        return Err(
        "--check-host-claim is not yet supported without authenticated deployment host markers (failing closed)"
            .into(),
    );
    }
    if p.opt_path("--omission-manifest").is_some() && !p.has("--redacted") {
        return Err("--omission-manifest requires --redacted".into());
    }
    let release_manifest_opt = match (
        p.opt_path("--release-manifest"),
        p.opt_path("--publisher-key"),
    ) {
        (Some(m), Some(k)) => {
            if !p.has("--strict-verdict") {
                return Err(
                    "--release-manifest and --publisher-key require --strict-verdict".into(),
                );
            }
            Some((m, k))
        }
        (None, None) => None,
        _ => {
            return Err("--release-manifest and --publisher-key must be supplied together".into());
        }
    };

    let witness_proof_opt = match (p.opt_path("--witness-proof"), p.opt_path("--witness-key")) {
        (Some(wp), Some(wk)) => Some((wp, wk)),
        (None, None) => None,
        _ => return Err("--witness-proof and --witness-key must be supplied together".into()),
    };

    let units = load_unit_catalog(&p)?;
    let cost_verifiers = super::connector::build_connector_cost_verifiers(p.multi("--connector"))?;
    let jsonl_path = p.path("--jsonl")?;
    let bundle = ReceiptBundle {
        jsonl: jsonl_path,
        sidecar: p.path("--sidecar")?,
        trusted_history: p.path("--trusted-history")?,
        effective_intervals: p.path("--effective-intervals")?,
        anchor: p.opt_path("--anchor"),
    };
    let reqs = VerificationRequirements {
        strict_verdict: p.has("--strict-verdict"),
        require_anchor: p.has("--require-anchor"),
        require_final_anchor: p.has("--require-final-anchor"),
        require_strict_read_log: p.has("--require-strict-read-log"),
    };
    if p.has("--redacted") {
        let default_manifest = jsonl_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("omission-manifest.json");
        let manifest_path = p
            .opt_path("--omission-manifest")
            .unwrap_or(default_manifest.as_path());
        let redacted = bundle.verify_redacted_with_external_proofs(
            manifest_path,
            &p.deployment()?,
            reqs,
            (witness_proof_opt, release_manifest_opt),
            cost_verifiers,
        )?;
        let executable_verified = reqs.strict_verdict && release_manifest_opt.is_some();
        if p.has("--json") {
            let mut out = format_verify_receipt_json(
                &redacted.report,
                &units,
                p.has("--require-final-anchor"),
                executable_verified,
                true,
            );
            out["disclosed_actions_replayed"] = json!(redacted.disclosed_actions_replayed);
            out["withheld_actions_commitment_checked"] =
                json!(redacted.withheld_actions_commitment_checked);
            out["withheld_outputs"] = json!(redacted.withheld_outputs_count);
            out["withheld_verifications"] = json!(redacted.withheld_verifications);
            out["manifest_sha512"] = json!(to_hex(&redacted.manifest_sha512));
            println!("{out}");
            return Ok(());
        }
        let report = &redacted.report;
        let obs_suffix = format_observations_text_suffix(report);
        println!(
            "DERIVED REDACTED REPORT VERIFIED records={} allowed={} denied={} revoked={} succeeded={} failed={} not_executed={} unknown={} pending={} verified_outputs={} checkpoints={} anchored={} unanchored_suffix={} disclosed_actions={} withheld_actions={}{obs_suffix} effective_intervals=verified backends={:?} head={}",
            report.record_count,
            report.allowed_count,
            report.denied_count,
            report.revoked_count,
            report.succeeded_count,
            report.failed_count,
            report.not_executed_count,
            report.unknown_count,
            report.pending_auth_ids.len(),
            report.verified_output_ids.len(),
            report.checkpoints_verified,
            report.anchored,
            report.unanchored_suffix_records,
            redacted.disclosed_actions_replayed,
            redacted.withheld_actions_commitment_checked,
            report.backends_seen,
            to_hex(&report.head_hash)
        );
        return Ok(());
    }
    let report = bundle.verify_with_witness_and_release_manifest(
        &p.deployment()?,
        reqs,
        witness_proof_opt,
        release_manifest_opt,
        cost_verifiers,
    )?;
    let executable_verified = reqs.strict_verdict && release_manifest_opt.is_some();
    emit_verified_report(
        &report,
        &units,
        p.has("--require-final-anchor"),
        executable_verified,
        p.has("--json"),
    );
    Ok(())
}

fn emit_verified_report(
    report: &capgate_sdk::AuditVerificationReport,
    units: &UnitCatalog,
    require_final_anchor: bool,
    executable_verified: bool,
    as_json: bool,
) {
    if as_json {
        let out = format_verify_receipt_json(
            report,
            units,
            require_final_anchor,
            executable_verified,
            false,
        );
        println!("{out}");
        return;
    }
    let obs_suffix = format_observations_text_suffix(report);
    println!(
        "VERIFIED records={} allowed={} denied={} revoked={} succeeded={} failed={} not_executed={} unknown={} pending={} verified_outputs={} checkpoints={} anchored={} unanchored_suffix={}{obs_suffix} effective_intervals=verified backends={:?} head={}",
        report.record_count,
        report.allowed_count,
        report.denied_count,
        report.revoked_count,
        report.succeeded_count,
        report.failed_count,
        report.not_executed_count,
        report.unknown_count,
        report.pending_auth_ids.len(),
        report.verified_output_ids.len(),
        report.checkpoints_verified,
        report.anchored,
        report.unanchored_suffix_records,
        report.backends_seen,
        to_hex(&report.head_hash)
    );
}

fn format_observations_text_suffix(report: &capgate_sdk::AuditVerificationReport) -> String {
    let any_obs = report.strict_observations > 0
        || report.fast_observations > 0
        || report.recovered_observations > 0
        || report.unclosed_observation_sessions > 0
        || report.any_policy_permitted_fast;
    if !any_obs {
        return String::new();
    }
    let rev_note = if report.recovered_after_revocation_observations > 0 {
        format!(
            " recovered_after_revocation={}",
            report.recovered_after_revocation_observations
        )
    } else {
        String::new()
    };
    format!(
        " observations_strict={} observations_fast={} observations_recovered={}{rev_note} unclosed_sessions={}",
        report.strict_observations,
        report.fast_observations,
        report.recovered_observations,
        report.unclosed_observation_sessions
    )
}

fn build_quota_pools_json(
    report: &capgate_sdk::AuditVerificationReport,
    units: &UnitCatalog,
) -> Vec<serde_json::Value> {
    report
        .quota_meta
        .iter()
        .map(|(tk, meta)| {
            json!({
                "grant": to_hex(&tk.grant_id()),
                "chain_id": to_hex(tk.chain_id.as_bytes()),
                "hop_index": meta.hop_index,
                "namespace_id": meta.namespace_id,
                "units": units.slot_labels(meta.namespace_id),
                "settled": report.quota_settled.get(tk).copied().unwrap_or([0; 2]),
                "unresolved_reserved": report.quota_reserved.get(tk).copied().unwrap_or([0; 2]),
                "released": report.quota_released.get(tk).copied().unwrap_or([0; 2]),
                "max_per_call": meta.max_per_call,
                "ceiling": meta.ceiling,
            })
        })
        .collect()
}

fn format_verify_receipt_json(
    report: &capgate_sdk::AuditVerificationReport,
    units: &UnitCatalog,
    require_final_anchor: bool,
    executable_verified: bool,
    derived_redacted_report: bool,
) -> serde_json::Value {
    let exec_outcomes_host_asserted = report
        .succeeded_count
        .saturating_add(report.failed_count)
        .saturating_add(report.not_executed_count)
        .saturating_add(report.unknown_count)
        .saturating_add(report.precondition_failed_count);
    json!({
        "verified": true,
        "derived_redacted_report": derived_redacted_report,
        "executable_verified": executable_verified,
        "records": report.record_count,
        "allowed": report.allowed_count,
        "denied": report.denied_count,
        "revoked": report.revoked_count,
        "succeeded": report.succeeded_count,
        "failed": report.failed_count,
        "not_executed": report.not_executed_count,
        "unknown": report.unknown_count,
        "precondition_failed": report.precondition_failed_count,
        "reconciled": report.reconciled_count,
        "pending": report.pending_auth_ids.len(),
        "verified_outputs": report.verified_output_ids.len(),
        "verified_effects": report.verified_effect_ids.len(),
        "checkpoints": report.checkpoints_verified,
        "anchored": report.anchored,
        "unanchored_suffix": report.unanchored_suffix_records,
        "strict_observations": report.strict_observations,
        "fast_observations": report.fast_observations,
        "recovered_observations": report.recovered_observations,
        "recovered_after_revocation_observations": report.recovered_after_revocation_observations,
        "unclosed_observation_sessions": report.unclosed_observation_sessions,
        "quota_completeness_certified": require_final_anchor
            && report.anchored
            && report.unanchored_suffix_records == 0,
        "host_assertions": {
            "exec_outcomes_host_asserted": exec_outcomes_host_asserted,
            "reconciled_host_asserted": report.reconciled_count,
            "outputs_verified_by_bytes": report.verified_output_ids.len(),
            "effects_verified_by_bytes": report.verified_effect_ids.len(),
            "host_confinement_unverified_offline": true,
        },
        "backends": report.backends_seen,
        "head": to_hex(&report.head_hash),
        "quota_pools": build_quota_pools_json(report, units),
    })
}
