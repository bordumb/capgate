use super::CliResult;
use super::args::ParsedArgs;
use super::policy::load_unit_catalog;
use capgate_protocol::to_hex;
use capgate_sdk::{ReceiptBundle, UnitCatalog, VerificationRequirements};
use serde_json::json;

pub(super) fn verify_receipt(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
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
        ],
        &[
            "--strict-verdict",
            "--require-anchor",
            "--require-final-anchor",
            "--check-host-claim",
            "--json",
        ],
    )?;
    if p.has("--check-host-claim") {
        return Err(
        "--check-host-claim is not yet supported without authenticated deployment host markers (failing closed)"
            .into(),
    );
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
    let report = ReceiptBundle {
        jsonl: p.path("--jsonl")?,
        sidecar: p.path("--sidecar")?,
        trusted_history: p.path("--trusted-history")?,
        effective_intervals: p.path("--effective-intervals")?,
        anchor: p.opt_path("--anchor"),
    }
    .verify_with_witness_and_release_manifest(
        &p.deployment()?,
        VerificationRequirements {
            strict_verdict: p.has("--strict-verdict"),
            require_anchor: p.has("--require-anchor"),
            require_final_anchor: p.has("--require-final-anchor"),
        },
        witness_proof_opt,
        release_manifest_opt,
        std::collections::BTreeMap::new(),
    )?;
    if p.has("--json") {
        let out = format_verify_receipt_json(&report, &units, p.has("--require-final-anchor"));
        println!("{out}");
        return Ok(());
    }
    println!(
        "VERIFIED records={} allowed={} denied={} revoked={} succeeded={} failed={} not_executed={} unknown={} pending={} verified_outputs={} checkpoints={} anchored={} unanchored_suffix={} effective_intervals=verified backends={:?} head={}",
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
    Ok(())
}

fn format_verify_receipt_json(
    report: &capgate_sdk::AuditVerificationReport,
    units: &UnitCatalog,
    require_final_anchor: bool,
) -> serde_json::Value {
    let quota_pools: Vec<serde_json::Value> = report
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
        .collect();
    json!({
        "verified": true,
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
        "quota_completeness_certified": require_final_anchor
            && report.anchored
            && report.unanchored_suffix_records == 0,
        "backends": report.backends_seen,
        "head": to_hex(&report.head_hash),
        "quota_pools": quota_pools,
    })
}
