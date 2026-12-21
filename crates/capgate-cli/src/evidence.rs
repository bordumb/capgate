use super::CliResult;
use super::args::ParsedArgs;
use capgate_protocol::to_hex;
use capgate_sdk::{ReceiptBundle, VerificationRequirements};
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

    let report = ReceiptBundle {
        jsonl: p.path("--jsonl")?,
        sidecar: p.path("--sidecar")?,
        trusted_history: p.path("--trusted-history")?,
        effective_intervals: p.path("--effective-intervals")?,
        anchor: p.opt_path("--anchor"),
    }
    .verify(
        &p.deployment()?,
        VerificationRequirements {
            strict_verdict: p.has("--strict-verdict"),
            require_anchor: p.has("--require-anchor"),
            require_final_anchor: p.has("--require-final-anchor"),
        },
    )?;
    if p.has("--json") {
        fn sum_slots<K>(map: &std::collections::BTreeMap<K, [u64; 2]>) -> [u64; 2] {
            map.values().fold([0u64, 0u64], |acc, v| {
                [acc[0].saturating_add(v[0]), acc[1].saturating_add(v[1])]
            })
        }
        let out = json!({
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
            "pending": report.pending_auth_ids.len(),
            "verified_outputs": report.verified_output_ids.len(),
            "verified_effects": report.verified_effect_ids.len(),
            "checkpoints": report.checkpoints_verified,
            "anchored": report.anchored,
            "unanchored_suffix": report.unanchored_suffix_records,
            "backends": report.backends_seen,
            "head": to_hex(&report.head_hash),
            "quota_totals": {
                "settled": sum_slots(&report.quota_settled),
                "unresolved_reserved": sum_slots(&report.quota_reserved),
                "released": sum_slots(&report.quota_released),
                "metered_hops": report.quota_settled.len().max(report.quota_reserved.len()).max(report.quota_released.len()),
            }
        });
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
