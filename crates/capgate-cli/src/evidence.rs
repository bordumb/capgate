use super::CliResult;
use super::args::ParsedArgs;
use capgate_protocol::to_hex;
use capgate_sdk::{ReceiptBundle, VerificationRequirements};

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
