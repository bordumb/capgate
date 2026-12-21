//! Human 5-beat transcript, honest containment banner, follow-up challenges, and `--json` output
//! (`Spec 0024 §3.2–§3.3`).

use super::beats::DemoExecutionReport;
use crate::CliResult;
use capgate_protocol::{DecisionKind, EnforcementMode, ExecOutcome, ReasonCode, to_hex};
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;

pub(super) fn render_demo_report(
    rep: &DemoExecutionReport,
    keep_dir: Option<&Path>,
    machine: bool,
) -> CliResult<()> {
    let mut out = std::io::stdout().lock();
    if machine {
        writeln!(out, "{}", format_demo_json(rep, keep_dir))?;
        return Ok(());
    }
    writeln!(out, "{}", format_containment_banner(rep))?;
    write_beat_1_and_2(&mut out, rep)?;
    write_beat_3_and_4(&mut out, rep)?;
    write_beat_5(&mut out, rep)?;
    if let Some(dir) = keep_dir {
        write_followup_challenges(&mut out, rep, dir)?;
    }
    Ok(())
}

fn format_containment_banner(rep: &DemoExecutionReport) -> String {
    match rep.effective_mode {
        EnforcementMode::Enforced => format!(
            "[capgate demo] host={} mode=enforced (Linux FUSE/openat2/seccomp_unotify prerequisites active; kernel path confinement enabled)",
            rep.host_os
        ),
        EnforcementMode::Cooperative => format!(
            "[capgate demo] host={} mode=cooperative (mediates gateway & staged-session calls; Linux enforced FUSE/openat2/seccomp_unotify closes direct-filesystem bypass)",
            rep.host_os
        ),
    }
}

fn write_beat_1_and_2(out: &mut impl Write, rep: &DemoExecutionReport) -> CliResult<()> {
    writeln!(
        out,
        "\n[1/5] Same-folder secret carve-out (namespace=1 FsPath, ML-DSA-65 + Ed25519)\n  \
         ALLOW  read_file src/checkout/tax.rs              outcome={:?}\n  \
         DENY   read_file src/checkout/.env.production     reason={:?} (file exists on disk; 0 secret bytes disclosed)",
        rep.beat1.allow_tax_outcome.unwrap_or(ExecOutcome::Failed),
        rep.beat1.deny_env_reason,
    )?;
    writeln!(
        out,
        "\n[2/5] Subagent swarm budget-amplification defense (namespace=2 ResourcePath, 5000 {} pool)",
        rep.unit_label_ns2_slot1,
    )?;
    for row in &rep.beat2 {
        let dec = if row.decision == DecisionKind::Allow {
            "ALLOW"
        } else {
            "DENY "
        };
        writeln!(
            out,
            "  {dec}  {} refund {} {}  reason={:?} remaining={} {}",
            row.subagent,
            row.requested_usd_cent,
            rep.unit_label_ns2_slot1,
            row.reason,
            row.remaining_usd_cent,
            rep.unit_label_ns2_slot1,
        )?;
    }
    Ok(())
}

fn write_beat_3_and_4(out: &mut impl Write, rep: &DemoExecutionReport) -> CliResult<()> {
    let r1_short = &to_hex(&rep.beat3.rev1_effect_digest)[..16];
    let r2_short = &to_hex(&rep.beat3.rev2_effect_digest)[..16];
    writeln!(
        out,
        "\n[3/5] Private staged edit & concurrent clobber CAS (namespace=4 LocalWorkspaceRevision)\n  \
         ALLOW  reviewer apply agent-a (r1->r2)            outcome={:?} pre_state={r1_short}.. effect={r2_short}..\n  \
         CAS    reviewer apply racing agent-b (stale r1)   outcome={:?} observed={r2_short}.. (0 bytes clobbered)",
        rep.beat3.apply_outcome.unwrap_or(ExecOutcome::Failed),
        rep.beat3.racing_outcome.unwrap_or(ExecOutcome::Failed),
    )?;
    writeln!(
        out,
        "\n[4/5] 2-of-2 ThresholdV1 break-glass & cross-branch revocation cascade (Hop v3)\n  \
         ALLOW  read_file src/treasury/wire.rs             outcome={:?} (2-of-2 leads co-signed, tethered to checkout session)\n  \
         REVOKE primary src/checkout session               decision={:?} (single revocation order)\n  \
         DENY   read_file src/checkout/tax.rs              reason={:?} (primary session killed)\n  \
         DENY   read_file src/treasury/wire.rs             reason={:?} (cross-branch break-glass killed automatically)",
        rep.beat4
            .allow_treasury_outcome
            .unwrap_or(ExecOutcome::Failed),
        rep.beat4.revoke_decision,
        rep.beat4.primary_post_revoke_reason,
        rep.beat4.cross_branch_post_revoke_reason,
    )?;
    Ok(())
}

fn write_beat_5(out: &mut impl Write, rep: &DemoExecutionReport) -> CliResult<()> {
    let r = &rep.offline_report;
    writeln!(
        out,
        "\n[5/5] Serverless post-quantum offline replay (gateway closed & state DB deleted, {} ms)\n  \
         VERIFIED records={} allowed={} denied={} revoked={} succeeded={} precondition_failed={} anchored={} unanchored_suffix={} settled={}/{} {} rev2_effect_verified={} head={}..",
        rep.elapsed_ms,
        r.record_count,
        r.allowed_count,
        r.denied_count,
        r.revoked_count,
        r.succeeded_count,
        r.precondition_failed_count,
        r.anchored,
        r.unanchored_suffix_records,
        rep.settled_usd_cent,
        rep.ceiling_usd_cent,
        rep.unit_label_ns2_slot1,
        rep.rev2_effect_verified,
        &to_hex(&r.head_hash)[..24],
    )?;
    Ok(())
}

pub(super) fn build_followup_commands(rep: &DemoExecutionReport, dir: &Path) -> [String; 3] {
    let d = dir.display();
    let aud = rep.deployment.audience.as_str();
    let ws = to_hex(rep.deployment.workspace.as_bytes());
    let tamper_cmd = format!(
        "cp -R \"{d}/audit\" \"{d}/audit-tampered\" && \
         awk 'NR==2{{if(!sub(/0/,\"1\"))sub(/1/,\"0\")}}1' \"{d}/audit/records.jsonl\" > \"{d}/audit-tampered/records.jsonl\" && \
         capgate verify-receipt --audience {aud} --workspace {ws} \
         --jsonl \"{d}/audit-tampered/records.jsonl\" \
         --sidecar \"{d}/audit-tampered/sidecar.bin\" \
         --trusted-history \"{d}/trust/history.bin\" \
         --effective-intervals \"{d}/trust/effective-intervals.txt\" \
         --anchor \"{d}/trust/checkpoint.anchor\" \
         --require-final-anchor"
    );
    let explain_cmd = format!(
        "capgate audit explain \"{d}/audit\" --trust \"{d}/trust\" \
         --unit-catalog \"{d}/audit/unit-catalog.toml\" --require-final-anchor --show-paths"
    );
    let run_cmd = format!(
        "capgate session init-workspace --session-store \"{d}/try-sessions\" \
         --source-dir \"{d}/workspace/payments-app\" --workspace-name payments-app \
         --policy \"{d}/trust/cooperative-policy.bin\" && \
         capgate run --workspace payments-app --session-store \"{d}/try-sessions\" \
         --grant \"{d}/trust/checkout-readonly.cap\" \
         --policy \"{d}/trust/cooperative-policy.bin\" \
         --trust \"{d}/trust/cooperative-trust.bin\" \
         --mode cooperative --changes read-only -- /bin/ls -la src/checkout"
    );
    [tamper_cmd, explain_cmd, run_cmd]
}

fn write_followup_challenges(
    out: &mut impl Write,
    rep: &DemoExecutionReport,
    dir: &Path,
) -> CliResult<()> {
    let [c1, c2, c3] = build_followup_commands(rep, dir);
    writeln!(
        out,
        "\nArtifacts kept in {} — try these 3 challenges next:\n\n\
         1) Corrupt 1 byte in a copy of the signed log and watch offline replay catch it:\n   {c1}\n\n\
         2) Reconstruct the full incident timeline & usd_cent budget history offline:\n   {c2}\n\n\
         3) Run a live command inside the carved-out checkout view (.env.production hidden):\n   {c3}",
        dir.display(),
    )?;
    Ok(())
}

fn format_demo_json(rep: &DemoExecutionReport, keep_dir: Option<&Path>) -> Value {
    let mode_str = match rep.effective_mode {
        EnforcementMode::Enforced => "enforced",
        EnforcementMode::Cooperative => "cooperative",
    };
    let followups = keep_dir.map(|d| {
        let [c1, c2, c3] = build_followup_commands(rep, d);
        json!({ "tamper_verify": c1, "audit_explain": c2, "isolated_run": c3 })
    });
    json!({
        "format": "capgate-demo-1",
        "elapsed_ms": rep.elapsed_ms,
        "host_containment": {
            "os": rep.host_os,
            "enforced_ready": rep.host_enforced_ready,
            "mode": mode_str,
        },
        "deployment": {
            "audience": rep.deployment.audience.as_str(),
            "workspace": to_hex(rep.deployment.workspace.as_bytes()),
        },
        "state_removed_before_verify": rep.state_removed_before_verify,
        "beats": format_beats_json(rep),
        "offline_verification": {
            "verified": true,
            "records": rep.offline_report.record_count,
            "allowed": rep.offline_report.allowed_count,
            "denied": rep.offline_report.denied_count,
            "revoked": rep.offline_report.revoked_count,
            "succeeded": rep.offline_report.succeeded_count,
            "precondition_failed": rep.offline_report.precondition_failed_count,
            "anchored": rep.offline_report.anchored,
            "unanchored_suffix": rep.offline_report.unanchored_suffix_records,
            "settled_usd_cent": rep.settled_usd_cent,
            "ceiling_usd_cent": rep.ceiling_usd_cent,
            "unit": rep.unit_label_ns2_slot1,
            "rev2_effect_verified": rep.rev2_effect_verified,
            "head": to_hex(&rep.offline_report.head_hash),
        },
        "kept_dir": keep_dir.map(|d| d.display().to_string()),
        "followup_commands": followups,
    })
}

fn format_beats_json(rep: &DemoExecutionReport) -> Value {
    let b2: Vec<Value> = rep
        .beat2
        .iter()
        .map(|r| {
            json!({
                "subagent": r.subagent,
                "requested_usd_cent": r.requested_usd_cent,
                "decision": decision_str(r.decision),
                "reason": reason_str(r.reason),
                "remaining_usd_cent": r.remaining_usd_cent,
            })
        })
        .collect();
    json!({
        "beat_1_carve_out": {
            "tax_read_decision": decision_str(rep.beat1.allow_tax_decision),
            "tax_read_outcome": outcome_str(rep.beat1.allow_tax_outcome),
            "env_read_decision": decision_str(rep.beat1.deny_env_decision),
            "env_read_reason": reason_str(rep.beat1.deny_env_reason),
        },
        "beat_2_subagent_budget": b2,
        "beat_3_staged_cas": {
            "base_unmodified_before_apply": rep.beat3.base_unmodified_before_apply,
            "apply_decision": decision_str(rep.beat3.apply_decision),
            "apply_outcome": outcome_str(rep.beat3.apply_outcome),
            "apply_receipt_id": to_hex(rep.beat3.apply_receipt_id.as_bytes()),
            "rev1_effect_digest": to_hex(&rep.beat3.rev1_effect_digest),
            "rev2_effect_digest": to_hex(&rep.beat3.rev2_effect_digest),
            "racing_decision": decision_str(rep.beat3.racing_decision),
            "racing_outcome": outcome_str(rep.beat3.racing_outcome),
        },
        "beat_4_threshold_cross_branch": {
            "treasury_read_decision": decision_str(rep.beat4.allow_treasury_decision),
            "treasury_read_outcome": outcome_str(rep.beat4.allow_treasury_outcome),
            "revoke_decision": decision_str(rep.beat4.revoke_decision),
            "primary_post_revoke_decision": decision_str(rep.beat4.primary_post_revoke_decision),
            "primary_post_revoke_reason": reason_str(rep.beat4.primary_post_revoke_reason),
            "cross_branch_post_revoke_decision": decision_str(rep.beat4.cross_branch_post_revoke_decision),
            "cross_branch_post_revoke_reason": reason_str(rep.beat4.cross_branch_post_revoke_reason),
        },
    })
}

const fn decision_str(d: DecisionKind) -> &'static str {
    match d {
        DecisionKind::Allow => "Allow",
        DecisionKind::Deny => "Deny",
        DecisionKind::RevokedAck => "RevokedAck",
    }
}

fn reason_str(r: ReasonCode) -> String {
    format!("{r:?}")
}

fn outcome_str(o: Option<ExecOutcome>) -> Option<String> {
    o.map(|v| format!("{v:?}"))
}
