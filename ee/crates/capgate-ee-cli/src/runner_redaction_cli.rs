//! CLI subcommands for `EE Spec 0006`:
//! - `runner-serve`, `runner-admit`, `runner-teardown`, `runner-status`
//! - `audit export-redacted`

use crate::kms_cli::resolve_tls_mode;
use crate::{EeCliResult, Flags, load_private_vault_config, parse_object_id};
use capgate_ee_sessions::{
    MultiUidRunnerSupervisor, OidcIssuerPolicy, RealHostRunnerOps, RunnerAdmitParams,
    RunnerUidPool, detect_current_uid,
};
use capgate_ee_siem::{
    ComplianceExportSource, DeploymentBundleInput, RedactionPolicy,
    export_redacted_compliance_bundles,
};
use capgate_protocol::{CanonicalName, Deployment, to_hex};
use capgate_sdk::{load_secret_key, read_input};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const RUNNER_COMMON_FLAGS: &[&str] = &[
    "--pg-url",
    "--pg-tls",
    "--pg-tls-ca",
    "--runner-host",
    "--uid-min",
    "--uid-max",
    "--runtime-root",
    "--oidc-policy",
];

pub(crate) fn cmd_runner_serve(rest: &[String]) -> EeCliResult<()> {
    let mut allowed = RUNNER_COMMON_FLAGS.to_vec();
    allowed.extend([
        "--audience",
        "--workspace",
        "--poll-interval-ms",
        "--max-polls",
    ]);
    let f = Flags::parse(rest, &allowed)?;
    let sup = open_runner_supervisor(&f)?;
    let dep = f.deployment()?;
    let interval_ms = match f.opt("--poll-interval-ms") {
        Some(raw) => raw.parse::<u64>()?,
        None => 250,
    };
    let max_polls = match f.opt("--max-polls") {
        Some(raw) => Some(raw.parse::<u64>()?),
        None => None,
    };
    let mut polls = 0u64;
    loop {
        let now = sup.sample_server_now()?;
        let rep = sup.poll_fleet_revocations(&dep, now)?;
        println!(
            "{}",
            json!({
                "runner_host": sup.runner_host().as_str(),
                "checked_from_index": rep.checked_from_index,
                "checked_to_index": rep.checked_to_index,
                "last_record_hash": to_hex(&rep.last_record_hash),
                "revoked_count": rep.revoked_sessions.len(),
                "reaped_count": rep.reaped_sessions.len(),
            })
        );
        polls += 1;
        if max_polls.is_some_and(|limit| polls >= limit) {
            break;
        }
        thread::sleep(Duration::from_millis(interval_ms));
    }
    Ok(())
}

pub(crate) fn cmd_runner_admit(rest: &[String]) -> EeCliResult<()> {
    let (require_enforced, filtered) = extract_bool_flag(rest, "--require-enforced");
    let mut allowed = RUNNER_COMMON_FLAGS.to_vec();
    allowed.extend([
        "--audience",
        "--workspace",
        "--workspace-name",
        "--principal",
        "--chain",
        "--oidc-token",
        "--lease-expires-at",
    ]);
    let f = Flags::parse(&filtered, &allowed)?;
    let sup = open_runner_supervisor(&f)?;
    let dep = f.deployment()?;
    let ws_name = CanonicalName::parse(f.req("--workspace-name")?)?;
    let principal = CanonicalName::parse(f.req("--principal")?)?;
    let chain_bytes = read_input(Path::new(f.req("--chain")?))?;
    let token_raw = read_input(Path::new(f.req("--oidc-token")?))?;
    let token = core::str::from_utf8(&token_raw)
        .map_err(|_| "--oidc-token must be valid UTF-8")?
        .trim();
    let lease_exp = f.u64("--lease-expires-at")?;
    let params = RunnerAdmitParams::read_only(
        &dep,
        ws_name,
        principal,
        &chain_bytes,
        token,
        lease_exp,
        require_enforced,
    )?;
    let now = sup.sample_server_now()?;
    let admitted = sup.admit(params, now)?;
    println!(
        "{}",
        json!({
            "session_id": to_hex(admitted.session_id.as_bytes()),
            "runner_host": admitted.runner_host,
            "leased_uid": admitted.leased_uid,
            "principal_id": admitted.principal_id.as_str(),
            "workspace_name": admitted.workspace_name.as_str(),
            "leaf_kid": to_hex(&admitted.leaf_kid),
            "mount_dir": admitted.mount_dir.display().to_string(),
            "scratch_dir": admitted.scratch_dir.display().to_string(),
            "allow_other": admitted.mount_contract.allow_other(),
            "direct_io": admitted.mount_contract.direct_io(),
            "seccomp_unotify": admitted.mount_contract.seccomp_unotify(),
        })
    );
    Ok(())
}

pub(crate) fn cmd_runner_teardown(rest: &[String]) -> EeCliResult<()> {
    let mut allowed = RUNNER_COMMON_FLAGS.to_vec();
    allowed.extend([
        "--audience",
        "--workspace",
        "--session-id",
        "--operator-key",
        "--remediate-uid",
    ]);
    let f = Flags::parse(rest, &allowed)?;
    let sup = open_runner_supervisor(&f)?;
    let now = sup.sample_server_now()?;
    if let Some(uid_raw) = f.opt("--remediate-uid") {
        let uid: u32 = uid_raw.parse()?;
        let state = sup.remediate_quarantined_uid(uid, now)?;
        println!(
            "{}",
            json!({
                "runner_host": sup.runner_host().as_str(),
                "uid": uid,
                "slot_state": state.as_db_str(),
            })
        );
        return Ok(());
    }
    let dep = f.deployment()?;
    let sid = parse_object_id(f.req("--session-id")?)?;
    let op_key = load_secret_key(Path::new(f.req("--operator-key")?))?;
    let outcome = sup.teardown_authorized(&dep, sid, &op_key, now)?;
    println!(
        "{}",
        json!({
            "session_id": to_hex(outcome.session_id.as_bytes()),
            "leased_uid": outcome.leased_uid,
            "slot_state": outcome.slot_state.as_db_str(),
            "terminated_by_revocation": outcome.terminated_by_revocation,
        })
    );
    Ok(())
}

pub(crate) fn cmd_runner_status(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(rest, RUNNER_COMMON_FLAGS)?;
    let sup = open_runner_supervisor(&f)?;
    let report = sup.status()?;
    println!("{}", serde_json::to_string_pretty(&report.to_json_value())?);
    Ok(())
}

pub(crate) fn cmd_audit(rest: &[String]) -> EeCliResult<()> {
    let Some((sub, tail)) = rest.split_first() else {
        return Err("usage: capgate-ee audit export-redacted [flags]".into());
    };
    match sub.as_str() {
        "export-redacted" => cmd_audit_export_redacted(tail),
        _ => Err(format!("unknown audit subcommand: {sub} (expected export-redacted)").into()),
    }
}

fn cmd_audit_export_redacted(rest: &[String]) -> EeCliResult<()> {
    let (require_final_anchor, filtered) = extract_bool_flag(rest, "--require-final-anchor");
    let f = Flags::parse(
        &filtered,
        &[
            "--policy",
            "--out",
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--bundle-dir",
            "--audience",
            "--workspace",
            "--trusted-history",
            "--effective-intervals",
            "--anchor",
            "--witness-proof",
            "--vault-config",
        ],
    )?;
    if f.opt("--pg-url").is_some() == f.opt("--bundle-dir").is_some() {
        return Err("specify exactly one of --pg-url or --bundle-dir".into());
    }
    let policy_raw = read_input(Path::new(f.req("--policy")?))?;
    let policy = RedactionPolicy::from_bytes_auto(&policy_raw)?;
    let vault = match f.opt("--vault-config") {
        Some(p) => Some(load_private_vault_config(Path::new(p))?),
        None => None,
    };
    let source = build_export_source(&f, require_final_anchor)?;
    let summary = export_redacted_compliance_bundles(
        &source,
        &policy,
        vault.as_ref(),
        Path::new(f.req("--out")?),
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&summary.to_json_value())?
    );
    Ok(())
}

fn build_export_source(
    f: &Flags<'_>,
    require_final_anchor: bool,
) -> EeCliResult<ComplianceExportSource> {
    if let Some(pg_url) = f.opt("--pg-url") {
        let tls_mode = resolve_tls_mode(f)?;
        let mut witness_proofs = Vec::new();
        if let Some(wp) = f.opt("--witness-proof") {
            let dep = f.deployment()?;
            witness_proofs.push((dep, PathBuf::from(wp)));
        }
        return Ok(ComplianceExportSource::Postgres {
            conn_str: pg_url.to_owned(),
            tls_mode,
            witness_proofs,
            require_final_anchor,
        });
    }
    let bdir = Path::new(f.req("--bundle-dir")?);
    let dep: Deployment = f.deployment()?;
    let jsonl = resolve_jsonl_path(bdir);
    let sidecar = bdir.join("sidecar.bin");
    let trusted_history = PathBuf::from(f.req("--trusted-history")?);
    ensure_custody_disjoint_from_sidecar(&trusted_history, &sidecar)?;
    let effective_intervals = PathBuf::from(f.req("--effective-intervals")?);
    let input = DeploymentBundleInput {
        deployment: dep,
        jsonl,
        sidecar,
        trusted_history,
        effective_intervals,
        anchor: f.opt("--anchor").map(PathBuf::from),
        witness_proof: f.opt("--witness-proof").map(PathBuf::from),
        require_final_anchor,
    };
    Ok(ComplianceExportSource::BundleDirs(vec![input]))
}

fn ensure_custody_disjoint_from_sidecar(trusted_history: &Path, sidecar: &Path) -> EeCliResult<()> {
    if trusted_history == sidecar {
        return Err(
            "--trusted-history must be an independent custody file, not the bundle's sidecar.bin"
                .into(),
        );
    }
    if let (Ok(c_th), Ok(c_sc)) = (
        std::fs::canonicalize(trusted_history),
        std::fs::canonicalize(sidecar),
    ) && c_th == c_sc
    {
        return Err(
            "--trusted-history resolves to the same file as bundle sidecar.bin (self-authenticating custody forbidden)"
                .into(),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(m_th), Ok(m_sc)) = (
            std::fs::metadata(trusted_history),
            std::fs::metadata(sidecar),
        ) && m_th.dev() == m_sc.dev()
            && m_th.ino() == m_sc.ino()
        {
            return Err(
                "--trusted-history aliases bundle sidecar.bin inode (self-authenticating custody forbidden)"
                    .into(),
            );
        }
    }
    Ok(())
}

fn resolve_jsonl_path(bdir: &Path) -> PathBuf {
    let audit = bdir.join("audit.jsonl");
    if audit.exists() {
        audit
    } else {
        bdir.join("records.jsonl")
    }
}

fn open_runner_supervisor(f: &Flags<'_>) -> EeCliResult<MultiUidRunnerSupervisor> {
    let tls_mode = resolve_tls_mode(f)?;
    let runner_host = CanonicalName::parse(f.req("--runner-host")?)?;
    let uid_min: u32 = f.req("--uid-min")?.parse()?;
    let uid_max: u32 = f.req("--uid-max")?.parse()?;
    let runtime_root = PathBuf::from(f.req("--runtime-root")?);
    let supervisor_uid = detect_current_uid(&runtime_root)?;
    let pool = RunnerUidPool::new(uid_min, uid_max, supervisor_uid)?;
    let oidc_raw = read_input(Path::new(f.req("--oidc-policy")?))?;
    let oidc_policy = OidcIssuerPolicy::from_json_bytes(&oidc_raw)?;
    Ok(MultiUidRunnerSupervisor::initialize_with_ops(
        f.req("--pg-url")?,
        tls_mode,
        runner_host,
        pool,
        runtime_root,
        oidc_policy,
        Arc::new(RealHostRunnerOps::new()),
    )?)
}

fn extract_bool_flag(args: &[String], flag: &str) -> (bool, Vec<String>) {
    let mut found = false;
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        if arg == flag {
            found = true;
        } else {
            out.push(arg.clone());
        }
    }
    (found, out)
}
