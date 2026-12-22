//! Enterprise Edition fleet gateway daemon & PostgreSQL management CLI (`capgate-ee`).

mod approval_cli;
mod kms_cli;
mod runner_redaction_cli;
mod witness_siem_cli;

use capgate_crypto::ValidatedEpoch;
use capgate_ee_broker::{
    ClusterRolloutAdapter, RowMeteredSqlAdapter, SecretlessHttpBrokerAdapter, SecretlessVault,
    TreasuryCreditAdapter,
};
use capgate_ee_postgres::{PostgresBackendOptions, PostgresStateBackend, PostgresTlsMode};
use capgate_ee_sessions::{
    FleetSessionSupervisor, GitForgeDraftAdapter, ReviewedWorkspaceAdapter, StagedWorkspaceStore,
};
use capgate_files::{
    check_single_link, is_char_device_no_follow, is_unprivileged_euid, open_regular, read_bounded,
};
use capgate_protocol::{
    CanonicalName, Deployment, EnforcementMode, ObjectId, PolicyRecord, TrustBundle,
    parse_lower_hex, to_hex,
};
use capgate_runtime::{AnchoredClock, EvaluatorBackend, Gateway, StateBackend, WorkspaceExecutor};
use capgate_sdk::{load_secret_key, read_input};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const MAX_VAULT_CONFIG_BYTES: u64 = 1024 * 1024;
pub(crate) type EeCliResult<T> = Result<T, Box<dyn std::error::Error>>;
const REPLICA_COMMON_FLAGS: &[&str] = &[
    "--pg-url",
    "--pg-tls",
    "--pg-tls-ca",
    "--audience",
    "--workspace",
    "--gateway-key",
    "--gateway-pub",
    "--gateway-kms-uri",
    "--gateway-kms-socket",
    "--gateway-kms-addr",
    "--gateway-kms-token",
    "--gateway-kms-tls-ca",
    "--gateway-kms-tls-server-name",
    "--gateway-kms-mtls-cert",
    "--gateway-kms-mtls-key",
    "--workspace-dir",
    "--replica-id",
    "--vault-config",
    "--sealed-vault",
    "--vault-id",
    "--vault-kek-hex",
    "--vault-min-version",
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = dispatch(&args) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn dispatch(args: &[String]) -> EeCliResult<()> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(usage().into());
    };
    match cmd.as_str() {
        "--version" | "-V" if rest.is_empty() => {
            println!("capgate-ee {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "provision-postgres" => cmd_provision_postgres(rest),
        "checkpoint" => cmd_checkpoint(rest),
        "reconcile" => cmd_reconcile(rest),
        "recover-replica" => cmd_recover_replica(rest),
        "export-bundle" => cmd_export_bundle(rest),
        "session-check" => cmd_session_check(rest),
        "session-inspect" => cmd_session_inspect(rest),
        "session-teardown" => cmd_session_teardown(rest),
        "session-gc" => kms_cli::cmd_session_gc(rest),
        "approval-serve" => approval_cli::cmd_approval_serve(rest),
        "approval-submit" => approval_cli::cmd_approval_submit(rest),
        "approval-inspect" => approval_cli::cmd_approval_inspect(rest),
        "approval-approve" => approval_cli::cmd_approval_approve(rest),
        "approval-reject" => approval_cli::cmd_approval_reject(rest),
        "witness-serve" => witness_siem_cli::cmd_witness_serve(rest),
        "witness-register" => witness_siem_cli::cmd_witness_register(rest),
        "witness-submit" => witness_siem_cli::cmd_witness_submit(rest),
        "witness-seal-epoch" => witness_siem_cli::cmd_witness_seal_epoch(rest),
        "witness-alerts" => witness_siem_cli::cmd_witness_alerts(rest),
        "siem-ship" => witness_siem_cli::cmd_siem_ship(rest),
        "fleet-report" => witness_siem_cli::cmd_fleet_report(rest),
        "runner-serve" => runner_redaction_cli::cmd_runner_serve(rest),
        "runner-admit" => runner_redaction_cli::cmd_runner_admit(rest),
        "runner-teardown" => runner_redaction_cli::cmd_runner_teardown(rest),
        "runner-status" => runner_redaction_cli::cmd_runner_status(rest),
        "audit" => runner_redaction_cli::cmd_audit(rest),
        #[cfg(unix)]
        "kms-serve-fixture" => kms_cli::cmd_kms_serve_fixture(rest),
        #[cfg(unix)]
        "serve-replica" => cmd_serve_replica(rest),
        _ => Err(format!("unknown or unsupported subcommand: {cmd}\n{}", usage()).into()),
    }
}

fn usage() -> &'static str {
    "usage: capgate-ee <provision-postgres|serve-replica|recover-replica|checkpoint|reconcile|export-bundle|session-check|session-inspect|session-teardown|session-gc|approval-serve|approval-submit|approval-inspect|approval-approve|approval-reject|witness-serve|witness-register|witness-submit|witness-seal-epoch|witness-alerts|siem-ship|fleet-report|runner-serve|runner-admit|runner-teardown|runner-status|audit|kms-serve-fixture> [flags]"
}

pub(crate) struct Flags<'a> {
    values: BTreeMap<&'a str, &'a str>,
}

impl<'a> Flags<'a> {
    fn parse(args: &'a [String], allowed: &[&str]) -> EeCliResult<Self> {
        let mut values = BTreeMap::new();
        let mut i = 0usize;
        while i < args.len() {
            let flag = args[i].as_str();
            if !allowed.contains(&flag) {
                return Err(format!("unknown or unexpected argument: {flag}").into());
            }
            if i + 1 >= args.len() {
                return Err(format!("missing value for {flag}").into());
            }
            if values.insert(flag, args[i + 1].as_str()).is_some() {
                return Err(format!("duplicate flag {flag}").into());
            }
            i += 2;
        }
        Ok(Self { values })
    }

    fn req(&self, name: &str) -> EeCliResult<&'a str> {
        self.values
            .get(name)
            .copied()
            .ok_or_else(|| format!("missing required flag {name}").into())
    }

    fn opt(&self, name: &str) -> Option<&'a str> {
        self.values.get(name).copied()
    }

    fn u64(&self, name: &str) -> EeCliResult<u64> {
        Ok(self.req(name)?.parse::<u64>()?)
    }

    fn deployment(&self) -> EeCliResult<Deployment> {
        let audience = CanonicalName::parse(self.req("--audience")?)?;
        let workspace = parse_object_id(self.req("--workspace")?)?;
        Ok(Deployment {
            audience,
            workspace,
        })
    }

    fn replica_options(&self, tls_mode: PostgresTlsMode) -> EeCliResult<PostgresBackendOptions> {
        let base = match self.opt("--replica-id") {
            Some(hex_id) => PostgresBackendOptions::for_replica(parse_object_id(hex_id)?),
            None => PostgresBackendOptions::production()?,
        };
        Ok(base.with_tls_mode(tls_mode))
    }
}

pub(crate) fn parse_object_id(hex_str: &str) -> EeCliResult<ObjectId> {
    let raw = parse_lower_hex(hex_str)?;
    let arr: [u8; 16] = raw
        .try_into()
        .map_err(|_| "object id must be 32 lowercase hex chars")?;
    Ok(ObjectId::from_bytes(arr)?)
}

pub(crate) fn load_private_vault_config(path: &Path) -> EeCliResult<SecretlessVault> {
    let file = open_regular(path)?;
    check_single_link(&file.metadata()?, true)?;
    let raw = read_bounded(file, MAX_VAULT_CONFIG_BYTES)?;
    Ok(SecretlessVault::from_json_bytes(&raw)?)
}

fn cmd_provision_postgres(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--policy",
            "--trust",
            "--valid-from",
            "--valid-until",
        ],
    )?;
    let tls_mode = kms_cli::resolve_tls_mode(&f)?;
    let policy = PolicyRecord::decode_exact(&read_input(Path::new(f.req("--policy")?))?)?;
    let trust = TrustBundle::decode_exact(&read_input(Path::new(f.req("--trust")?))?)?;
    let epoch = ValidatedEpoch::validate(policy, trust)?;
    let _backend = PostgresStateBackend::provision_with_tls(
        f.req("--pg-url")?,
        &epoch,
        f.u64("--valid-from")?,
        f.u64("--valid-until")?,
        &tls_mode,
    )?;
    println!(
        "provisioned postgres deployment epoch={} policy_digest={}",
        epoch.policy().epoch,
        to_hex(epoch.policy_digest().as_bytes())
    );
    Ok(())
}

fn open_replica_gateway(f: &Flags<'_>) -> EeCliResult<Gateway<PostgresStateBackend>> {
    let pg_url = f.req("--pg-url")?;
    let tls_mode = kms_cli::resolve_tls_mode(f)?;
    let deployment = f.deployment()?;
    let backend = PostgresStateBackend::connect_replica_with_options(
        pg_url,
        deployment.clone(),
        f.replica_options(tls_mode.clone())?,
    )?;
    let epoch = backend.current_epoch()?;
    let hwm = backend.clock_high_water()?;
    let clock = AnchoredClock::from_system_checked(hwm)?;
    let (gw_signer, kms_client) = kms_cli::resolve_gateway_signer(f, &epoch)?;
    let ws_dir = Path::new(f.req("--workspace-dir")?);
    let executor = WorkspaceExecutor::open(ws_dir, epoch.policy().mode, "ee-workspace-fs")?;
    let mut gw = Gateway::with_backend(
        backend,
        EvaluatorBackend::ReferenceRust,
        gw_signer,
        executor,
        clock,
    )?;
    let vault = Arc::new(kms_cli::resolve_replica_vault(
        f,
        &deployment,
        kms_client.as_ref(),
    )?);
    gw.register_adapter(Arc::new(SecretlessHttpBrokerAdapter::new(
        Arc::clone(&vault),
        Duration::from_secs(5),
    )))?;
    gw.register_adapter(Arc::new(RowMeteredSqlAdapter::initialize_with_tls(
        pg_url,
        tls_mode.clone(),
    )?))?;
    let _ = FleetSessionSupervisor::initialize_with_tls(pg_url, tls_mode.clone())?;
    let _ = StagedWorkspaceStore::initialize_with_tls(pg_url, tls_mode.clone())?;
    gw.register_adapter(Arc::new(ReviewedWorkspaceAdapter::new_with_tls(
        pg_url,
        tls_mode.clone(),
        deployment.clone(),
    )))?;
    gw.register_adapter(Arc::new(GitForgeDraftAdapter::initialize_with_tls(
        pg_url,
        tls_mode,
        deployment,
        Arc::clone(&vault),
        Duration::from_secs(5),
    )?))?;
    gw.register_adapter(Arc::new(ClusterRolloutAdapter::new(
        Arc::clone(&vault),
        Duration::from_secs(5),
    )))?;
    gw.register_adapter(Arc::new(TreasuryCreditAdapter::new(
        vault,
        Duration::from_secs(5),
    )))?;
    Ok(gw)
}

fn allowed_flags_with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut v = REPLICA_COMMON_FLAGS.to_vec();
    v.extend_from_slice(extra);
    v
}

fn cmd_checkpoint(rest: &[String]) -> EeCliResult<()> {
    let allowed = allowed_flags_with(&["--out-anchor"]);
    let f = Flags::parse(rest, &allowed)?;
    let mut gw = open_replica_gateway(&f)?;
    let (idx, hash) = gw.append_checkpoint()?;
    let line = format!("{idx} {}\n", to_hex(&hash));
    if let Some(out_path) = f.opt("--out-anchor") {
        write_exclusive_binary(Path::new(out_path), line.as_bytes())?;
    }
    print!("{line}");
    Ok(())
}

fn cmd_reconcile(rest: &[String]) -> EeCliResult<()> {
    let allowed = allowed_flags_with(&["--receipt"]);
    let f = Flags::parse(rest, &allowed)?;
    let mut gw = open_replica_gateway(&f)?;
    let receipt_id = parse_object_id(f.req("--receipt")?)?;
    let outcome = gw.reconcile_attempt(receipt_id)?;
    println!(
        "{}",
        serde_json::json!({
            "receipt_id": to_hex(receipt_id.as_bytes()),
            "reconcile_outcome": format!("{outcome:?}"),
        })
    );
    Ok(())
}

fn cmd_recover_replica(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(rest, REPLICA_COMMON_FLAGS)?;
    let _ = f.req("--replica-id")?;
    let mut gw = open_replica_gateway(&f)?;
    let (canceled, unknown) = gw.recover_incomplete()?;
    println!(
        "{}",
        serde_json::json!({
            "canceled_not_executed": canceled,
            "marked_unknown": unknown,
            "checkpoint_required": canceled + unknown > 0,
        })
    );
    Ok(())
}

fn cmd_export_bundle(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--audience",
            "--workspace",
            "--out-jsonl",
            "--out-sidecar",
        ],
    )?;
    let tls_mode = kms_cli::resolve_tls_mode(&f)?;
    let opts = PostgresBackendOptions::production()?.with_tls_mode(tls_mode);
    let backend = PostgresStateBackend::connect_replica_with_options(
        f.req("--pg-url")?,
        f.deployment()?,
        opts,
    )?;
    let count = backend.export_bundle(
        Path::new(f.req("--out-jsonl")?),
        Path::new(f.req("--out-sidecar")?),
    )?;
    println!(
        "{}",
        serde_json::json!({"exported_records": count, "verified_from_genesis": true})
    );
    Ok(())
}

#[cfg(unix)]
fn cmd_serve_replica(rest: &[String]) -> EeCliResult<()> {
    let allowed = allowed_flags_with(&["--socket", "--events-jsonl"]);
    let f = Flags::parse(rest, &allowed)?;
    let mut gw = open_replica_gateway(&f)?;
    let mut server =
        capgate_runtime::GatewayServer::bind_backend(&gw, Path::new(f.req("--socket")?), 0o600)?;
    if let Some(ev_path) = f.opt("--events-jsonl") {
        server = server.with_event_stream_backend(&gw, Path::new(ev_path))?;
    }
    server.serve_backend(&mut gw, None)?;
    Ok(())
}

pub(crate) fn write_exclusive_binary(path: &Path, bytes: &[u8]) -> EeCliResult<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn resolve_operator_now(
    pg_url: &str,
    tls_mode: &PostgresTlsMode,
    dep: &Deployment,
    explicit_now: Option<&str>,
) -> EeCliResult<u64> {
    let hwm = PostgresStateBackend::read_deployment_clock_hwm_with_tls(pg_url, tls_mode, dep)?;
    match explicit_now {
        Some(raw) => {
            let parsed = raw.parse::<u64>()?;
            if parsed < hwm {
                return Err("clock rollback: --now is below deployment clock_hwm".into());
            }
            Ok(parsed)
        }
        None => {
            let clock = AnchoredClock::from_system_checked(hwm)?;
            Ok(clock.sample_checked(hwm, capgate_protocol::MAX_SKEW_S)?)
        }
    }
}

fn cmd_session_check(rest: &[String]) -> EeCliResult<()> {
    let f = Flags::parse(rest, &["--mode"])?;
    let mode = match f.req("--mode")? {
        "cooperative" => EnforcementMode::Cooperative,
        "enforced" => EnforcementMode::Enforced,
        other => {
            return Err(format!("invalid --mode {other} (expected cooperative|enforced)").into());
        }
    };
    let verdict = FleetSessionSupervisor::check_host_mode_with_inputs(
        std::env::consts::OS,
        mode,
        is_char_device_no_follow(Path::new("/dev/fuse")),
        is_unprivileged_euid(),
    )?;
    println!(
        "{}",
        serde_json::json!({
            "os": verdict.os(),
            "mode": format!("{:?}", verdict.mode()),
            "complete_os_mediation": verdict.complete_os_mediation(),
        })
    );
    Ok(())
}

fn cmd_session_inspect(rest: &[String]) -> EeCliResult<()> {
    run_session_operator_cmd(rest, false)
}

fn cmd_session_teardown(rest: &[String]) -> EeCliResult<()> {
    run_session_operator_cmd(rest, true)
}

fn run_session_operator_cmd(rest: &[String], teardown: bool) -> EeCliResult<()> {
    let f = Flags::parse(
        rest,
        &[
            "--pg-url",
            "--pg-tls",
            "--pg-tls-ca",
            "--audience",
            "--workspace",
            "--session-id",
            "--operator-key",
            "--now",
        ],
    )?;
    let pg_url = f.req("--pg-url")?;
    let tls_mode = kms_cli::resolve_tls_mode(&f)?;
    let dep = f.deployment()?;
    let now = resolve_operator_now(pg_url, &tls_mode, &dep, f.opt("--now"))?;
    let sup = FleetSessionSupervisor::initialize_with_tls(pg_url, tls_mode)?;
    let op_key = load_secret_key(Path::new(f.req("--operator-key")?))?;
    let sid = parse_object_id(f.req("--session-id")?)?;
    let info = if teardown {
        sup.teardown_session(&dep, sid, &op_key, now)?
    } else {
        sup.inspect_session(&dep, sid, &op_key, now)?
    };
    print_session_info(&info);
    Ok(())
}

fn print_session_info(info: &capgate_ee_sessions::SessionInspection) {
    let roles: Vec<&str> = info
        .verified_roles()
        .iter()
        .map(CanonicalName::as_str)
        .collect();
    println!(
        "{}",
        serde_json::json!({
            "session_id": to_hex(info.session_id().as_bytes()),
            "workspace_name": info.workspace_name().as_str(),
            "principal_id": info.principal_id().as_str(),
            "leaf_kid": to_hex(info.leaf_kid()),
            "edit_scope": info.edit_scope(),
            "base_revision": info.base_revision(),
            "mode": info.mode().as_str(),
            "status": info.status().as_str(),
            "lease_expires_at": info.lease_expires_at(),
            "edit_count": info.edit_count(),
            "frozen_review_digest": info.frozen_review_digest().map(|d| to_hex(d)),
            "oidc_issuer": info.oidc_issuer(),
            "oidc_subject": info.oidc_subject(),
            "verified_roles": roles,
            "terminal_at": info.terminal_at(),
        })
    );
}
