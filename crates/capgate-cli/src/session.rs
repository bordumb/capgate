//! CLI handlers for expert `capgate run` and `capgate session` (`Spec 0023 §3.1`,
//! `Spec 0029 §4.2, §4.4, §4.6`).

use super::{
    CliResult,
    args::{ParsedArgs, RequestedRunMode, parse_id, parse_profile, parse_requested_run_mode},
    delegate::submit_signed_revoke_order,
    enforced_session::{
        BackingTree, EnforcedGatewayMode, EnforcedSessionRequest,
        notify_live_session_freeze_if_active, run_enforced_fuse_session, setup::SessionSetup,
    },
    format::CliError,
    help::{detect_help_mode, render_command_help},
    home::{DeploymentHome, mode_str, reject_home_conflicts, resolve_gateway_paths},
    writeback::{
        execute_journaled_writeback, has_incomplete_journal, interrupted_writeback_error,
        preflight_project_writeback,
    },
};
use capgate_protocol::{
    CanonicalName, DecisionKind, DelegationChain, EnforcementMode, ExecOutcome, ObjectId,
    PolicyRecord, ProfileId, TrustBundle, to_hex,
};
use capgate_runtime::{
    HostContainmentCapabilities, StateStore,
    local_session::{
        FrozenCandidateManifest, LocalSessionStore, LocalSessionView, OP_BIT_WORKSPACE_APPLY,
        OP_BIT_WORKSPACE_DISCARD, ScrubbedEnvAllowlist, SessionChangesMode, SessionDecisionParams,
        SessionEdits, SessionRunParams, ensure_demo_workspace_initialized,
        run_bounded_subprocess_session, test_frozen_candidate, verify_session_mode_preflight,
        verify_session_mode_with_supervisor,
    },
};
use capgate_sdk::{
    ValidatedEpoch, load_public_key, load_secret_key, read_input, sign_revoke_submission,
};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};

pub(super) fn run_command(rest: &[String]) -> CliResult<()> {
    let (flag_slice, command) = split_double_dash(rest)?;
    let p = parse_run_flags(flag_slice)?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    reject_home_conflicts(&p, &["--policy", "--trust", "--session-store", "--state"])?;
    let epoch = match home.as_ref() {
        Some(h) => h.load_epoch()?,
        None => load_validated_epoch(p.path("--policy")?, p.path("--trust")?)?,
    };
    let requested = p
        .opt("--mode")
        .map(parse_requested_run_mode)
        .transpose()?
        .unwrap_or(RequestedRunMode::Auto);
    let host_caps = HostContainmentCapabilities::probe();
    let effective_mode = resolve_effective_run_mode(requested, epoch.policy().mode, &host_caps)?;
    let view = match effective_mode {
        EnforcementMode::Cooperative => {
            execute_cooperative_run(&p, home.as_ref(), &epoch, &host_caps, command)?
        }
        EnforcementMode::Enforced => {
            execute_enforced_run(&p, home.as_ref(), &epoch, &host_caps, command)?
        }
    };
    print_session_view(&view, p.has("--json"))?;
    if let Some(code) = view.cmd_exit_code()
        && code != 0
    {
        return Err(format!("session command exited with status {code}").into());
    }
    Ok(())
}

fn resolve_effective_run_mode(
    requested: RequestedRunMode,
    policy_mode: EnforcementMode,
    host_caps: &HostContainmentCapabilities,
) -> CliResult<EnforcementMode> {
    let target = match requested {
        RequestedRunMode::Enforced => Some(EnforcementMode::Enforced),
        RequestedRunMode::Cooperative => Some(EnforcementMode::Cooperative),
        RequestedRunMode::Auto => Some(policy_mode),
    };
    let supervisor_attached = target == Some(EnforcementMode::Enforced)
        && cfg!(any(target_os = "linux", target_os = "macos"));
    Ok(verify_session_mode_with_supervisor(
        target,
        policy_mode,
        host_caps,
        supervisor_attached,
    )?)
}

fn execute_cooperative_run(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
    epoch: &ValidatedEpoch,
    host_caps: &HostContainmentCapabilities,
    command: &[String],
) -> CliResult<LocalSessionView> {
    for enforced_only in [
        "--leaf-key",
        "--socket",
        "--gateway-pub",
        "--gateway-key",
        "--workspace-dir",
        "--export-jsonl",
        "--export-sidecar",
    ] {
        if p.opt(enforced_only).is_some() {
            return Err(format!("{enforced_only} applies only to enforced FUSE sessions").into());
        }
    }
    let _ = verify_session_mode_preflight(
        Some(EnforcementMode::Cooperative),
        epoch.policy().mode,
        host_caps,
    )?;
    let grant_bytes = read_input(p.path("--grant")?)?;
    let live_state = open_optional_state(p, home, epoch)?;
    let mut temp_demo_guard = None;
    let store = open_run_session_store(p, home, &mut temp_demo_guard)?;
    let workspace_name = resolve_run_workspace_name(p, home, &store, epoch.policy().profile)?;
    let allowlist = host_env_allowlist();
    Ok(run_bounded_subprocess_session(
        &store,
        SessionRunParams {
            workspace_name,
            requested_mode: Some(EnforcementMode::Cooperative),
            changes: parse_changes_mode(p.opt("--changes"))?,
            session_id: p.opt("--session-id").map(parse_id).transpose()?,
            worker_chain_bytes: &grant_bytes,
            epoch,
            live_state: live_state.as_ref(),
            host_caps,
            env_allowlist: &allowlist,
            now: p.issued_at()?,
            command,
        },
    )?)
}

fn execute_enforced_run(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
    epoch: &ValidatedEpoch,
    host_caps: &HostContainmentCapabilities,
    command: &[String],
) -> CliResult<LocalSessionView> {
    if p.has("--demo") {
        return Err(
            "--demo synthetic workspace applies only to cooperative sessions; enforced FUSE sessions require --workspace NAME"
                .into(),
        );
    }
    let grant_path = p.path("--grant")?;
    let grant_bytes = read_input(grant_path)?;
    let leaf_key_path = p.opt_path("--leaf-key").ok_or(
        "enforced FUSE session requires --leaf-key PATH for per-operation Proof-of-Possession signing",
    )?;
    let leaf_key = load_secret_key(leaf_key_path)?;
    let changes = parse_changes_mode(p.opt("--changes"))?;
    let session_id = p.opt("--session-id").map(parse_id).transpose()?;
    let now = p.issued_at()?;
    let home_paths = home.map(EnforcedHomePaths::from_home);
    let (gw_mode, mut host_paths) = parse_enforced_gateway_mode(p, home_paths.as_ref())?;
    host_paths.push(grant_path.to_path_buf());
    host_paths.push(leaf_key_path.to_path_buf());
    if let Some(h) = home {
        host_paths.push(h.policy_path());
        host_paths.push(h.trust_path());
    } else {
        host_paths.push(p.path("--policy")?.to_path_buf());
        host_paths.push(p.path("--trust")?.to_path_buf());
    }
    let mut temp_demo_guard = None;
    let store = open_run_session_store(p, home, &mut temp_demo_guard)?;
    let workspace_name = resolve_run_workspace_name(p, home, &store, epoch.policy().profile)?;
    let allowlist = host_env_allowlist();
    Ok(run_enforced_fuse_session(EnforcedSessionRequest {
        store: &store,
        workspace_name,
        changes,
        session_id,
        worker_chain_bytes: &grant_bytes,
        leaf_key,
        epoch,
        gateway_mode: gw_mode,
        host_feature_paths: host_paths,
        host_caps,
        env_allowlist: &allowlist,
        now,
        channel: None,
        setup: SessionSetup::default(),
        command,
    })?
    .view)
}

struct EnforcedHomePaths {
    state: PathBuf,
    gateway_key: PathBuf,
    gateway_pub: PathBuf,
    workspace_dir: PathBuf,
    export_jsonl: PathBuf,
    export_sidecar: PathBuf,
}

impl EnforcedHomePaths {
    fn from_home(h: &DeploymentHome) -> Self {
        Self {
            state: h.state_path(),
            gateway_key: h.gateway_key_path(),
            gateway_pub: h.gateway_pub_path(),
            workspace_dir: h.workspace_dir().to_path_buf(),
            export_jsonl: h.audit_jsonl_path(),
            export_sidecar: h.audit_sidecar_path(),
        }
    }
}

fn parse_enforced_gateway_mode<'a>(
    p: &'a ParsedArgs,
    home_paths: Option<&'a EnforcedHomePaths>,
) -> CliResult<(EnforcedGatewayMode<'a>, Vec<PathBuf>)> {
    if let Some(sock) = p.opt_path("--socket") {
        if p.opt("--state").is_some() {
            return Err("specify either --socket or --state for enforced session, not both".into());
        }
        return parse_external_socket_mode(p, sock, home_paths);
    }
    let state_path = match (p.opt_path("--state"), home_paths) {
        (Some(s), _) => s,
        (None, Some(hp)) => hp.state.as_path(),
        (None, None) => {
            return Err(
                "enforced FUSE session requires either (--socket PATH --gateway-pub PATH) or (--state PATH --gateway-key PATH)"
                    .into(),
            );
        }
    };
    parse_embedded_state_mode(p, state_path, home_paths)
}

fn parse_external_socket_mode<'a>(
    p: &'a ParsedArgs,
    sock: &'a Path,
    home_paths: Option<&'a EnforcedHomePaths>,
) -> CliResult<(EnforcedGatewayMode<'a>, Vec<PathBuf>)> {
    for forbidden in [
        "--gateway-key",
        "--workspace-dir",
        "--export-jsonl",
        "--export-sidecar",
    ] {
        if p.opt(forbidden).is_some() {
            return Err(format!("{forbidden} cannot be combined with --socket").into());
        }
    }
    let gw_pub_path = match (p.opt_path("--gateway-pub"), home_paths) {
        (Some(gp), _) => gp,
        (None, Some(hp)) => hp.gateway_pub.as_path(),
        (None, None) => {
            return Err("enforced session with --socket requires --gateway-pub PATH".into());
        }
    };
    let gateway_pub = load_public_key(gw_pub_path)?;
    Ok((
        EnforcedGatewayMode::ExternalSocket {
            socket_path: sock,
            gateway_pub,
        },
        vec![gw_pub_path.to_path_buf()],
    ))
}

fn parse_embedded_state_mode<'a>(
    p: &'a ParsedArgs,
    state_path: &'a Path,
    home_paths: Option<&'a EnforcedHomePaths>,
) -> CliResult<(EnforcedGatewayMode<'a>, Vec<PathBuf>)> {
    if p.opt("--gateway-pub").is_some() {
        return Err("--gateway-pub applies to --socket; use --gateway-key with --state".into());
    }
    let gw_key_path = match (p.opt_path("--gateway-key"), home_paths) {
        (Some(gk), _) => gk,
        (None, Some(hp)) => hp.gateway_key.as_path(),
        (None, None) => {
            return Err(
                "enforced session with --state requires --gateway-key PATH (or use --socket + --gateway-pub)"
                    .into(),
            );
        }
    };
    let gateway_key = load_secret_key(gw_key_path)?;
    let export_paths = match (
        p.opt_path("--export-jsonl"),
        p.opt_path("--export-sidecar"),
        home_paths,
    ) {
        (Some(j), Some(s), _) => Some((j, s)),
        (None, None, Some(hp)) => Some((hp.export_jsonl.as_path(), hp.export_sidecar.as_path())),
        (None, None, None) => None,
        _ => return Err("--export-jsonl and --export-sidecar must be supplied together".into()),
    };
    let ws_dir = p
        .opt_path("--workspace-dir")
        .or_else(|| home_paths.map(|hp| hp.workspace_dir.as_path()));
    Ok((
        EnforcedGatewayMode::EmbeddedState {
            state_path,
            gateway_key: Box::new(gateway_key),
            gateway_key_path: gw_key_path,
            backing_tree: ws_dir.map_or(BackingTree::ManagedHead, BackingTree::WholeDirectory),
            export_paths,
        },
        Vec::new(),
    ))
}

fn parse_run_flags(flag_slice: &[String]) -> CliResult<ParsedArgs> {
    let p = ParsedArgs::parse(
        flag_slice,
        &[
            "--home",
            "--workspace",
            "--session-store",
            "--grant",
            "--leaf-key",
            "--policy",
            "--trust",
            "--socket",
            "--gateway-pub",
            "--state",
            "--gateway-key",
            "--workspace-dir",
            "--export-jsonl",
            "--export-sidecar",
            "--mode",
            "--changes",
            "--session-id",
            "--issued-at",
        ],
        &["--demo", "--json"],
    )?;
    if p.opt("--home").is_some() && p.has("--demo") {
        return Err("--home cannot be combined with --demo".into());
    }
    if p.opt("--home").is_none() && (p.opt("--workspace").is_some() == p.has("--demo")) {
        return Err(
            "specify either --home DIR, --workspace NAME, or --demo (mutually exclusive)".into(),
        );
    }
    Ok(p)
}

fn resolve_run_workspace_name(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
    store: &LocalSessionStore,
    profile: ProfileId,
) -> CliResult<CanonicalName> {
    if p.has("--demo") {
        return Ok(ensure_demo_workspace_initialized(store, profile)?);
    }
    if let Some(explicit) = p.opt("--workspace") {
        return Ok(CanonicalName::parse(explicit)?);
    }
    if let Some(h) = home {
        return Ok(h.audience().clone());
    }
    Err("missing required flag --workspace".into())
}

pub(super) fn host_env_allowlist() -> ScrubbedEnvAllowlist {
    ScrubbedEnvAllowlist::new(
        std::env::var("PATH").unwrap_or_default(),
        std::env::var("LANG").unwrap_or_default(),
        std::env::var("LC_ALL").unwrap_or_default(),
        std::env::var("TERM").unwrap_or_default(),
    )
    .with_git_ceiling(std::env::var("GIT_CEILING_DIRECTORIES").unwrap_or_default())
}

pub(super) fn run_session(rest: &[String]) -> CliResult<()> {
    let Some((sub, tail)) = rest.split_first() else {
        return Err(
            "usage: capgate session <check|list|init-workspace|inspect|freeze|diff|test|apply|discard|revoke> [flags]"
                .into(),
        );
    };
    if let Some(mode) = detect_help_mode(tail) {
        if render_command_help(&["session", sub.as_str()], mode)? {
            return Ok(());
        }
        let _ = render_command_help(&["session"], mode)?;
        return Ok(());
    }
    match sub.as_str() {
        "check" => cmd_check(tail),
        "list" => cmd_list(tail),
        "init-workspace" => cmd_init_workspace(tail),
        "inspect" => cmd_inspect(tail),
        "freeze" => cmd_freeze(tail),
        "diff" => cmd_diff(tail),
        "test" => cmd_test(tail),
        "apply" => cmd_decision(tail, OP_BIT_WORKSPACE_APPLY),
        "discard" => cmd_decision(tail, OP_BIT_WORKSPACE_DISCARD),
        "revoke" => cmd_revoke(tail),
        other => Err(format!("unknown session subcommand: {other}").into()),
    }
}

fn cmd_check(flags: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(flags, &[], &["--require-enforced", "--json"])?;
    let caps = HostContainmentCapabilities::probe();
    let missing = caps.missing_enforced_prerequisites();
    if p.has("--json") {
        let val = json!({
            "os": caps.os(),
            "unprivileged_caller": caps.unprivileged_caller(),
            "fuse_available": caps.fuse_available(),
            "openat2_resolve_beneath": caps.openat2_resolve_beneath(),
            "seccomp_unotify": caps.seccomp_unotify(),
            "user_ns_mount_isolation": caps.user_ns_mount_isolation(),
            "macos_fskit_enabled": caps.macos_fskit_enabled(),
            "macos_seatbelt_available": caps.macos_seatbelt_available(),
            "enforced_ready": caps.enforced_ready(),
            "missing_prerequisites": missing,
        });
        writeln!(std::io::stdout().lock(), "{val}")?;
    } else {
        writeln!(
            std::io::stdout().lock(),
            "os={} unprivileged={} fuse={} openat2={} seccomp_unotify={} user_ns_mount={} macos_fskit={} macos_seatbelt={} enforced_ready={}",
            caps.os(),
            caps.unprivileged_caller(),
            caps.fuse_available(),
            caps.openat2_resolve_beneath(),
            caps.seccomp_unotify(),
            caps.user_ns_mount_isolation(),
            caps.macos_fskit_enabled(),
            caps.macos_seatbelt_available(),
            caps.enforced_ready(),
        )?;
    }
    if p.has("--require-enforced") && !caps.enforced_ready() {
        return Err(format!(
            "host does not satisfy enforced session containment prerequisites (missing: {})",
            missing.join(", ")
        )
        .into());
    }
    Ok(())
}

fn cmd_list(flags: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        flags,
        &["--home", "--session-store", "--status"],
        &["--json"],
    )?;
    let status_filter = parse_session_status_filter(p.opt("--status"))?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let store = open_session_store(&p, home.as_ref())?;
    let views: Vec<LocalSessionView> = store
        .list_sessions()?
        .into_iter()
        .filter(|v| status_filter.is_none_or(|s| v.status().as_str() == s))
        .collect();
    let mut out = std::io::stdout().lock();
    if p.has("--json") {
        let mut arr = Vec::with_capacity(views.len());
        for v in &views {
            let mut row = format_session_json(v);
            row["changes_lost"] = json!(store.session_edits(v.session_id())? == SessionEdits::Lost);
            arr.push(row);
        }
        writeln!(out, "{}", serde_json::to_string(&arr)?)?;
        return Ok(());
    }
    if views.is_empty() {
        writeln!(out, "No sessions.")?;
        return Ok(());
    }
    for v in &views {
        let sid = to_hex(v.session_id().as_bytes());
        let rev = v.review_id().map_or_else(
            || "-".to_owned(),
            |id| to_hex(id.as_bytes())[..8].to_owned(),
        );
        let status = match store.session_edits(v.session_id())? {
            SessionEdits::Lost => "lost",
            SessionEdits::Saved | SessionEdits::HeldByRunningSession => v.status().as_str(),
        };
        writeln!(
            out,
            "{}  {:<12} r{:<4} {:<11} {:<9} {:<9} review={}",
            &sid[..8],
            v.workspace_name().as_str(),
            v.base_revision(),
            mode_str(v.mode()),
            v.changes().as_str(),
            status,
            rev,
        )?;
    }
    Ok(())
}

fn parse_session_status_filter(opt: Option<&str>) -> CliResult<Option<&'static str>> {
    match opt {
        None => Ok(None),
        Some("active") => Ok(Some("active")),
        Some("frozen") => Ok(Some("frozen")),
        Some("applied") => Ok(Some("applied")),
        Some("discarded") => Ok(Some("discarded")),
        Some(other) => Err(format!(
            "unknown --status '{other}' (expected active, frozen, applied, or discarded)"
        )
        .into()),
    }
}

fn cmd_init_workspace(flags: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        flags,
        &[
            "--home",
            "--session-store",
            "--source-dir",
            "--workspace-name",
            "--policy",
            "--profile",
        ],
        &["--json"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let profile = resolve_init_profile(&p, home.as_ref())?;
    let store = open_session_store(&p, home.as_ref())?;
    let name = CanonicalName::parse(p.req("--workspace-name")?)?;
    let head = store.init_workspace(&name, p.path("--source-dir")?, profile)?;
    if p.has("--json") {
        let val = json!({
            "workspace": head.workspace_name().as_str(),
            "revision": head.revision(),
            "snapshot_sha512": to_hex(head.snapshot_sha512()),
            "effect_digest": to_hex(head.effect_digest()),
            "snapshot_path": head.snapshot_path().display().to_string(),
        });
        writeln!(std::io::stdout().lock(), "{val}")?;
    } else {
        writeln!(
            std::io::stdout().lock(),
            "Initialized workspace {} · revision r{} · effect_digest={}",
            head.workspace_name().as_str(),
            head.revision(),
            to_hex(head.effect_digest()),
        )?;
    }
    Ok(())
}

fn cmd_inspect(flags: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        flags,
        &["--home", "--session-store", "--session"],
        &["--json"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let store = open_session_store(&p, home.as_ref())?;
    let session_id = store.resolve_session_id(p.req("--session")?)?;
    let view = store.inspect_session(session_id)?;
    print_session_view(&view, p.has("--json"))
}

fn cmd_freeze(flags: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        flags,
        &[
            "--home",
            "--session-store",
            "--session",
            "--policy",
            "--trust",
            "--state",
            "--issued-at",
        ],
        &["--json"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let store = open_session_store(&p, home.as_ref())?;
    reject_home_conflicts(&p, &["--policy", "--trust", "--state"])?;
    let epoch = match home.as_ref() {
        Some(h) => h.load_epoch()?,
        None => load_validated_epoch(p.path("--policy")?, p.path("--trust")?)?,
    };
    let live_state = open_optional_state(&p, home.as_ref(), &epoch)?;
    let session_id = store.resolve_session_id(p.req("--session")?)?;
    let now = p.issued_at()?;
    if store.session_edits(session_id)? == SessionEdits::Lost {
        return Err(lost_changes_error(session_id).into());
    }
    store.validate_freeze_preflight(session_id, &epoch, live_state.as_ref(), now)?;
    let _ = notify_live_session_freeze_if_active(&store, session_id)?;
    let (view, manifest, rendered) =
        store.freeze_or_diff_session(session_id, Some(&epoch), live_state.as_ref(), Some(now))?;
    print_manifest_diff(&view, &manifest, &rendered, p.has("--json"))
}

fn cmd_diff(flags: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        flags,
        &[
            "--home",
            "--session-store",
            "--session",
            "--policy",
            "--trust",
            "--state",
            "--issued-at",
        ],
        &["--json"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let store = open_session_store(&p, home.as_ref())?;
    reject_home_conflicts(&p, &["--policy", "--trust", "--state"])?;
    let epoch = match (home.as_ref(), p.opt_path("--policy"), p.opt_path("--trust")) {
        (Some(h), None, None) => Some(h.load_epoch()?),
        (None, Some(pol), Some(tr)) => Some(load_validated_epoch(pol, tr)?),
        (None, None, None) => None,
        _ => return Err("supply --policy and --trust together".into()),
    };
    let live_state = match epoch.as_ref() {
        Some(ep) => open_optional_state(&p, home.as_ref(), ep)?,
        None => None,
    };
    let now = if epoch.is_some() {
        Some(p.issued_at()?)
    } else {
        None
    };
    let session_id = store.resolve_session_id(p.req("--session")?)?;
    require_saved_edits(&store, session_id)?;
    let (view, manifest, rendered) =
        store.freeze_or_diff_session(session_id, epoch.as_ref(), live_state.as_ref(), now)?;
    print_manifest_diff(&view, &manifest, &rendered, p.has("--json"))
}

/// Refuse to show a diff that would leave out edits this store does not hold.
pub(super) fn require_saved_edits(
    store: &LocalSessionStore,
    session_id: ObjectId,
) -> CliResult<()> {
    match store.session_edits(session_id)? {
        SessionEdits::Saved => Ok(()),
        SessionEdits::Lost => Err(lost_changes_error(session_id).into()),
        SessionEdits::HeldByRunningSession => Err(CliError::new(
            "session_still_running",
            format!(
                "Session {} is still running. Review it when its command ends.",
                &to_hex(session_id.as_bytes())[..8]
            ),
        )
        .into()),
    }
}

fn lost_changes_error(session_id: ObjectId) -> CliError {
    CliError::new(
        "session_changes_lost",
        "Capgate stopped before it could save this session's changes. They are lost.",
    )
    .with_why(format!(
        "Session {} was killed or crashed while it was running. Your project files were not changed.",
        &to_hex(session_id.as_bytes())[..8]
    ))
}

fn cmd_test(rest: &[String]) -> CliResult<()> {
    let (flag_slice, command) = split_double_dash(rest)?;
    let p = ParsedArgs::parse(
        flag_slice,
        &["--home", "--session-store", "--session"],
        &["--json"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let store = open_session_store(&p, home.as_ref())?;
    let session_id = store.resolve_session_id(p.req("--session")?)?;
    let allowlist = host_env_allowlist();
    let (view, exit_code) = test_frozen_candidate(&store, session_id, &allowlist, command)?;
    if p.has("--json") {
        let val = json!({
            "session_id": to_hex(view.session_id().as_bytes()),
            "review_id": view.review_id().map(|id| to_hex(id.as_bytes())),
            "candidate_sha512": view.candidate_sha512().map(|d| to_hex(d)),
            "test_exit_code": exit_code,
            "candidate_unchanged": true,
            "status": view.status().as_str(),
        });
        writeln!(std::io::stdout().lock(), "{val}")?;
    } else {
        writeln!(
            std::io::stdout().lock(),
            "Candidate test exit={} · candidate_unchanged=true · status={}",
            exit_code,
            view.status().as_str(),
        )?;
    }
    if exit_code != 0 {
        return Err(format!("candidate test command exited with status {exit_code}").into());
    }
    Ok(())
}

const DECISION_VALUE_FLAGS: &[&str] = &[
    "--home",
    "--session-store",
    "--session",
    "--review",
    "--reviewer-chain",
    "--reviewer-key",
    "--audience",
    "--workspace",
    "--state",
    "--gateway-key",
    "--workspace-dir",
    "--export-jsonl",
    "--export-sidecar",
    "--issued-at",
];

fn cmd_decision(flags: &[String], op_bit: u8) -> CliResult<()> {
    let bool_flags: &[&str] = if op_bit == OP_BIT_WORKSPACE_APPLY {
        &["--json", "--write-project"]
    } else {
        &["--json"]
    };
    let p = ParsedArgs::parse(flags, DECISION_VALUE_FLAGS, bool_flags)?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let session_store = open_session_store(&p, home.as_ref())?;
    let owned_gw = resolve_gateway_paths(&p, home.as_ref())?;
    let session_id = session_store.resolve_session_id(p.req("--session")?)?;
    let write_project = p.has("--write-project");
    if op_bit == OP_BIT_WORKSPACE_APPLY && write_project {
        let journals_dir = resolve_journals_dir(home.as_ref(), &session_store);
        if has_incomplete_journal(&journals_dir, session_id)
            && let Ok(existing) = session_store.inspect_session(session_id)
            && existing.status().as_str() == "applied"
        {
            return resume_applied_writeback(
                &session_store,
                &existing,
                &journals_dir,
                &owned_gw.workspace,
                flags,
                p.has("--json"),
            );
        }
        let (manifest, base_snap, _) =
            session_store.read_session_writeback_snapshots(session_id)?;
        let (inc, exs) = session_store.read_session_scope_rule(session_id)?;
        preflight_project_writeback(
            &owned_gw.workspace,
            &manifest,
            &base_snap,
            Some((&inc, &exs)),
        )?;
    }
    execute_fresh_decision(
        &p,
        flags,
        home.as_ref(),
        &session_store,
        &owned_gw,
        session_id,
        op_bit,
    )
}

fn execute_fresh_decision(
    p: &ParsedArgs,
    flags: &[String],
    home: Option<&DeploymentHome>,
    session_store: &LocalSessionStore,
    owned_gw: &super::home::OwnedGatewayPaths,
    session_id: ObjectId,
    op_bit: u8,
) -> CliResult<()> {
    let expected_review_id = p
        .opt("--review")
        .map(|raw| session_store.resolve_review_id(raw))
        .transpose()?;
    let reviewer_chain_bytes = read_input(p.path("--reviewer-chain")?)?;
    let reviewer_key = load_secret_key(p.path("--reviewer-key")?)?;
    let (view, report) = owned_gw.as_config().execute_session_decision(
        session_store,
        SessionDecisionParams {
            session_id,
            expected_review_id,
            op_bit,
            reviewer_chain_bytes: &reviewer_chain_bytes,
            reviewer_key: &reviewer_key,
            now: p.issued_at()?,
        },
        load_secret_key,
    )?;
    report.checkpoint?;
    let _ = report.export?;
    let receipt_hex = ensure_decision_succeeded(&report.receipt, home, session_store, session_id)?;
    let wb_status = maybe_execute_project_writeback(
        p.has("--write-project"),
        home,
        session_store,
        &owned_gw.workspace,
        session_id,
        &receipt_hex,
        flags,
    )?;
    finish_decision_output(
        session_store,
        &view,
        &receipt_hex,
        op_bit,
        wb_status,
        p.has("--json"),
    )
}

fn resolve_journals_dir(home: Option<&DeploymentHome>, store: &LocalSessionStore) -> PathBuf {
    home.map(DeploymentHome::journals_dir)
        .unwrap_or_else(|| store.root_path().join("writeback"))
}

fn build_apply_resume_argv(flags: &[String]) -> Vec<String> {
    let mut argv = vec![
        "capgate".to_owned(),
        "session".to_owned(),
        "apply".to_owned(),
    ];
    argv.extend(flags.iter().cloned());
    argv
}

fn resume_applied_writeback(
    session_store: &LocalSessionStore,
    view: &LocalSessionView,
    journals_dir: &Path,
    workspace: &Path,
    flags: &[String],
    as_json: bool,
) -> CliResult<()> {
    let receipt_hex = view
        .decision_receipt_id()
        .map_or_else(|| "unknown".to_owned(), |id| to_hex(id.as_bytes()));
    let (manifest, base_snap, cand_snap) =
        session_store.read_session_writeback_snapshots(view.session_id())?;
    let (inc, exs) = session_store.read_session_scope_rule(view.session_id())?;
    let status = execute_journaled_writeback(
        journals_dir,
        workspace,
        view.session_id(),
        &manifest,
        &base_snap,
        &cand_snap,
        Some((&inc, &exs)),
    )
    .map_err(|fail| {
        interrupted_writeback_error(&receipt_hex, &fail, build_apply_resume_argv(flags))
    })?;
    finish_decision_output(
        session_store,
        view,
        &receipt_hex,
        OP_BIT_WORKSPACE_APPLY,
        Some(status.as_str()),
        as_json,
    )
}

fn maybe_execute_project_writeback(
    write_project: bool,
    home: Option<&DeploymentHome>,
    session_store: &LocalSessionStore,
    workspace: &Path,
    session_id: ObjectId,
    receipt_hex: &str,
    flags: &[String],
) -> CliResult<Option<&'static str>> {
    if !write_project {
        return Ok(None);
    }
    let journals_dir = resolve_journals_dir(home, session_store);
    let (manifest, base_snap, cand_snap) =
        session_store.read_session_writeback_snapshots(session_id)?;
    let (inc, exs) = session_store.read_session_scope_rule(session_id)?;
    let status = execute_journaled_writeback(
        &journals_dir,
        workspace,
        session_id,
        &manifest,
        &base_snap,
        &cand_snap,
        Some((&inc, &exs)),
    )
    .map_err(|fail| {
        interrupted_writeback_error(receipt_hex, &fail, build_apply_resume_argv(flags))
    })?;
    Ok(Some(status.as_str()))
}

const SESSION_REVOKE_VALUE_FLAGS: &[&str] = &[
    "--home",
    "--session-store",
    "--session",
    "--issuer-key",
    "--policy",
    "--socket",
    "--gateway-pub",
    "--audience",
    "--workspace",
    "--state",
    "--gateway-key",
    "--workspace-dir",
    "--export-jsonl",
    "--export-sidecar",
    "--issued-at",
];

fn extract_optional_session_positional(
    flags: &[String],
) -> CliResult<(Option<String>, Vec<String>)> {
    let mut positional: Option<String> = None;
    let mut cleaned = Vec::with_capacity(flags.len());
    let mut i = 0;
    while i < flags.len() {
        let cur = &flags[i];
        if SESSION_REVOKE_VALUE_FLAGS.contains(&cur.as_str()) {
            cleaned.push(cur.clone());
            if let Some(val) = flags.get(i + 1) {
                cleaned.push(val.clone());
                i += 2;
            } else {
                i += 1;
            }
        } else if cur.starts_with('-') {
            cleaned.push(cur.clone());
            i += 1;
        } else if positional.is_none() {
            positional = Some(cur.clone());
            i += 1;
        } else {
            return Err(format!("unexpected extra positional argument: {cur}").into());
        }
    }
    Ok((positional, cleaned))
}

fn cmd_revoke(flags: &[String]) -> CliResult<()> {
    let (positional_id, cleaned) = extract_optional_session_positional(flags)?;
    let p = ParsedArgs::parse(&cleaned, SESSION_REVOKE_VALUE_FLAGS, &["--json"])?;
    let raw_session_id = match (p.opt("--session"), positional_id) {
        (Some(_), Some(_)) => {
            return Err(
                "specify session ID either positionally or with --session, not both".into(),
            );
        }
        (Some(s), None) => s.to_owned(),
        (None, Some(s)) => s,
        (None, None) => {
            return Err("missing required session ID (pass <ID> or --session <ID>)".into());
        }
    };
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let store = open_session_store(&p, home.as_ref())?;
    reject_home_conflicts(&p, &["--policy"])?;
    let session_id = store.resolve_session_id(&raw_session_id)?;
    let (issuer, order_bytes, also_ended) =
        sign_session_leaf_revocation(&p, home.as_ref(), &store, session_id)?;
    if p.opt("--socket").is_some() || home.is_some() {
        return submit_signed_revoke_order(
            p.opt_path("--socket"),
            p.opt_path("--gateway-pub"),
            home.as_ref(),
            &issuer,
            &order_bytes,
            &also_ended,
            p.has("--json"),
        );
    }
    submit_explicit_local_session_revoke(&p, &store, session_id, &order_bytes, &also_ended)
}

fn sign_session_leaf_revocation(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
    store: &LocalSessionStore,
    session_id: ObjectId,
) -> CliResult<(capgate_sdk::KeyPair, Vec<u8>, Vec<ObjectId>)> {
    let chain_bytes = store.read_session_chain_bytes(session_id)?;
    let chain = DelegationChain::decode_exact(&chain_bytes)?;
    let leaf_index = chain
        .hops()
        .len()
        .checked_sub(1)
        .ok_or("session chain has zero hops")? as u8;
    let leaf_rev_id = chain.hops()[usize::from(leaf_index)].body().revocation_id;
    let also_ended =
        store.list_active_sessions_sharing_revocation_id(leaf_rev_id, Some(session_id))?;
    let issuer_path = match (p.opt_path("--issuer-key"), home) {
        (Some(k), _) => k.to_path_buf(),
        (None, Some(h)) if h.has_root_key() && h.root_key_path().is_file() => h.root_key_path(),
        _ => {
            return Err(
                "missing required flag --issuer-key (or --home with local root.key)".into(),
            );
        }
    };
    let policy_path = match home {
        Some(h) => h.policy_path(),
        None => p.path("--policy")?.to_path_buf(),
    };
    let issuer = load_secret_key(&issuer_path)?;
    let policy = PolicyRecord::decode_exact(&read_input(&policy_path)?)?;
    let order_bytes =
        sign_revoke_submission(&chain_bytes, leaf_index, &issuer, &policy, p.issued_at()?)
            .map_err(|e| {
                CliError::new(
                    "wrong_issuer",
                    format!("cannot sign revocation for session leaf hop: {e}"),
                )
                .with_why(
                    "supply --issuer-key matching the parent issuer of the session's leaf hop",
                )
            })?;
    Ok((issuer, order_bytes, also_ended))
}

fn submit_explicit_local_session_revoke(
    p: &ParsedArgs,
    store: &LocalSessionStore,
    session_id: ObjectId,
    order_bytes: &[u8],
    also_ended: &[ObjectId],
) -> CliResult<()> {
    let owned = resolve_gateway_paths(p, None)?;
    let tmp = store
        .root_path()
        .join(format!(".tmp-revoke-{}.bin", to_hex(session_id.as_bytes())));
    super::home::write_private_file(&tmp, order_bytes)?;
    let res = owned.as_config().submit_file_with_genesis_check(
        false,
        capgate_protocol::RequestKind::Revoke,
        &tmp,
        load_secret_key,
        |_| {},
    );
    let _ = std::fs::remove_file(&tmp);
    let report = res?;
    report.checkpoint?;
    let _ = report.export?;
    let receipt_hex = to_hex(report.receipt.auth_receipt_id.as_bytes());
    let ended_hex: Vec<String> = also_ended.iter().map(|id| to_hex(id.as_bytes())).collect();
    let mut out = std::io::stdout().lock();
    if p.has("--json") {
        writeln!(
            out,
            "{}",
            json!({"receipt_id": receipt_hex, "also_ended": ended_hex})
        )?;
    } else if ended_hex.is_empty() {
        writeln!(out, "revoked receipt={receipt_hex}")?;
    } else {
        writeln!(
            out,
            "revoked receipt={receipt_hex} also_ended={}",
            ended_hex.join(",")
        )?;
    }
    Ok(())
}

fn finish_decision_output(
    store: &LocalSessionStore,
    view: &LocalSessionView,
    receipt_hex: &str,
    op_bit: u8,
    writeback_status: Option<&str>,
    machine: bool,
) -> CliResult<()> {
    if machine {
        return print_decision_json(store, view, receipt_hex, op_bit, writeback_status);
    }
    print_decision_human(view, op_bit, receipt_hex, writeback_status)
}

fn ensure_decision_succeeded(
    receipt: &capgate_runtime::ActionResult,
    home: Option<&DeploymentHome>,
    session_store: &LocalSessionStore,
    session_id: ObjectId,
) -> CliResult<String> {
    let receipt_hex = to_hex(receipt.auth_receipt_id.as_bytes());
    if receipt.decision.decision != DecisionKind::Allow {
        return Err(format!(
            "reviewer authorization denied ({:?}): receipt={receipt_hex}",
            receipt.decision.reason
        )
        .into());
    }
    if receipt.outcome == Some(ExecOutcome::PreconditionFailed) {
        let mut next = vec![
            "capgate".to_owned(),
            "session".to_owned(),
            "diff".to_owned(),
        ];
        if let Some(h) = home {
            next.extend(["--home".to_owned(), h.root().display().to_string()]);
        } else {
            next.extend([
                "--session-store".to_owned(),
                session_store.root_path().display().to_string(),
            ]);
        }
        next.extend([
            "--session".to_owned(),
            to_hex(session_id.as_bytes())[..8].to_owned(),
        ]);
        return Err(CliError::new(
            "precondition_failed",
            format!("stale base revision conflict (PreconditionFailed): receipt={receipt_hex}"),
        )
        .with_why("another revision was applied after this session started")
        .with_next(next)
        .into());
    }
    if receipt.outcome != Some(ExecOutcome::Succeeded) {
        return Err(format!(
            "workspace decision failed with outcome {:?}: receipt={receipt_hex}",
            receipt.outcome
        )
        .into());
    }
    Ok(receipt_hex)
}

fn print_decision_json(
    store: &LocalSessionStore,
    view: &LocalSessionView,
    receipt_hex: &str,
    op_bit: u8,
    writeback_status: Option<&str>,
) -> CliResult<()> {
    let snap_path = view
        .published_revision()
        .map(|r| store.revision_snapshot_path(view.workspace_name(), r));
    let val = json!({
        "session_id": to_hex(view.session_id().as_bytes()),
        "workspace": view.workspace_name().as_str(),
        "review_id": view.review_id().map(|id| to_hex(id.as_bytes())),
        "status": view.status().as_str(),
        "base_revision": view.base_revision(),
        "published_revision": view.published_revision(),
        "receipt_id": receipt_hex,
        "outcome": "Succeeded",
        "snapshot_path": snap_path.map(|p| p.display().to_string()),
        "project_files_written": op_bit == OP_BIT_WORKSPACE_APPLY && writeback_status.is_some(),
        "writeback_status": writeback_status.unwrap_or("not_written"),
    });
    writeln!(std::io::stdout().lock(), "{val}")?;
    Ok(())
}

fn print_decision_human(
    view: &LocalSessionView,
    op_bit: u8,
    receipt_hex: &str,
    writeback_status: Option<&str>,
) -> CliResult<()> {
    let rev_str = view
        .review_id()
        .map_or_else(|| "none".to_owned(), |id| to_hex(id.as_bytes()));
    let mut out = std::io::stdout().lock();
    if op_bit == OP_BIT_WORKSPACE_APPLY {
        writeln!(
            out,
            "Applied {rev_str} · {} r{} -> r{} · receipt={receipt_hex}",
            view.workspace_name().as_str(),
            view.base_revision(),
            view.published_revision().unwrap_or(view.base_revision()),
        )?;
        match writeback_status {
            Some(_) => writeln!(out, "Project files: written")?,
            None => writeln!(
                out,
                "Project files: not written (pass --write-project to write into --workspace-dir)"
            )?,
        }
    } else {
        writeln!(
            out,
            "Discarded {rev_str} · {} · receipt={receipt_hex}",
            view.workspace_name().as_str(),
        )?;
    }
    Ok(())
}

struct TempStoreCleanup(PathBuf);
impl Drop for TempStoreCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open_session_store(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
) -> CliResult<LocalSessionStore> {
    reject_home_conflicts(p, &["--session-store"])?;
    let dir = match home {
        Some(h) => h.sessions_dir(),
        None => p.path("--session-store")?.to_path_buf(),
    };
    Ok(LocalSessionStore::open_or_init(&dir)?)
}

fn open_run_session_store(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
    temp_guard: &mut Option<TempStoreCleanup>,
) -> CliResult<LocalSessionStore> {
    if let Some(h) = home {
        return Ok(LocalSessionStore::open_or_init(&h.sessions_dir())?);
    }
    if let Some(dir) = p.opt_path("--session-store") {
        return Ok(LocalSessionStore::open_or_init(dir)?);
    }
    if !p.has("--demo") {
        return Err("missing required flag --session-store (or --home)".into());
    }
    let id = capgate_runtime::random_object_id()?;
    let tmp = std::env::temp_dir().join(format!("cg-demo-store-{}", to_hex(id.as_bytes())));
    let store = LocalSessionStore::open_or_init(&tmp)?;
    *temp_guard = Some(TempStoreCleanup(tmp));
    Ok(store)
}

pub(super) fn split_double_dash(args: &[String]) -> CliResult<(&[String], &[String])> {
    let Some(pos) = args.iter().position(|a| a == "--") else {
        return Err("expected '-- <command> [args...]'".into());
    };
    let cmd = &args[pos + 1..];
    if cmd.is_empty() {
        return Err("expected non-empty command after '--'".into());
    }
    Ok((&args[..pos], cmd))
}

fn load_validated_epoch(policy_path: &Path, trust_path: &Path) -> CliResult<ValidatedEpoch> {
    let pol = PolicyRecord::decode_exact(&read_input(policy_path)?)?;
    let tr = TrustBundle::decode_exact(&read_input(trust_path)?)?;
    Ok(ValidatedEpoch::validate(pol, tr)?)
}

fn open_optional_state(
    p: &ParsedArgs,
    home: Option<&DeploymentHome>,
    epoch: &ValidatedEpoch,
) -> CliResult<Option<StateStore>> {
    let path = match (p.opt_path("--state"), home) {
        (Some(s), None) => Some(s.to_path_buf()),
        (None, Some(h)) => Some(h.state_path()),
        _ => None,
    };
    match path {
        Some(path) => Ok(Some(StateStore::open_existing(
            &path,
            &epoch.policy().deployment,
        )?)),
        None => Ok(None),
    }
}

fn parse_changes_mode(opt: Option<&str>) -> CliResult<SessionChangesMode> {
    match opt {
        None | Some("read-only") => Ok(SessionChangesMode::ReadOnly),
        Some("review") => Ok(SessionChangesMode::Review),
        Some(other) => {
            Err(format!("unknown --changes '{other}' (expected read-only or review)").into())
        }
    }
}

fn resolve_init_profile(p: &ParsedArgs, home: Option<&DeploymentHome>) -> CliResult<ProfileId> {
    match (p.opt_path("--policy"), p.opt("--profile"), home) {
        (Some(_), Some(_), _) => Err("specify either --policy or --profile, not both".into()),
        (Some(pol_path), None, _) => {
            Ok(PolicyRecord::decode_exact(&read_input(pol_path)?)?.profile)
        }
        (None, Some(prof), _) => Ok(parse_profile(prof)?),
        (None, None, Some(h)) => Ok(h.profile()),
        (None, None, None) => Ok(ProfileId::Default),
    }
}

fn format_session_json(view: &LocalSessionView) -> Value {
    json!({
        "session_id": to_hex(view.session_id().as_bytes()),
        "workspace": view.workspace_name().as_str(),
        "base_revision": view.base_revision(),
        "base_effect_digest": to_hex(view.base_effect_digest()),
        "mode": mode_str(view.mode()),
        "changes": view.changes().as_str(),
        "status": view.status().as_str(),
        "cmd_exit_code": view.cmd_exit_code(),
        "review_id": view.review_id().map(|id: ObjectId| to_hex(id.as_bytes())),
        "candidate_sha512": view.candidate_sha512().map(|d| to_hex(d)),
        "last_test_exit_code": view.last_test_exit_code(),
        "published_revision": view.published_revision(),
        "decision_receipt_id": view.decision_receipt_id().map(|id: ObjectId| to_hex(id.as_bytes())),
    })
}

fn print_session_view(view: &LocalSessionView, machine: bool) -> CliResult<()> {
    let mut out = std::io::stdout().lock();
    if machine {
        writeln!(out, "{}", format_session_json(view))?;
    } else {
        writeln!(
            out,
            "[capgate] session={} workspace={} base=r{} mode={} changes={} status={}",
            to_hex(view.session_id().as_bytes()),
            view.workspace_name().as_str(),
            view.base_revision(),
            mode_str(view.mode()),
            view.changes().as_str(),
            view.status().as_str(),
        )?;
    }
    Ok(())
}

fn print_manifest_diff(
    view: &LocalSessionView,
    manifest: &FrozenCandidateManifest,
    rendered: &str,
    machine: bool,
) -> CliResult<()> {
    let mut out = std::io::stdout().lock();
    if machine {
        let rows: Vec<Value> = manifest
            .changes()
            .iter()
            .map(|c| {
                json!({
                    "op": c.op().code(),
                    "path": c.path(),
                    "old_len": c.old_len(),
                    "new_len": c.new_len(),
                })
            })
            .collect();
        let val = json!({
            "session_id": to_hex(view.session_id().as_bytes()),
            "workspace": view.workspace_name().as_str(),
            "status": view.status().as_str(),
            "review_id": to_hex(manifest.review_id().as_bytes()),
            "base_revision": manifest.base_revision(),
            "candidate_sha512": to_hex(manifest.candidate_sha512()),
            "changed_paths": manifest.changes().len(),
            "changed_bytes": manifest.changed_bytes(),
            "changes": rows,
            "diff": rendered,
        });
        writeln!(out, "{val}")?;
    } else {
        write!(out, "{rendered}")?;
    }
    Ok(())
}
