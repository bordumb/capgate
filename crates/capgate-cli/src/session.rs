//! CLI handlers for `capgate run` and `capgate session` (`Spec 0023 §3.1`).

use super::{
    CliResult,
    args::{ParsedArgs, RequestedRunMode, parse_id, parse_profile, parse_requested_run_mode},
    enforced_session::{
        EnforcedGatewayMode, EnforcedSessionRequest, notify_live_session_freeze_if_active,
        run_enforced_fuse_session,
    },
    help,
};
use capgate_protocol::{
    CanonicalName, DecisionKind, EnforcementMode, ExecOutcome, ObjectId, PolicyRecord, ProfileId,
    TrustBundle, to_hex,
};
use capgate_runtime::{
    HostContainmentCapabilities, StateStore,
    local_session::{
        FrozenCandidateManifest, LocalSessionStore, LocalSessionView, OP_BIT_WORKSPACE_APPLY,
        OP_BIT_WORKSPACE_DISCARD, ScrubbedEnvAllowlist, SessionChangesMode, SessionDecisionParams,
        SessionRunParams, ensure_demo_workspace_initialized, run_bounded_subprocess_session,
        test_frozen_candidate, verify_session_mode_preflight, verify_session_mode_with_supervisor,
    },
};
use capgate_sdk::{ValidatedEpoch, load_public_key, load_secret_key, read_input};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};

pub(super) fn run_command(rest: &[String]) -> CliResult<()> {
    let (flag_slice, command) = split_double_dash(rest)?;
    let p = parse_run_flags(flag_slice)?;
    let epoch = load_validated_epoch(p.path("--policy")?, p.path("--trust")?)?;
    let requested = p
        .opt("--mode")
        .map(parse_requested_run_mode)
        .transpose()?
        .unwrap_or(RequestedRunMode::Auto);
    let host_caps = HostContainmentCapabilities::probe();
    let effective_mode = resolve_effective_run_mode(requested, epoch.policy().mode, &host_caps)?;
    let view = match effective_mode {
        EnforcementMode::Cooperative => execute_cooperative_run(&p, &epoch, &host_caps, command)?,
        EnforcementMode::Enforced => execute_enforced_run(&p, &epoch, &host_caps, command)?,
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
    let supervisor_attached =
        target == Some(EnforcementMode::Enforced) && cfg!(target_os = "linux");
    Ok(verify_session_mode_with_supervisor(
        target,
        policy_mode,
        host_caps,
        supervisor_attached,
    )?)
}

fn execute_cooperative_run(
    p: &ParsedArgs,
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
    let live_state = open_optional_state(p, epoch)?;
    let mut temp_demo_guard = None;
    let store = open_run_session_store(p, &mut temp_demo_guard)?;
    let workspace_name = resolve_run_workspace_name(p, &store, epoch.policy().profile)?;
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
    let (gw_mode, mut host_paths) = parse_enforced_gateway_mode(p)?;
    host_paths.push(grant_path.to_path_buf());
    host_paths.push(leaf_key_path.to_path_buf());
    host_paths.push(p.path("--policy")?.to_path_buf());
    host_paths.push(p.path("--trust")?.to_path_buf());

    let mut temp_demo_guard = None;
    let store = open_run_session_store(p, &mut temp_demo_guard)?;
    let workspace_name = resolve_run_workspace_name(p, &store, epoch.policy().profile)?;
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
        command,
    })?)
}

fn parse_enforced_gateway_mode<'a>(
    p: &'a ParsedArgs,
) -> CliResult<(EnforcedGatewayMode<'a>, Vec<PathBuf>)> {
    match (p.opt_path("--socket"), p.opt_path("--state")) {
        (Some(sock), None) => parse_external_socket_mode(p, sock),
        (None, Some(state_path)) => parse_embedded_state_mode(p, state_path),
        (Some(_), Some(_)) => {
            Err("specify either --socket or --state for enforced session, not both".into())
        }
        (None, None) => Err(
            "enforced FUSE session requires either (--socket PATH --gateway-pub PATH) or (--state PATH --gateway-key PATH)"
                .into(),
        ),
    }
}

fn parse_external_socket_mode<'a>(
    p: &'a ParsedArgs,
    sock: &'a Path,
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
    let gw_pub_path = p
        .opt_path("--gateway-pub")
        .ok_or("enforced session with --socket requires --gateway-pub PATH")?;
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
) -> CliResult<(EnforcedGatewayMode<'a>, Vec<PathBuf>)> {
    if p.opt("--gateway-pub").is_some() {
        return Err("--gateway-pub applies to --socket; use --gateway-key with --state".into());
    }
    let gw_key_path = p.opt_path("--gateway-key").ok_or(
        "enforced session with --state requires --gateway-key PATH (or use --socket + --gateway-pub)",
    )?;
    let gateway_key = load_secret_key(gw_key_path)?;
    let export_paths = match (p.opt_path("--export-jsonl"), p.opt_path("--export-sidecar")) {
        (Some(j), Some(s)) => Some((j, s)),
        (None, None) => None,
        _ => return Err("--export-jsonl and --export-sidecar must be supplied together".into()),
    };
    Ok((
        EnforcedGatewayMode::EmbeddedState {
            state_path,
            gateway_key: Box::new(gateway_key),
            gateway_key_path: gw_key_path,
            workspace_dir: p.opt_path("--workspace-dir"),
            export_paths,
        },
        Vec::new(),
    ))
}

fn parse_run_flags(flag_slice: &[String]) -> CliResult<ParsedArgs> {
    let p = ParsedArgs::parse(
        flag_slice,
        &[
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
    if p.opt("--workspace").is_some() == p.has("--demo") {
        return Err(
            "specify exactly one of --workspace NAME or --demo (mutually exclusive)".into(),
        );
    }
    Ok(p)
}

fn resolve_run_workspace_name(
    p: &ParsedArgs,
    store: &LocalSessionStore,
    profile: ProfileId,
) -> CliResult<CanonicalName> {
    if p.has("--demo") {
        Ok(ensure_demo_workspace_initialized(store, profile)?)
    } else {
        Ok(CanonicalName::parse(p.req("--workspace")?)?)
    }
}

fn host_env_allowlist() -> ScrubbedEnvAllowlist {
    ScrubbedEnvAllowlist::new(
        std::env::var("PATH").unwrap_or_default(),
        std::env::var("LANG").unwrap_or_default(),
        std::env::var("LC_ALL").unwrap_or_default(),
        std::env::var("TERM").unwrap_or_default(),
    )
}

pub(super) fn run_session(rest: &[String]) -> CliResult<()> {
    let Some((sub, tail)) = rest.split_first() else {
        return Err(
            "usage: capgate session <check|init-workspace|inspect|freeze|diff|test|apply|discard> [flags]"
                .into(),
        );
    };
    if help::is_help(tail)
        && let Some(usage) = help::command_usage("session")
    {
        return help::print_help(usage);
    }
    match sub.as_str() {
        "check" => cmd_check(tail),
        "init-workspace" => cmd_init_workspace(tail),
        "inspect" => cmd_inspect(tail),
        "freeze" => cmd_freeze(tail),
        "diff" => cmd_diff(tail),
        "test" => cmd_test(tail),
        "apply" => cmd_decision(tail, OP_BIT_WORKSPACE_APPLY),
        "discard" => cmd_decision(tail, OP_BIT_WORKSPACE_DISCARD),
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
            "enforced_ready": caps.enforced_ready(),
            "missing_prerequisites": missing,
        });
        writeln!(std::io::stdout().lock(), "{val}")?;
    } else {
        writeln!(
            std::io::stdout().lock(),
            "os={} unprivileged={} fuse={} openat2={} seccomp_unotify={} user_ns_mount={} enforced_ready={}",
            caps.os(),
            caps.unprivileged_caller(),
            caps.fuse_available(),
            caps.openat2_resolve_beneath(),
            caps.seccomp_unotify(),
            caps.user_ns_mount_isolation(),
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

fn cmd_init_workspace(flags: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        flags,
        &[
            "--session-store",
            "--source-dir",
            "--workspace-name",
            "--policy",
            "--profile",
        ],
        &["--json"],
    )?;
    let profile = resolve_init_profile(&p)?;
    let store = LocalSessionStore::open_or_init(p.path("--session-store")?)?;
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
    let p = ParsedArgs::parse(flags, &["--session-store", "--session"], &["--json"])?;
    let store = LocalSessionStore::open_or_init(p.path("--session-store")?)?;
    let view = store.inspect_session(parse_id(p.req("--session")?)?)?;
    print_session_view(&view, p.has("--json"))
}

fn cmd_freeze(flags: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        flags,
        &[
            "--session-store",
            "--session",
            "--policy",
            "--trust",
            "--state",
            "--issued-at",
        ],
        &["--json"],
    )?;
    let store = LocalSessionStore::open_or_init(p.path("--session-store")?)?;
    let epoch = load_validated_epoch(p.path("--policy")?, p.path("--trust")?)?;
    let live_state = open_optional_state(&p, &epoch)?;
    let session_id = parse_id(p.req("--session")?)?;
    let now = p.issued_at()?;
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
            "--session-store",
            "--session",
            "--policy",
            "--trust",
            "--state",
            "--issued-at",
        ],
        &["--json"],
    )?;
    let store = LocalSessionStore::open_or_init(p.path("--session-store")?)?;
    let epoch = match (p.opt_path("--policy"), p.opt_path("--trust")) {
        (Some(pol), Some(tr)) => Some(load_validated_epoch(pol, tr)?),
        (None, None) => None,
        _ => return Err("supply --policy and --trust together".into()),
    };
    let live_state = match epoch.as_ref() {
        Some(ep) => open_optional_state(&p, ep)?,
        None => None,
    };
    let now = if epoch.is_some() {
        Some(p.issued_at()?)
    } else {
        None
    };
    let session_id = parse_id(p.req("--session")?)?;
    let (view, manifest, rendered) =
        store.freeze_or_diff_session(session_id, epoch.as_ref(), live_state.as_ref(), now)?;
    print_manifest_diff(&view, &manifest, &rendered, p.has("--json"))
}

fn cmd_test(rest: &[String]) -> CliResult<()> {
    let (flag_slice, command) = split_double_dash(rest)?;
    let p = ParsedArgs::parse(flag_slice, &["--session-store", "--session"], &["--json"])?;
    let store = LocalSessionStore::open_or_init(p.path("--session-store")?)?;
    let session_id = parse_id(p.req("--session")?)?;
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

fn cmd_decision(flags: &[String], op_bit: u8) -> CliResult<()> {
    let p = ParsedArgs::parse(
        flags,
        &[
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
        ],
        &["--json"],
    )?;
    let session_store = LocalSessionStore::open_or_init(p.path("--session-store")?)?;
    let session_id = parse_id(p.req("--session")?)?;
    let expected_review_id = p.opt("--review").map(parse_id).transpose()?;
    let reviewer_chain_bytes = read_input(p.path("--reviewer-chain")?)?;
    let reviewer_key = load_secret_key(p.path("--reviewer-key")?)?;
    let now = p.issued_at()?;
    let (view, report) = p.gateway()?.execute_session_decision(
        &session_store,
        SessionDecisionParams {
            session_id,
            expected_review_id,
            op_bit,
            reviewer_chain_bytes: &reviewer_chain_bytes,
            reviewer_key: &reviewer_key,
            now,
        },
        load_secret_key,
    )?;
    report.checkpoint?;
    let _ = report.export?;
    finish_decision_output(
        &session_store,
        &view,
        &report.receipt,
        op_bit,
        p.has("--json"),
    )
}

fn finish_decision_output(
    store: &LocalSessionStore,
    view: &LocalSessionView,
    receipt: &capgate_runtime::ActionResult,
    op_bit: u8,
    machine: bool,
) -> CliResult<()> {
    let receipt_hex = ensure_decision_succeeded(receipt)?;
    if machine {
        return print_decision_json(store, view, &receipt_hex);
    }
    print_decision_human(view, op_bit, &receipt_hex)
}

fn ensure_decision_succeeded(receipt: &capgate_runtime::ActionResult) -> CliResult<String> {
    let receipt_hex = to_hex(receipt.auth_receipt_id.as_bytes());
    if receipt.decision.decision != DecisionKind::Allow {
        return Err(format!(
            "reviewer authorization denied ({:?}): receipt={receipt_hex}",
            receipt.decision.reason
        )
        .into());
    }
    if receipt.outcome == Some(ExecOutcome::PreconditionFailed) {
        return Err(format!(
            "stale base revision conflict (PreconditionFailed): receipt={receipt_hex}"
        )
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
    });
    writeln!(std::io::stdout().lock(), "{val}")?;
    Ok(())
}

fn print_decision_human(view: &LocalSessionView, op_bit: u8, receipt_hex: &str) -> CliResult<()> {
    let rev_str = view
        .review_id()
        .map_or_else(|| "none".to_owned(), |id| to_hex(id.as_bytes()));
    if op_bit == OP_BIT_WORKSPACE_APPLY {
        writeln!(
            std::io::stdout().lock(),
            "Applied {rev_str} · {} r{} -> r{} · receipt={receipt_hex}",
            view.workspace_name().as_str(),
            view.base_revision(),
            view.published_revision().unwrap_or(view.base_revision()),
        )?;
    } else {
        writeln!(
            std::io::stdout().lock(),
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

fn open_run_session_store(
    p: &ParsedArgs,
    temp_guard: &mut Option<TempStoreCleanup>,
) -> CliResult<LocalSessionStore> {
    if let Some(dir) = p.opt_path("--session-store") {
        return Ok(LocalSessionStore::open_or_init(dir)?);
    }
    if !p.has("--demo") {
        return Err("missing required flag --session-store".into());
    }
    let id = capgate_runtime::random_object_id()?;
    let tmp = std::env::temp_dir().join(format!("cg-demo-store-{}", to_hex(id.as_bytes())));
    let store = LocalSessionStore::open_or_init(&tmp)?;
    *temp_guard = Some(TempStoreCleanup(tmp));
    Ok(store)
}

fn split_double_dash(args: &[String]) -> CliResult<(&[String], &[String])> {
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

fn open_optional_state(p: &ParsedArgs, epoch: &ValidatedEpoch) -> CliResult<Option<StateStore>> {
    match p.opt_path("--state") {
        Some(path) => Ok(Some(StateStore::open_existing(
            path,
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

fn resolve_init_profile(p: &ParsedArgs) -> CliResult<ProfileId> {
    match (p.opt_path("--policy"), p.opt("--profile")) {
        (Some(_), Some(_)) => Err("specify either --policy or --profile, not both".into()),
        (Some(pol_path), None) => Ok(PolicyRecord::decode_exact(&read_input(pol_path)?)?.profile),
        (None, Some(prof)) => Ok(parse_profile(prof)?),
        (None, None) => Ok(ProfileId::Default),
    }
}

fn mode_str(m: EnforcementMode) -> &'static str {
    match m {
        EnforcementMode::Enforced => "enforced",
        EnforcementMode::Cooperative => "cooperative",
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
