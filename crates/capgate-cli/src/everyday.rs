//! Everyday user-facing Capgate porcelain (`capgate`, `init`, `run --allow`, `review`, `revoke <id>`)
//! built cleanly over the same cryptographic core, deployment home, and journaled writeback
//! (`Spec 0029 §3`).

use super::{
    CliResult,
    args::{
        ParsedArgs, parse_exclude_rule, parse_mode, parse_read_log_mode, parse_ttl_duration,
        sort_canonical_excludes,
    },
    delegate::submit_signed_revoke_order,
    enforced_session::{
        BackingTree, EnforcedGatewayMode, EnforcedSessionEnd, EnforcedSessionRequest,
        channel::{ChannelGrant, ChannelTarget, Traffic, mint_channel_grant},
        run_enforced_fuse_session,
        setup::{
            SessionSetup,
            passed_env::PassedVariables,
            program::{CommandError, ProgramDir, ProtectedDirs, SESSION_DIRS, resolve_command},
        },
    },
    format::{CliError, closest_match, escape_terminal_text, shell_quote_arg},
    home::{DeploymentHome, init_expert_home, mode_str},
    project_link::{
        LinkOutcome, ProjectLink, existing_link_home_dir, find_linked_project,
        inspect_exact_project_link, link_or_inspect_project, private_registry_root,
        refuse_inside_active_session,
    },
    session::{host_env_allowlist, require_saved_edits, split_double_dash},
    writeback::{
        execute_journaled_writeback, has_incomplete_journal, interrupted_writeback_error,
        preflight_project_writeback,
    },
};
use capgate_files::account_home_dir;
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, EnforcementMode, ExecOutcome,
    MatchMode, NAMESPACE_FILESYSTEM, ObjectId, PolicyRecord, ProfileId, ResourceScope, SuiteId,
    to_hex, validate_canonical_excludes,
};
use capgate_runtime::{
    HostContainmentCapabilities, StateStore,
    local_session::{
        BackingTreeReader, CandidateChangeOp, FrozenCandidateManifest, LocalSessionLifecycle,
        LocalSessionStore, LocalSessionView, NAMESPACE_LOCAL_WORKSPACE_REVISION,
        OP_BIT_WORKSPACE_APPLY, OP_BIT_WORKSPACE_DISCARD, PinnedHostTreeReader,
        ScrubbedEnvAllowlist, SessionChangesMode, SessionDecisionParams, SessionEdits,
        SessionRunParams, WorkspaceTreeSnapshot, run_bounded_subprocess_session,
    },
};
use capgate_sdk::{
    GrantV2Params, KeyPair, load_public_key, load_secret_key, mint_root_grant_v2, read_input,
    sign_revoke_submission,
};
use serde_json::json;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const RUN_WRAPPER_EXIT_CODE: u8 = 125;

/// Bare `capgate` command: show linked project status + one next command, or welcome overview.
pub(super) fn bare_status() -> CliResult<()> {
    refuse_inside_active_session()?;
    let cwd = std::env::current_dir()?;
    let mut out = std::io::stdout().lock();
    let Some((link, home)) = find_linked_project(&cwd)? else {
        writeln!(
            out,
            "Capgate {} — no project linked in this directory.\n\n\
Everyday commands:\n\
  capgate init                             Link this project\n\
  capgate run --allow PATH -- <cmd>        Run a command with scoped access\n\
  capgate review [<id>]                    Inspect diff and apply or discard changes\n\
  capgate revoke <id>                      Immediately end an active session\n\
  capgate demo                             Run a self-contained walkthrough\n\n\
Next: capgate init",
            env!("CARGO_PKG_VERSION")
        )?;
        return Ok(());
    };
    let store = LocalSessionStore::open_or_init(&home.sessions_dir())?;
    let sessions = store.list_sessions()?;
    let (lost, kept) = split_lost_sessions(&store, sessions)?;
    let active = kept
        .iter()
        .filter(|s| s.status() == LocalSessionLifecycle::Active)
        .count();
    let pending: Vec<&LocalSessionView> = kept
        .iter()
        .filter(|s| is_pending_review(s, &home))
        .collect();
    writeln!(
        out,
        "Project: {} ({})\nMode:    {}\nActive:  {}\nPending: {}",
        home.audience().as_str(),
        escape_terminal_text(&link.project_path.display().to_string()),
        mode_str(home.mode()),
        active,
        pending.len(),
    )?;
    if !lost.is_empty() {
        writeln!(
            out,
            "Lost:    {} (stopped before changes were saved)",
            lost.len()
        )?;
    }
    if let Some(first) = pending.first() {
        let short = &to_hex(first.session_id().as_bytes())[..8];
        writeln!(out, "Next:    capgate review {short}")?;
    } else {
        writeln!(out, "Next:    capgate run --allow <path> -- <command>")?;
    }
    Ok(())
}

/// Dispatch `capgate init`: `--home` routes to expert init; otherwise everyday project init.
pub(super) fn init_dispatch(rest: &[String]) -> CliResult<()> {
    if rest.iter().any(|a| a == "--home") {
        return init_expert_home(rest);
    }
    refuse_inside_active_session()?;
    let (dir_opt, flags) = if rest.first().is_some_and(|a| !a.starts_with('-')) {
        (Some(PathBuf::from(&rest[0])), &rest[1..])
    } else {
        (None, rest)
    };
    let p = ParsedArgs::parse(flags, &["--mode", "--read-log"], &["--relink", "--json"])?;
    let read_log = p.opt("--read-log").map(parse_read_log_mode).transpose()?;
    let project_dir = match dir_opt {
        Some(d) => d,
        None => std::env::current_dir()?,
    };
    if !p.has("--relink")
        && p.opt("--mode").is_none()
        && let Some(existing) = inspect_exact_project_link(&project_dir)?
    {
        if let Some(rl) = read_log {
            let label = match rl {
                capgate_protocol::ObservationRelease::Fast => "fast",
                capgate_protocol::ObservationRelease::Strict => "strict",
            };
            return Err(CliError::new(
                "already_linked",
                "project is already linked; use 'capgate read-log' to change its read log mode",
            )
            .with_next(vec!["capgate".into(), "read-log".into(), label.into()])
            .into());
        }
        return print_everyday_init_outcome(
            &project_dir,
            LinkOutcome::AlreadyLinked(existing),
            p.has("--json"),
        );
    }
    if p.has("--relink") {
        confirm_relink_if_needed(&project_dir, &p)?;
    }
    let mode = resolve_everyday_init_mode(&p)?;
    let effective_read_log = Some(read_log.unwrap_or(capgate_protocol::ObservationRelease::Fast));
    let outcome =
        link_or_inspect_project(&project_dir, mode, p.has("--relink"), effective_read_log)?;
    print_everyday_init_outcome(&project_dir, outcome, p.has("--json"))
}

/// Rotate the active policy epoch's schema 3 read log mode (`capgate read-log fast|strict`).
pub(super) fn read_log(rest: &[String]) -> CliResult<()> {
    refuse_inside_active_session()?;
    let Some(mode_arg) = rest.first().filter(|a| !a.starts_with('-')) else {
        return Err(CliError::new(
            "missing_read_log_mode",
            "expected 'fast' or 'strict': capgate read-log fast|strict",
        )
        .into());
    };
    let release = parse_read_log_mode(mode_arg)?;
    let p = ParsedArgs::parse(&rest[1..], &["--home"], &["--json"])?;
    let home = if let Some(h) = p.opt_path("--home") {
        DeploymentHome::open(h)?
    } else {
        require_linked_project()?.1
    };
    let (epoch_num, digest) = home.rotate_read_log_mode(release)?;
    let label = match release {
        capgate_protocol::ObservationRelease::Fast => "fast",
        capgate_protocol::ObservationRelease::Strict => "strict",
    };
    if p.has("--json") {
        writeln!(
            std::io::stdout().lock(),
            "{}",
            serde_json::to_string_pretty(&json!({
                "read_log": label,
                "epoch": epoch_num,
                "policy_digest": to_hex(&digest),
            }))?
        )?;
    } else {
        writeln!(
            std::io::stdout().lock(),
            "Read log mode set to {label} (epoch={epoch_num} policy_digest={})",
            &to_hex(&digest)[..16]
        )?;
    }
    Ok(())
}

fn confirm_relink_if_needed(project_dir: &Path, p: &ParsedArgs) -> CliResult<()> {
    let Some(prev_home) = existing_link_home_dir(project_dir)? else {
        return Ok(());
    };
    if !std::io::stdin().is_terminal() {
        if p.opt("--mode").is_none() {
            return Err(CliError::new(
                "relink_confirmation_required",
                format!(
                    "refusing to relink '{}' without an interactive terminal (previous records kept at {})",
                    project_dir.display(),
                    prev_home.display()
                ),
            )
            .with_why("pass --mode cooperative (or --mode enforced) to confirm relinking non-interactively")
            .with_next(vec![
                "capgate".into(),
                "init".into(),
                "--relink".into(),
                "--mode".into(),
                "cooperative".into(),
            ])
            .into());
        }
        return Ok(());
    }
    let mut err = std::io::stderr().lock();
    write!(
        err,
        "Create a fresh deployment home for '{}' (keeping previous records at {})? [y/N]: ",
        project_dir.display(),
        prev_home.display()
    )?;
    err.flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let ans = line.trim().to_ascii_lowercase();
    if ans != "y" && ans != "yes" {
        return Err(CliError::new("init_cancelled", "relink cancelled").into());
    }
    Ok(())
}

fn resolve_everyday_init_mode(p: &ParsedArgs) -> CliResult<EnforcementMode> {
    let caps = HostContainmentCapabilities::probe();
    match p.opt("--mode").map(parse_mode).transpose()? {
        Some(EnforcementMode::Enforced) => {
            if !caps.enforced_ready() {
                let mut err = CliError::new(
                    "enforced_unavailable",
                    format!(
                        "this host cannot run enforced mode (missing: {})",
                        caps.missing_enforced_prerequisites().join(", ")
                    ),
                )
                .with_next(vec![
                    "capgate".into(),
                    "init".into(),
                    "--mode".into(),
                    "cooperative".into(),
                ]);
                if caps.os() == "macos" && !caps.macos_fskit_enabled() {
                    err = err.with_why(
                        "install CapgateFS.app and enable CapgateFS in System Settings -> General -> Login Items & Extensions -> File System Extensions",
                    );
                }
                return Err(err.into());
            }
            Ok(EnforcementMode::Enforced)
        }
        Some(EnforcementMode::Cooperative) => Ok(EnforcementMode::Cooperative),
        None if caps.enforced_ready() => Ok(EnforcementMode::Enforced),
        None => confirm_cooperative_mode_interactive(&caps),
    }
}

fn confirm_cooperative_mode_interactive(
    caps: &HostContainmentCapabilities,
) -> CliResult<EnforcementMode> {
    if !std::io::stdin().is_terminal() {
        let why = if caps.os() == "macos" && !caps.macos_fskit_enabled() {
            "enable CapgateFS in System Settings -> File System Extensions for enforced mode, or pass --mode cooperative"
        } else {
            "stdin is not interactive; pass --mode cooperative to confirm explicitly"
        };
        return Err(CliError::new(
            "cooperative_confirmation_required",
            "this computer cannot enforce filesystem containment (cooperative mode only)",
        )
        .with_why(why)
        .with_next(vec![
            "capgate".into(),
            "init".into(),
            "--mode".into(),
            "cooperative".into(),
        ])
        .into());
    }
    let mut err = std::io::stderr().lock();
    if caps.os() == "macos" && !caps.macos_fskit_enabled() {
        writeln!(
            err,
            "CapgateFS is not enabled in System Settings -> General -> Login Items & Extensions -> File System Extensions."
        )?;
    }
    write!(
        err,
        "This computer cannot stop a command from reading other files (cooperative mode only).\n\
Continue linking this project in cooperative mode? [y/N]: "
    )?;
    err.flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let answer = line.trim().to_ascii_lowercase();
    if answer == "y" || answer == "yes" {
        Ok(EnforcementMode::Cooperative)
    } else {
        Err(CliError::new("init_cancelled", "initialization cancelled").into())
    }
}

fn print_everyday_init_outcome(
    project_dir: &Path,
    outcome: LinkOutcome,
    as_json: bool,
) -> CliResult<()> {
    let (home, status_label, prev_home) = match outcome {
        LinkOutcome::Created(h) => (h, "created", None),
        LinkOutcome::AlreadyLinked(h) => (h, "already_linked", None),
        LinkOutcome::Relinked {
            home,
            previous_home_dir,
        } => (home, "relinked", Some(previous_home_dir)),
    };
    let read_log_label = home.read_log_label();
    let mut out = std::io::stdout().lock();
    if as_json {
        let mut val = json!({
            "status": status_label,
            "project": home.audience().as_str(),
            "project_dir": project_dir.canonicalize().unwrap_or_else(|_| project_dir.to_path_buf()).display().to_string(),
            "home_dir": home.root().display().to_string(),
            "mode": mode_str(home.mode()),
            "read_log": read_log_label,
            "audience": home.audience().as_str(),
            "workspace_id": to_hex(home.workspace_id().as_bytes()),
        });
        if let Some(prev) = prev_home {
            val["previous_home_dir"] = json!(prev.display().to_string());
        }
        writeln!(out, "{val}")?;
    } else {
        writeln!(
            out,
            "Linked project {} ({status_label}) · mode={} · read log={read_log_label}\n  home={}",
            home.audience().as_str(),
            mode_str(home.mode()),
            home.root().display(),
        )?;
        if let Some(prev) = prev_home {
            writeln!(out, "  previous_home_kept={}", prev.display())?;
        }
        writeln!(out, "  next: capgate run --allow <path> -- <command>")?;
    }
    Ok(())
}

/// Everyday `capgate run --allow <PATH> [--except <PATH>]... [--read-only] [--ttl <DUR>] -- <CMD>`.
/// Every wrapper failure exits with code `125`; otherwise the child's exact exit code is preserved.
pub(super) fn run_allow(rest: &[String]) -> CliResult<()> {
    match run_allow_inner(rest) {
        Ok(0) => Ok(()),
        Ok(child_code) => Err(CliError::new(
            "child_exited_nonzero",
            format!("command exited with status {child_code}"),
        )
        .with_exit(u8::try_from(child_code.clamp(1, 255)).unwrap_or(1))
        .into()),
        Err(err) => {
            let cli = match err.downcast::<CliError>() {
                Ok(c) => *c,
                Err(other) => CliError::new("run_failed", other.to_string()),
            };
            Err(cli.with_exit(RUN_WRAPPER_EXIT_CODE).into())
        }
    }
}

fn run_allow_inner(rest: &[String]) -> CliResult<i32> {
    refuse_inside_active_session()?;
    let (flag_slice, command) = split_double_dash(rest)?;
    let p = ParsedArgs::parse_with_multi(
        flag_slice,
        &["--allow", "--connect", "--ttl"],
        &["--except", "--program", "--pass-env"],
        &["--read-only", "--json"],
    )?;
    p.require_all(&["--allow"])?;
    let (link, home) = require_linked_project()?;
    require_local_root_key(&home)?;
    let allowlist = host_env_allowlist();
    let (setup, command) = parse_session_setup(&p, &home, &allowlist, command)?;
    let (include, excludes) = parse_and_validate_allow_scopes(&link.project_path, &p)?;
    let (ttl_s, read_only, now, epoch) = (
        parse_ttl_flag(&p, &home)?,
        p.has("--read-only"),
        unix_now()?,
        home.load_epoch()?,
    );
    let (store, session_id, ws_name, lazy_reader) =
        prepare_everyday_workspace(&home, &link.project_path, include, &excludes)?;
    let (leaf_key, chain_bytes) =
        mint_everyday_session_grant(&home, &include, &excludes, read_only, now, ttl_s)?;
    let channel = parse_connect_flag(&p, &home)?
        .map(|target| mint_everyday_channel(&home, &chain_bytes, &target, &epoch, now))
        .transpose()?;
    let target = channel.as_ref().map(|c| c.target().clone());
    emit_run_banner(
        &home,
        session_id,
        &include,
        &excludes,
        read_only,
        (target.as_ref(), &setup.passed),
    );
    let ctx = EverydayRunCtx {
        home: &home,
        store: &store,
        ws_name: &ws_name,
        session_id,
        chain_bytes: &chain_bytes,
        epoch: &epoch,
        read_only,
        now,
        allowlist: &allowlist,
        command: &command,
        lazy_reader,
    };
    let end = execute_everyday_session(ctx, leaf_key, channel, setup)?;
    let changed = if read_only {
        0
    } else {
        store.count_staged_view_changes(session_id).unwrap_or(0)
    };
    emit_run_footer(&home, &end, changed, target.as_ref(), p.has("--json"))?;
    Ok(end.view.cmd_exit_code().unwrap_or(0))
}

type PreparedEverydayWorkspace = (
    LocalSessionStore,
    ObjectId,
    CanonicalName,
    Option<Arc<dyn BackingTreeReader>>,
);

fn prepare_everyday_workspace(
    home: &DeploymentHome,
    project_path: &Path,
    include: ResourceScope,
    excludes: &[ResourceScope],
) -> CliResult<PreparedEverydayWorkspace> {
    if home.mode() == EnforcementMode::Enforced {
        let reader: Arc<dyn BackingTreeReader> = Arc::new(PinnedHostTreeReader::index_host_tree(
            project_path,
            include,
            excludes.to_vec(),
            capgate_runtime::local_session::MAX_BACKING_INDEX_ENTRIES,
        )?);
        let (store, session_id, ws_name) =
            init_everyday_workspace(home, &WorkspaceTreeSnapshot::empty())?;
        return Ok((store, session_id, ws_name, Some(reader)));
    }
    let snapshot = WorkspaceTreeSnapshot::scan_subset_dir(project_path, &include, excludes)?;
    let (store, session_id, ws_name) = init_everyday_workspace(home, &snapshot)?;
    Ok((store, session_id, ws_name, None))
}

fn parse_ttl_flag(p: &ParsedArgs, home: &DeploymentHome) -> CliResult<u64> {
    let requested = p.opt("--ttl").map(parse_ttl_duration).transpose()?;
    Ok(requested.unwrap_or_else(|| home.default_ttl_s()))
}

fn parse_connect_flag(p: &ParsedArgs, home: &DeploymentHome) -> CliResult<Option<ChannelTarget>> {
    p.opt("--connect")
        .map(|raw| parse_connect_target(raw, home.mode()))
        .transpose()
}

fn init_everyday_workspace(
    home: &DeploymentHome,
    snapshot: &WorkspaceTreeSnapshot,
) -> CliResult<(LocalSessionStore, ObjectId, CanonicalName)> {
    let session_id = capgate_runtime::random_object_id()?;
    let ws_name = CanonicalName::parse(&format!("run-{}", &to_hex(session_id.as_bytes())[..12]))?;
    let store = LocalSessionStore::open_or_init(&home.sessions_dir())?;
    let _ = store.init_workspace_from_snapshot(&ws_name, snapshot, home.profile())?;
    Ok((store, session_id, ws_name))
}

struct EverydayRunCtx<'a> {
    home: &'a DeploymentHome,
    store: &'a LocalSessionStore,
    ws_name: &'a CanonicalName,
    session_id: ObjectId,
    chain_bytes: &'a [u8],
    epoch: &'a capgate_sdk::ValidatedEpoch,
    read_only: bool,
    now: u64,
    allowlist: &'a ScrubbedEnvAllowlist,
    command: &'a [String],
    lazy_reader: Option<Arc<dyn BackingTreeReader>>,
}

fn execute_everyday_session(
    ctx: EverydayRunCtx<'_>,
    leaf_key: KeyPair,
    channel: Option<ChannelGrant>,
    setup: SessionSetup,
) -> CliResult<EnforcedSessionEnd> {
    let caps = HostContainmentCapabilities::probe();
    let changes = if ctx.read_only {
        SessionChangesMode::ReadOnly
    } else {
        SessionChangesMode::Review
    };
    if ctx.home.mode() == EnforcementMode::Enforced {
        return execute_enforced_session(ctx, changes, &caps, leaf_key, channel, setup);
    }
    let live_state = StateStore::open_existing(&ctx.home.state_path(), &ctx.home.deployment())?;
    let view = run_bounded_subprocess_session(
        ctx.store,
        SessionRunParams {
            workspace_name: ctx.ws_name.clone(),
            requested_mode: Some(EnforcementMode::Cooperative),
            changes,
            session_id: Some(ctx.session_id),
            worker_chain_bytes: ctx.chain_bytes,
            epoch: ctx.epoch,
            live_state: Some(&live_state),
            host_caps: &caps,
            env_allowlist: ctx.allowlist,
            now: ctx.now,
            command: ctx.command,
        },
    )?;
    Ok(EnforcedSessionEnd {
        view,
        traffic: None,
        held_back: Vec::new(),
    })
}

fn execute_enforced_session(
    ctx: EverydayRunCtx<'_>,
    changes: SessionChangesMode,
    caps: &HostContainmentCapabilities,
    leaf_key: KeyPair,
    channel: Option<ChannelGrant>,
    setup: SessionSetup,
) -> CliResult<EnforcedSessionEnd> {
    let gateway_key = load_secret_key(&ctx.home.gateway_key_path())?;
    let reader = ctx
        .lazy_reader
        .ok_or("enforced everyday session requires lazy backing-tree reader")?;
    let backing_tree = BackingTree::LazyHostSubset {
        root: ctx.home.workspace_dir(),
        reader,
    };
    Ok(run_enforced_fuse_session(EnforcedSessionRequest {
        store: ctx.store,
        workspace_name: ctx.ws_name.clone(),
        changes,
        session_id: Some(ctx.session_id),
        worker_chain_bytes: ctx.chain_bytes,
        leaf_key,
        epoch: ctx.epoch,
        gateway_mode: EnforcedGatewayMode::EmbeddedState {
            state_path: &ctx.home.state_path(),
            gateway_key: Box::new(gateway_key),
            gateway_key_path: &ctx.home.gateway_key_path(),
            backing_tree,
            export_paths: Some((&ctx.home.audit_jsonl_path(), &ctx.home.audit_sidecar_path())),
        },
        host_feature_paths: vec![ctx.home.policy_path(), ctx.home.trust_path()],
        host_caps: caps,
        env_allowlist: ctx.allowlist,
        now: ctx.now,
        channel,
        setup,
        command: ctx.command,
    })?)
}

/// These options only limit something when nothing else can get around them.
fn require_protected_session(
    mode: EnforcementMode,
    code: &'static str,
    flag: &str,
    why: &'static str,
) -> CliResult<()> {
    if mode == EnforcementMode::Enforced {
        return Ok(());
    }
    Err(
        CliError::new(code, format!("{flag} needs a protected session"))
            .with_why(why)
            .into(),
    )
}

/// Check what the session may see and find its command, before anything is created.
fn parse_session_setup(
    p: &ParsedArgs,
    home: &DeploymentHome,
    allowlist: &ScrubbedEnvAllowlist,
    command: &[String],
) -> CliResult<(SessionSetup, Vec<String>)> {
    refuse_setup_flags_if_cooperative(p, home)?;
    if home.mode() != EnforcementMode::Enforced {
        return Ok((SessionSetup::default(), command.to_vec()));
    }
    let protected = protected_dirs(home)?;
    let programs = p
        .multi("--program")
        .iter()
        .map(|raw| {
            ProgramDir::verify(Path::new(raw), &protected).map_err(|err| {
                CliError::new(
                    "invalid_program_dir",
                    format!("cannot show '{}' to the session", escape_terminal_text(raw)),
                )
                .with_why(err.to_string())
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let scratch = Path::new("/");
    let pairs =
        allowlist.scrubbed_env_pairs(ObjectId::from_bytes([1; 16])?, scratch, scratch, scratch);
    let set_by_session: Vec<&str> = pairs.iter().map(|(name, _)| *name).collect();
    let passed = read_passed_variables(p, &set_by_session)?;
    let search_path = pairs
        .iter()
        .find_map(|(name, value)| (*name == "PATH").then_some(value.as_str()))
        .unwrap_or_default();
    let mut command = command.to_vec();
    if let Some(first) = command.first_mut() {
        *first = resolve_command(first, search_path, &programs)
            .map_err(|err| command_error(first, err, &protected))?;
    }
    Ok((SessionSetup { programs, passed }, command))
}

fn refuse_setup_flags_if_cooperative(p: &ParsedArgs, home: &DeploymentHome) -> CliResult<()> {
    if !p.multi("--program").is_empty() {
        require_protected_session(
            home.mode(),
            "program_needs_enforced_mode",
            "--program",
            "in cooperative mode the command can already see every program",
        )?;
    }
    if !p.multi("--pass-env").is_empty() {
        require_protected_session(
            home.mode(),
            "pass_env_needs_enforced_mode",
            "--pass-env",
            "in cooperative mode the command writes straight to disk, so Capgate cannot keep the value out of saved files",
        )?;
    }
    Ok(())
}

fn read_passed_variables(
    p: &ParsedArgs,
    set_by_session: &[&str],
) -> Result<PassedVariables, CliError> {
    PassedVariables::read(p.multi("--pass-env"), set_by_session, |name| {
        std::env::var_os(name)
    })
    .map_err(|(name, err)| {
        CliError::new(
            "invalid_pass_env",
            format!("cannot pass '{}'", escape_terminal_text(name)),
        )
        .with_why(err.to_string())
    })
}

fn protected_dirs(home: &DeploymentHome) -> CliResult<ProtectedDirs> {
    let mut homes = vec![account_home_dir()?];
    homes.extend(std::env::var_os("HOME").map(PathBuf::from));
    Ok(ProtectedDirs {
        homes,
        private: vec![
            private_registry_root()?,
            home.root().to_path_buf(),
            home.workspace_dir().to_path_buf(),
        ],
        session: SESSION_DIRS,
    })
}

fn command_error(command: &str, err: CommandError, protected: &ProtectedDirs) -> CliError {
    let shown = escape_terminal_text(command);
    let dir = match err {
        CommandError::NotFound => {
            return CliError::new("command_not_found", format!("cannot find '{shown}'"));
        }
        CommandError::Hidden(dir) => dir,
    };
    let what = format!("the session cannot see the program '{shown}'");
    let place = escape_terminal_text(&dir.display().to_string());
    let error = CliError::new("program_not_visible", what);
    match ProgramDir::verify(&dir, protected) {
        Ok(_) => error.with_why(format!(
            "it is in a directory that sessions do not show. Add this option: --program {}",
            shell_quote_arg(&dir.display().to_string())
        )),
        Err(why) => error.with_why(format!(
            "it is in '{place}', which cannot be added because {why}. Install it somewhere else"
        )),
    }
}

fn parse_connect_target(raw: &str, mode: EnforcementMode) -> CliResult<ChannelTarget> {
    require_protected_session(
        mode,
        "connect_needs_enforced_mode",
        "--connect",
        "in cooperative mode the command can already reach any host, so a limit would be false",
    )?;
    ChannelTarget::parse_owner_input(raw).map_err(|err| {
        CliError::new(
            "invalid_connect_host",
            format!("cannot connect to '{}': {err}", escape_terminal_text(raw)),
        )
        .into()
    })
}

fn mint_everyday_channel(
    home: &DeploymentHome,
    workspace_chain_bytes: &[u8],
    target: &ChannelTarget,
    epoch: &capgate_sdk::ValidatedEpoch,
    now: u64,
) -> CliResult<ChannelGrant> {
    let root_key = load_secret_key(&home.root_key_path())?;
    let leaf_key = KeyPair::generate(suite_for_profile(home.profile()))?;
    let workspace_chain = DelegationChain::decode_exact(workspace_chain_bytes)?;
    let chain = mint_channel_grant(
        &root_key,
        &leaf_key.public_key(),
        &workspace_chain,
        target,
        now,
    )?;
    Ok(ChannelGrant::verify(
        &chain,
        leaf_key,
        &workspace_chain,
        epoch,
        now,
    )?)
}

fn parse_and_validate_allow_scopes(
    project_root: &Path,
    p: &ParsedArgs,
) -> CliResult<(ResourceScope, Vec<ResourceScope>)> {
    let raw = p.req("--allow")?.trim();
    let norm = raw.trim_start_matches("./").trim_end_matches('/');
    let ex_raws = p.multi("--except");
    let include = if norm.is_empty() || norm == "." {
        if ex_raws.is_empty() {
            return Err(CliError::new(
                "invalid_allow_path",
                "refusing bare '--allow .' without exclusions (pair with --except, e.g. '--allow . --except .env*')",
            )
            .with_why(
                "pass a specific subfolder (e.g. '--allow src/auth') or pair '--allow .' with at least one '--except' rule",
            )
            .into());
        }
        ResourceScope::parse_fs(MatchMode::WholeTree, "")?
    } else {
        let meta = stat_allow_target(project_root, norm)?;
        let match_mode = if meta.is_dir() {
            MatchMode::PrefixSubtree
        } else {
            MatchMode::Exact
        };
        ResourceScope::parse_fs_cli(match_mode, norm)?
    };
    let excludes = parse_except_scopes(project_root, &include, ex_raws)?;
    Ok((include, excludes))
}

fn stat_allow_target(project_root: &Path, norm: &str) -> CliResult<std::fs::Metadata> {
    let target = project_root.join(norm);
    let meta = match std::fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(_) => {
            let mut err = CliError::new(
                "invalid_allow_path",
                format!(
                    "allowed path '{}' does not exist in this project",
                    escape_terminal_text(norm)
                ),
            );
            if let Some(suggestion) = suggest_project_path(project_root, norm) {
                err = err.with_why(format!("did you mean '{suggestion}'?"));
            }
            return Err(err.into());
        }
    };
    if meta.file_type().is_symlink() {
        return Err(CliError::new(
            "invalid_allow_path",
            format!(
                "--allow path '{}' cannot be a symlink",
                escape_terminal_text(norm)
            ),
        )
        .into());
    }
    Ok(meta)
}

fn parse_except_scopes(
    project_root: &Path,
    include: &ResourceScope,
    ex_raws: &[String],
) -> CliResult<Vec<ResourceScope>> {
    if ex_raws.len() > capgate_protocol::MAX_HOP_EXCLUDES {
        return Err(CliError::new(
            "too_many_excludes",
            format!(
                "at most {} --except rules are supported per session",
                capgate_protocol::MAX_HOP_EXCLUDES
            ),
        )
        .into());
    }
    let mut excludes = Vec::with_capacity(ex_raws.len());
    for ex in ex_raws {
        excludes.push(parse_exclude_rule(
            Some(project_root),
            NAMESPACE_FILESYSTEM,
            ex,
        )?);
    }
    sort_canonical_excludes(&mut excludes);
    validate_canonical_excludes(include, &excludes).map_err(|e| {
        CliError::new(
            "invalid_exclude_rule",
            format!("invalid --except rules for --allow: {e}"),
        )
    })?;
    Ok(excludes)
}

fn suggest_project_path(project_root: &Path, missing_rel: &str) -> Option<String> {
    let (parent_rel, leaf) = match missing_rel.rsplit_once('/') {
        Some((p, l)) => (p, l),
        None => ("", missing_rel),
    };
    let dir = if parent_rel.is_empty() {
        project_root.to_path_buf()
    } else {
        project_root.join(parent_rel)
    };
    let names: Vec<String> = std::fs::read_dir(&dir)
        .ok()?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let hit = closest_match(leaf, &refs, 2)?;
    Some(if parent_rel.is_empty() {
        hit.to_owned()
    } else {
        format!("{parent_rel}/{hit}")
    })
}

fn mint_everyday_session_grant(
    home: &DeploymentHome,
    include: &ResourceScope,
    excludes: &[ResourceScope],
    read_only: bool,
    now: u64,
    ttl_s: u64,
) -> CliResult<(KeyPair, Vec<u8>)> {
    let root_key = load_secret_key(&home.root_key_path())?;
    let leaf_key = KeyPair::generate(suite_for_profile(home.profile()))?;
    let mut mask =
        CallOperation::ReadFile.required_mask() | CallOperation::ListDirectory.required_mask();
    if !read_only {
        mask |= CallOperation::WriteFile.required_mask();
    }
    let exp = now.checked_add(ttl_s).ok_or("grant expiry overflow")?;
    let chain = mint_root_grant_v2(
        &root_key,
        &leaf_key.public_key(),
        home.deployment(),
        GrantV2Params {
            namespace_id: NAMESPACE_FILESYSTEM,
            scope: *include,
            excludes: excludes.to_vec(),
            quotas: Vec::new(),
            mask,
            can_delegate: false,
            not_before: now,
            exp,
        },
    )?;
    Ok((leaf_key, chain))
}

fn format_banner_scope(scope: &ResourceScope) -> String {
    match scope.match_mode() {
        MatchMode::WholeTree => ".".to_owned(),
        MatchMode::SegmentPrefix => format!("{}*", escape_terminal_text(scope.path_str())),
        MatchMode::Exact | MatchMode::PrefixSubtree | MatchMode::SegmentName => {
            escape_terminal_text(scope.path_str())
        }
    }
}

fn emit_run_banner(
    home: &DeploymentHome,
    session_id: ObjectId,
    include: &ResourceScope,
    excludes: &[ResourceScope],
    read_only: bool,
    (connect, passed): (Option<&ChannelTarget>, &PassedVariables),
) {
    let short = &to_hex(session_id.as_bytes())[..8];
    let read_log = home.read_log_label();
    let allow_label = format_banner_scope(include);
    let except_suffix = if excludes.is_empty() {
        String::new()
    } else {
        let items: Vec<String> = excludes.iter().map(format_banner_scope).collect();
        format!(" except={}", items.join(","))
    };
    let mut err = std::io::stderr().lock();
    let _ = writeln!(
        err,
        "[capgate] project={} session={short} allow={allow_label}{except_suffix} access={} read_log={read_log}",
        home.audience().as_str(),
        if read_only { "read-only" } else { "review" },
    );
    if home.mode() == EnforcementMode::Cooperative {
        let _ = writeln!(
            err,
            "[capgate] cooperative mode: this computer cannot stop the command from reading other files"
        );
    }
    if read_log == "legacy" && !home.legacy_read_log_hint_path().exists() {
        let _ = writeln!(
            err,
            "[capgate] legacy per-open read log: run 'capgate read-log fast' to switch to fast read logs"
        );
        let _ = super::home::write_private_file(&home.legacy_read_log_hint_path(), b"1\n");
    }
    if let Some(target) = connect {
        let _ = writeln!(
            err,
            "[capgate] connection={target}: the command can reach only this host. Capgate cannot see or limit what it sends there"
        );
    }
    for name in passed.names() {
        let _ = writeln!(
            err,
            "[capgate] passed={name}: the command can read and copy this value. Stopping the session does not cancel it. Do that where you got it"
        );
    }
    let _ = writeln!(
        err,
        "[capgate] stop it from another terminal: capgate revoke {short}"
    );
    let _ = err.flush();
}

/// These are this computer's own counts, not signed evidence (`Spec 0031 §3.3`).
fn traffic_json(target: &ChannelTarget, traffic: &Traffic) -> serde_json::Value {
    json!({
        "host": target.to_string(),
        "opened": traffic.opened,
        "bytes_sent": traffic.sent,
        "bytes_received": traffic.received,
        "refused": traffic.refused,
        "signed": false,
    })
}

fn write_traffic_lines(
    err: &mut impl Write,
    target: &ChannelTarget,
    traffic: &Traffic,
) -> std::io::Result<()> {
    writeln!(
        err,
        "[capgate] connection={target} opened={} sent={}B received={}B (counted by this computer, not signed)",
        traffic.opened, traffic.sent, traffic.received
    )?;
    for (why, count) in &traffic.refused {
        writeln!(err, "[capgate] refused {count}: {why}")?;
    }
    Ok(())
}

/// The check finds exact copies only, and the owner should know that (`Spec 0031 §3.6`).
fn write_held_back_lines(out: &mut impl Write, held_back: &[String]) -> std::io::Result<()> {
    for line in held_back {
        writeln!(
            out,
            "[capgate] change not kept: {}",
            escape_terminal_text(line)
        )?;
    }
    if !held_back.is_empty() {
        writeln!(
            out,
            "[capgate] only exact copies are found, so look for encoded ones yourself"
        )?;
    }
    Ok(())
}

fn emit_run_footer(
    home: &DeploymentHome,
    EnforcedSessionEnd {
        view,
        traffic,
        held_back,
    }: &EnforcedSessionEnd,
    changed_files: usize,
    target: Option<&ChannelTarget>,
    as_json: bool,
) -> CliResult<()> {
    let connection = target.zip(traffic.as_ref());
    let sid = to_hex(view.session_id().as_bytes());
    let mut err = std::io::stderr().lock();
    if let (Some((target, traffic)), false) = (connection, as_json) {
        write_traffic_lines(&mut err, target, traffic)?;
    }
    if !as_json {
        write_held_back_lines(&mut err, held_back)?;
    }
    if as_json {
        writeln!(
            err,
            "{}",
            json!({
                "connection": connection.map(|(target, traffic)| traffic_json(target, traffic)),
                "project": home.audience().as_str(),
                "session_id": sid,
                "mode": mode_str(view.mode()),
                "changes": view.changes().as_str(),
                "status": view.status().as_str(),
                "changed_files": changed_files,
                "held_back": held_back,
                "cmd_exit_code": view.cmd_exit_code(),
            })
        )?;
    } else if view.changes() == SessionChangesMode::Review {
        if changed_files == 0 {
            writeln!(
                err,
                "[capgate] project={} session={} · 0 files changed, nothing to review",
                home.audience().as_str(),
                &sid[..8],
            )?;
        } else {
            writeln!(
                err,
                "[capgate] project={} session={} · {changed_files} file(s) changed · next: capgate review {}",
                home.audience().as_str(),
                &sid[..8],
                &sid[..8],
            )?;
        }
    }
    err.flush()?;
    Ok(())
}

struct ReviewArgs {
    session_id: Option<String>,
    apply_review_id: Option<String>,
    discard: bool,
    discard_review_id: Option<String>,
    as_json: bool,
}

fn parse_review_args(rest: &[String]) -> CliResult<ReviewArgs> {
    let mut out = ReviewArgs {
        session_id: None,
        apply_review_id: None,
        discard: false,
        discard_review_id: None,
        as_json: false,
    };
    let mut i = 0usize;
    if rest.first().is_some_and(|a| !a.starts_with('-')) {
        out.session_id = Some(rest[0].clone());
        i = 1;
    }
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => {
                out.as_json = true;
                i += 1;
            }
            "--apply" => {
                let val = rest.get(i + 1).ok_or("missing value for --apply")?;
                out.apply_review_id = Some(val.clone());
                i += 2;
            }
            "--discard" => {
                out.discard = true;
                if let Some(next) = rest.get(i + 1)
                    && !next.starts_with('-')
                {
                    out.discard_review_id = Some(next.clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            other => {
                return Err(CliError::new(
                    "unknown_flag",
                    format!("unknown or unexpected argument: {other}"),
                )
                .into());
            }
        }
    }
    if out.discard && out.apply_review_id.is_some() {
        return Err("specify either --discard or --apply REVIEW_ID, not both".into());
    }
    Ok(out)
}

/// Everyday `capgate review [<ID>] [--discard [<REVIEW_ID>] | --apply <REVIEW_ID>] [--json]`
/// (`Spec 0029 §3.3, §3.4`).
pub(super) fn review(rest: &[String]) -> CliResult<()> {
    refuse_inside_active_session()?;
    let args = parse_review_args(rest)?;
    let (link, home) = require_linked_project()?;
    let store = LocalSessionStore::open_or_init(&home.sessions_dir())?;
    let session_id = resolve_review_target(&store, &home, args.session_id.as_deref())?;
    let view = store.inspect_session(session_id)?;
    if view.status() == LocalSessionLifecycle::Applied
        && has_incomplete_journal(&home.journals_dir(), session_id)
    {
        return resume_interrupted_review(&link, &home, &store, &view, args.as_json);
    }
    require_saved_edits(&store, session_id)?;
    freeze_and_handle_review(&args, &link, &home, &store, session_id)
}

fn freeze_and_handle_review(
    args: &ReviewArgs,
    link: &ProjectLink,
    home: &DeploymentHome,
    store: &LocalSessionStore,
    session_id: ObjectId,
) -> CliResult<()> {
    let epoch = home.load_epoch()?;
    let live_state = StateStore::open_existing(&home.state_path(), &home.deployment())?;
    let (frozen_view, manifest, rendered) = store.freeze_or_diff_session(
        session_id,
        Some(&epoch),
        Some(&live_state),
        Some(unix_now()?),
    )?;
    drop(live_state);
    write_held_back_lines(
        &mut std::io::stderr().lock(),
        &store.read_review_notices(session_id)?,
    )?;
    if !args.as_json {
        print_review_summary_and_diff(home, store, session_id, &manifest, &rendered)?;
    }
    if args.discard {
        return handle_discard_decision(args, link, home, store, &frozen_view, &manifest);
    }
    if let Some(ref raw_rev) = args.apply_review_id {
        verify_exact_review_id(store, raw_rev, manifest.review_id())?;
        return submit_everyday_decision(
            link,
            home,
            store,
            &frozen_view,
            manifest.review_id(),
            OP_BIT_WORKSPACE_APPLY,
            args.as_json,
        );
    }
    confirm_and_submit_interactive(
        link,
        home,
        store,
        &frozen_view,
        &manifest,
        OP_BIT_WORKSPACE_APPLY,
        args.as_json,
    )
}

fn handle_discard_decision(
    args: &ReviewArgs,
    link: &ProjectLink,
    home: &DeploymentHome,
    store: &LocalSessionStore,
    frozen_view: &LocalSessionView,
    manifest: &FrozenCandidateManifest,
) -> CliResult<()> {
    if let Some(ref raw_rev) = args.discard_review_id {
        verify_exact_review_id(store, raw_rev, manifest.review_id())?;
        return submit_everyday_decision(
            link,
            home,
            store,
            frozen_view,
            manifest.review_id(),
            OP_BIT_WORKSPACE_DISCARD,
            args.as_json,
        );
    }
    confirm_and_submit_interactive(
        link,
        home,
        store,
        frozen_view,
        manifest,
        OP_BIT_WORKSPACE_DISCARD,
        args.as_json,
    )
}

fn verify_exact_review_id(
    store: &LocalSessionStore,
    raw_rev: &str,
    expected_review: ObjectId,
) -> CliResult<()> {
    let provided = store.resolve_review_id(raw_rev)?;
    if provided != expected_review {
        return Err(CliError::new(
            "stale_review_id",
            format!(
                "review ID {} does not match frozen review {}",
                to_hex(provided.as_bytes()),
                to_hex(expected_review.as_bytes())
            ),
        )
        .into());
    }
    Ok(())
}

fn print_review_summary_and_diff(
    home: &DeploymentHome,
    store: &LocalSessionStore,
    session_id: ObjectId,
    manifest: &FrozenCandidateManifest,
    rendered: &str,
) -> CliResult<()> {
    let deletions = manifest
        .changes()
        .iter()
        .filter(|c| c.op() == CandidateChangeOp::Deleted)
        .count();
    let new_execs = count_files_becoming_executable(store, session_id, manifest);
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "Project: {} · {} changed path(s) · deletions={} · new_executable={}",
        home.audience().as_str(),
        manifest.changes().len(),
        deletions,
        new_execs,
    )?;
    write!(out, "{rendered}")?;
    out.flush()?;
    Ok(())
}

fn count_files_becoming_executable(
    store: &LocalSessionStore,
    session_id: ObjectId,
    manifest: &FrozenCandidateManifest,
) -> usize {
    let Ok((_, base_snap, cand_snap)) = store.read_session_writeback_snapshots(session_id) else {
        return 0;
    };
    manifest
        .changes()
        .iter()
        .filter(|ch| {
            let was_exec = base_snap
                .entries()
                .get(ch.path())
                .is_some_and(|o| (o.mode() & 0o111) != 0);
            let now_exec = cand_snap
                .entries()
                .get(ch.path())
                .is_some_and(|o| (o.mode() & 0o111) != 0);
            !was_exec && now_exec
        })
        .count()
}

fn require_local_root_key(home: &DeploymentHome) -> CliResult<()> {
    if home.has_root_key() && home.root_key_path().is_file() {
        return Ok(());
    }
    Err(CliError::new(
        "missing_root_key",
        "this deployment home has no local root.key for everyday 'run --allow'",
    )
    .with_why(
        "use an explicit signed grant with 'capgate run --home <DIR> --grant <FILE> -- <CMD>'",
    )
    .with_next(vec![
        "capgate".into(),
        "run".into(),
        "--home".into(),
        home.root().display().to_string(),
        "--grant".into(),
        "<grant.cap>".into(),
        "--".into(),
        "<cmd>".into(),
    ])
    .into())
}

fn confirm_and_submit_interactive(
    link: &ProjectLink,
    home: &DeploymentHome,
    store: &LocalSessionStore,
    frozen_view: &LocalSessionView,
    manifest: &FrozenCandidateManifest,
    op_bit: u8,
    as_json: bool,
) -> CliResult<()> {
    let sid_short = &to_hex(frozen_view.session_id().as_bytes())[..8];
    let rev_hex = to_hex(manifest.review_id().as_bytes());
    let is_apply = op_bit == OP_BIT_WORKSPACE_APPLY;
    if !std::io::stdin().is_terminal() {
        return Err(review_tty_required_error(sid_short, rev_hex, is_apply).into());
    }
    let verb = if is_apply { "Apply" } else { "Discard" };
    let mut err = std::io::stderr().lock();
    write!(
        err,
        "{verb} these {} changes to {} (review {})? [y/N]: ",
        manifest.changes().len(),
        home.audience().as_str(),
        &rev_hex[..8]
    )?;
    err.flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let ans = line.trim().to_ascii_lowercase();
    if ans != "y" && ans != "yes" {
        writeln!(
            std::io::stderr().lock(),
            "Left frozen (no project files changed)."
        )?;
        return Ok(());
    }
    submit_everyday_decision(
        link,
        home,
        store,
        frozen_view,
        manifest.review_id(),
        op_bit,
        as_json,
    )
}

fn review_tty_required_error(sid_short: &str, rev_hex: String, is_apply: bool) -> CliError {
    let flag = if is_apply { "--apply" } else { "--discard" };
    let verb = if is_apply { "apply" } else { "discard" };
    CliError::new(
        "review_tty_required",
        format!(
            "refusing to {verb} review {} without an interactive terminal",
            &rev_hex[..8]
        ),
    )
    .with_why(format!(
        "pass '{flag} <REVIEW_ID>' to confirm this exact frozen diff"
    ))
    .with_next(vec![
        "capgate".into(),
        "review".into(),
        sid_short.to_owned(),
        flag.to_owned(),
        rev_hex,
    ])
}

fn submit_everyday_decision(
    link: &ProjectLink,
    home: &DeploymentHome,
    store: &LocalSessionStore,
    view: &LocalSessionView,
    review_id: ObjectId,
    op_bit: u8,
    as_json: bool,
) -> CliResult<()> {
    if op_bit == OP_BIT_WORKSPACE_APPLY {
        let (manifest, base_snap, _) = store.read_session_writeback_snapshots(view.session_id())?;
        let (inc, exs) = store.read_session_scope_rule(view.session_id())?;
        preflight_project_writeback(
            &link.project_path,
            &manifest,
            &base_snap,
            Some((&inc, &exs)),
        )?;
    }
    let now = unix_now()?;
    let reviewer_chain = mint_reviewer_grant(home, view.workspace_name(), op_bit, now)?;
    let reviewer_key = load_secret_key(&home.reviewer_key_path())?;
    let owned_gw = home.gateway_config_owned()?;
    let (updated, report) = owned_gw.as_config().execute_session_decision(
        store,
        SessionDecisionParams {
            session_id: view.session_id(),
            expected_review_id: Some(review_id),
            op_bit,
            reviewer_chain_bytes: &reviewer_chain,
            reviewer_key: &reviewer_key,
            now,
        },
        load_secret_key,
    )?;
    report.checkpoint?;
    let _ = report.export?;
    if report.receipt.decision.decision != DecisionKind::Allow
        || report.receipt.outcome != Some(ExecOutcome::Succeeded)
    {
        return Err(format!(
            "review decision rejected ({:?} / {:?})",
            report.receipt.decision.reason, report.receipt.outcome
        )
        .into());
    }
    let receipt_hex = to_hex(report.receipt.auth_receipt_id.as_bytes());
    let wb_status =
        run_everyday_writeback(link, home, store, view.session_id(), op_bit, &receipt_hex)?;
    print_everyday_review_result(home, &updated, &receipt_hex, op_bit, wb_status, as_json)
}

fn run_everyday_writeback(
    link: &ProjectLink,
    home: &DeploymentHome,
    store: &LocalSessionStore,
    session_id: ObjectId,
    op_bit: u8,
    receipt_hex: &str,
) -> CliResult<Option<&'static str>> {
    if op_bit != OP_BIT_WORKSPACE_APPLY {
        return Ok(None);
    }
    let (manifest, base_snap, cand_snap) = store.read_session_writeback_snapshots(session_id)?;
    let (inc, exs) = store.read_session_scope_rule(session_id)?;
    let short = to_hex(session_id.as_bytes())[..8].to_owned();
    let status = execute_journaled_writeback(
        &home.journals_dir(),
        &link.project_path,
        session_id,
        &manifest,
        &base_snap,
        &cand_snap,
        Some((&inc, &exs)),
    )
    .map_err(|failure| {
        interrupted_writeback_error(
            receipt_hex,
            &failure,
            vec!["capgate".into(), "review".into(), short],
        )
    })?;
    Ok(Some(status.as_str()))
}

fn mint_reviewer_grant(
    home: &DeploymentHome,
    workspace_name: &CanonicalName,
    op_bit: u8,
    now: u64,
) -> CliResult<Vec<u8>> {
    let root_key = load_secret_key(&home.root_key_path())?;
    let reviewer_pub = load_public_key(&home.reviewer_pub_path())?;
    let scope = ResourceScope::parse_resource(
        MatchMode::Exact,
        &format!("workspaces/{}", workspace_name.as_str()),
    )?;
    Ok(mint_root_grant_v2(
        &root_key,
        &reviewer_pub,
        home.deployment(),
        GrantV2Params {
            namespace_id: NAMESPACE_LOCAL_WORKSPACE_REVISION,
            scope,
            excludes: Vec::new(),
            quotas: Vec::new(),
            mask: 1u64 << op_bit,
            can_delegate: false,
            not_before: now.saturating_sub(1),
            exp: now.saturating_add(120),
        },
    )?)
}

fn resume_interrupted_review(
    link: &ProjectLink,
    home: &DeploymentHome,
    store: &LocalSessionStore,
    view: &LocalSessionView,
    as_json: bool,
) -> CliResult<()> {
    let receipt_hex = view
        .decision_receipt_id()
        .map_or_else(|| "committed".to_owned(), |id| to_hex(id.as_bytes()));
    let wb_status = run_everyday_writeback(
        link,
        home,
        store,
        view.session_id(),
        OP_BIT_WORKSPACE_APPLY,
        &receipt_hex,
    )?;
    print_everyday_review_result(
        home,
        view,
        &receipt_hex,
        OP_BIT_WORKSPACE_APPLY,
        wb_status,
        as_json,
    )
}

fn print_everyday_review_result(
    home: &DeploymentHome,
    view: &LocalSessionView,
    receipt_hex: &str,
    op_bit: u8,
    wb_status: Option<&str>,
    as_json: bool,
) -> CliResult<()> {
    let mut out = std::io::stdout().lock();
    if as_json {
        let val = json!({
            "project": home.audience().as_str(),
            "session_id": to_hex(view.session_id().as_bytes()),
            "review_id": view.review_id().map(|id| to_hex(id.as_bytes())),
            "status": view.status().as_str(),
            "receipt_approved": op_bit == OP_BIT_WORKSPACE_APPLY,
            "receipt_id": receipt_hex,
            "project_files_written": wb_status.is_some(),
            "writeback_status": wb_status.unwrap_or("not_written"),
        });
        writeln!(out, "{val}")?;
    } else if op_bit == OP_BIT_WORKSPACE_APPLY {
        writeln!(
            out,
            "Applied session {} in {} · receipt={} · project_files={}",
            &to_hex(view.session_id().as_bytes())[..8],
            home.audience().as_str(),
            receipt_hex,
            wb_status.unwrap_or("not_written"),
        )?;
    } else {
        writeln!(
            out,
            "Discarded session {} in {} · receipt={receipt_hex}",
            &to_hex(view.session_id().as_bytes())[..8],
            home.audience().as_str(),
        )?;
    }
    Ok(())
}

/// Everyday `capgate revoke [<SESSION_ID>] [--connection] [--json]` (`Spec 0029 §3.5`): immediate,
/// never prompts.
pub(super) fn revoke_session(rest: &[String]) -> CliResult<()> {
    refuse_inside_active_session()?;
    let (id_opt, flags) = if rest.first().is_some_and(|a| !a.starts_with('-')) {
        (Some(rest[0].as_str()), &rest[1..])
    } else {
        (None, rest)
    };
    let p = ParsedArgs::parse(flags, &[], &["--connection", "--json"])?;
    let (_, home) = require_linked_project()?;
    let store = LocalSessionStore::open_or_init(&home.sessions_dir())?;
    let raw_id = id_opt.ok_or_else(|| missing_revoke_session_error(&store))?;
    let session_id = store.resolve_session_id(raw_id)?;
    let chain_bytes = if p.has("--connection") {
        store.read_connection_grant(session_id)?.ok_or_else(|| {
            CliError::new(
                "no_connection",
                "this session was started without --connect, so it has no connection to revoke",
            )
        })?
    } else {
        store.read_session_chain_bytes(session_id)?
    };
    let chain = DelegationChain::decode_exact(&chain_bytes)?;
    let leaf_index = chain.hops().len().checked_sub(1).ok_or("empty chain")? as u8;
    let leaf_rev_id = chain.hops()[usize::from(leaf_index)].body().revocation_id;
    let also_ended =
        store.list_active_sessions_sharing_revocation_id(leaf_rev_id, Some(session_id))?;
    let root_key = load_secret_key(&home.root_key_path())?;
    let policy = PolicyRecord::decode_exact(&read_input(&home.policy_path())?)?;
    let order = sign_revoke_submission(&chain_bytes, leaf_index, &root_key, &policy, unix_now()?)?;
    submit_signed_revoke_order(
        None,
        None,
        Some(&home),
        &root_key,
        &order,
        &also_ended,
        p.has("--json"),
    )?;
    if !p.has("--json") {
        let mut err = std::io::stderr().lock();
        writeln!(err, "Project: {}", home.audience().as_str())?;
        if home.mode() == EnforcementMode::Cooperative {
            writeln!(
                err,
                "Note: in cooperative mode, an already-running command may still be running outside Capgate."
            )?;
        }
    }
    Ok(())
}

fn missing_revoke_session_error(store: &LocalSessionStore) -> CliError {
    let active: Vec<String> = store
        .list_sessions()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.status() == LocalSessionLifecycle::Active)
        .map(|s| to_hex(s.session_id().as_bytes())[..8].to_owned())
        .collect();
    CliError::new(
        "missing_session_id",
        if active.is_empty() {
            "no session ID supplied (no active sessions)".to_owned()
        } else {
            format!(
                "specify a session ID to revoke (active: {})",
                active.join(", ")
            )
        },
    )
}

fn require_linked_project() -> CliResult<(ProjectLink, DeploymentHome)> {
    let cwd = std::env::current_dir()?;
    find_linked_project(&cwd)?.ok_or_else(|| {
        CliError::new(
            "project_not_linked",
            "this directory is not linked to a Capgate project",
        )
        .with_next(vec!["capgate".into(), "init".into()])
        .into()
    })
}

fn is_pending_review(view: &LocalSessionView, home: &DeploymentHome) -> bool {
    if view.changes() != SessionChangesMode::Review {
        return false;
    }
    matches!(
        view.status(),
        LocalSessionLifecycle::Active | LocalSessionLifecycle::Frozen
    ) || (view.status() == LocalSessionLifecycle::Applied
        && has_incomplete_journal(&home.journals_dir(), view.session_id()))
}

/// Separate the sessions whose changes were lost from the rest.
fn split_lost_sessions(
    store: &LocalSessionStore,
    sessions: Vec<LocalSessionView>,
) -> CliResult<(Vec<LocalSessionView>, Vec<LocalSessionView>)> {
    let (mut lost, mut kept) = (Vec::new(), Vec::new());
    for view in sessions {
        match store.session_edits(view.session_id())? {
            SessionEdits::Lost => lost.push(view),
            SessionEdits::Saved | SessionEdits::HeldByRunningSession => kept.push(view),
        }
    }
    Ok((lost, kept))
}

fn resolve_review_target(
    store: &LocalSessionStore,
    home: &DeploymentHome,
    id_opt: Option<&str>,
) -> CliResult<ObjectId> {
    if let Some(raw) = id_opt {
        return Ok(store.resolve_session_id(raw)?);
    }
    let (lost, kept) = split_lost_sessions(store, store.list_sessions()?)?;
    let pending: Vec<LocalSessionView> = kept
        .into_iter()
        .filter(|s| is_pending_review(s, home))
        .collect();
    match pending.len() {
        // Say what happened to it, rather than that there is nothing to review.
        0 if !lost.is_empty() => Ok(lost[0].session_id()),
        0 => Err(
            CliError::new("no_pending_reviews", "no pending sessions to review")
                .with_next(vec![
                    "capgate".into(),
                    "run".into(),
                    "--allow".into(),
                    "<path>".into(),
                    "--".into(),
                    "<cmd>".into(),
                ])
                .into(),
        ),
        1 => Ok(pending[0].session_id()),
        _ => {
            let ids: Vec<String> = pending
                .iter()
                .map(|s| to_hex(s.session_id().as_bytes())[..8].to_owned())
                .collect();
            Err(CliError::new(
                "ambiguous_review",
                format!("multiple sessions awaiting review: {}", ids.join(", ")),
            )
            .with_next(vec!["capgate".into(), "review".into(), ids[0].clone()])
            .into())
        }
    }
}

fn unix_now() -> CliResult<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before UNIX epoch")?
        .as_secs())
}

fn suite_for_profile(profile: ProfileId) -> SuiteId {
    match profile {
        ProfileId::Default => SuiteId::HybridEd25519MlDsa65,
        ProfileId::Cnsa2 => SuiteId::Cnsa2MlDsa87,
        ProfileId::Ed25519Compat => SuiteId::Ed25519Compat,
        ProfileId::StatelessHash => SuiteId::SlhDsaShake256f,
    }
}
