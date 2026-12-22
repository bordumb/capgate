//! Everyday user-facing Capgate porcelain (`capgate`, `init`, `run --allow`, `review`, `revoke <id>`)
//! built cleanly over the same cryptographic core, deployment home, and journaled writeback
//! (`Spec 0029 §3`).

use super::{
    CliResult,
    args::{ParsedArgs, parse_mode, parse_ttl_duration},
    delegate::submit_signed_revoke_order,
    enforced_session::{EnforcedGatewayMode, EnforcedSessionRequest, run_enforced_fuse_session},
    format::{CliError, closest_match, escape_terminal_text},
    home::{DeploymentHome, init_expert_home, mode_str},
    project_link::{
        LinkOutcome, ProjectLink, find_linked_project, link_or_inspect_project,
        refuse_inside_active_session,
    },
    session::{host_env_allowlist, split_double_dash},
    writeback::{execute_journaled_writeback, has_incomplete_journal, preflight_project_writeback},
};
use capgate_protocol::{
    CallOperation, CanonicalName, DecisionKind, DelegationChain, EnforcementMode, ExecOutcome,
    MatchMode, NAMESPACE_FILESYSTEM, ObjectId, PolicyRecord, ProfileId, ResourceScope, SuiteId,
    to_hex,
};
use capgate_runtime::{
    HostContainmentCapabilities, StateStore,
    local_session::{
        LocalSessionLifecycle, LocalSessionStore, LocalSessionView,
        NAMESPACE_LOCAL_WORKSPACE_REVISION, OP_BIT_WORKSPACE_APPLY, OP_BIT_WORKSPACE_DISCARD,
        SessionChangesMode, SessionDecisionParams, SessionRunParams, WorkspaceTreeSnapshot,
        run_bounded_subprocess_session,
    },
};
use capgate_sdk::{
    GrantV2Params, KeyPair, load_public_key, load_secret_key, mint_root_grant_v2, read_input,
    sign_revoke_submission,
};
use serde_json::json;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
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
    let active: Vec<&LocalSessionView> = sessions
        .iter()
        .filter(|s| s.status() == LocalSessionLifecycle::Active)
        .collect();
    let pending: Vec<&LocalSessionView> = sessions
        .iter()
        .filter(|s| is_pending_review(s, &home))
        .collect();
    writeln!(
        out,
        "Project: {}\nMode:    {}\nActive:  {}\nPending: {}",
        escape_terminal_text(&link.project_path.display().to_string()),
        mode_str(home.mode()),
        active.len(),
        pending.len(),
    )?;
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
    let p = ParsedArgs::parse(flags, &["--mode"], &["--relink", "--json"])?;
    let project_dir = match dir_opt {
        Some(d) => d,
        None => std::env::current_dir()?,
    };
    let mode = resolve_everyday_init_mode(&p)?;
    let outcome = link_or_inspect_project(&project_dir, mode, p.has("--relink"))?;
    print_everyday_init_outcome(&project_dir, outcome, p.has("--json"))
}

fn resolve_everyday_init_mode(p: &ParsedArgs) -> CliResult<EnforcementMode> {
    let caps = HostContainmentCapabilities::probe();
    match p.opt("--mode").map(parse_mode).transpose()? {
        Some(EnforcementMode::Enforced) => {
            if !caps.enforced_ready() {
                return Err(CliError::new(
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
                ])
                .into());
            }
            Ok(EnforcementMode::Enforced)
        }
        Some(EnforcementMode::Cooperative) => Ok(EnforcementMode::Cooperative),
        None if caps.enforced_ready() => Ok(EnforcementMode::Enforced),
        None => confirm_cooperative_mode_interactive(),
    }
}

fn confirm_cooperative_mode_interactive() -> CliResult<EnforcementMode> {
    if !std::io::stdin().is_terminal() {
        return Err(CliError::new(
            "cooperative_confirmation_required",
            "this computer cannot enforce filesystem containment (cooperative mode only)",
        )
        .with_why("stdin is not interactive; pass --mode cooperative to confirm explicitly")
        .with_next(vec![
            "capgate".into(),
            "init".into(),
            "--mode".into(),
            "cooperative".into(),
        ])
        .into());
    }
    let mut err = std::io::stderr().lock();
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
    let (home, status_label) = match outcome {
        LinkOutcome::Created(h) => (h, "created"),
        LinkOutcome::AlreadyLinked(h) => (h, "already_linked"),
        LinkOutcome::Relinked(h) => (h, "relinked"),
    };
    let mut out = std::io::stdout().lock();
    if as_json {
        let val = json!({
            "status": status_label,
            "project_dir": project_dir.canonicalize().unwrap_or_else(|_| project_dir.to_path_buf()).display().to_string(),
            "home_dir": home.root().display().to_string(),
            "mode": mode_str(home.mode()),
            "audience": home.audience().as_str(),
            "workspace_id": to_hex(home.workspace_id().as_bytes()),
        });
        writeln!(out, "{val}")?;
    } else {
        writeln!(
            out,
            "Linked project ({status_label}) · mode={}\n  home={}\n  next: capgate run --allow <path> -- <command>",
            mode_str(home.mode()),
            home.root().display(),
        )?;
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
        &["--allow", "--ttl"],
        &["--except"],
        &["--read-only", "--json"],
    )?;
    p.require_all(&["--allow"])?;
    let (link, home) = require_linked_project()?;
    let (include, excludes) = parse_and_validate_allow_scopes(&link.project_path, &p)?;
    let ttl_s = p
        .opt("--ttl")
        .map(parse_ttl_duration)
        .transpose()?
        .unwrap_or_else(|| home.default_ttl_s());
    let read_only = p.has("--read-only");
    let now = unix_now()?;
    let epoch = home.load_epoch()?;
    let snapshot = WorkspaceTreeSnapshot::scan_subset_dir(&link.project_path, &include, &excludes)?;
    let session_id = capgate_runtime::random_object_id()?;
    let ws_name = CanonicalName::parse(&format!("run-{}", &to_hex(session_id.as_bytes())[..12]))?;
    let store = LocalSessionStore::open_or_init(&home.sessions_dir())?;
    let _ = store.init_workspace_from_snapshot(&ws_name, &snapshot, home.profile())?;
    let (leaf_key, chain_bytes) =
        mint_everyday_session_grant(&home, &include, &excludes, read_only, now, ttl_s)?;
    emit_run_banner(&home, session_id, &include, read_only);
    let view = execute_everyday_session(
        EverydayRunCtx {
            home: &home,
            store: &store,
            ws_name: &ws_name,
            session_id,
            chain_bytes: &chain_bytes,
            epoch: &epoch,
            read_only,
            now,
            command,
        },
        leaf_key,
    )?;
    emit_run_footer(&view, p.has("--json"))?;
    Ok(view.cmd_exit_code().unwrap_or(0))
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
    command: &'a [String],
}

fn execute_everyday_session(
    ctx: EverydayRunCtx<'_>,
    leaf_key: KeyPair,
) -> CliResult<LocalSessionView> {
    let caps = HostContainmentCapabilities::probe();
    let allowlist = host_env_allowlist();
    let changes = if ctx.read_only {
        SessionChangesMode::ReadOnly
    } else {
        SessionChangesMode::Review
    };
    if ctx.home.mode() == EnforcementMode::Enforced {
        let gw_key = load_secret_key(&ctx.home.gateway_key_path())?;
        return Ok(run_enforced_fuse_session(EnforcedSessionRequest {
            store: ctx.store,
            workspace_name: ctx.ws_name.clone(),
            changes,
            session_id: Some(ctx.session_id),
            worker_chain_bytes: ctx.chain_bytes,
            leaf_key,
            epoch: ctx.epoch,
            gateway_mode: EnforcedGatewayMode::EmbeddedState {
                state_path: &ctx.home.state_path(),
                gateway_key: Box::new(gw_key),
                gateway_key_path: &ctx.home.gateway_key_path(),
                workspace_dir: Some(ctx.home.workspace_dir()),
                export_paths: Some((&ctx.home.audit_jsonl_path(), &ctx.home.audit_sidecar_path())),
            },
            host_feature_paths: vec![ctx.home.policy_path(), ctx.home.trust_path()],
            host_caps: &caps,
            env_allowlist: &allowlist,
            now: ctx.now,
            command: ctx.command,
        })?);
    }
    let live_state = StateStore::open_existing(&ctx.home.state_path(), &ctx.home.deployment())?;
    Ok(run_bounded_subprocess_session(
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
            env_allowlist: &allowlist,
            now: ctx.now,
            command: ctx.command,
        },
    )?)
}

fn parse_and_validate_allow_scopes(
    project_root: &Path,
    p: &ParsedArgs,
) -> CliResult<(ResourceScope, Vec<ResourceScope>)> {
    let raw = p.req("--allow")?.trim();
    let norm = raw.trim_start_matches("./").trim_end_matches('/');
    if norm.is_empty() || norm == "." {
        return Err(CliError::new(
            "invalid_allow_path",
            "refusing '--allow .' (granting the whole project is forbidden)",
        )
        .with_why("pass a specific subfolder or file, e.g. '--allow src/auth'")
        .into());
    }
    let meta = stat_allow_target(project_root, norm)?;
    let match_mode = if meta.is_dir() {
        MatchMode::PrefixSubtree
    } else {
        MatchMode::Exact
    };
    let include = ResourceScope::parse_fs_cli(match_mode, norm)?;
    let excludes = parse_except_scopes(project_root, p.multi("--except"))?;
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

fn parse_except_scopes(project_root: &Path, ex_raws: &[String]) -> CliResult<Vec<ResourceScope>> {
    if ex_raws.len() > capgate_protocol::MAX_HOP_EXCLUDES {
        return Err("at most 4 --except paths are supported".into());
    }
    let mut excludes = Vec::with_capacity(ex_raws.len());
    for ex in ex_raws {
        let ex_norm = ex.trim().trim_start_matches("./").trim_end_matches('/');
        let ex_mode = match std::fs::symlink_metadata(project_root.join(ex_norm)) {
            Ok(m) if m.is_file() => MatchMode::Exact,
            _ => MatchMode::PrefixSubtree,
        };
        excludes.push(ResourceScope::parse_fs_cli(ex_mode, ex_norm)?);
    }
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

fn emit_run_banner(
    home: &DeploymentHome,
    session_id: ObjectId,
    include: &ResourceScope,
    read_only: bool,
) {
    let short = &to_hex(session_id.as_bytes())[..8];
    let mut err = std::io::stderr().lock();
    if home.mode() == EnforcementMode::Cooperative {
        let _ = writeln!(
            err,
            "[capgate] cooperative mode: this computer cannot stop the command from reading other files"
        );
    }
    let _ = writeln!(
        err,
        "[capgate] session={short} allow={} access={}",
        escape_terminal_text(include.path_str()),
        if read_only { "read-only" } else { "review" },
    );
    let _ = err.flush();
}

fn emit_run_footer(view: &LocalSessionView, as_json: bool) -> CliResult<()> {
    let sid = to_hex(view.session_id().as_bytes());
    let mut err = std::io::stderr().lock();
    if as_json {
        writeln!(
            err,
            "{}",
            json!({
                "session_id": sid,
                "mode": mode_str(view.mode()),
                "changes": view.changes().as_str(),
                "status": view.status().as_str(),
                "cmd_exit_code": view.cmd_exit_code(),
            })
        )?;
    } else if view.changes() == SessionChangesMode::Review {
        writeln!(
            err,
            "[capgate] session={} finished · next: capgate review {}",
            &sid[..8],
            &sid[..8]
        )?;
    }
    err.flush()?;
    Ok(())
}

/// Everyday `capgate review [<ID>] [--discard | --apply <REVIEW_ID>] [--json]` (`Spec 0029 §3.3, §3.4`).
pub(super) fn review(rest: &[String]) -> CliResult<()> {
    refuse_inside_active_session()?;
    let (id_opt, flags) = if rest.first().is_some_and(|a| !a.starts_with('-')) {
        (Some(rest[0].as_str()), &rest[1..])
    } else {
        (None, rest)
    };
    let p = ParsedArgs::parse(flags, &["--apply"], &["--discard", "--json"])?;
    if p.has("--discard") && p.opt("--apply").is_some() {
        return Err("specify either --discard or --apply REVIEW_ID, not both".into());
    }
    let (link, home) = require_linked_project()?;
    let store = LocalSessionStore::open_or_init(&home.sessions_dir())?;
    let session_id = resolve_review_target(&store, &home, id_opt)?;
    let view = store.inspect_session(session_id)?;
    if view.status() == LocalSessionLifecycle::Applied
        && has_incomplete_journal(&home.journals_dir(), session_id)
    {
        return resume_interrupted_review(&link, &home, &store, &view, p.has("--json"));
    }
    freeze_and_handle_review(&p, &link, &home, &store, session_id)
}

fn freeze_and_handle_review(
    p: &ParsedArgs,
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
    if !p.has("--json") {
        let mut out = std::io::stdout().lock();
        write!(out, "{rendered}")?;
        out.flush()?;
    }
    if p.has("--discard") {
        return submit_everyday_decision(
            link,
            home,
            store,
            &frozen_view,
            manifest.review_id(),
            OP_BIT_WORKSPACE_DISCARD,
            p.has("--json"),
        );
    }
    if let Some(raw_rev) = p.opt("--apply") {
        let expected = store.resolve_review_id(raw_rev)?;
        if expected != manifest.review_id() {
            return Err(CliError::new(
                "stale_review_id",
                format!(
                    "--apply review ID {} does not match frozen review {}",
                    to_hex(expected.as_bytes()),
                    to_hex(manifest.review_id().as_bytes())
                ),
            )
            .into());
        }
        return submit_everyday_decision(
            link,
            home,
            store,
            &frozen_view,
            manifest.review_id(),
            OP_BIT_WORKSPACE_APPLY,
            p.has("--json"),
        );
    }
    confirm_and_apply_interactive(link, home, store, &frozen_view, &manifest, p.has("--json"))
}

fn confirm_and_apply_interactive(
    link: &ProjectLink,
    home: &DeploymentHome,
    store: &LocalSessionStore,
    frozen_view: &LocalSessionView,
    manifest: &capgate_runtime::local_session::FrozenCandidateManifest,
    as_json: bool,
) -> CliResult<()> {
    let sid_short = &to_hex(frozen_view.session_id().as_bytes())[..8];
    let rev_hex = to_hex(manifest.review_id().as_bytes());
    if !std::io::stdin().is_terminal() {
        return Err(CliError::new(
            "review_tty_required",
            format!(
                "refusing to apply review {} without an interactive terminal",
                &rev_hex[..8]
            ),
        )
        .with_why(
            "pass --apply <REVIEW_ID> to confirm applying this exact frozen diff, or --discard",
        )
        .with_next(vec![
            "capgate".into(),
            "review".into(),
            sid_short.to_owned(),
            "--apply".into(),
            rev_hex,
        ])
        .into());
    }
    let mut err = std::io::stderr().lock();
    write!(
        err,
        "Apply {} changed path(s) (review {}) to project files? [y/N]: ",
        manifest.changes().len(),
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
        OP_BIT_WORKSPACE_APPLY,
        as_json,
    )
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
        preflight_project_writeback(&link.project_path, &manifest, &base_snap)?;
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
    let wb_status = if op_bit == OP_BIT_WORKSPACE_APPLY {
        let (manifest, base_snap, cand_snap) =
            store.read_session_writeback_snapshots(view.session_id())?;
        Some(
            execute_journaled_writeback(
                &home.journals_dir(),
                &link.project_path,
                view.session_id(),
                &manifest,
                &base_snap,
                &cand_snap,
            )?
            .as_str(),
        )
    } else {
        None
    };
    print_everyday_review_result(&updated, &receipt_hex, op_bit, wb_status, as_json)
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
    let (manifest, base_snap, cand_snap) =
        store.read_session_writeback_snapshots(view.session_id())?;
    let status = execute_journaled_writeback(
        &home.journals_dir(),
        &link.project_path,
        view.session_id(),
        &manifest,
        &base_snap,
        &cand_snap,
    )?;
    let receipt_hex = view
        .decision_receipt_id()
        .map_or_else(|| "committed".to_owned(), |id| to_hex(id.as_bytes()));
    print_everyday_review_result(
        view,
        &receipt_hex,
        OP_BIT_WORKSPACE_APPLY,
        Some(status.as_str()),
        as_json,
    )
}

fn print_everyday_review_result(
    view: &LocalSessionView,
    receipt_hex: &str,
    op_bit: u8,
    wb_status: Option<&str>,
    as_json: bool,
) -> CliResult<()> {
    let mut out = std::io::stdout().lock();
    if as_json {
        let val = json!({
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
            "Applied session {} · receipt={} · project_files={}",
            &to_hex(view.session_id().as_bytes())[..8],
            receipt_hex,
            wb_status.unwrap_or("not_written"),
        )?;
    } else {
        writeln!(
            out,
            "Discarded session {} · receipt={receipt_hex}",
            &to_hex(view.session_id().as_bytes())[..8],
        )?;
    }
    Ok(())
}

/// Everyday `capgate revoke [<SESSION_ID>] [--json]` (`Spec 0029 §3.5`): immediate, never prompts.
pub(super) fn revoke_session(rest: &[String]) -> CliResult<()> {
    refuse_inside_active_session()?;
    let (id_opt, flags) = if rest.first().is_some_and(|a| !a.starts_with('-')) {
        (Some(rest[0].as_str()), &rest[1..])
    } else {
        (None, rest)
    };
    let p = ParsedArgs::parse(flags, &[], &["--json"])?;
    let (_, home) = require_linked_project()?;
    let store = LocalSessionStore::open_or_init(&home.sessions_dir())?;
    let raw_id = id_opt.ok_or_else(|| missing_revoke_session_error(&store))?;
    let session_id = store.resolve_session_id(raw_id)?;
    let chain_bytes = store.read_session_chain_bytes(session_id)?;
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
    if !p.has("--json") && home.mode() == EnforcementMode::Cooperative {
        writeln!(
            std::io::stderr().lock(),
            "Note: in cooperative mode, an already-running command may still be running outside Capgate."
        )?;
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

fn resolve_review_target(
    store: &LocalSessionStore,
    home: &DeploymentHome,
    id_opt: Option<&str>,
) -> CliResult<ObjectId> {
    if let Some(raw) = id_opt {
        return Ok(store.resolve_session_id(raw)?);
    }
    let pending: Vec<LocalSessionView> = store
        .list_sessions()?
        .into_iter()
        .filter(|s| is_pending_review(s, home))
        .collect();
    match pending.len() {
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
