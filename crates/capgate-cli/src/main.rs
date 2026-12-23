mod access;
mod args;
mod audit;
mod audit_merge;
mod caller;
mod catalog;
mod connector;
mod custody;
mod delegate;
mod demo;
mod enforced_session;
mod everyday;
mod evidence;
mod format;
mod gateway;
mod help;
mod home;
mod policy;
mod project_link;
mod session;
mod setup;
mod threshold;
mod writeback;

use capgate_protocol::RequestKind;
use format::{CliError, classify_error, closest_match, wants_json};
use std::{io::Write, process::ExitCode};

type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

fn run(args: &[String]) -> CliResult<()> {
    if args.is_empty() {
        return everyday::bare_status();
    }
    if let [flag] = args
        && matches!(flag.as_str(), "--version" | "-V")
    {
        writeln!(
            std::io::stdout().lock(),
            "capgate {}",
            env!("CARGO_PKG_VERSION")
        )?;
        return Ok(());
    }
    if let Some(mode) = help::detect_help_mode(args) {
        return help::render_top_level_help(mode);
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];
    if let Some(mode) = help::detect_help_mode(rest)
        && help::render_command_help(&[cmd], mode)?
    {
        return Ok(());
    }
    dispatch_command(cmd, rest)
}

fn dispatch_command(cmd: &str, rest: &[String]) -> CliResult<()> {
    match cmd {
        "init" => everyday::init_dispatch(rest),
        "read-log" => everyday::read_log(rest),
        "review" => everyday::review(rest),
        "completion" => run_completion(rest),
        "call" => caller::call(rest),
        "connector" => connector::run(rest),
        "demo" => demo::run(rest),
        "keygen" => setup::keygen(rest),
        "threshold-key" => threshold::threshold_key(rest),
        "migrate-epoch-windows" => setup::migrate_windows(rest),
        "provision" => setup::provision(rest),
        "custody" => custody::run(rest),
        "grant" => delegate::grant(rest),
        "attenuate" => delegate::attenuate(rest),
        "revoke" => dispatch_revoke(rest),
        "cosign" => threshold::cosign(rest),
        "access" => access::run(rest),
        "sign-action" => caller::sign_action(rest),
        "serve" => gateway::run_serve(rest),
        "run" => dispatch_run(rest),
        "session" => session::run_session(rest),
        "submit" => caller::submit(rest, RequestKind::Action),
        "submit-revoke" => caller::submit(rest, RequestKind::Revoke),
        "checkpoint" => gateway::run_checkpoint(rest),
        "mcp-proxy" => caller::mcp_proxy(rest),
        "policy" => policy::run(rest),
        "audit" => audit::run(rest),
        "verify-receipt" => evidence::verify_receipt(rest),
        other => Err(unknown_command_error(other).into()),
    }
}

fn dispatch_run(rest: &[String]) -> CliResult<()> {
    let before_sep = match rest.iter().position(|a| a == "--") {
        Some(pos) => &rest[..pos],
        None => rest,
    };
    let has_allow = before_sep.iter().any(|a| a == "--allow");
    let has_expert = before_sep
        .iter()
        .any(|a| matches!(a.as_str(), "--grant" | "--home" | "--workspace" | "--demo"));
    if has_allow && has_expert {
        return Err(CliError::new(
            "conflicting_flags",
            "cannot combine everyday '--allow' with expert '--grant', '--home', '--workspace', or '--demo'",
        )
        .with_exit(125)
        .into());
    }
    if has_allow {
        everyday::run_allow(rest)
    } else {
        session::run_command(rest)
    }
}

fn dispatch_revoke(rest: &[String]) -> CliResult<()> {
    let is_expert = rest.iter().any(|a| {
        matches!(
            a.as_str(),
            "--home"
                | "--issuer-key"
                | "--target-chain"
                | "--index"
                | "--policy"
                | "--out"
                | "--submit"
                | "--socket"
                | "--gateway-pub"
                | "--issued-at"
        )
    });
    if is_expert {
        delegate::revoke(rest)
    } else {
        everyday::revoke_session(rest)
    }
}

fn run_completion(rest: &[String]) -> CliResult<()> {
    let [shell] = rest else {
        return Err(
            CliError::new("missing_shell", "usage: capgate completion <bash|zsh|fish>")
                .with_next(vec!["capgate".into(), "completion".into(), "zsh".into()])
                .into(),
        );
    };
    let script = catalog::render_completion_script(shell)
        .map_err(|msg| CliError::new("unsupported_shell", msg))?;
    let mut out = std::io::stdout().lock();
    write!(out, "{script}")?;
    out.flush()?;
    Ok(())
}

fn unknown_command_error(other: &str) -> CliError {
    let mut err = CliError::new("unknown_command", format!("unknown subcommand: {other}"));
    if let Some(suggestion) = closest_match(other, catalog::TOP_LEVEL_NAMES, 2) {
        err = err
            .with_why(format!("did you mean '{suggestion}'?"))
            .with_next(vec![
                "capgate".into(),
                suggestion.to_owned(),
                "--help".into(),
            ]);
    }
    err
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(target_os = "linux")]
    if args.first().map(String::as_str) == Some("internal-guest-helper") {
        return run_internal_guest_helper(&args[1..]);
    }
    #[cfg(target_os = "macos")]
    if args.first().map(String::as_str) == Some("internal-macos-reaper") {
        return run_internal_macos_reaper(&args[1..]);
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let cli = classify_error(err, &args);
            cli.write_stderr(wants_json(&args));
            ExitCode::from(cli.exit_code)
        }
    }
}

#[cfg(target_os = "linux")]
fn run_internal_guest_helper(rest: &[String]) -> ExitCode {
    let [flag, sock_path] = rest else {
        let _ = writeln!(
            std::io::stderr().lock(),
            "capgate internal-guest-helper: expected --link-unix <PATH>"
        );
        return ExitCode::from(125);
    };
    if flag != "--link-unix" {
        let _ = writeln!(
            std::io::stderr().lock(),
            "capgate internal-guest-helper: unsupported flag '{flag}'"
        );
        return ExitCode::from(125);
    }
    match enforced_session::link::guest::run_guest_helper(std::path::Path::new(sock_path)) {
        Ok(code) => ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1)),
        Err(msg) => {
            let _ = writeln!(std::io::stderr().lock(), "capgate guest helper: {msg}");
            ExitCode::from(125)
        }
    }
}

#[cfg(target_os = "macos")]
fn run_internal_macos_reaper(rest: &[String]) -> ExitCode {
    let [root_dir] = rest else {
        return ExitCode::from(125);
    };
    match enforced_session::macos::session::run_macos_reaper(std::path::Path::new(root_dir)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(125),
    }
}
