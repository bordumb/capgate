mod access;
mod args;
mod audit;
mod audit_merge;
mod caller;
mod custody;
mod delegate;
mod demo;
mod enforced_session;
mod evidence;
mod gateway;
mod help;
mod policy;
mod session;
mod setup;
mod threshold;

use capgate_protocol::RequestKind;
use std::{io::Write, process::ExitCode};

type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "Capgate — signed filesystem grants and offline receipt verification

Usage: capgate <command> [flags]

Quickstart demo
Setup      keygen, threshold-key, provision, custody init, migrate-epoch-windows
Delegate   grant, attenuate, revoke, cosign, access
Gateway    serve, checkpoint
Session    run, session
Caller     mcp-proxy, sign-action, submit, submit-revoke
Evidence   verify-receipt, audit explain, audit merge-enclaves, policy suggest, policy simulate
  capgate policy suggest --evidence DIR --trust DIR --subject ROLE --out FILE [--inventory FILE]
  capgate policy simulate --evidence DIR --trust DIR --candidate FILE [--show-paths]
  capgate audit explain INCIDENT --trust CUSTODY [--path PATH] [--json] [--require-final-anchor]

Split caller
  capgate mcp-proxy --socket PATH --gateway-pub PATH --chain PATH --leaf-key PATH

Verify a complete log
  capgate verify-receipt --audience NAME --workspace ID --jsonl PATH --sidecar PATH
    --trusted-history PATH --effective-intervals PATH --anchor PATH --require-final-anchor

The Rust backend is experimental. Cooperative mode permits independent file access.
Examples and deployment instructions: https://github.com/bordumb/capgate";

fn run(args: &[String]) -> CliResult<()> {
    if let [flag] = args {
        match flag.as_str() {
            "--version" | "-V" => {
                return Ok(writeln!(
                    std::io::stdout().lock(),
                    "capgate {}",
                    env!("CARGO_PKG_VERSION")
                )?);
            }
            "--help" | "-h" => return Ok(writeln!(std::io::stdout().lock(), "{HELP}")?),
            _ => {}
        }
    }
    let cmd = args.first().map(String::as_str).ok_or(
        "usage: capgate <demo|keygen|threshold-key|provision|custody|migrate-epoch-windows|serve|run|session|grant|attenuate|revoke|cosign|access|sign-action|submit|submit-revoke|checkpoint|mcp-proxy|verify-receipt|audit|policy> [flags]",
    )?;
    let rest = &args[1..];
    if help::is_help(rest)
        && let Some(usage) = help::command_usage(cmd)
    {
        return help::print_help(usage);
    }

    match cmd {
        "demo" => demo::run(rest),
        "keygen" => setup::keygen(rest),
        "threshold-key" => threshold::threshold_key(rest),
        "migrate-epoch-windows" => setup::migrate_windows(rest),
        "provision" => setup::provision(rest),
        "custody" => custody::run(rest),
        "grant" => delegate::grant(rest),
        "attenuate" => delegate::attenuate(rest),
        "revoke" => delegate::revoke(rest),
        "cosign" => threshold::cosign(rest),
        "access" => access::run(rest),
        "sign-action" => caller::sign_action(rest),
        "serve" => gateway::serve(rest),
        "run" => session::run_command(rest),
        "session" => session::run_session(rest),
        "submit" => caller::submit(rest, RequestKind::Action),
        "submit-revoke" => caller::submit(rest, RequestKind::Revoke),
        "checkpoint" => gateway::checkpoint(rest),
        "mcp-proxy" => caller::mcp_proxy(rest),
        "policy" => policy::run(rest),
        "audit" => audit::run(rest),
        "verify-receipt" => evidence::verify_receipt(rest),
        other => Err(format!("unknown subcommand: {other}").into()),
    }
}
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}
