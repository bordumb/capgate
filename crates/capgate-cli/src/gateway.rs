use super::CliResult;
use super::args::ParsedArgs;
use super::home::{DeploymentHome, resolve_gateway_paths};
use capgate_protocol::to_hex;
use capgate_sdk::load_secret_key;

pub(super) fn run_serve(rest: &[String]) -> CliResult<()> {
    #[cfg(not(unix))]
    {
        let _ = rest;
        return Err("capgate serve requires a Unix platform (macOS or Linux)".into());
    }
    #[cfg(unix)]
    {
        let p = ParsedArgs::parse(
            rest,
            &[
                "--home",
                "--audience",
                "--workspace",
                "--state",
                "--gateway-key",
                "--workspace-dir",
                "--socket",
                "--socket-mode",
                "--export-jsonl",
                "--export-sidecar",
                "--events-jsonl",
                "--max-requests",
            ],
            &["--verify-from-genesis"],
        )?;
        let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
        let owned = resolve_gateway_paths(&p, home.as_ref())?;
        let socket_mode = match p.opt("--socket-mode") {
            None | Some("0600") | Some("600") => 0o600u32,
            Some("0660") | Some("660") => 0o660u32,
            Some(other) => {
                return Err(format!(
                    "invalid --socket-mode '{other}': only 0600 or 0660 is permitted"
                )
                .into());
            }
        };

        owned.as_config().serve_with_options(
            p.path("--socket")?,
            socket_mode,
            p.opt_number("--max-requests")?,
            p.opt_path("--events-jsonl"),
            p.has("--verify-from-genesis"),
            load_secret_key,
        )?;
        Ok(())
    }
}

pub(super) fn run_checkpoint(rest: &[String]) -> CliResult<()> {
    let p = ParsedArgs::parse(
        rest,
        &[
            "--home",
            "--audience",
            "--workspace",
            "--state",
            "--gateway-key",
            "--workspace-dir",
            "--export-jsonl",
            "--export-sidecar",
            "--out-anchor",
        ],
        &["--verify-from-genesis"],
    )?;
    let home = p.opt_path("--home").map(DeploymentHome::open).transpose()?;
    let owned = resolve_gateway_paths(&p, home.as_ref())?;

    let cp = owned.as_config().checkpoint_with_genesis_check(
        p.has("--verify-from-genesis"),
        p.opt_path("--out-anchor"),
        load_secret_key,
    )?;
    println!("{} {}", cp.index, to_hex(&cp.hash));
    Ok(())
}
