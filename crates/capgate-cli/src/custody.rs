use super::CliResult;
use super::args::ParsedArgs;
use capgate_sdk::{CustodyEpochInput, init_custody_dir, read_input};

pub(super) fn run(rest: &[String]) -> CliResult<()> {
    let (cmd, flags) = rest
        .split_first()
        .ok_or("usage: capgate custody init --audience NAME --workspace ID --policy PATH --trust PATH --valid-from SEC --valid-until SEC --out DIR [--anchor PATH]")?;
    if cmd != "init" {
        return Err("expected custody init".into());
    }
    if let Some(mode) = super::help::detect_help_mode(flags) {
        let _ = super::help::render_command_help(&["custody", "init"], mode)?;
        return Ok(());
    }
    let p = ParsedArgs::parse(
        flags,
        &[
            "--audience",
            "--workspace",
            "--policy",
            "--trust",
            "--valid-from",
            "--valid-until",
            "--anchor",
            "--out",
        ],
        &[],
    )?;
    let deployment = p.deployment()?;
    let policy_bytes = read_input(p.path("--policy")?)?;
    let trust_bytes = read_input(p.path("--trust")?)?;
    let valid_from = p.number("--valid-from")?;
    let valid_until = p.number("--valid-until")?;
    let anchor = p.opt_path("--anchor");
    let out_dir = p.path("--out")?;

    init_custody_dir(
        &deployment,
        &[CustodyEpochInput {
            policy_bytes: &policy_bytes,
            trust_bytes: &trust_bytes,
            valid_from,
            valid_until,
        }],
        anchor,
        out_dir,
    )?;
    println!(
        "initialized custody directory epochs=1 anchored={}",
        anchor.is_some()
    );
    Ok(())
}
