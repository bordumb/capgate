//! Two-layer help renderer (`--help`, `--help --verbose`, `--help --verbose --json`)
//! backed strictly by the single-source command catalog (`Spec 0029 §3.7`).

use super::{
    CliResult,
    catalog::{COMMANDS, CommandSpec, CommandTier, command_to_json, find_command},
    format::format_shell_command,
};
use serde_json::json;
use std::io::Write;

/// Help invocation mode parsed before `--`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HelpMode {
    Short,
    Verbose,
    VerboseJson,
}

/// Detect `--help`/`-h` (with optional `--verbose`/`-v` and `--json`) on an argument tail.
/// Returns `None` if help was not requested or if unexpected non-help arguments appear.
pub(super) fn detect_help_mode(args: &[String]) -> Option<HelpMode> {
    let mut has_help = false;
    let mut has_verbose = false;
    let mut has_json = false;
    for arg in args {
        if arg == "--" {
            break;
        }
        match arg.as_str() {
            "--help" | "-h" => has_help = true,
            "--verbose" | "-v" => has_verbose = true,
            "--json" => has_json = true,
            _ => return None,
        }
    }
    if !has_help {
        return None;
    }
    match (has_verbose, has_json) {
        (true, true) => Some(HelpMode::VerboseJson),
        (true, false) => Some(HelpMode::Verbose),
        (false, true) => Some(HelpMode::VerboseJson),
        (false, false) => Some(HelpMode::Short),
    }
}

pub(super) fn render_top_level_help(mode: HelpMode) -> CliResult<()> {
    let mut out = std::io::stdout().lock();
    match mode {
        HelpMode::Short => {
            writeln!(out, "{}", format_top_level_short())?;
        }
        HelpMode::Verbose => {
            writeln!(out, "{}", format_top_level_verbose())?;
        }
        HelpMode::VerboseJson => {
            let commands: Vec<_> = COMMANDS.iter().map(command_to_json).collect();
            let val = json!({
                "format_version": 1,
                "version": env!("CARGO_PKG_VERSION"),
                "exit_codes": {
                    "0": "Success",
                    "2": "Usage, validation, authorization, or operational error",
                    "125": "capgate run wrapper failed before or around child execution (otherwise child exit code is preserved)"
                },
                "commands": commands,
            });
            writeln!(out, "{val}")?;
        }
    }
    out.flush()?;
    Ok(())
}

pub(super) fn render_command_help(path: &[&str], mode: HelpMode) -> CliResult<bool> {
    let Some(spec) = find_command(path) else {
        return Ok(false);
    };
    let mut out = std::io::stdout().lock();
    match mode {
        HelpMode::Short => writeln!(out, "{}", format_command_short(spec))?,
        HelpMode::Verbose => writeln!(out, "{}", format_command_verbose(spec))?,
        HelpMode::VerboseJson => {
            let val = json!({
                "format_version": 1,
                "version": env!("CARGO_PKG_VERSION"),
                "command": command_to_json(spec),
            });
            writeln!(out, "{val}")?;
        }
    }
    out.flush()?;
    Ok(true)
}

fn format_top_level_short() -> String {
    format!(
        "Capgate {} — signed scoped grants, reviewable changes, and offline verification\n\n\
Everyday commands (inside a project):\n\
  init       Link this project to a private Capgate home outside the repo\n\
  read-log   Switch this project's read log mode between fast and strict\n\
  run        Run a command with access to one file or folder (--allow PATH)\n\
  review     Inspect the escaped diff and apply or discard staged changes\n\
  revoke     Immediately end an active session\n\
  demo       Run a self-contained ALLOW / DENY / REVOKED / VERIFIED walkthrough\n\n\
Expert commands (explicit --home or full flags):\n\
  Setup      keygen, threshold-key, provision, custody init, migrate-epoch-windows\n\
  Delegate   grant, attenuate, revoke, cosign, access\n\
  Gateway    serve, checkpoint\n\
  Session    run, session <check|list|init-workspace|inspect|freeze|diff|test|apply|discard|revoke>\n\
  Caller     call, mcp-proxy, sign-action, submit, submit-revoke\n\
  Evidence   verify-receipt, audit <explain|redact|merge-enclaves>, policy <suggest|simulate>\n\
  Shell      completion <bash|zsh|fish>\n\n\
Run 'capgate --help --verbose' for the full command guide (human or agent).",
        env!("CARGO_PKG_VERSION")
    )
}

fn format_top_level_verbose() -> String {
    let mut s = format!(
        "capgate {} — complete command guide\n\n\
MENTAL MODEL\n\
  Everyday commands (init, run --allow, review, revoke <id>) keep all keys, state, and\n\
  links in a private 0700 directory resolved from the OS user record (never $HOME or\n\
  project files). Expert commands require explicit '--home DIR' or explicit paths and\n\
  never read project links.\n\n\
EXIT CODES\n\
  0    Success\n\
  2    CLI usage, validation, policy, authorization, or operational error\n\
  125  'capgate run' failed before or around running the child command\n\
  1..255 (excluding 125 for wrapper failure)  Child command exit code in 'capgate run'\n\n\
EVERYDAY COMMANDS\n",
        env!("CARGO_PKG_VERSION")
    );
    for cmd in COMMANDS
        .iter()
        .filter(|c| c.tier == CommandTier::Everyday && c.path.len() == 1)
    {
        s.push_str(&format!("  {:14} {}\n", cmd.path.join(" "), cmd.summary));
    }
    s.push_str("\nEXPERT COMMANDS\n");
    for cmd in COMMANDS
        .iter()
        .filter(|c| c.tier == CommandTier::Expert && c.path.len() == 1)
    {
        s.push_str(&format!("  {:24} {}\n", cmd.path.join(" "), cmd.summary));
    }
    s.push_str(
        "\nRun 'capgate <command> [subcommand] --help --verbose' for any command's full contract,\n\
or add '--json' for machine-readable output.",
    );
    s
}

fn format_command_short(spec: &CommandSpec) -> String {
    let full_cmd = spec.path.join(" ");
    let mut s = format!(
        "capgate {full_cmd} — {}\n\nUsage:\n  {}\n",
        spec.summary, spec.usage
    );
    if !spec.flags.is_empty() {
        s.push_str("\nFlags:\n");
        for f in spec.flags {
            let def = f
                .default
                .map_or_else(String::new, |d| format!(" [default: {d}]"));
            s.push_str(&format!("  {:22} {}{}\n", f.name, f.summary, def));
        }
    }
    s.push_str(&format!(
        "\nRun 'capgate {full_cmd} --help --verbose' for the full command guide."
    ));
    s
}

fn format_command_verbose(spec: &CommandSpec) -> String {
    let full_cmd = spec.path.join(" ");
    let mut s = format!(
        "capgate {} ({full_cmd}) — {}\n\nUSAGE\n  {}\n",
        env!("CARGO_PKG_VERSION"),
        spec.summary,
        spec.usage
    );
    append_verbose_flags(&mut s, spec);
    append_verbose_sections(&mut s, spec);
    s
}

fn append_verbose_flags(s: &mut String, spec: &CommandSpec) {
    if spec.flags.is_empty() {
        return;
    }
    s.push_str("\nFLAGS\n");
    for f in spec.flags {
        let def = f
            .default
            .map_or_else(String::new, |d| format!(" (default: {d})"));
        let hint = if f.hint.is_empty() {
            String::new()
        } else {
            format!(" {}", f.hint)
        };
        s.push_str(&format!("  {}{}{}\n    {}\n", f.name, hint, def, f.summary));
    }
}

fn append_verbose_sections(s: &mut String, spec: &CommandSpec) {
    let h = &super::catalog::MANDATORY_VERBOSE_HEADINGS;
    let body = [
        spec.when_to_use,
        spec.when_not_to,
        spec.before_you_run,
        spec.changes,
        spec.needs_a_person,
        spec.safe_to_repeat,
        spec.output,
    ];
    for (heading, text) in h[..7].iter().zip(body.iter()) {
        s.push_str(&format!("\n{heading}\n  {text}\n"));
    }
    s.push_str(&format!("\n{}\n", h[7]));
    if spec.errors.is_empty() {
        s.push_str("  None\n");
    } else {
        for e in spec.errors {
            s.push_str(&format!(
                "  {} (exit {}): {} Next: {}\n",
                e.code, e.exit_code, e.meaning, e.next
            ));
        }
    }
    s.push_str(&format!("\n{}\n", h[8]));
    if spec.examples.is_empty() {
        s.push_str("  None\n");
    } else {
        for ex in spec.examples {
            let owned: Vec<String> = ex.argv.iter().map(|a| (*a).to_owned()).collect();
            s.push_str(&format!(
                "  # {}\n  {}\n",
                ex.label,
                format_shell_command(&owned)
            ));
        }
    }
}
