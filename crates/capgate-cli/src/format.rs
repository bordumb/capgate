//! Structured three-part CLI error formatting, shell-safe quoting, control-character escaping,
//! edit-distance suggestions, and `NO_COLOR`-aware output (`Spec 0029 §3.6, §3.7`).

use serde_json::{Map, Value, json};
use std::fmt;
use std::io::{IsTerminal, Write};

/// Structured CLI error preserving exit code, stable error code, and copy-pasteable next command.
#[derive(Debug, Clone)]
pub(super) struct CliError {
    pub code: &'static str,
    pub what: String,
    pub why: Option<String>,
    pub next_command: Option<Box<[String]>>,
    pub help_command: Box<[String]>,
    pub extra: Option<Box<Map<String, Value>>>,
    pub exit_code: u8,
}

impl CliError {
    pub(super) fn new(code: &'static str, what: impl Into<String>) -> Self {
        Self {
            code,
            what: what.into(),
            why: None,
            next_command: None,
            help_command: vec!["capgate".into(), "--help".into(), "--verbose".into()]
                .into_boxed_slice(),
            extra: None,
            exit_code: 2,
        }
    }

    pub(super) fn with_extra(mut self, map: Map<String, Value>) -> Self {
        self.extra = Some(Box::new(map));
        self
    }

    pub(super) fn with_why(mut self, why: impl Into<String>) -> Self {
        self.why = Some(why.into());
        self
    }

    pub(super) fn with_next(mut self, argv: Vec<String>) -> Self {
        self.next_command = Some(argv.into_boxed_slice());
        self
    }

    pub(super) fn with_help(mut self, cmd_path: &[&str]) -> Self {
        let mut argv = Vec::with_capacity(cmd_path.len() + 3);
        argv.push("capgate".to_owned());
        for seg in cmd_path {
            argv.push((*seg).to_owned());
        }
        argv.push("--help".to_owned());
        argv.push("--verbose".to_owned());
        self.help_command = argv.into_boxed_slice();
        self
    }

    pub(super) fn with_exit(mut self, code: u8) -> Self {
        self.exit_code = code;
        self
    }

    /// Render to `stderr` either as structured JSON (when `json_mode` is true) or as the
    /// three-part human format (`what` / `why` / `next`), respecting `NO_COLOR`.
    pub(super) fn write_stderr(&self, json_mode: bool) {
        let mut err = std::io::stderr().lock();
        if json_mode {
            let mut payload = json!({
                "code": self.code,
                "message": escape_terminal_text(&self.what),
                "why": self.why.as_deref().map(escape_terminal_text),
                "next_command": self.next_command,
                "help_command": self.help_command,
            });
            if let (Some(obj), Some(extra)) = (payload.as_object_mut(), self.extra.as_deref()) {
                for (k, v) in extra {
                    obj.insert(k.clone(), v.clone());
                }
            }
            let _ = writeln!(err, "{payload}");
            let _ = err.flush();
            return;
        }
        let color = use_color_stderr();
        let prefix = if color {
            "\x1b[31merror:\x1b[0m"
        } else {
            "error:"
        };
        let _ = writeln!(err, "{prefix} {}", escape_terminal_text(&self.what));
        if let Some(ref why) = self.why {
            let _ = writeln!(err, "  why:  {}", escape_terminal_text(why));
        }
        if let Some(ref next) = self.next_command {
            let _ = writeln!(err, "  next: {}", format_shell_command(next));
        } else {
            let _ = writeln!(err, "  help: {}", format_shell_command(&self.help_command));
        }
        let _ = err.flush();
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.what)
    }
}

impl std::error::Error for CliError {}

/// Return `true` iff stderr is a terminal and `NO_COLOR` is not set (`no-color.org`).
pub(super) fn use_color_stderr() -> bool {
    std::env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal()
}

/// Escape control bytes and ANSI escape sequences so untrusted filenames/reasons cannot spoof
/// terminal output (`Spec 0029 §3.6`).
pub(super) fn escape_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let code = ch as u32;
        if ch == '\n' {
            out.push_str("\\n");
        } else if ch == '\r' {
            out.push_str("\\r");
        } else if ch == '\t' {
            out.push_str("\\t");
        } else if code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code) {
            out.push_str(&format!("\\x{code:02x}"));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Shell-quote one argument safely for POSIX shells while neutralizing all control bytes.
pub(super) fn shell_quote_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_owned();
    }
    let has_ctrl = arg.chars().any(|c| {
        let u = c as u32;
        u < 0x20 || u == 0x7f || (0x80..=0x9f).contains(&u)
    });
    if has_ctrl {
        let mut out = String::from("$'");
        for ch in arg.chars() {
            match ch {
                '\'' => out.push_str("\\'"),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20
                    || (c as u32) == 0x7f
                    || (0x80..=0x9f).contains(&(c as u32)) =>
                {
                    out.push_str(&format!("\\x{:02x}", c as u32));
                }
                c => out.push(c),
            }
        }
        out.push('\'');
        return out;
    }
    let safe_bare = arg.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'=' | b',' | b'+')
    });
    if safe_bare {
        return arg.to_owned();
    }
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

/// Format an argv slice into a safe copy-pasteable shell command line.
pub(super) fn format_shell_command(argv: &[String]) -> String {
    argv.iter()
        .map(|s| shell_quote_arg(s))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Compute Levenshtein edit distance between two short CLI tokens (`Spec 0029 §3.6`).
pub(super) fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ac) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_chars.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

/// Return the single closest candidate within `max_dist` edits, or `None` if none is close.
pub(super) fn closest_match<'a>(
    input: &str,
    candidates: &[&'a str],
    max_dist: usize,
) -> Option<&'a str> {
    let mut best: Option<(&'a str, usize)> = None;
    for &cand in candidates {
        let d = levenshtein(input, cand);
        if d <= max_dist && best.is_none_or(|(_, bd)| d < bd) {
            best = Some((cand, d));
        }
    }
    best.map(|(c, _)| c)
}

/// Format a human-readable error box for an opaque `Box<dyn std::error::Error>`, upgrading
/// structured [`CliError`] instances directly without losing codes or exit status.
pub(super) fn classify_error(err: Box<dyn std::error::Error>, args: &[String]) -> CliError {
    if let Some(cli) = err.downcast_ref::<CliError>() {
        return cli.clone();
    }
    let msg = err.to_string();
    let code = infer_error_code(&msg);
    let mut out = CliError::new(code, msg);
    if let Some(cmd) = args.first().filter(|s| !s.starts_with('-')) {
        if let Some(sub) = args.get(1).filter(|s| !s.starts_with('-'))
            && matches!(
                cmd.as_str(),
                "session" | "access" | "audit" | "policy" | "cosign" | "custody"
            )
        {
            out = out.with_help(&[cmd.as_str(), sub.as_str()]);
        } else {
            out = out.with_help(&[cmd.as_str()]);
        }
    }
    out
}

fn infer_error_code(msg: &str) -> &'static str {
    if msg.contains("grant expired at") {
        "grant_expired"
    } else if msg.contains("grant is not yet valid") {
        "grant_not_yet_valid"
    } else if msg.contains("ambiguous identifier prefix") {
        "ambiguous_id_prefix"
    } else if msg.contains("missing required flag") {
        "missing_flags"
    } else if msg.contains("unknown or unexpected argument") {
        "unknown_flag"
    } else if msg.contains("unknown subcommand") {
        "unknown_command"
    } else if msg.contains("PreconditionFailed") {
        "precondition_failed"
    } else {
        "cli_error"
    }
}

/// Detect whether `--json` was passed before any `--` command separator.
pub(super) fn wants_json(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "--json" {
            return true;
        }
    }
    false
}
