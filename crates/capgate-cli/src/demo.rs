//! Self-contained, zero-prerequisite `capgate demo [--keep <DIR>] [--json]` (`Spec 0024`).

mod beats;
mod output;
mod support;

use super::{CliResult, args::ParsedArgs};
use beats::execute_five_beats;
use capgate_runtime::HostContainmentCapabilities;
use std::path::Path;
use std::time::Instant;
use support::DemoDirGuard;

pub(super) fn run(rest: &[String]) -> CliResult<()> {
    let started = Instant::now();
    let p = ParsedArgs::parse(rest, &["--keep"], &["--json"])?;
    let keep_opt = p.opt_path("--keep").map(Path::to_path_buf);
    let root_guard = DemoDirGuard::prepare(keep_opt.as_deref())?;
    let host_caps = HostContainmentCapabilities::probe();
    let report = execute_five_beats(root_guard.path(), &host_caps, started)?;
    let cli_exe = output::resolve_invoking_cli_command();
    output::render_demo_report(&report, keep_opt.as_deref(), &cli_exe, p.has("--json"))
}
