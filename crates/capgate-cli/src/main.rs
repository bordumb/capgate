use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!(
        "error: capgate CLI is not yet implemented (pre-v0.1 scaffold; failing closed). \
         See docs/specs/0001_initial_spec.md"
    );
    ExitCode::from(2)
}
