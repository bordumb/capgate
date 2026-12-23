"""Break the main protections of a session in a disposable copy and require a real session to notice.

Spec 0031 sections 3.1 to 3.6 and 7 define them. Needs Linux with FUSE and user namespaces.
Elsewhere, set CARGO_BUILD_TARGET and that target's Cargo runner to a Linux environment.
"""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SESSION = "crates/capgate-cli/src/enforced_session/"

# (protection, file, shipped code, broken code, test that must fail)
MUTATIONS = [
    ("the session has no other network", SESSION + "linux_sys.rs",
     "libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWNET | libc::CLONE_NEWPID",
     "libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID",
     "sec7_a_session_reaches_only_its_granted_host"),
    ("a revoked connection closes within a second", SESSION + "channel/lifecycle.rs",
     "INTERVAL: Duration = Duration::from_millis(100)",
     "INTERVAL: Duration = Duration::from_secs(4)",
     "sec7_revoking_only_the_connection_cuts_the_answer"),
    ("open connections are limited", SESSION + "channel/lifecycle.rs",
     "MAX_OPEN_CONNECTIONS: usize = 32", "MAX_OPEN_CONNECTIONS: usize = 33",
     "sec7_the_most_open_connections"),
    ("a file with the passed value is held back", SESSION + "mod.rs",
     "let (kept, held_back) = seal\n                .hold_back_with_base(exp.candidate, exp.delta_base.as_ref())\n                .map_err(|e| e.to_string())?;",
     "let (kept, held_back) = (exp.candidate, Vec::new());",
     "sec7_a_passed_value"),
    ("other programs cannot dump the session's memory", SESSION + "linux_sys.rs",
     "    prevent_memory_dumps()?;\n", "    let _ = prevent_memory_dumps;\n",
     "sec3_5_a_hidden_program"),
    ("a hang-up ends the session cleanly", SESSION + "linux_sys.rs",
     "[libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT]",
     "[libc::c_int; 2] = [libc::SIGINT, libc::SIGTERM]",
     "sec3_5_stopping_a_session"),
    ("an opening cut short by a crash is unknown", "crates/capgate-runtime/src/recovery.rs",
     "ExecOutcome::Unknown", "ExecOutcome::NotExecuted",
     "sec7_after_any_crash"),
]


def passes(tree, tests):
    result = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "-p", "capgate-cli", "--test", "e2e", "--",
         # Several of these tests measure time, so do not let them compete.
         "--test-threads=2", *(f"outbound_connections::{test}" for test in tests)],
        cwd=tree, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env={**os.environ, "CARGO_TARGET_DIR": str(tree / "target"),
             "CAPGATE_REQUIRE_LINUX_ENFORCED": "1"},
    )
    ran = [line for line in result.stdout.splitlines()
           if line.startswith("test outbound_connections::")]
    if "test result:" not in result.stdout or not ran:
        raise RuntimeError("the tests did not run\n" + result.stdout[-5000:])
    return result.returncode == 0


def main():
    if sys.platform != "linux" and "CARGO_BUILD_TARGET" not in os.environ:
        sys.exit("Protected sessions need Linux. Nothing was checked.")
    with tempfile.TemporaryDirectory() as directory:
        tree = Path(directory).resolve()
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / name, tree / name)
        shutil.copytree(ROOT / "crates", tree / "crates", ignore=shutil.ignore_patterns("target"))
        if not passes(tree, [test for *_, test in MUTATIONS]):
            raise RuntimeError("unmodified code fails")
        print("Unmodified code passes", flush=True)
        missed = []
        for protection, name, before, after, test in MUTATIONS:
            source = tree / name
            shipped = source.read_text()
            if shipped.count(before) != 1:
                raise RuntimeError(f"review the mutation point for {protection!r} in {name}")
            source.write_text(shipped.replace(before, after))
            caught = not passes(tree, [test])
            source.write_text(shipped)
            print(f"{'Caught' if caught else 'MISSED'}: {protection}", flush=True)
            if not caught:
                missed.append(protection)
    if missed:
        sys.exit(f"No test noticed: {', '.join(missed)}")


if __name__ == "__main__":
    main()
