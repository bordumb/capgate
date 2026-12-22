"""Check two intentional mistakes in a disposable copy of the offline reporting code."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PENDING = "allowed_write_is_neither_dispatch_nor_storage_proof"
RACE = "claimed_write_can_be_uncertain_after_revocation"
PREFIX = "held_out_recovery_matches_live_trial_and_does_not_change_the_source"


def change(path, before, after):
    source = path.read_text()
    if source.count(before) != 1:
        raise RuntimeError(f"review the mutation point in {path.name}")
    path.write_text(source.replace(before, after))


def exercise(tree, failures):
    result = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "-p", "capgate-cli",
         "--test", "library", "sdk::offline_review::", "--", "--test-threads=1"],
        cwd=tree, env={**os.environ, "CARGO_TARGET_DIR": str(tree / "target")},
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    expected = 101 if failures else 0
    output = result.stdout
    failed = {line.split("::")[-1].split()[0] for line in output.splitlines()
              if line.startswith("test sdk::offline_review::") and line.endswith(" ... FAILED")}
    if (result.returncode != expected or not failures.issubset(failed)
            or "test result:" not in output or " ... ok" not in output):
        raise RuntimeError(output[-5000:])
    print("Detected " + ", ".join(sorted(failed)) if failed else "Unmodified controls passed")


def main():
    with tempfile.TemporaryDirectory() as directory:
        tree = Path(directory)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / name, tree / name)
        shutil.copytree(ROOT / "crates", tree / "crates", ignore=shutil.ignore_patterns("target"))
        sdk = tree / "crates/capgate-sdk/src"
        exercise(tree, set())
        # Change only the projected report. Leave signed data, verifier,
        # actual gateway and the test's expected result unchanged.
        change(sdk / "audit.rs", "DecisionKind::Allow => Progress::Pending,",
               """DecisionKind::Allow => Progress::Reported {
                   index:auth.common.log_index,attempt:receipt,
                   outcome:ExecOutcome::Succeeded,output_verified:false},""")
        change(sdk / "audit.rs", "exec.attempt_id, exec.outcome", "exec.attempt_id, ExecOutcome::Succeeded")
        exercise(tree, {PENDING, RACE})
        shutil.copyfile(ROOT / "crates/capgate-sdk/src/audit.rs", sdk / "audit.rs")
        change(sdk / "policy.rs", "let decision = evaluate_action(&request);",
               """let decision = evaluate_action(&request);
               if p.scope.match_mode() == MatchMode::PrefixSubtree
                  && decision.reason == ReasonCode::ResourceDenied
                  && a.resource().path_str().starts_with(p.scope.path_str()) {
                  return Ok((true, ReasonCode::Ok));
               }""")
        exercise(tree, {PREFIX, "simulation_matches_the_live_candidate_on_identical_inputs"})


if __name__ == "__main__":
    main()
