"""Measure ownership history work on a temporary archive of a trusted revision."""

import argparse
from pathlib import Path
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def instrument(tree: Path) -> None:
    # Keep the allocator and counters out of shipped crates, including release builds.
    state = tree / "crates/capgate-runtime/src/state.rs"
    epochs = state.with_suffix("") / "epochs.rs"
    if epochs.exists():
        state = epochs
    source = state.read_text()
    start = source.index("fn load_recorded_delegated_identities(")
    end = source.index("\n}", start)
    decode = "let auth = AuthRecordBody::decode_exact(&body)?;"
    if source[start:end].count(decode) != 1:
        raise ValueError("review the ownership scan before instrumenting this revision")
    counter = "crate::HISTORY_DECODED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);"
    state.write_text(
        source[:start] + source[start:].replace(decode, counter + decode, 1)
    )
    with (tree / "crates/capgate-runtime/src/lib.rs").open("a") as lib:
        lib.write("\npub static HISTORY_DECODED: std::sync::atomic::AtomicU64 = "
        "std::sync::atomic::AtomicU64::new(0);\n")

    test = tree / "crates/capgate-cli/tests/library_workflow.rs"
    fixture = test.read_text()
    if fixture.count("exp: now + 600,") != 1:
        raise ValueError("review the fixture lifetime before benchmarking")
    test.write_text(
        fixture.replace("exp: now + 600,", "exp: now + 7200,")
        + "\n" + (HERE / "gateway_history.rs").read_text()
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", nargs="?", default="HEAD")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        tree = Path(directory)
        archive = subprocess.check_output(
            ["git", "archive", "--format=tar", args.revision], cwd=ROOT
        )
        subprocess.run(["tar", "-xf", "-"], cwd=tree, input=archive, check=True)
        instrument(tree)
        subprocess.run(
            ["cargo", "test", "--locked", "--release", "-p", "capgate-cli",
             "--test", "library_workflow", "--", "--ignored", "--exact",
             "gateway_history", "--nocapture", "--test-threads=1"],
            cwd=tree, check=True,
        )


if __name__ == "__main__":
    main()
