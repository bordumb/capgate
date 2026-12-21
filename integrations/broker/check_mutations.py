"""Run paired controls and broken builds in an isolated throwaway workspace."""
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
CASES = [
    (
        "managed",
        "stale_accepted_revision_is_rejected_at_provider_commit",
        "adapters/fixture.rs",
        [("current.is_some_and(|accepted| d.target.matches(accepted))", "true", 1)],
    ),
    (
        "meter",
        "sibling_pool_does_not_multiply",
        "ledger.rs",
        [("for (id, grant) in p.chain(leaf)? {", "for (id, grant) in p.chain(leaf)?.into_iter().take(1) {", 1)],
    ),
    (
        "meter",
        "unknown_holds_all_hops_until_reconciliation",
        "state.rs",
        [("if !matches!(outcome, Status::Unknown | Status::ProviderConflict) {", "if true {", 1)],
    ),
    (
        "approval",
        "revoked_origin_prevents_queued_and_new_reads_even_after_restart",
        "state.rs",
        [
            ("self.live(Revocation::Session(intent.session.clone()))?;", "", 1),
            ("self.live_chain(p, &p.session(&intent.session)?.origin)", "p.grant(&p.session(&intent.session)?.origin)", 1),
        ],
    ),
    (
        "provider",
        "provider_deduplicates_the_same_idempotency_key",
        "adapters/fixture.rs",
        [("let terms = call.meter()?;", 'let terms = call.meter()?; let key = &format!("{key}-{}", self.confirmed_count()?);', 1)],
    ),
    (
        "provider",
        "exactly_one_confirmed_draft_after_response_loss",
        "adapters/fixture.rs",
        [("let terms = call.meter()?;", 'let terms = call.meter()?; let key = &format!("{key}-{}", self.confirmed_count()?);', 1)],
    ),
]


def run(work, suite, name, broken):
    result = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "--test", suite, name, "--", "--exact"],
        cwd=work, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    expected = "FAILED" if broken else "ok"
    if (result.returncode != 0) != broken or f"test {name} ... {expected}" not in result.stdout:
        raise SystemExit(f"Expected {expected} from {name}\n{result.stdout}")
    print(f"{name} {'detected mutation' if broken else 'control passed'}", flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="broker-controls-") as directory:
        work = Path(directory)
        for source in ("src", "tests"):
            shutil.copytree(ROOT / source, work / source)
        shutil.copyfile(ROOT / "Cargo.lock", work / "Cargo.lock")
        manifest = (ROOT / "Cargo.toml").read_text().replace("../../crates/", f"{ROOT.parents[1]}/crates/")
        manifest = manifest.replace('"../sessions"', f'"{ROOT.parent}/sessions"')
        (work / "Cargo.toml").write_text(manifest)
        for suite, name, filename, changes in CASES:
            source = work / "src" / filename
            original = source.read_text()
            run(work, suite, name, False)
            changed = original
            for old, new, occurrences in changes:
                if changed.count(old) != occurrences:
                    raise SystemExit(f"Mutation no longer matches {filename}")
                changed = changed.replace(old, new)
            source.write_text(changed)
            run(work, suite, name, True)
            source.write_text(original)


if __name__ == "__main__":
    main()
