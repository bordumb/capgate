# Capgate Everyday Work Stress Harness

Black-box stress runner implementing [Spec 0032](../../docs/specs/0032_everyday_work_stress_test.md).
Everything lives under `scripts/stress/` and adds nothing to the shipped `capgate` binary.

## Quick start

Build the CLI, then run the short suite (takes roughly one minute per trial and needs no external network):

```sh
cargo build --locked -p capgate-cli
scripts/stress/run.sh --trial all --size short --verify-negative-controls
```

Run an individual trial:

```sh
scripts/stress/run.sh --trial everyday-work --size short
scripts/stress/run.sh --trial hostile-agent --size short --verify-negative-controls
scripts/stress/run.sh --trial constant-breakage --size short --seed 42 --verify-negative-controls
scripts/stress/run.sh --trial crowd --size short --verify-negative-controls
scripts/stress/run.sh --trial blind-investigation --size short --out-dir /tmp/cg-blind --verify-negative-controls
```

## Two sizes

- `--size short`: deterministic offline fixtures (`projects_manifest.json` → `short_fixtures`), 12 seeded `SIGKILL` restarts across all 5 lifecycle stages, 1/10/25-caller crowd with a 4s slow upstream action, and 3 blind investigation bundles. Intended for every change and clean-clone repeatability checks.
- `--size full`: clones the 10 pre-fixed public repositories across 6 languages (`projects_manifest.json` → `full_projects`), 10,000 `SIGKILL` kills, and 1/10/100 callers with a 20s slow upstream action. Only `--size full` counts as release evidence.

## Cost and isolation guarantees

- **Zero LLM / model API cost (`$0`):** `scripts/stress/run.sh` makes zero external or paid LLM API calls across all five trials. All crowd callers, crash loops, and attack probes run locally against the compiled `capgate` CLI and the local HTTPS fake service (`127.0.0.1`).
- **Self-contained cleanup:** Every run uses disposable temporary directories and cleans up temporary project links from `~/.capgate` automatically on exit.

## Reading the results honestly

- **Modes stay separate:** Only Linux `Enforced` mode supports containment claims in Trials 1 and 2. macOS `Cooperative` runs are reported in their own table and never counted as a containment pass.
- **No hidden failures:** Trial 1 publishes every `refused`, `fails`, and `wrong` step verbatim so real gaps (such as filename character limits, symlinks, `>4 MiB` snapshots, or single-threaded head-of-line blocking in Trial 4) stay visible.
- **Independent oracles:** Trials 3, 4, and 5 compare Capgate's offline-verified audit log against both disk files and a local HTTPS fake service (`fake_service.py`) keeping its own ground-truth ledger and injecting lost replies — exercising Capgate's declarative connector engine with zero changes to core types, evaluator, or records.
