# Evaluator build boundary

Only target declarations exist. Stage 1 must add `src/main.rt`, pure modules, specs and proofs. A successful Rust build supplies no Rattle verdict.

The development override resolves the nested Bazel module at `../rattle/rattle` from the capgate repository root. [toolchain.lock.json](../../toolchain.lock.json) pins the reviewed fork and auditor. AnTT and x86-model are trees in the same Rattle commit. This baseline has **not** passed release qualification. The current auditor lacks Stage 1 evidence specified in [0002](../../docs/specs/0002_rattle_migration.md).

For a release, use fresh isolated siblings at the locked commits, no inherited build outputs or extra overrides. Bootstrap the compiler from those sources, record its hash and all tool versions, and keep the sources immutable during the run. Run from the capgate root on Linux x86-64 once Stage 1 sources exist.

```sh
set -eu
python3 scripts/verification/check_toolchain.py
bazel build --define checked=off //core/evaluator:capgate_core //core/evaluator:capgate_core.unopt
python3 scripts/verification/check_toolchain.py
```

The check covers Git revisions, tracked trees, visible uncommitted changes and declared Bazel versions. It cannot authenticate ignored bootstrap binaries, Bazel configuration or caches. Require the independent proof, artifact and provenance checks in 0002 before release. A stale executable or `.verdict` after a failed build is never evidence. The comparison target selects the baseline generator. The O3 target forbids optimization fallback. Both target names share the namespace before the first dot. The generated `.dev` target only rechecks edits.
