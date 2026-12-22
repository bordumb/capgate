# Repository scripts

Run these commands from the repository root. Use Python 3.11 or newer
and Node.js 22 or newer. Keep scripts in the directory for their purpose
and use lowercase snake_case filenames, including tests and helpers.

## CLI and demos

Build the CLI and exercise a temporary gateway with synthetic data.

```sh
cargo build --locked -p capgate-cli
python3 scripts/cli/demo.py
python3 scripts/cli/offline_demo.py
```

For an interactive session, follow the [Codex](../integrations/codex/README.md)
or [Claude Code](../integrations/claude-code/README.md) instructions.
The acceptance command uses both installed clients without model calls.

```sh
python3 scripts/cli/try_client.py codex
python3 scripts/cli/try_client.py claude
python3 scripts/cli/client_acceptance.py codex claude
python3 scripts/cli/test_client_model.py
python3 scripts/cli/test_client_session.py
```

The [offline guide](../docs/offline-review.md) covers independent collection
with `scripts/cli/retain_custody.py` and repeatable policy comparisons.
Run `python3 scripts/verification/offline_mutations.py` after fetching locked
dependencies to check that the suite rejects false completion and prefix matching.

Keep the session and grant helpers beside the commands that import them.

## Compliance

```sh
python3 scripts/compliance/test_compliance.py
python3 scripts/compliance/check_licenses.py
```

See [contributing](../CONTRIBUTING.md) before updating the license inventory.
The optional sign-off check lives in [check_dco.py](compliance/check_dco.py).

## Verification

Check protocol fixtures and interoperability with OpenSSL 3.5 or newer.

```sh
node scripts/verification/check_vectors.mjs
node scripts/verification/verify_openssl_interop.mjs --require-openssl35
```

For Rattle development, run `python3 scripts/verification/check_toolchain.py`
with the pinned sibling checkouts described in the [evaluator guide](../core/evaluator/README.md).

Run [test_linux_isolation.sh](verification/test_linux_isolation.sh) only as
root inside a disposable Linux environment. The [CI workflow](../.github/workflows/ci.yml)
shows how to mount the packaged binary and run it in an isolated container.

## Stress trials

Run the black-box everyday work stress suite ([Spec 0032](../docs/specs/0032_everyday_work_stress_test.md))
against the real compiled CLI (`$0` external model cost; uses local callers and a local HTTPS fake service):

```sh
cargo build --locked -p capgate-cli
scripts/stress/run.sh --trial all --size short --verify-negative-controls
```

See [stress/README.md](stress/README.md) for `--size full` and per-trial options.

## Release previews

Build and check a local preview under `target/preview/`. The native build
includes a smoke test. Cross-built artifacts need a separate target run.

```sh
cargo fetch --locked
python3 scripts/release/package_preview.py
```

See [release readiness](../docs/specs/0004_release_readiness.md) for the
remaining evidence required before distribution.
