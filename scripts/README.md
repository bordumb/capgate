# Repository scripts

Run these commands from the repository root. Use Python 3.11 or newer
and Node.js 22 or newer. Keep scripts in the directory for their purpose
and use lowercase snake_case filenames, including tests and helpers.

## CLI and demos

Build the CLI and exercise a temporary gateway with synthetic data.

```sh
cargo build --locked -p capgate-cli
python3 scripts/cli/demo.py
```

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
