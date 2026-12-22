# Contributing to Capgate

Capgate accepts intentional contributions under the [Apache License 2.0](LICENSE).
Contributors retain their copyrights. Confirm that you have permission
to submit the work. Use a [Conventional Commit](https://www.conventionalcommits.org/)
subject and preserve existing attribution.

## Document provenance

- Identify copied, adapted or generated material in the PR. Include the
  upstream URL, revision, applicable terms, modifications and location of
  required notices. Review generated output and confirm you may contribute it.
- Keep original copyright, license and attribution notices. If permission is
  unclear, resolve it before submitting. Do not post contracts, private code,
  customer evidence, credentials or signing material.
- Keep the public project independently buildable and verifiable. Private
  enterprise services must remain optional. Use synthetic examples and test keys.
- Read [the engineering rules](AGENTS.md) before changing a protocol or proof.
  Describe tests run, platforms covered and outstanding limitations in the PR.

## Add a test

Put a test in the folder for how it runs, in a file named after the behavior it checks. Leave out
spec numbers and milestones.

| The test | Goes in |
|---|---|
| checks private code | the same source file, or a `*_tests.rs` file beside it |
| runs the `capgate` command, or uses one crate's public functions | `tests/integration/` |
| opens a gateway inside the test process | `tests/library/` in `capgate-cli` |
| runs a real protected session on Linux | `tests/e2e/` |
| compares two implementations | `tests/differential/` |
| breaks the code on purpose to see that a test notices | a script in `scripts/verification/` |

Add the file to the `main.rs` in that folder. Do not add new folders or files directly under
`tests/`, because Cargo links each one as another program. Keep shared helpers in the nearest
`mod.rs`, `fixtures.rs` or `tests/support/`. In `tests/library/`, start programs with
`process::run` and open state under `process::opening`, which explains why.

## Review dependency changes

Use Python 3.11 or newer and Git. The license check reads the root manifest,
lockfile and license, then checks published dependency manifests against
the locked archive hashes. It uses the local registry cache first and fetches
missing archives from crates.io. Add `--offline` to require a populated cache.

```sh
python3 scripts/compliance/check_licenses.py
python3 scripts/compliance/test_compliance.py
```

After reviewing a dependency change, run
`python3 scripts/compliance/check_licenses.py --write` and include the
[updated inventory](compliance/cargo-licenses.csv) with the lockfile. Review
the diff for source, version, checksum, license choice and attribution changes.
Unrecognized expressions, custom license files and changes to the local
package set need explicit maintainer review. Document the reasoning for
policy changes in the PR. Follow the [release checklist](compliance/README.md)
before distributing artifacts.
