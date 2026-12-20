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
