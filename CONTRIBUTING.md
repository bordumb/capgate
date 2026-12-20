# Contributing to Capgate

Capgate accepts intentional contributions under the [Apache License 2.0](LICENSE).
Contributors retain their copyrights. The project uses the [Developer Certificate
of Origin 1.1](https://developercertificate.org/) (DCO) to record each author's
right to contribute. Sign-off does not assign copyright or authenticate identity.

## Sign your commits

Read the DCO before signing. Confirm you have permission to submit the work,
including any required employer approval. Your name, email address and
certification become part of the public Git record. Choose a publishable address
for both author and sign-off before committing.

Use a [Conventional Commit](https://www.conventionalcommits.org/) subject and
Git's sign-off option for each non-merge commit, including documentation changes.

```sh
git commit --signoff -m "docs: clarify the release checklist"
```

Git adds a trailer like this at the end of the commit message.

```text
Signed-off-by: Example Author <author@example.org>
```

The name and email must exactly match the commit author. A cryptographic
signature alone does not supply this trailer. Never sign on someone else's
behalf. Preserve existing attribution and ask the original author to correct
their own unsigned commits.

Check the incoming range from a full clone, substituting your actual target
branch for `origin/main`.

```sh
python3 scripts/compliance/check_dco.py --base origin/main --head HEAD
```

For your own latest commit, after confirming you can make the certification,
use `git commit --amend --no-edit --signoff`. For earlier commits, use an
interactive rebase on your topic branch, mark your affected commits for
editing and amend each one. Recheck the range before updating the PR.
Coordinate with collaborators before rewriting any published branch.

The automated DCO job is temporarily paused. Keep signing your own commits
and use the local check above. When enabled, the job checks incoming
non-merge commits on pull requests and merge groups. Branch pushes check
the reachable history since adoption. Commits reachable
from `cb8ae7b7d15c15dce9f6f1bc83f5bf3c305a6e4a` predate this policy.
Retain the original signed commits when merging. A new squash commit needs
its own author sign-off.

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
