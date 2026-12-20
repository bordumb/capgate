# Capgate release and IP review

## Automated checks

The DCO job is temporarily paused. Set the repository Actions variable
`CAPGATE_ENFORCE_DCO` to `true` to resume it after reviewing outstanding sign-offs.
Use the [local sign-off check](../CONTRIBUTING.md#sign-your-commits)
before submitting changes. The [contribution workflow](../.github/workflows/compliance.yml)
continues to verify the [inventory](cargo-licenses.csv) against the root
`Cargo.lock`. Every registry entry includes the published license expression,
the selected license terms and the archive SHA-256. This includes development
and target-specific dependencies. An inventory entry does not establish that
the dependency ships in a particular binary.

The [license checker](../scripts/compliance/check_licenses.py) accepts only reviewed
expressions. For example, `r-efi` offers MIT as an alternative, while
`unicode-ident` requires the Unicode terms alongside the chosen MIT license.
An expression with a new combination of terms requires review in full.

The check covers the root Apache-2.0 declaration and license text and the
declared licenses of locked registry dependencies. It does not inspect local
package code, nested third-party source, non-Cargo dependencies, binary contents
or contractual ownership. A passing check is only one input to release review.

## Maintainer checklist

Use repository rules to require **DCO sign-off** and **Dependency licenses**
on protected branches. Require independent review of changes to workflows,
license policy, the historical DCO boundary and inventories. Keep signed
contribution records when merging. Repository administrators configure these
settings separately from the workflow.

Before publishing a release, retain the following evidence with the release.

- [ ] Record the tag, full commit ID, release date, target, build inputs,
  artifact hashes and distribution channel. Archive the corresponding inventory.
- [ ] Build a bill of materials for each actual distribution. Reconcile it
  with the inventory and separately review bundled SQLite, native libraries,
  toolchain output, copied files, JavaScript dependencies and container layers.
  Check upstream notices on the exact pinned versions.
- [ ] Review the complete terms for each distributed component. Include
  applicable license texts, copyright notices, attribution and modification
  notices in the delivered archive. Preserve applicable upstream NOTICE entries.
  Inspect the finished archive. The CSV alone does not satisfy these duties.
- [ ] Verify that published artifacts exclude customer evidence, credentials,
  private service code, confidential documents and internal build logs. Check
  that the public build and offline verifier work without private access.
- [ ] Record the reviewer, decisions and remaining exceptions. Resolve unknown
  rights or missing permissions before distributing the affected material.

## Rights and brand records

Maintain a restricted ownership register outside this repository. For each
asset, record its creator, source, dates, rights holder, applicable agreement,
excluded materials, permissions and evidence location. Include historical work,
designs, domains, package namespaces and release accounts. Review employment,
contractor and customer agreements with counsel. DCO trailers alone cannot
establish the chain of title. Keep access reviews, transfer documents and
account recovery procedures private.

Use the Capgate name for accurate attribution and descriptions of compatibility.
Give independent forks and modified distributions distinct branding and identify
their publisher. Avoid implying endorsement, official release status or proof
coverage that has not been established. See [Apache-2.0 sections 4 and 6](https://www.apache.org/licenses/LICENSE-2.0)
for redistribution and trademark terms. These guidelines do not change the
license or claim a registered trademark.
