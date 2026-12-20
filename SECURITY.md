# Security policy

Capgate is a development preview. There is no supported production release or verified Rattle backend yet. The [threat boundary](docs/specs/0001_initial_spec.md#1-threat-boundary) explains what the gateway assumes about the host, filesystem and clock.

## Report a concern

Use **Security → Report a vulnerability** on GitHub when the repository offers private reporting. If the option is unavailable, request a private contact from a maintainer without posting details of the issue.

Include the commit, operating system, enforcement mode, expected behavior and observed result. Use a disposable workspace and synthetic test data. Remove private keys, grants, signed submissions, customer files, state databases, audit logs and sensitive paths before sharing diagnostics.

## Running a demo

Run the [local demo](scripts/cli/demo.py) with disposable data. A cooperative demonstration gives callers no isolation from other programs running under the same account. Treat the example seeds in the public fixtures as known to everyone.
