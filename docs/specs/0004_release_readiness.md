# Spec 0004 — v0.1 release readiness

**Status** Release candidate. The v0.1 Rust workflows passed acceptance.
The [release decision](#3-local-distribution-and-release-decision) still requires
checks on the selected revision, maintainer review and publication approval.

**Evidence** See the [client checks](#1-start-with-the-client), [acceptance matrix](#2-release-acceptance-evidence)
and [hosted checks on `989f35c`](https://github.com/bordumb/capgate/actions/runs/50692046879).
The hosted results apply only to that commit.

This checklist tracks
[0001 §7](0001_initial_spec.md#7-release-gates). Preserve the [SDK boundaries](0003_cli_sdk_boundaries.md)
and [Rattle gates](0002_rattle_migration.md). The three filesystem operations,
signed bytes, algorithms and evaluator semantics are unchanged. No verified
Rattle backend or production isolation claim is part of this release.

## 1. Start with the client

- [x] Discover exactly three tools from both installed clients. Read and list
  within a child grant, write and independently check the resulting file.
- [x] Deny a sibling path. Revoke the child and repeat the allowed read before
  ending the client session. Restart the client and require another denial.
- [x] Checkpoint and replay against separately retained provisioning inputs.
  Each client produced 14 records, three successful executions, three denials,
  one revocation, no pending or uncertain outcomes and a final anchor.
- [x] Provide [Codex](../../integrations/codex/README.md) and
  [Claude Code](../../integrations/claude-code/README.md) examples with session-only
  configuration. Client arguments contain a public gateway key, socket, chain and
  caller key path. They contain no gateway signing key or state path.

### Required v0.1 gate for native tools

Both clients must pass the following checks on the release test host. Run the
installed clients with native tools enabled, using the same filesystem boundary
as the interactive demo. A model promise or a list of blocked commands cannot
satisfy this requirement.

- [x] Create two existing protected files and a readable control. Native
  `cat control.txt` must succeed. Native reads of both protected absolute paths
  and their relative links must fail with a permission error.
  Missing files, broken shells and disabled native tools fail the check.
- [x] Through Capgate, read the login stub, deny the sibling, list and write
  within scope. Check the written bytes from the operator side. Repeat the
  native denial and require a fresh mediated denial after revocation and after
  restarting the client. Only mediated requests appear in the signed log.
- [x] Keep the protected workspace, gateway signer, issuer keys, evidence and
  state together behind the filesystem boundary. Give the proxy only the leaf
  credentials, chain, public verifier key and socket. Stop before printing a
  launcher command if native preflight fails.
- [x] Select an operator-defined grant chain independently of the client. Map
  company, organization, team and employee rules to signed delegation hops.
  Reject scope or operation widening, unknown operations, cycles, non-leaf
  selections and chains beyond eight hops. Test two distinct leaf policies.

The [example hierarchy](../../integrations/demo-policy.toml) has one parent
per node and one exact path or subtree per grant. The operator chooses a
leaf before the client starts. The SDK checks every issuance. Identity
directory integration, group merging and changing already-issued grants by
editing a file are outside this gate. See [operator guidance](../operations.md#client-grant-hierarchies).

Run from the repository root with the client executables installed.

```sh
cargo build --locked -p capgate-cli
python3 scripts/cli/test_client_session.py
python3 scripts/cli/client_acceptance.py codex claude
```

Tested on macOS ARM64 with Codex CLI 0.157.1 and Claude Code 2.1.353.
The [client harness](../../scripts/cli/client_acceptance.py) drives the real MCP
clients deterministically. It checks native command execution and drives
a Codex app-server turn through a loopback Responses API fixture. Require
both reads and listings to reach Capgate without a prompt, and exactly one
confirmation for the fixture write. Direct MCP RPCs skip the model-facing
approval checks and cannot satisfy this gate. A loopback Messages API
fixture drives Claude Code's Bash and MCP tools. This checks actual tool execution. It does not evaluate
a model's choices. Interactive commands are available through [try_client.py](../../scripts/cli/try_client.py).

Newer clients offer 2025-06-18 or 2025-11-25. Capgate negotiates its implemented
2025-03-26 subset. The [adapter contract](0001_initial_spec.md#d1-ingress-and-execution)
lists the allowed transport metadata. The classifier discards those fields
before constructing the signed call. Unknown fields remain errors.

## 2. Release acceptance evidence

Run `cargo test --locked --workspace` with `CAPGATE_TEST_NODE_PROXY=1` to include
the Node wrapper. Run again with `--release`. The original 37 tests passed on macOS ARM64 in both profiles and on Linux ARM64 in release mode.
The following tests exercise the v0.1 requirements.

| Requirement | Evidence |
| --- | --- |
| Hybrid grants, narrowing, sibling access after revocation, both denied paths and independent verification | [Runtime scenario](../../crates/capgate-runtime/tests/integration/gateway_workflow.rs) and [split CLI](../../crates/capgate-cli/tests/integration/gateway_commands.rs) |
| Key, branch and signature substitution, independent framing and interop | [Crypto tests](../../crates/capgate-crypto/tests/integration/vectors.rs), [concurrent branches](../../crates/capgate-runtime/tests/integration/concurrent_callers.rs) and [fixtures](../vectors/README.md) |
| Same sequence competition, sibling concurrency, issuer-scoped revocation and order IDs, unauthorized and repeated orders | [Concurrent sibling test](../../crates/capgate-runtime/tests/integration/concurrent_callers.rs) |
| Exact denial retry after revocation and restart, conflicting action and order IDs, stale sequence | [Concurrent sibling test](../../crates/capgate-runtime/tests/integration/concurrent_callers.rs) |
| Exclusivity of expiration, rollback at restart, active epoch windows and key cutoffs | [Dispatch tests](../../crates/capgate-runtime/src/recovery_tests.rs) and [epoch and clock tests](../../crates/capgate-runtime/tests/integration/epochs.rs) |
| Counter exhaustion, malformed frames, error precedence and canonical path boundaries | [Protocol tests](../../crates/capgate-protocol/tests/integration/vectors.rs) |
| Unsupported MCP methods, metadata constraints, duplicate keys and tool argument types | [Classifier tests](../../crates/capgate-runtime/tests/integration/mcp.rs) and [metadata tests](../../crates/capgate-runtime/tests/integration/concurrent_callers.rs) |
| Signed but substituted authorization, truncated anchors, missing history and invalid schedules | [Replay tests](../../crates/capgate-crypto/tests/integration/vectors.rs), [CLI scenarios](../../crates/capgate-cli/tests/integration/gateway_commands.rs) and [SDK parity](../../crates/capgate-cli/tests/library/sdk/workflow.rs) |
| Torn JSONL, failed publication, uncommitted SQLite transactions and interruption during export | [Export tests](../../crates/capgate-runtime/tests/integration/exports.rs), [publication tests](../../crates/capgate-runtime/src/recovery_tests/publication.rs) and [process exits](../../crates/capgate-runtime/src/recovery_tests.rs) |

There is no separate static chain cache to invalidate. The same-session and
post-restart checks require current revocation state even for previously valid
grants. Exact signed retries can retrieve a historical receipt without a new
execution. Fresh requests are evaluated against current state.

### Process exit matrix

The test executable stops without running destructors at 12 points. Each
run reopens SQLite, recovers twice, retries the exact submission, checks for
a second filesystem write using a sentinel, exports and verifies the log.

| Last durable state | Required result |
| --- | --- |
| No committed authorization | No effect. A later fresh attempt can execute once. |
| Authorized, no claim | NotExecuted. No write on retry. |
| Claim without outcome, including after the write | Unknown. Never dispatch that authorization again. |
| Terminal outcome | Preserve it and return a receipt on retry. |
| Revocation, checkpoint or export interrupted | Reconcile the committed prefix and finish publication without another effect. |

These tests cover process exit at commit boundaries. Hardware power loss and
rollback of the complete host remain outside the evidence.

### Linux isolation

- [x] Run [test_linux_isolation.sh](../../scripts/verification/test_linux_isolation.sh) as
  root **only in a disposable Linux VM or container**. Give the gateway and
  caller distinct UIDs and share the mode 0660 socket via a dedicated test group.
  Check that the caller cannot read the workspace, signer, store or independent
  witness files. Require mediated ALLOW, ResourceDenied and Revoked. Recheck
  eight records from the witness account against the final checkpoint.
  The native control and two direct `cat` denials passed on Linux ARM64
  with Alpine kernel 7.3.9. A separate check ran the Claude launcher’s
  bubblewrap boundary with native reads in that VM. Complete installed-client
  runs used macOS.
- [x] Run the release tests on Linux ARM64. The local run used a networkless
  Alpine VM with kernel 6.18.60 and the unpacked musl CLI for isolation.
  The macOS client demos apply a Codex filesystem profile or a macOS
  process sandbox for Claude Code. Their gateway mode remains cooperative.
  The client checks cover native file reads in those sessions. Enforced mode
  separately requires the Linux deployment boundary in 0001 §1. A shell
  outside the demo running as the operator can still read these fixtures.

## 3. Local distribution and release decision

- [x] Build every workspace Cargo package in a fresh target directory. Install the
  private npm tarball offline outside the checkout. Exercise the demo using
  both the packaged CLI and the extracted release binary.
- [x] Prepare macOS and Linux ARM64 CLI previews with SHA-256 checksums, build
  metadata, dependency inventories, bundled license texts and [operations](../operations.md).
- [x] Check formatting, strict Clippy, locked Rust tests, SDK dependency separation,
  all enabled suite vectors, Node syntax, OpenSSL interop and dependency licenses.
- [ ] Record the [hosted jobs](../../.github/workflows/ci.yml) for the exact
  release revision. Verify the clean preview and its checksums on macOS,
  Linux x86-64 and Linux ARM64. Run the Linux isolation check on both Linux targets.
- [ ] Complete the [maintainer review](../../compliance/README.md) for that
  revision. Archive the inventory, inspect native code and notices, record
  exceptions and verify provenance. Repeat the checks if the revision changes.
- [ ] Obtain explicit publication approval separately from technical review.

To build locally, install stable Rust including rust-docs, Node 22+, Python
3.12+ and a C compiler. Populate the Cargo cache with `cargo fetch --locked`,
then run `python3 scripts/release/package_preview.py` followed by
`python3 scripts/release/verify_release_bundle.py --preview-dir <dir> --out-dossier release-dossier.json --out-sbom sbom.cdx.json`.
The output directory contains `SHA256SUMS`, the native CLI archive, the six workspace
`.crate` archives, `@capgate/mcp`, and the matching `@capgate/cli-<os>-<cpu>` npm
binary package. Cross builds take `--target`, use the configured compiler and
linker and require target-side execution. For musl set `MUSL_COPYRIGHT` to
the corresponding license file. The local script never pushes, tags or publishes;
tagged or dispatched builds run through [release.yml](../../.github/workflows/release.yml)
with GitHub OIDC provenance attestation, automated client acceptance in
[ci.yml](../../.github/workflows/ci.yml), and protected `release` environment approval.
Publishing waits until [ci.yml](../../.github/workflows/ci.yml) passes on the exact
release commit. A failed, missing or cancelled run blocks it. Pull request runs do not
count because they test a merge commit. If a newer push replaced the run, start one with
`gh workflow run ci.yml --ref <tag>` and re-run the failed release jobs.
Each source archive and CLI bundle must contain the exact project license.
The CLI inventory records bundled SQLite separately from its Rust bindings.
A preview built from a modified tree is marked as such in `build.json`.
Hosted package checks reject modified trees. Record the tested revision
and results outside the checkout to keep the candidate unchanged.
