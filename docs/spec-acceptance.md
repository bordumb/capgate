# Local acceptance at `88d2f21`

A developer can delegate a read, see an unrelated file denied, revoke
access and verify the recorded decisions. A reviewer can then reconstruct
an incident and test a narrower grant against held-out activity. Start with
the [gateway demo](../README.md#try-it-locally) and the
[offline drill](offline-review.md). The Linux experiments use separate
stores and binaries. They are excluded from the v0.1 package.

## What ran

| Environment | Observed result | Evidence and reproduction |
|---|---|---|
| macOS ARM64, Rust workspace | 218 tests passed in each of debug and release. A separate release run passed all 17 offline tests, including the normally ignored thousand-denial case. | [Workspace checks](../CONTRIBUTING.md), [offline tests](offline-review.md) |
| macOS, installed clients with deterministic loopback responses | Native tools read the control and could not read the protected files directly. Gateway reads exercised allow, deny and revocation. Each client produced a verified 14-record log through its final anchor. | [Client harness](../scripts/cli/client_acceptance.py), [release criteria](specs/0004_release_readiness.md) |
| macOS, pilot workspaces | 34 session tests and 68 broker tests passed. Both workspaces also passed strict Clippy on the host and for x86-64 Linux. | [Sessions](../integrations/sessions/README.md), [broker](../integrations/broker/README.md) |
| Offline Alpine Linux ARM64 guest, release builds | 219 workspace, 37 session and 68 broker tests passed. The session count excludes the manual directory benchmark. | [Guest setup](../integrations/sessions/README.md#reproduce), [pilot checks](../.github/workflows/ci.yml) |
| Linux shell, FUSE and controlled provider | A sibling retained access after revocation. The filesystem log verified through its last checkpoint with 748 records, including one deliberate execution failure, zero pending and zero unknown outcomes. | [Combined trial](linux-broker-trial.md) |
| Linux private edits | A held writer was blocked after freeze. A failed test remained visible. The operator signed a choice, applied it, retried it and discarded a stale alternative. | [Editor fixture](../scripts/sessions/test_linux_review.sh), [signature and recovery tests](../integrations/sessions/tests/review.rs) |

The gateway, session and broker counts describe separate suites. Host and
guest runs overlap. The Linux shell used static programs. The installed
clients ran against the macOS gateway, outside the Linux mount experiment.

The [macOS package preview](../scripts/release/package_preview.py) recorded
a clean source tree at this revision. Both packaged binaries ran the demo
through the packed Node adapter. The six crate archives, adapter and native
archive passed the checksum check. The [interop check](../scripts/verification/verify_openssl_interop.mjs)
verified all six bidirectional fixtures with OpenSSL 3.6.3.

## What remains

- **0002** — Both AnTT kernels checked the standalone model and exchange
  adapter. The [proof record](0002_acceptance.md) separates these checks
  and the Rust projection from the outstanding Rattle executable theorem,
  native parity, release audit and later migration stages.
- **0004** — Local checks cannot establish hosted results for the selected
  revision, maintainer approval or permission to publish.
- **0005 and 0007** — Qualify an installed supervisor with both clients,
  real editors, multi-user isolation, interruption recovery and representative
  workloads. Bind edit review to live grant and reviewer revocation. A
  detached signature authenticates a choice. Proving publication still
  requires trusted host state. Recreate older unsigned pilot stores.
- **0006, 0009 and 0016** — Integrate the supplemental grant with the mounted
  session and held descriptors. Qualify independent reviewers, service
  isolation, live provider reconciliation, publication mapping and the
  metered protocol. The broker uses synthetic identities and controlled
  adapters. All 13 entries in the [pilot dependency inventory](../compliance/pilot-dependencies.csv)
  map to reviewed MIT terms; full archive BOM and notice inspection still
  apply before any standalone binary distribution.
- **0008 and 0010** — Run the timed tasks with unfamiliar policy owners and
  incident responders, including cross-version evidence. Automated replay
  cannot measure whether people recognize missing evidence or overbroad access.

The [spec headers](../README.md#specifications) track each scope and link
its individual evidence. Rerun the relevant checks after changes.
