# EE Spec 0001 — Enterprise Edition boundary, licensing isolation and fleet state

**Status** Complete.

**Evidence** Repository, manifest, license and release-archive isolation are enforced mechanically by [NOTICE](../../../NOTICE), [ee/LICENSE](../../LICENSE), [check_ee_compliance.py](../../compliance/check_ee_compliance.py), [test_ee_compliance.py](../../compliance/test_ee_compliance.py), [verify_release_bundle.py](../../../scripts/release/verify_release_bundle.py) and [test_release_automation.py](../../../scripts/release/test_release_automation.py). Active-active multi-replica PostgreSQL fleet state (`SELECT ... FOR UPDATE` per-deployment head serialization, monotonic `clock_hwm`, replica-scoped attempt recovery, non-multiplicative ancestor quota pools and canonical open log export) is implemented in [capgate-ee-postgres](../../crates/capgate-ee-postgres/src/lib.rs); zeroizing secretless credential custody, destination-pinned HTTP service brokering, row-metered SQL warehouse execution and PostgreSQL-backed `ThresholdV1` escalation routing are implemented in [capgate-ee-broker](../../crates/capgate-ee-broker/src/lib.rs) and [capgate-ee-cli](../../crates/capgate-ee-cli/src/main.rs). Multi-replica contention, lock-omission negative control, two-connector composition and pure Apache-2.0 offline verification (`capgate verify-receipt` and `capgate audit explain`) are verified in [fleet_acceptance.rs](../../crates/capgate-ee-cli/tests/fleet_acceptance.rs). Multi-user session supervision and reviewed outbound workspace publication are specified and verified in [EE Spec 0002](0002_enterprise_sessions_and_change_governance.md).

This specification defines the legal, build, runtime and evidence boundary
between the Apache-2.0 Capgate core and the proprietary Enterprise Edition tree
under `ee/`, following [Spec 0000](../../../docs/specs/0000_design_philosophy.md),
[v1 protocol and evidence](../../../docs/specs/0001_initial_spec.md) and
[vendor-independent incident reconstruction](../../../docs/specs/0010_incident_reconstruction.md).

## 1. Scale across a fleet without locking out the auditor

> A developer on a laptop should be able to run `capgate` with zero external
> services, zero license keys and the full single-host security guarantee.
> When an organization runs forty ephemeral worker VMs across two availability
> zones under one shared team budget, maps corporate identity roles, brokers
> secretless production credentials and routes multi-party approvals, two
> gateway replicas must never double-spend the budget or fork the log. Six
> months later, an outside investigator with no `ee/` binary, no license key
> and no database access must still be able to replay and verify the exported
> evidence from genesis using only the public Apache-2.0 build.

Three people touch the boundary:

1. **The single-host developer or evaluator** installs the Apache-2.0 `capgate`
   CLI or `capgate-sdk`, stores state in embedded SQLite (`WAL`,
   `synchronous=FULL`) and receives complete cryptographic delegation,
   attenuation, revocation, Rattle evaluation and offline verification.
2. **The enterprise platform and security team** deploys stateless `ee/`
   gateway replicas backed by high-availability PostgreSQL, binds OIDC/SAML
   principals to root and intermediate grants, holds signing keys in KMS/HSM,
   routes cross-branch and `k`-of-`n` approvals out of band, brokers secretless
   service calls and anchors checkpoints to a managed witness.
3. **The independent auditor or counterparty** deletes `ee/` (or builds from
   the pure Apache-2.0 release archive) and runs `capgate verify-receipt` and
   `capgate audit explain` offline against pinned trust history, effective
   intervals and external checkpoints.

## 2. Work backwards from how open-core and fleet splits fail

| Failure mode | Architectural and legal consequence |
|---|---|
| An auditor needs a proprietary binary or database connection to verify an enterprise audit log. | **Vendor-independent evidence invariant.** `ee/` components emit only canonical open wire and log records ([0001](../../../docs/specs/0001_initial_spec.md), [0017](../../../docs/specs/0017_leaf_streams_and_verifiable_event_cursors.md), [0018](../../../docs/specs/0018_threshold_quorum_keys.md)). Proprietary record domains, closed signature suites and `ee/`-only verifier hooks are forbidden. |
| A root `LICENSE` file in a monorepo is argued in court to grant an implied Apache-2.0 license over `ee/`. | **Explicit GitLab-style directory and manifest carve-out.** Everything outside `ee/` is Apache-2.0; everything inside `ee/` (code, specs, tests, schemas) is governed exclusively by `ee/LICENSE`. Every `ee/` Cargo manifest sets `publish = false` and `license-file` pointing to `ee/LICENSE`—never `license = "Apache-2.0"` or root workspace inheritance. |
| Deleting `ee/` breaks an Apache-2.0 build, test or documentation link, or a community tarball accidentally ships `ee/` files. | **Strict one-way dependency (`ee/**` → OSS, never OSS → `ee/**`).** Root `Cargo.toml`, `crates/*`, `core/evaluator`, `packages/*` and `docs/specs/*` never import, feature-gate or link into `ee/`. Release verification ([verify_release_bundle.py](../../../scripts/release/verify_release_bundle.py)) fails closed if any `ee/` path or symbol enters an Apache-2.0 archive. |
| An unreviewed or copyleft (`GPL`/`AGPL`/`LGPL`-only) crate enters `ee/Cargo.lock` and taints proprietary distribution. | **Dedicated `ee/` dependency compliance.** Lock `ee/Cargo.lock` independently of root `Cargo.lock` and verify every transitive registry archive against an approved `ee/compliance/` license inventory before build and release. |
| Two active gateway replicas race on the same deployment, emitting duplicate `log_index` records or over-allocating a `200`-unit ancestor pool. | **Per-deployment head serialization (`StateBackend`).** Multi-replica `ee/` deployments serialize `Tx1`, `Tx2` and `Tx3` per deployment through an explicit transactional head lock in PostgreSQL (`SELECT ... FOR UPDATE`), preserving contiguous hash-linked `log_index` order, monotonic clock high-water marks and non-multiplicative ancestor reservations. |
| Single-node security checks are weakened or paywalled to force upgrades. | **Never cripple safety ([Spec 0000 §3](../../../docs/specs/0000_design_philosophy.md#3-make-the-smallest-honest-promise)).** Apache-2.0 core enforces every cryptographic, evaluator, replay and fail-closed invariant. `ee/` sells multi-host coordination, enterprise custody/identity, approval routing and production service connectors—never soundness. |

## 3. Repository, licensing and compliance mechanics

Follow the GitLab single-repository directory boundary:

```text
/
├─ LICENSE                 # Unmodified Apache-2.0 covering everything outside ee/
├─ NOTICE                  # States that ee/ is excluded from Apache-2.0 and governed by ee/LICENSE
├─ Cargo.toml              # Pure Apache-2.0 workspace (crates/capgate-*)
├─ docs/specs/             # Pure Apache-2.0 protocol, proof and core runtime specs (no links into ee/)
└─ ee/
   ├─ LICENSE              # Proprietary Enterprise Edition license covering all of ee/
   ├─ Cargo.toml           # Isolated EE Cargo workspace (publish = false, excluded from root Cargo.toml)
   ├─ Cargo.lock           # Locked EE dependency graph audited separately
   ├─ compliance/          # Reviewed SHA-256 + license inventory for ee/Cargo.lock
   ├─ docs/specs/          # Enterprise Edition specifications (one-way links to ../../../docs/specs/)
   └─ crates/              # EE libraries, Postgres backend, brokers, approval router, CLI/daemon
```

Enforce five mechanical invariants in CI:

1. **Root compliance preservation.** Root [check_licenses.py](../../../scripts/compliance/check_licenses.py) continues to verify the exact SHA-256 of root [LICENSE](../../../LICENSE) and the closed `LOCAL` package set in root `Cargo.lock` without modification.
2. **`rm -rf ee/` build and link gate.** Removing `ee/` completely from a checkout must leave `cargo test --workspace --locked`, `check_spec_status.py`, `check_vectors.mjs`, OpenSSL interop and `package_preview.py` passing with zero changes.
3. **Manifest hygiene inside `ee/`.** An automated compliance script inspects every `ee/**/Cargo.toml` and fails closed if `publish` is not `false`, if `license` contains `"Apache-2.0"` or `"MIT"`, if `license-file` does not resolve to `ee/LICENSE`, or if any dependency in `ee/Cargo.lock` lacks an approved non-copyleft entry in `ee/compliance/cargo-licenses.csv`.
4. **Zero leakage into OSS artifacts.** Extend [verify_release_bundle.py](../../../scripts/release/verify_release_bundle.py) to reject any archive entry, dependency row or SBOM component originating from `ee/`.
5. **Dual spec validation.** Run spec header and evidence link verification across both `docs/specs/` and (when `ee/` is present) `ee/docs/specs/`, forbidding links from `docs/` into `ee/`.

## 4. Ownership matrix and extension seams

### 4.1 Feature ownership

| Capability | Apache-2.0 Core (`crates/*`, `core/`) | Enterprise Edition (`ee/`) |
|---|---|---|
| Wire codecs, PQ-hybrid / CNSA 2.0 / `ThresholdV1` crypto, Rattle/AnTT evaluator ([0001](../../../docs/specs/0001_initial_spec.md), [0002](../../../docs/specs/0002_rattle_migration.md), [0018](../../../docs/specs/0018_threshold_quorum_keys.md)) | Full implementation and proofs | Consumes OSS crates directly |
| Offline log replay, incident timeline, single-deployment policy simulation ([0008](../../../docs/specs/0008_policy_discovery_and_simulation.md), [0010](../../../docs/specs/0010_incident_reconstruction.md)) | Full implementation (`verify-receipt`, `audit`, `policy`) | Fleet-wide aggregation and multi-deployment dashboards |
| Durable gateway state and reservation accounting ([0012](../../../docs/specs/0012_runtime_boundaries.md), [0016](../../../docs/specs/0016_bounded_service_budgets.md), [0017](../../../docs/specs/0017_leaf_streams_and_verifiable_event_cursors.md)) | Embedded single-host SQLite (`WAL + synchronous=FULL`) + `StateBackend` trait | Multi-replica HA `PostgresStateBackend`, distributed ancestor quota locks and fleet revocation |
| Resource execution and metering ([0009](../../../docs/specs/0009_credential_and_network_mediation.md), [0016](../../../docs/specs/0016_bounded_service_budgets.md)) | Domain-blind `ResourceAdapter` trait, local filesystem executor and synthetic test fixtures. Planned in [0034](../../../docs/specs/0034_connector_files_and_sdk_trial.md): connector files, test command, SDK and single-host credentials | Shared secretless credential vault, KMS/HSM signers and maintained production connectors (HTTP/Git-forge, SQL warehouses, Kubernetes, cloud/treasury) |
| Dynamic requests and multi-party approvals ([0006](../../../docs/specs/0006_dynamic_access_requests.md), [0016](../../../docs/specs/0016_bounded_service_budgets.md), [0018](../../../docs/specs/0018_threshold_quorum_keys.md)) | Offline CLI `threshold-key` and `cosign` detached share signing and assembly | Networked request queues, resource-owner routing, SLA expiry and Slack/Teams/WebAuthn approval coordinator |
| Isolated workspaces and staged change review ([0005](../../../docs/specs/0005_transparent_filesystem.md), [0007](../../../docs/specs/0007_reviewable_workspace_changes.md)) | Single-developer local CoW manifest/diff/verify building blocks and honest fail-closed OS mode checks | Multi-user session supervisor, OIDC/SAML principal provisioning, managed checkpoint witness and live SIEM cursor ingestion |

### 4.2 Two narrow, domain-blind seams in `capgate-runtime`

Keep `ee/` free of core forks and keep `crates/*` free of `#[cfg(feature = "ee")]` conditionals by composing through two narrow traits in `capgate-runtime`:

1. **`ResourceAdapter` ([Spec 0016 §3.3](../../../docs/specs/0016_bounded_service_budgets.md#33-the-three-function-adapter-contract))** — Deterministically derives `(CanonicalName, u64)` cost from a validated `TypedCall`, executes with a deterministic `IdempotencyKey` returning `Succeeded`, `ConfirmedNoEffect` or `Uncertain` (enforcing any `expected_pre_state` CAS precondition atomically at the target), and reconciles `Unknown` outcomes by `IdempotencyKey` alone.
2. **`StateBackend` (transactional state seam behind [Spec 0012](../../../docs/specs/0012_runtime_boundaries.md))** — Encapsulates the three serialized commit phases (`Tx1` authorize + reserve, `Tx2` recheck + claim + bind idempotency, `Tx3` settle/release/lock outcome), revocation orders, checkpoints and startup reconciliation while keeping evaluator invocation and record signing in shared domain-blind logic.

### 4.3 Multi-replica `PostgresStateBackend` rules (`ee/`)

Replacing embedded SQLite in OSS is a non-goal; embedded SQLite remains the default zero-daemon backend for single-host deployments. In `ee/`, `PostgresStateBackend` enables active-active stateless gateway replicas over a shared PostgreSQL cluster under five rules:

1. **Single-deployment head serialization.** Every mutating transaction (`Tx1`, `Tx2`, `Tx3`, `Revoke`, `Checkpoint`) acquires a row-level write lock on `deployment_heads (deployment_bytes PRIMARY KEY)` via `SELECT log_index, head_record_hash, clock_hwm, active_epoch FROM deployment_heads WHERE deployment_bytes = $1 FOR UPDATE` before reading stream counters, tombstones or ancestor reservations, signing the canonical `Record` inside that critical section before commit.
2. **Database is untrusted for offline truth.** PostgreSQL linearizes concurrency and stores durable state, but every committed row in `log` carries a canonical gateway (or HSM) `ReceiptSigner` signature chaining `previous_record_hash`. On replica startup or export, records and mutable projection tables (`streams`, `tombstones`, `meter_pools`, `meter_reservations`, `historical_trust`, `clock_hwm`) verify inside a single `REPEATABLE READ` read-only snapshot against `capgate_crypto::verify_log_from_genesis`.
3. **Cross-replica clock monotonicity.** Sample wall time on the handling replica, reject readings more than `policy.skew` away from trusted NTP/DB reference bounds or behind the locked `deployment_heads.clock_hwm`, and advance `clock_hwm` monotonically on every committed record.
4. **Commit uncertainty locks reservations.** If a PostgreSQL commit or replica-to-adapter connection drops with an indeterminate SQLSTATE (such as `08006` connection failure after `COMMIT` transmission or crash between `Tx2` and `Tx3`), never resubmit or release metered units automatically. Reconcile `Pending` (`NotExecuted` on recovery) and `Claimed` (`Unknown`, `-32006`, keeping ancestor quota locked) deterministically against committed `log` records before admitting dependent retries, and enforce durable `checkpoint_required` halts across all connected replicas until a checkpoint commits.
5. **Two-adapter composition & local TLS-sidecar egress check.** The same `PostgresStateBackend` and `ee/` approval coordinator must run two unrelated `ee/` adapters—such as a destination-pinned HTTP/Git-forge broker (binding routes strictly to literal loopback `127.0.0.1:<port>` / `[::1]:<port>` local TLS-terminating egress sidecars so secrets never traverse cleartext remote TCP or target link-local metadata endpoints) and a row-metered SQL query or workload-restart adapter—with zero provider columns in `deployment_heads`, `streams`, `tombstones`, `meter_reservations` or `log`.

## 5. Acceptance and audit gates

- [x] **Pure OSS deletion gate.** Delete `ee/` completely in a clean test workspace (`rm -rf ee/`) and pass `cargo fmt --check`, `cargo clippy --workspace --locked --all-targets -- -D warnings`, `cargo test --workspace --locked`, `check_spec_status.py`, `check_licenses.py`, `check_vectors.mjs`, OpenSSL interop and `package_preview.py` + `verify_release_bundle.py`.
- [x] **Vendor-independent offline replay.** Run a multi-replica `ee/` deployment (`PostgresStateBackend` + two unrelated `ee/` adapters) exercising leaf fan-out, a `ThresholdV1` intermediate hop, ancestor quota debiting, an injected `Unknown` (`-32006`) network drop + idempotency reconciliation, revocation and a final checkpoint. Export the bundle, run verification from a build compiled with `ee/` deleted, and require `VERIFIED` with matching settled, released and unresolved unit totals.
- [x] **Multi-replica contention and no-double-spend.** Issue two concurrent `150`-unit calls across two separate `ee/` gateway replicas against a shared `200`-unit ancestor grant, plus a concurrent ancestor revocation. Require contiguous `log_index` values `1..=N`, exactly one allowed reservation (`<= 200` total settled + unresolved at every index), and fail the test in a fault-injected build that omits the `deployment_heads ... FOR UPDATE` lock.
- [x] **Legal and packaging negative controls.** In automated compliance tests: (a) inject a synthetic `ee/` file into a release preview directory and require `verify_release_bundle.py` to fail; (b) set `license = "Apache-2.0"` or `publish = true` in an `ee/` crate manifest and require `ee` compliance to fail; (c) add a synthetic `GPL-3.0-only` crate to `ee/Cargo.lock` and require `ee` license checking to fail closed.
