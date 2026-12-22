# EE Spec 0006 — Multi-UID runner FUSE session supervision, fleet open-handle kill-switches and policy-driven compliance redaction

**Status** Complete.

**Evidence** Verified by [runner_and_redaction_acceptance.rs](../../crates/capgate-ee-cli/tests/runner_and_redaction_acceptance.rs)
(5 live-PostgreSQL acceptance and negative-control tests covering `RunnerUidPool`
exclusivity, `PoolExhausted` refusal, `require_enforced` fail-closed host gating,
fault-injected `Draining -> Quarantined` UID quarantine and remediation,
cross-replica `PostgresStateBackend` and `Hop.version = 3` dependency revocations
cutting off open handles with `EACCES`, end-to-end `capgate-ee runner-{admit,status,serve,teardown}`
CLI execution, two-tenant multi-adapter `capgate-ee audit export-redacted`
with strict TOML/JSON `RedactionPolicy` and disabled-detector negative controls,
and pure Apache-2.0 offline counsel verification via `capgate verify-receipt --redacted --require-final-anchor --witness-proof`
and `capgate audit explain --json`), unit tests in
[redaction_policy.rs](../../crates/capgate-ee-siem/src/redaction_policy.rs) and
[redaction.rs](../../crates/capgate-ee-siem/src/redaction.rs), and clean-clone
`git rm -rq ee` isolation verification.

This specification defines two Enterprise Edition operational and compliance
capabilities under `ee/`: a multi-UID shared-host Linux FUSE runner supervisor
with fleet-wide open-descriptor revocation kill-switches, and a policy-driven
compliance, tenant-isolation and legal-discovery redaction exporter producing
vendor-independent [Spec 0027](../../../docs/specs/0027_redacted_evidence_epoch_upgrade_and_checkpoint_snapshots.md)
omission-manifest bundles, composing
[EE Spec 0001](0001_enterprise_edition_and_fleet_state.md),
[EE Spec 0002](0002_enterprise_sessions_and_change_governance.md),
[EE Spec 0003](0003_kms_signer_custody_oidc_identity_and_tls_transport.md),
[EE Spec 0005](0005_merkle_witness_grid_siem_shipping_and_fleet_forensics.md),
[Spec 0005](../../../docs/specs/0005_transparent_filesystem.md),
[Spec 0010](../../../docs/specs/0010_incident_reconstruction.md#5-share-a-conclusion-without-sharing-sensitive-payloads)
and [Spec 0026](../../../docs/specs/0026_linux_enforced_fuse_sessions_and_hot_reload.md).

## 1. Run untrusted agent jobs on shared build fleets and hand external auditors court-verifiable redacted bundles

1. **Multi-tenant Linux runner supervision.**
   > A platform engineering team runs twenty concurrent coding and triage agent
   > jobs on a pool of shared Linux runner VMs. Each job authenticates with a
   > short-lived OIDC PoP token (`cnf.kid == leaf_kid`), receives an exclusively
   > leased unprivileged host UID (`capgate-sess-041`), a private FUSE mount
   > (`direct_io` + `seccomp_unotify`) and a bounded scratch quota, and cannot
   > see peer sessions' mounts, processes or files. When SOC revokes an employee
   > or ancestor grant on *any* PostgreSQL gateway replica, every active runner
   > VM cuts off open file descriptors (`EACCES`), terminates affected session
   > UIDs, unmounts views and records verifiable teardown within seconds.
2. **Automated compliance & external-counsel evidence redaction.**
   > Legal or compliance responds to a customer audit, SOC 2 review or subpoena
   > covering thirty days of multi-deployment fleet activity. Using a declarative
   > `RedactionPolicy` (`external-counsel`, `tenant-disclosure` or `soc2-sample`),
   > `capgate-ee` automatically strips other tenants' resource scopes, source-code
   > write bodies, SQL/HTTP payloads and detected secret/PII patterns while
   > emitting standard open [Spec 0027](../../../docs/specs/0027_redacted_evidence_epoch_upgrade_and_checkpoint_snapshots.md)
   > `RedactedAuditBundle` + `OmissionManifest` (+ optional
   > [EE Spec 0005](0005_merkle_witness_grid_siem_shipping_and_fleet_forensics.md)
   > `WitnessInclusionProof`) archives that opposing counsel or auditors verify
   > offline with the public Apache-2.0 `capgate` binary (`rm -rf ee/`).

## 2. Work backwards from multi-tenant runner and compliance-export failures

| Failure mode | Required behavior |
|---|---|
| Two concurrent agent sessions on one runner host share a Linux UID or global FUSE mount (`allow_other`), letting Session A `kill`/`ptrace` Session B or read Session B's mounted view ([Spec 0005 §5](../../../docs/specs/0005_transparent_filesystem.md#5-derive-the-process-boundary)). | Lease a distinct unprivileged UID (`uid_pool_min..=uid_pool_max`) and private `0700` runtime/mount root per active session under PostgreSQL/host lock serialization, hide peer `/proc` entries (`hidepid=2` / private PID namespace), forbid `allow_other`, and refuse admission (`PoolExhausted`) rather than sharing a UID when all slots are leased. |
| A crashed session leaves an orphan background process or dirty scratch files under `uid 61041`, and the next session assigned `uid 61041` inherits or gets signaled by the survivor. | Quarantine a released UID slot until the supervisor kills the entire process group/cgroup (`SIGKILL`), verifies zero live processes exist for that UID, detaches/verifies unmount, scrubs and recreates the scratch directory (`0700`), and marks teardown complete in `ee_fleet_sessions`; leave dirty slots quarantined (`Quarantined`) on any cleanup error. |
| An ancestor grant is revoked on Gateway Replica B while Session A is reading through an open fd on Runner Host A, and Runner Host A keeps serving cached/local permissions until lease expiry. | Each runner supervisor tails the PostgreSQL hash-linked revocation/event cursor stream (plus direct per-read `Gateway<PostgresStateBackend>` `Tx1`/`Tx2` checks): a revocation of any hop or `Hop.version = 3` dependency immediately invalidates the session's FUSE handles (`EACCES`) and triggers supervised session termination. |
| An enterprise redaction job leaks a neighboring tenant's paths or a vaulted credential/PII token inside a retained `ActionSubmission`, or produces a proprietary export format requiring `capgate-ee` to verify. | Apply deterministic default-deny disclosure filters (retaining sidecar submissions only when `(deployment, namespace_id, target_scope)` matches the policy allowlist **and** payload bytes pass secret/PII pattern and registered-vault-encoding scanners; otherwise withhold into `OmissionManifest`), and emit 100% open [Spec 0027](../../../docs/specs/0027_redacted_evidence_epoch_upgrade_and_checkpoint_snapshots.md) bundles verified offline by pure Apache-2.0 `capgate verify-receipt --redacted`. |

## 3. Normative contracts

### 3.1 Multi-UID Linux runner supervisor & fleet kill-switch (`ee/crates/capgate-ee-sessions`)

Extend `ee/crates/capgate-ee-sessions` and `capgate-ee runner-{serve,admit,teardown,status}`:

1. **Exclusive UID pool & OIDC-bound session lease.**
   - Manage a configured non-root UID range (`RunnerUidPool { uid_min, uid_max }`,
     forbidding `uid == 0` and forbidding the gateway/supervisor's own UID).
   - `admit` requires verified OIDC proof-of-possession (`cnf.kid == leaf_kid`
     per [EE Spec 0003](0003_kms_signer_custody_oidc_identity_and_tls_transport.md))
     and an active `DelegationChain` in `Gateway<PostgresStateBackend>`,
     atomically leases one `Available` UID (`Available -> Active`), provisions
     isolated `0700` mount and scratch directories, and attaches the Linux
     `Enforced` FUSE + `seccomp_unotify` mount contract ([Spec 0026](../../../docs/specs/0026_linux_enforced_fuse_sessions_and_hot_reload.md))
     when running on a qualified Linux host (failing closed on missing `Enforced`
     prerequisites whenever `require_enforced = true`).
2. **Quarantine-before-reuse UID lifecycle.**
   - State machine per UID slot: `Available -> Active(session_id) -> Draining(session_id) -> Available | Quarantined(reason)`.
   - No UID may transition from `Draining` to `Available` until unmount
     verification, zero-process UID sweep and `0700` scratch wipe all succeed;
     any residual process or busy mount moves the UID permanently to
     `Quarantined` and alerts via `runner-status` until operator remediation.
3. **Fleet tombstone reactivity.**
   - `runner-serve` polls/streams committed `Revoke` records and trust cutoffs
     from `PostgresStateBackend` (`verify_event_stream_continuity`-checked
     cursor): whenever an active session's `grant_ids`, `root_kid` or
     `Hop.version = 3` `TombstoneDependency` matches a new revocation or
     retroactive cutoff, the supervisor immediately flips the session's handle
     gate to `Revoked` (causing open-fd reads/writes to fail with `EACCES`),
     initiates `Draining` teardown, and records `terminated_by_revocation = true`
     in `ee_fleet_sessions`.

### 3.2 Policy-driven compliance & external-counsel redaction (`capgate-ee audit export-redacted`)

Implement `RedactionPolicy` evaluation and `capgate-ee audit export-redacted`:

1. **Declarative `RedactionPolicy` TOML/JSON schema.**
   - `profile_name` (e.g., `"external-counsel"`, `"tenant-isolation"`, `"soc2-evidence"`),
   - `allowed_deployments`: explicit deployment names (or all selected inputs),
   - `disclose_scopes`: ordered `(namespace_id, Scope)` allowlist of resource
     prefixes whose `ActionSubmission` metadata/arguments may be disclosed,
   - `always_withhold_write_bodies: bool` (default `true`),
   - `always_withhold_adapter_bodies: bool` (default `true` for non-read ops),
   - `scrub_detectors`: deterministic detectors for registered vault secret
     encodings (raw, hex, base64, URL-encoded), bearer/API-key prefixes
     (`sk_`, `ghp_`, `AKIA`, PEM blocks, JWTs) and structured PII patterns
     (email/SSN/PAN patterns configurable per policy)—any matching submission or
     output blob is automatically **withheld into `OmissionManifest`** (never
     mutated in-place, because mutating signed bytes would break digest
     verification!).
2. **Multi-deployment export & pure Apache-2.0 verification.**
   - Exports one directory per deployment containing hash-linked redacted
     `records.jsonl` (zero-payload `{"redacted_record":...}` stubs for withheld
     actions alongside verbatim disclosed and non-action rows), unmodified
     `sidecar.bin`, canonical `omission-manifest.json`
     ([Spec 0027 §3.1](../../../docs/specs/0027_redacted_evidence_epoch_upgrade_and_checkpoint_snapshots.md#31-open-redactedauditbundle-and-omissionmanifest-capgate-crypto-capgate-sdk-capgate-cli)),
     optional `WitnessInclusionProof` ([EE Spec 0005](0005_merkle_witness_grid_siem_shipping_and_fleet_forensics.md))
     and a top-level `redaction-summary.json` inventorying every deployment head,
     disclosed count, withheld count and policy SHA-512 digest.
   - Every exported per-deployment bundle MUST verify 100% offline using pure
     Apache-2.0 `capgate verify-receipt --redacted --require-final-anchor` (with
     `--witness-proof` when witnessed) in a clean build where `ee/` has been
     deleted (`rm -rf ee/`).

## 4. Acceptance and audit gates

- [x] **Multi-UID isolation, quarantine-on-dirty-exit & fleet revocation kill-switch.** Admit concurrent OIDC-bound sessions onto a `RunnerUidPool`, verify distinct leased UIDs (`uid != 0`), pool-exhaustion fail-closed refusal, and quarantine transition (`Draining -> Quarantined`) when fault-injecting an unkillable/lingering resource so the next session never reuses a dirty UID; trigger a revocation on a second `PostgresStateBackend` gateway replica and assert immediate `Revoked` handle cutoff + supervised session teardown on the runner.
- [x] **Policy-driven tenant & secret/PII redaction with negative controls.** Run a two-tenant (`tenants/acme` and `tenants/globex`), multi-adapter (`namespace_id = 1` file writes, `namespace_id = 2` HTTP calls, `namespace_id = 7` treasury credits) workload embedding synthetic API keys, vault secrets and PII strings; export a `tenants/acme`-scoped counsel bundle via `capgate-ee audit export-redacted`, assert zero `tenants/globex` sidecar payloads and zero secret/PII bytes exist anywhere in the exported archive, and assert disabling the secret detector in a negative-control test is caught by the disclosure scanner.
- [x] **Pure Apache-2.0 (`rm -rf ee/`) offline counsel verification.** Delete `ee/` in a clean checkout and verify every bundle produced by `capgate-ee audit export-redacted` passes standalone Apache-2.0 `capgate verify-receipt --redacted --require-final-anchor` (and `--witness-proof`) plus `capgate audit explain` with `derived_redacted_report = true`.
