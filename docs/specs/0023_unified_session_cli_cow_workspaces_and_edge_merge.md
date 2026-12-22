# Spec 0023 — Unified single-host session CLI, staged CoW workspace lifecycle and disconnected edge enclave merge

**Status** Complete.

**Evidence** Host OS containment preflight (`HostContainmentCapabilities`, `capgate session check [--require-enforced]`, zero silent downgrade from `Enforced` to `Cooperative`), `Include \ {Excludes}` copy-on-write workspace projection with external auto-cleaned `CAPGATE_SCRATCH_DIR` and scrubbed subprocess environments (`capgate run`), staged workspace review (`FrozenCandidateManifest`, escaped 1-for-1 completeness-checked `capgate session diff`, disposable-clone `capgate session test`), disjoint-reviewer `Policy.schema = 2` CAS publication (`LocalWorkspaceRevisionAdapter`, `namespace_id = 4`, `expected_pre_state` + `effect_digest` verifiable offline by `capgate audit explain --effect-for`), and disconnected multi-enclave partition and conservation verification (`capgate_sdk::enclave`, `capgate audit merge-enclaves` across both `FsPath` `namespace_id = 1` and `ResourcePath` `namespace_id >= 2`) are implemented in [lib.rs](../../crates/capgate-files/src/lib.rs), [local_session.rs](../../crates/capgate-runtime/src/local_session.rs), [enclave.rs](../../crates/capgate-sdk/src/enclave.rs), [session.rs](../../crates/capgate-cli/src/session.rs) and [audit_merge.rs](../../crates/capgate-cli/src/audit_merge.rs), and verified with fault-injected negative controls in [change_review.rs](../../crates/capgate-cli/tests/library/sessions/change_review.rs), [direct_submission.rs](../../crates/capgate-cli/tests/library/sessions/direct_submission.rs), [modes.rs](../../crates/capgate-cli/tests/library/sessions/modes.rs), [offline_merge.rs](../../crates/capgate-cli/tests/library/sessions/offline_merge.rs) and [stored_sessions.rs](../../crates/capgate-cli/tests/library/sessions/stored_sessions.rs).

This specification wires the single-host session containment, staged
copy-on-write workspace review and isolated candidate test primitives of
[Spec 0005](0005_transparent_filesystem.md) and
[Spec 0007](0007_reviewable_workspace_changes.md) directly into the open-source
`capgate` CLI and `capgate-sdk` over canonical `Policy.schema = 2` gateway
receipts ([Spec 0019](0019_schema_v2_composable_protocol.md)), and adds offline
multi-enclave partition and conservation verification for air-gapped edge
deployments ([Spec 0010](0010_incident_reconstruction.md),
[Spec 0016](0016_bounded_service_budgets.md)).

## 1. Two complete offline-first workflows without external servers

1. **Single-developer isolated run and staged workspace review.**
   > On my laptop or Linux workstation, I want to check what containment my OS
   > actually supports (`capgate session check`), launch a tool inside a bounded
   > workspace (`capgate run --workspace payments --changes review -- <cmd>`),
   > inspect a completeness-checked diff (`capgate session diff`), run an
   > isolated test command against the frozen candidate without mutating it or
   > leaking ambient secrets (`capgate session test`), and apply or discard the
   > change (`capgate session apply`) with a canonical `Policy.schema = 2`
   > receipt (`expected_pre_state` CAS + `effect_digest`) verifiable offline by
   > `capgate audit explain --effect-for`.
2. **Disconnected tactical edge mission reconciliation.**
   > Before three field units disconnect from the network, an offline mission
   > root delegates disjoint sub-quotas (`80`, `70`, and `50` units from a
   > `200`-unit mission envelope) to three independent single-host enclaves.
   > When the units return with their exported evidence bundles, an investigator
   > runs `capgate audit merge-enclaves` offline to prove every enclave log is
   > authentic from genesis, no lineage or deployment ID was forked across
   > enclaves, epoch dead-man's-switch ratchets held monotonically, and combined
   > cross-enclave consumption never exceeded the `200`-unit mission ceiling.

## 2. Work backwards from single-host and disconnected-edge failure modes

| Failure mode | Required behavior |
|---|---|
| `capgate run` on macOS or an unconfigured Linux host silently falls back from `Enforced` to `Cooperative` and claims full mediation. | Refuse `--mode enforced` (the default when policy mode is `Enforced`) with a clear diagnostic and non-zero exit code whenever Linux kernel containment prerequisites (`/dev/fuse`, `openat2`, `seccomp_unotify`, unprivileged mount isolation) are missing. Require explicit `--mode cooperative` (matching a `Cooperative` policy) before running a projected copy-on-write directory session, and stamp `EnforcementMode::Cooperative` into every receipt. |
| Build artifacts, package caches or temporary test files pollute the reviewed diff, or `capgate session test` mutates the frozen candidate or inherits ambient API tokens. | Place scratch directories (`$CAPGATE_SCRATCH_DIR`) outside the staged candidate tree, scrub non-allowlisted environment variables, execute `capgate session test` against a disposable read-only/throwaway clone of the frozen manifest (with network isolation on supported Linux hosts and explicit offline env flags everywhere), and verify frozen candidate bytes are unchanged afterward. |
| Applying a reviewed patch overwrites an intervening commit to the managed workspace, or omits a deleted/modified file from the operator diff. | Freeze an immutable `FrozenCandidateManifest`, verify rendered diff completeness 1-for-1 before permitting `apply`, enforce `expected_pre_state == base_effect_digest` atomically via `Policy.schema = 2` CAS (`PreconditionFailed` on drift, never auto-merging), and record the new revision's `effect_digest`. |
| Three disconnected edge nodes share the same `Deployment` or unpartitioned `200`-unit grant and collectively spend `600` units before reconnecting. | Require distinct `Deployment` identities and distinct sub-delegated leaf grants per enclave whose quota ceilings satisfy $\sum_{r=1}^m T^{(r)}_s \le T_{\text{mission}, s}$ under the mission parent grant; reject duplicate `Deployment`s, shared `StreamKey`s or over-allocated sub-ceilings during `audit merge-enclaves`. |
| Cross-enclave timeline merge sorts events by untrusted wall clocks and invents false causal ordering across disconnected machines. | Verify each enclave's hash-linked log and monotonic `highest_activated_epoch` independently in exact `log_index` order, verify cross-enclave algebraic invariants (disjoint deployments/streams, partition ceiling sum, ancestor revocation cutoffs), and keep asserted wall timestamps informational per [Spec 0010 §3](0010_incident_reconstruction.md#3-work-backwards-from-a-review-without-the-vendor). |

## 3. Normative contracts

### 3.1 Single-host `capgate session` and `capgate run` lifecycle

Expose a unified single-host workspace and session workflow in `capgate-cli`
backed by `capgate-sdk` and `capgate-runtime` (`StateStore` SQLite `WAL +
synchronous=FULL`):

1. **Honest host-capability preflight (`capgate session check`).**
   - Reports structured host isolation capabilities (`os`, `fuse_available`,
     `openat2_resolve_beneath`, `seccomp_unotify`, `user_ns_mount_isolation`,
     `enforced_ready`) in human and `--json` output.
   - Exits `0` under `--require-enforced` only when every `Enforced` containment
     prerequisite holds; exits non-zero otherwise without minting grants or
     modifying state.
2. **Bounded subprocess session runner (`capgate run`).**
   - Supports `--workspace <DIR>` or `--demo` (mutually exclusive), `--grant
     <CHAIN>`, `--mode enforced|cooperative` (validated against pinned `Policy.mode`
     with **zero** silent downgrade), and `--changes read-only|review`.
   - Under `enforced` (Linux), mounts the mediated session view and `mmap`
     supervisor from `integrations/sessions`; under explicit `cooperative`,
     stages an isolated projection of ONLY scopes matched by the verified leaf
     `Include \ {Excludes}` rule (`0444` under `read-only`; writable private
     staging directory under `review`), binds a separate ephemeral
     `CAPGATE_SCRATCH_DIR` deleted on teardown, strips ambient environment
     variables to a minimal safe allowlist (`PATH`, `LANG`, `LC_ALL`, `TERM`,
     `HOME`/`TMPDIR` pointed inside `CAPGATE_SCRATCH_DIR`), and enforces grant
     `exp` + live revocation tombstones before importing or freezing any staged
     candidate.
3. **Staged review, isolated candidate test and CAS publication (`capgate session`).**
   - `capgate session init-workspace`: initializes a local managed workspace at
     revision `1`, recording its canonical deterministic snapshot and
     `effect_digest = D(profile.commitment_suite(), EffectDigest, snapshot_bytes)`.
   - `capgate session freeze` / `diff`: freezes a `review` session against
     further edits, computes `FrozenCandidateManifest` (regular canonical files
     and directories within `Include \ {Excludes}`, rejecting symlinks, special
     files, out-of-scope paths and budget overflows), and prints an escaped diff
     verified by an independent completeness check.
   - `capgate session test`: clones the frozen candidate into a fresh temporary
     directory with sanitized environment (and network namespace isolation where
     supported), runs the operator-specified check command, verifies the frozen
     candidate digest did not change, and records the check exit status without
     auto-publishing.
   - `capgate session apply` / `discard`: executes a signed `Policy.schema = 2`
     `AdapterCallV2` (`LocalWorkspaceRevisionAdapter`, `namespace_id = 4`)
     through the local SQLite `Gateway` using a reviewer/publisher capability
     key disjoint from the session's worker leaf key, checking live worker-grant
     unrevoked status + `expected_pre_state == Some(base_effect_digest)` on
     `apply`, advancing `revision -> revision + 1`, and committing the published
     snapshot's `effect_digest` into the signed `Exec` receipt so `capgate
     verify-receipt` and `capgate audit explain --effect-for` verify the exact
     published tree offline.

### 3.2 Disconnected edge enclave partition and offline merge (`capgate audit merge-enclaves`)

Add `capgate_sdk::enclave` and `capgate audit merge-enclaves`:

1. **Inputs.** Accepts an externally pinned mission authority descriptor
   (trusted mission root/delegator `TrustBundle` history, mission parent `.cap`
   grant or `(namespace_id, [max_total_slot_0, max_total_slot_1])` mission
   envelope) plus $m \ge 1$ enclave evidence bundles (`--enclave <DIR>` each
   with its independent `--anchor` checkpoint and effective-interval schedule).
2. **Independent per-enclave replay.** Runs full `verify_log_from_genesis` (with
   `--require-final-anchor` supported and strictly surfaced) on every enclave
   bundle, checking monotonic epoch progression (`highest_activated_epoch`
   dead-man's-switch ratchet) and retroactive trust cutoffs.
3. **Cross-enclave partition & non-fork laws.** Fails closed (`MergeVerificationFailed`)
   if:
   - Any two enclave bundles share the same `Deployment` (`audience | workspace`),
     preventing split-state replay of one deployment across two stores.
   - Any `StreamKey` appears in more than one enclave bundle.
   - Any enclave metered sub-grant claiming lineage under the mission authority
     lacks valid cryptographic delegation from the mission authority, or the sum
     of allocated enclave sub-grant ceilings across all $m$ enclaves exceeds the
     mission ceiling on any constrained slot:
     $$\sum_{r=1}^m T^{(r)}_s > T_{\text{mission}, s}$$
   - Combined cross-enclave settled plus unresolved consumption exceeds
     $T_{\text{mission}, s}$ on any slot.
4. **Honest timeline & human-trial boundary.** Emits per-enclave verified
   summaries, combined settled/unresolved/released mission budget totals and
   uncovered suffix counts without fabricating a cross-machine wall-clock total
   order. Live unfamiliar-human timing trials in [Spec 0004](0004_release_readiness.md),
   [Spec 0005](0005_transparent_filesystem.md),
   [Spec 0006](0006_dynamic_access_requests.md),
   [Spec 0007](0007_reviewable_workspace_changes.md),
   [Spec 0008](0008_policy_discovery_and_simulation.md),
   [Spec 0009](0009_credential_and_network_mediation.md) and
   [Spec 0010](0010_incident_reconstruction.md) remain explicit human
   release-governance gates and are never auto-checked by synthetic scripts.

## 4. Acceptance and negative-control gates

- [x] **Honest containment preflight & zero silent downgrade.** Verify `capgate session check` and `capgate run --mode enforced` fail closed with non-zero exit status when `Enforced` kernel prerequisites are absent, and verify explicit `--mode cooperative` projects only `Include \ {Excludes}`-authorized paths (hiding carved-out secrets), isolates `CAPGATE_SCRATCH_DIR` from the candidate diff and scrubs ambient secret environment variables.
- [x] **End-to-end staged review, isolated test, CAS conflict & offline `--effect-for` verification.** Run a `review` session modifying/adding/deleting files, freeze and verify diff completeness, run `capgate session test` (confirming mutations inside the test runner do not alter the frozen candidate), prove revoking the worker grant blocks `apply`, prove a competing `apply` triggers `ExecOutcome::PreconditionFailed` on the stale review, and verify the accepted `apply` bundle offline via `capgate verify-receipt --require-final-anchor` and `capgate audit explain --effect-for`.
- [x] **Three-enclave disconnected partition & fault-injected over-allocation checks.** Delegate `80 + 70 + 50 = 200` units across three independent enclave deployments (including an unresolved `Unknown` reservation on one enclave and an epoch rotation on another), verify `capgate audit merge-enclaves` passes with exact conservation totals across both filesystem (`namespace_id = 1`) and non-filesystem (`namespace_id >= 2`) logs, and assert fail-closed rejection when enclave sub-grants sum to `201 > 200`, when two enclaves reuse the same `Deployment`, or when an enclave checkpoint is truncated under `--require-final-anchor`.
