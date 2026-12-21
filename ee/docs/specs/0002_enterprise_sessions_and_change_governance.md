# EE Spec 0002 — Enterprise session supervision and multi-reviewer change governance

**Status** Complete.

**Evidence** Multi-user PostgreSQL session registration, honest fail-closed OS containment checks, principal proof-of-possession, lease/TTL enforcement and fleet teardown are implemented in [supervisor.rs](../../crates/capgate-ee-sessions/src/supervisor.rs). Canonical workspace revision snapshots, bounded private staged overlays, atomic candidate freezing and completeness-checked diff rendering are implemented in [manifest.rs](../../crates/capgate-ee-sessions/src/manifest.rs) and [workspace.rs](../../crates/capgate-ee-sessions/src/workspace.rs). `ThresholdV1` `k`-of-`n` multi-reviewer change governance, author self-approval prohibition and CAS workspace publication through `Gateway<PostgresStateBackend>` are implemented in [governance.rs](../../crates/capgate-ee-sessions/src/governance.rs) and wired into [capgate-ee-cli](../../crates/capgate-ee-cli/src/main.rs). End-to-end multi-replica acceptance, stale-base CAS conflict rejection, mid-review revocation blocking, frozen-session write denial, diff-omission detection and pure Apache-2.0 offline verification (`capgate verify-receipt` and `capgate audit explain --effect-for`) are verified in [session_governance_acceptance.rs](../../crates/capgate-ee-cli/tests/session_governance_acceptance.rs).

This specification defines multi-user fleet session lifecycle supervision and
`ThresholdV1` multi-reviewer workspace change governance under `ee/`, extending
[EE Spec 0001](0001_enterprise_edition_and_fleet_state.md) and composing
[Spec 0000](../../../docs/specs/0000_design_philosophy.md),
[transparent filesystem sessions](../../../docs/specs/0005_transparent_filesystem.md),
[reviewable workspace changes](../../../docs/specs/0007_reviewable_workspace_changes.md),
[secretless outbound mediation](../../../docs/specs/0009_credential_and_network_mediation.md),
[threshold quorum keys](../../../docs/specs/0018_threshold_quorum_keys.md) and
[Policy.schema = 2 composable adapters](../../../docs/specs/0019_schema_v2_composable_protocol.md).

## 1. Let twenty agents edit safely without trusting any one of them to publish

> Two engineers, Alice and Bob, launch isolated coding sessions against the
> managed `payments` workspace at revision `p42`. Bob's agent modifies
> `src/auth/login.rs`, adds `src/auth/login_test.rs` and removes
> `src/auth/obsolete.rs` inside a private staged overlay while Alice's session
> continues reading `p42` without seeing partial edits. When Bob's agent
> finishes, the candidate freezes as `r31`; two of three code-review custodians
> inspect the escaped diff and co-sign approval (Bob's own key cannot count
> toward quorum). If Bob's grant is revoked while awaiting quorum—or if another
> approved change already moved `payments` from `p42` to `p43`—publication
> refuses cleanly without auto-merging. Otherwise `payments` advances atomically
> to `p43`, a governed release call pinned to `p43`'s effect digest succeeds,
> and an external auditor with `ee/` deleted verifies the entire authority
> chain, reviewer quorum, CAS precondition and `p43` manifest digest offline
> with the public Apache-2.0 `capgate` binary.

## 2. Work backwards from multi-user session and review failures

| Failure mode | Required behavior |
|---|---|
| A session launcher fails a Linux isolation check and falls back to cooperative or MCP mode. | **Honest fail-closed OS boundaries ([Spec 0005 §3](../../../docs/specs/0005_transparent_filesystem.md#3-two-delivery-paths)).** Refuse `EnforcementMode::Enforced` on non-Linux hosts or when `/dev/fuse` / unprivileged execution prerequisites are missing. Never downgrade modes silently. |
| A caller guesses or intercepts an opaque `session_id` and attaches to a colleague's staged overlay. | **Principal proof-of-possession on every session operation.** Session IDs confer zero authority. Every staged read, edit and freeze verifies cryptographic possession of the session's bound `leaf_kid` alongside active lease bounds and live `PostgresStateBackend` tombstones. |
| The author of a staged patch supplies one of the `k` reviewer signatures to self-approve publication. | **Disjoint author and reviewer authority.** Record the authoring `DelegationChain` principals and RFC 10073 base components on freeze and reject any approval vote from an overlapping custodian key (`WrongPrincipal`). |
| An operator revokes the authoring session's grant after `freeze` while reviewers are still voting. | **Live originating-grant recheck at commit.** Before advancing the managed workspace head on `Apply`, re-verify the originating session `DelegationChain` against the active PostgreSQL epoch, retroactive trust cutoffs, lease deadline and live `tombstones`. Block `Apply` on revocation while keeping `Discard` available for cleanup. |
| Two frozen reviews against `p42` both receive quorum approval and race to publish. | **Strict `expected_pre_state` CAS without auto-merge ([Spec 0007 §2](../../../docs/specs/0007_reviewable_workspace_changes.md#2-work-backwards-from-a-review-someone-can-trust)).** Serialize workspace head updates with `SELECT ... FOR UPDATE`, require `expected_pre_state == Some(base_effect_digest)`, advance once to `p43`, and fail the second writer with `ExecOutcome::PreconditionFailed` carrying `observed_effect_digest = Some(p43_effect_digest)`. |
| An outbound connector publishes artifacts or mutates external state from an unreviewed or superseded workspace revision. | **Generic accepted-head CAS composition ([Spec 0007](../../../docs/specs/0007_reviewable_workspace_changes.md), [Spec 0009](../../../docs/specs/0009_credential_and_network_mediation.md)).** Wrap any downstream `ResourceAdapter` in `AcceptedHeadGuardAdapter<A>` holding a PostgreSQL row lock on `ee_managed_workspaces` across execution so stale or unaccepted `expected_pre_state` heads fail closed with `PreconditionFailed`. |
| Verifying enterprise change-governance logs requires `ee/` binaries or PostgreSQL access. | **Canonical open protocol evidence ([EE Spec 0001 §2](0001_enterprise_edition_and_fleet_state.md#2-work-backwards-from-how-open-core-and-fleet-splits-fail)).** Reviewer quorums assemble standard `SuiteId::ThresholdV1` `DelegationChain` hops and commit standard `Policy.schema = 2` `Auth`, `Dispatch`, `Exec` and `Reconcile` records verifiable offline by pure Apache-2.0 `capgate`. |

## 3. Architecture and contracts

### 3.1 Open-core boundary (`Apache-2.0` vs. `ee/`)

- **Apache-2.0 (`crates/*` and `integrations/sessions`):** Retains single-host
  local session views, Linux FUSE + `seccomp_unotify` `mmap` supervision,
  honest fail-closed OS platform checks (`capgate_session::platform`), local
  SQLite private-edit staging/diff/review primitives and vendor-independent
  offline receipt/effect verifiers.
- **Enterprise Edition (`ee/crates/capgate-ee-sessions`):** Adds PostgreSQL
  multi-user fleet session registration and teardown (`FleetSessionSupervisor`),
  multi-session staged workspace overlays (`StagedWorkspaceStore`),
  `ThresholdV1` multi-reviewer quorum routing (`ThresholdChangeGovernor`) and a
  domain-blind `ResourceAdapter` (`ReviewedWorkspaceAdapter`, `namespace_id = 4`)
  composing directly with `Gateway<PostgresStateBackend>`.

### 3.2 Fleet session registry (`FleetSessionSupervisor`)

Store fleet session state in `ee_fleet_sessions` (isolated from core
`PostgresStateBackend` tables so core schemas remain 100% domain-blind):

1. **Cryptographic admission.** Registration requires a valid non-delegating
   leaf `DelegationChain` verified against the deployment's active PostgreSQL
   epoch, monotonic hop-by-hop attenuation, active `[not_before, exp)` bounds,
   monotonic `clock_hwm`, `historical_trust` cutoffs, RFC 10073 `component_owners`
   and live `tombstones`, with `lease_expires_at <= leaf_hop.exp`. `StagedReview`
   sessions carry explicit versioned `StagedEditRights` (`CREATE_FILE`,
   `MODIFY_FILE`, `REMOVE_FILE`, `CREATE_DIR`, `REMOVE_DIR`) distinct from
   publication rights.
2. **Honest mode check.** `FleetSessionSupervisor::check_host_mode` refuses
   `EnforcementMode::Enforced` unless Linux kernel containment prerequisites are
   satisfied, never downgrading to `Cooperative`.
3. **Principal binding & fleet revocation.** Every session operation verifies a
   fresh `capgate/ee/session-pop/v1` signature under `session.leaf_kid`, checks
   `now < lease_expires_at` (transitioning expired sessions to `EXPIRED`), and
   re-verifies `session.chain_bytes` against `PostgresStateBackend` tombstones.
   Operators can inspect and tear down sessions fleet-wide from `capgate-ee`.

### 3.3 Bounded staged workspace overlays & frozen manifests (`StagedWorkspaceStore`)

1. **Canonical tree & budgets.** Managed revisions store regular non-NUL UTF-8
   files and directories under canonical `ResourceScope` paths (`MAX_ENTRIES =
   1024`, `MAX_FILE_BYTES = 1 MiB`, `MAX_TOTAL_BYTES = 8 MiB`, `MAX_EDIT_EVENTS =
   4096`). Absent paths (`None`) are hashed distinctly from empty (`0`-byte)
   regular files. Symlinks, special files, binary/NUL payloads and paths outside
   `session.edit_scope` fail closed.
2. **Atomic freeze & verified diff.** `freeze_candidate` transitions the session
   from `ACTIVE` to `FROZEN` (all further staged mutations fail closed),
   computes `FrozenCandidateManifest` (`base_revision`, `base_manifest_digest`,
   `candidate_manifest_digest`, `review_digest`, sorted `Add`/`Modify`/`Delete`
   entries), and renders an escaped diff whose header metadata, change summary
   and escaped `-`/`+` byte lines are verified 1-for-1 against the manifest by
   `verify_diff_completeness`.

### 3.4 `ThresholdV1` multi-reviewer governance & `ReviewedWorkspaceAdapter` (`namespace_id = 4`)

1. **Single-use exact-review `ThresholdV1` grant.** `ThresholdChangeGovernor`
   routes frozen candidate `review_digest` through `ThresholdApprovalCoordinator`
   to mint a single-use (`QuotaLimit(0, 1, 1)`) `SuiteId::ThresholdV1`
   `DelegationChain` narrowed to exact resource:
   `workspaces/<workspace_name>/revisions/<session_id_hex>/<review_id_hex>/<apply|discard>`
   (carrying the 128-bit hex prefix `<review_id_hex>` in the 128-byte resource path alongside the
   full 512-bit `review_digest` in the signed `EERW` adapter call payload).
   The authoring `leaf_kid`, upstream non-quorum chain hops and all owned RFC
   10073 base components are added to `forbidden_principals` so authors cannot
   self-approve, and reviewers verify the decoded `ThresholdIntent` against
   their inspected `(review_digest, publication_op)` before signing any share.
2. **Serialized CAS commit, exact quorum-chain binding & live grant recheck.**
   `ReviewedWorkspaceAdapter` executes canonical `EERW` calls under
   `Gateway<PostgresStateBackend>`:
   - Locks `ee_managed_workspaces` and `ee_fleet_sessions` (`FOR UPDATE`),
     matches the active `CLAIMED` attempt's `DelegationChain` byte-for-byte
     against `ee_approval_requests.assembled_chain` in `ee_review_escalations`,
     and checks `ee_workspace_publications` by `idempotency_key` for crash-safe
     idempotency and `reconcile()`.
   - On `Apply`, re-verifies the originating session `DelegationChain` live
     against `PostgresStateBackend` (blocking publication if the authoring grant
     or session was revoked or expired while frozen) and checks
     `call.expected_pre_state() == Some(&current_effect_digest)` (returning
     `AdapterExecOutcome::PreconditionFailed` with `observed_effect_digest` on
     base drift, never auto-merging).
   - Commits `new_revision = base_revision + 1` and returns
     `effect_digest = D(profile.commitment_suite(), DomainId::EffectDigest, new_snapshot_bytes)`
     into the canonical signed `Exec` record so offline auditors can verify the
     exact published tree with `capgate audit explain --effect-for`.

## 4. Acceptance and audit gates

- [x] **Honest OS mode & principal isolation.** Verify `Enforced` mode fails closed on non-Linux hosts without fallback, sibling readers never observe uncommitted private staged edits, and non-owner principals cannot read, mutate or freeze another principal's `session_id`.
- [x] **Atomic freeze, budget enforcement & diff completeness.** Verify writes/deletes after `freeze_candidate` fail closed, edit/byte/entry overflows roll back cleanly, absent vs empty (`0`-byte) files hash distinctly, and omitting a changed file from a rendered diff fails `verify_diff_completeness`.
- [x] **`ThresholdV1` reviewer quorum & anti-self-approval.** Require `k`-of-`n` detached `ThresholdV1` reviewer approvals over the exact frozen `review_digest`, reject self-approval by the authoring leaf key (`WrongPrincipal`), and support authenticated reviewer rejection (`FinalDenied` when `rejections > n - k`).
- [x] **Mid-review revocation & stale-base CAS conflict.** Prove revoking the originating authoring session grant after `freeze` (even after reviewer quorum approval is assembled!) blocks `Apply` while permitting `Discard`; prove a competing publication advancing `p1 -> p2` causes a stale `p1`-based `Apply` to return `ExecOutcome::PreconditionFailed` with `observed_effect_digest = Some(p2_effect_digest)` without modifying `p2`.
- [x] **Accepted-head outbound composition & pure Apache-2.0 offline replay.** Compose `ReviewedWorkspaceAdapter` (`namespace_id = 4`) and `SecretlessHttpBrokerAdapter` (`namespace_id = 2`) on `Gateway<PostgresStateBackend>` (binding outbound release `expected_pre_state` to the accepted workspace head), export `audit.jsonl` + `sidecar.bin`, and verify 100% offline with pure Apache-2.0 `capgate verify-receipt --require-final-anchor` and `capgate audit explain --effect-for` (including under `rm -rf ee/`).
