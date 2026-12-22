# EE Spec 0004 — Networked approval daemon, resource-owner routing, WebAuthn step-up and production enterprise connectors

**Status** Complete.

**Evidence** Detached `ThresholdShare` verification ([suite.rs](../../../crates/capgate-crypto/src/suite.rs), [threshold.rs](../../../crates/capgate-sdk/src/threshold.rs)) supports stateless networked share validation without `ee/` vocabulary in `crates/*`. Server-pinned [`OwnershipRoutingPolicy`](../../crates/capgate-ee-broker/src/routing_policy.rs), `Hop.version = 3` originating-session tethering, duplicate coalescing, sliding-window rate limiting, redacted `ee_approval_outbox` notifications, and FIDO2/WebAuthn `ES256` step-up presence verification ([webauthn.rs](../../crates/capgate-ee-broker/src/webauthn.rs), [approval_daemon.rs](../../crates/capgate-ee-broker/src/approval_daemon.rs)) are implemented in `capgate-ee-broker` and wired into `capgate-ee` ([main.rs](../../crates/capgate-ee-cli/src/main.rs), [approval_cli.rs](../../crates/capgate-ee-cli/src/approval_cli.rs)). [`GitForgeDraftAdapter`](../../crates/capgate-ee-sessions/src/git_forge.rs) (`namespace_id = 5`, `EEGF` v1), [`ClusterRolloutAdapter`](../../crates/capgate-ee-broker/src/cluster_rollout.rs) (`namespace_id = 6`, `EECL` v1), and [`TreasuryCreditAdapter`](../../crates/capgate-ee-broker/src/treasury_credit.rs) (`namespace_id = 7`, `EETR` v1) compose on `Gateway<PostgresStateBackend>` with zero core state-table modifications and are verified end-to-end (including pure Apache-2.0 `capgate verify-receipt` offline replay with `--unit-catalog`) in [approval_daemon_and_connectors_acceptance.rs](../../crates/capgate-ee-cli/tests/approval_daemon_and_connectors_acceptance.rs).

This specification defines the networked multi-party approval service,
server-pinned resource-ownership routing, FIDO2/WebAuthn custodian presence
step-up, redacted notification outbox, and three production enterprise
`ResourceAdapter` connectors (`GitForgeDraftAdapter`, `ClusterRolloutAdapter`,
`TreasuryCreditAdapter`) under `ee/`, composing
[EE Spec 0001](0001_enterprise_edition_and_fleet_state.md),
[EE Spec 0002](0002_enterprise_sessions_and_change_governance.md),
[EE Spec 0003](0003_kms_signer_custody_oidc_identity_and_tls_transport.md),
[dynamic access requests](../../../docs/specs/0006_dynamic_access_requests.md),
[secretless outbound mediation](../../../docs/specs/0009_credential_and_network_mediation.md),
[metered capabilities](../../../docs/specs/0016_bounded_service_budgets.md),
[stateless threshold quorum keys](../../../docs/specs/0018_threshold_quorum_keys.md),
[schema v2 composable adapters](../../../docs/specs/0019_schema_v2_composable_protocol.md)
and [cross-branch revocation dependencies](../../../docs/specs/0021_cross_branch_revocation_dependencies_and_elevation.md).

## 1. Route high-stakes exceptions to real owners and mediate Git, cluster and treasury effects

> An on-call agent triaging `prod/checkout` hits its `1`-pod restart limit and
> submits an escalation request to the approval service—or a reviewed coding
> session asks to open a draft pull request for workspace revision `p43`, or a
> support workflow requests a `\$250.00` (`25,000` minor-unit `usd_cent`) credit
> above its `\$200.00` standing limit. The approval service routes each request
> from server-pinned ownership rules (never letting the requester choose who
> approves), coalesces duplicate retries, queues a redacted Slack/webhook alert,
> requires two distinct owners to touch hardware WebAuthn keys while co-signing
> a `ThresholdV1` single-task or cross-branch-tethered (`Hop.version = 3`) `.cap`
> grant, and executes the typed connector call once with crash-safe idempotency.
> Six months later, an external auditor with `ee/` deleted replays every
> connector receipt, quota pool and CAS precondition offline using only the
> Apache-2.0 `capgate` binary.

## 2. Work backwards from approval-routing and production-connector failures

| Failure mode | Required behavior |
|---|---|
| A compromised requester submits its own `ThresholdPublicKey` or friendly approver group in an escalation request. | Resolve `(issuing_parent_chain, required_threshold_key, max_duration_s, max_quota)` strictly from server-pinned `OwnershipRoutingPolicy` rules matched by `(namespace_id, target_scope, op_mask)`. Reject requests for unmapped resources or caller-supplied approver keys fail-closed. |
| A runaway loop submits 1,000 escalation requests per minute and floods on-call notifications or leaks file contents into Slack payloads. | Coalesce identical pending `(requester_leaf_kid, namespace_id, target_scope, op_mask, call_digest)` requests, enforce PostgreSQL sliding-window rate limits per principal/session, and write redacted notification events into a transactional outbox (never embedding secret vault values or unreviewed file bodies, and tagging requester notes as untrusted plain text). |
| Malware on an approver's workstation silently signs a `DomainId::ThresholdShare = 17` share without physical human presence, or a custom hardware token format breaks Apache-2.0 offline verification. | When `require_webauthn_step_up = true`, verify a FIDO2/WebAuthn `ES256` authenticator assertion (`UP` + `UV` flags set, `signCount` strictly increasing, `challenge` bound to `(request_id, threshold_share_digest)`) in `ee_approval_votes` **alongside** the canonical `ThresholdShare` signature so assembled `.cap` grants remain 100% standard `SuiteId::ThresholdV1`. |
| A Git-forge integration exposes merge, branch push or non-draft PR creation, publishes from a stale workspace revision, or leaks a vault token in the PR body. | `GitForgeDraftAdapter` (`namespace_id = 5`) defines only `op_bit = 0` (`open_draft_pr` with forced `draft = true`), wraps execution in `AcceptedHeadGuardAdapter` (`expected_pre_state == accepted_workspace_effect_digest`), binds an immutable `(workspace_revision -> head_commit_oid)` record, scrubs/rejects outbound titles/bodies containing registered vault secret encodings, and routes strictly through a loopback TLS-terminating sidecar. |
| A treasury credit connector uses floating-point dollars (`250.00f64`) or double-issues a credit after an HTTP timeout (`-32006`). | `TreasuryCreditAdapter` (`namespace_id = 7`) accepts strictly non-zero `u64` integer minor units (`slot 1 = amount_minor_units`) for a pinned immutable ledger currency per resource path, enforces invoice `expected_pre_state` CAS + deterministic `IdempotencyKey` header, holds reservations locked on `Unknown`, and resolves exact single settlement via `reconcile()`. |

## 3. Normative contracts

### 3.1 Networked approval service, ownership routing and WebAuthn step-up

Implement `ee/crates/capgate-ee-approval` (or `capgate-ee-broker::daemon`) and
wire `capgate-ee approval-serve` + `approval-{submit,inspect,approve,reject}`:

1. **Authenticated request submission & ownership routing (`OwnershipRoutingPolicy`).**
   - Every submission authenticates caller proof-of-possession under the
     originating session's `leaf_kid` (verifying the originating chain live
     against `PostgresStateBackend` tombstones).
   - Server-pinned `OwnershipRoutingPolicy` matches the narrowest rule covering
     `(namespace_id, target_scope, op_mask)` to determine the authoritative
     issuing parent branch, `ThresholdV1` custodian quorum, `require_webauthn_step_up`,
     max duration (`clamped <= originating_chain_exp` and tethered via
     `Hop.version = 3` `TombstoneDependency` per [Spec 0021](../../../docs/specs/0021_cross_branch_revocation_dependencies_and_elevation.md)
     so revoking the originating session immediately kills the approved
     exception!), and per-request quota ceiling.
2. **Coalescing, rate limiting & transactional notification outbox.**
   - Identical pending requests return the existing `request_id` without
     creating duplicate rows or duplicate notifications.
   - Exceeding `max_pending_per_principal` or `max_requests_per_window` fails
     closed (`RateLimited`) without blocking live gateway actions.
   - State transitions (`Pending`, `Assembled`, `FinalDenied`, `Expired`) append
     redacted JSON events to `ee_approval_outbox` (`request_id`, `deployment`,
     `requester_kid`, `namespace_id`, `target_path`, `derived_cost`,
     `expires_at`, `untrusted_reason_escaped`) for reliable webhook/chat
     delivery with cursor acknowledgment.
3. **FIDO2/WebAuthn step-up presence check.**
   - Pin each custodian's registered WebAuthn credential (`credential_id`,
     `rp_id_hash = Sha256(rp_id)`, COSE P-256 public key, last `sign_count`) in
     `ee_custodian_webauthn_keys`.
   - When `require_webauthn_step_up = true`, `record_approval` verifies both the
     custodian's `DomainId::ThresholdShare = 17` share over the exact canonical
     `ThresholdIntent` AND a WebAuthn assertion over
     `challenge = Base64UrlNoPad(Sha256("capgate/ee/webauthn/v1\0" || request_id || Sha512(threshold_share_bytes)))`
     requiring `rp_id_hash` match, `UserPresent (0x01)` and `UserVerified (0x04)`
     bits set in `authenticatorData.flags`, `clientDataJSON.type == "webauthn.get"`,
     valid P-256 ECDSA signature over `authenticatorData || Sha256(clientDataJSON)`,
     and strictly increasing `sign_count` (when non-zero).

### 3.2 Three production enterprise `ResourceAdapter` connectors

All three connectors implement `capgate_runtime::ResourceAdapter` with **zero**
provider columns in `PostgresStateBackend` core tables (`deployment_heads`,
`streams`, `tombstones`, `meter_pools`, `meter_reservations`, `log`):

1. **`GitForgeDraftAdapter` (`namespace_id = 5`, `ScopeKind::ResourcePath`).**
   - Resource path: `forges/<provider>/<org>/<repo>/pulls/draft` (`op_bit = 0`
     only; merge, push, workflow dispatch and settings mutations have no opcode
     and fail closed at decode).
   - Canonical binary payload (`EEGF`, version `1`): `workspace_name`,
     `expected_revision: u64`, `head_commit_oid` (`40` lowercase hex ASCII bytes
     verified against a trusted `ee_workspace_commit_bindings` row linking
     `(workspace_name, revision, effect_digest) -> head_commit_oid`),
     `base_branch`, `head_branch`, bounded UTF-8 `title` (`<= 256` B) and
     `body` (`<= 32,768` B).
   - `derive_cost`: `[1, body.len() as u64]` (`slot 0` = draft PR creations,
     `slot 1` = disclosed body bytes).
   - Execution wraps `AcceptedHeadGuardAdapter` (`expected_pre_state` MUST equal
     the current accepted workspace `effect_digest`), scans `title` and `body`
     for raw, lowercase/uppercase hex and base64 encodings of all credentials in
     `SecretlessVault` (failing closed with `ConfirmedNoEffect` before network
     I/O on any match!), injects the vaulted service credential strictly to a
     loopback-pinned TLS egress sidecar with `"draft": true` hardcoded by the
     adapter, records the created draft identifier in `effect_digest`, and
     reconciles `Unknown` timeouts via deterministic `IdempotencyKey` lookup.
2. **`ClusterRolloutAdapter` (`namespace_id = 6`, `ScopeKind::ResourcePath`).**
   - Resource path: `clusters/<cluster>/<k8s_namespace>/<workload>` (`op_bit = 0`
     restart pods/targets, `op_bit = 1` bounded scale).
   - Canonical binary payload (`EECL`, version `1`): sorted non-empty deduplicated
     target list (`1..=64` canonical pod/partition names) or target replica count.
   - `derive_cost`: `[1, affected_unit_count as u64]` derived purely from the
     validated target count (never caller-supplied). Enforces workload generation
     `expected_pre_state` CAS at the loopback controller endpoint and reconciles
     by `IdempotencyKey`.
3. **`TreasuryCreditAdapter` (`namespace_id = 7`, `ScopeKind::ResourcePath`).**
   - Resource path: `ledgers/<ledger>/<currency_code>/<account>/<invoice_id>`
     (`op_bit = 0` issue bounded credit).
   - Canonical binary payload (`EETR`, version `1`): `amount_minor_units: u64`
     (`> 0`, floats impossible), `currency_code` (required to match the
     canonical path segment byte-for-byte so cross-currency confusion is
     unrepresentable), and `memo` (`<= 256` B).
   - `derive_cost`: `[1, amount_minor_units]`. Enforces atomic invoice state
     `expected_pre_state` CAS (`PreconditionFailed` if already credited/closed)
     and provider idempotency reconciliation on `Unknown` (`-32006`) so retries
     can never double-credit.

## 4. Acceptance and audit gates

- [x] **Networked approval daemon, ownership routing, coalescing & WebAuthn negative controls.** Verify `approval-serve` routes requests solely via `OwnershipRoutingPolicy`, coalesces duplicate pending submissions, enforces rate limits, emits redacted `ee_approval_outbox` events, requires valid P-256 WebAuthn `UP+UV` assertions + `ThresholdShare` co-signatures when step-up is enabled, and rejects caller-chosen approvers, self-approval, wrong WebAuthn challenge, missing `UV` flag or rolled-back `sign_count`—plus verify revoking the originating session immediately revokes the issued `Hop.version = 3` approval chain!
- [x] **Three-connector composition on one `Gateway<PostgresStateBackend>`.** Run `GitForgeDraftAdapter` (`5`), `ClusterRolloutAdapter` (`6`) and `TreasuryCreditAdapter` (`7`) through a single `PostgresStateBackend` deployment without altering core state tables, including `GitForgeDraftAdapter` stale-workspace CAS rejection + vault-secret leak block + non-draft impossibility, `ClusterRolloutAdapter` `PerCallLimitExceeded` -> threshold override, and `TreasuryCreditAdapter` injected `-32006` timeout -> locked quota -> `reconcile()` single settlement.
- [x] **Vendor-independent offline replay (`rm -rf ee/`).** Export the combined multi-connector PostgreSQL bundle and verify 100% offline using pure Apache-2.0 `capgate verify-receipt --require-final-anchor` (with deterministic cost callbacks and `--unit-catalog`) in a clean tree with `ee/` deleted.
