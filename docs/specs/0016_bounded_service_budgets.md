# Spec 0016 — Metered capabilities and threshold approvals

**Status** In progress. Core `schema = 2` monotonic 2-slot subtree quota attenuation, `TombstoneKey`-keyed ancestor reservation settlement/release/locking, `ResourceAdapter` cost derivation, and vendor-independent offline quota replay are implemented in `capgate-*` ([Spec 0019](0019_schema_v2_composable_protocol.md)), alongside the isolated Rust broker pilot. Out-of-band approval routing and Rattle `EvaluateActionV2` proof cutover remain open. Capgate v1 (`schema = 1`) grants carry static operation masks only.

**Evidence** [Separate adapter implementations](../../integrations/broker/tests/independent.rs)
run a SQLite diagnostic query and an in-memory workload scheduler through
the same broker and replay logic. They share no call enum or provider store.
[CLI recovery checks](../../integrations/broker/tests/cli.rs) verify `-32006`
in a JSON field on a failing command. This pilot implements no JSON-RPC
transport. [Meter and threshold tests](../../integrations/broker/tests/meter.rs),
[issuer-signed revocation tests](../../integrations/broker/tests/revocation.rs),
[storage recovery tests](../../integrations/broker/tests/storage.rs)
and [local mutation results](../../integrations/broker/README.md#local-acceptance)
verify the pilot's named, policy-pinned ancestor pools, signed journal
and offline accounting. The pilot changes no v1 contract.

This proposal adds consumable quantitative limits and multi-party
approvals across resource adapters, building on
[v1 state linearization](0001_initial_spec.md#d2-state-and-dispatch),
[cross-branch requests](0006_dynamic_access_requests.md),
[stateless threshold quorum keys](0018_threshold_quorum_keys.md) and
[brokered effects](0009_credential_and_network_mediation.md).

## 1. Bound how much, not just which operation

> Let an incident session restart up to two canary pods on its own, or let a
> support session query up to two hundred diagnostic rows, or let a billing
> session issue small credits under two hundred dollars. Use one mechanism for
> all three. When a task needs more than its standing limit, require two
> authorized people to sign that exact action, and never double-spend if a
> reply is lost.

An operator grants a triage session `restart_workload` on `prod/checkout`
with a meter in `pod_restart`: at most `1` per call and `2` total across the
grant. The adapter derives the cost from the typed target list; the caller
cannot supply a cost flag.

```console
$ capgate call cluster.restart --target prod/checkout/canary-a
Confirmed · 1 pod_restart consumed · operation m19
Grant remaining    1 pod_restart (0 unresolved)

$ capgate call cluster.restart --target prod/checkout/web-{1..6}
Denied · PerCallLimitExceeded (requires 6 pod_restart; grant allows 1 per call, 1 remaining)
To request threshold approval:
  capgate approval request --call cluster.restart \
    --target prod/checkout/web-{1..6} --reason "Roll back bad config"
```

The denied call finishes immediately without blocking on a person. Submitting
`approval request` creates canonical intent `q38`. Two distinct on-call leads
inspect `q38` in a trusted interface outside the agent conversation—the exact
typed operation, six target workloads, derived `6 pod_restart` cost, deadline
and requester—and sign it (`2 of 2`). A fresh call referencing `q38` executes
once without widening the session's standing chain or exposing cluster
credentials.

If the connection to the downstream controller drops after dispatch is
claimed, the caller receives **outcome unknown** (`-32006`) for `m20`, and the
reserved units remain locked against the grant ceiling until
`capgate call status m20` reconciles the target's authoritative state.

## 2. Work backwards from the ways quotas lie

| Failure mode | Design consequence |
|---|---|
| A caller passes `--cost 1` on a 64-GPU job, a 500-row query or a six-pod restart. | Never accept caller-asserted costs. Each adapter derives `(unit, cost)` deterministically from the validated typed call. |
| A child hop omits its parent's meter and regains unlimited calls within the narrower scope. | An unmetered parent may introduce a meter on a child; once any hop is metered, every descendant hop must carry a meter with the exact same `unit` and equal or tighter bounds. |
| Ten child leaves each receive `max_total = 200` from one `200` parent hop and consume `2000` together. | Debit every metered ancestor hop in the chain, keyed by `(deployment, root_kid, chain_id, hop_index)`. Attenuation narrows a child's ceiling; it never multiplies an ancestor's pool. |
| A dropped reply releases a reservation, letting a retry consume `350` under a `200` ceiling. | Reserve in `Tx1` before dispatch claim. Hold reservations across `Pending`, `Claimed` and `Unknown`. Release only on `NotExecuted` or an authoritative adapter report proving zero external effect for that idempotency key. |
| Floating-point quantities or implicit conversions (`1.5h` vs `90m`, `USD` vs `EUR`) diverge by rounding. | Represent quantities as unsigned 64-bit integers (`u64`) paired with an exact canonical `unit` name. Forbid floats, negative values, implicit unit conversion and checked-addition overflow. |
| One approver signs twice from two devices, or the requester supplies one of the $k$ signatures. | Require $k$ distinct trusted approver `key_id`s (and distinct component keys under [RFC 10073 separation](0001_initial_spec.md#a1-encoding-and-profiles)), disjoint from the requester and every key in the session chain. |
| Target-specific domain rules ("is this invoice already refunded?", "is this pod crash-looping?") leak into core tables. | Keep domain preconditions inside the adapter. Core protocol and storage know only canonical units, integer reservations, idempotency keys and signed outcomes. |
| A mutable database column claims `remaining = 175` after log truncation. | Treat live counters as a connection-local projection. Re-derive settled, released and unresolved totals from genesis during startup replay and offline verification. |

## 3. Factor into three composable layers

Following [Spec 0000 §5](0000_design_philosophy.md#5-put-complexity-where-it-can-be-solved-once),
solve quantitative attenuation, reservation accounting and threshold approval
once in the core, and isolate domain semantics behind a narrow adapter
contract.

### Why this boundary

Two explicit decoupling choices shape this spec:

1. **Separate quantitative metering (`0016`) from brokered disclosure
   ([Spec 0009](0009_credential_and_network_mediation.md)).** `0009` addresses
   secretless credential custody and human review of outbound content when
   permission to read local data does not imply permission to disclose it
   externally. `0016` addresses standing consumable limits, shared ancestor
   pools and multi-party threshold exceptions. Those responsibilities change
   for different reasons and compose orthogonally: a remote billing or
   messaging adapter combines `0009`'s secretless broker with `0016`'s meter,
   a local cluster, query or workspace adapter uses `0016` without an outbound
   disclosure prompt, and a one-off draft publication uses `0009` without
   quota accounting.
2. **Keep provider vocabulary out of core authority, state and evidence.**
   Motivating quantitative bounds through a single provider—such as baking
   currency codes, invoice states or payment-rail fields into grants, Rattle
   frames or reservation tables—forces every second domain (pod restarts, GPU
   minutes, row limits, notification fan-out, egress kilobytes) either to carry
   dead billing fields or to duplicate ancestor debiting, `Unknown` locking and
   $k$-of-$n$ approvals. Restricting the core envelope to an opaque canonical
   `unit` plus `u64` per-call and total ceilings lets one proved attenuation
   rule and one transactional reservation engine serve any adapter that can
   deterministically price, execute and reconcile a typed call.

### 3.1 Pure metered grant envelope (`capgate-protocol` / Rattle)

Any hop may carry an optional `MeterBound`:

- `unit: CanonicalName` (opaque canonical tag such as `pod_restart`, `gpu_min`,
  `row`, `egress_kb`, `message`, `write_op` or `usd_cent`),
- `max_per_call: u64` (`> 0`),
- `max_total: u64` (`>= max_per_call`).

Attenuation along edge `parent -> child` requires standard scope, operation and
`[not_before, exp)` containment plus:

1. If `parent` is unmetered, `child` may be unmetered or introduce any valid
   `MeterBound`.
2. If `parent` carries `MeterBound(u_p, c_p, t_p)`, `child` **must** carry
   `MeterBound(u_c, c_c, t_c)` with `u_c == u_p`, `0 < c_c <= c_p` and
   `c_c <= t_c <= t_p`.

In the pure evaluator ([Spec 0002](0002_rattle_migration.md)), evaluation
remains `#[total]` over fixed-width `u64` inputs with zero heap allocation or
ambient I/O:

- A validated non-mutating inspection with adapter-derived `cost == 0` checks
  scope, operation, lifetime, sequence and revocation without consuming quota.
- A metered call with `cost > 0` checks, for every metered hop `i` in `0..=k`,
  that `call.unit == hop[i].unit`, `cost <= hop[i].max_per_call` and checked
  `ancestor_reserved[i] + cost <= hop[i].max_total`, using fixed rejection
  precedence (`UnitMismatch`, then `PerCallLimitExceeded`, then
  `QuotaExceeded`).

### 3.2 Ancestor reservation and cross-branch approval (`capgate-runtime`)

1. **Authorize and reserve (`Tx1`).** Under `BEGIN IMMEDIATE`, evaluate the
   request against current `reserved` totals for every metered hop in the
   chain. Commit the signed `Auth` record, increment `reserved` on every
   metered ancestor hop `i` by `cost` and create the `Pending` attempt
   atomically. An exact retry returns the original receipt without reserving
   again.
2. **Claim and bind idempotency (`Tx2`).** Recheck active epoch, revocation of
   all hops, adapter health and persisted bytes under lock. Derive a
   deterministic `IdempotencyKey` from `(deployment, receipt_id, attempt_id)`,
   persist it with the `Claimed` transition and sign the `Dispatch` record. If
   `Tx2` finds the chain newly revoked or expired, sign `Exec(NotExecuted)`
   and release the `Tx1` reservation in the same transaction.
3. **Settle or lock (`Tx3`).** Convert `reserved` into `settled` on
   `Succeeded`. Release `reserved` **only** when the adapter returns an
   authoritative zero-effect failure (`ConfirmedNoEffect`). If execution times
   out, loses its connection or fails while recording `Tx3`, the attempt
   remains `ExecutionUncertain` (`Unknown` after crash recovery) and **keeps
   its full reservation locked across every metered ancestor hop** until a
   signed reconciliation record resolves it.
4. **Cross-branch $k$-of-$n$ threshold approvals.** Never edit or widen a
   session's restricted chain. Following
   [Spec 0006 §3](0006_dynamic_access_requests.md#authority-across-branches),
   an over-limit request prepares a canonical single-use (`max_seq = 1`)
   approval intent binding the deployment, originating session grant, exact
   typed call bytes, adapter-derived `(unit, cost)`, policy digest and
   deadline. Require $k$ valid signatures from distinct authorized approver
   keys, enforce a durable revocation dependency on both the session grant and
   each approver, and debit the approvers' designated ancestor pool on `Tx1`.
   Count only affirmative decisions. A refusal consumes that reviewer's
   vote and ends a pending request when the remaining eligible reviewers
   can no longer reach the threshold. For a sole reviewer, refusal ends
   the request immediately.

### 3.3 The three-function adapter contract

Every metered adapter—whether local or remote—implements three operations and
keeps any target credentials inside the
[broker boundary](0009_credential_and_network_mediation.md#4-draw-the-trust-boundary-around-the-effect):

1. **`meter(typed_call) -> (CanonicalName, u64)`** — Compute `(unit, cost)`
   purely and deterministically from the parsed `TypedCall`. Reject overflows
   or unrepresentable batch sizes at parse time.
2. **`execute(typed_call, idempotency_key) -> AdapterOutcome`** — Perform the
   confined action using `idempotency_key`, distinguishing `Succeeded(output)`,
   `ConfirmedNoEffect(diagnostic)` (safe to release reserved units) and
   `Uncertain(diagnostic)` (effect may have occurred; keep units locked).
3. **`reconcile(typed_call, idempotency_key) -> ReconcileOutcome`** — Query
   authoritative target state by `idempotency_key` alone—never by fuzzy
   timestamp or description matching—to resolve `Unknown` into `Succeeded` or
   `ConfirmedNoEffect` without repeating the mutation. Both calls report
   `ProviderConflict` if that key identifies different request bytes. This
   is an unresolved outcome. Keep every reservation locked until the
   provider can establish the exact request's result.

| Domain adapter | Example `TypedCall` | Derived `(unit, cost)` | Domain logic kept out of core |
|---|---|---|---|
| **Cluster / compute** | Restart workloads or allocate ephemeral GPUs | `("pod_restart", target_count)` or `("gpu_min", gpus * mins)` | Namespace health, scheduler placement, pod rollout APIs |
| **Data / analytics** | Parameterized read query with explicit `LIMIT` | `("row", limit)` | SQL/query AST restrictions, read-only connection custody |
| **Messaging / paging** | Send customer notice or on-call alert | `("message", recipient_count)` | Template rendering, channel routing, recipient allowlists |
| **Workspace / egress** | Write staged files or export review bundle | `("write_op", 1)` or `("egress_kb", ceil_kb(len))` | Handle confinement (`openat2`), CoW staging ([Spec 0007](0007_reviewable_workspace_changes.md)) |
| **Billing / treasury** | Issue customer credit or bounded payout | `("usd_cent", minor_units)` | Currency catalog, invoice refundable balance, rail settlement |

## 4. Re-derive every debit offline

Connection-local quota tables disappear on close and rebuild from verified
evidence on open. Extend offline verification
([Spec 0010](0010_incident_reconstruction.md)) to replay every metered `Auth`,
`Dispatch`, `Exec` and reconciliation record from genesis, reporting per
metered hop:

- `settled_units` (confirmed `Succeeded`),
- `released_units` (`NotExecuted` and `ConfirmedNoEffect`),
- `unresolved_units` (`Pending`, `Claimed` and unreconciled `Unknown` or `ProviderConflict`),
- `ceiling_units` (`max_total`), failing verification if
  `settled_units + unresolved_units > ceiling_units` at any log index or if
  any recorded cost disagrees with `adapter.meter(typed_call)`.

Refuse to certify remaining capacity or ceiling compliance without
`--require-final-anchor`: a truncated log tail could conceal a settled or
unresolved reservation.

## 5. Acceptance across two distinct adapters

Checked items apply to the isolated pilot only. Its pinned grant tree and
supplemental issuance do not create v1 chains. The production RPC response,
v1 integration and proof obligations are still open.

- [x] Exercise the exact same reservation, threshold-approval and offline
  verification engine against two unrelated adapters in tests (for example, a
  workload-restart fixture metered in `pod_restart` and a row-bounded query or
  credit fixture metered in `row` or `usd_cent`) with zero adapter-specific
  branches in the evaluator or state store.
- [x] Verify attenuation rejections when a child hop omits a parent's meter,
  changes `unit`, widens `max_per_call` or widens `max_total`, while allowing
  an unmetered parent hop to delegate to a metered child hop.
- [x] Issue two sibling child leaves of `max_total = 150` each under one
  `max_total = 200` parent hop. Consume `120` on leaf A and require a `100`
  call on leaf B to deny with `QuotaExceeded`. Disable ancestor-hop debiting
  in a test build and require this test to fail.
- [x] Inject reply loss after `Tx2` on a `150`-unit call under a `200`-unit
  grant. Confirm the caller receives `-32006`, a `100`-unit call on a sibling
  leaf denies while `150` remains unresolved, an identical retry never
  executes twice, and reconciliation resolves the locked units cleanly.
  Disable `Unknown` reservation locking in a test build and require this test
  to fail.
- [x] Complete a `2-of-3` threshold approval for an over-limit call. Confirm
  that duplicate signatures from one approver, a signature from the requester,
  a single-byte parameter edit after approval or revoking the originating
  session before `Tx2` each produce zero downstream effects.
