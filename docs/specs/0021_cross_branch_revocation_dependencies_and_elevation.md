# Spec 0021 — Cross-branch revocation dependencies and dynamic access elevation

**Status** Complete.

**Evidence** Cross-branch revocation, quota isolation, dynamic access CLI, and multi-chain keyring tests ([access_requests.rs](../../crates/capgate-cli/tests/library/linked_grants/access_requests.rs) and [revocation.rs](../../crates/capgate-cli/tests/library/linked_grants/revocation.rs)), [`HopV3Ext` and `TombstoneDependency` wire codec](../../crates/capgate-protocol/src/codec.rs), [chain, Stage 2, and offline replay verification](../../crates/capgate-crypto/src/verify.rs), [SQLite `Tx1`/`Tx2` revocation checks](../../crates/capgate-runtime/src/state/backend.rs), [`AccessStore` and `CapabilityKeyring` SDK modules](../../crates/capgate-sdk/src/access.rs), and [`capgate access` / `--depends-on` CLI subcommands](../../crates/capgate-cli/src/access.rs) verify `Hop.version = 3` (`1..=4` strictly sorted `160`-byte `TombstoneDependency` entries), monotonic `parent.deps ⊆ child.deps` inheritance, asymmetric cross-branch fate sharing across root and leaf revocations in `Tx1`, `Tx2` pre-dispatch recheck (`NotExecuted`) and offline `verify-receipt` / `audit explain` replay, per-hop `Spec 0019` quota pool isolation, single-key and `ThresholdV1` quorum dynamic access elevation across `FsPath` (`namespace_id = 1`) and `ResourcePath` (`namespace_id = 2`), and fail-closed `AmbiguousChainRoute` multi-chain selection.

This specification defines cryptographic cross-branch revocation dependencies
(`Hop.version = 3` under `Policy.schema = 2`), unambiguous multi-chain keyring
routing, and the vendor-independent CLI/SDK dynamic access elevation workflow,
fulfilling the cross-branch lifecycle of
[Spec 0006](0006_dynamic_access_requests.md) while preserving the fixed
`6,224`-byte `EvaluateActionRequestV2` evaluator contract of
[Spec 0019](0019_schema_v2_composable_protocol.md) and the domain-blind boundary
of [Spec 0000 §5](0000_design_philosophy.md#5-put-complexity-where-it-can-be-solved-once).

## 1. Grant temporary cross-branch help that dies when the session dies

> Alice's review session holds a grant restricted to `src/auth`. Halfway through
> investigating a callback bug, the session hits `ResourceDenied` on
> `src/payments/stripe.rs`. Alice requests a 5-minute read of that single file;
> the payments authority issues a supplemental leaf grant for Alice's session
> key without widening her `src/auth` chain or restarting her session. Two
> minutes later, Alice revokes her `src/auth` session and closes her laptop. The
> supplemental `src/payments/stripe.rs` grant becomes invalid in the exact same
> revocation state transition—yet had the payments owner revoked only the
> supplemental grant instead, Alice's `src/auth` session would keep running
> uninterrupted.

A grant over `src/auth` cannot attenuate to `src/payments/stripe.rs`. The
supplemental grant must originate from an authority covering `src/payments`
(`chain_id_B != chain_id_A`). Without a cryptographic link in the signed hop,
revoking session `A` leaves supplemental grant `B` alive until its `exp` timer
runs out. Binding `A`'s lineage tombstones directly into `B` solves cross-branch
fate sharing once in `capgate-protocol` and `capgate-crypto` for every resource
adapter.

## 2. Work backwards from cross-branch failure modes

| Failure mode | Required behavior |
|---|---|
| An operator revokes the originating session grant, and the worker continues reading via a supplemental cross-branch grant. | Embed the depended-on branch's `TombstoneDependency` keys inside the signed `Hop.version = 3` body and check the union of own-hop tombstones and dependency tombstones on `Tx1`, `Tx2` dispatch claim and offline replay. |
| A delegating intermediate hop carries a cross-branch dependency, and a child hop drops it to sever fate sharing with the originating session. | Enforce monotonic dependency inheritance (`parent.deps ⊆ child.deps`) across every adjacent delegation edge. Omitting any inherited dependency fails chain verification fail-closed. |
| Appending cross-branch tombstones onto `VerifiedChain.tombstones` shifts per-hop quota indices or mistakenly debits the originating branch's quota pool. | Keep `VerifiedChain.tombstones` strictly 1-for-1 with the chain's own `0..hops.len()` hops for [Spec 0019](0019_schema_v2_composable_protocol.md) quota pools, store cross-branch dependencies in `dependency_tombstones`, and feed `revocation_tombstones() = tombstones ∪ dependency_tombstones` exclusively into revocation checks. |
| Zero-dependency hops have two valid encodings (`Hop.version = 2` vs `Hop.version = 3` with `dep_count = 0`). | Require `dep_count in 1..=4` whenever `Hop.version == 3`. Hops without cross-branch dependencies MUST use `Hop.version = 2` (or `1` under `schema = 1`). |
| A recursive scan generates hundreds of alerts, or a caller combines `READ` from chain `A` with `WRITE` from chain `B` in one call. | Keep denials immediate and non-blocking; enter an access request only on explicit request commands with deterministic coalescing; select exactly one complete chain per action and reject ambiguous overlapping routes without unioning masks. |

## 3. Normative contracts

### 3.1 `Hop.version = 3` canonical encoding and monotonic inheritance

Under `Policy.schema = 2`, assign `HOP_VERSION_V3 = 3` and
`MAX_HOP_DEPENDENCIES = 4`. A version-3 hop encodes the exact `Hop` base fields
([Spec 0001 §4.A.3](0001_initial_spec.md#a3-delegation-and-proof-of-possession))
followed by `HopV2Ext` ([Spec 0019 §2.B](0019_schema_v2_composable_protocol.md#b-bounded-carve-out-lattice-include--excludes))
followed by `HopV3Ext`:

```text
HopV3Ext = dep_count:u8(1..=4) | deps:TombstoneDependency[dep_count]

TombstoneDependency (fixed 160 bytes):
  root_kid:b32 | chain_id:id | parent_kid:b32 | previous:b64 | revocation_id:id
```

1. **Canonical uniqueness.** `dep_count` MUST lie in `1..=4` (`dep_count == 0`
   is rejected as non-canonical). Entries in `deps` MUST be strictly sorted in
   lexicographical byte order of their `160`-byte encoding with no duplicates,
   all `ObjectId` fields (`chain_id`, `revocation_id`) MUST be non-zero, and no
   entry may carry `chain_id == hop.chain_id` (intra-chain ancestor cascade is
   already automatic).
2. **Deployment binding & trusted root check.** Each `TombstoneDependency`
   expands to `TombstoneKey { deployment_bytes: hop.deployment.to_bytes(),
   root_kid, chain_id, parent_kid, previous, revocation_id }`. `verify_chain`
   requires `Hop.version == 3` only when `epoch.policy.schema >= 2`.
3. **Monotonic inheritance across hops.** For every edge `i - 1 -> i`, if hop
   `i - 1` carries `deps_{i-1}`, then hop `i` MUST satisfy `deps_{i-1} ⊆ deps_i`
   (and therefore also use `Hop.version = 3`, capped at `MAX_HOP_DEPENDENCIES =
   4`). Dropping an ancestor's `TombstoneDependency` fails `verify_chain` with
   `CryptoError::InvalidDelegation`.
4. **Evaluator invariance and symmetric revocation.** `EvaluateActionRequestV2`
   remains fixed at `6,224` bytes: `state_revoked` is already a single Boolean
   derived by checking whether **any** `TombstoneKey` in
   `chain.revocation_tombstones()` (`own_hop_tombstones ∪ dependency_tombstones`)
   is active in the state backend (`Tx1` and `Tx2` pre-dispatch recheck) or in
   the replayed tombstone set during offline `verify_log_from_genesis`. Revoking
   any depended-on hop tombstones that key and immediately causes actions on the
   dependent cross-branch chain to evaluate to `DENY / REVOKED`; revoking the
   dependent chain tombstones only its own hop and leaves the depended-on chain
   unaffected.

### 3.2 Dynamic access request lifecycle and multi-chain keyring routing

Provide domain-blind cross-branch issuance, request management and routing in
`capgate-sdk` and `capgate-cli`:

1. **Tethered grant issuance (`--depends-on <CHAIN_PATH>`).** Extend
   `capgate grant` and `capgate attenuate` (plus SDK builders) with repeatable
   `--depends-on <CHAIN>` flags (`1..=4` distinct hop dependencies; by default
   binding the target chain's leaf tombstone—or selected ancestor—and clamping
   `exp <= min(requested_exp, depended_chain_effective_exp)` so supplemental
   authority never outlives the session it assists).
2. **Explicit dynamic access workflow (`capgate access`).** Implement a local
   authenticated request store and CLI subcommands matching
   [Spec 0006 §§1–3](0006_dynamic_access_requests.md#1-keep-the-review-moving):
   - `capgate access request`: binds deployment, policy digest, originating
     session `.cap` chain (with leaf PoP signature), requested `namespace_id`,
     `op_mask`, exact `ResourceScope`, requested max duration and untrusted
     escaped `reason`; coalesces identical pending requests and rejects
     rate-limit floods.
   - `capgate access inspect` / `status`: displays authenticated requester,
     originating lineage, target operation/scope, clamped deadline ceiling and
     explicit stage (`Pending`, `ApprovedIssued`, `Installed`, `Denied`,
     `Expired`, `Cancelled`) outside the agent transcript.
   - `capgate access approve` / `deny`: verifies separate approver authority
     (`approver_kid != requester_leaf_kid` and disjoint RFC 10073 components)
     over an authorized issuing branch (supporting both single-key delegators
     and `ThresholdV1` detached intents), clamps duration, mints a non-delegating
     (`can_delegate = false`) `Hop.version = 3` chain tethered via
     `TombstoneDependency` to the originating session chain, and records
     installation separately from issuance.
3. **Unambiguous multi-chain selection in `CapabilityKeyring`.** When a caller
   keyring holds multiple active chains for `(namespace_id, requested_caps,
   target_resource)`:
   - Never union capability masks across distinct chains.
   - Prefer an `Exact` include match over a `PrefixSubtree` match, and a deeper
     canonical prefix (`a/b/c` over `a/b`) when strictly ordered.
   - If two distinct non-expired chains tie at identical specificity for the
     same `(namespace_id, target_resource, requested_caps)`, fail closed with an
     explicit `AmbiguousChainRoute` error rather than guessing.

## 4. Acceptance and negative-control gates

- [x] **Asymmetric cross-branch fate sharing.** Issue primary session chain `A` (`src/auth`) and supplemental `Hop.version = 3` chain `B` (`src/payments/stripe.rs`, depending on `A`): prove revoking `B` denies `B` (`Revoked`) while `A` continues succeeding, and revoking `A` (at root or leaf hop) immediately causes `B` to fail with `DENY / REVOKED` in both live gateway execution (`Tx1` and `Tx2`) and offline `verify-receipt` replay.
- [x] **Monotonic inheritance & canonical encoding negative controls.** Reject `Hop.version = 3` with `dep_count = 0`, unsorted/duplicate dependencies, `dep_count > 4`, self-lineage dependency, or a child hop that omits one of its parent's `TombstoneDependency` entries.
- [x] **Quota isolation across tethered branches.** Prove actions executed under supplemental metered chain `B` debit `B`'s `TombstoneKey` quota pools without corrupting or shifting `A`'s per-hop quota pools, and verify `capgate verify-receipt --json` reports accurate per-grant `quota_pools` for both lineages.
- [x] **Two-domain dynamic elevation & keyring routing.** Exercise the identical `access request -> inspect -> approve` and multi-chain `CapabilityKeyring` routing flow for both a filesystem exact read (`namespace_id = 1`, `FsPath`) and an unrelated non-filesystem adapter call (`namespace_id >= 2`, `ResourcePath`), including coalescing of duplicate requests, self-approval rejection, deadline clamping to session `A`'s `exp`, and fail-closed rejection on tied ambiguous routes.
