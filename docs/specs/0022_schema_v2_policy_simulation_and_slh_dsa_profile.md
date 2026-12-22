# Spec 0022 — Schema-v2 policy discovery, counterfactual quota simulation and FIPS 205 `SlhDsaShake256f`

**Status** Complete.

**Evidence** Pure FIPS 205 `SLH-DSA-SHAKE-256f` (`SuiteId::SlhDsaShake256f = 4`, `64`-byte public key, `49,856`-byte signature, pure `ctx = C(d)` over `T(4, d, P)`, `SHA-512` commitments) and opt-in `ProfileId::StatelessHash = 4` are implemented in [lib.rs](../../crates/capgate-protocol/src/lib.rs), [codec.rs](../../crates/capgate-protocol/src/codec.rs), [stage2.rs](../../crates/capgate-protocol/src/stage2.rs), [slh_dsa.rs](../../crates/capgate-crypto/src/slh_dsa.rs) and [suite.rs](../../crates/capgate-crypto/src/suite.rs) (verified with pinned deterministic vectors, bidirectional byte-for-byte OpenSSL 4.1.1 interoperability, Stage 2 `MAX_STAGE2_SUBMISSION_BYTES` and gateway `MAX_RECORD_BYTES` pre-commit bounds, and mutation negative controls). Schema-v2 policy suggestion (`format = 3`, `Include \ {Excludes}` inventory carve-out synthesis, hop-by-hop `--within-grant` ceiling validation, strict `--allow-unanchored-suffix` opt-in with straddling-task rejection, per-session empirical 2-slot `QuotaLimit` synthesis), stateful per-`GrantId` reservation counterfactual simulation (`evaluate_action_v2` with `ReasonCode::QuotaExceeded` / `ResourceDenied` breakdown, `NewAllow` reservation accounting and exact first divergence) and unsigned `UnitCatalog` annotations across `policy suggest`, `policy simulate`, `verify-receipt` and `audit explain` are implemented in [units.rs](../../crates/capgate-sdk/src/policy/units.rs), [filesystem.rs](../../crates/capgate-sdk/src/policy/filesystem.rs), [tasks.rs](../../crates/capgate-sdk/src/policy/tasks.rs), [policy.rs](../../crates/capgate-sdk/src/policy.rs) and [policy.rs](../../crates/capgate-cli/src/policy.rs), and verified across both `FsPath` (`namespace_id = 1`) and `ResourcePath` (`namespace_id = 2`) domains in [stateless_hash_signatures.rs](../../crates/capgate-cli/tests/library/policy/stateless_hash_signatures.rs) and [suggest_and_simulate.rs](../../crates/capgate-cli/tests/library/policy/suggest_and_simulate.rs).

This specification extends offline policy suggestion and counterfactual
simulation ([Spec 0008](0008_policy_discovery_and_simulation.md)) to full
`Policy.schema = 2` evidence logs—including `ScopeKind::ResourcePath`,
`Include \ {Excludes}` carve-outs, 2-slot subtree quotas and human-readable unit
catalogs—and activates `SuiteId::SlhDsaShake256f = 4` (pure FIPS 205
`SLH-DSA-SHAKE-256f`) under an explicit opt-in stateless-hash cryptographic
profile (`ProfileId::StatelessHash = 4`), preserving all existing v1/v2 wire
frames and profiles `1..=3` unchanged.

## 1. Two long-horizon promises: right-size `schema = 2` grants and remove lattice assumptions at the root

1. **Policy right-sizing across metered adapters.**
   > Our triage role holds `prod/checkout` with a `200`-unit budget because
   > nobody knew its steady-state envelope. Replay last week's verified
   > `schema = 2` bundles, recommend the narrowest scope (including carve-outs
   > for sensitive subtrees from an authorized inventory) and empirical per-call
   > / total quota ceilings without treating denied probes as legitimate demand,
   > and show the exact first divergence—with readable unit names—on held-out
   > sessions before we rotate policy.
2. **Stateless hash-based root of trust.**
   > A 10-year archive or regulated deployment wants its offline `Root` anchor
   > (and optional long-lived `ReceiptSigner`) backed purely by SHAKE256
   > hash-preimage security (FIPS 205 `SLH-DSA-SHAKE-256f`) with zero structured
   > lattice assumptions, while still delegating day-to-day worker leaves to
   > compact `HybridEd25519MlDsa65` (`1`) or `Cnsa2MlDsa87` (`2`) keys.

Following [Spec 0000 §5](0000_design_philosophy.md#5-put-complexity-where-it-can-be-solved-once),
policy right-sizing and key-bound suite selection stay orthogonal: simulation
reuses the live `evaluate_action_v2` rules and offline replay state without
inventing a parallel policy engine, display unit names live in an unsigned
catalog outside fixed CPGE bytes, and `SuiteId::SlhDsaShake256f = 4` plugs into
the closed key-tagged suite table under a dedicated `ProfileId` so existing
deployments see zero behavioral drift.

## 2. Work backwards from misleading simulations and large-signature pitfalls

| Failure mode | Required behavior |
|---|---|
| `policy suggest` includes denied probes, `PreconditionFailed` conflicts or `ConfirmedNoEffect` errors when synthesizing scope or quota ceilings. | Synthesize candidate scopes and quota ceilings strictly from verified, checkpoint-anchored `Succeeded` (and explicitly flagged unresolved `Unknown`) operations for an authenticated principal/role mapping. Keep denials, failures and unanchored suffix records in separate diagnostic buckets. |
| `policy simulate` checks path prefixes on `schema = 2` logs while ignoring carve-out exclusions or cumulative 2-slot quota exhaustion. | Replay candidate constraints through the exact `evaluate_action_v2` rules and `TombstoneKey` reservation lifecycle (`Allow` reserve, `Succeeded` settle, `ConfirmedNoEffect` release, `Unknown` lock, `Reconcile` resolve), reporting exact `ReasonCode::QuotaExceeded` or `ResourceDenied` first divergence. |
| Operators misread raw `slot 0` / `slot 1` integers across multiple adapters, or someone embeds variable-length unit strings into `EvaluateActionRequestV2`. | Keep wire hops and `EvaluateActionRequestV2` (`6,224` B) domain-blind; accept an optional unsigned `UnitCatalog` (`(namespace_id, slot_id) -> unit_name`) in `verify-receipt`, `audit explain` and `policy suggest/simulate` for human and JSON display. |
| Enabling `SuiteId::SlhDsaShake256f = 4` (`49,856`-byte signatures) silently widens `ProfileId::Default = 1` or overflows `ThresholdV1` / `MAX_CHAIN_BYTES` (`131,072` B) / `MAX_RECORD_BYTES` (`262,144` B). | Keep `ProfileId` `1`, `2` and `3` unchanged (rejecting `SuiteId = 4`); gate `SuiteId = 4` behind `ProfileId::StatelessHash = 4`, forbid `SuiteId = 4` as a member inside `ThresholdV1`, and fail closed on `MAX_CHAIN_BYTES` or `MAX_RECORD_BYTES` budget overflow before commit. |

## 3. Normative contracts

### 3.1 Schema-v2 policy suggestion, counterfactual simulation and unit catalogs

Extend `capgate-sdk::policy` and `capgate policy suggest` / `capgate policy
simulate`:

1. **Verified baseline & domain partitioning.** Replay every training or
   held-out bundle from genesis via `verify_log_from_genesis` (with optional
   adapter cost verifiers per [Spec 0019 §2.C](0019_schema_v2_composable_protocol.md#c-monotonic-subtree-quota-slots-and-reservation-accounting)).
   Exclude unanchored suffix records from `suggest` recommendations while
   disclosing uncovered index ranges, and partition demand strictly by
   `(namespace_id, ScopeKind)` and pinned subject/role identity—never mixing
   `FsPath` (`namespace_id = 1`) with `ResourcePath` (`namespace_id >= 2`).
2. **Deterministic scope, carve-out and quota proposals (`suggest`).**
   - Deduplicate retries by logical operation + target resource.
   - Prefer exact single-resource grants when observed demand touches one
     resource (or emit bounded per-chain candidates where `CapabilityKeyring`
     routes unambiguously per [Spec 0021](0021_cross_branch_revocation_dependencies_and_elevation.md)).
   - When proposing a common `PrefixSubtree` alongside an authorized snapshot
     inventory (`--inventory <PATH>`) listing sensitive or untouched subtrees,
     compute up to `MAX_HOP_EXCLUDES = 4` canonical sorted non-redundant
     `excludes` (`Include \ {Excludes}`) minimizing excess exposed objects while
     intersecting any supplied issuer ceiling (`--within-grant <CHAIN>`).
   - For each active adapter slot `s in 0..=1` with observed non-zero cost,
     compute empirical `max_per_call = max(succeeded_or_unresolved_cost[s])` and
     `max_total = max_per_session(settled[s] + unresolved[s])`, reporting zero
     headroom explicitly so the human reviewer chooses any safety margin.
3. **First-divergence counterfactual replay (`simulate`).**
   - Hold recorded actions, timestamps, revocations, CAS outcomes and adapter
     costs fixed; evaluate each comparable action under the candidate
     `(include, excludes, op_mask, quotas)` constraint using the identical
     narrowing, carve-out and reservation state rules as live execution.
   - Report `unchanged_allow`, `unchanged_deny`, `new_deny` (broken down by
     `ReasonCode`, including `QuotaExceeded` and `ResourceDenied`), `new_allow`,
     `incomparable`, and the exact **first divergence** (`bundle`, `log_index`,
     `receipt_id`, `prior_decision -> simulated_decision`), labeling all
     comparisons after the first divergence as independent single-event
     questions rather than a true future execution trace
     ([Spec 0008 §3](0008_policy_discovery_and_simulation.md#3-work-backwards-from-a-trustworthy-comparison)).
4. **Unsigned display `UnitCatalog`.** Support `--unit-catalog <TOML|JSON>`
   mapping `(namespace_id: u16, slot_id: u8) -> canonical_unit_name` (built-in
   default `(1, 0) -> "operations"`, `(1, 1) -> "bytes"`) across `policy
   suggest`, `policy simulate`, `verify-receipt` and `audit explain`. Unknown
   `(namespace_id, slot_id)` pairs display neutrally as `slot_0` / `slot_1`.

### 3.2 Pure FIPS 205 `SuiteId::SlhDsaShake256f = 4` and `ProfileId::StatelessHash = 4`

Activate the reserved row in [Spec 0001 §4.A.1](0001_initial_spec.md#a1-encoding-and-profiles):

| ID | Suite | Public bytes | Signature bytes | Commitment hash |
|---|---|---:|---:|---|
| `4` | `SlhDsaShake256f` | `64` | `49,856` | `SHA-512` (`HashAlgId::Sha512 = 1`) |

1. **Transcript and pure FIPS 205 signing/verification.** `SuiteId = 4` signs and
   verifies the canonical length-delimited transcript `T(4, d, P)` using pure
   FIPS 205 `SLH-DSA-SHAKE-256f` (`SLH-DSA.Sign` / `SLH-DSA.Verify`) with
   11-byte application context `ctx = C(d)` (`b"capgate/v1" || d:u8`). Pre-hashed
   `HashSLH-DSA` is forbidden. Key identifiers follow `kid(K) = D(4, KeyId, K)[0..32]`
   using `SHA-512`.
2. **Opt-in `ProfileId::StatelessHash = 4`.**
   - `ProfileId::Default (1)`, `ProfileId::Cnsa2 (2)` and
     `ProfileId::Ed25519Compat (3)` remain unchanged and MUST reject `SuiteId =
     4` in all roles and edges.
   - `ProfileId::StatelessHash = 4` uses commitment hash `SHA-512` (`SuiteId = 4`)
     for `trust_digest`, `policy_digest` and `EffectDigest`, permits base suites
     `{4, 1, 2}` across `Root`, `ReceiptSigner`, delegating hops and leaf
     `ActionPoP`, permits downward post-quantum delegation edges `(4, 4)`,
     `(4, 1)`, `(4, 2)`, `(1, 1)`, `(2, 2)` and `(2, 1)`, and permits
     `SuiteId::ThresholdV1 (5)` on `Root` and delegating hops strictly over
     compact member base suites `{1, 2}` (every `(parent_base, child_base)` pair
     checked against `StatelessHash.allows_edge`).
   - `ThresholdPublicKeyPayload` continues to reject `SuiteId = 4` members so
     `ThresholdV1` key (`35..=10,374` B) and signature (`66..=18,513` B) bounds
     in [Spec 0018](0018_threshold_quorum_keys.md) remain invariant.
3. **Fail-closed frame budgets.** Chain construction, Stage 2 `EvaluateRawChainV2`
   encoding and `Auth` / `Revoke` record serialization enforce existing
   `MAX_CHAIN_BYTES` (`131,072` B) and `MAX_RECORD_BYTES` / `MAX_PAYLOAD_BYTES`
   (`262,144` B) limits prior to commit, returning structured `ProtocolError`
   on oversize multi-hop `(4 -> 4 -> 4)` chains while allowing deep `(4 -> 1 ->
   ... -> 1)` chains across all `1..=8` hops.

## 4. Acceptance and negative-control gates

- [x] **Schema-v2 suggestion & probe immunity across two domains.** Run `policy suggest` and `policy simulate` over verified `schema = 2` histories for both filesystem (`namespace_id = 1`, carve-outs + byte quotas) and a non-filesystem service/query adapter (`namespace_id >= 2`, `ResourcePath` + unit quotas): prove injected `Deny` and `ConfirmedNoEffect` probes never widen suggested scopes or quota ceilings, unanchored suffix events are excluded from suggestions, and tightening a quota surfaces the exact `ReasonCode::QuotaExceeded` first divergence with `UnitCatalog` labels.
- [x] **Pure FIPS 205 `SlhDsaShake256f` vector & interop verification.** Pin deterministic `SLH-DSA-SHAKE-256f` signing/verification vectors over `T(4, d, P)` with `ctx = C(d)`, rejecting 1-bit public-key/signature mutations, wrong `DomainId` contexts and truncated/trailing signature bytes.
- [x] **Profile isolation & downward PQ agility.** Verify an end-to-end `ProfileId::StatelessHash = 4` gateway + offline `verify-receipt` workflow with an `SlhDsaShake256f (4)` Root delegating to a `HybridEd25519MlDsa65 (1)` (and `Cnsa2MlDsa87 (2)`) leaf, and assert fail-closed rejection when `SuiteId = 4` is presented under `ProfileId` `1`, `2` or `3`, when an upward `(1 -> 4)` or `(2 -> 4)` edge is attempted, when `SuiteId = 4` is placed inside `ThresholdV1`, or when a 3-hop `(4 -> 4 -> 4)` chain exceeds `MAX_CHAIN_BYTES`.
