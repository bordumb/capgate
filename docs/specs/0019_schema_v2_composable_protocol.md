# Spec 0019 — Schema v2 composable protocol: domain-blind calls, carve-out scopes, subtree quotas, CAS, and effect commitments

**Status** Complete. `Policy.schema = 2` domain-blind `AdapterCallV2` (`tag = 0x10`, `ScopeKind::ResourcePath = 2`), `Hop.version = 2` `Include \ {Excludes}` carve-out narrowing, monotonic 2-slot subtree quota limits and `TombstoneKey` reservation pools (`ReasonCode::QuotaExceeded = 10`), atomic `expected_pre_state` compare-and-swap (`ExecOutcome::PreconditionFailed = 6`), post-mutation `effect_digest` offline verification, and `capgate-runtime` `ResourceAdapter` / `StateBackend` extension seams are implemented and verified across the Rust protocol, crypto, runtime, SDK, and CLI. Rattle `EvaluateActionV2` proof cutover remains tracked separately under [Spec 0002](0002_rattle_migration.md). `Policy.schema = 1` and all v1 wire frames remain unchanged.

**Evidence** [Protocol carve-out, quota, and `EvaluateActionRequestV2` tests](../../crates/capgate-protocol/tests/integration/tool_calls.rs), [end-to-end subtree quota, CAS conflict, write-only `effect_digest`, and two-domain `ResourceAdapter` composition tests](../../crates/capgate-cli/tests/library/sdk/limits_and_resources.rs), and [CLI `schema = 2` grant/CAS/effect workflow tests](../../crates/capgate-cli/tests/integration/gateway_commands.rs) verify `EvaluateActionRequestV2` (`6,224` bytes), `TombstoneKey`-keyed reservation settlement/release/locking across sibling leaves and restarts, open-fd CAS zero-mutation conflict handling, and vendor-independent offline replay.

## 1. One domain-blind protocol for bounded, concurrent, multi-resource work

> Let a team grant `packages/parser` while cryptographically carving out `packages/parser/.env` and `packages/parser/secrets`, cap the entire subagent subtree to 50 operations and 64 KiB of writes, prevent two concurrent workers from overwriting each other's edits, verify a write-only worker's committed artifact without granting it read access, and reuse the exact same grant and replay machinery for non-filesystem adapters.

Extending `capgate-protocol` with tool-specific enums for every new adapter would violate [Spec 0000 §5](0000_design_philosophy.md#5-put-complexity-where-it-can-be-solved-once). Schema v2 (`Policy.schema = 2`) introduces five orthogonal, domain-blind primitives while preserving `Policy.schema = 1` and [v1 vectors](../vectors/README.md) byte-for-byte.

## 2. Normative `schema = 2` primitives

### A. Domain-blind call header and opaque adapter body

Assign `DomainId::EffectDigest = 18`, `DomainId::CallArgs = 19`, and `DomainId::Reconcile = 20` (`RecordDomain::Reconcile = 20`, following `DomainId::ThresholdShare = 17` in [Spec 0018](0018_threshold_quorum_keys.md)), and add `ScopeKind::ResourcePath = 2` (canonical slash-separated `[A-Za-z0-9._-]+` segments disjoint from `ScopeKind::FsPath = 1`).

Under `schema = 2`, `Call` permits legacy filesystem operations `1..=3` (including 12-byte `ReadSlice` on `ReadFile`) and the domain-blind adapter envelope (`tag = 0x10`):

```text
AdapterCallV2 = schema:u16(=2) | 0x10:u8 | namespace_id:u16(>0) | op_bit:u8(0..63)
              | target:Scope(Exact) | has_pre_state:bool | [expected_pre_state:b64]
              | args_digest:b64 | adapter_body:blob(bytes)
```

- `args_digest` MUST equal `D(leaf_suite, CallArgs, adapter_body)`.
- `namespace_id = 1` maps `op_bit` `0 -> read_file` (empty body or 12-byte `ReadSlice`), `1 -> list_directory` (empty body), `2 -> write_file` (supporting arbitrary binary `adapter_body` bytes without UTF-8 restriction and optional `expected_pre_state`). Non-filesystem adapters register distinct `namespace_id >= 2` values over `ScopeKind::ResourcePath` without altering `capgate-protocol`.

### B. Bounded carve-out lattice (`Include \ {Excludes}`)

Version-2 delegation hops (`Hop.version = 2`, valid only under `Policy.schema = 2`) append:

```text
HopV2Ext = namespace_id:u16(>0)
         | exclude_count:u8(0..=4) | excludes:Scope[exclude_count]
         | quota_count:u8(0..=2)   | quotas:(slot_id:u8(0..=1) | max_per_call:u64 | max_total:u64)[quota_count]
```

- `(namespace_id == 1)` MUST equal `(include.kind == ScopeKind::FsPath)`; `namespace_id >= 2` requires `ScopeKind::ResourcePath`.
- Every `ex` in `excludes` MUST match `include.kind`, be strictly sorted by `(match_mode, pattern)` with no pairwise containment redundancy, and satisfy `include.contains(ex) && include != ex` (`Exact` includes always have `exclude_count = 0`, and no hop rule is ever empty).
- Request match predicate: `include.contains(target) && !excludes.any(|ex| ex.contains(target))`.
- Exact tree-interval narrowing law `parent.contains_rule(child)` (checked across every adjacent hop edge):
  1. `parent.namespace_id == child.namespace_id` and `parent.include.contains(child.include)`, AND
  2. For every `p_ex` in `parent.excludes`:
     - If `p_ex` and `child.include` are disjoint (`!p_ex.contains(child.include) && !child.include.contains(p_ex)`), `child` avoids `p_ex`.
     - If `p_ex.contains(child.include)`, `child` lies inside an excluded ancestor zone -> **reject (`Escalation`)**.
     - Otherwise `child.include.contains(p_ex)`, requiring at least one `c_ex` in `child.excludes` with `c_ex.contains(p_ex)`.

### C. Monotonic subtree quota slots and reservation accounting

- Each `QuotaLimit` requires `slot_id in 0..=1`, strictly sorted `slot_id`, and `0 < max_per_call <= max_total`.
- If an ancestor constrains `slot_id`, every descendant hop MUST constrain `slot_id` with `child.max_per_call <= parent.max_per_call` and `child.max_total <= parent.max_total` (`Escalation` on omission or expansion).
- Adapters derive `cost[slot]: u64` deterministically from the validated call; callers never supply cost flags ([Spec 0016 §2](0016_bounded_service_budgets.md#2-work-backwards-from-the-ways-quotas-lie)). For `namespace_id = 1`, `slot 0` counts operations (`1`) and `slot 1` counts payload bytes (`write` byte length or `read_slice.max_bytes`, `0` for `list_directory` and unbounded `read_file` metadata checks).
- Fixed-width `EvaluateActionRequestV2` (`EnvelopeKind::EvaluateActionV2 = 6`, `ACTION_V2_BYTES = 6,224`, leaving CPGE kinds `4` and `5` reserved for [Spec 0002 Stage 2](0002_rattle_migration.md#stage-2--raw-chains-and-sha-512384)) checks for every active hop `i` and constrained slot `s`: `cost[s] <= max_per_call[i][s]` and `checked_add(spent_plus_reserved[i][s], cost[s]) <= max_total[i][s]`, returning `Deny(ReasonCode::QuotaExceeded = 10)` on overflow.
- Runtime and offline replay key quota pools by `TombstoneKey(hop)`:
  - `Allow` reserves `cost` across all metered hops in `Tx1`.
  - `NotExecuted`, `PreconditionFailed`, and `Failed` (`ConfirmedNoEffect`: pre-mutation validation or pre-flight failure before any external write/effect) release the reservation so zero-effect failures cannot burn ancestor budgets.
  - `Succeeded` settles the reservation.
  - `Unknown` (including worker panics or post-mutation uncertainty) and `TimedOut` hold the reservation locked until resolved by appending at most one signed `RecordDomain::Reconcile = 20` record (`Reconcile = Common | auth_receipt_id:id | attempt_id:id | executor_id:name | resolved_outcome:u8 | output_digest:b64 | [1u8 | effect_digest:b64]`), where `resolved_outcome = Succeeded` settles the locked reservation and `resolved_outcome = Failed` (`ConfirmedNoEffect`) releases it (`ProviderConflict` and `StillUncertain` leave the reservation locked).
- Offline cost verification is explicitly two-tiered: `namespace_id = 1` recomputes `cost` purely from the signed call; for `namespace_id >= 2`, `VerifyOptions::adapter_cost_verifiers` / `ReceiptBundle::verify_with_cost_verifiers` enforces deterministic caller-free cost schedules and rejects mismatches, while verifiers run without an adapter cost callback record `req_cost` under `host_assertions` rather than silently claiming independent cost verification. `capgate verify-receipt --json` reports per-grant `quota_pools` (`grant`, `chain_id`, `hop_index`, `namespace_id`, `settled`, `unresolved_reserved`, `released`, `max_per_call`, `ceiling`) and sets `quota_completeness_certified = true` only when `--require-final-anchor` holds with zero unanchored suffix records.

### D. Optimistic compare-and-swap (`expected_pre_state`)

- When `has_pre_state = true`, `expected_pre_state = [0u8; 64]` asserts the target does not exist (create-only), while `D(policy.profile.commitment_suite(), EffectDigest, prior_bytes)` asserts exact prior target state.
- Authorization in CPGE remains independent of mutable disk/provider contents. At execution, a mismatch performs zero mutation and records `ExecOutcome::PreconditionFailed = 6`.

### E. Post-mutation `effect_digest`

- Under `schema = 2`, `ExecRecordBody` may append `1u8 | effect_digest:b64` on `Succeeded` mutations (recording `D(policy.profile.commitment_suite(), EffectDigest, post_state_bytes)`) or `PreconditionFailed` (recording the observed conflicting state digest, or `[0u8; 64]` when absent).
- `output_digest` remains empty on writes so write-only principals receive zero read data, while offline auditors verify post-mutation artifacts via `ReceiptBundle::investigate_with_effects` and `capgate audit explain --effect-for <RECEIPT> --effect <FILE>`, explicitly classified as a signed host/adapter assertion ([Spec 0010 §2](0010_incident_reconstruction.md#2-which-questions-can-we-actually-answer)).

### F. Two narrow runtime extension seams

`capgate-runtime` exposes two domain-blind traits so non-filesystem connectors and multi-replica fleet state backends compose without modifying `capgate-protocol`:

1. `ResourceAdapter` — `namespace_id(&self) -> u16`, `executor_id(&self) -> &str`, deterministic `derive_cost(&self, call: &TypedToolCall) -> Result<[u64; 2], RuntimeError>`, `execute(&self, idempotency_key: &[u8; 32], call: &TypedToolCall, profile: ProfileId) -> AdapterExecOutcome` (enforcing `expected_pre_state` CAS atomically and separating `ConfirmedNoEffect` from `Uncertain`), and `reconcile(&self, idempotency_key: &[u8; 32], call: &TypedToolCall, profile: ProfileId) -> Result<AdapterReconcileOutcome, RuntimeError>` (`Succeeded`, `ConfirmedNoEffect`, `StillUncertain`, `ProviderConflict`).
2. `StateBackend` & `StateWriteTx` — real transactional gateway state seam (`Gateway<S: StateBackend = StateStore>`) decoupling authorization, dispatch claim, outcome recording, reconciliation, revocation, recovery, and event streaming from embedded SQLite (`StateStore`) so multi-replica serialized fleet backends compose without touching `capgate-protocol` or `Gateway` business logic.

## 3. Two-adapter composition check

| Primitive | Filesystem adapter (`namespace_id = 1`) | Non-filesystem service / query adapter (`namespace_id >= 2`) |
|---|---|---|
| `AdapterCallV2` | Binary `write_file` and `ReadSlice` over `FsPath` | Canonical RPC or parameterized query over `ResourcePath` |
| `Include \ {Excludes}` | `packages/parser` minus `packages/parser/.env` | `v1/tenants/acme` minus `v1/tenants/acme/iam` |
| Quota slots `0..=1` | `slot 0` = op count, `slot 1` = I/O bytes | `slot 0` = call count, `slot 1` = rows or work units |
| `expected_pre_state` | Atomic create-only or SHA-512 file CAS before write | Upstream `If-Match` / row-version CAS before mutation |
| `effect_digest` | Post-`fsync` written file digest for write-only dropboxes | Canonical upstream version/object commitment without readback |
