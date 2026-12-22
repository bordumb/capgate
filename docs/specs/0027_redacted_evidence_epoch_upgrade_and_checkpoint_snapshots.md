# Spec 0027 — Cryptographic omission manifests for redacted audit bundles, cross-schema epoch rotation replay and checkpoint-snapshotted startup

**Status** Complete.

**Evidence** Verified by the end-to-end acceptance and negative-control suite in [checkpoint_snapshots.rs](../../crates/capgate-cli/tests/library/history/checkpoint_snapshots.rs), [redaction.rs](../../crates/capgate-cli/tests/library/history/redaction.rs) and [schema_upgrade.rs](../../crates/capgate-cli/tests/library/history/schema_upgrade.rs) (multi-domain `capgate audit redact --withhold-all-payloads` with raw + lowercase-hex secret-absence scan, `capgate verify-receipt --redacted --require-final-anchor`, `capgate audit explain` with `derived_redacted_report = true`, unredacted `verify-receipt` rejection, deleted/mutated `OmissionEntry` and omitted-record rejection, live `Policy.schema = 1 -> 2` epoch rotation with v1 sequence & tombstone carryover and `EpochError::SchemaDowngrade` rejection, mixed-history `verify-receipt`/`audit explain`/`audit redact`/`policy suggest`/`policy simulate`, and `StateStore::open_existing` vs `StateStore::open_full_genesis` parity with 1-byte `checkpoint_snapshots` and tail-record tamper rejection) plus the bounded `O(tail)` release benchmark in [benchmark_checkpoint_reopen.py](../../scripts/verification/benchmark_checkpoint_reopen.py).

This specification closes three foundational operational and forensic lifecycle
requirements across [Spec 0010](0010_incident_reconstruction.md) and
[Spec 0015](0015_remaining_runtime_gaps.md): shareable redacted incident bundles
with cryptographic omission manifests, continuous `Policy.schema = 1` →
`Policy.schema = 2` epoch-upgrade replay, and `O(tail)` checkpoint-snapshotted
SQLite startup reopen, composing [Spec 0000](0000_design_philosophy.md),
[v1 canonical evidence and checkpoints](0001_initial_spec.md),
[incident reconstruction](0010_incident_reconstruction.md#5-share-a-conclusion-without-sharing-sensitive-payloads),
[bounded runtime history](0015_remaining_runtime_gaps.md) and
[schema v2 composable evidence](0019_schema_v2_composable_protocol.md).

## 1. Three lifecycle promises: share proof without leaking secrets, upgrade epochs seamlessly, and restart fast after a million actions

1. **External incident sharing without raw payload disclosure
   ([Spec 0010 §5](0010_incident_reconstruction.md#5-share-a-conclusion-without-sharing-sensitive-payloads)).**
   > After a suspected credential incident, a security responder needs to prove
   > to a customer or outside counsel that revocation beat dispatch on attempt
   > `t09` and that quota ceilings held—without handing over proprietary source
   > code written in earlier `write_file` calls or unrelated outbound API bodies
   > embedded in signed `AuthRecordBody` evidence. The responder exports a
   > redacted bundle whose withheld `Action` records are replaced by zero-payload
   > hash-linked `redacted_record` stubs accounted for by a digest-pinned
   > `omission-manifest.json`, and the recipient verifies complete hash-chain
   > continuity, all verbatim `ReceiptSigner` signatures (including every
   > `Revoke`, `Dispatch`, `Exec`, `Reconcile` and `Checkpoint` row) and
   > checkpoint anchors offline with standard Apache-2.0 `capgate`.
2. **Continuous cross-schema deployment upgrades
   ([Spec 0010 Status](0010_incident_reconstruction.md)).**
   > A long-running deployment provisioned on `Policy.schema = 1` rotates to
   > `Policy.schema = 2` at Epoch 2 to adopt `Include \ {Excludes}` carve-outs,
   > 2-slot subtree quotas and `ResourcePath` adapters without wiping its audit
   > log or losing pre-upgrade grant tombstones and trust cutoffs.
3. **Sub-second SQLite daemon restarts on million-record local histories
   ([Spec 0015 Status](0015_remaining_runtime_gaps.md)).**
   > A developer workstation or edge enclave accumulates hundreds of thousands of
   > committed log records. Reopening `Gateway<StateStore>` verifies a
   > gateway-signed projection snapshot pinned to the latest anchored
   > `Checkpoint` and replays only the trailing uncheckpointed tail (`O(tail)`),
   > while offline `verify-receipt` continues replaying every record from
   > genesis (`#1`).

Following [Spec 0000 §5](0000_design_philosophy.md#5-put-complexity-where-it-can-be-solved-once),
these three mechanisms stay strictly orthogonal: omission manifests operate on
exported audit bundles without altering live `CAPLOGv1` wire bytes or
`sidecar.bin` epoch history; cross-schema rotation operates on
`effective-intervals.txt` epoch boundaries; and checkpoint snapshots accelerate
local `StateStore` volatile projection recovery without changing `CAPLOGv1` or
offline genesis verification.

## 2. Work backwards from redaction, upgrade and snapshot failure modes

| Failure mode | Required behavior |
|---|---|
| A "redacted" export silently deletes unfavorable `Deny`, `Revoke` or `Exec(Unknown)` log rows, or presents a partial summary as complete primary evidence. | Never delete, renumber, or reorder any row (`1..=head`) in `records.jsonl`. Keep `sidecar.bin` epoch history intact and keep all `Revoke`, `Dispatch`, `Exec`, `Reconcile`, `Checkpoint`, and disclosed `Action` rows as verbatim signed `{"record":"<hex>"}` lines. Replace only withheld `Action` `Auth` rows with zero-payload hash-linked `{"redacted_record":{...}}` stubs recorded 1-to-1 in a digest-pinned `omission-manifest.json`, forbid withholding `Revoke` or `Checkpoint` records, and stamp every verifier output `derived_redacted_report = true` (`DERIVED REDACTED REPORT`). |
| A tampered omission manifest drops or mutates a withheld entry, breaks hash-chain continuity, or hides a withheld action's `Dispatch`/`Exec`/`Reconcile` or quota transition. | Offline verification (`verify-receipt --redacted` and `audit explain`) verifies `manifest_sha512`, `source_head_index`, and `source_head_record_hash`, enforces exact 1-to-1 ordered correspondence between `redacted_record` stubs and `OmissionEntry` items, checks contiguous `previous_record_hash` linkage from `#1` through `#head`, verifies `ReceiptSigner` signatures on every verbatim record (transitively pinning every withheld `record_hash` through subsequent records and final `Checkpoint`/witness anchors), preserves non-leaking `StreamKey` and `TombstoneKey` quota state transitions across withheld `Allow` rows, explicitly lists every withheld row under `withheld_verifications`, and fails closed on any missing, extra, or mismatched entry. |
| Rotating a deployment from `Policy.schema = 1` (Epoch 1) to `Policy.schema = 2` (Epoch 2) accepts a `schema = 2` `AdapterCallV2` during Epoch 1, drops a v1 tombstone across the boundary, or crashes offline replay on mixed record versions. | Enforce active-epoch `Policy.schema` rules at each event's timestamp/epoch, carry all v1 `TombstoneKey` revocations, `historical_trust` cutoffs and leaf sequence streams seamlessly across the `schema = 1 → 2` boundary, and replay mixed v1/v2 `records.jsonl` from genesis without loss. |
| A corrupted or attacker-forged SQLite startup snapshot inflates remaining quota or resurrects a revoked grant on daemon restart. | Authenticate the persisted projection snapshot with a `ReceiptSigner` domain-separated signature (or cryptographic MAC/signature bound to `deployment`, `checkpoint_log_index`, `checkpoint_head_record_hash` and `policy_digest`), verify the matching signed `Checkpoint` record in `log_records` and contiguous `previous_record_hash` linkage across `checkpoint_log_index ..= head`, and fail closed (or require explicit `--verify-from-genesis`) on any mismatch. |

## 3. Normative contracts

### 3.1 Open `RedactedAuditBundle` and `OmissionManifest` (`capgate-crypto`, `capgate-sdk`, `capgate-cli`)

1. **Redacted bundle layout and CLI producer (`capgate audit redact`).**
   Add `capgate audit redact --evidence <SRC_DIR> --trust <TRUST_DIR> --out <DST_DIR> [--keep-path <PREFIX>...] [--keep-receipt <ID>...] [--withhold-all-payloads]`:
   - Replays and verifies `<SRC_DIR>` from genesis first (refusing to redact a
     corrupted or unverified source log!).
   - Copies `sidecar.bin` (the `(PolicyRecord, TrustBundle)` epoch history)
     unmodified and keeps every `Revoke`, `Dispatch`, `Exec`, `Reconcile`,
     `Checkpoint`, and disclosed `Action` row in `records.jsonl` as verbatim
     signed `{"record":"<hex>"}` lines so all verbatim `ReceiptSigner`
     signatures, timestamps, `ExecOutcome` transitions, `Reconcile` records and
     `Checkpoint` anchors remain 100% intact.
   - Replaces only withheld `RequestKind::Action` `Auth` rows (defaulting to
     withholding write/adapter payloads per
     [Spec 0010 §5](0010_incident_reconstruction.md#5-share-a-conclusion-without-sharing-sensitive-payloads))
     with zero-payload, zero-path hash-linked `{"redacted_record":{...}}` stubs
     (`log_index`, `record_hash`, `recorded_at`, `policy_digest`, `signer_kid`,
     `previous_record_hash`, `receipt_id`) plus `omission-manifest.json`
     (`version = 1`):
     - `deployment`, `source_head_index`, `source_head_record_hash`,
       `verifier_version`,
     - ordered `omissions`: `(log_index, record_hash, receipt_id, kind:
       "action_submission" | "output_bytes", action_digest, chain_digest,
       omitted_byte_len, reason, decision, reason_code, backend, host_flags,
       optional non-leaking stream/quota continuity IDs)`,
     - canonical `manifest_sha512` over the canonical manifest body.
2. **Vendor-independent redacted verification (`capgate verify-receipt --redacted` & `capgate audit explain`).**
   - Full unredacted `verify-receipt` without `--redacted` strictly fails closed
     on any bundle containing `redacted_record` entries, continuing to require
     100% of verbatim `ActionSubmission` records for complete independent
     re-evaluation.
   - Under `--redacted` (or when `omission-manifest.json` is present under
     `audit explain`), verifies `manifest_sha512`, `source_head_index`, and
     `source_head_record_hash`; checks contiguous `previous_record_hash` linkage,
     active epoch intervals, and signer cutoffs across `#1..=#head`; verifies
     full `ReceiptSigner` signatures on every verbatim record and
     `--require-final-anchor` / `--witness-proof` anchors; fully replays every
     disclosed action; enforces exact 1-to-1 `(log_index, record_hash,
     receipt_id)` correspondence between `redacted_record` stubs and
     `omission-manifest.json` (forbidding withheld `Revoke`/`Checkpoint` rows
     and cross-checking every verbatim `Dispatch`/`Exec`/`Reconcile` row); and
     outputs `derived_redacted_report: true` (`DERIVED REDACTED REPORT`),
     `disclosed_actions_replayed`, `withheld_actions_commitment_checked`, and
     `withheld_verifications`.

### 3.2 Live `Policy.schema = 1` → `Policy.schema = 2` epoch rotation

1. **Runtime rotation & invariant preservation.**
   Verify and support rotating an active `Gateway<StateStore>` (and
   `StateBackend`) from an Epoch 1 `PolicyRecord` (`schema = 1`) to an Epoch 2
   `PolicyRecord` (`schema = 2`) at scheduled `effective_from`:
   - Before `effective_from`, `Hop.version >= 2` and `AdapterCallV2` (`0x10`)
     fail closed under Epoch 1.
   - At and after `effective_from`, Epoch 2 permits `Hop.version in {1, 2, 3}`,
     `ReadSlice`, `AdapterCallV2` (`namespace_id >= 1`), `expected_pre_state`
     CAS, `effect_digest` and `RecordDomain::Reconcile = 20`, while preserving:
     - contiguous `log_index` and `previous_record_hash` linkage from Epoch 1,
     - all Epoch 1 `tombstones` and `historical_trust` revocation cutoffs,
     - per-`(chain, leaf_kid)` sequence continuity for active v1 grants whose
       validity window spans the epoch rotation.
2. **Mixed-history offline verification.**
   `verify-receipt`, `audit explain`, `audit redact` and `policy suggest/simulate`
   replay mixed `schema = 1` + `schema = 2` bundles across epoch boundaries from
   genesis without manual splitting.

### 3.3 Checkpoint-snapshotted `O(tail)` SQLite startup (`crates/capgate-runtime`)

1. **Signed checkpoint state snapshot.**
   When `Gateway<StateStore>::checkpoint` commits a signed `Checkpoint` at
   `(checkpoint_log_index, head_record_hash)`, atomically persist a canonical
   projection snapshot row (`checkpoint_snapshots`) containing the serialized
   active state projection (`leaf_streams`, `tombstones`, `quota_pools`,
   `active_attempts`, `clock_hwm`, `epoch_digest`) and a `ReceiptSigner`
   signature over `("capgate/state-snapshot/v1\0" || deployment || checkpoint_log_index || head_record_hash || snapshot_sha512)`
   under `DomainId::AuditCheckpoint`.
2. **Bounded `O(tail)` reopen with full-genesis audit mode.**
   - `StateStore::open` verifies the latest anchored snapshot's `ReceiptSigner`
     signature against the trusted gateway public key for that epoch, confirms
     `log_records[checkpoint_log_index]` matches `head_record_hash` and carries a
     valid `Checkpoint` signature, loads the snapshot projection, and replays
     only `log_records` with `log_index > checkpoint_log_index` (verifying
     contiguous `previous_record_hash` linkage across the boundary).
   - Provide `StateStore::open_full_genesis` (and `--verify-from-genesis` CLI
     startup option) performing full `#1..=head` replay, and fail closed with a
     structured `RuntimeError` if a persisted snapshot signature, checkpoint
     record or tail link is invalid or tampered with (never silently ignoring a
     corrupted snapshot table).

## 4. Acceptance and negative-control gates

- [x] **Redacted bundle verification & tamper negative controls.** Run a multi-domain workflow containing synthetic sensitive write payloads, export via `capgate audit redact --withhold-all-payloads`, assert zero secret bytes exist anywhere in `<DST_DIR>`, verify `<DST_DIR>` passes `capgate verify-receipt --redacted --require-final-anchor` and `capgate audit explain` with `derived_redacted_report = true`, and prove negative controls fail closed when: (a) full unredacted `verify-receipt` (without `--redacted`) is run on `<DST_DIR>`, (b) one `OmissionEntry` is deleted or its `action_digest` mutated, or (c) any `Record` row in `records.jsonl` is omitted.
- [x] **Live `schema = 1 → schema = 2` epoch rotation & tombstone carryover.** Provision Epoch 1 (`schema = 1`), execute v1 `read_file`/`write_file` actions, revoke one delegating branch and keep a second v1 grant active across the rotation timestamp into Epoch 2 (`schema = 2`), then execute v1 sequence continuation alongside `Hop.version = 2/3` carve-out, quota, `ResourcePath` and `Reconcile` actions (asserting the Epoch-1-revoked branch still denies in Epoch 2) and verify the unified log from genesis via `verify-receipt --require-final-anchor` and `audit explain`.
- [x] **Bounded `O(tail)` checkpoint-snapshot reopen benchmark & corruption rejection.** Populate a `10,000`-record SQLite `StateStore`, checkpoint at `#9,950`, verify `StateStore::open` produces byte-identical state and decisions to `StateStore::open_full_genesis` while replaying only `50` tail records (`--require-bounded` work/time check against `1,000` vs `10,000` checkpointed history), and prove mutating one byte of `checkpoint_snapshots` in SQLite fails `StateStore::open` closed.
