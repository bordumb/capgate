# EE Spec 0005 — Zero-payload RFC 9162 Merkle witness grid, durable SIEM cursor shipping and fleet forensics

**Status** Complete.

**Evidence** Open RFC 9162 witness wire codecs (`CPGW` v1 `WitnessTreeHead`, `CPWP` v1 `WitnessInclusionProof`) and cryptographic inclusion-proof verification (`verify_witness_inclusion_proof`, `build_rfc9162_merkle_tree`) are implemented in Apache-2.0 [`witness.rs`](../../../crates/capgate-protocol/src/witness.rs), [`witness.rs`](../../../crates/capgate-crypto/src/witness.rs), [`evidence.rs`](../../../crates/capgate-sdk/src/evidence.rs), and [`evidence.rs`](../../../crates/capgate-cli/src/evidence.rs) (`capgate verify-receipt --witness-proof --witness-key`), verified standalone in [integration/witness_log.rs](../../../crates/capgate-crypto/tests/integration/witness_log.rs) with zero `ee/` vocabulary. Enterprise zero-payload checkpoint ingestion, committed equivocation alert traps, KMS/local `DomainSigner` epoch sealing, and SLA silence detection are implemented in [`capgate-ee-witness`](../../crates/capgate-ee-witness/src/lib.rs); crash-resumable hash-linked SIEM cursor shipping (`ee_siem_cursors`, `verify_event_stream_continuity`) and multi-deployment `fleet-report` forensics are implemented in [`capgate-ee-siem`](../../crates/capgate-ee-siem/src/lib.rs) and wired into `capgate-ee` ([`main.rs`](../../crates/capgate-ee-cli/src/main.rs), [`witness_siem_cli.rs`](../../crates/capgate-ee-cli/src/witness_siem_cli.rs)), verified end-to-end (including pure-OSS `verify-receipt --witness-proof --require-final-anchor` replay) in [`witness_siem_and_fleet_acceptance.rs`](../../crates/capgate-ee-cli/tests/witness_siem_and_fleet_acceptance.rs).

This specification defines the multi-deployment zero-payload RFC 9162 Merkle
checkpoint witness service, missed-checkpoint silence and equivocation
detection, durable hash-linked SIEM cursor shipping, and multi-deployment fleet
forensic reporting under `ee/`, together with an open canonical witness
inclusion-proof format verifiable offline by the public Apache-2.0 `capgate`
verifier without `ee/`, composing
[EE Spec 0001](0001_enterprise_edition_and_fleet_state.md),
[v1 evidence and offline verification](../../../docs/specs/0001_initial_spec.md),
[incident reconstruction](../../../docs/specs/0010_incident_reconstruction.md#3-work-backwards-from-a-review-without-the-vendor)
and [verifiable event cursors](../../../docs/specs/0017_leaf_streams_and_verifiable_event_cursors.md#3-hash-linked-live-event-cursors-and-signed-checkpoint-frames).

## 1. Anchor fifty deployments without seeing one byte of their data

> An enterprise runs fifty independent `capgate` and `capgate-ee` deployments
> across regulated cloud VPCs and edge sites. Every minute each deployment posts
> only its signed `Checkpoint` head (`deployment`, `log_index`,
> `head_record_hash`) to a neutral Merkle witness service while streaming live
> metadata cursors to the SOC SIEM. The witness never receives a single file
> path, query, user name or payload byte—so compromising the witness discloses
> zero business data—yet the witness signs one RFC 9162 Merkle root per epoch
> (`O(1)` witness signatures for `M` deployments), alerts immediately if any
> deployment forks its history or misses its checkpoint SLA, and returns a
> compact `O(log M)` inclusion proof that an outside auditor verifies offline
> using only the open-source Apache-2.0 `capgate` binary (`rm -rf ee/`).

## 2. Work backwards from witness, truncation and SIEM-shipping failures

| Failure mode | Required behavior |
|---|---|
| A central log aggregator ingests raw execution payloads and becomes a high-value breach and compliance liability. | Accept strictly signed `Checkpoint` records (zero paths, arguments or payloads). Store only `(deployment_digest, deployment_bytes, log_index, record_count, head_record_hash, checkpoint_sig)` in the witness database. |
| A compromised deployment admin rolls back the local database from `#250` to `#210` or presents two different `#250` heads to different auditors (split-view attack). | Enforce monotonic non-forking per-deployment head progression in PostgreSQL (`FOR UPDATE`): if `new.log_index < prev.log_index`, or `new.log_index == prev.log_index && new.head_record_hash != prev.head_record_hash`, reject silent update and persist an immutable signed `WitnessEquivocationAlert`. |
| An attacker crafts an internal Merkle node preimage that collides with a leaf hash (second-preimage tree-height attack). | Use strict RFC 9162 domain separation: prefix every leaf preimage with byte `0x00` and every internal node preimage with byte `0x01`, and verify `leaf_index < leaf_count` against the exact left-complete RFC 9162 binary tree shape. |
| A compromised host blocks outbound checkpoint posts completely so recent records remain unanchored without detection. | Track per-deployment `max_silence_s` SLAs in the witness registry and emit deterministic `MissedCheckpointAlert` records whenever `now - last_checkpoint_at > max_silence_s` ([Spec 0010 §3](../../../docs/specs/0010_incident_reconstruction.md#3-work-backwards-from-a-review-without-the-vendor)). |
| A SIEM shipper crash or downstream HTTP 503 drops or reorders audit events, or an auditor needs an `ee/` binary to verify a witness inclusion proof. | Persist `(deployment, sink_id, last_acked_log_index, last_record_hash)` cursors durably in PostgreSQL, verify `verify_event_stream_continuity` across resume boundaries before shipping, and publish the RFC 9162 `WitnessInclusionProof` verifier directly in Apache-2.0 `capgate-crypto` / `capgate verify-receipt --witness-proof`. |

## 3. Normative contracts

### 3.1 Open RFC 9162 witness inclusion-proof contract (verifiable in Apache-2.0 `capgate`)

Keep the witness proof format open and vendor-independent so `crates/capgate-crypto`
and `capgate verify-receipt --witness-proof <PATH> --witness-key <PUB>` verify
inclusion offline with `ee/` deleted:

```text
deployment_digest = SHA-512("capgate/witness/deployment/v1\0" | deployment_bytes)

WitnessLeafPreimage (137 bytes, zero payload):
  0x00:u8 | deployment_digest:b64 | log_index:u64_le | head_record_hash:b64
LeafHash = SHA-512(WitnessLeafPreimage)

WitnessNodePreimage (129 bytes):
  0x01:u8 | left_hash:b64 | right_hash:b64
NodeHash = SHA-512(WitnessNodePreimage)

WitnessTreeHead:
  magic:b4("CPGW") | version:u16(=1) | witness_id:name | witness_epoch:u64
  | issued_at:time | leaf_count:u32(>0) | root_hash:b64

SignedWitnessTreeHead = Signed(witness_suite, DomainId::AuditCheckpoint, WitnessTreeHead)

WitnessInclusionProof:
  magic:b4("CPWP") | version:u16(=1) | signed_tree_head:blob(SignedWitnessTreeHead)
  | deployment:Deployment | log_index:u64 | head_record_hash:b64
  | leaf_index:u32 | path_len:u8(0..=32) | audit_path:b64[path_len]
```

- Tree topology follows RFC 9162 §2.1.1 (`MTH` over `leaf_count` leaves ordered
  strictly by ascending `deployment_digest` with at most one leaf per deployment
  per `witness_epoch`).
- Offline verification in `capgate-crypto` verifies `SignedWitnessTreeHead`
  under the externally pinned `witness_key` (`DomainId::AuditCheckpoint = 8`),
  checks `leaf_index < leaf_count` and exact RFC 9162 `audit_path` length for
  `(leaf_index, leaf_count)`, recomputes `LeafHash` from the bundle's anchored
  `(deployment, log_index, head_record_hash)`, folds `audit_path` using `0x01`
  left/right parent hashes to match `root_hash`, and treats `(log_index,
  head_record_hash)` as an independently attested external checkpoint anchor
  (satisfying `--require-final-anchor` when `log_index` equals the bundle head).

### 3.2 Enterprise Merkle witness grid & silence/equivocation monitor (`ee/`)

Implement `ee/crates/capgate-ee-witness` and `capgate-ee witness-{serve,register,submit,seal-epoch,alerts}`:

1. **Zero-payload ingestion.** `submit` accepts a deployment's canonical signed
   `Checkpoint` record, verifies its `ReceiptSigner` signature against the
   deployment's pinned `TrustBundle` in `ee_witness_deployments`, rejects any
   non-`Checkpoint` record domain (refusing `Auth`, `Dispatch`, `Exec`, `Revoke`
   or raw bodies), and locks the deployment's witness head row (`FOR UPDATE`).
2. **Rollback & split-view equivocation trap.** If an incoming valid
   `Checkpoint` has `log_index < committed_log_index` or
   `(log_index == committed_log_index && head_record_hash != committed_head_hash)`,
   the witness refuses to overwrite the head, records both conflicting signed
   checkpoints in `ee_witness_equivocations`, and emits an immediate high-severity
   alert.
3. **Epoch sealing & SLA silence detection.** `seal-epoch` snapshots all
   deployments updated (or carried forward) in strictly sorted
   `deployment_digest` order, builds the RFC 9162 `SHA-512` Merkle tree, signs
   `WitnessTreeHead` via `DomainSigner` ([EE Spec 0003](0003_kms_signer_custody_oidc_identity_and_tls_transport.md)),
   persists per-deployment `WitnessInclusionProof` artifacts, and flags every
   registered deployment with `now - last_checkpoint_at > max_silence_s` in
   `ee_witness_silence_alerts`.

### 3.3 Durable SIEM cursor shipper & fleet forensic aggregator (`ee/`)

Implement `ee/crates/capgate-ee-siem` and `capgate-ee {siem-ship,fleet-report}`:

1. **Lossless hash-linked SIEM cursor shipping.**
   - Reads committed log records from `PostgresStateBackend` after
     `ee_siem_cursors.last_acked_log_index` in strict `log_index` order, renders
     payload-free hash-linked cursor frames ([Spec 0017 §3](../../../docs/specs/0017_leaf_streams_and_verifiable_event_cursors.md#3-hash-linked-live-event-cursors-and-signed-checkpoint-frames)),
     verifies `previous_record_hash == cursor.last_record_hash` continuity before
     transmission (halting fail-closed on any gap or hash mismatch!), delivers
     batches to loopback-pinned TLS/HTTP HEC or NDJSON sinks, and advances
     `ee_siem_cursors` only after sink `2xx` acknowledgment.
2. **Multi-deployment fleet report (`capgate-ee fleet-report`).**
   - Aggregates verification health, epoch versions, `quota_pools` utilization,
     locked `Unknown` (`-32006`) attempt counts, latest witness epoch coverage,
     silence/equivocation alerts and SIEM cursor lag across all registered
     deployments in deterministic JSON and human-readable output.

## 4. Acceptance and audit gates

- [x] **Multi-deployment RFC 9162 Merkle witness & zero-payload audit.** Anchor checkpoints from $M \ge 5$ distinct deployments into one witness epoch, verify zero path/argument/payload bytes exist anywhere in witness tables, and verify every deployment's exported bundle + `WitnessInclusionProof` offline using pure Apache-2.0 `capgate verify-receipt --witness-proof --require-final-anchor` with `ee/` deleted (`rm -rf ee/`).
- [x] **Equivocation, second-preimage & silence negative controls.** Prove submitting a rolled-back `log_index` or conflicting `head_record_hash` triggers an immutable `WitnessEquivocationAlert` without overwriting the witnessed head; prove flipping `0x00`/`0x01` domain tags, `leaf_index`, `leaf_count` or any sibling hash fails `verify_witness_inclusion_proof`; and prove exceeding `max_silence_s` emits a `MissedCheckpointAlert`.
- [x] **Crash-resumable SIEM cursor continuity & fleet forensics.** Inject a downstream SIEM sink failure mid-stream, restart `siem-ship`, verify resumption from `ee_siem_cursors` delivers an exact contiguous hash-linked stream passing `capgate_sdk::verify_event_stream_continuity` with zero duplicates, gaps or payload leaks, and verify `capgate-ee fleet-report --json` accurately reports multi-deployment quota locks, witness anchors and SIEM lag.
