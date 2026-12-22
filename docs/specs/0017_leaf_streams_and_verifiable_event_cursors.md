# Spec 0017 — Leaf-grant stream identity and verifiable event cursors

**Status** Complete. Intermediate delegators can fan out multiple attenuated grants to a single caller leaf key with independent sequence streams and shared ancestor cascade revocation, and `--events-jsonl` emits contiguous hash-linked cursors with signed checkpoint frames.

**Evidence** [Intermediate keyring fan-out and subtree revocation tests](../../crates/capgate-cli/tests/integration/mcp_proxy.rs), [SDK keyring fan-out tests](../../crates/capgate-cli/tests/library/sdk/keyrings.rs) and [hash-linked event cursor and checkpoint continuity tests](../../crates/capgate-cli/tests/integration/evidence.rs) exercise both contracts end to end.

## 1. Delegate two narrow tasks from one team grant

> I hold one team grant over `services`. I want to issue my coding worker two narrow grants—one over `services/checkout/tax` and one exact grant for `services/docs/RELEASE_NOTES.md`—without going back to the offline root key or generating a separate worker identity per file. While it runs, my supervisor should watch a live receipt feed and prove that no event was dropped.

Under the initial [Spec 0001 §4.D.2](0001_initial_spec.md#d2-state-and-dispatch) stream tuple `(deployment, root_kid, chain_id, leaf_kid)`, attenuating two sibling grants from one intermediate chain to the same `leaf_kid` collided on `chain_id`. Callers either widened authority to a common parent directory, asked the root authority to mint separate root lineages, or multiplied leaf keypairs. Meanwhile, an out-of-band monitor reading `--events-jsonl` lacked `log_index`, hash links and live checkpoint frames, preventing loss detection across restarts or direct task-range indexing for [policy simulation](0008_policy_discovery_and_simulation.md).

## 2. Separate lineage revocation from leaf stream serialization

Lineage revocation and per-grant sequence serialization change for different reasons ([Spec 0000 §5](0000_design_philosophy.md#5-put-complexity-where-it-can-be-solved-once)):

- **Lineage tombstones (`TombstoneKey`)** keep `(deployment, root_kid, chain_id, parent_kid, previous, revocation_id)`. Revoking any ancestor hop tombstones that hop and atomically invalidates every descendant branch attenuated beneath it.
- **Leaf sequence streams (`StreamKey`)** replace bare `chain_id` uniqueness with the terminal hop commitment:

```text
terminal_hop_digest = D(last_issuer_suite, HopDigest, signed_hops[last])
StreamKey = (deployment, root_kid, chain_id, terminal_hop_digest, leaf_kid)
```

Every minted hop carries a fresh 128-bit `revocation_id` and its issuer's signature, so `terminal_hop_digest` uniquely identifies each attenuated leaf grant even when multiple grants share `root_kid`, `chain_id`, an intermediate parent prefix and `leaf_kid`.

- Each distinct leaf grant starts at `seq = 1` and advances independently on `Allow`.
- Exact duplicate leaf grants in a caller keyring remain rejected.
- No CPGE wire byte or Rattle evaluator predicate changes: `EvaluateActionRequestV1` already receives scalar `(state_seq, action_seq)` and `chain_digest`.
- **Two-adapter check:** The same `StreamKey` lets a filesystem lead fan out `services/checkout/tax` and `services/docs/RELEASE_NOTES.md` to one worker key, and lets a database or RPC supervisor fan out `catalog/products` (read) and `catalog/audit_events` (append) from one parent grant to a single hardware-bound worker key without domain fields in stream state.

## 3. Hash-linked live event cursors and signed checkpoint frames

When `capgate serve --events-jsonl <PATH>` is enabled, the gateway emits one LF-terminated JSON object per committed SQLite log record in strict `log_index` order, never including `write_file` content or raw caller secrets:

- Every frame carries `kind` (`"action"`, `"revoke"`, `"dispatch"`, `"exec"`, or `"checkpoint"`), `log_index`, `recorded_at`, `record_hash` (`D(signer_suite, RecordDigest, raw_record)`), and `previous_record_hash`.
- `"action"` frames additionally carry `receipt_id`, `decision`, `reason`, `operation`, `path`, `chain_id`, `terminal_hop_digest`, `leaf_kid` and `seq`.
- `"dispatch"` and `"exec"` frames carry `auth_receipt_id`, `attempt_id`, `executor_id` and (for `"exec"`) `started_at`, `outcome` and `output_digest`.
- `"revoke"` frames carry `receipt_id`, `decision`, `reason`, `chain_id`, `hop_index` and `issuer_kid`.
- `"checkpoint"` frames (emitted on periodic auto-checkpoints and clean daemon shutdown) carry `record_count`, `head_record_hash`, `anchor_line` (`"<log_index> <record_hash>"`), and `signed_record_hex` (the complete signed `Checkpoint` record, which contains no sensitive payload).

An out-of-band verifier (`capgate_sdk::verify_event_stream_continuity`) checks strictly contiguous `log_index` progression, `previous_record_hash == prior.record_hash` linkage across every frame, and cryptographic `ReceiptSigner` validity over every `"checkpoint"` frame against the pinned gateway public key and deployment.
