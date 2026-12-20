# Spec 0015 — Bounded lookups, retries and publication

**Status** Complete for bounded request lookups, retry outcomes and audit
publication. Full startup replay and external file reads still scale with history.

**Evidence** See the [acceptance results](../0015_acceptance.md) for SQLite work
counts and failure cases, and the [reopen benchmark](../0011_gateway_history.md#reopen-memory-after-pr-5)
for the memory cost of independent verification.

[0012–0014](../0012_0014_acceptance.md) measured a fixed epoch history.
The counters missed the log head's lookup by policy digest. This spec
closes the remaining B1, B2, B3, B4 and B7 gaps against baseline
`b33c231`. Preserve [0001](0001_initial_spec.md) §§4.D–E, independent
replay, process exits, checkpoint debt, principal checks and fixture bytes.

## 15.1 · B1 · Bound history work

- Provision and reopen must support an indexed lookup of the log head's
  policy, including after rotation and upgrade. Verify the chosen SQLite
  plan. Preserve the digest check against replayed evidence.
- Measure 100, 1,000 and 10,000 prior epochs independently of action count.
  Compare median and p95 lookup times and SQLite work before and after.
  Test actual statements for scans, including one outside the old string
  counters. Fail the bounded check on growth from a linear lookup. Repeat
  the existing release action benchmark with the history guard enabled.
- Report startup and publication separately. Full replay on open, history
  checks at rotation and validation of external bytes remain required.

## 15.2 · B2 · Make retries and partial failures unambiguous

- Exact authorized retries return the same ID and decision, replay flag and
  recorded terminal outcome, including Failed, NotExecuted and Unknown.
  Never return old output bytes or execute again. Denial and revocation have
  no execution outcome. Verify library and socket behavior, restart,
  recovery, rollback and unchanged replacement files.
- Store derived outcomes only on the writer connection, rebuilt from
  independently checked Exec records. Update them in the terminal
  transaction. Missing terminal evidence must fail closed.
- Local and remote CLI calls use one receipt and error presentation path.
  Keep receipt output and exit conventions. Surface simultaneous export,
  checkpoint and output failures together. Retain the committed receipt
  when export fails. A replay cannot become a fresh successful tool result.

## 15.3 · B4 · Preserve causes

- Checkpoint publication errors retain index, hash, publication progress
  and a typed cause through Error::source. Preserve both causes when
  persisting checkpoint debt also fails.
- Replace text matching for runtime decisions on epoch roles, component
  ownership, windows, replay, attempt states and publication failures with
  typed reasons. Keep diagnostics for humans. Test variants and nested
  causes, including changed diagnostics. Keep existing numeric report
  categories and MCP errors compatible.

## 15.4 · B3 · Isolate regressions

- Separate independent permission, key, gateway, provision, checkpoint and
  alias checks. Build only the credentials or records a check needs.
  Keep multi-step tests for actual recovery and end-to-end histories.
  Replace remaining runtime assertions on error prose with structured
  matches. Preserve equivalent coverage and run focused, serial and
  parallel suites.

## 15.5 · B7 · Share publication work

- Use one bounded JSONL prefix comparison for preflight and publication.
  Preserve unrelated-file rejection, conflicting-prefix halts, pins,
  exact tail repair, permissions, link checks and durable writes.
  Share ordinary private file validation across publication paths.
- Reuse verified complete rows on repeated exports. Validate external
  bytes again before appending, including changes between preflight and
  publication. Test same-length edits, truncation, replacement, restart,
  incorrect tails, extra records and read-only preflight. Prove unchanged
  prefixes skip historical database rows. Measure existing exports.

## Compatibility and verification

The digest index is additive and older writers maintain it automatically.
Volatile projections disappear on close. No new signed bytes or durable
outcome columns. Keep legacy socket methods 1–5 unchanged. Methods 6–7
already encode optional outcomes. Older gateways may omit a replayed
outcome. Upgrade gateways first. Rust callers matching errors exhaustively
must handle the new reasons and publication sources. Roll back clients
before gateways. Never retry automatically after an uncertain reply.

Run formatting, strict Clippy, debug and release workspace tests, vectors,
split-gateway demo, packaging, compliance, interoperability and Linux CI.
Record evidence and outstanding platform limitations.
