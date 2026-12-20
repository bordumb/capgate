# Spec 0012 — Runtime ownership and publication

**Status** Complete for the Rust gateway. The remaining lookup and
publication work closed in [0015](0015_remaining_runtime_gaps.md).

**Evidence** The [backlog results](../0012_0014_acceptance.md#evidence-by-backlog-item)
cover ownership, transaction boundaries and recovery. The [follow-up measurements](../0015_acceptance.md)
cover growing epoch histories and repeated exports.

A maintainer changing how a sidecar is published should not need to edit
authorization, dispatch or replay. This continues [0011](0011_refactoring_rules.md)
and keeps the [crate boundaries](0003_cli_sdk_boundaries.md). The following
matrix accounts for every original backlog item. Each row names the acceptance
criteria that close it, including work already delivered in 0011.

| ID | Priority | Original work | Acceptance |
| --- | --- | --- | --- |
| B1 | P0 | Repeated history scans and benchmarks | 12.1 |
| B2 | P0 | Local and remote submission outcomes | 12.2, 13.1 |
| B3 | P1 | Oversized regression tests and reusable fixtures | 14.1 |
| B4 | P1 | Structured domain errors | 13.1, 13.2 |
| B5 | P1 | Attempt states and typed tool calls | 13.3, 13.4 |
| B6 | P1 | Storage and gateway decomposition | 12.3 |
| B7 | P2 | Filesystem and publication duplication | 12.2, 12.4 |
| B8 | P2 | CLI dispatch | 14.2 |
| B9 | P2 | Encoding utilities | 14.3 |

See [0013](0013_domain_types.md) and [0014](0014_adapters_and_tests.md).
See the [acceptance results](../0012_0014_acceptance.md) for measurements and test coverage.
Keep the signed v1 log, CPGE frames, denial precedence, fixture bytes,
per-leaf replay protection, checkpoint debt and process-exit guarantees
unchanged. No change to the proof boundary or permanent storage format.

## 12.1 — Bound work per action

- Authorization, dispatch, revocation and outcome recording must never
  enumerate historical grants, terminal attempts or trust epochs. Read the
  current epoch and look up the presented keys, including all revoke targets.
  Repeat the checks under the dispatch write transaction.
- Preserve the earliest nonzero revocation cutoff and historical role
  exclusion. Rebuild derived data from replay-checked storage at open.
  Test interrupted updates, conflicting owners, rotation and restart. A
  failed storage read must propagate even during dispatch.
- Repeat the [release benchmark](../0011_gateway_history.md) at 100,
  1,000 and 10,000 prior actions. Record median, p95, Rust allocations,
  historical decodes, first and existing exports, and independent startup.
  Require zero historical authorization and trust scans during measured
  actions. Explain storage and cold-path costs. No latency threshold tied
  to one machine.

## 12.2 — One submission lifecycle

- Use one preflight, submission and publication sequence for file, socket
  and local MCP requests. Only a one-shot request finalizes checkpoint debt
  before notifying its observer. Report checkpoint and export independently.
- Compare identical signed inputs on fresh stores. Test allow, denial,
  revocation, exact retry, preflight rejection, failed export after write and
  lost reply. A committed result retains identity, decision, reason, replay
  flag and outcome. Recovery must leave a replacement file untouched.
- Preserve the [compatibility plan](../0011_compatibility.md) and apply the
  additional [migration rules](../0012_compatibility.md) before new formats.

## 12.3 — Decompose by responsibility

- The crate root exposes the API and gateway lifecycle. Separate action
  authorization, dispatch and outcome, revocation, recovery, checkpointing
  and publication. Keep each BEGIN IMMEDIATE and its commit visible to
  the transaction owner. No business decisions move to the CLI.
- Separate epoch history, attempt storage, log access, independent replay,
  export storage and path checks. Keep writer locks and DB opening under
  StateStore. Replay must reconstruct from evidence independently of live
  caches and execution. Exercise corrupt rows, rotation and the full
  [process exit matrix](0004_release_readiness.md#process-exit-matrix).

## 12.4 — Consolidate path and publication rules

- Use one lossless DB companion path builder and one original-pin comparison
  rule. Share canonical pair checks between validation and preflight and
  preserve distinct read-only and halting behavior. Publish through the same
  gateway export operation on every path.
- Cover non-UTF-8 names on Unix, hard links, symlinks, case aliases where
  supported, moved workspaces, missing parents, torn logs, conflicting
  prefixes, exact permissions, anchor failure and checkpoint recovery.
  Keep descriptor reservations and handle-based execution distinct.
