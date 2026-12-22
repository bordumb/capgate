# Spec 0011 — Refactoring rules

**Status** Complete for the original refactoring backlog. Apply the
[per-change checklist](#4-acceptance-for-each-change) to every future refactor.

**Evidence** See the [submission and reopen measurements](../0011_gateway_history.md),
[publication and recovery tests](../../crates/capgate-runtime/src/recovery_tests/publication.rs)
and [follow-up acceptance results](../0015_acceptance.md).

This applies the [maintainability rules](../../AGENTS.md#maintainability)
to existing code. A maintainer should be able to change one rule, run its
tests in isolation and know which callers could observe a difference.

> A write succeeded, but the audit export failed. Can my client tell me
> what happened without asking me to run the write again?

The [library](../../crates/capgate-runtime/src/operations.rs) and
[current socket methods](../0012_compatibility.md) preserve the committed
receipt when publication fails. Legacy methods retain their original error
format. A lost reply leaves execution uncertain.

## 1. The rule

**Name the problem, capture the behavior, then change one responsibility
at a time.** Each change should leave a smaller surface to understand or
measurably reduce work. File length alone is a reason to investigate.

Start with a characterization test at the caller's boundary. For a bug,
add a failing regression test and isolate the fix from mechanical moves.
Keep each step independently reviewable and reversible.

Preserve [v1](0001_initial_spec.md), [fixture bytes](../vectors/README.md),
[proof obligations](0002_rattle_migration.md) and the
[library boundaries](0003_cli_sdk_boundaries.md). Changes to public APIs,
IPC formats or durable schemas need a separate compatibility plan covering
existing clients, stored data and rollback.

## 2. Rules for common anti-patterns

| Signal | Rule | Evidence |
| --- | --- | --- |
| A module changes for several unrelated reasons | **Single responsibility.** Extract a cohesive operation behind a narrow interface. Keep transaction ownership visible. | A change to export formatting leaves authorization and dispatch untouched. |
| Adapters repeat a business decision | **Single source of truth.** Put the decision in the runtime. Keep independent replay separate from live execution. | Equivalent local and remote requests produce the same decision, reason and outcome. |
| Strings and optional fields encode a lifecycle | **Make invalid states unrepresentable.** Parse storage and wire values into enums and validated types. | A claimed attempt requires an executor and start time. Inconsistent rows fail during decoding. |
| A caller must parse an error message | **Structured errors.** Preserve causes, receipt identity and partial outcomes. Format messages at the presentation boundary. | Changing the wording leaves caller behavior unchanged. |
| One request revisits the entire history | **Bound hot-path work.** Measure reads, decoding and allocations as history grows. Preserve required checks at dispatch. | A benchmark and work counts show how cost changes with history size. |
| A regression lives inside an unrelated scenario | **Test isolation.** Share fixtures and give each behavior a named test. Keep end-to-end tests for cross-component guarantees. | The regression runs alone, in any order, with fresh state. |

## 3. Apply the rules in priority order

### P0 — Preserve the result of a committed action

Exercise a successful write followed by export failure through the library,
socket and MCP paths. Compare it with a failure before authorization and
a lost reply. A caller receiving a committed result must be able to recover
the receipt ID, decision, execution outcome and publication status without
parsing prose. Preserve uncertainty when the reply is lost. Verify that
recovery never repeats the write.

Keep the existing wire contract during extraction. Deliver any new remote
result encoding as a versioned change with mixed-version tests.

### P0 — Remove repeated history scans

Benchmark a long-lived release-mode gateway at 100, 1,000 and 10,000 prior
authorizations. Hold the operation, chain depth, suite and machine constant.
Report median and p95 latency, historical records decoded per action and
the cost of exports separately. Measure startup replay independently.

Trace [ownership lookups](../../crates/capgate-runtime/src/state.rs) during
authorization and dispatch. With a fixed chain and key set, neither lookup
should decode a growing number of historical records. If introducing a
derived index, update it atomically with the log and reconcile it against
independent replay on restart. Test interrupted updates and disagreement
before accepting traffic.

### P1 — Improve the code around each change

Split the relevant [runtime](../../crates/capgate-runtime/tests/integration/gateway_workflow.rs)
and [CLI](../../crates/capgate-cli/tests/integration/gateway_commands.rs) scenarios first.
Preserve the original assertions and any history a scenario depends on.
Then extract the affected state transitions, storage or publication logic.
Remove redundant encode/decode cycles only where a validated type already
guarantees the same invariants.

## 4. Acceptance for each change

Use a fresh copy of this checklist for each change.

- [ ] Identify the affected behavior, its owner and the test that protects it.
- [ ] Compare identical signed inputs against equivalent initial state.
      Compare deterministic bytes exactly and fresh values by meaning.
- [ ] Exercise relevant failures from the [process exit matrix](0004_release_readiness.md#process-exit-matrix).
      Preserve denial precedence, checkpoint coverage and the distinction
      between authorization and execution.
- [ ] Run the applicable [CI checks](../../.github/workflows/ci.yml) and the
      split gateway demo for IPC or MCP changes. Record any coverage gaps.
- [ ] For performance work, report before and after results under the same
      conditions and explain any cost shifted to startup, storage or export.
