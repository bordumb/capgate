# Acceptance results for specs 0012–0014

The [backlog](specs/0012_runtime_boundaries.md) maps nine issues to eleven
criteria. This report covers the Rust reference gateway on macOS arm64.
See the [upgrade and rollback plan](0012_compatibility.md) before deploying
mixed client and gateway versions. Upgrade gateways first.

## Evidence by backlog item

| Item | Criteria | What was verified |
| --- | --- | --- |
| B1 · History | 12.1 | The [trust index](../crates/capgate-runtime/src/state/trust.rs) and [ownership index](../crates/capgate-runtime/src/state/ownership.rs) serve key lookups under the writer transaction. Tests cover lookup failure, rollback, conflicting owners, earlier revocation cutoffs and restart. Measurements follow below. |
| B2 · Submission | 12.2, 13.1 | [Publication tests](../crates/capgate-runtime/src/recovery_tests/publication.rs) compare identical signed requests on fresh stores, including allow, revocation, denial and exact retries. Receipt IDs remain stable within each store. Preflight rejection, lost reply, failed export and interrupted outcome recording have distinct recovery checks. |
| B3 · Isolation | 14.1 | All 27 CLI and 46 runtime integration test names from the baseline remain. The suites now have 31 and 68 tests. [CLI fixtures](../crates/capgate-cli/tests/integration/fixtures.rs) stop at the requested stage. [Runtime fixtures](../crates/capgate-runtime/tests/integration/fixtures.rs) can create a workspace without a signed action. Each replay corruption has its own fresh snapshot. |
| B4 · Errors | 13.1, 13.2 | [Signed reports](../crates/capgate-runtime/src/transport.rs) preserve categories for both request kinds even when diagnostics change. Tests reject invalid tags, flags, lengths, versions and trailing bytes. [MCP](../crates/capgate-runtime/src/mcp.rs) distinguishes denial, failed execution, committed export failure and uncertainty. |
| B5 · Domain types | 13.3, 13.4 | [Recovery tests](../crates/capgate-runtime/src/recovery_tests.rs) check both incomplete phases, malformed metadata, index upgrade and recovery after process exit. [Call tests](../crates/capgate-protocol/tests/integration/tool_calls.rs) cover all three operations, exact scopes, schema, content, UTF-8, byte limits and trailing data. |
| B6 · Runtime ownership | 12.3 | The [gateway](../crates/capgate-runtime/src/lib.rs) separates authorization, dispatch, revocation, checkpointing, publication and recovery. [Independent replay](../crates/capgate-runtime/src/state/replay.rs) checks the stored log at open. The process-exit matrix checks durable state, recovered outcomes and offline verification. |
| B7 · Files and publication | 12.2, 12.4 | [Path checks](../crates/capgate-runtime/src/state/paths.rs) preserve non-UTF-8 names. Tests cover links, case aliases on supporting volumes, missing parents, moved roots, permissions, conflicting exports, torn tails, original pins and anchor failures. The [submission sequence](../crates/capgate-runtime/src/operations.rs) keeps checkpoint and export results separate. |
| B8 · CLI | 14.2 | [Dispatch](../crates/capgate-cli/src/main.rs) routes to command handlers. [Argument tests](../crates/capgate-cli/tests/integration/command_options.rs) cover help, version, unknown commands, duplicate and missing options, unexpected arguments and integer overflow. Invalid invocations leave the output directory empty. |
| B9 · Encodings | 14.3 | [Hex vectors](../crates/capgate-protocol/tests/integration/vectors.rs), [JSONL framing](../crates/capgate-runtime/src/state/exports.rs) and [JSON reconstruction](../crates/capgate-runtime/src/classifier.rs) check canonical output. The independent v1 fixture generator and six bidirectional OpenSSL interop vectors passed. |

## Release benchmark

Each row measures the next 20 signed reads at the given history size.
Submission times are in milliseconds. Allocations and ownership decodes
are means per action. Trust scans are totals across all 20 actions.

| Prior actions | Revision | Median | p95 | Rust allocations | Historical authorizations decoded | Trust scans |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 100 | 40a0305 | 1.170 | 1.374 | 565 | 0 | 100 |
| 100 | 79f3d01 | 1.086 | 1.201 | 546 | 0 | 0 |
| 1,000 | 40a0305 | 1.224 | 1.323 | 565 | 0 | 100 |
| 1,000 | 79f3d01 | 1.124 | 1.240 | 546 | 0 | 0 |
| 10,000 | 40a0305 | 1.201 | 1.384 | 565 | 0 | 100 |
| 10,000 | 79f3d01 | 1.057 | 1.231 | 546 | 0 | 0 |

The [earlier change](0011_gateway_history.md) removed the ownership
scan. The remaining five historical trust queries per action fell to zero.
The connection now holds one temporary trust row per distinct trusted key
in addition to the ownership rows. Reopening rebuilds both after checking
the stored evidence. Rotation still checks history.

### Whole-log operations in milliseconds

| Prior actions | Revision | First export | Existing export | Reopen |
| ---: | --- | ---: | ---: | ---: |
| 100 | 40a0305 | 41.3 | 31.8 | 50.4 |
| 100 | 79f3d01 | 22.4 | 17.4 | 50.0 |
| 1,000 | 40a0305 | 222.2 | 187.7 | 422.5 |
| 1,000 | 79f3d01 | 42.3 | 26.9 | 415.3 |
| 10,000 | 40a0305 | 2,013.9 | 1,703.6 | 4,169.9 |
| 10,000 | 79f3d01 | 232.0 | 121.2 | 4,089.1 |

Export and independent replay still scale with the log. A one-shot CLI
submission pays the open cost. These timings cover one Apple M1 Max,
macOS 27.4, Rust 1.94.0, a cooperative gateway and a fixed two-hop
Ed25519Compat chain. They exclude client signing, network transport and
per-action export. The counters cover the known history queries. This
workload does not estimate costs for a growing key population.

Run the current [benchmark driver](../scripts/verification/benchmark_history.py)
from a checkout containing both revisions. The bounded check fails on
any historical decode or trust scan in a measured batch, before rounding.

```sh
python3 scripts/verification/benchmark_history.py 40a0305
python3 scripts/verification/benchmark_history.py 79f3d01 --require-bounded
```

## Verification scope

- Both debug and release workspace runs passed 159 tests each with the
  Node proxy enabled. The CLI and runtime integration suites also passed
  serially. The malformed-option and lost-tombstone checks ran individually.
- Formatting, strict Clippy, dependency boundaries, client model tests,
  license inventory, compliance tests and split-gateway verification passed.
- An older CLI completed the demo against the new gateway and verified all
  eight records through the final anchor. A new CLI submitting to an older
  gateway exited with code 2. The attempts, action ID and log tables stayed
  empty. No automatic fallback occurred.
- Linux isolation and enforcement need a Linux run of this revision.
  These results cover the Rust implementation. They make no new claim
  about the verified evaluator.
