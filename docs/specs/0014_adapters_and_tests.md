# Spec 0014 — Test isolation, CLI dispatch and encodings

**Status** Complete for the v0.1 adapters and test suites.

**Evidence** See [B3, B8 and B9 in the acceptance report](../0012_0014_acceptance.md#evidence-by-backlog-item),
[isolated CLI regressions](../../crates/capgate-cli/tests/integration/command_options.rs)
and [serial and parallel test results](../0015_acceptance.md).

Closes B3, B8 and B9 in the [backlog](0012_runtime_boundaries.md).
Preserve the public command vocabulary, streams, flag rules, exit codes and
canonical [fixture bytes](../vectors/README.md).

## 14.1 — Isolated regressions

- Group runtime and CLI tests by behavior with reusable fixture modules
  and private, fresh state. Split independent checks that still share a
  long scenario. Retain histories needed for rotation, checkpoint debt,
  recovery, replay and the full end-to-end workflows.
- A flag or path regression must run without unrelated signed workflows.
  Reuse setup for related publication and gateway tests. Keep process-wide
  directory changes serialized. Preserve every prior assertion or an
  equivalent stronger check.
- Run individual regressions, then both integration suites serially and
  in parallel. Verify no original test disappears without a named replacement.

## 14.2 — Command dispatch

- Keep the entry point responsible for process I/O and exit status.
  Dispatch by command to focused handlers. Each option schema has one
  owner. Keep flag parsing separate from operation execution. Libraries
  own signing, admission, dispatch, verification and publication.
- Exercise help, version, unknown commands, missing arguments, duplicate
  options, unexpected flags and numeric overflow. Invalid input must exit
  nonzero before creating artifacts. Retain the full CLI, library parity
  and split gateway tests.

## 14.3 — Shared canonical encodings

- Use the protocol's single lowercase hex codec for Rust payloads, IDs,
  digests, fixtures and temporary suffixes. Share canonical JSONL record
  formatting between preflight and publication. Share JSON string escaping
  and RPC ID formatting between reconstruction and MCP replies. Keep the
  independent fixture generator and distinct JSON Unicode parser.
- Test empty input, every byte, malformed hex, controls, quotes, backslashes,
  Unicode and exact JSONL framing. Run the release protocol suite, vector
  generator check and split gateway demo.
