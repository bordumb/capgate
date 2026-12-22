# Spec 0013 — Domain errors, attempts and tool calls

**Status** Complete for the Rust APIs, signed socket reports and MCP adapter.

**Evidence** See [B2, B4 and B5 in the acceptance report](../0012_0014_acceptance.md#evidence-by-backlog-item),
[tool-call tests](../../crates/capgate-protocol/tests/integration/tool_calls.rs) and
[retry and failure coverage](../0015_acceptance.md).

A caller must know whether it can act on a response without interpreting
diagnostics. This closes B2, B4 and B5 in the [backlog](0012_runtime_boundaries.md).
Follow the [compatibility plan](../0012_compatibility.md).

## 13.1 — Stable failure categories

- Assign closed, explicit codes to runtime failure categories. Preserve
  nested causes for failed publication and uncertain submission. Distinguish
  checkpoint debt, pending work, caller mismatch and ID reuse from other
  conflicts. Never derive codes from error text.
- A signed socket reply must preserve the same category as the library for
  both actions and revocations. Cover preflight, publication after commit,
  ordinary failure and uncertain execution. Reject unsupported versions,
  unknown codes, malformed flags, invalid lengths and trailing bytes.
  Never resubmit on rejection or reply loss. Exercise old and new peers.
- A failure after authorization while claiming dispatch or recording the
  outcome must preserve the receipt and explicitly report uncertainty.
  Test an interrupted outcome write and recovery with no duplicate effect.

## 13.2 — Presentation boundaries

- Keep the CLI's exit conventions. MCP data must carry a stable code for
  submission errors and structured receipt fields for denial, execution
  failure and committed export failure. Preserve existing numeric RPC
  codes, request IDs and successful tool output. An uncertain submission
  ends the session. Test with different diagnostics for the same category.

## 13.3 — Attempts

- Expose a typed incomplete attempt API. Pending carries no execution
  metadata. Claimed requires a canonical executor and nonnegative start.
  Reject incompatible rows before dispatch or recovery appends evidence.
  Re-read the attempt inside the transaction. Recover pending as
  NotExecuted and claimed as Unknown. Keep the legacy projection at the
  public compatibility boundary only.
- Run the invalid-row, pending-upgrade and process-exit regressions. Check
  both typed states directly and preserve independent terminal replay checks.

## 13.4 — Tool calls

- Make the validated call immutable. Construct it at strict JSON, CLI,
  signing and signed-byte boundaries. Require v1 schema, an exact canonical
  resource and the complete encoded size bound. Read/list forbid content.
  Write requires explicit UTF-8 including the empty string.
- Execution and downstream JSON reconstruction consume only validated
  values. Never forward the original JSON or reparse a validated action
  to recover its call. Preserve exact signed evidence for dispatch.
- Test all three operations, invalid schema, subtree, invalid UTF-8,
  forbidden content, omitted write content, maximum length and overflow.
  Compare deterministic bytes against v1 vectors and reject trailing bytes.
