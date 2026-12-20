# Compatibility plan for 0012–0014

Upgrade gateways first and roll clients back first. Keep signed CGIP v2
handshakes and methods 1–5 byte compatible. New clients use methods 6
(action) and 7 (revocation). Older servers reject these methods. Never
retry via another method. No change to the signed action, receipt, v1
fixtures, CPGE or durable schema. Derived trust rows live only on the
writer connection and disappear on close.

Report version 2 keeps the v1 report layout for success. Failure diagnostics
are prefixed by a stable one-byte category. Status 2 retains the original
receipt after publication failure. Status 3 rejects preflight. Status 4
reports a submission error and status 5 carries the authorization receipt
when dispatch or outcome recording could not be confirmed. The latter
is never an assertion of successful execution. Unknown versions and tags
are unusable replies. Retain diagnostic text for humans only.

Existing Rust consumers can keep the public attempt row and raw tool-call
input for signing. Prefer the typed incomplete attempt API and validated
call constructors. Update exhaustive runtime error matches and callers of
JSON reconstruction to accept the validated type. MCP error data is
additive. Keep old error numbers and normal command output. Rebuild clients
when changing Rust library versions. Rollback needs no data conversion.

## Rust migration and diagnostic fields

- Call `StateStore::incomplete_attempts` and match `AttemptPhase`. The old
  `list_incomplete_attempts` row shape remains available for existing readers.
- `ActionBody::call` and classified MCP requests now expose `TypedToolCall`.
  Replace field reads with `operation()`, `resource()` and `content()`.
  For construction pass `None` on reads and lists, or `Some(text)` on
  writes. Use `try_into()` on a raw `ToolCallRecord` before passing it to
  `sign_typed_action` or JSON reconstruction. The byte-oriented SDK signing
  entry and `ActionBody::new` still accept the old record.
- Use `RuntimeError::code()` locally and remotely. An authenticated
  `Remote` error carries a category and display diagnostic. Match
  `ExecutionUncertain` to retain an authorization receipt without
  assuming the write completed. A lost reply has no confirmed receipt.
  Match `CommittedExport` for an already recorded result.
- MCP `error.data.runtime_code` and nested `cause_code` are numeric
  [ErrorCode](../crates/capgate-runtime/src/error.rs) values. For a policy
  denial or an execution result, use the RPC code and the receipt's
  decision, reason and outcome directly. `outcome: null` means no confirmed
  outcome is supplied. Never infer a successful effect from an allow.

## Recovery and failure reporting

Rust consumers matching errors exhaustively must handle `Session`,
`Sidecar` and `ExportConflict`. The latter carries the first conflicting
record number. Sidecar errors retain policy, trust and epoch causes.
The existing numeric State category still covers these errors on the
socket. An uncertain MCP reply now includes the nested `cause_code`.
No signed data, report version or database format changes. CLI clients
using a socket must omit local deployment options, including
`--audience` and `--workspace`. See the [recovery procedure](operations.md#recovery).
