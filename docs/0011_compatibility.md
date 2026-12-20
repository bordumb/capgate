# Spec 0011 compatibility plan

Upgrade the gateway first. Keep the signed CGIP v2 exchange, sequence
lookup and original action and revocation methods (2 and 3) byte compatible.
Older clients retain their existing error handling. New clients request
methods 4 and 5 with the same signed submission payload and require a
version 1 publication report. An older gateway rejects either method before
dispatch. Never retry with a different method after rejection or reply loss.

The signed response header still echoes the method. The report begins
with version 1 and a one-byte status. Status 0 skips publication, 1 adds
a little-endian u64 record count, and 2 adds a diagnostic blob for failed
publication. Each is followed by the original action reply body. Status 3
is a preflight rejection with only a diagnostic blob. Reject unknown tags,
versions and trailing bytes. Diagnostics are for display only.

Keep the existing Rust submission signatures. Report methods expose the
publication result separately. Convenience methods return CommittedExport
on partial success. Downstream exhaustive RuntimeError matches must cover
preflight rejection and an uncertain submission. MCP adds JSON-RPC error
data to distinguish these cases. On uncertainty reconcile with retained
evidence before taking further action. A missing reply never proves failure.

Roll back clients before servers. Preserve the v1 signed log, evaluator
frames, fixtures and SQLite table layouts. Rebuild any connection-local ownership
index from verified records on every open. Closing the connection discards
it, so rollback requires no data migration.

Check old requests against the new handler, new requests against the old
method set, and compare the same signed write on fresh equivalent stores.
Exercise preflight failure, committed export failure, reply loss and restart
with a changed target to detect any second execution.

## Follow-up for the admission scan

The [ownership benchmark](0011_gateway_history.md) still showed 6.143 ms median latency at 10,000
authorizations. Admission also counts unfinished attempts by scanning all
terminal rows. Add a SQLite partial index on incomplete receipt IDs. This is
the only durable addition to the original plan. No columns, rows, signed
bytes or schema version change. Install it during provisioning and on first
open after successful replay. Compare its contents to a table scan under the
writer lock before admitting traffic. Fail closed on storage errors or
disagreement. SQLite maintains the index with each attempt transaction.

Older gateways can read and update indexed databases unchanged. Leave the
index in place on rollback. For an exact schema rollback, stop the gateway
and drop only the capgate_incomplete_attempts index. A later upgrade rebuilds
it from the verified table. Test opening an unindexed store with a pending
attempt, then recovery, and rerun the process exit matrix.
