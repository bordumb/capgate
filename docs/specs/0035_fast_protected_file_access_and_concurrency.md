# Spec 0035 — Fast protected file access and non-blocking gateway concurrency

**Status** Complete.

**Evidence** Verified on Linux (Ubuntu x86_64/ARM64 Enforced FUSE CI on revision `44b93a2`,
17/17 checks green) and macOS ARM64 by unit and integration tests in
[exports.rs](../../crates/capgate-runtime/src/state/exports.rs),
[tests.rs](../../crates/capgate-cli/src/enforced_session/tests.rs)
(`embedded_open_time_auth_cuts_ipc_and_enforces_zero_window_revocation_and_expiry`,
`metered_filesystem_grant_enforces_exact_quota_on_open_handles`),
[concurrency.rs](../../crates/capgate-cli/tests/library/concurrency.rs)
(`slow_adapter_does_not_block_reads_or_revokes_and_rejects_duplicate_inflight_retry`,
`concurrent_serve_respects_exact_max_requests_limit_under_burst`),
[protected_session_mutations.py](../../scripts/verification/protected_session_mutations.py),
and the live stress runner (`scripts/stress/run.sh --trial crowd --size short --verify-negative-controls --strict-exit`
and `--trial constant-breakage`, gated in [.github/workflows/ci.yml](../../.github/workflows/ci.yml)).

This specification addresses two independent operational bottlenecks exposed by the
[everyday work stress test](0032_everyday_work_stress_test.md) (§2 and §4.4):

1. Protected Linux file access becomes impractically slow across real repositories and
   degrades linearly as the audit log grows.
2. A single slow external adapter call or a flood of malformed socket connections stalls
   reads and revocations for every other caller on the same gateway.

It builds on [Spec 0000](0000_design_philosophy.md),
[transparent file access](0005_transparent_filesystem.md),
[export prefix verification](0015_remaining_runtime_gaps.md),
[enforced Linux sessions](0026_linux_enforced_fuse_sessions_and_hot_reload.md),
[outbound channels](0031_outbound_channels_for_enforced_sessions.md) and
[everyday work stress testing](0032_everyday_work_stress_test.md).
No signed grant, protocol wire format, evaluator rule or stored record schema changes.

---

## 1. Opening scenes

### Scene A — Searching a real folder without waiting minutes

> I start a protected session on `src/` and search across hundreds of files.
> The search finishes in seconds instead of minutes, and stays just as fast after
> thousands of operations. If I revoke the session while a program still holds an
> open file descriptor, its very next `read(2)` or `write(2)` fails immediately
> with `EACCES`.

### Scene B — One slow or abusive caller never blocks the room

> Ten agents share one gateway and one \$100 connector budget. One agent triggers
> a 20-second billing call and another floods malformed frames at the socket.
> Fast local reads and an urgent `capgate revoke` still finish in milliseconds,
> and the shared \$100 ceiling still holds to the cent.

### What this version promises

- **Bounded export verification cost.** Live gateway requests verify the external
  `audit.jsonl` copy in `O(1)` between full byte-0 scans, while full byte-0 scans
  run at gateway/session start, at gateway/session end, and whenever the file doubles
  in size.
- **Zero-window revocation and expiry on open handles.** Opening a file authorizes and
  logs it once; subsequent reads/stats on that open handle avoid redundant IPC
  round-trips while keeping kernel page/attribute caching disabled (`FOPEN_DIRECT_IO`,
  `attr_timeout = 0`, `entry_timeout = 0`). The instant a grant or tethered dependency
  is revoked or expires, the very next operation on every affected handle returns
  `EACCES` with zero stale time window.
- **Non-blocking adapter execution and flood resilience.** External adapter calls execute
  outside the serialized gateway state mutex on a bounded worker pool after
  `Authorization` + `DispatchClaimed` / quota reservation are durably committed. Local
  reads and revocations proceed without waiting on slow upstream calls, duplicate
  in-flight retries never double-execute, and malformed socket floods cannot starve
  authenticated callers or revocations.

### What this version explicitly trades off

- **Delayed detection of mid-file host tampering on the JSONL copy.** Between full byte-0
  scans (start, end, and 2× size doublings), an edit made by the owner's own account to an
  older line in the external `audit.jsonl` copy is detected at the next doubling or at
  session end rather than on the next single request. The authoritative signed SQLite log
  is unaffected, the protected session cannot reach either file, and any tail edit,
  truncation, or inode replacement is still caught immediately and durably halts admissions.
- **Per-open rather than per-chunk audit granularity on embedded enforced reads.** On an
  embedded enforced session, opening a file emits a signed authorization/read record;
  subsequent chunk reads on that already-authorized handle check synchronous liveness
  without emitting separate per-chunk log entries. External `--socket` sessions retain
  synchronous gateway verification so split-custody revocations also have zero stale window.

---

## 2. Separate mechanisms (Spec 0000 §5)

These three mechanisms change for different reasons and stay decoupled:

| Mechanism | Owner | Changes when |
|---|---|---|
| Incremental JSONL export verification | `capgate-runtime` (`state/exports.rs`, `publication.rs`, `operations.rs`) | Audit publication or halt semantics change |
| Open-time FUSE authorization & zero-window liveness | `capgate-cli` (`enforced_session/`) | Enforced session VFS or handle lifecycle changes |
| Three-phase non-blocking gateway dispatch & socket pool | `capgate-runtime` (`authorization.rs`, `dispatch.rs`, `transport.rs`) | Gateway IPC concurrency or adapter execution changes |

None of the three knows about any specific service, programming language, or domain unit.
A second unrelated resource adapter (`capgate-connector` HTTPS/subprocess connectors)
composes with incremental export verification and three-phase non-blocking dispatch
unchanged.

---

## 3. Design

### 3.1 Incremental `audit.jsonl` export verification (§2 item 1)

`ExportCache` tracks the last verified export state per open `StateStore`:
- `(dev, ino)` file identity (Unix),
- `version`: SQLite `PRAGMA data_version`,
- `count`: number of verified complete JSONL lines,
- `bytes`: verified byte offset (end of last complete line),
- `last_line_offset`, `last_line_digest`: start offset and SHA-256 of the last verified
  complete line (anchor line),
- `last_full_scan_bytes`: byte length of the file at the most recent full byte-0 scan,
- `full_digest`: SHA-256 over `0..bytes` when verified from byte 0.

**Full byte-0 verification runs:**
1. At gateway/session start (`settle_before_serving`, `GatewayConfig` open, standalone
   one-shot CLI submissions, and first check after reopen),
2. At gateway/session end (`settle_after_serving` / `finish_session` / final checkpoint),
3. Whenever `file_len >= max(last_full_scan_bytes * 2, 1)` (exponential 2× size doubling),
4. Whenever `(dev, ino)` changed, `file_len < bytes`, `version` changed, or anchor/tail
   comparison fails (falling back to full comparison from byte 0 so legitimate shorter
   copies or torn final lines can still be repaired cleanly, while confirmed divergence
   immediately returns `ExportPreflightError::PrefixConflict` and durably halts admissions).

**Fast incremental check between full scans:**
- Verify `(dev, ino)` matches the cached file identity, `check_regular` (regular, `0600`,
  single link), `version` matches `PRAGMA data_version`, and `file_len >= bytes`.
- Seek to `last_line_offset`, read the anchor line (`bytes - last_line_offset` bytes),
  verify its SHA-256 matches `last_line_digest`, then compare any bytes after `bytes`
  against `LOG_SUFFIX` starting at `count` (catching same-length tail mutations and
  preserving torn-line repair).
- When `sync_jsonl_export` appends new rows, update `count`, `bytes`, `last_line_offset`,
  and `last_line_digest` in place without re-reading earlier bytes.

### 3.2 Open-time file authorization & instant revocation cutoff (§2 items 2 & 3)

1. **No redundant parent-dir check on child lookup:** `EnforcedVfsEngine::lookup` no
   longer issues a signed `ListDirectory(parent)` round-trip when resolving an existing
   child entry inside a granted directory (`opendir` / `readdir` still authorize and
   record directory listings). Denied lookups outside the visible/granted set still emit
   a signed denied probe for audit completeness.
2. **Authorize once on `open`, fast-path `getattr(Some(fh))` and `read` on embedded sessions:**
   - `OpenHandle` records the authorizing keyring route (`route_idx`, `min_exp`,
     `tombstone_keys`, and cached immutable base file content/size for read-only clean
     base files on embedded sessions).
   - Keep `FOPEN_DIRECT_IO` and `attr_timeout = 0` / `entry_timeout = 0` on every FUSE reply.
   - For embedded sessions (`EmbeddedState`), `GatewayServer::serve_observed` updates a
     shared synchronous `SessionRevocationTracker` **before** `submit_revoke` returns its
     ACK (recording revoked `(issuer_kid, grant_id)` / hop digests and advancing a
     monotonic revocation epoch). Every `read`, `write`, `getattr`, and `lookup` checks the
     tracker + monotonic/wall clock against every hop and dependency of the authorizing
     route; if revoked or expired, it immediately evicts the route/handle and returns
     `EACCES` with zero stale window.
   - For external socket sessions (`ExternalSocket`), reads and handle checks continue to
     verify liveness synchronously over IPC so revocations acknowledged on `--socket` also
     have zero stale window.

### 3.3 Three-phase non-blocking gateway concurrency & socket flood defense (§4.4)

`GatewayServer::serve` is refactored from a single-threaded blocking accept loop into a
bounded concurrent server (`Arc<Mutex<Gateway>>` + bounded worker pool):

1. **Prompt accept + flood defense:**
   - Dispatch accepted connections immediately onto a bounded worker pool (`MAX_CONCURRENT_IPC_WORKERS = 32`)
     with a strict short `HANDSHAKE_TIMEOUT`, running handshake framing and signature verification
     outside `Mutex<Gateway>` so malformed or silent clients cannot block `accept()` or starve
     legitimate callers/revocations.
   - Track in-flight worker count with a semaphore/condvar cap so memory and thread count
     remain strictly bounded under flood with zero added `unsafe` code.
2. **Phase 1 (serialized under `Mutex<Gateway>`):**
   - Verify channel epoch/auth (handshake crypto runs *before* taking the mutex where
     possible, using an immutable snapshot of gateway signing key + policy!).
   - Parse request, check `peer_kid`, run `authorize_parsed_action_tx` + `claim_dispatch_tx`
     (atomically committing `Authorization`, `DispatchClaimed` / `Pending`, and quota
     reservation in SQLite).
   - If the action is `Deny`, `Replayed`, `NotExecuted`, or a fast local filesystem action,
     complete cleanly. If a duplicate `(leaf, seq)` arrives while the same `auth_receipt_id`
     is currently executing in Phase 2, wait for or return `Pending` / never double-execute.
3. **Phase 2 (outside `Mutex<Gateway>`):**
   - For non-filesystem `ResourceAdapter` invocations (`capgate-connector` HTTP/subprocess
     calls, etc.), release `Mutex<Gateway>` and execute the claimed `AuthorizedInvocation`
     concurrently against cloned `Arc<dyn ResourceAdapter>` + lock lease.
   - While Phase 2 runs (e.g., 4–20 seconds), fast local filesystem reads and urgent
     `SubmitRevoke` requests acquire `Mutex<Gateway>` immediately and finish in milliseconds.
4. **Phase 3 (re-acquire `Mutex<Gateway>`):**
   - Commit terminal `Exec` outcome (`record_exec_outcome_tx`), releasing held quota on
     `ConfirmedNoEffect`/`PreconditionFailed` or retaining held quota on `Succeeded`/`Unknown`,
     publish incremental exports + live event stream, and return the signed reply.

---

## 4. Acceptance and negative controls

- [x] **Incremental export verification.** Between full scans, live gateway appends do not
  re-read earlier JSONL bytes (`compared_rows == 0` and `full_scans` increments only at
  start, end, and 2× size doubling). Negative controls catch: same-length tail mutation,
  truncation, inode replacement, and mid-file byte mutation at 2× doubling and session end,
  each halting admissions cleanly.
- [x] **Open-time file access with zero-window revocation.** Child lookup emits no redundant
  parent `ListDirectory`; held open handles cut off on the very next `read(2)` / `write(2)`
  immediately after `capgate revoke` ACK or expiry with `FOPEN_DIRECT_IO` and zero kernel
  cache timeouts preserved.
- [x] **Non-blocking concurrency & Trial 4 (`crowd`) pass.** `scripts/stress/run.sh --trial crowd --size short --verify-negative-controls --strict-exit`
  passes (`hol_blocked=False`, `revoked_during_flood=True`, shared \$100 budget held at
  `10000/10000`, concurrent duplicate in-flight retries never double-execute, and real-binary
  separate-budget negative control caught).
- [x] **Second resource unchanged.** `capgate-connector` composes with incremental exports
  and three-phase non-blocking dispatch with zero changes to core grant/evaluator/record
  types or connector specs.
- [x] **Linux enforced FUSE CI verification.** Confirmed Linux CI runs all enforced FUSE tests,
  `protected_session_mutations.py`, and `--trial crowd --strict-exit` green on Ubuntu (`44b93a2`).
