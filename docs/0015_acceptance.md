# Acceptance results for spec 0015

[Spec 0015](specs/0015_remaining_runtime_gaps.md) follows the
[earlier measurements](0012_0014_acceptance.md). The two earlier counters
covered ownership decoding and trust enumeration. They missed the log head's
unindexed lookup by policy digest. Varying the number of prior actions
with a single epoch could not reveal that cost.

## 15.1 · Log head lookup

The [epoch benchmark](../scripts/verification/benchmark_epochs.py) uses
the checked-in SQL and schema with synthetic epoch rows, requesting the
last digest. Each row summarizes 100 warm lookups on macOS 27.4 arm64,
Apple M1 Max, Python SQLite 3.54.0. The VM step count comes from a separate
instrumented lookup. Timing excludes validation and signature verification.

| Epochs | Revision | Median µs | p95 µs | SQLite VM steps |
| ---: | --- | ---: | ---: | ---: |
| 100 | b33c231 | 4.46 | 4.58 | 312 |
| 100 | 7b41ee5 | 1.58 | 1.96 | 16 |
| 1,000 | b33c231 | 34.00 | 37.88 | 3,012 |
| 1,000 | 7b41ee5 | 1.63 | 1.71 | 17 |
| 10,000 | b33c231 | 349.25 | 375.50 | 30,012 |
| 10,000 | 7b41ee5 | 1.67 | 1.83 | 17 |

SQLite changed from a table scan to an indexed search. A bundled SQLite
test checks full-scan steps before index installation, after upgrade and
after inserting another epoch. Both fresh and existing stores also get a
partial index for finding the latest checkpoint. The two indexes add disk
space proportional to epochs and checkpoints.

## 15.1 and 15.5 · Gateway and export costs

The [release runner](../scripts/verification/benchmark_history.py) profiles
SQLite statements on a temporary archive. It checks full-scan steps during
submission independently of SQL text. Each batch of 20 successful two-hop
reads on `7b41ee5` had zero full-scan steps, historical authorization
decodes and trust enumerations. Each averaged 546 Rust allocations.
Rust 1.94.0 used the cooperative reference gateway. Times are milliseconds.

| Prior actions | Median | p95 | First export | Existing export | Reopen |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 1.069 | 1.172 | 20.99 | 10.64 | 50.22 |
| 1,000 | 1.081 | 1.200 | 45.39 | 16.35 | 419.50 |
| 10,000 | 1.048 | 1.388 | 272.94 | 62.55 | 4,622.34 |

At 10,000 actions the previous run took 121.20 ms for an existing export,
231.99 ms for first export and 4,089.13 ms to reopen. Existing export was
faster in this sample. First export and reopen took longer. CI gates work
counts, since timings vary. Reopen verifies the entire history and rebuilds
one temporary outcome per terminal authorization. Each writer caches one
serialized sidecar until rotation and a fixed-size digest of the verified
JSONL prefix. External file reads still scale with bytes. Neither timing
nor file identity establishes prefix validity.

```sh
python3 scripts/verification/benchmark_epochs.py b33c231
python3 scripts/verification/benchmark_epochs.py HEAD --require-bounded
python3 scripts/verification/benchmark_history.py HEAD --require-bounded
```

## 15.2–15.5 · Behavior and compatibility

- [Retry and recovery tests](../crates/capgate-runtime/src/recovery_tests/publication.rs)
  verify stored outcomes after success, failure and uncertain writes.
  The [exit matrix](../crates/capgate-runtime/src/recovery_tests.rs)
  covers cancellation and restart. Retries never return old output or
  repeat an effect. Upgrade gateways first. Legacy methods keep omitting
  replay outcomes. Use the audit log when an old gateway omits one.
- The [CLI](../crates/capgate-cli/src/caller.rs) reports simultaneous
  export, checkpoint and output failures. Checkpoint errors retain typed
  causes. The debt test induces failures of both checkpoint creation and
  debt persistence. Rust callers matching error variants exhaustively
  should review [runtime](../crates/capgate-runtime/src/error.rs) and
  [verification](../crates/capgate-crypto/src/lib.rs) errors.
- The 39 CLI and 71 runtime integration tests passed serially and in
  parallel. The former combined companion, hard-link and export-target
  cases now have separate checkpoint/provision, signing/gateway and
  workspace/directory tests. All prior assertion counts are preserved.
- [Publication tests](../crates/capgate-runtime/src/state/exports.rs)
  cover same-size replacement after preflight, missing or torn tails,
  invalid suffixes, restart and reuse with zero historical row comparisons.
- Both workspace profiles passed 178 tests each on macOS arm64. Formatting,
  strict Clippy, dependency checks, v1 vectors, split gateway, client model,
  compliance and six bidirectional OpenSSL interoperability checks passed.
  Linux platform and packaged CLI checks run on the pull request.
