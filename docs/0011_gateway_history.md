# Gateway history benchmark

At 10,000 prior authorizations, median submission time fell from 80.018 ms to
1.188 ms. The ownership lookup no longer decodes earlier authorizations.
Startup and export still scale with the log. These local measurements cover
one cooperative gateway and one key set.

## Submission cost

Each row covers the next 20 successful actions after the stated count.
Times are nearest-rank percentiles. Counts are means per action.

| Prior authorizations | Version | Median (ms) | p95 (ms) | Historical authorizations decoded for ownership | Rust allocations |
| ---: | --- | ---: | ---: | ---: | ---: |
| 100 | Before | 1.969 | 2.207 | 220 | 7,404 |
| 100 | After | 1.180 | 1.255 | 0 | 565 |
| 1,000 | Before | 11.038 | 11.642 | 2,020 | 63,204 |
| 1,000 | After | 1.232 | 1.346 | 0 | 565 |
| 10,000 | Before | 80.018 | 119.461 | 20,020 | 621,204 |
| 10,000 | After | 1.188 | 1.262 | 0 | 565 |

Previously, authorization read all N earlier authorizations. Dispatch read
N + 1, including the new one. For the two-hop Ed25519 chain, each phase now
asks SQLite about two components. Recording the two established owners also
checks each matching row. The count above excludes epoch reads, the current
request, and independent replay. Allocation counts include Rust allocation
and reallocation calls across worker threads. SQLite's native allocator is
outside this count.

At revision `acfe726` the ownership change alone left a 6.143 ms median at
10,000. Admission still scanned the attempts table for unfinished work.
The [partial index](0011_compatibility.md#follow-up-for-the-admission-scan)
keeps terminal rows out of that lookup. SQLite updates it with each
transition. Its live entries scale with unfinished attempts.

## Separate export and startup measurements

Each measurement below is one elapsed time in milliseconds at the end of
the sample window. The first export creates a JSONL and sidecar pair. The
second synchronizes the same pair without new submissions. Reopen includes
key loading, independent replay, reconciliation and gateway initialization
after shutdown. Shutdown time is excluded.

| Prior authorizations | Version | First export | Existing export | Reopen |
| ---: | --- | ---: | ---: | ---: |
| 100 | Before | 51.1 | 39.5 | 63.5 |
| 100 | After | 40.0 | 30.2 | 49.5 |
| 1,000 | Before | 281.3 | 248.6 | 529.7 |
| 1,000 | After | 214.3 | 218.6 | 435.9 |
| 10,000 | Before | 2,261.2 | 1,806.5 | 4,089.0 |
| 10,000 | After | 1,917.1 | 1,756.5 | 4,129.1 |

Reopen now rebuilds a temporary SQLite table from trusted epochs and the
verified log, with one row per distinct component. It also checks the partial
index against the attempts table. Epoch rotation still checks full history.
These runs cannot establish a change in export speed or predict latency for
a growing population of keys.

## Reproduction

Run from this branch on the same machine for both revisions.

```sh
python3 scripts/verification/benchmark_history.py 49c3c34
python3 scripts/verification/benchmark_history.py 0a066be
```

The [runner](../scripts/verification/benchmark_history.py) instruments a
temporary archive using the [release benchmark](../scripts/verification/gateway_history.rs).
The baseline differs from the branch point only by the spec document.
Both runs used an Apple M1 Max, macOS 27.4 arm64 and Rust 1.94.0.
Each started with fresh keys and a fresh database. One long-lived gateway
submitted sequential signed reads of `src/data` with a fixed two-hop
Ed25519Compat chain and the Rust reference evaluator. Requests were signed
outside the timed interval. Gateway submission includes authorization,
dispatch, filesystem access, outcome recording and any automatic checkpoints.
There was no per-action export or network transport.

## Reopen memory after PR #5

Reopening a gateway with 10,000 prior authorizations took about 4.2 seconds
on both revisions. Peak additional Rust heap fell by 59%. The verifier now
keeps IDs for duplicate detection. Reconciliation borrows the signed records
and shares submission evidence between each action and its attempt. Startup
still loads the full log and verifies every signature.

| Prior authorizations | Peak on `989f35c` (MiB) | Peak after replay changes (MiB) |
| ---: | ---: | ---: |
| 100 | 1.81 | 0.77 |
| 1,000 | 15.16 | 6.30 |
| 10,000 | 148.49 | 61.26 |

The benchmark resets the high-water mark immediately before reopening.
`reopen_peak_bytes` reports the largest increase in live allocation sizes
requested through the Rust global allocator during that operation. It
excludes allocator overhead, SQLite's native allocations and filesystem
caches. Each row comes from one local macOS arm64 run per revision, using
the same workload and 20 additional sampled submissions at each size.

Run both revisions with the updated benchmark driver so the allocator
instrumentation is the same.

```sh
python3 scripts/verification/benchmark_history.py 989f35c --require-bounded
python3 scripts/verification/benchmark_history.py HEAD --require-bounded
```
