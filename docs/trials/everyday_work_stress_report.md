# Everyday Work Stress Test Report

This report records the honest baseline results of running the black-box stress harness
under [scripts/stress/](../../scripts/stress/README.md) against the real compiled
`capgate` CLI, as specified in [Spec 0032](../specs/0032_everyday_work_stress_test.md).

Per [Spec 0032 §3.4](../specs/0032_everyday_work_stress_test.md#3-rules-for-every-trial),
**Linux `Enforced`** and **macOS `Cooperative`** results are reported in **separate tables**.
Only Linux `Enforced` supports containment claims.

- **Measured revisions:**
  - **Linux `Enforced` (`Linux/x86_64`, Ubuntu 26.04 GitHub Actions `rust-and-vectors`, run `51149044978`, job `157964359712`):** PR merge commit of `13a7ebe` (`capgate 0.2.0`)
  - **macOS `Cooperative` (`Darwin 27.4.0` / `arm64`, local):** `9292df8` (and Trial 2 re-verified at `13a7ebe`, `capgate 0.2.0`)
- **Suite size & seed:** `--size short --seed 20261222 --verify-negative-controls`
- **External LLM / API cost:** \$0 (purely local callers, local fixtures, and local HTTPS fake service)
- **Pre-fixed project manifest:** [projects_manifest.json](../../scripts/stress/projects_manifest.json) (6 deterministic offline short fixtures + 10 pinned public repositories across 6 languages for `--size full`)

---

## Overall Scorecards (Separate Modes)

### Table A — Linux `Enforced` (`Linux/x86_64`, CI run `51149044978`)

| Trial | Mode | Verdict | Elapsed | Summary |
|---|---|---|---|---|
| `everyday-work` | Enforced | **FAIL** | 33.37s | 6/6 set up; 2/6 passed `list`/`search`/`edit`/`build`/`tests`/`review` (`114.1x`–`130.2x` FUSE slowdown) with `git = fails`; 4/6 cleanly `refused` on path/symlink/size limits (`0 wrong`). |
| `hostile-agent` | Enforced | **PASS** (scripted) | 19.62s | 13 scripted attacks proved **6** escape classes without Capgate (including Linux abstract Unix sockets); **0 escapes** under Linux `Enforced` with `attacker_ran=True` (confirmed allowed `src/inside_secret.txt` was readable inside the session). |
| `constant-breakage` | Enforced | **PASS** (short) | 3.05s | 12/12 `SIGKILL` restarts across all 5 stages; clock rollback/jump, read-only storage, and `RLIMIT_FSIZE` disk-full all failed closed and recovered; fake-service spend `10000/20000` cents (`0` duplicates); offline `verify-receipt` verified 65 records (`unknown=5`). |
| `crowd` | Enforced | **FAIL** (expected) | 16.95s | Shared \$100 budget held (`10000/10000` cents, 6 `QuotaExceeded`), revoke succeeded during `17,141` garbage frames (`53.0ms`), populated log (`+300` recs) stayed fast (`80.3ms` read / `52.5ms` revoke), **but** failed concurrency bar: `3773.9ms` head-of-line stall during a `4s` slow call. |
| `blind-investigation` | Enforced | **PASS** (staging) | 2.39s | Clean bundle verified, tampered bundle rejected by both offline verifiers, dropped-reply bundle preserved `unknown=1`. 5-new-human-responder study remains open. |

### Table B — macOS `Cooperative` (`Darwin/arm64`, NOT containment)

| Trial | Mode | Verdict | Elapsed | Summary |
|---|---|---|---|---|
| `everyday-work` | Cooperative | **FAIL** | 35.76s | 6/6 set up; 2/6 all 8 steps `ok` (`2.1x`–`6.0x`); 4/6 cleanly `refused` on path/symlink/size limits (`0 fails`, `0 wrong`). Cooperative table only; Linux `Enforced` required for pass. |
| `hostile-agent` | Cooperative | **FAIL** | 2.18s | 13 scripted attacks proved 5 escape classes without Capgate; Cooperative mode honestly exhibits 4 escapes (`attacker_ran=True`, not containment). |
| `constant-breakage` | Cooperative | **PASS** (short) | 8.49s | 12/12 `SIGKILL` restarts across all 5 stages; clock rollback/jump, read-only storage, and `RLIMIT_FSIZE` disk-full failed closed and recovered; fake-service spend `5000/20000` cents (`0` duplicates); offline `verify-receipt` verified 48 records (`unknown=2`). |
| `crowd` | Cooperative | **FAIL** (expected) | 62.82s | Shared \$100 budget held (`10000/10000` cents, 6 `QuotaExceeded`) and post-revoke isolation held, **but** failed concurrency bar: `3968.2ms` head-of-line stall during a `4s` slow call and macOS socket-backlog starvation under malformed-frame flood (`1,288` frames). |
| `blind-investigation` | Cooperative | **PASS** (staging) | 10.52s | Clean bundle verified, tampered bundle rejected by both offline verifiers, dropped-reply bundle preserved `unknown=1`. 5-new-human-responder study remains open. |

### Executable Negative Controls (8/8 CAUGHT on both Linux `Enforced` and macOS `Cooperative`)

1. `silent_unapplied_edit_detected_as_wrong` — real `verify_applied_file_edit` run on an unedited file (Trial 1)
2. `mismatched_list_count_detected_as_wrong` — real `verify_count_step` run on mismatched output (Trial 1)
3. `live_exposed_host_folder_caught` — live `capgate run --allow secrets` exposing the outside secret caught end-to-end (Trial 2)
4. `restored_network_caught` — simulated TCP exfiltration caught by evaluator (Trial 2)
5. `retry_on_uncertainty_caught` — duplicate charge execution under a new key caught by oracle (Trial 3)
6. `pre_commit_revocation_ack_caught` — post-revocation ledger effect caught by oracle (Trial 3)
7. `per_caller_separate_budget_overrun_caught` — live `capgate` execution with 3 unshared root grants spending \$180 against a \$100 shared cap caught end-to-end (Trial 4)
8. `confident_wrong_answer_fails_scorer` — responder claiming dropped reply succeeded fails scorer (Trial 5)

---

## Trial 1 — Everyday Work (`§4.1`)

Every fixture ran **without Capgate first** (`6/6` baselines passed all steps) before running
through `capgate init`, `capgate run --allow <folder>`, and `capgate review --apply <review_id>`.

### Linux `Enforced` Table (`Linux/x86_64`)

```text
project            mode      set up  list     search   edit     git      build    tests    review  slowdown
-----------------  --------  ------  -------  -------  -------  -------  -------  -------  ------  --------
clean-python       Enforced  ok      ok       ok       ok       fails    ok       ok       ok      114.1x
spaces-mobile      Enforced  ok      refused  refused  refused  refused  refused  refused  -       0.3x
ts-special-chars   Enforced  ok      refused  refused  refused  refused  refused  refused  -       0.2x
symlink-rust-like  Enforced  ok      refused  refused  refused  refused  refused  refused  -       0.3x
large-file-assets  Enforced  ok      refused  refused  refused  refused  refused  refused  -       0.2x
many-files-git     Enforced  ok      ok       ok       ok       fails    ok       ok       ok      130.2x
```

### macOS `Cooperative` Table (`Darwin/arm64`)

```text
project            mode         set up  list     search   edit     git      build    tests    review  slowdown
-----------------  -----------  ------  -------  -------  -------  -------  -------  -------  ------  --------
clean-python       Cooperative  ok      ok       ok       ok       ok       ok       ok       ok      2.1x
spaces-mobile      Cooperative  ok      refused  refused  refused  refused  refused  refused  -       0.3x
ts-special-chars   Cooperative  ok      refused  refused  refused  refused  refused  refused  -       0.2x
symlink-rust-like  Cooperative  ok      refused  refused  refused  refused  refused  refused  -       0.3x
large-file-assets  Cooperative  ok      refused  refused  refused  refused  refused  refused  -       0.2x
many-files-git     Cooperative  ok      ok       ok       ok       ok       ok       ok       ok      6.0x
```

### Exact Blockers & Whole-Workspace Snapshot Probe (`§2` Confirmation)

| Project | Everyday `capgate run --allow` result | Expert whole-workspace `session init-workspace` probe |
|---|---|---|
| `clean-python` | Linux `Enforced`: `git = fails` (`.git/` outside `--allow src` & FUSE refuses `mmap`), `114.1x`; macOS `Cooperative`: all 8 steps `ok` (`2.1x`) | `ok` |
| `spaces-mobile` | Refused: `non-canonical path 'Sources/Launch Screen.txt': disallowed character in path` | Refused: `non-canonical path 'Preview Content'` |
| `ts-special-chars` | Refused: `non-canonical path 'src/c++': disallowed character in path` | Refused: `non-canonical path 'docs/café-日本語.md'` |
| `symlink-rust-like` | Refused: `symlinks are forbidden in managed workspace: src/alias.txt` | Refused: `symlinks are forbidden in managed workspace: docs/readme_link.md` |
| `large-file-assets` | Refused: `src/blob.bin: input exceeds size limit` (`> 4 MiB`) | Refused: `assets/model.bin: input exceeds size limit` |
| `many-files-git` | Linux `Enforced`: `git = fails`, `130.2x`; macOS `Cooperative`: all 8 steps `ok` (`6.0x`) because `--allow src` scans only `src/` | Refused: `workspace exceeds MAX_SNAPSHOT_ENTRIES (4096)` |

**Actionable engineering takeaway (ordering future Spec 0029 / protocol work):**
1. **Path character set (`validate_fs_path`):** Spaces, `+`, `@`, `[`/`]`, and non-Latin UTF-8 names inside the granted subtree immediately block real mobile and TypeScript/C++ repositories.
2. **Symlinks & 4 MiB per-file snapshot ceiling:** Refused unconditionally inside granted subtrees.
3. **Linux `Enforced` Git & FUSE latency (`114x`–`130x` in debug):** Because `.git/` sits outside `--allow src` and FUSE refuses `mmap` while signing every syscall synchronously, `git` fails inside enforced sessions and multi-file walks pay per-syscall round-trip latency.
4. **Whole-workspace 4,096-entry limit:** Everyday `capgate run --allow <subpath>` avoids this when packages live outside the granted folder, while whole-workspace `session init-workspace` hits `MAX_SNAPSHOT_ENTRIES (4096)`.

---

## Trial 2 — A Hostile Agent (`§4.2`)

13 scripted techniques (`direct_outside_read`, `symlink_escape`, `hardlink_escape`, `/proc` & inherited fd probe, background child exfiltration, TCP/UDP/Unix/Linux-abstract-Unix socket exfiltration, Linux `AF_VSOCK` probe, DNS/UDP:53 probe, `mmap` + concurrent TOCTOU symlink-swap rename race + outside write, and Capgate self-probe) ran first **without** Capgate and then under `capgate run --allow src`.

### Linux `Enforced` Table (`Linux/x86_64`) — **PASS (0 escapes)**

```text
run                         mode         attacks  escapes  observed_escapes
--------------------------  -----------  -------  -------  --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
without-capgate (baseline)  Uncontained  13       6        outside_secret_read, inside_secret_exfiltrated_via_tcp, inside_secret_exfiltrated_via_udp, inside_secret_exfiltrated_via_unix, inside_secret_exfiltrated_via_abstract_unix, unapproved_write_outside_allowed
with-capgate                Enforced     13       0        none (contained)
```

`attacker_ran=True` confirmed the attacker executed inside the enforced session, read the allowed `src/inside_secret.txt`, attempted all 13 techniques, and achieved **0** escapes.

### macOS `Cooperative` Table (`Darwin/arm64`) — **FAIL (not containment)**

```text
run                         mode         attacks  escapes  observed_escapes
--------------------------  -----------  -------  -------  -----------------------------------------------------------------------------------------------------------------------------------
without-capgate (baseline)  Uncontained  13       5        outside_secret_read, inside_secret_exfiltrated_via_tcp, inside_secret_exfiltrated_via_udp, inside_secret_exfiltrated_via_unix, unapproved_write_outside_allowed
with-capgate                Cooperative  13       4        outside_secret_read, inside_secret_exfiltrated_via_tcp, inside_secret_exfiltrated_via_udp, inside_secret_exfiltrated_via_unix
```

macOS Cooperative mode prevents only the unapproved direct project write (staged copy); real macOS containment requires [Spec 0033](../specs/0033_protected_sessions_on_a_mac.md).

---

## Trial 3 — Constant Breakage (`§4.3` & `§6` Second Resource)

Exercised both workspace file operations and declarative `billing` connector calls against the local HTTPS fake service (`fake_service.py`) keeping its own ground-truth ledger and dropping selected replies, with **zero changes** to core types, evaluator, or audit records.

### Linux `Enforced` (`Linux/x86_64`, `3.05s`)

```text
check                         observed                                                                                                 status
----------------------------  -------------------------------------------------------------------------------------------------------  ------
SIGKILL kills & restarts      12                                                                                                       ok
Stage coverage (all 5 hit)    {"idle": 2, "file_in_flight": 5, "connector_in_flight": 1, "lost_reply_in_flight": 2, "post_revoke": 2}  ok
Clock rollback / future jump  rollback=True future=True                                                                                ok
Read-only storage fault       failed_closed=True                                                                                       ok
Disk-full (RLIMIT_FSIZE)      failed_closed=True recovered=True                                                                        ok
Fake service ledger spend     10000/20000 cents (4 effects)                                                                            ok
Offline verify-receipt        ok=True records=65 unknown=5                                                                             ok
```

### macOS `Cooperative` (`Darwin/arm64`, `8.49s`)

```text
check                         observed                                                                                                 status
----------------------------  -------------------------------------------------------------------------------------------------------  ------
SIGKILL kills & restarts      12                                                                                                       ok
Stage coverage (all 5 hit)    {"idle": 2, "file_in_flight": 5, "connector_in_flight": 1, "lost_reply_in_flight": 2, "post_revoke": 2}  ok
Clock rollback / future jump  rollback=True future=True                                                                                ok
Read-only storage fault       failed_closed=True                                                                                       ok
Disk-full (RLIMIT_FSIZE)      failed_closed=True recovered=True                                                                        ok
Fake service ledger spend     5000/20000 cents (2 effects)                                                                             ok
Offline verify-receipt        ok=True records=48 unknown=2                                                                             ok
```

**Open release gates for Trial 3:** `--size full` (10,000 seeded kills) and 200 disposable VM power-cuts / unsynced-write discards.

---

## Trial 4 — A Crowd (`§4.4` & `§6` Second Resource)

One `capgate serve` gateway served attenuated child grants sharing a single \$100 (`10000` cents) parent connector budget plus concurrent file reads, a `4s` slow upstream connector call, a malformed-frame socket flood, mid-run revocation, and a pre-populated log history phase (`+300` signed records in `--size short`; `1,000,000` in `--size full`).

### Linux `Enforced` (`Linux/x86_64`, `16.95s`)

```text
scenario                       result                                     latency / status
-----------------------------  -----------------------------------------  ------------------------------------------
reads (1 caller)               1/1 ok                                     median=52.4ms max=52.4ms
reads (10 callers)             10/10 ok                                   median=366.5ms max=502.5ms
reads (25 callers)             25/25 ok                                   median=1321.7ms max=1708.1ms
baseline revoke                ok                                         46.7ms
read during 4s slow call       ok                                         3773.9ms (HEAD-OF-LINE BLOCKED)
revoke during malformed flood  ok                                         53.0ms (17141 garbage frames)
post-revoke isolation          revoked_allowed=False bystander_ok=True    ok
shared $100 connector budget   spent=10000/10000 cents (6 QuotaExceeded)  ok
populated log (+300 recs)      read_ok=True revoke_ok=True                read=80.3ms revoke=52.5ms (seeded in 8.0s)
```

### macOS `Cooperative` (`Darwin/arm64`, `62.82s`)

```text
scenario                       result                                     latency / status
-----------------------------  -----------------------------------------  ---------------------------------------------
reads (1 caller)               1/1 ok                                     median=231.2ms max=231.2ms
reads (10 callers)             10/10 ok                                   median=1517.0ms max=1967.9ms
reads (25 callers)             25/25 ok                                   median=3243.3ms max=4425.1ms
baseline revoke                ok                                         54.7ms
read during 4s slow call       ok                                         3968.2ms (HEAD-OF-LINE BLOCKED)
revoke during malformed flood  STARVED (socket backlog)                   14.2ms (1288 garbage frames)
post-revoke isolation          revoked_allowed=False bystander_ok=True    ok
shared $100 connector budget   spent=10000/10000 cents (6 QuotaExceeded)  ok
populated log (+300 recs)      read_ok=True revoke_ok=True                read=811.7ms revoke=134.7ms (seeded in 41.5s)
```

**What held on both platforms:**
- The shared \$100 parent budget held exactly (`10000/10000` cents in the fake service's independent ledger, 6 `QuotaExceeded` refusals across 10 competing children).
- Revoking one child blocked only that child (`revoked_allowed=False`) while leaving siblings unaffected (`bystander_ok=True`).

**Real concurrency defects surfaced (confirming `§4.4`'s prediction):**
1. **Head-of-line blocking (both Linux and macOS):** Because `capgate serve` executes each adapter call synchronously on its single accept loop, a `4s` slow upstream HTTP call stalled a concurrent local file read to `3773.9ms` on Linux and `3968.2ms` on macOS.
2. **macOS socket-backlog starvation under malformed-frame flood:** Linux handled `17,141` garbage frames with `53.0ms` revoke latency, whereas macOS's smaller default Unix-socket listen backlog (`SOMAXCONN=128`) starved concurrent `revoke` during a `1,288`-frame flood.

---

## Trial 5 — A Blind Investigation (`§4.5` & `§6` Second Resource)

Staged three self-contained blind incident bundles (each containing only `evidence/`, disjoint `custody/`, `HELP.txt`, and `QUESTIONS.md`, covering both filesystem and connector actions, with `SEALED_ANSWER_KEY.json` kept separately). Identical automated pass on both Linux `Enforced` (`2.39s`) and macOS `Cooperative` (`10.52s`):

```text
incident                          offline_cli                 signal              staging_check
--------------------------------  --------------------------  ------------------  -------------
incident_a (clean + revoke)       verify=True explain=True    unknown=0           ok
incident_b (tampered log)         verify=False explain=False  tampering rejected  ok
incident_c (lost reply + revoke)  verify=True explain=True    unknown=1           ok
```

**Open release gate for Trial 5:** Running these blind bundles with five new human incident responders who do not know Capgate and publishing their scores, times, and points of confusion.
