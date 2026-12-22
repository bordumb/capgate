# Everyday Work Stress Test Report

This report records the honest baseline results of running the black-box stress harness
under [scripts/stress/](../../scripts/stress/README.md) against the real compiled
`capgate` CLI, as specified in [Spec 0032](../specs/0032_everyday_work_stress_test.md).

Per [Spec 0032 §3.4](../specs/0032_everyday_work_stress_test.md#3-rules-for-every-trial),
**Linux `Enforced`** and **macOS `Cooperative`** results are reported in **separate tables**.
Only Linux `Enforced` supports containment claims.

- **Measured revisions:**
  - **Linux `Enforced` (`Linux/x86_64`, Ubuntu 24.04 GitHub Actions `rust-and-vectors`, run `51169389660`, job `158034992178`):** `af60085` (PR #39 / Spec 0035; Spec 0036 Linux `Enforced` Trial 1 numbers will replace this table once CI completes)
  - **macOS `Cooperative` (`Darwin 27.4.0` / `arm64`, local):** Spec 0036 branch (Trial 1 `everyday-work` + 6/6 whole-workspace probes) and `9292df8` / `13a7ebe` (Trials 2–5 baseline)
- **Suite size & seed:** `--size short --seed 20261222 --verify-negative-controls`
- **External LLM / API cost:** \$0 (purely local callers, local fixtures, and local HTTPS fake service)
- **Pre-fixed project manifest:** [projects_manifest.json](../../scripts/stress/projects_manifest.json) (6 deterministic offline short fixtures + 10 pinned public repositories across 6 languages for `--size full`)

---

## Overall Scorecards (Separate Modes)

### Table A — Linux `Enforced` (`Linux/x86_64`, CI run `51169389660` at `af60085`)

| Trial | Mode | Verdict | Elapsed | Summary |
|---|---|---|---|---|
| `everyday-work` | Enforced | **FAIL** (pre-Spec-0036) | 4.14s | 6/6 set up; 2/6 passed `list`/`search`/`edit`/`build`/`tests`/`review` (`11.1x`–`13.3x` after Spec 0035, down from `114.1x`–`130.2x`) with `git = fails`; 4/6 cleanly `refused` on path/symlink/size limits (`0 wrong`). Pending Spec 0036 Linux CI run. |
| `hostile-agent` | Enforced | **PASS** (scripted) | 2.38s | 13 scripted attacks proved **6** escape classes without Capgate (including Linux abstract Unix sockets); **0 escapes** under Linux `Enforced` with `attacker_ran=True` (confirmed allowed `src/inside_secret.txt` was readable inside the session). |
| `constant-breakage` | Enforced | **PASS** (short) | 2.50s | 12/12 `SIGKILL` restarts across all 5 stages; clock rollback/jump, read-only storage, and `RLIMIT_FSIZE` disk-full all failed closed and recovered; fake-service spend `12500/20000` cents (`0` duplicates); offline `verify-receipt` verified 69 records (`unknown=4`). |
| `crowd` | Enforced | **PASS** (short) | 10.28s | Shared \$100 budget held (`10000/10000` cents, 6 `QuotaExceeded`), concurrent read during a `4s` slow call stayed unblocked (`29.1ms` vs `35.1ms` baseline, `hol_blocked=False`), revoke succeeded during `20,245` garbage frames (`179.9ms`), and populated log (`+300` recs) stayed fast (`44.9ms` read / `21.4ms` revoke). |
| `blind-investigation` | Enforced | **PASS** (staging) | 2.15s | Clean bundle verified, tampered bundle rejected by both offline verifiers, dropped-reply bundle preserved `unknown=1`. 5-new-human-responder study remains open. |

### Table B — macOS `Cooperative` (`Darwin/arm64`, NOT containment)

| Trial | Mode | Verdict | Elapsed | Summary |
|---|---|---|---|---|
| `everyday-work` | Cooperative | **FAIL** (mode) | 30.31s | **6/6** projects passed core + build/test steps (`ok` everywhere except honest `git = refused` via `GIT_CEILING_DIRECTORIES` + refusal shim, `core_not_ok=0`, `fails=0`, `wrong=0`, `2.0x`–`4.4x` slowdown) and **6/6** passed whole-workspace `session init-workspace`. Cooperative table only; Linux `Enforced` required for §4.1 pass. |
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

### Linux `Enforced` Table (`Linux/x86_64`, pre-Spec-0036 `af60085`)

```text
project            mode      set up  list     search   edit     git      build    tests    review  slowdown
-----------------  --------  ------  -------  -------  -------  -------  -------  -------  ------  --------
clean-python       Enforced  ok      ok       ok       ok       fails    ok       ok       ok      11.1x
spaces-mobile      Enforced  ok      refused  refused  refused  refused  refused  refused  -       0.3x
ts-special-chars   Enforced  ok      refused  refused  refused  refused  refused  refused  -       0.3x
symlink-rust-like  Enforced  ok      refused  refused  refused  refused  refused  refused  -       0.3x
large-file-assets  Enforced  ok      refused  refused  refused  refused  refused  refused  -       0.2x
many-files-git     Enforced  ok      ok       ok       ok       fails    ok       ok       ok      13.3x
```

### macOS `Cooperative` Table (`Darwin/arm64`, Spec 0036)

```text
project            mode         set up  list  search  edit  git      build  tests  review  slowdown
-----------------  -----------  ------  ----  ------  ----  -------  -----  -----  ------  --------
clean-python       Cooperative  ok      ok    ok      ok    refused  ok     ok     ok      4.4x
spaces-mobile      Cooperative  ok      ok    ok      ok    refused  ok     ok     ok      3.1x
ts-special-chars   Cooperative  ok      ok    ok      ok    refused  ok     ok     ok      3.2x
symlink-rust-like  Cooperative  ok      ok    ok      ok    refused  ok     ok     ok      2.0x
large-file-assets  Cooperative  ok      ok    ok      ok    refused  ok     ok     ok      2.4x
many-files-git     Cooperative  ok      ok    ok      ok    refused  ok     ok     ok      3.6x
```

### Whole-Workspace Snapshot Probe & Resolved Blockers (`§2` Confirmation)

| Project | Everyday `capgate run --allow` result (macOS `Cooperative`, Spec 0036) | Expert whole-workspace `session init-workspace` probe (Spec 0036) |
|---|---|---|
| `clean-python` | Core + build/tests `ok`, `git = refused` (`4.4x`) | `ok` (`0.73s`) |
| `spaces-mobile` | Core + build/tests `ok`, `git = refused` (`3.1x`) — spaces in `Sources/Launch Screen.txt` and `Preview Content/icon.png` accepted | `ok` (`0.10s`) |
| `ts-special-chars` | Core + build/tests `ok`, `git = refused` (`3.2x`) — `[id].tsx`, `c++`, `@types`, `café-日本語.md` accepted across Rust, Rattle, AnTT, and WASM | `ok` (`0.13s`) |
| `symlink-rust-like` | Core + build/tests `ok`, `git = refused` (`2.0x`) — contained relative symlinks resolved on base scan; escapes/loops/staged links rejected | `ok` (`0.12s`) |
| `large-file-assets` | Core + build/tests `ok`, `git = refused` (`2.4x`) — 5 MiB fixtures supported under 64 MiB per-file / 256 MiB total snapshot ceilings | `ok` (`0.18s`) |
| `many-files-git` | Core + build/tests `ok`, `git = refused` (`3.6x`) | `ok` (`4.79s`) — 4,200+ files supported under 65,536-entry snapshot ceiling |

**Status of prior Trial 1 blockers:**
1. **Path character set (`validate_fs_path`):** Resolved in [Spec 0036](../specs/0036_wide_paths_symlinks_and_repo_limits.md) (printable ASCII + RFC 3629 UTF-8 in lockstep across Rust, Rattle, AnTT, and WASM).
2. **Symlinks & snapshot ceilings:** Resolved in [Spec 0036](../specs/0036_wide_paths_symlinks_and_repo_limits.md) (contained relative symlinks on base scans; `64 MiB` file / `256 MiB` total / `65,536` entries). Larger repositories (>256 MiB or >65,536 entries) are tracked in [Spec 0037](../specs/0037_lazy_backing_tree_and_large_repositories.md).
3. **Linux `Enforced` FUSE latency & subfolder `git`:** Spec 0035 cut Linux `Enforced` slowdown by ~10x (`114x`–`130x` -> `11.1x`–`13.3x`), and Spec 0036 adds an actionable `/run/capgate/bin/git` refusal shim when `.git/` is outside `--allow <subfolder>` (pending Linux `Enforced` CI confirmation).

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

### Linux `Enforced` (`Linux/x86_64`, `2.50s` at `af60085`)

```text
check                         observed                                                                                                 status
----------------------------  -------------------------------------------------------------------------------------------------------  ------
SIGKILL kills & restarts      12                                                                                                       ok
Stage coverage (all 5 hit)    {"idle": 2, "file_in_flight": 5, "connector_in_flight": 1, "lost_reply_in_flight": 2, "post_revoke": 2}  ok
Clock rollback / future jump  rollback=True future=True                                                                                ok
Read-only storage fault       failed_closed=True                                                                                       ok
Disk-full (RLIMIT_FSIZE)      failed_closed=True recovered=True                                                                        ok
Fake service ledger spend     12500/20000 cents (5 effects)                                                                            ok
Offline verify-receipt        ok=True records=69 unknown=4                                                                             ok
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

### Linux `Enforced` (`Linux/x86_64`, `10.28s` at `af60085` — **PASS**)

```text
scenario                       result                                     latency / status
-----------------------------  -----------------------------------------  ------------------------------------------
reads (1 caller)               1/1 ok                                     median=35.1ms max=35.1ms
reads (10 callers)             10/10 ok                                   median=146.6ms max=202.3ms
reads (25 callers)             25/25 ok                                   median=313.2ms max=423.3ms
baseline revoke                ok                                         26.7ms
read during 4s slow call       ok                                         29.1ms (unblocked)
revoke during malformed flood  ok                                         179.9ms (20245 garbage frames)
post-revoke isolation          revoked_allowed=False bystander_ok=True    ok
shared $100 connector budget   spent=10000/10000 cents (6 QuotaExceeded)  ok
populated log (+300 recs)      read_ok=True revoke_ok=True                read=44.9ms revoke=21.4ms (seeded in 3.4s)
```

### macOS `Cooperative` (`Darwin/arm64`, `62.82s`, pre-Spec-0035 `9292df8`)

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

**What held and what Spec 0035 fixed:**
- The shared \$100 parent budget held exactly (`10000/10000` cents in the fake service's independent ledger, 6 `QuotaExceeded` refusals across 10 competing children).
- Revoking one child blocked only that child (`revoked_allowed=False`) while leaving siblings unaffected (`bystander_ok=True`).
- **Resolved in [Spec 0035](../specs/0035_fast_protected_file_access_and_concurrency.md) (PR #39):** Concurrent worker dispatch and bounded per-connection concurrency removed head-of-line blocking (`29.1ms` read during a `4s` slow call on Linux `Enforced`, down from `3773.9ms`) and kept revoke responsive during a `20,245`-frame malformed flood.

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
