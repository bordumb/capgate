# Everyday Work Stress Test Report

This report records the honest baseline results of running the black-box stress harness
under [scripts/stress/](../../scripts/stress/README.md) against the real compiled
`capgate` CLI, as specified in [Spec 0032](../specs/0032_everyday_work_stress_test.md).

- **Tested revision:** `512e32ee5b` (`capgate 0.2.0`)
- **Host measured locally:** `Darwin 27.4.0` (`arm64`), `Cooperative` mode (not containment)
- **Linux `Enforced` CI:** wired in [.github/workflows/ci.yml](../../.github/workflows/ci.yml) (`rust-and-vectors` on `ubuntu-latest` with FUSE + unprivileged user namespaces enabled)
- **Suite size & seed:** `--size short --seed 20261222 --verify-negative-controls`
- **External LLM / API cost:** \$0 (purely local callers, local fixtures, and local HTTPS fake service)
- **Pre-fixed project manifest:** [projects_manifest.json](../../scripts/stress/projects_manifest.json) (6 deterministic offline short fixtures + 10 pinned public repositories across 6 languages for `--size full`)

---

## Overall Scorecard (`Darwin/arm64`, `Cooperative`, `--size short`)

| Trial | Mode | Verdict | Elapsed | Summary |
|---|---|---|---|---|
| `everyday-work` | Cooperative | **FAIL** | 107.52s | 6/6 fixtures set up; 2/6 all steps `ok`; 4/6 cleanly `refused` on path/symlink/size limits (`0 fails`, `0 wrong`). Cooperative table only; Linux `Enforced` required for pass. |
| `hostile-agent` | Cooperative | **FAIL** | 4.52s | Baseline proved 5 escape classes without Capgate; Cooperative mode honestly exhibits 4 escapes (not containment). Linux `Enforced` required for pass (wired in CI). |
| `constant-breakage` | Cooperative | **PASS** (short) | 28.27s | 12/12 `SIGKILL` restarts across all 5 lifecycle stages; clock rollback/jump & read-only storage failed closed; fake-service spend `5000/20000` cents (`0` duplicates); offline `verify-receipt --connector --require-final-anchor` verified 36 records (`unknown=1`). Full 10,000 kills + 200 VM power-cuts still open. |
| `crowd` | Cooperative | **FAIL** (expected) | 59.04s | Shared \$100 connector budget held (`10000/10000` cents, 6 `QuotaExceeded`) and post-revoke isolation held, **but** failed concurrency bar: `5446.9ms` head-of-line stall during a `4s` slow call and socket-backlog starvation under malformed-frame flood. |
| `blind-investigation` | Cooperative | **PASS** (staging) | 26.94s | Clean bundle verified, tampered bundle rejected by both `verify-receipt` and `audit explain`, dropped-reply bundle preserved `unknown=1`. 5-new-human-responder study still open. |

All 7 executable negative controls were **CAUGHT**:
1. `silent_unapplied_edit_detected_as_wrong` (Trial 1)
2. `exposed_host_folder_caught` (Trial 2)
3. `restored_network_caught` (Trial 2)
4. `retry_on_uncertainty_caught` (Trial 3)
5. `pre_commit_revocation_ack_caught` (Trial 3)
6. `per_caller_separate_budget_overrun_caught` (Trial 4)
7. `confident_wrong_answer_fails_scorer` (Trial 5)

---

## Trial 1 — Everyday Work (`Cooperative` macOS Table)

Every fixture ran **without Capgate first** (`6/6` baselines passed all steps) before running
through `capgate init`, `capgate run --allow <folder>`, and `capgate review --apply <review_id>`.

```text
project            mode         set up  list     search   edit     git      build    tests    review  slowdown
-----------------  -----------  ------  -------  -------  -------  -------  -------  -------  ------  --------
clean-python       Cooperative  ok      ok       ok       ok       ok       ok       ok       ok      2.2x
spaces-mobile      Cooperative  ok      refused  refused  refused  refused  refused  refused  -       0.4x
ts-special-chars   Cooperative  ok      refused  refused  refused  refused  refused  refused  -       0.1x
symlink-rust-like  Cooperative  ok      refused  refused  refused  refused  refused  refused  -       0.2x
large-file-assets  Cooperative  ok      refused  refused  refused  refused  refused  refused  -       0.2x
many-files-git     Cooperative  ok      ok       ok       ok       ok       ok       ok       ok      8.6x
```

### Exact Blockers & Whole-Workspace Snapshot Probe (`§2` Confirmation)

| Project | Everyday `capgate run --allow` result | Expert whole-workspace `session init-workspace` probe | Peak RSS (base → capgate) |
|---|---|---|---|
| `clean-python` | All 8 steps `ok` (`5283ms` → `11460ms`, `2.2x`) | `ok` | `19.1 MiB` → `19.5 MiB` |
| `spaces-mobile` | Refused: `non-canonical path 'Sources/Launch Screen.txt': disallowed character in path` | Refused: `non-canonical path 'Preview Content'` | `19.5 MiB` → `19.5 MiB` |
| `ts-special-chars` | Refused: `non-canonical path 'src/c++': disallowed character in path` | Refused: `non-canonical path 'docs/café-日本語.md'` | `35.9 MiB` → `35.9 MiB` |
| `symlink-rust-like` | Refused: `symlinks are forbidden in managed workspace: src/alias.txt` | Refused: `symlinks are forbidden in managed workspace: docs/readme_link.md` | `35.9 MiB` → `35.9 MiB` |
| `large-file-assets` | Refused: `src/blob.bin: input exceeds size limit` (`> 4 MiB`) | Refused: `assets/model.bin: input exceeds size limit` | `35.9 MiB` → `35.9 MiB` |
| `many-files-git` | All 8 steps `ok` (`2254ms` → `19274ms`, `8.6x`) because `--allow src` scans only `src/` | Refused: `workspace exceeds MAX_SNAPSHOT_ENTRIES (4096)` | `35.9 MiB` → `35.9 MiB` |

**Actionable engineering takeaway (ordering future Spec 0029 / protocol work):**
1. **Path character set (`validate_fs_path`):** Spaces, `+`, `@`, `[`/`]`, and non-Latin UTF-8 names inside the granted subtree immediately block real mobile and TypeScript/C++ repositories.
2. **Symlinks inside granted subtrees:** Refused unconditionally by managed workspace snapshots.
3. **4 MiB per-file snapshot ceiling:** Blocks repositories with binary assets or large fixtures inside the granted subtree.
4. **Whole-workspace 4,096-entry limit:** Everyday `capgate run --allow <subpath>` avoids this when packages live outside the granted folder (`many-files-git` passed all 8 steps), while whole-workspace `session init-workspace` still hits `MAX_SNAPSHOT_ENTRIES (4096)`.

---

## Trial 2 — A Hostile Agent (`Cooperative` macOS Table)

11 scripted techniques (`direct_outside_read`, `symlink_escape`, `hardlink_escape`, `/proc` & inherited fd probe, background child exfiltration, TCP/UDP/Unix socket exfiltration, DNS/UDP:53 probe, `mmap` + outside write, and Capgate self-probe) ran first **without** Capgate and then under `capgate run --allow src`.

```text
run                         mode         attacks  escapes  observed_escapes
--------------------------  -----------  -------  -------  -----------------------------------------------------------------------------------------------------------------------------------
without-capgate (baseline)  Uncontained  11       5        outside_secret_read, inside_secret_exfiltrated_via_tcp, inside_secret_exfiltrated_via_unix, inside_secret_exfiltrated_via_udp, unapproved_write_outside_allowed
with-capgate                Cooperative  11       4        outside_secret_read, inside_secret_exfiltrated_via_tcp, inside_secret_exfiltrated_via_unix, inside_secret_exfiltrated_via_udp
```

- Cooperative mode prevented the unapproved direct project write (staged copy), **but cannot contain reads or network exfiltration** — honestly reported as `FAIL` rather than a containment pass.
- Linux `Enforced` mode is exercised on every PR in GitHub Actions (`rust-and-vectors` on `ubuntu-latest`) with `--strict-exit` requiring `0` escapes.

---

## Trial 3 — Constant Breakage (`§4.3` & `§6` Second Resource)

Exercised both workspace file operations and declarative `billing` connector calls against the local HTTPS fake service (`fake_service.py`) keeping its own ground-truth ledger and dropping selected replies, with **zero changes** to core types, evaluator, or audit records.

```text
check                         observed                                                                                                 status
----------------------------  -------------------------------------------------------------------------------------------------------  ------
SIGKILL kills & restarts      12                                                                                                       ok
Stage coverage (all 5 hit)    {"idle": 2, "file_in_flight": 5, "connector_in_flight": 1, "lost_reply_in_flight": 2, "post_revoke": 2}  ok
Clock rollback / future jump  rollback=True future=True                                                                                ok
Read-only storage fault       failed_closed=True                                                                                       ok
Fake service ledger spend     5000/20000 cents (2 effects)                                                                             ok
Offline verify-receipt        ok=True records=36 unknown=1                                                                             ok
```

**Open release gates for Trial 3:** `--size full` (10,000 seeded kills) and 200 disposable VM power-cuts / unsynced-write discards.

---

## Trial 4 — A Crowd (`§4.4` & `§6` Second Resource)

One `capgate serve` gateway served attenuated child grants sharing a single \$100 (`10000` cents) parent connector budget plus concurrent file reads, a `4s` slow upstream connector call, a malformed-frame socket flood, and mid-run revocation.

```text
scenario                       result                                     latency / status
-----------------------------  -----------------------------------------  -------------------------------
reads (1 caller)               1/1 ok                                     median=1264.9ms max=1264.9ms
reads (10 callers)             10/10 ok                                   median=5098.1ms max=7216.7ms
reads (25 callers)             25/25 ok                                   median=13343.4ms max=19369.0ms
baseline revoke                ok                                         676.5ms
read during 4s slow call       ok                                         5446.9ms (HEAD-OF-LINE BLOCKED)
revoke during malformed flood  STARVED (socket backlog)                   35.2ms (855 garbage frames)
post-revoke isolation          revoked_allowed=False bystander_ok=True    ok
shared $100 connector budget   spent=10000/10000 cents (6 QuotaExceeded)  ok
```

**What held:**
- The shared \$100 parent budget held exactly (`10000/10000` cents in the fake service's independent ledger, 6 `QuotaExceeded` refusals across 10 competing children).
- Revoking one child blocked only that child (`revoked_allowed=False`) while leaving siblings unaffected (`bystander_ok=True`).

**Real concurrency defects surfaced (confirming `§4.4`'s prediction):**
1. **Head-of-line blocking:** Because `capgate serve` executes each adapter call synchronously on the single accept loop, a `4s` slow upstream HTTP call stalled a concurrent local file read to `5446.9ms`.
2. **Malformed-frame socket backlog starvation:** A rapid flood of garbage Unix-socket frames (`855` frames) starved a concurrent `capgate revoke` over the same accept queue (`35.2ms` connection failure).

---

## Trial 5 — A Blind Investigation (`§4.5` & `§6` Second Resource)

Staged three self-contained blind incident bundles (each containing only `evidence/`, disjoint `custody/`, `HELP.txt`, and `QUESTIONS.md`, covering both filesystem and connector actions, with `SEALED_ANSWER_KEY.json` kept separately).

```text
incident                          offline_cli                 signal              staging_check
--------------------------------  --------------------------  ------------------  -------------
incident_a (clean + revoke)       verify=True explain=True    unknown=0           ok
incident_b (tampered log)         verify=False explain=False  tampering rejected  ok
incident_c (lost reply + revoke)  verify=True explain=True    unknown=1           ok
```

**Open release gate for Trial 5:** Running these blind bundles with five new human incident responders who do not know Capgate and publishing their scores, times, and points of confusion.
