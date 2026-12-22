# Spec 0036 — Wide UTF-8 paths, contained symlinks, and everyday repository limits

**Status** In progress. Wide printable-ASCII and RFC 3629 UTF-8 canonical path grammar implemented and formally checked in lockstep across Rust, Rattle, AnTT specs/proofs (`check_grammar.py`, `check_logic.py`, 526 standalone + 135 adapter declarations, 23/23 mutation controls), and WASM; snapshot ceilings raised (`64 MiB` file, `256 MiB` total, `65,536` entries) with directory-level sync and contained relative symlink resolution on base scans; subfolder `git` refusal shim + `GIT_CEILING_DIRECTORIES` wired across enforced and cooperative sessions; and `everyday-work` gated with `--strict-exit` in CI. Remaining gate before Complete: Linux `Enforced` CI `everyday-work --strict-exit` green across all 6 fixtures.

**Evidence** Verified locally on `Darwin/arm64` via `cargo test --offline --workspace --locked`, [vectors.rs](../../crates/capgate-protocol/tests/integration/vectors.rs), [check_grammar.py](../../scripts/verification/rattle/check_grammar.py) (7/7 `.rt` files + 95 function bodies), [check_logic.py](../../scripts/verification/rattle/check_logic.py) (526 standalone + 135 adapter declarations, 23/23 negative mutations rejected including UTF-16 surrogate upper bound), [differential.py](../../scripts/verification/rattle/differential.py) (4,984 Stage 1 + 2,435 Stage 2 exchanges + 8 projection mutations + NIST CAVP), [check_vectors.mjs](../../scripts/verification/check_vectors.mjs), `CAPGATE_REQUIRE_WASM=1` differential parity, [snapshot.rs](../../crates/capgate-runtime/src/local_session/snapshot.rs) symlink/ceiling tests, [runner.rs](../../crates/capgate-runtime/src/local_session/runner.rs) `GIT_CEILING_DIRECTORIES` + refusal shim test, [view.rs](../../integrations/sessions/tests/view.rs) (7/7), `6/6` whole-workspace `session init-workspace` probes, and `scripts/stress/run.sh --trial everyday-work --size short --verify-negative-controls` (`6/6` projects `ok` on core + build/test steps with honest `git = refused` on macOS `Cooperative`, recorded in [everyday_work_stress_report.md](../trials/everyday_work_stress_report.md)).

This specification removes the remaining everyday repository blockers exposed by
[Trial 1 (`everyday-work`)](0032_everyday_work_stress_test.md#41-everyday-work-the-litmus-test)
in [the stress report](../trials/everyday_work_stress_report.md):

1. Canonical path validation rejects spaces, standard programming punctuation (`@`, `[`, `]`, `+`),
   and valid UTF-8 filenames (`Preview Content/icon.png`, `src/routes/[id].tsx`, `src/c++`,
   `node_modules/@types`, `docs/café-日本語.md`).
2. Workspace snapshots reject legitimate repositories with files larger than 4 MiB or more than
   4,096 entries.
3. Workspace scans refuse all symlinks unconditionally, including harmless relative symlinks
   pointing strictly inside the granted subtree.
4. Running `git` inside a `--allow <subfolder>` enforced session where `.git/` is outside the
   grant fails with an opaque VCS error instead of an explicit refusal pointing to `capgate review`.

It builds on [Spec 0000](0000_design_philosophy.md),
[core protocol](0001_initial_spec.md),
[Rattle formal verification](0002_rattle_migration.md),
[enforced Linux sessions](0026_linux_enforced_fuse_sessions_and_hot_reload.md),
[everyday commands](0029_ergonomic_cli_porcelain_and_deployment_homes.md), and
[everyday work stress testing](0032_everyday_work_stress_test.md).
No wire frame sizes, domain numbers, reason precedence, or stored audit record schemas change.

---

## 1. Opening scenes

### Scene A — Real filenames work without renaming the repository

> I run `capgate run --allow Sources -- ...` on a mobile repo containing
> `Sources/Launch Screen.txt` and `Preview Content/icon.png`, or `--allow src` on a
> TypeScript/C++ repo containing `src/routes/[id].tsx`, `src/c++/bridge.txt`,
> `@types/node/index.d.ts`, and `docs/café-日本語.md`. Listing, searching, editing,
> building, testing, and `capgate review --apply` all succeed, while NUL bytes,
> control characters, backslashes, `.` / `..`, and ill-formed UTF-8 remain rejected
> byte-for-byte identically across Rust, Rattle, AnTT proofs, and WASM.

### Scene B — Larger repositories and internal relative symlinks work safely

> I run `capgate run --allow src` on a repo with a 5 MiB binary fixture inside `src/`
> or a relative symlink `src/alias.txt -> lib.txt`, and `capgate session init-workspace`
> on a repo with 4,500 files. Safe relative symlinks resolving to **regular files**
> strictly inside the authorized boundary are materialized and readable; symlinks to
> directories, absolute symlinks, escaping or intermediate `..`-bouncing symlinks,
> loops, staged-view symlinks, and writeback through symlinks remain strictly forbidden.

### Scene C — Honest subfolder Git refusal without weakening isolation

> I run a coding tool inside `capgate run --allow src`. Because `.git/` sits outside
> `src/`, the session never exposes `.git/`. If the tool invokes `git`, it receives a
> clear, actionable refusal explaining that `.git` is outside the allowed folder and
> pointing to `capgate review`, while any session that *does* grant `.git/` still
> delegates to the system `git` binary unchanged.

### What this version explicitly refuses

- Empty paths, paths exceeding 128 UTF-8 bytes, leading/trailing/duplicate `/`, `.` or `..`
  segments, ASCII control bytes (`0x00..=0x1F`, `0x7F`), backslashes (`\`), overlong UTF-8,
  UTF-16 surrogates (`U+D800..=U+DFFF`), code points above `U+10FFFF`, truncated multi-byte
  sequences, and non-zero trailing padding after `len`.
- Absolute symlinks, symlinks resolving outside the granted subtree (subset scan) or workspace
  root (whole-workspace scan), symlink chains deeper than 8 hops or containing loops, any
  symlink created inside a staged session output (`require_single_link_files == true`), and
  any `review --apply` writeback touching a symlink on disk.
- Exposing `.git/` from outside `--allow`.

---

## 2. Separate mechanisms (Spec 0000 §5)

These mechanisms change for different reasons and stay decoupled:

| Mechanism | Owner | Changes when |
|---|---|---|
| Canonical UTF-8 & printable-ASCII path syntax | `capgate-protocol` + `core/evaluator` (`resource.rt`, `Model.antt`, `proofs/`) + `capgate-wasm` | Canonical `ResourceScope` path grammar changes |
| Snapshot ceilings & contained relative symlink scanning | `capgate-runtime` (`local_session/snapshot.rs`, `executor.rs`) + `capgate-crypto` (`snapshot.rs`) | Workspace snapshot limits or base-scan symlink policy changes |
| Actionable subfolder `git` refusal shim | `capgate-cli` (`enforced_session/linux_sys.rs`, `mod.rs`) | Enforced Linux session presentation changes |

No VCS or provider noun enters core grant fields, evaluator rules, state tables, or audit
schemas. Non-filesystem resource adapters (`ResourcePath` / `capgate-connector`) inherit the
same canonical UTF-8/punctuation scope grammar unchanged without touching adapter contracts.

---

## 3. Design

### 3.1 Canonical path grammar (Rust + Rattle + AnTT + WASM lockstep)

A canonical relative path `bytes` (`1 <= len <= 128`, followed by `128 - len` zero padding bytes
in fixed 132-byte `ResourceScope` slots) is valid iff:

- It is split by `/` (`0x2F`) into one or more non-empty segments, with no leading or trailing `/`.
- No segment equals `.` or `..`.
- Every segment is a sequence of valid single-byte or UTF-8 multi-byte characters:
  - **1-byte printable ASCII:** `0x20..=0x7E` excluding `/` (`0x2F`) and `\` (`0x5C`).
  - **2-byte UTF-8:** `0xC2..=0xDF`, `0x80..=0xBF`.
  - **3-byte UTF-8:**
    - `0xE0`, `0xA0..=0xBF`, `0x80..=0xBF` (rejects overlongs),
    - `0xE1..=0xEC` or `0xEE..=0xEF`, `0x80..=0xBF`, `0x80..=0xBF`,
    - `0xED`, `0x80..=0x9F`, `0x80..=0xBF` (rejects UTF-16 surrogates `U+D800..=U+DFFF`).
  - **4-byte UTF-8:**
    - `0xF0`, `0x90..=0xBF`, `0x80..=0xBF`, `0x80..=0xBF` (rejects overlongs),
    - `0xF1..=0xF3`, `0x80..=0xBF`, `0x80..=0xBF`, `0x80..=0xBF`,
    - `0xF4`, `0x80..=0x8F`, `0x80..=0xBF`, `0x80..=0xBF` (rejects `> U+10FFFF`).
- No multi-byte UTF-8 sequence is truncated before `/` or end-of-path.

`core/evaluator/src/resource.rt` implements this as a deterministic single-pass `#[total]`
automaton tracking `(component_state, utf8_state)` with zero extra allocation, proved equivalent
to the independent `Model.antt` `path` predicate in `core/evaluator/proofs/Invariants.antt` and
`Loops.antt`, and verified byte-for-byte against `capgate-protocol::validate_fs_path` and
`integrations/capgate-wasm`.

### 3.2 Snapshot ceilings and safe contained relative symlinks

- Raise `capgate_runtime::local_session::snapshot` ceilings:
  - `MAX_SNAPSHOT_FILE_BYTES`: `64 MiB` (`64 * 1024 * 1024`),
  - `MAX_SNAPSHOT_TOTAL_BYTES`: `256 MiB` (`256 * 1024 * 1024`),
  - `MAX_SNAPSHOT_ENTRIES`: `65_536`,
  - Raise `capgate_crypto::snapshot::MAX_SNAPSHOT_BLOB_BYTES` to `264 MiB` (headroom for headers
    over 256 MiB payloads) and `WorkspaceExecutor`'s `read_slice_bounded` file-size ceiling to
    `64 MiB` (`MAX_EXEC_SLICE_FILE_BYTES`) while keeping whole-file `MAX_EXEC_READ_BYTES` at `16 MiB`.
- Safe contained relative symlinks during **owner base scans** (`scan_dir(_, false)` and
  `scan_subset_dir`):
  - Only when `require_single_link_files == false` (staged session outputs always pass `true`
    and continue rejecting every symlink unconditionally).
  - Resolve the symlink iteratively up to `MAX_SYMLINK_HOPS = 8`:
    - Reject absolute targets (`starts_with('/')`), NUL/non-UTF-8 targets, or any `..` escaping
      above the boundary root.
    - Verify every intermediate step of the relative target never leaves the authorized boundary
      (rejecting `..` excursions such as `../secrets/../src/lib.txt` or traversing excluded
      subtrees) and verify the resolved logical path is a valid canonical relative path satisfying
      `carve_out_rule_matches(include, excludes, &target_scope)` for `scan_subset_dir`.
    - Verify the resolved target on disk via `symlink_metadata` / `open_regular` without escaping
      ancestors, rejecting loops, dangling links, symlinks to directories (preventing exponential
      directory-symlink expansion), and special files.
    - Materialize the resolved regular file bytes into the private managed snapshot and serve
      enforced read-only session reads from that materialized view while keeping the gateway's
      pinned workspace identity bound to the live workspace root and preserving
      `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV)` unchanged;
      `writeback.rs` never follows or overwrites symlinks on disk.

### 3.3 Actionable subfolder Git refusal in Linux enforced sessions

When starting a Linux `Enforced` session whose mounted view does not include `.git`, `linux_sys.rs`
writes a read-only (`0555`) executable wrapper at `/run/capgate/bin/git` inside the private tmpfs
jail and prepends `/run/capgate/bin` to the session `PATH`:
- If `/workspace/.git` or `./.git` exists inside the allowed view, the wrapper executes
  `/usr/bin/git "$@"` unchanged.
- Otherwise it prints a clear refusal explaining that `.git` is outside the allowed folder and
  pointing to `capgate review`, then exits `126`.

---

## 4. Acceptance and negative controls

- [x] **Wide UTF-8 & punctuation parity.** Rust (`capgate-protocol`), Rattle (`core/evaluator`),
  AnTT standalone proofs (`check_grammar.py`, `check_logic.py` + all 23 mutation controls),
  `differential.py` (Stage 1 + Stage 2), and `capgate-wasm` agree byte-for-byte on positive
  UTF-8/space/punctuation cases (`Preview Content/icon.png`, `[id].tsx`, `@types`, `c++`,
  `café-日本語.md`) and negative controls (NUL, controls, `\`, `.`, `..`, overlong UTF-8,
  UTF-16 surrogates, `> U+10FFFF`, truncated multi-byte sequences before `/` or EOF).
- [ ] **Snapshot limits & safe contained symlinks.** `5 MiB` files (`large-file-assets`),
  `> 4,096` entries (`many-files-git`), and contained relative symlinks (`symlink-rust-like`)
  succeed in both everyday `capgate run --allow` and `session init-workspace`. Negative controls
  reject escaping relative symlinks, absolute symlinks, symlink loops, staged-view symlinks,
  writeback onto symlinks, and preserve `0` escapes in Trial 2 (`hostile-agent`).
- [ ] **Actionable subfolder Git refusal.** Running `git` inside a `--allow <subfolder>` Linux
  `Enforced` session fails with an explicit refusal pointing to `capgate review` while never
  exposing `.git/`.
- [ ] **Trial 1 (`everyday-work`) GREEN in CI.** `scripts/stress/run.sh --trial everyday-work --size short --verify-negative-controls --strict-exit`
  passes in CI (all 5 stress trials gated with `--strict-exit`), and
  [the stress report](../trials/everyday_work_stress_report.md) +
  [Spec 0032](0032_everyday_work_stress_test.md) are refreshed with Linux `Enforced` and
  macOS `Cooperative` results.
