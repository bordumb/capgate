# Spec 0037 — Lazy backing-tree reads, large repositories, and recursive scope exclusions

**Status** Complete. All core lockstep protocol changes (`SegmentName`, `SegmentPrefix`, `WholeTree`), Rattle/AnTT proofs, zero-import WASM verifier parity, CLI `--allow .` / `--except` / `--exclude` parsing, read-only `BackingTreeReader` port, delta copy-on-first-write review overlay, scope-checked writeback, macOS Seatbelt `(deny file-link)`, 64-bit `CapgateFS` file-size support, and the shared macOS (`Enforced` FSKit v3 + Seatbelt) and Linux (`Enforced` FUSE + namespaces) conformance and 2 GB / 20,000-file benchmark suites are implemented and verified.

**Evidence** Verified on macOS ARM64 and hosted Linux `ubuntu-24.04` CI (PR #54, revision `30aa473`, workflow run `51254322543` and follow-up review-fix revision on `feat/lazy-backing-tree-and-exclusions`) via
[protocol scope tests](../../crates/capgate-protocol/tests/integration/tool_calls.rs),
[Rattle differential suite](../../scripts/verification/rattle/differential.py) (5,000 Stage 1 + 2,435 Stage 2 exchanges, 8 implementation mutation controls),
[Rattle grammar check](../../scripts/verification/rattle/check_grammar.py) (7 `.rt` modules),
[AnTT proof & mutation check](../../scripts/verification/rattle/check_logic.py) (550 declarations, 23 negative proof-mutation controls),
[WASM differential parity](../../crates/capgate-cli/tests/differential/offline_verifiers.rs) (`CAPGATE_REQUIRE_WASM=1`),
[backing-tree pruning, symlink-retarget & negative controls](../../crates/capgate-runtime/src/local_session/backing_tree.rs),
[WholeTree root revocation & VFS liveness tests](../../crates/capgate-cli/src/enforced_session/tests.rs),
[tampered-manifest writeback scope check](../../crates/capgate-cli/src/writeback.rs),
[Seatbelt profile rules](../../crates/capgate-cli/src/enforced_session/macos/seatbelt.rs),
[protected-session mutation harness](../../scripts/verification/protected_session_mutations.py), and
[shared macOS FSKit v3 + Linux FUSE conformance and 2 GB / 20,000-file benchmark](../../crates/capgate-cli/tests/e2e/lazy_backing_and_exclusions.rs) (macOS ARM64 `startup = 0.577–0.677s` vs `< 1.5s`, peak supervisor RSS `28.66–28.91 MiB` vs `< 96 MiB`; Linux `ubuntu-24.04` `Enforced` FUSE all 5 tests passing in `ci/rust-and-vectors`).

This specification combines two capabilities that belong to the same mediation boundary:

1. **Lazy backing-tree reads:** Replace eager in-memory file loading at session start with
   a small, read-only **backing-tree reader port** underneath the shared session engine so
   untouched files stream on demand and only modified paths enter the bounded review overlay.
2. **Recursive file and folder exclusions with Mac and Linux parity:** Extend `Include \ {Excludes}`
   carve-outs from single fixed paths to bounded segment names and segment prefixes (such
   as excluding every `.env*` file and every `private/` folder anywhere under `src/`, or
   granting the whole project root `.` minus `.env*`, `private/`, and `apps/Messages/`),
   enforced identically across Linux and macOS through one shared port.

It builds on [design philosophy](0000_design_philosophy.md),
[core protocol](0001_initial_spec.md),
[Rattle formal verification](0002_rattle_migration.md),
[reviewable workspace changes](0007_reviewable_workspace_changes.md),
[schema v2 carve-out scopes](0019_schema_v2_composable_protocol.md),
[copy-on-write workspaces](0023_unified_session_cli_cow_workspaces_and_edge_merge.md),
[enforced Linux sessions](0026_linux_enforced_fuse_sessions_and_hot_reload.md),
[everyday commands](0029_ergonomic_cli_porcelain_and_deployment_homes.md),
[everyday work stress testing](0032_everyday_work_stress_test.md),
[protected sessions on a Mac](0033_protected_sessions_on_a_mac.md),
[fast protected file access](0035_fast_protected_file_access_and_concurrency.md) and
[wide UTF-8 paths and contained symlinks](0036_wide_paths_symlinks_and_repo_limits.md).

## 1. Opening scenes

### Scene A — Starting fast in a multi-gigabyte repository

> My repository has 40,000 files and 4 GB of recorded test fixtures and media inside
> the folder I want an agent to work on. I want `capgate run --allow app` to start
> in under a second without reading gigabytes into memory. The agent should be able
> to inspect slices of large fixtures, edit three source files and exit. When I run
> `capgate review --apply`, Capgate should still catch if I edited one of those
> three source files on my host while the agent was working.

```console
$ capgate run --allow app -- ./run-tests-and-fix.sh
Session 4c1e9a02 · app (38,412 entries, lazy backing view) · protected
$ capgate review
Review 7b20d11f · 3 files changed (+42 -9) · untouched files: 38,409
```

### Scene B — Broad access minus `.env*` and private folders on Mac and Linux

> I want an agent to work freely across `src/`—or across my whole repository `.`—on
> either my MacBook or my Linux box, without ever reading any `.env`, `.env.local`,
> `.env.production`, `.env.swp`, any `private/` folder at any depth, or `apps/Messages/`.
> I should not have to hunt down and list every subfolder containing a `.env` file, and
> a new `.env.local` or symlink inside the tree must not slip past.

```console
$ capgate run --allow src --except '.env*' --except private -- ./agent.sh
Session 8a31d04f · src (except .env*, private) · protected

$ capgate run --allow . --except '.env*' --except private --except apps/Messages -- ./agent.sh
Session 9c02e71b · . (except .env*, private, apps/Messages) · protected
```

The wording and numbers are illustrative.

### What this version promises

- **Startup time and memory scale with visible directory entries and edits, not total bytes.**
  Starting a session indexes metadata for the allowed, non-excluded tree without reading
  untouched file contents into RAM or hashing multi-gigabyte untouched files up front.
- **Expressive, deterministic exclusions across folders and whole roots.** Callers can keep
  granting a folder or file (`--allow src`) and combine it with repeatable exclusions
  (`--except`), including exact files/subtrees (`apps/Messages`), recursive segment names
  (`private`, `.env`), and recursive segment prefixes (`.env*`), as well as `--allow .`
  when paired with at least one `--except` rule.
- **Zero-touch pruning of excluded files and folders.** Excluded directories (`private/`,
  `apps/Messages/`) are pruned before descent—never opened, listed, or counted—and excluded
  files (`.env*`) are never opened, hashed, listed in directory reads, or reachable through
  symlinks, hardlinks, or renames.
- **Identical Mac and Linux behavior through one shared port.** Both Linux FUSE + namespace
  sessions ([Spec 0026](0026_linux_enforced_fuse_sessions_and_hot_reload.md)) and macOS
  protected sessions ([Spec 0033](0033_protected_sessions_on_a_mac.md)) evaluate the exact
  same scope rules, lazy backing reader, open-handle revocation cutoff, review overlay, and
  refusal evidence, while scrubbing inherited terminal environment variables on both OSes.
- **Pinned identity against mid-session host swaps.** Every lazy read verifies that
  the backing file still has the exact device, inode, modification timestamp and length
  recorded when the session started, without following unexpected symlinks.
- **Bounded copy-on-first-write and fail-closed apply.** Reading a 4 GB file uses constant
  memory; modifying a file promotes only that file into the bounded private review overlay,
  refuses mutations targeting excluded names, and checks host conflict preconditions before
  writing anything back.

### What it does not promise

- **Finding secrets disguised under allowed filenames or buried in `.git` history.** Path
  and segment exclusions block live files and directories matching those rules (such as
  `.env*` or `private/`). If `.git/` is included in `--allow .` and a secret was committed
  into Git packfiles months ago under a hash filename—or pasted directly into an allowed
  source file—a path rule cannot redact it; exclude `.git` as well when history may hold
  retired secrets.
- **Arbitrary regular expressions or mid-segment wildcards.** Exclusions support exact
  paths, prefix subtrees, exact segment names (`private`), and segment prefixes (`.env*`).
  Unbounded globs (`*secret*`, `a/**/b/*.bak`) and backtracking regexes are refused up front
  so core evaluation remains linear-time and formally proved.
- **Editing multi-gigabyte files in place.** A single file opened for writing must still fit
  within the session's staged overlay file-size and total-byte budgets (`EFBIG` / `ENOSPC`
  on overflow, leaving earlier staged edits intact).
- **Snapshot isolation against concurrent host edits to untouched files.** If the owner
  overwrites or truncates an untouched backing file on the host *while* the session is
  reading it, the pinned reader detects the changed `(dev, ino, mtime, size)` and fails
  reads on that file with `ESTALE` rather than serving mixed bytes.

## 2. Where we start from

| Today | Consequence |
|---|---|
| Session start reads and SHA-512-hashes every allowed file's full bytes into an in-memory tree snapshot (`Vec<u8>` per file). | Memory use and startup latency grow with total byte size of the granted folder, stalling or hitting memory caps on multi-gigabyte repositories even when 99% of files are never read. |
| `MatchMode` supports only `Exact (1)` and `PrefixSubtree (2)`, and `--allow .` is unconditionally rejected. | Excluding `.env*` or `private/` across a multi-package tree is impossible when there are more than four nested `.env` locations (`MAX_HOP_EXCLUDES = 4`) or when a new `.env.local` path is not known ahead of time. |
| Contained relative symlinks ([Spec 0036](0036_wide_paths_symlinks_and_repo_limits.md)) check containment against the outer root/grant prefix during eager snapshot scans. | Under lazy reads and recursive exclusions, every symlink hop and resolved target—plus every overlay `create`/`rename`—must also be checked against `Include \ {Excludes}` so `src/alias -> .env.local` can never bypass a carve-out. |

## 3. Normative contracts

Separate five parts behind explicit boundaries, because they change for different
reasons ([Spec 0000 §5](0000_design_philosophy.md#5-put-complexity-where-it-can-be-solved-once)):

| Part | Role | Owns |
|---|---|---|
| **Domain-blind scope & segment carve-out lattice** | Core authority rule (`capgate-protocol`, `core/evaluator`, `capgate-wasm`) | Fixed 132-byte `ResourceScope` modes (`Exact`, `PrefixSubtree`, `SegmentName`, `SegmentPrefix`, `WholeTree`), linear-time `covers` matching, and multi-hop delegation narrowing |
| **Exclusion-pruned metadata index** | Fast startup manifest | Walking non-excluded paths once at session start (pruning excluded directories immediately) to record canonical path, entry kind, size, mode bit and host `(dev, ino, mtime)` pin |
| **Backing-tree reader port** | Read-only data port under the shared session engine | Serving `read_at(path, offset, len)` slices and on-demand base digests for unmodified, non-excluded files with `O_NOFOLLOW` and bounded host descriptors |
| **Copy-on-write review overlay** | Private mutation layer | Holding only created, modified, mode-changed or deleted entries within explicit budgets while refusing any mutation targeting an excluded scope |
| **Thin Linux & macOS containment adapters** | OS enforcement boundary ([Spec 0026](0026_linux_enforced_fuse_sessions_and_hot_reload.md), [Spec 0033](0033_protected_sessions_on_a_mac.md)) | Preventing direct host-disk or network bypass so every workspace operation passes through the shared session delivery port on both OSes |

No wire frame sizes (`132`-byte `ResourceScope`, `6,224`-byte `EvaluateActionRequestV2`),
domain numbers, reason precedence, or stored audit record layouts change. No filesystem-only,
VCS, or OS noun enters core authority or audit contracts.

### 3.1 Bounded segment & prefix carve-outs (`Include \ {Excludes}`)

Extend `MatchMode` (`bytes[at + 1]` in the existing 132-byte `ResourceScope` slot, under
`Policy.schema >= 2`) in lockstep across Rust, Rattle (`core/evaluator/src/resource.rt`,
`stage2.rt`, `specs/Model.antt`, `proofs/`), and WASM:

| `MatchMode` | Wire | Allowed in | Canonical `path` constraint | Matches canonical target path `T = s_1/.../s_k` iff |
|---|---:|---|---|---|
| `Exact` | `1` | `include`, `excludes` | `1..=128` canonical path bytes | `T == path` |
| `PrefixSubtree` | `2` | `include`, `excludes` | `1..=128` canonical path bytes | `T == path` or `T` starts with `path + "/"` |
| `SegmentName` | `3` | `excludes` only | `1..=128` single-segment bytes (zero `'/'`, valid segment under Spec 0036 §3.1) | Any segment `s_i` of `T` equals `path` |
| `SegmentPrefix` | `4` | `excludes` only | `1..=128` single-segment bytes (zero `'/'`, valid segment under Spec 0036 §3.1) | Any segment `s_i` of `T` starts with byte prefix `path` |
| `WholeTree` | `5` | `include` only | `len == 0` and all 128 path bytes zeroed | Always `true` (every valid target path in `kind`) |

1. **Unified `covers(A, B)` lattice and multi-hop delegation narrowing:**
   - Request authorization remains `covers(include, target) && !excludes.any(|ex| covers(ex, target))`
     returning `Deny(ReasonCode::ResourceDenied)` on mismatch.
   - `covers(A, B)` holds iff every path matched by `B` is matched by `A`:
     - `A = WholeTree`: `true` for all `B`.
     - `A = Exact(p)`: `B == Exact(p)`.
     - `A = PrefixSubtree(p)`: `B` is `Exact(q)` or `PrefixSubtree(q)` with `q == p` or `q`
       starting with `p + "/"`.
     - `A = SegmentName(s)`: `B == SegmentName(s)`, or `B` is `Exact(q)` / `PrefixSubtree(q)`
       having at least one segment equal to `s`.
     - `A = SegmentPrefix(s)`: `B` is `SegmentPrefix(t)` / `SegmentName(t)` with
       `t.starts_with(s)`, or `B` is `Exact(q)` / `PrefixSubtree(q)` having at least one
       segment starting with `s`.
   - **Canonical `excludes` validity on a hop (`include`, `excludes`):**
     - `include` is `Exact`, `PrefixSubtree`, or `WholeTree`; `Exact` includes require
       `exclude_count == 0`.
     - Every `ex` has `ex.kind == include.kind`, uses `MatchMode` `1..=4`, is strictly sorted
       by `(match_mode, path_bytes)` with no pairwise redundancy (`!covers(ex_i, ex_j)` for
       `i != j`), does not wipe out `include` (`!covers(ex, include)`), and—when `ex` is
       `Exact` or `PrefixSubtree`—satisfies `covers(include, ex)`.
   - **Parent-to-child attenuation (`(child_inc \ child_ex) ⊆ (parent_inc \ parent_ex)`):**
     - `covers(parent_inc, child_inc)` and `!child_ex.any(|c_ex| covers(c_ex, child_inc))`.
     - For every `p_ex` in `parent_ex`:
       - If `covers(p_ex, child_inc)`, reject with `ReasonCode::Escalation` (`child_inc`
         enters an ancestor's excluded zone, such as `child_inc = Exact("src/.env.local")`
         under `p_ex = SegmentPrefix(".env")`).
       - Otherwise, if `p_ex` and `child_inc` are disjoint (`child_inc` is `Exact`, or
         `p_ex` is `Exact`/`PrefixSubtree` with `!covers(child_inc, p_ex)`), `child` avoids
         `p_ex`.
       - Otherwise (`p_ex` overlaps `child_inc`, which always holds for `SegmentName` and
         `SegmentPrefix` over any `PrefixSubtree` or `WholeTree` child), require at least one
         `c_ex` in `child_ex` with `covers(c_ex, p_ex)`. Dropping or weakening `.env*` or
         `private` on a delegated subtree is therefore rejected as `ReasonCode::Escalation`.

2. **CLI parsing rules (`capgate run` and `capgate grant` / `attenuate`):**
   - Everyday `capgate run` accepts `--allow <PATH|.>` and repeatable `--except <RULE>` (up to
     `MAX_HOP_EXCLUDES = 4` rules per hop; expert `grant` / `attenuate` accept matching
     `--exclude` syntax):
     - `--allow .` mints `MatchMode::WholeTree` and **requires at least one `--except` rule**
       in everyday `capgate run` (refusing bare `--allow .` with an actionable hint suggesting
       `--except '.env*'`).
     - An `--except` rule containing `'/'` (or resolving to an existing root-level path when
       explicitly written with `./` or trailing `/`) parses as `Exact` (if an existing regular
       file and no trailing `'/'`) or `PrefixSubtree`; any `'/'`-containing rule that also
       contains `'*'` is rejected fail-closed with a structured CLI error rather than
       silently treated as a literal character.
     - A single-segment `--except` rule with no `'/'` ending in a single trailing `'*'` (with
       no other `'*'` or `'?'`, and non-empty prefix, e.g. `'.env*'`) strips the trailing `'*'`
       and mints `MatchMode::SegmentPrefix(".env")`.
     - A single-segment `--except` rule with no `'/'` and no wildcard (e.g. `private` or
       `.env`) mints `MatchMode::SegmentName`, excluding any file or folder of that name at
       any depth under `--allow`.
     - Any unsupported glob syntax (`*foo`, `a*b`, `?`, `**`) fails closed with exit code `125`
       and names the supported forms.

### 3.2 The backing-tree reader port and exclusion-pruned indexing

The shared session engine never calls `std::fs` directly. It indexes visible metadata and
reads unmodified file ranges through one read-only port with three implementations:

1. **Pinned host-tree reader** (everyday `capgate run --allow` on Linux and macOS):
   - **Exclusion-pruned walk:** Walks only inside `include` and evaluates `excludes` on every
     candidate relative path *before* descending into directories or opening files. When a
     directory matches `excludes` (for example `src/private` or `apps/Messages`), traversal
     prunes that subtree immediately—zero `readdir`, zero `open`, and zero entry-count leakage.
   - **Symlink hop and target validation:** Anchors traversal to a directory descriptor opened
     at the workspace root and resolves relative components with `O_NOFOLLOW` per component.
     Contained relative symlinks ([Spec 0036 §3.2](0036_wide_paths_symlinks_and_repo_limits.md#32-snapshot-ceilings-and-safe-contained-relative-symlinks))
     are permitted only when **every intermediate hop and the final resolved canonical relative
     path** satisfy `include \ excludes`; a symlink `src/notes.txt -> .env` or
     `src/sub/ref -> ../private/key.pem` is rejected before opening the target.
   - **Pinned identity verification:** Before serving bytes on `read_at`, verifies `fstat` on
     the opened descriptor matches the startup index's `(dev, ino)`, regular-file type, byte
     length, and high-resolution modification timestamp (`mtime`). Any mismatch returns a
     structured stale-backing error (`ESTALE`) and never serves post-swap bytes.
   - **Bounded descriptor pool:** Uses an internal bounded LRU descriptor pool (e.g. `<= 64`
     host fds) so reading across 40,000 files never exhausts process `NOFILE` limits.
2. **Content-addressed revision reader** (managed workspace stores in
   [Spec 0023](0023_unified_session_cli_cow_workspaces_and_edge_merge.md)):
   - Serves byte ranges directly from immutable content-addressed blob files on disk without
     materializing a whole workspace revision in memory, applying the exact same
     `include \ excludes` visibility filter.
3. **In-memory test reader**:
   - Backs deterministic unit, conformance, and fault-injection tests on any host OS.

### 3.3 Open-time handle authorization, revocation, and Mac/Linux security parity

1. **Bounded prefix cache, lazy tail reads.** When [Spec 0035](0035_fast_protected_file_access_and_concurrency.md)
   authorizes an unmetered file on `open`, it may cache at most a small bounded prefix (such
   as `<= 64 KiB`) per open handle—never the full contents of a large file. Reads past that
   prefix check zero-window handle liveness (or synchronous gateway quota/liveness when
   metered) and stream the requested slice from the backing-tree reader port.
2. **Zero-window revocation still holds.** No raw host file descriptor is ever passed into
   the Linux mount child or across the macOS FSKit / IPC session link. When a grant expires or
   is revoked, the very next `read` on an already-open 4 GB file fails immediately with
   `EACCES` on both Linux (`FOPEN_DIRECT_IO`) and macOS (`FSKernelCacheCoherencyTypeNoCache`).
3. **Cross-platform enforcement parity and bypass closure (Linux and macOS):**
   - **One VFS authority on both platforms:** Both Linux (`LinuxFuseBridge`) and macOS
     ([Spec 0033](0033_protected_sessions_on_a_mac.md) FSKit adapter over `SessionDeliveryPort`)
     omit excluded entries from `readdir`, refuse `lookup`/`open`/`getattr` on excluded paths,
     and refuse `create`, `mkdir`, `write`, `unlink`, `rmdir`, and `rename` whose source or
     destination matches an excluded scope (preventing an agent from creating or renaming a
     file onto `.env.local` or inside `private/`).
   - **No hardlink or raw-disk bypass:** Neither VFS adapter exposes hardlink creation, and
     excluded files never receive VFS inode entries. On Linux, `pivot_root` removes the raw
     host filesystem from the session's mount namespace. On macOS, Seatbelt denies direct
     `file-read*`, `file-write*`, and `file-link` operations on the raw host project directory
     (forcing workspace access through the session's FSKit mount) and mirrors excluded
     segment/subtree rules plus protected user credential paths at the Darwin kernel layer as
     defense-in-depth.
   - **Scrubbed inherited environment:** Both Linux and macOS sessions scrub inherited parent
     environment variables by default (`ScrubbedEnvAllowlist`), so variables previously loaded
     in the owner's shell via `source .env` cannot be read through `env` or `/proc/self/environ`
     unless explicitly named in `--pass-env`.

### 3.4 Copy-on-first-write into the review overlay and conflict-safe apply

1. **Read paths pay zero overlay budget.** `lookup`, `getattr`, `opendir`, `readdir`
   and read-only `open`/`read` never copy a file into the review overlay.
2. **First mutation pins base digest and copies bounded bytes.** When a writable session
   opens a non-excluded base file for writing, truncates it, changes its mode, renames it
   or unlinks it:
   - For `unlink`, record the base file's SHA-512 digest (computed once on demand from the
     pinned backing reader if not yet cached) and mark a tombstone in the overlay.
   - For `write` or non-zero `truncate` on an existing base file, check that the base size
     and target size fit within the overlay's per-file and total byte budgets **before**
     copying bytes into the overlay, and record the base file's verified SHA-512 digest on
     promotion (`EFBIG` / `ENOSPC` on budget overflow without mutating the overlay).
3. **Startup index bound and compact candidate sealing.** Enforce an explicit maximum indexed
   entry count (for example `250,000` entries) with bounded memory. `capgate review` seals a
   compact delta manifest of touched paths (with pre-edit base SHA-512 and post-edit bytes)
   rather than duplicating untouched gigabytes into `candidate.snap`.
4. **Apply preconditions and exclusion defense-in-depth.** Before writing any change back to
   the project, re-verify that every candidate entry satisfies the session's `include \ excludes`
   rule (refusing any tampered manifest entry targeting `.env*` or `private/`), has zero
   case-only collisions ([Spec 0033](0033_protected_sessions_on_a_mac.md)), and still matches
   its recorded pre-edit base SHA-512 on the host with no symlink along any ancestor.

## 4. Work backwards from how it fails

| What goes wrong | Required behavior |
|---|---|
| The allowed folder holds 4 GB of binary fixtures; the agent only edits `src/config.toml`. | Session starts in `< 1s`, peak supervisor RSS stays `< 64 MiB` above baseline, and `review --apply` updates `src/config.toml` cleanly. |
| The owner runs `capgate run --allow src --except '.env*' --except private` (or `--allow . --except '.env*' --except private --except apps/Messages`), and nested `.env`, `src/api/.env.local`, and `src/billing/private/keys.pem` exist. | Excluded folders are pruned without descent; excluded files are absent from `readdir` and refused on direct `open` on both macOS and Linux, while `src/env.rs` and `src/private_helpers.rs` remain readable. |
| Inside `src/`, a relative symlink `src/harmless.txt -> .env.local` or `src/sub/link -> ../private/secret` points to an excluded path. | Symlink hop/target check against `include \ excludes` rejects the symlink fail-closed before opening the target on both macOS and Linux; zero bytes are read. |
| Inside a writable session, the agent tries to create `src/.env.local`, rename `src/tmp.txt` to `src/.env`, or hardlink a host `.env` file into `/tmp`. | VFS refuses `create`/`rename` onto excluded paths with `EACCES`; hardlinking raw host paths is blocked by `pivot_root` on Linux and Seatbelt (`deny file-read*` + `deny file-link`) on macOS. |
| The owner previously ran `source .env` in their terminal before starting `capgate run`. | Scrubbed environment allowlist strips inherited variables on both macOS and Linux; `printenv` inside the session reveals none of them. |
| A delegated worker attempts to attenuate `src \ {.env*}` into `src/auth` without preserving `.env*` in `excludes`, or into `Exact("src/auth/.env.local")`. | Rejected with `ReasonCode::Escalation` identically across Rust, Rattle, and WASM. |
| While the session is running, a host script replaces `app/data.bin` with a symlink to `~/.ssh/id_rsa`, or edits `app/data.bin` in place to the same length. | Component-wise `O_NOFOLLOW` and pinned `(dev, ino, mtime, size)` reject subsequent reads with `ESTALE` / `EACCES`; zero post-swap bytes are served. |
| Both the owner and the session edit `src/login.rs` while 4 GB of other files sit untouched. | `src/login.rs`'s base SHA-512 was pinned on copy-on-first-write; `capgate review --apply` detects the conflict and changes nothing. |
| The owner revokes the grant halfway through streaming a 2 GB file on Linux or macOS. | The very next chunk read returns `EACCES` with zero stale window. |

## 5. Try a second, unrelated use

Apply [Spec 0000 §6](0000_design_philosophy.md#6-come-back-to-the-user) to verify neither
the backing reader nor the segment carve-out modes leak filesystem or OS specifics into core
contracts:

1. **Non-filesystem service and object-store adapters (`ScopeKind::ResourcePath = 2`,
   [Spec 0019](0019_schema_v2_composable_protocol.md), [Spec 0034](0034_connector_files_and_sdk_trial.md)):**
   A connector over `ResourcePath` grants `WholeTree` or `PrefixSubtree("tenants/acme")`
   while carving out `SegmentName("private")` and `SegmentPrefix("secret_")`. Every path
   `tenants/acme/<project>/private/...` or `tenants/acme/<project>/secret_token` is denied by
   the exact same `covers` evaluator rule, attenuation check, and offline WASM receipt
   verifier with zero adapter-specific evaluator branches.
2. **Headless gateway `ReadSlice` / MCP `read_file` and content-addressed revisions
   ([Spec 0019](0019_schema_v2_composable_protocol.md), [Spec 0023](0023_unified_session_cli_cow_workspaces_and_edge_merge.md)):**
   Serves bounded byte slices and enforces segment carve-outs over archived content-addressed
   revisions through `BackingTreeReader` without materializing untouched blobs in RAM.

## 6. Build it in this order

1. Extend `MatchMode` (`SegmentName = 3`, `SegmentPrefix = 4`, `WholeTree = 5`) and `covers`
   in lockstep across `capgate-protocol`, `core/evaluator` (`resource.rt`, `stage2.rt`,
   `Model.antt`, `proofs/`), and `capgate-wasm`, keeping all wire sizes fixed and discharging
   differential and proof-mutation gates.
2. Wire `--allow .` (requiring `--except`) and segment/prefix `--except` / `--exclude` parsing
   into `capgate run`, `capgate grant`, and `capgate attenuate`.
3. Define the `BackingTreeReader` port and exclusion-pruned startup metadata index (including
   per-hop symlink validation against `include \ excludes`), keeping all VFS and conformance
   tests green across the in-memory and pinned host-directory readers.
4. Convert the review overlay, `EnforcedVfsEngine` mutation checks, and `candidate.snap`
   writeback to delta-only copy-on-first-write with base-SHA-512 pinning and exclusion
   re-verification on apply.
5. Verify full behavioral and security parity across Linux FUSE + namespaces and macOS
   protected sessions ([Spec 0033](0033_protected_sessions_on_a_mac.md)), plus the
   multi-gigabyte / 40,000-file bounded-memory benchmark.

## 7. Acceptance and negative controls

- [x] **Formal & differential lockstep on segment carve-outs.** Verify `SegmentName`,
  `SegmentPrefix`, `WholeTree`, canonical `excludes` sorting/redundancy rejection, and
  multi-hop `Escalation` rejection across Rust, Rattle (`check_grammar.py`, `check_logic.py`,
  `differential.py`, proof-mutation negative tests), and WASM (`CAPGATE_REQUIRE_WASM=1`) with
  unchanged `132`-byte `ResourceScope` and `6,224`-byte `EvaluateActionRequestV2` wire sizes.
- [x] **Linux and macOS parity on `--except '.env*'` and `--except private`.** Run one shared
  end-to-end conformance matrix on both Linux (`Enforced` FUSE + namespaces) and macOS
  (`Enforced` [Spec 0033](0033_protected_sessions_on_a_mac.md)) covering
  `--allow src --except '.env*' --except private` and
  `--allow . --except '.env*' --except private --except apps/Messages`. Require identical
  directory listings (omitting `.env`, `.env.local`, `.env.swp`, `private/`, `apps/Messages/`
  at every depth while keeping `env.rs` and `private_helpers.rs`), identical `EACCES`/`ENOENT`
  refusals on direct `open`, `create`, and `rename`, scrubbed inherited `source .env`
  variables, and verified denial evidence.
- [x] **Symlink, hardlink, and writeback bypasses fail closed.** Place relative symlinks
  `src/alias.txt -> .env` and `src/sub/hop -> ../private/key.pem`, attempt hardlinks and
  renames onto `.env.local`, and craft a tampered candidate manifest containing `src/.env`.
  Require zero bytes leaked and unchanged host `.env` files on both Linux and macOS. Disable
  the symlink-target exclusion check and directory-pruning check in test builds and require
  negative controls to catch both.
- [x] **Flat memory and sub-second start on large trees.** Generate a disposable 2 GB allowed
  tree (four 512 MiB files, 20,000 small files, plus excluded `private/` containing 10,000
  files that must be pruned without scanning). Require `capgate run --allow` startup, a 64 KiB
  slice read from a 512 MiB file, a two-line edit to a small file and `capgate review --apply`
  to complete with supervisor peak RSS `< 96 MiB` and startup `< 1.5s`.
- [x] **Symlink-swap, in-place host mutation, and descriptor-pool bounds.** Replace an
  untouched host file mid-session with a symlink to an outside secret, overwrite another
  untouched file in place to the same byte length, and search 20,000 files under
  `RLIMIT_NOFILE = 256`; require `ESTALE` / `EACCES` with zero leaked bytes and zero
  descriptor exhaustion.
- [x] **Instant revocation mid-stream and conflict-safe delta apply.** Revoke a grant mid-read
  on an open 512 MiB file on both Linux and macOS (requiring immediate `EACCES` on the next
  chunk), verify concurrent host edit conflict refusal on a touched file beside 2 GB of
  untouched files, and verify oversized write refusal (`EFBIG` / `ENOSPC`) preserves earlier
  staged edits.

## 8. Decisions still open

1. **Built-in secret exclusion preset vs. explicit flags.** Decide whether everyday
   `capgate run --allow <path>` should also offer an opt-in convenience shorthand (such as
   `--no-secrets` expanding deterministically into visible `--except` rules displayed on the
   session banner) or require spelling out `--except '.env*'` explicitly so every exclusion in
   the grant is self-evident on the command line.
2. **Default writable overlay budget.** Decide the default per-file and total staged write
   caps (for example `64 MiB` per modified file and `256 MiB` total staged edits, configurable
   via a CLI flag when generating larger build artifacts inside the tracked tree).
3. **Untouched-file read stability option.** Decide whether experts who need point-in-time
   read snapshots while concurrently editing the same folder on the host want an opt-in
   copy-on-write filesystem clone (`APFS` `clonefile` on macOS / `FICLONE` reflink on Linux
   `btrfs`/`XFS`) underneath the same `BackingTreeReader` port.
