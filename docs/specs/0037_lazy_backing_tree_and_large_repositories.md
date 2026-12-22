# Spec 0037 — Lazy backing-tree reads for large repositories

**Status** Draft.

This specification replaces eager in-memory file loading at session start with a
small, read-only **backing-tree reader port** underneath the shared session engine.
Untouched files stream lazily from pinned host files or managed blobs on demand,
while only modified paths enter the bounded review overlay.

It builds on [design philosophy](0000_design_philosophy.md),
[reviewable workspace changes](0007_reviewable_workspace_changes.md),
[copy-on-write workspaces](0023_unified_session_cli_cow_workspaces_and_edge_merge.md),
[enforced Linux sessions](0026_linux_enforced_fuse_sessions_and_hot_reload.md),
[everyday commands](0029_ergonomic_cli_porcelain_and_deployment_homes.md),
[everyday work stress testing](0032_everyday_work_stress_test.md),
[protected sessions on a Mac](0033_protected_sessions_on_a_mac.md) and
[fast protected file access](0035_fast_protected_file_access_and_concurrency.md).

## 1. Starting fast in a multi-gigabyte repository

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

The wording and numbers are illustrative.

### What this version promises

- **Startup time and memory scale with directory entries and edits, not total bytes.**
  Starting a session indexes metadata for the allowed tree without reading untouched
  file contents into RAM or hashing multi-gigabyte untouched files up front.
- **One backing-tree port across Mac and Linux.** The shared session engine reads
  unmodified byte ranges through a small read-only port, so Linux direct mounts and
  Mac micro-VM sessions ([Spec 0033](0033_protected_sessions_on_a_mac.md)) inherit
  lazy streaming together without copying large files into memory or into the VM.
- **Pinned identity against mid-session host swaps.** Every lazy read verifies that
  the backing file still has the exact device, inode and length recorded when the
  session started, without following unexpected symlinks.
- **Bounded copy-on-first-write for edits.** Reading a 4 GB file uses constant
  memory; modifying a file promotes only that file into the bounded private review
  overlay and records its pre-edit base digest before changing a byte.
- **Fail-closed conflict detection on apply.** Applying a review checks every
  created, modified or deleted path (and any traversed parent) against the host
  tree and refuses to write if the owner changed a touched path in the meantime.

### What it does not promise

- **Editing multi-gigabyte files in place.** A single file opened for writing must
  still fit within the session's staged overlay file-size and total-byte budgets.
  Exceeding that budget refuses the write with `EFBIG` or `ENOSPC` while keeping
  reads of large untouched files and earlier staged edits intact.
- **Snapshot isolation against concurrent host edits to untouched files.** Unlike an
  eager RAM copy, if the owner overwrites or truncates an untouched backing file on
  the host *while* the session is reading it, the pinned reader detects the changed
  inode, length or timestamp/generation and fails reads on that file with `ESTALE`
  rather than serving mixed bytes.

## 2. Where we start from

| Today | Consequence |
|---|---|
| Session start reads every allowed file's full bytes into an in-memory tree snapshot (`Vec<u8>` per file). | Memory use and startup latency grow with the total byte size of the granted folder, even when 99% of files are never opened. |
| Raising per-file and total snapshot byte caps unblocks medium assets (tens of megabytes), but still buffers every byte in RAM. | Multi-gigabyte repositories with datasets, binaries, media or test recordings either hit the memory ceiling or stall for seconds before the command starts. |
| Startup hashes every allowed file to build the base snapshot digest. | Hashing gigabytes of untouched assets delays every `capgate run` even when the session only edits two small text files. |

## 3. Normative contracts

Separate four parts behind explicit boundaries, because they change for different
reasons ([Spec 0000 §5](0000_design_philosophy.md#5-put-complexity-where-it-can-be-solved-once)):

| Part | Role | Owns |
|---|---|---|
| **Allowed-tree metadata index** | Fast startup manifest | Walking allowed paths once at session start to record canonical path, entry kind, byte size, mode bit and host `(dev, ino)` pin, bounded by entry count |
| **Backing-tree reader port** | Read-only data port under the shared session engine | Serving `read_at(path, offset, len)` slices and on-demand base digests for unmodified files without loading whole trees into memory |
| **Copy-on-write review overlay** | Private mutation layer | Holding only created, modified, mode-changed or deleted entries within explicit entry and byte budgets |
| **Targeted conflict verifier** | Host writeback guard (`review --apply`) | Verifying base digests and path safety for every affected path before atomic host writeback |

Core grant formats, the Rattle evaluator, gateway state tables and signed audit
records do not change.

### 3.1 The backing-tree reader port

The shared session engine never calls `std::fs` directly. It reads unmodified file
ranges through one read-only port with three implementations:

1. **Pinned host-tree reader** (everyday `capgate run --allow` on Linux and macOS):
   - Anchors traversal to a directory descriptor opened at the workspace root and
     resolves relative components without following escaping or unexpected symlinks
     (`O_NOFOLLOW` per component, allowing only contained relative symlinks already
     validated in the startup index).
   - Before serving bytes, verifies `fstat` on the opened descriptor matches the
     startup index's `(dev, ino)`, regular-file type and byte length (plus high-resolution
     modification timestamp so same-size in-place host overwrites are also caught).
     Any mismatch returns a structured stale-backing error (`ESTALE`) and never serves
     post-swap bytes.
   - Uses bounded descriptor pooling (or open-read-close per miss with bounded LRU
     file descriptors) so reading across 40,000 files never exhausts process `NOFILE`
     limits.
2. **Content-addressed revision reader** (managed workspace stores in
   [Spec 0023](0023_unified_session_cli_cow_workspaces_and_edge_merge.md)):
   - Serves byte ranges directly from immutable content-addressed blob files on disk
     without materializing a whole workspace revision in memory.
3. **In-memory test reader**:
   - Backs deterministic unit and fault-injection tests on any host OS.

### 3.2 Interaction with open-time handle authorization and revocation

1. **Bounded prefix cache, lazy tail reads.** When [Spec 0035](0035_fast_protected_file_access_and_concurrency.md)
   authorizes an unmetered file on `open`, it may cache at most a small bounded
   prefix (such as `<= 64 KiB`) per open handle—never the full contents of a large
   file. Reads past that prefix check zero-window handle liveness (or synchronous
   gateway quota/liveness when metered) and stream the requested slice from the
   backing-tree reader port.
2. **Zero-window revocation still holds.** No raw host file descriptor is ever passed
   into the Linux mount child or across the Mac VM link. When a grant expires or is
   revoked, the very next `read` on an already-open 4 GB file still fails immediately
   with `EACCES`.

### 3.3 Copy-on-first-write into the review overlay

1. **Read paths pay zero overlay budget.** `lookup`, `getattr`, `opendir`, `readdir`
   and read-only `open`/`read` never copy a file into the review overlay.
2. **First mutation pins base digest and copies bounded bytes.** When a writable
   session opens a base file for writing, truncates it, changes its mode, renames it
   or unlinks it:
   - For `unlink`, record the base file's SHA-512 digest (computed once on demand
     from the pinned backing reader if not yet cached) and mark a tombstone in the
     overlay—even a large file can be unlinked if permitted, or refused cleanly if
     above a configured digest-scan ceiling.
   - For `write` or non-zero `truncate` on an existing base file, check that the
     base size and target size fit within the overlay's per-file and total byte
     budgets **before** copying bytes into the overlay. Record the base file's
     verified SHA-512 digest on promotion so `review --apply` can prove the host file
     did not change since session start. If the file exceeds the writable overlay
     budget, return `EFBIG` / `ENOSPC` without mutating the overlay.

### 3.4 Fast startup, honest review and conflict-safe apply

1. **Startup index.** Walk only directory metadata inside the granted subset (keeping
   [Spec 0029 §2.2](0029_ergonomic_cli_porcelain_and_deployment_homes.md#22-required-fix-run---allow-fails-in-enforced-mode)'s
   rule that files outside `--allow` are never scanned). Enforce an explicit maximum
   entry count (for example `250,000` entries) with bounded memory (~a few hundred
   bytes per entry).
2. **Review diff and candidate sealing.** `capgate review` freezes the overlay and
   builds a compact candidate manifest containing the touched paths (creations,
   modifications with pre-edit base SHA-512 and post-edit bytes/blobs, and deletions
   with pre-delete base SHA-512) rather than duplicating 4 GB of untouched files into
   `candidate.snap`.
3. **Apply preconditions.** Before writing any change back to the project, re-verify
   that every modified or deleted file on the host still matches its recorded
   pre-edit base SHA-512 (and every newly created file still does not exist, with no
   symlink swap along any ancestor). If any check fails, report the conflicting path
   and change nothing.

## 4. Work backwards from how it fails

| What goes wrong | Required behavior |
|---|---|
| The allowed folder holds 4 GB of binary fixtures; the agent only edits `src/config.toml`. | Session starts in `< 1s`, peak supervisor RSS stays `< 64 MiB` above baseline, and `review --apply` updates `src/config.toml` cleanly. |
| While the session is running, a host script replaces `app/data.bin` with a symlink to `~/.ssh/id_rsa`. | Component-wise `O_NOFOLLOW` and `(dev, ino)` verification reject the read with `ESTALE` / `EACCES`; zero bytes of `id_rsa` are read. |
| While the session is reading `app/data.bin`, the owner edits `app/data.bin` in place on the host (even to the same byte length). | Pinned `(dev, ino, mtime, size)` check detects the concurrent host mutation and fails subsequent reads on `app/data.bin` with `ESTALE` instead of splicing old and new bytes. |
| Both the owner and the session edit `src/login.rs` while 4 GB of other files sit untouched. | `src/login.rs`'s base SHA-512 was pinned on copy-on-first-write; `capgate review --apply` detects the conflict and changes nothing. |
| The session opens 10,000 distinct files in a loop without closing them, or searches 40,000 files sequentially. | Open VFS handles remain capped (`MAX_VFS_OPEN_HANDLES`), and internal backing-reader host descriptors use a bounded pool (`<= 64` host fds) so `EMFILE` never crashes the supervisor or gateway. |
| The owner revokes the grant halfway through streaming a 2 GB file on Linux or on a Mac VM ([Spec 0033](0033_protected_sessions_on_a_mac.md)). | The very next chunk read returns `EACCES` with zero stale window. |
| The session tries to append to a 500 MB video file that exceeds the writable overlay cap. | Refused predictably with `EFBIG` / `ENOSPC`; previously staged edits to small source files remain intact and reviewable. |

## 5. Try a second, unrelated use

Apply [Spec 0000 §6](0000_design_philosophy.md#6-come-back-to-the-user) to make sure
the backing-tree reader port is not overfitted to FUSE mounts:

1. **Interactive mounted sessions on Linux and macOS ([Spec 0026](0026_linux_enforced_fuse_sessions_and_hot_reload.md), [Spec 0033](0033_protected_sessions_on_a_mac.md)):**
   Random-access `pread` slices across large files plus copy-on-first-write into the
   review overlay.
2. **Headless gateway `ReadSlice` / MCP `read_file` and managed content-addressed
   revisions ([Spec 0019](0019_schema_v2_composable_protocol.md), [Spec 0023](0023_unified_session_cli_cow_workspaces_and_edge_merge.md)):**
   Serving bounded byte slices over MCP or against an archived content-addressed
   workspace revision without loading the revision's untouched blobs into memory.

Both compose the same `BackingTreeReader` trait without changing grant fields,
evaluator rules, state tables or audit records.

## 6. Build it in this order

1. Define the `BackingTreeReader` port and startup metadata index, with the
   in-memory implementation keeping all existing VFS and overlay tests green.
2. Build the pinned host-directory reader (`O_NOFOLLOW`, `(dev, ino, mtime, size)`
   verification, bounded host-fd LRU pool) and wire read-only sessions through it.
3. Convert the review overlay and `candidate.snap` manifest to delta-only
   copy-on-first-write (pinning pre-edit base SHA-512 on first mutation of each
   touched path) while keeping backward-compatible decoding for existing v1 full
   snapshots.
4. Wire the content-addressed revision reader for managed workspace stores.
5. Add a multi-gigabyte / 40,000-file fixture to the stress and history benchmarks
   enforcing flat startup time and flat peak RSS (`--require-bounded`).

## 7. Acceptance and negative controls

- [ ] **Flat memory and sub-second start on large trees.** Generate a disposable 2 GB
  allowed tree (e.g. four 512 MiB files plus 20,000 small files). Require `capgate run --allow`
  startup, a read of one 64 KiB slice from a 512 MiB file, a two-line edit to a small
  file and `capgate review --apply` to complete with supervisor peak RSS `< 96 MiB`
  and startup `< 1.5s`.
- [ ] **Symlink-swap and in-place host mutation caught.** After session start,
  replace an untouched file on the host with a symlink to an outside secret, and in a
  second case overwrite an untouched file in place to the exact same byte length.
  Require subsequent session reads on those files to fail closed (`ESTALE` / `EACCES`)
  with zero leaked bytes. Undo the `(dev, ino)` and `O_NOFOLLOW` checks in a test
  build and require the negative control to catch both.
- [ ] **Host descriptor pool stays bounded.** Search 20,000 files under a tight
  supervisor `RLIMIT_NOFILE` (e.g. `256` fds) and require completion with zero
  descriptor leaks.
- [ ] **Instant revocation mid-stream.** Open a 512 MiB file, read chunk `0`, revoke
  the grant, and require reading chunk `1` on the same open descriptor to return
  `EACCES` immediately.
- [ ] **Touched-file conflict still caught without hashing untouched gigabytes.**
  Modify `src/app.py` on the host while the session also modifies `src/app.py` beside
  2 GB of untouched files; require `capgate review --apply` to refuse with a conflict
  and leave `src/app.py` unchanged.
- [ ] **Oversized write leaves earlier edits safe.** Edit `src/app.py`, then attempt
  to write to a 512 MiB file above the overlay cap; require `EFBIG` / `ENOSPC` on the
  large file while `capgate review --apply` still cleanly publishes the `src/app.py`
  edit.

## 8. Decisions still open

1. **Default writable overlay budget.** Decide the default per-file and total staged
   write caps (for example `64 MiB` per modified file and `256 MiB` total staged
   edits, configurable via a CLI flag when someone intentionally generates larger
   build artifacts inside the tracked tree).
2. **Untouched-file read stability option.** Decide whether experts who need strict
   point-in-time read snapshots even while editing the same folder on the host want
   an opt-in filesystem clone (`APFS` `clonefile` on macOS / `FICLONE` reflink on
   Linux `btrfs`/`XFS`) underneath the same `BackingTreeReader` port.
