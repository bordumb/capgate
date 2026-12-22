# Spec 0026 — Single-user Linux Enforced FUSE session supervision, held-handle revocation and live keyring hot-reload

**Status** Complete.

**Evidence** Verified across portable VFS + live `GatewayServer` Unix-socket
unit tests in
[enforced_session/tests.rs](../../crates/capgate-cli/src/enforced_session/tests.rs)
(`held_handle_revocation_carve_out_denial_and_v1_v2_read_slice_parity`,
`live_control_socket_v3_hot_reload_tether_guards_expiry_and_asymmetric_revocation`,
`private_review_overlay_atomic_editor_save_enospc_rollback_freeze_cutoff_and_revocation`,
and `degraded_fuse_detach_marks_workspace_and_refuses_reuse_until_clean`), CLI
and Linux kernel `/dev/fuse` + `seccomp_unotify` acceptance tests in
[enforced_fuse_sessions.rs](../../crates/capgate-cli/tests/enforced_fuse_sessions.rs)
(`mode_preflight_auto_selection_and_non_enforced_install_fail_closed`,
`linux_enforced_fuse_native_tools_mmap_eperm_and_open_fd_revocation`,
`linux_enforced_live_hop_v3_hot_reload_and_asymmetric_revocation`, and
`linux_enforced_review_atomic_editor_save_live_freeze_cutoff_apply_and_offline_verify`),
and the `CAPGATE_REQUIRE_LINUX_ENFORCED=1` + SDK/runtime `fuser` isolation gates
in [ci.yml](../../.github/workflows/ci.yml).

This specification unifies the Linux FUSE + `seccomp_unotify` mount and private
overlay engine from `integrations/sessions` behind `capgate run --mode enforced`
in `capgate-cli`, adding live open-file-descriptor revocation and mid-session
`CapabilityKeyring` route hot-reload without restarting a mounted session,
composing [Spec 0000](0000_design_philosophy.md),
[v1 protocol and dispatch boundaries](0001_initial_spec.md),
[CLI/SDK crate boundaries](0003_cli_sdk_boundaries.md),
[transparent Linux filesystem sessions](0005_transparent_filesystem.md),
[dynamic access requests](0006_dynamic_access_requests.md),
[reviewable workspace changes](0007_reviewable_workspace_changes.md),
[cross-branch revocation dependencies and `CapabilityKeyring`](0021_cross_branch_revocation_dependencies_and_elevation.md)
and [unified local session CLI](0023_unified_session_cli_cow_workspaces_and_edge_merge.md).

## 1. Real kernel mediation for ordinary tools on a developer's Linux machine

> On an unprivileged Linux workstation or CI container with `/dev/fuse`,
> `openat2`, `seccomp_unotify` and user/mount/network namespaces enabled, a
> developer runs `capgate run --mode enforced` with `/bin/sh`, `git`, `rg` or a
> terminal editor. Programs see only their granted `Include \ {Excludes}` view;
> the backing repository path does not exist inside their mount namespace. When
> an operator revokes the grant, the very next `read(2)` or `write(2)`—**even on
> an already-open file descriptor**—returns `EACCES`. Conversely, when the
> developer approves and installs a 5-minute `Hop.version = 3` supplemental read
> grant via `capgate access install`, the newly permitted file immediately
> becomes readable inside the **still-running** shell—and vanishes again the
> instant either the supplemental grant expires or the primary session grant is
> revoked.

Until this integration lands, the real Linux FUSE + `seccomp_unotify` mount
lives in the standalone `integrations/sessions` pilot workspace while
`capgate run` in `capgate-cli` supports only `EnforcementMode::Cooperative`
(and honestly refuses `EnforcementMode::Enforced`). Bridging them in the
Apache-2.0 open core gives single-host Linux developers genuine kernel-enforced
filesystem mediation while preserving [Spec 0003](0003_cli_sdk_boundaries.md)
(`capgate-sdk` stays free of FUSE and Linux-only dependencies).

## 2. Work backwards from how mounted session guarantees fail

| Failure mode | Required behavior |
|---|---|
| A process opens `src/auth/login.rs` before revocation, holds fd `3` open, and keeps reading cached pages after `capgate revoke` ([Spec 0005 §6](0005_transparent_filesystem.md#6-read-only-filesystem-contract)). | Mount FUSE with `FOPEN_DIRECT_IO` and zero kernel attribute/entry/page caching (`attr_timeout = 0`, `entry_timeout = 0`). Store only opaque session handle IDs (never passing raw backing descriptors to the guest) and issue a fresh signed gateway `ReadFile` (`ReadSlice` under `Policy.schema = 2`) per `read` call so `open` → `revoke` → `pread`/`read` immediately returns `EACCES`. |
| A child binary calls `mmap(2)` on a file inside the FUSE workspace to bypass per-read revocation or crash under `direct_io`, while `ld.so` needs `mmap(2)` for `/lib` shared libraries. | Enforce the `seccomp_unotify` `mmap` supervisor: permit dynamic-loader mappings outside the FUSE mount device while denying file-backed mappings targeting the mediated workspace device (`FUSE_SUPER_MAGIC` / `blocked_dev`) with `EPERM`. |
| Approving a dynamic access request (`capgate access approve` + `install`) forces the developer to kill and restart their running shell or coding client. | Expose an authenticated supervisor control channel outside the guest namespace so `capgate access install --session <ID>` atomically reloads the session's `CapabilityKeyring`, synthesizes only the exact virtual ancestor directories required for traversal (never listing unauthorized parent directories), and routes exact-file reads to the supplemental `Hop.version = 3` leaf stream. |
| An editor (`vim`, `nano`, `sed -i`) saves via `open("login.rs.tmp")` → `write` → `fsync` → `close` → `rename("login.rs.tmp", "login.rs")` and loses data or escapes the private review layer ([Spec 0007 §2](0007_reviewable_workspace_changes.md#2-work-backwards-from-a-review-someone-can-trust)). | Support POSIX same-directory temporary creation, flush, close and atomic `rename` inside the bounded private review overlay (`--changes review`), enforcing byte/file/event ceilings (`ENOSPC` without corrupting prior staged state) and invalidating open writable fds (`EROFS` / `EACCES`) the instant `capgate session freeze` runs. |
| A Linux container lacks `/dev/fuse` or `seccomp_unotify`, or a user runs `--mode enforced` on macOS, and the CLI silently falls back to a directory copy. | Fail closed before spawning the child or creating active session state whenever any `Enforced` kernel prerequisite or mount health probe fails, naming the exact missing capability and never downgrading to `Cooperative`. |

## 3. Normative contracts

### 3.1 Crate boundary and `EnforcedSessionBackend` wiring

1. **Preserve [Spec 0003](0003_cli_sdk_boundaries.md) dependency isolation.**
   `capgate-protocol`, `capgate-crypto` and `capgate-sdk` MUST NOT gain FUSE,
   `seccomp` or Linux namespace dependencies. Wire the Linux mount and
   `seccomp_unotify` supervisor behind a Linux-gated (`#[cfg(target_os = "linux")]`)
   `EnforcedSessionBackend` consumed by `capgate-cli` (`capgate run --mode enforced`
   and `--mode auto` when all Linux `Enforced` prerequisites and mount probes
   pass).
2. **Pre-exec containment self-probe
   ([Spec 0005 §5](0005_transparent_filesystem.md#5-derive-the-process-boundary)).**
   Before `execve` of the user command:
   - Enter isolated user, mount and (by default, unless explicitly granted via a
     broker socket) loopback-only network namespaces.
   - Pivot/unmount so the host backing workspace path, gateway state database,
     signing keys and supervisor control socket are completely absent from the
     child's mount table.
   - Validate standard descriptors `0..=2` and close all inherited descriptors
     `>= 3`.
   - Run an in-namespace probe confirming the external control fixture is
     readable, direct backing-path access fails, and the FUSE mount serves an
     authenticated probe before launching the target command.

### 3.2 Held-descriptor revocation and `Policy.schema = 2` `ReadSlice` transport

1. **Per-operation gateway mediation.** Every FUSE `lookup`, `getattr`,
   `readdir`, `open` and `read` against a non-synthetic node submits a fresh
   authenticated leaf action over `GatewayServer` Unix-domain IPC:
   - Under `Policy.schema = 2`, `getattr`/`open` use zero-byte `ReadSlice { offset: 0, max_bytes: 0 }`
     metadata checks and `read(fh, offset, size)` uses `ReadSlice { offset, max_bytes: size }`,
     avoiding `16 MiB` whole-file amplification while recording exact signed
     range evidence.
   - Under `Policy.schema = 1`, preserve exact v1 whole-file `ReadFile`
     compatibility.
   - Each action uses one connection. The gateway proves its identity and policy on
     it first. If the policy is not exactly the session's, refuse with `EACCES`
     before sending the action.
2. **Immediate open-handle cutoff.** Neither the FUSE daemon nor the kernel
   caches authorized file bytes across calls. Once a leaf, intermediate, root or
   `Hop.version = 3` dependency grant is revoked, any subsequent `read(2)`,
   `pread(2)`, `readdir(3)` or private-overlay `write(2)`/`rename(2)` on an
   already-open file descriptor MUST fail with `EACCES` while `release`/`close`
   still succeeds cleanly without leaking handles.

### 3.3 Live `CapabilityKeyring` hot-reload and private-overlay editor saves

1. **Authenticated dynamic route installation (`capgate access install --session <ID>`).**
   - Verifies the newly issued `.cap` chain (`Hop.version = 3` tethered via
     `TombstoneDependency` to the session's primary grant, active `[not_before, exp)`
     and matching `deployment`) and atomically updates the out-of-namespace
     session adapter's `CapabilityKeyring`.
   - Publishes minimal synthetic traversal ancestors for the newly routed
     `FsPath` (`ENOENT` vs `EACCES` rules per
     [Spec 0005 §6](0005_transparent_filesystem.md#6-read-only-filesystem-contract)
     preserved; parent sibling enumeration remains `EACCES` unless `list` was
     granted on the parent).
   - Evicts expired or revoked supplemental routes automatically and enforces
     asymmetric fate sharing: revoking only the supplemental leaf leaves the
     primary mount working, while revoking the primary session branch cuts off
     both primary and supplemental open descriptors immediately.
2. **Atomic editor save & freeze cutoff on `--changes review`.**
   - In `Enforced` writable review mode, mutations land exclusively in the
     bounded private overlay (`4,096`-event / byte / entry budgets, `ENOSPC` on
     exhaustion preserving prior committed state) while the backing workspace
     snapshot remains untouched.
   - Supports atomic temp-file creation, write, `fsync`, close and same-directory
     `rename` (plus deletion tombstones and re-creation) and records every final
     path change 1-for-1 in `FrozenCandidateManifest`.
   - When `capgate session freeze <ID>` runs, the supervisor atomically flips the
     mount generation to read-only/frozen, rejecting any in-flight or open-fd
     writes with `EROFS`/`EACCES` before sealing `candidate.snap`.

### 3.4 Teardown and crash cleanup

On child exit, `SIGINT`/`SIGTERM`, or supervisor error, terminate remaining
processes in the session namespace, flush pending event cursors, unmount the
FUSE view (`MNT_DETACH` fallback recorded explicitly if busy, refusing workspace
reuse until clean), zeroize ephemeral session keys and remove external
`CAPGATE_SCRATCH_DIR`.

## 4. Acceptance and negative-control gates

- [x] **Linux `Enforced` native-tool & open-fd revocation acceptance.** On Linux (`ubuntu-latest` / FUSE-enabled runner), launch `capgate run --mode enforced` with an unmodified shell/program (zero MCP config): verify direct backing-path access fails, allowed read succeeds, carved-out `.env` read fails (`EACCES`), `mmap` on `/workspace` fails (`EPERM`) while dynamic binaries run, and an **already-open file descriptor** fails its next `pread`/`read` with `EACCES` immediately after `capgate revoke` while a concurrent sibling session's mount stays readable.
- [x] **Live `Hop.version = 3` hot-reload & asymmetric revocation.** Inside a running `Enforced` session granted `src/auth`, confirm `cat src/payments/stripe.rs` fails (`EACCES`), run `capgate access request -> approve -> install --session <ID>` from a second terminal without restarting the session, confirm `cat src/payments/stripe.rs` now succeeds while `ls src/payments` and `cat src/payments/other.rs` still fail (`EACCES`), then revoke the primary `src/auth` branch and confirm open descriptors on **both** `src/auth/login.rs` and `src/payments/stripe.rs` immediately return `EACCES`.
- [x] **Atomic editor save, freeze cutoff & honest non-Linux fail-closed controls.** Exercise temp-file write + `fsync` + `rename` save, delete-and-recreate, `ENOSPC` budget exhaustion, and open-writer fd denial upon `capgate session freeze`, followed by `session diff`, `session apply` and offline `verify-receipt` + `audit explain --effect-for`; verify non-Linux and missing-`/dev/fuse` hosts reject `--mode enforced` fail-closed with zero silent fallback and `capgate-sdk` retains zero FUSE/SQLite dependencies.
