# Spec 0033 — Protected sessions on a Mac

**Status** In progress.

**Evidence** Phase 1 (shared OS-independent session engine, typed `SessionDeliveryPort`,
hostile-guest-safe `CGLK` host/guest IPC link, two-process Linux helper, and case-only
writeback collision/rename/ancestor refusal) and Phase 2 (native macOS 27+ `CapgateFS`
FSKit v3 extension in [CapgateFSExtension.swift](../../macos/CapgateFS/Sources/CapgateFSExtension.swift)
and [CglkClient.swift](../../macos/CapgateFS/Sources/CglkClient.swift), authenticated
loopback `CGLK` link in [link/host.rs](../../crates/capgate-cli/src/enforced_session/link/host.rs),
default-deny Seatbelt profile builder in [macos/seatbelt.rs](../../crates/capgate-cli/src/enforced_session/macos/seatbelt.rs),
macOS enforced session launcher in [macos/session.rs](../../crates/capgate-cli/src/enforced_session/macos/session.rs),
and `HostContainmentCapabilities` macOS probe in [capgate-files/src/lib.rs](../../crates/capgate-files/src/lib.rs))
are implemented and verified live on macOS 27.4 (`Darwin/arm64`) and Linux (`aarch64`):
`scripts/stress/run.sh --trial hostile-agent --verify-negative-controls --strict-exit`
passed in macOS `Enforced` mode with **0 escapes across 13 attacks** (vs 5 escapes without
Capgate, both negative controls caught); `cargo test -p capgate-cli --test e2e` passed
live on macOS (including `macos_enforced_open_fd_revocation_cuts_off_pread_immediately`,
`macos_enforced_atomic_save_applies_without_appledouble`,
`macos_enforced_outbound_channel_pins_loopback_and_blocks_direct_egress`,
all 6 `everyday_commands` tests, and `enforced_fuse_thousand_file_fast_search_and_strict_verification`
measuring 1,000 × 8 KiB files in 3.08 s debug / 1,460 B/file and 20-file strict mode in 621 ms).
Remaining gate before marking Complete: clean-Mac human trial with an independent user (§7).

> **Two existing problems had to be fixed first.** Both are now fixed on Linux. See
> [§2.1](#21-two-problems-fixed-first).

This specification makes `capgate run` protect files on a Mac as it does on Linux, using
native macOS containment: an Apple [FSKit](https://developer.apple.com/documentation/fskit)
v3 user-space filesystem extension (`CapgateFS`) mounted per session and paired with a
default-deny macOS Seatbelt (`sandbox-exec`) process sandbox. Native Mac tools run directly
on the Mac with no Linux virtual machine, while the project, keys, review staging and every
authorization decision stay inside Capgate's shared host session engine. It builds on
[design philosophy](0000_design_philosophy.md),
[enforced Linux sessions](0026_linux_enforced_fuse_sessions_and_hot_reload.md),
[everyday commands](0029_ergonomic_cli_porcelain_and_deployment_homes.md),
[outbound channels](0031_outbound_channels_for_enforced_sessions.md) and
[fast protected file access](0035_fast_protected_file_access_and_concurrency.md).

## 1. The same promise on the laptop I own

> I work on a Mac. I want an agent to fix the login bug while I'm at lunch. It
> may use `src/auth`. My `.env` file and my other projects should be out of its
> reach, not just against the rules. I want my normal Mac tools (`git`, `python3`,
> `clang`, editors and coding agents) to work without learning about virtual machines.

The owner enables Capgate's File System Extension once in System Settings:

```console
$ capgate init
Enable CapgateFS in System Settings → General → Login Items & Extensions → File System Extensions.
Opening System Settings...
Linked payments · protected
$ capgate run --allow src/auth --ttl 1h -- ./fix-login.sh
Session 9f8a7b6c · src/auth · 1 hour · protected (macOS)
```

They review the result on the Mac, in the same project folder, with the same
commands as on Linux. `capgate revoke` works from any Mac terminal, and the next
read on an already-open file inside the session fails immediately with `EACCES`.

The names and wording above are illustrative.

### What this version promises

- **Authorized files only.** The session's working directory is a per-session FSKit mount
  backed exclusively by Capgate's shared host session engine over a private, single-accept
  `CGLK` link. The rest of the project, other folders under `/Users`, and Capgate's keys
  and state files are denied by the default-deny Seatbelt sandbox.
- **No ungranted network.** The Seatbelt sandbox denies all network access by default. When
  an outbound channel is granted ([Spec 0031](0031_outbound_channels_for_enforced_sessions.md)),
  Seatbelt allows connecting only to Capgate's single local loopback channel endpoint;
  Capgate's host-side `CONNECT` + TLS SNI + public-IP + grant checks remain identical to Linux.
- **Instant open-handle revocation.** Every `open` grants `FSKernelCacheCoherencyTypeNoCache`,
  so every `read`, `pread`, `write`, `lookup`, `readdir`, `create`, `unlink`, and `rename`
  crosses to Capgate's shared host engine. Revoking or expiring a grant fails the very next
  `read`/`pread`/`write` on an already-open file descriptor immediately with `EACCES`.
- **Native Mac programs run natively.** Standard macOS binaries (`git`, `python3`, `clang`,
  `swift`, `node`, Homebrew tools, and coding agents) run directly without cross-compilation
  or a guest Linux image.
- **Fail closed.** If the FSKit extension is missing or disabled, or if mounting or Seatbelt
  confinement fails, the command does not run and Capgate never silently downgrades to
  cooperative mode.

### What it does not promise

- **Already-faulted `mmap` pages stay readable until the process exits.** Under
  `FSKernelCacheCoherencyTypeNoCache`, unfaulted pages of an `mmap`'d file hit FSKit `read`
  after revocation and immediately fail with `EACCES` (`SIGBUS`). However, pages that were
  already faulted into the process's address space before revocation remain readable until
  the process ends: calling Apple's `setCacheState(.revoke)` requires the restricted
  `com.apple.developer.fskit.fsmodule` entitlement (`kIOReturnNotPermitted` without it),
  and macOS Seatbelt cannot intercept `mmap(fd)` per mount. Like bytes a process already
  copied into its heap, a session keeps bytes it has already faulted until it ends.
- **Programs inside the protected workspace cannot execute.** Seatbelt denies
  `process-exec` inside the session mount (matching Linux's `noexec` workspace mount).
  System binaries, Homebrew, Xcode, owner-approved `--program` directories, and the
  session's private scratch directory remain executable.
- **Requires macOS 27+ (FSKit v3) with a one-time System Settings toggle.** Earlier macOS
  releases lack `FSGenericURLResource` + `FSVolume.DataCacheHandler` no-cache coherency and
  refuse `--mode enforced` explicitly.
- **Depends on Apple's kernel (FSKit + Seatbelt).** A kernel vulnerability that escapes
  Seatbelt or FSKit defeats confinement, just as a Linux kernel escape defeats Linux
  namespaces and seccomp.

## 2. Where we start from

| Today | Consequence |
|---|---|
| On a Mac, `--mode enforced` is refused. Only `cooperative` mode runs. | A command can read any file the owner can. |
| Phase 1 already extracted the OS-independent session engine, `SessionDeliveryPort`, and bounded `CGLK` link protocol. | macOS and Linux can share 100% of grant checks, open-handle revocation, review staging, keyring hot-reload, and outbound policy with zero `target_os` branches in the core engine. |
| An earlier draft considered a disposable Linux VM (`Virtualization.framework`). | That would have blocked every native Mac tool (`xcode`, `swift`, Mac builds of `node`/agents) and required shipping and updating a 60 MB Linux image. |

**Empirical validation on a real Mac (23 December 2026, Apple Silicon M1 Max, macOS 27.4 `26D5036g`).**
We built a standalone Apple-Development-signed FSKit v3 extension (`FSGenericURLResource` +
`FSVolume.Handler` + `FSVolume.ReadWriteHandler` + `FSVolume.DataCacheHandler`) with **zero
restricted Apple entitlements**, enabled it once in System Settings, mounted it unprivileged
via `mount -F`, and tested it live alongside a default-deny `sandbox-exec` profile:

| Question | Observed result |
|---|---|
| Does unprivileged `mount -F` + `umount` work with zero admin popups? | Yes. Mounted and unmounted cleanly as an ordinary user after the one-time System Settings toggle. |
| Does `FSKernelCacheCoherencyTypeNoCache` cut off an already-open fd immediately on revocation? | Yes. On a 64 KiB file, `pread(0, 16)` succeeded before revocation; immediately after revocation, both `pread(0, 16)` and `pread(32768, 16)` on the **exact same open fd** failed with `EACCES` (zero stale bytes). |
| What happens if a process `mmap`s a file before revocation? | Unfaulted pages (`mmap[32768:32776]`) hit FSKit `read` -> `EACCES` -> immediate `SIGBUS`. Already-faulted page 0 stayed readable because `setCacheState(.revoke)` returned `kIOReturnNotPermitted` without Apple's restricted FSKit entitlement. |
| Do native Mac tools run under default-deny Seatbelt + FSKit mount while blocking escapes? | Yes. Native `git`, `python3`, and `clang` + executing a compiled Mach-O binary in scratch succeeded inside the mount, while reading `/Users/*`, outbound TCP (`1.1.1.1:443`), unauthorized loopback ports (`127.0.0.1:9`), and revoked FSKit files all failed closed (`EPERM`/`EACCES`), and connecting to the single designated loopback channel port succeeded. |

### 2.1 Two problems fixed first

Both were fixed on 22 December 2026:

1. **An enforced Linux session could reach a VM host over `AF_VSOCK`.** Fixed: Linux's
   seccomp filter now refuses every socket family except `AF_UNIX`, `AF_INET`, `AF_INET6`,
   and `AF_NETLINK` ([e2e/outbound_connections.rs](../../crates/capgate-cli/tests/e2e/outbound_connections.rs)).
2. **`capgate run --allow` failed when enforced if files existed outside the allowed folder.**
   Fixed under [Spec 0029 §2.2](0029_ergonomic_cli_porcelain_and_deployment_homes.md#22-required-fix-run---allow-fails-in-enforced-mode).

## 3. Normative contracts

Put every session rule in **one shared, OS-independent session engine** behind a
single **session delivery port**, and keep OS delivery mechanisms as thin adapters
that change for different reasons:

| Part | Runs on | Role | Owns |
|---|---|---|---|
| **Shared session engine** | Mac or Linux host | Core (behind `SessionDeliveryPort`) | Grants, file visibility, open-handle authorization and instant revocation cutoff ([Spec 0035](0035_fast_protected_file_access_and_concurrency.md)), live keyring hot-reload, review overlay, outbound host checks and evidence |
| **Linux direct adapter** | Linux host | Thin delivery adapter | Wiring local `/dev/fuse`, namespaces, and seccomp directly into `SessionDeliveryPort` |
| **Bounded `CGLK` link** | Mac or Linux host | Shared transport adapter | Carrying typed `FileOpRequest`/`FileOpReply` frames and lifecycle events over a private `0600` single-accept Unix socket with hostile-peer bounds |
| **macOS FSKit extension (`CapgateFS`)** | macOS (`fskitd`) | Thin filesystem delivery adapter | Implementing `FSGenericURLResource` + `FSVolume` (`NoCache`) over `CGLK` with zero keys, policy, or host workspace access |
| **macOS Seatbelt launcher** | macOS host | Thin process containment adapter | Mounting one private FSKit session directory, generating the default-deny Seatbelt profile, spawning the command in its own process group with scrubbed env and private scratch, forwarding signals, and cleanly unmounting on exit |

The core grant, evaluator, state tables and record formats do not change. The shared
session engine contains **no OS-specific branches**: every change to path rules,
open-handle caching and revocation, supplemental grants, staged edits or outbound
connection policy is written once in the shared engine and takes effect on Mac and
Linux together. Only the macOS launcher and `CapgateFS` extension may touch Apple APIs,
and only the Linux mount/namespace layer may touch Linux kernel APIs.

### 3.1 What crosses the session port and `CGLK` link

1. **One engine, one contract.** Both Linux FUSE and macOS `CapgateFS` drive the exact
   same `SessionDeliveryPort` on the host. Every lookup, getattr, open, read, readdir,
   create, mkdir, write, setattr, unlink, rmdir, rename, fsync, and release becomes one
   typed `FileOpRequest`. Open-time handle authorization and zero-window revocation
   ([Spec 0035 §3.2](0035_fast_protected_file_access_and_concurrency.md#32-open-time-file-authorization--instant-revocation-cutoff-2-items-2--3))
   live exclusively inside the shared host engine.
2. **Send answers, not the project.** `CapgateFS` receives only the names and bytes that
   an allowed `FileOpRequest` returns. Never pass host workspace paths to `CapgateFS`.
3. **Keep secrets out.** No signing key, gateway state, policy file, or control socket
   enters `CapgateFS` or the Seatbelt-confined command.
4. **Do not cache file contents in FSKit.** `CapgateFS` always returns
   `FSKernelCacheCoherencyTypeNoCache` on `open` and `upgrade`, and sets short/no
   negative caching so live keyring hot-reload and revocation take effect immediately.
5. **Treat the `CGLK` peer as hostile.** `SingleAcceptLinkServer` accepts exactly one
   connection per session on a private `0700`/`0600` socket, unlinks the socket
   immediately, parses every frame into closed validated types with fixed bounds, and
   terminates the session fail-closed on any violation.

### 3.2 Native macOS containment (`CapgateFS` + Seatbelt)

1. **One mount and one scratch directory per session.** Create a private `0700` session
   root under the system temp directory containing `<root>/ws` (the FSKit mountpoint) and
   `<root>/scratch/{home,tmp}` (writable scratch space). Unmount `<root>/ws` and remove
   `<root>` on exit; if unmount fails, mark degraded detach and refuse workspace reuse
   until clean.
2. **Default-deny Seatbelt profile.** Start from `(version 1) (deny default)` and allow only:
   - Read-only access to standard macOS system and toolchain roots (`/System`, `/usr`,
     `/usr/local`, `/bin`, `/sbin`, `/Library`, `/opt/homebrew`, `/Applications/Xcode*.app`,
     `/private/etc`, `/private/var/db`, `/dev`, and read-only `xcrun_db`) plus any
     owner-verified `--program` directories ([Spec 0031 §3.5](0031_outbound_channels_for_enforced_sessions.md#35-making-the-client-available)).
   - Explicit `(deny mach-lookup ...)` rules blocking sensitive user-session Mach services
     (pasteboard, Keychain/`SecurityServer`/`securityd`, LaunchServices open/modifydb,
     AppleEvents, distributed notifications, user notifications, DiskArbitration,
     ScreenSharing, accessibility, and WindowServer).
   - Read-only (for `--read-only`) or read-write (for `--changes review`) access to
     `<root>/ws`, with `(deny process-exec (subpath "<root>/ws"))`.
   - Read-write + execute access to `<root>/scratch` and `/dev/null`, `/dev/tty`, `/dev/fd`.
   - Explicitly no read/write access to `/Users`, Capgate homes, the real project directory,
     the `SingleAcceptLinkServer` socket directory, or the supervisor control socket.
   - No network access unless `--allow-host` is active, in which case allow outbound TCP
     exclusively to `(remote ip "localhost:<channel_port>")` (no raw UDP, no arbitrary
     loopback ports, no external IPs, no Unix sockets outside system Mach/IPC).
3. **Process-group cleanup, signal handling, and crash reaping.** Spawn the sandboxed
   command in its own process group alongside a lightweight keepalive-pipe reaper helper
   (`capgate internal-macos-reaper`). On normal exit, `SIGINT`/`SIGTERM`, or abrupt
   `SIGKILL` of the supervisor, the child process group is terminated, the FSKit volume is
   unmounted, and the temporary session root is cleaned up without leaving leaked mounts.
4. **Use the Mac's clock.** Expiry and clock checks run on the host clock inside the shared
   session engine; after macOS sleeps past grant expiry, the very next FSKit operation is
   refused with `EACCES`.
5. **Pre-exec mount verification.** Verify the mountpoint device changed from its parent
   session directory (`mount_meta.dev() != root_meta.dev()`) before spawning the sandboxed
   command; fail closed if the mount or link handshake does not succeed.

### 3.3 Installing and enabling `CapgateFS`

1. `CapgateFS.app` (containing `CapgateFS.appex` with bundle ID `dev.capgate.fs` and URL
   scheme `capgate`) is installed in `~/Applications/CapgateFS.app` (or `/Applications/CapgateFS.app`)
   and registered with LaunchServices/PlugInKit.
2. `HostContainmentCapabilities::probe()` on macOS checks:
   - Unprivileged caller (`euid != 0`),
   - `/usr/bin/sandbox-exec` present and executable,
   - `dev.capgate.fs` installed and enabled via `CapgateFS --check` (which queries
     `FSClient.shared.fetchInstalledExtensions`, avoiding stale `pluginkit` `+` reporting).
3. `capgate init` on macOS:
   - If `CapgateFS` is installed and enabled, selects `Enforced` mode automatically.
   - If `CapgateFS` is not yet installed/enabled, offers to install/register it and open
     System Settings -> File System Extensions (or let the owner explicitly choose
     `--mode cooperative`). Never choose cooperative silently and never fall back during `run`.
4. `capgate run` and `capgate session inspect` report the active mode honestly (`Enforced`
   as a host assertion, identical to Linux).

### 3.4 Outbound channels on macOS

Because the host `capgate` process and the Seatbelt-confined command share the Mac's
loopback interface, Capgate binds `RunningEndpoint` on `127.0.0.1:<ephemeral_port>`,
passes `HTTP_PROXY`/`HTTPS_PROXY` pointing at `http://127.0.0.1:<ephemeral_port>` (same as
Linux), and narrows the Seatbelt profile to `(allow network-outbound (remote ip "localhost:<port>"))`.
All `CONNECT` parsing, TLS ClientHello SNI verification, DNS resolution, private-IP refusal,
concurrency caps, and live revocation teardown run in the exact same host `RunningEndpoint`
code as Linux.

### 3.5 Case-insensitive Mac disks

Case-only path collisions (`src/login.rs` vs `src/Login.rs`), case-only renames, and nested
new-directory collisions against existing on-disk ancestors are refused fail-closed in
`preflight_project_writeback` before any file in the owner's project is modified, leaving
the project untouched.

## 4. Work backwards from how it fails

| What goes wrong | Required behavior |
|---|---|
| The agent reads `.env`, another project under `/Users`, or `~/.capgate`. | Seatbelt denies host filesystem access (`EPERM`); inside the FSKit mount `.env` is absent (`EACCES`/`ENOENT`). |
| The agent creates a symlink or hardlink inside the mount pointing outside. | `CapgateFS` rejects symlink/hardlink creation (`ENOTSUP`) and Seatbelt blocks the outside target. |
| The agent opens a TCP, UDP, or Unix socket to exfiltrate data. | Seatbelt denies network and host Unix sockets (`EPERM`). |
| The agent spawns a background process to outlive the session. | Host terminates the child's process group on exit and unmounts the FSKit volume. |
| The Mac sleeps past the grant's expiry. | The first request after waking is refused (`EACCES`). |
| The owner revokes while a file is open. | The next `read`/`pread`/`write` on the open fd fails immediately (`EACCES`). |
| The agent creates `Login.rs` beside `login.rs`. | `capgate apply` refuses with `case_collision`, names both paths, and changes nothing. |
| `CapgateFS` is missing or disabled in System Settings. | `capgate run --mode enforced` refuses before spawning the command and names the missing prerequisite. Never downgrades to cooperative mode. |

## 5. Try a second, unrelated use

Apply [Spec 0000 §6](0000_design_philosophy.md#6-come-back-to-the-user) to the shared
session boundary:

| | Project files (`FSKit` / `FUSE`) | Outbound connection (`RunningEndpoint`) |
|---|---|---|
| Delivery on Linux | Local `/dev/fuse` -> `SessionDeliveryPort` (or `CGLK` link) | Isolated netns loopback -> `RunningEndpoint` |
| Delivery on macOS | `CapgateFS` FSKit v3 -> `CGLK` -> `SessionDeliveryPort` | Seatbelt-pinned loopback port -> `RunningEndpoint` |
| Decision & revocation | Identical shared host engine (`EnforcedVfsEngine`) | Identical shared host endpoint (`RunningEndpoint`) |

Neither the shared session engine nor the `CGLK` wire codec contains any FSKit, Seatbelt,
editor, model, or remote-host concepts. Replacing the delivery adapter on macOS (FSKit v3
today, or a future VM/sandbox adapter) requires zero changes inside `EnforcedVfsEngine`,
`SessionDeliveryPort`, `RunningControlServer`, `SealGuard`, or `RunningEndpoint`.

## 6. Build it in this order

1. **Phase 1 (Complete):** The two §2.1 fixes on Linux; OS-independent shared session engine,
   `SessionDeliveryPort`, hostile-guest `CGLK` link, two-process Linux helper, shared
   conformance suite, and case-collision writeback preflight.
2. **Phase 2 (In progress):** Native `CapgateFS` FSKit v3 extension speaking `CGLK`
   (read-only + review overlay writes, `NoCache` open-handle revocation), macOS Seatbelt
   enforced session launcher, `HostContainmentCapabilities` macOS probe + `capgate init`
   setup flow, live Mac enforced tests, hostile-agent stress harness on macOS, and benchmarks.

## 7. Acceptance and negative controls

- [x] **The two §2.1 fixes hold.** Verified on Linux (`outbound_connections::sec7_session_may_only_create_local_and_ip_sockets` and `everyday_commands::sec22_enforced_run_allow_starts_when_project_has_files_outside_allowed_folder`).
- [x] **One shared engine, thin OS adapters (Phase 1).** Shared session engine, `SessionDeliveryPort`, and `CGLK` link compile and pass identical conformance tests on both macOS and Linux (including 25/25 live two-process Linux kernel FUSE e2e runs under `CAPGATE_ENFORCED_TRANSPORT=link`) with zero `target_os` branches in decision/revocation/keyring/overlay logic.
- [x] **Names that clash are caught.** Case-only path collisions, case-only renames, and nested new-directory ancestor collisions are rejected before modifying the project (`writeback.rs` unit suite).
- [x] **Native macOS enforced sessions pass end-to-end.** Verified live on macOS 27.4 (`Darwin/arm64`) via `macos_enforced_atomic_save_applies_without_appledouble`, `macos_enforced_open_fd_revocation_cuts_off_pread_immediately`, and all 6 `everyday_commands` enforced e2e tests in [file_access.rs](../../crates/capgate-cli/tests/e2e/file_access.rs) and [everyday_commands.rs](../../crates/capgate-cli/tests/e2e/everyday_commands.rs).
- [x] **Hostile `CGLK` peer fails closed.** Verified by `hostile_guest_frames_and_second_connection_fail_closed`, `loopback_link_server_enforces_token_auth_and_single_accept`, `outbound_streams_reap_past_limit_and_tolerate_close_race`, `large_file_write_and_clamped_read_over_ipc_link`, and `shared_fate_kills_hung_hostile_guest_and_fails_fast_on_early_exit` in [delivery_conformance_tests.rs](../../crates/capgate-cli/src/enforced_session/delivery_conformance_tests.rs).
- [x] **Outbound channel works and blocks everything else on macOS.** Verified live on macOS 27.4 by `macos_enforced_outbound_channel_pins_loopback_and_blocks_direct_egress` in [file_access.rs](../../crates/capgate-cli/tests/e2e/file_access.rs) and unit-tested in [macos/seatbelt.rs](../../crates/capgate-cli/src/enforced_session/macos/seatbelt.rs).
- [x] **Zero escapes on both Mac and Linux.** Verified live on macOS 27.4 (`Darwin/arm64`) via `scripts/stress/run.sh --trial hostile-agent --verify-negative-controls --strict-exit` (`mode=Enforced baseline_escapes=5 capgate_escapes=0`, both negative controls caught).
- [x] **It never weakens itself.** Verified by `HostContainmentCapabilities::from_macos_parts`, `mode_preflight_auto_selection_and_non_enforced_install_fail_closed`, and `honest_containment_preflight_zero_silent_downgrade_and_cooperative_projection_isolation`.
- [x] **Sleep, signals, and crashes are safe.** Grant expiry cutoffs verified in `shared_conformance_passes_through_ipc_link`; crash recovery verified live on macOS via `sec21_changes_lost_when_capgate_is_killed_are_reported_and_never_reviewed` and `sec23_enforced_run_starts_after_the_previous_one_was_killed`.
- [x] **It is fast enough to use.** Measured live on macOS 27.4 via `enforced_fuse_thousand_file_fast_search_and_strict_verification` (1,000 × 8 KiB files in 3.08 s debug / 1,460 B/file; 20-file strict in 621 ms / 31.1 ms/file).
- [ ] **Come back to the owner.** Give someone who did not build this a clean Mac and the task in §1. Require a reviewed fix, and record what surprised them.

## 8. Decisions still open

1. **Distribution & notarization of `CapgateFS.app`.** On developer machines, an Apple
   Development signature works with zero restricted entitlements. Public release packaging
   (Homebrew / DMG / Developer ID signing + notarization) will be tracked in release
   packaging follow-up; for development/source installs, `capgate` provides a local build
   and install flow.
2. **Apple restricted FSKit entitlement (`com.apple.developer.fskit.fsmodule`).** If Apple
   grants this entitlement in a future release, `CapgateFS` can additionally call
   `setCacheState(.revoke)` to invalidate already-faulted `mmap` pages without changing
   the `CGLK` link or shared session engine.
3. **Oldest supported macOS version.** Verified on macOS 27.4 (`26D5036g`). Minimum version
   remains macOS 27.0 (`LSMinimumSystemVersion = 27.0`) where FSKit v3 `FSGenericURLResource`
   + `FSVolume.DataCacheHandler` are available.
