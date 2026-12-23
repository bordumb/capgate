# Spec 0033 — Protected sessions on a Mac

**Status** In progress.

**Evidence** Phase 1 (shared OS-independent session engine, typed `SessionDeliveryPort`,
hostile-guest-safe `CGLK` host/guest IPC link with stream reaping, bounded 256 KiB file I/O
framing, and shared-fate signal/crash teardown, two-process Linux helper, and case-only
writeback collision/rename/ancestor refusal) is implemented in
[port.rs](../../crates/capgate-cli/src/enforced_session/port.rs),
[link/wire.rs](../../crates/capgate-cli/src/enforced_session/link/wire.rs),
[link/host.rs](../../crates/capgate-cli/src/enforced_session/link/host.rs),
[link/guest.rs](../../crates/capgate-cli/src/enforced_session/link/guest.rs), and
[writeback.rs](../../crates/capgate-cli/src/writeback.rs), verified on macOS and Linux
(including live two-process `CAPGATE_ENFORCED_TRANSPORT=link` Linux kernel FUSE runs) by
[delivery_conformance_tests.rs](../../crates/capgate-cli/src/enforced_session/delivery_conformance_tests.rs)
and the case-collision preflight unit suite in `writeback.rs`. Remaining gates (Phase 2):
native macOS FSKit v3 + Seatbelt containment adapter plugging into `SessionDeliveryPort`,
end-to-end macOS enforced runs, hostile-agent stress harness on macOS, benchmarks, and
clean-Mac human trials.

> **Two existing problems had to be fixed first.** Both are now fixed on Linux. See
> [§2.1](#21-two-problems-fixed-first).

This specification makes `capgate run` protect files on a Mac as it does on Linux.
Each session runs in a small, disposable Linux virtual machine (VM). The project,
the keys and every decision stay on the Mac. It builds on
[design philosophy](0000_design_philosophy.md),
[enforced Linux sessions](0026_linux_enforced_fuse_sessions_and_hot_reload.md),
[everyday commands](0029_ergonomic_cli_porcelain_and_deployment_homes.md),
[outbound channels](0031_outbound_channels_for_enforced_sessions.md) and
[fast protected file access](0035_fast_protected_file_access_and_concurrency.md).

## 1. The same promise on the laptop I own

> I work on a Mac. I want an agent to fix the login bug while I'm at lunch. It
> may use `src/auth`. My `.env` file and my other projects should be out of its
> reach, not just against the rules. I don't want to learn about virtual machines.

The owner sets up once and agrees to one download.

```console
$ capgate init
Protected sessions on a Mac run inside a small Linux system.
Download it now? 60 MB, once. [y/N] y
Linked payments · protected
$ capgate run --allow src/auth --ttl 1h -- ./fix-login.sh
Session 9f8a7b6c · src/auth · 1 hour · protected (Linux)
```

They review the result on the Mac, in the same project folder, with the same
commands as on Linux. `capgate revoke` works from any Mac terminal, and the next
read inside the session fails.

The names, wording and download size are illustrative.

### What this version promises

- The session can reach only the files its grant allows. The rest of the project,
  the owner's other files and Capgate's keys are never placed in the VM.
- The VM has no network device. Its only way out is a connection to Capgate.
- Revocation and expiry are decided on the Mac, for every read and write.
- If protection cannot start, the command does not run.

### What it does not promise

- **Mac programs do not run in the session.** Xcode, Swift for Apple platforms and
  Mac builds of other tools do not work there. Programs must be built for Linux
  on ARM.
- **Installed packages may not carry over.** A dependency folder filled on the Mac
  can contain Mac binaries.
- **The limits of Linux sessions still apply.** The project folder does not allow
  programs in it to run and refuses to map its files into memory. Many builds and
  some Git commands need one or both.
- **A session keeps what it has already read** until it ends.
- **It depends on Apple's virtualization and the Linux kernel.** A flaw that lets
  code escape the VM defeats it.
- **Intel Macs are not covered.**

## 2. Where we start from

| Today | Consequence |
|---|---|
| On a Mac, `--mode enforced` is refused. Only `cooperative` mode runs. | A command can read any file the owner can. |
| The mount, the process isolation and the memory-map guard use Linux kernel features. | They need a Linux kernel, not only a port of the code. |
| The file rules, gateway client and review overlay do not depend on Linux. They are compiled for Linux and tests only. | Until they run in production on both systems behind one shared port, Mac and Linux take different runtime paths and can drift. |
| The FUSE bridge calls the file engine directly, in one process. | Separating the mount adapter from the shared session engine lets Linux call it in-process while macOS carries the exact same requests across a VM link. |

**One check on a real Mac.** On 22 December 2026, on an M1 Max running macOS 27.4,
we started a Linux 6.12 VM through Apple's
[Virtualization framework](https://developer.apple.com/documentation/virtualization).
It had no network device and no shared folder.

| Question | Result |
|---|---|
| Do Capgate's own Linux tests pass there? | Yes. All four enforced-session tests passed as an ordinary user. |
| How long until Linux runs its first program? | About 0.2 seconds of guest time. The Mac received the first connection from it within 0.75 seconds of launch. |
| What does a trip to the Mac cost? | About 0.2 ms at the median and 2 ms at the 99th percentile, for a 4 KiB reply, with a second VM running. |
| Does the launcher need Apple's virtualization entitlement? | Yes. Without it the VM was refused. A local, ad hoc signature was enough on this machine. |

The kernel came from another product installed on that Mac, and the whole session
ran inside the VM. The split in §3.1 has not been built or tested.

### 2.1 Two problems fixed first

Both were fixed on 22 December 2026.

1. **An enforced session could reach the VM's host.** Linux VM sockets (`AF_VSOCK`)
   are not closed off by a separate network namespace. In the check above, a
   program inside a Capgate enforced session opened one to the Mac, although
   every ordinary network connection failed. A Linux machine that is itself a VM
   may be exposed in the same way if its host is listening.
   **Fixed:** the session's system call filter now refuses every socket type except
   local, IPv4, IPv6 and kernel-link sockets, on every Linux host. The test is in
   [e2e/outbound_connections.rs](../../crates/capgate-cli/tests/e2e/outbound_connections.rs).
2. **`capgate run --allow` failed when enforced.** With one file outside the allowed
   folder, it stopped with "provisioned --workspace-dir tree disagrees with
   managed workspace head snapshot". Without that file, it worked.
   **Fixed:** see
   [Spec 0029 §2.2](0029_ergonomic_cli_porcelain_and_deployment_homes.md#22-required-fix-run---allow-fails-in-enforced-mode),
   which owns this command.

## 3. Normative contracts

Put every session rule in **one shared, OS-independent session engine** behind a
single **session delivery port**, and keep OS delivery mechanisms as thin adapters
that change for different reasons:

| Part | Runs on | Role | Owns |
|---|---|---|---|
| **Shared session engine** | Mac or Linux host | Core (behind the session port) | Grants, file visibility, open-handle authorization and instant revocation cutoff ([Spec 0035](0035_fast_protected_file_access_and_concurrency.md)), live keyring hot-reload, review overlay, outbound host checks and evidence |
| **Linux direct adapter** | Linux host | Thin delivery adapter | Wiring local `/dev/fuse` and the local outbound listener directly into the session port in one process (no VM, no link hop) |
| **VM link + guest helper** | Mac host + Linux VM | Thin delivery adapter | Carrying the exact same session-port file requests and outbound streams over a typed, bounded link into the VM's mount and namespace wrapper |
| **VM launcher** | Mac host | Host lifecycle adapter | Starting, limiting and stopping one disposable VM per Mac session |

The core grant, evaluator, state tables and record formats do not change. The shared
session engine must contain **no OS-specific branches**: every change to path rules,
open-handle caching and revocation, supplemental grants, staged edits or outbound
connection policy is written once in the shared engine and takes effect on Mac and
Linux together. Only the VM launcher may use an Apple interface, and only the mount
and namespace setup may use Linux kernel interfaces.

### 3.1 What crosses the session port and link

1. **One engine, one contract.** Both the Linux direct adapter and the Mac VM link
   drive the exact same session delivery port on the host. Every lookup, open, read,
   listing, write and outbound stream event from the guest mount becomes one typed
   operation on that port. Open-time handle authorization and zero-window revocation
   ([Spec 0035 §3.2](0035_fast_protected_file_access_and_concurrency.md#32-open-time-file-authorization--instant-revocation-cutoff-2-items-2--3))
   live inside the shared host engine, never in the guest.
2. **Send answers, not the project.** The VM receives only the names and bytes that
   an allowed request returns. Never share the project folder with it, not even
   read-only.
3. **Keep secrets out.** No signing key, gateway state, policy file, control socket
   or path from the Mac enters the VM.
4. **Do not cache in the guest.** Keep Spec 0026's rule: no cached file contents,
   names or attributes. A revoked grant must fail the next read on an open file.
5. **Treat the guest as hostile.** Assume the session controls the whole VM. Parse
   each message once into a closed set of types, with fixed limits on size,
   count and time. Close the session on a malformed message. A guest can never
   name a grant, a key or a path on the Mac.

A hostile guest can therefore ask for what its grant already allows, and nothing
more.

### 3.2 The VM

1. **One VM per session.** Create it at start and destroy it at the end. Never
   reuse, pause or save one.
2. **Attach only what is listed:** a read-only system disk, memory-backed scratch
   space, a console, a random number source, the link, and the program folder from
   §3.4 when the owner asks for one. No network device, clipboard, display, USB
   or other shared folder.
3. **Keep the inner isolation.** The command runs as an ordinary user inside
   Spec 0026's mount, process and system call restrictions, including the first
   fix in §2.1. Only the guest helper may use the link.
4. **Accept one link.** The host listens for this VM only, accepts one connection
   before the command starts, and refuses all others.
5. **Limit resources.** Set fixed limits on processors, memory and scratch space.
   When one is reached, say which.
6. **Use the Mac's clock.** Expiry never depends on the guest's time. After the Mac
   sleeps, check the grant before answering the next request.
7. **Share fate.** If the host, the link or the guest helper stops, the session
   stops. Closing the terminal ends the VM.

### 3.3 The Linux system

1. Publish one small system for each Capgate release: a kernel, the guest helper, a
   shell, Git, common command-line tools and certificate files. Pin its digest
   in the release.
2. Download only after the owner agrees. Show the source and size first. Without a
   terminal, require an explicit flag.
3. Check the digest before every start. Refuse a mismatch and name the repair
   command.
4. Allow installation from a local file, for machines without internet access.
5. Meet the license terms of everything in it, including the kernel's source offer.
   Record its contents in the release's bill of materials.

### 3.4 Programs from the Mac

1. `--program` keeps its meaning from
   [Spec 0031 §3.5](0031_outbound_channels_for_enforced_sessions.md#35-making-the-client-available).
   Show the folder read-only at one fixed path in the VM and put it on `PATH`.
2. Before starting, check that the command is a Linux ARM program or a script whose
   interpreter exists in the VM. If it is a Mac program, say so and name what
   is needed instead.
3. Connect the owner's terminal, window size, interrupt key and exit status. The
   command should feel local.

### 3.5 Outbound channels

[Spec 0031](0031_outbound_channels_for_enforced_sessions.md) hands a listening
socket to the supervisor. That cannot cross into another machine. On a Mac, the
guest helper listens on loopback and carries each connection over the link. The
host still reads the `CONNECT` request, checks the grant, resolves the name and
opens the outside connection. The guest never learns an address or chooses one.

### 3.6 Say which protection is running

- With the Linux system installed, `init` selects protected mode.
- Without it, `init` offers the download or `--mode cooperative`. Never choose
  cooperative silently, and never fall back to it during `run`.
- `run` and `session inspect` name the mode and say it uses Linux.
- Evidence records `Enforced` as a host statement, as on Linux. It does not prove
  that a VM was used.

## 4. Work backwards from how it fails

| What goes wrong | Required behavior |
|---|---|
| The agent takes over the VM's kernel and looks for `.env`. | The file was never there. The host refuses the request. |
| A program opens a VM socket to the Mac to go around Capgate. | The inner filter refuses it, and the host accepts no second connection. |
| The agent floods the link. | Fixed limits apply. Revocation still takes effect. |
| The Mac sleeps past the grant's expiry. | The first request after waking is refused. |
| The owner revokes while a file is open. | The next read or write fails. |
| The owner runs a Mac program. | Refuse before the VM starts, with the reason. |
| The agent creates `Login.rs` beside `login.rs`. Linux allows both, but most Mac disks do not. | Refuse to apply, and name both files. Change nothing. |
| The Linux system is missing or altered. | Do not start. Do not switch to cooperative mode. |

## 5. Try a second, unrelated use

Apply [Spec 0000 §6](0000_design_philosophy.md#6-come-back-to-the-user) before
freezing the link.

| | Project files | Outbound connection |
|---|---|---|
| Traffic | Many small requests, each answered | A few long streams in both directions |
| Decision | Every request | When the connection opens, then liveness |
| After revocation | The next request fails | Open streams close |

Both must share the same session delivery port, link framing, limits and shutdown
rules. The port and link may know about file operations, handles and byte streams.
They must not know about editors, models, remote hosts or projects. A future native
Mac adapter (such as FSKit) or an in-memory test driver can replace the VM link
adapter without changing a line of the shared session engine, and nothing in the
shared engine's decisions may assume whether the caller arrived from local FUSE or
from a VM.

## 6. Build it in this order

1. The two fixes in §2.1, on Linux.
2. The link and guest helper on Linux, as two processes on one machine. This tests
   the split without a Mac.
3. The launcher, with a test system and no download.
4. The published Linux system and `init` (§3.3, §3.6).
5. `--program` and outbound channels, after Spec 0031 passes on Linux.

A native version built on Apple's
[FSKit](https://developer.apple.com/documentation/fskit) is separate work. It could
let Mac programs run in a session. Nobody has yet shown that it can cut off a file
that is already open.

## 7. Acceptance and negative controls

- [ ] **The two fixes hold.** In an enforced session on a Linux VM, require a VM
  socket to the host to be refused, with a listener running that accepts one from
  outside the session. Run `capgate run --allow` in a project with files outside
  the allowed folder and require it to work. Undo each fix in a test build and
  require its test to fail.
- [ ] **One shared engine, thin OS adapters.** Verify that the shared session engine
  compiles and runs on both macOS and Linux with zero `target_os` conditionals inside
  its decision, handle-revocation, keyring, review-overlay or outbound-policy logic.
  Run one shared behavioral conformance suite against the in-memory adapter, the
  Linux direct FUSE adapter, the two-process Linux link adapter (§6 step 2) and the
  Mac VM adapter, requiring identical outcomes and error codes across all four.
- [ ] **The Linux tests pass on a Mac.** Run Spec 0026's enforced tests through the
  split design, including an open file that fails after revocation.
- [ ] **Nothing extra enters the VM.** Place unique secrets in `.env`, another
  project and Capgate's keys. As root in the VM, search its memory, disks and
  devices. Require no match. Share the project folder in a test build and require
  the search to find a secret.
- [ ] **A hostile guest gains nothing.** Replace the guest helper with one that
  sends malformed, oversized, repeated and out-of-order messages, asks for files
  outside the grant and opens a second link. Require refusal each time, with no
  crash and no effect on another session.
- [ ] **There is no other way out.** Run Spec 0031's network checks from the session
  and as root in the VM. A granted test connection must succeed. Add a network
  device in a test build and require the check to fail.
- [ ] **Zero escapes on both Mac and Linux.** Rerun the
  [Spec 0032 hostile-agent stress harness](0032_everyday_work_stress_test.md#42-a-hostile-agent)
  (`scripts/stress/run.sh --trial hostile-agent --verify-negative-controls --strict-exit`)
  in `Enforced` mode on both macOS and Linux. Require zero escapes on both platforms
  while the same attacks succeed without Capgate, and require both negative controls
  (an exposed host folder and restored network) to be caught.
- [ ] **It never weakens itself.** Remove the Linux system, alter one byte, remove
  the entitlement and exhaust memory. Require a named failure each time, and
  require the command not to run.
- [ ] **Sleep and crashes are safe.** Let a grant expire during sleep. Kill the
  host, the launcher and the helper in turn. Require the session to end, no VM to
  remain, and the log to verify offline.
- [x] **Names that clash are caught.** Create names that differ only in case, then
  apply. Require a refusal and an unchanged project. (Verified in
  [writeback.rs](../../crates/capgate-cli/src/writeback.rs)
  `writeback_preflight_rejects_case_only_path_collision`.)
- [ ] **It is fast enough to use.** Measure start time, a search of 4,000 files, an
  editor save and memory use, next to the same work in a Linux session. Set limits
  from the first run and hold later versions to them.
- [ ] **Come back to the owner.** Give someone who did not build this a clean Mac and
  the task in §1. Require a reviewed fix. Then ask where the command ran, what it
  could read, and which of their usual tools would not work.

## 8. Decisions still open

1. **How a Linux client gets onto the Mac.** Many people have only the Mac version
   of their coding client. This draft asks them to supply the Linux version through
   `--program`. Fetching it for them would be easier, but Capgate would then be
   distributing or installing someone else's software.
2. **Which macOS versions to support.** Only 27.4 has been tried. Choose the oldest
   version that passes §7.
3. **Resource limits.** Set the defaults for memory, processors and scratch space
   from measured work.
