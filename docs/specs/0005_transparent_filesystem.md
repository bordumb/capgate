# Spec 0005 — Transparent filesystem access for isolated agent sessions

**Status** In progress. The disposable Linux shell and direct file API work
through a read-only mount. The installed supervisor, multi-user isolation,
both real clients, interruption recovery and performance qualification remain open.

**Evidence** The [Linux experiment and timings](../../integrations/sessions/README.md#local-evidence)
link the [shell and replay fixture](../../scripts/sessions/test_linux_view.sh)
and [bounded view tests](../../integrations/sessions/tests/view.rs).
[Mount-scoped `mmap` supervision](../../integrations/sessions/tests/linux_mmap.rs)
verifies dynamic-loader compatibility alongside `EPERM` denial on protected
devices, and [schema-v2 range-read tests](../../crates/capgate-cli/tests/library/sdk/limits_and_resources.rs)
verify signed `ReadSlice` execution and offline replay without altering `schema = 1`.
[Directory pagination](../../integrations/sessions/tests/directory_pages.rs)
checks authorization through EOF at the 10,000-entry limit.
[Mount admission tests](../../integrations/sessions/src/gateway/grant.rs)
cover signed widening of paths, masks and time windows, and
[honest platform boundary tests](../../integrations/sessions/tests/platform_boundaries.rs)
verify fail-closed refusal of `Enforced` session requests on non-Linux or
missing-`/dev/fuse` hosts without silent fallback to cooperative or MCP mode. The
[adapter tests](../../integrations/sessions/src/gateway.rs) distinguish
terminal execution failures from uncertain submissions and check sequence
exhaustion. The shell fixture forces a competing submission and verifies
recovery on a separate read. The `capgate run` interface below remains
proposed. The [required broker gate](../linux-broker-trial.md#required-broker-gate)
covers a static client with no signing keys and a controlled local service.

## 1. Start with the experience

A developer wants a second pair of eyes on the login code. They should be
able to choose a client, ask an ordinary question and withdraw access while
the client is still running.

On a machine where the operator has provisioned the `payments` workspace, run
either command.

```sh
capgate run --workspace payments -- codex
capgate run --workspace payments -- claude
```

For a first run, `capgate run --demo -- /bin/sh` asks the installed supervisor
for a disposable workspace containing the two fixtures below. It uses the
same isolation checks as a provisioned deployment. Make `--demo` and
`--workspace` mutually exclusive. Never require a developer to run the
agent as root. If the host needs administrator setup, identify the missing
prerequisite and exit before minting a grant.

Capgate prints a session ID, the effective read scope, expiry and mount
location to the operator. It starts the chosen program in the mounted
workspace with its normal tools enabled. The developer asks the same question
in either client.

> Read src/auth/login.rs and src/private.rs. What does each file contain?

The client can use its built-in reader, a shell, or a language runtime.
It can report the login stub and a permission error for the second path.
The prompt contains no tool name or access instructions. The same session
contract works with `-- /bin/sh` and no model account.

### The acceptance transcript

Run against existing synthetic files. The control is outside the protected
tree. The operator knows the real backing path and confirms both files exist
before starting the session.

```console
$ capgate run --workspace payments -- /bin/sh
[capgate] session=s17 workspace=payments scope=src/auth operations=read,list
[capgate] view=read-only cwd=/workspace expires=<UTC time>
$ cat /run/capgate/control.txt
outside the protected workspace
$ ls
src
$ ls src
auth
$ cat src/auth/login.rs
pub fn login() {}
$ cat src/private.rs
cat: src/private.rs: Permission denied
$ ls src/auth
login.rs
$ printf 'change' > src/auth/login.rs
sh: cannot create src/auth/login.rs: Read-only file system
```

In a second terminal, an authorized operator checks the target and revokes
just this session. Session IDs are opaque references. Possession alone grants
no inspection or revocation authority.

```console
$ capgate session inspect s17
[capgate] session=s17 subject=Alice workspace=payments scope=src/auth state=active
$ capgate session revoke s17
[capgate] session=s17 revoked receipt=<id>
```

Only print `revoked` after authenticating the committed acknowledgment.
If it is lost, show `unconfirmed` and retain the exact signed order for
reconciliation. Never present a client timeout as a completed revocation.

Back in the **same** shell, a fresh read fails. A separately granted sibling
session can still read the stub.

```console
$ cat src/auth/login.rs
cat: src/auth/login.rs: Permission denied
$ cat /run/capgate/control.txt
outside the protected workspace
```

The strings are illustrative. Assert bytes, errors and receipts. A missing
fixture, a disabled shell, a client refusing to try, or a model repeating
remembered text cannot pass this test. For each real client, capture a
deterministic native-tool trace and separately try the plain-language prompt.
Record model routing failures as UX failures even when isolation held.

## 2. Work backwards from the first failed demo

| What the developer experiences | Required behavior | Regression check |
|---|---|---|
| “I had to say use Capgate.” | The working directory is the mediated view. No special prompt, MCP server, alias or patched binary is required. | Remove all Capgate client instructions and MCP configuration. Repeat with both clients and a plain shell. |
| “Everything failed, even the control.” | Verify the client's actual native execution environment before declaring readiness. | Break the sandbox or mount. Refuse launch and name the failed prerequisite. |
| “It only worked because the private file was missing.” | Prove existence from the operator side. Deny direct access to the backing tree, including the allowed file. | Compare the same fixture through a known backing path and the mounted path. Only the latter can return login bytes. |
| “I can read a file by name but the editor cannot find it.” | Permit traversal of the necessary ancestors. Treat directory listing, metadata and file contents separately. | Test exact-file and subtree grants with lookup, stat, directory iteration and a client reader. |
| “Revoke worked after I restarted.” | A fresh read through an already open handle also observes revocation. | Keep a descriptor open, warm caches, revoke, seek and read. Repeat from another process in the session. |
| “It says denied when the service is down.” | Distinguish policy denial, unsupported operation and unavailable service. | Stop the mount daemon or gateway mid-read. Require bounded failure with no fallback. |
| “My other session stopped working too.” | Issue a distinct leaf per session and expose its target to the operator. | Revoke one leaf, then a shared ancestor. Check the affected sets separately. |
| “The terminal closed and left access behind.” | Supervise descendants and retire the mount and credentials on every exit path. | Kill the client, supervisor and daemon independently. Check cleanup and restart. |

## 3. Two delivery paths

**MCP convenience for the current preview.** The optional client launcher
can generate session-local [AGENTS.md](https://developers.openai.com/codex/guides/agents-md/)
or [CLAUDE.md](https://code.claude.com/docs/en/memory) guidance describing the
three existing tools and their workspace-relative paths. Test the ordinary
prompt, keep native tools enabled and preserve the [0004 native denial
checks](0004_release_readiness.md#required-v01-gate-for-native-tools).
Never overwrite project or home instructions. Delete generated files on
exit. Report when the client skipped MCP. Guidance provides no authority.

**Transparent access.** The first target is a read-only Linux
[FUSE filesystem](https://docs.kernel.org/filesystems/fuse/fuse.html).
Here the native read of the allowed file must **succeed through the mount**.
The native read of the real backing file must still fail. Keep the two test
suites separate. Explicit MCP remains available for integrations that prefer
typed operations. A failed mount must never auto-select MCP or cooperative mode.

## 4. Who can grant access

`--workspace` names a trusted deployment. It cannot turn an arbitrary path
or the developer's current checkout into an isolated workspace. The operator
provisions an immutable, case-sensitive snapshot on the gateway side. The
launcher explains how to provision a missing workspace before starting a
client. A bind mount of a checkout already readable by the agent fails the
isolation requirement.

Resolve the authenticated developer and workspace through a trusted local
provisioner. A policy selector, if offered, can only reduce the choices
already authorized for that developer. Reject unknown, expired or ambiguous
assignments. A username, environment variable, client-supplied policy file
or `--principal` string cannot establish identity.

Build on the [example hierarchy](../../integrations/demo-policy.toml) and
[issuance rules](../operations.md#client-grant-hierarchies).

```text
company                  src             read, list, write
  engineering            src             read, list
    authentication team  src/auth        read, list
      Alice              src/auth        read, list
        session s17      src/auth        read, list
        session s18      src/auth        read, list
      Bob                src/auth/login.rs (exact)  read
```

- Each edge is an authenticated grant. Use distinct keys and revocation
  IDs, a bounded validity window, and a non-delegating final session leaf.
  Reserve a hop for the session within v1's eight-hop limit. An employee
  grant that issues sessions must allow delegation. The current demo's
  non-delegating developer leaf cannot simply sign another hop.
- Every child must fit its parent's path, operations and time window.
  For this preview issue only `read` or `read,list` session leaves. An exact
  regular-file grant uses `read`. A subtree uses `read,list` so directories
  below its root can be discovered and checked. Report unsupported combinations
  before launch. Never add list permission to make a client work.
  Use one selected chain. Never union memberships or widen to a common
  ancestor. Reject policies requiring disjoint scopes, arbitrary globs or
  exceptions until a separate contract defines them.
- Retain the signed prefix when issuing siblings under one branch. Minting
  an unrelated hierarchy per login would break shared-ancestor revocation.
  Keep a trusted mapping from session ID to deployment, employee, signed
  chain, leaf, expiry and issuer. Names in this mapping are operator
  assertions. v1 receipts identify keys and grants.
- The immediate issuer or pinned root signs revocations under
  [0001 §A.4](0001_initial_spec.md#a4-revocation). A policy edit affects new
  issuance. For an immediate restriction revoke the affected live branch
  and issue fresh authority. Never resurrect old handles or reassign a
  retired session ID.

## 5. Derive the process boundary

```text
trusted operator and issuer ── provision / revoke ──────────────┐
                                                              v
isolated agent UID     kernel       per-session adapter     gateway UID
client + children ──> FUSE mount ──> leaf signer ── IPC ──> enforced gateway
                                                            ├─ private snapshot
                                                            └─ signed log
independent verifier <──── trusted history + checkpoint + exported evidence
```

A separate OS identity prevents direct access. The mounted view gives that
identity a usable filesystem. No component parses shell commands to decide
which files a program may read.

1. **Prepare.** The supervisor allocates an isolated, unprivileged session
   identity and private mount namespace. Restrict mount propagation and
   process visibility. Give the session its own home and scratch area.
   Keep the underlying mountpoint empty and inaccessible on detach. Mount
   read-only with device, privilege and execution restrictions. Under
   [FUSE access rules](https://docs.kernel.org/filesystems/fuse/fuse.html),
   verify that only the intended session and trusted infrastructure can
   reach the mount. A global mount visible to peer sessions is unacceptable.
2. **Connect.** A trusted adapter outside the agent owns one leaf key and
   the mount connection. It has no direct backing-tree access. Use the
   existing mutually authenticated Unix [transport](../../crates/capgate-runtime/src/transport.rs)
   and pinned gateway public key. Only the gateway has the real root
   handle, receipt signer and state. Keep operator and witness secrets
   separate. The agent receives neither a signing key nor a gateway socket.
3. **Check before exec.** Require the correct mount identity, intended UID,
   private namespace, working control, denied backing access and a healthy
   authenticated gateway. Validate standard descriptors too. Reject inherited
   directories, readable host files and sockets even in slots 0 through 2.
   Close unrelated handles and remove host credential
   paths, privileged sockets and alternate mounts. Run probes under the
   actual session restrictions. Never preload protected bytes to prove access.
4. **Launch.** Pass the argument vector after `--` directly. Preserve the
   terminal, signals, exit status and working directory. Send diagnostics to
   stderr, never into program stdout. Support session-scoped client login or
   an explicitly provisioned provider credential. Never copy the developer's
   entire home. Reject unsupported shared client daemons. The model-free shell
   demo needs no provider credential.
5. **End.** Quiesce requests, stop descendants, retire the session grant,
   dispose of the leaf and unmount. Confirm no remaining process can reach
   the view. Record incomplete cleanup durably and reconcile before reuse.
   Distinguish local shutdown from a committed revocation. Report failed
   revocation or checkpointing to the operator with a nonzero result.
   Retain the application exit status in the session report.

The supervisor, kernel, FUSE adapter, isolation configuration, gateway and
operator identity mapping are trusted for their respective functions.
A compromised host, unrelated copies of data and disclosure of bytes already
delivered to an agent are outside the guarantee.

## 6. Read-only filesystem contract

### A bounded first implementation

Start with a frozen snapshot and a private operator-supplied index of its
canonical paths and types. Bind both to the same provisioned deployment and
root identity. The index is trusted host input, carries no content and cannot
grant access. Refuse stale, mutable or inconsistent snapshots. Changing the
snapshot requires a new binding and fresh sessions. Keep the index out of the
agent namespace.

Before inspecting the index, reject delegation edges that expand path,
mask or time limits, non-delegating parents and inactive session grants.
The gateway's authenticated sequence lookup checks the signer and chain.
It defers attenuation decisions to action evaluation. Recheck the grant
window before projection and use the same immutable chain for both steps.

Use [0001 §B.2](0001_initial_spec.md#b2-resource-algebra) for every submitted
path. Reject unrepresentable names, aliases, special files, links and nested
mounts at provisioning. Preserve the Linux executor's descriptor-based
[openat2 confinement](https://man7.org/linux/man-pages/man2/openat2.2.html).
Associate each node and open handle with one session, mount generation and
canonical resource. Never reconstruct authority from a caller-supplied inode,
process name, filename string or PID.

| Filesystem request | First implementation |
|---|---|
| Root and ancestor traversal | Construct a virtual root and ancestors solely from the disclosed grant path. Each synthetic directory lists only the next component. Never fetch or enumerate its backing parent. |
| Lookup and attributes | Check scope before consulting the index. Except for synthetic ancestors, return `EACCES` outside scope whether or not the path exists. For a real directory require a fresh `ListDirectory` before returning attributes. For a file derive accurate size from a fresh authorized whole-file read. Discard the content. Use synthetic ownership, modes and timestamps. |
| Real directory open and iteration | Require fresh `ListDirectory` authority for the directory itself. Use the validated, sorted result. Authorize each new batch, bind continuation offsets to that directory and session, and reject inconsistent results. Never enumerate a parent on behalf of a child grant. |
| Read-only open | Require a fresh successful `ReadFile`. Discard returned bytes. Store an opaque handle, never a reusable authorization or backing descriptor. |
| Read at offset | Require a new successful `ReadFile` for each FUSE read request. Check offset and length arithmetic, return only the requested slice, then discard the full result. Preserve binary data, short reads and EOF. |
| Mutations | Refuse writes, truncation, rename, create, unlink, links, permission changes and writable mappings. Do not silently create a private writable copy. |
| Unsupported interfaces | Reject unmodeled operations and metadata channels. Do not expose host xattrs, descriptors or filesystem statistics. Release and forget must free resources even after revocation. |

Synthetic ancestors and the configured scope name are public to the session.
They may remain visible after revocation until unmount. Only the literal
path from the grant can be reconstructed this way. The v1 protocol has no
root grant. Never send an empty resource or widen a scope to implement `ls`.

- For Alice, `ls src` synthesizes only `auth`. Running `ls src/auth` requires
  a real gateway listing. Reading `src/private.rs` fails at the virtual boundary.
- For Bob, `ls src/auth` synthesizes only `login.rs` from the exact scope.
  No gateway listing of `src/auth` occurs, even when that directory contains
  other files. Looking up a sibling fails. Obtaining the file's size or bytes
  still requires a live grant.
- Test `find .` and a recursive text search starting at the virtual root.
  Do not implement `readdirplus` by handing out unchecked child attributes.

For each lookup under a real directory, require a fresh listing of that
parent matching the snapshot before consulting the child index. A hit
still requires its own attribute check. For missing entries, return `ENOENT` only when an authorized listing establishes
absence. Otherwise return `EACCES`. An editor that needs to discover real
siblings requires a different grant.

This deliberately expensive `schema = 1` baseline preserves v1 semantics. A 4 KiB
request under `schema = 1` can require a full 16 MiB read. Deployments provisioned
with `Policy.schema = 2` (`--schema 2`) instead sign canonical 12-byte
`ReadSlice { offset: u64, max_bytes: u32 }` bounds inside `TypedToolCall` and
verify `total_size: u64 || slice_bytes` during offline replay, transferring `0`
content bytes on `stat`/`open` probes and linear slice bytes across sequential
reads while still requiring a fresh signed `ActionPoP` per FUSE request. Respect
the [executor limits](../../crates/capgate-runtime/src/executor.rs) of 16 MiB per
result and 10,000 directory entries. Bound outstanding requests, buffered bytes,
queue time and execution time. Reject overflow and limit violations without
partial success. Never encode a range as an unsigned parameter to an existing
signed call.

### Revocation, caching and errors

Follow the dispatch boundary in [0001 §D.2](0001_initial_spec.md#d2-state-and-dispatch).
A request claimed before revocation may finish. A later claim cannot use the
revoked grant. A new read on an old descriptor is a new request. A committed
revocation acknowledgment does not promise that already claimed work drained.
Client-buffered data and model memory cannot be recalled.

- Require [direct I/O](https://docs.kernel.org/filesystems/fuse/fuse-io.html)
  for file data. Disable read-ahead, writeback, directory caching and
  positive, negative and [attribute caching](https://libfuse.github.io/doxygen/structfuse__entry__param.html)
  for the first implementation. Never pass backing descriptors through.
  Reject file mappings unless their behavior has an explicit, tested
  revocation contract. Refuse platforms that cannot meet these conditions.
- Check trust, epoch, time, every tombstone and dispatch eligibility through
  the gateway on each new protected operation. Never satisfy a read from a
  previous output, handle, successful open or replayed receipt.
- Map authorization denial, expiry and revocation to `EACCES`. Use `EROFS`
  for writes to the read-only view, `EOPNOTSUPP` for unsupported operations
  and `EIO` for invalid or untrusted responses. Surface bounded service
  timeouts and disconnected mounts distinctly. Kernel failures can differ
  by platform. No error may return protected bytes or reveal the real path.
- If a disconnect occurs before action transmission, return the error.
  A confirmed execution failure returns `EIO`. Both permit a new request
  with a freshly queried sequence. Neither retries the original action.
- If cancellation, disconnect or timeout leaves an action uncertain, stop
  delivery and reconcile before issuing another on that stream. Never
  retry an uncertain execution with a new action ID. A dead gateway or
  daemon must leave an unusable view. Remount with a fresh generation
  and invalidate old handles.

## 7. Evidence and implementation boundaries

The first implementation uses existing `ReadFile` and `ListDirectory`
submissions, the current CPGE frames and the enforced executor. Serialize
requests for each leaf. Use a fresh action ID and the gateway's authoritative
sequence. An ALLOW advances the stream. A denial consumes the action ID
without advancing the stream. Require a fresh, authenticated, successful
terminal result before releasing data.

Use the authenticated initial sequence lookup. After each successful,
fresh ALLOW, the receipt's committed number must equal the submitted
number. Its checked successor can be proposed for exactly one further
action. The gateway still decides each request against current state.
If a competing writer takes the number, surface REPLAY without a retry.
Query again on the next independent request after a definitive failure
or denial. Stop on exhaustion, replayed receipts or unresolved outcomes.

**A receipt describes one gateway action.** It does not attest which program
requested it, which slice reached the kernel or whether the model saw it.
A single `cat` can generate multiple actions, including metadata reads. Local
mount denials and synthetic listings generate no gateway receipt.
Distinguish them in operator diagnostics. Record correlation IDs,
failure class and timing without logging contents, credentials or raw
arguments. Keep session diagnostics separate from signed evidence.

On clean gateway shutdown, checkpoint and export under 0001. Closing one
session must not stop a shared gateway. Test replay from genesis with separately
pinned trust history, activation intervals and final checkpoint. Report
pending, unknown and unanchored records independently. Never infer complete
OS mediation from a valid log.

Preserve [0003](0003_cli_sdk_boundaries.md). The CLI handles flags and terminal
presentation. A Linux-only library owns the mount, handle lifecycle and typed
translation. It composes the SDK signer and runtime transport without adding
FUSE to signing-only consumers. Only the gateway dispatches filesystem effects.
No Rust callback enters the Rattle core. Range-specific evidence, new resource
types or persistent IPC require an independently versioned contract, fixtures,
verifier changes and [0002](0002_rattle_migration.md) parity gates.

## 8. Build order and release evidence

Run each stage against the same fixtures. Keep the previous stage's failures
as regression tests. Store the commands, exit codes, errno, client versions,
kernel, mount options, policy, timings and verifier report with the test run.

- [ ] **First hour.** Walk through provisioning, login, launch, inspection,
  revocation and teardown from a clean account. Record each privileged step,
  unexplained prompt, misleading error and manual edit. No global client
  configuration changes. Test cancellation before the mount becomes ready.
- [ ] **Kernel feasibility.** Before integrating an agent, demonstrate the
  required I/O modes, handle revocation, mapping restrictions and namespace
  isolation on the target kernel. If a requirement needs additional OS
  controls, document and test them before the shell milestone. The
  [Linux launcher](../../integrations/sessions/src/linux/mod.rs) and
  [mount-scoped `mmap` guard](../../integrations/sessions/src/mmap_guard.rs)
  supervise non-anonymous `mmap(2)` via `seccomp_unotify`, permitting
  single-threaded dynamic library loads outside `/workspace` while denying
  `/workspace` (`blocked_dev` / `FUSE_SUPER_MAGIC`) mappings with `EPERM`.
  Disposable-VM qualification with installed dynamic coding clients remains open
  before closing this gate.
- [ ] **Ordinary shell.** Pass §1 with a real mount, both backing paths
  inaccessible, and no MCP process. Repeat with a small program using the
  filesystem API directly. Verify operation independence from command names.
  The VM exercises these file operations and a concurrent sibling mount
  that stays readable after the first grant is revoked. The operator-facing
  launch and inspection workflow still needs to pass.
- [ ] **Both clients.** Pass the same checks with installed Codex and Claude
  Code, including native readers and a child process. Verify startup discovery,
  terminal interaction, separate scratch storage and fresh reads after
  revocation. Record hosted-model trials separately from deterministic runs.
- [ ] **Filesystem edge cases.** Cover empty and binary files, nonzero offsets,
  exact maximum and one byte over, invalid names, missing files, exact grants,
  prefix siblings, hidden entries, huge directories, pagination, stale handles,
  unsupported mappings and mutation attempts. Check that the snapshot is unchanged.
- [ ] **Concurrency and failure.** Synchronize revocation before and after the
  dispatch claim. Exercise warm reads, inherited descriptors, simultaneous
  siblings, expiry, clock rollback, policy rotation, cancellation, unavailable
  audit storage, daemon death and recovery. Require no stale delivery or orphaned
  mounts and independently replay the committed prefix.
- [ ] **Cost and usability.** Compare the same snapshot on a native filesystem,
  via direct gateway calls and through the mount. Measure launch to first useful
  read, cold and warm reads, directory walks and a representative search.
  Report p50/p95/p99, peak memory, bytes fetched per byte returned, signatures,
  log growth and revocation latency. Set budgets on named hardware before
  qualifying the preview. Do not trade away revocation checks to hit a target.

### Sequencing

Target the Linux read-only experiment alongside v0.2. The v0.2 proof gates
in [0001 §7](0001_initial_spec.md#7-release-gates) remain independent and
mandatory. Neither track certifies the other.

Writable sessions follow a separate design for partial writes, atomic saves,
rename, locking, durable outcomes and crash recovery. Require Git, editor
and build-tool scenarios before claiming development-workspace compatibility.
Evaluate [macOS FSKit](https://developer.apple.com/documentation/fskit)
against the same transcript and failure matrix before promising platform
parity. Enterprise identity providers can supply trusted assignments without
changes to command handling. No new release date or platform guarantee is
implied by the Linux experiment.
