# Linux session experiments

Read the login stub with an ordinary shell. Keep its descriptor open, revoke
the grant and try reading again. In a separate experiment, edit a private
copy, inspect every change and publish one new managed revision.

These are two disposable VM fixtures with a standalone Cargo workspace.
No client installation, provider credentials or change to an existing checkout
is involved. `Policy.schema = 1` remains unchanged; the read fixture opts into
`Policy.schema = 2` (`--schema 2`) so mounted file attributes and chunked reads
authorize exact byte slices without transferring 16 MiB per FUSE read. Neither
fixture installs a supervisor or enables `capgate run`.

## Reproduce

Use a **disposable Linux VM** with no host shares or network. The fixtures
run as root inside that VM and use dedicated identities, mounts and
namespaces. Never install `capgate-session` as setuid. Reserve UID/GID
24001 and 24003 for the two clients and 24002 for the review operator.
The read fixture also needs a separate `daemon` account, `nobody` at 65534:65534, `su`,
`/dev/fuse`, tmpfs, procfs and permission to create PID, mount and network
namespaces. Use a static BusyBox with the shell, grep, find and sed applets.
Use a static musl build of the session binary because the client jail has
no system libraries.

From the repo root on a Linux build machine with the matching Rust musl
target and C toolchain already available, build both binaries. Substitute
`x86_64` on an x86-64 builder. Only the ARM64 VM has been exercised here.

```sh
platform=aarch64-unknown-linux-musl
cargo build --locked --release --target "$platform" -p capgate-cli
cargo build --locked --release --target "$platform" --manifest-path integrations/sessions/Cargo.toml
cargo test --locked --manifest-path integrations/sessions/Cargo.toml
```

Copy the binaries, two shell scripts and static BusyBox into the disposable
guest. In this example they are all at the guest root. Run the following
inside that guest.

```sh
export CAPGATE_BIN=/capgate SESSION_BIN=/capgate-session BUSYBOX_STATIC=/busybox.static
SESSION_BENCHMARK=1 SESSION_EVIDENCE=/evidence sh /test_linux_view.sh -- /bin/sh -c 'cat src/auth/login.rs'
sh /test_linux_review.sh
```

The [read fixture](../../scripts/sessions/test_linux_view.sh) accepts
`-- /bin/sh` for a shell on a guest with an attached terminal. Omit the
command to run only the deterministic checks. Use a fresh absolute
`SESSION_EVIDENCE` path. On success the fixture copies public verification
inputs and local traces there and removes its disposable files, including
the private keys. Traces include receipt IDs, timing and byte counts.
Treat evidence as sensitive. Use the retained inputs to rerun verification.

```sh
/capgate verify-receipt --audience test --workspace 1234567890abcdef1234567890abcdef \
  --jsonl /evidence/log --sidecar /evidence/sidecar --trusted-history /evidence/history \
  --effective-intervals /evidence/windows --anchor /evidence/head --require-final-anchor
```

The history and windows come from provisioning. The operator saves the
checkpoint after stopping the gateway and reopening its database. Trusting
these fixtures assumes control of that VM. Copying all files together
does not independently establish the witness's identity.

## Read-only path

The operator creates and freezes a tmpfs snapshot before provisioning the
Enforced gateway. The privileged bootstrap indexes canonical paths and
types on that mount, rejects nested mounts, links, oversized objects and
mutable backing storage, and then drops to the signing UID. The adapter
checks the gateway public key, pinned policy, deployment and leaf. No
backing file descriptor is passed to it. The gateway owns the only
executor and uses its existing root binding. The operator is trusted to
use the same snapshot at indexing and provisioning.

The single-threaded [view](src/view.rs) submits a fresh signed action on
each protected lookup, open, attribute read, directory batch and file
read. Only a new authenticated successful terminal output is eligible
for delivery. The direct I/O [mount](src/mount.rs) uses zero TTLs and
disables asynchronous reads, writeback, readahead and readdirplus.
Synthetic ancestors expose only the literal next grant component.
The [adapter](src/gateway.rs) queries the next sequence at startup.
A fresh successful receipt supplies a single-use proposal for the next
request. Denials and definitive errors force another sequence query.
A transport ambiguity stops the leaf stream. This experiment retires the
leaf instead of automatically retrying uncertain work.

The client starts unprivileged in a chroot with fresh PID and mount
namespaces and an empty environment except for its search, home and
scratch paths. The launcher's standard descriptors must be terminals,
pipes, the null device or write-only regular files for output. Directory
descriptors on stdin, stdout and stderr and a readable regular file on
stdin are rejected before exec in the Linux trial. No procfs, gateway
socket or backing path is mounted inside the client chroot. A mount-scoped
[`seccomp_unotify` guard](src/mmap_guard.rs) allows `MAP_ANONYMOUS` mappings
in-kernel and supervises file-backed `mmap(2)` from the namespace `PID 1`
outside the chroot: mappings on `/workspace` (`blocked_dev` / `FUSE_SUPER_MAGIC`),
`PROT_EXEC` mappings on client-owned files, and multithreaded file-backed
mappings are refused with `EPERM`, while single-threaded `ld-linux.so` library
loads and read-only non-workspace mappings succeed. Exit of the namespace init
ends its descendants.

Two independent mounts can share a frozen snapshot and gateway. The
[launcher](src/linux/mod.rs) checks the session's home and scratch owners
under the supervisor-controlled jail root. Each FUSE adapter requires its
assigned UID on protected requests. The fixture tries to access the peer
mount as the primary UID, then restores the peer identity and repeats
the read before and after revoking the primary grant.

The supervisor owns both mounts. Each client gets a private copy of the
mount namespace with propagation disabled. Its chroot restricts the visible
tree to one jail. Both trusted adapters still use the VM signer account.
These preview identities are reserved by the fixture. A persistent
multi-user service, authenticated login, cancellation recovery and reliable
interactive signal forwarding remain open.

## Managed editing path

The [editing fixture](../../scripts/sessions/test_linux_review.sh) imports
an independent bounded snapshot. A separate writable mount projects the
granted subtree as its root, with working directory `/workspace`. The
[managed store](src/review/store.rs) gives the operator exclusive access
to the 0700 state directory and 0600 database. The trusted FUSE service
shares that operator identity. Only the scoped editor interface is
available through the mount. The client cannot invoke the operator's
commands, select a destination or authorize publication.

The experimental `private-edit/v1` contract grants reads of that subtree
and independent rights for create, modify, remove and same-directory
rename of files, and create/remove of directories. Rename requires source
removal and destination creation or replacement. Creation of a previously
deleted base file also checks modification rights. Stale inodes fail.
Existing modes survive replacement, new files use 0644, new directories
0755. The view itself is noexec. Other mode changes, links, renaming
directories, cross-directory moves and publishing binary changes are
unsupported. No v1 capability bit is accepted here.

There are at most 1,024 objects in a revision, 1 MiB per file, 8 MiB total.
Each generation starts with a private copy of the scoped entries. Each
mutation runs in a FULL-synchronous SQLite transaction. Limits, expiry,
revocation, clock regression and freeze failures leave the previous private
state visible. Scratch and home are outside the candidate. Operator commands
inside the isolated fixture use the following sequence.

```sh
./session review init
id=$(./session review start src/auth 600)
./session edit "$id" &
./session edit-client -- /bin/sh
./session review diff "$id"
umount jail/workspace
./session test "$id" "$review_id" -- /bin/busybox grep login_fixed login.rs
./session review diff "$id"
./session review sign apply "$id" "$review_id" "$operation_id" >choice.sig
./session review verify apply "$id" "$review_id" "$operation_id" <choice.sig
./session review apply "$id" "$review_id" "$operation_id" <choice.sig
./session review status "$id"
```

The fixture waits for the mount before launch. Copy the digest from the last
line of the complete review before testing and choose a unique operation ID before applying.
Replace `apply` with `discard` in all three commands to decline. Repeat
an uncertain decision with the **same** identifiers and signature. A new generation is required after a stale
base. Use `review revoke` to block edits and publication or `review abandon`
to dispose of an empty, binary or interrupted unfrozen generation.

The fixture supervisor creates a dedicated Ed25519 compatibility key at
initialization and keeps it outside the jail and operator directory. The
store pins the public key. Use a fresh disposable store for this schema.
The supervisor signs only on an explicit command. The [signature](src/review/authorization.rs)
uses the durable pilot domain and role `private-edit/decision/v1` over
`<apply|discard> <session> <review> <request>` followed by one LF. The
verify command needs the trusted `reviewer.pub`, those identifiers and
the detached signature. It reads no workspace database. Verification
establishes the choice for that digest. It cannot establish that a human
read the review, that test reports are authentic or that a commit succeeded.

Freeze serializes against writers. The manifest binds the managed store,
owner, reviewer key ID, session generation, scope, rights, deadline, full base and candidate
snapshot digests, and every changed
path in byte order with operation, kind, mode, size and content digest.
The report escapes every changed byte. Applying recomputes the digest and
checks current authority and base before atomically advancing the managed
head together with the decision. The local history separates edit, freeze,
approval and publication. It carries no gateway signature. Logical cleanup removes private rows at the terminal
decision. Revisions, manifest identities and history persist for the lifetime
of this disposable store. There is no claim of secure erasure, crash-proof
external storage, signed cross-machine approval or publication to Git.

### Operator tests on a frozen review

The [operator test runner](src/linux/frozen_check.rs) checks the review ID
before making a private copy of just the granted subtree. The supervisor
remounts that tmpfs read-only, starts a static BusyBox command as the client
UID with fresh home and scratch mounts, blocks network sockets and discards
test output. The worker never exposes its result pipe to the client. File
bytes and names match the candidate. The test projection uses synthetic
read-only permissions and noexec. It cannot test executable bits or a
dynamically linked toolchain.

[Stored results](src/review/check.rs) bind the session, frozen digest,
operator, run ID and plan digest. In the VM, the plan covers the BusyBox
binary digest and length-prefixed command arguments. The host checks that
the frozen bytes, grant and base still match before recording a terminal
result. If the client exceeds 30 seconds, the host loses the result, or a
concurrent change invalidates the check, a started run has no confirmed
exit. A review accepts up to 64 test attempts. Its content ID stays stable
through testing. Reviewers can see failed jobs and deliberately accept a
candidate despite them. No job can publish. Results are **operator host
assertions**, and agent reports remain unverified.

### Consumers of a published revision

[Store::with_accepted_head](src/review/accepted.rs) accepts an apply request
ID. It holds a SQLite write reservation across the callback, verifies
the stored reviewer signature, checks that the decision published the
current head and rebuilds the review against the previous revision. Each [snapshot digest](src/review/snapshot.rs)
covers all entries, including unchanged paths outside the edit scope. This
lets an independent adapter check a revision without receiving file bytes.
It conveys no additional permission to disclose data. Keep the callback
bounded and avoid writes to the same store. Reconcile external effects
separately if the callback or the enclosing transaction fails.

The experimental store schema and review identities changed with this
binding. Create a new disposable store for this version. No migration of
existing pilot state or promise of compatibility is provided.

## Local evidence

Tested on a disposable Alpine 3.23.8 aarch64 Linux 6.18.60-0-virt guest,
3 virtual CPUs and 3 GiB RAM on Apple M1 Max. Both scripts exited zero.
The static BusyBox shell demonstrated control and login reads, synthetic
ancestors, list, find and recursive grep, EACCES on denied names and
EROFS on mutations. The Rust [file API probe](src/linux/probe.rs)
checked partial binary reads, EOF, a missing name, EPERM for both mapping
modes, and revocation on the already open descriptor and a fresh open.
A new exact grant still read the file without listing its backing parent.
Reading the final byte of a 16 MiB file succeeded. One byte over failed
before mounting. Killing the daemon and stopping the gateway each produced
ENOTCONN with no output. The [view tests](tests/view.rs) cover additional
listing, handle and size limits.

With fresh listings for hits and misses, the measured run verified 2,580
records including 855 successful executions, one execution failure, five
denials, four revocations and three checkpoints. Pending and unknown were
zero. The final anchor covered the entire prefix. JSONL size was 38,309,518
bytes. The verifier had no independently supplied outputs. The prefix
adapter's sampled peak RSS was 2,380 KiB. Mount start to first useful cat
took 156,106 microseconds. The four revocation acknowledgments took 8,984,
8,358, 11,106 and 10,823 microseconds.

The [measurements](src/linux/measure.rs) below are local microseconds,
ten samples each over the same four-entry directory. Each cell shows
p50 / p95 / p99. With ten samples the last two are both the maximum.

| Task | Native tmpfs | Direct signed gateway | Mounted |
| --- | ---: | ---: | ---: |
| Read stub | 1 / 15 / 15 | 12952 / 14333 / 14333 | 115328 / 132677 / 132677 |
| List names | 4 / 11 / 11 | 11594 / 13803 / 13803 | 77193 / 79663 / 79663 |
| Search four files | 11 / 32 / 32 | 66543 / 72475 / 72475 | 597337 / 668682 / 668682 |

Before using the single-use sequence proposal, the corresponding mounted
p50s were 155,385, 98,537 and 788,762 microseconds. Those initial VM timings
were recorded under `Policy.schema = 1`, where every protected read fetched the
whole file (16 MiB for the final-byte probe). Opting into `Policy.schema = 2`
signs `ReadSlice { offset, max_bytes }` in `TypedToolCall` and records
`total_size:u64_le || slice_bytes` for independent offline replay, reducing
multi-chunk 16 MiB reads from quadratic transfers to linear slice transfers
while still requiring a fresh signed `ActionPoP` per FUSE read. Re-running the
disposable-VM latency benchmark on a representative repository with cold-cache
controls and a performance budget remains open.

A separate [large directory test](tests/directory_pages.rs) measures only
the view on the macOS ARM64 host. It reads 10,000 entries in batches of
64, validating the complete listing from an in-memory source on every
page. Over ten release runs, p50 fell from 40,616 to 7,229 microseconds
when the FUSE bridge started borrowing entries from the sorted index
instead of cloning every remaining name. This excludes IPC, FUSE and the
executor. Run from the repository root.

```sh
cargo test --manifest-path integrations/sessions/Cargo.toml --locked --release \
  --test directory_pages -- --include-ignored --nocapture
```

The private fixture ran `sed -i`, tested deletion, creation, empty and hidden
entries, rejected links and mode changes, denied an open writer after freeze,
then verified an exact retry, a stale peer, discard and revocation.
The starting snapshot stayed unchanged. Two scoped operator tests returned
0 and 17 and appeared together on the same frozen review. Exhausting the
384 KiB store mount returned ENOSPC. After extending the mount, the last
saved file remained readable and the incomplete generation was abandoned.
In one signed run, freeze took 1,164 microseconds and the database occupied
77,824 bytes at freeze. Submitting a signed choice and querying the head
took 2,754 microseconds, excluding signature generation. A changed operation,
a changed request ID and an empty signature each failed before publication.
Three separate test builds removed signature verification at admission,
retry or accepted-head use. The detached-choice regression failed in each.
[Transactional tests](tests/review.rs) exercise racing decisions,
independent concurrent writers, omitted display blocks, expiry, tampering,
revocation during tests, stale accepted heads, writer exclusion during
revision use and SQL aborts at seven publication transitions. SQL fault injection
does not establish power-loss behavior. No hosted clients or human review
trials were run.

A separate run with the [broker fixture](../../docs/linux-broker-trial.md)
and the two simultaneous mounts passed together. The exact reader could
still read after the prefix reader lost access on both a held descriptor
and a fresh open. A second signer process won a sequence number on a
separate grant. The stale read received REPLAY without an automatic retry.
The fixture also exercised a missing socket before submission and an
executor failure reading a mode 000 file. The same
mount served a new signed read after each failure. Final replay verified
748 records with 245 successes, one failure, five denials, four revocations
and no pending or unknown outcomes. This run included the recovery checks
and omitted the benchmark loop. Its counts differ from the timing run.
