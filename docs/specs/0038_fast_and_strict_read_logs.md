# Spec 0038 — Fast and strict read logs

**Status** In progress. Remaining gates: native-Linux FUSE 1,000-file open+read+close median ≤ 1.0 ms (measured 1.18 ms on Docker Desktop container disk, 1,497.1 ms total; runtime port 0.036 ms) and FUSE-level 100k repeat, VM-level unsaved-write discard power-loss trials (200× host-simulated trials pass), and the §7/§8.1 two-person human comprehension check.

**Evidence** Implemented across the in-process port ([`in_process.rs`](../../crates/capgate-runtime/src/in_process.rs)), schema 3 policy and `Observations` records ([`codec.rs`](../../crates/capgate-protocol/src/codec.rs), [`observations.rs`](../../crates/capgate-crypto/src/verify/observations.rs)), checkpoint snapshot v2 and tail verification ([`snapshot.rs`](../../crates/capgate-crypto/src/snapshot.rs), [`tail.rs`](../../crates/capgate-crypto/src/verify/tail.rs), [`snapshots.rs`](../../crates/capgate-runtime/src/state/snapshots.rs)), strict and fast observation paths ([`observations/mod.rs`](../../crates/capgate-runtime/src/observations/mod.rs), [`observations/session.rs`](../../crates/capgate-runtime/src/observations/session.rs)), pending journal and unclean-stop recovery ([`pending_journal.rs`](../../crates/capgate-runtime/src/observations/pending_journal.rs), [`pending_recovery.rs`](../../crates/capgate-runtime/src/observations/pending_recovery.rs)), WASM/JS parity ([`index.mjs`](../../packages/verifier-wasm/index.mjs), [`offline_verifiers.rs`](../../crates/capgate-cli/tests/differential/offline_verifiers.rs)), CLI controls (`--read-log`, `capgate read-log`, `--require-strict-read-log`, first-line banner, and `audit explain`), and tests ([`capgate-crypto/tests/integration/observations.rs`](../../crates/capgate-crypto/tests/integration/observations.rs), [`capgate-runtime/tests/integration/observations.rs`](../../crates/capgate-runtime/tests/integration/observations.rs), [`capgate-runtime/tests/integration/pending_journal.rs`](../../crates/capgate-runtime/tests/integration/pending_journal.rs), [`capgate-runtime/tests/integration/in_process.rs`](../../crates/capgate-runtime/tests/integration/in_process.rs), [`session_tests.rs`](../../crates/capgate-runtime/src/observations/session_tests.rs), [`capgate-cli/tests/integration/read_log.rs`](../../crates/capgate-cli/tests/integration/read_log.rs), [`capgate-cli/tests/e2e/read_logs.rs`](../../crates/capgate-cli/tests/e2e/read_logs.rs)). Release-mode Hybrid PQ measurements on `aarch64` Linux container overlayfs disk (`rust:slim-bookworm` unprivileged FUSE): runtime `InProcessPort` 1,000 × 8 KB search ran in 95.8 ms (0.036 ms median; raw baseline 5.2 ms), 75.7 ms after 100,000 opens (0.039 ms median, −21.0% delta, 468 B/file raw records), and strict 50 × 8 KB median 8.67 ms; real Linux enforced FUSE `open+read+close` over 8 KB files recorded baseline 5.7–6.1 ms (0.0055 ms median), fast 1,000-file search 1,497.1 ms total (1.18 ms median, 1,280.9 B/file exported JSONL), and strict 50-file search 11.58 ms median. Release stress suite (`release_benchmark_fast_strict_scaling_and_stress_suite`) passed 1,000× fast + 1,000× strict parallel revocation races (+ negative control), 1,000× 6-point §3.4 crash-kill trials (+ negative control), and 200× fast (including 600-open multi-batch runs) + 200× strict host-simulated power-loss trials.

This specification makes opening a file in a protected session cost about a
millisecond, and lets an owner choose how its log is kept. **Fast** is the default:
Capgate logs each open at once and signs them in batches. **Strict** is opt-in:
Capgate signs and saves each open before the program gets any bytes. Access rules,
revocation and everything that changes something are the same in both.

It builds on [design philosophy](0000_design_philosophy.md),
[v1 protocol and evidence](0001_initial_spec.md),
[leaf streams and event cursors](0017_leaf_streams_and_verifiable_event_cursors.md),
[schema v2](0019_schema_v2_composable_protocol.md),
[redaction and epoch rotation](0027_redacted_evidence_epoch_upgrade_and_checkpoint_snapshots.md),
[everyday commands](0029_ergonomic_cli_porcelain_and_deployment_homes.md),
[outbound channels](0031_outbound_channels_for_enforced_sessions.md) and
[fast protected file access](0035_fast_protected_file_access_and_concurrency.md).

## 1. Two people, one tool

> **A developer.** I asked an agent to fix a bug. It searches the project over and
> over. I want that to feel the way it does without Capgate. I'd like a log, but if
> my laptop loses power I don't care about the last second of it.

> **A defence contractor.** An agent may read this folder, and every file it opened
> must be on record before it sees the contents. I'll accept a slower search. A
> reviewer must be able to tell that nobody relaxed this rule.

```console
$ capgate init
Linked project shop (created) · mode=enforced · read log=fast

$ capgate init --read-log strict
Linked project shop (created) · mode=enforced · read log=strict
```

The output is illustrative.

### What this version promises

- **Every open is checked in both modes.** The same policy, grant, expiry and
  revocation checks run before a program receives any bytes.
- **Revocation is as fast as today.** Once `capgate revoke` returns, the next open
  fails, and so does the next read on a file that was already open.
- **Strict: no unlogged reads.** The signed entry is saved before the open succeeds.
- **Fast: a small, stated gap.** If Capgate crashes, its log of opens survives but the
  last ones may lack the session's signature. If the computer loses power, the last
  ones may be missing. The limit is 512 opens or one second, and normally about 100 ms.
- **Changes keep their own signed entries.** Batching never applies to writes, calls
  to outside services, new connections or revocations.
- **The log shows which mode applied.** Verification reports the mode, and reports any
  session that ended without closing its read log.

### What it does not promise

- **Data cannot leave before a batch is signed.** Once a session has an open outbound
  connection, a program can read a file and send it within the fast window. Choose
  strict if that matters.
- **A log entry for every read of an open file.** As in
  [Spec 0035 §3.2](0035_fast_protected_file_access_and_concurrency.md#32-open-time-file-authorization--instant-revocation-cutoff-2-items-2--3),
  an unmetered open is logged once, in both modes.
- **Proof that the check came first.** The log shows what the gateway says it decided,
  and lets a reviewer repeat the decision. That the gateway checked before releasing
  bytes remains a claim about the host, as it is today.
- **Protection from someone who holds the owner's keys.** They can sign a new policy.
  They cannot make the log hide that they did.

## 2. Where the time goes

Measured on 22 December 2026 at `5a4fbd3`, on 8 KB files in an `aarch64` Linux
container on a laptop that was also doing other work. Values are medians for one
open, read and close.

| Case | Time per file |
|---|---|
| No Capgate | 0.007 ms |
| Today, memory-backed disk | 16 ms |
| Today, container disk | 27–31 ms |
| Prototype of the fast path | 0.3–0.7 ms |

The prototype was thrown away. It kept the revocation check, hashed the content and
appended a log line. It skipped the policy decision, real signatures and saving to
disk, so it shows what is possible, not what this design achieves.

One open today makes 7 signatures and 12 signature checks, about 8 ms in total:

| Step | Memory-backed | Container disk | Why it exists |
|---|---:|---:|---|
| Authenticated connection, both ends | ~5 ms | ~5 ms | Written for separate processes. In `capgate run`, both ends are the same process. |
| Three signed records: allowed, claimed, finished | ~7 ms | ~15 ms | Written for actions whose result can be uncertain. |
| Updating the exported log | ~0.7 ms | ~3 ms | Flushed to disk after every action. |
| Reading the file | 0.3 ms | 0.3 ms | The work the user asked for. |

The rest is signing the request and moving work between threads. Timers overlap
slightly, so rows do not add up exactly.

Each searched file also adds about 59 KB to the exported log.

## 3. Normative contracts

Four parts change for different reasons and stay separate:

| Part | Owns |
|---|---|
| **In-process port** | How a session in the gateway's own process submits work |
| **Observation record** | How opens are written, signed and replayed |
| **Release rule** | Whether bytes wait for the record to be saved |
| **Pending journal** | What survives between batches |

Core contracts say *observation*, never *file* or *search*. An **observation** is an
authorized operation that changes nothing, spends no quota and sends nothing off the
gateway's machine.

### 3.1 The in-process port

1. An embedded session submits work to its gateway by a direct call. It takes the same
   lock and passes through the same admission, trust, clock, grant and policy checks
   as a request from the socket.
2. Only the code that starts an embedded session can create this port, from the
   session's own leaf key and verified grant. Nothing that parses bytes from a socket
   can create one.
3. The socket and its authentication do not change. `capgate revoke`, other callers
   and `--socket` sessions still use it.
4. On a Mac, the engine that answers the virtual machine runs beside the gateway
   ([Spec 0033](0033_protected_sessions_on_a_mac.md)). It uses this port too, and the
   link to the virtual machine does not change.
5. This removes a proof that one part of a process gave to another part of the same
   process. It removes no check on any other caller.

### 3.2 The policy decides

Add `Policy.schema = 3`. It appends two fields to the schema 2 policy:

```text
observation_release:u8           1 = after save (strict) | 2 = before save (fast)
observable: count:u8 (0..8) | (namespace_id:u16 | op_mask:u64) * count
```

1. `observable` lists the operations that may be logged as observations. Entries are
   sorted and unique, and masks are nonzero. Reject any other encoding.
2. The policy digest is already part of every signed record. A reviewer can see which
   rule covered each entry.
3. A program inside a session, a caller, a grant or a project file cannot choose the
   mode. No environment variable or `run` option can either.
4. **An existing project never becomes fast by itself.** Under schemas 1 and 2, records
   stay exactly as they are. Moving to schema 3 is an epoch rotation, signed off like
   any other policy change.
5. Changing the mode is also an epoch rotation. It closes the current batch first.
   Sessions already running stop opening files until they are restarted.
6. These cases always use today's individual records, whatever the policy says:
   - a denied request
   - a grant with a quota
   - an operation missing from `observable`
   - a session or caller on a socket
   - a deployment that uses the verified evaluator, which starts one process per
     decision

In this version, reject a policy that lists anything except reading a file and listing
a directory in the filesystem namespace. §5 says what must be shown before another
namespace is allowed.

### 3.3 One record for one or many observations

Add these domains:

| Domain | Use |
|---:|---|
| 21 `Observations` | The gateway's signed log record |
| 22 `ObservationPoP` | The leaf key's signature over the requests in a batch |
| 23 `ObservationPart` | The salted digest of one request or one result |

```text
Request = 1:u8 | salt:b32 | issued_at:time | call:blob(Call)
Result  = 2:u8 | salt:b32 | decided_at:time | outcome:u8 | output_digest:b64
Batch   = version:u16 | deployment:Deployment | policy_digest:b64 | chain_digest:b64
        | leaf_kid:b32 | batch_id:id | first_seq:u64 | flags:u8
        | count:u16 | request_digest:b64 * count
Body    = Common | chain:blob | batch:blob | leaf_signature:blob
        | result_digest:b64 * count | backend:u8
Record  = 21:u8 | Signed(gateway_suite, 21, Body) | openings:blob
openings = (Request | Result) * count
```

1. The leaf key signs what was asked. The gateway signs what was decided and returned.
   The gateway checks the grant and the leaf signature before it signs.
2. A read has no effect to be uncertain about, so it needs no separate claim. If
   Capgate stops before the bytes are released, nothing was disclosed.
3. Every entry is an ALLOW. `outcome` is Succeeded or Failed. `output_digest` covers
   the bytes returned at open, as it does today, and is zero on failure.
4. Entry *i* uses sequence `first_seq + i`. Its action ID is the first 16 bytes of its
   request digest. The stream counter advances by `count` when the record is saved.
5. Both modes use this record. Strict uses a batch of one.
6. `flags` are `1 = opened`, `2 = closed` and `4 = recovered`. Reject other bits. Only
   an opened, closed or recovered batch may have no entries. A recovered batch has an
   empty `leaf_signature`. Every other batch must have a valid one.
7. `openings` holds the readable entries. Each must match its digest in the body. The
   record's hash covers everything before `openings`.
8. Keep each record, with its openings, within the existing 262,144-byte limit.

**Verification.** Rebuild the exact evaluator request for every entry from the signed
originals and earlier history, at `decided_at`. Require ALLOW each time. Check the
sequence, revocations, digests and both signatures. One bad entry fails the bundle.
The evaluator's request format does not change.

A recovered record can follow a revocation that was saved without it (§3.4). Accept its
entries only if `decided_at` is no later than the revocation, and report them as
recovered after a revocation. In any other record, an entry after the revocation fails.

**Redaction.** [Spec 0027](0027_redacted_evidence_epoch_upgrade_and_checkpoint_snapshots.md)
can remove one entry's opening without breaking either signature or the hash chain. The
salt stops a reader from guessing a withheld path. The omission manifest names the
withheld positions. Ordinary verification refuses a record with a missing opening.

### 3.4 When bytes are released

**Strict.** The leaf signs the request. The gateway checks it, reads the file and saves
the record, then releases the bytes. If any step fails, the open fails and the program
gets nothing.

**Fast.** The leaf signs later. This is safe to offer only because the process already
holds both the leaf key and the gateway.

1. Save a signed `opened` batch before the first fast open.
2. For each open, take the gateway lock and make the full decision against current
   revocations, expiry, policy and clock. Read the file and append the entry to the
   pending journal. Release the bytes only after that append succeeds.
3. Sign and save a batch when it is 100 ms old, reaches 256 entries or nears the record
   size limit. Do this on another thread, so opens can continue.
4. Stop opening files while 512 entries are unsaved, or while the oldest unsaved entry
   is more than one second old. Continue when the batch is saved.
5. If signing or saving fails, stop the session's opens and reads with `EACCES`, as an
   export failure does today.
6. When the session ends, save the last batch with the `closed` flag.

**Anything else goes after the reads before it.** Before saving any other record, save
pending observations. This covers denials, opening a file for writing, calls to outside
services, new outbound connections and freezing changes for review. The log keeps its
true order, and the record of what a program read is safe before its next such step.

**Revocation does not wait.** First stop new opens in memory. Then save the pending
batch and the revocation in one transaction, before replying. If the batch cannot be
signed, save the revocation alone, halt the session and leave its entries for recovery.

### 3.5 The pending journal

1. Keep it in the deployment home, readable only by the owner and out of the session's
   reach. It holds paths, so treat it as sensitive.
2. Each line commits to the line before it. The first commits to the last saved record.
3. An append reaches the operating system before bytes are released. It is not flushed
   to disk. This is the whole difference between a crash and a power cut.
4. Delete each batch's journal after its record is saved.

After an unclean stop, the leaf key is gone, because `capgate run` keeps it only in
memory. Before serving again:

1. Keep the longest unbroken run of journal lines. Drop a torn last line.
2. Save them as one or more `recovered` batches, signed by the gateway only. Mark the
   last one closed. Do this even if no lines survived.
3. Skip entries that an earlier record already holds.
4. If the journal does not follow from the last saved record, keep it for inspection,
   record no entries from it and say so.

A program running as the owner could have edited the journal before recovery. Reports
therefore never describe a recovered entry as confirmed by the session.

### 3.6 What people see

- `capgate init --read-log fast|strict` chooses the mode. The default is fast.
  `capgate run` prints the mode in its first line.
- For an existing project, `capgate run` keeps the current behavior and names the
  command that would change it. Print this at most once per project.
- `capgate verify-receipt` reports, for the whole bundle, how many entries were strict,
  fast and recovered, and how many sessions did not close their read log.
- `--require-strict-read-log` makes verification fail if any observation was not
  strict, or if any policy in the bundle permitted fast.
- `capgate audit explain` lists each open on its own line, whatever its batch. For a
  session that did not close, it adds: `Up to 512 opens or 1 second may be missing here.`
- `--events-jsonl` emits one `observations` frame per record, with the entries inside.

**A company needs separate keys to enforce strict.** After `capgate init` on a laptop,
the developer holds the policy key and can choose either mode. To make strict binding,
the company keeps that key elsewhere, and its reviewers verify against the policy they
issued.

### 3.7 Rules this changes

This is a deliberate exception to earlier rules. Update them in the same change that
implements it.

| Rule today | Under fast | Under strict |
|---|---|---|
| The caller signs each action before the decision ([Spec 0001 §4.D](0001_initial_spec.md)) | The leaf signs up to one second after release, only inside the process that holds its key | No change |
| The decision, its evidence and a pending attempt are saved together before the action runs | Saved after release, within the limits in §3.4 | Saved together after the read and before release |
| An allowed action has separate dispatch and outcome records | One record | One record |

`AGENTS.md` engineering invariants 2 and 4 state the first two rules. Add this narrow
exception there, and keep them unchanged for everything that is not an observation.

## 4. Work backwards from how it fails

| What goes wrong | Required behavior |
|---|---|
| The owner revokes during a search. | No open succeeds after `capgate revoke` returns. Every earlier open appears before the revocation in the log, or after it in a record marked recovered. |
| Capgate is killed in the middle of a batch. | Every released open is in a signed or recovered record. The report says the session did not close. |
| The power fails in the middle of a batch. | Strict loses no released open. Fast may lose opens within its limit, and the report says so. |
| The disk fills up. | The open fails before any bytes are released. |
| Signing hangs. | Opens stop within one second. Revocation still completes. |
| A program reads a secret and then calls an outside service. | The read is saved before the call is claimed. |
| A program reads a secret and sends it over a connection that is already open. | Fast may not have saved the read yet. Strict has. |
| Someone deletes the last batch and its `closed` flag. | The report says the session did not close. As today, only an independent checkpoint can show that whole records are missing. |
| A project folder contains a file asking for fast mode. | It is ignored. |
| An older verifier meets a schema 3 bundle. | It refuses the bundle and names the unsupported version. |

## 5. Try a second, unrelated use

Take a read-only catalogue on the gateway's own disk. An agent looks up thousands of
parts while planning an order. A lookup changes nothing, costs nothing and stays on the
machine, so it is an observation. Placing the order is not.

Adding it must take one `observable` entry and an adapter that declares the same
operations. It must not change the record, journal, release rule or verifier.

A status request to a remote service is **not** an observation, even if it changes
nothing. The request itself leaves the machine, may be billed and can carry data out. It
keeps its individual records.

## 6. Build it in this order

Measure after each step. Stop and report if a step does not pay for itself.

1. The in-process port (§3.1). It changes no record and helps every existing project.
2. Policy schema 3 and the observation record in the Rust reference core, with vectors
   and verification. Nothing writes them yet.
3. Strict mode. It has no gap, so it is the safer one to use first.
4. The pending journal and its recovery, tested on their own with crash injection.
5. Fast mode, then the command-line options and reports.
6. Make fast the default for new projects only after every check in §7 passes.

## 7. Acceptance and negative controls

- [ ] **Fast feels fast.** On the container disk from §2, the median open is at most
  1 ms and a search of 1,000 8 KB files takes at most 1.5 s. Report the same search
  without Capgate beside it. Repeat it after 100,000 opens and require no more than a
  20% increase.
- [x] **Strict improves too.** The median open is at most 14 ms on the same disk.
- [x] **The log stays small.** A 1,000-file fast search adds at most 2 KB per file.
- [x] **Both modes decide alike.** Run the same requests through individual, strict and
  fast paths. Require the same decisions, reasons and evaluator requests, apart from
  fields that name the batch.
- [x] **Revocation has no gap.** Revoke during a parallel search, 1,000 times per mode.
  Require no successful open or read after the reply. Skip the in-memory stop in a test
  build and require a failure.
- [x] **Killing Capgate loses no opens.** Kill it at every step of §3.4, at least 1,000
  times. Compare what the program received with the log. Release bytes before the
  journal append in a test build and require a failure.
- [ ] **Power loss stays within the stated limit.** Discard unsaved disk writes in a
  virtual machine at least 200 times per mode, as in
  [Spec 0032](0032_everyday_work_stress_test.md). Strict must lose nothing. Fast must
  lose no more than the limit, and must report every interrupted session.
- [x] **Reads are saved before other actions.** For each action in §3.4, interrupt just
  after it starts and require the earlier reads in the log. Remove the ordering step in
  a test build and require a failure.
- [x] **A bad batch is caught.** Change, remove, repeat and reorder entries. Change a
  salt, sequence, flag, digest, opening and each signature. Put a denied path or a write inside a
  batch. Move a batch past a revocation. Require verification to name the entry.
- [x] **Nobody can relax the mode quietly.** Try from inside a session, through a grant,
  an environment variable and a project file. Rotate strict to fast with the owner's key
  and require `--require-strict-read-log` to fail.
- [x] **The port cannot be reached from outside.** Socket callers still need channel
  authentication and a signature for each action. Neither fast mode nor an unsigned
  batch is available to them.
- [x] **Redaction holds.** Withhold one entry from a batch. Verify the rest, and require
  the withheld path to be absent from every output byte.
- [x] **Existing projects do not change.** Schema 1 and 2 vectors and bundles verify
  byte for byte, and a running schema 2 project writes the same record types as before.
- [x] **The second use fits.** Build the catalogue in §5 as a test adapter without
  changing core types.
- [ ] **People understand the choice.** Show both modes to a developer and to someone
  who reviews logs for a living. Ask each what could be missing after a power cut.

## 8. Decisions still open

1. **Name.** `fast` is honest about the benefit and quiet about the cost. Test it
   against `batched` with the people in the last check.
2. **Limits.** 100 ms, 256 entries, 512 entries and one second are starting points. Set
   them from measurements, and keep them out of the options.
3. **Changing an existing project.** Choose one everyday command for the epoch rotation.
4. **The verified evaluator.** Decide whether a later version may check a batch with it
   before signing. Until then, those deployments keep individual records.
