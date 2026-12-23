# Spec 0039 — Unattended jobs

**Status** In progress. Only §2.1, the lost-work message, is built. Every other part of
this specification is unbuilt.

**Evidence** For §2.1, [an end-to-end Linux test](../../crates/capgate-cli/tests/e2e/everyday_commands.rs)
kills Capgate after a write, then checks `review` and `session list`. A normal session
that changed nothing is its control.

This specification makes Capgate safe to use when nobody is watching. A **job** is one
command with fixed access, a time limit and resource limits, signed by its owner. It
runs on a machine that does not hold the owner's keys. It always ends, and it leaves
proposed changes, a signed result and a log.

It adds no scheduler, queue or network service. Anything that can start a program can
start a job.

It builds on [design philosophy](0000_design_philosophy.md),
[reviewable changes](0007_reviewable_workspace_changes.md),
[schema v2](0019_schema_v2_composable_protocol.md),
[linked grants](0021_cross_branch_revocation_dependencies_and_elevation.md),
[enforced Linux sessions](0026_linux_enforced_fuse_sessions_and_hot_reload.md),
[everyday commands](0029_ergonomic_cli_porcelain_and_deployment_homes.md) and
[outbound channels](0031_outbound_channels_for_enforced_sessions.md).

## 1. Work through the night

> I have a list of small bugs. I want a coding agent to work on them tonight, on a
> Linux machine I rent. It may change `src` and talk to its model provider. I'll be
> asleep, so it can't ask me anything. In the morning I want to see what it changed,
> what it was refused and how it ended. If it goes wrong at 3 a.m., it must not still
> be running at 9.

The owner sets up the machine once and checks its fingerprint.

```console
builder$ capgate runner init --workspace-dir ./shop --owner owner.pub --out builder.runner
Runner builder · fingerprint 7d41 c09e 5a22 · no owner keys on this machine

laptop$ capgate job new --runner builder.runner --allow src --connect api.example.com \
    --ttl 8h --memory 8G --processes 512 --out night.job -- ./fix-backlog.sh
night.job · src · api.example.com · 8 hours · runs once on builder
```

They copy `night.job` across, and the machine runs it.

```console
builder$ capgate job run night.job --out night.result
Job 5c1f started · ends by 07:00
```

In the morning they copy `night.result` back.

```console
laptop$ capgate job review night.result
Job 5c1f · finished · exit 0 · 6 h 12 min
14 files changed · 3 kinds of access refused
  read   src-payments/keys.toml      2 times
  ...
Apply these changes? [y/N]
```

The names, wording and numbers are illustrative.

### What this version promises

- **The job never waits for a person.** Anything outside its grant is refused and
  listed in the result.
- **It ends.** At its deadline, on revocation or at a limit, every process in it is
  killed within ten seconds.
- **It starts at most once.** Running the same job file again never repeats the work.
- **A crash does not hide work.** The result says the job was interrupted and includes
  changes saved up to five seconds before.
- **It gets the protection it asked for, or does not start.** The rules are the same on
  every supported machine.
- **Stealing the job file gives nobody access.** It contains no secret.

### What it does not promise

- **Protection from whoever controls the runner.** An administrator there can read the
  allowed files, stop the job, and use the key that signs its log to change the result.
  They cannot sign new grants as the owner or approve changes on the owner's laptop.
- **Good work.** The job may be wrong within its limits. Review it.
- **Stopping what cannot be reached.** Revocation works once it arrives at the runner.
  If the runner is offline, the deadline is the stop.
- **Control over what is sent to an allowed host.** The limits of
  [Spec 0031](0031_outbound_channels_for_enforced_sessions.md) apply unchanged.
- **Jobs longer than 24 hours,** resuming a job where it stopped, or running one across
  several machines.

## 2. Where we start from

We tried a 0.2.0 build on 22 December 2026, in disposable `aarch64` Linux containers.

| We tried | What happened | A job needs |
|---|---|---|
| A 3-second grant and a 7-second command | Reads were refused after 3 seconds. The command ran to its end. | The command to end too |
| `SIGKILL` to Capgate after the command wrote a file | The command died with it. The file was lost, and `capgate review` reported no changes. | Changes to survive, and an honest report |
| `SIGTERM` in the same case | The changed file was there to review. | The same |
| Process and memory limits | None set by Capgate. The command inherited "unlimited". | Limits, always |
| The detailed `run --home --grant`, with the owner's and reviewer's keys removed | It ran. | The same |
| A container with default settings | Capgate named the missing `/dev/fuse` and refused. | The same |

Reading the code at `d3d822c` found three more gaps:

- The everyday `run --allow` loads the owner's key. The detailed form does not, but it
  cannot use `--connect`, `--program` or `--pass-env`.
- Changes stay in memory until the command ends.
- A session accepts 4,096 change events, and every `write` call counts as one. A long
  job would reach that and get "no space left".

### 2.1 Fix this first

`capgate review` must not say that nothing changed after Capgate was killed. It cannot
know that. Until §3.4 exists, say:

```text
Capgate stopped before it could save this session's changes. They are lost.
```

This is a bug in ordinary sessions too. Fix it on its own. To reproduce it on Linux:

1. Run `capgate run --allow src -- sh -c 'echo work > /workspace/src/b.txt; sleep 60'`.
2. Kill the `capgate` process with `SIGKILL` while the command sleeps.
3. Run `capgate review`. It showed `0 changed path(s)` and froze an empty review.

It must show the message above, freeze nothing and exit
with an error. A session that
ended normally with no changes must still say so.

## 3. Normative contracts

Five parts change for different reasons and stay separate:

| Part | Owns |
|---|---|
| **Job request** | What the owner asked for |
| **Start action** | That it was allowed, and happens at most once |
| **Session engine** | Files, connections and revocation, as today |
| **Host supervisor** | Killing processes, resource limits and saving changes |
| **Job result** | What the owner takes home |

The core protocol gains no notion of a command, file or machine. Those words belong to
the request and result, which only the job adapter reads.

### 3.1 The request

1. A job file holds one canonical request and the grants for it. It holds public data
   only. The grants are issued to the runner's key, so another machine cannot use them.
2. The request fixes: the command and its arguments, the starting folder, the resource
   limits, program folders, the *names* of variables to pass, and a hash of the allowed
   files as the owner saw them.
3. `job new` signs with the owner's key, on the owner's machine. It prints the access,
   deadline and runner before signing.
4. **Bind the request to authority.** The owner grants one operation on one exact
   resource in namespace 11:

   ```text
   job/<the first 32 bytes, in hex, of D(owner_suite, CallArgs, request)>
   ```

   Change any byte of the request and the grant no longer covers it.
5. Every other grant in the file depends on this one, as in
   [Spec 0021](0021_cross_branch_revocation_dependencies_and_elevation.md). Revoking it
   ends all the job's access. Refuse a job file with a grant that lacks this
   dependency.
6. Use the existing grant format. The start grant allows one call in total through quota
   slot 0. Slot 1 must be zero.
7. Values of passed variables stay on the runner. Refuse to start if one is missing.

### 3.2 Starting

`capgate job run` stays in the foreground and never reads from standard input. A
service manager, a timer, a CI system or a desktop app can start it. In this order:

1. Parse the job file once. Check that it is for this runner.
2. Check the host (§3.6), the limits, the programs and the variables.
3. Hash the allowed files. Refuse if they differ from the request.
4. Submit the start action with the request as its body. Its outcome is `Succeeded`
   once the command's process exists and is held before its first instruction.
5. Save that outcome, then let the command go.

A failure before step 5 is confirmed as having no effect, so the same file may be used
again. After step 5 it may not. If Capgate stops while the outcome is uncertain, treat
the job as started.

**Running the file again is always safe.** If the job is running, report its state. If
it was interrupted, write the result for it (§3.4). If it ended, write the same result
again.

### 3.3 Ending

A job ends in exactly one of these ways:

| Ending | When |
|---|---|
| `finished` | The command exited. The exit code is recorded, whatever it is. |
| `deadline` | The grant's time ran out. |
| `revoked` | The start grant or one it depends on was revoked. |
| `limit` | It reached the memory, output or changed-data limit. |
| `stopped` | Someone stopped Capgate with a normal signal. |
| `interrupted` | Capgate or the machine died. |
| `failed` | Capgate could no longer protect or record the job. |

1. When access ends, kill every process in the job. Use a kernel
   control group, not a list of processes. A process that forks or changes its session must not
   escape.
2. Access stops at once, as today. The kill completes within ten seconds. Until then
   the job can compute but reach nothing.
3. The gateway's clock decides the deadline, not the job's. A clock that moves backward
   ends the job as `failed`.
4. Tell the command its deadline in `CAPGATE_JOB_DEADLINE`, so that it can finish early.
   This is a hint and grants nothing.
5. Changes made before any ending are kept for review.

### 3.4 Saving changes

1. Write the review layer to the runner's private storage while the job runs. Save at
   least every five seconds, and always before an outside action or new connection is
   claimed.
2. A save is atomic. After a crash, recover the last complete save and never a mixture.
3. Mark recovered changes as `interrupted`, with the time of that save. The owner may
   apply them, but the review says that later changes were lost.
4. Replace the event count with limits on changed files and bytes. For a job, both come
   from the request. Repeated writes to one file must not use up a job's allowance.
5. Never restart the command.

This also helps ordinary sessions, which should use the same store.

### 3.5 Limits

1. Memory, process count, changed data and saved output are always limited. The request
   states them, and `job new` fills in defaults and prints them. CPU share is optional.
2. The kernel enforces memory and process limits for the whole job, including every
   descendant. Refuse to start if Capgate cannot set them.
3. Reaching the process limit makes `fork` fail. Reaching any other limit ends the job.
4. Capgate's own processes stay outside the job's limits. A job that exhausts its memory
   must not take the supervisor with it.
5. Save standard output and error to a bounded, owner-only file. Treat it as sensitive.
   It is not evidence.

### 3.6 The same rules on every machine

A host may run jobs only if it passes one shared check: the enforced session
prerequisites, a control group that Capgate can limit and kill, and durable private storage.
`capgate session check` reports each part.

| Host | Expected |
|---|---|
| Linux server or cloud virtual machine | Supported |
| Container given `/dev/fuse`, user namespaces and its own control group | Supported if the check passes |
| Container with default settings | Refused. We tried this. |
| Managed container service that forbids these | Refused |
| Mac | Later, through the same engine, when [Spec 0033](0033_protected_sessions_on_a_mac.md) is built |

Never fall back to cooperative mode, a weaker limit or a directory copy. One test suite
defines the contract, and every supported host must pass all of it.

### 3.7 The result

1. The result holds the ending, exit code, times, changes, limits reached, refused
   access, the log and the job's output. The changes include the hash of each file they
   replace.
2. The gateway signs one statement about it with a new domain:

   | Domain | Use |
   |---:|---|
   | 24 `Statement` | What a gateway says about one earlier authorized action |

   ```text
   Statement = version:u16 | deployment:Deployment | namespace_id:u16
             | auth_receipt_id:id | body_digest:b64
             | log_index:u64 | log_record_hash:b64
   ```

   Domains 21 to 23 are proposed in [Spec 0038](0038_fast_and_strict_read_logs.md).

   The core checks the signature and that the receipt and log position exist. Only the
   job adapter knows what the body means.
3. The log format does not change. An existing verifier can still check the log alone.
4. The statement is the runner's word about how the job ended. The log is what a
   reviewer can replay. `job review` keeps those two apart.
5. `job review` checks both, shows the difference and asks before applying. It uses the
   existing review path on the owner's machine. It refuses a file that has changed there
   since, and never merges on its own.
6. Group refused access by operation and resource, with a count. Escape the names,
   because the job chose them, and say how many were left out past a fixed limit. Some
   refused paths never reach the gateway today, so the count is the runner's report. Mark
   which refusals the signed log confirms.

### 3.8 Stopping a job early

`capgate job stop night.job --out night.stop` signs a revocation on the owner's machine.
`capgate job stop --with night.stop` delivers it on the runner. Any way of copying a file
will do. The stop is signed, so the carrier needs no trust.

A person on the runner can also stop Capgate itself. That ends the job as `stopped`.

## 4. Work backwards from how it fails

| What goes wrong | Required behavior |
|---|---|
| The job starts a background process and exits. | Nothing survives the job. |
| It forks without end or fills memory. | The kernel stops it. Capgate stays alive and writes the result. |
| It ignores every signal. | It is killed at the deadline anyway. |
| It asks a question on the terminal. | It reads end of file. It does not hang until morning. |
| The machine restarts and the service manager runs the file again. | The command does not run again. The result says `interrupted`. |
| Capgate is killed just after a payment was sent. | The payment is recorded as unknown, as today. The job is not repeated. |
| Someone edits the command in the job file. | The start is refused before anything runs. |
| The job file is copied to a second machine. | That machine cannot use the grants. |
| The runner's files differ from the owner's. | The job is refused and the first differing path is named. |
| The disk fills up. | Writes in the job fail. If the log or changes cannot be saved, the job ends as `failed`. |
| The owner is offline when the job must stop. | The deadline ends it. |
| The owner changed the same file overnight. | `job review` shows the conflict and writes nothing. |

## 5. Try a second, unrelated use

A stock check runs every hour in a warehouse. It reads a price list through one
connector, places at most three orders through another and changes no files. A timer
starts it, with a new job file for each run.

It must use the same request, start action, limits, endings and result. Its result has
no changes and lists three receipts. If this needs a new ending, a new field in the
statement or the word "file" in the core, the design is wrong.

**Other programs use the same door.** A desktop app or fleet service starts
`capgate job run` and reads the result. Choosing machines, queues, schedules and shared
fleets stay outside this specification. The Enterprise runner may start jobs on many
machines, but must not define a second kind of job.

## 6. Build it in this order

1. The misleading review message (§2.1).
2. Saving changes while a session runs (§3.4).
3. Killing and limiting a whole session (§3.3, §3.5), with one host check (§3.6).
4. `runner init`, the job file and the start action (§3.1, §3.2). Bring outbound
   connections and program folders to this path.
5. The result, `job review` and `job stop` (§3.7, §3.8).
6. The opening scene, for real: a coding agent on a rented Linux machine, for one night.

Run a short version of step 6 by hand after step 3, using today's detailed commands. If
the agent cannot do useful work under these limits, learn that before building the rest.

Speed work in [Spec 0038](0038_fast_and_strict_read_logs.md) can follow. An unattended
job can wait for a slow read. It cannot be left running.

## 7. Acceptance and negative controls

- [x] **Lost work is never reported as no work (§2.1).** Turn the steps in §2.1 into a
  test that fails without the fix. Cover `run`, `review` and `session list`, with a normal session
  that changed nothing as the control.
- [ ] **One real night.** An unmodified coding agent works on real bugs for at least six
  hours on a rented Linux machine. The owner is asleep. They review and apply useful
  changes in the morning without reading a log file.
- [ ] **It always ends.** Jobs that fork, ignore signals, start daemons, stop themselves
  and hold files open all end within ten seconds of the deadline and of a revocation.
  Run each 100 times. Remove the control group kill in a test build and require a failure.
- [ ] **Limits hold.** Exhaust memory, processes, changed data and output. Capgate
  survives each and writes the result. Remove each limit in turn and require a failure.
- [ ] **A crash is honest.** Kill Capgate at every step of §3.2 to §3.4, at least 1,000
  times. Changes older than five seconds are present, never mixed. The command never
  runs twice. Remove the periodic save and require a failure.
- [ ] **Power loss is honest.** Repeat with unsaved disk writes discarded, at least 200
  times, as in [Spec 0032](0032_everyday_work_stress_test.md).
- [ ] **The runner cannot act as the owner.** Give a test attacker full control of the
  runner. They cannot create a grant, produce a valid start record for a changed
  request or apply changes on the owner's machine.
- [ ] **Changed requests fail.** Change every field of the request, remove a dependency,
  swap grants between jobs and copy the file to another runner. Nothing runs.
- [ ] **Nothing waits.** Run every refusal and error with no terminal. None blocks.
- [ ] **Results cannot be faked in transit.** Change the ending, a file, a count, the log
  and the statement. `job review` names what is wrong and writes nothing.
- [ ] **Every host passes the same suite.** Run it on a Linux server, a cloud virtual
  machine and a suitably configured container, on both supported processor types. A
  default container is refused, with each missing part named.
- [ ] **The second use fits.** Build the stock check in §5 without changing core types.
- [ ] **Old logs and sessions still work.** Existing vectors and bundles verify byte for
  byte.
- [ ] **A stranger can do it.** Someone new to Capgate completes the opening scene from
  `--help` alone, then explains what a runner administrator could do.

## 8. Decisions still open

1. **Whether a rented machine may hold an agent's sign-in.** A passed value is readable
   by the job and by the runner's administrator. The alternative is a connector that
   keeps the value outside the job. Decide from the short trial in §6.
2. **One folder and one host.** `--allow` and `--connect` each take one value today. Find
   out whether a real night needs more before widening either.
3. **Default limits.** Choose them from the short trial.
4. **Ordinary sessions.** Decide whether `capgate run` should also end the command when
   its time runs out. A person may prefer to keep the shell open.
5. **Edition.** This specification assumes that single jobs belong in the open edition
   and that managing many machines belongs in Enterprise.
