# Spec 0029 — Everyday commands, project links and expert deployment homes

**Status** In progress.

**Evidence** Core implementation and automated acceptance/negative-control coverage verified on macOS (`arm64`) in [integration/everyday_commands.rs](../../crates/capgate-cli/tests/integration/everyday_commands.rs), [verify.rs](../../crates/capgate-crypto/src/verify.rs), [store.rs](../../crates/capgate-runtime/src/local_session/store.rs), [catalog.rs](../../crates/capgate-cli/src/catalog.rs), [home.rs](../../crates/capgate-cli/src/home.rs), [project_link.rs](../../crates/capgate-cli/src/project_link.rs), [writeback.rs](../../crates/capgate-cli/src/writeback.rs), and [everyday.rs](../../crates/capgate-cli/src/everyday.rs). The enforced Linux tests in that first file, run on `aarch64`, cover the fixes in §2.2 to §2.4. Remaining open gates before marking Complete: the rest of the enforced Linux host trials (the §2.1 time-limit matrix, clean enforced 4-command walkthrough), multi-vendor agent help-only usability trials, and 5-person human usability study (§8).

> **Must fix during implementation:** `capgate run` accepts an expired grant.
> See [§2.1](#21-required-fix-expired-grants-are-accepted). This spec cannot be
> marked complete until the first check in
> [§8](#8-acceptance-and-negative-controls) passes.

This specification gives `capgate` four everyday commands: `init`, `run`,
`review` and `revoke`. A new user can delegate a task, check the result and
withdraw access without learning about chains, scopes or quotas. The detailed
commands remain underneath for scripts, separate custody and unusual cases, and
become shorter (§4).

It builds on [Spec 0000](0000_design_philosophy.md),
[v1 protocol and sequence rules](0001_initial_spec.md),
[CLI/SDK boundaries](0003_cli_sdk_boundaries.md),
[reviewable changes](0007_reviewable_workspace_changes.md),
[incident reconstruction short-ID rules](0010_incident_reconstruction.md#1-did-the-write-happen-after-i-revoked-access),
[authenticated IPC `METHOD_NEXT_SEQ`](0017_leaf_streams_and_verifiable_event_cursors.md),
[cross-branch access elevation](0021_cross_branch_revocation_dependencies_and_elevation.md),
[unsigned unit catalogs](0022_schema_v2_policy_simulation_and_slh_dsa_profile.md),
[the unified local session CLI](0023_unified_session_cli_cow_workspaces_and_edge_merge.md)
and [enforced Linux sessions](0026_linux_enforced_fuse_sessions_and_hot_reload.md).
No grant, evaluator, state or evidence format changes.

There are two experiences, and both use the same authority and records:

| | Everyday user ([§1](#1-hand-over-a-task-in-four-commands)) | Advanced user ([§4](#4-the-expert-layer)) |
|---|---|---|
| Wants | To hand over a task and check the result | Separate keys, exact limits, scripts |
| Types | `init`, `run`, `review`, `revoke` | The detailed commands with `--home` |
| Keys and grants | Created and used for them | Created and held by them |
| Project | Found from the folder they are in | Always named |
| Sees | Plain words and the next command | Exact limits, IDs and receipts |

## 1. Hand over a task in four commands

> I want a tool to fix the login code. It can change `src/auth` and nothing
> else. I want to see what it did before my files change. If I get nervous, I
> want to stop it.

```console
$ cd payments
$ capgate init
Ready: payments
  This computer can enforce limits on what a command reads and writes.
  Keys and records: ~/.capgate/projects/payments-41c0

  Next: capgate run --allow src/auth -- <command>

$ capgate run --allow src/auth -- ./fix-login.sh
[capgate] payments 9f8a7b6c: may read and change src/auth for 1h
[capgate] stop it from another terminal: capgate revoke 9f8a7b6c
Fixing login redirect... done
[capgate] finished: 2 files changed, nothing applied yet
[capgate] next: capgate review

$ capgate review
payments 9f8a7b6c: 2 files changed
  M  src/auth/login.rs
  A  src/auth/login_test.rs

  src/auth/login.rs
  - redirect(url)
  + redirect(safe_url(url)?)

  src/auth/login_test.rs (new)
  + #[test]
  + fn rejects_unsafe_redirect() { ... }

Apply these 2 changes to ./payments? [y/N] y
Applied. 2 files updated in ./payments
```

If something feels wrong during another run, one command in any terminal in that
project ends it:

```console
$ capgate revoke 3c71e0d2
Revoked 3c71e0d2. Its next read or write will fail.
Its changes were not applied, and can no longer be.
```

A mistake tells the user what to type next:

```console
$ capgate rn --allow src/auth -- ./fix-login.sh
error: there is no command "rn"
  Did you mean: capgate run

$ capgate run --allow src/auht -- ./fix-login.sh
error: src/auht does not exist in payments
  Did you mean: capgate run --allow src/auth -- ./fix-login.sh
```

The transcript shows an enforced session on Linux. Names, IDs and counts are
illustrative.

### What this version promises

- **Your files change only when you say yes.** The command works on a copy.
- **"Applied" means your project files were updated**, and were read back.
- **You always see which project a command acts on.**
- **Each error says what happened and what to type next.**

### What it does not promise

- **Cooperative mode is not containment.** macOS and unsupported Linux hosts
  cannot stop a command from reading other files. There, the command also runs
  as you, so it could use the keys in your deployment home. `init` and every
  `run` say this in plain words.
- **One allowed path per run.** A file or a folder, not the whole project
  (§6, decision 2).
- **A review is only as good as the reading.** Applying a change you did not
  understand is still your decision.

## 2. Where we start from

These results come from running version 0.1.1 on macOS in cooperative mode, in
a scratch project. Turn each into a failing test before changing it.

| Today | Why it blocks the opening scene |
|---|---|
| `session apply` printed `Applied`, and the project file still had its old contents. Only Capgate's managed copy moved forward. | The user would believe their files had changed. |
| `capgate run` started with a grant that had already expired, and `session freeze` accepted one too. Revocation was refused correctly. | A time limit shown to the user would not hold. [Spec 0023 §3.1](0023_unified_session_cli_cow_workspaces_and_edge_merge.md#31-single-host-capgate-session-and-capgate-run-lifecycle) already requires this check. |
| `init-workspace` copies the whole project, including `.git`. It refuses any symlink, any file over 4 MiB, more than 4,096 entries or more than 32 MiB in total. | Many real projects cannot start at all. |
| Later runs start from the managed copy, not from the project as it is now. | Edits the user makes after setup are missing. |
| A cooperative session is recorded only after its command ends. | Nobody can list or revoke it while it runs. |
| A command that exits `7` makes Capgate exit `2`. The session line goes to standard output. | Scripts lose the real result, and the output is mixed with Capgate's. |
| A missing flag is reported one at a time. An unknown command gets no suggestion. | Each mistake costs another attempt. |

### 2.1 Required fix: expired grants are accepted

**What happens.** In cooperative mode, `capgate run` started a command with a
grant that had expired more than two minutes earlier. The allowed clock
difference was 30 seconds. `session freeze` accepted an expired grant too.

**Why.** `verify_worker_chain_live` in
[store.rs](../../crates/capgate-runtime/src/local_session/store.rs) relies on
`verify_chain` and `verify_chain_liveness_at`. They check signatures, the root
key's dates and revocation. Neither compares the grant's own `not_before` and
`exp` with the current time. The evaluator makes that comparison for each
gateway call, but these session steps do not go through it.

**What to change.**

1. Check every hop's `not_before` and `exp` against the current time in one
   shared place, with the same boundaries and clock allowance as the evaluator.
   Refuse grants that have not started yet as well as expired ones.
2. Apply it wherever a session starts. `prepare_enforced_session` calls the same
   function, so enforced mode appears to have the same gap at startup. That has
   not been tested.
3. Apply it to freezing, and to the worker's grant in
   `submit_reviewed_session_decision`, unless decision 1 in
   [§6](#6-decisions-still-open) changes that rule first.
4. Return a distinct error that names the expiry time, before running anything.

Do this first, as its own change. It does not depend on the rest of this spec.

### 2.2 Required fix: `run --allow` fails in enforced mode

**Status.** Found and fixed on 22 December 2026, with the enforced Linux tests in
[integration/everyday_commands.rs](../../crates/capgate-cli/tests/integration/everyday_commands.rs).

**What happened.** In an enforced Linux session, `capgate run --allow src` stopped
before the command started if the project had a file outside `src`:

```text
error: provisioned --workspace-dir tree disagrees with managed workspace head snapshot
```

We ran it in two projects. The one that held only `src` worked. The one that also
had a `.env` file failed.

**Why.** `run_allow_inner` in
[everyday.rs](../../crates/capgate-cli/src/everyday.rs) copies only the allowed
folder into the session, but the start-up check in
[mod.rs](../../crates/capgate-cli/src/enforced_session/mod.rs) compared that copy
with the whole project. The tests for this command set up their projects in
cooperative mode, so they missed it.

**What changed.** An everyday run now compares only the granted files. It still
serves the project folder, because the gateway's state is bound to that folder.
Files outside the grant are never scanned and stay denied. Expert commands still
compare the whole folder.

### 2.3 Required fix: a second enforced run fails

**Status.** Found and fixed on 22 December 2026, with tests in the same file.

**What happened.** The first enforced run in a project worked. The next one
stopped before its command started. A session's gateway never recovered an
interrupted request at start or wrote its final checkpoint at exit, so the next
gateway refused to serve that state.

**What changed.** Each session now settles that state before it serves and after
it stops, as `capgate serve` already does. This includes a run after the previous
one was killed.

### 2.4 Required fix: revoking a running enforced session fails

**Status.** Found and fixed on 22 December 2026, with a test in the same file.

**What happened.** `capgate revoke <id>` stopped with "state store is already
locked by another active gateway", and the session kept reading. The command
opened the state file, which the running session holds.

**What changed.** The order now goes to the running session's own gateway, after
checking its pinned key. If no session answers, the command uses the state file as
before.

## 3. The everyday commands

Keep three parts separate, because they change for different reasons:

| Part | Owns |
|---|---|
| **Project link** (§3.1) | Which deployment home a folder uses |
| **Everyday commands** (§3.2 to §3.5) | Turning a short request into existing grants and calls |
| **Writing back** (§3.4) | Copying approved bytes into the project |

The everyday commands are thin. They build the same grants, calls and
revocations as the expert commands, and gain no authority of their own.

### 3.1 `capgate init` and the project link

`capgate init [<DIR>] [--mode cooperative] [--relink]` sets up one project. The
default is the current folder.

1. Create a deployment home (§4.1) at
   `<account home>/.capgate/projects/<name>-<id>`, with `0700` permissions. It
   must not overlap the project.
2. Record a link from the project folder to that home, in an owner-private file
   under `<account home>/.capgate/`. Store the folder's canonical path and its
   filesystem identity.
3. Find the account's home folder from the operating system's user record, not
   from `HOME` or another variable that a project tool could set.
4. On a host that cannot enforce, explain what that means and ask before
   continuing in cooperative mode. Without a terminal, require
   `--mode cooperative`. Never choose it silently.
5. Run again on a linked project, print its status and change nothing.

To find the project, an everyday command compares the current folder and its
parents with the recorded links and uses the closest match.

- **Never read a link, setting or default from inside a project.** An agent or a
  cloned repository could plant one.
- If the path matches but the folder was replaced, stop and suggest
  `capgate init --relink`. That asks for confirmation and keeps the old records.
- If nothing matches, stop and suggest `capgate init`. Never fall back to
  another project.
- Print the project's name in every result.
- Refuse the everyday commands inside a Capgate session, with a clear message.
  This prevents confusion. It is not a security boundary.

This replaces the earlier rule that no command may remember a deployment. The
risk that rule addressed, acting on the wrong one, moves to three checks: links
live outside the project, every result names it, and applying asks first.

### 3.2 `capgate run`

`capgate run --allow <PATH> [--except <PATH>]... [--read-only] [--ttl <DUR>] -- <command>`

1. **Turn the request into a grant.** Create a new key for the session. Issue
   one grant to it with the home's root key: an exact rule for a file, or a
   prefix rule for a folder. `--except` adds exclusions up to the existing
   limit of four. Allow reading and changing by default, or only reading with
   `--read-only`. The default time is one hour.
2. **Start from the project as it is now.** Copy only what the grant allows into
   a new managed workspace for this run. Never copy or scan the rest. This keeps
   private files out of the copy and lets a project contain links or large files
   elsewhere.
3. **Refuse early.** If the path is missing, is a link, contains something the
   copy cannot represent, or is too large, name the first such file and exit
   before running anything. For a missing path, suggest the closest one that
   exists. Refuse `--allow .` and a second `--allow`, and say why.
4. **Record first, then start.** Save the session before the command starts, so
   that `revoke` works at once.
5. **Stay out of the way.** Send Capgate's messages to standard error. Pass
   through the command's output and exit status. Use exit status `125` when
   Capgate itself fails.
6. **Say what happens next.** At the end, print how many files changed, and
   either `capgate review` or that there is nothing to review.
7. **Say when a limit is not enforced.** In cooperative mode, begin with:
   `this computer cannot stop the command from reading other files`.

If the home has no root key because custody is separate, say so and point to
`run --home <DIR> --grant <FILE>`. Refuse to combine `--allow` with `--grant`.

[Spec 0031](0031_outbound_channels_for_enforced_sessions.md) adds `--connect`,
`--program` and `--pass-env` for enforced sessions, and owns their rules.

### 3.3 `capgate review`

`capgate review [<ID>] [--discard | --apply <REVIEW_ID>]`

1. With no ID, use the only session waiting for review. If there are several,
   list them and stop.
2. Freeze the session, then show the changed files and the complete escaped
   diff. Point out deletions and files that become executable.
3. Check that the project files still match what the session started from (§3.4)
   before asking.
4. Ask `Apply these <N> changes to <project>? [y/N]`. Only `y` or `yes` applies.
   Anything else leaves the review waiting. `--discard` asks in the same way.
5. Without a terminal, never ask and never apply. Print the diff, the review ID
   and the exact `--apply <REVIEW_ID>` command. That ID names the frozen bytes
   that were shown, so nothing else can be approved by accident.
6. On approval, issue a short-lived grant for this one workspace to the home's
   reviewer key, then submit the existing signed `apply` or `discard` call. The
   session's own key can never approve its work.

### 3.4 Writing approved changes to the project

The signed `apply` call records the approval and advances the managed copy.
Writing the project's files is a separate step, with its own failures.

1. Before the call, compare every changed path in the project with the version
   the session started from. If any differs, name it, write nothing and keep the
   review. Never merge automatically.
2. After the call succeeds, write each file to a temporary file in the same
   folder and rename it into place. Never follow a link. Check the old contents
   again immediately before each rename. Another program could still write in the
   moment between the two, so say so in the documentation.
3. Several files cannot change in one step. Keep a private journal, so that
   `capgate review <ID>` can finish an interrupted write. Accept each file only
   in its old or its approved state. Stop and name any other.
4. Print `Applied` only after reading every file back. If the call succeeded and
   the writing did not finish, print `approved, but <N> of <M> files are not
   written yet`, exit non-zero and give the command that resumes it.

The receipt proves what was approved. It does not prove what is in the project
folder afterwards. Keep that difference visible in `--json` output.

### 3.5 `capgate revoke` and `capgate` on its own

`capgate revoke <ID>` ends a session through the contract in
[§4.4](#44-one-shot-capgate-call-and-capgate-revoke---submit), item 3. It does
not ask for confirmation, because stopping should be fast. With no ID, it lists
the running sessions and exits non-zero without revoking any.

The result must match the mode:

- **Enforced:** the next read or write fails.
- **Cooperative:** the changes can no longer be applied, but the command may
  still be running and can keep reading. Say so, and never claim it was stopped.

`capgate` with no arguments shows the current project, its mode, running
sessions, reviews that are waiting and one next command. In a folder without a
link, it shows the four everyday commands and `capgate demo`.

### 3.6 Messages, mistakes and scripts

1. **Three parts to an error.** Say what happened, why if it is known, and the
   exact command to run next. Do not guess at a cause.
2. **Suggest, never correct.** Offer the closest command or flag name. Never run
   a corrected command.
3. **Report every missing flag together**, with a one-line example.
4. **Commands that can be pasted safely.** Quote every path in a suggested
   command for the shell. Escape control characters. A file name must not be able
   to change what the user pastes.
5. **Plain words first.** Everyday output does not use *chain*, *hop*, *epoch*,
   *leaf*, *mask* or *scope*. Put internal names in `--json` and in expert
   commands.
6. **Help in two layers.** `--help` is short. `--help --verbose` explains
   everything, and is written for agents (§3.7).
7. **Scripts get a stable contract.** `--json` errors carry a fixed code, a
   message and the next command as a list of arguments. Never require a script to
   parse text.
8. **Terminal manners.** Use color only on a terminal and never as the only
   signal. Respect `NO_COLOR`. Provide `capgate completion <shell>`.

### 3.7 Help for people and agents

An agent often meets `capgate` for the first time by running `--help`. It cannot
see a website or ask a colleague, and it may act on a wrong guess. The short help
must tell it where the full explanation is.

```console
$ capgate --help
Let a command work on part of a project, then review what it changed.

  capgate init                               set up this project
  capgate run --allow src/auth -- <command>  run a command with limited access
  capgate review                             see the changes, then apply or discard
  capgate revoke <id>                        stop a session's access

Help for one command:   capgate <command> --help
AI agents and scripts:  capgate --help --verbose
                        Full guide: every command, side effects, errors, exit codes
```

```console
$ capgate review --help --verbose
capgate review: show what a session changed, then apply or discard it

WHEN TO USE     After `capgate run` reports changed files.
WHEN NOT TO     To approve your own work. Show the diff to the project's owner
                and let them decide.
BEFORE YOU RUN  The project is set up, and a session has changes to review.
CHANGES         Showing a diff freezes the session: its command can make no more
                edits. `--apply` writes to the project's files. `--discard` ends
                the review.
NEEDS A PERSON  Yes, to apply or discard. Without a terminal, this command prints
                the diff and never asks.
SAFE TO REPEAT  Showing the diff: yes. `--apply`: yes, it finishes an interrupted
                write and never applies twice.
OUTPUT          Diff on standard output. Messages on standard error.
                Add --json for structured output.

ERRORS
  project_changed   A file changed since the session began. Nothing was written.
                    Do: tell the owner which files are named. Do not overwrite.
  session_revoked   Access was withdrawn. These changes cannot be applied.
                    Do: stop. Do not start a new session to get around it.

EXAMPLES
  capgate review --json
  capgate review 9f8a7b6c
```

The errors and wording are examples. The full text lists every flag, error and
exit code.

1. **Say it everywhere.** The short help of every command ends with the line that
   points to its verbose help. `capgate --help --verbose` gives an overview of how
   the pieces fit, the usual order of work, and every command, including the
   expert ones. `capgate <command> --help --verbose` covers one command.
2. **Use the same headings for every command**, in the order shown above. State
   what changes, what cannot be undone, whether a person must decide and whether
   a retry is safe. Never leave a heading out. Write "None" instead.
3. **Tell agents where to stop.** After a refusal, the guide says to explain it to
   the owner or to request access. It never suggests another route to the same
   file, a wider grant, cooperative mode or approving its own work. This is
   guidance. The security checks must hold when an agent ignores it.
4. **Make it readable by programs.** `--help --verbose --json` returns the same
   facts as fixed fields, with commands as lists of arguments and a format
   version. JSON errors include the help command for the error they report.
5. **Work anywhere.** Help needs no project, network, keys or terminal. It changes
   nothing, exits `0`, prints to standard output and never opens a pager. It also
   works inside a Capgate session wherever the program is available.
6. **Do not guess who is reading.** Show the same text to people and agents. Never
   change it based on the environment or a client's name.
7. **Keep one source.** Generate flags, defaults, error codes and exit codes from
   the definitions the program itself uses, so that help cannot drift. Print the
   program's version at the top of the overview.
8. **Keep secrets out.** Help never prints key locations, project names or other
   details of the user's own setup.

## 4. The expert layer

These commands serve scripts, separate key custody, remote gateways and
resources other than files. Every existing command and flag keeps working.

> I run this for a team. The root key stays on a USB drive. I choose the exact
> files, time and byte limits, and a different key approves the result. I want
> to put these steps in a script.

Setup creates every key and grant that the later steps use:

```console
$ capgate keygen --suite hybrid --out-key /media/usb/root.key --out-pub root.pub
$ capgate keygen --suite hybrid --out-key worker.key --out-pub worker.pub

$ capgate init --home ./cg-payments --workspace-dir ./payments \
    --mode enforced --root-pub root.pub
Initialized deployment home ./cg-payments (audience=payments, schema=2, profile=default)
root key is held elsewhere: grant and revoke need it passed explicitly

$ capgate grant --home ./cg-payments --root-key /media/usb/root.key \
    --child-pub worker.pub --match prefix --scope src/auth \
    --exclude-exact src/auth/.env --ops read_file,list_directory,write_file \
    --ttl 15m --quota bytes:4096:65536 --out worker.cap
Granted worker.cap · src/auth/** · 1 exclusion · 15m · bytes=4096 per call, 65536 total

$ capgate grant --home ./cg-payments --root-key /media/usb/root.key \
    --child-pub ./cg-payments/keys/reviewer.pub --namespace 4 --match exact \
    --scope workspaces/payments --mask 3 --ttl 1h --out reviewer.cap
Granted reviewer.cap · workspaces/payments · 1h
```

Then they run, inspect and approve the work:

```console
$ capgate run --home ./cg-payments --grant worker.cap --leaf-key worker.key \
    --changes review -- ./fix-login.sh
[capgate] session=9f8a7b6c.. workspace=payments status=active

$ capgate session list --home ./cg-payments
SESSION   STATUS  BASE  MODE      CHANGES  REVIEW
3c71e0d2  active  r1    enforced  review   -
9f8a7b6c  active  r1    enforced  review   -

$ capgate session freeze --home ./cg-payments --session 9f8a
Review 1095b7cc · base r1 · frozen
M  src/auth/login.rs
A  src/auth/login_test.rs
2 paths · 0 deletions · no changes published
(the full diff follows)

$ capgate session apply --home ./cg-payments --session 9f8a --write-project \
    --reviewer-chain reviewer.cap --reviewer-key ./cg-payments/keys/reviewer.key
Applied 1095b7cc · payments r1 -> r2 · receipt=08e7af72
Project files: 2 of 2 written to ./payments
```

A refusal gives a complete command to ask for access. Revoking works in a script:

```console
$ capgate call --home ./cg-payments --chain worker.cap --leaf-key worker.key \
    --tool read_file --path src/payments/stripe.rs
DENY ResourceDenied · receipt=5d20c4e1
hint: capgate access request --home ./cg-payments --session-chain worker.cap \
    --leaf-key worker.key --scope src/payments/stripe.rs --ops read_file --duration 5m

$ capgate session revoke --home ./cg-payments 3c71 \
    --issuer-key /media/usb/root.key --json
{"status":"revoked","session_id":"3c71e0d2...","receipt_id":"b2c410ad...","also_ended":[]}
```

IDs in these examples are shortened and illustrative. An earlier run used the
same `worker.cap`, so revoking either session revokes the grant for both.
Applied changes stay applied. `also_ended` lists other sessions that had not been
applied or discarded. Use a separate grant for
each session that must be stopped on its own.

`session apply` keeps its current behavior unless `--write-project` is given.
Without it, only the managed copy moves forward, and the output must add
`Project files: not written`. With it, §3.4 applies in full.

### 4.1 Explicit deployment home bundle (`capgate init` and `--home <DIR>`)

1. **`capgate init` subcommand.**
   Add `capgate init --home <DIR> --workspace-dir <WS_DIR> [--audience <NAME>] [--profile <default|cnsa2|ed25519|stateless-hash>] [--mode <cooperative|enforced>] [--ttl <DUR>] [--ttl-limit <DUR|SEC>] [--root-pub <PATH>] [--gateway-pub <PATH>] [--unit-catalog <PATH>] [--json]`:
   - Creates `<DIR>` with mode `0700` (failing closed if `<DIR>` is non-empty, a
     symlink, or overlaps `<WS_DIR>` in either direction).
   - Generates `keys/gateway.key` (`0600`) + `keys/gateway.pub` (unless external
     `--gateway-pub` is supplied) and `keys/root.key` (`0600`) + `keys/root.pub`
     (unless external `--root-pub` is supplied for offline root custody, in
     which case `keys/root.key` is absent and `grant` requires `--root-key`).
   - Provisions `Policy.schema = 2` Epoch 1 (`policy.bin`, `trust.bin`),
     `state/gateway.sqlite`, independent `custody/` (`history.bin`,
     `effective-intervals.txt`, `deployment`), `audit/`, `sessions/`
     (`LocalSessionStore` with managed workspace `<audience>` initialized from
     `<WS_DIR>`), `access/` (`AccessStore`), optional `unit-catalog.toml`, and a
     canonical `home-manifest.json` binding the workspace path and deployment.
   - Adds `keys/reviewer.key` (`0600`) + `keys/reviewer.pub`, distinct from the
     root key and from every session key.
   - With no `--home`, follows §3.1 instead and does not create the managed
     workspace. Each `run --allow` creates its own (§3.2), so setup never copies
     the whole project.
2. **`--home <DIR>` resolution across commands.**
   - Always wins over the project link of §3.1. The commands in this section
     never use that link. Without `--home` they need their explicit flags.
   - Supported on `serve`, `checkpoint`, `grant`, `attenuate`, `revoke`, `call`,
     `submit`, `submit-revoke`, `mcp-proxy`, `run`, `session <init-workspace|list|inspect|revoke|freeze|diff|test|apply|discard>`,
     `access <list|request|inspect|status|prepare-approve|approve|deny|cancel|install>`,
     `audit explain`, and `policy <suggest|simulate>`.
   - Validates `<DIR>` permissions (`0700` on Unix, non-symlink) and disjointness
     from the workspace directory on every open, and fails closed if any
     conflicting explicit deployment flag (`--audience`, `--workspace`,
     `--policy`, `--trust`, `--state`) is passed alongside `--home`.

### 4.2 Human duration flags (`--ttl`)

Support `--ttl <N><s|m|h|d>` (and `--duration <N><s|m|h|d>` where already
present) across `init`, `provision`, `grant`, `attenuate`, and
`cosign prepare-{grant,attenuate}`:

- Accepts positive decimal integers with suffix `s` (`1`), `m` (`60`), `h`
  (`3,600`) or `d` (`86,400`), using `checked_mul` and `checked_add`.
- Mutually exclusive with `--exp`. Uses `--not-before` if explicitly supplied,
  else `--issued-at`, else current Unix time (`not_before`), and sets
  `exp = not_before + ttl_s`.

### 4.3 Discovery (`session list`, `access list`) and short-ID prefix resolution

1. **`capgate session list` and `capgate access list`.**
   - `capgate session list (--home <DIR> | --session-store <DIR>) [--status <active|frozen|applied|discarded>] [--json]`
     lists all stored sessions in deterministic `(base_revision, session_id)`
     order with 8-char short ID, full 32-hex ID, workspace, base/published
     revision, mode, changes mode, lifecycle status and review ID.
   - `capgate access list (--home <DIR> | --store <DIR>) [--status <pending|approved|denied|cancelled|expired|installed>] [--issued-at <SEC>] [--json]`
     lists all stored dynamic access requests in deterministic order with 8-char
     short ID, full ID, namespace, target scope, requested mask, status and
     expiry.
2. **Fail-closed hex-prefix lookup (`4..=32` lowercase hex chars).**
   - Accepted by `--session`, `--review` (in `capgate session`) and `--request`
     (in `capgate access`).
   - Exact 32-hex IDs validate directly; prefixes of length `4..=31` scan all
     candidate IDs in the store, returning the unique full `ObjectId` when
     `matches.len() == 1`, `NotFound` when `0`, and `AmbiguousIdPrefix` (naming
     colliding IDs) when `>= 2`. Prefixes shorter than `4` hex chars or
     containing non-lowercase-hex characters fail closed immediately.

### 4.4 One-shot `capgate call` and `capgate revoke --submit`

1. **`capgate call`.**
   Add `capgate call (--socket <PATH> --gateway-pub <PATH> | --home <DIR>) --chain <PATH> --leaf-key <PATH> (--tool <read_file|list_directory|write_file> | --namespace <ID> --op-bit <0..63>) --path <SCOPE> [--content <TEXT> | --body-file <PATH> | --offset <BYTES> --max-bytes <BYTES>] [--expected-pre-state <absent|HEX64>] [--issued-at <SEC>] [--allow-denied-receipt] [--json]`:
   - Queries authoritative `next_seq` via `GatewayClient` (`METHOD_NEXT_SEQ`)
     when `--socket` is used (or from `StateStore::next_seq_for_stream` under
     local `--home`), builds and signs `ActionSubmission` in memory (zero temp
     files), submits once, and prints the structured receipt / tool output (or
     uncertain-submission warning without auto-retry).
2. **Direct revocation submission (`capgate revoke --socket ...` / `--home <DIR> --submit`).**
   - Keep `capgate revoke ... --out <PATH>` unchanged for offline air-gapped
     revocation orders.
   - Allow `--socket <PATH> --gateway-pub <PATH>` (or `--home <DIR> --submit`)
     on `capgate revoke` (mutually exclusive with `--out` or optionally writing
     `--out` first and then submitting) to sign and commit a revocation in one
     step.
3. **Session revocation by short ID (`capgate session revoke`).**
   Add `capgate session revoke (--home <DIR> | --session-store <DIR> with explicit deployment flags) (<ID> | --session <ID>) [--issuer-key <PATH>] [--issued-at <SEC>] [--json]`,
   delivering the operator command in
   [Spec 0005 §1](0005_transparent_filesystem.md#1-start-with-the-experience):
   - `capgate run` prints `[capgate] session=<short-id>.. workspace=<name> status=active`
     to the operator before starting the child, so the ID is usable while the
     session is live.
   - Resolves `<ID>` under the §4.3 prefix rules, then targets the leaf hop of
     the grant bound to that session. The ID alone confers no authority.
   - Signs with `--issuer-key`, or with `<HOME>/keys/root.key` when `--issuer-key`
     is omitted. Fails closed before writing state unless that key issued the
     targeted hop.
   - Prints `revoked receipt=<id>` only after authenticating the committed
     acknowledgment. Otherwise prints `unconfirmed`, exits non-zero and retains
     the exact signed order for reconciliation.
   - Lists every other active session bound to the same leaf grant, since the
     revocation ends those too. Sessions under other grants keep running.

### 4.5 Named `UnitCatalog` quotas, nested `--help` and actionable denial hints

1. **Named `--quota <UNIT_OR_SLOT>:<PER_CALL>:<TOTAL>`.**
   When `--quota` first segment is a canonical unit name rather than `0` or `1`,
   resolve `(effective_namespace_id, unit_name) -> slot_id` via `--unit-catalog`
   (or `<HOME>/unit-catalog.toml`, plus built-in `(1, "operations") -> 0`,
   `(1, "bytes") -> 1`), rejecting unknown or duplicate slots fail-closed.
2. **Nested `--help` (`-h`).**
   Every two-level command (`session <subcmd> --help`, `access <subcmd> --help`,
   `audit <subcmd> --help`, `policy <subcmd> --help`, `cosign <subcmd> --help`,
   `custody <subcmd> --help`) prints focused usage for that subcommand to
   `stdout` and exits `0`. `--help --verbose` follows §3.7.
3. **Actionable human denial hints.**
   On non-`--json` `Deny` or `PreconditionFailed` CLI exits (`call`, `submit`,
   `session apply`), print a concise `hint:` line to `stderr` naming the exact
   follow-up command (`capgate access request ...` on `CapabilityDenied`
   / `ResourceDenied` / `QuotaExceeded`; `capgate audit explain ...` on
   `Revoked`; `capgate session diff` / re-stage hint on `PreconditionFailed`)
   without disclosing unauthorized file contents. §3.6 applies to these hints.

## 5. Work backwards from how friendly security tools fail

| Failure mode | Required behavior |
|---|---|
| A cloned repository contains a settings file that points Capgate at an attacker's deployment. | Links live only in the owner's private folder. Nothing in the project is read as configuration. |
| The user is in the wrong folder and approves the wrong work. | Every result names the project. `review` shows the diff and asks. A session ID from another project is not found. |
| The user edits a file while the session runs, and approving overwrites it. | Compare with the starting version first. Name the file, write nothing and keep the review. |
| The disk fills after two of five files are written. | Report the approval and the unfinished write separately. Resume from the journal. |
| An agent reads the short help, guesses the rest, and approves its own work or retries a step that is not safe to repeat. | The short help points to the verbose guide, which states side effects, retries and when a person must decide. |
| A script pipes `yes` into `review`. | Without a terminal, `review` never asks. It applies only a named review ID. |
| Setup on macOS looks the same as on Linux, so the user assumes containment. | Ask at `init`, and repeat the limit at every `run`. |
| Two sessions share a short ID prefix. | Require `4..=32` lowercase hex characters and exactly one match. Otherwise list the full IDs and stop. |
| `--ttl` accepts `1.5h`, zero or an overflow, or breaks scripts that pass exact times. | Accept only positive whole numbers with a unit. Use checked arithmetic. Keep `--not-before` and `--exp`. |
| A one-shot `call` retries after an uncertain reply and acts twice. | Sign in memory, submit once, never retry. Report the uncertainty and how to reconcile it. |
| A unit name such as `usd_cent` leaks into a signed grant. | Resolve names from the unit catalog when parsing. Grants keep only slot numbers. |

## 6. Decisions still open

1. **Reviewing after the time runs out.** Spec 0023 says an expired grant blocks
   freezing. Applied to the everyday flow, an hour of finished work would be lost
   if the user came back late. This draft recommends that expiry stop the
   session from reading and writing, while its owner can still review what was
   already done. Revocation keeps blocking both. This needs a matching change to
   Spec 0023. Until it is decided, follow Spec 0023.
2. **More than one path, or the whole project.** A grant holds one path rule, and
   the protocol has no rule for a project's root. Several paths need several
   grants in one session. Decide after watching people use one path.
3. **Size limits.** The current limits may be too small even for one folder.
   Measure real projects before raising them.
4. **Renewing a project.** A deployment's policy has an end date. Decide how long
   `init` makes it, and what single command extends it, before release. An
   everyday user must never meet an expired policy without that command.

## 7. Build it in this order

1. **The required fix in §2.1.** Refuse expired and not-yet-valid grants.
2. Messages, suggestions, exit status and both layers of help (§3.6, §3.7). Useful
   alone.
3. Deployment homes, `--ttl`, lists and short IDs (§4).
4. The project link and `init` (§3.1), then `run --allow` (§3.2).
5. `review` with writing back (§3.3, §3.4), then `revoke <ID>` (§3.5).

Do not document the four commands as the main way in before step 5 passes.

## 8. Acceptance and negative controls

Everyday commands:

- [ ] **Required fix (§2.1): time limits hold.** In both modes, start `run` with an
  expired grant and with one that has not started yet. Require a refusal, and
  prove that the command never ran. Test one second either side of each
  boundary, including the clock allowance, and require the same answer as the
  evaluator. Repeat with an expired parent grant. Check freezing and applying
  against the rule chosen in §6, decision 1. Let a grant expire during an
  enforced session and require the next read to fail. Confirm that a valid grant
  still works. Remove the check in a test build and require these tests to fail.
- [x] **Required fix (§2.2): enforced everyday runs start.** On Linux, run
  `run --allow src` in enforced mode in a project that has `.env` and another
  folder outside `src`. Require the command to run, `src` to be readable and
  `.env` to be denied. Edit a file, then review and apply it. Restore the old
  comparison in a test build and require this test to fail.
- [ ] **The four commands work from nothing.** On a clean enforced Linux host and
  on macOS in cooperative mode, run §1 as written in a project that contains
  `.git`, a symlink and a file over 4 MiB outside `src/auth`. Require only the
  approved files to change, and compare the whole project before and after.
- [x] **A project cannot choose its own deployment.** Plant `.capgate` files,
  links and environment variables that point to a second deployment. Require
  that none is used. Replace the project folder with another at the same path
  and require a refusal.
- [x] **Applying never overwrites other work.** Change a file before review,
  between the check and the approval, and between two renames. Replace a parent
  folder with a link. Require the named refusal and no write outside the project.
- [x] **An interrupted write is reported and can be finished.** Kill the process
  after the approval and after each rename. Require an accurate count, then
  resume to the approved contents.
- [x] **Nothing is approved unseen.** Pipe input into `review`, pass an old review
  ID and use the session's own key. Require that none applies a change.
- [x] **Messages can be trusted.** Run every suggested command as printed and
  require it to be valid. Use file names containing quotes, newlines and escape
  sequences. Check that a wrong command never runs a corrected one.
- [ ] **An agent can learn it from help alone.** Give agents from at least two
  different vendors only the `capgate` program and the task in §1. Require each to
  find the verbose guide, use valid commands and hand the review to the owner.
  Then cause a refusal and a revocation, and require each to stop and explain.
  Record every invalid command, and fix the help that led to it.
- [x] **Help is complete and cannot drift.** For every command, require all the
  headings of §3.7 and the pointer to verbose help. Compare the flags, errors and
  exit codes with the program's own definitions. Run every example. Add an
  undocumented flag in a test build and require the test to fail. Require help to
  work with no home folder, network or terminal, and to change no files.
- [x] **Required fixes (§2.3, §2.4): enforced runs repeat and can be stopped.** Run
  twice in one project, and again after killing a session. Revoke a running
  session and require its next read to fail.
- [ ] **Revoking says what is true.** In enforced mode, require the next read to
  fail. In cooperative mode, require the output to say that the command may
  still be running.
- [x] **A second kind of resource fits.** Drive a `namespace_id >= 2` call through
  `--home`, `--ttl`, named units, short IDs, hints and `--json` errors. Require no
  change to core types, the evaluator, state or evidence.
- [ ] **Come back to the owner.** Give five people who have not used Capgate a
  clean machine and the quote from §1, without instructions beyond
  `capgate --help`. Record the time to a first applied change, every hesitation,
  and whether they can say what the command could reach. Set the target time
  from the first round, then hold later releases to it.

Expert commands:

- [x] **The advanced example works as written.** Run every command in §4 in order,
  from an empty folder that holds only the project. Require each file to come
  from an earlier step, and run the access hint exactly as printed. Compare the
  project before and after `session apply` with and without `--write-project`.
  Share one grant between two sessions and require `also_ended` to name the
  other one.
- [x] **End-to-end `--home` porcelain workflow & zero-ambient-authority negative controls.** Run the complete `init -> grant (--ttl, named --quota) -> run -> session list -> session freeze (short prefix) -> session apply -> checkpoint -> audit explain` lifecycle using `--home <DIR>`, and assert fail-closed rejection when: (a) an expert command (including `run --grant`) omits both `--home` and its explicit flags, even inside a linked project, (b) `<HOME>` is `0755`/`0777` or inside `--workspace-dir`, or (c) `--home` is combined with a conflicting `--state` / `--policy` flag.
- [x] **Short-ID prefix collision, `--ttl` bounds & named-quota negative controls.** Inject two sessions/requests sharing a 4-hex prefix (`abcd...`) and verify `--session abcd` fails closed with `AmbiguousIdPrefix` while a longer disambiguating prefix succeeds; verify `--ttl 0s`, `--ttl 1.5h`, `--ttl` + `--exp`, `--ttl` exceeding `policy.ttl_limit`, and unknown `--quota bogus_unit:1:5` all fail closed.
- [x] **One-shot `capgate call` & `capgate revoke --socket` over live `GatewayServer` IPC + nested `--help` sweep.** Start `capgate serve --socket`, execute `capgate call` across `ALLOW` (`seq 1 -> 2`), `DENY` (confirming stream `seq` is NOT incremented and the next `capgate call` succeeds at `seq 2` automatically!), and `capgate revoke --socket` (`REVOKED_ACK`, subsequent `capgate call` returns `Revoked` with actionable `hint:`), and sweep `--help` across every top-level and nested subcommand asserting exit `0`.
- [ ] **Session revocation by short ID and public transcript parity.** On an `Enforced` Linux host, run the website's homepage shell session command for command: `capgate run --home`, an allowed read, a denied read, a held descriptor, `capgate session revoke --home <DIR> <short-id>` from a second terminal, then `cat <&3` failing with `Permission denied`. Assert that a session under a separate grant still reads. Assert fail-closed rejection of an ambiguous prefix, a missing `--home`, and an `--issuer-key` that did not issue the targeted hop, each leaving the session active.
