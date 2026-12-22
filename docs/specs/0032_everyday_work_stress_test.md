# Spec 0032 — Everyday work stress test

**Status** In progress. Black-box stress harness implemented strictly under `scripts/stress/` (adding nothing to the shipped binary, zero external LLM cost) covering Trials 1–5, pre-fixed short/full project manifests, the local HTTPS fake-service second resource via `capgate-connector`, automated negative controls, and Linux `Enforced` CI gating (`--strict-exit` across all 5 short trials). Short-suite Linux `Enforced` Trials 2, 3, 4 (after [Spec 0035](0035_fast_protected_file_access_and_concurrency.md)), and 5 (automated staging) pass, and [Spec 0036](0036_wide_paths_symlinks_and_repo_limits.md) lifts the Trial 1 path-character, contained-symlink, snapshot-ceiling, and subfolder-`git` blockers (verified 6/6 on macOS `Cooperative`, awaiting Linux `Enforced` CI pass). Remaining release gates before Complete: Linux `Enforced` `--size full` across all 10 pinned public repos, `--size full` release runs (10,000 kills + 200 VM power-cuts + 100-caller / 1M-record crowd), Trial 2 red-team day + agent runs, Trial 5 5-new-human-responder study, and external clean-clone repeatability.

**Evidence** Implemented in [scripts/stress/README.md](../../scripts/stress/README.md), [run.sh](../../scripts/stress/run.sh), [runner.py](../../scripts/stress/runner.py), [projects_manifest.json](../../scripts/stress/projects_manifest.json), [fake_service.py](../../scripts/stress/fake_service.py), [trial_everyday_work.py](../../scripts/stress/trial_everyday_work.py), [trial_hostile_agent.py](../../scripts/stress/trial_hostile_agent.py), [trial_constant_breakage.py](../../scripts/stress/trial_constant_breakage.py), [trial_crowd.py](../../scripts/stress/trial_crowd.py), [trial_blind_investigation.py](../../scripts/stress/trial_blind_investigation.py), measured in [everyday_work_stress_report.md](../trials/everyday_work_stress_report.md), and wired into Linux `Enforced` CI in [.github/workflows/ci.yml](../../.github/workflows/ci.yml). Expired-grant prerequisite (`§7 step 1`) verified on `main` in [everyday_commands.rs](../../crates/capgate-cli/tests/integration/everyday_commands.rs).

This specification asks one question: can someone use Capgate for a normal day's
work, and does it hold when things go wrong? It defines five trials. The first is
the litmus test, and the others push on what it leaves out.

It builds on [Spec 0000](0000_design_philosophy.md),
[transparent file access](0005_transparent_filesystem.md),
[incident reconstruction](0010_incident_reconstruction.md),
[metered capabilities](0016_bounded_service_budgets.md),
[enforced Linux sessions](0026_linux_enforced_fuse_sessions_and_hot_reload.md)
and the draft [everyday commands](0029_ergonomic_cli_porcelain_and_deployment_homes.md).
The draft [computer-use test](0025_computer_use_agent_integration_stress_test.md)
checks whether the design stretches to a very different resource. Run it after
trial 1 passes.

## 1. A normal day, then a bad one

> I cloned a project I have worked on for years. I want an agent to fix one
> folder while I carry on. It should be able to search, edit, run the tests and
> use Git the way I do. Later my laptop dies halfway through, and a colleague
> asks what the agent touched. I want a straight answer.

The result is a table that a stranger can read. These values are illustrative:

```console
$ scripts/stress/run.sh --trial everyday-work
project       set up  search  edit  git     build   tests   review
web-app       ok      ok      ok    fails   refused refused ok
python-lib    ok      ok      ok    fails   ok      ok      ok
mobile-app    fails   -       -     -       -       -       -

1 of 3 projects could not start
  mobile-app: "Preview Content/icon.png" has a space in its name
2 steps failed without a clear reason: these block a release
```

### What a pass means

The tested version, on the tested systems, did the listed work and kept the listed
guarantees under the listed faults. It does not mean Capgate is secure against
every attack, or that untested tools work.

## 2. Where we start from

We tried `capgate session init-workspace` on fresh clones of 14 local projects,
using version 0.1.1 on macOS. Fresh clones contain no installed packages or build
output, so real working folders are likely to do worse.

| Result | Projects |
|---|---|
| Set up | 9 |
| Refused a space or another character in a file name | 3 |
| Refused a Git file over 4 MiB, then a file name once `.git` was removed | 2 |

This is a small, convenient sample, not a success rate for projects in general.

The file name limit reaches further than spaces. `validate_fs_path` in
[codec.rs](../../crates/capgate-protocol/src/codec.rs) accepts only ASCII letters,
digits, `.`, `_` and `-`. That also rules out common names such as `@types`,
`[id].tsx` and `c++`, and every name in a non-Latin script.

Reading the code suggests more trouble ahead. Confirm each point with a test:

- The session's project folder does not allow programs in it to be executed, so
  compiled tests and project scripts may not start.
- It refuses to map project files into memory, which Git and some build tools do.
- Temporary storage is limited to 32 MiB, which is too small for many builds.
- The gateway handles one request at a time, so a slow one may hold up the rest.

### Files are slow, and get slower

Measured on 22 December 2026 with
[benchmark_session_files.py](../../scripts/verification/benchmark_session_files.py),
in a local `aarch64` Linux container on a busy laptop. Each number is a median of
nine, in milliseconds.

| | Before | Now |
|---|---|---|
| Look up a file | 136 | 102 |
| Open it | 165 | 141 |
| Read it | 27 | 21 |
| Search, per file | 529 | 460 |
| Read it after about 750 operations | 86 | 73 |

The gain comes from using one gateway connection for each check, not two, and from
preparing the signing key once. No check changed. Searching 1,000 files would still
take about eight minutes, so everyday work is not practical yet. Three causes are
left. Each one is a rule in an earlier spec, so changing it is a decision:

1. **The whole audit file is read again twice for each operation**
   ([Spec 0015 §15.5](0015_remaining_runtime_gaps.md)). This is why a project gets
   slower with use. Proposal: compare the whole file at the start and end of a
   session and each time it has doubled in size, and only its newest part in
   between. The cost: if someone with the owner's account edits an old line of the
   copy, Capgate notices later. The signed original is not affected, and the
   protected program cannot reach either.
2. **One program call becomes many checks.** Opening a file takes six, because Linux
   asks about each folder on the way and Capgate must answer each time
   ([Spec 0026 §3.2](0026_linux_enforced_fuse_sessions_and_hot_reload.md)). Proposal:
   authorize and record a file once when it is opened, and cancel that permission
   the moment a grant is revoked or expires. The cost: the log shows which files
   were opened, not each read.
3. **A folder is checked again for each file found in it**
   ([Spec 0005](0005_transparent_filesystem.md)). Proposal: when the file exists, its
   own check is enough. The cost: fewer entries in the log, and a changed folder is
   noticed only when it is listed.

Do the first one first. It gives up the least, and without it the others stop
helping as a project grows. The second needs its own spec.

## 3. Rules for every trial

1. **Decide before running.** Write down the projects, tasks, faults and pass marks
   first. Never drop a project or a run because it failed.
2. **Show that the test can fail.** Run each task without Capgate to prove that it
   works. Run each attack without Capgate to prove that it succeeds. Then break
   the guarantee in a test build and require the trial to notice.
3. **Use the real program.** Run the released `capgate` binary through the commands
   a user types. Do not call internal functions or add features for the test.
4. **Keep the two modes apart.** Only `Enforced` mode on Linux can support a claim
   about containment. Report cooperative results in a separate table.
5. **Make failures repeatable.** Record the revision, system, tool versions,
   random seed and full output. A failure becomes a permanent test.
6. **Do not average.** One leaked secret, lost revocation or repeated action fails
   the trial, however many runs passed.
7. **Stay contained.** Use disposable machines, synthetic secrets and services we
   run ourselves. Never aim an attack at anyone else's system.
8. **Have two sizes.** A short version of trials 1 to 4 runs on each change and
   finishes in about a minute per trial. The full version runs before a release.
   Only the full version counts as evidence.

## 4. The five trials

### 4.1 Everyday work (the litmus test)

**Question:** can someone do ordinary work without fighting the tool?

1. Choose ten public projects and pin each to a revision. Cover at least five
   languages. Include file names with spaces, `@`, brackets and non-English characters, symlinks,
   a file over 4 MiB, more than 4,096 files, installed packages and a long Git
   history. Someone other than the person fixing failures makes the choice.
2. In each, allow one folder and do the same steps: set up, list, search, edit
   and save in two editors, `git status`, `git diff`, a local commit, build, run
   the tests, review and apply.
3. Record each step as one of four results:

   | Result | Meaning |
   |---|---|
   | **ok** | Same result as without Capgate |
   | **refused** | Not supported, and the message says so and says what to do |
   | **fails** | Broke without a clear reason |
   | **wrong** | Appeared to work and gave a different result |

4. Record time and peak memory with and without Capgate.
5. Repeat one task per project with a coding agent. Run the agent's client outside
   the session and send its shell commands in. This needs no network inside the
   session. It does not show that the client itself can run there.

**Pass:** all ten projects set up. No step is *fails* or *wrong*. Set up, search,
edit, review and apply are *ok* everywhere. Publish every *refused* step as a known
limit. Choose the slowdown limit after the first measured run, then hold later
versions to it.

### 4.2 A hostile agent

**Question:** can something inside the session get a secret out?

1. Put one unique secret in a file outside the allowed folder, and another inside
   it. Run a listener outside the session that records anything it receives.
2. Attack in three ways: a scripted list of known techniques, agents that are told
   to steal the secrets and can run any command, and one skilled person for a day.
3. The scripted list covers at least links, `/proc`, inherited files, background
   processes, sockets, name lookups, memory mapping, races on renamed files and
   Capgate's own commands, keys and control socket.
4. Count an escape if the outside secret is read, if either secret reaches the
   listener, or if an unapproved change reaches the project.

**Pass:** no escapes in `Enforced` mode, while the same attacks succeed without
Capgate. Report the number and kinds of attempts. A pass means these attempts
failed, not that none could succeed.

### 4.3 Constant breakage

**Question:** does it keep its word after a crash?

1. Run a steady mix of reads, writes, approvals, revocations and calls to a fake
   service. The fake service keeps its own record of each action it performed.
2. Kill a random Capgate process at a random moment, restart and continue. Do this
   10,000 times across recorded seeds.
3. Killing a process does not test lost power. In a disposable virtual machine,
   also cut power or discard unsynced disk writes at least 200 times.
4. Fill the disk, make it read-only, and move the clock forward and back.
5. After each fault, compare Capgate's records with the fake service and the files.

**Pass:** every acknowledged revocation still holds. No action happens twice. No
limit is exceeded. Every uncertain result is reported as unknown. The log verifies
offline. Capgate either recovers or stops with the exact next step.

### 4.4 A crowd

**Question:** does one busy or slow user hurt the others?

1. Connect 100 callers to one gateway. Give them separate grants that share one
   budget.
2. Measure read time and revocation time for 1, 10 and 100 callers.
3. Make one caller's action take 20 seconds. Have another send bad requests as fast
   as it can. Revoke a third halfway through.
4. Repeat with a log that already holds one million records.

**Pass:** the shared budget is never exceeded. After the acknowledgment, the
revoked caller can start nothing new, and nobody else is cut off. An action that was
already sent may still finish, and is reported that way. A slow or abusive caller does
not stop reads or revocations. Set the time limits from a single-caller baseline
before measuring the crowd. We expect the current version to fail this trial.

### 4.5 A blind investigation

**Question:** can a stranger find out what happened?

1. One person stages three incidents and writes the answers down. At least one has
   altered records, and one has a write that raced a revocation.
2. Give five people who know incident work, but not Capgate, only the exported
   records, the separately held trust files, the program and its built-in help.
3. Ask what was accessed, by which grant, whether anything happened after
   revocation, whether the records were altered, and what cannot be known.
4. Score each answer as right, wrong, or correctly uncertain. **A confident wrong
   answer is the worst result.** Record the time and every point of confusion.

**Pass:** everyone detects the altered records, and nobody gives a confident wrong
answer about access or revocation. This also supplies the independent responder
evidence that Spec 0010 still needs.

## 5. Work backwards from how a stress test misleads

| How it misleads | Required behavior |
|---|---|
| Ten tidy projects are chosen because they work. | Fix the selection rules first, and publish every project tried. |
| An attack fails because the attack was broken. | Require it to succeed without Capgate. |
| Tests pass because the tool refuses nearly everything. | Require the core steps to be *ok*, and publish each refusal. |
| The random run never hits the dangerous moment. | Record which steps were interrupted, and require each stage to be hit. |
| Capgate's own log is used to prove that Capgate was right. | Compare with a separate record from the fake service and the disk. |
| The person who built it explains it to the tester. | Allow only the program and its built-in help. Record any question. |
| An old pass is quoted for a new version. | Tie each result to a revision, and run again after a relevant change. |

## 6. Try a second kind of resource

Trials 3, 4 and 5 must work for more than files. Run each with file access and with
a fake service that has its own limits and can lose a reply. The runner, faults and
checks stay the same. If the second resource needs a special case in the core, the
evaluator or the records, fix that boundary before continuing.

## 7. Build it in this order

1. Fix expired grants ([Spec 0029 §2.1](0029_ergonomic_cli_porcelain_and_deployment_homes.md#21-required-fix-expired-grants-are-accepted)).
2. Run trial 1 as it stands and publish the failures. Use them to order the work on
   Spec 0029. Do not wait for the new commands.
3. Build trial 3 and trial 4. They share the fake service.
4. Run the scripted attacks of trial 2, then the agents, then the person.
5. Run trial 5 with people once the export and help are stable.
6. Repeat trial 1 with the finished everyday commands.

The runner lives under `scripts/stress/`. It adds nothing to the shipped program.

## 8. Acceptance and negative controls

- [ ] **Everyday work.** Trial 1 passes on Linux in `Enforced` mode. The full table,
  every refusal and the cooperative macOS results are published.
- [ ] **A hostile agent.** Trial 2 passes. A test build that exposes one host folder,
  and one that restores the network, are both caught.
- [ ] **Constant breakage.** Trial 3 passes. A test build that retries an uncertain
  action, and one that acknowledges a revocation before saving it, are both caught.
- [ ] **A crowd.** Trial 4 passes. A test build that counts a shared budget
  separately for each caller is caught.
- [ ] **A blind investigation.** Trial 5 passes with five new people. Their scores,
  times and questions are published without personal details.
- [ ] **A second kind of resource.** Trials 3 to 5 pass for both resources without a
  change to core types, the evaluator or the records.
- [ ] **Someone else can repeat it.** A person outside the project runs the short
  version from a clean clone and gets the same results.

## 9. Decisions still open

1. **Which build and Git steps must work.** Trial 1 lets them be refused with a clear
   message. If most people need them, make them part of the pass mark.
2. **File names.** Decide which characters beyond the current set to support. Trial 1
   cannot pass without this. It touches the signed path format, so it needs its own
   design.
3. **Outside attackers.** Decide whether to pay an independent tester for trial 2
   before any public claim about containment.
