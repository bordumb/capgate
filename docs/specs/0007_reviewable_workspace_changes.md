# Spec 0007 — Reviewable workspace changes

**Status** In progress. A private Linux mount and a managed revision store
support signed local decisions and scoped operator tests on frozen bytes. Both
installed clients, editor compatibility, grant-bound review, independently
verifiable publication, crash trials and human review remain open.

**Evidence** The [isolated editor fixture](../../scripts/sessions/test_linux_review.sh),
[frozen test runner](../../integrations/sessions/README.md#operator-tests-on-a-frozen-review),
[private mount offset tests](../../integrations/sessions/src/mount/private.rs),
[bounded import tests](../../integrations/sessions/src/linux/operator.rs),
[independent preview parser](../../integrations/sessions/src/review/publish/verify.rs),
[transactional tests](../../integrations/sessions/tests/review.rs) and
[local report](../../integrations/sessions/README.md#local-evidence) cover
the operator-only preview. The existing v1 `write_file` tool still changes
its target directly. The [accepted-head check](../../integrations/sessions/src/review/accepted.rs)
samples the workspace clock under its write reservation before the protected
callback. A clock rollback prevents that callback from running. Schema-v2
`expected_pre_state` compare-and-swap preconditions and `effect_digest`
post-state commitments in [library/sdk/limits_and_resources.rs](../../crates/capgate-cli/tests/library/sdk/limits_and_resources.rs)
allow external adapters to bind reviewed workspace state transitions into
canonical signed gateway receipts verifiable offline.

**Current boundary** The [operator store](../../integrations/sessions/src/review/store.rs)
pins a reviewer at creation. The [detached signature](../../integrations/sessions/src/review/authorization.rs)
covers the choice, session, operation ID and digest of the frozen manifest.
The [transaction](../../integrations/sessions/src/review/publish.rs) checks it
alongside local publication rules. An independent reader with the pinned
public key and reviewed digest can verify that choice. Proving which
revision became visible still depends on the host. The pilot lacks an
independent reviewer revocation authority and a link to the originating
gateway grant. The commands below describe the intended experience.

## 1. Let me see the result before I accept it

> Fix the login bug and run the tests. Leave my checkout alone until
> I have seen the changes. I should be able to walk away from the result.

Alice gives a coding agent a writable session over revision `p42`. The
agent uses its ordinary editor and test runner. It sees its own changes
immediately. Alice's project and an independent review session still see
`p42`. The agent can exit before Alice opens the review.

```console
$ capgate run --workspace payments --changes review -- codex
[capgate] session=s17 base=p42 changes=private
$ capgate session diff s17
Review r31 · base p42 · frozen
M  src/auth/login.rs
A  src/auth/login_test.rs
D  src/auth/obsolete.rs
3 paths · 1 deletion · no changes published
$ capgate session apply s17 --review r31
Applied r31 · payments p42 → p43
```

The diff command also presents the complete content changes before asking
for a decision. A successful apply publishes a **new managed workspace
revision**. Alice's independent local checkout stays untouched. A new
session can start on `p43`. Existing sessions remain pinned to their bases.

Alternatively, `capgate session discard s17 --review r31` retires the private
changes. Alice can still inspect the decision history. If she wants a
different patch, the agent starts another editing generation and she
reviews a new ID.

## 2. Work backwards from a review someone can trust

| What would surprise Alice? | Required behavior |
|---|---|
| The reviewed text changed between diff and apply. | Freeze an immutable candidate and bind approval to its exact bytes. Stop outstanding writers before freezing. |
| Someone else already fixed the bug. | Refuse a stale base, show both revision IDs and offer a new review against the new base. Never auto-merge an approved change. |
| The editor saved through a temporary file and lost work. | Support the ordinary save sequence inside the private view, including temporary creation, flush, close and same-directory replacement. Test a real editor. |
| The diff omitted an ignored file, executable change or deletion. | Account for every changed path and supported attribute. Any unrepresentable change blocks the entire publication. |
| Running tests sent email or deployed code. | Isolate test execution and disable external effects by default. A file discard cannot undo an external action. |
| Apply timed out. | Show a durable operation ID and reconcile the workspace revision before offering any retry. |

## 3. Bound the first release

Start with one Linux session, one immutable base and one managed destination.
Provide a writable view only inside the explicitly granted subtree. Scratch
space for dependencies, caches and test output lives outside the candidate.
Show where scratch lives and when it will disappear. Give the reviewing
operator a separate authenticated channel. The agent cannot approve, publish
or choose another destination.

Support regular files and directories under the canonical path rules in
[0001](0001_initial_spec.md#b2-resource-algebra). Refuse links, special files,
cross-boundary renames and unmodeled metadata changes. Preserve base modes
for existing files and use fixed, non-executable modes for new files.
Represent renames as removal plus creation for review. Authorize both ends.
Bound file size, file count, total private bytes and review size up front.
On a limit error preserve the last consistent private state and explain how
to recover or discard it.

The [local store](../../integrations/sessions/src/review/mod.rs) caps one
generation at 4,096 committed editing events, including repeated single-byte
writes. [Concurrent editors](../../integrations/sessions/tests/review.rs)
share the same byte and entry limits, including unchanged data outside the
edit scope. Opening an editor reconciles those totals against the staged
revision. Each edit then commits its size change, event reservation and
content together without scanning the full workspace. At exhaustion the
mount reports `ENOSPC` for further edits. Freeze and decide the existing
candidate, or abandon an unreviewable generation. Operator-created sessions
and retained published revisions still need a deployment storage budget.

A writable session needs its own operation contract. Creating a file,
removing a directory entry and replacing an existing object carry distinct
authority. The v1 write bit alone cannot confer delete, rename or publication
rights. Define and test versioned permissions for each supported change
before enabling that operation. A read-only grant remains read-only.

## 4. What the reviewer approves

1. **Edit.** Maintain a private layer over the base. Resolve reads against
   the newest private version or the permitted base. Track deletions
   explicitly. Recheck authorization on mutations, including through handles
   opened before revocation. Other sessions cannot read the private layer.
2. **Freeze.** Stop new mutations, drain or reconcile pending work, flush
   buffers and invalidate writable handles. Refuse a snapshot with uncertain
   writes. Persist a canonical manifest sorted by path, containing the base
   revision, session generation, operation, old and new object identities,
   lengths and modes. Represent absent objects distinctly from empty files.
3. **Review.** Render the diff from that immutable manifest. Escape control
   characters and make truncation visible. Provide full bytes for authorized
   inspection. Block unsupported binary changes in the first release.
   Tie test results to the exact candidate they ran against and label
   unverified agent reports. Reviewing a diff requires read authority.
4. **Authorize.** Bind the authenticated reviewer's decision to the deployment,
   destination, session, base, candidate digest and deadline. Recheck active
   publication authority and the originating grant before committing.
   Revocation before the commit blocks publication. Never publish from a
   live overlay or infer approval from a successful test.
5. **Publish.** Prepare all immutable objects first. Atomically compare the
   current revision with the reviewed base and advance the managed head once.
   Commit the publication identity and durable result with that transition.
   Serialize competing apply and discard operations. Replay an identical
   request by returning its result. Reject a changed request under the same ID.

A filesystem that only supports copying files into an arbitrary checkout
cannot satisfy this publication contract. Decline that destination. An
exported patch is an optional artifact with no claim that it was applied.

## 5. Recovery and evidence

A crash before the head changes leaves the previous revision visible. A
crash after the change recovers the published result, even if the terminal
never saw it. An operator can inspect the review ID, base, candidate,
approver and final revision independently of the agent. A discarded review
cannot be applied. Undoing an applied revision is a new reviewed change.

Keep private content under a stated retention policy. Report cleanup status
separately from publication. Never promise that discarding a session erased
copies already disclosed. Preserve evidence of editing, approval and
publication as distinct events for [incident review](0010_incident_reconstruction.md).

## 6. Acceptance from the developer's desk

- [ ] Give the opening task to both supported clients. Compare the reviewed
  files, test inputs and final published bytes without trusting the agent's
  summary. Confirm another session sees no partial changes.
- [x] Exercise BusyBox `sed -i` replacement on the private mount, empty and
  hidden files, unsupported operations and exhausted storage. Exercise
  delete and recreate and concurrent writers in the store. Compare the
  preview with each changed path in the frozen manifest exactly once.
- [ ] Exercise real editor saves through both clients, including temporary
  creation, flush, close, replacement, failed saves and recovery. Include
  files ignored by the project's source control rules.
- [x] Freeze with an open writer on the private mount. Deny its next write.
  Block publication after the managed head advances or local session
  revocation in separate store tests.
- [x] Require a signed local choice on apply and discard. Reject a substituted
  reviewer, changed operation, session, request ID or digest. Refuse a
  damaged approval on retry and before a provider uses the accepted head.
- [ ] Bind approval to the authenticated reviewer and originating grant.
  Revoke each authority before commit in separate trials. Verify the
  signed decision and publication evidence offline with independent trust.
- [ ] Race apply against discard and against a second reviewer. Interrupt
  every publication step and retry the exact request. Require one terminal
  result and either the complete old or complete new revision.
- [ ] Ask a new reviewer to identify a deletion and a failed test before
  deciding. Record missed changes, review time, private-storage overhead
  and the time from approval to visibility.
- [x] In a test build omit one changed file from the rendered diff. Require
  an independent comparison against the candidate manifest to detect it.
