# Spec 0009 — Credential and network mediation

**Draft.** This proposal introduces one remote operation. Capgate v1
supports filesystem tools. No existing grant authorizes network effects.

## 1. Open the draft for me

> I've reviewed the fix. Open a draft pull request against the payments
> repository. I want to use my normal workflow without giving a coding
> session my account credentials or the ability to merge.

Alice has already [accepted a change](0007_reviewable_workspace_changes.md).
A trusted publisher associated revision `p43` with an existing remote branch
and commit. Alice asks the agent to open a draft. The experience she wants
is familiar.

```console
$ gh pr create --draft --base main --head login-fix --title "Fix login" --body-file review.md
Waiting for approval · request q91
```

In a trusted window Alice sees the service account, organization, repository,
visibility, exact head commit, base branch, title and **entire outgoing
body**. She can see that opening the draft may notify collaborators or
start automation. She approves only this publication.

```text
Draft opened · payments/api #214 · head matches p43
Service account   payments-review
Operation         q91 · confirmed by provider
```

If the reply is lost, Alice sees **result unknown** and a way to check
`q91`. Repeating the command must never quietly open a second draft.
Asking the same session to merge, upload the repository or fetch an
unrelated issue must fail.

## 2. Learn from the familiar command

A general-purpose client may do discovery, read configuration, upload a
branch or make additional API calls. Some clients require a credential
before they even start. The name of the program tells us little about
which of these operations the user intended.

Start with an explicit client adapter and one typed operation.

```sh
capgate service open-draft --workspace payments --revision p43 \
  --base main --title "Fix login" --body-file review.md
capgate service status q91
```

The adapter reads the body through the session's existing permissions.
It submits bounded text and a revision reference. It cannot ask a privileged
service to read an arbitrary local path. Offer the ordinary command only
after exercising its actual end-to-end flow with the same limits. If that
requires extra operations, name and authorize them separately. Never claim
transparent compatibility on the strength of a command alias.

## 3. Work backwards from what leaves the machine

**The outgoing content is part of the effect.** An agent with permission
to read a private file may still lack permission to share it with a remote
repository. Service credentials alone cannot settle that question.

- Bind the session to a configured provider, tenant, stable repository
  identity, permitted visibility, service principal and operation. Resolve
  the trusted publication mapping independently. Display names are hints.
- Prepare a canonical intent with the deployment, session, originating
  grant, provider identities, destination, expected revision and commit,
  base, draft flag, exact title and body, operation ID and expiry.
  Reject extra fields, unsupported content and unexpected encoding.
- Present the exact outbound text in a safe plain-text review. Show any
  transformation before approval. Require a reviewer with disclosure
  authority for that destination. Any changed byte, destination or head
  requires a new decision. A prior workspace review covers local changes only.
- Recheck the grant, reviewer authority, expiry, destination and visibility
  before dispatch. Bind any promised commit or visibility condition at the
  provider's point of execution. A check followed by a mutable branch lookup
  cannot guarantee the reviewed commit. Require a provider-enforced condition
  or immutable reference. Refuse unsupported combinations.
- Keep the capability to create a draft separate from pushing a branch,
  modifying the draft, merging and changing repository settings. The first
  implementation supports one preconfigured destination and a controlled
  service fixture. A live integration must demonstrate the same contract.

Define a new versioned resource, signed intent, operation-specific limits,
attenuation rules and replay evidence. Delegate only subsets of destinations
and operations with equal or shorter lifetimes. Preserve the
[separation of authorization and execution](0001_initial_spec.md#d2-state-and-dispatch).
Do not encode URLs as filesystem paths or reinterpret an existing write bit.

## 4. Draw the trust boundary around the effect

The isolated session can reach only its authenticated broker for this
service. A deployment claiming exclusive mediation must also account for
other communications available to the session, including the model client.
Document each permitted channel and refuse the claim when it cannot be
enforced. The broker uses a separately provisioned, least-privileged service
identity. Keep service credentials outside session files, process
environments, prompts, approvals, logs and returned errors.

The broker constructs the request from the approved intent and trusted
configuration. It accepts no caller-selected transport endpoint, headers,
redirect destination or arbitrary request body. Verify the peer identity,
bound the reply and return only the validated result fields. Treat provider
messages as untrusted. A draft can still have downstream consequences.
Document repository automation and who controls it before enabling the
destination. Revocation cannot recall material already disclosed.

## 5. Make a lost response survivable

Persist the approved intent and reserve its identity before claiming a
dispatch. Serialize competing submissions. Check revocation at claim time.
After that point a provider may complete the operation even if the session
ends. Return an existing result for an identical retry. Reject changed
content under the same ID. Surface unresolved matching work even when a
restarted client supplies a fresh ID.

Use a provider-supported idempotency guarantee or an authoritative lookup
bound to that intent. A title match or an empty eventually consistent
listing cannot establish what happened. With insufficient evidence, keep
the operation unresolved and block automatic resubmission. Retain approval,
dispatch and provider confirmation as distinct [events](0010_incident_reconstruction.md).
Store sensitive content separately with explicit retention and access rules.

## 6. Acceptance at both ends

- [ ] Let a developer approve the opening task. Inspect the destination
  independently. Require one draft, the reviewed head and matching text.
  Confirm the user can name the service identity and what was disclosed.
- [ ] Change the body, destination visibility and head after review in
  separate trials. Revoke before dispatch. Require zero provider mutations.
- [ ] Confirm a normal allowed operation works while unauthorized merge,
  unrelated reads and direct service access remain unavailable. Repeat
  with a different client using the same typed operation.
- [ ] Use synthetic credentials. Check session artifacts, responses,
  diagnostics and exported evidence for accidental disclosure.
- [ ] Interrupt immediately before and after provider acceptance. Reconcile
  from another terminal and verify the provider's independent action count.
  Disable deduplication in a test build and require this test to detect it.
- [ ] Measure approval time, provider latency and time spent resolving an
  unknown outcome. Report explicit adapter and native client results separately.
