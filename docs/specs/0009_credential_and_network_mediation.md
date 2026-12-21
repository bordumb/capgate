# Spec 0009 — Credential and network mediation

**Status** In progress. A controlled local provider accepts one typed
publication bound to a current workspace revision, a signed local edit
decision and a separate signed disclosure approval. Human review, production
service isolation and native client qualification remain open. Existing v1
grants authorize no network effects.

**Evidence** The [provider checks](../../integrations/broker/tests/managed.rs)
reject a corrupted edit signature before using the revision.
[Managed revision binding](../../integrations/broker/README.md#bind-a-draft-to-an-accepted-edit),
[issuer-signed revocation tests](../../integrations/broker/tests/revocation.rs),
[provider tests](../../integrations/broker/tests/provider.rs),
[terminal and provider byte checks](../../integrations/broker/tests/cli.rs)
and [local measurements and mutation results](../../integrations/broker/README.md#local-acceptance)
exercise the explicit pilot. The [Linux broker trial](../linux-broker-trial.md)
covers a static caller and a controlled local service. No live forge or
native client was used. Disclosure checks search the fixture files, normal
and rejected command output, diagnostics and exported evidence for the
synthetic service key in raw, hexadecimal and decimal array encodings.
These checks cannot rule out partial leaks or other representations.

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
to read a private file may still lack permission to share it with an external
service. Service credentials alone cannot settle that question.

Following [Spec 0000 §5](0000_design_philosophy.md#5-put-complexity-where-it-can-be-solved-once),
separate the reusable brokered-effect contract from the first Git-forge
adapter:

- **Reusable brokered-effect contract.** Bind the session to a configured
  provider, tenant, canonical destination identity, service principal and
  typed operation; display names are hints. Prepare a canonical intent binding
  the deployment, session, originating grant, destination, operation ID,
  expiry and validated adapter payload, rejecting extra fields or unexpected
  encodings. Whenever local read authority does not imply external disclosure
  authority for that destination, present the exact outbound payload (after
  any adapter transformation) to a reviewer with disclosure authority; any
  changed byte, destination or precondition requires a fresh decision. Recheck
  grant, reviewer authority, expiry and destination before dispatch, and
  enforce mutable remote preconditions atomically at the provider's point of
  execution rather than through check-then-act lookups.
- **First adapter (`git-forge.open-draft`).** Scope the initial release to one
  preconfigured repository destination, a controlled service fixture and a
  single `open-draft` operation. Its adapter payload binds the trusted
  publication mapping (`expected_revision` and immutable `head` commit),
  permitted repository visibility, `base`, `draft = true` and exact plain-text
  `title` and `body`. Keep creating a draft distinct from pushing a branch,
  editing an existing draft, merging or changing repository settings. A live
  forge integration must satisfy the exact same adapter contract.

Define a new versioned service resource, signed intent, attenuation rules and
replay evidence. Delegate only subsets of destinations and operations with
equal or shorter lifetimes. Preserve the
[separation of authorization and execution](0001_initial_spec.md#d2-state-and-dispatch).
Do not encode URLs as filesystem paths or reinterpret an existing write bit.
When a brokered operation allows standing repeatable calls under a quantitative
ceiling rather than per-call human disclosure review, compose
[metered capabilities](0016_bounded_service_budgets.md) instead of adding
provider-specific counters to the broker.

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

Checked items refer to the controlled service. The pilot signs an association
between an accepted snapshot and a configured destination. It cannot prove
that a remote Git commit contains those bytes.

- [ ] Let a developer approve the opening task. Inspect the destination
  independently. Require one draft, the reviewed head and matching text.
  Confirm the user can name the service identity and what was disclosed.
- [x] Change the body, destination visibility and head after review in
  separate trials. Revoke before dispatch. Require zero provider mutations.
- [ ] Confirm a normal allowed operation works while unauthorized merge,
  unrelated reads and direct service access remain unavailable. Repeat
  with a different client using the same typed operation.
- [x] Use synthetic credentials. Check session artifacts, responses,
  diagnostics and exported evidence for accidental disclosure.
- [x] Interrupt immediately before and after provider acceptance. Reconcile
  from another terminal and verify the provider's independent action count.
  Disable deduplication in a test build and require this test to detect it.
- [ ] Measure approval time, provider latency and time spent resolving an
  unknown outcome. Report explicit adapter and native client results separately.
