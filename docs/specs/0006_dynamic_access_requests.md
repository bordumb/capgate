# Spec 0006 — Dynamic access requests

**Status** In progress. Core cryptographic cross-branch revocation dependencies (`Hop.version = 3`), authenticated `capgate access` request/inspect/approve/deny/cancel/install workflows (single-key and `ThresholdV1` quorum), and domain-blind multi-chain `CapabilityKeyring` routing are complete ([Spec 0021](0021_cross_branch_revocation_dependencies_and_elevation.md)). Mounted held-descriptor revocation on FUSE views and timed two-person unfamiliar-user trials remain open.

**Evidence** [Cross-branch `Hop.version = 3` and `capgate access` acceptance tests](../../crates/capgate-cli/tests/library/linked_grants/access_requests.rs) verify v3 delegation chains tethered via `TombstoneDependency`, asymmetric fate sharing across `Tx1`, `Tx2` and offline `verify-receipt` replay, single-key and `ThresholdV1` approvals, and multi-chain routing across `FsPath` and `ResourcePath`. [Local walkthrough and mutation results](../../integrations/broker/README.md#local-acceptance),
[issuer-signed revocation tests](../../integrations/broker/tests/revocation.rs),
[approval and revocation tests](../../integrations/broker/tests/approval.rs)
and [separate terminal tests](../../integrations/broker/tests/cli.rs)
cover the controlled fixture. Requester and reviewer both see the exact
operation and requested deadline. A signed approval can shorten the window.
Inspection reports the earliest approved deadline. The tests cover delayed
delivery, reopen, dispatch at expiry and replay. The pilot signs a separate route over its own
pinned policy. It does not issue or install a v1 delegation chain.
The commands below remain the proposed
product interface. Multi-party approvals may also co-sign bounded delegation hops directly using stateless `ThresholdV1` quorum keys ([Spec 0018](0018_threshold_quorum_keys.md)). Existing grants and denials keep their v1 meaning.

## 1. Keep the review moving

> My reviewer found a problem in the login flow. It needs one file from
> the payments team. Let the owner decide without giving the reviewer
> the whole repository or making me restart the review.

Alice starts a session limited to `src/auth`. A read of
`src/payments/stripe.rs` returns permission denied. The original operation
finishes promptly. The developer sees a choice in a trusted side panel.

```text
Session s17 · payments · Alice
Read src/payments/stripe.rs
Outside the current grant
[Request access] [Dismiss]
```

Alice chooses **Request access** and explains what she needs. The payments
owner sees the request in a separate, authenticated interface.

```text
Alice requests a read for session s17 in payments
Snapshot p42 · src/payments/stripe.rs · exact file
Requester's note    Compare the callback with the login flow
Expires             14:15 UTC or when the session ends, whichever comes first
[Allow for 15 minutes] [Allow for 5 minutes] [Deny]
```

After approval, the session reports that access is active. A **fresh**
ordinary read succeeds. The next file in that directory remains private.
Another session belonging to Alice gains nothing. After expiry the same
read fails again, including through an already open handle.

The terminal equivalent works without a dashboard. The first two commands
run in Alice's control terminal and the last two run as the owner.

```sh
capgate access request s17 --read src/payments/stripe.rs --reason "Compare callbacks"
capgate access status r82
capgate access inspect r82
capgate access approve r82 --duration 5m
```

## 2. Work backwards from the awkward cases

| User surprise | Design consequence |
|---|---|
| A directory scan sent 500 alerts. | A denial stays a denial. Only an explicit request enters the approval queue. Coalesce identical pending requests and rate-limit per requester and session. |
| The agent said a manager approved it. | Display the authenticated approver and signed grant status outside the agent conversation. Treat the reason as untrusted text. |
| The owner clicked allow but the next read failed. | Distinguish approval, issuance and installation. Show which step failed and a safe retry action. |
| The owner was away. | Expire unanswered requests, let Alice cancel and let the rest of the session continue. Never block a filesystem call waiting for a person. |
| The permission outlived the task. | Bound the deadline to the approved interval, issuer authority and session lifetime. Delivery delays consume that interval. |
| A user cannot tell why access was refused. | Distinguish an unsupported operation, a policy prohibition, a requestable resource and an unavailable approval service without confirming a private file exists. |

## 3. The smallest useful grant

Start with one existing, immutable snapshot and a temporary read of one
canonical file. No writes, wildcard approvals, parent listing, automatic
renewal or delegation by the recipient. Offer only durations the owner
can authorize. Route requests using trusted resource ownership rules.
The requester cannot supply the approver, issuer key or mapping. Require
separate requester and approver identities in this first deployment.

An **Allow once** button is deliberately absent. A single `cat` may generate
several authorized reads for attributes, open and data. Before adding
single-use access, define what consumes it, how competing readers are
serialized and what interruption or an unknown outcome means. Demonstrate
that a retry cannot consume or deliver the same entitlement twice.

### Authority across branches

A grant for `src/auth` cannot delegate access to `src/payments`. Obtain a
new signed leaf from a separately authorized issuing branch using the
[delegation rules](0001_initial_spec.md#a3-delegation-and-proof-of-possession).
Never edit or broaden the original chain. Refuse issuance if there is no
authorized branch, a hop limit would be exceeded or the snapshot changed.

The session adapter needs an explicit extension to route an exact resource
to the supplemental leaf. Each request uses one complete chain, key and
sequence stream. Never combine bits from different chains. Reject ambiguous
routes. For filesystem mounts, publish only the additional synthetic directory
ancestors needed for traversal; non-filesystem adapters route by their own
canonical resource identity without synthetic hierarchy nodes. Remove the
route on expiry, cancellation, session closure or revocation. Never expose the
private key to the client.

An independent issuer branch will not automatically inherit revocations
from Alice's original branch. Before enabling this feature, require a
durable dependency between the supplemental grant and the original session
authority. Check both at authorization and dispatch under the same ordering
as revocation. Bind the dependency into versioned, replayable evidence.
Keep this cross-branch dependency rule resource-agnostic so
[brokered service disclosures](0009_credential_and_network_mediation.md) and
[threshold-approved metered calls](0016_bounded_service_budgets.md) reuse the
same mechanism rather than inventing parallel approval engines. Refuse the
feature where that dependency cannot be enforced. A background job that
eventually revokes related leaves cannot provide this guarantee.

## 4. Make the decision recoverable

Bind a request ID to the deployment, requester, session, original authority,
exact canonical resource, operation, adapter-specific state preconditions
(such as immutable snapshot `p42` for the first filesystem release), latest
permissible deadline, policy revision and intended recipient key. Keep the
note out of the authority calculation. Record who decided, when, which request
revision they saw and the final deadline. A changed request needs a fresh
decision.

```text
pending → denied | cancelled | expired | approved
approved → issuing → issued → active
active → expired | revoked | session ended
```

Serialize competing decisions. Recheck authority, policy, session liveness
and deadlines before issuing and installing. An identical retry retrieves
the recorded state. A lost reply shows unconfirmed status until reconciled.
Do not mint a second leaf on a retry. If issuance succeeded but installation
failed, account for the outstanding key and retire the grant safely.

Keep requests, approvals, grants, installations and actual reads distinct
in the audit view. Preserve the original denial. Never silently rerun the
operation that prompted a request. Approval authorizes a future attempt.

## 5. Acceptance from a clean session

- [ ] Have an unfamiliar developer complete the opening task with a second
  person as owner. Measure time to request, time waiting for a human and
  time from approval to the first successful read separately.
- [x] Show the exact resource and deadline to both parties. Confirm the
  sibling file, another session and the parent listing remain unavailable.
- [x] Exercise a denied request, duplicate click, simultaneous cancel and
  approve, changed snapshot, changed approver role and delayed delivery.
  Require one durable result and no stale installation.
- [ ] Revoke the original branch while the added leaf is active. Check fresh
  reads, a held descriptor, a queued dispatch and restart. Also revoke only
  the added leaf and confirm the original grant still works.
- [x] Interrupt each transition. Independently reconstruct the authority for
  a successful read and distinguish an approved request that was never used.
- [x] Disable the dependency check in a test build. Require the original
  branch revocation test to fail before treating the design as qualified.
