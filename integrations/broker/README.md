# Local approval and budget pilot

Alice can request one file beyond her standing scope. An owner reviews the
exact request and signs a decision. A separate issuer installs the permission.
Alice must perform a fresh read. The same broker handles an approved disclosure
and a two-person exception to a quantitative limit.

This is a local, cooperative experiment for [0006](../../docs/specs/0006_dynamic_access_requests.md),
[0009](../../docs/specs/0009_credential_and_network_mediation.md) and
[0016](../../docs/specs/0016_bounded_service_budgets.md). Its own Cargo workspace,
pinned grant tree, signature roles and journal are separate from v1. It uses
synthetic identities and a controlled SQLite provider. Keep real secrets,
private content and live repositories out of the pilot.

## See the entire workflow

Use a Unix host with Rust and the workspace dependencies in the local Cargo
cache. Start in `integrations/broker`. All example directories must be new.
The examples create private files in a temporary directory.

```sh
cargo build --offline --locked
pilot="$PWD/target/debug/capgate-broker-lab"
work="$(mktemp -d)"
d="$work/demo"
"$pilot" demo "$d"
"$pilot" audit "$d/evidence.jsonl" "$d/policy.json" "$d/anchor.json" --require-final-anchor
```

The demo replays 32 signed events. The first read remains denied. A fresh
read succeeds, the session closes and the added authority becomes unusable.
The fixture accepts one draft before its reply is lost. A reopened broker
recovers the result by idempotency key. Two leads approve a six-target restart
against a separate pool. A second lost reply deliberately leaves 150 rows
reserved against both the child and its shared 200-row parent.

Resolve that last operation from another process and export a new prefix.

```sh
"$pilot" status "$d" unresolved
"$pilot" reconcile "$d" unresolved
"$pilot" export "$d" "$work/after"
"$pilot" audit "$work/after/evidence.jsonl" "$d/policy.json" "$work/after/anchor.json" --require-final-anchor
```

The same 150 rows move from unresolved to settled. Remaining capacity stays
at 50. An earlier anchor cannot certify the later export. Treat the generated
policy and anchor as local examples. An investigator needs a trusted policy
and the latest independently retained anchor from outside the export.

## Try a temporary read

The following convenience commands run as the trusted lab operator and can
access **all** synthetic roles. Never give this directory to an agent.

```sh
s="$work/session"
"$pilot" init "$s"
"$pilot" submit "$s" s17 first 1 "$s/payments.json"  # expected failure, Scope
"$pilot" request "$s" s17 r82 "$s/payments.json" "Compare the login callback"
"$pilot" inspect "$s" r82
```

Both `request` and `receive … request` show the stored request, including
the original note when another click coalesces into the same request.
Use `inspect` for its current approval status. Check the session,
requester, snapshot, exact path, deadline in Unix seconds
and untrusted note. Paste the displayed review digest after checking them.

```sh
read -r reviewed_digest
"$pilot" vote "$s" r82 owner approve "$reviewed_digest"
"$pilot" install "$s" r82
"$pilot" use "$s" r82 fresh 1
"$pilot" revoke "$s" s17
"$pilot" use "$s" r82 again 2  # expected failure, Revoked
```

To approve less time, replace `approve` in either voting interface with
`approve-until=UNIX_SECONDS`. Choose an absolute time at or before the
displayed request deadline. The earliest affirmative deadline wins. Inspect
`effective_deadline_unix_s` after voting. The signed request keeps its original
deadline. Delivery and installation consume time and never reset the clock.

A signed request or operation ID includes its session, such as
`s17:r82` or `s17:fresh`. The operator shortcuts accept bare names only
when a single session owns that name. An ambiguous lookup fails. Revocation
orders for an approval always require its full ID. [Isolation tests](tests/isolation.rs)
reuse both IDs across sessions and replay their separate results.

The [read-only projection](src/journal/inspection.rs) backs `inspect` and
`status`. It replays a consistent journal snapshot without loading a signing
key or recovering pending or claimed attempts. A live result can change
after that snapshot. The first access has no side effect on the approval queue. A request has a
ten-minute deadline in this CLI. Delivery consumes that time. A reviewer
can decline, and the requester can cancel. In the two-of-three routes each
reviewer gets one vote. One refusal leaves both other reviewers able to
approve. A second refusal ends the request. Issuance and installation
are independently durable. Retry installation after interruption. Status
`Used` for a one-shot approval means consumed at authorization. Inspect
the separate operation result before concluding that an effect happened.

## Withdraw authority from a separate terminal

The policy pins a dedicated deployment-wide revocation issuer. Its key must
be distinct from the receipt signer and every configured actor, including
each component of a composite key. The operator shortcut `revoke` loads this
issuer key. To keep it outside the lab host, move it to the issuing terminal
and send only a signed order.

```sh
r="$work/withdrawal"
"$pilot" init "$r"
mv "$r/roles/revoker" "$work/revoker"
"$pilot" client sign-revoke "$r/policy.json" "$work/revoker" session s17 "$work/order"
"$pilot" receive "$r" revocation "$work/order"
```

The target is a session, grant, approval or key ID in the pinned policy
and journal. The [order](src/revocation.rs) binds deployment, policy,
issuer key ID, target kind and identifier, a nonzero random order ID and
issuance time. A first submission must be within 30 seconds of the pilot
clock. An identical retry returns the original record number even after
restart or expiry. A reused order ID with changed bytes fails. A new order
for an existing tombstone records an acknowledgement with
`newly_revoked=false`. Startup and offline replay verify the issuer proof
separately from the host receipt. Old pilot policies lacking this issuer
and unsigned revocations fail closed. Recreate synthetic labs after upgrading.

## Bind a draft to an accepted edit

The pilot's [managed revision tests](tests/managed.rs) use the same
[session review store](../sessions/src/review/accepted.rs) as the private
editing pilot. Both `demo` and `init` start with a synthetic workspace in
`managed/`, edit a file, freeze its review and apply an automated decision
on the known fixture. A dedicated synthetic reviewer signs that choice.
The provider rechecks its signature against the workspace pin before using
the accepted revision. Bootstrapping still trusts the operator's store.
Use a fresh pilot store after upgrading from unsigned edit decisions.

To reference an existing, operator-owned test workspace instead, supply the
decision request ID that **applied** its current revision and the controlled
provider's 40-character lowercase commit ID. For example, after `demo`

```sh
"$pilot" init-managed "$work/bound" "$d/managed" accepted-login aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
"$pilot" request "$work/bound" draft q91 "$work/bound/draft.json" "Check the accepted revision"
"$pilot" inspect "$work/bound" q91
```

The command accepts an existing applied decision only. It cannot apply
a pending change. A dedicated publisher signs the editing workspace ID,
session, decision request, review, accepted revision and full snapshot digest
together with the service destination, visibility, branch and head. The
policy pins the workspace and the complete publisher key. The adapter
resolves the key ID through the trusted publisher role on admission,
provisioning and replay. A request cannot supply a public key or suite.
The [hybrid role tests](tests/signatures.rs) cover key separation. Revoking that key blocks
unclaimed publications. The disclosure reviewer sees the signed association
and the entire outgoing text before deciding.

At execution the provider checks the [signed mapping](src/adapters/publication.rs)
against a fresh accepted head, including the reconstructed manifest and
published bytes. The session store holds a write reservation until the
provider has committed its own conditional effect. The provider checks its
current visibility, revision and head in that second transaction. A later
local edit cannot erase an already completed effect. Reconciliation uses
the provider's stored result for the original key.

The operator asserts which remote commit corresponds to the local revision.
The fixture does no Git object conversion and contacts no remote repository.
Offline replay checks the publisher's signature and signed evidence. Only
the live controlled adapter checks both stores. Trust in the publisher's
association and the host's account of execution remains necessary.

## Use separate signing terminals

This walkthrough exercises the portable file protocol. In a deployment,
each role needs exclusive custody of its own key and an independently pinned
copy of the policy. The pilot's operator generates all synthetic keys. The
separate CLI processes below demonstrate which files each command needs.
They do not demonstrate OS isolation. Keep the review and decision files
private, including in transit.

```sh
lab="$work/publication"
"$pilot" init "$lab"
policy="$lab/policy.json"
mv "$lab/roles/alice" "$work/caller"
mv "$lab/roles/owner" "$work/reviewer"
"$pilot" client propose "$policy" draft "$work/caller" q91 "$lab/draft.json" "Review" "$work/request"
"$pilot" receive "$lab" request "$work/request"
"$pilot" client review "$policy" "$work/request"
```

The reviewer checks the full outgoing body, principal, tenant, repository,
visibility, base, revision and exact commit. A live publication could trigger
notifications or automation. The controlled fixture has neither.

```sh
read -r reviewed_digest
"$pilot" client decide "$policy" "$work/request" owner "$work/reviewer" approve "$reviewed_digest" "$work/vote"
"$pilot" receive "$lab" decision "$work/vote"
"$pilot" install "$lab" q91
"$pilot" client sign-use "$policy" "$work/request" "$work/caller" publish 1 "$work/action"
"$pilot" receive "$lab" action "$work/action"
"$pilot" status "$lab" publish
```

The provider commits its precondition check, exact outgoing bytes and
idempotency result together. Repeating the same signed action returns
only its existing receipt. `--drop-reply` on the operator's `use` or
`submit` command simulates a lost provider reply. Expect a nonzero exit
with code `-32006` in the CLI JSON response. Use `reconcile` with the
operation ID. Absence alone leaves the result unknown. A provider returning
different request bytes for that key yields `ProviderConflict`. The broker
keeps the reservation until an authoritative result matches the original
call. Revocation cannot recall an accepted disclosure.

To try the same flow with a metered operation, use session `cluster` and
`restart.json` in a new lab, then obtain decisions from both `owner` and
`lead`. Session `analytics` uses `query.json`. The unit and quantity come
from the typed call. There is no cost flag.

## Evidence and trust

- [Authority](src/authority.rs) pins the deployment, policy revision,
  named grant nodes, resources, role keys, deadlines and route. All keys
  use the same suite as the pinned host, with disjoint component keys.
  The demo uses Ed25519 compatibility keys. The grant tree is configured
  out of band. Persistent signatures use a dedicated broker transcript.
  Previous pilot records signed with the IPC transcript fail verification.
  [Hybrid role tests](tests/signatures.rs) check rejection in both directions
  and independently verify an actual request and supplemental issuance.
  Each supplementary issuance independently signs the complete
  request, origin, issuing pool and threshold decisions. This pilot issues
  no v1 delegation or CPGE frame.
- [Commitments](src/commitment.rs) bind the pinned suite, object type
  and payload length before hashing the exact canonical bytes. This applies
  to journal links, approvals, receipts and dispatch keys. The ML-DSA-87
  suite stores SHA-384 with 16 zero padding bytes. The other two suites use
  SHA-512. Use a fresh pilot store and regenerate requests and anchors.
  Older unframed commitments are incompatible.
- [State](src/state.rs) orders revocation, approval, authorization and
  dispatch in one [journal](src/journal.rs). The store needs a private,
  stable operator directory, a trusted host clock and a single writer.
  A changed policy requires separate migration. There is no live policy
  rotation or protection against rollback of the entire store by its owner.
  [Uncertain reads](tests/isolation.rs) block matching retries in the
  requesting session. A pending mutation or disclosure blocks matching
  calls across sessions. One-shot approvals debit their own issuing branch, including every
  metered ancestor named in the immutable policy.
- [Adapters](src/adapters.rs) own operation syntax, pricing and exact
  destinations. The [provider fixture](src/adapters/fixture.rs) executes
  SQL reads, updates simulated restart counters and stores controlled
  drafts. Its service key lives outside signed requests, decisions and
  evidence. The operator controls the provider and its database. No HTTP,
  native client, network isolation or private account integration is claimed.
- [Offline replay](src/journal/audit.rs) checks canonical bytes, signatures,
  prior hashes, derived charges, authority, decisions and allowed transitions
  from genesis. An additional independent accounting fold walks parent links
  to verify every debit. Host times, availability, execution and provider
  observations remain signed host assertions. The offline command accepts
  an optional anchor and withholds totals unless `--require-final-anchor`
  matches the exact head. It accepts inputs up to 64 MiB each.
- Raw evidence contains exact arguments and notes. Restrict it to the
  operator and designated reviewers for the test, then retire the entire
  temporary directory under the operator's retention policy. The derived
  report omits payloads and notes but retains IDs, commitments, units and
  timing. Treat it as sensitive metadata.

## Local acceptance

Run from this directory.

```sh
cargo fmt --all --check
cargo test --offline --locked
cargo clippy --offline --locked --all-targets -- -D warnings
python3 check_mutations.py
cargo build --offline --locked
python3 measure_pilot.py
```

At `8d0fa3a`, 65 integration tests and 3 unit tests passed on macOS ARM64.
The prior 41 integration tests ran in the
Alpine Linux ARM64 guest at `2dce97b`. The [two-process decision race](tests/cli.rs) exercised concurrent
cancellation and approval. Cancellation survived reopen and offline replay.
Six paired controls passed
on the intact source and failed as expected in isolated mutated copies.
[The mutation runner](check_mutations.py) checks the named test result so a
compile failure cannot pass as evidence.

| Test area | Observed coverage |
|---|---|
| [Requests and installation](tests/approval.rs) | Exact scoped reads, fresh use after denial, deadline, cancelled or rejected decisions, changed reviewer, restarts between phases, original and supplementary revocation. Removing the origin dependency breaks the queued-read test. |
| [Revocations](tests/revocation.rs) | Issuer isolation, changed targets, freshness and retry across restart. A [journal test](src/journal.rs) independently re-signs an altered record with the valid receipt key and requires rejection. |
| [Budgets](tests/meter.rs) | Constructors reject malformed meters. [Checked projections](src/ledger.rs) reject missing, overflowing or inconsistent balances before changing any ancestor. Both domains use the same two-of-three engine. Removing ancestor debits breaks the 120 + 100 sibling test. Releasing unknown outcomes breaks the 150 + 100 recovery test. |
| [Accepted changes](tests/managed.rs) | Frozen and discarded decisions, altered published bytes, publisher substitution or revocation, a concurrent publisher and recovery after a newer apply. Removing the live head check breaks the stale-revision test. |
| [Independent adapters](tests/independent.rs) | Separate call types and providers exercise a SQL page and an in-memory scheduler. Both go through standing denial, approval, reservation, reply loss, exact retry, reconciliation and anchored replay. |
| [Remote fixture](tests/provider.rs) | Changed publication bytes, head or visibility, wrong key, endpoint rejection, separate provider counts, provider conflicts and response loss. Replacing stable keys with per-invocation keys breaks both provider deduplication and recovery. |
| [Persistence](tests/storage.rs) | Pinned policy, competing writer, one clock sample per review transition, changed authorization before claim, failed outcome transaction and conflicting installation. |
| [Terminals](tests/cli.rs) | Separate signed files, matching caller and reviewer details, independently checked provider bytes, synthetic service key scans, fresh read, lost metered reply, sibling overdraft denial and offline review with the live stores removed. |

[Five automated trials](measure_pilot.py) on macOS ARM64 at `8d0fa3a`
with a debug build gave median wall times of 13.5 ms to request, 10.3 ms
to inspect, 11.9 ms to sign and accept the vote, 13.8 ms to install,
23.4 ms to dispatch and lose the reply and 18.7 ms to reconcile. Each number includes process startup
and journal replay. These timings exclude human waiting and live network
latency. The pilot has no native client measurements.

Open gates include review by unfamiliar people, mounted filesystem and
held-descriptor behavior, production service isolation, independent Git
mapping verification and production v1 and Rattle qualification.
The v1 gateway continues to refuse these new operations.
