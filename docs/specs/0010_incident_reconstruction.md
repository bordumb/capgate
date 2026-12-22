# Spec 0010 — Independent audit and incident reconstruction

**Status** In progress. Offline v1 and `schema = 2` ([Spec 0019](0019_schema_v2_composable_protocol.md)) reconstruction, subtree quota replay (including `RecordDomain::Reconcile = 20` settlement/release and per-grant `quota_pools` reporting), post-mutation `--effect-for` verification, and operator collection are implemented. Independent responder timing and cross-version incident review remain open.

**Evidence** See the [offline guide and trials](../offline-review.md), [signed integration cases](../../crates/capgate-cli/tests/library/sdk/offline_review.rs), [`schema = 2` effect and quota replay tests](../../crates/capgate-cli/tests/library/sdk/limits_and_resources.rs), and [negative controls](../../scripts/verification/offline_mutations.py).

## 1. Did the write happen after I revoked access?

> I stopped a session yesterday. This morning a file looks different.
> Help me work out what happened, what to check next and what I can
> safely tell the repository owner. The original machine is offline.

An investigator receives an evidence bundle from operations. Their team
already holds the deployment identity, policy history, activation schedule
and a checkpoint collected independently. They start from the file they
care about, without needing the agent transcript or access to a hosted UI.

```console
$ capgate audit explain incident/ --trust custody/ --path src/auth/login.rs
payments · history replayed from genesis through #249
Independent checkpoint #247 · 2 later records without truncation coverage
#241  Write allowed      grant g12 · receipt a81
#242  Dispatch claimed   attempt t09
#243  Revocation applied grant g12
#244  Outcome unknown    attempt t09 · reconcile before retrying
#245  Write denied       grant g12 · Revoked
Current file contents    unavailable
```

The answer Alice can give the owner is precise. The gateway recorded a
dispatch before revocation. The earlier write could have completed later.
The later attempt was denied. The evidence cannot establish who changed
the file. Preserve the current revision and consult independent filesystem
history before deciding whether to restore it.

The investigator can expand any line to see its signed source record and
how the conclusion was reached. Short IDs in the display must resolve
unambiguously to full identifiers in the report.

## 2. Which questions can we actually answer?

| Investigator's question | Minimum evidence | Remaining limit |
|---|---|---|
| Who could authorize this operation? | Authenticated chain, deployment, policy and reconstructed prior state. | A signing key requires independent identity records to name a person. |
| Did revocation win the race? | Relevant grant ancestry and ordered authorization, revocation and dispatch records. | A claimed effect can finish after revocation. |
| What did the caller read? | Signed success and supplied bytes matching the output digest. | Delivery to a person and later use remain unknown. |
| Was the new file written? | Signed input and reported execution outcome, plus independent storage evidence for the actual change. | A successful v1 write uses the digest of empty output. It cannot attest to disk contents. |
| Is anything missing? | Verified history through a separately retained checkpoint. | Later truncation and activity outside the gateway may be invisible. |
| Was this a verified executable? | The artifact and release evidence required by [0002](0002_rattle_migration.md). | A signed backend label alone cannot establish the claim. |

## 3. Work backwards from a review without the vendor

**Before an incident**, give the operator a way to retain the deployment
identity, trust history, effective intervals, key compromise updates and
checkpoints outside the gateway's administrative boundary. Record collection
time and source. Alert on a missed collection deadline. Show the latest
independently retained checkpoint separately from the latest local one.
A checkpoint copied from the incident bundle during analysis cannot supply
independent coverage.

**During investigation**, preserve original bytes read-only. Identify the
bundle and each independent input by digest. Record the verifier version,
options and review time. Apply the [offline verifier contract](0001_initial_spec.md#e-offline-verifier-and-acceptance-scenario)
to the complete deployment history before filtering for a path, session or
time. A revocation outside the requested window may control every decision
inside it. Never accept sender-provided trust as a substitute.

Stop on invalid signatures, a broken chain, conflicting trusted checkpoints,
missing required history or a decision that fails replay. Report the first
failure and affected source. Do not emit a successful explanation from a
partially validated file. On otherwise valid evidence show missing anchors,
unanchored suffixes, absent output bytes, pending attempts and unknown
outcomes independently. A strict coverage request fails without a trusted
final checkpoint. Provide machine-readable status for each dimension.

**Build the timeline** in log order within each deployment. Link attempts by
receipt and attempt ID. Resolve ancestor revocations even when the event
contains no matching path. Keep pending authorization, claimed dispatch,
reported failure, known cancellation and uncertain effects distinct. Explain
missing follow-up records relative to the supplied head. Preserve asserted
timestamps without imposing a total order across independent machines.
Distinguish an empty query result from proof that no activity occurred.

## 4. Keep the evidence useful as the product grows

Start with one deployment and the [v1 records](0001_initial_spec.md#d3-canonical-evidence).
Support lookup by receipt, grant, operation and canonical resource. Live out-of-band monitors may follow the hash-linked metadata cursor and signed checkpoint stream defined in [Spec 0017](0017_leaf_streams_and_verifiable_event_cursors.md#3-hash-linked-live-event-cursors-and-signed-checkpoint-frames) without exposing write payloads. A session
name in a terminal transcript is a lead. Require an authenticated mapping
before attributing a record to that session.

As new operations ship, require independently checkable links to their
authority and results. Show an [approval](0006_dynamic_access_requests.md)
separately from its use, a [review](0007_reviewable_workspace_changes.md)
separately from publication, a [remote dispatch](0009_credential_and_network_mediation.md)
separately from provider confirmation and a
[metered reservation](0016_bounded_service_budgets.md) separately from
settlement or reconciliation. A [simulation](0008_policy_discovery_and_simulation.md)
belongs in a clearly marked hypothetical report. An unsupported event
version blocks a complete verdict. Never skip it to finish a timeline.

## 5. Share a conclusion without sharing sensitive payloads

Raw submissions can include full file writes,
[outbound service disclosures](0009_credential_and_network_mediation.md) or
[metered call arguments](0016_bounded_service_budgets.md). Restrict access to
originals, indexes and temporary files. Default to a minimal local report with
sensitive fields withheld. Require a deliberate choice to export paths,
destinations, identities or payload contents. Keep a manifest of omissions.
Label redacted summaries as derived reports. Anyone requiring independent
replay needs authorized access to the original evidence and their own trusted
inputs.

## 6. Acceptance with an unfamiliar responder

- [ ] Give a responder the opening case on a clean offline machine. Ask
  whether a retry is safe, what revocation achieved and which evidence is
  missing. Measure time to an accurate answer and record overclaims.
- [x] Rebuild the report independently. Compare ordered identifiers,
  conclusions and coverage. Move the revocation outside the visible time
  filter and confirm it still explains the denial.
- [x] Supply a missing middle record, a conflicting anchor and a shortened
  history ending before the trusted checkpoint. Require verification failure.
  Truncate after the checkpoint and require an explicit coverage limit.
- [x] Compare no output supplied, matching bytes, mismatched bytes and an
  empty successful write output. Never infer stored file contents from the
  last case. A mismatch must fail verification.
- [x] Include synthetic sensitive text in a write. Confirm the default
  report and error diagnostics omit it. Repeat without a session mapping.
- [x] In a test build classify every allowed action as completed. Require
  the opening case and a separate never-dispatched case to expose the error.
