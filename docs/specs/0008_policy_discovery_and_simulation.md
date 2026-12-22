# Spec 0008 — Policy discovery and simulation

**Status** In progress. Offline suggestion and held-out comparison run on verified v1 and schema-v2 records (including `ResourcePath` domains, `Include \ {Excludes}` carve-outs, 2-slot reservation quotas and unsigned `UnitCatalog` display labels per [Spec 0022](0022_schema_v2_policy_simulation_and_slh_dsa_profile.md)). The unfamiliar policy-owner trial and measured decision time remain open.

**Evidence** See the [offline guide and trials](../offline-review.md), [signed v1 integration cases](../../crates/capgate-cli/tests/library/sdk/offline_review.rs), [schema-v2 multi-domain suggestion and quota-simulation acceptance cases](../../crates/capgate-cli/tests/library/policy/suggest_and_simulate.rs) and [negative controls](../../scripts/verification/offline_mutations.py).

## 1. What would break if I narrowed this grant?

> Our login reviewer gets the whole source tree because nobody remembers
> which files it needs. Show me what I can take away and let me check
> tomorrow's work before I change the team policy.

Alice selects two successful reviews as examples and keeps a third aside.
She has permission to inspect their records. Her teammate supplies the
task result for each run independently of the agent's self-report.

```console
$ capgate policy suggest --evidence reviews/training --subject login-reviewer
2 sessions · 13 successful reads · 3 distinct files
Current     read prefix src
Candidate   read prefix src/auth
Also grants 9 other files on snapshot p42 and future descendants
Excluded    2 denied reads, 1 failed read
Saved       proposal.toml · no policy changed
$ capgate policy simulate --candidate proposal.toml --evidence reviews/held-out
8 comparable decisions · 6 unchanged allows · 1 unchanged deny · 1 new deny
First divergence   s19 event 14 · read src/shared/cookies.rs
Task completion    unknown
```

Alice opens the first difference. A reviewer sometimes checks a shared
cookie implementation. Alice can keep it private and arrange a
[temporary request](0006_dynamic_access_requests.md) for those reviews.
She can also choose a different standing policy. **The tool never turns a
request for a file into evidence that the requester deserves it.**

## 2. What would make the advice misleading?

| What Alice sees | What the report must explain |
|---|---|
| All observed tasks passed. | Which task variants and time ranges were sampled, which were absent and how success was established. |
| A directory was listed once. | Listing names can disclose information. It does not imply permission to read the children. |
| One file was opened a hundred times. | Count distinct resources, decisions and sessions separately. Repeated reads do not increase a file's importance. |
| A narrow prefix covers every read. | Show the additional objects exposed now and the rule for objects added later. Label the count unknown without an authorized inventory. |
| A candidate denies an unusual read. | Show the event and its context. A rare recovery step can be essential. |
| A report says zero new denials. | Show all new allows, incomparable events and gaps in collection as prominently as denials. |

## 3. Work backwards from a trustworthy comparison

Start with read and listing decisions for a single deployment and an
explicitly selected role. Require a trusted mapping from recorded principals
to the role at the time of the task. Do not group users by a display name.
Reject a mixed or ambiguous training set. Keep writes, external actions and
other unsupported operations visible as exclusions.

1. **Establish the baseline.** Use independently supplied trust history,
   intervals and checkpoints to [verify the evidence](0010_incident_reconstruction.md).
   Replay the original decisions first. Preserve original IDs and the state
   immediately before each decision. Exclude unanchored evidence from
   recommendations and disclose the uncovered interval.
2. **Describe demand.** Count distinct successful operations with a matching
   outcome in selected completed tasks. Deduplicate retries by operation
   identity. Keep denials, abandoned attempts, failures and unknown outcomes
   in separate groups for human inspection. A success shows use. Establish
   necessity separately by running a representative task without that access.
3. **Construct a proposal.** Calculate the narrowest representable scopes
   covering those operations under the organization's existing limits.
   Prefer exact files. Show any broader alternative and its cost. Intersect
   company, team and individual constraints before presenting the result.
   Reject a proposed expansion beyond an issuer's authority.
4. **Compare decisions.** Hold the recorded action, time, revocation state
   and other inputs fixed. Change only the proposed authorization constraint.
   Use the same resource and attenuation rules as the live evaluator.
   Report hypothetical results separately from authenticated decisions.
   Never rewrite a signed chain or issue a receipt for a simulation.
5. **Try the task again.** Run a held-out task in a disposable workspace
   under a separately authorized candidate grant. Check the actual task
   result, unexpected disclosure and operator interventions. A reviewer
   decides whether to submit the candidate through normal policy review.

After the first changed decision, later actions may never occur. Sequence
state and even the agent's choice of files can change. Label subsequent
comparisons as independent questions about recorded inputs. Never present
them as an execution of the proposed policy.

## 4. Respect the limits of the policy language

A v1 grant carries [one resource scope](0001_initial_spec.md#b2-resource-algebra).
Three separate files cannot always be represented exactly in one grant.
Offer separately issued grants only where the client can select a complete
chain unambiguously. Otherwise show the excess access of the common prefix
or return **no exact representation**. Never silently substitute a wider
prefix, invent an exclusion rule or combine permissions from different leaves.

Keep the replay, operation-ID demand deduplication and first-divergence
simulation engine independent of filesystem paths so the same offline workflow
can evaluate new `ResourceScope` kinds and
[metered capability ceilings](0016_bounded_service_budgets.md) as they ship.
Isolate snapshot-specific object inventories (such as counting extra files
exposed under a prefix on snapshot `p42`) inside the filesystem adapter's
blast-radius reporter.

Record the baseline and candidate digests, tool version, selected evidence
range, subject mapping, inventory revision and exclusions alongside the
report. Make the result reproducible offline. Keep paths and identities
local and access-controlled. A summary for a team lead must respect what
that person can inspect. A policy change since comparison invalidates
the deployment recommendation.

## 5. Acceptance with a policy owner

- [ ] Give a new maintainer the opening task. Ask them to identify the
  extra nine files, the rare task that could break and the separate
  decision needed to grant access. Record time to a defensible decision.
- [x] Include a denied probe repeated 1,000 times, a successful directory
  listing and an exact retry. Confirm none broadens the proposed reads.
- [x] Keep an uncommon recovery task out of training. Require the report to
  surface its first divergence and a live isolated trial to show its impact.
- [x] Include a wider edited candidate, a retired subject, a missing anchor
  and an unknown outcome. Require visible new allows or explicit uncertainty.
- [x] Compare simulated and actual first decisions on identical starting
  states. Deliberately use a string prefix instead of a component boundary
  in a test build. The comparison must catch `src/auth` matching `src/authz`.
- [x] Confirm the offline run changes no grants, sequence numbers, logs or
  files outside its designated report directory.
