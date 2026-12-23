# Spec 0034 — Connector files, a connector SDK, and a trial between them

**Status** In progress. Declarative `[http]` connectors, subprocess `[program]` connectors + `@capgate/sdk`, CLI/offline-audit wiring, Stripe & Kubernetes examples, live disposable `kind` Kubernetes verification, live Stripe test-mode verification (including lost-reply multi-refund reconciliation and offline cost audit), and the two-order comparative trial are implemented and verified (selecting §5.4 Row 1: files as default, SDK kept small for imperative/non-HTTP services). Short-lived logins and reply rules were added after the trial ([§4.4](#44-additions-after-the-trial)) and are verified against the local fake service and real services. Two connectors with reply rules have completed real actions, in Shippo test mode and a Slack test workspace, each including one whose reply was lost. Three connectors with short-lived logins have done the same on Google Calendar, BigQuery and Google Classroom. Remaining gate: human-owner afternoon validation (§5.2.3, §7).

**Evidence** Verified by integration ([budgets.rs](../../crates/capgate-connector/tests/integration/budgets.rs), [containment.rs](../../crates/capgate-connector/tests/integration/containment.rs), [definitions.rs](../../crates/capgate-connector/tests/integration/definitions.rs), [live_stripe.rs](../../crates/capgate-connector/tests/integration/live_stripe.rs), [live_refusals.rs](../../crates/capgate-connector/tests/integration/live_refusals.rs) (16 connectors, each refused by its real service because the secret is made up, 23 December 2026), [live_accounts.rs](../../crates/capgate-connector/tests/integration/live_accounts.rs) (real actions and a lost reply on Stripe test mode, Shippo test mode, a Notion test page, an Airtable test base, a Slack test workspace, a GitHub test repository, a Google calendar, a BigQuery project and a Google Classroom class, 23 December 2026), [test_connector_limits_live.py](../../scripts/verification/test_connector_limits_live.py) (forbidden actions with real credentials on Shippo, Notion, Airtable, Slack, GitHub, Google Calendar, BigQuery and Google Classroom: each service showed only the one permitted action, 23 December 2026), [logins.rs](../../crates/capgate-connector/tests/integration/logins.rs), [replies.rs](../../crates/capgate-connector/tests/integration/replies.rs), [mcp_proxy.rs](../../crates/capgate-connector/tests/integration/mcp_proxy.rs) and [shipped_examples.rs](../../crates/capgate-connector/tests/integration/shipped_examples.rs)), [sdk.test.mjs](../../packages/sdk/test/sdk.test.mjs), [sigv4.test.mjs](../../examples/connectors/aws-s3-copies/sigv4.test.mjs) (the signatures AWS publishes), [add-note.test.mjs](../../examples/connectors/notion-notes/add-note.test.mjs), [test_connectors_kind.py](../../scripts/verification/test_connectors_kind.py), [test_connectors_stripe.py](../../scripts/verification/test_connectors_stripe.py) (`--self-test` and live `api.stripe.com` test-mode execution), [connector_files_vs_sdk.md](../trials/connector_files_vs_sdk.md), `capgate connector test` across [stripe-refunds.toml](../../examples/connectors/stripe-refunds/stripe-refunds.toml) (16/16), [kubernetes-file/kubernetes.toml](../../examples/connectors/kubernetes-file/kubernetes.toml) (32/32), [kubernetes-sdk/kubernetes.toml](../../examples/connectors/kubernetes-sdk/kubernetes.toml) (32/32), and, against the local fake service, [github-pull-requests.toml](../../examples/connectors/github-pull-requests/github-pull-requests.toml) (16/16), [digitalocean-servers.toml](../../examples/connectors/digitalocean-servers/digitalocean-servers.toml) (16/16) and every check for [aws-s3-copies](../../examples/connectors/aws-s3-copies/aws-s3-copies.toml), [cloudflare-dns](../../examples/connectors/cloudflare-dns/cloudflare-dns.toml), [pagerduty-incidents](../../examples/connectors/pagerduty-incidents/pagerduty-incidents.toml), [jira-issues](../../examples/connectors/jira-issues/jira-issues.toml), [slack-messages](../../examples/connectors/slack-messages/slack-messages.toml), [notion-notes](../../examples/connectors/notion-notes/notion-notes.toml), [google-calendar-events](../../examples/connectors/google-calendar-events/google-calendar-events.toml), [microsoft-calendar-events](../../examples/connectors/microsoft-calendar-events/microsoft-calendar-events.toml), [airtable-rows](../../examples/connectors/airtable-rows/airtable-rows.toml), [bigquery-reports](../../examples/connectors/bigquery-reports/bigquery-reports.toml), [salesforce-leads](../../examples/connectors/salesforce-leads/salesforce-leads.toml), [zendesk-tickets](../../examples/connectors/zendesk-tickets/zendesk-tickets.toml), [shippo-labels](../../examples/connectors/shippo-labels/shippo-labels.toml), [contentful-drafts](../../examples/connectors/contentful-drafts/contentful-drafts.toml), [google-classroom-drafts](../../examples/connectors/google-classroom-drafts/google-classroom-drafts.toml), [medplum-tasks](../../examples/connectors/medplum-tasks/medplum-tasks.toml).

A connector lets an agent use an outside service within limits its owner set. This
specification defines two ways to build one: a short file, or a small program
written with an SDK. It then tests them by building three connectors:

1. Stripe refunds, with a file.
2. Kubernetes restarts and scaling, with a file.
3. The same Kubernetes actions, with the SDK.

The third repeats the second on purpose, so the two methods face the same job.
[§5](#5-the-trial) fixes how we will judge them before anything is built.

It builds on [design philosophy](0000_design_philosophy.md),
[credential and network mediation](0009_credential_and_network_mediation.md),
[metered capabilities](0016_bounded_service_budgets.md) and
[schema v2 calls](0019_schema_v2_composable_protocol.md).

## 1. Connect a service this afternoon

> Our support agent should be able to refund small orders. It must never hold our
> Stripe key, and today it must stop at $200. I know our API well. I don't know
> Capgate, and I don't want to write a security product to use one.

```console
$ capgate connector new stripe-refunds
Created stripe-refunds.toml
$ capgate connector test stripe-refunds.toml
refund   normal request              ok
refund   reply lost, then found      ok
refund   reply lost, never found     ok   money stays on hold
refund   amount changed on the way   ok   refused
12 checks passed against a fake service. The real service was not contacted.
$ capgate connector add stripe-refunds.toml --credential stripe=./stripe.key
stripe-refunds
  can contact     api.stripe.com
  can do          refund
  counts          amount, in US cents
  uses            credential "stripe", never shown to the agent
Add it? [y/N] y
```

The owner grants the agent $200, expiring tonight. The agent sees a tool named `refund` that takes a
charge and an amount. A request for more than what is left is refused before Stripe
hears about it.

Names, wording and the number of checks are illustrative.

### What this version promises

- The agent never receives the service's credential.
- Capgate works out what a request costs. Neither the agent nor the connector can
  state it separately.
- A lost reply keeps its allowance on hold until the service proves the result.
- An auditor with the connector file and the log can recalculate every cost.

### What it does not promise

- **A connector is trusted.** It holds a credential and reports what happened. A
  careless or dishonest one can report a result that is not true.
- **The credential may allow more than the connector does.** Give it the narrowest
  one the service offers.
- **It covers actions with a clear cost.** It is not a general web proxy.
- **Not every service will fit in a file.** That is what the trial measures.
- **Calls from inside an enforced session are not covered.** This version serves
  agents that reach Capgate through its MCP proxy or `capgate call`.

## 2. Where we start from

| Today | Consequence |
|---|---|
| `ResourceAdapter` in [adapter.rs](../../crates/capgate-runtime/src/adapter.rs) already covers cost, execution and lookup after a lost reply. | The core contract exists. Keep it. |
| An adapter must be compiled into a program that registers it. No option was found for adding one to the standard `capgate` binary. | A user needs Rust and their own gateway build. |
| Each adapter uses a number that no other adapter in that gateway may use. Several existing ones already share a number. | Two connectors from different authors could clash. |
| Offline cost checks accept a Rust function for each adapter. | An auditor needs the author's code. |
| The paid edition's general web adapter reads the cost from a separate field that the caller fills in. It does not compare it with the request. | A $1,000 refund could be counted as $1. Do not reuse that design. |

These observations come from reading the code. Confirm each with a test before
changing it.

## 3. The shared part

Both methods use the same file header. Only the way a request is sent and looked up
differs.

| Part | Owned by | Same for both methods |
|---|---|---|
| Name, operations, fields, resource and cost | The connector file | Yes |
| Authorization, budget, revocation and evidence | Capgate's core | Yes |
| The tool shown to the agent | Capgate, from the file | Yes |
| Sending a request and finding a lost result | The file's `http` steps, or a program | **No** |

The core grant, evaluator, state tables and record formats do not change. No
service name may appear in them, or in the code that reads connector files.

### 3.1 The header

```toml
version = 1
name    = "stripe-refunds"

[operation.refund]
id       = 0
resource = "{charge}"
fields   = { charge = "id", amount = "whole number" }
count    = { field = "amount", unit = "usd_cent" }
```

1. **Closed and strict.** Refuse unknown keys, missing fields, extra fields,
   duplicate names and any value outside its type. Field types are `id`,
   `whole number`, `text` with a stated maximum, and a fixed list of choices.
2. **Cost comes from the request.** `count` names one required `whole number` field
   or a fixed number. Capgate reads it from the same value it sends. Zero is
   refused.
3. **One adapter number.** All connectors share a single unused `namespace_id`. The
   grant's resource is `<connector>/<resource>`, so names separate them. The
   path must meet the existing limits: 128 characters, using ASCII letters,
   digits, `.`, `_` and `-`.
4. **Stable operation IDs.** An operation's `id` becomes its `op_bit`. Reordering
   the file must not change what a grant means.
5. **Bind the file.** The signed call contains the connector file's digest and the
   field values, in one canonical form. Refuse a call whose digest differs from
   the connector in use. An auditor recalculates cost from the file with that
   digest.

### 3.2 Outcomes

Both methods report one of these, with the same meaning as
[Spec 0016 §3.3](0016_bounded_service_budgets.md#33-the-three-function-adapter-contract):

| Outcome | When | Budget |
|---|---|---|
| Succeeded | The service confirmed it | Spent |
| No effect | Nothing was sent, or the service proved it refused | Released |
| Uncertain | Anything else, including a timeout or a crash | Held |
| Conflict | The key belongs to a different request | Held |

**Not finding a request does not prove that it failed.** It may still arrive, or a
later change may have hidden it. Keep the budget held unless the service gives
proof. Never send the request again to find out: access may have been revoked
since.

### 3.3 Credentials

1. The owner supplies a credential by file or named environment variable to
   `connector add` or the gateway, never through the agent.
2. A connector can use only the credentials its header names.
3. Refuse to print, log, return or record a credential. Search replies for it before
   passing them on, and state which encodings were searched.
4. A connector may exchange its credentials for a short-lived token
   ([§4.4](#44-additions-after-the-trial)). Get a new token for each action and
   each lookup, never store it, and treat it as a credential in rule 3.

## 4. The two methods

### 4.1 A file

```toml
[http]
origin     = "https://api.stripe.com"
credential = { name = "stripe", send = "bearer" }

[operation.refund.check]
get     = "/v1/charges/{charge}"
require = { currency = "usd" }

[operation.refund.send]
post   = "/v1/refunds"
header = { Idempotency-Key = "{key}" }
form   = { charge = "{charge}", amount = "{amount}", "metadata[capgate]" = "{key}" }

[operation.refund.find]
get   = "/v1/refunds?charge={charge}&limit=100"
in    = "data"
match = { amount = "{amount}", "metadata.capgate" = "{key}" }
```

`{key}` is the retry key Capgate already derives for each attempt.

1. **At most three steps:** one optional `check`, one `send` and one `find`. A failed
   check sends nothing.
2. **No logic.** No loops, conditions, arithmetic, scripts or custom functions. If a
   service needs them, use the SDK.
3. **Place values safely.** Encode each value for where it goes: path, query, form,
   header or JSON. Never build a request by joining text.
4. **One fixed origin**, plus one fixed login address if the file has a login.
   Require TLS, refuse redirects and refuse private addresses
   unless the owner allows one by name. Allow a named certificate authority for
   internal services.
5. **Success needs a stated reply.** Treat a 2xx reply as success if it meets the
   file's `require` rule, or if there is no such rule. Treat other
   replies as uncertain unless the file lists that status as a refusal without
   effect.
6. **Use fixed limits** for request size, reply size and total time.

The check above matters. A refund amount has no currency of its own, so 5,000 means
$50 on one charge and ¥5,000 on another. Leaving out the amount refunds everything
that is left, so the field is required.

### 4.2 The SDK

The header stays. The program replaces the `http` steps:

```toml
[program]
run         = ["node", "kubernetes.mjs"]
credentials = ["cluster"]
```

```js
import { connector } from '@capgate/sdk'

connector({
  restart: {
    async send({ fields, key, credentials }) { /* succeeded, noEffect or uncertain */ },
    async find({ fields, key, credentials }) { /* succeeded, conflict or uncertain */ },
  },
})
```

1. **A separate process.** The gateway starts it and exchanges bounded, typed
   messages over standard input and output. It never loads connector code itself.
2. **Give it little.** Pass only its own credentials and an otherwise empty
   environment. It never receives a grant, a signing key or the state database.
3. **Capgate decides first.** It checks the grant and reserves the cost before the
   program hears of the request. The program cannot change either.
4. **Failure is uncertain.** A crash, a timeout, a malformed answer or a second answer
   after `send` starts means uncertain.
5. **Pin what runs.** Record a digest of the program folder at `connector add`.
   Refuse to start it after a change until the owner adds it again.
6. **State the gap.** This version does not limit where the program connects. The
   owner sees that before adding it.

The message format is public, so another language can implement it. Ship one library,
in JavaScript, using the reserved `@capgate/sdk` package.

### 4.3 The test command

`connector test` runs the same checks on both methods, against a fake service on the
same machine. It never uses a real credential.

- A normal request, a refusal, and a request over the limit.
- A reply lost before, during and after the change.
- A repeated request, and a key reused with different values.
- A lookup that finds nothing, finds several results, or finds a different amount.
- Values that contain quotes, slashes, line breaks and `{key}`.
- A slow, oversized, malformed or redirecting service.
- A reply that contains the credential.

The connector's author supplies example replies. A test that only uses replies the
author imagined can miss the real service's behavior, so §5 also uses real test
systems.

### 4.4 Additions after the trial

The trial froze the format after Stripe (§5.2). Later connectors needed two
additions. Each is optional, names no service, and helps services that have nothing
to do with each other.

| Addition | Why a file needs it | Unrelated services that need it |
|---|---|---|
| `[http.login]` | The service accepts only a token that expires within hours. A stored one would stop working. | A calendar, a data warehouse, a health record |
| `require` and `no_effect_reply` in `send` | The service answers 2xx and states the real result inside the reply. | A chat service, a shipping service |

1. **The login is fixed.** One HTTPS address, one form and named credentials. Field
   values never reach it. It follows the same rules as the origin for TLS, redirects
   and private addresses, and the owner sees its address before adding the file.
2. **No login, no action.** If the login fails, send nothing and release the budget.
   If it fails during a lookup, the result stays uncertain.
3. **A reply rule can only narrow success.** A 2xx reply that misses `require` is
   uncertain. A listed refusal releases the budget only if `require` is also unmet.
   A reply that meets both rules contradicts itself and stays uncertain.
4. **Still no logic.** Both are fixed tables of values, like `no_effect_status`.

`http.request` in the SDK returns a reply as text, for services that do not answer in
JSON.

## 5. The trial

### 5.1 The jobs

| | Stripe refunds | Kubernetes |
|---|---|---|
| Operations | Refund part of a charge | Restart a Deployment. Set its replica count. |
| Counts | US cents | Pods the action may affect |
| Check first | The charge is in US dollars | For a restart, the Deployment has exactly the number of pods stated |
| Refused without effect | The service's documented validation errors | A version conflict (`409`) |
| Find a lost result | A refund that carries the key | A Deployment that carries the key |
| Awkward part | Many refunds on one charge | The version read in the check must be sent with the change |
| Real system | Stripe test mode | A disposable local cluster |

Facts used here come from the documentation. Confirm them against the real test
systems:

- Stripe keeps a [retry key](https://docs.stripe.com/error-low-level) for at least
  24 hours. After that, the same key can create a new refund.
- Refunds can [carry extra data](https://docs.stripe.com/api/refunds/create) and be
  [listed by charge](https://docs.stripe.com/api/refunds/list).
- Kubernetes refuses a change that names
  [an out-of-date version](https://kubernetes.io/docs/reference/using-api/api-concepts/)
  of the object.

A Deployment holds only the latest key. If another change replaced it, the first
result cannot be found this way and must stay uncertain.

### 5.2 Keep the comparison fair

1. **Freeze the file format after Stripe.** Then try Kubernetes. Record every
   addition it needs, and why.
2. **Use the same job.** Both Kubernetes connectors use the same header, checks, test
   cluster and pass marks.
3. **Balance the order.** Building the second version is easier than the first. Have
   two people who have not worked on Capgate build both, in opposite orders. If
   coding agents do it instead, use fresh sessions and say so in the results.
4. **Count every attempt.** Keep failed versions and the errors that the tests
   caught.

### 5.3 What we measure

**Must pass, or the method fails for that service:** every check in §4.3 and every
safety item in §7. Safety is never traded for a shorter file.

Then compare:

| Measure | Why |
|---|---|
| Time from an empty folder to all checks passing | Effort for a newcomer |
| Safety mistakes the tests caught | How easy it is to get wrong |
| Safety mistakes the tests missed, found in review | Whether the tests are enough |
| Lines the author wrote, and lines a reviewer must trust | Cost of review |
| Additions to the file format | Whether the file is turning into a programming language |
| Can a second person explain what it may do, from reading it? | Whether an owner can approve it |

### 5.4 How we decide

| Result | Decision |
|---|---|
| The file passes Kubernetes with at most two additions, and each would also help an unrelated service. | Files are the standard way. Keep the SDK small, for what files cannot do. |
| The file needs loops, conditions, or anything specific to Kubernetes. | Undo those additions. Use files for simple web APIs and the SDK for the rest. |
| The file passes, but newcomers make more safety mistakes with it than with the SDK. | Fix the format or its messages and repeat. Do not publish it yet. |
| Neither passes. | The shared part in §3 is wrong. Return to it. |

Our guess is the first row. We expect Kubernetes to need one addition: carrying a
value from the check into the change.

**What this trial cannot show.** Both services speak HTTP. A database or a private
protocol would still need the SDK, even if files win. Two builders give a signal,
not proof.

## 6. Build it in this order

1. The header, the shared adapter and offline cost checks (§3).
2. The file method and `connector test` (§4.1, §4.3).
3. Stripe with a file, then freeze the format.
4. Kubernetes with a file.
5. The SDK (§4.2), then Kubernetes with the SDK.
6. Write up the results and choose a row from §5.4.

Do not publish the format or the SDK as stable before step 6. Steps 4 and 5 are for
us to prove that each is possible. The builders in §5.2 then start from an empty
folder, without seeing our versions.

## 7. Acceptance and negative controls

- [x] **Cost cannot be misstated.** Try to send a separate cost, omit the amount,
  send zero, and change the amount after signing. Require a refusal and no
  request to the service. Read the cost from a second field in a test build and
  require this test to fail.
- [x] **A shared limit holds.** Give three callers one $200 budget. Lose a reply for
  $40. Require that money to stay held, valid requests that fit to pass, and the
  rest to be refused.
- [x] **Nothing happens twice.** Kill the gateway and the SDK program before, during
  and after sending. Compare the service's own record with the log. Require at
  most one effect for each authorized call.
- [x] **Absence stays uncertain.** Delay a request until after its lookup finds
  nothing. Require the budget to stay held. Release it on absence in a test build
  and require this test to fail.
- [x] **Revocation works.** Revoke before sending and require no request. Revoke after
  a lost reply and require lookup only, never another send.
- [x] **The credential stays out.** Search tool output, errors, logs, state and
  evidence for a synthetic credential, in raw and encoded forms.
- [x] **Values cannot escape their place.** Use field values that try to change the
  path, add a parameter, add a header or alter JSON. Require a refusal or exact
  delivery as plain data.
- [x] **A bad program is contained.** Have an SDK connector crash, hang, flood its
  output, answer twice and ask for another credential. Require an uncertain or
  refused result and a gateway that still serves other callers.
- [x] **An auditor needs no connector code.** On another machine, recalculate every
  cost from the log and the connector files. Change one count rule and require a
  mismatch.
- [x] **The real test systems agree.** Run Stripe in test mode and Kubernetes on a
  disposable cluster. Refuse to run this suite with a live Stripe key. Repeat the
  lost reply and version conflict cases there. *(Kubernetes live `kind` + `409` verified via [test_connectors_kind.py](../../scripts/verification/test_connectors_kind.py); Stripe live test mode + multi-refund lost-reply reconciliation, EUR currency check refusal, HTTP `404`/`400` validation refusals, pre-dispatch budget denial, and offline cost audit verified via [test_connectors_stripe.py](../../scripts/verification/test_connectors_stripe.py) and [live_stripe.rs](../../crates/capgate-connector/tests/integration/live_stripe.rs).)*
- [x] **The core stays unaware.** Add both services with no change to core types, the
  evaluator or stored state, and no service name in the file reader.
- [x] **The trial was followed.** Publish the results for every measure in §5.3,
  including failed attempts, and name the row chosen from §5.4. *(Coding-agent builders per §5.2.3; results in [connector_files_vs_sdk.md](../trials/connector_files_vs_sdk.md).)*
- [x] **A login cannot widen a connector.** Refuse the login, return a malformed or
  foreign token, and echo the token in a reply. Require no action, then a held
  result. Put a field, an undeclared secret or a second credential in the login and
  require the file to be refused.
- [x] **A 2xx reply is not proof by itself.** Return 2xx replies that report success, a
  listed refusal, an unlisted failure, nothing, and both results at once. Require
  budget to be spent only for the first and released only for the second.
- [x] **A real service agrees with both additions.** Run one connector with a login
  and one with a reply rule against real test accounts, including a lost reply.
  *(The login passes: [google-calendar-events.toml](../../examples/connectors/google-calendar-events/google-calendar-events.toml), [bigquery-reports.toml](../../examples/connectors/bigquery-reports/bigquery-reports.toml) and [google-classroom-drafts.toml](../../examples/connectors/google-classroom-drafts/google-classroom-drafts.toml) each logged in, acted twice, and found the action whose reply was lost. After the owner withdrew the logins at Google, a run by hand showed that all three failed without effect. The reply rule passes: [shippo-labels.toml](../../examples/connectors/shippo-labels/shippo-labels.toml) bought two labels in Shippo test mode, [slack-messages.toml](../../examples/connectors/slack-messages/slack-messages.toml) posted two messages in a Slack test workspace, and each found the one whose reply was lost. Real refusals pass in [live_refusals.rs](../../crates/capgate-connector/tests/integration/live_refusals.rs): three login services refuse a made-up login, and a chat service answers 200 with a listed refusal. [live_accounts.rs](../../crates/capgate-connector/tests/integration/live_accounts.rs) repeats the real actions.)*
- [ ] **Come back to the owner.** Give someone their own API, the built-in help and an
  afternoon. Require a working connector. Record where they stopped, and whether
  they can say what happens to the budget when a reply is lost. *(Human-owner trial open.)*

## 8. Decisions

**Made on 22 December 2026: what is free and what is paid**

| Free and open source | Paid |
|---|---|
| The connector file format and the engine that runs it | Connectors the project maintains |
| The test command | Shared credential storage for teams |
| The SDK and its message format | Support |
| Credentials kept on the owner's own machine | |

Anyone can build, run and share a connector without paying. No safety check in
this spec may be paid-only.

**Still open**

1. **Where the trial connectors live.** They could be published as unsupported
   examples, or become the first maintained connectors. Decide after §5.4.
2. **How a held amount is settled by hand.** When a service can never prove the
   result, someone must decide. That needs its own signed record and may need a
   second person.
3. **How an enforced session calls a connector.** It has no route to the gateway for
   this today. Decide after this trial and
   [Spec 0031](0031_outbound_channels_for_enforced_sessions.md).
