# Capgate Connectors

Capgate connectors attach bounded, auditable external service actions to a Capgate gateway under `namespace_id = 10` without ever exposing credentials to agents.

## Quick start

```sh
capgate connector new my-service --out ./my-service        # declarative [http] file
capgate connector new my-service --sdk --out ./my-service  # subprocess @capgate/sdk program
capgate connector test ./my-service/my-service.toml        # local fake-TLS safety checks
capgate connector add ./my-service/my-service.toml --home ./home --credential api_key=env:MY_KEY
capgate connector list --home ./home
```

## Shared header (required for both methods)

Every connector file starts with the same declarative header:

```toml
version = 1
name = "billing"

[operation.charge_note]
id = 0
resource = "{account}/{item}"
fields = { account = "id", item = "id", units = "whole number", kind = ["a", "b"] }
count = { field = "units", unit = "units" }
```

- **`id`**: stable operation bit (`0..=63`). Reordering the file never changes grant meaning.
- **`resource`**: canonical resource path template under `<connector>/...` using operation field placeholders.
- **`fields`**: typed inputs:
  - `"id"`: safe identifier (`[A-Za-z0-9._-]`, non-empty, <= 128 bytes)
  - `"whole number"`: unsigned 64-bit integer
  - `"text(N)"`: UTF-8 text up to `N` bytes (<= 4096)
  - `["a", "b", ...]`: closed list of allowed strings
- **`count`**: `{ field = "<whole_number_field>", unit = "<label>" }` or `{ fixed = N, unit = "<label>" }`. Every call must have cost >= 1 (zero is refused).

## Method 1: Declarative `[http]` file

Describe up to three steps per operation: optional `check` (GET), required `send` (POST/PUT/PATCH/DELETE), and required `find` (GET).

```toml
[http]
origin = "https://api.example.com"
credential = { name = "api_key", send = "bearer" }   # or "header:X-API-Key"
timeout_ms = 15000                                   # optional (100..=120000)

[operation.charge_note.check]
get = "/v1/accounts/{account}/items/{item}"
require = { "state.units" = "{units}" }              # optional if capture is set
capture = { ver = "metadata.version" }               # optional scalar capture for send

[operation.charge_note.send]
patch = "/v1/accounts/{account}/items/{item}"
header = { Content-Type = "application/merge-patch+json", Idempotency-Key = "{key}" }
no_effect_status = [400, 404, 409, 422]

[operation.charge_note.send.json.metadata]
version = "{ver}"
capgate_key = "{key}"

[operation.charge_note.find]
get = "/v1/accounts/{account}/items/{item}"          # or a list endpoint with `in = "items"`
match = { "state.units" = "{units}", "metadata.capgate_key" = "{key}" }
```

- `{key}` is the per-attempt 64-hex retry key derived by Capgate.
- `send` supports either `form = { ... }` or `json = { ... }` (nested TOML tables are supported). When a `json` value is an exact placeholder for a `"whole number"` field (for example `replicas = "{replicas}"`), Capgate serializes it as a JSON integer rather than a string.
- `find` is GET-only and must match `{key}` in `match`. Omit `in` for single-object responses; set `in = "dot.path"` for list responses. Dot-path lookup checks exact remaining key names at each object level first, so dotted annotation keys like `"metadata.annotations.capgate.io/restart-key"` work without escaping. Absence never releases budget.

### Services that need a login first

Some services accept only a token that expires after an hour or so. Replace `credential` with
`[http.login]`:

```toml
[http]
origin = "https://api.example.com"

[http.login]
post = "https://login.example.com/oauth2/token"      # one fixed HTTPS address
credentials = ["client_secret"]                      # the secrets you supply
form = { grant_type = "client_credentials", client_id = "my-app", client_secret = "{client_secret}" }
```

Capgate sends this form before each action and each lookup, then uses the `access_token` from the
reply as a bearer token. It never stores the token, and it searches replies for it. If the login
fails, the action is not sent and its budget is released. A failed login during a lookup keeps the
budget held.

`form` may use only the secrets listed in `credentials`, and must use all of them. Write a client ID
as plain text: it is not a secret, and services often repeat it in replies.

### Services that answer "200 OK" and then report a failure

Say what success looks like, and which answers prove that nothing happened:

```toml
[operation.post.send]
post = "/v1/posts"
json = { room = "{room}", text = "{text}" }
require = { ok = true }
no_effect_reply = { error = ["room_not_found", "room_closed"] }
```

- A 2xx reply that meets `require` succeeds and spends the budget.
- A 2xx reply with a listed `no_effect_reply` value releases it.
- Any other 2xx reply keeps it held. List an answer only if the service documents that it changes
  nothing.

### Example replies for the test command

`connector test` automatically loads an optional sibling `<stem>.examples.json`:

```json
{
  "operations": {
    "charge_note": {
      "fields": { "account": "acct_1", "item": "item_1", "units": 5, "kind": "a" },
      "check_reply": { "metadata": { "version": "7" }, "state": { "units": 5 } },
      "send_reply": { "status": "ok" }
    }
  }
}
```

## Method 2: Subprocess `[program]` + `@capgate/sdk`

Replace `[http]` with `[program]` and keep the exact same header and operations:

```toml
[program]
run = ["node", "my-service.mjs"]
credentials = ["api_key"]
```

Implement `send` and `find` for each operation using `@capgate/sdk` (see `packages/sdk/README.md`).
During `capgate connector test`, provide an optional `<stem>.examples.json` containing `fields`, `check_reply`, `send_reply`, `find_match_rules` (dot-path map matching `{key}` and counted fields), and `no_effect_status` so the local fake TLS server can exercise every fault mode against your program.

Two more settings cover services that do not answer with flat JSON objects:

- `find_reply_template`: the whole lookup reply, with `{key}` and field placeholders. Write text for
  a service that answers in XML. In JSON, the outermost list holds the results.
- `key_header`: the request header that carries the key, if it is not in the address or the body.

## Example connectors

| Example | What an agent may do | Counted as | Checked against |
|---|---|---|---|
| [stripe-refunds](../examples/connectors/stripe-refunds/stripe-refunds.toml) | Refund part of a charge | US cents | Stripe test mode |
| [kubernetes-file](../examples/connectors/kubernetes-file/kubernetes.toml) | Restart or scale a Deployment | Pods | A disposable cluster |
| [github-pull-requests](../examples/connectors/github-pull-requests/github-pull-requests.toml) | Open a draft pull request, never merge | Pull requests | A real test repository |
| [digitalocean-servers](../examples/connectors/digitalocean-servers/digitalocean-servers.toml) | Start a small server from lists you choose | Servers started | Real refusals only |
| [aws-s3-copies](../examples/connectors/aws-s3-copies/aws-s3-copies.toml) | Copy a file between two listed S3 folders, never replace one | Files | Real refusals only |
| [cloudflare-dns](../examples/connectors/cloudflare-dns/cloudflare-dns.toml) | Add a DNS record | Records | Real refusals only |
| [pagerduty-incidents](../examples/connectors/pagerduty-incidents/pagerduty-incidents.toml) | Open an incident | Incidents | Real refusals only |
| [jira-issues](../examples/connectors/jira-issues/jira-issues.toml) | Open a Jira issue | Issues | Local fake service only |
| [slack-messages](../examples/connectors/slack-messages/slack-messages.toml) | Post a plain message in a channel | Messages | A real test workspace |
| [notion-notes](../examples/connectors/notion-notes/notion-notes.toml) | Add a note to the end of a Notion page | Notes | A real test page |
| [google-calendar-events](../examples/connectors/google-calendar-events/google-calendar-events.toml) | Add an event, without inviting anyone | Events | A real calendar |
| [microsoft-calendar-events](../examples/connectors/microsoft-calendar-events/microsoft-calendar-events.toml) | Add a Microsoft 365 event, without inviting anyone | Events | Real refusals only |
| [airtable-rows](../examples/connectors/airtable-rows/airtable-rows.toml) | Add a row to a listed table | Rows | A real test base |
| [bigquery-reports](../examples/connectors/bigquery-reports/bigquery-reports.toml) | Run a query and save the answer to a new table | Bytes billed | A real empty project |
| [salesforce-leads](../examples/connectors/salesforce-leads/salesforce-leads.toml) | Create a lead | Leads | Local fake service only |
| [zendesk-tickets](../examples/connectors/zendesk-tickets/zendesk-tickets.toml) | Open a ticket with a private note | Tickets | Local fake service only |
| [shippo-labels](../examples/connectors/shippo-labels/shippo-labels.toml) | Buy a shipping label at a stated price | Labels | Shippo test mode |
| [contentful-drafts](../examples/connectors/contentful-drafts/contentful-drafts.toml) | Write a draft, never publish | Drafts | Real refusals only |
| [google-classroom-drafts](../examples/connectors/google-classroom-drafts/google-classroom-drafts.toml) | Draft an assignment, never publish | Drafts | A real empty class |
| [medplum-tasks](../examples/connectors/medplum-tasks/medplum-tasks.toml) | Ask staff to follow up on a patient | Tasks | Real refusals only |

**Before you use one:** read the notes at the top of its file. They say what to change and how
narrow the credential should be. Try it on a test account first. "Real refusals only" means the
real service refused a made-up secret as expected, but nobody has completed an action there yet.
"Local fake service only" means nobody has contacted the real service.

### Check the examples against real services

```sh
cargo test -p capgate-connector --locked --test integration live_refusals -- --ignored
cargo test -p capgate-connector --locked --test integration live_accounts -- --ignored --nocapture
```

The first command needs no account. The second performs two real actions on every account you have
set up, loses the reply to one of them, and requires a lookup to find it. It skips the other
examples and names the first variable each one needs.
[live_accounts.json](../scripts/verification/live_accounts.json) lists all the variables. Set them
in your shell, never in that file.

To check that Capgate blocks what a grant does not allow, build `capgate` and run:

```sh
python3 scripts/verification/test_connector_limits_live.py
```

It tries a target outside the grant, an operation the grant leaves out, an expired grant, a revoked
grant, someone else's grant, an operation the file does not have, and one action more than the limit.
It performs one permitted action, then asks the service what arrived. It supports `airtable-rows`,
`bigquery-reports`, `github-pull-requests`, `google-calendar-events`, `google-classroom-drafts`,
`notion-notes`, `shippo-labels` and `slack-messages`. `stripe-refunds` has its own script.

Use test accounts only. The connectors cannot delete, so the results stay until you remove them:

- `digitalocean-servers` starts two servers, which cost money until you delete them.
- `pagerduty-incidents` opens two incidents, which notify whoever is on call for that service.
- `aws-s3-copies` never replaces a file, so empty `approved/` before a second run.

A file cannot yet send a JSON list, such as SSH keys or tags, look up a request in a reply that is
a bare JSON list, or follow a lookup over several pages. It also cannot use a login whose refresh
token changes each time. Use the SDK for the first three. `aws-s3-copies` and `notion-notes` use it.

## Offline audit without connector code

Auditors verify connector call costs offline using only the connector TOML file:

```sh
capgate verify-receipt ... --connector ./my-service/my-service.toml
```
