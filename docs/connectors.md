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
- `connector test` automatically loads an optional sibling `<stem>.examples.json`:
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

## Example connectors

| Example | What an agent may do | Counted as | Checked against |
|---|---|---|---|
| [stripe-refunds](../examples/connectors/stripe-refunds/stripe-refunds.toml) | Refund part of a charge | US cents | Stripe test mode |
| [kubernetes-file](../examples/connectors/kubernetes-file/kubernetes.toml) | Restart or scale a Deployment | Pods | A disposable cluster |
| [github-pull-requests](../examples/connectors/github-pull-requests/github-pull-requests.toml) | Open a draft pull request, never merge | Pull requests | Local fake service only |
| [digitalocean-servers](../examples/connectors/digitalocean-servers/digitalocean-servers.toml) | Start a small server from lists you choose | Servers started | Local fake service only |

A file cannot yet send a JSON list, such as SSH keys or tags, or look up a request in a
reply that is a bare JSON list. Use the SDK for those.

## Offline audit without connector code

Auditors verify connector call costs offline using only the connector TOML file:

```sh
capgate verify-receipt ... --connector ./my-service/my-service.toml
```
