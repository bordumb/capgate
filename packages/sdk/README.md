# `@capgate/sdk`

Zero-dependency JavaScript SDK for Capgate subprocess connectors (`capgate-connector-sdk/v1`).

## Usage

Pair a connector TOML header with a Node.js module:

```toml
version = 1
name = "example"

[program]
run = ["node", "example.mjs"]
credentials = ["api_key"]

[operation.action]
id = 0
resource = "{target}"
fields = { target = "id", units = "whole number" }
count = { field = "units", unit = "units" }
```

```js
import { connector, succeeded, noEffect, uncertain, conflict } from "@capgate/sdk";

connector({
  action: {
    async send({ fields, key, credentials, http }) {
      const res = await http.requestJson({
        origin: "https://api.example.com",
        method: "POST",
        path: "/v1/actions",
        headers: {
          Authorization: `Bearer ${credentials.api_key}`,
          "Idempotency-Key": key,
        },
        body: { target: fields.target, units: fields.units, capgate_key: key },
      });
      if (res.status >= 200 && res.status <= 299) return succeeded(res.json);
      if ([400, 404, 422].includes(res.status)) return noEffect(`HTTP ${res.status}`);
      return uncertain(`HTTP ${res.status}`);
    },
    async find({ fields, key, credentials, http }) {
      const res = await http.requestJson({
        origin: "https://api.example.com",
        method: "GET",
        path: `/v1/actions?target=${encodeURIComponent(String(fields.target))}`,
        headers: { Authorization: `Bearer ${credentials.api_key}` },
      });
      if (res.status < 200 || res.status > 299) return uncertain(`HTTP ${res.status}`);
      const hits = (res.json?.items ?? []).filter((x) => x.capgate_key === key);
      if (hits.length === 0) return uncertain("not found");
      if (hits.length > 1) return conflict("multiple matches");
      if (hits[0].units !== fields.units) return conflict("amount mismatch");
      return succeeded(hits[0]);
    },
  },
});
```

`http.requestJson` refuses a reply that is not JSON. For a service that answers in another format, use
`http.request`, which returns `{ status, text }` and sets no content type for you.

## Public Wire Protocol (`capgate-connector-sdk/v1`)

Any language can implement a Capgate subprocess connector without this package:

1. Capgate spawns the command in `[program].run` with an empty environment (`env_clear()`), writes a single UTF-8 JSON line to `stdin`, and closes `stdin`:
   ```json
   {
     "protocol": "capgate-connector-sdk/v1",
     "action": "send",
     "connector": "example",
     "operation": "action",
     "resource": "example/target_1",
     "key": "<64-char hex idempotency key>",
     "fields": { "target": "target_1", "units": 5 },
     "credentials": { "api_key": "<secret>" },
     "timeout_ms": 15000
   }
   ```
   During local `capgate connector test`, `test_transport` (`{ "origin": "https://127.0.0.1:PORT", "ca_pem": "..." }`) is also provided so the program talks only to the local fake TLS server.
2. The program writes **exactly one** JSON line to `stdout` (<= 1 MiB) and exits with code `0`:
   - For `action: "send"`:
     - `{"status": "succeeded", "data": <json>}` (budget spent)
     - `{"status": "no_effect", "reason": "..."}` (budget released — only when proved no change occurred)
     - `{"status": "uncertain", "reason": "..."}` (budget held)
   - For `action: "find"` (must be read-only; never re-send):
     - `{"status": "succeeded", "data": <json>}` (budget spent)
     - `{"status": "conflict", "reason": "..."}` (budget held)
     - `{"status": "uncertain", "reason": "..."}` (budget held; absence never releases budget)
3. Any crash, non-zero exit, timeout, oversized stdout, malformed JSON, extra line, or leaked credential is treated as `uncertain` and the child process is terminated.
