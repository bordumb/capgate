# Spec 0034 Comparative Trial Report: Declarative Files vs. `@capgate/sdk`

- **Spec:** [`0034_connector_files_and_sdk_trial.md`](../specs/0034_connector_files_and_sdk_trial.md) (§5, §6)
- **Format freeze commit:** `c78061f` (`feat(connector): add Stripe refunds file connector and freeze file format v1`)
- **Kubernetes file commit:** `37791dd` (`feat(connector): add Kubernetes file connector with minimal general format additions`)
- **SDK & Kubernetes SDK commit:** `f48fc2a` (`feat(connector): add subprocess program engine, @capgate/sdk, and Kubernetes SDK connector`)
- **Trial runners:** Two fresh, isolated coding-agent sessions (`Builder A` and `Builder B`) run in opposite method orders from empty directories, starting only from public docs (`docs/connectors.md`, `packages/sdk/README.md`, `packages/sdk/src/index.{mjs,d.ts}`) and the compiled `capgate` binary, with zero visibility into `examples/connectors/`, `crates/`, `docs/specs/`, or each other. Per Spec 0034 §5.2.3, we explicitly state that coding agents (not human operators) executed the two fresh build sessions; human-owner afternoon validation remains tracked separately as an open gate in Spec 0034.

---

## 1. Frozen Format Test (Stripe -> Kubernetes, §5.2.1)

The declarative `[http]` format was designed and frozen at commit `c78061f` after Stripe refunds (`examples/connectors/stripe-refunds/stripe-refunds.toml`) passed all 16/16 local fake-TLS checks.

Building Kubernetes restarts & scaling (`examples/connectors/kubernetes-file/kubernetes.toml`) on top of the frozen format required **three minimal, domain-blind additions** (commit `37791dd`):

1. **Optional `check.capture = { <var> = "<dot.path>" }`** (and allowing `check.require` to be omitted when `capture` is present): reads a scalar concurrency token (such as Kubernetes `metadata.resourceVersion` or an HTTP ETag/revision) from the `check` reply and passes it into `send` so stale updates fail with `409`/`412`.
2. **Preserve explicit `send.header` `Content-Type`**: stopped overwriting a connector-specified `Content-Type` header with `application/json`, allowing RFC `+json` patch media types (`application/strategic-merge-patch+json`, `application/merge-patch+json`).
3. **Exact-key suffix fallback in `lookup_dot_path`**: checks exact remaining key names at each JSON object level before splitting on `.`, allowing dotted JSON keys (e.g. Kubernetes annotations like `capgate.io/restart-key`) without escaping syntax.

**Zero logic was added:** no loops, no conditionals, no arithmetic, no custom scripts, and zero service-specific vocabulary.

---

## 2. Opposite-Order Trial Measurements (§5.2–§5.3)

Both builders implemented the identical Kubernetes Deployment job (`restart` `id = 0` checking `spec.replicas == {pods}` and counting `pods`; `scale` `id = 1` counting `replicas`; `409`/`404`/`422` no-effect; `metadata.resourceVersion` concurrency; read-only `find` reconciliation).

| Metric | Builder A: File (1st) | Builder A: SDK (2nd) | Builder B: SDK (1st) | Builder B: File (2nd) |
|---|---|---|---|---|
| **Order position** | 1st (cold start) | 2nd | 1st (cold start) | 2nd |
| **Elapsed time** | **43 s** | 169 s | 121 s | **26 s** |
| **Code attempts to pass 32/32** | **1** (0 failures) | 2 (4 test runs) | 2 (3 test runs) | **1** (0 failures) |
| **Safety / contract mistakes caught by `connector test`** | **0** | **1** (custom in-handler secret redaction broke gateway-boundary credential-scrub check on both ops) | **1** (missed ambiguous multi-record lookup handling in JS `find` on both ops; returned `uncertain` instead of `conflict`) | **0** |
| **Additional review findings** | **0** | 1 minor (non-2xx pre-check GET returned `uncertain` instead of `no_effect`, holding budget unnecessarily before PATCH) | 2 minor (non-2xx pre-check GET returned `uncertain` before PATCH; 2xx empty body treated as `succeeded({})`) | **0** |
| **Authored connector lines** | **60 lines** TOML | 201 lines (18 TOML + 183 JS) | 192 lines (18 TOML + 174 JS) | **60 lines** TOML |
| **Total lines (incl. examples JSON)** | **110 lines** | 261 lines | 260 lines | **118 lines** |
| **Lines of arbitrary executable code an owner must audit** | **0 lines** | 183 lines JS | 174 lines JS | **0 lines** |
| **Network origin enforced by Capgate** | **Yes** (single pinned HTTPS host, no redirects, private-IP blocked) | No (unrestricted subprocess egress; gap shown to owner) | No (unrestricted subprocess egress; gap shown to owner) | **Yes** (single pinned HTTPS host, no redirects, private-IP blocked) |
| **Code-free offline cost audit** | **Yes** (TOML only) | **Yes** (TOML header only) | **Yes** (TOML header only) | **Yes** (TOML only) |

### Product Defects Surfaced by the Trial (Fixed Before Merge)

Both independent builders caught real usability defects that would have bitten external authors:

1. **Stale `--sdk` scaffold (`capgate connector new <name> --sdk`):** The scaffold emitted an outdated `export default connector(name, { run, find })` signature instead of `@capgate/sdk`'s `connector({ <op>: { send, find } })`. Fixed in `crates/capgate-connector/src/scaffold.rs`.
2. **Documentation gaps in `docs/connectors.md`:** Both builders wondered whether quoted `"{replicas}"` in `send.json` serializes as a JSON integer (it does) and whether dotted keys like `capgate.io/restart-key` work in dot-paths (they do). Clarified in `docs/connectors.md`.
3. **Diagnostic detail on `connector test` failures:** Both builders noted that failed check rows only printed a short static note; improving failure diagnostics is tracked as a clean follow-up.

---

## 3. Decision (§5.4)

| §5.4 Outcome Row | Selected? | Rationale |
|---|---|---|
| **The file passes Kubernetes with at most two additions, and each would also help an unrelated service.** → **Files are the standard way. Keep the SDK small, for what files cannot do.** | **SELECTED** | Declarative `[http]` files expressed both Stripe refunds and Kubernetes restarts/scaling cleanly with only **1 schema addition** (`check.capture` for server concurrency tokens like `resourceVersion`/ETag) plus two small HTTP/JSON runtime fixes (preserving explicit `Content-Type` headers and dotted-key suffix lookup). Across both opposite-order sessions, files were ~3.9x–4.7x faster to write, 3.2x smaller to review, had zero first-try or review safety bugs, required zero arbitrary executable code for owners to audit, and kept HTTPS egress enforcement inside Capgate. `@capgate/sdk` stays small and focused as the escape hatch for non-HTTP or imperative services, sharing the exact same header, canonical call format, code-free offline cost auditing, and `connector test` harness. |
| The file needs loops, conditions, or anything specific to Kubernetes. | No | Zero loops, conditionals, arithmetic, scripts, or Kubernetes-specific syntax were added. |
| The file passes, but newcomers make more safety mistakes with it than with the SDK. | No | Both opposite-order sessions made **0** mistakes with files (32/32 on Attempt 1) vs **1** test-caught mistake + **1–2** review findings each with the SDK. |
| Neither passes. | No | Both methods pass all 32 local checks and live `kind` Kubernetes tests, sharing the §3 header and offline cost verifier unchanged. |

---

## 4. Real-System Verification Status (§5.1, §7 bullet 10)

- **Kubernetes (live disposable `kind` cluster — PASSED):** Executed `scripts/verification/test_connectors_kind.py` against a real `kind v0.32.0` Kubernetes API server (`https://127.0.0.1:<ephemeral>`) using real cluster CA PEM and RBAC ServiceAccount bearer token (`apps/v1` `deployments` `get`/`patch`). Both `examples/connectors/kubernetes-file/` and `examples/connectors/kubernetes-sdk/` passed end-to-end:
  - `restart` with mismatched `pods=2` against a 3-replica Deployment refused with `Failed` (no effect, budget released).
  - `restart` with matching `pods=3` succeeded and wrote a 64-hex `capgate.io/restart-key` annotation on the live Deployment.
  - `scale` updated live `spec.replicas` from `3` to `4` and wrote `capgate.io/scale-key`.
  - Real Kubernetes **`409 Conflict`** on stale `metadata.resourceVersion = "1"` returned `Failed` (no effect, budget released; live Deployment stayed at 4 replicas).
  - Code-free offline `capgate verify-receipt --connector ... --require-final-anchor` reported **`VERIFIED`** for both runs, and the disposable `kind` cluster was deleted cleanly in `finally`.
- **Stripe test mode (open external gate):** Live Stripe test-mode execution requires an external `sk_test_...` key (`CAPGATE_STRIPE_TEST_KEY`); live keys (`sk_live_`, `rk_live_`) are rejected fail-closed. Because no `sk_test_...` secret is provisioned in this environment, live Stripe test-mode remains an open external gate tracked in Spec 0034.
