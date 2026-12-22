# Capgate Computer-Use Agent Integration Stress Test (`Spec 0025`)

Standalone, zero-core-modification stress test implementing `UiElementBrokerAdapter`
(`namespace_id = 8`), the thin `<= 300`-LoC `CapgateWireGate` + bearerless MCP PoP
bridge, the six-scenario adversarial red-team gauntlet, and the `100`-command
streaming latency benchmark against `v0.2.0`.

## Layout

- `src/fixture.rs`: Deterministic Accessibility element tree (`FixtureApp`),
  `canonical_element_descriptor_v1`, fault injection (`SwapBeforeAct`,
  `DropAckAfterAct`), and an unmediated baseline (`UnmediatedWireGate`) for
  negative controls.
- `src/adapter.rs`: `UiElementBrokerAdapter` (`namespace_id = 8`) implementing
  `capgate_runtime::ResourceAdapter` with canonical `<app>/<origin>/<role>/<slug>`
  paths, deterministic `[ui_actions, typed_utf8_bytes]` metering, `expected_pre_state`
  TOCTOU compare-and-swap, `effect_digest` commitments, and post-timeout `reconcile()`.
- `src/bridge.rs`: Thin `<= 300`-LoC streaming command and bearerless MCP PoP
  bridge (`CapgateWireGate`) failing closed on raw `Drive`-mode coordinates and
  global OS chords before posting any OS event.
- `tests/gauntlet.rs`: Automated zero-core-diff & glue-ceiling check plus all six
  adversarial scenarios and offline `capgate verify-receipt` / `audit explain`
  negative controls.

## Running

```sh
cargo test --manifest-path integrations/cua/Cargo.toml --locked
python3 scripts/verification/benchmark_cua_streaming.py HEAD --require-bounded
```

Set `CAPGATE_BIN=/path/to/capgate` (for example the released `v0.2.0` binary) to
run Scenario 6's offline `verify-receipt` and `audit explain` checks against that
exact executable.
