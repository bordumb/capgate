# Spec 0003 — CLI and SDK boundaries

**Status** Complete for v0.1. Rust callers can run the workflow and verify
evidence through the public libraries without invoking the CLI.

**Evidence** The [library workflow](../../crates/capgate-cli/tests/library/sdk/workflow.rs)
and [CLI scenarios](../../crates/capgate-cli/tests/integration/gateway_commands.rs) cover both entry points.
The [CI run on `989f35c`](https://github.com/bordumb/capgate/actions/runs/50692046879)
also checked the SDK and gateway dependency boundaries.

This refactor preserves the [v1 contract](0001_initial_spec.md),
[Rattle release gates](0002_rattle_migration.md) and [fixture bytes](../vectors/README.md).

## 1. Goal

A Rust application must be able to perform every supported Capgate operation
through public library APIs without invoking the CLI or reproducing its security
checks. The CLI translates between command-line conventions and those APIs.

## 2. Ownership

| Crate | Responsibilities |
|---|---|
| `capgate-cli` | Parse flags, convert arguments to typed requests, connect stdin and stdout, render results and map errors to exit codes. |
| `capgate-sdk` | Manage caller keys, mint and attenuate grants, sign actions and revocations, construct provisioning inputs and expose offline bundle verification. |
| `capgate-runtime` | Provision durable state, open and recover the gateway, manage MCP sessions, authorize and dispatch calls, enforce workspace isolation and publish exports and checkpoints safely. |
| `capgate-crypto` | Generate random object IDs, bind keys to suites and roles, validate trust epochs, verify signatures and replay evidence. |
| `capgate-protocol` | Define canonical encodings, validated types, resource semantics, pure policy evaluation and rejection order. |

The SDK and runtime both depend on protocol and crypto. Neither depends on the
other. A signing-only SDK consumer must not pull in the gateway or SQLite.
The CLI may use both libraries. No library depends on the CLI.

## 3. Boundary rules

- Parse untrusted inputs once at each trust boundary. Libraries accept typed
  requests and return typed results and errors. Keep flag names, terminal output
  and process exits in the CLI.
- **Provisioning.** The SDK constructs a validated policy and trust bundle.
  The runtime binds it to the workspace and durable store. The CLI never sorts
  trust entries, computes policy commitments or sequences recovery steps.
- **Verification.** The SDK parses the evidence bundle, checks the supplied
  sidecar against independently trusted history and passes the required policy
  intervals and checkpoint requirements to the crypto verifier. Direct callers
  receive the same report and rejection behavior as `verify-receipt`.
- **Execution.** The runtime owns MCP session transitions, replay state and
  dispatch. The SDK signs for the caller. The combined proxy remains
  cooperative-only. Enforced deployments keep caller and gateway keys separate.
- **Publication.** The runtime validates export destinations before recovery,
  preserves committed exports if anchor publication fails and reports partial
  failure explicitly. Keep authorization, execution outcome and export status
  distinct so clients never retry an uncertain effect automatically.

## 4. Migration and acceptance

1. Move random ID generation into crypto and remove the SDK's runtime dependency.
2. Extract offline verification, then policy construction and gateway startup.
3. Consolidate filesystem safeguards, export and checkpoint publication in the
   runtime. Extract the MCP session state machine from the stdio loop.
4. Reduce each command handler to argument conversion, a library operation and
   presentation. Keep existing flags, output formats and exit behavior stable.

At each step, test the public library API directly and retain CLI integration
tests. Compare identical signed inputs against equivalent initial state. Require
byte-for-byte parity for deterministic outputs and compare typed outcomes for
fresh IDs, timestamps and signatures.

Acceptance covers successful calls, denials, revocation, malformed evidence,
missing trust inputs, recovery after interruption and failed anchor publication.
An SDK-only build must exclude `capgate-runtime` and SQLite. A separate Rust
consumer must be able to complete the full workflow using public APIs alone.
