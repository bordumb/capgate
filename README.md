# Capgate

Capgate lets an agent read, list or write files under a delegated grant. A caller signs the exact operation and path. A local gateway checks the grant, records the decision, and records the outcome separately. An offline verifier can replay the decisions from the signed log.

**Experimental Rust implementation for macOS and Linux.** The [candidate evaluator and independent model](docs/0002_acceptance.md) have local checks. Executable verification remains open. The current backend uses Rust. Treat this as a development preview.

## Try it locally

From a checkout, use stable Rust, a C compiler for bundled SQLite, Node.js 22 or newer and Python 3.11 or newer. The demo installs no global packages.

```sh
cargo build --locked -p capgate-cli
python3 scripts/cli/demo.py
```

The [demo](scripts/cli/demo.py) creates temporary keys, delegates read access from `src` to `src/auth`, starts a separate gateway, and sends reads through the Node MCP adapter. It revokes the child grant and repeats the first read.

```text
ALLOW  src/auth/login.rs  pub fn login() {}
DENY   src/private.rs  ResourceDenied
DENY   src/auth/login.rs  Revoked
```

The last line starts with `VERIFIED` and includes `pending=0`, `anchored=true` and `unanchored_suffix=0`. The demo checks the returned text, keeps the provisioned trust history separate from the log export, then removes its temporary directory. Its checkpoint lives on the same host. Protect checkpoints independently in a real deployment.

## Review a narrower grant offline

Run `python3 scripts/cli/offline_demo.py` after building. Two sample reviews
read login code. A third needs a shared cookie file. The [offline
guide](docs/offline-review.md) shows how to find the first changed decision,
check checkpoint coverage and inspect the additional files exposed by a
prefix. The proposal never changes a running gateway.

## Try a real client

After building, choose [Codex](integrations/codex/README.md) or
[Claude Code](integrations/claude-code/README.md). The launcher prints a
session-only command for a second terminal. Use your normal account there.
Keep native tools enabled. The launcher checks that `cat control.txt` succeeds
and native reads of the protected files return permission errors. Paste its
prompt into the client to compare native reads with the gateway decisions.
Return to the first terminal to revoke the grant while the client stays open.

```sh
python3 scripts/cli/try_client.py codex
# Or
python3 scripts/cli/try_client.py claude
```

The [example policy](integrations/demo-policy.toml) delegates from company
to engineering to the auth team. Add `--subject reviewer` for read-only access
to one file instead of the developer's subtree. The [operator guide](docs/operations.md#client-grant-hierarchies)
explains how to supply another policy. The checks apply to the launched
client's native tools. The same-account demo still uses cooperative gateway
mode. Run the full printed command, and use synthetic files only.

For a deterministic check with the installed clients and no model calls,
run `python3 scripts/cli/client_acceptance.py codex claude`. You can also pass one
client name. Each run exercises all three tools and verifies 14 records.
The checks use synthetic files, a temporary gateway and local test inputs.
See [operations](docs/operations.md) for recovery and Linux isolation.

## Deployment boundaries

- **Cooperative mode** runs on macOS and Linux. The demo uses this mode. A caller with independent filesystem access can bypass the gateway.
- **Enforced mode** requires Linux `openat2`, an isolated workspace, separate principals and no alternate path to the files. The operator supplies that isolation. See the [threat boundary](docs/specs/0001_initial_spec.md#1-threat-boundary).
- **Socket transport** uses one authenticated Unix socket connection per call. Upgrade the daemon and clients together for IPC v2. Clients pin the gateway public key. Requests and replies are signed and include fresh challenges from both peers. Local filesystem permissions and OS isolation protect confidentiality. Keep the socket in a trusted directory outside the workspace, without group or other write access. Use mode `0600` by default or `0660` with a dedicated group.
- **Evidence** separates authorization from execution. A signed outcome is a gateway assertion. Offline replay checks the signed history against independently supplied policy history and activation intervals. Only a trusted checkpoint bounds truncation. `--strict-verdict` and `--check-host-claim` fail closed until verified release evidence is available.

## Components

| Component | Responsibility |
| --- | --- |
| [Files](crates/capgate-files) | Bounded input reads and shared file metadata checks |
| [Protocol](crates/capgate-protocol) | Canonical codecs, resource scopes and the pure Rust evaluator |
| [Crypto](crates/capgate-crypto) | Hybrid ML-DSA-65 + Ed25519 by default, ML-DSA-87 and Ed25519 compatibility profiles, signed log replay and [interop fixtures](docs/vectors/README.md) |
| [SDK](crates/capgate-sdk) | Caller keys, provisioning inputs, delegation, signed submissions and offline verification |
| [Runtime](crates/capgate-runtime) | Gateway startup and recovery, MCP sessions, SQLite WAL state, dispatch, revocation, checkpoints and exports |
| [CLI](crates/capgate-cli) | Command arguments, standard streams, result formatting and exit status |
| [Node adapter](packages/mcp-proxy) | Launches `capgate mcp-proxy` over standard input and output |

Rust callers can use `capgate-sdk` without the gateway or SQLite. The [Rust workflow test](crates/capgate-cli/tests/library_workflow.rs) shows how to provision a gateway, submit signed requests and verify an anchored export with independently pinned trust inputs. Check the receipt, checkpoint and export results separately. A failed export can follow a committed action.

`capgate serve` holds the receipt key, state and workspace. Give the caller-side `mcp-proxy` only `--socket`, `--gateway-pub`, `--chain` and `--leaf-key`. For direct submissions use `submit --socket` with the leaf key or `submit-revoke --socket` with the issuer key. Keep all keys, state and audit files outside the workspace.

## Upgrade stores created before epoch windows

The gateway requires one effective interval per stored policy epoch. If the store has no schedule, stop the gateway and migrate it once using the independently pinned intervals for that deployment.

```sh
capgate migrate-epoch-windows --state "$DB" --audience "$AUDIENCE" \
  --workspace "$WORKSPACE_ID" --effective-intervals "$TRUSTED_INTERVALS"
```

Use the same LF-terminated file as `verify-receipt`, with one line per epoch in increasing order. Each line contains the decimal epoch, 128 lowercase hex policy digest, inclusive start and exclusive end in Unix seconds, separated by single spaces. Stored timestamps must fit a nonnegative signed 64-bit integer. Use the original activation schedule from the deployment operator. Key validity dates alone cannot establish when a policy was active.

Migration checks every digest, requires contiguous intervals and replays the signed log before committing. It preserves the existing log and counters and refuses to overwrite a populated or partial schedule. If you cannot establish the original schedule, keep the store offline until the deployment history is reconciled.

Legacy stores halted with `export_halted = 1` and no pins require `capgate checkpoint --export-jsonl <path> --export-sidecar <path>` with the deployment and gateway arguments to reconcile the export.

## Isolated experiments

The [Linux fixtures](integrations/sessions/README.md) cover ordinary shell
reads, two concurrent mounts and private edits with frozen operator tests.
The [local broker](integrations/broker/README.md) exercises temporary access,
reviewed publication of an accepted workspace revision and shared budgets.
The [combined trial](docs/linux-broker-trial.md) uses a static caller inside a
disposable VM. These workspaces are excluded from the v0.1 distribution.
They have separate state, trust inputs and qualification requirements.

## Specifications

The [local acceptance report](docs/spec-acceptance.md) lists the tested
revision, which workflows ran on each platform and the remaining release
and research requirements.

- [Spec 0000 — Design philosophy](docs/specs/0000_design_philosophy.md)
- [Spec 0001 — Protocol, authorization semantics, evidence and acceptance tests](docs/specs/0001_initial_spec.md)
- [Spec 0002 — Rattle migration, proof obligations and release gates](docs/specs/0002_rattle_migration.md)
- [Spec 0003 — CLI and SDK boundaries](docs/specs/0003_cli_sdk_boundaries.md)
- [Spec 0004 — Release readiness and test evidence](docs/specs/0004_release_readiness.md)
- [Spec 0005 — Transparent filesystem access for isolated agent sessions](docs/specs/0005_transparent_filesystem.md)
- [Spec 0006 — Dynamic access requests](docs/specs/0006_dynamic_access_requests.md)
- [Spec 0007 — Reviewable workspace changes](docs/specs/0007_reviewable_workspace_changes.md)
- [Spec 0008 — Policy discovery and simulation](docs/specs/0008_policy_discovery_and_simulation.md)
- [Spec 0009 — Credential and network mediation](docs/specs/0009_credential_and_network_mediation.md)
- [Spec 0010 — Independent audit and incident reconstruction](docs/specs/0010_incident_reconstruction.md)
- [Spec 0011 — Refactoring rules](docs/specs/0011_refactoring_rules.md)
- [Spec 0012 — Runtime boundaries](docs/specs/0012_runtime_boundaries.md)
- [Spec 0013 — Domain types](docs/specs/0013_domain_types.md)
- [Spec 0014 — Adapters and tests](docs/specs/0014_adapters_and_tests.md)
- [Spec 0015 — Remaining runtime gaps](docs/specs/0015_remaining_runtime_gaps.md)
- [Spec 0016 — Metered capabilities and threshold approvals](docs/specs/0016_bounded_service_budgets.md)
- [Spec 0017 — Leaf-grant stream identity and verifiable event cursors](docs/specs/0017_leaf_streams_and_verifiable_event_cursors.md)
- [Spec 0018 — Stateless threshold quorum public keys (`SuiteId::ThresholdV1`)](docs/specs/0018_threshold_quorum_keys.md)
- [Spec 0019 — Schema v2 composable protocol: domain-blind calls, carve-out scopes, subtree quotas, CAS, and effect commitments](docs/specs/0019_schema_v2_composable_protocol.md)
- [Deterministic protocol fixtures](docs/vectors/README.md)
- [Engineering rules](AGENTS.md)

## Verify

See the [script guide](scripts/README.md) for commands grouped by purpose.

The interoperability check requires OpenSSL 3.5 or newer with ML-DSA support. Set `OPENSSL_BIN` to select a particular installation.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo test --release -p capgate-protocol --locked
node scripts/verification/check_vectors.mjs
node scripts/verification/verify_openssl_interop.mjs --require-openssl35
node --check packages/mcp-proxy/src/cli.mjs
python3 scripts/compliance/test_compliance.py
python3 scripts/compliance/check_licenses.py
```

For Rattle development only, `python3 scripts/verification/check_toolchain.py` checks the sibling repositories against [the pinned revisions](toolchain.lock.json). The demo and Rust tests run without those repositories.

## Contributing

See [SECURITY.md](SECURITY.md) for private reporting guidance.
Read [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and license checks.
The [release checklist](compliance/README.md) covers attribution and provenance.

[Apache-2.0](LICENSE)
