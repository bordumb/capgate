# Capgate

Capgate lets an agent read, list, write or invoke external resource adapters under a delegated capability grant. A caller signs the exact operation, target scope and sequence counter with a post-quantum leaf key. A local gateway checks the grant chain, records the authorization decision, and records the execution outcome separately. An offline verifier replays every decision from the signed log without trusting or contacting the gateway.

**Experimental Rust implementation for macOS and Linux.** The [candidate evaluator and independent model](docs/0002_acceptance.md) have local checks. Executable verification remains open. The current backend uses Rust. Treat this as a development preview.

## Try it in 30 seconds

Requires only stable Rust and a C compiler for bundled SQLite—no cloud account, no external database, no Node setup for the first command and no model API key:

```sh
cargo build --locked -p capgate-cli
./target/debug/capgate demo --keep /tmp/capgate-try
```

In under five seconds, `capgate demo` mints real `ML-DSA-65 + Ed25519` and `2-of-2` `ThresholdV1` delegation chains, executes five capability workflows across three `ResourceAdapter` domains in SQLite `WAL`, deletes the gateway database, and replays the exported log from genesis:

```text
[capgate demo] host=macos mode=cooperative enforced_ready=false (in-process quickstart mediates gateway & staged-session calls; Linux enforced FUSE/openat2/seccomp_unotify closes direct-filesystem bypass)

[1/5] Same-folder secret carve-out (namespace=1 FsPath, ML-DSA-65 + Ed25519)
  ALLOW  read_file src/checkout/tax.rs              outcome=Succeeded
  DENY   read_file src/checkout/.env.production     reason=ResourceDenied (file exists on disk; 0 secret bytes disclosed)

[2/5] Subagent swarm budget-amplification defense (namespace=2 ResourcePath, 5000 usd_cent pool)
  ALLOW  subagent-1 refund 2500 usd_cent  reason=Ok remaining=2500 usd_cent
  ALLOW  subagent-2 refund 2500 usd_cent  reason=Ok remaining=0 usd_cent
  DENY   subagent-3 refund 1000 usd_cent  reason=QuotaExceeded remaining=0 usd_cent

[3/5] Private staged edit & concurrent clobber CAS (namespace=4 LocalWorkspaceRevision)
  ALLOW  reviewer apply agent-a (r1->r2)            outcome=Succeeded pre_state=.. effect=..
  CAS    reviewer apply racing agent-b (stale r1)   outcome=PreconditionFailed observed=.. (0 bytes clobbered)

[4/5] 2-of-2 ThresholdV1 break-glass & cross-branch revocation cascade (Hop v3)
  ALLOW  read_file src/treasury/wire.rs             outcome=Succeeded (2-of-2 leads co-signed, tethered to checkout session)
  REVOKE primary src/checkout session               decision=RevokedAck (single revocation order)
  DENY   read_file src/checkout/tax.rs              reason=Revoked (primary session killed)
  DENY   read_file src/treasury/wire.rs             reason=Revoked (cross-branch break-glass killed automatically)

[5/5] Serverless post-quantum offline replay (gateway closed & state DB deleted)
  VERIFIED records=22 allowed=7 denied=4 revoked=1 succeeded=6 precondition_failed=1 anchored=true unanchored_suffix=0 settled=5000/5000 usd_cent rev2_effect_verified=true
```

`capgate demo --keep /tmp/capgate-try` prints three copy-paste challenges pinned to your generated workspace ID:

1. **Corrupt one byte in a copy of the signed log** (`/tmp/capgate-try/audit-tampered`) and watch `capgate verify-receipt --require-final-anchor` catch the exact tampered record while keeping `/tmp/capgate-try/audit` intact.
2. **Reconstruct the incident, `usd_cent` budget & verified `rev2.snapshot` effect timeline offline** with `./target/debug/capgate audit explain '/tmp/capgate-try/audit' --trust '/tmp/capgate-try/trust' --unit-catalog '/tmp/capgate-try/audit/unit-catalog.toml' --effect-for <APPLY_RECEIPT> --effect '/tmp/capgate-try/audit/rev2.snapshot' --require-final-anchor --show-paths`.
3. **Run an isolated command inside the carved-out checkout view** with `./target/debug/capgate run` (confirming `tax.rs` is visible while `.env.production` is absent from the projected directory).

### Split Unix-socket MCP demo & offline policy simulation

To exercise the split-process `capgate serve` Unix-socket daemon with the Node.js MCP proxy adapter (requires Node.js 22+ and Python 3.11+):

```sh
python3 scripts/cli/demo.py
python3 scripts/cli/offline_demo.py
```

[demo.py](scripts/cli/demo.py) delegates read access from `src` to `src/auth`, sends JSON-RPC `2025-03-26` tool calls through `packages/mcp-proxy`, revokes the child grant mid-session, and verifies the anchored export offline. [offline_demo.py](scripts/cli/offline_demo.py) synthesizes and simulates a narrower least-privilege candidate grant against recorded task history without touching a running gateway (see the [offline guide](docs/offline-review.md)).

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

- **Cooperative mode** runs on macOS and Linux. A caller with independent filesystem access can bypass the gateway.
- **Enforced mode** runs on Linux via `capgate run --mode enforced` (unprivileged user/mount/network namespaces, `/dev/fuse` with `FOPEN_DIRECT_IO` per-read mediation, `openat2`, `seccomp_unotify` `mmap` supervision, and live `capgate access install --session <ID>` keyring hot-reload) or operator-supplied multi-principal isolation. Non-Linux and unconfigured containers fail closed without silent downgrade. See the [threat boundary](docs/specs/0001_initial_spec.md#1-threat-boundary) and [Spec 0026](docs/specs/0026_linux_enforced_fuse_sessions_and_hot_reload.md).
- **Socket transport** uses one authenticated Unix socket connection per call. Upgrade the daemon and clients together for IPC v2. Clients pin the gateway public key. Requests and replies are signed and include fresh challenges from both peers. Local filesystem permissions and OS isolation protect confidentiality. Keep the socket in a trusted directory outside the workspace, without group or other write access. Use mode `0600` by default or `0660` with a dedicated group.
- **Evidence** separates authorization from execution. A signed outcome is a gateway assertion. Offline replay checks the signed history against independently supplied policy history and activation intervals. Only a trusted checkpoint bounds truncation. `--strict-verdict` requires a publisher-signed `RattleReleaseManifest` (`--release-manifest` and `--publisher-key`); `--check-host-claim` fails closed until authenticated host markers are supplied.

## Components

| Component | Responsibility |
| --- | --- |
| [Files](crates/capgate-files) | Bounded input reads, host containment preflight and shared file metadata checks |
| [Protocol](crates/capgate-protocol) | Canonical codecs, resource scopes and the pure Rust evaluator |
| [Crypto](crates/capgate-crypto) | Hybrid ML-DSA-65 + Ed25519 by default, ML-DSA-87, SLH-DSA-SHAKE-256f, Ed25519 compatibility and ThresholdV1 profiles, signed log replay and [interop fixtures](docs/vectors/README.md) |
| [SDK](crates/capgate-sdk) | Caller keys, provisioning inputs, delegation, access elevation, policy simulation, multi-enclave merge and offline verification |
| [Runtime](crates/capgate-runtime) | Gateway startup and recovery, MCP sessions, local staged CoW workspaces, SQLite WAL state, dispatch, revocation, checkpoints and exports |
| [CLI](crates/capgate-cli) | Command arguments, `capgate demo`, `capgate run`/`session`, standard streams, result formatting and exit status |
| [Node adapter](packages/mcp-proxy) | Launches `capgate mcp-proxy` over standard input and output |

Rust callers can use `capgate-sdk` without the gateway or SQLite. The [Rust workflow test](crates/capgate-cli/tests/library/sdk/workflow.rs) shows how to provision a gateway, submit signed requests and verify an anchored export with independently pinned trust inputs. Check the receipt, checkpoint and export results separately. A failed export can follow a committed action.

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
- [Spec 0020 — Rattle `EvaluateActionV2` evaluator, Stage 2 obligations and release-manifest verification](docs/specs/0020_rattle_v2_evaluator_and_stage2_obligations.md)
- [Spec 0021 — Cross-branch revocation dependencies and dynamic access elevation](docs/specs/0021_cross_branch_revocation_dependencies_and_elevation.md)
- [Spec 0022 — Schema-v2 policy discovery, counterfactual quota simulation and FIPS 205 `SlhDsaShake256f`](docs/specs/0022_schema_v2_policy_simulation_and_slh_dsa_profile.md)
- [Spec 0023 — Unified single-host session CLI, staged CoW workspace lifecycle and disconnected edge enclave merge](docs/specs/0023_unified_session_cli_cow_workspaces_and_edge_merge.md)
- [Spec 0024 — Thirty-second local developer quickstart and README front door](docs/specs/0024_thirty_second_developer_quickstart.md)
- [Spec 0025 — Computer-use agent integration and adversarial UI mediation stress test](docs/specs/0025_computer_use_agent_integration_stress_test.md)
- [Spec 0026 — Single-user Linux Enforced FUSE session supervision, held-handle revocation and live keyring hot-reload](docs/specs/0026_linux_enforced_fuse_sessions_and_hot_reload.md)
- [Spec 0027 — Cryptographic omission manifests for redacted audit bundles, cross-schema epoch rotation replay and checkpoint-snapshotted startup](docs/specs/0027_redacted_evidence_epoch_upgrade_and_checkpoint_snapshots.md)
- [Spec 0028 — Pure-Rattle Stage 2 raw-chain evaluator, verified SHA-512/384 obligations and automated Linux CI qualification](docs/specs/0028_rattle_linux_ci_qualification_and_stage2_evaluator.md)
- [Spec 0029 — Ergonomic CLI porcelain, project links and deployment homes](docs/specs/0029_ergonomic_cli_porcelain_and_deployment_homes.md)
- [Spec 0030 — Zero-import WebAssembly offline verifier and portable evidence inspector](docs/specs/0030_wasm_offline_verifier_and_portable_evidence_inspector.md)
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
