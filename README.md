# capgate

**v0.1 implementation (Rust reference evaluator, RFC 10073 hybrid + ML-DSA-87 + Ed25519Compat, SQLite WAL state, CLI, and offline verifier).** The formally verified Linux x86-64 Rattle evaluator (`core/evaluator`, Stage 1) and `--strict-verdict` release-manifest verification land in v0.2 per [0002](docs/specs/0002_rattle_migration.md).

`capgate` lets an agent delegate narrower filesystem grants, authorize specific typed invocations with leaf Proof-of-Possession, serialize replay and revocation durably, and emit independently replayable genesis-to-head evidence bundles.

| Boundary | Status in v0.1 |
|---|---|
| `capgate-protocol` | Canonical v1 codecs, `ResourceScope`, `CPGE` envelope, immutable parsed views, pure Rust evaluator matching all [v1 fixtures](docs/vectors/README.md) |
| `capgate-crypto` | RFC 10073 `id-MLDSA65-Ed25519-SHA512` (default), pure FIPS 204 ML-DSA-87 (`cnsa2`), strict RFC 8032 Ed25519, retroactive cutoff replay, `strict_verdict` fails closed until Stage 1 |
| `capgate-runtime` | Strict JSON-RPC 2.0 classifier (no duplicate keys, depth ≤ 16), SQLite WAL + `synchronous=FULL` store, `AuthorizedInvocation`, Linux `openat2` / explicit non-Linux cooperative mode |
| `capgate-sdk`, `capgate-cli`, `@capgate/mcp` | `keygen`, `provision`, `grant`, `attenuate`, `revoke`, `sign-action`, `submit`, `submit-revoke`, `checkpoint`, `mcp-proxy` (combined cooperative demo), `verify-receipt` (requires `--trusted-history` and `--effective-intervals` with LF-only `<epoch> <128-lower-hex-policy-digest> <valid_from> <valid_until>\n` lines; `--strict-verdict` and `--check-host-claim` fail closed until v0.2) |
| `core/evaluator` | v0.2 target — see [0002](docs/specs/0002_rattle_migration.md) and [build notes](core/evaluator/README.md) |

No NSS certification, CMVP validation, hardware attestation, or distributed consensus is claimed. **Platform scope in v0.1:** `capgate-runtime`, `capgate-sdk`, and `capgate-cli` target **Unix platforms (macOS and Linux)** for `flock`-based single-owner state locking and descriptor-identity checks; Windows is not supported in v0.1. Non-Linux Unix hosts must select `--mode cooperative` explicitly (enforced mode requires Linux `openat2`). Legacy stores halted with `export_halted = 1` and no pins require `capgate checkpoint --export-jsonl <path> --export-sidecar <path>` to clear the ambiguous halt.

## Upgrade stores created before epoch windows

The gateway requires one effective interval per stored policy epoch. If the store has no schedule, stop the gateway and migrate it once using the independently pinned intervals for that deployment.

```sh
capgate migrate-epoch-windows --state "$DB" --audience "$AUDIENCE" \
  --workspace "$WORKSPACE_ID" --effective-intervals "$TRUSTED_INTERVALS"
```

Use the same LF-terminated file as `verify-receipt`, with one line per epoch in increasing order. Each line contains the decimal epoch, 128 lowercase hex policy digest, inclusive start and exclusive end in Unix seconds, separated by single spaces. Stored timestamps must fit a nonnegative signed 64-bit integer. Use the original activation schedule from the deployment operator. Key validity dates alone cannot establish when a policy was active.

Migration checks every digest, requires contiguous intervals and replays the signed log before committing. It preserves the existing log and counters and refuses to overwrite a populated or partial schedule. If you cannot establish the original schedule, keep the store offline until the deployment history is reconciled.

## Specifications

- [Spec 0001 — Protocol, authorization semantics, evidence and acceptance tests](docs/specs/0001_initial_spec.md)
- [Spec 0002 — Rattle migration, proof obligations and release gates](docs/specs/0002_rattle_migration.md)
- [Deterministic protocol fixtures](docs/vectors/README.md)
- [Engineering rules](AGENTS.md)

## Verify

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo test --release -p capgate-protocol --locked
node scripts/check-vectors.mjs
node --check packages/mcp-proxy/src/cli.mjs
python3 scripts/check-toolchain.py
```

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for DCO sign-off and license checks.
The [release checklist](compliance/README.md) covers attribution and provenance.

[Apache-2.0](LICENSE)
