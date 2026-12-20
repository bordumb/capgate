# capgate

**Pre-v0.1 design and workspace scaffold.** The CLI exits with status 2 for every command. There is no usable gateway, verifier, verified executable or published installation workflow in this tree.

Capgate is designed to let an agent delegate a narrower filesystem grant, authorize a specific action and retain evidence that another party can check offline. The v1 contract binds the caller's signature to one chain, workspace and typed call. A verifier must rebuild the evaluator input from that evidence before replaying the decision.

| Boundary | Planned responsibility |
|---|---|
| Caller | Hold the leaf key separately from the gateway and sign each action |
| Rust gateway (v0.1) | Authenticate delegations, classify requests, serialize replay and revocation state, record decisions and dispatch at most once |
| Built-in Linux executor | Open resources under a pinned workspace handle. Enforced mode requires isolation from alternate access paths |
| Audit verifier | Verify signatures, reconstruct state and compare input and output bytes. Execution outcomes, time and host settings remain gateway assertions |
| Rattle evaluator (v0.2 target) | Prove the bounded codec and policy transition with a separate blocking I/O contract |

External MCP forwarding is cooperative. v1 requires proof of possession. The default signature profile targets RFC 10073 composite ML-DSA-65/Ed25519. The optional CNSA 2.0 algorithm-selection profile uses pure ML-DSA-87 and SHA-384. No certification or validation is claimed.

## Read first

- [Protocol, authorization semantics, evidence and acceptance tests](docs/specs/0001_initial_spec.md)
- [Rattle migration, proof obligations and release gates](docs/specs/0002_rattle_migration.md)
- [Deterministic protocol fixtures](docs/vectors/README.md)
- [Engineering rules](AGENTS.md)

## Check the scaffold

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo package --workspace --locked --offline --allow-dirty --target-dir "$(mktemp -d)"
node scripts/check-vectors.mjs
```

These checks cover scaffold invariants, packaging and fixture reproducibility. They do not demonstrate working authorization or cryptography. The fresh target directory prevents Cargo from reusing earlier local packages with the same version. Packaging checks the current tree without publishing. Node 22 or newer uses only built-in modules for the fixture check. No Bazel installation is needed for those commands.

With the sibling source checkouts available, run `python3 scripts/check-toolchain.py` to check [reviewed source pins](toolchain.lock.json). See [the evaluator build notes](core/evaluator/README.md) for what still blocks a verdict.

[Apache-2.0](LICENSE)
