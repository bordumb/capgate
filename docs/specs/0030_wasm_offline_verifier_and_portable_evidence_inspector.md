# Spec 0030 — Zero-import WebAssembly offline evidence verifier and portable grant inspector

**Status** Complete.

**Evidence** Verified end-to-end across pure-Rust shared verification ([bundle.rs](../../crates/capgate-crypto/src/bundle.rs)), zero-import `wasm32-unknown-unknown` cdylib ([lib.rs](../../integrations/capgate-wasm/src/lib.rs), `638,833` bytes stripped, `0` WASM host imports), zero-dependency JS/TS loader ([index.mjs](../../packages/verifier-wasm/index.mjs), [index.d.ts](../../packages/verifier-wasm/index.d.ts)), native-CLI vs. WASM differential parity and single-instance negative controls ([differential/offline_verifiers.rs](../../crates/capgate-cli/tests/differential/offline_verifiers.rs), [parity.mjs](../../packages/verifier-wasm/test/parity.mjs)), and full release packaging, SLSA provenance, zero-import verification, and offline npm smoke tests ([package_preview.py](../../scripts/release/package_preview.py), [verify_release_bundle.py](../../scripts/release/verify_release_bundle.py), [test_release_automation.py](../../scripts/release/test_release_automation.py), [release.yml](../../.github/workflows/release.yml), [ci.yml](../../.github/workflows/ci.yml)).

This specification defines a standalone, zero-import `wasm32-unknown-unknown`
WebAssembly packaging of Capgate's pure-Rust protocol and cryptographic replay
verifier (`integrations/capgate-wasm` and `packages/verifier-wasm`), enabling
air-gapped browsers, static audit pages, and serverless/WASI edge isolates to
verify complete or redacted evidence bundles, RFC 9162 witness proofs, and
`.cap` delegation chains with byte-for-byte verdict parity against
`capgate verify-receipt`, composing [Spec 0000](0000_design_philosophy.md),
[v1 cryptographic verification and replay](0001_initial_spec.md),
[CLI/SDK boundaries](0003_cli_sdk_boundaries.md),
[incident reconstruction](0010_incident_reconstruction.md),
[threshold quorum keys](0018_threshold_quorum_keys.md),
[schema v2 composable evidence](0019_schema_v2_composable_protocol.md),
[Stage 2 release manifests](0020_rattle_v2_evaluator_and_stage2_obligations.md),
[cross-branch revocation dependencies](0021_cross_branch_revocation_dependencies_and_elevation.md),
[pure FIPS 205 SLH-DSA](0022_schema_v2_policy_simulation_and_slh_dsa_profile.md) and
[cryptographic omission manifests](0027_redacted_evidence_epoch_upgrade_and_checkpoint_snapshots.md).

## 1. Verify an incident bundle in an air-gapped browser without installing a binary

1. **Zero-install external audit and interactive verification.**
   > Outside counsel, a customer compliance reviewer, or an engineer evaluating
   > Capgate receives an exported incident bundle (`audit.jsonl`, `sidecar.bin`,
   > optional `omission-manifest.json`, and optional `witness.proof`) alongside
   > their independently retained custody files (`history.bin`, `intervals.txt`,
   > `witness.pub`). Their corporate workstation blocks installing native CLI
   > binaries or Rust toolchains. With network access disabled, they drop the
   > bundle into a self-contained static HTML page (or interactive documentation
   > sandbox) running the compiled WebAssembly verifier and receive the exact
   > same genesis-to-head replay verdict, quota accounting, redaction status,
   > and tamper rejection as native `capgate verify-receipt`.
2. **Stateless edge and sandbox pre-verification.**
   > A platform service running inside a zero-filesystem WebAssembly isolate
   > (Cloudflare Workers, WASI, or an embedded plugin host) inspects and
   > cryptographically verifies a `.cap` delegation chain or signed witness tree
   > head in milliseconds without spawning a native subprocess or linking C
   > libraries.

Following [Spec 0000 §5](0000_design_philosophy.md#5-put-complexity-where-it-can-be-solved-once),
WebAssembly support MUST NOT introduce a second verification implementation or
leak browser/JavaScript concepts into core crates: one pure, zero-I/O Rust
verification owner checks every bundle identically across native CLI, Rust SDK,
and `wasm32-unknown-unknown`.

## 2. Work backwards from portable-verifier failure modes

| Failure mode | Required behavior |
|---|---|
| A JavaScript or TypeScript re-implementation of bundle replay drifts on canonical padding, RFC 10073 key separation, `ThresholdV1` member ordering, or RFC 9162 audit-path geometry. | Compile `capgate-protocol` and `capgate-crypto` directly to `wasm32-unknown-unknown`. Share one pure in-memory bundle parser and verifier (`verify_bundle_bytes`) between `capgate-sdk` and `integrations/capgate-wasm` so zero verification rules exist in JavaScript. |
| Pulling `wasm-bindgen`, `js-sys`, or `web-sys` couples the `.wasm` artifact to browser-specific JS glue, bloats the supply chain, or imports ambient `Date.now()` / `crypto.getRandomValues()` into deterministic replay. | Produce a **zero-import** `wasm32-unknown-unknown` `cdylib` (`import` section empty: zero `env`, WASI, clock, filesystem, or RNG host imports) exposing a minimal, bounded C-ABI linear-memory interface loadable directly via standard `WebAssembly.instantiate` in any browser, Node, Deno, Bun, Worker, or Wasmtime host. |
| A malformed `500 MiB` upload, integer overflow in `(ptr, len)`, or panic across `extern "C"` traps the WASM instance and leaves linear memory corrupted or sensitive bytes resident across calls. | Enforce explicit per-buffer and total allocation ceilings (`MAX_WASM_ALLOC_BYTES`) before allocation, validate all slices into protocol newtypes at the boundary, catch or forbid panics across every exported entrypoint (`0` traps on arbitrary fuzz/fault inputs so the same instance remains usable after rejecting bad input), and zeroize allocated input/output buffers on `capgate_wasm_free`. |
| A browser viewer displays a green "Verified" check while hiding that the log was unanchored, partially withheld via redaction, or reliant on unverified adapter cost assertions. | Return the full structured `verify-receipt --json` report schema—explicitly distinguishing `verified`, `anchored`, `unanchored_suffix`, `derived_redacted_report`, `executable_verified`, `quota_completeness_certified`, and `host_assertions`—and enforce `require_anchor`, `require_final_anchor`, `strict_verdict`, and `redacted` flags identically to `capgate verify-receipt`. |

## 3. Normative contracts

### 3.1 Single pure-memory verification owner (`crates/capgate-crypto` & `crates/capgate-sdk`)

1. **Shared zero-I/O bundle parser and verifier.**
   Extract the pure byte-slice parsers and cross-checks currently coupled to
   filesystem descriptors in `capgate-sdk`—canonical `audit.jsonl` record line
   decoding, `sidecar.bin` epoch/submission decoding, `intervals.txt` schedule
   parsing, `anchor` parsing, `enforce_witness_suite_against_history`, and
   `Spec 0027` `OmissionManifest` verification—into a zero-I/O module in
   `capgate-crypto` (or a pure shared submodule) with **zero** `std::fs` or
   `libc` calls:
   - `capgate-sdk` retains ownership of local OS file-custody checks
     (`open_regular`, `nlink() == 1`, disjoint custody directory validation, and
     single-descriptor streaming SHA-512) and delegates byte verification to the
     shared pure verifier.
   - `capgate-protocol` and `capgate-crypto` compile cleanly for
     `--target wasm32-unknown-unknown` without adding browser or JS crates to
     the root `Cargo.lock`.

### 3.2 Standalone zero-import WASM crate (`integrations/capgate-wasm`)

Create an optional standalone Cargo workspace `integrations/capgate-wasm`
(`Apache-2.0`, `crate-type = ["cdylib", "rlib"]`) with **zero** third-party
dependencies beyond local `capgate-protocol` and `capgate-crypto`:

1. **Zero WASM host imports.**
   Compiled with `--target wasm32-unknown-unknown --release` (with `getrandom`
   configured as unsupported on `wasm32` because verification is strictly
   deterministic and performs zero key generation), the resulting
   `capgate_wasm.wasm` binary MUST contain **zero** WASM import entries (verified
   by inspecting the WASM binary sections in automated tests) and remain
   `<= 1.5 MiB` stripped.
2. **Bounded C-ABI linear-memory exports.**
   Export strictly four functions with checked pointer/length arithmetic and
   bounded heap allocation (`MAX_WASM_ALLOC_BYTES = 32 * 1024 * 1024`):
   - `capgate_wasm_alloc(len: u32) -> u32`: allocates a zeroed buffer of `len`
     bytes (`1..=MAX_WASM_ALLOC_BYTES`), returning `0` fail-closed on `len == 0`
     or oversize requests.
   - `capgate_wasm_free(ptr: u32, len: u32)`: zeroizes `[ptr .. ptr + len]`
     before releasing the allocation.
   - `capgate_wasm_verify_bundle(req_ptr: u32, req_len: u32, out_len_ptr: u32) -> u32`:
     decodes a canonical length-delimited `CPWV` v1 verification request frame
     containing:
     - `deployment: Deployment`,
     - `flags: u8` (`require_anchor`, `require_final_anchor`, `strict_verdict`,
       `redacted`, non-zero reserved bits rejected fail-closed),
     - `jsonl_bytes`, `sidecar_bytes`, `trusted_history_bytes`,
       `effective_intervals_bytes`,
     - optional `(anchor_bytes)`, `(witness_proof_bytes, witness_key_bytes)`,
       `(release_manifest_bytes, publisher_key_bytes)`, and
       `(omission_manifest_bytes)`,
     runs full genesis-to-head replay across all supported suites
     (`HybridEd25519MlDsa65`, `Cnsa2MlDsa87`, `Ed25519Compat`,
     `SlhDsaShake256f`, `ThresholdV1`) and any `namespace_id` (`1..=u16::MAX`),
     and writes a deterministic UTF-8 JSON result buffer (`ok`, `error_code`,
     `report`, `fingerprints`).
   - `capgate_wasm_inspect_chain(req_ptr: u32, req_len: u32, out_len_ptr: u32) -> u32`:
     verifies a raw `.cap` `DelegationChain` against `(PolicyRecord,
     TrustBundle, now_unix_s)` and returns its effective `namespace_id`,
     `scope`, `excludes`, `quotas`, `mask`, `[not_before, exp)`, `leaf_kid`, and
     `Hop.version = 3` `dependencies` (or a structured rejection code).

### 3.3 Thin zero-dependency JS/TS loader, CI parity & release packaging (`packages/verifier-wasm`)

Provide a dependency-free ES module loader (`packages/verifier-wasm/index.mjs`
and `index.d.ts`, npm package `@capgate/verifier-wasm`) using standard
`WebAssembly.instantiate`, framing `CPWV` v1 requests in a fresh `Uint8Array`,
copying inputs in, reading the JSON verdict out, and calling `capgate_wasm_free`
in a `finally` block so caller buffers are always zeroized and released. Wire
`wasm32-unknown-unknown` build, zero-import binary inspection, and native-CLI
vs. WASM differential parity tests into `.github/workflows/ci.yml`, and wire
standalone `capgate-verifier-${VERSION}.wasm` (with SLSA build provenance
attestation and `SHA256SUMS`) and `@capgate/verifier-wasm` npm tarball
packaging, zero-import verification, and offline smoke tests into
`scripts/release/*` and `.github/workflows/release.yml`.

## 4. Acceptance and negative-control gates

- [x] **Zero-import `.wasm` build, release packaging & dependency isolation.** Build `integrations/capgate-wasm` for `wasm32-unknown-unknown --release --locked`, assert `0` entries in the `.wasm` import section, assert artifact size `<= 1.5 MiB`, confirm `capgate-protocol`, `capgate-crypto`, and `capgate-sdk` gain zero JS/WASM dependencies, verify `package_preview.py` + `verify_release_bundle.py` enforce zero imports, `<= 1.5 MiB`, notices, and SHA-256 parity between standalone `capgate-verifier-${VERSION}.wasm` and `@capgate/verifier-wasm`, and confirm `git rm -rf integrations/capgate-wasm packages/verifier-wasm` leaves all core workspaces green.
- [x] **Native-CLI vs. WASM differential parity across all suites, domains, redaction & witness proofs.** Execute `packages/verifier-wasm` under Node `WebAssembly.instantiate` against real bundles spanning all 4 base suites (`HybridEd25519MlDsa65`, `Cnsa2MlDsa87`, `Ed25519Compat`, `SlhDsaShake256f`), `ThresholdV1`, `Hop.version = 3`, multi-domain `Policy.schema = 2` adapter logs (including enterprise connector namespace shapes), `Spec 0027` redacted `OmissionManifest` bundles, `EE Spec 0005` RFC 9162 `WitnessInclusionProof` anchors, and `Spec 0020` `--strict-verdict` manifests, proving exact field-for-field agreement with `capgate verify-receipt --json`.
- [x] **In-instance tamper, downgrade & memory-boundary negative controls.** Within a single long-lived `WebAssembly.Instance`, inject: (a) a 1-bit record/signature forgery, (b) a truncated trailing checkpoint under `require_final_anchor`, (c) an `Ed25519Compat` witness-key downgrade against a `ProfileId::Default` / `Cnsa2` bundle, (d) an undeclared omitted sidecar entry and mutated `OmissionManifest` digest, (e) non-zero reserved request flag bits, and (f) `0`-byte and `> MAX_WASM_ALLOC_BYTES` allocation calls—asserting every fault returns a structured failure without trapping or poisoning a subsequent valid verification on the same WASM instance.
