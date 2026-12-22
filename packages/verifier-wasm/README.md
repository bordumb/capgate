# `@capgate/verifier-wasm`

Zero-import WebAssembly offline evidence verifier and `.cap` delegation chain inspector for Capgate ([Spec 0030](https://github.com/bordumb/capgate/blob/main/docs/specs/0030_wasm_offline_verifier_and_portable_evidence_inspector.md)).

- **Zero host imports:** compiled from pure Rust (`capgate-protocol` + `capgate-crypto`) with `--target wasm32-unknown-unknown` and zero `env`, WASI, clock, filesystem, or RNG imports.
- **Byte-for-byte parity:** shares a single pure-memory verification owner with native `capgate verify-receipt --json` across `HybridEd25519MlDsa65`, `Cnsa2MlDsa87`, `Ed25519Compat`, `SlhDsaShake256f`, `ThresholdV1`, `Hop.version = 3`, multi-domain `Policy.schema = 2`, `Spec 0027` redacted `OmissionManifest`, RFC 9162 `WitnessInclusionProof`, and `Spec 0020` `--strict-verdict` release manifests.
- **Bounded, zeroizing memory ABI:** frees and zeroizes every request and response buffer in a `finally` block.

## Usage

```js
import { loadVerifier } from "@capgate/verifier-wasm";

const verifier = await loadVerifier(wasmBytes);
const result = verifier.verifyBundle({
  audience: "my-app",
  workspaceHex: "0102030405060708090a0b0c0d0e0f10",
  jsonl: auditJsonlBytes,
  sidecar: sidecarBytes,
  trustedHistory: historyBytes,
  effectiveIntervals: intervalsBytes,
  requireFinalAnchor: true,
  anchor: anchorBytes,
});
```
