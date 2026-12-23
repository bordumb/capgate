#!/usr/bin/env node
// Native-CLI vs. zero-import WASM differential parity & single-instance negative controls (Spec 0030 §4).

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  MAX_WASM_ALLOC_BYTES,
  MAX_WASM_BINARY_BYTES,
  loadVerifier,
  parseWasmImportCount,
} from "../index.mjs";

const [wasmPath, manifestPath] = process.argv.slice(2);
if (!wasmPath || !manifestPath) {
  console.error("usage: node parity.mjs <capgate_wasm.wasm> <fixtures_manifest.json>");
  process.exit(2);
}

const wasmBytes = fs.readFileSync(wasmPath);
assert.equal(parseWasmImportCount(wasmBytes), 0, "WASM binary must have 0 imports");
assert.ok(
  wasmBytes.length <= MAX_WASM_BINARY_BYTES,
  `WASM binary ${wasmBytes.length} exceeds 1.5 MiB ceiling (${MAX_WASM_BINARY_BYTES})`,
);

// Single long-lived WebAssembly.Instance reused across every parity case and every fault injection.
const verifier = await loadVerifier(wasmBytes);
const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
const baseDir = path.dirname(manifestPath);

function readOpt(rel) {
  return rel ? fs.readFileSync(path.join(baseDir, rel)) : null;
}

function buildReq(c) {
  return {
    audience: c.audience,
    workspaceHex: c.workspace_hex,
    jsonl: fs.readFileSync(path.join(baseDir, c.jsonl)),
    sidecar: fs.readFileSync(path.join(baseDir, c.sidecar)),
    trustedHistory: fs.readFileSync(path.join(baseDir, c.trusted_history)),
    effectiveIntervals: fs.readFileSync(path.join(baseDir, c.effective_intervals)),
    anchor: readOpt(c.anchor),
    witnessProof: readOpt(c.witness_proof),
    witnessKey: readOpt(c.witness_key),
    releaseManifest: readOpt(c.release_manifest),
    publisherKey: readOpt(c.publisher_key),
    omissionManifest: readOpt(c.omission_manifest),
    requireAnchor: Boolean(c.require_anchor),
    requireFinalAnchor: Boolean(c.require_final_anchor),
    strictVerdict: Boolean(c.strict_verdict),
    redacted: Boolean(c.redacted),
    requireStrictReadLog: Boolean(c.require_strict_read_log),
  };
}

// 1. Differential parity against native `capgate verify-receipt --json` across all bundles.
for (const c of manifest.bundles) {
  const res = verifier.verifyBundle(buildReq(c));
  assert.equal(res.ok, true, `bundle ${c.name} failed in WASM: ${res.error_code}: ${res.error}`);
  assert.equal(res.error_code, null);
  assert.ok(res.fingerprints && typeof res.fingerprints.journal === "string");
  assert.deepEqual(
    res.report,
    c.expected_native_json,
    `WASM report diverged from native CLI for bundle ${c.name}`,
  );
}

// 2. Delegation chain inspection across Hop v1/v2/v3 + negative controls.
for (const ch of manifest.chains) {
  const res = verifier.inspectChain({
    nowUnixS: ch.now_unix_s,
    chain: fs.readFileSync(path.join(baseDir, ch.chain)),
    policy: fs.readFileSync(path.join(baseDir, ch.policy)),
    trust: fs.readFileSync(path.join(baseDir, ch.trust)),
  });
  assert.equal(res.ok, ch.expect_ok, `chain ${ch.name} ok mismatch: ${res.error}`);
  if (ch.expect_ok) {
    assert.equal(res.chain.namespace_id, ch.expected_namespace_id);
    assert.equal(res.chain.scope.path, ch.expected_scope);
    assert.equal(res.chain.mask, ch.expected_mask);
    assert.equal(res.chain.hop_count, ch.expected_hop_count);
    assert.equal(res.chain.excludes.length, ch.expected_excludes);
    assert.equal(res.chain.quotas.length, ch.expected_quotas);
    assert.equal(res.chain.dependencies.length, ch.expected_dependencies);
  }
}

// 3. Single-instance negative controls (Spec 0030 §4 a..f) on the SAME WebAssembly.Instance.
for (const fault of manifest.negative_controls) {
  const req = buildReq(fault);
  if (typeof fault.raw_flags === "number") {
    req.rawFlags = fault.raw_flags;
  }
  const res = verifier.verifyBundle(req);
  assert.equal(
    res.ok,
    false,
    `negative control ${fault.name} unexpectedly succeeded in WASM`,
  );
  assert.ok(res.error_code, `negative control ${fault.name} missing error_code`);
  if (fault.expected_error_code) {
    assert.equal(
      res.error_code,
      fault.expected_error_code,
      `negative control ${fault.name} expected ${fault.expected_error_code}, got ${res.error_code} (${res.error})`,
    );
  }
}

// 4. Memory-boundary and forged-pointer ABI negative controls (Spec 0030 §4 f).
assert.throws(
  () => verifier.verifyBundleFrame(new Uint8Array(0)),
  RangeError,
  "empty frame must fail closed in JS with RangeError before wasm alloc",
);
assert.throws(
  () => verifier.verifyBundleFrame(new Uint8Array(MAX_WASM_ALLOC_BYTES + 1)),
  RangeError,
  "oversize frame (>32MiB) must fail closed in JS with RangeError before ToInt32 wasm alloc",
);
const exports = verifier.rawInstance.exports;
assert.equal(exports.capgate_wasm_alloc(0), 0, "alloc(0) must return 0");
assert.equal(
  exports.capgate_wasm_alloc(MAX_WASM_ALLOC_BYTES + 1),
  0,
  "alloc(>32MiB) must return 0",
);
assert.equal(
  exports.capgate_wasm_verify_bundle(0xdeadbeef, 16, 0x1000),
  0,
  "forged ptr verify_bundle must return 0 without trapping",
);
assert.equal(
  exports.capgate_wasm_inspect_chain(0xdeadbeef, 16, 0x1000),
  0,
  "forged ptr inspect_chain must return 0 without trapping",
);
exports.capgate_wasm_free(0xdeadbeef, 64); // must be a safe no-op without trapping

// 5. Prove the exact same WebAssembly.Instance remains healthy after all faults & ABI probes!
const finalCheck = verifier.verifyBundle(buildReq(manifest.bundles[0]));
assert.equal(finalCheck.ok, true, "instance poisoned after negative controls");
assert.deepEqual(finalCheck.report, manifest.bundles[0].expected_native_json);

console.log(
  `WASM parity PASSED: ${manifest.bundles.length} bundles, ${manifest.chains.length} chains, ${manifest.negative_controls.length} negative controls, size=${wasmBytes.length} bytes, imports=0.`,
);
