// Zero-dependency WebAssembly loader for Capgate offline verification (Spec 0030 §3.3).

const CPWV_MAGIC = new Uint8Array([0x43, 0x50, 0x57, 0x56]); // "CPWV"
const CPWV_VERSION = 1;
const KIND_VERIFY_BUNDLE = 1;
const KIND_INSPECT_CHAIN = 2;

export const FLAG_REQUIRE_ANCHOR = 0x01;
export const FLAG_REQUIRE_FINAL_ANCHOR = 0x02;
export const FLAG_STRICT_VERDICT = 0x04;
export const FLAG_REDACTED = 0x08;
export const FLAG_REQUIRE_STRICT_READ_LOG = 0x10;
export const MAX_WASM_ALLOC_BYTES = 32 * 1024 * 1024;
export const MAX_WASM_BINARY_BYTES = 1_572_864;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function toBytes(input, label) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (typeof input === "string") return textEncoder.encode(input);
  throw new TypeError(`${label} must be Uint8Array, ArrayBuffer, or string`);
}

function parseHexBytes(hex, expectedLen, label) {
  if (typeof hex !== "string" || hex.length !== expectedLen * 2) {
    throw new TypeError(`${label} must be ${expectedLen * 2} lowercase hex characters`);
  }
  if (!/^[0-9a-f]+$/.test(hex)) {
    throw new TypeError(`${label} must contain only lowercase hex digits`);
  }
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

class FrameBuilder {
  constructor() {
    this.chunks = [];
    this.total = 0;
  }
  writeRaw(bytes) {
    this.chunks.push(bytes);
    this.total += bytes.length;
  }
  writeU8(v) {
    this.writeRaw(new Uint8Array([v & 0xff]));
  }
  writeU16(v) {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, v, true);
    this.writeRaw(b);
  }
  writeU32(v) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v, true);
    this.writeRaw(b);
  }
  writeU64(v) {
    const big = typeof v === "bigint" ? v : BigInt(v);
    if (big < 0n || big > 0xffff_ffff_ffff_ffffn) {
      throw new RangeError("u64 out of range");
    }
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, big, true);
    this.writeRaw(b);
  }
  writeBlob(bytes) {
    this.writeU32(bytes.length);
    this.writeRaw(bytes);
  }
  writeOptBlob(opt, label) {
    if (opt == null) {
      this.writeU8(0);
    } else {
      this.writeU8(1);
      this.writeBlob(toBytes(opt, label));
    }
  }
  writeOptPair(opt, labelA, labelB) {
    if (opt == null) {
      this.writeU8(0);
    } else {
      this.writeU8(1);
      this.writeBlob(toBytes(opt[0], labelA));
      this.writeBlob(toBytes(opt[1], labelB));
    }
  }
  finish() {
    const out = new Uint8Array(this.total);
    let offset = 0;
    for (const chunk of this.chunks) {
      out.set(chunk, offset);
      offset += chunk.length;
    }
    return out;
  }
}

/**
 * Parse a compiled WebAssembly binary and count entries in the import section (id 2).
 * Rejects malformed headers or truncated sections fail-closed.
 */
export function parseWasmImportCount(wasmSource) {
  const bytes = toBytes(wasmSource, "wasmSource");
  if (
    bytes.length < 8 ||
    bytes[0] !== 0x00 ||
    bytes[1] !== 0x61 ||
    bytes[2] !== 0x73 ||
    bytes[3] !== 0x6d ||
    bytes[4] !== 0x01 ||
    bytes[5] !== 0x00 ||
    bytes[6] !== 0x00 ||
    bytes[7] !== 0x00
  ) {
    throw new Error("invalid WebAssembly magic or version header");
  }
  let pos = 8;
  let imports = 0;
  const readLeb = () => {
    let res = 0;
    let shift = 0;
    for (let i = 0; i < 5; i++) {
      if (pos >= bytes.length) throw new Error("truncated LEB128 u32");
      const b = bytes[pos++];
      res |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) return res >>> 0;
      shift += 7;
    }
    throw new Error("overlong LEB128 u32");
  };
  while (pos < bytes.length) {
    const sectionId = bytes[pos++];
    const secLen = readLeb();
    const secEnd = pos + secLen;
    if (secEnd > bytes.length) throw new Error("truncated WebAssembly section");
    if (sectionId === 2) {
      const count = readLeb();
      if (pos > secEnd) throw new Error("truncated WebAssembly import section");
      imports += count;
    }
    pos = secEnd;
  }
  return imports;
}

/**
 * Encode a canonical CPWV v1 VerifyBundle request frame.
 */
export function encodeVerifyBundleRequest(req) {
  const b = new FrameBuilder();
  let flags = 0;
  if (req.requireAnchor) flags |= FLAG_REQUIRE_ANCHOR;
  if (req.requireFinalAnchor) flags |= FLAG_REQUIRE_FINAL_ANCHOR;
  if (req.strictVerdict) flags |= FLAG_STRICT_VERDICT;
  if (req.redacted) flags |= FLAG_REDACTED;
  if (req.requireStrictReadLog) flags |= FLAG_REQUIRE_STRICT_READ_LOG;
  if (typeof req.rawFlags === "number") flags = req.rawFlags & 0xff;

  const workspaceBytes =
    req.workspace instanceof Uint8Array
      ? req.workspace
      : parseHexBytes(req.workspaceHex, 16, "workspaceHex");
  if (workspaceBytes.length !== 16) {
    throw new TypeError("workspace must be exactly 16 bytes");
  }

  b.writeRaw(CPWV_MAGIC);
  b.writeU16(CPWV_VERSION);
  b.writeU8(KIND_VERIFY_BUNDLE);
  b.writeU8(flags);
  b.writeBlob(textEncoder.encode(req.audience));
  b.writeRaw(workspaceBytes);
  b.writeBlob(toBytes(req.jsonl, "jsonl"));
  b.writeBlob(toBytes(req.sidecar, "sidecar"));
  b.writeBlob(toBytes(req.trustedHistory, "trustedHistory"));
  b.writeBlob(toBytes(req.effectiveIntervals, "effectiveIntervals"));
  b.writeOptBlob(req.anchor, "anchor");
  const witnessPair =
    req.witnessProof != null || req.witnessKey != null
      ? [req.witnessProof, req.witnessKey]
      : null;
  b.writeOptPair(witnessPair, "witnessProof", "witnessKey");
  const manifestPair =
    req.releaseManifest != null || req.publisherKey != null
      ? [req.releaseManifest, req.publisherKey]
      : null;
  b.writeOptPair(manifestPair, "releaseManifest", "publisherKey");
  b.writeOptBlob(req.omissionManifest, "omissionManifest");
  return b.finish();
}

/**
 * Encode a canonical CPWV v1 InspectChain request frame.
 */
export function encodeInspectChainRequest(req) {
  const b = new FrameBuilder();
  const flags = typeof req.rawFlags === "number" ? req.rawFlags & 0xff : 0;
  b.writeRaw(CPWV_MAGIC);
  b.writeU16(CPWV_VERSION);
  b.writeU8(KIND_INSPECT_CHAIN);
  b.writeU8(flags);
  b.writeU64(req.nowUnixS);
  b.writeBlob(toBytes(req.chain, "chain"));
  b.writeBlob(toBytes(req.policy, "policy"));
  b.writeBlob(toBytes(req.trust, "trust"));
  return b.finish();
}

function invokeJsonExport(exports, fnName, frameBytes) {
  if (
    !Number.isSafeInteger(frameBytes.length) ||
    frameBytes.length === 0 ||
    frameBytes.length > MAX_WASM_ALLOC_BYTES
  ) {
    throw new RangeError(
      `${fnName} frame length ${frameBytes.length} outside allowed 1..=${MAX_WASM_ALLOC_BYTES} bytes`,
    );
  }
  const { memory, capgate_wasm_alloc: alloc, capgate_wasm_free: free } = exports;
  const fn = exports[fnName];
  const reqPtr = alloc(frameBytes.length);
  if (reqPtr === 0) {
    throw new Error(`capgate_wasm_alloc(${frameBytes.length}) failed`);
  }
  const outLenPtr = alloc(4);
  if (outLenPtr === 0) {
    free(reqPtr, frameBytes.length);
    throw new Error("capgate_wasm_alloc(4) failed");
  }
  let outPtr = 0;
  let outLen = 0;
  try {
    new Uint8Array(memory.buffer, reqPtr, frameBytes.length).set(frameBytes);
    outPtr = fn(reqPtr, frameBytes.length, outLenPtr);
    outLen = new DataView(memory.buffer).getUint32(outLenPtr, true);
    if (outPtr === 0 || outLen === 0) {
      throw new Error(`${fnName} returned empty ABI response`);
    }
    const copy = new Uint8Array(memory.buffer, outPtr, outLen).slice();
    return JSON.parse(textDecoder.decode(copy));
  } finally {
    if (outPtr !== 0 && outLen !== 0) {
      free(outPtr, outLen);
    }
    free(outLenPtr, 4);
    free(reqPtr, frameBytes.length);
  }
}

/**
 * Instantiate the zero-import Capgate WASM verifier from raw bytes or a compiled WebAssembly.Module.
 */
export async function loadVerifier(wasmSource) {
  let mod;
  if (wasmSource instanceof WebAssembly.Module) {
    mod = wasmSource;
  } else {
    const bytes = toBytes(wasmSource, "wasmSource");
    const importsCount = parseWasmImportCount(bytes);
    if (importsCount !== 0) {
      throw new Error(`refusing WASM module with ${importsCount} host imports`);
    }
    mod = await WebAssembly.compile(bytes);
  }
  const modImports = WebAssembly.Module.imports(mod);
  if (modImports.length !== 0) {
    throw new Error(`refusing WASM module with ${modImports.length} runtime imports`);
  }
  const instance = await WebAssembly.instantiate(mod, {});
  const exports = instance.exports;
  return {
    rawInstance: instance,
    verifyBundleFrame(frameBytes) {
      return invokeJsonExport(exports, "capgate_wasm_verify_bundle", toBytes(frameBytes, "frame"));
    },
    verifyBundle(req) {
      return invokeJsonExport(
        exports,
        "capgate_wasm_verify_bundle",
        encodeVerifyBundleRequest(req),
      );
    },
    inspectChainFrame(frameBytes) {
      return invokeJsonExport(exports, "capgate_wasm_inspect_chain", toBytes(frameBytes, "frame"));
    },
    inspectChain(req) {
      return invokeJsonExport(
        exports,
        "capgate_wasm_inspect_chain",
        encodeInspectChainRequest(req),
      );
    },
  };
}
