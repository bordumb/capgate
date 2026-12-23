export declare const FLAG_REQUIRE_ANCHOR: number;
export declare const FLAG_REQUIRE_FINAL_ANCHOR: number;
export declare const FLAG_STRICT_VERDICT: number;
export declare const FLAG_REDACTED: number;
export declare const FLAG_REQUIRE_STRICT_READ_LOG: number;
export declare const MAX_WASM_ALLOC_BYTES: number;
export declare const MAX_WASM_BINARY_BYTES: number;

export type ByteInput = Uint8Array | ArrayBuffer | ArrayBufferView | string;

export interface VerifyBundleRequest {
  audience: string;
  workspace?: Uint8Array;
  workspaceHex?: string;
  jsonl: ByteInput;
  sidecar: ByteInput;
  trustedHistory: ByteInput;
  effectiveIntervals: ByteInput;
  anchor?: ByteInput | null;
  witnessProof?: ByteInput | null;
  witnessKey?: ByteInput | null;
  releaseManifest?: ByteInput | null;
  publisherKey?: ByteInput | null;
  omissionManifest?: ByteInput | null;
  requireAnchor?: boolean;
  requireFinalAnchor?: boolean;
  strictVerdict?: boolean;
  redacted?: boolean;
  requireStrictReadLog?: boolean;
  rawFlags?: number;
}

export interface InspectChainRequest {
  nowUnixS: number | bigint;
  chain: ByteInput;
  policy: ByteInput;
  trust: ByteInput;
  rawFlags?: number;
}

export interface HostAssertionsSummary {
  exec_outcomes_host_asserted: number;
  reconciled_host_asserted: number;
  outputs_verified_by_bytes: number;
  effects_verified_by_bytes: number;
  host_confinement_unverified_offline: boolean;
}

export interface QuotaPoolSummary {
  grant: string;
  chain_id: string;
  hop_index: number;
  namespace_id: number;
  units: [string, string];
  settled: [number, number];
  unresolved_reserved: [number, number];
  released: [number, number];
  max_per_call: [number | null, number | null];
  ceiling: [number | null, number | null];
}

export interface VerificationReport {
  verified: boolean;
  derived_redacted_report: boolean;
  executable_verified: boolean;
  records: number;
  allowed: number;
  denied: number;
  revoked: number;
  succeeded: number;
  failed: number;
  not_executed: number;
  unknown: number;
  precondition_failed: number;
  reconciled: number;
  pending: number;
  verified_outputs: number;
  verified_effects: number;
  checkpoints: number;
  anchored: boolean;
  unanchored_suffix: number;
  strict_observations: number;
  fast_observations: number;
  recovered_observations: number;
  recovered_after_revocation_observations: number;
  unclosed_observation_sessions: number;
  quota_completeness_certified: boolean;
  host_assertions: HostAssertionsSummary;
  backends: number[];
  head: string;
  quota_pools: QuotaPoolSummary[];
  disclosed_actions_replayed?: number;
  withheld_actions_commitment_checked?: number;
  withheld_outputs?: number;
  withheld_verifications?: string[];
  manifest_sha512?: string;
}

export interface BundleFingerprints {
  deployment: string;
  journal: string;
  sidecar: string;
  history: string;
  windows: string;
  anchor: string | null;
  witness_proof: string | null;
  witness_key: string | null;
  release_manifest: string | null;
  publisher_key: string | null;
  omission_manifest: string | null;
}

export interface VerifyBundleResult {
  ok: boolean;
  error_code: string | null;
  error: string | null;
  report: VerificationReport | null;
  fingerprints: BundleFingerprints | null;
}

export interface ScopeSummary {
  match_mode: "exact" | "prefix";
  path: string;
}

export interface QuotaLimitSummary {
  slot_id: number;
  max_per_call: number;
  max_total: number;
}

export interface DependencySummary {
  root_kid: string;
  chain_id: string;
  parent_kid: string;
  previous: string;
  revocation_id: string;
}

export interface InspectedChainSummary {
  namespace_id: number;
  scope: ScopeSummary;
  excludes: ScopeSummary[];
  quotas: QuotaLimitSummary[];
  mask: number;
  can_delegate: boolean;
  not_before: number;
  exp: number;
  hop_count: number;
  leaf_kid: string;
  root_kid: string;
  chain_id: string;
  dependencies: DependencySummary[];
}

export interface InspectChainResult {
  ok: boolean;
  error_code: string | null;
  error: string | null;
  chain: InspectedChainSummary | null;
}

export interface CapgateWasmVerifier {
  rawInstance: WebAssembly.Instance;
  verifyBundle(req: VerifyBundleRequest): VerifyBundleResult;
  verifyBundleFrame(frameBytes: ByteInput): VerifyBundleResult;
  inspectChain(req: InspectChainRequest): InspectChainResult;
  inspectChainFrame(frameBytes: ByteInput): InspectChainResult;
}

export declare function parseWasmImportCount(wasmSource: ByteInput): number;
export declare function encodeVerifyBundleRequest(req: VerifyBundleRequest): Uint8Array;
export declare function encodeInspectChainRequest(req: InspectChainRequest): Uint8Array;
export declare function loadVerifier(
  wasmSource: ByteInput | WebAssembly.Module,
): Promise<CapgateWasmVerifier>;
