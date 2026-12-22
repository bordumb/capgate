# Spec 0020 — Rattle `EvaluateActionV2` evaluator, Stage 2 obligations and release-manifest verification

**Status** In progress. `EvaluateActionV2` (`CPG2`, `kind = 6`, `6,224`-byte payload) is implemented in `core/evaluator/` with standalone AnTT codec, precedence, tree-interval carve-out narrowing soundness (`carve_out_contains_sound` / `allow_ancestor_v2`), v2 revocation/sequence history lifting (`never_clears_v2` / `sequence_history_v2`), quota-overflow and loop-step theorems, 16 proof-mutation negative controls, `4,932`-exchange differential parity across `FsPath` and `ResourcePath`, Stage 2 `EvaluateRawChainV2`/`ObligationsV2` (`kinds = 4, 5`) zero-gap/zero-overlap span & full-transcript obligation verification, and publisher-signed `RattleReleaseManifest` `--strict-verdict` verification across both `verify-receipt` and `audit explain`. Native Linux `x86-64` Rattle ELF qualification (`scripts/verification/rattle/qualify_stage1_linux.sh`) and upstream `linux::read` descriptor-limit repinning remain separate per [Spec 0002](0002_rattle_migration.md).

**Evidence** [Model.antt](../../core/evaluator/specs/Model.antt), [Codec.antt](../../core/evaluator/proofs/Codec.antt), [Laws.antt](../../core/evaluator/proofs/Laws.antt), [Loops.antt](../../core/evaluator/proofs/Loops.antt), [Invariants.antt](../../core/evaluator/proofs/Invariants.antt), and [Guarantee.antt](../../core/evaluator/proofs/Guarantee.antt) verify the `6,224`-byte `EvaluateActionV2` evaluator ([wire.rt](../../core/evaluator/src/wire.rt), [resource.rt](../../core/evaluator/src/resource.rt), [policy.rt](../../core/evaluator/src/policy.rt), [main.rt](../../core/evaluator/src/main.rt)) via [check_grammar.py](../../scripts/verification/rattle/check_grammar.py), [check_logic.py](../../scripts/verification/rattle/check_logic.py) and [differential.py](../../scripts/verification/rattle/differential.py). [stage2.rs](../../crates/capgate-protocol/src/stage2.rs), [stage2.rs](../../crates/capgate-crypto/src/stage2.rs), [audit.rs](../../crates/capgate-cli/src/audit.rs), [integration/decision_proofs.rs](../../crates/capgate-crypto/tests/integration/decision_proofs.rs) and [evidence.rs](../../crates/capgate-cli/tests/integration/evidence.rs) verify Stage 2 `EvaluateRawChainV2`/`ObligationsV2` round-trips, `ThresholdV1` self-delimiting obligation spans, full-transcript `T(suite, domain, body)` signature checks, and publisher-signed `RattleReleaseManifest` `--strict-verdict` enforcement across `verify-receipt` and `audit explain`.

This specification extends the pure proved Rattle evaluator at `core/evaluator/`
to evaluate `Policy.schema = 2` frames (`EvaluateActionV2`, CPGE `kind = 6`,
`6,224`-byte payload), defines the reference wire codecs and obligation verifier
for [Spec 0002](0002_rattle_migration.md) Stage 2 raw-chain parsing (`kinds = 4,
5`), and specifies signed release-manifest verification for `--strict-verdict`,
composing [Spec 0000](0000_design_philosophy.md),
[v1 protocol contracts](0001_initial_spec.md#4-normative-contracts) and
[schema v2 composable primitives](0019_schema_v2_composable_protocol.md).

## 1. Keep the proved core in step with the protocol people actually deploy

> A security team adopts `Policy.schema = 2` so coding sessions can read
> `packages/parser` while carving out `packages/parser/.env`, cap a worker
> subtree to `50` operations and `65,536` write bytes, and mediate non-filesystem
> service calls over `ScopeKind::ResourcePath`. They should not have to choose
> between those boundaries and the proved Rattle decision core—nor trust an
> unverified binary label when running `capgate verify-receipt --strict-verdict`.

When `Policy.schema = 2` shipped on the Rust reference backend
([Spec 0019](0019_schema_v2_composable_protocol.md)), `core/evaluator/` still
accepted only `1,584`-byte `EvaluateActionV1` (`kind = 1`) and `160`-byte
`RevokeV1` (`kind = 2`) requests, and `--strict-verdict` remained unconditionally
unavailable. Closing that gap requires:

1. Extending `core/evaluator/` and its independent AnTT theorems to decide
   `EvaluateActionV2` (`kind = 6`, `6,224`-byte payload) alongside `kinds = 1, 2`
   with zero foreign or logic axioms.
2. Providing exact canonical codecs and transcript-obligation verification for
   Stage 2 raw-chain framing (`EvaluateRawChainV2` `kind = 4` and
   `ObligationsV2` `kind = 5`) across both `schema = 1` and `schema = 2`.
3. Replacing the placeholder `--strict-verdict` stub with cryptographic
   verification of an independently signed Rattle release manifest while still
   failing closed whenever a receipt used `BackendId::ReferenceRust` or an
   unqualified ELF digest.

## 2. Work backwards from how formal-core and strict-verdict claims fail

| Failure mode | Required behavior |
|---|---|
| `main.rt` allocates a `1,597`-byte stack buffer and rejects valid `6,236`-byte `EvaluateActionV2` envelopes as truncated or oversized. | Size the single-exchange `main.rt` intake buffer to `6,237` bytes (`12`-byte CPGE header + `6,224`-byte `EvaluateActionV2` payload + `1`-byte trailing-data probe) while preserving `#![never_panics]`, `always io`, `ensures io`, `limited_to` on `fd 0`/`fd 1` and the `Guarantee.antt` `refl` pin. |
| A subtle corner in carve-out narrowing lets a child hop drop an overlapping parent exclusion, or `used + cost` overflows `u64`. | State `carve_out_contains`, `carve_out_matches` and checked 2-slot quota arithmetic independently in `specs/Model.antt`, prove equivalence in `proofs/`, and require mutated implementations to fail `antt` checking. |
| Rust and Rattle disagree on rejection priority when a `schema = 2` request violates multiple rules simultaneously (for example, expired grant + exceeded quota, or malformed inactive exclude slot + revoked state). | Enforce identical decode-before-decide structural validation (`DENY / MALFORMED` with bytes `8..128` zeroed) followed by exact ordered priority `1..=9` across Rust, `capgate_core.unopt`, O3 `capgate_core` and `x86-run`. |
| Stage 2 `ObligationsV2` verification passes a prehashed `64`-byte digest into ML-DSA-87 or RFC 10073 composite verification instead of full transcript `T(s, d, body)`. | Offsets in every `111`-byte obligation slice the immutable `Submission` bytes directly; host signature verification always reconstructs `T(suite, domain, body)` over the selected slice and checks `D(suite, domain, body) == obligation.digest` in addition. |
| A gateway tags `AuthRecordBody` with a non-zero ELF hash, and `--strict-verdict` accepts it without checking who built or audited that binary. | Require an externally pinned publisher trust key and signed release manifest binding both ELF digests (`SHA-256` and `SHA-512`), toolchain pins, `ZERO_AXIOMS`, `FULL_EXECUTABLE_IS_BUILT_FROM`, `ANTT_CORE_BOTH` and `require_guarantee_pin = true`. Missing, unsigned or mismatched manifests fail closed. |

## 3. Normative contracts

### 3.1 `EvaluateActionV2` byte contract and priority in `core/evaluator/`

Extend `core/evaluator/src/{wire.rt,resource.rt,policy.rt,main.rt}` without C
FFI, foreign calls or logic axioms:

1. **CPGE header dispatch (`src/wire.rt`).** `payload_size(header)` accepts
   version `1` headers with `zero == 0` for:
   - `kind = 1` (`EvaluateActionV1`): `payload_len = 1,584` (`[48, 6, 0, 0]`)
   - `kind = 2` (`RevokeV1`): `payload_len = 160` (`[160, 0, 0, 0]`)
   - `kind = 6` (`EvaluateActionV2`): `payload_len = 6,224` (`[80, 24, 0, 0]`)
   All other kinds (including `DecisionV1 = 3` and Stage 2 `kinds = 4, 5` on the
   Stage 1 binary) return `0` and abort the exchange with exit code `1` without
   emitting a fabricated decision.
2. **Exact `6,224`-byte `EvaluateActionRequestV2` layout.** Match
   `crates/capgate-protocol/src/wire.rs` byte-for-byte:

```text
[0..4]       magic              = b"CPG2"
[4..6]       version            = 1u16
[6..7]       hop_count          = u8 (1..=8)
[7..8]       hash_alg           = u8 (1 = Sha512, 2 = Sha384)
[8..10]      req_namespace_id   = u16 (> 0)
[10..11]     state_revoked      = u8 (0 or 1)
[11..16]     reserved_hdr       = [0u8; 5]
[16..24]     now_unix_s         = u64
[24..32]     state_seq          = u64
[32..40]     action_seq         = u64
[40..48]     requested_caps     = u64 (!= 0; subset of 0x07 when req_namespace_id == 1)
[48..64]     req_cost           = [u64; 2]
[64..196]    req_resource       = Scope (132B; Exact; FsPath iff req_namespace_id == 1)
[196..200]   reserved_req       = [0u8; 4]
[200..216]   hop_namespaces     = [u16; 8] (active > 0; inactive == 0)
[216..280]   hop_caps           = [u64; 8] (active != 0, <= 0x07 when ns == 1; inactive == 0)
[280..344]   hop_not_before     = [u64; 8] (inactive == 0)
[344..408]   hop_exp_s          = [u64; 8] (active > hop_not_before; inactive == 0)
[408..1464]  hop_includes       = [Scope; 8] (active FsPath iff ns == 1; inactive all-zero)
[1464..1472] hop_exclude_counts = [u8; 8] (active 0..=4; inactive == 0)
[1472..5696] hop_excludes       = [[Scope; 4]; 8] (active [0..cnt] canonical sorted non-redundant
                                                   proper sub-scopes of include; rest all-zero)
[5696..5712] hop_quota_active   = [[u8; 2]; 8] (0 or 1; inactive hops == 0)
[5712..5840] hop_quota_per_call = [[u64; 2]; 8] (active quota: 0 < per_call <= total; else 0)
[5840..5968] hop_quota_total    = [[u64; 2]; 8] (inactive hop or inactive slot == 0)
[5968..6096] hop_quota_used     = [[u64; 2]; 8] (inactive hop or inactive slot == 0)
[6096..6160] action_digest      = [u8; 64] (SHA-384 zero-tail checked when hash_alg == 2)
[6160..6224] chain_digest       = [u8; 64] (SHA-384 zero-tail checked when hash_alg == 2)
```

3. **Ordered `EvaluateActionV2` decision relation (`src/policy.rt`).** Any
   structural decode violation returns `DENY / MALFORMED (1)` with all trailer
   fields zeroed. Canonical `EvaluateActionV2` frames evaluate in strict order:
   1. `state_revoked == 1` → `DENY / REVOKED (2)`
   2. `state_seq == u64::MAX` or `action_seq != state_seq + 1` → `DENY / REPLAY (3)`
   3. Any adjacent edge `i - 1 -> i` changes `namespace_id`, widens `caps`,
      moves `not_before` earlier, moves `exp` later, violates
      `carve_out_contains(parent, child)` ([Spec 0019 §2.B](0019_schema_v2_composable_protocol.md#b-bounded-carve-out-lattice-include--excludes)),
      or omits/widens an active ancestor quota slot → `DENY / ESCALATION (8)`
   4. `now_unix_s < max(active hop_not_before)` → `DENY / NOT_YET_VALID (4)`
   5. `now_unix_s >= min(active hop_exp_s)` → `DENY / EXPIRED (5)`
   6. `(requested_caps & !effective_caps) != 0` → `DENY / CAP_DENIED (6)`
   7. `req_namespace_id != leaf_namespace_id` or
      `!carve_out_matches(leaf_include, leaf_excludes, req_resource)` →
      `DENY / RESOURCE_DENIED (7)`
   8. Any active hop `i` and active slot `s` fails `req_cost[s] <= per_call[i][s]`
      or checked `used[i][s] + req_cost[s] <= total[i][s]` →
      `DENY / QUOTA_EXCEEDED (10)`
   9. Otherwise → `ALLOW / OK (0)` with `next_seq = action_seq`,
      `next_revoked = 0`, `effective_caps` equal to the active mask
      intersection, and `bound_digest = action_digest`.
4. **Proof and directory hygiene.** Keep all pure functions `#[total]` under
   default-deny `specs/Allows.antt` (`("", no_more)`), update `specs/Model.antt`
   and `proofs/*.antt` with canonical codec inverses, carve-out containment
   transitivity/narrowing, monotonic quota laws and loop invariants, keep
   `proofs/Guarantee.antt` pinned by `refl` (`total = none`, `may_panic = false`),
   and never place non-`.antt` files inside `core/evaluator/proofs/`.

### 3.2 Stage 2 raw-chain and signature-obligation frames (`kinds = 4, 5`)

Implement validated types, deterministic codecs and host obligation verification
in `capgate-protocol` and `capgate-crypto` for
[Spec 0002 Stage 2](0002_rattle_migration.md#stage-2--raw-chains-and-sha-512384):

```text
EvaluateRawChainV2 (CPGE kind = 4, variable payload <= MAX_PAYLOAD_BYTES):
  version:u16(=2) | nonce:b32 | policy:blob(Policy) | anchor:Key
  | now:u64 | leaf_seq:u64 | revoked:bool
  | req_cost:[u64; 2] | hop_quota_used:[[u64; 2]; 8]
  | submission:blob(Submission)

ObligationsV2 (CPGE kind = 5, variable payload <= MAX_PAYLOAD_BYTES):
  version:u16(=2) | nonce:b32
  | request:blob(CPGE Message kind 1 or kind 6)
  | decision:blob(CPGE Message kind 3)
  | count:u8(2..=9) | obligation[count]

SignatureObligation (fixed 111 bytes):
  index:u8 | domain:u8 | suite:u8 | signer_kid:b32
  | body_offset:u32 | body_length:u32 | signature_offset:u32 | digest:b64
```

- Under `Policy.schema = 1`, `req_cost` and `hop_quota_used` MUST be all-zero and
  `request` carries canonical `Message kind 1` (`1,596` bytes); under
  `Policy.schema = 2` (when any hop is `version >= 2` or `Call` uses
  `AdapterCallV2`), `request` carries canonical `Message kind 6` (`6,236` bytes).
- `count` equals `hop_count + 1` (`2..=9`): hop obligations `index = 0..hop_count-1`
  (`DomainId::RootGrant = 2` for `index = 0`, `DomainId::DelegationHop = 3` for
  `index >= 1`), followed by leaf proof-of-possession at `index = 255`
  (`DomainId::ActionPoP = 4`).
- `body_offset`, `body_length` and `signature_offset` index strictly within
  `submission` bytes (for `SuiteId::ThresholdV1`, deriving exact signature span
  from its self-delimiting bitmap + member header), with zero overlap and exact
  span coverage. Host verification checks `nonce` equality, `request`/`decision`
  consistency, authenticated key lineage from `anchor`, `D(suite, domain, body)
  == digest`, and full transcript signature verification over `T(suite, domain,
  body)` before committing any receipt.

### 3.3 Signed Rattle release manifest and `--strict-verdict` verification

Define a canonical signed `RattleReleaseManifest` verified by `capgate-crypto`
and `capgate verify-receipt --strict-verdict --release-manifest <PATH>
--publisher-key <PUB>`:

- Signed under an externally pinned publisher `EncodedKey` using domain-separated
  transcript prefix `b"capgate/release-manifest/v1\0"`.
- Commits `manifest_version: u16 (= 1)`, `target_triple` (`"x86_64-linux"`),
  `source_git_oid`, `rattle_git_oid`, `antt_git_oid`, `x86_model_git_oid`,
  `guarantee_claim_sha512`, `opt_elf_sha256`, `opt_elf_sha512`,
  `unopt_elf_sha256`, `unopt_elf_sha512`, `supported_cpge_kinds` (`1, 2` or
  `1, 2, 6`), and required audit boolean attestations (`zero_axioms`,
  `full_executable_is_built_from`, `antt_core_both`, `require_guarantee_pin`, all
  required to be `true`).
- When `--strict-verdict` is requested, offline verification fails closed if no
  trusted publisher key + valid `RattleReleaseManifest` is supplied, if any
  `Auth` record used `BackendId::ReferenceRust` (all-zero ELF digest), if the
  recorded backend ELF digest fails to match `opt_elf_sha256`/`unopt_elf_sha256`
  in the verified manifest, or if the manifest does not cover the evaluated CPGE
  request kind (`1`, `2`, or `6`). Native Linux `x86-64` qualification remains
  gated by `scripts/verification/rattle/qualify_stage1_linux.sh` and never fakes
  an ELF digest on non-Linux hosts.

## 4. Acceptance and negative-control gates

- [x] **Rattle/AnTT `EvaluateActionV2` proof and grammar check.** `check_grammar.py` and `check_logic.py` pass across `core/evaluator/` with `EvaluateActionV2` (`6,224` B), `EvaluateActionV1` (`1,584` B) and `RevokeV1` (`160` B), zero axioms, default-deny `Allows.antt` and `Guarantee.antt` `refl` equality; mutating carve-out containment, quota overflow check, rejection precedence or `main.rt` intake bounds causes AnTT verification to fail.
- [x] **Byte-for-byte differential parity across two domains.** `scripts/verification/rattle/differential.py` verifies exact byte parity across hop depths `1..=8`, `ScopeKind::FsPath` (`namespace_id = 1`) and `ScopeKind::ResourcePath` (`namespace_id >= 2`), `Include \ {Excludes}` edge cases, 2-slot quota boundaries, inactive-slot corruption and simultaneous multi-fault precedence.
- [x] **Stage 2 obligation round-trip and tamper rejection.** Verify `EvaluateRawChainV2` -> `ObligationsV2` derivation and host verification across single-key and `ThresholdV1` chains (`schema = 1` and `schema = 2`), and assert fail-closed rejection on nonce mismatch, offset/span tamper, digest mismatch, or signature bit-flip.
- [x] **Signed release-manifest `--strict-verdict` enforcement.** Verify `--strict-verdict` succeeds when every `Auth` record carries a Rattle backend ELF digest attested by a publisher-signed `RattleReleaseManifest`, and fails closed on `ReferenceRust` records, wrong publisher key, `zero_axioms = false`, omitted `EvaluateActionV2` kind coverage, or 1-bit ELF digest mismatch.
