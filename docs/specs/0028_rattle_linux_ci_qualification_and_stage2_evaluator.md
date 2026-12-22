# Spec 0028 — Pure-Rattle Stage 2 raw-chain evaluator, verified SHA-512/384 obligations and automated Linux CI qualification

**Status** In progress. Pure-Rattle `sha512.rt` (`SHA-512` / `SHA-384` + streaming transcripts), pure-Rattle Stage 2 (`stage2.rt` + `stage2_main.rt`, `CPGE kind = 4 -> 5`), zero-axiom AnTT Stage 2 specifications & proofs (`Stage2Model.antt`, `Stage2Trace.antt`, `Stage2Adapter.antt`, `Stage2Laws.antt`), NIST CAVP / RFC 6234 + `2,435`-exchange Stage 2 differential parity, `--strict-verdict` negative controls, and path-scoped CI verification (`ci_verify_rattle.py`, `.github/workflows/ci.yml`) are implemented and verified. Remaining release gate: native Linux `x86-64` AVX2 Rattle `theorem`/`verdict` (`IsBuiltFrom`) ELF qualification and `Invariants.antt` discharge on a bootstrapped Linux `x86-64` Rattle toolchain (gated fail-closed under `qualify_stage1_linux.sh` / `ci_verify_rattle.py --require-rattle-toolchain` pending the upstream `rattle` `read` descriptor-limit patch per [Spec 0000 §3](0000_design_philosophy.md#3-make-the-smallest-honest-promise)).

**Evidence** Verified by [sha512.rt](../../core/evaluator/src/sha512.rt), [stage2.rt](../../core/evaluator/src/stage2.rt), [stage2_main.rt](../../core/evaluator/src/stage2_main.rt), [core/evaluator/BUILD.bazel](../../core/evaluator/BUILD.bazel), [core/stage2_evaluator/BUILD.bazel](../../core/stage2_evaluator/BUILD.bazel), [Stage2Model.antt](../../core/evaluator/specs/Stage2Model.antt), [Stage2Trace.antt](../../core/evaluator/specs/Stage2Trace.antt), [Stage2Adapter.antt](../../core/evaluator/specs/Stage2Adapter.antt), [Stage2Laws.antt](../../core/evaluator/proofs/Stage2Laws.antt), [check_grammar.py](../../scripts/verification/rattle/check_grammar.py), [check_logic.py](../../scripts/verification/rattle/check_logic.py), [differential.py](../../scripts/verification/rattle/differential.py), [ci_verify_rattle.py](../../scripts/verification/rattle/ci_verify_rattle.py), [differential/evaluator.rs](../../crates/capgate-crypto/tests/differential/evaluator.rs), [integration/decision_proofs.rs](../../crates/capgate-crypto/tests/integration/decision_proofs.rs), [evidence.rs](../../crates/capgate-cli/tests/integration/evidence.rs), and [.github/workflows/ci.yml](../../.github/workflows/ci.yml).

This specification advances the proved Rattle decision core at `core/evaluator/`
from fixed-width Stage 1 pre-parsed frames (`kinds = 1, 2, 6`) to pure-Rattle
[Spec 0002 Stage 2](0002_rattle_migration.md#stage-2--raw-chains-and-sha-512384)
raw delegation-chain parsing and FIPS 180-4 `SHA-512` / `SHA-384` transcript
obligation generation (`kinds = 4 -> 5`), and wires automated Rattle parity and
Linux `x86-64` qualification checks into continuous integration, composing
[Spec 0000](0000_design_philosophy.md),
[v1 transcript and key-ID contracts](0001_initial_spec.md#4-normative-contracts),
[Rattle cutover architecture](0002_rattle_migration.md),
[threshold quorum obligation spans](0018_threshold_quorum_keys.md),
[schema v2 composable evaluation](0019_schema_v2_composable_protocol.md) and
[Stage 1 v2 & release-manifest contracts](0020_rattle_v2_evaluator_and_stage2_obligations.md).

## 1. Remove raw wire parsing and transcript hashing from the unverified host path

> Under Stage 1, the host Rust runtime parses variable-length `DelegationChain`
> hops, computes `key_id(K)` and `action_digest` / `chain_digest`, projects them
> into a fixed `1,584`-byte or `6,224`-byte frame, and asks Rattle to decide the
> projected struct. Under Stage 2, Rattle itself parses the immutable raw
> `Submission` bytes once, computes every `SHA-512` / `SHA-384` domain-separated
> transcript commitment `D(suite, domain, body)` and `kid(K)` with zero foreign
> code and zero heap allocation, evaluates the normalized Stage 1 request through
> the proved policy relation, and returns the exact zero-gap, zero-overlap byte
> spans (`ObligationsV2`) that the host cryptographic verifier must check.

Moving raw chain parsing and `SHA-512` / `SHA-384` transcript hashing into total,
zero-axiom Rattle code shrinks the unverified parser surface at the hottest
trust boundary in `capgate`, while automated Linux `x86-64` CI checks ensure
every pull request maintains grammar, AnTT proof, differential-oracle and
release-manifest integrity. Core Stage 2 parsing and hashing remain completely
domain-blind, composing identically across filesystem (`namespace_id = 1`) and
unrelated `ResourcePath` (`namespace_id >= 2`) `AdapterCallV2` adapters.

## 2. Work backwards from Stage 2 parser, hash and CI-qualification failures

| Failure mode | Required behavior |
|---|---|
| `SHA-512` / `SHA-384` bit-length padding mishandles the `111 -> 112` byte two-block boundary, carries wrong initial IV words for `SHA-384`, or leaves non-zero bytes in `digest[48..64]` for `SuiteId::Cnsa2MlDsa87 = 2`. | Implement a single pure `#[total]` 80-round `u64` FIPS 180-4 engine in `core/evaluator/src/sha512.rt` with explicit 128-bit big-endian bit-length padding, distinct `SHA-512` and `SHA-384` IV tables, zeroed `[48..64]` tail on `SHA-384`, NIST CAVP + RFC 6234 boundary test vectors (`0`, `111`, `112`, `127`, `128`, `256` bytes), and AnTT padding/length/truncation proofs. |
| Stage 2 raw-chain parsing leaves an unparsed gap or trailing byte between a hop body and its signature, miscomputes variable-length `ThresholdV1` (`5`) or `SlhDsaShake256f` (`4`) signature spans, or binds `hop[i]` to the wrong parent `signer_kid`. | Parse `Submission` sequentially with exact cursor accounting (`obligation[0].body_offset == 11`, `signature_offset == body_offset + body_length`, next hop starting immediately after `sig_len`, `cursor == submission_len` at end), derive `kid(K)` strictly as the first `32` bytes of `D(K.suite, DomainId::KeyId = 1, K_bytes)`, enforce `hop[0].parent_kid == kid(anchor)` and `hop[i].parent_kid == kid(hop[i - 1].child)`, and prove zero-gap/zero-overlap span invariants in AnTT. |
| Stage 2 emits a provisional `ALLOW` decision or `ObligationsV2` frame on a truncated or non-canonical `Policy`, `Key`, `Hop` (`version = 1, 2, 3`) or `Call`, or diverges from Rust Stage 2 (`capgate-protocol::stage2` / `capgate-crypto::stage2`). | Abort malformed `EvaluateRawChainV2` (`kind = 4`) exchanges fail-closed with non-zero exit (emitting zero usable `ObligationsV2` output whenever envelope, `Policy`, `Key` or `Submission` framing is invalid, and delegating canonical `EvaluateActionV1`/`V2` evaluation directly to `policy.rt`), matching Rust `derive_stage2_obligations` byte-for-byte across differential suites. |
| CI runs `differential.py` on Stage 1 only, or claims ELF qualification when the external `rattle` compiler bootstrap is absent. | Run Stage 1 + Stage 2 + NIST CAVP `SHA-512`/`SHA-384` differential parity and negative mutation checks unconditionally on every CI push/PR, run standalone AnTT dual-kernel checks (`check_grammar.py` and `check_logic.py --both`) whenever the pinned AnTT toolchain is present, and keep native ELF + `x86-run` release qualification (`qualify_stage1_linux.sh` / `ci_verify_rattle.py --require-rattle-toolchain`) explicitly gated and non-faked per [Spec 0000 §3](0000_design_philosophy.md#3-make-the-smallest-honest-promise). |

## 3. Normative contracts

### 3.1 Pure `#[total]` FIPS 180-4 `SHA-512` and `SHA-384` (`core/evaluator/src/sha512.rt`)

1. **Zero-axiom pure implementation.**
   Add `core/evaluator/src/sha512.rt` with every function marked `#[total]` under
   default-deny `core/evaluator/specs/Allows.antt` (`("", no_more)`), zero C FFI,
   zero foreign calls and fixed stack buffers:
   - `sha512_bytes(msg) -> [u8; 64]` and `sha384_slot(msg) -> [u8; 64]`
     (writing the `48`-byte `SHA-384` digest into `[0..48]` and `0` into `[48..64]`).
   - `transcript_digest_slot(suite_id, domain_id, payload) -> [u8; 64]`
     implementing `T(s, d, P) = b"capgate/v1" || s || d || len_u32_le(11) || b"capgate/v1" || d || len_u64_le(P) || P`
     in streaming 128-byte blocks without copying `P` into a secondary heap or
     oversized scratch buffer, selecting `SHA-384` for `SuiteId::Cnsa2MlDsa87 = 2`
     and `SHA-512` for `SuiteId in {1, 3, 4, 5}`.
   - `compute_key_id(key_bytes, suite_id) -> [u8; 32]` returning bytes
     `0..32` of `D(suite_id, DomainId::KeyId = 1, key_bytes)`.
2. **AnTT specification and proofs.**
   Add `core/evaluator/specs/Stage2Model.antt` and `core/evaluator/proofs/Stage2Laws.antt`
   with independent mathematical specifications of FIPS 180-4 block padding (`0x80`,
   zero fill to `112 mod 128`, 128-bit big-endian bit length), round-schedule
   totality, `SHA-384` `16`-byte zero-tail canonicality, and transcript delimiter
   injectivity.

### 3.2 Pure `#[total]` Stage 2 raw-chain parser and obligation generator (`core/evaluator/src/stage2.rt`)

1. **CPGE `kind = 4` → `kind = 5` dispatch.**
   Add `core/evaluator/src/stage2.rt` and dedicated Stage 2 targets
   `capgate_core_stage2` / `capgate_core_stage2.unopt` (`root = "//core/evaluator:src/stage2_main.rt"`,
   `stack_size = 524288` in separate package `core/stage2_evaluator/BUILD.bazel`)
   alongside Stage 1 (`core/evaluator/BUILD.bazel`, preserving Stage 1's
   `6,237`-byte stack, `#![never_panics]`, `always io`, `ensures io`,
   `limited_to` on `fd 0`/`fd 1`, `Invariants.antt`, and `Guarantee.antt` `refl`,
   while binding `stage2_main.rt` to `Stage2Trace.antt` / `Stage2Adapter.antt`):
   - Decode `EvaluateRawChainV2` (`CPGE kind = 4`, `version = 2`): `nonce: [u8; 32]`,
     `Policy` (`schema = 1` or `schema = 2`), tagged `anchor: Key` (`SuiteId`
     `1..=4` and `ThresholdV1 = 5`), `now: u64`, `leaf_seq: u64`,
     `revoked: bool`, `req_cost: [u64; 2]`, `hop_quota_used: [[u64; 2]; 8]`, and
     `submission: blob(Submission)` with zero trailing bytes.
   - Parse `Submission` (`DelegationChain` with `hop_count in 1..=8` across
     `Hop.version = 1, 2, 3`, `Action` / `AdapterCallV2`, and leaf `ActionPoP`
     forbidding `ThresholdV1` at the leaf), enforcing profile suite admissibility,
     role rules, RFC 10073 component-key disjointness across anchor and hops,
     `Hop.version = 3` monotonic dependency subsets, and self-delimiting
     `ThresholdV1` quorum signature spans.
   - Compute `chain_digest` and `action_digest` via `sha512.rt`, assemble the
     exact normalized Stage 1 message (`CPGE kind = 1` `1,596` B under `schema = 1`
     or `CPGE kind = 6` `6,236` B under `schema = 2`), evaluate via `wire::evaluate`
     (`policy.rt`) to obtain `CPGE kind = 3` (`DecisionV1`, `140` B), and emit
     `ObligationsV2` (`CPGE kind = 5`) containing `nonce`, `request`, `decision`
     and `count = hop_count + 1` (`2..=9`) `111`-byte `SignatureObligation` entries
     (`index = 0` for `DomainId::RootGrant = 2`, `index = 1..hop_count - 1` for
     `DomainId::DelegationHop = 3`, then `index = 255` for `DomainId::ActionPoP = 4`).
2. **AnTT Stage 2 theorems & mutation controls.**
   Prove in `core/evaluator/proofs/Stage2Laws.antt` (with zero axioms and only
   `.antt` files in `proofs/`):
   - Zero-gap, zero-overlap byte-span coverage across all `hop_count` hops and
     `ActionPoP` inside `Submission` (`spans_zero_gap_zero_overlap`, `canonical_spans_start_at_11`).
   - Signer-chain linkage (`obligation[0].signer_kid == kid(anchor)`,
     `obligation[i].signer_kid == kid(hop[i - 1].child)` for `1 <= i < hop_count`,
     `obligation[hop_count].signer_kid == kid(hop[hop_count - 1].child)`, proved
     by `signer_0_is_anchor` and `signer_chain_linkage`).
   - Equivalence between the Stage 2 `decision` field and running Stage 1
     directly on the emitted normalized `request` frame (`stage2_decision_equiv`).

### 3.3 Automated Linux `x86-64` CI verification and release-manifest pipeline

Update `.github/workflows/ci.yml` and `scripts/verification/rattle/`:

1. **Always-on PR differential & mutation gate (`ubuntu-latest`).**
   Run `differential.py` across Stage 1 (`kinds = 1, 2, 6`), Stage 2
   (`kinds = 4 -> 5`, covering `schema = 1` & `2`, `Hop.version = 1..=3`, all hop
   depths `1..=8`, `SuiteId` `1..=4` + `ThresholdV1 = 5`, boundary timestamps,
   corrupted spans and truncated submissions) and NIST CAVP / RFC 6234
   `SHA-512` & `SHA-384` vectors.
2. **Dual-kernel AnTT & Linux qualification runner.**
   - Provide a reproducible CI/script driver (`scripts/verification/rattle/ci_verify_rattle.py`)
     that checks `toolchain.lock.json`, runs `check_grammar.py`,
     `check_logic.py --both` (independent elaboration + `antt-core` dual-kernel
     verification on Linux with empty cache and `0` axioms) and all 20 proof-mutation
     negative controls whenever the pinned AnTT/Rattle source archive is available,
     runs `--strict-verdict` negative-control suites (`capgate-crypto` and `capgate-cli`),
     and drives `qualify_stage1_linux.sh` in `--require-rattle-toolchain` release
     qualification mode (failing closed if the toolchain or ELF outputs are absent).

## 4. Acceptance and negative-control gates

- [x] **NIST CAVP / RFC 6234 `SHA-512` & `SHA-384` parity and AnTT proofs.** Verified `sha512.rt` matches Rust `sha2`, Python `hashlib`, and NIST CAVP / RFC 6234 vectors across empty, single-block, `0..=260`-byte (`111`/`112`/`127`/`128`/`256`) boundaries and multi-kilobyte `AdapterCallV2` / `SlhDsaShake256f` transcripts, and passes `check_grammar.py` (all 7 `.rt` files) + `check_logic.py` (478 declarations, `0` axioms).
- [x] **Stage 2 (`kinds = 4 -> 5`) differential parity & proof-mutation negative controls.** Executed `2,435` Stage 2 exchanges + `11` one-shot pipe exchanges across `Policy.schema = 1, 2`, `Hop.version = 1, 2, 3`, hop depths `1..=8`, `SuiteId` `1..=4` and `ThresholdV1 (5)`, verifying byte-for-byte agreement between Rattle `stage2.rt` and `capgate_crypto::stage2::derive_stage2_obligations`; mutated span offsets, `signer_kid` propagation, `SHA-384` zero-tail padding, and decision forwarding independently in `check_logic.py` and verified AnTT rejects every mutation.
- [x] **Linux CI pipeline & `--strict-verdict` negative controls.** Wired `.github/workflows/ci.yml` to run `ci_verify_rattle.py` and expanded Stage 1 + Stage 2 + NIST CAVP `differential.py` cleanly, and verified `--strict-verdict` rejects forged ELF digests, mismatched CPGE kinds, untrusted publisher keys and `ReferenceRust` receipts fail-closed at both `capgate-crypto` and `capgate-cli` (`verify-receipt` + `audit explain`) boundaries.
