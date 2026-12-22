# Spec 0018 — Stateless threshold quorum public keys (`SuiteId::ThresholdV1`)

**Status** Complete. Bounded `k`-of-`n` (`1 <= k <= n <= 4`) composite threshold public keys verify across root trust anchors, delegating intermediate hops, revocations and offline log replay without modifying CPGE v1 frames.

**Evidence** [Threshold crypto, component-separation and anti-transplant tests](../../crates/capgate-crypto/tests/integration/vectors.rs), [SDK detached co-signing and offline replay tests](../../crates/capgate-cli/tests/library/sdk/threshold_keys.rs) and [CLI `threshold-key` and `cosign` break-glass workflow tests](../../crates/capgate-cli/tests/integration/command_options.rs) verify positive quorum paths and malformed/sub-quorum rejections.

## 1. Co-sign sensitive authority without sharing private keys

> A narrowed worker occasionally needs a 2-minute wider grant, or an organization wants `2-of-3` custodians on its offline root key. Let an automated policy analyzer and an on-call lead (`2-of-2`) co-sign that exact delegation hop or revocation from separate machines, then let the worker execute at normal single-key speed.

Unilateral keys force operators to choose between a single point of compromise and external multi-party infrastructure. Putting bounded threshold verification directly inside Capgate's key-bound suite layer solves multi-party root custody, co-signed break-glass sub-delegation ([Spec 0006](0006_dynamic_access_requests.md)), and multi-approver budget exceptions ([Spec 0016](0016_bounded_service_budgets.md)) with one stateless mechanism.

## 2. Canonical encoding and transcript binding

Assign `SuiteId::ThresholdV1 = 5` with `HashAlgId::Sha512` (`SuiteId = 4` remains reserved for `SlhDsaShake256f`).

### Public key layout

```text
ThresholdPublicKey = k:u8 | n:u8 | member_key[n]
```

- Require `1 <= k <= n <= 4`.
- Every `member_key` is a canonical base-suite `EncodedKey` (`SuiteId` `1`, `2`, or `3`). Nested threshold keys are rejected at decode time.
- Member keys MUST be strictly sorted in ascending lexicographical order of `kid(member_key)` with no duplicate `kid`.
- All component public keys across all `n` members (splitting `HybridEd25519MlDsa65` into its ML-DSA-65 and Ed25519 components per RFC 10073 §9.3) MUST be pairwise disjoint internally and disjoint across hops of any single `DelegationChain`. Across policy epochs and sibling delegation branches, each component public key is owned by its direct base member `kid(member_key)` (never the outer `kid(ThresholdPublicKey)`), permitting `k`-of-`n` quorum rotation `(A, B, C) -> (A, B, D)` and shared co-signing custodians across sibling branches while still rejecting any hybrid-to-standalone or cross-composite component reuse. Every member `kid` of a trusted `Root` quorum inherits `TrustRole::Root` for role-separation and delegated-hop exclusion checks.
- Profile and role enforcement inspects every member key:
  - `TrustRole::ReceiptSigner` and non-delegating leaf `ActionPoP` (`can_delegate = false`) reject `SuiteId::ThresholdV1`: gateway receipt signing and live leaf action streams require a base suite (`1`, `2`, or `3`). `ThresholdV1` is permitted strictly on `TrustRole::Root` and `can_delegate = true` intermediate quorum authorities.
  - `ProfileId::Default` requires every member to be Suite `1` or `2` (and every `(parent_member, child_member)` pair across a delegation edge to satisfy `Default.allows_edge`); `ProfileId::Ed25519Compat` requires every member to be Suite `3`; `ProfileId::Cnsa2` remains restricted strictly to standalone Suite `2` (`Cnsa2MlDsa87`).

### Self-delimiting quorum signature layout

```text
ThresholdSignature = bitmap:u8 | member_sig[popcount(bitmap)]
member_sig         = member_suite:u8 | raw_sig[base_signature_len(member_suite)]
```

- Require `bitmap != 0`, `(bitmap >> n) == 0` (all bits `>= n` zero), and `popcount(bitmap) == k` (exact `k` signatures; extra signatures are rejected as non-canonical).
- For the `j`-th set bit in `bitmap` (in ascending member index order `0..n`), `member_suite` MUST equal `member_key[j].suite`, the enclosing `DomainId` MUST NOT be `DomainId::ThresholdShare` (`17`), and `raw_sig` MUST verify under `member_key[j]` strictly under `DomainId::ThresholdShare = 17` over the length-delimited quorum-bound payload:

```text
QuorumMemberPayload = enclosing_domain:u8 | kid(ThresholdPublicKey):b32 | j:u8 | len(payload):u64 | payload
```

Signing member shares exclusively under `DomainId::ThresholdShare = 17` (rather than the enclosing domain) and binding `enclosing_domain`, `kid(ThresholdPublicKey)`, slot index `j`, and `len(payload)` prevents any member's detached signature share from verifying as a standalone single-key signature under the enclosing domain, transplanting into a different `(k', n')` quorum containing the same member, or moving across member slots.

## 3. Detached co-signing workflow and boundaries

- **Zero private-key aggregation:** `capgate threshold-key` assembles `quorum.pub` from member `.pub` files. `capgate cosign prepare-grant|prepare-attenuate|prepare-revoke` emits a deterministic unsigned intent containing the target domain, `ThresholdPublicKey`, canonical object body, and context metadata. Each custodian runs `capgate cosign sign-share` locally with their private key, and `capgate cosign assemble` verifies `k` shares before emitting a standard `.cap` or `.rev` artifact.
- **Zero CPGE evaluator expansion:** Signature verification completes in `capgate-crypto` prior to constructing `EvaluateActionRequestV1`. Once a `k`-of-`n` parent hop delegates to a standard `1-of-1` leaf key, subsequent `ActionPoP` calls execute at single-signature cost.
- **Two-adapter check:** Identical `ThresholdV1` verification governs a `2-of-2` break-glass filesystem grant widening `services/checkout/tax` to `services/checkout` and a `2-of-3` administrative quorum authorizing a remote schema/API operation or emergency subtree revocation, with zero workflow or provider state in the protocol.
