# Spec 0001 — Capgate authorization and evidence protocol

**Status** Complete for the v0.1 Rust implementation. The v1 contract remains
a candidate at draft v0.3. [Rattle verification](0002_rattle_migration.md)
and the [release decision](0004_release_readiness.md#3-local-distribution-and-release-decision)
have separate gates.

**Evidence** See the [v0.1 acceptance matrix](0004_release_readiness.md#2-release-acceptance-evidence),
[protocol and interoperability fixtures](../vectors/README.md) and
[implementation limits](../../README.md#deployment-boundaries).

## 1. Threat boundary

A caller may be malicious, possess a legitimate but narrow grant, race other callers, control JSON, or replay any available message. Protect the binding from signed delegation to a single typed invocation. Reject ambiguous inputs and unsupported operations before dispatch. Never trust an agent's statement of its capabilities.

Enforced mode requires a gateway-only workspace handle, private state and signing keys, an isolated executor and no alternate route from the agent to files, credentials or downstream services. The leaf signer is a separate caller principal. A shared shell with direct workspace access can bypass the gateway. Label this deployment cooperative even if each mediated call is correctly authorized. Never silently switch modes.

Host compromise, rollback of the entire trusted store, untrusted mounts, hostile changes to workspace identity, clock integrity and side channels are outside the v1 proof. Separate policy evaluation, authenticated statements and observed execution in every verdict. No NSS certification, hardware attestation, cryptographic module validation, distributed consensus or exactly-once external delivery claim.

## 2. Ownership

| Component | Responsibility |
|---|---|
| `crates/capgate-protocol` | Canonical bytes, validated types, pure Rust evaluator and rejection order |
| `crates/capgate-crypto` | Trusted keys, signature APIs, ordered chains, evidence verification |
| `crates/capgate-runtime` | Typed MCP ingress, workspace handles, clock, transactional store, supervision and dispatch |
| `crates/capgate-sdk`, `capgate-cli`, `packages/mcp-proxy` | Caller signing adapter, CLI, transport and offline verification |
| `core/evaluator` | Planned independent Rattle implementation of §4.B–C, starting in v0.2 |

## 3. End-to-end flow

1. A caller-side adapter validates a supported MCP invocation and signs its canonical bytes with the leaf key. It submits the original signed evidence over an authenticated channel.
2. The gateway independently parses and authenticates it under an externally trusted policy. A chain cache may cache static verification by full chain and policy digest. Always recheck time, current trust, revocation and replay state.
3. In one durable transaction, check admissibility, derive the exact state snapshot and frame, evaluate it, validate the reply and persist the signed authorization and any pending dispatch. Failed commits authorize nothing.
4. Only a claimed, still-valid pending authorization can reach the executor. Record the outcome separately. Export committed evidence in log order.
5. Offline verification starts with independently trusted inputs and the original signed objects. A gateway-supplied frame alone proves no relationship to the approved call.

## 4. Normative contracts

### A. Signed bytes and authority

#### A.1 Encoding and profiles

The records below are packed concatenations in listed order. No implicit lengths, alignment, maps, platform layouts, optional fields or trailing data. Integers `u8/u16/u32/u64` are unsigned little-endian. `bN` means exactly N octets. `id` is a nonzero 16-byte opaque identifier, randomly generated with a CSPRNG for new objects. `bool` is exactly 00 or 01. `time` is Unix seconds as u64. `blob(X)` is u32 byte length followed by X. Reject overflow, truncation and out-of-budget lengths before allocation. `name` is a blob of 1–128 ASCII bytes matching `[a-z0-9][a-z0-9._-]*`. Use exact byte equality throughout. Text never undergoes implicit normalization.

`Key = suite:u8 | raw_public_key`. Derive lengths from this closed table. Only provisioned anchors and authenticated children establish algorithms. A signature carries no algorithm selector. Validate key and signature encodings strictly.

| ID | Suite | Public bytes | Signature bytes | Commitment hash |
|---|---|---:|---:|---|
| 1 | HybridEd25519MlDsa65 | 1984 | 3373 | SHA-512 |
| 2 | Cnsa2MlDsa87 | 2592 | 4627 | SHA-384 |
| 3 | Ed25519Compat | 32 | 64 | SHA-512 |
| 4 | SlhDsaShake256f | 64 | 49856 | SHA-512 ([Spec 0022](0022_schema_v2_policy_simulation_and_slh_dsa_profile.md), gated by `ProfileId::StatelessHash = 4`) |
| 5 | ThresholdV1 | 35–10,374 (self-delimiting `1 <= k <= n <= 4`) | 66–18,513 (self-delimiting bitmap) | SHA-512 ([Spec 0018](0018_threshold_quorum_keys.md)) |

`profile:u8` selects an externally pinned policy. Default (1) allows suites 1 and 2 in all roles and edges (1,1), (2,2), (2,1), plus `ThresholdV1` (5) over base members {1, 2} on `Root` and delegating intermediate hops whenever every `(parent_member, child_member)` base pair satisfies Default's edge table. CNSA 2.0 algorithm-selection (2) permits only suite 2 and (2,2). Explicit compatibility (3) permits suite 3 and (3,3), plus `ThresholdV1` (5) over suite-3 members on `Root` and delegating intermediate hops. Stateless hash (4, [Spec 0022](0022_schema_v2_policy_simulation_and_slh_dsa_profile.md)) permits suites 4, 1, and 2 across all base-suite roles (`Root`, `ReceiptSigner`, delegating hops, and leaf `ActionPoP`), downward post-quantum edges `(4,4)`, `(4,1)`, `(4,2)`, `(1,1)`, `(2,2)`, `(2,1)`, and `ThresholdV1` (5) strictly over compact member suites `{1, 2}` on `Root` and delegating hops (forbidding suite 4 inside `ThresholdV1` and rejecting suite 4 under profiles `1..=3`). `ReceiptSigner` and non-delegating leaf `ActionPoP` require a base suite (`1..=4` as permitted by the profile). Check the anchor, each issuing key, final action key, gateway signer and every edge independently. Revocation follows the issuer rules in A.4. No fallback across profiles. A delegated key may issue a further grant only when its parent authorized delegation.

`T(s,d,P)` is the canonical transcript below. `C(d)` is exactly the ten ASCII bytes `capgate/v1` followed by one domain byte. It is also the application context where specified. No string terminator.

```text
T = "capgate/v1" | s:u8 | d:u8 | 11:u32 | C(d) | len(P):u64 | P
1 KeyId          2 RootGrant       3 DelegationHop    4 ActionPoP
5 Revocation     6 AuthReceipt     7 ExecReceipt      8 AuditCheckpoint
9 HopDigest     10 ChainDigest    11 PolicyDigest    12 RecordDigest
13 Output       14 Dispatch       15 BundleDigest    16 OrderDigest
17 ThresholdShare                 18 EffectDigest    19 CallArgs
20 Reconcile     21 Observations  22 ObservationPoP  23 ObservationPart
```

`D(s,d,P)` is the 64-byte slot for the suite hash of T. Hash ID 1 stores all 64 SHA-512 bytes. ID 2 stores 48 SHA-384 bytes followed by exactly 16 zeros. Enforce this on input using `CanonicalDigest64`. An enclosing suite or expected request selects the algorithm. Never infer it from trailing zeros. `kid(K)` is the first 32 bytes of `D(K.suite,1,K)`. Reject ambiguous key IDs.

`Signed(s,d,P) = blob(P) | signature`. The signer and domain are determined by the enclosing record and trusted policy. Sign the following inputs exactly.

- Suite 1 uses [RFC 10073 §§3–4](https://www.rfc-editor.org/rfc/rfc10073.html#section-3) `id-MLDSA65-Ed25519-SHA512` with M=T and ctx=C(d). Use the RFC prefix, fixed label `COMPSIG-MLDSA65-Ed25519-SHA512`, context encoding, prehash and ML-DSA component context. Serialize ML-DSA first per RFC. Both components must verify. Generate fresh components per composite, never reuse across composites or standalone keys.
- Suite 2 uses pure [FIPS 204 §§5.2–5.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) ML-DSA-87 on T with ctx=C(d). SHA-384 supplies commitments only. Never substitute HashML-DSA.
- Suite 3 uses ordinary [RFC 8032 §5.1.7](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.7) Ed25519 on SHA-512(T), without Ed25519ph. Require canonical A, R and S, reject small-order A and R, use the uncofactored verification equation. Pin acceptance vectors for the composite component separately under its RFC.
- Suite 4 uses pure [FIPS 205 §10.2–10.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) `SLH-DSA-SHAKE-256f` on `T(4, d, P)` with `ctx = C(d)` (`M' = 0x00 || 11u8 || C(d) || T`), without `HashSLH-DSA` ([Spec 0022 §3.2](0022_schema_v2_policy_simulation_and_slh_dsa_profile.md#32-pure-fips-205-suiteidslhdsashake256f--4-and-profileidstatelesshash--4)).

#### A.2 Deployment and trust

```text
Deployment = audience:name | workspace:id
Policy = version:u16 | deployment:Deployment | profile:u8 | mode:u8
       | epoch:u64 | ttl_limit:u64 | skew:u64 | schema:u16 | trust_digest:b64
Trust = version:u16 | epoch:u64 | count:u16 | entry[count]
entry = role:u8 | key:Key | valid_from:time | valid_until:time | revoked_at:time
```

All v1 versions and schema are 1. Mode 1 is enforced, 2 cooperative. A workspace ID names one immutable root binding in the gateway configuration. Changing root identity requires a new ID. An audience identifies a single state authority. Never share the same deployment across independent counters or stores. Trust bundles contain 1–256 entries sorted strictly by (role, kid) in byte order. Roles 1 and 2 are root and receipt signer. Each key has one role. Require nonempty half-open validity intervals, revoked_at zero for none or exclusive cutoff otherwise.

For policy and trust commitments use the profile number as commitment suite `p`, even when an individual signer uses another allowed suite. `trust_digest=D(p,15,Trust)` and `policy_digest=D(p,11,Policy)`. Pin authorized policy bytes, bundle, epoch and effective interval out of band. Trust and policy epochs must agree. Require a single active epoch at any time, strictly increasing on change. Persist the highest activated epoch across restarts. Never reset counters or tombstones on rotation. Require 1–86400 seconds TTL and 0–30 seconds skew, defaults 86400 and 30. Schema pins classifier, limits, ordering and executor semantics. No caller-selected policy.

Keep roots offline, intermediate keys with the issuing controller, short-lived leaves with callers and rotating receipt keys with the gateway. Configure explicit validity intervals for roots and receipt keys. Intermediate and leaf authority expires with its grant. Never delegate to a root or receipt key. Permit each grant holder to act on its own grant. Only can_delegate authorizes signing a child. No implicit delegation through possession of a token. A grant window must fit within the root’s configured validity interval and satisfy 0 < exp − not_before ≤ ttl_limit.

Rotate before expiry with new keys, a new epoch and an explicit overlap of trusted keys where needed. Compromise requires immediate cutoff or a tombstone on the affected branch. Retire a suite by changing the pinned policy, reissuing affected grants and refusing the retired keys for live use. Publish successive trust epochs and retain historical bundles and compromise cutoffs. Check signing authority at the relevant recorded event time against externally trusted history, including subsequently published retroactive cutoffs. Missing history fails verification. Signed host time alone cannot prove pre-compromise issuance.

#### A.3 Delegation and proof of possession

```text
Chain = version:u16 | count:u8 | signed_hop[count]
Hop = version:u16 | chain_id:id | index:u8 | revocation_id:id
    | parent_kid:b32 | parent_suite:u8 | child:Key | deployment:Deployment
    | scope:Scope | mask:u64 | can_delegate:bool | not_before:time | exp:time
    | previous:b64
Call = schema:u16 | operation:u8 | resource:Scope | content:blob(bytes)
Action = version:u16 | deployment:Deployment | policy_digest:b64
       | chain_id:id | chain_digest:b64 | leaf_kid:b32 | seq:u64
       | action_id:id | issued_at:time | call:blob(Call)
Submission = blob(Chain) | Signed(leaf_suite,4,Action)
```

- Limit Chain to 131072 bytes and 1–8 hops. Hop 0 is `Signed(root_suite,2,Hop)` with zero previous. For each later hop use `Signed(parent_suite,3,Hop)` and previous = `D(previous_issuer_suite,9,previous_signed_hop)` including length and signature. Indices start at zero. Require identical lineage and deployment, unique revocation IDs, exact authenticated parent IDs and suites, no repeated keys, allowed transitions and permission to delegate. Enforce canonical encodings, scope, nonempty windows and TTL bounds. The root must be authorized for this deployment. The evaluator decides narrowing and current validity.
- A fresh root grant chooses chain_id. Each branch keeps it. Issue exactly one root grant per (deployment, root_kid, chain_id). Reject a conflicting signed root for an observed lineage. Bind this mapping durably on the first authenticated submission or order, including a denial, and replay it offline.
- With `s` the final child suite, set `chain_digest=D(s,10,Chain)` and `action_digest=D(s,4,Action)`. Both request slots use s, including mixed-suite chains. Check every Action field against the trusted deployment, exact policy, chain and signer. The authenticated channel must deliver responses only to the submitting principal, bound to the leaf key for actions or issuer key for orders. A captured signed message confers no right to retrieve its output. Require `abs(now-issued_at) <= skew` using checked differences. issued_at bounds freshness only. Evaluate the grant windows at authorization and again at dispatch, independent of the caller’s timestamp. No bearer mode, proxy-side leaf key or unsigned downgrade.
- Limit Call to 65536 bytes including schema and lengths. §D.1 determines the only valid field combinations. Preserve these exact signed bytes for independent classification. A chain cache hit cannot replace validation of the signed action.

#### A.4 Revocation

```text
Order = version:u16 | deployment:Deployment | policy_digest:b64
      | chain_id:id | index:u8 | revocation_id:id | target_chain_digest:b64
      | issuer_kid:b32 | order_id:id | issued_at:time
RevokeSubmission = blob(target_chain) | Signed(issuer_suite,5,Order)
```

Encode target_chain as a Chain with count = index + 1 and the original signed hops through index, inclusive. Only that hop's immediate issuer or the chain's pinned root may revoke it. The root can revoke hop 0 to invalidate the lineage. Check signer identity, live authority, deployment, policy, IDs, the same freshness bound as Action and prefix signatures. Intermediate issuers require a currently valid, unrevoked issuing prefix with every narrowing rule in C.1 satisfied and permission to delegate. The target hop itself need not be active. Allow revocation of an expired target by a still-authorized issuer. Never require the target's leaf signature or sequence.

Use `s=issuer_suite` for both revoke slots. Set `target_chain_digest=D(s,10,target_chain)` and `target_digest=D(s,16,signed_order)`. Key permanent tombstones by (deployment, root_kid, chain_id, Hop.parent_kid, Hop.previous, Hop.revocation_id). Use the target hop’s authenticated fields even for an order signed by the root. Reusing an ID under the same issuing prefix reuses that tombstone. A sibling issuer choosing the same ID cannot revoke a different issuer’s grant. Check every hop including the leaf. Revoking a branch leaves siblings with distinct IDs active.

Record issuer, order ID and exact signed bytes. Identical accepted retries return the existing receipt without a new transition, even after freshness expires. Scope the order ID to (deployment, issuer_kid). Reject reuse with different bytes. A fresh authorized order for an already revoked target yields an idempotent ACK. Only look up exact retries through the authenticated original principal (or an authenticated member key of a `ThresholdV1` quorum issuer per [Spec 0018](0018_threshold_quorum_keys.md)), with the original accepted bytes. No unrevocation in v1.

### B. Evaluator wire format

#### B.1 CPGE envelope

```text
Header = "CPGE" | version:u16 | kind:u8 | zero:u8 | payload_len:u32
Message = Header | payload[payload_len]
```

| Kind | Direction | Payload bytes | Total bytes |
|---|---|---:|---:|
| 1 EvaluateActionV1 | request | 1584 | 1596 |
| 2 RevokeV1 | request | 160 | 172 |
| 3 DecisionV1 | response | 128 | 140 |
| 4 EvaluateRawChainV2, 5 ObligationsV2 | reserved, reject in v1 | See 0002 | — |
| 6 EvaluateActionV2 | request (`Policy.schema = 2`, [Spec 0019](0019_schema_v2_composable_protocol.md)) | 6224 | 6236 |

Header size is 12, envelope version 1. Maximum payload is 262144 bytes. Check direction, exact version, kind, length and reserved bytes before reading a payload. Read/write until complete, retry interrupted operations under the same deadline, fail on zero progress or truncated input. One request and one reply per process in v1. Close stdin after the request, require EOF without trailing bytes, exactly one canonical reply and exit 0 before accepting it. Framing errors, unexpected EOF, timeout, signal or transport failure terminate the exchange with nonzero status or a supervisor error. Never dispatch, reuse a reply or fall back on failure.

#### B.2 Resource algebra

```text
Scope = kind:u8 | match_mode:u8 | len:u16 | pattern:b128
```

A 132-byte active Scope has kind 1 (`FsPath`, or kind 2 `ResourcePath` under `Policy.schema = 2` per [Spec 0019](0019_schema_v2_composable_protocol.md)), match_mode 1 (Exact) or 2 (PrefixSubtree), 1–128 bytes of path followed by all zeros. Reserve kinds `3..=255` and reject them until they have their own classifiers and containment laws. Use root-relative slash-separated ASCII components of `[A-Za-z0-9._-]+` with case-sensitive byte comparisons. Reject empty components, `.`, `..`, NUL, absolute paths, leading/trailing slashes, backslashes, escapes outside this alphabet and Unicode aliases. No implicit root grant. A CLI may remove one leading `./` before constructing a filesystem scope. Signed, wire and MCP paths must already be canonical.

Containment requires equal kind. Exact contains only an identical Exact. PrefixSubtree contains either mode at the same path or a descendant starting with the entire parent path followed by slash. Thus `src/auth` excludes `src/auth2`. Requested scopes are Exact. Each signed hop has one scope and one nonzero mask within `KNOWN_CAPS_MASK = 0x07`. No glob, union or deny syntax. Every valid descendant must narrow all ancestors.

#### B.3 Fixed payloads

```text
EvaluateActionRequestV1 (fixed 1,584 bytes, little-endian):
  [0..4]     magic          = b"CPGA"
  [4..6]     version        = 1u16
  [6..7]     hop_count      = u8 (1..=8)
  [7..8]     hash_alg       = u8 (1 = Sha512, 2 = Sha384)
  [8..16]    now_unix_s     = u64
  [16..24]   state_seq      = u64 (leaf stream)
  [24..25]   state_revoked  = u8 (0 or 1; anything else => DENY_MALFORMED)
  [25..32]   reserved_zero  = [0u8; 7] (must be zero)
  [32..40]   action_seq     = u64 (compared by policy)
  [40..48]   requested_caps = u64 (must be != 0 and subset of KNOWN_CAPS_MASK)
  [48..180]  req_resource   = Scope (132B; match_mode must be Exact)
  [180..244] hop_caps       = [u64; 8] (active [0..hop_count] non-zero & subset of KNOWN_CAPS_MASK;
                                        inactive [hop_count..8] MUST be 0)
  [244..308] hop_not_before = [u64; 8] (inactive MUST be 0)
  [308..372] hop_exp_s      = [u64; 8] (active > hop_not_before; inactive MUST be 0)
  [372..1428] hop_scopes    = [Scope; 8] (8 * 132B = 1056B; inactive MUST be all-zero)
  [1428..1456] reserved     = [0u8; 28] (must be zero; note: action_digest & chain_digest carried
                                         in dedicated 128B trailer -> total 1,584 bytes)
  [1456..1520] action_digest = [u8; 64] (if hash_alg == Sha384, bytes [48..64] MUST be 0)
  [1520..1584] chain_digest  = [u8; 64] (if hash_alg == Sha384, bytes [48..64] MUST be 0)

RevokeRequestV1 (fixed 160 bytes, little-endian):
  [0..4]     magic          = b"CPGR"
  [4..6]     version        = 1u16
  [6..7]     hash_alg       = u8 (1 = Sha512, 2 = Sha384)
  [7..8]     state_revoked  = u8 (0 or 1)
  [8..16]    state_seq      = u64 (0 or 1, equal to state_revoked)
  [16..24]   revoke_seq     = u64 (must be 1)
  [24..32]   reserved_zero  = [0u8; 8] (must be zero)
  [32..96]   target_digest  = [u8; 64] (digest of signed order; SHA-384 pad checked)
  [96..160]  chain_digest   = [u8; 64] (lineage being revoked; SHA-384 pad checked)

DecisionFrameV1 (fixed 128 bytes, little-endian):
  [0..4]     magic          = b"CPGD"
  [4..6]     version        = 1u16
  [6..7]     decision       = u8 (0 = DENY, 1 = ALLOW, 2 = REVOKED_ACK)
  [7..8]     reason_code    = u8 (0 = OK, 1 = MALFORMED, 2 = REVOKED, 3 = REPLAY,
                                  4 = NOT_YET_VALID, 5 = EXPIRED, 6 = CAP_DENIED,
                                  7 = RESOURCE_DENIED, 8 = ESCALATION, 9 = REVOCATION_APPLIED,
                                  10 = QUOTA_EXCEEDED under Policy.schema = 2 per Spec 0019)
  [8..16]    next_seq       = u64
  [16..17]   next_revoked   = u8 (0 or 1)
  [17..24]   reserved_zero  = [0u8; 7]
  [24..32]   effective_caps = u64 (0 on DENY/REVOKED_ACK; intersection on ALLOW)
  [32..96]   bound_digest   = [u8; 64] (action_digest on ALLOW; target_digest on REVOKED_ACK;
                                        all-zero on DENY)
  [96..128]  reserved_tail  = [0u8; 32]
```

### C. Total policy and proof obligations

#### C.1 Decode before deciding

Require all B.3 structural predicates, including known tags, bounds, reserved zeros, active mask and path grammar, inactive slots entirely zero, ordered individual windows and canonical digest padding. Unaligned integers must be decoded bytewise. A structurally invalid payload inside an otherwise well-framed request yields exactly DENY/MALFORMED with **every byte after payload offset 7 zero**. The host never applies this synthetic state. Failure before a trustworthy request exists is a gateway error, never a fabricated policy decision.

For canonical action inputs use the first applicable row. Sequence, inter-hop ordering and current time are policy comparisons, never decode failures.

| Priority | Condition | Decision |
|---:|---|---|
| 1 | Any grant revoked (state_revoked = 1) | DENY / REVOKED |
| 2 | state_seq = u64::MAX or action_seq differs from state_seq + 1 | DENY / REPLAY |
| 3 | Any child adds a bit, moves not_before earlier, moves exp later, or escapes its parent scope | DENY / ESCALATION |
| 4 | now < maximum active not_before | DENY / NOT_YET_VALID |
| 5 | now >= minimum active exp | DENY / EXPIRED |
| 6 | Requested bits outside active intersection | DENY / CAP_DENIED |
| 7 | Leaf does not contain the exact requested resource | DENY / RESOURCE_DENIED |
| 8 | Otherwise | ALLOW / OK |

Check exhaustion before addition. Every canonical denial preserves both state fields, with zero effective mask and bound slot. ALLOW returns action_seq, false, the exact active intersection and action_digest. Every canonical revoke request returns REVOKED_ACK / REVOCATION_APPLIED with next_seq=1, next_revoked=true, zero mask and target_digest, including the already-set case. This is a per-target 0→1 latch, separate from action sequences. No revocation can dispatch a tool.

Validate response magic, version, enums, zeros, operation, reason, sequence, mask, Boolean and exact expected digest against the originating request. Only the above combinations are valid. On mismatch abort the transaction and report a backend error. Never accept a standalone decision as authority.

#### C.2 Pure core

Prove both inverses on the canonical domain for each codec, including decisions with their originating request. Prove rejection outside the domain, exact equivalence to the ordered transition above, an explicit valid ALLOW witness and consequences for each state update and digest. For ALLOW prove prefix containment, cap subset and validity-window narrowing at **every** edge, nonzero requested subset of the leaf mask, leaf containment and half-open time validity. Prove the revocation latch never clears on canonical transitions. Lift the one-step results to histories assuming that the host always supplies the latest committed counters and OR of the relevant latches. Include a concrete accepted witness for each operation. Persistence, ancestry lookup, signature verification, time and actual filesystem resolution remain separate assumptions.

Use `#[total]` on pure functions with decreasing loop measures and invariants for initialized prefixes, lengths, bounds, mask intersection and validity windows. `specs/Lib.antt` must declare `pub mod Allows`. The default applies to eligible functions, with no generic or callback authority in the pure core.

```antt
mod Allows {𝓁} where
from Prim.Native.String use String
from RattleDescriptions.Mode {𝓁} use Allowance, no_more
from std.List use List, [], ◌∷◌

abbrev pub allowances : List (String × Allowance)
allowances = [ ("", no_more) ]
```

#### C.3 Blocking executable

Use crate attributes `#![targets("x86_64-linux")]` and `#![never_panics]`. The blocking main inherits the panic default. Never put function-level `#[never_panics]` or `#[total]` beside its `limited_to` spec. The module table skips main and I/O contracts. State `always io` for every prefix and `ensures io` for exit, covering pending requests, partial transfers, failures and exact CPGE correspondence on success. Forbid heap abort and extra application effects. The pinned Linux wrapper permits `call_named "read"`, while `std::io::write` permits `call_on "write" 1`. Prove fd 0 reads in the trace, including pending calls. Require a checked prototype before claiming any stronger descriptor effect. If necessary strengthen the wrapper contract. Account for runtime startup, allocation and exit separately.

Import `mod Guarantee` in `proofs/Lib.antt`. Independently spell the full expected trace, exit and limit record, including `total = none` and `may_panic = false`, and check definitional equality with `Rattle.capgate_core.contracts.main-guarantee` by `refl`. A textual scan cannot establish this. Deadlines and fail-closed termination belong to the supervisor. Resource aborts, stack exhaustion and useful progress are outside this guarantee.

### D. Trusted gateway

#### D.1 Ingress and execution

The caller-side adapter accepts local MCP stdio with a pinned schema. Bound each newline-delimited message to 524288 bytes and JSON nesting to 16. Parse strict UTF-8 JSON-RPC 2.0, rejecting duplicate names at any depth, batches, invalid scalars, extra fields and unexpected parameters. Accept only nonempty string IDs up to 128 bytes or nonnegative exactly representable integers up to 2^53−1. Never use JSON-RPC IDs as authorization IDs. Metadata is local and cannot select the deployment, root, schema or profile.

Serve only negotiated initialization, initialized notification, ping and a static tools/list locally. Accept initialization offers for 2025-03-26, 2025-06-18 and 2025-11-25. Reply with the implemented 2025-03-26 subset. Require clientInfo name and version strings and allow optional title, description and websiteUrl strings. Only tools/call can produce a submission, with exactly name and arguments after removing transport metadata. Discard transport metadata before signing. It has no authority, including any approval, sandbox or timing claims.

On `tools/list` and `tools/call`, allow optional `params._meta` with `progressToken` bounded as a request ID. Only `tools/call` may also include these optional fields.

| Metadata | Accepted values |
|---|---|
| `threadId`, `sessionId`, `windowId`, `itemId`, `callId`, `claudecode/toolUseId` | Nonempty strings up to 128 UTF-8 bytes |
| `x-codex-turn-metadata` | Object restricted to the optional fields in the following three rows |
| ↳ `session_id`, `thread_id`, `turn_id`, `model`, `reasoning_effort`, `thread_source`, `turn_trigger`, `sandbox`, `sandbox_mode`, `codex_version` | Nonempty strings up to 128 UTF-8 bytes |
| ↳ `auto_review_enabled`, `node_repl_auto_review_required`, `node_repl_disabled`, `user_input_requested_during_turn` | Booleans |
| ↳ `turn_started_at_unix_ms` | Integer from zero through 2^53−1 |

Reject other fields. Deny all other methods, including resources/read, prompts, tasks, roots changes, sampling, arbitrary extensions and downstream-initiated requests. Unsupported notifications have no effects and produce no reply. Never pass through arbitrary traffic. Serialize one outstanding call per adapter. An unrecognized schema or tool fails before evaluation.

| Exact tool | Exact arguments | Call operation | Requested mask |
|---|---|---:|---:|
| `read_file` | path | 1 | 1 |
| `list_directory` | path | 2 | 2 |
| `write_file` | path, content | 3 | 4 |

All arguments are strings. Encode path as Exact per B.2 and content as its exact UTF-8 bytes, empty for reads and lists. Do not normalize text. Reject unknown operation/field combinations. The authenticated channel carries Submission or RevokeSubmission selected by an explicit method, never a caller-supplied mask. The gateway and verifier derive the mask and resource from Call. No arbitrary ToolName fallback.

A private, non-cloneable `AuthorizedInvocation` owns immutable validated inputs and is consumed by value. Its durable dispatch claim is also mandatory. Enforced v1 uses only the built-in Linux executor. Resolve once under the pinned root using [openat2](https://man7.org/linux/man-pages/man2/openat2.2.html) with RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS and RESOLVE_NO_XDEV. Require an isolated case-sensitive filesystem with no untrusted hard links, aliasing, device nodes, special files or alternate mounts. The agent cannot modify the executor, root binding, signing adapter or gateway configuration. Operate on that same descriptor. Require an ordinary file or a directory as appropriate, reject special files without destructive opens. For writes use exclusive creation or check the existing descriptor before truncation. No check-then-reopen. Fail closed if confinement cannot be established. Authority covers the path at open time, not a prior file snapshot.

Cooperative mode may reconstruct just these calls for a pinned downstream server, version and fixed workspace mapping. No dynamic roots or additional server privileges. The server re-resolves paths, so never claim descriptor confinement for this mode. Never give it keys, state, log access or inherited privileged handles. Other platforms must explicitly select cooperative mode or decline execution.

#### D.2 State and dispatch

Use one local SQLite store per deployment. Require [WAL and `synchronous=FULL`](https://www.sqlite.org/pragma.html#pragma_synchronous) on every writer, verify settings, keep DB/WAL, keys and logs outside the workspace. Enforce a single active gateway and exclusive recovery for that store. Refuse unavailable, inconsistent or unexpectedly empty state. Provision a new store explicitly with a fresh deployment and trusted empty genesis. No automatic reset. A restored snapshot needs reconciliation to an external trusted head or a new deployment. No multi-host writers.

1. Serialize all decisions, tombstones, dispatch claims and log appends with `BEGIN IMMEDIATE`. Under the lock recheck policy epoch, trust, freshness and clock. Derive seconds from wall time anchored to monotonic elapsed time. Persist a nondecreasing high-water mark with every recorded event, including denials. Reject backward time, absolute drift above policy skew or unavailable clock. At restart require a trusted wall reading at least as recent as the persisted high-water mark before re-anchoring. A rolled-back clock and store together require an external witness for detection. Never extend grant expiry by clock tolerance.
2. Stream identity is `(deployment, root_kid, chain_id, terminal_hop_digest, leaf_kid)` where `terminal_hop_digest = D(last_issuer_suite, 9, signed_hops[last])` (see [Spec 0017](0017_leaf_streams_and_verifiable_event_cursors.md)). Initial sequence is zero. The caller serializes requests for that stream, starting at one. Concurrent requests for the same next number compete for one commit. Exhaustion requires a fresh leaf grant or leaf key. Sibling leaf grants attenuated from the same intermediate parent to the same leaf key maintain independent counters while sharing ancestor revocation tombstones. Record a unique (stream, action_id) for every committed decision, including denials. Reject ID reuse with different bytes. An authenticated exact retry may retrieve its original receipt, never a new decision or execution. This prevents a signed denial becoming an ALLOW on a later retry. A canonical request with a fresh ID and stale sequence reaches REPLAY. Rejected ingress requests receive an error and no evaluator receipt.
3. Load the stream counter and OR the tombstones of **all** presented hops. For revoke validate the issuer’s ancestry under A.4 and put only the target tombstone in the frame. Build §B from authenticated inputs, never caller-supplied state. Use the same sampled time for Auth.recorded_at, freshness and now_unix_s. Apply §C inside the transaction with bounded evaluation and signing deadlines. On denial change no counter or tombstone. On ACK persist only the target tombstone and order identity. On ALLOW advance only that stream, store the exact authorized call and create one pending attempt. Commit the signed authorization, complete evidence, log head and export outbox in the **same transaction**. Signing, storage, timeout or commit uncertainty forbids dispatch until durable state is reconciled. *Narrow observation exception ([Spec 0038 §3.3–3.4, §3.7](0038_fast_and_strict_read_logs.md#37-rules-this-changes)):* allowed, unmetered, local-only observations permitted by a `Policy.schema = 3` policy in an embedded session commit in one `Observations` record without separate dispatch/outcome rows—saved before byte release in strict mode, or journaled before byte release and batch-signed within the stated bounds in fast mode, and flushed before any non-observation record. Denials, metered grants, socket callers, verified-evaluator deployments, and all mutating or outbound actions keep the full transaction sequence above unchanged.
4. Before any external effect, claim a pending attempt in a second serialized transaction. Recheck active policy, trust, time, issuance freshness, expiry and all tombstones. Persist a signed Dispatch event and mark claimed before execution. If no longer eligible, cancel with NotExecuted. Revocation before this commit prevents dispatch. Already claimed work may finish after revocation. The claim is the linearization point. Never replay a claimed attempt. Use the committed immutable invocation and a single executor. Keep a bounded deadline.
5. Append the signed outcome atomically with terminal status. On recovery cancel unclaimed work as NotExecuted. Treat claimed work without a reliable result as Unknown, including ambiguous dispatcher failure. A timeout never proves absence of effects. No new attempt for that authorization. An uncertain result needs reconciliation outside the automatic execution path. A failed outcome write leaves a recoverable claimed record.
6. Use an independent increasing u64 log index, starting at one, with no user-controlled jumps. Refuse overflow before mutation. Check state against the signed log before serving after a restart. A single exporter syncs complete lines in order, reconciles against the committed outbox and retries missing exports without redispatch. On restart verify the durable prefix, repair only a torn final export from the authoritative log and refuse conflicts. Stop admitting work on unrecoverable audit failure.

#### D.3 Canonical evidence

```text
Common = version:u16 | deployment:Deployment | log_index:u64 | recorded_at:time
       | policy_digest:b64 | signer_kid:b32 | previous_record_hash:b64
Auth = Common | receipt_id:id | request_kind:u8 | evidence:blob(bytes)
     | eval_request:blob(Message) | decision:blob(Message) | backend:u8
     | elf_sha256:b32 | elf_sha512:b64 | host_flags:u8
Dispatch = Common | auth_receipt_id:id | attempt_id:id | executor_id:name
Exec = Common | auth_receipt_id:id | attempt_id:id | executor_id:name
     | started_at:time | outcome:u8 | output_digest:b64
Checkpoint = Common | record_count:u64 | head_record_hash:b64
Record = domain:u8 | Signed(gateway_suite,domain,body)
```

- Domains 6, 14, 7 and 8 select Auth, Dispatch, Exec and Checkpoint respectively (and domain 20 selects `Reconcile` under `Policy.schema = 2` per [Spec 0019 §2.C](0019_schema_v2_composable_protocol.md#c-monotonic-subtree-quota-slots-and-reservation-accounting)). Auth evidence is the **entire** Submission (kind 1) or RevokeSubmission (kind 2). Protect the bundle as sensitive data including write contents. Use unique receipt and attempt IDs. Allocate the attempt ID when reserving the pending row. Require exactly one matching Dispatch before any claimed outcome, none for NotExecuted. Neither DENY nor REVOKED_ACK permits a Dispatch or Exec. Only one terminal Exec is legal per ALLOW. Match receipt, attempt and executor IDs exactly between Dispatch and Exec. All related records use the original authorization's deployment. Sign each event with the then-current trusted policy and receipt key. Policy change cancels pending dispatch.
- Backend 1 reference-rust requires zero ELF hashes and flags. Backend 2 verified-rattle-elf requires the authenticated artifact digests and flags for seccomp, Landlock and tracer observation (bits 0, 1, 2 all set, no others). These are signed host assertions. v1 accepts only the one-shot protocol. No successful verified receipt after a bad exit.
- Outcomes are 1 Succeeded, 2 Failed, 3 TimedOut, 4 NotExecuted, 5 Unknown (plus 6 PreconditionFailed and optional `1u8 | effect_digest:b64` trailer under `Policy.schema = 2` per [Spec 0019 §§2.D–E](0019_schema_v2_composable_protocol.md#d-optimistic-compare-and-swap-expected_pre_state)). Use Dispatch time as started_at for claimed attempts, zero otherwise. Completion time is recorded_at. For success use `D(gateway_suite,13,output)` over exact read bytes, empty bytes for write success, or a u32 entry count followed by bytewise sorted, unique blob-encoded immediate component names for a directory. Fail on unrepresentable entries. Other outcomes require a zero slot. Output verification requires the actual output bytes. A signed result remains a host assertion.
- The first previous hash is zero, then `D(previous_signer_suite,12,previous_Record)` over the complete preceding signed record. A checkpoint commits the immediately preceding index and hash (zero at genesis), participates in the chain and has its own next index. Append on clean shutdown and at least every 1024 non-checkpoint events. Export a copy to an independent append-only sink for truncation coverage. Only a separately trusted checkpoint can anchor that coverage.
- Bundle records are binary blobs in log order. JSONL export uses exactly `{"record":"<lowercase hex of Record>"}` and LF per line, no whitespace or extra fields. Cap each binary Record at 262144 bytes. Bundle all referenced Policy and Trust bytes in a sidecar of repeated `blob(Policy) | blob(Trust)` sorted by epoch with no duplicates. Verifier trust comes from separately pinned history. Reject missing objects. Never trust sender-provided policy or keys by themselves.

#### D.4 Verified backend containment

Launch only an authenticated release under the supervisor. Use an immutable, non-writable executable under a trusted publisher boundary, verify both digests on the same descriptor and execute via [fexecve](https://man7.org/linux/man-pages/man3/fexecve.3.html). An open descriptor alone does not freeze contents. Ensure descriptors 0–2 are open with controlled endpoints, close other inherited descriptors and restrict the environment. Require effective Landlock and seccomp profiles compatible with Rattle runtime startup, memory, signal and exit calls. Size limits against the exact binary, including the default 256 MiB generic table reservation. Reject missing primitives, unexpected tracing and unsupported machine prerequisites. A tracer snapshot cannot ensure continuous absence. See 0002 for the remaining TCB.

### E. Offline verifier and acceptance scenario

Given the trusted deployment, authorized historical policy/bundle digests, compromise information and optional externally retained checkpoint, require a complete genesis-to-head log. An arbitrary suffix cannot establish replay or revocation history.

1. Validate every record's strict encoding, domain, key, signature, time, policy, index and previous hash. Require monotone event time and a single deployment. Check checkpoint contents and any external anchor against the exact recorded checkpoint. Reject missing records or forks relative to that anchor. Report an unanchored suffix explicitly. A self-contained signed file cannot prove completeness or freshness.
2. For each Auth verify the evidence independently under A, including the leaf signature or revocation authority. Derive stream and tombstone keys from the authenticated prefix. Maintain counters, consumed IDs, order records, tombstones and pending/claimed attempts by replaying prior records from empty genesis. Reject a duplicate accepted ID, receipt, attempt or conflicting order. Recompute masks, resource, hop arrays, hash selector and both digest slots from the original signed bytes. Use recorded_at as the asserted authorization time. Reconstruct **every byte** of the CPGE request with derived state and zeroed padding. Reject any mismatch before policy replay.
3. Run §C on this reconstructed input, compare the entire response envelope and apply only the specified transition. Recheck dispatch eligibility at its own event time. Check outcome links, times and status constraints. A NotExecuted cancellation closes the pending authorization without a Dispatch. Its attempt ID first appears in Exec. Report pending or uncertain work separately. Missing evidence, untrusted history, inconsistent host fields or invalid links are errors. Return a nonzero exit on verification failure. Never turn a valid denial into a successful tool outcome.
4. Report authorization validity, claimed outcome, verified output if supplied, anchored coverage and host assertions separately. Strict checkpoint verification requires an externally pinned final checkpoint. `--strict-verdict` rejects reference backends, incomplete build evidence or an untrusted release manifest and requires the Stage 1 gates in 0002 for the exact ELF. `--check-host-claim` checks observable recorded compatibility markers from separately authenticated deployment evidence, reports unknown assumptions and fails on missing required evidence. It cannot prove the runtime matched the machine model.

#### CLI acceptance scenario

Exercise the following scenario with the split gateway and a separate offline verifier.

- `keygen` and provisioning create a trusted deployment, a restricted Linux workspace, root and distinct receipt key. Keep keys and state outside that root. Use the default hybrid profile throughout. Pre-provision its trusted policy, bundle, epoch history and independent checkpoint location for the verifier. Run `capgate serve` with root public trust, receipt signer and private state. Do not supply any caller secret.
- With `grant` the root issues a delegable 10-minute PrefixSubtree read grant for `src`. With `attenuate` its holder signs a non-delegable two-minute child grant for `src/auth`, bounded by the parent's expiration. Each recipient generates its own key and supplies only the public part to its issuer.
- Use the leaf-side `mcp-proxy` adapter to submit signed reads for `src/auth/login.rs` (ALLOW), `src/payments/k.rs` and `.env` (RESOURCE_DENIED). Denials reuse the next unused sequence with fresh IDs. Verify the allowed dispatch and outcome. Have the issuer use `revoke` on the child, confirm a fresh signed request is REVOKED and a sibling still works. Close with a checkpoint and run `verify-receipt` separately against the audit log, sidecar, independent trust history and external checkpoint.

## 5. Architectural decisions

| Decision | Reason |
|---|---|
| ADR-001 — bounded CPGE and standalone ELF | Preserve the foreign-free executable claim while versioning transport |
| ADR-002 — trusted suite transitions and chain-specific PoP | Prevent switching branches or negotiating weaker signatures |
| ADR-003 — RFC 10073 default and pure ML-DSA-87 option | Fix precise signing APIs without claiming product compliance |
| ADR-004 — validated digest slots | Make padding and mixed-suite ownership deterministic |
| ADR-005 — one operation and exact filesystem resource per call | Keep the verified subset relation bounded and remove bypass methods |
| ADR-006 — serialized decisions, dispatch and outcomes | Preserve reconstructible evidence across retries and crashes |
| ADR-007 — independently trusted history | Distinguish decision replay from assertions about the external world |

## 6. Trust accounting

The [trusted-decision matrix](0002_rattle_migration.md#5-trusted-decision-matrix-tracking-actual-trust-reduction) is normative. Stage 1 proves a single policy transition and the specified application trace under Rattle assumptions. Host parsing, identity, credential custody, storage, time, isolation and the actual external effects remain trusted. A replayed history checks internal consistency. It cannot discover an omitted event before an independent witness saw it.

## 7. Release gates

- **v0.1** requires the Rust evaluator, signed protocol and all enabled profile vectors, caller adapter, gateway, durable recovery, isolated executor and verifier. Exercise the scenario above plus key substitution, branch substitution, invalid signatures, unauthorized and repeated revocations, cache invalidation, sibling concurrency and revocation-ID collisions across issuers, exhaustion, replay of a prior denial, ID reuse, clock rollback, mixed faults, path and MCP method rejection, substituted request bytes under a valid gateway signature, torn exports, every commit/dispatch crash point, anchor truncation and missing trust history. Compare independent implementations to [byte fixtures](../vectors/README.md). Test the packaged CLI and any npm adapter end to end in a clean environment before publishing. Keep profiles disabled until their independent interop tests pass. The default hybrid deployment is required for v0.1.
- **v0.2** requires both proved evaluator builds and all Stage 1 gates in 0002. Measure cold startup, crypto by depth and cache status, policy, durable commit and end-to-end latency separately. Publish hardware, versions, sample sizes and percentiles. Do not infer a latency bound from totality.
- Later stages require separate proof prototypes. WASM, additional suites, HTTP, generic tools, integrations and persistent IPC require independent contracts before enablement.

## 8. References & Relevant Links

### Standards & Advisories
- **NSA Advisory PP-26-4956 (Dec 2, 2026):** https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- **NSA CNSA 2.0 Algorithms & FAQ:** https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF · https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF
- **NIST FIPS 204 (ML-DSA):** https://csrc.nist.gov/pubs/fips/204/final
- **NIST FIPS 205 (SLH-DSA):** https://csrc.nist.gov/pubs/fips/205/final
- **NIST FIPS 180-4 (SHA-384 / SHA-512):** https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
- **IETF RFC 10073 (Composite ML-DSA + Ed25519 Signatures):** https://www.rfc-editor.org/rfc/rfc10073.html
- **IETF RFC 8032 (Ed25519):** https://www.rfc-editor.org/rfc/rfc8032.html
- **IETF RFC 8259 (JSON Interoperability):** https://www.rfc-editor.org/rfc/rfc8259.html

### Rattle, AnTT & Companion Tooling
- **`anthropics/rattle`:** https://github.com/anthropics/rattle (`REFERENCE.md`, `THREAT_MODEL_DETAILS.md`, `x86-model/x86-user/docs/CLAIM.md`, `rattle/compiler/proving/statements/README.md`)
- **`bordumb/rattle-kit`:** https://github.com/bordumb/rattle-kit
- **Upstream Rattle PRs:** `anthropics/rattle#346`, `#353`, `#363`, `#364`
- **Rattle syntax highlighting (`@pierre/highlights`):** https://github.com/pierrecomputer/pierre/pull/1446
- **Model Context Protocol (MCP):** https://modelcontextprotocol.io/specification
- **Linux containment primitives:** `seccomp(2)`, `landlock(7)` (https://docs.kernel.org/userspace-api/landlock.html), `openat2(2)` (https://man7.org/linux/man-pages/man2/openat2.2.html)
