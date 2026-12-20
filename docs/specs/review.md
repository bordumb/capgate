# Capgate — archived architecture review

> This historical review covers an earlier draft. Its findings and line numbers describe that draft. See the [current implementation](../../README.md) and [candidate protocol](0001_initial_spec.md) for present behavior.

**Verdict: Do not freeze the v1 protocol or publish v0.1 as a security product yet.**

The central architectural flaw is that the verified evaluator can make a mathematically correct decision about a request that the unverified gateway has incorrectly constructed. The proposed proofs do not establish that the action ultimately executed is the action authorized.

The second major problem is that several advertised guarantees contradict the current Rattle implementation.

I reviewed the local checkouts directly.

| Repository | Reviewed commit |
|---|---|
| `capgate` | `749bd4f` |
| `rattle` | `99d97f1bf81859f6591fd2cb9ed979887f2a332e` |
| `rattle-kit` | `cdee31e` |

I also checked the applicable NIST, NSA and IETF publications. I ran the Rust workspace tests and packaging checks. The evaluator contains no implementation yet, and the local Apple Silicon environment lacks Bazel and a built Rattle compiler. Consequently, proof feasibility below distinguishes documented incompatibilities from untested engineering estimates.

**Severity**

- **P0** — Invalidates an authorization, security, or verification guarantee.
- **P1** — Likely to force substantial redesign or prevent release.
- **P2** — Material engineering, adoption, or strategic risk.

The two specifications are referred to as [0001](../../docs/specs/0001_initial_spec.md) and [0002](../../docs/specs/0002_rattle_migration.md).

---

# 1. Rattle & AnTT formal-methods review

## 1.1 P0 — A total stdin/stdout evaluator is incompatible with current Rattle

**References:** 0001 §§1–3, lines 20, 48, 115–119, 452. 0002 Stage 1, lines 70–78. [AGENTS.md:12](../../AGENTS.md#L12).

Rattle explicitly disallows ordinary I/O in total functions because a syscall can block indefinitely.

- [REFERENCE.md:134–147](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/REFERENCE.md#L134)
- [REFERENCE.md:460](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/REFERENCE.md#L460)
- [THREAT_MODEL_DETAILS.md:12–27](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/THREAT_MODEL_DETAILS.md#L12)

The proposed `#[total]` framed stdin/stdout loop cannot receive the advertised verdict. An indefinitely running service also contradicts unconditional termination independently of blocking I/O.

The correct architecture is already illustrated by Rattle's [verified cat example](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/tests/programs/cat/src/main.rt#L13).

| Component | Defensible contract |
|---|---|
| Frame decoder | `#[total]`, restricted effects |
| Policy transition | `#[total]`, restricted effects |
| Decision encoder | `#[total]`, restricted effects |
| IPC `main` | `#[never_panics]`, `always io`, `ensures io`, explicit effect limit |
| Host supervisor | Deadlines, process termination, fail-closed handling |

Your own [rattle-kit Guarantee.antt:14–22](https://github.com/bordumb/rattle-kit/blob/cdee31e5bc5db9cc7316ce747a515b2cce95e699/core/attested_policy/proofs/Guarantee.antt#L14) already sets `total = none`.

Capgate's specification regresses from that precedent.

## 1.2 P0 — The proposed `Allows.antt` does not constrain `main`

**References:** 0001 Concept C, lines 311–319. 0002 Stage 1, line 71.

The proposed table contains:

```antt
("policy", no_more),
("wire", no_more),
("main", calls_named [ "read", "write", "exit_group" ]),
```

There are four problems.

1. Rattle's allowance table explicitly skips `main` and functions with I/O contracts.
2. `calls_named` permits allocations, including the heap-abort allowance.
3. Named calls permit arbitrary operands. A permitted `write` is not restricted to stdout.
4. Unlisted paths are unrestricted. New helpers can accidentally fall outside the intended boundary.

See [statements/README.md:74–113](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/compiler/proving/statements/README.md#L74).

The snippet also omits the necessary imports and `pub mod Allows` registration. Compare the actual [Allows.antt example](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/tests/programs/allowing/system/specs/Allows.antt#L4).

Use a default-deny module allowance for pure code and an explicit `limited_to` specification on `main`, with descriptor-specific effects and an I/O trace invariant. Rattle already provides `call_on` for this purpose.

See [Allowed.antt:37–48](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/logic/generated/src/Prelude/Allowed.antt#L37).

## 1.3 P0 — The security theorems are weaker than their names

**References:** 0001 Concept C, lines 259–307. 0002 Stage 1, lines 73–78.

| Claimed theorem | What the proposed statement actually establishes | Missing property |
|---|---|---|
| Monotonic attenuation | An allowed request fits the final intersection | Every child grant was valid attenuation of its parent |
| Irreversible revocation | Revoked input produces revoked output and denial | Subsequent requests necessarily consume the latest state |
| Replay protection | An allowed decision increases a counter | The signed action is fresh, unique and consumed exactly once |
| Canonical wire | Accepted bytes can be reconstructed | They represent the same semantics as the signed MCP request |
| Totality | A pure transition terminates under Rattle's assumptions | The executable produces a usable response |

For example, a policy that denies every request satisfies all three named security implications. The separate `eval_spec` equality can exclude this only if its reference semantics are independently specified and sufficiently strong.

The pseudocode imports `is_monotonic` without using it in a contract. The implementation rejects escalation, but the declared attenuation theorem does not require that rejection.

The contract should explicitly cover:

- Exact success and denial conditions.
- Parent-to-child capability and expiry ordering.
- State preservation on denial.
- Exact sequence advancement.
- Digest binding and output initialization.
- A nontrivial class of requests that must succeed.

## 1.4 P1 — `evaluate_step` is plausible pseudocode, with unresolved proof obligations

**References:** 0001 Concept C, lines 254–308.

The named `ensures` clauses, `req.now`, `ghost` imports and mathematical operators are broadly consistent with Rattle.

The remaining problems are concrete.

- `#![targets("x86_64-linux")]` is documented as a crate-root attribute, whereas the example places it in `policy.rt`.
- `state_revoked` is a wire `u8` but a Boolean in the contract. The parser must explicitly establish the transformation.
- The `while` loop needs an invariant relating `i`, the active prefix, accumulated intersection, accumulated expiry and bounds.
- `i += 1`, indexing and casts generate proof obligations.
- Neither the mathematical mask representation nor the definitions of `subset`, `intersect_hops` and `eval_spec` exist.
- The mathematical complement of a capability mask must respect its 64-bit width.

Relevant upstream references are [REFERENCE.md:44](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/REFERENCE.md#L44), [338–381](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/REFERENCE.md#L338) and [399–411](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/REFERENCE.md#L399).

These appear tractable for eight bounded hops. The present scaffold supplies no evidence that they have been discharged.

## 1.5 P0 — Canonicality is underspecified and potentially false

**References:** 0001 Concept B, lines 215–246.

The round-trip theorems require a precisely defined domain of canonical frames.

The specification omits canonical handling for:

- Unknown flag bits.
- Nonzero inactive `hop_caps` and `hop_exp_s` entries.
- Invalid Boolean encodings.
- Unknown capability bits.
- Zero capability requests.
- SHA-384 padding bytes.
- Unknown reason codes and inconsistent decision/reason combinations.
- Denial outputs containing nonzero capability or digest fields.
- Truncated streams, trailing bytes and multiple concatenated frames.

Consider two requests with `hop_count = 1` that differ only in `hop_caps[7]`.

If decoding discards the unused entry, the proposed inverse theorem fails. If decoding preserves it, the theorem may hold while two different frames still describe the same authorization semantics.

A byte round-trip theorem alone cannot resolve that distinction.

Rattle already has useful endian contracts in [num/bits.rt:68–114](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/library/core/src/num/bits.rt#L68). The harder missing work is defining the canonical domain.

## 1.6 P0 — `Guarantee.antt` and the auditor are being overtrusted

**References:** 0001 lines 321, 397–403. 0002 lines 48–50, 168.

I checked the actual `rattle-kit` implementation.

Three concrete integration defects emerged.

| Capgate expectation | Current `rattle-kit` behavior |
|---|---|
| `executable_sha512` | Reports `executable_sha256` |
| Auditor establishes the exact theorem | Searches source text for `main-guarantee`, `≡` and a `refl` assignment |
| Strict audit requires theorem pin | Built-in `strict_zero()` sets `require_guarantee_pin: false` |

Sources:

- [tcb-audit/io.rs:276–291](https://github.com/bordumb/rattle-kit/blob/cdee31e5bc5db9cc7316ce747a515b2cce95e699/crates/tcb-audit/src/io.rs#L276)
- [tcb-audit/hazards.rs:476–500](https://github.com/bordumb/rattle-kit/blob/cdee31e5bc5db9cc7316ce747a515b2cce95e699/crates/tcb-audit/src/hazards.rs#L476)
- [tcb-audit/policy.rs:50–65](https://github.com/bordumb/rattle-kit/blob/cdee31e5bc5db9cc7316ce747a515b2cce95e699/crates/tcb-audit/src/policy.rs#L50)

The source scanner is a useful lint. It cannot establish what proposition AnTT checked.

Rattle itself recommends independently stating the intended theorem and checking definitional equality against `main-guarantee`. See [THREAT_MODEL_DETAILS.md:101–108](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/THREAT_MODEL_DETAILS.md#L101).

Additionally, the current auditor collects live `antt report` evidence only under specific conditions involving an `antt-project.json` file. The evaluator scaffold has none. The default strict policy requires that evidence.

## 1.7 P1 — `IsBuiltFrom` is being conflated with end-to-end security

**References:** 0001 §6, line 452. README lines 3–9.

Rattle's executable theorem connects MIR to executable behavior under stated assumptions. The program's externally relevant guarantee is its `main` contract.

The threat model explicitly allows:

- Stack exhaustion, even immediately.
- Resource-related aborts.
- Failure to make useful progress.
- Compiler/bootstrap and specification interpretation errors.
- Unmodeled machine behavior.

See [THREAT_MODEL_DETAILS.md:3–27](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/THREAT_MODEL_DETAILS.md#L3) and [204–262](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/THREAT_MODEL_DETAILS.md#L204).

The TCB table also omits Bazel, its caches, the proof pipeline, the link between checked MIR and emitted bytes, and the machine model's assumptions.

Zero declared axioms is valuable. It does not eliminate these dependencies.

## 1.8 Proof feasibility by migration stage

| Workload | Assessment | Principal obstacle |
|---|---|---|
| Canonical fixed-layout codec | Feasible in principle | Canonical representation and inverse lemmas |
| Eight-hop mask attenuation | Feasible in principle | Prefix invariants and bitwise subset algebra |
| Local revocation transition | Feasible | Persistence lies outside the theorem |
| Local sequence monotonicity | Feasible | Freshness and concurrency lie outside the theorem |
| Pure-module `no_more` | Supported | Correct coverage and dependencies |
| Total stdin/stdout loop | **Incompatible** | Blocking I/O |
| SHA-512/SHA-384 | Plausible, unbenchmarked | Full bit-level specification and proof scaling |
| Ed25519 verification | High-risk research project | Arithmetic, group semantics, decoding and acceptance equivalence |
| Multi-fd audit trace | Expressible | Partial writes, failures, descriptor assumptions |
| Durable receipt delivery | Outside the proposed theorem | Filesystem and external-world behavior |

### Stage 2 SHA-512/384

Rattle provides [wrapping addition contracts](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/library/core/src/num/unsigned/arithmetic.rt#L16) and [rotation contracts](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/library/core/src/num/bits.rt#L44).

I found no ready-made verified SHA-512/384 implementation in the inspected Rattle sources.

The migration plan omits independent specifications for message padding, length encoding, compression, distinct initialization vectors and truncation. Passing CAVP vectors cannot substitute for the claimed mathematical equality.

The Stage 2 schedule has no measured basis.

### Stage 3 Ed25519

0002 lines 110–116 promise arithmetic safety and canonical decoding. Those properties do not establish correct signature verification.

The theorem must cover the complete verification relation, including scalar ranges, point decoding, challenge calculation, small-order point policy and the selected cofactor equation. Rust and Rattle must agree on acceptance of unusual encodings.

[RFC 8032 §5.1.7](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.7) permits verification choices that require explicit interoperability decisions.

The optional SLH-DSA plan contains a separate factual error. `SlhDsaShake256f` depends on SHAKE256. Stage 2's SHA-512 implementation does not supply that primitive. [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf), §10.

### Stage 3 audit writer

Rattle's [io.rt:80–116](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/library/std/src/io.rt#L80) supports descriptor-specific reads and writes. A multi-descriptor trace invariant is credible.

The proposed guarantee overlooks short writes, writes that return errors, zero progress, interruption and termination between writes.

More importantly, Rattle explicitly excludes guarantees about the final contents of a file. See [THREAT_MODEL_DETAILS.md:262](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/THREAT_MODEL_DETAILS.md#L262).

A program can establish that emitted bytes form a valid receipt prefix. Durability, completeness and successful delivery require additional host guarantees.

---

# 2. Applied cryptography review

## 2.1 P0 — Transcript domain separation is ambiguously encoded

**References:** 0001 Concept A, lines 172–179. AGENTS.md line 10. 0002 Stage 2, line 92.

The comment specifies:

```text
prefix || suite_id || len(context_tag) || context_tag || payload
```

The implementation omits the length.

Consequently, these two logical inputs produce identical hash inputs:

| Context | Payload |
|---|---|
| `abc` | `def` |
| `abcd` | `ef` |

This requires no cryptographic collision.

The same ambiguity exists in the migration plan and engineering rules.

Use fixed, assigned context identifiers or an explicitly length-delimited encoding. Define the complete signed representation before implementing any suite.

There must be separate domains for grants, delegation, action authorization, revocation, receipt signing, key identification and any log commitments.

## 2.2 P0 — A trusted `SuiteId` does not establish a trusted delegation chain

**References:** 0001 lines 143–205, 347–356.

The anchor representation is reasonable only when the complete anchor originates from a trusted configuration.

The specification does not define:

- The exact bytes signed by each parent.
- Whether each signature authenticates the child's public key **and** suite.
- Parent identity and previous-chain commitment.
- Delegation authority versus permission to execute.
- Audience, tenant, resource namespace and gateway identity.
- Root authority limits.
- Chain truncation and reordering rules.
- Terminal proof of possession.
- Revocation identifiers.

`verify_chain()` currently conceals the most security-critical protocol in the project.

The difference between a bearer capability and a key-bound capability is especially consequential. If `subagent.cap` alone authorizes execution, possession of that file conveys its authority. If possession of a private key is required, the CLI needs a signing and key-distribution workflow.

The current quickstart specifies neither model.

## 2.3 P0 — The downgrade floor is incomplete

**References:** 0001 lines 157–169, 181–205, 349–353.

An allowlist establishes set membership. It does not establish a permitted transition between delegation suites.

For example, the specification does not say whether an ML-DSA-87 root may delegate to a hybrid ML-DSA-65 child under the default policy.

That decision matters for a long-lived chain.

Define independent constraints for:

- Trust anchors.
- Intermediate delegation keys.
- Leaf action signatures.
- Receipt signers.
- Historical verification.
- Permitted parent-to-child suite transitions.

There is another inconsistency at line 350. The action digest uses `self.root_anchor.suite`, although the action may be authorized by a different leaf suite.

The specification must establish exactly which suite owns each transcript.

## 2.4 P1 — `Digest64` is viable, but its semantics are incomplete

**References:** 0001 lines 172–179, 228–229, ADR-004. [capgate-protocol/src/lib.rs:6–20](../../crates/capgate-protocol/src/lib.rs#L6).

The proposed SHA-384 padding is not itself a length-extension vulnerability. No signature forgery follows merely from placing an already-computed digest into a larger slot.

The actual problems are representational.

- “Low 48 bytes” is ambiguous when discussing byte strings and endianness.
- The frame contains no hash or suite identifier.
- Both 48-byte and 64-byte inputs to signature APIs are plausible interpretations.
- The evaluator cannot determine whether the last 16 bytes must be zero.
- A bare `[u8; 64]` permits construction of noncanonical padded values.
- Suite 2 advertises SHA-384 or SHA-512, but `transcript_digest()` always selects SHA-384.

Define an exact rule such as:

```text
SHA-384 slot = digest[0..48] || 16 zero octets
SHA-512 slot = digest[0..64]
```

Specify whether signatures cover the native digest or its padded representation, and bind the algorithm through an authenticated, unambiguous suite.

Padding adds no cryptographic strength. A SHA-384 commitment retains its original security properties. [FIPS 180-4 §§6.4–6.5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf).

ADR-004's claim of permanent ABI stability across *all future* suites is unjustified.

## 2.5 P0 — The hybrid combiner is a custom protocol

**References:** 0001 lines 193–200, ADR-003, reference line 482.

The proposed combiner verifies both signatures over `digest`. Both signatures being mandatory is necessary, but the construction remains underspecified.

These operations have different semantics:

| Operation | Meaning |
|---|---|
| Pure ML-DSA over `M` | Standard ML-DSA message signing |
| Pure ML-DSA over `H(M)` | Application-level hashing followed by pure ML-DSA |
| HashML-DSA over `M` | FIPS-defined pre-hash construction with its own encoding |
| Ed25519 over `H(M)` | Ordinary Ed25519 treating the digest as its message |
| Ed25519ph over `M` | A distinct RFC-defined signature variant |

[FIPS 204 §§5.2–5.4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) distinguishes these ML-DSA modes.

The cited LAMPS draft now resolves to **RFC 10073**. Its ML-DSA-65/Ed25519 construction uses a composite-specific prefix, algorithm label, encoded context length, context and prehash. It also passes the algorithm label into pure ML-DSA's context mechanism.

The proposed pseudocode does not implement that construction.

The RFC also prohibits reusing component keys independently or in other composite combinations. This matters directly if `Ed25519Compat` shares key material with the hybrid suite.

See [RFC 10073 §§3.1–3.3](https://www.rfc-editor.org/rfc/rfc10073.html#section-3.1) and [§9.3](https://www.rfc-editor.org/rfc/rfc10073.html#section-9.3).

**Recommendation:** Adopt the standardized composite algorithm where applicable, or explicitly document a separate Capgate protocol with its own security rationale, identifiers, key-separation requirements and interoperability vectors.

## 2.6 P1 — The size estimates understate the actual protocol cost

**References:** 0001 ADR-003, line 426. 0002 Stages 2–3.

| Suite | Public key | Signature |
|---|---:|---:|
| Ed25519 | 32 B | 64 B |
| ML-DSA-65 | 1,952 B | 3,309 B |
| ML-DSA-87 | 2,592 B | 4,627 B |
| Composite ML-DSA-65/Ed25519 | 1,984 B | 3,373 B |
| SLH-DSA-SHAKE-256f | 64 B | 49,856 B |

Sources: [FIPS 204 Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=26), [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html), [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53).

An eight-hop chain containing one public key and signature per hop would consume approximately:

- **41.9 KiB** for the hybrid suite.
- **56.4 KiB** for ML-DSA-87.

That excludes metadata, tool arguments, receipt signatures and JSON encoding.

The assertion that signature size is immaterial needs measurements covering audit retention, repeated chain verification, memory limits and transport overhead.

## 2.7 P0 — The CNSA compliance claim exceeds the evidence

**References:** 0001 lines 14, 19, 419–430. README line 8.

The cited December 2026 NSA advisory is genuine. Its algorithm table supports ML-DSA-87 and SHA-384/SHA-512 for CNSA 2.0.

However:

- It does not establish the specification's universal two-to-three-year replacement deadline.
- It distinguishes updating roots, certificates, trust chains and signing infrastructure.
- Its hybrid TLS key-exchange guidance does not establish approval of Capgate's hybrid signature construction.
- NSA's FAQ excludes HashML-DSA from current CNSA 2.0 approval.
- Commercial NSS deployment has additional validation requirements.

Sources: [NSA announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), [PP-26-4956, §§3–4 and Appendix, archived copy](https://omb.report/downloads/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-national-security-systems-national-security-agency-central-security-service-press-relea/pdf), [NSA CNSA FAQ, pp. 15–17](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF#page=15).

The migration introduces another compliance risk. A handwritten, formally verified SHA implementation does not automatically satisfy applicable cryptographic module validation requirements.

The defensible product claim is **CNSA 2.0 algorithm-selection profile**.

## 2.8 P0 — Key lifecycle and historical verification are absent

The specification provides TTLs for delegations. It provides no lifecycle for signing keys.

Define separate policies for:

- Offline roots and root rollover.
- Intermediate delegation keys.
- Short-lived leaf keys.
- Receipt signing keys.
- Compromise, emergency revocation and algorithm retirement.
- Verification of receipts issued before a key expired or was compromised.

A ten-minute capability TTL does not protect against a compromised long-lived issuer.

The cited NSA advisory supplies no Capgate-specific root or leaf cryptoperiod. Those must be explicit design decisions.

---

# 3. Adversarial systems security & TCB review

## 3.1 P0 — The capability bitmask cannot represent the advertised scopes

**References:** 0001 Concept B, lines 225–229. Concept E, lines 387–392.

This is the largest authorization defect in the design.

Consider the advertised delegation:

```text
Parent   fs:read:./src/**
Child    fs:read:./src/auth/**
```

Both can map to the same `FS_READ` capability bit.

The evaluator consequently sees identical capability requirements for:

| Requested resource | Required mask | Intended decision |
|---|---|---|
| `./src/auth/login.rs` | `FS_READ` | Allow |
| `./src/payments/keys.rs` | `FS_READ` | Deny |
| `./.env` | `FS_READ` | Deny |

The evaluator may receive different `action_digest` values, but it cannot derive resource semantics from them. It simply echoes the digest on success.

The same defect applies to `--deny "shell:curl,ssh"`. A generic shell-execution bit cannot describe executable identity, arguments, subprocesses or network behavior.

That particular deny example appears in your review request, rather than the current quickstart.

Three credible designs exist:

| Design | Implication |
|---|---|
| Fixed capability vocabulary | Remove arbitrary resource scopes from the verified claim |
| Stable resource IDs plus operation masks | Add an authenticated resource registry and trusted resolution boundary |
| Bounded resource language inside Rattle | Expand the wire protocol and prove matching and attenuation semantics |

For v0.1, I would choose stable resource identities and a narrow set of supported operation types.

## 3.2 P0 — The core accepts assertions about the required authority

**References:** 0001 lines 302–307, 342–365.

The runtime supplies `tool_call.required_caps`.

The evaluator has no way to establish that the requested mask accurately represents the action.

In particular, `requested_caps = 0` passes the subset check against every effective mask, including zero.

The verified theorem therefore depends on an unverified action classifier. That classifier, its tool schemas and resource resolver belong in the explicit authorization TCB.

Unknown tools, operations and schema versions must fail closed.

## 3.3 P0 — Canonical IPC does not eliminate MCP parser differentials

**References:** 0001 lines 108–110, 245–246, 349–356.

There is no specification for `CanonicalToolCall`.

Missing decisions include:

- Duplicate JSON object members.
- Numeric precision and cross-language integer conversion.
- Unicode normalization.
- Missing versus explicit-null arguments.
- Default values introduced by downstream tools.
- Relative paths and working directories.
- Tool schema changes.
- Server identity and implementation version.

JSON itself permits interoperability differences around duplicate names. [RFC 8259 §4](https://www.rfc-editor.org/rfc/rfc8259.html#section-4).

The gateway must execute a request reconstructed from the authorized typed representation. Forwarding the original untrusted payload after checking a separately parsed representation leaves the principal differential risk intact.

## 3.4 P0 — Authorization and execution are disconnected

**References:** 0001 architecture, lines 123–126. Gateway, lines 341–367. SDK, lines 375–384.

`authorize_tool_call()` returns a decision and receipt. Nothing forces the caller to execute the same action.

The SDK's `AuthorizedCall<Cap>` contains a receipt and `PhantomData`, with no bound executable action, resource handle or immutable invocation.

Furthermore, `#[must_use]` generates a Rust lint. It does not provide linear consumption. [Rust Reference](https://doc.rust-lang.org/reference/attributes/diagnostics.html#the-must_use-attribute).

For filesystem operations, checking a pathname and reopening it later introduces a race if a directory entry or symlink changes between those operations.

A defensible boundary needs immutable invocation binding and, where practical, descriptor-relative resource resolution with enforced containment. Linux provides relevant primitives through [`openat2`](https://man7.org/linux/man-pages/man2/openat2.2.html).

## 3.5 P0 — Replay protection fails across concurrency, restart and rollback

**References:** 0001 lines 221–224, 271–283, 363–365.

The entire state protocol reduces to:

```rust
self.state.apply(&decision);
```

Missing semantics include:

- Durable storage.
- Atomic compare-and-update.
- Coordination between gateway instances.
- State ownership and partitioning.
- Crash recovery.
- Snapshot rollback detection.
- Counter exhaustion.
- Whether denied requests consume a sequence.
- Whether sequence jumps are valid.

Two gateway instances can evaluate the same previously unseen action against the same state. Both receive `ALLOW`. Both execute it.

A Rust `&mut self` protects one instance. It provides no distributed or durable serialization.

There is also no specified authority for `action_seq`. If it can be changed independently of the action signature, increasing the counter does not establish action freshness.

Use an authenticated action identifier and a transactional consumption record scoped to the relevant authorization lineage. For external side effects, define idempotency and recovery separately.

## 3.6 P0 — Revocation can authorize the action it is supposed to prevent

**References:** 0001 lines 219, 275–277, 306–307.

The pseudocode computes:

```rust
let next_revoked = (req.flags & 1) != 0;
Decision::allow(req.action_seq, next_revoked, eff_caps, req.action_digest)
```

A request that sets `revoke_requested` can still receive `ALLOW` for a tool invocation.

The specification also leaves unanswered:

- Who is authorized to revoke?
- Which grant or subtree is revoked?
- Can a holder revoke sibling delegations?
- Can an expired grant be administratively revoked?
- What happens to in-flight invocations?
- How do offline verifiers learn about revocation?

Make revocation a separate authenticated operation with its own authorization rules and receipt type.

Your earlier [rattle-kit policy core:22–23](https://github.com/bordumb/rattle-kit/blob/cdee31e5bc5db9cc7316ce747a515b2cce95e699/core/attested_policy/src/main.rt#L22) already separates action evaluation and revocation.

## 3.7 P0 — Expiry trusts an unauthenticated clock

**References:** 0001 lines 220, 227, 299–301.

`now_unix_s` is supplied by the runtime. The evaluator cannot establish its accuracy or freshness.

The current comparison also allows a grant exactly at its expiration timestamp.

Specify:

- Exclusive or inclusive expiration.
- Trusted clock source.
- Maximum tolerated skew.
- Clock rollback behavior.
- Maximum delegation TTL.
- Whether validity is checked at authorization or execution.
- Offline verification semantics for historical receipts.

A signed timestamp remains an assertion by its signer unless another trusted time source is involved.

## 3.8 P0 — Receipts currently certify a decision, not execution

**References:** 0001 lines 123–126, 363–366, 397–403.

The receipt is created before execution.

A valid receipt could exist even when the tool:

- Was never invoked.
- Failed to start.
- Timed out.
- Executed with different arguments.
- Completed twice.

There is no output commitment, execution status, completion timestamp, executor identity or attempt identifier.

Separate the artifacts.

| Artifact | What it establishes |
|---|---|
| Authorization receipt | A particular request received a decision |
| Execution receipt | A named executor reports an outcome for that authorization |
| Audit checkpoint | A particular sequence of records was committed |

A signed JSONL record also does not detect deletion of the final records or replacement of the entire log. Hash chaining alone cannot detect truncation without an independently retained checkpoint.

## 3.9 P0 — Runtime attestation is self-reported

**References:** 0001 Concept F, lines 399–403. §6, lines 452–455.

The same Rust process:

1. Constructs the request.
2. Selects the backend.
3. Collects containment facts.
4. Signs the receipt.

A compromised gateway possessing its receipt key can report a verified execution without running the evaluator.

Checking a signature over `seccomp_enforced = true` establishes who asserted that fact. It does not independently establish enforcement.

The offline verifier should independently reconstruct the effective policy input and recompute the expected decision. This would detect certain dishonest decisions, subject to the authenticity of the original inputs and state history.

The product needs an explicit distinction between signed host assertions, independently reproducible facts and externally attested execution.

## 3.10 P1 — The machine-claim checker cannot establish the proposed guarantee

**References:** 0001 line 403. §6.

The actual x86-user claim is a conditional, one-sided simulation tested against Linux. It expressly states that no Linux release is claimed to match completely.

See:

- [CLAIM.md:3–27](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/x86-model/x86-user/docs/CLAIM.md#L3)
- [CLAIM.md:237–295](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/x86-model/x86-user/docs/CLAIM.md#L237)
- [CLAIM.md:325–331](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/x86-model/x86-user/docs/CLAIM.md#L325)

A kernel version string and x86-64-v3 feature check cannot establish assumptions concerning processor model, hypervisor behavior, kernel configuration, launch descriptors, signals, resource limits, tracing and fairness.

Rattle also assumes descriptors 0, 1 and 2 are open, no tracer interferes, executable contents remain stable and needed runtime syscalls are permitted.

[THREAT_MODEL_DETAILS.md:236–248](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/THREAT_MODEL_DETAILS.md#L236).

A `TracerPid` snapshot cannot guarantee continuing absence of tracing.

## 3.11 P1 — The proposed containment can invalidate the machine assumptions

**References:** 0001 lines 110, 331–336, 454.

A seccomp profile permitting only `read`, `write` and `exit_group` is insufficient evidence that a Rattle executable can run successfully.

The runtime makes additional calls outside the application's declared effects. [THREAT_MODEL_DETAILS.md:242](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/THREAT_MODEL_DETAILS.md#L242) explicitly requires needed calls to remain available.

Similarly, Rattle reserves 256 MiB of address space for generic tables by default. An aggressive `RLIMIT_AS` may prevent startup. [REFERENCE.md:446](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/REFERENCE.md#L446).

The ELF pin also needs an immutable execution path. Hashing a file by pathname and subsequently executing that pathname leaves a replacement window.

Most importantly, sandboxing the evaluator confines the component that is least able to damage the host. The tool server and credential-bearing executor remain the components whose authority determines actual damage.

---

# 4. Migration & strangler-fig architecture review

## 4.1 P0 — Stage 2 necessarily changes the current IPC contract

**References:** 0001 Concept B. 0002 §§2–4, particularly lines 87–102.

The 320-byte request contains masks, expiry timestamps and two digests.

Stage 2 requires the evaluator to parse the raw chain and calculate its transcripts.

The necessary information is absent.

| Required input | Present in v1 frame? |
|---|---|
| Raw delegation chain | No |
| Per-hop public keys | No |
| Per-hop suite identifiers | No |
| Serialized signed payloads | No |
| Original action bytes | No |
| Per-hop signatures | No |
| Resource constraints | No |

Keeping 64-byte digest slots does not solve this architectural incompatibility.

Before freezing the protocol, define a versioned transport envelope with bounded payloads and distinct operations. The existing fixed-size decision engine can remain an internal interface.

## 4.2 P0 — Stage 2's claim that Rust cannot lie is false

**References:** 0002 lines 89–97.

Even if Rattle parses the complete chain and calculates every digest, Rust still verifies the signatures.

Rust can supply an unauthenticated transcript, incorrectly report successful verification or execute a different action.

There is also no protocol describing how:

1. Rattle produces the digest to verify.
2. Rust verifies it.
3. Rattle associates the verification result with the exact parsed chain.
4. The final decision becomes eligible for execution.

Stage 2 reduces parser and transcript-construction trust. It retains signature-verification trust and enforcement trust.

That narrower statement is defensible.

## 4.3 P1 — Stage 3's audit writer conflicts with the existing invariants

**References:** AGENTS.md line 12. 0002 lines 24–25, 108–116.

The architecture mandates stdin/stdout communication, then introduces fd 3.

This requires a revised launch contract, descriptor ownership policy, seccomp profile, trace theorem and audit-failure semantics.

There is a further unresolved problem. Receipt signing currently belongs to Rust.

How does the Rattle writer establish that an externally signed receipt is the correct one for its decision? The plan specifies neither a signing round-trip nor a verified receipt-signing implementation.

It also leaves the ML-DSA component outside the boundary, so Stage 3 provides limited additional assurance for the strict ML-DSA-87 profile.

## 4.4 P1 — The AnTT scaling escape hatch misreads the upstream documentation

**References:** 0002 line 166.

[REFERENCE.md:528](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/REFERENCE.md#L528) describes one generated crate of 3,000 functions consuming over half the step limit.

That is an observation about one workload. It is not a safe function-count threshold.

A small number of difficult arithmetic proofs can consume more resources than thousands of simple functions.

Additionally:

- `sliced` selects reachable library items.
- A sliced crate cannot depend on an unsliced dependency.
- The binary's own proof follows a different path from shared-library slicing.

See [proofs.bzl:226–269](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/bazel/proofs.bzl#L226).

Splitting crates is reasonable engineering. It provides no demonstrated upper bound on proof cost.

Require measured proof prototypes before committing to stages 2–4.

## 4.5 P1 — Stage 4 incorrectly identifies missing upstream functionality

**References:** 0002 lines 126–133.

The local Rattle checkout already contains substantial functionality listed as missing.

| Functionality | Existing implementation |
|---|---|
| Landlock creation | [linux.rt:1963](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/library/std/src/os/linux.rt#L1963) |
| Landlock restriction and rule addition | [linux.rt:3317–3389](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/library/std/src/os/linux.rt#L3317) |
| `prctl` operations | [linux.rt:5653–5744](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/library/std/src/os/linux.rt#L5653) |
| Socket I/O contracts | [linux.rt:2357–2367](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/library/std/src/os/linux.rt#L2357) |
| `waitid` model rows | [Rows.lean:554–555](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/x86-model/x86-user/lean/X86User/Linux/External/Rows.lean#L554) |
| Landlock and seccomp model rows | [Rows.lean:602–619](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/x86-model/x86-user/lean/X86User/Linux/External/Rows.lean#L602) |

Rattle's standard library still cannot generally start a process. Full containment semantics and safe process management remain substantial gaps.

The roadmap should distinguish missing wrappers, missing contracts, missing model coverage and missing functional correctness proofs.

## 4.6 P1 — Differential testing is being treated as an equivalence proof

**References:** AGENTS.md line 16. 0002 lines 26, 44–46, 83.

100,000 vectors cannot establish equivalence over a 320-byte input space.

Even a billion uniformly random requests would overwhelmingly exercise malformed-frame rejection.

The release gate needs structured generation covering:

- Valid chains at every supported depth.
- Single-field mutations of valid frames.
- Every rejection reason and precedence combination.
- Counter and timestamp boundaries.
- Inactive fields and reserved regions.
- Stream fragmentation and short reads.
- Multi-request state histories.
- Deliberately inconsistent Rust-generated inputs.
- Proof mutation tests that must fail verification.

The current Bazel scaffold also defines only an O3 binary. The automatically generated `.dev` target is an incremental proof checker that produces no verdict.

See [REFERENCE.md:32–50](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/docs/REFERENCE.md#L32).

A separate executable target is needed for the proposed four-way harness.

## 4.7 P1 — The upstream feedback loop is plausible but unsuitable as a release dependency

**References:** 0002 §§3, 6–7.

The existing [rattle-kit findings](https://github.com/bordumb/rattle-kit/blob/cdee31e5bc5db9cc7316ce747a515b2cce95e699/findings/README.md#L5) demonstrate that downstream experimentation can produce useful upstream issues.

The problem is the implied scheduling dependency.

- A relevant upstream fix may take longer than the product release.
- Proof regressions may be specific to Capgate's workload.
- A minimized reproducer may require more than 40 lines.
- An x86-run divergence may reflect permitted nondeterminism.
- An upstream merge changes the TCB baseline and requires requalification.

The current [MODULE.bazel:6–10](../../MODULE.bazel#L6) points at a mutable sibling checkout. That checkout is currently on a feature branch, while `rattle-kit` documents a different baseline.

Pin the validated Rattle, AnTT, machine-model and auditor revisions. Maintain a separate compatibility job against upstream development.

## 4.8 P1 — The TCB shrinkage matrix measures language migration, not trust reduction

**References:** 0002 lines 15, 137–147.

Moving a component from Rust to Rattle reduces trust only to the extent that the new theorem captures its security-relevant behavior.

A verified parser with an incorrect grammar remains a security problem. A verified arithmetic implementation with an incomplete signature predicate remains a security problem.

Track remaining trusted decisions instead:

- Who classifies tool authority?
- Who authenticates the chain?
- Who supplies current state and time?
- Who resolves resources?
- Who controls credentials?
- Who executes the authorized action?
- Who signs and retains evidence?

These are more meaningful acquisition and assurance metrics than the number of `.rt` files.

---

# 5. Product, DX & strategic acquirer review

## 5.1 P0 — The 30-second quickstart contradicts itself

**References:** 0001 lines 387–392.

The quickstart creates a hybrid grant:

```sh
capgate grant --suite hybrid-ed25519-mldsa65 ...
```

Then verifies its receipt using:

```sh
capgate verify-receipt ./audit.jsonl --root-key root.pub --profile cnsa2
```

The strict profile accepts only `Cnsa2MlDsa87`.

A correctly implemented verifier must reject the example.

Additionally:

- No command creates `root.pub`.
- No key custody or delegation signing workflow is shown.
- No actual tool invocation occurs.
- No denied action demonstrates attenuation.
- The MCP server is launched against `.`.
- The receipt verification command follows a potentially long-running proxy.

The [filesystem MCP server](https://raw.githubusercontent.com/modelcontextprotocol/servers/main/src/filesystem/README.md) already supports directory restrictions and read-only operation. A demo should show a security property the underlying server cannot demonstrate by configuration alone.

## 5.2 P0 — The repository currently presents an unimplemented security product as operational

**References:** [README.md:3–9](../../README.md#L3), 0001 §7, 0002 §1.

I reproduced the following locally.

| Check | Result |
|---|---|
| `cargo test --workspace --locked` | Passes with **zero tests** |
| `capgate verify-receipt /nonexistent --profile cnsa2` | **Exit status 0** |
| `cargo package --offline -p capgate-cli --no-verify` | Fails because path dependencies have no version requirements |
| Rattle evaluator | No `.rt` or `.antt` implementation |
| npm proxy | Declared `dist/cli.js` absent |
| npm SDK | Declared `dist/index.js` absent |
| CI | No workflow implementation |

The successful receipt-verification exit code is particularly serious. An integration relying on shell exit status would treat an absent receipt as successfully verified.

The responsible code is [main.rs:1–3](../../crates/capgate-cli/src/main.rs#L1).

The Bazel scaffold also contains a predictable incompatibility. `proofs/.gitkeep` violates Rattle's [proof-directory restriction](https://github.com/bordumb/rattle/blob/99d97f1bf81859f6591fd2cb9ed979887f2a332e/rattle/bazel/rules.bzl#L383), because [Bazel globs include hidden files](https://bazel.build/reference/be/functions#glob).

Finally, 0002 §1 promises a verified core on day one, while 0001 §7 and 0002 §5 put it in v0.2.

## 5.3 P1 — The competitive positioning overestimates differentiation

| Existing technology | Already provides | Capgate's unresolved differentiation |
|---|---|---|
| Agent sandboxes | OS-enforced filesystem and network restrictions | Delegated, independently verifiable authorization |
| MCP gateways | Tool interception and parameter-aware authorization | Portable, offline evidence of bounded delegation |
| Cedar | Explicit principal, action, resource and context policies | Proofs covering actual enforcement semantics |
| Biscuit | Offline attenuation through cryptographically chained restrictions | Execution-bound receipts and verified transition semantics |

Sources: [Claude Code sandboxing](https://code.claude.com/docs/en/sandboxing), [AWS AgentCore Gateway policies](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/use-gateway-with-policy.html), [Cedar authorization model](https://docs.cedarpolicy.com/overview/terminology.html), [Biscuit block scoping](https://doc.biscuitsec.org/reference/datalog.html).

The strongest acquisition proposition would be independently verifiable evidence connecting delegated authority to a specific execution.

That is precisely the property the current architecture has yet to establish.

PQC is useful infrastructure. It is unlikely to compensate for missing resource semantics, unclear enforcement boundaries or an unverifiable execution claim.

## 5.4 P1 — The deployment model assumes complete mediation without providing it

A proxy offers limited protection when an agent can directly access:

- The underlying MCP server.
- Host filesystem credentials.
- Cloud credentials.
- Shell tools.
- Alternative network endpoints.
- The same downstream service from outside the gateway.

The product must specify where credentials reside, how direct access is prevented, whether the executor is trusted and how the agent is prevented from replacing its own wrapper.

Otherwise, an enterprise buyer must treat Capgate as a cooperative policy mechanism.

## 5.5 P1 — v0.1 contains several independent product launches

**References:** 0001 §7, lines 461–470.

Within six weeks, the plan includes:

- A new delegation protocol.
- Multiple cryptographic suites.
- A canonical binary codec.
- A Rust reference evaluator.
- A formally verified evaluator.
- Linux containment.
- Rust and TypeScript SDKs.
- MCP integration.
- Claude Code and Codex integration.
- WASM receipt verification.
- A playground.
- A GitHub Action.
- A reproducible proof distribution pipeline.

Several of these depend on unresolved protocol decisions.

I would narrow v0.1 to one supported tool family, one coherent cryptographic profile, durable authorization state, a working MCP proxy and an independently usable receipt verifier.

## 5.6 P2 — The performance claims lack a measurement model

**References:** 0001 lines 17, 412, 426.

The claimed sub-millisecond gateway and 50–150 µs IPC overhead lack benchmark evidence.

There is no distinction between:

- Cold process startup and a warm evaluator.
- Signature verification and cached chain verification.
- Single-hop and eight-hop delegation.
- Policy computation and end-to-end authorization.
- Receipt generation and durable audit commitment.
- Native execution and x86-run.

A persistent evaluator introduces another contradiction. The offline verifier expects a clean process exit for each receipt, yet a long-running evaluator has no final exit status when intermediate receipts are issued.

Define the lifecycle before publishing latency numbers.

---

# Prioritized recommendations

## Must fix before v0.1

| Priority | Required change |
|---|---|
| **1** | Define resource-aware capabilities and the trusted action-classification boundary. |
| **2** | Specify the complete signed delegation protocol, including key possession, chain binding, audience and permitted suite transitions. |
| **3** | Fix transcript ambiguity and select an exact, interoperable hybrid construction. |
| **4** | Define durable, atomic replay protection and separate authenticated revocation operations. |
| **5** | Bind execution to the authorized invocation and distinguish authorization receipts from execution receipts. |
| **6** | Specify canonical encoding, malformed-input handling, denial outputs and error precedence exhaustively. |
| **7** | Correct the Rattle contract model. Reserve `#[total]` for pure functions and establish an explicit `main` I/O guarantee. |
| **8** | Remove unsupported verification, compliance and shipping claims from the README. Make all unimplemented security commands exit unsuccessfully. |
| **9** | Repair the quickstart and demonstrate one permitted action, one denied action and successful independent verification. |
| **10** | Establish a minimal end-to-end test suite before publishing either distribution package. |

## Should refine

1. **Version the IPC protocol now.** Preserve the fixed-layout policy engine as an internal abstraction while accommodating later raw-chain verification.
2. **Prototype the hardest proofs early.** Measure one SHA-512 compression proof, one complete frame inverse proof and one multi-fd trace proof.
3. **Repair the auditor integration.** Establish exact artifact identifiers, independent theorem pinning, explicit audit policy and reproducible builds.
4. **Replace the TCB language matrix with a trusted-decision matrix.**
5. **Publish a precise machine compatibility statement** that acknowledges assumptions the verifier cannot observe.
6. **Defer SLH-DSA, WASM, broad SDK coverage and the playground** until the authorization boundary is operational.
7. **Treat upstream contributions as independent deliverables** with pinned downstream dependencies and explicit requalification gates.
8. **Benchmark adversarial workloads and failure paths**, including cold starts, long chains and durable state updates.

## Strongest parts of the design

1. **The standalone Rattle executable boundary.** Avoiding foreign-code entry preserves a materially stronger executable assurance path.
2. **Closed, key-bound suite selection.** This is a sound foundation when extended with authenticated delegation transitions and precise key separation.
3. **Bounded policy evaluation.** Eight-hop attenuation is a credible target for useful machine-checked properties.
4. **A maintained Rust reference implementation.** This can support portable distribution, independent replay and meaningful differential testing.
5. **Independent receipt verification.** This has the strongest potential to differentiate Capgate commercially.
6. **The upstream Rattle feedback loop.** Existing `rattle-kit` work demonstrates that this can produce genuine engineering value.

**My strongest recommendation is to make the connection between delegated authority, the exact authorized resource, the actual execution and independently verifiable evidence the primary design objective.** Everything else, including the Rattle migration and PQC roadmap, should strengthen that connection.

No repository files were modified during this review.