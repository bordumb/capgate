# Spec 0002 — Rattle cutover and upstream feedback

**Status** In progress. The Stage 1 CPGE candidate and independent AnTT model are under test. The executable proof, native and x86-run parity, release auditor and signed provenance remain open. Stages 2–4 remain research milestones. No cutover has shipped.

**Evidence** The [Stage 1 acceptance record](../0002_acceptance.md) covers the independent [canonical codec proofs](../../core/evaluator/proofs/Codec.antt), [transition and history laws](../../core/evaluator/proofs/Laws.antt), [loop-step preservation theorems](../../core/evaluator/proofs/Loops.antt) and [exchange adapter](../../core/evaluator/specs/Adapter.antt) checked against pinned Rattle types. The [build notes](../../core/evaluator/README.md) and [Linux Stage 1 runner](../../scripts/verification/rattle/qualify_stage1_linux.sh) give the reproduction steps and pending upstream `linux::read` wrapper obligation. [0001](0001_initial_spec.md) defines the candidate v1 protocol.

## 1. Staging

v0.1 targets a Rust reference backend throughout. Stage 1 targets a separate Rattle executable on Linux x86-64 in v0.2 for `EvaluateActionV1` (`kind = 1`), `RevokeV1` (`kind = 2`), and `Policy.schema = 2` `EvaluateActionV2` (`kind = 6`, [Spec 0019](0019_schema_v2_composable_protocol.md), [Spec 0020](0020_rattle_v2_evaluator_and_stage2_obligations.md)). Live deployments default to `Backend 1` (`reference-rust`), and `--strict-verdict` requires a publisher-signed `RattleReleaseManifest` covering the recorded Rattle ELF digests and evaluated CPGE kinds ([Spec 0020 §3.3](0020_rattle_v2_evaluator_and_stage2_obligations.md#33-signed-rattle-release-manifest-and---strict-verdict-verification)). Later stages are research milestones. Keep the Rust oracle and existing v1 evidence readable. No verified deployment may silently downgrade after a timeout, unsupported host, failed check or missing artifact.

## 2. Invariants

- Keep evaluator crossings on the versioned CPGE interface. Use no foreign code or logic axioms. Calling into a Rattle library from C requires an unproved build. Calling foreign functions from Rattle requires assumptions and forfeits the full executable claim.
- Use total pure functions and default-deny module allowances. Blocking main inherits `#![never_panics]`. Apply its explicit I/O contract and effect limit as specified in 0001 §4.C.3. Do not combine a function-level panic or total mark with that limit.
- Require the same canonical bytes, rejection priority and state semantics for deterministic inputs. Test admitted messages, host preflight failures and transport failures at their respective boundaries.
- Tag every authorization with its actual backend. Use zero ELF fields only for reference Rust. Strict verification requires a trusted artifact manifest and the matching verified backend. Keep historical artifacts available.
- [toolchain.lock.json](../../toolchain.lock.json) records the reviewed Git commits, the Rattle/AnTT/x86-model subtree identities and the required Bazel version. [Build notes](../../core/evaluator/README.md) distinguish the local override from release inputs. The pinned fork and auditor require qualification.
- Changes to mutually signed bytes require a version change and legacy verification strategy. Do not silently reinterpret an old domain, scope, key, mode, policy or log. Negotiate future operations only through trusted deployment configuration.

## 3. Cutover procedure

1. Freeze the operation-specific byte contract and golden evidence. Include positive, malformed and multi-fault cases. Measure a representative proof before scheduling any research milestone.
2. State the independent mathematical relation and executable claim. Build the pure module, loop invariants and I/O wrapper. Review statement changes separately from proof changes.
3. Run the same vectors under Rust, both native Rattle binaries and x86-run. Compare complete deterministic replies, exit status and emitted traces under controlled input schedules. Separately check allowed Linux nondeterminism against trace predicates. Fail on unexpected deviations, missing test runs or runner aborts. Mutate implementations under fixed specifications and require the relevant proof to fail.
4. Qualify the actual release binary and independently check its proof evidence as described below. Do not infer equivalence from a sample count.
5. Cut over only after parity and artifact checks. Preserve the old verifier, update §5 and publish signed provenance. A reference-only deployment must be explicitly configured and labeled.
6. Isolate upstream issues separately. Keep a stage pending when a required proof or runtime prerequisite is missing.

## 4. Cutover roadmap

### Stage 1 — wire, resource and policy evaluation

Implement the following at `core/evaluator/`.

| Module | Acceptance condition |
|---|---|
| `src/wire.rt` | CPGE v1. Header 12 bytes. Exact action, revoke and decision payloads 1584, 160 and 128. Prove both canonical inverses and deterministic malformed output. Framing failure aborts the exchange. |
| `src/resource.rt` | Canonical 132-byte relative FsPath scopes, Exact and PrefixSubtree, including separator boundaries. Unsupported kinds fail closed. |
| `src/policy.rt` | Exact ordered action and revoke relations, valid ALLOW witness, every adjacent narrowing law, exclusive expiry, checked per-leaf successor and independent per-target latch. Prove state preservation only for canonical denials. |
| `src/main.rt` | Crate root with `#![targets("x86_64-linux")]` and `#![never_panics]`. Prove request/response correspondence for one request, partial reads and writes, pending calls, clean EOF, extra bytes and failed transport. Supervise externally. |
| `specs/Lib.antt` and `specs/Allows.antt` | Register `pub mod Allows` with `("", no_more)` for eligible helpers. Review all exemptions and callbacks. |
| `proofs/Lib.antt` and `proofs/Guarantee.antt` | Import the independent claim, check equality to `Rattle.capgate_core.contracts.main-guarantee` by `refl`. Include the exact allowed application effects, fd predicates, status and partial trace, `total = none` and `may_panic = false`. |

**First proof experiment.** Build a minimal one-shot I/O program with the intended contracts on the locked revision. Verify the inherited panic mark and limit together. Test the actual wrapper effects. `library/std/src/os/linux.rt:120–129` offers a read-name limit. `library/std/src/io.rt:84–114` gives the high-level read trace and a descriptor limit on write. Do not assume `call_on "read" 0` can be discharged using either existing read signature. Prove descriptor 0 in the trace and retain an explicit application effect limit. A weaker prototype cannot qualify the production target. See `rattle/compiler/proving/statements/README.md:64–76,106` and `rattle/tests/programs/allowing/marked`.

**Build gate.** Run the pinned procedure in the build notes for `//core/evaluator:capgate_core` and `//core/evaluator:capgate_core.unopt`. Use whole-program O3 with fallback disabled for release and baseline generation for comparison. Both share the crate name before the dot (`rattle/docs/REFERENCE.md:32`). The generated `.dev` target is only an incremental checker. Each proved build must exit 0 and have fresh evidence. The `.verdict` is executable content, not a separate transferable proof certificate. Compare and retain the exact bytes and emitted axiom information.

**Audit gate.** The locked rattle-kit revision is insufficient for release. Upgrade and repin it before qualification. Require SHA-256 and SHA-512 of the executable, explicit `require_guarantee_pin = true`, ZERO_AXIOMS, FULL_EXECUTABLE_IS_BUILT_FROM, ANTT_CORE_BOTH and clean cache evidence from the actual generated Rattle proof steps. Require the auditor to ingest those steps, including their dependency closure. Rattle crates do not use a standalone `antt-project.json`. A placeholder project, regex scan, or a second unrelated AnTT check cannot establish the release claim. Reject incomplete, stale, prechecked or unrelated evidence.

Bind the exact source and toolchain revisions, compiler and auditor hashes, bootstrap status, build flags, platform, accepted claim and specification digests, axiom evidence, dual-kernel logs, report digest and both ELF digests in an independently signed release manifest. The verifier must have an external publisher trust anchor. Match the reviewed theorem and check every referenced artifact before accepting strict mode. Report build evidence separately from the gateway's assertion that the binary ran.

**Test gate.** Include all hop counts, every invalid tag and inactive slot, padding, malformed combinations, path boundaries, simultaneous faults, exact expiry, overflow, repeated and stale revocations, interrupted and fragmented streams, unexpected EOF, trailing bytes and a separate fresh process per step of a history. Test host eligibility, signer substitution, database crashes, receipt reconstruction and unauthorized MCP methods outside the pure harness. Mutate the decoder, containment comparison, replay, latch, response and trace independently. Require meaningful verification failure, not syntax errors.

### Stage 2 — raw chains and SHA-512/384

Reserve CPGE kinds 4 and 5. They are illegal for Stage 1. Enable both only as a new paired backend contract. Preserve the v1 receipts by retaining the inner canonical action and decision messages. Revocation remains on the Stage 1 path until separately migrated.

```text
EvaluateRawChainV2 (kind 4)
    version:u16=2 | nonce:b32 | policy:blob(Policy) | anchor:Key
    | now:u64 | leaf_seq:u64 | revoked:bool
    | req_cost:[u64; 2] | hop_quota_used:[[u64; 2]; 8]
    | submission:blob(Submission)
ObligationsV2 (kind 5)
    version:u16=2 | nonce:b32 | request:blob(Message kind 1 or kind 6)
    | decision:blob(Message kind 3) | count:u8(2..=9) | obligation[count]
obligation
    index:u8 | domain:u8 | suite:u8 | signer_kid:b32
    | body_offset:u32 | body_length:u32 | signature_offset:u32 | digest:b64
```

Use 0001 §4.A and [Spec 0020 §3.2](0020_rattle_v2_evaluator_and_stage2_obligations.md#32-stage-2-raw-chain-and-signature-obligation-frames-kinds--4-5) encoding. Policy ≤ 256 bytes, base-suite tagged anchor ≤ 2593 (or ≤ 10375 when the root anchor uses `ThresholdV1` `k`-of-`n <= 4` per [Spec 0018](0018_threshold_quorum_keys.md)), chain ≤ 131072, Call ≤ 65536, Action overhead ≤ 512, leaf signature ≤ 4627 (leaf `ActionPoP` forbids `ThresholdV1`). Submission ≤ 201755 bytes (two blob lengths included). Request payload ≤ 204807 bytes for base-suite anchors (≤ 212589 bytes with a 4-member `ThresholdV1` root anchor), including outer blob lengths, state, `req_cost` and `hop_quota_used`. The response payload carries `Message kind 1` (`1,596` B) under `Policy.schema = 1` or `Message kind 6` (`6,236` B) under `Policy.schema = 2`, plus `Message kind 3` (`140` B) and 2–9 obligations of 111 bytes each (fitting ≤ 7,418 bytes). Add the 12-byte CPGE header to each for transport. Both fit the 262144-byte payload limit. For `ThresholdV1` hops, Stage 2 parsers derive exact signature span from the self-delimiting bitmap + member base-suite header rather than a fixed table lookup. These are safe upper bounds. Require exact computed lengths and no trailing bytes. Rebudget before enabling larger suites.

Generate a fresh outstanding nonce per invocation and retain the immutable submission. Parse signed objects once in Rattle. Derive the normalized frame and provisional decision plus ordered obligations (`count = hop_count + 1` in `2..=9`) for hop indices `0` through `hop_count − 1` (`count − 2`) then `ActionPoP` at index `255`. Offsets are relative to Submission byte zero (`obligation[0].body_offset == 11`) and select the body excluding its length and the immediately following signature with zero gap and zero overlap. Length follows from suite for base-suite signatures and from the canonical self-delimiting `ThresholdV1` header for quorum hops. Include the exact domain and digest D(s,d,body). Invalid inputs abort with no usable authorization. Prove boundaries, parent-key selection, complete field participation, each span and the normalized frame against the independent grammar. Compare nonce and exact request association, check every obligation against the authenticated issuer chain starting at the configured anchor, and pass T over each selected body into the specified signature API. A precomputed commitment must never replace T for a pure or composite operation. Discard all provisional output if any check fails. Record the normalized Stage 1 evidence (`Message kind 1` or `Message kind 6`) only after all succeed.

Rust retains signature decisions, trust lookup, host state selection and enforcement. Any duplicate Rust parsing used to locate state or recover signer keys remains in the TCB until proven consistent with the verified parse. Prototype a full SHA-512 compression block first. Measure time, memory and AnTT steps. Require independent specifications of padding, 128-bit bit length, distinct IVs, compression and SHA-384 truncation, plus CAVP and cross-implementation vectors. Fixed stack buffers still require measured executable resource tests.

### Stage 3 — classical verification and audit stream

Prototype modular arithmetic before scheduling Ed25519. Require functional equivalence to the selected verification relations, including canonical points, scalar ranges, challenge, subgroup handling and cofactor equation for both the compatibility and composite variants. Verify the composite message construction too. ML-DSA and receipt signing remain trusted. SLH-DSA-SHAKE-256f would require an independent Keccak/SHAKE256 specification and a new profile.

For an optional fd 3, version the launch and trace contract. Require distinct controlled descriptors, no aliases or unexpected inheritance, allowed syscalls, short-transfer and error handling and a bounded, decision-consistent prefix of unsigned events. Include requests that have taken effect without a reply. Do not infer file contents, durability, signatures, completed dispatch or audit delivery from the trace (`THREAT_MODEL_DETAILS.md:262`). A failed required audit channel prevents dispatch.

### Stage 4 — research only

The locked revision has Landlock, prctl and socket wrappers in `rattle/library/std/src/os/linux.rt` and waitid, Landlock and seccomp model rows in `x86-model/x86-user/lean/X86User/Linux/External/Rows.lean`. Model rows alone do not provide verified end-to-end process control. Gate migration on measured FIPS 204 verification prototypes, general child launch and descriptor inheritance support and actual proofs of the chosen containment policy. Track resource budgets empirically. There is no demonstrated universal function-count threshold.

## 5. Trusted-decision matrix (tracking actual trust reduction)

Entries describe the target after the associated gates pass. Every proved cell remains subject to its statement, build and machine assumptions.

| Decision | v0.1 | Stage 1 | Stage 2 | Stage 3 | Stage 4 target |
|---|---|---|---|---|---|
| Frame, scope and single policy transition | Rust | Rattle | Rattle | Rattle | Rattle |
| Action chain parse and transcript | Rust | Rust | Rattle + host state lookup | Same | Rattle |
| Classical signature checks | Rust | Rust | Rust | Rattle | Rattle |
| ML-DSA checks | Rust | Rust | Rust | Rust | Rattle |
| Issuer trust and authority to revoke | Rust | Rust | Rust | Rust | Rust until separately proved |
| MCP classification and resource identity | Rust + host | Same | Same | Same | Host + proven mappings if available |
| Clock, ancestry lookup, replay ledger, dispatch claim | Host + SQLite | Same | Same | Same | Same |
| Actual resource access and outcomes | Host + executor | Same | Same | Same | Proven setup + OS + executor |
| Receipt signing and log retention | Gateway + witness | Same | Same | Same plus proved event prefix | Gateway/HSM + witness |

## 6. Upstream feedback

Use the [source lock](../../toolchain.lock.json) for qualification. Test upstream main separately without blocking releases that continue to meet their existing contract. Isolate failures in the smallest practical reproducer, check library contracts first, and attach exact versions, commands, diagnostics and costs. For x86-run differences distinguish allowed nondeterminism from defects using `x86-model/x86-user/docs/CLAIM.md` and confirm on native Linux. Retest after a proposed fix. Requalify all affected proofs and binaries before changing pins or removing local workarounds.

## 7. Residual risks

Rattle checks MIR and its refinement under assumptions. Audit the compiler frontend, linkage to accepted statements, AnTT and bootstrap, build tools, cache integrity, stack and table limits and actual launch environment. The machine claim is conditional and one-sided. Checking a kernel string and x86-64-v3 features cannot establish hypervisor behavior, kernel configuration, freedom from tracing, signal behavior or fairness. The supervisor must decline unsupported environments and report residual assumptions. See `rattle/docs/THREAT_MODEL_DETAILS.md:204–262` and `x86-model/x86-user/docs/CLAIM.md:3–27,237–331`.

Split measured bottlenecks into small libraries where useful. Slicing applies to reachable library items and requires sliced dependencies. It does not remove AnTT limits. Keep a qualifying Stage 1 backend available when external cryptographic validation is required. A handwritten proof supplies no FIPS module validation.
