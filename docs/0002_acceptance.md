# Stage 1 evaluator acceptance record

A reviewer can check the decision for the supplied grant, repeat a sequence
number, revoke the grant and check the next decision. The development
checks below cover the candidate relation and implementation separately.
The deployed backend remains Rust. No executable theorem or release
approval follows from this record.

## Reproduced checks

The [instructions](../core/evaluator/README.md) use the [source lock](../toolchain.lock.json)
and [v1 corpus](vectors/v1.json). These are local results for the sources
in this change. Repeat the checks after edits.

| Artifact | Result | Boundary |
|---|---|---|
| [Candidate implementation](../core/evaluator/src/main.rt) | Pinned [reference grammar](../scripts/verification/rattle/check_grammar.py) accepted 4 files and 17 bodies. Both malformed controls failed in each run. | No Rattle type checking, proof generation or code generation. |
| [Rust projection and protocol oracle](../scripts/verification/rattle/differential.py) | macOS arm64, 3,365 independent exchanges, a 7-step history and 8 scripted traces passed. | Rust compiler and test I/O, no Linux ELF. |
| [Ordered policy](../core/evaluator/specs/Model.antt), [transfer monitor](../core/evaluator/specs/Trace.antt) and [laws](../core/evaluator/proofs/Laws.antt) | AnTT accepted 183 declarations with zero holes. All 21 fixed request/reply pairs checked by `refl`. | Standalone mathematical definitions and consequences. Native natural-number extension enabled. |
| [Six mutation controls](../scripts/verification/rattle/check_logic.py) | Changing decoder tag, separator, successor, latch, digest source or output descriptor produced the expected type mismatch in a previously accepted assertion. | Mutations of the relation under fixed assertions. Generated implementation-proof mutations remain open. |

The [corpus generator](../scripts/verification/rattle/cases.py) exercises
every depth, inactive slots, every byte of both example messages, unknown
tags, SHA-384 padding, path grammar, exact expiry, exhausted sequences,
overlapping faults, truncated and trailing input. The history passes state
forward across fresh processes. Scripted I/O injects interrupted calls,
single-byte transfers, zero progress and terminal errors. The test compares
operation, fd, requested count and result for each scripted transfer.

An isolated, offline Alpine arm64 VM running Linux 6.18.60 accepted the same
standalone logic under both kernels. The VM used static musl binaries built
from the locked AnTT archive using its pinned Rust nightly. The linker
adapter passed the build-id option directly to rust-lld. The checker ran
with an empty cache and no axiom override. The monitor includes pending
requests, an exact EOF check before writing and exact remaining output
after partial writes. The Linux result for the independent model was

```text
kernel: new
kernel: proved
checked: 5677 items
-- content hash of the statement of "CpgeChecks.Laws.allow_edge": 224150372d615ed48ab9641b153c46ea00e00d245329646c458429a491bb8b7f; 0 level parameters
-- it rests on 209 other items; items that took an answer from native code: 32; axioms: none
passed
```

The laws include both little-endian integer inverses, narrowing at every
active edge on an admitted action, exclusive expiry, nonzero requested
authority, non-wrapping successor, denial state preservation, bound digests,
the saturated target latch and rejection of subsequent actions assuming
the host supplies that latch. The checker does not establish the accuracy
of a host's clock, state, trusted key selection or execution.

## Open gates

- Prove full canonical frame inverses and implementation refinement under
  the compiler-generated obligations. Check all loop measures and discharge
  the [pending descriptor proof](../core/evaluator/README.md#pending-descriptor-proof).
- Bootstrap Linux x86-64 AVX2 Rattle. Check the independent guarantee by
  definitional equality, the baseline and whole-program O3 builds, negative
  implementation proofs, actual x86-run and native traces, and deadlines.
- Qualify the auditor against the generated proof dependency closure under
  both kernels, hash both artifacts and authenticate the release manifest.
  Keep strict verification unavailable until these gates pass.
- Stage 2 raw chains, Stage 3 classical verification and Stage 4 research
  each retain the [separate gates](specs/0002_rattle_migration.md#4-cutover-roadmap).
  CPGE kinds 4 and 5 remain rejected.
