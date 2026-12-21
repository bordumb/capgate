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
| [Rust projection and protocol oracle](../scripts/verification/rattle/differential.py) | macOS arm64, 3,739 independent exchanges, a 7-step history and 8 scripted traces passed. Six separately compiled mutations differed at the expected reply field or interruption. | Rust compiler and test I/O, no Linux ELF. |
| [Ordered policy](../core/evaluator/specs/Model.antt), [transfer monitor](../core/evaluator/specs/Trace.antt), [typed codec](../core/evaluator/proofs/Codec.antt), [laws](../core/evaluator/proofs/Laws.antt) and [loop-step laws](../core/evaluator/proofs/Loops.antt) | AnTT accepted 285 declarations with zero holes. Each of the 21 fixed replies checked by `refl` both for the payload and against its complete originating request, and all pure and I/O loop-step preservation theorems checked with zero assumptions. | Standalone mathematical definitions and consequences. Native natural-number extension enabled. |
| [Exchange adapter](../core/evaluator/specs/Adapter.antt) and [assertions](../scripts/verification/rattle/AdapterCases.antt) | The separate macOS project admitted 68 declarations including the model and trace. It checks short reads, partial and complete writes with nonempty received buffers, and malformed shapes against the pinned Rattle exchange type. | Native naturals, characters and strings enabled. The proof connecting these calls to generated contracts remains open. |
| [Eleven mutation controls](../scripts/verification/rattle/check_logic.py) | Changing the decoder tag, separator, successor, latch, digest source, output descriptor, response binding, originating frame check, revocation flag offset, dot-run state collapse or copy destination index produced the expected type mismatch at the named assertion. | Eight altered relation terms and three altered quantified laws. Generated implementation-proof mutations remain open. |

The [corpus generator](../scripts/verification/rattle/cases.py) exercises
every depth, inactive slots, every byte of both example messages, unknown
tags, SHA-384 padding, path grammar, exact expiry, exhausted sequences,
overlapping faults, truncated and trailing input. The history passes state
forward across fresh processes. Scripted I/O injects interrupted calls,
single-byte transfers, zero progress and terminal errors. The test compares
operation, fd, requested count and result for each scripted transfer.

On macOS the uncached standalone report used the default limit of
50,000,000 steps per task. Its largest elaboration task was 2,209,363
steps in `Laws` (2,118,372 in `Loops`), and its largest kernel task was
601,315 in the generated fixture module (989 in `Loops`). These measurements
exclude Rattle code generation.

An isolated, offline Alpine arm64 VM running Linux 6.18.60 accepted the model
and exchange adapter from `a8201ee` under both kernels. The VM used static
musl binaries built from the locked AnTT archive using its pinned Rust
nightly. The linker adapter passed the build-id option directly to rust-lld.
The guest ran the checker commands from `check_logic.py --both` directly
on both staged projects. Each started with an empty cache and no axiom
override. The monitor checks pending requests, exact EOF before writing
and the remaining output after partial writes. The Linux result for the
independent model was

```text
kernel: new
kernel: proved
checked: 5882 items
-- content hash of the statement of "CpgeChecks.Laws.allow_edge": 224150372d615ed48ab9641b153c46ea00e00d245329646c458429a491bb8b7f; 0 level parameters
-- it rests on 209 other items; items that took an answer from native code: 32; axioms: none
-- content hash of the statement of "CpgeChecks.Codec.frame_round_trip": 323f794b2d8fd9c7a43f7121fae4e2a66864b87db6d74dbaa5eab4acabed3f47; 0 level parameters
-- it rests on 1413 other items; items that took an answer from native code: 178; axioms: none
-- content hash of the statement of "CpgeChecks.Codec.fields_round_trip": f3a3479f3beaa531b1ebca2406cecefd58bc4d24bf5d9abec52c728e224ca57d; 0 level parameters
-- it rests on 1380 other items; items that took an answer from native code: 162; axioms: none
-- content hash of the statement of "CpgeChecks.Laws.sequence_history": cb730be110dfd77ca4a30495903e50308a546b5b6c8224c9414574f30f88ea84; 0 level parameters
-- it rests on 1409 other items; items that took an answer from native code: 177; axioms: none
passed
```

The exchange adapter ran separately with its additional native character
and string extensions. Two assertions exercise a partial write and rejection
of a second outbound buffer.

```text
kernel: new
kernel: proved
checked: 6345 items
-- content hash of the statement of "CpgeChecks.AdapterCases.short_write": 85b8d058c1ab5641ef5284d1b6552e4a5bc9b20b5c0ae603b26e7f0a249d652b; 0 level parameters
-- it rests on 123 other items; items that took an answer from native code: 71; axioms: none
-- content hash of the statement of "CpgeChecks.AdapterCases.extra_buffer": 5e67be1ab69121d90c3f66a5b1f9d94e575944958884c66b00fcb4e95dbbb495; 0 level parameters
-- it rests on 34 other items; items that took an answer from native code: 16; axioms: none
passed
```

The [typed layout proofs](../core/evaluator/proofs/Codec.antt) cover all
three complete envelopes. Each integer column has a declared width. Each
opaque byte column includes its exact padding. Canonical acceptance alone
establishes that each natural is an octet and that decoding and repacking
returns the same bytes. A fixture replaces one element of the second digest
with 256 and checks rejection as both a revoke frame and the purported
origin of an otherwise matching decision. Packing and decoding
fields with valid widths and contents returns those fields. Outside the
canonical predicate the decoder returns no value. A decision is valid only
for its supplied framed request, including the specified denial for a
malformed payload.

The [policy laws](../core/evaluator/proofs/Laws.antt) cover narrowing at every
active edge on an admitted action, exclusive expiry, nonzero requested
authority, non-wrapping successor, denial state preservation, bound digests,
the saturated target latch and rejection of subsequent actions assuming
the host supplies that latch. For one leaf stream, induction on a history
of canonical actions proves that the final sequence equals the starting
sequence plus the number of admissions. Each step must use the sequence
read from the previous reply. The checker does not establish the accuracy
of a host's clock, state, trusted key selection or execution.

## Open gates

- Connect the typed codec, decision laws and [loop-step laws](../core/evaluator/proofs/Loops.antt)
  to the implementation under the compiler-generated obligations via
  [qualify_stage1_linux.sh](../scripts/verification/rattle/qualify_stage1_linux.sh).
  Check all loop measures and discharge the
  [pending descriptor proof](../core/evaluator/README.md#pending-descriptor-proof)
  after landing `call_on "read" number_1` in upstream `rattle/library/std/generate-linux.sh`.
- Bootstrap Linux x86-64 AVX2 Rattle. Check the independent guarantee by
  definitional equality, the baseline and whole-program O3 builds, negative
  implementation proofs, actual x86-run and native traces, and deadlines.
- Qualify the auditor against the generated proof dependency closure under
  both kernels, hash both artifacts and authenticate the release manifest.
  Keep strict verification unavailable until these gates pass.
- Stage 2 raw chains, Stage 3 classical verification and Stage 4 research
  each retain the [separate gates](specs/0002_rattle_migration.md#4-cutover-roadmap).
  CPGE kinds 4 and 5 remain rejected.
