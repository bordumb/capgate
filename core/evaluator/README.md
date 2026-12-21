# Evaluator build boundary

An investigator should be able to ask whether the same authenticated inputs
and committed state produce the same decision. The [candidate](src/main.rt)
reads one CPGE request, waits for EOF and emits exactly one response. A
framing failure ends the exchange. A malformed payload in a valid frame gets
the deterministic denial. This is a development target. Production continues
to use the Rust reference. See the [measured results](../../docs/0002_acceptance.md).

## Development checks

From the capgate root, the differential run requires only Rust and Python.
It builds a temporary Rust projection of the executable statements in the
four `.rt` files. The driver removes the contracts and substitutes scripted
I/O. Each process sees one request, including each step in a history.

```sh
python3 scripts/verification/rattle/differential.py
```

The independent logic and reference grammar checks require the pinned
`../rattle` and `../rattle-kit` siblings. Build the checker in a scratch
directory. The example isolates the Rust toolchain from the current project.

```sh
(
set -eu
python3 scripts/verification/check_toolchain.py
work=$(mktemp -d)
git -C ../rattle archive HEAD antt > "$work/source.tar"
tar -xf "$work/source.tar" -C "$work"
export RUSTUP_HOME="$work/rustup"
rustup toolchain install nightly-2026-08-15 --profile minimal --no-self-update
(cd "$work/antt" && cargo +nightly-2026-08-15 build --release --locked \
  --target-dir "$work/target" -p antt -p antt-core \
  --config profile.release.lto=false --config profile.release.codegen-units=16)
bin="$work/target/release"
python3 scripts/verification/rattle/check_grammar.py --antt "$bin/antt"
python3 scripts/verification/rattle/check_logic.py --antt "$bin/antt"
# Linux only, in a new temporary project with an empty cache
if [ "$(uname -s)" = Linux ]; then
  python3 scripts/verification/rattle/check_logic.py --antt "$bin/antt" --both "$bin/antt-core"
fi
python3 scripts/verification/check_toolchain.py
)
```

The temporary project mounts [Model](specs/Model.antt), [Trace](specs/Trace.antt),
[Codec](proofs/Codec.antt), [Laws](proofs/Laws.antt), [Loops](proofs/Loops.antt) and generated fixture checks. It excludes all
Rattle-generated declarations. The model represents bytes as lists of
natural numbers. The canonical decoder checks each element is below 256,
including opaque fields and the originating request of a decision. [Loops](proofs/Loops.antt)
proves the inductive step preservation and early-exit rejection laws for every
loop invariant in [Invariants](proofs/Invariants.antt) (`wire::zeros`, `wire::action`,
`wire::copy`, `resource::valid`'s four-state dot/component automaton,
`resource::contains`, `policy::reason`, and `main`'s blocking read/write monitor). The grammar
check uses upstream `Grammar.file` and `Grammar.body` on each original
source, with the reference bootstrap's normalization budget. It checks
syntax only. The proof checks keep the standard AnTT proof budget. The standalone report rejects assumptions, signature-only or unchecked declarations, holes, cached dependencies and unexpected native extensions. It reports maximum elaboration and kernel steps per module.

The same script separately typechecks the [exchange adapter](specs/Adapter.antt)
and [call-shape assertions](../../scripts/verification/rattle/AdapterCases.antt)
against the pinned Rattle `Exchange`, `is_named` and signed integer definitions.
That project needs native character and string operations for syscall names.
The independent codec, policy and trace project keeps just native naturals.

## Pending descriptor proof

The [entry point](src/main.rt) and independent [claim pin](proofs/Guarantee.antt)
require `call_on "read" 0 ∪ call_on "write" 1`. Compare these exact locations
at the locked Rattle commit.

* `rattle/library/std/src/os/linux.rt:120–129` permits `call_named "read"`.
  The caller needs evidence for fd 0 even when the read blocks forever.
  `rattle/library/std/src/io.rt:84–114` has no comparable limit on high-level
  read. Its write limit is descriptor-specific.
* `rattle/logic/guarantees/src/Guarantee.antt` defines `AfterEachCall` on
  `calls_of`. In `rattle/logic/guarantees/src/Calls.antt` this projection
  keeps replies and discards pending requests. The monitor can reject a
  wrong fd at request time. The generated I/O clause sees completed calls.
* `rattle/library/std/specs/System/Io.antt` leaves the read request's
  `sent` field unconstrained in `Reads`. The adapter requires an empty list
  of outbound buffers on reads. Establish that shape at the wrapper before
  claiming that the generated trace satisfies the adapter.
* `rattle/compiler/proving/statements/README.md` explains the callee
  allowance goal. User crates cannot declare `#[system_call]` directly
  (`rattle/compiler/resolve/src/headers/function.rt:583` restricts raw syscall
  headers to `--library-crates`), and [main.rt](src/main.rt) already calls
  `linux::read(0, room)` directly (whose generated `request` carries `sent = []`).
  To discharge `call_on "read" 0`, add `limit='λ _ number_1 _. call_on "read" number_1'`
  to the `read)` arm in upstream `rattle/library/std/generate-linux.sh:450`
  (matching line 451's `write)` arm), regenerate `linux.rt`, re-bootstrap the
  compiler, and repin [toolchain.lock.json](../../toolchain.lock.json). Keep
  the descriptor constraint and recheck the entire claim. The
  [loop obligations](proofs/Invariants.antt), backed by the standalone step
  theorems in [Loops](proofs/Loops.antt), and the generated I/O adapter are
  awaiting compiler checking via [qualify_stage1_linux.sh](../../scripts/verification/rattle/qualify_stage1_linux.sh).

## Verified build gate

The development override resolves the nested Bazel module at `../rattle/rattle` from the capgate repository root. [toolchain.lock.json](../../toolchain.lock.json) pins the reviewed fork and auditor. AnTT and x86-model are trees in the same Rattle commit. This baseline has **not** passed release qualification. The current auditor lacks Stage 1 evidence specified in [0002](../../docs/specs/0002_rattle_migration.md).

For a release, use fresh isolated siblings at the locked commits, no inherited build outputs or extra overrides. Bootstrap the compiler from those sources, record its hash and all tool versions, and keep the sources immutable during the run. Run from the capgate root on Linux x86-64 with AVX2 after bootstrapping the pinned compiler.

```sh
scripts/verification/rattle/qualify_stage1_linux.sh --out-dir /tmp/stage1-evidence
```

The check covers Git revisions, tracked trees, visible uncommitted changes and declared Bazel versions. It cannot authenticate ignored bootstrap binaries, Bazel configuration or caches. Require the independent proof, artifact and provenance checks in 0002 before release. A stale executable or `.verdict` after a failed build is never evidence. The comparison target selects the baseline generator. The O3 target forbids optimization fallback. Both target names share the namespace before the first dot. The generated `.dev` target only rechecks edits.

Once both builds have passed, add `--baseline PATH --o3 PATH --model-runner PATH`
to the differential command. The last path must be an executable adapter
that runs the O3 binary supplied as its first argument through x86-run, reads
a CPGE exchange on stdin, and returns the modeled program's output and exit
code. Reserve distinct error statuses above 1 for runner failures. This
mode checks deterministic output parity. It still needs independent model
trace capture and ELF qualification.
