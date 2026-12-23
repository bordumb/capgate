# Working in `capgate`

Read [0000](docs/specs/0000_design_philosophy.md) **before and after** writing or revising specs and answering design questions: start from a concrete user scene and the smallest honest promise, then verify afterward that the opening example's provider or tool vocabulary did not leak into core authority, state or evidence contracts, that mechanisms changing for different reasons stay separate, and that a second unrelated resource adapter can compose the design unchanged.

Read [0001](docs/specs/0001_initial_spec.md), [0002](docs/specs/0002_rattle_migration.md) and [the fixtures](docs/vectors/README.md) before changing a contract. Keep wire sizes, domain numbers, reason precedence, fixture bytes and tests in sync. Keep unsupported CLI operations fail-closed. Run the split gateway demo after changing IPC or the MCP adapter.

## Pull request descriptions

- Keep branch names, pull requests, commit messages and notes focused on the project. Omit model names and assistant attribution.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for the title and follow the [PR template](.github/pull_request_template.md). Aim for fewer than 150 words.
- Write for a technically competent reader who lacks the project context. Use plain language and skip filler and promotional claims.
- **What** should describe the observable change for users or maintainers in 1–3 sentences.
- **Why** should explain the problem and the cost of leaving it unresolved. Link relevant issues, specs or design decisions.
- **Considerations** is optional. Mention non-obvious tradeoffs, architectural consequences, security or compatibility implications, unusual tests, verification gaps and known limitations when relevant. Omit empty sections.
- Include implementation details only when they explain a decision the diff cannot convey. Avoid inventories of files, functions or modules, routine test commands and CI logs.
- Follow [CONTRIBUTING.md](CONTRIBUTING.md) for verification, provenance and license disclosures. Summarize test coverage and platforms briefly, and include required disclosures even if they exceed the word target.

## Spec status and evidence

- Before implementing or revising a feature, identify the affected specs in
  `docs/specs/` and read their acceptance criteria. Start a new spec with
  `**Status** Draft.` immediately below the title.
- Before every commit and PR update, compare the outcome with each affected
  spec. Update its status, applicable checklist and evidence in the same change
  whenever coverage changes. For partial work use `**Status** In progress.`
  and name the remaining gates. Reopen a claim if its evidence stops holding.
- Use `**Status** Complete.` only for the scope actually verified. Every
  non-draft status needs an `**Evidence**` paragraph linking the tests,
  acceptance report or benchmark. Scope hosted results to the tested revision.
  Keep release approval,
  publication and formal verification separate from implementation status.
- Run `python3 scripts/verification/check_spec_status.py` and inspect the linked
  results. The check verifies the headers and links. Reviewers still need to
  confirm that the evidence supports the claim.

## Maintainability

- **Single responsibility.** Keep related logic together. Before extending a function or module, separate responsibilities that change for different reasons.
- **Separation of concerns.** Give each business rule one owner. Keep adapters thin and preserve independent verification. Extract abstractions only for concrete shared behavior.
- **Domain modeling.** Use enums, newtypes and private constructors to make invalid states unrepresentable. Keep transaction boundaries and state transitions explicit.
- **Structured errors.** Preserve error variants, causes and partial outcomes across API and transport boundaries. Callers should never need to parse error messages.
- **Hot paths.** Check how work scales with input size and history. Avoid repeated scans and redundant serialization. Benchmark representative workloads before and after performance changes.
- **Test isolation.** Give each behavior an independently runnable test. Share setup through fixtures and reserve end-to-end tests for interactions across components.

## Reviewing Work

- **Baseline static diffs (`deeplint-rs`).** Capture an NDJSON baseline before editing (`deeplint-rs check <workspace> --format ndjson`) and run `deeplint-rs compare <base> <head>` before review or push (plus `deeplint-rs check` directly when workspace membership changes). Require zero errors, zero diagnostics, and zero added production `unsafe`, `allow`, panic-surface, ambient-state, public-field invariant-bypass, wildcard-reexport, long-function, or deep-nesting regressions.
- **Module cycle checks (`codegraph`).** Run `codegraph sync && codegraph cycles` after cross-file changes to confirm zero new circular module dependencies. Break potential cycles by moving shared helpers into lower-level leaf modules rather than adding back-edges.
- **Negative controls & fault injection.** Pair positive acceptance tests with negative controls that deliberately violate the guarded invariant (dropping a lock, mutating persisted state, omitting a required item, or crafting an out-of-band input) and assert fail-closed rejection at the real boundary.
- **Workspace, lockfile & clean-clone isolation.** Check every Cargo workspace independently with `--locked` (`fmt`, `clippy --all-targets -- -D warnings`, `test`), run offline license and spec-status checks, and verify optional directory boundaries in a clean temporary `git clone` with optional trees removed so hidden coupling, untracked files, or missing packaged notices fail early.
- **Committed-`HEAD` benchmarks & fixture cleanup.** Run `HEAD`-targeted regression benchmarks (`--require-bounded`) after committing so benchmark harnesses measure the exact committed tree, and ensure ephemeral test services release OS resources (locks, sockets, shared memory, temp directories) in `Drop`.
- **Actionable review findings.** Report defects with exact `file:line` and expected-versus-observed behavior, audit sibling call sites for the same class of bug before re-requesting review, and keep stacked branches DCO-signed (`git commit -s`).

## Architectural Rules

1. **Parse, don't validate (Type-Driven Development)**
   - Untrusted bytes (wire frames, delegation tokens, JSON-RPC tool calls, receipts, CLI flags) are parsed once at the boundary into validated newtypes (`CanonicalEnvelope`, `ResourceScope`, `CanonicalDigest64`, `VerifiedChain`, `TypedToolCall`, `AuthorizedInvocation`). Internal code never re-checks raw strings or untyped byte slices, and downstream tool execution always reconstructs requests from `TypedToolCall` rather than forwarding raw untrusted JSON.
2. **Deep modules over shallow wrappers**
   - Hide protocol framing, suite verification, durable replay state, and OS containment details behind small, stable interfaces. Avoid passthrough layers.
3. **Closed, key-bound crypto-agility & unambiguous transcripts**
   - Never accept an untrusted `alg` header from a token or signature envelope. Derive `SuiteId` strictly from the trusted public key (`suite_id || pubkey_bytes`), enforce role-specific `SuitePolicy` and explicit parent→child suite transitions, enforce RFC 10073 key separation (never reuse hybrid component keys in standalone suites), and frame every transcript with explicit length delimiters: `b"capgate/v1" || suite_id || domain_id || len_u32_le(context_tag) || context_tag || len_u64_le(payload) || payload`.
4. **Accurate Rattle contracts & `IsBuiltFrom` preservation**
   - `core/evaluator` is a standalone pure Rattle binary over a versioned stdin/stdout IPC envelope (`CPGE`). Never bridge it via C FFI (which requires `proved = False`).
   - Reserve `#[total]` and default-deny `Allows.antt` (`("", no_more)`) for pure modules (`wire.rt`, `resource.rt`, `policy.rt`). `main.rt` performs blocking I/O and MUST use `#[never_panics]`, `always io`, `ensures io`, and `limited_to` (`call_on` for `fd 0`/`fd 1`), pinned by an independent `Guarantee.antt` `refl` check (`total = none`).
   - Never place non-`.antt` files (including `.gitkeep`) inside `core/evaluator/proofs/` (enforced by Rattle's `rules.bzl`).
5. **Fail closed & account honestly for the TCB**
   - Every unimplemented command, malformed frame, nonzero reserved/inactive field, zero `requested_caps`, unknown tool/suite/flag, or clock rollback MUST return an explicit `DENY` / non-zero exit code.
   - Distinguish mathematically proved core properties, cryptographic assumptions, signed host assertions, and complete-mediation deployment requirements. Never conflate authorization decisions with post-execution outcomes.
6. **Structured differential parity & negative proof tests**
   - `crates/capgate-protocol` (Rust reference core) and `core/evaluator` (unoptimized + O3 `whole_program` Rattle ELF + `x86-run`) must agree byte-for-byte across structured coverage suites (all hop depths `1..=8`, single-field mutations, rejection precedence, timestamp/counter boundaries, inactive-slot corruption, short reads, and multi-request histories), plus proof-mutation negative tests.

## Engineering invariants

1. **Parse once at each trust boundary.** Convert bytes, CLI options and strict JSON into private validated types. Reject unrecognized methods, keys, suites, flags, invalid lengths, noncanonical padding and trailing data. Keep protocol, signature verification, state and execution behind small interfaces. Never forward the original JSON.
2. **Bind signatures to authority.** Derive the suite from pinned keys and authenticated parent grants. Apply role, transition, key-separation and transcript rules in 0001 §4.A. Require caller-held leaf PoP over the exact chain, deployment, policy and typed action. A gateway receipt key cannot act for a caller. No bearer fallback. *Narrow observation exception ([Spec 0038 §3.7](docs/specs/0038_fast_and_strict_read_logs.md#37-rules-this-changes)):* under `Policy.schema = 3` in fast mode inside an embedded session process that already holds both the leaf key and the gateway, leaf `ObservationPoP` batch signing may follow byte release within the stated bounds (`<= 1 s` / `<= 512` entries); strict mode, socket callers, denials, metered grants, and all non-observation actions keep prior leaf PoP unchanged.
3. **Preserve mediation.** v1 accepts only the specified filesystem methods. Map each to its exact operation and canonical workspace-relative path. Enforced mode needs isolation plus the handle-based built-in executor. Refuse unsupported confinement. Keep external forwarding cooperative. Never infer linear execution from Rust ownership alone.
4. **Separate state domains.** Use per-leaf sequence and action uniqueness, permanent per-grant revocation and independent log ordering. Check all hops including the target. Atomically commit authorization, evidence and pending dispatch. Recheck before claiming dispatch, never blindly retry an uncertain effect. Reject clock rollback, invalid replies and storage failures. *Narrow observation exception ([Spec 0038 §3.7](docs/specs/0038_fast_and_strict_read_logs.md#37-rules-this-changes)):* allowed unmetered local observations under `Policy.schema = 3` commit as a single `Observations` record (after reading and before releasing bytes in strict mode, or after OS-level pending-journal append and batched within `<= 1 s` / `<= 512` entries in fast mode, flushed before any non-observation record); everything that is not an observation keeps separate authorization, dispatch, and outcome records unchanged.
5. **Verify evidence independently.** Rebuild the request from authenticated originals and prior history under pinned policy, compare exact bytes, then replay and compare the decision. Separate signed outcomes and host assertions from reproducible facts. Report truncation coverage only through an independently trusted checkpoint.
6. **Preserve the executable theorem.** Before editing `core/evaluator/`, read `../rattle/skills/rattle/SKILL.md` and `../rattle/skills/antt/SKILL.md`. Use a standalone proved Rattle binary, zero foreign and logic axioms, no C FFI. Keep pure functions `#[total]` with default-deny `("", no_more)`. Inherit `#![never_panics]` from the crate on blocking main. Combine its I/O clauses with an explicit effect limit and no function-level panic/total mark. Pin the entire trace and exit claim by independent `refl`. Only AnTT files belong under `proofs/`.
7. **Test the boundaries.** Keep Rust, `capgate_core.unopt`, O3 `capgate_core` and x86-run in agreement on deterministic outputs. Include malformed streams, multiple faults, state histories, crash points, signature and proof mutations. Treat successful scaffold checks as distinct from release evidence. Check source pins before verified builds and requalify every change.
