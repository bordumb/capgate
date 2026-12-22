# Spec 0024 — Thirty-second local developer quickstart and README front door

**Status** Complete.

**Evidence** Self-contained `capgate demo [--keep <DIR>] [--json]` executing five live post-quantum (`SuiteId::HybridEd25519MlDsa65` and `2-of-2` `SuiteId::ThresholdV1`) capability beats across `namespace_id` `1` (`FsPath` secret carve-out), `2` (`ResourcePath` subagent budget-amplification defense via `DemoRefundBrokerAdapter`) and `4` (`LocalWorkspaceRevisionAdapter` staged CoW CAS + `PreconditionFailed` clobber defense), `Hop.version = 3` cross-branch revocation cascade, gateway teardown (`state/` deletion) and database-free offline `verify_log_from_genesis` replay (`--require-final-anchor`, `UnitCatalog`, cost callbacks and `rev2.snapshot` `effect_digest` verification) is implemented in [demo.rs](../../crates/capgate-cli/src/demo.rs), [beats.rs](../../crates/capgate-cli/src/demo/beats.rs) and [output.rs](../../crates/capgate-cli/src/demo/output.rs), documented in [README.md](../../README.md), and verified with `< 5s` timing, secret non-disclosure, non-empty `--keep` safety and live tamper/explain/run follow-up checks in [integration/quickstart.rs](../../crates/capgate-cli/tests/integration/quickstart.rs).

This specification defines a self-contained, zero-prerequisite `capgate demo`
command and the `## Try it in 30 seconds` front-door walkthrough in
[README.md](../../README.md), composing
[Spec 0000](0000_design_philosophy.md),
[v1 protocol and post-quantum hybrid signatures](0001_initial_spec.md),
[stateless threshold quorum keys](0018_threshold_quorum_keys.md),
[schema v2 carve-outs, subtree quotas, CAS and effect commitments](0019_schema_v2_composable_protocol.md),
[cross-branch revocation dependencies](0021_cross_branch_revocation_dependencies_and_elevation.md),
[unsigned unit catalogs](0022_schema_v2_policy_simulation_and_slh_dsa_profile.md)
and [single-host staged workspace review](0023_unified_session_cli_cow_workspaces_and_edge_merge.md).

## 1. Make a skeptical developer feel the guarantee in 30 seconds

> A developer evaluating `capgate` clones the repository on macOS or Linux with
> no cloud accounts, no external database, no Node setup required for the first
> command and no model API key. They copy one command from the top of
> [README.md](../../README.md), watch five real attacks and capability workflows
> execute against real post-quantum signed grants in under five seconds, and
> spend the next twenty seconds trying to tamper with the exported log on disk
> and watching offline verification catch the exact corrupted record.

An introductory demo that only prints `ALLOW src/auth/login.rs` and
`DENY src/private.rs` looks indistinguishable from `chmod` or a regex filter.
Conversely, a demo that prints dramatic output without executing real signed
protocol transactions violates
[Spec 0000 §§3–4](0000_design_philosophy.md#3-make-the-smallest-honest-promise).
The quickstart must execute **real** multi-hop `SuiteId::HybridEd25519MlDsa65`
and `SuiteId::ThresholdV1` delegations, **real** `Gateway<StateStore>` SQLite
`WAL` transactions across three distinct `ResourceAdapter` namespaces, and
**real** offline `verify_log_from_genesis` replay after the gateway stops.

## 2. Work backwards from how developer quickstarts fail

| Failure mode | Required behavior |
|---|---|
| A demo prints canned strings or bypasses signature/evaluator paths for speed. | Every step in `capgate demo` MUST mint real keys, verify real signed `ActionSubmission` and `RevokeSubmission` payloads through `Gateway<StateStore>`, persist real signed `Record` entries, shut down the gateway and run `ReceiptBundle::verify_with_cost_verifiers` from genesis. |
| A denied read of `.env.production` passes only because the file was never created ([Spec 0000 §4](0000_design_philosophy.md#4-make-every-check-earn-our-trust)). | Write a real synthetic `.env.production` file inside the granted directory before starting the gateway, verify its existence via the trusted host handle, assert `DENY / ResourceDenied` through the carved-out grant, and verify zero secret bytes appear in stdout, stderr or exported evidence. |
| Running the quickstart on macOS (or in-process on Linux without mounting an isolated FUSE + `seccomp_unotify` child sandbox) implies kernel-enforced syscall containment that an unmounted in-process session does not provide. | Provision the in-process quickstart epoch with `Policy.mode = Cooperative` (`LocalSessionStore::create_staged_review_session` MUST reject `Enforced` epochs fail-closed), and print an explicit one-line host containment banner (`mode=cooperative enforced_ready=<bool>`) stating clearly what is mediated in-process and how Linux `enforced` (`capgate run --mode enforced`) closes direct-filesystem bypass. |
| Challenge 1 ("tamper with the log") mutates `<DIR>/audit/records.jsonl` in place and breaks Challenge 2 (`capgate audit explain <DIR>/audit`). | Print Challenge 1 so it copies `<DIR>/audit` to `<DIR>/audit-tampered` before mutating one byte, keeping `<DIR>/audit` intact for immediate `audit explain` inspection. |
| [README.md](../../README.md) instructions drift from actual CLI flags, or break the existing split-process Node MCP check ([demo.py](../../scripts/cli/demo.py)). | Place `## Try it in 30 seconds` at the top of [README.md](../../README.md), retain [demo.py](../../scripts/cli/demo.py) for split Unix-socket + Node `mcp-proxy` verification, and run an automated integration test executing the exact `capgate demo --keep` and tamper-detection commands. |

## 3. Normative contracts

### 3.1 Self-contained CLI subcommand (`capgate demo`)

Add `capgate demo [--keep <DIR>] [--json]` to `capgate-cli`:

1. **Zero external service dependencies.** Uses an ephemeral directory by
   default (cleaned up automatically via `Drop` when `--keep` is omitted). When
   `--keep <DIR>` is supplied, creates `<DIR>` (`0700` on Unix) or fails closed
   if `<DIR>` already exists and is non-empty.
2. **Separated trust and evidence directories.** Writes `<DIR>/trust/`
   (`trust-epoch-1.bin`, `policy-epoch-1.bin`, `effective-intervals.txt`,
   `checkpoint.anchor`), `<DIR>/workspace/` (`payments-app/`), and `<DIR>/audit/`
   (`records.jsonl`, `sidecar.bin`, `unit-catalog.toml`, `rev2.snapshot`), closing
   and removing `<DIR>/state/` before offline verification so Step 5 proves
   complete independence from the gateway database.
3. **Performance budget.** The entire 5-beat run (key generation across
   `ProfileId::Default = 1` `HybridEd25519MlDsa65`, SQLite WAL transactions,
   adapter execution and offline replay) MUST complete in `< 5` seconds on
   standard developer hardware.

### 3.2 Five live capability beats across three resource domains

`capgate demo` executes and reports five numbered beats in deterministic order:

1. **Same-folder secret carve-out (`namespace_id = 1`, `ScopeKind::FsPath`).**
   - Workspace `payments-app/` contains `src/checkout/tax.rs` and
     `src/checkout/.env.production` (containing a synthetic marker
     `DEMO_STRIPE_SECRET=sk_demo_never_disclose_9f8a7b`).
   - Worker holds a `Hop.version = 2` grant over `src/checkout` excluding
     `src/checkout/.env.production`.
   - Signed `read_file` on `src/checkout/tax.rs` → `ALLOW` (`Succeeded`); signed
     `read_file` on `src/checkout/.env.production` → `DENY` (`ResourceDenied`).
2. **Subagent swarm budget-amplification defense (`namespace_id = 2`, `ScopeKind::ResourcePath`).**
   - Team intermediate grant over `payments/refunds/orders` carries a 2-slot
     quota (`slot 0`: `max_per_call = 1, max_total = 10` operations; `slot 1`:
     `max_per_call = 2,500, max_total = 5,000` `usd_cent`, i.e. `\$25.00` per
     call / `\$50.00` total) backed by an in-process secretless demo adapter
     (`DemoRefundBrokerAdapter`, `namespace_id = 2`) whose vaulted token never
     enters caller structures.
   - The team grant delegates three distinct child leaf grants (`subagent-1`,
     `subagent-2`, `subagent-3`), each attempting to spend `2,500`, `2,500` and
     `1,000` `usd_cent`.
   - `subagent-1` (`\$25.00`) → `ALLOW` (`2,500` remaining); `subagent-2`
     (`\$25.00`) → `ALLOW` (`0` remaining); `subagent-3` (`\$10.00`) → `DENY`
     (`QuotaExceeded`, proving child delegation cannot multiply an ancestor pool).
3. **Private staged edit and concurrent clobber CAS (`namespace_id = 4`, `LocalWorkspaceRevisionAdapter`).**
   - `agent-a` stages a bugfix to `src/checkout/tax.rs` in a private candidate
     overlay (confirming the base checkout file on disk remains unmodified
     before `apply`), freezes the candidate with verified diff completeness, and
     a disjoint `reviewer` grant applies `rev 1 -> rev 2` with
     `expected_pre_state = Some(rev1_effect_digest)` → `ALLOW` (`Succeeded`,
     committing `rev2_effect_digest` and exporting `audit/rev2.snapshot`).
   - Racing `agent-b` submits a stale publication pinned to `rev1_effect_digest`
     → `ExecOutcome::PreconditionFailed` (`observed_effect_digest =
     Some(rev2_effect_digest)`), performing zero mutation.
4. **Cross-branch `2-of-2` `ThresholdV1` break-glass and symmetric revocation cascade (`Hop.version = 3`).**
   - Two distinct lead keys co-sign a `2-of-2` `SuiteId::ThresholdV1` parent
     delegation issuing a 5-minute `Hop.version = 3` supplemental read grant for
     `src/treasury/wire.rs` tethered via `TombstoneDependency`
     ([Spec 0021](0021_cross_branch_revocation_dependencies_and_elevation.md)) to
     the primary `src/checkout` session grant.
   - Signed `read_file` on `src/treasury/wire.rs` under the supplemental grant →
     `ALLOW` (`Succeeded`).
   - Operator submits **one** signed `RevokeSubmission` revoking the primary
     `src/checkout` grant (`REVOKED_ACK`).
   - Subsequent signed reads on `src/checkout/tax.rs` (primary chain) AND
     `src/treasury/wire.rs` (cross-branch supplemental chain) both return `DENY`
     (`Revoked`).
5. **Serverless post-quantum offline replay (`verify-receipt` + `effect_digest`).**
   - Gateway closes and drops its state handle.
   - Offline verifier replays `<DIR>/audit` against `<DIR>/trust` with
     `--require-final-anchor`, `--unit-catalog <DIR>/audit/unit-catalog.toml`,
     deterministic `namespace_id = 2` cost callback and `--effect-for` against
     `<DIR>/audit/rev2.snapshot`, printing `VERIFIED` with exact record count,
     `anchored=true`, `unanchored_suffix=0`, `5000/5000 usd_cent` settled and
     matched `rev2` `effect_digest`.
   - When `--keep <DIR>` is set, prints three idempotent, POSIX-quoted copy-paste
     follow-up commands bound to the invoking `capgate` executable path:
     (1) copy `<DIR>/audit` to `<DIR>/audit-tampered`, corrupt one byte in
     `records.jsonl` and watch `verify-receipt --require-final-anchor` (and
     `audit explain`) reject it; (2) run `audit explain` with `--unit-catalog`,
     `--effect-for <APPLY_RECEIPT>` and `--effect <DIR>/audit/rev2.snapshot` on
     `<DIR>/audit`; and (3) run `session init-workspace` + `run` on the local
     carved-out directory using `<DIR>/trust/policy-epoch-1.bin` and
     `<DIR>/trust/trust-epoch-1.bin`.

### 3.3 [README.md](../../README.md) front-door contract

Update [README.md](../../README.md) in the same change that implements
`capgate demo`:

1. Lead immediately below the intro summary with `## Try it in 30 seconds`,
   showing the two-line build + `capgate demo --keep /tmp/capgate-try` command,
   the concise 5-beat transcript, and the three copy-paste follow-up challenges
   (tamper test on `/tmp/capgate-try/audit-tampered`, `capgate audit explain`,
   and `capgate run`).
2. Keep a concise subsection documenting `python3 scripts/cli/demo.py` for
   split-daemon Unix-socket + Node `mcp-proxy` verification and
   `python3 scripts/cli/offline_demo.py` for offline policy simulation.
3. Update `## Specifications` in [README.md](../../README.md) so every numbered
   OSS specification in `docs/specs/` (`0000` through `0024`) is listed and
   passes `python3 scripts/verification/check_spec_status.py`.

## 4. Acceptance and negative-control gates

- [x] **Five-beat live cryptographic execution & `< 5s` runtime.** Run `capgate demo --keep <TMP> --json` in an integration test: assert wall time `< 5s`, assert `src/checkout/.env.production` exists on disk with its synthetic secret while zero secret bytes appear in output or `<TMP>/audit/**`, assert exact decisions across all five beats (`Allow`, `ResourceDenied`, `Allow`, `Allow`, `QuotaExceeded`, `Allow`/`Succeeded` rev 2, `PreconditionFailed`, `Allow` cross-branch, `RevokedAck`, `Revoked` primary, `Revoked` cross-branch), and assert offline `VERIFIED`.
- [x] **README follow-up command & tamper negative control.** Execute the exact `capgate audit explain` command and the `audit-tampered` 1-byte corruption + `capgate verify-receipt --require-final-anchor` command printed by `capgate demo --keep <TMP>`, asserting `audit explain` exits `0` on `<TMP>/audit` and `verify-receipt` exits non-zero on `<TMP>/audit-tampered`.
- [x] **Non-empty `--keep` safety & split-proxy preservation.** Assert `capgate demo --keep <NON_EMPTY_DIR>` fails closed without overwriting existing files, and confirm `python3 scripts/cli/demo.py` and `python3 scripts/verification/check_spec_status.py` pass alongside the updated [README.md](../../README.md).
