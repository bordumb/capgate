# Investigate an operation and try a narrower grant

~~~sh
cargo build --locked -p capgate-cli
python3 scripts/cli/offline_demo.py
~~~

For a hands-on drill instead, prepare a new private directory. The setup
removes its temporary gateway, workspace and signing keys before returning.

~~~sh
export PATH="$PWD/target/debug:$PATH"
python3 scripts/cli/offline_demo.py --prepare .capgate-review
cd .capgate-review
capgate audit explain incident --trust custody --path src/auth/login.rs
capgate policy suggest --evidence incident --trust custody --subject login-reviewer \
  --inventory inventory --out proposal.toml --show-paths
capgate policy simulate --evidence incident --trust custody \
  --candidate proposal.toml --show-paths
~~~

The two training reads need different files. The smallest single v1 scope is
the prefix `src/auth`. It admits nine additional objects in the fixture
inventory and future descendants. The third review reads
`src/shared/cookies.rs` at event 9. That would now be denied. A reviewer
must decide whether to arrange separate authority for that recovery step.

## Collect before an incident

The drill runs on one host. Independently authenticate and retain the
following inputs outside gateway administration in real deployments.
Use disjoint owner-only directories. The command rejects a custody tree
nested in the incident or the reverse, including aliases after path
resolution. Keep a single independent link to the anchor. Protect backups
and terminal output.

| Location | Contents |
| --- | --- |
| `incident/audit.jsonl`, `incident/sidecar.bin` | Original ordered v1 export and its binary policy sidecar |
| `custody/deployment` | One LF-terminated line containing the audience, one space and 32 lowercase workspace ID hex digits |
| `custody/history.bin` | Ordered length-prefixed policy and trust pairs retained from provisioning and rotations, including later compromise updates |
| `custody/intervals.txt` | Independent activation schedule in the `verify-receipt` format |
| `custody/anchor` | One LF-terminated line containing the positive decimal index without leading zeros, one space and 128 lowercase hex digits of the checkpoint hash |
| `custody/tasks.txt` | Independent role and task result mapping for policy review only |

A separate filename cannot establish independence. Never bootstrap trust
from an incident export. Schedule collection on the operator's machine
with a fresh destination per run. Run the second command from a monitor
that alerts on nonzero exit. Keep older collections even when a newer
collection fails.

~~~sh
python3 scripts/cli/retain_custody.py collect --source operator-inputs \
  --evidence complete-export --out collections/run-42 \
  --label operations --period-seconds 3600 --binary target/debug/capgate
python3 scripts/cli/retain_custody.py check collections/run-42
~~~

Collection requires a trusted final checkpoint and records source, time,
due time and SHA-512 fingerprints in `collection.json`. Check detects
missing files, changed bytes, a missed deadline and time before collection.
Protect this manifest and the collector clock separately. The manifest is
local bookkeeping without an independent signature. Apply the latest
trusted compromise updates when reviewing older logs.

## Investigate without signing keys

`audit explain INCIDENT --trust CUSTODY` verifies the entire deployment
from genesis. Filter by `--path`, `--operation read_file`, `--operation-id`,
`--receipt`, `--grant`, `--since` and `--until`. Use canonical exact paths
and half-open Unix-second intervals. The timeline keeps related dispatches,
outcomes and ancestor revocations outside the time filter. The local grant
lookup digest binds the deployment, root, chain, parent, previous digest and
revocation ID of the permanent tombstone.

`--json` includes source hashes, options, review time, omitted fields,
per-record coverage, full identifiers and the signed record's SHA-512 digest.
Inspect the corresponding one-based JSONL line in the original read-only
journal. Add `--show-paths` only for authorized readers. Supply
`--output-for RECEIPT --output FILE` to check one independently held result.
Use canonical binary directory encoding for listings. The command rejects
supplied output for a write, including a zero-byte file. A successful write
commits to empty output and supplies no proof of storage.

Absent anchors leave the whole log without truncation coverage.
`--require-final-anchor` rejects absent or nonfinal coverage. A conflicting
checkpoint, signature failure, missing middle record or output mismatch
stops the report. Compare ordered IDs, conclusions and coverage across
reviews, allowing review time to differ. Backend indications are signed
assertions. Reconcile a claimed or uncertain effect against independent
storage evidence before retrying. Revocation cannot establish when an
earlier dispatch finished.

## Select tasks and compare proposals

Policy commands require a final independent checkpoint. The first line of
`tasks.txt` is the lowercase SHA-512 of the exact journal. Each subsequent
line has ten single-space-separated fields with a trailing LF.

~~~text
subject session variant leaf_kid first_index last_index from until result sample
~~~

Use canonical names, a 64-digit lowercase leaf ID from operator records,
inclusive ordered disjoint log ranges and half-open Unix-second role windows.
`result` is `passed` or `incomplete` as assessed independently.
`sample` is `training` or `held-out`. Select those sets before analysis.
The collector is responsible for mapping authenticity, coverage and variant
labels. One file may describe several roles. Session names and index ranges
must remain unique across all roles. The report counts unselected actions. Unseen tasks remain unknown.

Suggestions require one standing policy, scope and mask at every hop.
Renewed leaf keys and grant IDs may differ across sessions when each is
independently mapped to the same role. Choose `--operation
read_file` (default) or `--operation list_directory` separately. Listing
can reveal names. The operation selects training demand. The explicit
`leaf_mask` retains existing read and list permissions by default and excludes
writes. Review the whole mask when widening a scope. Set it to `"1"` for
read only, `"2"` for listing only, or `"3"` for both. The mask must include
the selected operation and fit every issuer.

An optional inventory is an authorized list of distinct canonical paths
sorted by path, one per line. Bare paths denote files.
Parent directories are inferred. Include empty directories explicitly with
a `dir ` prefix. Exposure counts are specific to the selected operation.
Missing inventory means unknown exposure.
Its fingerprint labels the snapshot. Observed objects must be present.
Keep the proposal and captured JSON private. Existing proposals are never
overwritten.

Simulation accepts only the generated format 2 TOML subset in canonical
order. Regenerate older pilot proposals from the original evidence before
reviewing them. The resource kind is explicit. Only kind 1 (filesystem
path) is supported. Edit the scope and match mode deliberately. The
baseline binds the
policy digest and every hop's mask and scope. The evaluator holds times,
sequence, revocations and recorded actions fixed and rejects proposals
exceeding authenticated ancestors. Writes are incomparable. The report
shows expansions, new allows and new denials. After a divergence, later
comparisons are independent questions about the recorded inputs. Task
completion remains unknown. Check current policy and obtain separate
authorization for a live trial. Neither command issues a grant.

## Reproduce the checks

~~~sh
cargo test --release --locked -p capgate-cli --test library sdk::offline_review:: -- --include-ignored
python3 scripts/verification/offline_mutations.py
~~~

All 17 [offline tests](../crates/capgate-cli/tests/library/sdk/offline_review.rs)
passed on macOS ARM64 and Alpine Linux ARM64 kernel 6.18.60 in a local VM.
They cover signed uncertainty, truncated prefixes, revocation outside
the visible window, redaction, signatures, outputs, role retirement, new
allows, a thousand denials, a listing and an exact retry. They also exercise
multi-role journals, renewed keys, explicit leaf permissions, independent
anchors and inventories that include directories. A separately
issued grant reproduces the first changed decision under equivalent
sequence and scope conditions. The trial uses separate keys and clocks.
A second case replays an already minimal live candidate with identical
inputs, checks the same receipt and denial reason, and compares every
fixture file before and after review. Only the proposal is new.
The [mutation checks](../scripts/verification/offline_mutations.py) passed
on macOS. The controls succeeded before the suite detected false completion
and string-prefix matching in disposable builds.

Unfamiliar responder and policy-owner trials still need independent
participants, measured decision times and recorded errors. The v1 reader
accepts only v1 records. Other journals require their own verifiers.

The Linux musl run also exposed a transient inherited lock between parallel
tests that started a subprocess and reopened a gateway. The harness now
keeps fork and exec outside other tests' provisioning and reopen steps.
The [workflow tests](../crates/capgate-cli/tests/library/sdk/workflow.rs) passed
eight consecutive Linux runs with twelve test threads and an additional
run including the thousand-denial check. Production locking is unchanged.
