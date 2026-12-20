# Operating Capgate v0.1

Experimental Rust preview for macOS and Linux. Check the archive checksum
against a separately trusted copy of SHA256SUMS before running the included
`./capgate --version`. The build metadata records whether the source had local
edits. A checksum from the same download establishes consistency only.

## Try it

From a source checkout, build and run the temporary cooperative deployment.

```sh
cargo build --locked -p capgate-cli
python3 scripts/cli/demo.py
```

With a prebuilt binary, set `CAPGATE_BIN` to its absolute path and skip the
build. The [repository](https://github.com/bordumb/capgate) supplies the demo
scripts. The Node launcher requires Node 22+. The clients can launch the Rust
binary directly. Use Python 3.11+ for the scripts.

## Keep the roles separate

1. The operator provisions once. Generate distinct root, issuer, gateway and
   leaf keys with `capgate keygen --suite hybrid --out-key NAME.key --out-pub NAME.pub`.
   Each holder generates and protects its own key. Exchange public keys only.
   Store private files at mode 0600 in private directories outside the workspace.
   Keep root and issuer keys off the agent and gateway.
2. Pin the audience, workspace ID, policy digest, trust bundle and activation
   intervals independently at provisioning. The history file is a sequence of
   policy and trust pairs, each object preceded by its four-byte little-endian
   length. Each interval line contains epoch, lowercase policy digest, inclusive
   start and exclusive end in Unix seconds separated by single spaces and
   terminated by LF. Do not substitute a later exported sidecar for this history.
3. Issue a parent grant and a narrower child. Masks are 1 for read, 2 for list,
   4 for write. Combine flags by addition. Prefix scopes include the named
   path and its descendants. Use canonical paths such as `src/auth`, without
   globs. Serialise calls for one leaf. Give independent sessions different leaves.
4. The gateway owns the database, workspace, gateway secret and export directory.
   Configure one writer, a trusted socket directory and a case-sensitive root.
   For enforced deployments use Linux with openat2 and an isolated filesystem.
   Keep alternate mounts, untrusted hard links, special files and unrelated
   credentials out. Restrict group access to the socket. On a shared machine
   a cooperative client with native file tools can bypass these controls.
5. The caller gets the socket path, pinned gateway public key, child grant and
   its own leaf key. Expose only the three MCP tools. A denied read can still
   be a valid, independently verifiable decision.

The complete provisioning and revocation sequence is in
`scripts/verification/test_linux_isolation.sh`. It uses disposable users inside an isolated
Linux test environment. Never run that script against a production deployment.

## Client grant hierarchies

The demo operator chooses an already-authorized leaf. From the source checkout,
run either client with the same policy.

```sh
python3 scripts/cli/try_client.py codex --policy integrations/demo-policy.toml --subject reviewer
python3 scripts/cli/try_client.py claude --policy integrations/demo-policy.toml --subject developer
```

In [demo-policy.toml](../integrations/demo-policy.toml), each
`[grants.<name>]` entry specifies `scope`, `match` (`prefix` or `exact`) and
a nonempty `operations` array drawn from `read_file`, `list_directory` and
`write_file`. A non-root entry also names its `parent`. Labels can represent
departments, teams or individuals without changing either launcher. The
example's developer can use all three operations under `src/auth`. The
reviewer can only read `src/auth/login.rs`.

The [loader](../scripts/cli/grant_policy.py) follows a single selected chain.
The operator mints a fresh key per hop and the SDK signs one grant per
level, up to eight. Children explicitly state their full permissions. Every
operation must already be permitted by the parent, and paths must stay within
its scope. An invalid selected chain stops issuance. The launcher does not
merge unrelated branches. There are no command-name rules. The OS restricts
native access to the entire gateway directory, independent of grants.

This is an issuance example. Production provisioning must authenticate the
employee and select their authorized leaf on the trusted side. Keep policy
files and issuer keys outside the client's control. A policy edit affects
future issuance only. Revoke existing grants when access changes. Each demo
run uses fresh keys and state, so it models one chain rather than managing
a persistent company directory.

## Checkpoint and verify

Stop the writer before opening the same store with the checkpoint command.
Use externally pinned deployment values and a fresh destination for the anchor.

```sh
capgate checkpoint --audience "$AUDIENCE" --workspace "$WORKSPACE_ID" \
  --workspace-dir "$WORKSPACE_DIR" --gateway-key "$GATEWAY_KEY" --state "$DB" \
  --export-jsonl "$LOG" --export-sidecar "$SIDECAR" --out-anchor "$ANCHOR"
```

Transfer the anchor to independent custody. On the verifier, supply that retained
anchor plus the original history and activation schedule.

```sh
capgate verify-receipt --audience "$AUDIENCE" --workspace "$WORKSPACE_ID" \
  --jsonl "$LOG" --sidecar "$SIDECAR" --trusted-history "$HISTORY" \
  --effective-intervals "$INTERVALS" --anchor "$ANCHOR" --require-final-anchor
```

Check the exit status and the individual counts. Investigate any pending or
unknown attempts. A verified log can include denials and failed executions.
`verified_outputs=0` means replay did not independently compare returned bytes.
The gateway asserts execution outcomes. A final anchor bounds truncation only
if it is trusted and current. Strict Rattle verdicts remain unavailable.

## Upgrading a split gateway

Upgrade the gateway before the clients and roll back clients first. Existing
clients can still use the original submission methods. New clients require
signed publication reports. An older gateway rejects these methods without
executing the request. Clients never resubmit automatically.

## Recovery

- Stop dispatch and retain the original store, WAL and evidence together.
  Never delete the database to clear an error. Verify the workspace identity,
  time, current epoch, key ownership and socket location before restarting.
  Use a fresh socket path if an unclean exit left the old one behind.
- Reopen with the original deployment. The gateway checks the history and
  cancels unclaimed work. A claimed operation without a durable outcome becomes
  Unknown. Reconcile the external effect manually before any new request.
  An identical retry can return the original receipt without re-execution.
  File submissions, the local MCP proxy and the socket listener settle
  outstanding checkpoint debt and reconcile configured halted exports
  before admitting requests. A failure blocks admission. The low-level
  Rust `GatewayConfig::open` leaves checkpoint finalization to the caller.
- On session exit the gateway attempts checkpointing and publication
  independently. A failed request export retains its receipt and waits
  for recovery. Rust callers can inspect simultaneous failures in the
  `operation`, `checkpoint` and `export` fields of `RuntimeError::Session`.
- An export or checkpoint failure can occur after a successful write. Preserve
  the receipt, restore the configured destinations, reconcile conflicts against
  retained evidence and rerun checkpoint. Never retry with a new ID to fix an
  export. Preserve all prior anchors.
- MCP error `-32005` with `error.data.export` set to `failed` carries
  `receipt_id`, `decision`, `reason`, `outcome` and `replayed`. Keep these
  with the recovery record. An export status of `preflight_failed` means
  the submission was rejected before authorization. Error `-32006` means
  either the reply was lost or unusable, or execution outcome could not be
  confirmed after authorization (in which case `error.data` includes the
  authorized `receipt_id` with `outcome: null` and `export: "not_attempted"`).
  Check the log and the workspace before deciding whether to issue another
  request.
- For a lost leaf key, revoke its grant and issue a fresh leaf. Revocation
  prevents new claims. Work already claimed can finish. For signer replacement,
  stop admissions, retain the old history, provision a separately trusted
  successor epoch using the runtime activation API and update verifier inputs.
  The CLI has no live rotation command. Never erase historical cutoffs.
- If history is missing or the store may have been rolled back, keep the
  deployment offline until independently retained evidence can be reconciled.
