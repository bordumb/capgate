# Spec 0031 — Outbound channels for enforced sessions

**Status** In progress.

**Evidence** Steps 1 to 4 of [§6](#6-build-it-in-this-order) are built.
[Session tests](../../crates/capgate-cli/tests/spec0031_outbound_channels.rs) run
real enforced Linux sessions against a local TLS server. They passed on
22 December 2026 on `aarch64` Linux.
[Approval tests](../../crates/capgate-cli/tests/spec0031_access_names_connections.rs),
[pipe tests](../../crates/capgate-cli/src/enforced_session/channel/tests.rs) and
[gateway tests](../../crates/capgate-cli/src/enforced_session/channel/gateway_tests.rs)
passed on Linux and macOS. The code that reads untrusted connection bytes is
[fuzzed](../../fuzz/README.md) against a second, separately written version, and
[12 deliberate breakages](../../scripts/verification/connection_parser_mutations.py)
of its checks each fail a test. Remaining gates, all in
[§7](#7-acceptance-and-negative-controls): a real client inside a session with the
owner's own plan, a trial with someone who did not build this, and
[the provider's answer](#36-the-owners-sign-in). No real client has run inside an
enforced session yet, so the opening scene is not proved.

> **Decision, 22 December 2026.** The maintainer lifted the hold on this spec.
> A solo developer uses their own provider sign-in over a connection that Capgate
> cannot read. [§8](#8-decisions) records the full decision. Building can start.
> Public release waits for [the provider's answer](#36-the-owners-sign-in).

This specification lets a program in an `Enforced` session connect to one outside
host, chosen by the owner, while the rest of the network stays out of reach.
The first use is a coding agent that needs its model to work. It builds on
[design philosophy](0000_design_philosophy.md),
[schema v2 calls](0019_schema_v2_composable_protocol.md),
[cross-branch revocation](0021_cross_branch_revocation_dependencies_and_elevation.md),
[enforced Linux sessions](0026_linux_enforced_fuse_sessions_and_hot_reload.md)
and [everyday commands](0029_ergonomic_cli_porcelain_and_deployment_homes.md).

## 1. Let the agent think without letting it wander

> I want a coding agent to fix the login bug. It may read and edit `src/auth`.
> It needs its model to work, and I accept that the model provider will see
> what it reads. It must not connect anywhere else: not our staging servers, not
> a paste site, not my cloud account. I already pay for a monthly plan, so I don't
> want a second bill. If I change my mind, I want it to stop, even halfway
> through an answer.

The owner names the one host and the one variable that holds their sign-in. They
run the client they already use, unmodified.

```console
$ capgate run --allow src/auth --ttl 1h --connect api.anthropic.com \
    --program ~/.local/share/claude/versions \
    --pass-env CLAUDE_CODE_OAUTH_TOKEN -- claude
[capgate] project=shop session=9f8a7b6c allow=src/auth access=review
[capgate] connection=api.anthropic.com:443: the command can reach only this host. Capgate cannot see or limit what it sends there
[capgate] passed=CLAUDE_CODE_OAUTH_TOKEN: the command can read and copy this value. Stopping the session does not cancel it. Do that where you got it
[capgate] stop it from another terminal: capgate revoke 9f8a7b6c
```

If the owner leaves out `--program`, Capgate stops and prints the option to add.

The agent works as usual. Its other connections fail.

```console
$ curl https://example.com
curl: (56) CONNECT tunnel failed, response 403
```

From another terminal, the owner runs `capgate revoke`. The answer on screen
stops, the next file read fails, and no new connection opens.

The project and session names are illustrative.

### What this version promises

- The session can connect only to the hosts its owner granted.
- Capgate passes the encrypted connection through unopened. It cannot read the
  sign-in, the requests or the replies on it.
- Each connection is authorized and recorded before any data passes.
- Revoking the session closes its open connections within one second.

### What it does not promise

- **One destination is not one purpose.** Capgate cannot tell a model request from
  any other request to that host. The agent could upload files there, use
  another person's account, or ask the provider to fetch a web page or call a
  remote tool. Data can leave that way.
- **No limit on model use or cost.** Capgate counts connections, not requests.
- **Revoking cannot recall what was already sent.**
- **The sign-in can be copied.** The agent can read it, write it to a file or
  print it. Revoking the session does not cancel it.
- **The log shows that a connection opened, not what it carried.**
- **System directories are shown as they are.** A service that keeps a socket in
  `/usr`, or in a visible part of `/opt`, can still be reached there. Directories
  shown with `--program` do not have this gap.
- **Builds and Git are not covered.** The workspace is mounted without execute
  permission and refuses file-backed `mmap`. Qualify those workflows separately.

If a team needs to limit requests or keep the credential out of the session, the
connection must be opened and read. That is a different feature, kept as
[an idea](../ideas/metered_model_connection.md).

## 2. Where we start from

Each row is now solved by the section named beside it, and has a session test.

| Before this work | Why it blocks the opening scene | Solved in |
|---|---|---|
| The session gets a new network namespace. Its loopback interface was down. | A client cannot reach even a local endpoint. | §3.1 |
| `HTTP_PROXY` and `HTTPS_PROXY` point at an unusable address. | A client that obeys them never reaches the endpoint. | §3.1 |
| The environment is scrubbed and `HOME` is empty. | The client finds no sign-in. | §3.6 |
| Only system directories and some of `/opt` are visible. | A client installed under the owner's home directory is missing. | §3.5 |
| `/dev` has no terminal devices, and the program could not read the keyboard. | An interactive client cannot be used. | §3.5 |

**One check with a real client.** On 22 December 2026, an unmodified Claude Code
2.1.353 ran on macOS with a synthetic token and `HTTPS_PROXY` set to a local test
pipe. The pipe allowed one host and did not decrypt anything. All of the client's
connections went to `api.anthropic.com`, the pipe saw only encrypted data, and
the provider itself rejected the token. This shows that the approach fits the
client. It does not show a successful sign-in, a model reply or a run inside an
enforced session. Those remain in [§7](#7-acceptance-and-negative-controls).

## 3. Normative contracts

Keep three parts separate, because they change for different reasons:

| Part | Owns | Knows nothing about |
|---|---|---|
| **Channel** | The endpoint inside the session, the pipe and its lifetime | Models, accounts and what the data means |
| **Session setup** | Which programs and variables the session can see | Hosts and connections |
| **Core** | Delegation, limits, revocation and evidence | Channels |

The core grant, evaluator, state tables and record formats do not change. No
provider name, variable name or model name may appear outside examples, tests and
documentation.

### 3.1 The endpoint

1. **One endpoint per session.** Before dropping its capabilities, the session's
   first process brings up loopback in its own network namespace and binds a
   listener on `127.0.0.1`. It passes the listener to the supervisor over the
   existing descriptor handoff and closes its copy. The supervisor accepts
   connections from outside the namespace.
2. **No other route.** Add no other interface, route or resolver. Names are
   resolved outside the session.
3. **Point clients at it.** Set `HTTPS_PROXY` and `https_proxy` to the endpoint.
   Leave the unusable proxy address in place when the session has no channel.
4. **Accept one request form.** Read one bounded `CONNECT host:port` request within
   a fixed time. Compare the host, in lowercase ASCII, and the port exactly with
   the grant. Refuse IP addresses, wildcards, every other method and
   everything not granted, with status `403`.
5. **Bound the work.** Fix limits for request size, setup time and open
   connections. Refuse past the limit. Never queue without one.

The endpoint is not a general proxy. A variable that names it is a convenience.
The missing route is what stops everything else.

### 3.2 Opening a connection

1. Opening is one `AdapterCallV2` action on the resource
   `connect/<host>/<port>`, with an empty body and `namespace_id` 9.
   Quota slot 0 counts connections. Slot 1 must be zero.
2. The supervisor signs the action. The gateway commits authorization and dispatch
   before any outside connection is attempted.
3. Resolve the host outside the session. Refuse loopback, private, link-local,
   multicast and other non-public addresses, and connect to the address that was
   checked. Otherwise a changed DNS answer could reach the owner's own network.
   Allow three seconds in total, shared between the addresses, so that a silent one
   leaves time for the next. The gateway serves one request at a time, so this
   is also the longest that a slow host can delay a file read or a revocation.
4. Record `Succeeded` when the connection is established, and only then answer the
   client. A failure before that is `ConfirmedNoEffect`. After a crash, a claimed
   open without an outcome recovers as `Unknown`.
5. Never reopen or retry. A client that reconnects makes a new action.

Opening is short, so the gateway never waits for a model's reply. It keeps serving
file reads and revocations while data flows.

### 3.3 The pipe

1. **Require encryption to the granted host.** The first bytes from the client must
   be a bounded TLS ClientHello that shows a server name equal to the granted
   host. Otherwise close the connection without forwarding a byte.
2. **Never open it.** Do not terminate TLS, install a certificate, or log, copy or
   hash the contents. After the check, forward bytes unchanged in both
   directions.
3. **State the limit of that check.** The name inside the encrypted request can
   differ from the one Capgate saw. A host that also serves other people's sites
   could pass data to them. On 22 December 2026, `api.anthropic.com` answered `403`
   to requests that named two unrelated sites inside the connection. Two probes
   are not proof. Test a host this way before recommending it in documentation.
4. **Close on time.** While a connection is open, check that its grant is still
   live at least once a second. On revocation, expiry or session exit, stop
   forwarding and close both sides within one second. On revocation and expiry, also
   drop data that is still waiting on this computer.
5. **Report traffic honestly.** The session summary may show bytes sent and
   received. Label them as counts by the host. They are not signed evidence.

### 3.4 The channel's grant

1. The channel has its own grant, with a `Hop.version = 3` dependency on the
   workspace grant. Refuse to start without that dependency.
2. Revoking the channel alone, with `capgate revoke <id> --connection`, leaves the
   workspace usable. Revoking the workspace grant ends both.
3. `capgate run --connect` creates the grant from the same owner key as the
   workspace grant and prints the host before the client starts.
4. A read approved during the session also lets that file reach the granted host.
   `capgate access inspect` and the approval prompt must name every open channel.
   Without `--home` Capgate cannot look, so it says that the answer is unknown.

**What "enforced" covers.** Capgate enforces which host a session can connect to.
It does not mediate what is sent there. Session status, evidence and
documentation must state both. Do not describe a session with a channel as fully
mediated.

### 3.5 Making the client available

1. Resolve the command before the session starts. If it is outside the visible
   directories, refuse and print the exact `--program <dir>` option to add. If the
   command is a link, name the directory of the real file.
2. `--program` shows one directory read-only, with execute permission. It can be
   repeated. Require an absolute path that is outside the workspace, owned by the
   owner or root and not writable by others, and check the directories above it too.
   Refuse the home directory, `/`, and any directory that contains Capgate keys or
   state. Show it through an overlay mount, so that the owner's sockets and pipes
   inside it lead nowhere, even ones created later. Mount the same directory that
   was checked, or stop.
3. Provide the session's own terminal when the owner's input is a terminal. Never
   expose another terminal. Copy window size and keys, including Ctrl-C, and
   restore the owner's terminal at the end, also when a signal stops the session.
   Discard keys that the session left unread.
4. The first process in such a session stays to manage the terminal. It still holds
   Capgate's memory, so make it unreadable before the client starts.
5. Keep `HOME` empty and temporary. Do not copy the client's saved settings or
   sign-in.
6. With a channel, show the computer's public certificate list and remove the
   variables that put package tools in offline mode. Both are the same for every
   host and client.
7. Before starting the client, open the endpoint once to an ungranted name and
   require a refusal. Confirm that no route leads outside. If a check fails, name it
   and exit. Never fall back to the host network.

### 3.6 The owner's sign-in

1. The owner signs in with the provider's own tool, outside Capgate, and puts the
   resulting token in their own environment.
2. `--pass-env NAME` copies one named variable into the session. It can be repeated.
   Refuse an unset variable, `PATH`, `HOME`, `LD_*`, `CAPGATE_*`, proxy variables
   and any name the session already sets. Refuse a value shorter than eight bytes,
   which would match ordinary text in the check below.
3. Capgate holds the value in memory only to start the client. Never print, hash,
   store, log or send it, and never check whether it is valid. Error messages name
   the variable, not its value. Turn off memory dumps for the session, because a
   crash would otherwise save the value.
4. Never show a provider's sign-in page, ask for a password, or read a client's
   saved sign-in.
5. Before sealing changes for review, leave out any changed file that contains a
   passed value verbatim, in its name or contents. Keep the other changes. Tell the
   owner which files were left out, at the end of the run and in `capgate review`.
   Refuse to freeze a running session while such a file exists. An encoded copy can
   get through, so say so.
6. Tell the owner that the token outlives the session and that they must cancel it
   with the provider.

`--pass-env` works the same way for an API key, for an owner who prefers one.

**Get the provider's answer before public release.** The first provider's
[terms](https://code.claude.com/docs/en/legal-and-compliance) bar developers from
collecting, storing or intermediating its account credentials, and from routing
requests through subscription plans on behalf of users. They also say that this
does not prevent a user from signing in to the unmodified client with their own
subscription. This design aims to fit that second statement: the client is
unmodified, the owner supplies their own token, and the connection stays closed
to Capgate. That is our reading, not the provider's approval. Describe §3.3 and
`--pass-env` to them plainly, and record the reply here. If the answer is no,
remove subscription sign-in from the documentation. The channel still works with
an API key.

## 4. Work backwards from how it fails

| What goes wrong | Required behavior |
|---|---|
| Hidden text in a file tells the agent to upload the source to another site. | Every host except the granted one fails, including raw IP addresses, the owner's own services and abstract Unix sockets. |
| It uploads the source to the granted host instead. | Not prevented. The session says so before the client starts. |
| The granted name resolves to an internal address. | Refuse the address before connecting. |
| A program sends plain text, or a different server name, through the pipe. | Close it without forwarding a byte. |
| The owner revokes during a long answer and it keeps streaming. | Both sides close within one second, and the next open is refused. |
| The supervisor dies while a connection is open. | The connection closes with it. The endpoint does not outlive the session. |
| The client cannot connect and reports a sign-in problem. | Session output keeps "host not granted", "limit reached", "revoked" and "host unreachable" distinct. |
| The token ends up in a changed file. | Refuse to seal a verbatim copy. State that an encoded copy can pass. |

## 5. Try a second, unrelated service

Apply [Spec 0000 §6](0000_design_philosophy.md#6-come-back-to-the-user) before
freezing the contract. Let a session install packages from one mirror.

| | Model provider | Package mirror |
|---|---|---|
| Client | A coding agent | A package installer |
| Sign-in | A passed variable | None |
| Shape of traffic | A few long replies | Many short downloads |
| Resource | `connect/<host>/443` | `connect/<host>/443` |

Both must use §3.1 to §3.4 unchanged. Unlike §3.5 and §3.6, which each client may
use differently, a branch on the host or client in the channel means the boundary
is in the wrong place. The mirror tests only the connection. Building or running
the packages stays out of scope.

## 6. Build it in this order

1. The endpoint and the pipe (§3.1 to §3.3), against a local test server.
2. The channel's grant, revocation and expiry (§3.4).
3. Client setup (§3.5), then `--pass-env` with a synthetic value (§3.6).
4. The package mirror from §5.
5. A real client with synthetic files and the owner's own sign-in.

Ask the provider during step 1. Do not advertise the opening scene until step 5
passes and the provider has answered.

## 7. Acceptance and negative controls

- [x] **Only one way out.** From inside the session, try an ungranted hostname, a
  raw address over IPv4 and IPv6, the host's loopback services, an abstract Unix
  socket, a VM socket (`AF_VSOCK`) and a cloud metadata address. Run a listener
  for each that can be local and require zero connections. A connection to the
  granted test host must succeed. Repeat with the host network deliberately left
  in place, and require the test to fail.
- [x] **The pipe stays closed to us.** Send a synthetic secret through it. Require
  the test server to receive it unchanged and to present its own certificate to
  the client. Search Capgate's output, state, log and exported evidence for the
  secret and require no match.
- [x] **Only the granted name passes.** Send plain text, a missing server name, a
  different server name, an oversized ClientHello, a wrong port and a granted
  name that resolves to a private address. Require zero forwarded bytes for each.
  Remove each check in a test build and require its test to fail.
- [x] **Revocation cuts off an answer.** Revoke during a slow reply. Require both
  sides to close within one second, the next read and open to fail, and a
  separately granted session to continue. Then revoke only the channel and
  require workspace reads to continue. Repeat with expiry.
  *Limit:* the separate session runs in another project, because one project
  cannot run two enforced sessions at the same time yet.
- [x] **Open connections do not block.** With the maximum number open, require
  reads and a revocation to finish within limits set from a baseline run.
  *Limits used:* three times the same run's quiet time, plus two seconds for a
  read and five for a revocation, to allow for a busy test computer.
- [x] **Records match what opened.** Require authorization and dispatch to be
  durable before the test server sees a connection. Kill the supervisor before
  dispatch, after dispatch and while data flows. Compare the recovered log with
  the server's own count, and verify the log offline.
- [x] **The sign-in stays where stated.** With a synthetic token, require that disk
  and evidence outside the session never contain it, that a changed file
  containing it cannot be sealed, and that errors never print it. Show that an
  encoded copy passes the file check, so the stated limit stays true.
- [x] **The second service fits.** Run the package mirror with no change to channel
  code, core types, the evaluator or stored state.
  *Covered by:* an unmodified `pip` installing 12 small packages from a local test
  mirror. No public mirror was used.
- [ ] **The plan pays.** With a real subscription and an unmodified client, get a
  model reply inside an enforced session. Confirm that usage counts against the
  plan and that no API charge appears.
- [ ] **Come back to the owner.** Give someone who did not build this a clean
  Linux machine, a client they already use and the task in §1. Require a
  reviewed fix. Ask what the provider could have seen. If they think Capgate
  checked or limited what was sent, the wording has failed.

## 8. Decisions

**Made on 22 December 2026**

| Question | Decision |
|---|---|
| Solo developers | Their own sign-in, over a connection Capgate cannot read. Build this first. |
| Teams | An API key held by Capgate, with limits on calls. Build it later, as [a separate feature](../ideas/metered_model_connection.md). |
| Price | This spec is free and open source. The team feature is paid. |
| First provider and client | Anthropic, with Claude Code. |
| The provider's answer | Ask now. Do not wait to build. Do not release publicly without it. |

**Still open**

1. **How long to type.** The command in §1 is long. Decide whether a project can
   remember its host, program and variable name after step 5 shows what people
   repeat. Never remember the variable's value.
2. **Limits in §3.1.** Set them from measured client behavior. In the check in §2,
   the client opened eight connections in one short run. The current values are
   32 open connections, 1,000 per session, 8 KiB for a request, 16 KiB for a
   ClientHello and 10 seconds to send each.
3. **Slow file access.** An optimized `aarch64` build takes about 125 ms to look up
   or open a file in an enforced session, before and after this change. A client that
   reads hundreds of files will feel it. Measure that during step 5.
   [Spec 0032](0032_everyday_work_stress_test.md) owns the limit.
