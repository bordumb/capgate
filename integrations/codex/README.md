# Use Capgate with Codex

From the repository root, build the CLI and start a disposable gateway.

```sh
cargo build --locked -p capgate-cli
python3 scripts/cli/try_client.py codex
```

Copy the entire printed command into a second terminal. The session keeps
native commands available. A [Codex permissions profile](https://learn.chatgpt.com/docs/config-file/config-reference)
allows native reads outside the gateway directory and denies its subtree.
The launcher requires Capgate at startup, uses a local session without the
shared daemon and blocks native sandbox escalation. It checks a native
control read and permission denials before printing the command.

The demo sets [per-tool approvals](https://developers.openai.com/codex/mcp/)
for this session. Codex can send Capgate reads and listings automatically.
A write requires confirmation. Capgate checks the signed grant on every
operation, including those you confirm. Global settings stay unchanged.

If a previous command reports `MCP tool call requires approval, but approval
policy is never`, exit that client and stop its launcher. Rebuild the CLI
and start a new demo with the commands above. Copy the new command in full.
The old session retains its original settings.

The launcher keeps the configured model if present in the Codex catalog
and otherwise uses the advertised default.
If Codex returns HTTP 400 about a model unsupported by your account, use
`/model` in the running Codex session to choose an available model, then retry.
If the ten-minute grant has expired, restart the launcher. To skip automatic
selection, use `python3 scripts/cli/try_client.py codex --model NAME` with a model
listed by your client. The local catalog cannot guarantee account access.

1. Paste the launcher's prompt. Native `cat control.txt` should work.
   Both `cat src/auth/login.rs` and `cat src/private.rs` should fail with a
   permission error. The paths point at real fixtures. A missing-file error
   fails this test.
2. Check the two Capgate `read_file` results. Expect the login stub and
   `ResourceDenied` for the sibling. With the default developer subject,
   optionally use Capgate to list `src/auth` or write `src/auth/test.txt`.
   The [reviewer policy](../../docs/operations.md#client-grant-hierarchies)
   allows only the login read.
3. Press Enter in the first terminal to revoke the grant. Ask for a **fresh**
   Capgate read of src/auth/login.rs. Expect Revoked.
4. Exit Codex, then press Enter in the first terminal. Look for a successful
   execution, both denials and a verified final anchor. A model quoting earlier
   text from context has not performed a new read.

The grant expires in ten minutes. Use synthetic data. The profile covers
sandboxed native commands. The operator, other MCP servers and independent
processes may have their own access. The gateway runs in cooperative mode.
The temporary state is removed when the launcher exits.

## Deterministic local check

```sh
python3 scripts/cli/client_acceptance.py codex
```

Uses the installed Codex app server and an ephemeral thread with isolated
configuration. A loopback test provider emits tool calls in a real Codex turn.
The fixture confirms only its expected write. The check covers native denials,
a successful control, discovery, approvals, all three operations, live revocation,
reconnect and signed replay. No cloud model or account is required.

For an existing deployment, configure the same caller-only arguments with
absolute paths. Keep the gateway secret and state off the client.

```toml
[mcp_servers.capgate]
command = "/opt/capgate/bin/capgate"
args = ["mcp-proxy", "--socket", "/run/capgate/gateway.sock", "--gateway-pub", "/opt/agent/gateway.pub", "--chain", "/opt/agent/child.cap", "--leaf-key", "/opt/agent/leaf.key"]
```

See [operations](../../docs/operations.md) for the Linux isolation requirements.
