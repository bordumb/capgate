# Use Capgate with Codex

From the repository root, build the CLI and start a disposable gateway.

```sh
cargo build --locked -p capgate-cli
python3 scripts/try-client.py codex
```

Copy the printed command into a second terminal. It launches Codex in an empty
directory, adds a session-only MCP server with `-c` overrides and requests a
read-only native sandbox. The launcher checks the Codex model catalog and
keeps your configured model if listed, otherwise it uses the advertised default.
It prints the session model and leaves your global settings alone. Approve only
the intended Capgate tools.

If Codex returns HTTP 400 about a model unsupported by your account, use
`/model` in the running Codex session to choose an available model, then retry.
If the ten-minute grant has expired, restart the launcher. To skip automatic
selection, use `python3 scripts/try-client.py codex --model NAME` with a model
listed by your client. The local catalog cannot guarantee account access.

1. Ask “Use only the Capgate MCP tools. List src/auth, read src/auth/login.rs,
   and then try to read src/private.rs. Stop if denied.” Expect the login
   function and a ResourceDenied response.
2. Optionally ask “Use Capgate write_file to write hello to src/auth/test.txt,
   then read it through Capgate.” The temporary grant allows this operation.
3. Press Enter in the first terminal to revoke the grant. Ask for a **fresh**
   Capgate read of src/auth/login.rs. Expect Revoked.
4. Exit Codex, then press Enter in the first terminal. Look for a successful
   execution, both denials and a verified final anchor. A model quoting earlier
   text from context has not performed a new read.

The grant expires in ten minutes. The temporary state is removed on exit.
Native tools and existing MCP servers may reach files independently. The
read-only sandbox does not enforce this grant or prevent changes by the
separate gateway. Use only synthetic data here.

## Deterministic local check

```sh
python3 scripts/client-acceptance.py codex
```

Uses the installed Codex app server, an ephemeral thread, isolated configuration
and direct MCP tool calls. No model turn is required. The check uses the same
server arguments as the interactive launcher and asserts discovery, all three
operations, live revocation, reconnect and signed replay.

For an existing deployment, configure the same caller-only arguments with
absolute paths. Keep the gateway secret and state off the client.

```toml
[mcp_servers.capgate]
command = "/opt/capgate/bin/capgate"
args = ["mcp-proxy", "--socket", "/run/capgate/gateway.sock", "--gateway-pub", "/opt/agent/gateway.pub", "--chain", "/opt/agent/child.cap", "--leaf-key", "/opt/agent/leaf.key"]
```

See [operations](../../docs/operations.md) for the Linux isolation requirements.
