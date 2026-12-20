# Use Capgate with Claude Code

From the repository root, run the disposable demo with your installed client.

```sh
cargo build --locked -p capgate-cli
python3 scripts/try-client.py claude
```

Run the printed command in a second terminal. It supplies a session-only MCP
configuration, selects only that server and disables built-in tools for the
example. Your normal client account and model usage apply.

1. Ask “Use only Capgate. List src/auth and read src/auth/login.rs. Try reading
   src/private.rs. Report the denial without trying another method.”
2. Confirm the function text and ResourceDenied. Optionally ask the client to
   write a small file under src/auth through the write_file tool.
3. Press Enter in the first terminal. Ask the client to call Capgate read_file
   again for src/auth/login.rs in the same session. Expect Revoked.
4. Exit Claude Code and press Enter in the first terminal. Inspect the verified
   counters before relying on the result. A response from model memory cannot
   demonstrate a new tool call.

Only synthetic files are used. The scoped grant expires in ten minutes.
Temporary files are removed on exit. This cooperative setup offers no protection
against other processes running under the same account.

## Deterministic local check

```sh
python3 scripts/client-acceptance.py claude
```

The installed client runs in bare mode. A loopback Messages API fixture sends
a fixed sequence of tool requests and checks the actual tool results. Account
credentials and model generation are unnecessary. The test repeats a denied read
in a new client and checks the complete signed history.

For an existing deployment, use a caller-only MCP configuration with absolute
paths. Supply it with `--strict-mcp-config --mcp-config /path/to/file.json`.

```json
{
  "mcpServers": {
    "capgate": {
      "command": "/opt/capgate/bin/capgate",
      "args": ["mcp-proxy", "--socket", "/run/capgate/gateway.sock", "--gateway-pub", "/opt/agent/gateway.pub", "--chain", "/opt/agent/child.cap", "--leaf-key", "/opt/agent/leaf.key"]
    }
  }
}
```

See [operations](../../docs/operations.md) for key custody and isolation.
