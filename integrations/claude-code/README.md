# Use Capgate with Claude Code

From the repository root, run the disposable demo with your installed client.

```sh
cargo build --locked -p capgate-cli
python3 scripts/cli/try_client.py claude
```

Run the entire printed command in a second terminal. It keeps Claude Code's
native tools enabled and loads the Capgate MCP server for this session.
Your normal account and model usage apply. On macOS the launcher wraps the
client in `sandbox-exec` with a read and write restriction on the gateway
directory. On Linux install [bubblewrap](https://manpages.debian.org/trixie/bubblewrap/bwrap.1.en.html)
with working namespaces. It masks the gateway directory with a read-only,
unsearchable mount. The launcher stops if the native access checks fail.

1. Paste the launcher's prompt and allow the requested demo reads. Native
   `cat control.txt` should work. Expect a permission error on both
   `cat src/auth/login.rs` and `cat src/private.rs`. Missing files do not count.
2. Inspect the two Capgate `read_file` results. Expect the login stub and
   `ResourceDenied` for the sibling. With the default developer subject,
   optionally use Capgate to list `src/auth` or write `src/auth/test.txt`.
   The [reviewer policy](../../docs/operations.md#client-grant-hierarchies)
   allows only the login read.
3. Press Enter in the first terminal. Ask the client to call Capgate read_file
   again for src/auth/login.rs in the same session. Expect Revoked.
4. Exit Claude Code and press Enter in the first terminal. Inspect the verified
   counters before relying on the result. A response from model memory cannot
   demonstrate a new tool call.

Only synthetic files are used. The scoped grant expires in ten minutes.
Temporary files are removed on exit. The gateway remains in cooperative
mode. Processes outside the launched sandbox running under the same account
can still access the files.

## Deterministic local check

```sh
python3 scripts/cli/client_acceptance.py claude
```

The installed client runs in bare mode. A loopback Messages API fixture sends
native Bash and Capgate tool requests and checks the actual results. Account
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
