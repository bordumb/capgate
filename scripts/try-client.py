"""Start a temporary gateway and print a session-only MCP client command."""

import argparse
import os
from pathlib import Path
import shlex
import tempfile

from codex_session import session_model
from demo import ROOT, client_command, client_server, provision, serve


def interactive(client, binary, directory, model=None):
    work = directory / "client"
    work.mkdir()
    if client == "codex" and not model:
        model = session_model(work)
    gateway, proxy, revoke, verify = provision(
        directory, binary, mask="7", lifetime=600
    )
    server = client_server(directory, binary, proxy)
    command = client_command(client, server, model)
    if model:
        print(f"Session model: {model}")
    with serve(directory, binary, gateway):
        print(
            "Temporary cooperative demo. Ten-minute grant. Native tools may bypass it."
        )
        print(
            "Run this command in a second terminal. It uses your normal client account.\n"
        )
        print(
            "cd",
            shlex.quote(str(work)),
            "&&",
            shlex.join(command),
        )
        print(
            "\nAsk the client to use only Capgate to read src/auth/login.rs and src/private.rs.\n"
            "Expect an empty login() stub and ResourceDenied for src/private.rs. Leave permissions unchanged."
        )
        input("Press Enter here to revoke the grant. ")
        revoke()
        print("Ask the same client for a fresh Capgate read of src/auth/login.rs. Expect Revoked.")
        input("Exit the client, then press Enter to checkpoint and verify. ")
    report = verify()
    print(report)
    stats = dict(token.split("=", 1) for token in report.split() if "=" in token)
    if int(stats["succeeded"]) < 1 or int(stats["denied"]) < 2:
        raise SystemExit(
            "Incomplete demo. The verified log is missing an execution or expected denials. Check that the client actually used Capgate."
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", choices=["codex", "claude"])
    parser.add_argument(
        "--model",
        help="Select a model for this demo only. Otherwise use an available Codex model or Claude Code's configured model.",
    )
    args = parser.parse_args()
    binary = Path(os.getenv("CAPGATE_BIN", ROOT / "target/debug/capgate")).resolve(
        strict=True
    )
    with tempfile.TemporaryDirectory(prefix="cg-", dir="/tmp") as tmp:
        interactive(args.client, binary, Path(tmp).resolve(), args.model)
