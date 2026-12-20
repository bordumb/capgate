"""Start a temporary gateway and print a session-only MCP client command."""

import argparse
import os
from pathlib import Path
import shlex
import tempfile

from demo import ROOT, client_command, client_server, provision, serve


def interactive(client, binary, directory):
    gateway, proxy, revoke, verify = provision(
        directory, binary, mask="7", lifetime=600
    )
    work = directory / "client"
    work.mkdir()
    server = client_server(directory, binary, proxy)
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
            shlex.join(client_command(client, server)),
        )
        print(
            "\nAsk the client to use only Capgate to read src/auth/login.rs and src/private.rs."
        )
        input("Press Enter here to revoke the grant. ")
        revoke()
        print("Ask the same client to read src/auth/login.rs again through Capgate.")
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
    args = parser.parse_args()
    binary = Path(os.getenv("CAPGATE_BIN", ROOT / "target/debug/capgate")).resolve(
        strict=True
    )
    with tempfile.TemporaryDirectory(prefix="cg-", dir="/tmp") as tmp:
        interactive(args.client, binary, Path(tmp).resolve())
