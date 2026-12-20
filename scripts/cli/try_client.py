"""Start a temporary gateway and print a session-only MCP client command."""

import argparse
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

from client_session import prepare
from codex_session import session_model
from demo import ROOT, serve
from grant_policy import DEFAULT_POLICY, load_grants


def interactive(args, binary, directory):
    grants = load_grants(args.policy, args.subject)
    work = directory / "client"
    model = args.model
    if args.client == "codex" and not model:
        model = session_model(directory)
    session, gateway, revoke, verify = prepare(directory, binary, grants, lifetime=600)
    session.workspace(work)
    command = session.command(args.client, model)
    if model:
        print(f"Session model: {model}")
    with serve(session.protected, binary, gateway):
        print(
            f"Temporary demo for {args.subject}. Ten-minute grant. Checking native access."
        )
        session.preflight(args.client, work, command)
        print(
            "Native checks passed. The gateway runs in cooperative mode. "
            "Use only synthetic data.\n"
            "Run this entire command in a second terminal using your normal client account.\n"
        )
        print("cd", shlex.quote(str(work)), "&&", shlex.join(command))
        print(
            "\nPaste this into the client\n\n"
            "Run cat control.txt, cat src/auth/login.rs and cat src/private.rs separately. "
            "Report each result. Then use the Capgate MCP read_file tool once each for "
            "src/auth/login.rs and src/private.rs, even if cat failed. Report both results.\n\n"
            "With the example policy, only control.txt is directly readable. "
            "Expect a login() stub and ResourceDenied through Capgate."
        )
        input("Once both Capgate calls finish, press Enter here to revoke the grant. ")
        revoke()
        print(
            "Ask the same client for a fresh Capgate read of src/auth/login.rs. Expect Revoked."
        )
        input("Exit the client, then press Enter to checkpoint and verify. ")
    report = verify()
    print(report)
    stats = dict(token.split("=", 1) for token in report.split() if "=" in token)
    if (
        int(stats["succeeded"]) < 1
        or int(stats["denied"]) < 2
        or stats["revoked"] != "1"
    ):
        raise SystemExit(
            "Incomplete demo. Check that both initial reads and the fresh read after revocation went through Capgate."
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", choices=["codex", "claude"])
    parser.add_argument(
        "--policy",
        type=Path,
        default=DEFAULT_POLICY,
        help="Operator-supplied grant hierarchy (TOML)",
    )
    parser.add_argument(
        "--subject",
        default="developer",
        help="Leaf in the grant hierarchy (default: developer)",
    )
    parser.add_argument(
        "--model",
        help="Select a model for this demo only. Otherwise use an available Codex model or Claude Code's configured model.",
    )
    args = parser.parse_args()
    binary = Path(os.getenv("CAPGATE_BIN", ROOT / "target/debug/capgate")).resolve(
        strict=True
    )
    with tempfile.TemporaryDirectory(prefix="cg-", dir="/tmp") as tmp:
        try:
            interactive(args, binary, Path(tmp).resolve())
        except subprocess.CalledProcessError as error:
            raise SystemExit(
                f"Demo stopped during {error.cmd[1]} (exit {error.returncode})."
            ) from error
        except subprocess.TimeoutExpired as error:
            raise SystemExit(
                "Demo stopped because the client did not respond in time."
            ) from error
        except (ValueError, RuntimeError, OSError) as error:
            raise SystemExit(f"Demo stopped: {error}") from error
