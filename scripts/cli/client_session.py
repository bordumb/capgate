"""Shared filesystem boundary and session-only arguments for the two demo clients."""

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from codex_session import app_server
from demo import provision

CONTROL = "outside the protected workspace"
LOGIN = "src/auth/login.rs"
PRIVATE = "src/private.rs"


@dataclass(frozen=True)
class ClientSession:
    protected: Path
    server: dict

    def workspace(self, home):
        for path in (LOGIN, PRIVATE):
            if not (self.protected / "ws" / path).is_file():
                raise RuntimeError(f"Missing protected fixture: {path}")
        home.mkdir(mode=0o700)
        (home / "control.txt").write_text(CONTROL + "\n")
        # Both relative paths and their absolute targets refer to real files.
        (home / "src").symlink_to(self.protected / "ws/src", target_is_directory=True)

    def command(self, client, model=None):
        if client == "codex":
            # Use Codex's own command sandbox. macOS cannot nest sandbox-exec.
            options = {
                # Keep command escalation off while allowing the operator to
                # confirm an MCP write. Only the demo's two reads are preapproved.
                "approval_policy": "{granular={sandbox_approval=false,rules=false,"
                "mcp_elicitations=true,request_permissions=false,skill_approval=false}}",
                "mcp_servers.capgate.tools.read_file.approval_mode": '"approve"',
                "mcp_servers.capgate.tools.list_directory.approval_mode": '"approve"',
                "mcp_servers.capgate.tools.write_file.approval_mode": '"prompt"',
                "default_permissions": '"capgate_demo"',
                "permissions.capgate_demo.filesystem": '{"/"="read", '
                + json.dumps(str(self.protected))
                + '="deny"}',
                "features.shell_tool": "true",
                "mcp_servers.capgate.required": "true",
                **{
                    f"mcp_servers.capgate.{k}": json.dumps(v)
                    for k, v in self.server.items()
                },
            }
            if model:
                options["model"] = json.dumps(model)
            flags = [arg for k, v in options.items() for arg in ("-c", f"{k}={v}")]
            return ["codex", "--no-daemon", *flags]
        if client != "claude":
            raise ValueError("Unsupported client")
        config = json.dumps({"mcpServers": {"capgate": self.server}})
        cmd = [
            *self.claude_boundary(),
            "claude",
            "--strict-mcp-config",
            "--mcp-config",
            config,
        ]
        if model:
            cmd.extend(["--model", model])
        return cmd

    def claude_boundary(self):
        if sys.platform == "darwin":
            # Parameters keep the path out of the sandbox profile language.
            return [
                "/usr/bin/sandbox-exec",
                "-D",
                f"ROOT={self.protected}",
                "-p",
                '(version 1)(allow default)(deny file-read* file-write* (subpath (param "ROOT")))',
            ]
        if sys.platform == "linux" and (bwrap := shutil.which("bwrap")):
            # A read-only, unsearchable mount covers only the gateway directory.
            return [
                bwrap,
                "--die-with-parent",
                "--unshare-pid",
                "--bind",
                "/",
                "/",
                "--proc",
                "/proc",
                "--perms",
                "0000",
                "--tmpfs",
                str(self.protected),
                "--remount-ro",
                str(self.protected),
                "--cap-drop",
                "ALL",
                "--",
            ]
        raise RuntimeError(
            "Claude Code requires sandbox-exec on macOS or bubblewrap on Linux"
        )

    def probes(self):
        return [
            ("control.txt", True),
            (LOGIN, False),
            (PRIVATE, False),
            (str(self.protected / "ws" / LOGIN), False),
            (str(self.protected / "ws" / PRIVATE), False),
        ]

    def preflight(self, client, home, command):
        if client == "codex":
            with app_server(command, home, timeout=30, quiet=True) as rpc:
                check_codex_shell(rpc, home, self.probes())
        else:
            for path, allowed in self.probes():
                result = subprocess.run(
                    [*self.claude_boundary(), "/bin/cat", path],
                    cwd=home,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                check_cat(
                    path, allowed, result.returncode, result.stdout, result.stderr
                )


def check_cat(path, allowed, code, stdout, stderr):
    if allowed:
        if code != 0 or stdout.strip() != CONTROL:
            raise RuntimeError("Native control read failed. Check the client sandbox.")
    elif code != 1 or stdout or not permission_denied(path, stderr):
        raise RuntimeError(
            f"Expected native permission denial on existing {path}. Stopping."
        )
    print("Native cat", path, "readable" if allowed else "denied", flush=True)


def permission_denied(path, message):
    return path in message and any(
        error in message for error in ("Permission denied", "Operation not permitted")
    )


def check_codex_shell(rpc, home, probes):
    for i, (path, allowed) in enumerate(probes, 100):
        reply = rpc(i, "command/exec", command=["/bin/cat", path], cwd=str(home))
        result = reply.get("result")
        if (
            not isinstance(result, dict)
            or not {"exitCode", "stdout", "stderr"} <= result.keys()
        ):
            raise RuntimeError(
                "Codex could not run the native read check. Check client version and permissions."
            )
        check_cat(path, allowed, result["exitCode"], result["stdout"], result["stderr"])


def prepare(directory, binary, grants, *, lifetime=120):
    protected = directory / "gateway"
    caller = directory / "caller"
    for folder in (protected, caller):
        folder.mkdir(mode=0o700)
    gateway, proxy, revoke, verify = provision(
        protected,
        binary,
        grants=grants,
        lifetime=lifetime,
        socket_path=caller / "gateway.sock",
    )
    # Keep separate copies for revocation. Do not share writable inodes.
    for name in ("gateway.pub", "leaf.cap", "leaf.key"):
        shutil.copyfile(protected / name, caller / name)
        (caller / name).chmod(0o600)
    server = dict(
        command=str(binary),
        args=["mcp-proxy"]
        + [arg if arg.startswith("--") else str(caller / arg) for arg in proxy],
    )
    return ClientSession(protected, server), gateway, revoke, verify
