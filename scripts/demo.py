"""Run a disposable, cooperative Capgate demo with the actual Node MCP adapter."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = Path(os.environ.get("CAPGATE_ADAPTER", ROOT / "packages/mcp-proxy/src/cli.mjs")).resolve()


def provision(directory, binary, mask="1", lifetime=120):
    def run(*args):
        return subprocess.run(
            [binary, *args], cwd=directory, text=True, stdout=subprocess.PIPE,
            timeout=30, check=True,
        ).stdout.strip()

    (directory / "ws/src/auth").mkdir(parents=True)
    (directory / "ws/src/auth/login.rs").write_text("pub fn login() {}\n")
    (directory / "ws/src/private.rs").write_text("outside the child grant")
    for name in ("root", "issuer", "leaf", "gateway"):
        run("keygen", "--suite", "hybrid", "--out-key", name + ".key", "--out-pub", name + ".pub")

    deployment = ["--audience", "demo", "--workspace", secrets.token_hex(16)]
    gateway = [*deployment, "--state", "gateway.db", "--gateway-key", "gateway.key", "--workspace-dir", "ws"]
    socket = ["--socket", "gateway.sock"]
    caller = [*socket, "--gateway-pub", "gateway.pub"]
    now = int(time.time())
    start, end = str(now - 60), str(now + 3600)
    provisioned = run(
        "provision", *deployment, "--mode", "cooperative", "--profile", "default", "--epoch", "1",
        "--root-pub", "root.pub", "--gateway-pub", "gateway.pub", "--valid-from", start,
        "--valid-until", end, "--state", "gateway.db", "--workspace-dir", "ws",
        "--out-policy", "policy", "--out-trust", "trust",
    )
    # Pin the provisioning outputs before the gateway starts.
    digest = provisioned.split("policy_digest=")[1]
    (directory / "intervals").write_bytes(f"1 {digest} {start} {end}\n".encode())
    with (directory / "history").open("wb") as history:
        for name in ("policy", "trust"):
            data = (directory / name).read_bytes()
            history.write(struct.pack("<I", len(data)) + data)

    run("grant", *deployment, "--root-key", "root.key", "--child-pub", "issuer.pub",
        "--scope", "src", "--match", "prefix", "--mask", mask, "--can-delegate",
        "--not-before", start, "--exp", str(now + 600), "--out", "parent.cap")
    run("attenuate", "--parent-key", "issuer.key", "--parent-chain", "parent.cap",
        "--child-pub", "leaf.pub", "--scope", "src/auth", "--match", "prefix", "--mask", mask,
        "--not-before", str(now - 30), "--exp", str(now + lifetime), "--out", "leaf.cap")

    def revoke():
        run("revoke", "--issuer-key", "issuer.key", "--target-chain", "leaf.cap",
            "--index", "1", "--policy", "policy", "--out", "revoke.bin")
        run("submit-revoke", *caller, "--issuer-key", "issuer.key", "--revocation", "revoke.bin")

    def verify():
        run("checkpoint", *gateway, "--out-anchor", "anchor", "--export-jsonl", "audit.jsonl",
            "--export-sidecar", "audit.sidecar")
        return run("verify-receipt", *deployment, "--jsonl", "audit.jsonl", "--sidecar", "audit.sidecar",
                   "--trusted-history", "history", "--effective-intervals", "intervals",
                   "--anchor", "anchor", "--require-final-anchor")

    return gateway + socket, caller + ["--leaf-key", "leaf.key", "--chain", "leaf.cap"], revoke, verify


@contextmanager
def serve(directory, binary, server_args):
    server = subprocess.Popen([binary, "serve", *server_args], cwd=directory)
    try:
        for _ in range(250):
            if (directory / "gateway.sock").is_socket():
                break
            if server.poll() is not None:
                raise RuntimeError("gateway exited during startup")
            time.sleep(0.02)
        else:
            raise TimeoutError("gateway did not start")

        yield server
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=10)


def client_server(directory, binary, proxy_args):
    return dict(command=str(binary), args=["mcp-proxy"] + [
        arg if arg.startswith("--") else str(directory / arg) for arg in proxy_args])


def client_command(client, server, model=None):
    if client == "codex":
        flags = [
            arg
            for k, v in server.items()
            for arg in ("-c", f"mcp_servers.capgate.{k}={json.dumps(v)}")
        ]
        if model:
            flags.extend(["-c", f"model={json.dumps(model)}"])
        return [client, *flags, "--sandbox", "read-only"]
    config = json.dumps({"mcpServers": {"capgate": server}})
    command = [client, "--strict-mcp-config", "--mcp-config", config, "--tools", ""]
    if model:
        command.extend(["--model", model])
    return command


def demo(directory, binary):
    server_args, proxy_args, revoke, verify = provision(directory, binary)

    def read(*paths):
        messages = [
            dict(id=1, method="initialize", params=dict(protocolVersion="2025-03-26", capabilities={},
                                                       clientInfo=dict(name="demo", version="1"))),
            dict(method="notifications/initialized"),
        ]
        for i, path in enumerate(paths, 2):
            messages.append(dict(id=i, method="tools/call",
                                 params=dict(name="read_file", arguments=dict(path=path))))
        lines = "".join(json.dumps(dict(jsonrpc="2.0", **m)) + "\n" for m in messages)
        proc = subprocess.run(
            ["node", ADAPTER, *proxy_args],
            cwd=directory, env=dict(os.environ, CAPGATE_BIN=str(binary)), input=lines,
            text=True, stdout=subprocess.PIPE, timeout=30, check=True,
        )
        responses = [json.loads(line) for line in proc.stdout.splitlines()]
        if [r["id"] for r in responses] != list(range(1, len(paths) + 2)):
            raise RuntimeError("missing or out-of-order MCP reply")
        return responses[1:]

    # Two sequence queries, three tool calls and one revocation.
    with serve(directory, binary, [*server_args, "--max-requests", "6"]) as server:
        path = "src/auth/login.rs"
        allowed, denied = read(path, "src/private.rs")
        text = allowed["result"]["content"][0]["text"]
        if text != "pub fn login() {}\n" or "ResourceDenied" not in denied["error"]["message"]:
            raise RuntimeError("unexpected read result")
        print(f"ALLOW  {path}  {text.strip()}")
        print("DENY   src/private.rs  ResourceDenied")
        revoke()
        if "Revoked" not in read(path)[0]["error"]["message"]:
            raise RuntimeError("expected a revoked grant")
        print(f"DENY   {path}  Revoked")
        if server.wait(timeout=10) != 0:
            raise RuntimeError("gateway failed during shutdown")
    print(verify())


if __name__ == "__main__":
    binary = Path(os.environ.get("CAPGATE_BIN", ROOT / "target/debug/capgate")).resolve()
    if not binary.is_file():
        raise SystemExit("Run cargo build --locked -p capgate-cli or set CAPGATE_BIN.")
    with tempfile.TemporaryDirectory(prefix="capgate-") as tmp:
        demo(Path(tmp), binary)
