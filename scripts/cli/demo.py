"""Run a disposable, cooperative Capgate demo with the actual Node MCP adapter."""
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
ADAPTER = Path(os.environ.get("CAPGATE_ADAPTER", ROOT / "packages/mcp-proxy/src/cli.mjs")).resolve()


@dataclass(frozen=True)
class Grant:
    scope: str
    match: str = "prefix"
    mask: int = 1


def provision(directory, binary, *, grants=(Grant("src"), Grant("src/auth")),
              lifetime=120, socket_path="gateway.sock", on_leaf=None):
    if not 1 <= len(grants) <= 8:
        raise ValueError("Expected 1 to 8 grants")

    def run(*args):
        return subprocess.run(
            [binary, *args], cwd=directory, text=True, stdout=subprocess.PIPE,
            timeout=30, check=True,
        ).stdout.strip()

    (directory / "ws/src/auth").mkdir(parents=True)
    (directory / "ws/src/auth/login.rs").write_text("pub fn login() {}\n")
    (directory / "ws/src/private.rs").write_text("outside the child grant")
    # Use generated filenames only. Policy labels never become paths.
    issuers = ["root", *(f"issuer-{i}" for i in range(1, len(grants)))]
    for name in [*issuers, "leaf", "gateway"]:
        generated = run("keygen", "--suite", "hybrid", "--out-key", name + ".key", "--out-pub", name + ".pub")

        if name == "leaf" and on_leaf is not None:
            on_leaf(generated.split("kid=")[1])

    deployment = ["--audience", "demo", "--workspace", secrets.token_hex(16)]
    gateway = [*deployment, "--state", "gateway.db", "--gateway-key", "gateway.key", "--workspace-dir", "ws"]
    socket = ["--socket", str(socket_path)]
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

    for i, grant in enumerate(grants):
        last = i == len(grants) - 1
        child = "leaf" if last else issuers[i + 1]
        if i == 0:
            issue = ["grant", *deployment, "--root-key", "root.key"]
        else:
            issue = ["attenuate", "--parent-key", issuers[i] + ".key",
                     "--parent-chain", issuers[i] + ".cap"]
        # The SDK checks path syntax and attenuation at each hop.
        run(*issue, "--child-pub", child + ".pub", "--scope", grant.scope,
            "--match", grant.match, "--mask", str(grant.mask),
            *([] if last else ["--can-delegate"]),
            "--not-before", start, "--exp", str(now + lifetime), "--out", child + ".cap")

    def revoke():
        issuer = issuers[-1] + ".key"
        run("revoke", "--issuer-key", issuer, "--target-chain", "leaf.cap",
            "--index", str(len(grants) - 1), "--policy", "policy", "--out", "revoke.bin")
        run("submit-revoke", *caller, "--issuer-key", issuer, "--revocation", "revoke.bin")

    def verify():
        run("checkpoint", *gateway, "--out-anchor", "anchor", "--export-jsonl", "audit.jsonl",
            "--export-sidecar", "audit.sidecar")
        return run("verify-receipt", *deployment, "--jsonl", "audit.jsonl", "--sidecar", "audit.sidecar",
                   "--trusted-history", "history", "--effective-intervals", "intervals",
                   "--anchor", "anchor", "--require-final-anchor")

    return gateway + socket, caller + ["--leaf-key", "leaf.key", "--chain", "leaf.cap"], revoke, verify


@contextmanager
def serve(directory, binary, server_args):
    socket_path = directory / server_args[server_args.index("--socket") + 1]
    server = subprocess.Popen([binary, "serve", *server_args], cwd=directory)
    try:
        for _ in range(250):
            if socket_path.is_socket():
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
