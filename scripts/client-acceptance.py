"""Drive installed MCP clients with synthetic inputs. No cloud model or account required."""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import threading

from demo import ROOT, client_command, client_server, provision, serve

PATH = "src/auth/login.rs"
STEPS = [
    ("read_file", {"path": PATH}, "pub fn login() {}"),
    ("list_directory", {"path": "src/auth"}, "login.rs"),
    ("write_file", {"path": "src/auth/result.txt", "content": "saved"}, "ok"),
    ("read_file", {"path": "src/private.rs"}, "ResourceDenied"),
    ("read_file", {"path": PATH}, "Revoked"),
]
TOOLS = {step[0] for step in STEPS}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def codex(home, env, server, steps, revoke):
    (home / "config.toml").write_text(
        'model_provider = "local_test"\n[model_providers.local_test]\n'
        'name = "local test"\nbase_url = "http://127.0.0.1:1"\nwire_api = "responses"\n'
    )
    with subprocess.Popen(
        [*client_command("codex", server), "app-server"],
        env=env,
        cwd=home,
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as client:

        def rpc(n, method, **params):
            req = dict(method=method, params=params)
            if n:
                req["id"] = n
            print(json.dumps(req), file=client.stdin, flush=True)
            if n:
                for line in client.stdout:
                    reply = json.loads(line)
                    if reply.get("id") == n:
                        return reply
                raise RuntimeError(f"client exited during {method}")

        try:
            rpc(
                1,
                "initialize",
                clientInfo=dict(name="acceptance", version="1"),
                capabilities=dict(experimentalApi=True),
            )
            rpc(None, "initialized")
            tid = rpc(2, "thread/start", ephemeral=True, cwd=str(home))["result"][
                "thread"
            ]["id"]
            status = rpc(3, "mcpServerStatus/list", threadId=tid)
            check(
                any(
                    s["name"] == "capgate" and set(s["tools"]) == TOOLS
                    for s in status["result"]["data"]
                ),
                str(status),
            )
            for i, (name, args, expected) in enumerate(steps):
                if i and steps[i - 1][2] == "ResourceDenied":
                    revoke()
                reply = rpc(
                    i + 4,
                    "mcpServer/tool/call",
                    threadId=tid,
                    server="capgate",
                    tool=name,
                    arguments=args,
                )
                if expected in ("Revoked", "ResourceDenied"):
                    check(
                        expected in str(reply.get("error", reply.get("result", {}))),
                        f"{name}: {reply}",
                    )
                else:
                    text = reply["result"]["content"][0]["text"]
                    check(
                        expected in text and not reply["result"].get("isError"),
                        f"{name}: {reply}",
                    )
                print(name, expected, flush=True)
        finally:
            client.stdin.close()
            try:
                client.wait(timeout=5)
            except subprocess.TimeoutExpired:
                client.kill()


def stream(block):
    # Minimal Messages API response for the local client, without sampling a model.
    usage = dict(input_tokens=10, output_tokens=1)
    msg = dict(
        id="msg_demo",
        type="message",
        role="assistant",
        model="test",
        content=[],
        stop_reason=None,
        stop_sequence=None,
        usage=usage,
    )
    yield dict(type="message_start", message=msg)
    if block:
        delta = dict(type="input_json_delta", partial_json=json.dumps(block["input"]))
        start = dict(block, input={})
    else:
        delta = dict(type="text_delta", text="done")
        start = dict(type="text", text="")
    yield dict(type="content_block_start", index=0, content_block=start)
    yield dict(type="content_block_delta", index=0, delta=delta)
    yield dict(type="content_block_stop", index=0)
    yield dict(
        type="message_delta",
        delta=dict(stop_reason="tool_use" if block else "end_turn", stop_sequence=None),
        usage=usage,
    )
    yield dict(type="message_stop")


def claude(home, env, server, steps, revoke):
    prefix = "mcp__capgate__"
    seen = []
    failures = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                check(self.path.startswith("/v1/messages"), self.path)
                names = {tool["name"] for tool in req["tools"]}
                check(names == {prefix + name for name in TOOLS}, f"tools: {names}")
                i = len(seen)
                if i:
                    result = req["messages"][-1]["content"]
                    name, _, expected = steps[i - 1]
                    check(
                        any(
                            item.get("tool_use_id") == f"toolu_demo_{i - 1}"
                            and item.get("type") == "tool_result"
                            and bool(item.get("is_error"))
                            == (expected in ("ResourceDenied", "Revoked"))
                            and expected in str(item.get("content"))
                            for item in result
                        ),
                        f"{name}: {result}",
                    )
                    print(name, expected, flush=True)
                if i and steps[i - 1][2] == "ResourceDenied":
                    revoke()
                block = None
                if i < len(steps):
                    name, args, _ = steps[i]
                    block = dict(
                        type="tool_use",
                        id=f"toolu_demo_{i}",
                        name=prefix + name,
                        input=args,
                    )
                seen.append(i)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                for event in stream(block):
                    self.wfile.write(
                        f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode()
                    )
            except Exception as error:
                failures.append(str(error))
                self.send_error(400)

    with HTTPServer(("127.0.0.1", 0), Handler) as http:
        threading.Thread(target=http.serve_forever, daemon=True).start()
        try:
            env.update(
                ANTHROPIC_BASE_URL=f"http://127.0.0.1:{http.server_port}",
                ANTHROPIC_API_KEY="local-test",
                CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
                DISABLE_AUTOUPDATER="1",
                ENABLE_TOOL_SEARCH="false",
            )
            result = subprocess.run(
                [
                    *client_command("claude", server),
                    "--bare",
                    "--allowedTools",
                    *sorted(prefix + name for name in TOOLS),
                    "--no-session-persistence",
                    "-p",
                    "Exercise the local MCP example.",
                ],
                cwd=home,
                env=env,
                timeout=45,
                text=True,
                capture_output=True,
            )
            check(
                not failures and not result.returncode and len(seen) == len(steps) + 1,
                str(failures[:1]) + result.stdout[:300] + result.stderr[:300],
            )
        finally:
            http.shutdown()


def exercise(client, binary, directory):
    gateway, proxy, revoke, verify = provision(directory, binary, mask="7")
    server = client_server(directory, binary, proxy)
    with serve(directory, binary, gateway):
        for i, steps in enumerate([STEPS, STEPS[-1:]]):
            home = directory / f"client-{i}"
            home.mkdir()
            env = dict(
                HOME=str(home),
                CODEX_HOME=str(home),
                CLAUDE_CONFIG_DIR=str(home),
                PATH=os.environ["PATH"],
            )
            client(home, env, server, steps, revoke)
        check(
            (directory / "ws/src/auth/result.txt").read_text() == "saved",
            "write failed",
        )
    summary = verify()
    print(summary, flush=True)
    check(
        {
            "allowed=3",
            "denied=3",
            "revoked=1",
            "succeeded=3",
            "pending=0",
            "unknown=0",
            "anchored=true",
            "unanchored_suffix=0",
        }
        <= set(summary.split()),
        "verification mismatch",
    )


def timed_out(*_):
    raise TimeoutError("MCP client did not finish")


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, timed_out)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("clients", nargs="+", choices=("codex", "claude"))
    args = parser.parse_args()
    binary = Path(os.getenv("CAPGATE_BIN", ROOT / "target/debug/capgate")).resolve(
        strict=True
    )
    for name in args.clients:
        subprocess.run([name, "--version"], check=True)
        with tempfile.TemporaryDirectory(prefix="cg-", dir="/tmp") as tmp:
            signal.alarm(100)
            exercise(codex if name == "codex" else claude, binary, Path(tmp).resolve())
            signal.alarm(0)
