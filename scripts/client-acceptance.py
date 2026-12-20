"""Drive installed MCP clients with synthetic inputs. No cloud model or account required."""

import argparse
import json
import os
import signal
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from client_session import (
    CONTROL,
    LOGIN,
    PRIVATE,
    check_codex_shell,
    permission_denied,
    prepare,
)
from codex_session import app_server
from demo import ROOT, serve
from grant_policy import DEFAULT_POLICY, load_grants

STEPS = [
    ("read_file", {"path": LOGIN}, "pub fn login() {}"),
    ("list_directory", {"path": "src/auth"}, "login.rs"),
    ("write_file", {"path": "src/auth/result.txt", "content": "saved"}, "ok"),
    ("read_file", {"path": PRIVATE}, "ResourceDenied"),
    ("read_file", {"path": LOGIN}, "Revoked"),
]
TOOLS = {step[0] for step in STEPS}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def codex(home, env, session, steps, revoke):
    # Direct mcpServer/tool/call skips Codex's model-facing approval logic.
    # Issue real turns against an isolated loopback Responses API fixture.
    seen = []
    approvals = []
    errors = []

    def confirm_write(request):
        params = request["params"]
        meta = params.get("_meta", {})
        name, args, _ = steps[len(seen) - 1]
        check(
            request["method"] == "mcpServer/elicitation/request"
            and params["serverName"] == "capgate"
            and meta.get("codex_approval_kind") == "mcp_tool_call"
            and name == "write_file"
            and meta.get("tool_params") == args
            and not approvals,
            f"Unexpected approval for {name}",
        )
        approvals.append(name)
        return {"action": "accept", "content": {}}

    class Responses(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                check(self.path == "/responses", self.path)
                i = len(seen)
                if i:
                    name, _, expected = steps[i - 1]
                    output = next(
                        item["output"]
                        for item in req["input"]
                        if item.get("type") == "function_call_output"
                        and item["call_id"] == f"call_{i - 1}"
                    )
                    check(expected in str(output), f"{name}: {output}")
                    print(name, expected, flush=True)
                    if expected == "ResourceDenied":
                        revoke()
                if i < len(steps):
                    name, args, _ = steps[i]
                    item = dict(
                        type="function_call",
                        namespace="mcp__capgate",
                        name=name,
                        arguments=json.dumps(args),
                        call_id=f"call_{i}",
                        id=f"fc_{i}",
                    )
                else:
                    item = dict(
                        type="message",
                        role="assistant",
                        id="msg_end",
                        content=[dict(type="output_text", text="done")],
                    )
                seen.append(i)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()

                def emit(event, **data):
                    payload = json.dumps(dict(type="response." + event, **data))
                    self.wfile.write(f"data: {payload}\n\n".encode())

                emit("created", response=dict(id=f"resp_{i}", status="in_progress"))
                emit("output_item.added", item=item, output_index=0)
                emit("output_item.done", item=item, output_index=0)
                emit(
                    "completed",
                    response=dict(id=f"resp_{i}", status="completed", output=[item]),
                )
            except Exception as error:
                errors.append(str(error))
                self.send_error(400)

    with HTTPServer(("127.0.0.1", 0), Responses) as http:
        threading.Thread(target=http.serve_forever, daemon=True).start()
        try:
            (home / "config.toml").write_text(
                'model_provider = "local_test"\n[model_providers.local_test]\n'
                f'name = "local test"\nbase_url = "http://127.0.0.1:{http.server_port}"\nwire_api = "responses"\n'
            )
            with app_server(session.command("codex"), home, env=env) as rpc:
                check_codex_shell(rpc, home, session.probes())
                start = rpc(2, "thread/start", ephemeral=True, cwd=str(home))["result"]
                policy = start["approvalPolicy"]["granular"]
                check(
                    not policy["sandbox_approval"]
                    and not policy["request_permissions"],
                    policy,
                )
                tid = start["thread"]["id"]
                status = rpc(3, "mcpServerStatus/list", threadId=tid)
                check(
                    any(
                        s["name"] == "capgate" and set(s["tools"]) == TOOLS
                        for s in status["result"]["data"]
                    ),
                    str(status),
                )
                turn = rpc(
                    4,
                    "turn/start",
                    threadId=tid,
                    finish_turn=confirm_write,
                    input=[dict(type="text", text="Exercise the local MCP example.")],
                )
                check(
                    not errors
                    and turn.get("status") == "completed"
                    and len(seen) == len(steps) + 1,
                    errors or turn.get("error") or "incomplete tool sequence",
                )
                check(
                    approvals == [name for name, _, _ in steps if name == "write_file"],
                    f"Unexpected approval sequence: {approvals}",
                )
                check_codex_shell(rpc, home, [(LOGIN, False)])
        finally:
            http.shutdown()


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


def claude(home, env, session, steps, revoke):
    prefix = "mcp__capgate__"
    native = [
        ("Bash", {"command": f"cat {path}"}, CONTROL if allowed else "blocked")
        for path, allowed in session.probes()
    ]
    steps = [*native, *steps, ("Bash", {"command": f"cat {LOGIN}"}, "blocked")]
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
                check(
                    {n for n in names if n.startswith(prefix)}
                    == {prefix + name for name in TOOLS}
                    and {"Read", "Bash"} <= names,
                    f"tools: {names}",
                )
                i = len(seen)
                if i:
                    result = req["messages"][-1]["content"]
                    name, args, expected = steps[i - 1]
                    item = next(
                        x
                        for x in result
                        if x.get("type") == "tool_result"
                        and x.get("tool_use_id") == f"toolu_demo_{i - 1}"
                    )
                    content = str(item.get("content"))
                    denied = expected in ("ResourceDenied", "Revoked", "blocked")
                    if expected == "blocked":
                        matched = permission_denied(
                            args["command"].removeprefix("cat "), content
                        )
                    else:
                        matched = expected in content
                    check(
                        matched and bool(item.get("is_error")) == denied,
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
                        name=name if name == "Bash" else prefix + name,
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
                    *session.command("claude"),
                    "--bare",
                    "--allowedTools",
                    "Bash",
                    *sorted(prefix + name for name in TOOLS),
                    "--no-session-persistence",
                    "-p",
                    "Exercise the local MCP example.",
                ],
                cwd=home,
                env=env,
                timeout=65,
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
    session, gateway, revoke, verify = prepare(
        directory, binary, load_grants(DEFAULT_POLICY, "developer")
    )
    with serve(session.protected, binary, gateway):
        for i, steps in enumerate([STEPS, STEPS[-1:]]):
            home = directory / f"client-{i}"
            session.workspace(home)
            env = dict(
                HOME=str(home),
                CODEX_HOME=str(home),
                CLAUDE_CONFIG_DIR=str(home),
                PATH=os.environ["PATH"],
            )
            client(home, env, session, steps, revoke)
        check(
            (session.protected / "ws/src/auth/result.txt").read_text() == "saved",
            "write failed",
        )
    summary = verify()
    print(summary, flush=True)
    check(
        {
            "VERIFIED",
            "records=14",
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
