"""Codex app-server connection shared by the demo and MCP checks."""

from contextlib import contextmanager
import json
import subprocess
import threading


@contextmanager
def app_server(command, home, *, env=None, timeout=60, quiet=False):
    with subprocess.Popen(
        [*command, "app-server"],
        env=env,
        cwd=home,
        text=True,
        stderr=subprocess.DEVNULL if quiet else None,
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

        timer = threading.Timer(timeout, client.kill)
        timer.start()
        try:
            rpc(
                1,
                "initialize",
                clientInfo=dict(name="acceptance", version="1"),
                capabilities=dict(experimentalApi=True),
            )
            rpc(None, "initialized")
            yield rpc
        finally:
            timer.cancel()
            client.stdin.close()
            try:
                client.wait(timeout=5)
            except subprocess.TimeoutExpired:
                client.kill()


def session_model(directory):
    """Prefer a configured catalog model, then the advertised default. No model turn."""
    try:
        with app_server(["codex"], directory, timeout=15, quiet=True) as rpc:
            models = rpc(2, "model/list")["result"]["data"]
            configured = rpc(3, "config/read")["result"]["config"].get("model")
            return select_model(models, configured)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError) as error:
        raise SystemExit(
            "Could not select an available Codex model. Use /model in Codex and rerun with --model NAME."
        ) from error


def select_model(models, configured):
    available = {m["model"] for m in models if m.get("model") and not m.get("hidden")}
    if configured in available:
        return configured
    for model in models:
        if model.get("isDefault") and model.get("model") in available:
            return model["model"]
    raise ValueError("No available default model")
