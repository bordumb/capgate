"""Time a synthetic, single-operator CLI workflow with no human wait or network."""
import json
import platform
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent
BINARY = ROOT / "target/debug/capgate-broker-lab"


def terminal(args, expected=0):
    start = time.perf_counter_ns()
    process = subprocess.run(
        [BINARY, *args], capture_output=True, check=False, text=True, env={}
    )
    elapsed = (time.perf_counter_ns() - start) / 1_000_000
    if process.returncode != expected:
        raise SystemExit(f"Unexpected status {process.returncode} for {args[0]} {process.stderr}")
    return elapsed, json.loads(process.stdout) if process.stdout else None


def trial():
    with tempfile.TemporaryDirectory(prefix="capgate-pilot-") as temp:
        lab = Path(temp) / "example"
        terminal(["init", lab])
        elapsed = {}
        elapsed["request"], _ = terminal(
            ["request", lab, "draft", "q91", lab / "draft.json", "Review"]
        )
        elapsed["inspect"], review = terminal(["inspect", lab, "q91"])
        elapsed["approve"], decision = terminal(
            ["vote", lab, "q91", "owner", "approve", review["review_digest"]]
        )
        elapsed["install"], activation = terminal(["install", lab, "q91"])
        elapsed["dispatch_with_lost_reply"], result = terminal(
            ["use", lab, "q91", "publish", "1", "--drop-reply"], expected=1
        )
        elapsed["reconcile"], receipt = terminal(["reconcile", lab, "publish"])
        if (decision, activation, result["code"], receipt["status"]) != (
            "Approved", "Active", -32006, "Succeeded"
        ):
            raise SystemExit("Expected a single lost reply resolved by provider lookup")
        return elapsed


if __name__ == "__main__":
    samples = [trial() for _ in range(5)]
    print(platform.system(), platform.machine(), "5 trials, median milliseconds")
    for event in samples[0]:
        print(event, round(statistics.median(row[event] for row in samples), 1))
