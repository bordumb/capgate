#!/usr/bin/env python3
"""Wait for the full CI workflow to pass on one exact commit. Fail closed otherwise."""

import argparse
import enum
import json
import subprocess
import sys
import time

WORKFLOW = "ci.yml"
DEFAULT_BRANCH = "main"


class Verdict(enum.Enum):
    PASSED = "passed"
    FAILED = "failed"
    RUNNING = "running"
    MISSING = "missing"


def tests_exact_commit(run, sha):
    # A pull_request run reports the branch head but tests a merge commit, so
    # it says nothing about the tree being released.
    if run["head_sha"] != sha:
        return False
    if run["event"] == "push":
        return run["head_branch"] == DEFAULT_BRANCH
    return run["event"] == "workflow_dispatch"


def decide(runs, sha):
    # A newer push to main can replace a waiting run. A cancelled run is no evidence.
    usable = [
        run
        for run in runs
        if tests_exact_commit(run, sha) and run["conclusion"] != "cancelled"
    ]
    if not usable:
        return Verdict.MISSING, None
    newest = max(usable, key=lambda run: run["run_number"])
    if newest["status"] != "completed":
        return Verdict.RUNNING, newest
    if newest["conclusion"] == "success":
        return Verdict.PASSED, newest
    return Verdict.FAILED, newest


def fetch_runs(repo, sha):
    path = f"repos/{repo}/actions/workflows/{WORKFLOW}/runs?head_sha={sha}&per_page=100"
    return json.loads(subprocess.check_output(["gh", "api", path], text=True))[
        "workflow_runs"
    ]


def wait_for_ci(fetch, sha, timeout, grace, interval, clock=time.monotonic, sleep=time.sleep):
    start = last_seen = clock()
    while True:
        try:
            verdict, run = decide(fetch(), sha)
        except (subprocess.CalledProcessError, json.JSONDecodeError) as error:
            print(f"Could not read CI runs, retrying: {error}", file=sys.stderr)
            verdict, run = None, None
        now = clock()
        if verdict is Verdict.PASSED:
            print(f"CI passed for {sha}: {run['html_url']}")
            return True
        if verdict is Verdict.FAILED:
            print(f"CI ended as {run['conclusion']} for {sha}: {run['html_url']}", file=sys.stderr)
            return False
        if verdict is not Verdict.MISSING:
            last_seen = now
        elif now - last_seen >= grace:
            print(f"No CI run tested {sha}.", file=sys.stderr)
            return False
        if now - start >= timeout:
            print(f"CI did not finish for {sha} within {timeout} seconds.", file=sys.stderr)
            return False
        if verdict is not None:
            print(f"CI is {verdict.value} for {sha}, waiting.", flush=True)
        sleep(interval)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--ref", required=True, help="tag or branch to name in the recovery command")
    parser.add_argument("--timeout", type=int, default=3000)
    parser.add_argument("--grace", type=int, default=300)
    parser.add_argument("--interval", type=int, default=20)
    args = parser.parse_args()
    if not wait_for_ci(
        lambda: fetch_runs(args.repo, args.sha),
        args.sha,
        args.timeout,
        args.grace,
        args.interval,
    ):
        sys.exit(
            "Nothing was published. Get CI passing on this commit with\n"
            f"  gh workflow run {WORKFLOW} --ref {args.ref}\n"
            "then re-run the failed release jobs."
        )


if __name__ == "__main__":
    main()
