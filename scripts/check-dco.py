#!/usr/bin/env python3
"""Check author sign-offs on commits introduced by a push or pull request."""

import argparse
import subprocess
import sys

# The existing history predates the policy. Never manufacture retroactive sign-offs.
PRE_DCO = "cb8ae7b7d15c15dce9f6f1bc83f5bf3c305a6e4a"


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def commit(ref):
    return git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()


def check(base, head):
    if git("rev-parse", "--is-shallow-repository").strip() != "false":
        sys.exit("DCO requires complete history. Fetch with git fetch --unshallow.")

    revisions = [commit(head)]
    if base and base != "0" * 40:
        revisions.append("^" + commit(base))
    # A fork or a rewritten branch may not contain the original baseline.
    if subprocess.run(["git", "cat-file", "-e", PRE_DCO]).returncode == 0:
        revisions.append("^" + PRE_DCO)

    # Git parses the final trailer block. A line in the body is insufficient.
    fmt = "%H%x00%an <%ae>%x00%(trailers:key=Signed-off-by,valueonly,separator=%x0a)"
    log = git("log", "--no-merges", "-z", "--format=" + fmt, *revisions, "--")
    fields = log.split("\0")
    if fields.pop() or len(fields) % 3:
        sys.exit("Unexpected git log output")
    failures = []
    for i in range(0, len(fields), 3):
        sha, author, trailers = fields[i : i + 3]
        if author.endswith(" <>") or author not in trailers.split("\n"):
            failures.append(sha)
    if failures:
        for sha in failures:
            print(
                f"{sha}: missing Signed-off-by trailer matching the author",
                file=sys.stderr,
            )
        sys.exit(
            "See CONTRIBUTING.md for DCO certification and correction instructions."
        )
    print(f"DCO checked {len(fields) // 3} non-merge commits.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base", help="exclude commits already reachable from this revision"
    )
    parser.add_argument("--head", default="HEAD")
    args = parser.parse_args()
    check(args.base, args.head)
