"""Time file access inside a protected session. Linux only, with /dev/fuse.

    python3 scripts/verification/benchmark_session_files.py target/release/capgate

Prints the median time of each operation, a search over many files, and how one
read slows down as the project's audit file grows.

Capgate keeps its files in the account's home whatever HOME says. So this refuses to run
if the account already uses Capgate, and removes what it created. A container is best.
"""

import argparse
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import tempfile


INSIDE = r"""
import json, os, sys, time
from statistics import median

rounds, files, history = map(int, sys.argv[1:])

def timed(work):
    start = time.monotonic()
    value = work()
    return (time.monotonic() - start) * 1000, value

samples = {name: [] for name in ("stat", "open", "read", "list")}
for _ in range(rounds):
    samples["stat"].append(timed(lambda: os.stat("src/0.txt"))[0])
    elapsed, fd = timed(lambda: os.open("src/0.txt", os.O_RDONLY))
    samples["open"].append(elapsed)
    samples["read"].append(timed(lambda: os.pread(fd, 64, 0))[0])
    os.close(fd)
    samples["list"].append(timed(lambda: os.listdir("src"))[0])

def search():
    return sum(b"needle" in open(f"src/{n}.txt", "rb").read() for n in range(files))

search_ms, found = timed(search)
assert found == files, found

fd = os.open("src/0.txt", os.O_RDONLY)
reads = [timed(lambda: os.pread(fd, 64, 0))[0] for _ in range(history)]
print(json.dumps({
    "median_ms": {name: round(median(times), 1) for name, times in samples.items()},
    "search_ms_per_file": round(search_ms / files, 1),
    "read_ms_first_20": round(median(reads[:20]), 1),
    "read_ms_last_20": round(median(reads[-20:]), 1),
}))
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capgate", type=Path, help="release build of the capgate binary")
    parser.add_argument("--rounds", type=int, default=9)
    parser.add_argument("--files", type=int, default=50, help="files to search")
    parser.add_argument("--history", type=int, default=400, help="reads used to grow the history")
    args = parser.parse_args()
    if min(args.rounds, args.files, args.history) < 1:
        parser.error("every count must be at least 1")
    capgate = args.capgate.resolve(strict=True)
    state = Path(pwd.getpwuid(os.geteuid()).pw_dir, ".capgate")
    if os.path.lexists(state):
        parser.error(f"{state} exists: use an account that has never run Capgate")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            print(json.dumps(measure(capgate, Path(tmp), state, args), indent=2))
    finally:
        shutil.rmtree(state, ignore_errors=True)


def measure(capgate: Path, project: Path, state: Path, args: argparse.Namespace) -> dict:
    (project / "src").mkdir()
    for number in range(args.files):
        (project / f"src/{number}.txt").write_text(f"{number} needle\n")
    subprocess.run([capgate, "init", "--mode", "enforced"], cwd=project, check=True,
                   stdout=subprocess.DEVNULL)
    result = subprocess.run(
        [capgate, "run", "--allow", "src", "--", "python3", "-c", INSIDE,
         str(args.rounds), str(args.files), str(args.history)],
        cwd=project, check=True, stdout=subprocess.PIPE, text=True)
    line = next(line for line in result.stdout.splitlines() if line.startswith("{"))
    audit = sum(path.stat().st_size for path in state.rglob("audit.jsonl"))
    return json.loads(line) | {"audit_file_mb": round(audit / 1e6, 1)}


if __name__ == "__main__":
    main()
