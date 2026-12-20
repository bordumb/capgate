"""Measure the real log-head SQL separately from action history, using synthetic rows."""
import argparse
from pathlib import Path
import re
import sqlite3
import subprocess
from time import perf_counter_ns


ROOT = Path(__file__).resolve().parents[2]


def source(revision, path):
    return subprocess.check_output(
        ["git", "show", f"{revision}:crates/capgate-runtime/src/{path}"],
        cwd=ROOT, text=True,
    )


def measure(revision, require_bounded):
    state = source(revision, "state.rs")
    schema = state.split('const SCHEMA_SQL: &str = r#"', 1)[1].split('"#;', 1)[0]
    log = source(revision, "state/log.rs")
    sql = re.search(r'"(SELECT policy_bytes, trust_bytes FROM epochs WHERE policy_digest = [^"]+)"', log)[1]
    indexes = re.findall(r'CREATE INDEX IF NOT EXISTS [^;]+ ON epochs\([^;]+?\);', state)
    print(f"revision={revision} sqlite={sqlite3.sqlite_version}")
    for size in (100, 1000, 10000):
        db = sqlite3.connect(":memory:")
        db.executescript(schema)
        db.executemany("INSERT INTO epochs VALUES(?,?,?,?)",
                       ((n, b"policy", b"trust", n.to_bytes(64, "little")) for n in range(1, size + 1)))
        for index in indexes:
            db.execute(index)
        key = (size.to_bytes(64, "little"),)
        plan = db.execute("EXPLAIN QUERY PLAN " + sql, key).fetchone()[3]
        steps = 0

        def count():
            nonlocal steps
            steps += 1
            return 0

        db.set_progress_handler(count, 1)
        assert db.execute(sql, key).fetchall() == [(b"policy", b"trust")]
        db.set_progress_handler(None, 0)
        samples = []
        for _ in range(100):
            start = perf_counter_ns()
            db.execute(sql, key).fetchall()
            samples.append(perf_counter_ns() - start)
        samples.sort()
        print(f"epochs={size} median_ns={samples[49]} p95_ns={samples[94]} steps={steps} plan={plan}")
        if require_bounded and ("SEARCH epochs" not in plan or steps > 100):
            raise SystemExit("log head lookup is not indexed")
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", nargs="?", default="HEAD")
    parser.add_argument("--require-bounded", action="store_true")
    args = parser.parse_args()
    measure(args.revision, args.require_bounded)
