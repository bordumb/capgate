"""Break each connection check in a disposable copy and require a test to notice.

Spec 0031 sections 3.1 to 3.3 define the checks.
"""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CHANNEL = Path("crates/capgate-cli/src/enforced_session/channel")

# (property, file, shipped code, broken code)
MUTATIONS = [
    ("never panics", "client_hello.rs",
     "self.0.split_at_checked(len).ok_or(HelloError::Malformed)?", "self.0.split_at(len)"),
    ("bounded first message", "client_hello.rs",
     "len > MAX_CLIENT_HELLO_BYTES", "len > 16 * MAX_CLIENT_HELLO_BYTES"),
    ("bounded request", "request.rs", " || received.len() > MAX_REQUEST_BYTES", ""),
    ("one server name only", "client_hello.rs", "    list.finish()?;\n", ""),
    ("full host names only", "target.rs", "labels.len() >= 2", "!labels.is_empty()"),
    ("exact port", "target.rs", "port == 0 || port.to_string() != raw", "port == 0"),
    ("server name equals the granted host", "endpoint.rs",
     "if name == shared.target.host()", "if name.ends_with(shared.target.host())"),
    ("request equals the granted destination", "endpoint.rs",
     "if requested != shared.target", "if requested.host() != shared.target.host()"),
    ("same answer however bytes are split", "client_hello.rs",
     "message.len() == wanted && take == len", "message.len() == wanted"),
    ("internal IPv4 address", "public_address.rs", "            | (169, 254, _)\n", ""),
    ("embedded internal address", "public_address.rs", " | (0x2002, _) => true", " => true"),
    ("only global unicast IPv6", "public_address.rs",
     "global_unicast && !special", "(global_unicast || a == 0) && !special"),
]


def failing_tests(tree):
    result = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "-p", "capgate-cli", "--bin", "capgate",
         "enforced_session::channel::"],
        cwd=tree, env={**os.environ, "CARGO_TARGET_DIR": str(tree / "target")},
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    failed = [line.split()[1].rsplit("::", 1)[1] for line in result.stdout.splitlines()
              if line.startswith("test ") and line.endswith(" ... FAILED")]
    if "test result:" not in result.stdout or (result.returncode != 0) != bool(failed):
        raise RuntimeError("the tests did not finish\n" + result.stdout[-5000:])
    return failed


def main():
    with tempfile.TemporaryDirectory() as directory:
        tree = Path(directory)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / name, tree / name)
        shutil.copytree(ROOT / "crates", tree / "crates", ignore=shutil.ignore_patterns("target"))
        shutil.copytree(ROOT / "fuzz/corpus", tree / "fuzz/corpus")
        if failed := failing_tests(tree):
            raise RuntimeError(f"unmodified code fails: {failed}")
        print("Unmodified code passes", flush=True)
        missed = []
        for broken, name, before, after in MUTATIONS:
            source = tree / CHANNEL / name
            shipped = source.read_text()
            if shipped.count(before) != 1:
                raise RuntimeError(f"review the mutation point for {broken!r} in {name}")
            source.write_text(shipped.replace(before, after))
            failed = failing_tests(tree)
            source.write_text(shipped)
            print(f"{'Caught' if failed else 'MISSED'}: {broken} ({', '.join(failed)})", flush=True)
            if not failed:
                missed.append(broken)
    if missed:
        sys.exit(f"No test noticed: {', '.join(missed)}")


if __name__ == "__main__":
    main()
