#!/usr/bin/env python3
"""Compare one-shot CPGE Stage 1 and Stage 2 implementations and NIST CAVP SHA-512/384 vectors.
The Rust projection confers no proof."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from cases import ACTION, ACTION_V2, REVOKE, ROOT, SOURCE, Case, cases, edit, fixed, word

HERE = Path(__file__).resolve().parent
CLAUSE = re.compile(
    r"^\s*(?:#\[total\]|#!\[.*\]|(?:always io|ensures(?: io)?|requires(?: [a-z_]+)?|spec) \{ .* \})$"
)

# Official FIPS 180-4 / RFC 6234 / NIST CAVP known-answer test vectors.
CAVP_VECTORS = (
    (
        b"",
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
    ),
    (
        b"abc",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    ),
    (
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
    ),
)


def rustc(*args):
    subprocess.run(
        ["rustc", "--edition=2024", "-Dwarnings", "-Coverflow-checks=yes", *args],
        check=True,
    )


def strip_rt_lines(path):
    return [
        line for line in path.read_text().splitlines() if not CLAUSE.fullmatch(line)
    ]


def build(work):
    library = work / "libcapgate_protocol.rlib"
    rustc(
        "--crate-type=rlib",
        "--crate-name=capgate_protocol",
        ROOT / "crates/capgate-protocol/src/lib.rs",
        "-o",
        library,
    )
    rustc(
        "--extern",
        f"capgate_protocol={library}",
        HERE / "oracle.rs",
        "-o",
        work / "oracle",
    )

    # Strip one-line non-executable contracts. Never substitute a Rust policy body.
    for source in SOURCE.glob("*.rt"):
        lines = strip_rt_lines(source)
        if source.stem == "main":
            for name in ("use std::io;", "use std::os::linux;"):
                lines.remove(name)
            lines[lines.index("fn main() -> u8")] = "fn exchange() -> u8"
            lines.append((HERE / "io_projection.rs").read_text())
        elif source.stem == "stage2_main":
            for name in (
                "use std::io;",
                "use std::os::linux;",
                "mod policy;",
                "mod resource;",
                "mod sha512;",
                "mod stage2;",
                "mod wire;",
            ):
                lines.remove(name)
            lines[lines.index("fn main() -> u8")] = (
                "use stage2_lib::stage2;\nfn exchange() -> u8"
            )
            lines.append((HERE / "io_projection.rs").read_text())
        (work / (source.stem + ".rs")).write_text("\n".join(lines))

    rustc(work / "main.rs", "-o", work / "projection")

    # Build Stage 2 pure-Rattle projection library + CAVP + batch + one-shot binaries.
    (work / "stage2_lib.rs").write_text(
        "pub mod policy;\npub mod resource;\npub mod wire;\npub mod sha512;\npub mod stage2;\n"
    )
    stage2_rlib = work / "libstage2_lib.rlib"
    rustc(
        "--crate-type=rlib",
        "--crate-name=stage2_lib",
        work / "stage2_lib.rs",
        "-o",
        stage2_rlib,
    )
    rustc(
        "--extern",
        f"stage2_lib={stage2_rlib}",
        HERE / "cavp_driver.rs",
        "-o",
        work / "cavp_driver",
    )
    rustc(
        "--extern",
        f"stage2_lib={stage2_rlib}",
        HERE / "stage2_batch.rs",
        "-o",
        work / "stage2_batch",
    )
    rustc(
        "--extern",
        f"stage2_lib={stage2_rlib}",
        work / "stage2_main.rs",
        "-o",
        work / "stage2_projection",
    )


def run(command, case, schedule=""):
    result = subprocess.run(
        command,
        input=case.request,
        capture_output=True,
        timeout=10,
        env={**os.environ, "CPGE_SCHEDULE": schedule},
    )
    if result.returncode not in (0, 1) or (result.stderr and not schedule):
        raise RuntimeError(
            f"{case.name} {command} exit {result.returncode} {result.stderr[:500]!r}"
        )
    if not schedule and (result.returncode, len(result.stdout)) not in (
        (1, 0),
        (0, 140),
    ):
        raise RuntimeError(f"{case.name} {command} unexpected response shape")
    return result


def check(case, runners):
    reference = run(runners["Rust"], case)
    expected = reference.stdout
    if isinstance(case.expected, int):
        if not expected or expected[19] != case.expected:
            raise ValueError(
                f"{case.name} Rust disagrees with expected reason {case.expected}, got {expected[19] if expected else None}"
            )
    elif case.expected is not None and expected != case.expected:
        raise ValueError(f"{case.name} Rust disagrees with fixed fixture")
    for name, command in runners.items():
        if name == "Rust":
            continue
        result = run(command, case)
        if (result.returncode, result.stdout) != (reference.returncode, expected):
            raise ValueError(f"{case.name} {name} differs from Rust")
    return expected


def history(runners):
    # Feed the committed sequence and separate target latch into fresh processes (v1).
    seq = bytes(8)
    revoked = 0
    for order, reason in [(1, 0), (1, 3), (2, 0), (None, 9), (3, 2), (None, 9), (3, 2)]:
        if order is None:
            request = edit(REVOKE, (7, revoked), (8, revoked))
            reply = check(Case("revoke", request, reason), runners)
            revoked = reply[28]
        else:
            request = edit(ACTION, (16, seq), (24, revoked), (32, word(order)))
            reply = check(Case(f"sequence-{order}", request, reason), runners)
            seq = reply[20:28]
    if seq != word(2) or revoked != 1:
        raise ValueError("history end state")

    # Multi-step v2 history tracking per-leaf sequence AND cumulative hop quota usage.
    v2_seq = bytes(8)
    v2_rev = 0
    used_leaf = 46
    for step_name, proposed, cost0, expected_reason in (
        ("v2-hist-allow-1", 1, 4, 0),
        ("v2-hist-quota-exceeded", 2, 1, 10),
        ("v2-hist-zero-cost-allow", 2, 0, 0),
        ("v2-hist-replay", 2, 0, 3),
    ):
        req = edit(
            ACTION_V2,
            (10, v2_rev),
            (24, v2_seq),
            (32, word(proposed)),
            (48, word(cost0)),
            (5968 + 16, word(used_leaf)),
        )
        rep = check(Case(step_name, req, expected_reason), runners)
        v2_seq = rep[20:28]
        v2_rev = rep[28]
        if expected_reason == 0:
            used_leaf += cost0
    rev_reply = check(Case("v2-hist-revoke", edit(REVOKE, (7, 0), (8, 0)), 9), runners)
    v2_rev = rev_reply[28]
    post_rev = edit(
        ACTION_V2,
        (10, v2_rev),
        (24, v2_seq),
        (32, word(3)),
        (48, word(0)),
        (5968 + 16, word(used_leaf)),
    )
    rep_rev = check(Case("v2-hist-after-revoke", post_rev, 2), runners)
    if rep_rev[20:28] != word(2) or rep_rev[28] != 1 or used_leaf != 50:
        raise ValueError("v2 history end state")


def traces(projection):
    fixed_by_name = {c.name: c for c in fixed()}
    trace_cases = [
        fixed_by_name["allow"],
        fixed_by_name["ack"],
        fixed_by_name["v2-allow-fs"],
    ]
    for case in trace_cases:
        for schedule in ("fragment", "read-error", "zero", "write-error"):
            result = run(projection, case, schedule)
            steps = []
            if schedule == "fragment":
                for count in (12, len(case.request) - 12):
                    for i in range(count, 0, -1):
                        if len(steps) in (0, 2):
                            steps.append(f"read 0 {i} -4")
                        steps.append(f"read 0 {i} 1")
                steps.append("read 0 1 0")
                for i in range(140, 0, -1):
                    if i in (140, 139):
                        steps.append(f"write 1 {i} -4")
                    steps.append(f"write 1 {i} 1")
                expected = (0, case.expected)
            else:
                n = len(case.request) - 12
                steps = ["read 0 12 12"]
                if schedule == "read-error":
                    steps.append(f"read 0 {n} -5")
                else:
                    steps.extend([f"read 0 {n} {n}", "read 0 1 0"])
                    steps.extend(
                        ["write 1 140 0"]
                        if schedule == "zero"
                        else ["write 1 140 1", "write 1 139 -5"]
                    )
                expected = (1, case.expected[:1] if schedule == "write-error" else b"")
            if (
                result.returncode,
                result.stdout,
            ) != expected or result.stderr.decode().splitlines() != steps:
                raise ValueError(f"{case.name} {schedule} unexpected transfer trace")


def implementation_controls(work):
    # Each edit must compile and change an observed response at the expected
    # field. A panic or parse error is a broken test, never a successful control.
    fixed_by_name = {c.name: c for c in fixed()}
    allow = fixed_by_name["allow"]
    ack = fixed_by_name["ack"]
    v2_dropped = fixed_by_name["v2-dropped-parent-exclude"]
    v2_overflow = fixed_by_name["v2-quota-overflow"]
    controls = (
        ("wire", "prefix(bytes, b'A')", "prefix(bytes, b'B')", allow, 19, 1),
        ("resource", "!= b'/'", "!= b'.'", allow, 19, 8),
        ("policy", "proposed == previous + 1", "proposed == previous", allow, 19, 3),
        ("wire", "reply[28] = 1", "reply[28] = 0", ack, 28, 0),
        (
            "wire",
            "44, bytes, 1456, 64",
            "44, bytes, 1520, 64",
            allow,
            44,
            ACTION[12 + 1520],
        ),
        (
            "resource",
            "&& none_contain(bytes, c_ex, c_cnt, p_slot)",
            "&& false",
            v2_dropped,
            19,
            0,
        ),
        (
            "policy",
            "cost <= pc && used <= tot && cost <= tot - used",
            "cost <= pc && used.wrapping_add(cost) <= tot",
            v2_overflow,
            19,
            0,
        ),
        ("main", "if count == -4", "if count == -5", allow, None, None),
    )
    for module, old, new, case, offset, value in controls:
        path = work / (module + ".rs")
        original = path.read_text()
        if original.count(old) != 1:
            raise RuntimeError(f"{module} mutation target changed")
        path.write_text(original.replace(old, new))
        try:
            rustc(work / "main.rs", "-o", work / "mutated")
            if offset is None:
                result = run([work / "mutated"], case, "fragment")
                detected = (
                    result.returncode,
                    result.stdout,
                    result.stderr.splitlines(),
                ) == (1, b"", [b"read 0 12 -4"])
            else:
                result = run([work / "mutated"], case)
                detected = (
                    result.returncode == 0
                    and result.stdout[offset] == value != case.expected[offset]
                )
            if not detected:
                raise ValueError(
                    f"expected behavioral difference for {module} mutation {new}"
                )
        finally:
            path.write_text(original)


def cavp_and_sha512_checks(work):
    """Independently cross-check sha512.rt against NIST CAVP/RFC 6234 vectors and Python hashlib."""
    proc = subprocess.Popen(
        [work / "cavp_driver"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def query(op, meta, msg, out_len):
        proc.stdin.write(bytes([op]) + struct.pack("<I", len(msg)) + meta + msg)
        proc.stdin.flush()
        out = proc.stdout.read(out_len)
        if len(out) != out_len:
            raise RuntimeError(f"cavp_driver short read: {len(out)} != {out_len}")
        return out

    checked = 0
    for msg, exp512_hex, exp384_hex in CAVP_VECTORS:
        got512 = query(1, b"", msg, 64)
        if got512 != bytes.fromhex(exp512_hex) or got512 != hashlib.sha512(msg).digest():
            raise ValueError(f"SHA-512 CAVP mismatch on {msg!r}")
        got384 = query(2, b"", msg, 64)
        exp384 = bytes.fromhex(exp384_hex) + bytes(16)
        if got384 != exp384 or got384[:48] != hashlib.sha384(msg).digest():
            raise ValueError(f"SHA-384 CAVP mismatch on {msg!r}")
        checked += 2

    for length in (0, 1, 111, 112, 127, 128, 129, 239, 240, 255, 256, 4096, 50000):
        msg = bytes((i * 29 + 13) & 0xFF for i in range(length))
        if query(1, b"", msg, 64) != hashlib.sha512(msg).digest():
            raise ValueError(f"SHA-512 boundary mismatch at {length}")
        if query(2, b"", msg, 64) != hashlib.sha384(msg).digest() + bytes(16):
            raise ValueError(f"SHA-384 boundary mismatch at {length}")
        for suite in (1, 2, 3, 4, 5):
            dom = 19 if length >= 4096 else 4
            tx = (
                b"capgate/v1"
                + bytes([suite, dom])
                + struct.pack("<I", 11)
                + b"capgate/v1"
                + bytes([dom])
                + struct.pack("<Q", len(msg))
                + msg
            )
            expected = (
                hashlib.sha384(tx).digest() + bytes(16)
                if suite == 2
                else hashlib.sha512(tx).digest()
            )
            if query(3, bytes([suite, dom]), msg, 64) != expected:
                raise ValueError(f"transcript_digest_slot mismatch suite={suite} len={length}")
        checked += 7

    proc.stdin.close()
    if proc.wait(timeout=10) != 0:
        raise RuntimeError("cavp_driver exited non-zero")

    # Compiled sha512.rt negative control: mutating the 0x80 padding byte MUST change SHA-512("")!
    sha_path = work / "sha512.rs"
    orig = sha_path.read_text()
    target = "buf[cur] = 0x80;"
    if orig.count(target) != 1:
        raise RuntimeError("sha512.rt 0x80 mutation target changed")
    sha_path.write_text(orig.replace(target, "buf[cur] = 0x81;"))
    try:
        mut_rlib = work / "libstage2_mut.rlib"
        rustc(
            "--crate-type=rlib",
            "--crate-name=stage2_lib",
            work / "stage2_lib.rs",
            "-o",
            mut_rlib,
        )
        rustc(
            "--extern",
            f"stage2_lib={mut_rlib}",
            HERE / "cavp_driver.rs",
            "-o",
            work / "cavp_mut",
        )
        mut_out = subprocess.check_output(
            [work / "cavp_mut"], input=b"\x01\x00\x00\x00\x00", timeout=10
        )
        if mut_out == hashlib.sha512(b"").digest():
            raise ValueError("mutating sha512.rt 0x80 padding marker had no effect")
    finally:
        sha_path.write_text(orig)
    print(f"NIST CAVP / RFC 6234 SHA-512 & SHA-384 parity passed ({checked} digest checks + padding mutation control).")


def stage2_differential(work):
    """Run >= 2,000 Stage 2 (kind 4 -> 5) differential exchanges + Rust sha2 CAVP checks."""
    env = {
        **os.environ,
        "CAPGATE_STAGE2_CAVP": str(work / "cavp_driver"),
        "CAPGATE_STAGE2_BATCH": str(work / "stage2_batch"),
        "CAPGATE_STAGE2_PROJECTION": str(work / "stage2_projection"),
    }
    subprocess.run(
        [
            "cargo",
            "test",
            "--locked",
            "-p",
            "capgate-crypto",
            "--test",
            "stage2_differential",
            "--",
            "--nocapture",
        ],
        cwd=ROOT,
        env=env,
        check=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--o3", type=Path)
    parser.add_argument(
        "--model-runner",
        type=Path,
        help="adapter executable accepting the O3 ELF as argv[1] and CPGE on stdin",
    )
    parser.add_argument(
        "--stage1-only",
        action="store_true",
        help="run only Stage 1 CPGE comparison (for Stage 1 ELF-only runners)",
    )
    parser.add_argument(
        "--skip-stage2-cargo-test",
        action="store_true",
        help="skip cargo test -p capgate-crypto --test stage2_differential when already run in workspace suite",
    )
    args = parser.parse_args()
    artifacts = [args.baseline, args.o3, args.model_runner]
    if any(artifacts) and not all(artifacts):
        parser.error("supply --baseline, --o3 and --model-runner together")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        build(work)
        runners = {"Rust": [work / "oracle"], "projection": [work / "projection"]}
        if all(artifacts):
            baseline, o3, adapter = [path.resolve(strict=True) for path in artifacts]
            if (
                len(
                    {
                        (p.stat().st_dev, p.stat().st_ino)
                        for p in (baseline, o3, adapter)
                    }
                )
                != 3
            ):
                parser.error("each runner needs its own artifact")
            runners.update(baseline=[baseline], o3=[o3], model=[adapter, o3])
        implementation_controls(work)
        print(
            "Eight compiled projection mutations detected at their expected boundaries."
        )
        count = 0
        for case in cases():
            check(case, runners)
            count += 1
        history(runners)
        traces(runners["projection"])
        print(f"{', '.join(runners)} agree on {count} exchanges and 13 history steps.")
        print("Twelve scripted transfer traces passed on the Rust projection only.")
        if not args.stage1_only:
            cavp_and_sha512_checks(work)
            if not args.skip_stage2_cargo_test:
                stage2_differential(work)


if __name__ == "__main__":
    main()
