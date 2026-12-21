"""Deterministic CPGE exchanges. No signing keys, execution, or network access."""

from dataclasses import dataclass
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "core/evaluator/src"
VECTORS = json.loads((ROOT / "docs/vectors/v1.json").read_text())
ACTION = bytes.fromhex(VECTORS["request"])
REVOKE = bytes.fromhex(VECTORS["revoke"])
MAX = (1 << 64) - 1


@dataclass(frozen=True)
class Case:
    name: str
    request: bytes
    # An empty byte string means framing failure, None means use the Rust oracle.
    expected: bytes | int | None = None


def edit(request, *changes):
    """Patch fields at payload-relative offsets."""
    result = bytearray(request)
    for offset, value in changes:
        chunk = bytes([value]) if isinstance(value, int) else value
        result[12 + offset : 12 + offset + len(chunk)] = chunk
    return bytes(result)


def word(value):
    return struct.pack("<Q", value)


def scope(path, mode=1):
    return struct.pack("<BBH128s", 1, mode, len(path), path)


def chain(count):
    # All eight slots canonical, only count are active, and the leaf narrows.
    fields = [(6, count)]
    for start, width in ((180, 8), (244, 8), (308, 8), (372, 132)):
        fields.append((start, bytes(width * 8)))
        for i in range(count):
            fields.append(
                (
                    start + i * width,
                    {
                        180: word(1 if i + 1 == count else 7),
                        244: word(900 + i),
                        308: word(1500 - i),
                        372: scope(b"src/auth" if i + 1 == count else b"src", 2),
                    }[start],
                )
            )
    return edit(ACTION, *fields)


def fixed():
    yield Case("allow", ACTION, bytes.fromhex(VECTORS["allow"]))
    yield Case("ack", REVOKE, bytes.fromhex(VECTORS["ack"]))
    for entry in VECTORS["failures"] + VECTORS["combined"]:
        changes = (
            entry["edits"] if "edits" in entry else [(entry["offset"], entry["value"])]
        )
        yield Case(entry["name"], edit(ACTION, *changes), bytes.fromhex(entry["reply"]))


def cases():
    yield from fixed()
    decision = bytes.fromhex(VECTORS["allow"])
    for kind in (3, 4, 5):
        yield Case(f"non-request-{kind}", decision[:6] + bytes([kind]) + decision[7:], b"")
    yield Case("requested-prefix", edit(ACTION, (49, 2)), 1)
    for name, first, second, reason in (
        ("escalation-before-start", (188, 4), (8, 0), 8),
        ("start-before-cap", (8, 0), (40, 4), 4),
        ("expiry-before-cap", (9, 5), (40, 4), 5),
        ("cap-before-resource", (40, 4), (59, 120), 6),
    ):
        yield Case(name, edit(ACTION, first, second), reason)
    for n in range(1, 9):
        request = chain(n)
        yield Case(f"depth-{n}", request, 0)
        for i in range(n, 8):
            for start, width in ((180, 8), (244, 8), (308, 8), (372, 132)):
                at = start + i * width
                for pos in (at, at + width - 1):
                    yield Case(f"inactive-{n}-{pos}", edit(request, (pos, 1)), 1)
        leaf = n - 1
        for offset, value, reason in (
            (180, 0, 1),
            (180, 8, 1),
            (372, 2, 1),
            (373, 3, 1),
            (374, 129, 1),
            (375, 1, 1),
        ):
            at = offset + (8 if offset == 180 else 132) * leaf
            yield Case(f"slot-{at}-{value}", edit(request, (at, value)), reason)
        if leaf:
            yield Case(f"earlier-{n}", edit(request, (244 + 8 * leaf, word(899))), 8)
            yield Case(f"later-{n}", edit(request, (308 + 8 * leaf, word(1501))), 8)
            yield Case(
                f"sibling-{n}", edit(request, (372 + 132 * leaf, scope(b"src2"))), 8
            )
    for name, original, tag, first in (
        ("action", ACTION, 7, 1456),
        ("revoke", REVOKE, 6, 32),
    ):
        sha384 = edit(
            original, (tag, 2), (first + 48, bytes(16)), (first + 112, bytes(16))
        )
        yield Case(name + "-sha384", sha384, 0 if original == ACTION else 9)
        for offset in range(16):
            for slot in (first + 48, first + 112):
                yield Case(
                    f"{name}-pad-{slot + offset}", edit(sha384, (slot + offset, 1)), 1
                )
        # Flip each byte independently, including both digests and all padding.
        for i, byte in enumerate(original):
            yield Case(
                f"{name}-flip-{i}", original[:i] + bytes([byte ^ 1]) + original[i + 1 :]
            )
        for n in (0, 1, 4, 11, 12, 13, len(original) - 1):
            yield Case(f"{name}-short-{n}", original[:n], b"")
        for suffix in (b"\0", REVOKE):
            yield Case(f"{name}-trailing-{len(suffix)}", original + suffix, b"")
    for n in range(256):
        if n != 1:
            yield Case(
                f"wrong-action-kind-{n}", ACTION[:6] + bytes([n]) + ACTION[7:], b""
            )
        if n not in (1, 2):
            yield Case(f"unknown-hash-{n}", edit(ACTION, (7, n)), 1)
            yield Case(f"unknown-revoke-hash-{n}", edit(REVOKE, (6, n)), 1)
            yield Case(f"unknown-mode-{n}", edit(ACTION, (505, n)), 1)
        if n != 1:
            yield Case(f"unknown-resource-{n}", edit(ACTION, (48, n)), 1)
        if n > 1:
            yield Case(f"unknown-revoked-{n}", edit(REVOKE, (7, n)), 1)
    paths = (
        b"",
        b".",
        b"..",
        b"src/auth/.",
        b"src/auth/..",
        b"src//auth",
        b"/src",
        b"src/auth/",
        b"src\\auth",
        b"src/%2e",
        b"src/\0",
        b"src/\xc3\xa9",
    )
    for i, path in enumerate(paths):
        yield Case(f"path-{i}", edit(ACTION, (48, scope(path))), 1)
    for i, path in enumerate(
        (b"src/auth", b"src/auth/...", b"src/auth/A._-09", b"src/auth/" + b"x" * 119)
    ):
        yield Case(f"valid-{i}", edit(ACTION, (48, scope(path))), 0)
    yield Case("prefix-neighbor", edit(ACTION, (48, scope(b"src/auth2"))), 7)
    yield Case("exact-parent", edit(ACTION, (372, scope(b"src"))), 8)
    yield Case("exact-vs-tree", edit(ACTION, (372, scope(b"src/auth"))), 8)
    yield Case("exact-leaf", edit(ACTION, (504, scope(b"src/auth/login.rs"))), 0)
    for now, reason in ((0, 4), (979, 4), (980, 0), (1099, 0), (1100, 5), (MAX, 5)):
        yield Case(f"clock-{now}", edit(ACTION, (8, word(now))), reason)
    yield Case("last-successor", edit(ACTION, (16, word(MAX - 1)), (32, word(MAX))), 0)
    yield Case("no-wrap", edit(ACTION, (16, word(MAX)), (32, word(0))), 3)
    yield Case("repeated", edit(REVOKE, (7, 1), (8, 1)), 9)
    yield Case("stale-order", edit(REVOKE, (16, 0)), 1)
    yield Case("state-disagrees", edit(REVOKE, (8, 1)), 1)
