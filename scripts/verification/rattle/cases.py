"""Deterministic CPGE exchanges (kinds 1, 2, 6). No signing keys, execution, or network access."""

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

ACTION_V2_DIGEST = bytes(range(1, 65))
CHAIN_V2_DIGEST = bytes(range(65, 129))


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


def half(value):
    return struct.pack("<H", value)


def word(value):
    return struct.pack("<Q", value)


def scope(path, mode=1, kind=1):
    return struct.pack("<BBH128s", kind, mode, len(path), path)


def decision_v1(kind, reason, next_seq=0, next_revoked=0, effective_caps=0, bound=bytes(64)):
    header = struct.pack("<4sHBBI", b"CPGE", 1, 3, 0, 128)
    body = struct.pack(
        "<4sHBBQB7sQ64s32s",
        b"CPGD",
        1,
        kind,
        reason,
        next_seq,
        next_revoked,
        bytes(7),
        effective_caps,
        bound,
        bytes(32),
    )
    return header + body


def build_action_v2(
    *,
    hops=None,
    hash_alg=1,
    req_ns=1,
    state_revoked=0,
    now=1000,
    state_seq=0,
    action_seq=1,
    requested_caps=1,
    req_cost=(1, 128),
    req_resource=None,
    action_digest=ACTION_V2_DIGEST,
    chain_digest=CHAIN_V2_DIGEST,
):
    """Build a canonical 12 + 6,224-byte EvaluateActionV2 CPGE request."""
    kind = 1 if req_ns == 1 else 2
    if req_resource is None:
        req_resource = scope(
            b"packages/parser/lexer.rs" if req_ns == 1 else b"services/billing/charges",
            mode=1,
            kind=kind,
        )
    if hops is None:
        hops = [
            {
                "ns": req_ns,
                "caps": 7 if req_ns == 1 else ((1 << 40) | 3),
                "nb": 900,
                "exp": 1200,
                "inc": scope(
                    b"packages" if req_ns == 1 else b"services",
                    mode=2,
                    kind=kind,
                ),
                "excludes": [
                    scope(
                        b"packages/parser/secrets.env"
                        if req_ns == 1
                        else b"services/billing/admin",
                        mode=1,
                        kind=kind,
                    )
                ],
                "quotas": [(1, 10, 100, 5), (1, 1024, 65536, 512)],
            },
            {
                "ns": req_ns,
                "caps": 5 if req_ns == 1 else 3,
                "nb": 950,
                "exp": 1100,
                "inc": scope(
                    b"packages/parser" if req_ns == 1 else b"services/billing",
                    mode=2,
                    kind=kind,
                ),
                "excludes": [
                    scope(
                        b"packages/parser/secrets.env"
                        if req_ns == 1
                        else b"services/billing/admin",
                        mode=1,
                        kind=kind,
                    ),
                    scope(
                        b"packages/parser/vendor"
                        if req_ns == 1
                        else b"services/billing/internal",
                        mode=2,
                        kind=kind,
                    ),
                ],
                "quotas": [(1, 5, 50, 2), (1, 512, 32768, 256)],
            },
        ]

    payload = bytearray(6224)
    payload[0:4] = b"CPG2"
    payload[4:6] = half(1)
    payload[6] = len(hops)
    payload[7] = hash_alg
    payload[8:10] = half(req_ns)
    payload[10] = state_revoked
    payload[16:24] = word(now)
    payload[24:32] = word(state_seq)
    payload[32:40] = word(action_seq)
    payload[40:48] = word(requested_caps)
    payload[48:56] = word(req_cost[0])
    payload[56:64] = word(req_cost[1])
    payload[64:196] = req_resource

    for i, hop in enumerate(hops):
        payload[200 + 2 * i : 202 + 2 * i] = half(hop["ns"])
        payload[216 + 8 * i : 224 + 8 * i] = word(hop["caps"])
        payload[280 + 8 * i : 288 + 8 * i] = word(hop["nb"])
        payload[344 + 8 * i : 352 + 8 * i] = word(hop["exp"])
        payload[408 + 132 * i : 540 + 132 * i] = hop["inc"]
        exs = hop.get("excludes", [])
        payload[1464 + i] = len(exs)
        for j, ex in enumerate(exs):
            start = 1472 + 528 * i + 132 * j
            payload[start : start + 132] = ex
        for s, (act, pc, tot, used) in enumerate(hop["quotas"]):
            payload[5696 + 2 * i + s] = act
            payload[5712 + 16 * i + 8 * s : 5720 + 16 * i + 8 * s] = word(pc)
            payload[5840 + 16 * i + 8 * s : 5848 + 16 * i + 8 * s] = word(tot)
            payload[5968 + 16 * i + 8 * s : 5976 + 16 * i + 8 * s] = word(used)

    payload[6096:6160] = action_digest
    payload[6160:6224] = chain_digest
    header = struct.pack("<4sHBBI", b"CPGE", 1, 6, 0, 6224)
    return header + bytes(payload)


ACTION_V2 = build_action_v2()
ACTION_V2_RESOURCE_DOMAIN = build_action_v2(
    req_ns=2,
    requested_caps=1 << 40,
    hops=[
        {
            "ns": 2,
            "caps": (1 << 40) | 3,
            "nb": 900,
            "exp": 1200,
            "inc": scope(b"services", mode=2, kind=2),
            "excludes": [scope(b"services/billing/admin", mode=1, kind=2)],
            "quotas": [(1, 10, 100, 0), (0, 0, 0, 0)],
        },
        {
            "ns": 2,
            "caps": 1 << 40,
            "nb": 950,
            "exp": 1100,
            "inc": scope(b"services/billing", mode=2, kind=2),
            "excludes": [scope(b"services/billing/admin", mode=1, kind=2)],
            "quotas": [(1, 5, 50, 0), (1, 512, 4096, 128)],
        },
    ],
)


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


def chain_v2(count, req_ns=1):
    kind = 1 if req_ns == 1 else 2
    root_path = b"packages" if req_ns == 1 else b"services"
    leaf_path = b"packages/parser" if req_ns == 1 else b"services/billing"
    target_path = (
        b"packages/parser/lexer.rs" if req_ns == 1 else b"services/billing/charges"
    )
    ex_exact = (
        b"packages/parser/secrets.env" if req_ns == 1 else b"services/billing/admin"
    )
    cap_hi = 7 if req_ns == 1 else ((1 << 35) | 7)
    cap_lo = 1 if req_ns == 1 else (1 << 35)
    hops = []
    for i in range(count):
        is_leaf = i + 1 == count
        hops.append(
            {
                "ns": req_ns,
                "caps": cap_lo if is_leaf else cap_hi,
                "nb": 900 + i,
                "exp": 1500 - i,
                "inc": scope(leaf_path if is_leaf else root_path, mode=2, kind=kind),
                "excludes": [scope(ex_exact, mode=1, kind=kind)],
                "quotas": [
                    (1, 20 - i, 200 - 10 * i, i),
                    (1, 1024 - 16 * i, 65536 - 1024 * i, 64 * i),
                ],
            }
        )
    return build_action_v2(
        hops=hops,
        req_ns=req_ns,
        requested_caps=cap_lo,
        req_resource=scope(target_path, mode=1, kind=kind),
    )


def fixed():
    yield Case("allow", ACTION, bytes.fromhex(VECTORS["allow"]))
    yield Case("ack", REVOKE, bytes.fromhex(VECTORS["ack"]))
    for entry in VECTORS["failures"] + VECTORS["combined"]:
        changes = (
            entry["edits"] if "edits" in entry else [(entry["offset"], entry["value"])]
        )
        yield Case(entry["name"], edit(ACTION, *changes), bytes.fromhex(entry["reply"]))
    yield Case(
        "v2-allow-fs",
        ACTION_V2,
        decision_v1(1, 0, next_seq=1, effective_caps=5, bound=ACTION_V2_DIGEST),
    )
    yield Case(
        "v2-allow-resource-domain",
        ACTION_V2_RESOURCE_DOMAIN,
        decision_v1(
            1, 0, next_seq=1, effective_caps=1 << 40, bound=ACTION_V2_DIGEST
        ),
    )
    # Dropped overlapping parent exclude -> Escalation (8)
    yield Case(
        "v2-dropped-parent-exclude",
        edit(ACTION_V2, (1465, 0), (1472 + 528, bytes(528))),
        decision_v1(0, 8, next_seq=0, next_revoked=0),
    )
    # Request hitting active leaf exclude -> ResourceDenied (7)
    yield Case(
        "v2-excluded-resource",
        edit(ACTION_V2, (64, scope(b"packages/parser/secrets.env", mode=1, kind=1))),
        decision_v1(0, 7, next_seq=0, next_revoked=0),
    )
    # Wrapping u64 overflow in used + cost -> QuotaExceeded (10)
    yield Case(
        "v2-quota-overflow",
        edit(ACTION_V2, (48, word(2)), (5968, word(MAX))),
        decision_v1(0, 10, next_seq=0, next_revoked=0),
    )
    # Combined precedence: ResourceDenied (7) beats QuotaExceeded (10)
    yield Case(
        "v2-resource-before-quota",
        edit(
            ACTION_V2,
            (64, scope(b"packages/parser/secrets.env", mode=1, kind=1)),
            (48, word(999)),
        ),
        decision_v1(0, 7, next_seq=0, next_revoked=0),
    )


def v2_cases():
    # Depths 1..=8 across both FsPath (ns=1) and ResourcePath (ns=2)
    for req_ns in (1, 2):
        for n in range(1, 9):
            req = chain_v2(n, req_ns=req_ns)
            yield Case(f"v2-ns{req_ns}-depth-{n}", req, 0)
            for i in range(n, 8):
                for start, width in (
                    (200, 2),
                    (216, 8),
                    (280, 8),
                    (344, 8),
                    (408, 132),
                    (1464, 1),
                    (1472, 528),
                    (5696, 2),
                    (5712, 16),
                    (5840, 16),
                    (5968, 16),
                ):
                    at = start + i * width
                    yield Case(
                        f"v2-ns{req_ns}-inactive-{n}-{at}",
                        edit(req, (at, 1)),
                        1,
                    )

    # Carve-out lattice & canonical exclude edge cases
    kind = 1
    # Widening parent Exact exclude to covering PrefixSubtree exclude on child -> ALLOW (0)
    yield Case(
        "v2-widen-exclude-to-subtree",
        build_action_v2(
            hops=[
                {
                    "ns": 1,
                    "caps": 7,
                    "nb": 900,
                    "exp": 1200,
                    "inc": scope(b"packages", mode=2, kind=kind),
                    "excludes": [scope(b"packages/parser/secrets/prod.env", mode=1, kind=kind)],
                    "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
                },
                {
                    "ns": 1,
                    "caps": 5,
                    "nb": 950,
                    "exp": 1100,
                    "inc": scope(b"packages/parser", mode=2, kind=kind),
                    "excludes": [scope(b"packages/parser/secrets", mode=2, kind=kind)],
                    "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
                },
            ]
        ),
        0,
    )
    # Narrowing parent PrefixSubtree exclude to child Exact exclude -> ESCALATION (8)
    yield Case(
        "v2-narrow-exclude-escalates",
        build_action_v2(
            hops=[
                {
                    "ns": 1,
                    "caps": 7,
                    "nb": 900,
                    "exp": 1200,
                    "inc": scope(b"packages", mode=2, kind=kind),
                    "excludes": [scope(b"packages/parser/secrets", mode=2, kind=kind)],
                    "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
                },
                {
                    "ns": 1,
                    "caps": 5,
                    "nb": 950,
                    "exp": 1100,
                    "inc": scope(b"packages/parser", mode=2, kind=kind),
                    "excludes": [scope(b"packages/parser/secrets/prod.env", mode=1, kind=kind)],
                    "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
                },
            ]
        ),
        8,
    )
    # Disjoint parent exclude outside child's narrowed include subtree -> child may omit -> ALLOW (0)
    yield Case(
        "v2-disjoint-parent-exclude-omitted",
        build_action_v2(
            hops=[
                {
                    "ns": 1,
                    "caps": 7,
                    "nb": 900,
                    "exp": 1200,
                    "inc": scope(b"packages", mode=2, kind=kind),
                    "excludes": [scope(b"packages/other/secret.txt", mode=1, kind=kind)],
                    "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
                },
                {
                    "ns": 1,
                    "caps": 5,
                    "nb": 950,
                    "exp": 1100,
                    "inc": scope(b"packages/parser", mode=2, kind=kind),
                    "excludes": [],
                    "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
                },
            ]
        ),
        0,
    )
    # Child include inside parent exclude -> ESCALATION (8)
    yield Case(
        "v2-child-inside-parent-exclude",
        build_action_v2(
            hops=[
                {
                    "ns": 1,
                    "caps": 7,
                    "nb": 900,
                    "exp": 1200,
                    "inc": scope(b"packages", mode=2, kind=kind),
                    "excludes": [scope(b"packages/parser", mode=2, kind=kind)],
                    "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
                },
                {
                    "ns": 1,
                    "caps": 5,
                    "nb": 950,
                    "exp": 1100,
                    "inc": scope(b"packages/parser/sub", mode=2, kind=kind),
                    "excludes": [scope(b"packages/parser/sub/x", mode=1, kind=kind)],
                    "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
                },
            ],
            req_resource=scope(b"packages/parser/sub/ok.rs", mode=1, kind=kind),
        ),
        8,
    )
    # PrefixSubtree("packages/parser") excluding Exact("packages/parser") -> child file ok, root denied
    root_excluded = build_action_v2(
        hops=[
            {
                "ns": 1,
                "caps": 7,
                "nb": 900,
                "exp": 1200,
                "inc": scope(b"packages/parser", mode=2, kind=1),
                "excludes": [scope(b"packages/parser", mode=1, kind=1)],
                "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
            }
        ]
    )
    yield Case("v2-subtree-excludes-exact-self-child-ok", root_excluded, 0)
    yield Case(
        "v2-subtree-excludes-exact-self-root-denied",
        edit(root_excluded, (64, scope(b"packages/parser", mode=1, kind=1))),
        7,
    )

    # Malformed exclude encodings: unsorted, duplicate, redundant nested, equal to include, non-zero unused slot
    yield Case(
        "v2-unsorted-excludes",
        edit(
            ACTION_V2,
            (1472 + 528, scope(b"packages/parser/vendor", mode=2, kind=1)),
            (1472 + 528 + 132, scope(b"packages/parser/secrets.env", mode=1, kind=1)),
        ),
        1,
    )
    yield Case(
        "v2-unsorted-same-mode-excludes",
        edit(
            ACTION_V2,
            (1472 + 528, scope(b"packages/parser/z.env", mode=1, kind=1)),
            (1472 + 528 + 132, scope(b"packages/parser/a.env", mode=1, kind=1)),
        ),
        1,
    )
    yield Case(
        "v2-redundant-nested-excludes",
        edit(
            ACTION_V2,
            (1472 + 528, scope(b"packages/parser/vendor/sub.rs", mode=1, kind=1)),
            (1472 + 528 + 132, scope(b"packages/parser/vendor", mode=2, kind=1)),
        ),
        1,
    )
    yield Case(
        "v2-exclude-equals-include",
        edit(ACTION_V2, (1472, scope(b"packages", mode=2, kind=1))),
        1,
    )
    yield Case(
        "v2-nonzero-unused-exclude-slot",
        edit(ACTION_V2, (1472 + 132, 1)),
        1,
    )
    yield Case("v2-exclude-count-5", edit(ACTION_V2, (1464, 5)), 1)

    # Quota boundary & escalation cases
    yield Case(
        "v2-quota-exact-ceiling",
        edit(ACTION_V2, (48, word(5)), (5968 + 16, word(45)), (56, word(512)), (5968 + 24, word(32256))),
        0,
    )
    yield Case(
        "v2-quota-per-call-exceeded",
        edit(ACTION_V2, (48, word(6))),
        10,
    )
    yield Case(
        "v2-quota-ancestor-total-exceeded",
        edit(ACTION_V2, (48, word(5)), (5968, word(96))),
        10,
    )
    yield Case(
        "v2-quota-slot1-total-exceeded",
        edit(ACTION_V2, (56, word(512)), (5968 + 24, word(32257))),
        10,
    )
    yield Case(
        "v2-quota-child-omits-parent-slot",
        edit(
            ACTION_V2,
            (5696 + 2, 0),
            (5712 + 16, word(0)),
            (5840 + 16, word(0)),
            (5968 + 16, word(0)),
        ),
        8,
    )
    yield Case(
        "v2-quota-child-widens-per-call",
        edit(ACTION_V2, (5712 + 16, word(11))),
        8,
    )
    yield Case(
        "v2-quota-child-widens-total",
        edit(ACTION_V2, (5840 + 16, word(101))),
        8,
    )
    yield Case("v2-quota-invalid-active-bool", edit(ACTION_V2, (5696, 2)), 1)
    yield Case("v2-quota-zero-per-call", edit(ACTION_V2, (5712, word(0))), 1)
    yield Case("v2-quota-per-call-gt-total", edit(ACTION_V2, (5712, word(101))), 1)
    yield Case(
        "v2-quota-inactive-nonzero-used",
        edit(ACTION_V2_RESOURCE_DOMAIN, (5968 + 8, word(1))),
        1,
    )

    # Namespace & scope-kind cross-checks + SHA-384 padding
    yield Case("v2-zero-req-ns", edit(ACTION_V2, (8, half(0))), 1)
    yield Case("v2-fs-ns-with-resource-scope", edit(ACTION_V2, (64, 2)), 1)
    yield Case("v2-resource-ns-with-fs-scope", edit(ACTION_V2_RESOURCE_DOMAIN, (64, 1)), 1)
    yield Case("v2-fs-ns-high-cap-bit-malformed", edit(ACTION_V2, (40, word(8))), 1)
    yield Case(
        "v2-hop-ns-mismatch-escalates",
        build_action_v2(
            req_ns=2,
            requested_caps=1,
            hops=[
                {
                    "ns": 2,
                    "caps": 7,
                    "nb": 900,
                    "exp": 1200,
                    "inc": scope(b"services", mode=2, kind=2),
                    "excludes": [],
                    "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
                },
                {
                    "ns": 3,
                    "caps": 7,
                    "nb": 950,
                    "exp": 1100,
                    "inc": scope(b"services/billing", mode=2, kind=2),
                    "excludes": [],
                    "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
                },
            ],
        ),
        8,
    )
    yield Case(
        "v2-req-ns-leaf-ns-mismatch-resource-denied",
        edit(
            ACTION_V2_RESOURCE_DOMAIN,
            (8, half(3)),
        ),
        7,
    )
    v2_sha384 = edit(
        ACTION_V2,
        (7, 2),
        (6096 + 48, bytes(16)),
        (6160 + 48, bytes(16)),
    )
    yield Case("v2-sha384", v2_sha384, 0)
    yield Case("v2-sha384-bad-pad-action", edit(v2_sha384, (6096 + 48, 1)), 1)
    yield Case("v2-sha384-bad-pad-chain", edit(v2_sha384, (6160 + 63, 1)), 1)

    # Full V2 precedence chain (1 -> 2 -> 3 -> 8 -> 4 -> 5 -> 6 -> 7 -> 10)
    yield Case(
        "v2-malformed-before-revoked",
        edit(ACTION_V2, (11, 1), (10, 1)),
        1,
    )
    yield Case(
        "v2-revoked-before-replay",
        edit(ACTION_V2, (10, 1), (32, word(9))),
        2,
    )
    yield Case(
        "v2-replay-before-escalation",
        edit(ACTION_V2, (24, word(5)), (32, word(5)), (216 + 8, word(7)), (216, word(1))),
        3,
    )
    yield Case(
        "v2-escalation-before-not-yet-valid",
        edit(ACTION_V2, (216, word(1)), (216 + 8, word(7)), (16, word(0))),
        8,
    )
    yield Case(
        "v2-not-yet-valid-before-cap",
        edit(ACTION_V2, (16, word(949)), (40, word(2))),
        4,
    )
    yield Case(
        "v2-expired-before-cap",
        edit(ACTION_V2, (16, word(1100)), (40, word(2))),
        5,
    )
    yield Case(
        "v2-cap-before-resource",
        edit(
            ACTION_V2,
            (40, word(2)),
            (64, scope(b"packages/other/x.rs", mode=1, kind=1)),
        ),
        6,
    )
    for n in (0, 1, 11, 12, 13, len(ACTION_V2) - 1):
        yield Case(f"v2-short-{n}", ACTION_V2[:n], b"")
    yield Case("v2-trailing-1", ACTION_V2 + b"\0", b"")


def cases():
    yield from fixed()
    yield from v2_cases()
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
        if n != 6:
            yield Case(
                f"wrong-v2-kind-{n}", ACTION_V2[:6] + bytes([n]) + ACTION_V2[7:], b""
            )
        if n not in (1, 2):
            yield Case(f"unknown-hash-{n}", edit(ACTION, (7, n)), 1)
            yield Case(f"unknown-v2-hash-{n}", edit(ACTION_V2, (7, n)), 1)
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
        b"src/\0",
        b"src/\x1f",
        b"src/\x7f",
        b"src/\x80",
        b"src/\xc0\xaf",
        b"src/\xc1\xbf",
        b"src/\xe0\x80\xaf",
        b"src/\xed\xa0\x80",
        b"src/\xed\xbf\xbf",
        b"src/\xf0\x80\x80\x80",
        b"src/\xf4\x90\x80\x80",
        b"src/\xf5\x80\x80\x80",
        b"src/\xc3",
        b"src/\xc3/a",
        b"src/\xe2\x82",
        b"src/\xe2\x82/a",
        b"src/\xf0\x9f\x9a",
        b"src/\xf0\x9f\x9a/a",
    )
    for i, path in enumerate(paths):
        yield Case(f"path-{i}", edit(ACTION, (48, scope(path))), 1)
        yield Case(f"v2-path-{i}", edit(ACTION_V2, (64, scope(path))), 1)
    valid_paths = (
        b"src/auth",
        b"src/auth/...",
        b"src/auth/A._-09",
        b"src/auth/" + b"x" * 119,
        b"src/auth/Launch Screen.txt",
        b"src/auth/[id].tsx",
        b"src/auth/@types/c++/bridge.txt",
        "src/auth/café-日本語.md".encode("utf-8"),
        "src/auth/🚀.txt".encode("utf-8"),
    )
    for i, path in enumerate(valid_paths):
        yield Case(f"valid-{i}", edit(ACTION, (48, scope(path))), 0)
    for i, path in enumerate(
        (
            b"packages/parser/Launch Screen.txt",
            b"packages/parser/[id].tsx",
            b"packages/parser/@types/c++",
            "packages/parser/café-日本語.md".encode("utf-8"),
            "packages/parser/🚀.txt".encode("utf-8"),
        )
    ):
        yield Case(f"v2-valid-{i}", edit(ACTION_V2, (64, scope(path))), 0)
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

    # Spec 0037 §3.1: SegmentName (3), SegmentPrefix (4), WholeTree (5) differential parity
    whole_fs = scope(b"", mode=5, kind=1)
    seg_private = scope(b"private", mode=3, kind=1)
    seg_env_pref = scope(b".env", mode=4, kind=1)
    sub_messages = scope(b"apps/Messages", mode=2, kind=1)
    seg_base = build_action_v2(
        req_ns=1,
        requested_caps=1,
        req_resource=scope(b"src/api/env.rs", mode=1, kind=1),
        hops=[
            {
                "ns": 1,
                "caps": 7,
                "nb": 900,
                "exp": 1200,
                "inc": whole_fs,
                "excludes": [sub_messages, seg_private, seg_env_pref],
                "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
            },
            {
                "ns": 1,
                "caps": 3,
                "nb": 950,
                "exp": 1100,
                "inc": scope(b"src", mode=2, kind=1),
                "excludes": [seg_private, seg_env_pref],
                "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
            },
        ],
    )
    yield Case("v2-seg-allow-env-rs", seg_base, 0)
    yield Case("v2-seg-allow-private-helpers", edit(seg_base, (64, scope(b"src/private_helpers.rs", mode=1, kind=1))), 0)
    yield Case("v2-seg-deny-dotenv", edit(seg_base, (64, scope(b"src/.env", mode=1, kind=1))), 7)
    yield Case("v2-seg-deny-dotenv-local", edit(seg_base, (64, scope(b"src/api/.env.local", mode=1, kind=1))), 7)
    yield Case("v2-seg-deny-nested-private", edit(seg_base, (64, scope(b"src/billing/private/key.pem", mode=1, kind=1))), 7)
    yield Case("v2-seg-escalate-drop-env-prefix", build_action_v2(
        req_ns=1,
        requested_caps=1,
        req_resource=scope(b"src/auth/login.rs", mode=1, kind=1),
        hops=[
            {
                "ns": 1, "caps": 7, "nb": 900, "exp": 1200,
                "inc": scope(b"src", mode=2, kind=1),
                "excludes": [seg_env_pref],
                "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
            },
            {
                "ns": 1, "caps": 3, "nb": 950, "exp": 1100,
                "inc": scope(b"src/auth", mode=2, kind=1),
                "excludes": [],
                "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
            },
        ],
    ), 8)
    yield Case("v2-seg-escalate-weaken-prefix-to-name", build_action_v2(
        req_ns=1,
        requested_caps=1,
        req_resource=scope(b"src/auth/login.rs", mode=1, kind=1),
        hops=[
            {
                "ns": 1, "caps": 7, "nb": 900, "exp": 1200,
                "inc": scope(b"src", mode=2, kind=1),
                "excludes": [seg_env_pref],
                "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
            },
            {
                "ns": 1, "caps": 3, "nb": 950, "exp": 1100,
                "inc": scope(b"src/auth", mode=2, kind=1),
                "excludes": [scope(b".env.local", mode=3, kind=1)],
                "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
            },
        ],
    ), 8)
    yield Case("v2-seg-allow-exact-safe-child", build_action_v2(
        req_ns=1,
        requested_caps=1,
        req_resource=scope(b"src/auth/login.rs", mode=1, kind=1),
        hops=[
            {
                "ns": 1, "caps": 7, "nb": 900, "exp": 1200,
                "inc": scope(b"src", mode=2, kind=1),
                "excludes": [seg_env_pref],
                "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
            },
            {
                "ns": 1, "caps": 3, "nb": 950, "exp": 1100,
                "inc": scope(b"src/auth/login.rs", mode=1, kind=1),
                "excludes": [],
                "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
            },
        ],
    ), 0)
    yield Case("v2-seg-escalate-exact-excluded-child", build_action_v2(
        req_ns=1,
        requested_caps=1,
        req_resource=scope(b"src/auth/.env.local", mode=1, kind=1),
        hops=[
            {
                "ns": 1, "caps": 7, "nb": 900, "exp": 1200,
                "inc": scope(b"src", mode=2, kind=1),
                "excludes": [seg_env_pref],
                "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
            },
            {
                "ns": 1, "caps": 3, "nb": 950, "exp": 1100,
                "inc": scope(b"src/auth/.env.local", mode=1, kind=1),
                "excludes": [],
                "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
            },
        ],
    ), 8)
    yield Case("v2-seg-malformed-slash-in-segname", edit(seg_base, (1472 + 132, scope(b"a/b", mode=3, kind=1))), 1)
    yield Case("v2-seg-malformed-wholetree-nonempty", edit(seg_base, (408, scope(b"a", mode=5, kind=1))), 1)
    yield Case("v2-seg-malformed-redundant-prefix-covers-name", build_action_v2(
        req_ns=1,
        requested_caps=1,
        req_resource=scope(b"src/a.rs", mode=1, kind=1),
        hops=[{
            "ns": 1, "caps": 7, "nb": 900, "exp": 1200,
            "inc": scope(b"src", mode=2, kind=1),
            "excludes": [scope(b".env.local", mode=3, kind=1), seg_env_pref],
            "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
        }],
    ), 1)
    yield Case("v2-seg-malformed-exclude-wipes-include", build_action_v2(
        req_ns=1,
        requested_caps=1,
        req_resource=scope(b"src/private/a.rs", mode=1, kind=1),
        hops=[{
            "ns": 1, "caps": 7, "nb": 900, "exp": 1200,
            "inc": scope(b"src/private", mode=2, kind=1),
            "excludes": [seg_private],
            "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
        }],
    ), 1)
    # Non-filesystem ResourcePath domain using WholeTree + SegmentName + SegmentPrefix (Spec 0037 §5)
    res_seg = build_action_v2(
        req_ns=2,
        requested_caps=1,
        req_resource=scope(b"tenants/acme/app/config", mode=1, kind=2),
        hops=[{
            "ns": 2, "caps": 7, "nb": 900, "exp": 1200,
            "inc": scope(b"", mode=5, kind=2),
            "excludes": [scope(b"private", mode=3, kind=2), scope(b"secret_", mode=4, kind=2)],
            "quotas": [(0, 0, 0, 0), (0, 0, 0, 0)],
        }],
    )
    yield Case("v2-res-seg-allow", res_seg, 0)
    yield Case("v2-res-seg-deny-secret-prefix", edit(res_seg, (64, scope(b"tenants/acme/app/secret_token", mode=1, kind=2))), 7)
    yield Case("v2-res-seg-deny-private-dir", edit(res_seg, (64, scope(b"tenants/acme/private/db", mode=1, kind=2))), 7)
