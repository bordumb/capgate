"""Resolve operator-supplied demo policy into an ordered v1 delegation chain."""

from pathlib import Path

import tomllib
from demo import ROOT, Grant

DEFAULT_POLICY = ROOT / "integrations/demo-policy.toml"
OPERATIONS = {"read_file": 1, "list_directory": 2, "write_file": 4}


def load_grants(path: Path, subject: str) -> tuple[Grant, ...]:
    with path.open("rb") as source:
        policy = tomllib.load(source)
    if set(policy) != {"grants"} or not isinstance(policy["grants"], dict):
        raise ValueError("Expected a [grants] table")
    grants = policy["grants"]
    if any(isinstance(g, dict) and g.get("parent") == subject for g in grants.values()):
        raise ValueError("The selected subject must be a leaf")
    chain = []
    seen = set()
    while True:
        if not isinstance(subject, str) or not subject or subject not in grants:
            raise ValueError(f"Unknown grant {subject!r}")
        if subject in seen or len(chain) >= 8:
            raise ValueError("Cyclic grant hierarchy or more than eight hops")
        seen.add(subject)
        rule = grants[subject]
        required = {"scope", "match", "operations"}
        if not isinstance(rule, dict) or set(rule) not in (
            required,
            required | {"parent"},
        ):
            raise ValueError(f"Invalid fields on grant {subject}")
        ops = rule["operations"]
        if (
            not isinstance(ops, list)
            or not ops
            or any(not isinstance(op, str) or op not in OPERATIONS for op in ops)
            or len(set(ops)) != len(ops)
            or not isinstance(rule["scope"], str)
            or rule["match"] not in ("exact", "prefix")
        ):
            raise ValueError(f"Invalid operations, scope or match on grant {subject}")
        chain.append(
            Grant(rule["scope"], rule["match"], sum(OPERATIONS[op] for op in ops))
        )
        if "parent" not in rule:
            break
        subject = rule["parent"]
    return tuple(reversed(chain))
