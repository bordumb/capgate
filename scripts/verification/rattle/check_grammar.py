#!/usr/bin/env python3
"""Parse each evaluator file and each function body with pinned Rattle reference grammar."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from cases import ROOT, SOURCE

SYNTAX = ROOT.parent / "rattle/rattle/reference/mounts/syntax"
PRELUDE = """from Prim.Native.Nat use ℕ
from std.List use List, [], ◌∷◌, ◌++◌
from Rattle.syntax.specs.Grammar use file, body
from Rattle.syntax.specs.Input use from_source
from std.Option use some, none
from std.Bool use Bool, true, false
"""


def functions(source):
    # The files use one top-level function per unindented pair of braces.
    bodies = list(re.finditer(rb"(?ms)^\{\n(.*?^\})", source))
    if not bodies or len(bodies) != len(re.findall(rb"(?m)^(?:pub )?fn ", source)):
        raise ValueError("expected one body per function")
    return [m.group(0) for m in bodies]


def syntax(expression, source):
    # Chunking avoids deep list literals in the AnTT elaborator.
    chunks = [
        "[ " + ", ".join(map(str, source[i : i + 100])) + " ]"
        for i in range(0, len(source), 100)
    ]
    literal = " ++ ".join(chunks)
    return f"  elim ({expression} ({literal})) as (λ _. Bool) [ some _ ↦ true | none ↦ false ]"


def parse(antt, path, work):
    data = path.read_bytes()
    bodies = functions(data)
    terms = [syntax("file", data)]
    for body in bodies:
        terms.append(syntax("(λ (b : List ℕ). body (from_source b))", body))
    # Include a known-invalid item and statement so a vacuous parser run fails.
    terms.extend(
        [
            syntax("file", b"fn {"),
            syntax("(λ (b : List ℕ). body (from_source b))", b"{ let = ;}"),
        ]
    )
    module = (
        PRELUDE
        + "abbrev pub parsed : List Bool\nparsed = [\n"
        + ",\n".join(terms)
        + "\n]\n"
    )
    (work / "src/Lib.antt").write_text(module)
    subprocess.run([antt, "check", "--no-cache", "src/Lib.antt"], cwd=work, check=True)
    result = subprocess.check_output(
        [
            antt,
            "nf",
            "--whole",
            "--no-cache",
            "--step-limit",
            "400000000000",
            "src/Lib.antt",
            "parsed",
        ],
        cwd=work,
        text=True,
    )
    expected = ["true"] * (len(bodies) + 1) + ["false", "false"]
    if result.strip() != " ∷ ".join(expected + ["[]"]):
        raise SystemExit(
            f"{path.name}: expected file + {len(bodies)} bodies + two negative controls, got {result[:300]}"
        )
    print(f"{path.name} and {len(bodies)} bodies parsed")


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--antt", default="antt")
    antt = args.parse_args().antt
    subprocess.run(
        [sys.executable, ROOT / "scripts/verification/check_toolchain.py"], check=True
    )
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "src").mkdir()
        project = json.loads((SYNTAX / "antt-project.json").read_text())
        project["name"] = "EvaluatorGrammar"
        project["mounts"] = {
            k: str((SYNTAX / v).resolve()) for k, v in project["mounts"].items()
        }
        (work / "antt-project.json").write_text(json.dumps(project))
        for name in ("policy", "resource", "main", "wire", "sha512", "stage2", "stage2_main"):
            parse(antt, SOURCE / (name + ".rt"), work)


if __name__ == "__main__":
    main()
