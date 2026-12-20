"""Check numbered spec headers and local evidence links without network access."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
SPEC_DIR = ROOT / "docs/specs"
STATUS = re.compile(r"^\*\*Status\*\* (Draft|In progress|Established|Release candidate|Complete)\b")
LINK = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def link_error(spec: Path, link: str) -> str | None:
    if link.startswith("https://"):
        return None  # Hosted evidence is reviewed at the linked revision.
    name, _, anchor = link.partition("#")
    target = (spec.parent / name).resolve() if name else spec
    if not target.is_relative_to(ROOT) or not target.is_file():
        return f"missing evidence file {link}"
    if anchor and target.suffix == ".md":
        headings = re.findall(r"^#+ (.+)$", target.read_text(), re.MULTILINE)
        slugs = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
        if anchor not in slugs:
            return f"missing evidence section {link}"
    return None


def covered_by_report(spec: Path) -> bool:
    """Recognize both NNNN_acceptance.md and NNNN_MMMM_acceptance.md."""
    number = spec.name[:4]
    for report in SPEC_DIR.parent.glob("*_acceptance.md"):
        match = re.fullmatch(r"(\d{4})(?:_(\d{4}))?_acceptance.md", report.name)
        if match and match[1] <= number <= (match[2] or match[1]):
            return True
    return False


def check(spec: Path) -> list[str]:
    paragraphs = spec.read_text().split("\n\n", 3)
    status = paragraphs[1] if len(paragraphs) > 1 else ""
    # Earlier proposals already declare their draft status in the opening line.
    match = STATUS.match(status)
    legacy_draft = status.startswith(("**Draft.**", "**Draft for review.**", "Draft v0."))
    if legacy_draft or (match and match[1] == "Draft"):
        if covered_by_report(spec):
            return ["acceptance report exists, update draft status and link the evidence"]
        return []
    if not match:
        return ["add a **Status** paragraph below the title (see AGENTS.md)"]
    evidence = paragraphs[2] if len(paragraphs) > 2 else ""
    if not evidence.startswith("**Evidence** ") or not LINK.search(evidence):
        return ["link acceptance evidence in an **Evidence** paragraph below the status"]
    return [
        error
        for link in LINK.findall(status + "\n" + evidence)
        if (error := link_error(spec, link))
    ]


def main() -> int:
    specs = sorted(SPEC_DIR.glob("[0-9][0-9][0-9][0-9]_*.md"))
    if not specs:
        sys.exit("No numbered specs found")
    errors = [f"{spec.name}: {error}" for spec in specs for error in check(spec)]
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Checked status and local evidence links for {len(specs)} specs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
