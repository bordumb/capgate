"""Check numbered spec headers and local evidence links without network access."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
SPEC_DIR = ROOT / "docs/specs"
EE_ROOT = ROOT / "ee"
EE_SPEC_DIR = EE_ROOT / "docs/specs"
STATUS = re.compile(r"^\*\*Status\*\* (Draft|In progress|Established|Release candidate|Complete)\b")
LINK = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def link_error(spec: Path, link: str, forbid_ee_targets: bool) -> str | None:
    if link.startswith(("https://", "http://", "mailto:")):
        return None  # Hosted evidence is reviewed at the linked revision.
    name, _, anchor = link.partition("#")
    target = (spec.parent / name).resolve() if name else spec
    if not target.is_relative_to(ROOT) or not target.is_file():
        return f"missing evidence file {link}"
    if forbid_ee_targets and target.is_relative_to(EE_ROOT):
        return f"OSS documentation must not link into ee/ ({link})"
    if anchor and target.suffix == ".md":
        headings = re.findall(r"^#+ (.+)$", target.read_text(), re.MULTILINE)
        slugs = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
        if anchor not in slugs:
            return f"missing evidence section {link}"
    return None


def covered_by_report(spec: Path) -> bool:
    """Recognize both NNNN_acceptance.md and NNNN_MMMM_acceptance.md."""
    number = spec.name[:4]
    for report in spec.parent.parent.glob("*_acceptance.md"):
        match = re.fullmatch(r"(\d{4})(?:_(\d{4}))?_acceptance.md", report.name)
        if match and match[1] <= number <= (match[2] or match[1]):
            return True
    return False


def check(spec: Path, forbid_ee_targets: bool) -> list[str]:
    text = spec.read_text()
    if forbid_ee_targets:
        all_links = LINK.findall(text)
        ee_leaks = [
            err
            for lnk in all_links
            if not lnk.startswith("https://")
            and (spec.parent / lnk.partition("#")[0]).resolve().is_relative_to(EE_ROOT)
            for err in [f"OSS documentation must not link into ee/ ({lnk})"]
        ]
        if ee_leaks:
            return ee_leaks
    paragraphs = text.split("\n\n", 3)
    status = paragraphs[1] if len(paragraphs) > 1 else ""
    # Earlier proposals already declare their draft status in the opening line.
    match = STATUS.match(status)
    legacy_draft = status.startswith(("**Draft.**", "**Draft for review.**", "Draft v0."))
    all_link_errors = [
        error
        for link in LINK.findall(text)
        if (error := link_error(spec, link, forbid_ee_targets))
    ]
    if legacy_draft or (match and match[1] == "Draft"):
        if covered_by_report(spec):
            return ["acceptance report exists, update draft status and link the evidence"]
        return all_link_errors
    if not match:
        return ["add a **Status** paragraph below the title (see AGENTS.md)"]
    evidence = paragraphs[2] if len(paragraphs) > 2 else ""
    if not evidence.startswith("**Evidence** ") or not LINK.search(evidence):
        return ["link acceptance evidence in an **Evidence** paragraph below the status"]
    return all_link_errors


def check_oss_docs_have_no_ee_links() -> list[str]:
    errors: list[str] = []
    docs_root = ROOT / "docs"
    for md in sorted(docs_root.rglob("*.md")):
        for lnk in LINK.findall(md.read_text()):
            if lnk.startswith(("https://", "http://", "mailto:")):
                continue
            name, _, _ = lnk.partition("#")
            if not name:
                continue
            target = (md.parent / name).resolve()
            if target.is_relative_to(EE_ROOT):
                rel = md.relative_to(ROOT)
                errors.append(f"{rel}: OSS documentation must not link into ee/ ({lnk})")
    return errors


def main() -> int:
    oss_specs = sorted(SPEC_DIR.glob("[0-9][0-9][0-9][0-9]_*.md"))
    if not oss_specs:
        sys.exit("No numbered specs found")
    errors = check_oss_docs_have_no_ee_links()
    errors.extend(
        f"{spec.name}: {error}"
        for spec in oss_specs
        for error in check(spec, forbid_ee_targets=True)
    )
    ee_specs: list[Path] = []
    if EE_SPEC_DIR.is_dir():
        ee_specs = sorted(EE_SPEC_DIR.glob("[0-9][0-9][0-9][0-9]_*.md"))
        errors.extend(
            f"ee/{spec.name}: {error}"
            for spec in ee_specs
            for error in check(spec, forbid_ee_targets=False)
        )
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if ee_specs:
        print(
            f"Checked status and local evidence links for {len(oss_specs)} OSS specs and {len(ee_specs)} EE specs."
        )
    else:
        print(f"Checked status and local evidence links for {len(oss_specs)} specs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
