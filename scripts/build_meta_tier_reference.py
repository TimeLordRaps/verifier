"""Build the current-object reference from a selected source checkout.

WORKTREE output is a local draft. A publication build requires a Git commit that
contains every source file from which this reference derives.
"""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys



SOURCE_FILES = (
    "src/verifier/domains/inventory.py",
    "src/verifier/standard/DOMAIN_OBLIGATIONS.md",
    "src/verifier/standard/META_TIERS.md",
    "src/verifier/standard/NAMESPACE_OBJECTS.md",
    "src/verifier/standard/POLISHED_ARTIFACTS.md",
)


def _source_notice(source: Path, source_ref: str) -> list[str]:
    if source_ref == "WORKTREE":
        return [
            "> **Local draft:** derived from a selected release worktree. Do not publish",
            "> until the source is committed and this page is regenerated and validated",
            "> against that exact commit.",
        ]
    if re.fullmatch(r"[0-9a-f]{40}", source_ref) is None:
        raise ValueError("source ref must be WORKTREE or a 40-character Git commit")
    for relative in SOURCE_FILES:
        completed = subprocess.run(
            ["git", "-C", str(source), "show", f"{source_ref}:{relative}"],
            capture_output=True,
            check=False,
        )
        if completed.returncode:
            raise ValueError(f"source file is absent from selected commit: {relative}")
        if completed.stdout != (source / relative).read_bytes():
            raise ValueError(f"source file differs from selected commit: {relative}")
    return [
        "> **Source coordinate:** "
        f"[Git commit `{source_ref}`](https://github.com/TimeLordRaps/verifier/commit/{source_ref}).",
        "> This page inventories the selected source; it does not establish release,",
        "> full object conformance, or deployment of this documentation.",
    ]


def render(source: Path, *, source_ref: str = "WORKTREE") -> str:
    sys.path.insert(0, str(source / "src"))
    from verifier.core import namespace as namespace_module  # noqa: PLC0415
    from verifier.domains import inventory as inventory_module  # noqa: PLC0415
    from verifier.domains.inventory import (  # noqa: PLC0415
        GOVERNING_QUESTIONS,
        OBJECT_DESCRIPTIONS,
        build_234_inventory,
    )
    for module in (namespace_module, inventory_module):
        if not Path(module.__file__).resolve().is_relative_to(source / "src"):
            raise ValueError(f"module loaded from outside selected source: {module.__name__}")

    slots = build_234_inventory()
    kinds = list(OBJECT_DESCRIPTIONS)
    tiers = list(GOVERNING_QUESTIONS)
    assert len(kinds) == 26 and len(tiers) == 9 and len(slots) == 234
    assert {(s.object_kind, s.tier) for s in slots} == {
        (kind, tier) for kind in kinds for tier in tiers
    }
    assert all(s.applicability == "REQUIRED" for s in slots)
    assert all(
        s.rationale != f"Applicable {s.tier.name} requirement for {s.object_kind.value}."
        for s in slots
    ), "a generic slot rationale cannot serve as reference documentation"
    status_counts = Counter(s.status for s in slots)
    assert status_counts == {"REPLAYABLE": 3, "UNKNOWN": 231}

    legacy = (source / "src/verifier/standard/DOMAIN_OBLIGATIONS.md").read_text(
        encoding="utf-8"
    )
    legacy_codes = re.findall(r"^\| ([A-Z]+-[1-6]\.\d+) \|", legacy, re.M)
    legacy_codes = sorted(set(legacy_codes))
    legacy_tiers = Counter(code.split("-")[1].split(".")[0] for code in legacy_codes)
    legacy_sections = re.findall(r"^### ([A-Z]+)-([1-6]): (.+)$", legacy, re.M)
    section_names = {(kind, int(tier)): title for kind, tier, title in legacy_sections}
    section_kinds = list(dict.fromkeys(kind for kind, _, _ in legacy_sections))
    legacy_by_section = Counter(
        (code.split("-")[0], int(code.split("-")[1].split(".")[0]))
        for code in legacy_codes
    )
    assert set(legacy_by_section) == set(section_names), (
        "historical obligation rows and section headings diverge"
    )
    notice = _source_notice(source, source_ref)
    def source_link(label: str, relative: str) -> str:
        if source_ref == "WORKTREE":
            return f"`{relative}` (selected worktree source)"
        return f"[{label}](../{relative})"

    lines = [
        "# Current-object meta-tier and certificate reference",
        "",
        *notice,
        "",
        "> **Acronyms and shorthand:** application programming interface (API);",
        "> artificial intelligence (AI); central processing unit (CPU);",
        "> graphics processing unit (GPU); identifier (ID);",
        "> JavaScript Object Notation (JSON);",
        "> National Institute of Standards and Technology (NIST);",
        "> Secure Hash Algorithm 256-bit (SHA-256);",
        "> Software Bill of Materials (SBOM);",
        "> Supply Chain Integrity, Transparency, and Trust (SCITT);",
        "> Supply-chain Levels for Software Artifacts (SLSA);",
        "> Coordinated Universal Time (UTC);",
        "> Unicode Transformation Format, 8-bit (UTF-8);",
        "> Verifier Standard (VSTD). Uppercase object names are formal namespace",
        "> identifiers; their meanings appear in the object sections below.",
        "",
        "The Verifier Standard (VSTD) current-object namespace has 26 admitted object",
        "kinds and nine meta-tiers, yielding 234 required object-tier **slots**.",
        "These counts are dimensionless. Each slot is an applicability requirement,",
        "not a certificate. An internal objective uses `<object>-<tier>.<m>`; `m`",
        "is a one-based, dimensionless objective index, not an implemented-count or",
        "assurance score. A certificate is a specific retained/replayable evidence",
        "record for a selected objective, not the slot that contains it.",
        "",
        "The current inventory identifies **3 replayable objective routes** and",
        "**231 slots with UNKNOWN mechanism status**. One replayable objective does",
        "not establish its whole tier, its object's other tiers, or polished status.",
        "The current inventory emits a `.1` coordinate hint for every unknown slot;",
        "that hint is **not** a registered inner objective or a certificate.",
        "All 234 slots are required. Inapplicability needs independently admitted",
        "evidence; a producer cannot waive a slot by declaration.",
        "",
        "## The nine questions",
        "",
        "| Tier | Name | Required question |",
        "|---:|---|---|",
    ]
    for tier, question in GOVERNING_QUESTIONS.items():
        lines.append(f"| {tier.value} | {tier.name.title()} | {question} |")
    lines += [
        "",
        "## Inspect the machine-readable inventory",
        "",
        "From the matching candidate source checkout, run:",
        "",
        "```sh",
        "vstd current-object catalog --inventory --json",
        "vstd polish catalog --inventory --json",
        "```",
        "",
        "The first command emits `verifier-current-object-inventory-1` with",
        "`routes`, `inventory`, and `slot_count`. The second exposes the same",
        "234-slot inventory beside the experimental polished-artifact gate.",
        "Catalog exit 0 reports a readable inventory; it does not mean any",
        "subject passed. The `polish` assessment cannot issue polished status",
        "under its current contract. Current-object checking selects one native",
        "objective with an external request and policy; no whole-object or",
        "whole-tier conformance follows from a single replay.",
        "",
        "## Coordinate and legacy boundary",
        "",
        "The " + source_link(
            "current meta-tier specification", "src/verifier/standard/META_TIERS.md"
        ) + " defines the nine-tier questions. The " + source_link(
            "namespace specification", "src/verifier/standard/NAMESPACE_OBJECTS.md"
        ) + " defines admitted kinds and typed composition. The " + source_link(
            "inventory implementation", "src/verifier/domains/inventory.py"
        ) + " records each slot's rationale and current replay route. The " + source_link(
            "polished-artifact assessment specification",
            "src/verifier/standard/POLISHED_ARTIFACTS.md",
        ) + " keeps complete closure and issuance unestablished.",
        "",
        "The " + source_link(
            "older domain-obligation catalogue",
            "src/verifier/standard/DOMAIN_OBLIGATIONS.md",
        ),
        f"contains {len(legacy_codes)} distinct numbered rows across its historical",
        "tiers 1–6: " + ", ".join(
            f"tier {tier} = {legacy_tiers[str(tier)]}" for tier in range(1, 7)
        ) + ". These are **catalogued propositions**, not a count of current",
        "registered certificates. Legacy tier 5 is domain adaptation, while current",
        "tier 5 is independence. Legacy tier 6 is disclosure, only a partial",
        "projection of current privacy. Identically spelled coordinates require",
        "an explicit semantic-version selection before they can be compared.",
        "Historical VSTD and Graph numbered-profile certificates remain under their",
        "own catalogue and wire identifiers; this page does not upgrade their verdicts.",
        "",
        "### Historical domain-obligation index",
        "",
        "Counts below are **catalogued inner propositions**, not current-object",
        "certificates. Follow each link for the exact historical proposition,",
        "prerequisites, and source. A blank means the catalogue has no such section.",
        "",
        "| Historical object | Tier 1 | Tier 2 | Tier 3 | Tier 4 | Tier 5 | Tier 6 | Total |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for kind in section_kinds:
        cells = []
        for tier in range(1, 7):
            title = section_names.get((kind, tier))
            if title is None:
                cells.append("—")
                continue
            slug = re.sub(r"[^a-z0-9 -]", "", f"{kind}-{tier}-{title}".lower())
            slug = re.sub(r"[- ]+", "-", slug).strip("-")
            count = legacy_by_section[(kind, tier)]
            cells.append(
                str(count) if source_ref == "WORKTREE" else
                f"[{count}](../src/verifier/standard/DOMAIN_OBLIGATIONS.md#{slug})"
            )
        lines.append(
            f"| `{kind}` | " + " | ".join(cells) + " | "
            + str(sum(legacy_by_section[(kind, tier)] for tier in range(1, 7)))
            + " |"
        )
    lines += [
        "",
        "## Current replayable inner objectives",
        "",
    ]
    for slot in (s for s in slots if s.mechanized):
        route = slot.mechanized_route
        assert route is not None
        lines += [
            f"### `{slot.coordinate}` — {slot.object_kind.value} tier {slot.tier.value}",
            "",
            f"**Exact claim:** {route['exact_claim']}",
            "",
            f"**Facet:** {route['facet_examined']}",
            "",
            f"**Translation:** {route['translation']}",
            "",
            f"**Mechanism:** `{route['checking_mechanism']}`",
            "",
            f"**Evidence format:** `{route['resulting_evidence']}`",
            "",
            "**Admitted native results:** " + ", ".join(
                f"`{v}`" for v in route["admitted_verdicts"]
            ) + ". A route being replayable does not mean a particular claim passes.",
            "",
            f"**Assumptions and exclusions:** {route['assumptions_and_exclusions']}",
            "",
            f"**Invalidation:** {route['invalidating_dependencies']}",
            "",
            "**Resource bounds:** " + ", ".join(
                f"`{key}={value}` bytes" for key, value in route["resource_limits"].items()
            ) + ".",
            "",
            f"**Reproduce:** `{route['reproduction_instructions']}`",
            "",
            f"**Public route and test:** `{route['public_route_and_tests']}`",
            "",
        ]
    lines += [
        "## Complete 234-slot requirement map",
        "",
        "Every row below is REQUIRED. `UNKNOWN` means no registered replayable",
        "objective for that slot in this inventory. No row claims a PASS for a",
        "specific artifact. The short slot address omits the internal `.m` index",
        "until an objective is actually registered.",
        "",
    ]
    for kind in kinds:
        kind_slots = [slot for slot in slots if slot.object_kind == kind]
        assert len(kind_slots) == 9
        lines += [
            f"### {kind.value}",
            "",
            OBJECT_DESCRIPTIONS[kind],
            "",
            "| Slot | Tier | Required rationale | Current route |",
            "|---|---|---|---|",
        ]
        for slot in kind_slots:
            route = (
                f"`{slot.coordinate}` — REPLAYABLE (see above)"
                if slot.mechanized else "UNKNOWN — no registered objective"
            )
            lines.append(
                f"| `{kind.value}-{slot.tier.value}` | {slot.tier.name.title()} | "
                f"{slot.rationale} | {route} |"
            )
        lines.append("")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--source-ref", default="WORKTREE")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        result = render(args.source.resolve(), source_ref=args.source_ref)
    except ValueError as exc:
        raise SystemExit(f"[META-TIER SOURCE ERROR] {exc}") from None
    if args.check:
        if not args.output.is_file() or args.output.read_bytes() != result.encode("utf-8"):
            raise SystemExit("[META-TIER DRIFT] output differs from selected source")
        print(f"[META-TIER OK] {args.output} matches selected source")
        return
    args.output.write_text(result, encoding="utf-8", newline="\n")
    print(f"wrote {args.output} ({len(result.splitlines())} lines)")


if __name__ == "__main__":
    main()
