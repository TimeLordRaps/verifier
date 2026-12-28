"""Polish step: origin rights, the licence of every source and the origin of every number.

Agent update (Claude, 2026-12-28), not yet read by Tyler.

Tyler asked (2026-12-28) for licence checking and number provenance to be a polish
step: a level that includes it cannot read PASS while any licence or any number's
origin is UNKNOWN. This module is that step. It runs the same mechanism as
``vstd licensing`` (``verifier.licensing.assess``), never a second implementation,
over the package's exact candidate-source census, and maps its result onto the
polish report.

Where it sits (agent decision, for Tyler's later read): Tier 3, STATICS, so Polish 3
and Polish 4 both include it and Polish 0 to 2 are unchanged. Tier 3's question is
"which external constraints and invariants must hold", and its evidence must be
something the subject did not author. Both halves are facts of that kind:

* licences: what each source's licence allows is set by its holder, not by the
  package. This is the package-wide form of DATA-3.5 (origin rights: the licence of
  each source is bound, and the composite term is the meet of its sources), and the
  check is the meet: one FAIL fails, one UNKNOWN leaves the whole UNKNOWN;
* numbers: a number's origin is a fact about where it came from. The check accepts
  only evidence outside the number itself: a quote found in a retained source by its
  digest, a derivation that names its inputs and replay, or an author's choice
  declared by a named person (never an agent). A number with none of these is
  UNKNOWN; the 0/1 syntax rule stays off.

No existing tier becomes easier: this step only adds blockers.

The run is offline. Package archives come from the local store
(``verifier.licensing.store``), checked by their digests, so the same bytes give the
same verdict in any process; a package not yet in the store stays UNKNOWN until
``vstd licensing`` (online) has read it once. Number inventories are cached per file
digest, so an unchanged file is not read again.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

SCHEMA = "verifier-package-origin-rights-1"
TIER = 3
MAX_LISTED = 64
BLOCKER_LICENCES = "PACKAGE_LICENCES_NOT_ESTABLISHED"
BLOCKER_NUMBERS = "PACKAGE_NUMBER_PROVENANCE_NOT_ESTABLISHED"
BLOCKER_UNAVAILABLE = "PACKAGE_ORIGIN_RIGHTS_UNAVAILABLE"
BLOCKER_DRIFT = "PACKAGE_ORIGIN_RIGHTS_SOURCE_CHANGED"
CLAIM_BOUNDARY = (
    "Licences: the repository licence, licence files, SPDX lines, documents that say a licence "
    "is not cleared, and every locked dependency, decided by the named policy from texts read "
    "from retained bytes. Numbers: every numeric literal in readable files of the candidate-source "
    "census, each needing a checked, quoted or person-declared origin. Neither half is legal "
    "advice, and an unreadable file or package stays UNKNOWN."
)


def mechanism_digest() -> str:
    """Digest of the licensing package's own source and of this adapter."""
    from verifier import licensing

    package = Path(licensing.__file__).parent
    parts = sorted(p for p in package.rglob("*") if p.is_file() and p.suffix in {".py", ".json"})
    h = hashlib.sha256()
    for path in [*parts, Path(__file__).resolve()]:
        h.update(path.relative_to(package.parent).as_posix().encode() + b"\0")
        h.update(hashlib.sha256(path.read_bytes()).digest())
    return "sha256:" + h.hexdigest()


def reuse_binding(tier: Any, store: Any = None) -> dict[str, Any] | None:
    """What a reused polish report must still match: this step's mechanism and the store's
    package entries (a package added to or removed from the store can change the verdict)."""
    if type(tier) is not int or tier < TIER:
        return None
    from verifier.licensing.store import Store

    kept = store if store is not None else Store()
    listing = []
    for part in ("records", "archives"):
        base = kept.root / part
        if base.is_dir():
            for path in sorted(base.rglob("*")):
                if path.is_file() and not path.name.startswith(".tmp-"):
                    listing.append([path.relative_to(kept.root).as_posix(), path.stat().st_size])
    return {"mechanism_digest": mechanism_digest(),
            "store_listing_digest": "sha256:" + hashlib.sha256(repr(listing).encode()).hexdigest()}


def _report_digest(report: dict) -> str:
    from verifier.runtime import core_obligation_union as binding

    return binding.value_digest({k: v for k, v in report.items() if k != "assessed_at"})


def _listed(results: list[dict]) -> list[dict]:
    rows = [{"subject": r.get("subject"), "status": r.get("status"), "rule": r.get("rule"),
             **({"licence": r["licence"]} if r.get("licence") else {})}
            for r in results if r.get("status") != "PASS"]
    return rows[:MAX_LISTED]


def assess(root: str | Path, *, store: Any = None) -> dict[str, Any]:
    """Run the step over the census and return a compact, digest-bound record."""
    from verifier import licensing
    from verifier.licensing.store import Store
    from verifier.runtime import self_polish_estate

    selected = Path(root).resolve(strict=True)
    record: dict[str, Any] = {"schema_version": SCHEMA, "tier": TIER, "tier_name": "STATICS",
                              "status": "UNKNOWN", "licences_status": "NOT_RUN",
                              "numbers_status": "NOT_RUN", "blockers": [],
                              "mechanism_digest": None, "claim_boundary": CLAIM_BOUNDARY}
    try:
        record["mechanism_digest"] = mechanism_digest()
        census = self_polish_estate.capture_candidate_source_census(selected)
        files = [row["path"] for row in census["files"]]
        kept = store if store is not None else Store()
        report = licensing.assess(selected, offline=True, store=kept, numbers=True, files=files)
        after = self_polish_estate.capture_candidate_source_census(selected)
    except (OSError, ValueError, RuntimeError, MemoryError, RecursionError) as exc:
        record["blockers"] = [BLOCKER_UNAVAILABLE]
        record["error_type"] = type(exc).__name__
        return record
    if after.get("census_digest") != census.get("census_digest"):
        record["blockers"] = [BLOCKER_DRIFT]
        return record
    nums = report.get("numbers") or {}
    record.update(
        status=report["status"], licences_status=report["licences_status"],
        numbers_status=report["numbers_status"],
        source_census_digest=census["census_digest"],
        licensing_report_digest=_report_digest(report),
        policy=report["policy"],
        repository_licence=report["repository"]["outbound_licence"],
        licence_counts=report["counts"], licences_not_pass=_listed(report["results"]),
        licences_not_pass_total=sum(r.get("status") != "PASS" for r in report["results"]),
        number_counts=nums.get("counts"), numbers_by_place=nums.get("by_place"),
        number_declarations=nums.get("declarations"),
        files_read_as_text_elsewhere=len(report.get("not_read") or []),
    )
    blockers = []
    if report["licences_status"] != "PASS":
        blockers.append(BLOCKER_LICENCES)
    if report["numbers_status"] != "PASS":
        blockers.append(BLOCKER_NUMBERS)
    record["blockers"] = blockers
    return record
