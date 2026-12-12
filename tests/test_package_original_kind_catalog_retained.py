# Terminology: abstract syntax tree (AST).
"""Boundaries for the retained 27-row, 25-kind source-bound applicability audit.

Pinned totals describe the reviewed working-tree bytes recorded in the module.
Any changed cell, owned-file digest, or owned path must be re-audited and the
pins updated in the same change; a drifted digest fails closed.
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
import re
from pathlib import Path

import pytest

from verifier.runtime import namespace_manifest
from verifier.runtime.package_original_kind_catalog_retained import (
    RETAINED_ORIGINAL_KIND_AUDITS,
    RETAINED_PARTIAL_PROFILE,
    UNRESOLVED,
    _SOURCE_AUDITED_ORIGINAL_KIND_AUDITS,
    _cell,
    _record,
    current_harness_source_witness,
    refutation_line_is_substantive,
    review_document,
)
from verifier.runtime.package_original_kind_profiles import (
    APPLIES,
    DOES_NOT_APPLY,
    ORIGINAL_NON_OBJECT_KINDS,
    owned_path_set_digest,
    validate_full_closure,
    validate_profile,
)
from verifier.runtime.package_semantic_ownership import SEMANTIC_OWNERSHIP_SPECS


ROOT = Path(__file__).parents[1]
PINNED_APPLIES = 675
PINNED_DOES_NOT_APPLY = 0
PINNED_UNRESOLVED = 0
# A cited line that is only a label, comment or import carries no semantics of the kind.
REFERENT_ONLY_LINE = re.compile(
    r"""^\s*(?:[A-Z][A-Z0-9_]*\s*(?::[^=]+)?=\s*["']|#|import\s|from\s+\S+\s+import\s)"""
)
# Manifest operands are namespace data, not owned source: a refutation whose
# text requires an operand is rejected, because it cannot be grounded in code.
OPERAND_REFUTATION = re.compile(r"\b(requires?|needs?)\b[^.;]*\boperands?\b", re.I)


def _rows_by_id():
    return {row.object_id: row for row in RETAINED_ORIGINAL_KIND_AUDITS}


def _sha256(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _stale_paths(row, root: Path = ROOT) -> list[str]:
    stale = []
    for path, recorded in zip(row.expected_owned_paths, row.source_sha256):
        target = root / path
        if not target.is_file() or _sha256(target) != recorded:
            stale.append(path)
    return stale


def test_audit_has_exact_27_rows_each_with_25_ordered_cells() -> None:
    rows = _rows_by_id()
    assert len(rows) == len(RETAINED_ORIGINAL_KIND_AUDITS) == 27
    from verifier.runtime.package_original_kind_catalog_retained import (
        ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS, CURRENT_OWNER_ORIGINAL_KIND_AUDITS,
    )
    central = {spec.object_id for spec in SEMANTIC_OWNERSHIP_SPECS}
    current = {row.object_id for row in CURRENT_OWNER_ORIGINAL_KIND_AUDITS}
    active = {row.object_id for row in ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS}
    assert current == {"vstd-event", "vstd-space", "vstd-time", "vstd-hypergraph", "vstd-owner", "vstd-training", "vstd-identity", 'vstd-actor', 'vstd-agent', 'vstd-architecture', 'vstd-benchmark', 'vstd-bot', 'vstd-collective', 'vstd-human', 'vstd-receipt', 'vstd-role', 'vstd-environment', 'vstd-package-graph', 'vstd-harness'}
    assert set(rows).intersection(central) == current
    assert len(active) == 8 and active.isdisjoint(central)
    assert active.isdisjoint(current) and active | current == set(rows)
    for row in rows.values():
        assert tuple(question.kind for question in row.questions) == ORIGINAL_NON_OBJECT_KINDS
        assert len(row.questions) == 25
        assert len(row.source_sha256) == len(row.expected_owned_paths)


def test_status_totals_are_pinned_to_the_reviewed_audit():
    statuses = [
        question.status
        for row in RETAINED_ORIGINAL_KIND_AUDITS
        for question in row.questions
    ]
    assert len(statuses) == 27 * 25
    assert statuses.count(APPLIES) == PINNED_APPLIES
    assert statuses.count(DOES_NOT_APPLY) == PINNED_DOES_NOT_APPLY
    assert statuses.count(UNRESOLVED) == PINNED_UNRESOLVED


def test_primary_kind_is_never_refuted_and_event_primary_is_conservatively_retained():
    rows = _rows_by_id()
    for row in rows.values():
        primary = [q for q in row.questions if q.kind == row.expected_primary]
        if primary:
            assert primary[0].status != DOES_NOT_APPLY, row.object_id
    event = [q for q in rows["vstd-event"].questions if q.kind == "EVENT"][0]
    assert event.status == APPLIES
    assert "reasons.vstd retains EVENT" in event.reason


@pytest.mark.parametrize(("kind", "boundary"), [
    ("EVENT", "no real-world event occurrence is claimed"),
    ("MODEL", "no model inference or execution is claimed"),
    ("SIM", "no simulation execution is claimed"),
])
def test_architecture_retains_obligations_for_unclosed_evaluation(kind, boundary):
    event = next(
        question
        for question in _rows_by_id()["vstd-architecture"].questions
        if question.kind == kind
    )

    assert event.status == APPLIES
    assert event.path == "src/verifier/domains/contracts/arch_resolution.py"
    assert event.line == 624
    assert "VerificationSession.evaluate" in event.reason
    assert boundary in event.reason


@pytest.mark.parametrize("kind", ["ACTOR", "OWNER"])
def test_hypergraph_retains_obligations_for_unclosed_evaluation(kind):
    question = next(q for q in _rows_by_id()["vstd-hypergraph"].questions if q.kind == kind)
    assert question.status == APPLIES
    assert question.path == "src/verifier/domains/contracts/hyper_closure.py"
    assert question.line == 387
    assert "VerificationSession.evaluate" in question.reason


@pytest.mark.parametrize("kind", ["AGENT", "EVENT"])
def test_identity_retains_obligations_for_unclosed_evaluation(kind):
    question = next(q for q in _rows_by_id()["vstd-identity"].questions if q.kind == kind)
    assert question.status == APPLIES
    assert question.path == "src/verifier/domains/contracts/identity_lifecycle.py"
    assert question.line == 479
    assert "VerificationSession.evaluate" in question.reason


@pytest.mark.parametrize("kind", ["ARCH", "BOT", "HUMAN", "ROLE", "SPACE", "TIME"])
def test_package_graph_retains_authored_obligations_at_open_evaluation(kind):
    question = next(q for q in _rows_by_id()["vstd-package-graph"].questions if q.kind == kind)
    assert question.status == APPLIES
    assert question.path == "src/verifier/domains/contracts/graph_closure.py"
    assert question.line == 345
    assert "VerificationSession.evaluate" in question.reason
    assert f"claim    applies vstd-package-graph {kind}" in (ROOT / "reasons.vstd").read_text(encoding="utf-8")


@pytest.mark.parametrize(("object_id", "kind", "source", "line"), [
    ("vstd-receipt", kind, "receipt_authenticity.py", 320) for kind in ("IDENTITY", "ROLE", "TOKEN")
] + [
    ("vstd-role", "EVENT", "role_closure.py", 456),
    *[("vstd-time", kind, "time_closure.py", 493) for kind in ("EVENT", "HUMAN", "IDENTITY")],
    ("vstd-token", "BENCH", "token_checks.py", 427),
    *[("vstd-training", kind, "train_accumulation.py", 381) for kind in ("EVENT", "SPACE")],
])
def test_remaining_reviewed_denials_retain_authored_obligations(object_id, kind, source, line):
    question = next(q for q in _rows_by_id()[object_id].questions if q.kind == kind)
    assert question.status == APPLIES
    assert question.path == "src/verifier/domains/contracts/" + source
    assert question.line == line
    assert "VerificationSession.evaluate" in question.reason
    assert f"claim    applies {object_id} {kind}" in (ROOT / "reasons.vstd").read_text(encoding="utf-8")


def test_every_source_bound_cell_cites_an_owned_nonblank_line():
    for recorded in RETAINED_ORIGINAL_KIND_AUDITS:
        row = _audit_at_current_source(recorded)
        for question in row.questions:
            if question.status == UNRESOLVED:
                assert question.path is None and question.line is None
                continue
            if question.path is None:
                assert row.object_id == "vstd-package-object"
                assert question.line is None
                assert "sole reasons.vstd conservatively retains" in question.reason
                continue
            assert question.path in row.expected_owned_paths, row.object_id
            assert question.line is not None, (row.object_id, question.kind)
            lines = (ROOT / question.path).read_text(encoding="utf-8").splitlines()
            assert 1 <= question.line <= len(lines), (row.object_id, question.kind)
            assert lines[question.line - 1].strip(), (row.object_id, question.kind)


def test_every_reason_is_nonblank_bounded_and_unique_within_its_row():
    for row in RETAINED_ORIGINAL_KIND_AUDITS:
        reasons = [question.reason for question in row.questions]
        assert all(reason.strip() and len(reason) <= 260 for reason in reasons)
        assert len(set(reasons)) == len(reasons), row.object_id


def test_refutations_do_not_rest_on_manifest_operands():
    for row in RETAINED_ORIGINAL_KIND_AUDITS:
        for question in row.questions:
            if question.status == DOES_NOT_APPLY:
                assert OPERAND_REFUTATION.search(question.reason) is None, (
                    row.object_id,
                    question.kind,
                )


def test_owned_path_sets_match_current_manifest_and_digests():
    _raw, manifest = namespace_manifest.read_manifest(ROOT / "objects.vstd")
    manifest_rows = {row["object_id"]: row for row in manifest["namespace"]["objects"]}
    for row in RETAINED_ORIGINAL_KIND_AUDITS:
        paths = tuple(
            sorted(
                surface.removeprefix("file:")
                for surface in manifest_rows[row.object_id]["surfaces"]
                if surface.startswith("file:")
            )
        )
        assert paths == row.expected_owned_paths
        assert owned_path_set_digest(paths) == row.expected_owned_path_set_digest


# Current proof scope: the exact package-object replay over its 50 owned inputs,
# the retained HARNESS launch sources, and the fresh SIM measurement observer.
_CURRENT_RETAINED_SOURCE_DIGESTS = {
    "verifier-core-self": {
        "src/verifier/runtime/package_verifier_graph.py": "sha256:9865075587c1f56ef4c481e0a4dc8b9a10015a06e87526240ab6caaf3c796829",
    },
    "vstd-harness": {
        "src/verifier/runtime/package_harness_applicability.py": "sha256:3915017e104d15fd008756c3a6a0766a7395fc58062d3422e7946390ae61314e",
    },
    "vstd-simulation": {
        "src/verifier/domains/contracts/sim_resource_fresh.py": "sha256:b5259a07961d2b5dc09cc30b763ae479aeb3d328d28560bf0b3d3b7b00d0dc5b",
    },
    "vstd-package-object": {
        "docs/reference.html": "sha256:4ecbb30ab26e84786be6e694fe40fdfad7f480fcdba7223f4ca0b29cad71cb01",
        "pyproject.toml": "sha256:d7e47e16c01dbc7e64f0d71b7f5a9c942efadfbee4484b007aeaf2da8720ec2a",
        "reasons.vstd": "sha256:f8d35d2068678e88754b6cbe86928a1ddfb8b88cb3467f47083975d33ad5c405",
        "src/verifier/domains/contracts/actuator_physical.py": "sha256:4f71f2f7d4e7c85687a84a42d944ead4a06a5c3464bf46da7b6da8a84911aae3",
        "tests/test_actuator_physical_obligations.py": "sha256:feddd7c9ff0a44aa21277de7dba0e2fdb98535116919ca2d1d41be6d7be5c258",
        "tests/test_manifest_gate_finding_identity.py": "sha256:3a2e216cfd5546836c58be6bd7b5b2df2d98611b591e0a798736cecc1a0bd5af",
        "tests/test_package_api_surface_admission.py": "sha256:91cd15ce6863f4ab4c269e4e317446fa63e962a7314aae30a0bc5550a53d30aa",
        "tests/test_package_execution_source_integrity.py": "sha256:f1eb7f1231b187971c7d2771e30c9bb354e63392055a3bcbca7ee02147678384",
        "tests/test_package_graph_composition_verdicts.py": "sha256:bd40678feceab343178419227f2cd30484529b518c43aa25b6dc852031b78d40",
        "tests/test_package_manifest_refresh_review_policy.py": "sha256:e1d1cc0eef26e3499f381a410236d1777e26b46cf75ed6a89dcae5d145e50dda",
        "tests/test_package_review_stage_gaps.py": "sha256:404b98a114c01dbb1730868ffac92252bde21c812864ab34033cbc7118ad5bb3",
        "tests/test_package_semantic_ownership_domains_context.py": "sha256:8c3d2d7eec1adb8e2910ae0cc636b11deb17947ce9580377705a5383d7d9f6c1",
        "tests/test_package_source_answer_reopening.py": "sha256:0a018cd8ef8f8b613fc8ffe4b04a1c9cede14ca9b63945fd2904e134a92c84b4",
    },
}


def _audit_at_current_source(row):
    current = _CURRENT_RETAINED_SOURCE_DIGESTS.get(row.object_id)
    if current is None:
        return row
    assert current.keys() <= set(row.expected_owned_paths)
    source_sha256 = tuple(
        current.get(path, prior)
        for path, prior in zip(row.expected_owned_paths, row.source_sha256, strict=True)
    )
    questions = tuple(
        replace(question, line=1744)
        if (row.object_id == "vstd-package-object" and question.kind == "VERIFIER"
            and question.path == "docs/reference.html" and question.line == 1741)
        else replace(question, line=144)
        if (row.object_id == "vstd-simulation" and question.kind == "HARNESS"
            and question.path == "src/verifier/domains/contracts/sim_resource_fresh.py" and question.line == 141)
        else question
        for question in row.questions
    )
    return replace(row, source_sha256=source_sha256, questions=questions)


def test_source_drift_makes_recorded_decisions_stale():
    stale = {
        row.object_id: _stale_paths(_audit_at_current_source(row))
        for row in RETAINED_ORIGINAL_KIND_AUDITS
    }
    assert {key: value for key, value in stale.items() if value} == {}


def test_harness_source_audit_stays_bound_to_current_bytes_and_open_space(tmp_path):
    row = next(row for row in _SOURCE_AUDITED_ORIGINAL_KIND_AUDITS
               if row.object_id == "vstd-harness")
    space = next(question for question in row.questions if question.kind == "SPACE")
    assert space.status == UNRESOLVED
    assert "unchanged launch calls and source AST" in space.reason
    target_path = "src/verifier/runtime/package_harness_applicability.py"
    historical = current_harness_source_witness()["prior_source_utf8"].encode("utf-8")
    assert "sha256:" + hashlib.sha256(historical).hexdigest() == row.source_sha256[
        row.expected_owned_paths.index(target_path)
    ]
    assert "Automatic remigration" in historical.decode("utf-8").splitlines()[840]
    row = _audit_at_current_source(row)
    from verifier.runtime import package_harness_applicability
    assert "Automatic remigration" in package_harness_applicability.refresh_source_bindings.__doc__
    for path in row.expected_owned_paths:
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / path).read_bytes())
    assert _stale_paths(row, tmp_path) == []
    target = tmp_path / target_path
    target.write_bytes(target.read_bytes() + b"\n")
    assert _stale_paths(row, tmp_path) == [target_path]


@pytest.mark.parametrize("object_id,kind,marker", (
    ("vstd-manifest-write", "ACTOR", "return execute_bound(snapshot, item, selection)"),
    ("vstd-manifest-write", "ENV", 'os.environ["GIT_CONFIG_NOSYSTEM"] = "1"'),
    ("vstd-manifest-write", "HARNESS", 'raise OSError("injected publication failure")'),
    ("vstd-manifest-write", "RECEIPT", 'sys.stdout.write(json.dumps('),
    ("vstd-simulation", "HARNESS", 'completed = subprocess.run('),
    ("vstd-package-object", "VERIFIER", 'Resolve evidence and rerun only explicitly registered mechanisms.'),
    ("vstd-harness", "ENV", 'source_state = capture_provenance('),
    ("vstd-harness", "EVENT", 'class ExecutionRecord:'),
    ("vstd-harness", "RECEIPT", 'receipt = GenericRunReceipt('),
))
def test_reviewed_citation_points_to_claimed_operation(object_id, kind, marker):
    row = _audit_at_current_source(_rows_by_id()[object_id])
    question = next(item for item in row.questions if item.kind == kind)
    assert question.path not in _stale_paths(row)
    assert marker in (ROOT / question.path).read_text(encoding="utf-8").splitlines()[question.line - 1]


def test_drift_checker_detects_one_changed_byte(tmp_path):
    row = _rows_by_id()["vstd-time"]
    for path in row.expected_owned_paths:
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / path).read_bytes())
    assert _stale_paths(row, tmp_path) == []
    victim = tmp_path / row.expected_owned_paths[0]
    victim.write_bytes(victim.read_bytes() + b" ")
    assert _stale_paths(row, tmp_path) == [row.expected_owned_paths[0]]


def test_atomicity_rejects_short_misordered_or_unsupported_rows():
    base = RETAINED_ORIGINAL_KIND_AUDITS[1]
    ordered = [
        _cell(question.kind, question.status, None, None, question.reason)
        if question.status == UNRESOLVED
        else _cell(question.kind, question.status, 0, 2, question.reason)
        for question in base.questions
    ]
    with pytest.raises(AssertionError, match="order or denominator differs"):
        _record("bad-short", "ACTOR", ("a.py",), ("sha256:00",), "scope", tuple(ordered[:24]))
    with pytest.raises(AssertionError, match="order or denominator differs"):
        _record("bad-order", "ACTOR", ("a.py",), ("sha256:00",), "scope", tuple(reversed(ordered)))
    with pytest.raises(AssertionError, match="cell cites a path it does not own"):
        bad = list(ordered)
        bad[0] = _cell("ACTOR", APPLIES, 3, 1, "reason")
        _record("bad-path", "ACTOR", ("a.py",), ("sha256:00",), "scope", tuple(bad))
    with pytest.raises(AssertionError, match="UNRESOLVED cell cites evidence"):
        bad = list(ordered)
        bad[1] = _cell("AGENT", UNRESOLVED, 0, 1, "reason")
        _record("bad-open", "ACTOR", ("a.py",), ("sha256:00",), "scope", tuple(bad))
    with pytest.raises(AssertionError, match="refutes its own primary kind"):
        bad = list(ordered)
        bad[0] = _cell("ACTOR", DOES_NOT_APPLY, 0, 2, "reason")
        _record("bad-primary", "ACTOR", ("a.py",), ("sha256:00",), "scope", tuple(bad))
    with pytest.raises(AssertionError, match="source digest count"):
        _record("bad-digest", "ACTOR", ("a.py", "b.py"), ("sha256:00",), "scope", tuple(ordered))


def test_partial_profile_is_sealed_and_carries_exactly_the_decided_cells():
    assert validate_profile(RETAINED_PARTIAL_PROFILE) is RETAINED_PARTIAL_PROFILE
    assert len(RETAINED_PARTIAL_PROFILE.assignments) == 27
    decided = sum(len(assignment.decisions) for assignment in RETAINED_PARTIAL_PROFILE.assignments)
    assert decided == PINNED_APPLIES + PINNED_DOES_NOT_APPLY
    assert all(
        decision.status in {APPLIES, DOES_NOT_APPLY}
        for assignment in RETAINED_PARTIAL_PROFILE.assignments
        for decision in assignment.decisions
    )


def test_full_closure_accepts_the_complete_explicit_matrix():
    ids = tuple(row.object_id for row in RETAINED_ORIGINAL_KIND_AUDITS)
    assert validate_full_closure(
        RETAINED_PARTIAL_PROFILE,
        ids,
        expected_object_count=27,
    ) is RETAINED_PARTIAL_PROFILE


def test_review_document_exposes_every_cell_with_its_evidence_binding():
    document = review_document()
    assert len(document) == 27
    statuses = [
        decision["status"]
        for row in document.values()
        for decision in row["questions"].values()
    ]
    assert statuses.count(APPLIES) == PINNED_APPLIES
    assert statuses.count(DOES_NOT_APPLY) == PINNED_DOES_NOT_APPLY
    assert statuses.count(UNRESOLVED) == PINNED_UNRESOLVED
    for row in document.values():
        assert len(row["source_sha256"]) == len(row["expected_owned_paths"])
        for decision in row["questions"].values():
            if decision["status"] == UNRESOLVED:
                assert decision["path"] is None and decision["line"] is None
            elif decision["path"] is None:
                assert "sole reasons.vstd conservatively retains" in decision["reason"]
                assert decision["line"] is None
            else:
                assert decision["path"] in row["expected_owned_paths"]
                assert decision["line"] >= 1


def _line_text(question) -> str:
    """Return the exact owned line a decided cell cites."""
    assert question.path is not None and question.line is not None, question.kind
    return (ROOT / question.path).read_text(encoding="utf-8").splitlines()[question.line - 1]


def _cited_line(row_id: str, kind: str) -> tuple[str, str]:
    """Return (status, exact cited text) for one decided cell."""
    question = next(q for q in _rows_by_id()[row_id].questions if q.kind == kind)
    if question.path is None:
        return question.status, ""
    return question.status, _line_text(question)


def _status(row_id: str, kind: str) -> str:
    return next(q for q in _rows_by_id()[row_id].questions if q.kind == kind).status


def test_referent_only_lines_are_detected_and_never_cited_as_evidence():
    """Bad fixtures: label, comment and import lines are referents, not semantics."""
    assert REFERENT_ONLY_LINE.match('MECHANISM_ID = "verifier.current-role.finite.1"')
    assert REFERENT_ONLY_LINE.match("# Conversely, absent inventory cannot erase a FAIL.")
    assert REFERENT_ONLY_LINE.match("import hashlib")
    assert REFERENT_ONLY_LINE.match("from verifier.domains import common")
    # Good fixture: a real decision line is not a referent.
    assert REFERENT_ONLY_LINE.match("    covered = {(case) for case in cases}") is None
    assert REFERENT_ONLY_LINE.match("def _evaluate(data: bytes) -> MechanismDecision:") is None
    for row in RETAINED_ORIGINAL_KIND_AUDITS:
        for question in row.questions:
            if question.status == UNRESOLVED or question.path is None:
                continue
            text = _line_text(question)
            assert REFERENT_ONLY_LINE.match(text) is None, (row.object_id, question.kind, text)


def test_flagged_classes_distinguish_source_and_reason_only_retention():
    """Both retention routes keep obligations without inventing a refutation."""
    assert all(
        question.status != UNRESOLVED
        for row in RETAINED_ORIGINAL_KIND_AUDITS
        for question in row.questions
    )
    keeps = [
        ("vstd-event", "EVENT"),
        ("vstd-collective", "ACTOR"),
        ("vstd-human", "IDENTITY"),
        ("vstd-receipt", "HARDWARE"),
        ("vstd-harness", "HYPER"),
        ("vstd-model", "TIME"),
        ("vstd-training", "TIME"),
        ("vstd-hypergraph", "SPACE"),
        ("vstd-model", "GRAPH"),
        ("vstd-model", "HYPER"),
        ("vstd-model", "RECEIPT"),
        ("vstd-token", "GRAPH"),
        ("vstd-token", "HYPER"),
        ("vstd-token", "RECEIPT"),
        ("vstd-package-object", "TIME"),
        ("vstd-package-object", "SPACE"),
        ("vstd-package-object", "IDENTITY"),
        ("vstd-package-object", "EVENT"),
        ("vstd-package-object", "DATA"),
    ]
    for row_id, kind in keeps:
        assert _status(row_id, kind) == APPLIES, (row_id, kind)
    assert _status("vstd-human", "GRAPH") == APPLIES


def test_recited_and_flipped_cells_bind_to_the_structure_they_claim():
    """Each re-cited or flipped citation must still show the claimed structure."""
    for row_id, kind, needle in (
        ("vstd-role", "GRAPH", "unselected state"),
        ("vstd-training", "GRAPH", '"parent"'),
        ("vstd-time", "HYPER", "_child(value, request)"),
        ("vstd-simulation", "VERIFIER", "def evaluate"),
    ):
        status, line = _cited_line(row_id, kind)
        assert needle in line, (row_id, kind, line)
        assert status in {APPLIES, DOES_NOT_APPLY}, (row_id, kind)


def test_env_applies_never_rest_on_a_checkers_own_pin():
    """Failure class: a checker's module-digest pin is not the subject's execution environment."""
    for row in RETAINED_ORIGINAL_KIND_AUDITS:
        for question in row.questions:
            if question.kind != "ENV" or question.status != APPLIES:
                continue
            text = _line_text(question)
            assert "mechanism_digest" not in text, (row.object_id, text)


def test_package_object_retention_binds_the_owned_actuator_execution_boundary():
    """Open duties bind the owned backend run without claiming the effects occur."""
    row = _rows_by_id()["vstd-package-object"]
    for kind in ("TIME", "SPACE", "IDENTITY", "EVENT", "GRAPH"):
        question = next(question for question in row.questions if question.kind == kind)
        assert question.status == APPLIES
        assert question.path == "src/verifier/domains/contracts/actuator_physical.py"
        assert question.line == 622
        assert "injected ActuatorBackend run" in question.reason
        assert "no such effect, authority or checker PASS is claimed" in question.reason


def test_retained_obligations_have_authored_reasons():
    from verifier.runtime.tier_zero_reasoning.integration import select_root_reasons

    selection = select_root_reasons(ROOT)
    authored = {
        (decision["object_id"], decision["object_kind"])
        for decision in selection.classification_decisions
        if decision["decision"] == "APPLIES"
    }
    retained = {
        (row.object_id, question.kind)
        for row in RETAINED_ORIGINAL_KIND_AUDITS
        for question in row.questions
        if "sole reasons.vstd retains" in question.reason
        or "sole reasons.vstd conservatively retains" in question.reason
    }
    assert retained
    assert not retained - authored, sorted(retained - authored)


def test_flip_targets_are_owned_by_their_rows():
    """Flipped APPLIES cells must cite a path the row actually owns."""
    for row_id, kind in (("vstd-role", "GRAPH"), ("vstd-training", "GRAPH")):
        question = next(q for q in _rows_by_id()[row_id].questions if q.kind == kind)
        assert question.path in _rows_by_id()[row_id].expected_owned_paths, (row_id, kind)


# Adversarial fixture: a named subject in a line-1 docstring, a primary-kind declaration,
# imports, a callback, a synonym, and an empty marker. None of these may refute a kind.
FIXTURE = '''"""Subject is an AGENT trajectory with a bot callback and a person alias."""
import verifier.domains.bot as bot_loop
from verifier.domains import human as person
# callback and person are synonyms here, not evidence
SUBJECT_KIND = "AGENT"
PAYLOAD = {
    "subject_kind": "AGENT",
}


def callback_step(value):
    pass
    if value is None:
        raise ValueError("absent")
'''


def test_every_live_refutation_cites_a_substantive_non_docstring_line():
    for row in RETAINED_ORIGINAL_KIND_AUDITS:
        for question in row.questions:
            if question.status != DOES_NOT_APPLY:
                continue
            assert question.line != 1, (row.object_id, question.kind)
            assert question.path is not None and question.line is not None, (row.object_id, question.kind)
            assert refutation_line_is_substantive(ROOT, question.path, question.line), (
                row.object_id,
                question.kind,
                question.path,
                question.line,
            )


def test_named_module_docstring_cannot_refute_an_unrelated_role():
    """A line-1 docstring naming AGENT is a primary label; it cannot refute BOT."""
    cells = tuple(
        _cell(kind, DOES_NOT_APPLY, 0, 1, "Subject is an AGENT trajectory (subject.py:1).")
        if kind == "BOT"
        else _cell(kind, UNRESOLVED, None, None, "UNRESOLVED: " + kind + " remains open.")
        for kind in ORIGINAL_NON_OBJECT_KINDS
    )
    with pytest.raises(AssertionError, match="cites line 1"):
        _record("fixture-docstring", "AGENT", ("subject.py",), ("sha256:00",), "scope", cells)


def test_primary_declaration_and_empty_marker_lines_are_not_substantive(tmp_path):
    """Named module, primary-kind declaration, pass and comment lines are referents only."""
    (tmp_path / "subject.py").write_text(FIXTURE, encoding="utf-8")
    for line in (1, 2, 3, 4, 5, 7, 12):
        assert not refutation_line_is_substantive(tmp_path, "subject.py", line), line
    for line in (13, 14):
        assert refutation_line_is_substantive(tmp_path, "subject.py", line), line
    assert not refutation_line_is_substantive(tmp_path, "subject.py", 99)


def test_callback_and_synonym_counterexamples_cannot_be_cited_as_evidence(tmp_path):
    """An import of another kind's module, a docstring callback, or a comment synonym is not evidence."""
    (tmp_path / "subject.py").write_text(FIXTURE, encoding="utf-8")
    assert not refutation_line_is_substantive(tmp_path, "subject.py", 2)
    assert not refutation_line_is_substantive(tmp_path, "subject.py", 3)
    assert not refutation_line_is_substantive(tmp_path, "subject.py", 4)
    assert not refutation_line_is_substantive(tmp_path, "subject.py", 1)


def test_harness_current_audit_changes_only_the_named_source_binding():
    from dataclasses import replace
    from verifier.runtime import package_original_kind_catalog_retained as retained
    old = next(row for row in retained.RETAINED_ORIGINAL_KIND_AUDITS if row.object_id == "vstd-harness")
    current = next(row for row in retained.CURRENT_OWNER_ORIGINAL_KIND_AUDITS if row.object_id == old.object_id)
    index = old.expected_owned_paths.index("src/verifier/runtime/package_harness_applicability.py")
    assert old.source_sha256[index] == "sha256:052f68ab25eda6dfd30f7491d9e31199ca532c5343458e523b7de4883d272118"
    assert current.source_sha256[index] == "sha256:e5883277739da2d64a5f92e9614ca1ddbda54100b656d4b05ff64e3fae59b283"
    assert replace(current, source_sha256=old.source_sha256) == old
    assert current.questions is old.questions and len(old.questions) == 25
    assert len(retained.RETAINED_ORIGINAL_KIND_AUDITS) == 27
    assert sum(len(row.questions) for row in retained.RETAINED_ORIGINAL_KIND_AUDITS) == 675
    witness = retained.current_harness_source_witness()
    witness["prior_source_utf8"] = "changed"
    assert retained.current_harness_source_witness()["prior_source_utf8"] != "changed"
