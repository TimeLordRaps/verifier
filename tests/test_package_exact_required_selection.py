"""Exact root-authored requirements survive uncertain source classifications."""
from types import SimpleNamespace

import pytest

from verifier.core.namespace import NamespaceObject
from verifier.runtime import package_polish as polish, package_source_contracts
from verifier.runtime.tier_zero_reasoning.integration import select_root_reasons


@pytest.fixture
def setup(tmp_path):
    coordinates = {
        "BENCH-1.1", "BENCH-1.2", "BENCH-1.4", "BENCH-2.1", "BENCH-3.6",
        "ENV-1.1", "ENV-1.2", "ENV-1.3", "ENV-1.4", "ENV-1.5", "ENV-2.3", "ENV-3.3",
        "HARNESS-1.1", "HARNESS-1.6", "HARNESS-2.1", "HARNESS-2.2", "HARNESS-2.3", "HARNESS-3.1",
        "HYPER-1.1", "HYPER-2.3", "HYPER-3.1",
        "RECEIPT-1.1", "RECEIPT-2.1", "RECEIPT-3.1",
        "VERIFIER-1.1", "VERIFIER-2.1", "VERIFIER-3.1",
    }
    roles = {"BENCH", "ENV", "HARNESS", "HYPER", "RECEIPT", "VERIFIER"}
    coordinates.update(f"{kind}-{tier}.90" for kind in roles for tier in (1, 2, 3))
    assert len(coordinates) == 45
    ledger = "\n".join(
        f"reason required-{index}\n"
        "  about    subject\n"
        f"  claim    obligation subject {coordinate} REQUIRED\n"
        "  basis    declared objects.vstd\n"
        "  note     The exact instance requires assessment.\n"
        for index, coordinate in enumerate(sorted(coordinates))
    )
    (tmp_path / "objects.vstd").write_text("{}", encoding="utf-8")
    (tmp_path / "reasons.vstd").write_text(ledger, encoding="utf-8")
    selection = select_root_reasons(tmp_path)
    item = NamespaceObject.create("subject", "OBJECT", {}, {})
    verifier = NamespaceObject.create("test-verifier", "VERIFIER", {}, {})
    row = {"object_id": item.object_id, "kind": "OBJECT", "specializations": [],
           "surfaces": [], "classification": {
               kind: {"status": "UNRESOLVED", "reason": "Open question.", "evidence": []}
               for kind in roles}}
    return tmp_path, item, verifier, row, roles, coordinates, selection


def requirements(row, roles):
    return SimpleNamespace(kinds=lambda _: set(roles), declarations={row["object_id"]: row},
                           execution_mechanisms={}, basis=lambda _, kind: {"kind": kind},
                           report={"source_census_digest": None})


class NoSourcePass:
    def evaluate(self, *args, **kwargs):
        raise AssertionError("source checker was reached without source-role evidence")
    def refute_native_runtime_variant(self, *args, **kwargs):
        return None


def evaluate(setup, *, row=None, roles=None, coordinates=None, source=None, evidence=None,
             selection=None, complete=False):
    root, item, verifier, default_row, default_roles, all_coordinates, default_selection = setup
    row = default_row if row is None else row
    roles = default_roles if roles is None else roles
    return polish._instance_obligations(
        3, (item,), root, verifier, {"results": []}, kinds=requirements(row, roles),
        source_contracts=source, evidence=evidence,
        coordinates=all_coordinates if coordinates is None else coordinates,
        reason_selection=default_selection if selection is None else selection,
        require_whole_namespace_reason_scope=complete)


def test_exact_reasons_preserve_45_routes_without_establishing_source_roles(setup):
    _, _, _, row, roles, coordinates, _ = setup
    rows = evaluate(setup, source=NoSourcePass())
    assert {r["coordinate"] for r in rows} == coordinates
    source_rows = [r for r in rows if r["coordinate"].endswith(".90")]
    assert len(source_rows) == 18
    assert all(r["status"] == "UNKNOWN" and r["checker_status"] == "NOT_RUN" for r in source_rows)
    assert requirements(row, roles).kinds("subject") == roles


def test_required_routes_survive_missing_effective_kind(setup):
    _, _, _, _, roles, coordinates, _ = setup
    rows = evaluate(setup, roles=roles - {"BENCH"}, source=NoSourcePass())
    assert {r["coordinate"] for r in rows} == coordinates
    assert all(r["status"] == "UNKNOWN" for r in rows if r["coordinate"].startswith("BENCH-"))


def test_role_denial_without_nontrigger_keeps_required_routes_unknown(setup):
    _, _, _, row, roles, coordinates, _ = setup
    row["classification"]["BENCH"]["status"] = "DOES_NOT_APPLY"
    bench = {c for c in coordinates if c.startswith("BENCH-")}
    rows = evaluate(setup, roles=roles - {"BENCH"}, coordinates=bench,
                    source=NoSourcePass())
    assert {r["coordinate"] for r in rows} == bench
    assert all(r["status"] == "UNKNOWN" and r["checker_status"] == "NOT_RUN" for r in rows)
    assert all("PACKAGE_REQUIRED_SOURCE_ROLE_UNRESOLVED" in r["blockers"]
               for r in rows if r["coordinate"].endswith(".90"))
    assert row["classification"]["BENCH"]["status"] == "DOES_NOT_APPLY"


@pytest.mark.parametrize("mode", ["valid", "absent", "mismatched"])
def test_denied_conditional_native_route_requires_exact_nontrigger(setup, mode):
    _, _, _, row, roles, _, _ = setup
    row["classification"]["BENCH"]["status"] = "DOES_NOT_APPLY"
    cells, _ = polish._obligation_selection_preflight(3, (), requirements(row, roles), None)
    route = next(route for cell in cells for route in cell["registered_route_memberships"]
                 if route["coordinate"] == "BENCH-1.2")
    assert route["applicability"]["mode"] == "CONDITIONAL"
    check = {
        "status": "PASS", "evidence_origin": "INSTALLED_SOURCE_VARIANT_APPLICABILITY_REVIEW",
        "applicability_established": True, "applicability_classification": "CONDITION_NOT_MET",
        "fulfillment_required": False, "native_coordinate": route["coordinate"],
        "conditional_coordinate": route["coordinate"], "condition": route["applicability"]["condition"],
        "applicability_digest": route["applicability_digest"], "condition_status": "NOT_TRIGGERED",
        "reason": "Synthetic source-bound non-trigger for consumer validation.",
    }
    if mode == "mismatched":
        check["condition"] = "A different route condition."
    check["result_digest"] = polish.binding.value_digest(check)
    class CandidateRefutation(NoSourcePass):
        def refute_native_runtime_variant(self, subject, selected_route, **kwargs):
            return None if mode == "absent" else dict(check)
    rows = evaluate(setup, roles=roles - {"BENCH"}, coordinates={"BENCH-1.2"},
                    source=CandidateRefutation())
    assert len(rows) == 1
    if mode == "valid":
        assert rows[0]["status"] == "PASS" and rows[0]["checker_status"] == "NOT_REQUIRED"
        assert rows[0]["applicability"]["classification"] == "CONDITION_NOT_MET"
    else:
        assert rows[0]["status"] == "UNKNOWN"
    assert row["classification"]["BENCH"]["status"] == "DOES_NOT_APPLY"


def test_missing_or_ambiguous_routes_and_capacity_fail_closed(setup, monkeypatch):
    _, item, _, _, _, coordinates, selection = setup
    missing = {"object_id": item.object_id, "coordinate": "BENCH-3.999999", "decision": "REQUIRED",
               "reason": "required", "reason_id": "required", "evidence": []}
    changed = selection._replace(obligation_decisions=(*selection.obligation_decisions, missing))
    with pytest.raises(ValueError, match="PACKAGE_REQUIRED_ROUTE_UNREGISTERED_OR_AMBIGUOUS"):
        evaluate(setup, coordinates={missing["coordinate"]}, selection=changed)
    catalog = package_source_contracts.catalog()
    duplicate = next(r for r in catalog if r["coordinate"] == "BENCH-1.90")
    monkeypatch.setattr(package_source_contracts, "catalog", lambda: [*catalog, duplicate])
    with pytest.raises(ValueError, match="PACKAGE_REQUIRED_ROUTE_UNREGISTERED_OR_AMBIGUOUS"):
        evaluate(setup, coordinates={"BENCH-1.90"})
    monkeypatch.undo()
    monkeypatch.setattr(polish, "MAX_OBLIGATION_INSTANCES", 44)
    with pytest.raises(polish.PackagePolishCapacity):
        evaluate(setup, coordinates=coordinates)


def test_full_scope_reports_unselected_required_object_but_scoped_selection_ignores_it(setup):
    _, _, _, _, _, _, selection = setup
    other = {"object_id": "other-subject", "coordinate": "BENCH-1.90", "decision": "REQUIRED",
             "reason": "required", "reason_id": "other", "evidence": []}
    other_only = selection._replace(obligation_decisions=(other,))
    assert evaluate(setup, selection=other_only, coordinates={"BENCH-1.90"}) == []
    with pytest.raises(ValueError, match="PACKAGE_ROOT_REQUIRED_OBJECT_OUTSIDE_NAMESPACE.*other-subject"):
        evaluate(setup, selection=other_only, coordinates={"BENCH-1.90"}, complete=True)


def test_independent_native_checker_can_pass_with_unresolved_classification(setup):
    root, _, verifier, row, roles, _, selection = setup
    typed = NamespaceObject.create("subject", "BENCH", {}, {})
    class NativeCheck:
        def evaluate(self, item, route):
            return {"status": "PASS", "applicability_established": True,
                    "applicability_reason": "Bounded test proposition."}
    rows = polish._instance_obligations(
        3, (typed,), root, verifier, {"results": []}, kinds=requirements(row, roles),
        evidence=NativeCheck(), coordinates={"BENCH-1.2"}, reason_selection=selection)
    assert len(rows) == 1 and rows[0]["status"] == "PASS"
    assert row["classification"]["BENCH"]["status"] == "UNRESOLVED"
    rows_without_kinds = polish._instance_obligations(
        3, (typed,), root, verifier, {"results": []}, kinds=None,
        evidence=NativeCheck(), coordinates={"BENCH-1.2"}, reason_selection=selection)
    assert len(rows_without_kinds) == 1 and rows_without_kinds[0]["status"] == "PASS"


def test_missing_kind_context_does_not_dispatch_source_checker(setup):
    root, item, verifier, _, _, _, selection = setup
    route = next(r for r in package_source_contracts.catalog() if r["coordinate"] == "BENCH-1.90")
    reasons = {(r["object_id"], r["coordinate"]): r for r in selection.obligation_decisions}
    assert polish._root_required_dispatch_blocker(item, route, "BENCH", None, reasons) == \
        "PACKAGE_REQUIRED_SOURCE_ROLE_UNRESOLVED"
    with pytest.raises(ValueError, match="PACKAGE_REQUIRED_ROUTE_UNREGISTERED_OR_AMBIGUOUS"):
        polish._instance_obligations(
            3, (item,), root, verifier, {"results": []}, kinds=None,
            source_contracts=NoSourcePass(), coordinates={"BENCH-1.90"}, reason_selection=selection)


def prepare_capacity_source_fixture(setup, monkeypatch):
    root, item, _, row, roles, _, selection = setup
    row["classification"]["BENCH"]["status"] = "DOES_NOT_APPLY"
    graph = NamespaceObject.create("test-graph", "GRAPH", {}, {})
    graph_row = {"object_id": graph.object_id, "kind": "GRAPH", "specializations": [], "classification": {}}
    kinds = SimpleNamespace(kinds=lambda oid: roles if oid == item.object_id else {"GRAPH"},
                            declarations={item.object_id: row, graph.object_id: graph_row},
                            execution_mechanisms={}, recapture=lambda: None)
    objects = (item, graph)
    monkeypatch.setattr(polish.self_polish_statics, "_capture_coordinate", lambda _: {"fixture": "stable"})
    monkeypatch.setattr(polish, "_read_manifest", lambda _: b"fixture")
    monkeypatch.setattr(polish.tier_zero_manifest, "_strict_json_document", lambda _: {})
    monkeypatch.setattr(polish.self_polish_estate, "_git_coordinate", lambda _: {"repository": "fixture", "revision": "fixture"})
    manifest = {"objects": [{"object_id": graph.object_id, "object_kind": "GRAPH"}]}
    monkeypatch.setattr(polish.package_manifest, "select", lambda *args, **kwargs: (manifest, {}, objects))
    monkeypatch.setattr(polish, "_semantic_namespace", lambda _: {"objects": [row, graph_row]})
    monkeypatch.setattr(polish.namespace, "assess_composition", lambda *args, **kwargs: {})
    monkeypatch.setattr(polish, "_graph_composition_outcome", lambda *args, **kwargs: ("PASS", "fixture"))
    monkeypatch.setattr(polish, "KindRequirements", lambda *args: kinds)
    monkeypatch.setattr(polish.package_source_contracts, "SourceContractAssessment", lambda *args: object())
    monkeypatch.setattr(polish, "InstanceEvidence", lambda *args, **kwargs: object())
    monkeypatch.setattr(polish, "_graph_declaration_profile", lambda *args, **kwargs: {})
    visited = []
    def source_outcome(_assessment, _evidence, subject, route, **kwargs):
        visited.append((subject.object_id, route["coordinate"]))
        return None, None
    monkeypatch.setattr(polish, "_capacity_source_route_outcome", source_outcome)
    reasons = {(r["object_id"], r["coordinate"]): r for r in selection.obligation_decisions}
    _, expected = polish._obligation_selection_preflight(3, objects, kinds, None, reasons)
    return root, item, expected, visited


def test_capacity_source_replay_matches_producer_and_checks_native_denial(setup, monkeypatch):
    root, item, expected, visited = prepare_capacity_source_fixture(setup, monkeypatch)
    replay = polish._source_capacity_binding(root, 3)
    assert replay["selected_instance_index"] == expected
    assert replay["reason_authority"] == setup[-1].authority
    assert any(r["object_id"] == item.object_id and r["coordinate"] == "BENCH-1.2" for r in expected)
    assert (item.object_id, "BENCH-1.2") in visited


def test_capacity_source_replay_rejects_missing_root_reasons(setup, monkeypatch):
    root, _, _, _ = prepare_capacity_source_fixture(setup, monkeypatch)
    (root / "reasons.vstd").unlink()
    with pytest.raises(FileNotFoundError):
        polish._source_capacity_binding(root, 3)


def test_capacity_source_replay_rejects_replaced_root_reasons(setup, monkeypatch):
    root, _, _, _ = prepare_capacity_source_fixture(setup, monkeypatch)
    original = polish._capacity_source_route_outcome
    changed = []
    def replace_during_replay(*args, **kwargs):
        if not changed:
            (root / "reasons.vstd").write_text("# replaced\n", encoding="utf-8")
            changed.append(True)
        return original(*args, **kwargs)
    monkeypatch.setattr(polish, "_capacity_source_route_outcome", replace_during_replay)
    with pytest.raises(ValueError, match="PACKAGE_CAPACITY_SOURCE_REASONS_CHANGED_DURING_REPLAY"):
        polish._source_capacity_binding(root, 3)
    assert changed
