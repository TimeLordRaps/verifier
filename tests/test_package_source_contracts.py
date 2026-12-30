# Terminology: identifier (ID).
from __future__ import annotations

from collections import Counter
from copy import deepcopy
from types import SimpleNamespace

import pytest

from verifier.core.namespace import NamespaceObject
from verifier.runtime import namespace_consequences
from verifier.runtime import package_source_contracts as contracts
from verifier.runtime import (
    added_kind_behavioral_routes,
    manifest_gate,
    package_execution,
    package_polish,
)
from verifier.runtime.namespace_contracts import namespace_registry
from verifier.runtime.tier_zero_profile import value_digest


def _fixture(monkeypatch: pytest.MonkeyPatch, *, added: bool = False,
             added_kind: str | None = None,
             primary_kind: str = "OBJECT"):
    object_id = "fixture-source-object"
    digest = "sha256:" + "1" * 64
    declarations = {}
    classification = {}
    specializations = []
    selected_added_kind = added_kind or ("LEDGER" if added else None)
    if selected_added_kind is not None:
        contract = namespace_registry()[selected_added_kind]
        declarations = {
            obligation.id: {name: obligation.id + ":" + name
                            for name in obligation.declaration_fields}
            for obligation in contract.obligations
        }
        classification = {selected_added_kind: {
            "status": "APPLIES",
            "reason": f"Exact fixture {selected_added_kind} role.",
            "evidence_paths": ["fixture.py"],
        }}
        specializations = [selected_added_kind]
    review = {
        "primary_kind": primary_kind, "owned_paths": ["fixture.py"],
        "classification": classification, "declarations": declarations,
        "claim_boundary": "Fixture source review only.",
    }
    monkeypatch.setattr(contracts, "_review_catalog", lambda: {object_id: review})
    monkeypatch.setattr(contracts, "_INSTALLED_REVIEWS", {object_id: review})
    monkeypatch.setattr(contracts, "_INSTALLED_REVIEW_IDS", frozenset({object_id}))
    surfaces = [
        {"surface_id": "file:fixture.py", "path": "fixture.py", "line": 1,
         "form": "file", "source_kinds": [], "hints": [], "unresolved_marker": False},
        {"surface_id": "python:fixture.py:<module>", "path": "fixture.py", "line": 1,
         "form": "Module", "source_kinds": [], "hints": [], "unresolved_marker": False},
    ]
    obligations = {
        obligation_id: {
            "reason": "Fixture reason for " + obligation_id,
            "evidence": [{"path": "fixture.py", "sha256": digest}],
            "declaration": deepcopy(declaration),
        }
        for obligation_id, declaration in declarations.items()
    }
    selected_classification = {
        kind: {"status": row["status"], "reason": row["reason"],
               "evidence": [{"path": "fixture.py", "sha256": digest}]}
        for kind, row in classification.items()
    }
    declaration = {
        "object_id": object_id, "kind": primary_kind,
        "surfaces": [row["surface_id"] for row in surfaces],
        "classification": selected_classification, "obligations": obligations,
        "specializations": specializations,
    }
    kinds = SimpleNamespace(
        registry=namespace_registry(),
        declarations={object_id: declaration},
        census={"files": [{"path": "fixture.py", "sha256": digest}]},
        observed={"surfaces": surfaces, "gaps": [], "source_import_bindings": [],
                  "export_bindings": []},
        report={"source_census_digest": "sha256:" + "2" * 64},
        kinds=lambda selected: {"OBJECT", primary_kind, *specializations},
        basis=lambda selected, kind: {
            "kind": kind, "declared": kind == "OBJECT" or kind in specializations,
            "necessity": "NECESSARY", "reasons": ["Fixture source role."],
            "source_census_digest": "sha256:" + "2" * 64,
        },
    )
    item = NamespaceObject.create(
        object_id, primary_kind, {"representation_role": "fixture"}
    )
    return item, kinds, declaration


def test_catalog_has_one_reasoned_source_route_for_every_installed_kind_and_tier() -> None:
    rows = contracts.catalog()
    # Tiers 1 to 4 for each of the 38 kinds; aa0796b added the Tier 4 route.
    assert len(rows) == 38 * 4
    assert len({row["coordinate"] for row in rows}) == len(rows)
    assert all(row["reason"] and row["exact_claim"] for row in rows)
    assert Counter(row["tier"] for row in rows) == {1: 38, 2: 38, 3: 38, 4: 38}
    for row in rows:
        covered = row["covered_admission_obligations"]
        assert covered
        identifiers = [entry["obligation_id"] for entry in covered]
        assert len(identifiers) == len(set(identifiers))
        assert all(set(entry) == {
            "obligation_id", "reason", "claim_boundary"
        } for entry in covered)
        assert all(entry["reason"].strip() for entry in covered)
        assert all(entry["claim_boundary"].strip() for entry in covered)
        identity = {
            "semantic_version": row["semantic_version"],
            "coordinate": row["coordinate"],
            "object_kind": row["object_kind"],
            "tier": row["tier"],
            "covered_admission_obligations": covered,
            "exact_claim": row["exact_claim"],
            "applicability": row["applicability"],
            "applicability_digest": row["applicability_digest"],
        }
        assert row["proposition_digest"] == value_digest(identity)


def test_legacy_source_admission_is_adapter_owned_and_not_tier_zero_credit() -> None:
    registry = namespace_registry()
    legacy = {kind for kind, contract in registry.items() if not contract.obligations}
    assert len(legacy) == 26
    for kind in legacy:
        route = next(row for row in contracts.catalog()
                     if row["object_kind"] == kind and row["tier"] == 1)
        identifier = f"{kind}-SOURCE-0.1-installed-review-binding"
        assert [entry["obligation_id"] for entry in
                route["covered_admission_obligations"]] == [identifier]
        obligation = route["covered_admission_obligations"][0]
        assert kind in obligation["reason"]
        assert "VSTD-T0 credit" in obligation["claim_boundary"]
        assert not identifier.startswith("VSTD-T0.")


def test_added_kind_source_admission_retains_installed_ids_and_reasons() -> None:
    for kind, contract in namespace_registry().items():
        if not contract.obligations:
            continue
        route = next(row for row in contracts.catalog()
                     if row["object_kind"] == kind and row["tier"] == 1)
        assert [row["obligation_id"] for row in
                route["covered_admission_obligations"]] == [
            obligation.id for obligation in contract.obligations
        ]
        assert {
            entry["obligation_id"]: entry["reason"]
            for entry in route["covered_admission_obligations"]
        } == {
            obligation.id: obligation.reason for obligation in contract.obligations
        }


def test_source_contract_replays_facets_dynamics_statics_and_native_nontrigger(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, declaration = _fixture(monkeypatch)
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    for tier in (1, 2, 3):
        route = next(row for row in contracts.catalog()
                     if row["object_kind"] == "OBJECT" and row["tier"] == tier)
        assert contracts.applies_to(item, declaration, route, kinds)
        result = assessment.evaluate(item, route)
        assert result["status"] == "PASS"
        assert [entry["obligation_id"] for entry in
                result["covered_admission_obligations"]] == [
                    "OBJECT-SOURCE-0.1-installed-review-binding"
                ]
        assert result["covered_admission_obligations"] == route[
            "covered_admission_obligations"
        ]
    native = next(
        row for row in manifest_gate.obligation_catalog()
        if row["coordinate"] == "OBJECT-1.2"
    )
    refutation = assessment.refute_native_runtime_variant(item, native)
    assert refutation["status"] == "PASS"
    assert refutation["condition_status"] == "NOT_TRIGGERED"
    assert refutation["fulfillment_required"] is False


def test_base_object_source_contract_is_ubiquitous_for_non_object_primary_kind(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, declaration = _fixture(monkeypatch, primary_kind="DATA")
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    for tier in (1, 2, 3):
        object_route = next(row for row in contracts.catalog()
                            if row["object_kind"] == "OBJECT" and row["tier"] == tier)
        data_route = next(row for row in contracts.catalog()
                          if row["object_kind"] == "DATA" and row["tier"] == tier)

        assert contracts.applies_to(item, declaration, object_route, kinds)
        assert contracts.applies_to(item, declaration, data_route, kinds)
        assert assessment.evaluate(item, object_route)["status"] == "PASS"
        assert assessment.evaluate(item, data_route)["status"] == "PASS"


def test_evidence_bound_legacy_cross_root_role_accumulates_source_routes(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, declaration = _fixture(monkeypatch, primary_kind="DATA")
    digest = kinds.census["files"][0]["sha256"]
    declaration["classification"]["VERIFIER"] = {
        "status": "APPLIES",
        "reason": "The exact owned source evaluates a bounded proposition.",
        "evidence": [{"path": "fixture.py", "sha256": digest}],
    }
    kinds.kinds = lambda selected: {"OBJECT", "DATA", "VERIFIER"}
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    for tier in (1, 2, 3):
        route = next(row for row in contracts.catalog()
                     if row["object_kind"] == "VERIFIER" and row["tier"] == tier)
        assert contracts.applies_to(item, declaration, route, kinds)
        assert assessment.evaluate(item, route)["status"] == "PASS"

    typed_runtime = next(
        row for row in manifest_gate.obligation_catalog()
        if row["coordinate"] == "VERIFIER-1.1"
    )
    refutation = assessment.refute_native_runtime_variant(
        item, typed_runtime
    )
    assert refutation is not None
    assert refutation["status"] == "PASS"
    assert refutation["condition_status"] == "NOT_TRIGGERED"
    assert refutation["fulfillment_required"] is False

    generic_identity = {
        **typed_runtime,
        "object_kind": "OBJECT",
        "coordinate": "OBJECT-1.1",
        "scope": "generic_canonical_representation_and_address",
    }
    assert assessment.refute_native_runtime_variant(
        item, generic_identity
    ) is None

    declaration["classification"]["VERIFIER"]["evidence"][0]["sha256"] = (
        "sha256:" + "9" * 64
    )
    changed = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    route = next(row for row in contracts.catalog()
                 if row["object_kind"] == "VERIFIER" and row["tier"] == 1)
    assert changed.evaluate(item, route)["status"] == "FAIL"


def test_exact_reviewed_refutation_closes_conditional_hint_without_erasing_denominator(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """A source hint stays selected while its native subject condition is refuted.

    Tier 0 deliberately treats a clean ``DOES_NOT_APPLY`` as documented rather
    than pretending static discovery proved the semantic kind absent.  Package
    polish must therefore keep the hinted obligation in its denominator, but it
    may use the same exact current-source decision to prove that the conditional
    retained-runtime subject is not the selected source representation.
    """

    item, kinds, declaration = _fixture(
        monkeypatch, primary_kind="ARCH",
    )
    reason = "The reviewed architecture source is not a retained DATA subject."
    review = contracts._INSTALLED_REVIEWS[item.object_id]
    review["classification"]["DATA"] = {
        "status": "DOES_NOT_APPLY",
        "reason": reason,
        "evidence_paths": ["fixture.py"],
    }
    declaration["classification"]["DATA"] = {
        "status": "DOES_NOT_APPLY",
        "reason": namespace_consequences.compiled_classification_reason(
            "DOES_NOT_APPLY", reason,
        ),
        "evidence": [{
            "path": "fixture.py",
            "sha256": kinds.census["files"][0]["sha256"],
        }],
    }
    kinds.kinds = lambda selected: {"OBJECT", "ARCH", "DATA"}
    kinds.objects = {
        item.object_id: {
            "classification": [{
                "kind": "DATA",
                "declared": False,
                "source_declared": False,
                "hinted": True,
                "decision": "DOES_NOT_APPLY",
                "support_status": "PASS",
                "non_applicability": "DOCUMENTED",
                "refutation_status": "DOCUMENTED",
                "refutation_code": "DOCUMENTED_BOUNDED_ABSENCE",
                "refutation_receipt_digest": "sha256:" + "4" * 64,
                "semantic_classification_status": "NOT_ESTABLISHED",
            }],
        },
    }
    kinds.basis = lambda selected, kind: {
        "kind": kind,
        "declared": kind in {"OBJECT", "ARCH"},
        "necessity": (
            "CONDITIONAL_UNRESOLVED" if kind == "DATA" else "NECESSARY"
        ),
        "reasons": ["Static source discovery retained a DATA hint."],
        "source_census_digest": kinds.report["source_census_digest"],
    }
    route = next(
        row for row in manifest_gate.obligation_catalog()
        if row["coordinate"] == "DATA-1.1"
    )
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.refute_native_runtime_variant(item, route)

    assert "DATA" in kinds.kinds(item.object_id)
    assert kinds.basis(item.object_id, "DATA")["necessity"] == (
        "CONDITIONAL_UNRESOLVED"
    )
    assert result is not None
    assert result["status"] == "PASS"
    assert result["condition_status"] == "NOT_TRIGGERED"
    assert result["fulfillment_required"] is False
    assert result["adaptation_obligation_id"] == (
        "ARCH-1.90-source-representation-facets"
    )
    assert result["classification_decision_digest"].startswith("sha256:")
    assert result["native_coordinate"] == "DATA-1.1"


def test_reason_only_retention_assesses_route_without_inventing_typed_subject(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Authored retention is assessment authority, not a native record cast."""

    item, kinds, declaration = _fixture(
        monkeypatch, primary_kind="ARCH",
    )
    declaration["classification"]["ACTOR"] = {
        "status": "UNRESOLVED",
        "reason": "The exact source-role decision remains open.",
        "evidence": [],
    }
    kinds.kinds = lambda selected: {"OBJECT", "ARCH", "ACTOR"}
    kinds.objects = {
        item.object_id: {
            "classification": [{
                "kind": "ACTOR",
                "declared": False,
                "source_declared": False,
                "hinted": False,
                "decision": "UNRESOLVED",
                "support_status": "UNKNOWN",
                "detail_profile": "DOCUMENTED_APPLIES_RETENTION",
                "reason_decision": "APPLIES",
                "reason_status": "DOCUMENTED",
                "reason_id": "fixture-actor-retention",
                "semantic_classification_status": "NOT_ESTABLISHED",
            }],
        },
    }
    retained_reasons = [
        "reasons.vstd: APPLIES; adoption/source truth remain NOT_ESTABLISHED."
    ]
    kinds.basis = lambda selected, kind: {
        "kind": kind,
        "declared": kind in {"OBJECT", "ARCH"},
        "necessity": "NECESSARY",
        "reasons": retained_reasons,
        "source_census_digest": kinds.report["source_census_digest"],
    }
    route = next(
        row for row in manifest_gate.obligation_catalog()
        if row["coordinate"] == "ACTOR-1.1"
    )
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.refute_native_runtime_variant(item, route)

    assert result is not None
    assert result["status"] == "PASS"
    assert result["condition_status"] == "NOT_TRIGGERED"
    assert result["adaptation_obligation_id"] == (
        "ARCH-1.90-source-representation-facets"
    )
    assert result["applicability_retention_digest"].startswith("sha256:")
    assert "without adopting that source role" in result["reason"]

    retained_reasons.append(
        "Declared consequence graph requires ACTOR; simulation or generic labels "
        "cannot erase an external path."
    )
    assert assessment.refute_native_runtime_variant(item, route) is None


def test_compiled_nonstructural_role_retains_demand_but_not_runtime_subject(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Whole-graph obligation retention is not a retained FINBOT record."""

    item, kinds, declaration = _fixture(
        monkeypatch, primary_kind="HARDWARE",
    )
    review = contracts._INSTALLED_REVIEWS[item.object_id]
    review["classification"]["FINBOT"] = {
        "status": "UNRESOLVED",
        "reason": "The isolated source review does not decide FINBOT.",
        "evidence_paths": [],
    }
    declaration["classification"]["FINBOT"] = {
        "status": "APPLIES",
        "reason": namespace_consequences.compiled_role_reason(
            item.object_id, "FINBOT",
        ),
        "evidence": [{
            "path": "fixture.py",
            "sha256": kinds.census["files"][0]["sha256"],
        }],
    }
    declaration["specializations"] = ["FINBOT"]
    kinds.kinds = lambda selected: {"OBJECT", "HARDWARE", "FINBOT"}
    kinds.objects = {
        item.object_id: {
            "classification": [{
                "kind": "FINBOT",
                "declared": True,
                "source_declared": False,
                "hinted": False,
                "decision": "APPLIES",
                "support_status": "PASS",
                "non_applicability": "NOT_ESTABLISHED",
                "semantic_classification_status": "NOT_ESTABLISHED",
            }],
        },
    }
    kinds.basis = lambda selected, kind: {
        "kind": kind,
        "declared": kind in {"OBJECT", "HARDWARE", "FINBOT"},
        "necessity": "NECESSARY",
        "reasons": ["The compiled graph retains the FINBOT denominator."],
        "source_census_digest": kinds.report["source_census_digest"],
    }
    route = next(
        row for row in manifest_gate.obligation_catalog()
        if row["coordinate"] == "FINBOT-1.1"
    )
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.refute_native_runtime_variant(item, route)

    assert result is not None
    assert result["status"] == "PASS"
    assert result["condition_status"] == "NOT_TRIGGERED"
    assert result["adaptation_obligation_id"] == (
        "HARDWARE-1.90-source-representation-facets"
    )
    assert result["applicability_retention_digest"].startswith("sha256:")
    assert "without structural role evidence" in result["reason"]


def test_added_kind_requires_exact_reviewed_obligation_declarations(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, declaration = _fixture(monkeypatch, added=True)
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    route = next(row for row in contracts.catalog()
                 if row["object_kind"] == "LEDGER" and row["tier"] == 1)
    result = assessment.evaluate(item, route)
    assert result["status"] == "PASS"
    assert [row["obligation_id"] for row in
            result["covered_admission_obligations"]] == [
        row.id for row in namespace_registry()["LEDGER"].obligations
    ]
    assert result["covered_admission_obligations"] == route[
        "covered_admission_obligations"
    ]

    declaration["obligations"]["LEDGER-0.1-authoritative-history"][
        "declaration"]["history"] = "substituted"
    changed = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    failed = changed.evaluate(item, route)
    assert failed["status"] == "FAIL"
    assert "LEDGER-0.1-authoritative-history" in failed["reason"]


def test_added_kind_accepts_exact_compact_v6_review_reason_projection(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Transport compaction cannot refute the full installed rationale it binds."""

    item, kinds, declaration = _fixture(monkeypatch, added=True)
    full_reason = "Exact fixture LEDGER role. " + "bounded detail " * 120
    contracts._INSTALLED_REVIEWS[item.object_id]["classification"]["LEDGER"][
        "reason"
    ] = full_reason
    declaration["classification"]["LEDGER"]["reason"] = (
        namespace_consequences.compiled_classification_reason(
            "APPLIES", full_reason
        )
    )
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    for tier in (1, 3):
        route = next(
            row
            for row in contracts.catalog()
            if row["object_kind"] == "LEDGER" and row["tier"] == tier
        )
        assert assessment.evaluate(item, route)["status"] == "PASS"


@pytest.mark.parametrize("mutation", ["malformed", "duplicate_id"])
def test_source_admission_ledger_runtime_rejects_malformed_or_duplicate_ids(
        monkeypatch: pytest.MonkeyPatch, tmp_path, mutation: str) -> None:
    item, kinds, _declaration = _fixture(monkeypatch)
    route = next(deepcopy(row) for row in contracts.catalog()
                 if row["object_kind"] == "OBJECT" and row["tier"] == 1)
    if mutation == "malformed":
        del route["covered_admission_obligations"][0]["reason"]
    else:
        duplicate = deepcopy(route["covered_admission_obligations"][0])
        duplicate["reason"] = "A second reason must not conceal a duplicate ID."
        route["covered_admission_obligations"].append(duplicate)
    monkeypatch.setitem(contracts._CATALOG, ("OBJECT", 1), route)
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    with pytest.raises(ValueError, match="PACKAGE_SOURCE_ADMISSION_LEDGER"):
        assessment.evaluate(item, route)


def test_extra_complete_admission_row_is_refused_by_catalog_runtime_equality(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _declaration = _fixture(monkeypatch)
    route = next(deepcopy(row) for row in contracts.catalog()
                 if row["object_kind"] == "OBJECT" and row["tier"] == 1)
    route["covered_admission_obligations"].append({
        "obligation_id": "OBJECT-SOURCE-0.2-uninstalled-extra",
        "reason": "A structurally valid extra row is not installed authority.",
        "claim_boundary": "Test-only uninstalled proposition.",
    })
    monkeypatch.setitem(contracts._CATALOG, ("OBJECT", 1), route)
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, route)

    assert result["status"] == "FAIL"
    assert "source-route admission denominator differs" in result["reason"]


def test_dynamic_surface_omission_is_refuted(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _declaration = _fixture(monkeypatch)
    kinds.declarations[item.object_id]["surfaces"].pop()
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    route = next(row for row in contracts.catalog()
                 if row["object_kind"] == "OBJECT" and row["tier"] == 2)
    result = assessment.evaluate(item, route)
    assert result["status"] == "FAIL"
    assert "source-interface denominator differs" in result["reason"]


def test_negative_controls_execute_live_denominator_predicates_and_return_typed_evidence(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _declaration = _fixture(monkeypatch)
    owned = contracts._owned_path_denominator_matches
    surfaces = contracts._declared_surface_denominator_matches
    calls = {"owned": 0, "surfaces": 0}

    def checked_owned(*args, **kwargs):
        calls["owned"] += 1
        return owned(*args, **kwargs)

    def checked_surfaces(*args, **kwargs):
        calls["surfaces"] += 1
        return surfaces(*args, **kwargs)

    monkeypatch.setattr(contracts, "_owned_path_denominator_matches", checked_owned)
    monkeypatch.setattr(contracts, "_declared_surface_denominator_matches", checked_surfaces)
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    route = next(row for row in contracts.catalog()
                 if row["object_kind"] == "OBJECT" and row["tier"] == 3)

    result = assessment.evaluate(item, route)

    assert result["status"] == "PASS"
    controls = result["observations"]["negative_controls"]
    assert calls["owned"] >= 7 and calls["surfaces"] >= 7
    assert set(controls) == {"missing_owned_source_refused", "omitted_surface_refused"}
    for name, evidence in controls.items():
        assert evidence["schema"] == "verifier-source-denominator-negative-control-1"
        assert evidence["control"] == name
        assert evidence["status"] == "PASS"
        assert evidence["baseline"] == {"accepted": True, "status": "PASS"}
        assert {probe["mutation"] for probe in evidence["probes"]} == {
            "OMITTED", "EMPTY", "MALFORMED", "DUPLICATED",
            "DIGEST_PRESERVING_SUBSTITUTION",
        }
        assert all(probe["accepted"] is False and probe["status"] == "PASS"
                   for probe in evidence["probes"])
        assert evidence["denominator_digest"].startswith("sha256:")


@pytest.mark.parametrize("selected", [
    [],
    None,
    ["file:fixture.py", "file:fixture.py"],
    ["file:substituted.py"],
])
def test_owned_path_denominator_rejects_empty_malformed_duplicate_or_substitution(
        selected) -> None:
    digest = "sha256:" + "1" * 64
    files = {"fixture.py": digest, "substituted.py": digest}
    assert not contracts._owned_path_denominator_matches(
        ["fixture.py"], selected, files,
    )


@pytest.mark.parametrize("selected", [
    [],
    None,
    ["file:fixture.py", "file:fixture.py"],
    ["python:fixture.py:substituted"],
])
def test_declared_surface_denominator_rejects_empty_malformed_duplicate_or_substitution(
        selected) -> None:
    discovered = {
        "file:fixture.py": {"surface_id": "file:fixture.py", "path": "fixture.py"},
    }
    assert not contracts._declared_surface_denominator_matches(
        selected, discovered, {"fixture.py"},
    )


def test_digest_preserving_path_metadata_substitution_is_still_refused() -> None:
    digest = "sha256:" + "1" * 64
    files = {"fixture.py": digest, "renamed.py": digest}
    assert files["fixture.py"] == files["renamed.py"]
    assert not contracts._owned_path_denominator_matches(
        ["fixture.py"], ["file:renamed.py"], files,
    )


def test_object_label_does_not_exempt_a_denominator_substitution(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, declaration = _fixture(monkeypatch)
    assert item.kind.value == declaration["kind"] == "OBJECT"
    declaration["surfaces"][0] = "file:substituted.py"
    kinds.census["files"].append({
        "path": "substituted.py", "sha256": kinds.census["files"][0]["sha256"],
    })
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    route = next(row for row in contracts.catalog()
                 if row["object_kind"] == "OBJECT" and row["tier"] == 3)

    result = assessment.evaluate(item, route)

    assert result["status"] == "FAIL"
    assert "reviewed owned-file denominator differs" in result["reason"]
    controls = result["observations"]["negative_controls"]
    assert controls["missing_owned_source_refused"]["status"] == "FAIL"


@pytest.mark.parametrize(("predicate", "control"), [
    ("_owned_path_denominator_matches", "missing_owned_source_refused"),
    ("_declared_surface_denominator_matches", "omitted_surface_refused"),
])
def test_negative_control_fails_when_its_production_predicate_accepts_every_mutant(
        monkeypatch: pytest.MonkeyPatch, tmp_path, predicate: str, control: str) -> None:
    item, kinds, _declaration = _fixture(monkeypatch)
    monkeypatch.setattr(contracts, predicate, lambda *args, **kwargs: True)
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    route = next(row for row in contracts.catalog()
                 if row["object_kind"] == "OBJECT" and row["tier"] == 3)

    result = assessment.evaluate(item, route)

    assert result["status"] == "FAIL"
    evidence = result["observations"]["negative_controls"][control]
    assert evidence["status"] == "FAIL"
    assert all(probe["accepted"] is True and probe["status"] == "FAIL"
               for probe in evidence["probes"])
    assert "source-contract negative control unavailable" in result["reason"]


def test_coverage_requires_every_cumulative_source_route() -> None:
    clauses = [{"obligation_id": row["obligation_id"], "status": "PASS"}
               for row in contracts.catalog()
               if row["object_kind"] == "POLICY" and row["tier"] <= 2]
    assert contracts.coverage_satisfies("POLICY", 2, clauses)
    clauses[-1]["status"] = "UNKNOWN"
    assert not contracts.coverage_satisfies("POLICY", 2, clauses)


def test_runtime_variant_nontrigger_binds_installed_conditional_declaration(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """A checker existing does not turn source code into its runtime record."""
    item, kinds, _declaration = _fixture(monkeypatch)
    route = next(
        deepcopy(route) for route in manifest_gate.obligation_catalog()
        if route["coordinate"] == "OBJECT-1.2"
    )
    monkeypatch.setattr(
        package_polish.core_tier_progression, "installed_core_route_inventory",
        lambda: {"family_cells": [{
            "object_kind": "OBJECT", "tier": 1,
            "registered_route_memberships": [route],
        }]},
    )
    monkeypatch.setattr(
        package_polish.tier_zero_reasons, "installed_reason_ledger",
        lambda root: {"objectives": {"OBJECT-1.2": {
            "reason": "The retained typed-facet record is conditional on an actual runtime-domain subject.",
            "repository_realization": {
                "explanation": "The source representation proves whether this retained runtime variant is selected.",
                "claim_boundary": "Source adaptation does not manufacture a runtime-domain record.",
            },
        }}},
    )
    source = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    verifier = NamespaceObject.create("verifier", "VERIFIER", {})
    typed_facets = {
        field: route[field]
        for field in (
            "coordinate",
            "semantic_version",
            "proposition_digest",
            "checking_mechanism",
            "certificate_schema_version",
        )
    }
    typed_facets["status"] = "PASS"

    rows = package_polish._instance_obligations(
        1,
        (item,),
        tmp_path,
        verifier,
        {"results": [{"object_id": item.object_id,
                      "typed_facets": typed_facets}]},
        kinds=kinds, source_contracts=source,
    )

    native = next(row for row in rows if row["coordinate"] == "OBJECT-1.2")
    assert native["status"] == "PASS"
    assert native["checker_status"] == "NOT_REQUIRED"
    assert native["applicability"]["classification"] == "CONDITION_NOT_MET"
    assert native["selected_package_check"]["native_coordinate"] == "OBJECT-1.2"
    assert native["selected_package_check"]["condition"] == route[
        "applicability"
    ]["condition"]
    assert native["selected_package_check"]["applicability_digest"] == route[
        "applicability_digest"
    ]
    assert native["package_graph_replay_is_instance_evidence"] is False
    assert all(row["status"] == "PASS" for row in rows)


def _production_core_route(kind: str, tier: int, coordinate: str) -> dict:
    """Return the route shape consumed by package preflight, not its facade."""

    inventory = package_polish.core_tier_progression.installed_core_route_inventory()
    declarations = (
        package_polish.core_tier_progression.installed_core_route_declarations()
    )
    cell = next(
        row for row in inventory["family_cells"]
        if row["object_kind"] == kind and row["tier"] == tier
    )
    membership = next(
        row for row in cell["registered_route_memberships"]
        if row["coordinate"] == coordinate
    )
    route = {**membership, **declarations[kind, tier, coordinate]}
    assert "object_kind" not in route
    assert "tier" not in route
    return route


def test_all_tier_three_production_core_memberships_reach_exact_refutation_lookup(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Exercise the 113 routes in the shape package preflight actually uses."""

    item, kinds, _declaration = _fixture(monkeypatch)
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    monkeypatch.setattr(contracts, "applies_to", lambda *_: True)
    monkeypatch.setattr(
        assessment,
        "evaluate",
        lambda _item, _route: {"status": "PASS", "result": "source-bound"},
    )
    inventory = package_polish.core_tier_progression.installed_core_route_inventory()
    declarations = (
        package_polish.core_tier_progression.installed_core_route_declarations()
    )
    reached = []
    required = []
    for cell in inventory["family_cells"]:
        if cell["tier"] > 3:
            continue
        for membership in cell["registered_route_memberships"]:
            key = cell["object_kind"], cell["tier"], membership["coordinate"]
            route = {**membership, **declarations[key]}
            assert "object_kind" not in route and "tier" not in route
            result = assessment.refute_native_runtime_variant(
                item,
                route,
                object_kind=cell["object_kind"],
                tier=cell["tier"],
            )
            if route["applicability"]["mode"] == "NECESSARY":
                required.append(key)
                assert result is None
            else:
                assert result is not None
                assert result["native_coordinate"] == membership["coordinate"]
                reached.append(key)

    assert len(reached) == 112
    assert required == [("OBJECT", 1, "OBJECT-1.1")]
    assert len(reached) + len(required) == 113


@pytest.mark.parametrize(
    "mutation",
    ["count_preserving_swap", "wrong_kind", "wrong_tier", "forged_key"],
)
def test_production_core_refutation_rejects_route_or_cell_forgery(
        monkeypatch: pytest.MonkeyPatch, tmp_path, mutation: str) -> None:
    item, kinds, _declaration = _fixture(monkeypatch, primary_kind="DATA")
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    route = _production_core_route("DATA", 1, "DATA-1.2")
    selected_kind = "DATA"
    selected_tier = 1
    if mutation == "count_preserving_swap":
        replacement = _production_core_route("DATA", 1, "DATA-1.4")
        route["proposition_digest"] = replacement["proposition_digest"]
    elif mutation == "wrong_kind":
        selected_kind = "MODEL"
    elif mutation == "wrong_tier":
        selected_tier = 2
    else:
        route["uninstalled_authority"] = "forged"

    assert assessment.refute_native_runtime_variant(
        item,
        route,
        object_kind=selected_kind,
        tier=selected_tier,
    ) is None


def test_production_and_public_route_shapes_refute_with_identical_digest(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """The readable facade cannot change the production route proposition."""

    item, kinds, _declaration = _fixture(
        monkeypatch, primary_kind="DATA"
    )
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    monkeypatch.setattr(contracts, "applies_to", lambda *_: True)
    monkeypatch.setattr(
        assessment,
        "evaluate",
        lambda _item, _route: {"status": "PASS", "result": "source-bound"},
    )
    production = _production_core_route("DATA", 1, "DATA-1.2")
    public = next(
        route for route in manifest_gate.obligation_catalog()
        if route["object_kind"] == "DATA"
        and route["tier"] == 1
        and route["coordinate"] == "DATA-1.2"
    )

    production_result = assessment.refute_native_runtime_variant(
        item, production, object_kind="DATA", tier=1,
    )
    public_result = assessment.refute_native_runtime_variant(item, public)

    assert production_result is not None
    assert public_result is not None
    assert production_result == public_result
    assert production_result["result_digest"] == public_result["result_digest"]


def test_core_runtime_route_views_initialize_atomically(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """A facade exception cannot strand a partially initialized route cache."""

    item, kinds, _declaration = _fixture(monkeypatch)
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    core = package_polish.core_tier_progression
    inventory = core.installed_core_route_inventory()
    declarations = core.installed_core_route_declarations()
    public_catalog = manifest_gate.obligation_catalog()
    monkeypatch.setattr(
        core, "installed_core_route_inventory", lambda: deepcopy(inventory),
    )
    monkeypatch.setattr(
        core, "installed_core_route_declarations", lambda: deepcopy(declarations),
    )

    def unavailable_facade():
        raise RuntimeError("synthetic facade interruption")

    monkeypatch.setattr(
        manifest_gate, "obligation_catalog", unavailable_facade,
    )
    with pytest.raises(RuntimeError, match="synthetic facade interruption"):
        assessment._installed_core_runtime_routes()

    assert assessment._core_runtime_route_cells is None
    assert assessment._core_runtime_route_declarations is None
    assert assessment._core_runtime_public_routes is None

    monkeypatch.setattr(
        manifest_gate, "obligation_catalog", lambda: deepcopy(public_catalog),
    )
    cells, selected_declarations = assessment._installed_core_runtime_routes()
    assert cells
    assert selected_declarations
    assert assessment._core_runtime_public_routes


def test_necessary_runtime_route_cannot_be_refuted_by_source_variant(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _declaration = _fixture(monkeypatch)
    route = next(
        deepcopy(route) for route in manifest_gate.obligation_catalog()
        if route["coordinate"] == "OBJECT-1.2"
    )
    declaration = contracts.applicability_declaration(
        mode="NECESSARY",
        condition="The selected package object requires this exact native proposition.",
        reason="This test makes the native proposition unconditionally necessary.",
    )
    route.update(
        applicability=declaration,
        applicability_digest=contracts.applicability_digest(declaration),
    )
    source = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    assert source.refute_native_runtime_variant(item, route) is None


def test_native_runtime_refutation_eligibility_matches_route_partition() -> None:
    source_route = contracts.catalog()[0]
    installed = manifest_gate.obligation_catalog()
    generic = next(
        row for row in installed
        if row["scope"] == "generic_canonical_representation_and_address"
    )
    conditional = next(
        row for row in installed
        if row["coordinate"] == "OBJECT-1.2"
    )
    necessary = deepcopy(conditional)
    declaration = contracts.applicability_declaration(
        mode="NECESSARY",
        condition="This exact native proposition is always required.",
        reason="The eligibility test needs an installed-shape necessary route.",
    )
    necessary.update(
        applicability=declaration,
        applicability_digest=contracts.applicability_digest(declaration),
    )
    malformed = deepcopy(conditional)
    del malformed["applicability"]

    assert not contracts.can_refute_native_runtime_variant(source_route)
    assert not contracts.can_refute_native_runtime_variant(generic)
    assert not contracts.can_refute_native_runtime_variant(necessary)
    assert contracts.can_refute_native_runtime_variant(conditional)
    with pytest.raises(ValueError):
        contracts.can_refute_native_runtime_variant(malformed)


def test_source_assessment_indexes_installed_core_routes_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path,
) -> None:
    item, kinds, _declaration = _fixture(monkeypatch)
    first_route = next(
        row for row in manifest_gate.obligation_catalog()
        if row["coordinate"] == "OBJECT-1.2"
    )
    second_route = next(
        row for row in manifest_gate.obligation_catalog()
        if row["coordinate"] == "OBJECT-2.1"
    )
    core = package_polish.core_tier_progression
    inventory = core.installed_core_route_inventory
    declarations = core.installed_core_route_declarations
    calls = {"inventory": 0, "declarations": 0}

    def counted_inventory():
        calls["inventory"] += 1
        return inventory()

    def counted_declarations():
        calls["declarations"] += 1
        return declarations()

    monkeypatch.setattr(core, "installed_core_route_inventory", counted_inventory)
    monkeypatch.setattr(
        core, "installed_core_route_declarations", counted_declarations,
    )
    source = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    first = source.refute_native_runtime_variant(item, first_route)
    first_counts = dict(calls)
    second = source.refute_native_runtime_variant(item, second_route)

    assert first is not None and second is not None
    assert second["native_coordinate"] == second_route["coordinate"]
    # One production-shape index and one readable-facade index are captured
    # for the immutable assessment.  Subsequent route checks reuse both.
    assert first_counts == {"inventory": 4, "declarations": 2}
    assert calls == first_counts

    # Installed process state is cached only for one immutable source
    # assessment.  A new source snapshot must rebuild its own validated index
    # instead of inheriting the earlier assessment's installed-route view.
    fresh_source = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    fresh = fresh_source.refute_native_runtime_variant(item, first_route)

    assert fresh is not None
    assert calls == {"inventory": 8, "declarations": 4}


def test_nonowned_execution_refutation_is_explicitly_route_scoped(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _declaration = _fixture(monkeypatch, added=True)
    route = next(row for row in package_execution.catalog()
                 if row["coordinate"] == "LEDGER-1.1")
    source = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = source.refute_native_runtime_variant(item, route)

    assert result is not None
    assert result["condition"] == route["applicability"]["condition"]
    assert result["applicability_digest"] == route["applicability_digest"]
    assert result["condition_status"] == "NOT_TRIGGERED"
    assert "refutes only the named implementation-specific route" in result["reason"]
    assert "does not discharge the applicable obligation family" in result["reason"]


def test_nonowned_execution_refutation_uses_primary_source_for_open_specialization(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """A real role does not select every installed implementation of that role."""

    item, kinds, declaration = _fixture(
        monkeypatch, primary_kind="VERIFIER",
    )
    review = contracts._INSTALLED_REVIEWS[item.object_id]
    review["classification"]["MEASUREMENT"] = {
        "status": "UNRESOLVED",
        "reason": "The isolated review leaves MEASUREMENT open.",
        "evidence_paths": [],
    }
    declaration["classification"]["MEASUREMENT"] = _open_cell()
    declaration["specializations"] = ["MEASUREMENT"]
    kinds.kinds = lambda selected: {"OBJECT", "VERIFIER", "MEASUREMENT"}
    kinds.basis = lambda selected, kind: {
        "kind": kind,
        "declared": kind in {"OBJECT", "VERIFIER", "MEASUREMENT"},
        "necessity": "NECESSARY",
        "reasons": ["The source owns a distinct digital measurement role."],
        "source_census_digest": kinds.report["source_census_digest"],
    }
    route = next(
        row for row in package_execution.catalog()
        if row["coordinate"] == "MEASUREMENT-1.1"
    )
    source = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = source.refute_native_runtime_variant(item, route)

    assert result is not None
    assert result["condition_status"] == "NOT_TRIGGERED"
    assert result["adaptation_obligation_id"] == (
        "VERIFIER-1.90-source-representation-facets"
    )
    assert "sim_resource_fresh.py" in result["reason"]


def test_retained_added_kind_variant_uses_its_installed_conditional_partition(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _declaration = _fixture(
        monkeypatch, added_kind="MARKET"
    )
    route = next(
        row for row in manifest_gate.obligation_catalog()
        if row["coordinate"] == "MARKET-1.1"
        and row.get("adapter")
        == "verifier-retained-added-kind-behavioral-1"
    )
    source = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = source.refute_native_runtime_variant(item, route)

    assert result is not None
    assert result["condition"] == route["applicability"]["condition"]
    assert result["applicability_digest"] == route["applicability_digest"]
    assert result["condition_status"] == "NOT_TRIGGERED"


@pytest.mark.parametrize(
    ("kind", "coordinate"),
    [
        ("BOT", "BOT-1.7"),
        ("POLICY", "POLICY-1.3"),
    ],
)
def test_retained_subadapter_variant_uses_its_installed_conditional_partition(
        monkeypatch: pytest.MonkeyPatch, tmp_path, kind: str,
        coordinate: str) -> None:
    """Agency and POLICY adapters retain the same exact route authority.

    The aggregate added-kind catalog owns three adapter families.  A source
    variant may refute any exact installed conditional row, not only rows that
    happen to carry the aggregate module's default adapter identifier.
    """

    item, kinds, _declaration = _fixture(
        monkeypatch, added_kind=kind,
    )
    route = next(
        row for row in added_kind_behavioral_routes.catalog()
        if row["coordinate"] == coordinate
    )
    source = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = source.refute_native_runtime_variant(item, route)

    assert result is not None
    assert result["condition"] == route["applicability"]["condition"]
    assert result["applicability_digest"] == route["applicability_digest"]
    assert result["condition_status"] == "NOT_TRIGGERED"


_OWNED_GAP = {
    "path": "fixture.py",
    "code": "NAMESPACE_DYNAMIC_SURFACES_UNRESOLVED",
    "reason": "Dynamic construction may expose interfaces outside the static "
              "definition/export census.",
}


def _tier_two_object_route() -> dict:
    return next(row for row in contracts.catalog()
                if row["object_kind"] == "OBJECT" and row["tier"] == 2)


def test_owned_discovery_gap_alone_leaves_the_route_unknown_not_refuted(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """An unresolved discovery gap is missing evidence, never a refutation.

    The census cannot enumerate what dynamic construction might expose, so the
    source-representation claim is unestablished. A FAIL would also stop every
    higher package gate, hiding real verdicts behind an unanswered question.
    """
    item, kinds, _declaration = _fixture(monkeypatch)
    kinds.observed["gaps"] = [deepcopy(_OWNED_GAP)]
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_two_object_route())

    assert result["status"] == "UNKNOWN"
    assert result["applicability_established"] is False
    assert "owned source has unresolved discovery gaps" in result["reason"]
    assert result["observations"]["owned_gap_count"] == 1


def test_owned_discovery_gap_never_masks_a_real_denominator_refutation(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _declaration = _fixture(monkeypatch)
    kinds.observed["gaps"] = [deepcopy(_OWNED_GAP)]
    kinds.declarations[item.object_id]["surfaces"].pop()
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_two_object_route())

    assert result["status"] == "FAIL"
    assert "source-interface denominator differs" in result["reason"]
    assert "owned source has unresolved discovery gaps" in result["reason"]


def test_a_discovery_gap_in_unowned_source_does_not_change_the_verdict(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _declaration = _fixture(monkeypatch)
    kinds.observed["gaps"] = [{**_OWNED_GAP, "path": "elsewhere.py"}]
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_two_object_route())

    assert result["status"] == "PASS"
    assert result["observations"]["owned_gap_count"] == 0


def _tier_three_object_route() -> dict:
    return next(row for row in contracts.catalog()
                if row["object_kind"] == "OBJECT" and row["tier"] == 3)


def _with_audited_refutation(monkeypatch: pytest.MonkeyPatch, kinds, kind: str = "ASSET"):
    """Install an audited DOES_NOT_APPLY answer for ``kind`` into the fixture review."""
    object_id = next(iter(kinds.declarations))
    review = contracts._INSTALLED_REVIEWS[object_id]
    review["classification"][kind] = {
        "status": "DOES_NOT_APPLY",
        "reason": "Audited refutation over the reviewed source.",
        "evidence_paths": ["fixture.py"],
    }
    return kinds.declarations[object_id]


def _open_cell() -> dict:
    return {"status": "UNRESOLVED", "reason": "Migration retains this question.", "evidence": []}


def test_manifest_cell_left_open_beside_an_audited_answer_is_unknown_not_refuted(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """A stale label whose claim was already withdrawn leaves the answer unadopted.

    The manifest says nothing yet (UNRESOLVED, no evidence) while the installed review
    answers with evidence. Nothing contradicts the review, so the route is unestablished:
    FAIL would stop every higher package gate over a question only a developer can close.
    """
    item, kinds, _ = _fixture(monkeypatch)
    declaration = _with_audited_refutation(monkeypatch, kinds)
    declaration["classification"]["ASSET"] = _open_cell()
    declaration["specializations"] = ["ASSET"]
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_three_object_route())

    assert result["status"] == "UNKNOWN"
    assert result["applicability_established"] is False
    assert "installed review answer is not adopted by the manifest: ASSET" in result["reason"]
    assert "complete installed classification review differs" not in result["reason"]


def test_manifest_cell_that_contradicts_the_audited_answer_is_still_refuted(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _ = _fixture(monkeypatch)
    declaration = _with_audited_refutation(monkeypatch, kinds)
    declaration["classification"]["ASSET"] = {
        "status": "APPLIES",
        "reason": "A standing claim the review refutes.",
        "evidence": [{"path": "fixture.py", "sha256": "sha256:" + "1" * 64}],
    }
    declaration["specializations"] = ["ASSET"]
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_three_object_route())

    assert result["status"] == "FAIL"
    assert "complete installed classification review differs: ASSET" in result["reason"]
    assert "reviewed specialization set differs" in result["reason"]


def test_compiler_owned_consequence_role_is_outside_local_review_statics(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """The graph compiler and one-object review retain separate authority."""

    item, kinds, declaration = _fixture(monkeypatch)
    review = contracts._INSTALLED_REVIEWS[item.object_id]
    review["classification"]["FINBOT"] = {
        "status": "DOES_NOT_APPLY",
        "reason": "The isolated fixture source has no financial endpoint.",
        "evidence_paths": ["fixture.py"],
    }
    declaration["classification"]["FINBOT"] = {
        "status": "APPLIES",
        "reason": namespace_consequences.compiled_role_reason(
            item.object_id, "FINBOT"
        ),
        "evidence": [{"path": "fixture.py", "sha256": "sha256:" + "1" * 64}],
    }
    declaration["specializations"].append("FINBOT")
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_three_object_route())

    assert result["status"] == "PASS"
    assert "complete installed classification review differs" not in result["reason"]
    assert "reviewed specialization set differs" not in result["reason"]
    assert result["observations"]["compiled_consequence_roles"] == ["FINBOT"]


def test_compiler_role_lookalike_does_not_bypass_local_review_statics(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, declaration = _fixture(monkeypatch)
    review = contracts._INSTALLED_REVIEWS[item.object_id]
    review["classification"]["FINBOT"] = {
        "status": "DOES_NOT_APPLY",
        "reason": "The isolated fixture source has no financial endpoint.",
        "evidence_paths": ["fixture.py"],
    }
    declaration["classification"]["FINBOT"] = {
        "status": "APPLIES",
        "reason": namespace_consequences.compiled_role_reason(
            "some-other-object", "FINBOT"
        ),
        "evidence": [{"path": "fixture.py", "sha256": "sha256:" + "1" * 64}],
    }
    declaration["specializations"].append("FINBOT")
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_three_object_route())

    assert result["status"] == "FAIL"
    assert "complete installed classification review differs: FINBOT" in result["reason"]
    assert "reviewed specialization set differs" in result["reason"]


def test_documented_obligation_retention_is_outside_local_review_statics(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """The sole reasons ledger may retain demand without claiming a source role."""

    item, kinds, declaration = _fixture(monkeypatch)
    review = contracts._INSTALLED_REVIEWS[item.object_id]
    review["classification"]["ASSET"] = {
        "status": "DOES_NOT_APPLY",
        "reason": "The isolated fixture source does not establish an asset role.",
        "evidence_paths": ["fixture.py"],
    }
    monkeypatch.setattr(
        contracts,
        "_documented_obligation_retention_keys",
        lambda root, declarations: frozenset({(item.object_id, "ASSET")}),
    )
    declaration["classification"]["ASSET"] = _open_cell()
    declaration["specializations"].append("ASSET")
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_three_object_route())

    assert result["status"] == "PASS"
    assert "complete installed classification review differs" not in result["reason"]
    assert "reviewed specialization set differs" not in result["reason"]
    assert result["observations"]["documented_obligation_retention_roles"] == [
        "ASSET"
    ]


def test_obligation_retention_lookalike_does_not_bypass_local_review_statics(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, declaration = _fixture(monkeypatch)
    review = contracts._INSTALLED_REVIEWS[item.object_id]
    review["classification"]["ASSET"] = {
        "status": "DOES_NOT_APPLY",
        "reason": "The isolated fixture source does not establish an asset role.",
        "evidence_paths": ["fixture.py"],
    }
    declaration["classification"]["ASSET"] = {
        "status": "APPLIES",
        "reason": "Text claiming this is an exact reasons.vstd obligation retention.",
        "evidence": [{"path": "fixture.py", "sha256": "sha256:" + "1" * 64}],
    }
    declaration["specializations"].append("ASSET")
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_three_object_route())

    assert result["status"] == "FAIL"
    assert "complete installed classification review differs: ASSET" in result["reason"]
    assert "reviewed specialization set differs" in result["reason"]


def test_an_open_stale_label_never_masks_a_missing_reviewed_label(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _ = _fixture(monkeypatch)
    declaration = _with_audited_refutation(monkeypatch, kinds)
    review = contracts._INSTALLED_REVIEWS[item.object_id]
    review["classification"]["POLICY"] = {
        "status": "APPLIES",
        "reason": "Audited role.",
        "evidence_paths": ["fixture.py"],
    }
    declaration["classification"]["ASSET"] = _open_cell()
    declaration["classification"]["POLICY"] = {
        "status": "APPLIES",
        "reason": "Audited role.",
        "evidence": [{"path": "fixture.py", "sha256": "sha256:" + "1" * 64}],
    }
    declaration["specializations"] = ["ASSET"]
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_three_object_route())

    assert result["status"] == "FAIL"
    assert "reviewed specialization set differs" in result["reason"]


def test_an_open_cell_beside_an_open_review_answer_adds_no_unadopted_finding(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _ = _fixture(monkeypatch)
    object_id = item.object_id
    contracts._INSTALLED_REVIEWS[object_id]["classification"]["ASSET"] = {
        "status": "UNRESOLVED",
        "reason": "Migration retains this question.",
        "evidence_paths": [],
    }
    kinds.declarations[object_id]["classification"]["ASSET"] = _open_cell()
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_three_object_route())

    assert result["status"] == "PASS"


def test_open_cell_beside_an_open_review_answer_with_new_wording_is_unknown_not_refuted(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Two unanswered questions that only word the question differently never contradict.

    The manifest keeps its migration wording while the installed review states the
    question more precisely. Neither side makes a claim, so the new wording is simply
    not adopted yet: UNKNOWN, not the FAIL that would block every higher package gate.
    """
    item, kinds, _ = _fixture(monkeypatch)
    object_id = item.object_id
    contracts._INSTALLED_REVIEWS[object_id]["classification"]["ASSET"] = {
        "status": "UNRESOLVED",
        "reason": "Asset applicability is not established. Applicability is UNRESOLVED, not refuted.",
        "evidence_paths": [],
    }
    kinds.declarations[object_id]["classification"]["ASSET"] = _open_cell()
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_three_object_route())

    assert result["status"] == "UNKNOWN"
    assert "installed review answer is not adopted by the manifest: ASSET" in result["reason"]
    assert "complete installed classification review differs" not in result["reason"]


def test_open_cell_that_claims_evidence_beside_an_open_review_answer_is_still_refuted(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    item, kinds, _ = _fixture(monkeypatch)
    object_id = item.object_id
    contracts._INSTALLED_REVIEWS[object_id]["classification"]["ASSET"] = {
        "status": "UNRESOLVED", "reason": "Asset applicability is not established.",
        "evidence_paths": [],
    }
    kinds.declarations[object_id]["classification"]["ASSET"] = {
        "status": "UNRESOLVED", "reason": _open_cell()["reason"],
        "evidence": [{"path": "fixture.py", "sha256": "sha256:" + "1" * 64}],
    }
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    result = assessment.evaluate(item, _tier_three_object_route())

    assert result["status"] == "FAIL"
    assert "complete installed classification review differs: ASSET" in result["reason"]


class _ScanCountingDict(dict):
    """Counts whole-denominator scans of the discovered-surface mapping."""

    scans = 0

    def items(self):
        type(self).scans += 1
        return super().items()

    def values(self):
        type(self).scans += 1
        return super().values()

    def __iter__(self):
        type(self).scans += 1
        return super().__iter__()


def test_source_route_evaluation_scans_the_discovered_denominator_once_per_assessment(
        monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Every route of every object reuses one validated per-path surface index.

    The discovered mapping holds every surface of the repository; scanning it for each
    predicate and each negative-control probe made tier-3 evaluation dominate a
    whole-repository polish. The index is built when the snapshot is, and a route
    evaluation afterwards must not walk the mapping again.
    """
    item, kinds, _ = _fixture(monkeypatch)
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    assessment.discovered = _ScanCountingDict(assessment.discovered)
    _ScanCountingDict.scans = 0

    result = assessment.evaluate(item, _tier_three_object_route())

    assert result["status"] == "PASS"
    assert _ScanCountingDict.scans == 0


def test_surface_index_selects_exactly_what_the_full_scan_selects() -> None:
    discovered = {
        "file:a.py": {"surface_id": "file:a.py", "path": "a.py"},
        "python:a.py:f": {"surface_id": "python:a.py:f", "path": "a.py"},
        "file:b.py": {"surface_id": "file:b.py", "path": "b.py"},
        "file:c.py": {"surface_id": "file:c.py", "path": "c.py"},
    }
    index = contracts._surface_index(discovered)
    for paths in ({"a.py"}, {"a.py", "b.py"}, {"c.py", "missing.py"}, {"missing.py"}):
        assert contracts._expected_declared_surfaces(
            discovered, paths, index=index
        ) == contracts._expected_declared_surfaces(discovered, paths)
    assert contracts._expected_declared_surfaces(discovered, {"a.py"}, index=index) == {
        "file:a.py", "python:a.py:f",
    }
    assert contracts._expected_declared_surfaces(discovered, {"missing.py"}, index=index) is None


@pytest.mark.parametrize("broken", [
    {"file:a.py": {"surface_id": "file:other.py", "path": "a.py"}},
    {"file:a.py": {"surface_id": "file:a.py", "path": ""}},
    {"file:a.py": {"surface_id": "file:a.py"}},
    {"": {"surface_id": "", "path": "a.py"}},
    {"file:a.py": ["not", "a", "row"]},
])
def test_surface_index_refuses_a_malformed_denominator_like_the_full_scan(broken) -> None:
    assert contracts._surface_index(broken) is None
    assert contracts._expected_declared_surfaces(broken, {"a.py"}) is None
    assert contracts._surface_index([]) is None

def test_partition_declarations_replay_without_claiming_documentary_actuation(tmp_path):
    from verifier.runtime import package_manifest_migration as migration
    from verifier.runtime import package_semantic_review_partitions as partitions

    owner, kind = "vstd-documentation-derived-metadata", "ACTUATOR"
    review = partitions._REVIEWS[owner]
    spec = partitions._SPECS[owner]
    for path in review.owned_paths:
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"{}")
    evidence = partitions._source_evidence(tmp_path, review.owned_paths)
    files = {ref["path"]: ref["sha256"] for ref in evidence}
    reason = namespace_consequences.compiled_classification_reason("APPLIES", partitions.obligation_retention_reason(owner, kind))
    row = {"object_id": owner, "kind": review.primary_kind,
           "surfaces": ["file:" + path for path in review.owned_paths],
           "classification": {kind: {"status": "APPLIES", "reason": reason, "evidence": evidence}},
           "obligations": {}}
    anchor = min(evidence, key=lambda ref: (len(ref["path"].encode()), ref["path"]))
    for key, fields in partitions._declarations(spec, review).items():
        if key.startswith("ACTUATOR-"):
            row["obligations"][key] = {"declaration": dict.fromkeys(fields, "NOT_ESTABLISHED"),
                                       "reason": "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED.",
                                       "evidence": [dict(anchor)]}
    previous = {owner: deepcopy(row)}
    current = {owner: deepcopy(row)}
    migration._readopt_partition_facet_declarations(tmp_path, previous, current, files)
    candidate = current[owner]
    assert candidate["classification"] == row["classification"]
    assert len(candidate["obligations"]) == 3
    assert all("fulfillment remain unestablished" in b["reason"] for b in candidate["obligations"].values())
    assessment = contracts.SourceContractAssessment.__new__(contracts.SourceContractAssessment)
    assessment.files = files
    errors = []
    assessment._kind_facets(candidate, partitions._document(owner, review), set(review.owned_paths), kind, errors)
    assert not errors
    again = deepcopy(current)
    migration._readopt_partition_facet_declarations(tmp_path, current, again, files)
    assert again == current
    first = next(iter(row["obligations"]))
    forged = deepcopy(previous)
    forged[owner]["obligations"][first]["evidence"][0]["sha256"] = "sha256:" + "0" * 64
    untouched = deepcopy(previous)
    with pytest.raises(ValueError, match="PACKAGE_PARTITION_FACET_PREIMAGE_DIFFERS"):
        migration._readopt_partition_facet_declarations(tmp_path, forged, untouched, files)
    assert untouched == previous


def test_retained_owner_accepts_compiler_order_and_refuses_other_sequences():
    from verifier.runtime import package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership

    spec = next(s for s in ownership.REVIEWED_RETAINED_OWNER_SPECS if s.object_id == "vstd-actor")
    current = {
        "object_id": spec.object_id,
        "kind": spec.primary_kind,
        "payload": {"representation_role": spec.representation_role},
        "operands": {role: list(targets) for role, targets in spec.operands},
        "surfaces": list(dict(ownership.REVIEWED_RETAINED_OWNER_SURFACES)[spec.object_id]),
        "reason": spec.necessity_reason + " Boundary: " + spec.consequence_boundary,
        "specializations": list(ownership._reviewed_stored_specializations(spec)),
    }
    authored = current["specializations"]
    canonical = sorted(authored)
    assert authored != canonical
    for accepted in (authored, canonical):
        assert migration._reviewed_retained_owner_scope_installed(
            [{**current, "specializations": accepted}], spec
        )
    for changed in (canonical[::-1], canonical[:-1], canonical + canonical[:1]):
        assert not migration._reviewed_retained_owner_scope_installed(
            [{**current, "specializations": changed}], spec
        )


def test_primary_verifier_inventory_template_preserves_executable_controls():
    from verifier.runtime import package_manifest_migration as migration
    path = "tests/test_package_semantic_review_partitions.py"
    first = b"owner\ttests/subject.py\t123\t" + b"a" * 64 + b"\nassert actual == expected\n"
    rebound = first.replace(b"123", b"4567").replace(b"a" * 64, b"b" * 64)
    signature = migration._test_role_source_identity
    assert signature(path, first) == signature(path, rebound)
    assert signature(path, first) != signature(path, rebound.replace(b"==", b"!="))
    assert signature(path, first) != signature(path, rebound.replace(b"subject.py", b"other.py"))
    assert signature("tests/test_package_ledger_execution.py", first) != signature(
        "tests/test_package_ledger_execution.py", rebound
    )


@pytest.mark.parametrize("change", ["none", "old_fields", "new_demand", "owner"])
def test_materializer_declarations_bind_current_review_and_preserve_other_answers(change):
    from pathlib import Path
    from verifier.runtime import package_manifest_migration as migration
    from verifier.runtime import package_semantic_review_scripts as scripts

    root = Path(scripts.__file__).resolve().parents[3]
    owner = "vstd-self-polish-case-materializer"
    review = scripts._REVIEWS[owner]
    current = {p: migration.bytes_digest((root / p).read_bytes()) for p in review.owned_paths}
    source = "scripts/build_self_polish_native_cases.py"
    previous = {**current, source: "sha256:6649dc0c21009c64a8bd399f3881fa0466a73675723e6d307f26f5cf6c5c8315"}
    roles = migration._CASE_MATERIALIZER_REOPENINGS
    declarations = scripts._declarations(review)
    old, new = [], []
    for files, rows in ((previous, old), (current, new)):
        refs = {p: {"path": p, "sha256": d} for p, d in files.items()}
        decisions = {k: scripts._explicit_decision(review, k, refs) for k in roles}
        row = {"object_id": owner, "kind": review.primary_kind, "surfaces": ["file:" + p for p in refs],
               "classification": decisions, "obligations": {"UNRELATED": {"reason": "keep"}}}
        for name, fields in declarations.items():
            k = name.split("-", 1)[0]
            if k in roles:
                row["obligations"][name] = (
                    {"reason": scripts._obligation_reason(review.profile, k), "declaration": dict(fields),
                     "evidence": deepcopy(decisions[k]["evidence"])} if rows is old else
                    {"reason": "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED.",
                     "declaration": dict.fromkeys(fields, "NOT_ESTABLISHED"), "evidence": [deepcopy(refs[source])]})
        rows.append(row)
    before, after = {owner: old[0]}, {owner: new[0]}
    name = "POLICY-0.1-rules-and-precedence"
    if change == "old_fields":
        old[0]["obligations"][name]["declaration"]["scope"] = "different policy"
    if change == "new_demand":
        new[0]["obligations"][name]["declaration"]["scope"] = "unrelated authored answer"
    if change == "owner":
        after["second-owner"] = {"surfaces": ["file:" + source]}
    original = deepcopy(after)
    if change != "none":
        with pytest.raises(ValueError, match="PACKAGE_MATERIALIZER_DECLARATION"):
            migration._readopt_materializer_facet_declarations(root, before, after, current)
        assert after == original
        return
    migration._readopt_materializer_facet_declarations(root, before, after, current)
    restored = {n for n, binding in new[0]["obligations"].items() if binding != original[owner]["obligations"][n]}
    assert len(restored) == 12
    for n in restored:
        k = n.split("-", 1)[0]
        assert new[0]["obligations"][n]["declaration"] == declarations[n]
        assert new[0]["obligations"][n]["evidence"] == new[0]["classification"][k]["evidence"]
    assert new[0]["obligations"]["UNRELATED"] == {"reason": "keep"}


@pytest.mark.parametrize(("owner", "prior_sources", "prior_verifier_reason"), [
    ("vstd-test-runtime-execution-regressions", {
        "tests/test_package_ledger_execution.py": "sha256:505c52d0fb601cfcf6ea8a7419651d585c6b98d9745642c883eee221b6181dba",
        "tests/test_package_transaction_execution.py": "sha256:3898740cfffed2574ffa11da9f272050056f6cd183119e3a3f658db95a637904",
    }, 'Audited original-kind profile verifier-tests-normative-original-kind-review revision 1 (sha256:357c5d5a722981cae6863f608864f0428f95e56e14a39d63537add5cbbfdd838) binds this object and exact owned source set. Exact owned-path and source-coordinate review for vstd-test-runtime-execution-regressions: primary VERIFIER, 61 owned paths, coordinate digest sha256:845a092e4e50d49a43397d7ddf78095ad9f803e6ef64b00ca50d8fdf8f5738ab. The primary_kind of owned declaration vstd-test-runtime-execution-regressions establishes VERIFIER as an accumulated role. Applicability only; not mechanism truth or higher-tier conformance.'),
    ("vstd-test-namespace-admission-regressions", {
        "tests/test_applicability_declaration_contract.py": "sha256:9dbb99abed75bb5d55cfea44e56344e1f8bd1952c6e953fb8db56d23c95c8229",
        "tests/test_manifest_gate.py": "sha256:4bb8c75d882fad150ee2cda4dc76a46ba9bcc3ba05cfb68cc7b103b347a557c9",
        "tests/test_package_contract_coverage.py": "sha256:7189c2f2eb0d84f2f7d1fb3b555e6bb245dbd3ed5d3a820261837ccc4adef159",
        "tests/test_package_contract_profiles.py": "sha256:3af8221308a57832c17c29f2823d3ee47a02d0b95419629091610bbdf651e292",
        "tests/test_package_harness_applicability.py": "sha256:64be968616cadc9fc407251c1618723eb4ab828fc44ddb53987df8223f83ea08",
        "tests/test_package_original_kind_catalog.py": "sha256:86582791726cbb80939bd979159b1b05c86052cf23054d17f473ae9d521c5ba6",
        "tests/test_package_original_kind_catalog_repository_assets.py": "sha256:3a382f7d268e7bf5d039661d0b812724823742873ffadb40f49f08a2580efc8b",
        "tests/test_package_original_kind_catalog_retained.py": "sha256:e3c80cbd06bca999b494c84a3b55be9435ee7cc69a69bcc57f17f9b8837b0831",
        "tests/test_package_original_kind_catalog_scripts_examples.py": "sha256:cb1bc32ee984c9cf565722344bcd6d932a609f34dc9518b28969ef38e03709a9",
        "tests/test_package_polish_asset_source_review.py": "sha256:9373e919731378a5d5ff2e1796cf9cf7ac3287c6c1ffaee021c04b579a04bb76",
        "tests/test_package_semantic_ownership.py": "sha256:4105c48a8184867c856d5d8c7ec35bfbbe70b792358102ca921145a11779b6d9",
        "tests/test_package_semantic_ownership_scripts_examples.py": "sha256:2a1f01a07c0b9e10e7e603d487d3991253d64483e1d0dee47d56646dabd962fa",
        "tests/test_package_semantic_ownership_tests_fixtures.py": "sha256:36e5b71d2435622e34be42dd996b478d19e50881d9ef3b9154d9e560e09c203a",
        "tests/test_package_semantic_review_core.py": "sha256:7e2d2478c170abb17715da99da6dbf9497ab3d6cf39d333959523c1f0569cbe1",
        "tests/test_package_semantic_review_partitions.py": "sha256:37e5f2029213dc00020ad59d0712617aaa0127688a08ad72ab25e128846228b9",
        "tests/test_package_source_contracts.py": "sha256:2db1787fe60ca41f6ed570deff34a35aec72edd8aaaaaa7683ea041dd4585250",
        "tests/test_packaging_current_owner_source_review.py": "sha256:7d4bf5ab410a70a17c6dd5757fa3bf01261b18f2f03b95335784ae0170eef1ba",
    }, 'Audited original-kind profile verifier-tests-normative-original-kind-review revision 1 (sha256:357c5d5a722981cae6863f608864f0428f95e56e14a39d63537add5cbbfdd838) binds this object and exact owned source set. Exact owned-path and source-coordinate review for vstd-test-namespace-admission-regressions: primary VERIFIER, 97 owned paths, coordinate digest sha256:7342446feead0c9750a1bcd30fe169bb09889e6b5b004252e743b40d53856590. The primary_kind of owned declaration vstd-test-namespace-admission-regressions establishes VERIFIER as an accumulated role. Applicability only; not mechanism truth or higher-tier conformance.'),
 ('vstd-test-polish-regressions',
  {'tests/test_package_polish.py': 'sha256:266c90942eafa29c35b9530f8b5666d36269f69a04c4bd066b888161e78a256d'}, None)])
def test_runtime_regression_role_restoration_requires_exact_previous_declarations(owner, prior_sources, prior_verifier_reason):
    from pathlib import Path

    from verifier.runtime import package_manifest_migration as migration
    from verifier.runtime import package_semantic_review_partitions as partitions

    root = Path(__file__).resolve().parents[1]
    review = partitions._REVIEWS[owner]
    spec = partitions._SPECS[owner]
    kinds = migration._PARTITION_FACET_ROLES[owner]
    live = partitions._source_evidence(root, review.owned_paths)
    files = {ref["path"]: ref["sha256"] for ref in live}
    previous_files = {**files, **prior_sources}

    def selected(source, authored):
        evidence = [{"path": path, "sha256": source[path]} for path in review.owned_paths]
        row = {"object_id": owner, "kind": review.primary_kind,
               "surfaces": ["file:" + path for path in review.owned_paths], "classification": {}}
        for kind in kinds:
            status, reason, _ = partitions._cell(spec, review, kind)
            row["classification"][kind] = {"status": status, "reason": reason, "evidence": evidence}
        demand, bindings = migration._partition_facet_projection(row, source)
        row["obligations"] = bindings if authored else demand
        return {owner: row}

    previous, current = selected(previous_files, True), selected(files, False)
    if prior_verifier_reason:
        evidence = previous[owner]["classification"]["ACTUATOR"]["evidence"]
        assert migration.value_digest(evidence) == migration._DISPATCH_TEST_FACET_BASES[owner]
        verifier = {"status": "APPLIES", "reason": prior_verifier_reason, "evidence": evidence}
        assert migration.value_digest(verifier) == migration._TRANSACTION_TEST_VERIFIER_SOURCES[owner][0]
        previous[owner]["classification"]["VERIFIER"] = verifier
    forged = deepcopy(previous)
    forged[owner]["obligations"]["TRANSACTION-0.1-effects-and-authority"]["reason"] = "other reason"
    with pytest.raises(ValueError, match="PACKAGE_PARTITION_FACET_PREIMAGE_DIFFERS"):
        migration._readopt_partition_facet_declarations(root, forged, current, files)
    assert current == selected(files, False)
    migration._readopt_partition_facet_declarations(root, previous, current, files)
    assert current == selected(files, True)
    assert len(current[owner]["obligations"]) == 21


def test_local_coordinator_receipt_and_verifier_review_requires_exact_owner_and_source(tmp_path):
    from pathlib import Path
    from verifier.runtime import package_manifest_migration as migration

    owner = "vstd-transaction-execution-coordinator"
    root = Path(__file__).resolve().parents[1]
    module = migration.package_semantic_review_operations
    review = module._REVIEWS[owner]
    path, = review.owned_paths
    files = {path: migration.bytes_digest((root / path).read_bytes())}
    evidence = {path: {"path": path, "sha256": files[path]}}
    marker = {"status": "UNRESOLVED", "reason": f"Reopened: the semantics of {path} changed "
              "after this answer was reviewed, so it is not inherited and must be reviewed again.", "evidence": []}
    row = {"object_id": owner, "kind": "TRANSACTION", "surfaces": ["file:" + path], "classification": {
        "TRANSACTION": module._explicit_decision(review, "TRANSACTION", evidence),
        "RECEIPT": deepcopy(marker), "VERIFIER": deepcopy(marker)}, "obligations": {}}
    apply = migration._review_coordinator_receipt_and_verifier
    with pytest.raises(ValueError, match="OWNER_DIFFERS"):
        apply(root, {owner: row, "other": deepcopy(row)}, files, {})
    with pytest.raises(ValueError, match="OWNER_DIFFERS"):
        apply(root, {owner: {**row, "object_id": "vstd-unrelated-owner"}}, files, {})
    other_root_file = tmp_path / path
    other_root_file.parent.mkdir(parents=True)
    other_root_file.write_bytes((root / path).read_bytes() + b"\n")
    with pytest.raises(ValueError, match="SOURCE_DIFFERS"):
        apply(tmp_path, {owner: row}, {path: migration.bytes_digest(other_root_file.read_bytes())}, {})
    altered = deepcopy(row)
    altered["classification"]["VERIFIER"]["reason"] = "unreviewed"
    apply(root, {owner: altered}, files, {})
    assert altered["classification"]["VERIFIER"]["status"] == "UNRESOLVED"
    receipts = {}
    apply(root, {owner: row}, files, receipts)
    assert set(receipts) == {(owner, "RECEIPT"), (owner, "VERIFIER")}
    for kind in ("RECEIPT", "VERIFIER"):
        assert row["classification"][kind]["status"] == "APPLIES"
        assert row["classification"][kind]["evidence"] == list(evidence.values())
    assert row["obligations"] == {}


@pytest.mark.parametrize(("owner", "old_sources"), [
    ("vstd-package-manifest-migration-controller", {
        "src/verifier/runtime/package_manifest_migration.py": "cee279e31d89cb1901f420e61ebc5ca16182ae165b46f2ca7ec6b830fbc28bbf",
        "src/verifier/runtime/package_manifest_refresh.py": "10cfbf59a3add500f0d8b163e84aeac1cb81e10fd19cd0feeb381c983bd3bdfd",
    }),
    ("vstd-documentation-derived-metadata", {
        "docs/PR_SOURCE_FEATURES.json": "74073a44d5e69f93b1536484d4893b5383c0752f8298576db475503e1f74af9d",
        "docs/PR_SOURCE_FEATURES.part-02.json": "6417e338c15556d25386674a1590845a9a496abfc2cfc117600909a3e34d640d",
    }),
    ("vstd-package-manifest-migration-controller", {
        "src/verifier/runtime/package_manifest_migration.py": "c07a6fdef5aa301b3488ef14944011c221768c557d38d49d034d4c788504524d",
        "src/verifier/runtime/package_manifest_refresh.py": "49e6cecd232f5e686a8683b4532f4259ea2b10536030801eea62c768e12e4bf1",
    }),
    ("vstd-documentation-derived-metadata", {
        "docs/PR_SOURCE_FEATURES.json": "b0d7679b89ef4bb962cd89c3ec1566fcbf70fc5e9bc1810d2e255d5695a4833f",
        "docs/PR_SOURCE_FEATURES.part-02.json": "6643efe61ec7bdddcc062da075454c630e4ec4c3899668250ff5fd67799e7bc1",
    }),
])
def test_partition_reviewed_source_successor_requires_exact_old_and_independent_current_sources(owner, old_sources):
    from pathlib import Path
    from verifier.runtime import package_manifest_migration as migration

    root = Path(__file__).resolve().parents[1]
    partitions = migration.package_semantic_review_partitions
    paths = partitions._REVIEWS[owner].owned_paths
    current = partitions._source_evidence(root, paths)
    files = {ref["path"]: ref["sha256"] for ref in current}
    old = [{"path": ref["path"], "sha256": "sha256:" + old_sources[ref["path"]]}
           if ref["path"] in old_sources else deepcopy(ref) for ref in current]
    def row(evidence):
        return {"object_id": owner, "classification": {"ACTUATOR": {"evidence": evidence}}}
    qualifies = migration._partition_reviewed_source_successor
    assert qualifies(root, row(old), row(current), files)
    for which in (old, current):
        forged = deepcopy(which)
        forged[0]["sha256"] = "sha256:" + "0" * 64
        assert not qualifies(root, row(forged if which is old else old),
                             row(forged if which is current else current), files)
    assert not qualifies(root, row(old), row(current), {**files, paths[0]: "sha256:" + "0" * 64})
    spec, review = partitions._SPECS[owner], partitions._REVIEWS[owner]
    def selected(evidence):
        cells = {}
        for kind in migration._PARTITION_FACET_ROLES[owner]:
            status, reason, _ = partitions._cell(spec, review, kind)
            cells[kind] = {"status": status, "reason": reason, "evidence": deepcopy(evidence)}
        return {"object_id": owner, "kind": review.primary_kind,
                "surfaces": ["file:" + path for path in paths], "classification": cells}
    prior, actual = selected(old), selected(current)
    old_files = {ref["path"]: ref["sha256"] for ref in old}
    _, prior["obligations"] = migration._partition_facet_projection(prior, old_files)
    actual["obligations"], expected = migration._partition_facet_projection(actual, files)
    assert len(expected) == (24 if owner == "vstd-package-manifest-migration-controller" else 3)
    key = next(iter(expected))
    substituted = deepcopy(actual)
    substituted["obligations"][key]["reason"] = "unreviewed assertion"
    with pytest.raises(ValueError, match="PARTITION_FACET_PREIMAGE_DIFFERS"):
        migration._readopt_partition_facet_declarations(root, {owner: prior}, {owner: substituted}, files)
    migration._readopt_partition_facet_declarations(root, {owner: prior}, {owner: actual}, files)
    assert actual["obligations"] == expected


def test_registered_recorded_proof_role_absence_binds_live_scripts_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    from dataclasses import replace
    from pathlib import Path
    from verifier.runtime import namespace_classification as classification
    from verifier.runtime import namespace_consequences
    from verifier.runtime import package_kind_requirements as pkr
    from verifier.runtime import package_original_kind_catalog_scripts_examples as scripts_examples

    root = Path(__file__).resolve().parents[1]
    doc = json.loads((root / "objects.vstd").read_bytes())
    namespace = package_polish._semantic_namespace(doc)
    reps = frozenset(row["object_id"] for row in doc["representation_updates"])
    kr = pkr.KindRequirements(root, namespace, _validated_representation_subjects=reps)

    owner = pkr._RECORDED_PROOF_OWNER
    row = kr.declarations[owner]
    paths = {kr._discovered_surface_paths[s] for s in row["surfaces"] if s in kr._discovered_surface_paths}
    context = kr._current_refutation_context
    consequence = kr.report["consequence_graph"]
    census_digest = kr.report["source_census_digest"]

    for kind in sorted(pkr._RECORDED_PROOF_NONTARGETS):
        entry = kr.documented_source_kind_absence(owner, kind)
        assert isinstance(entry, dict)
        assert entry["kind"] == kind
        assert entry["status"] == classification.DOCUMENTED
        assert entry["refutation_receipt_digest"].startswith("sha256:")

    sample_kind = "ACTUATOR"
    sample_verdict = classification._non_applicability_verdict(
        owner, sample_kind, row["classification"][sample_kind], paths, context,
    )
    args = (row, sample_kind, paths, context, sample_verdict, kr.observed, namespace, reps, consequence, census_digest)
    assert pkr._registered_recorded_proof_role_absence(*args) is not None

    # Negative controls: metadata tamper, missing path, and representation membership must refuse.
    assert pkr._registered_recorded_proof_role_absence(
        {**row, "description": "forged"}, *args[1:],
    ) is None
    assert pkr._registered_recorded_proof_role_absence(
        row, sample_kind, paths - {next(iter(paths))}, *args[3:],
    ) is None
    assert pkr._registered_recorded_proof_role_absence(
        row, sample_kind, paths, context, sample_verdict, kr.observed, namespace,
        reps | {owner}, consequence, census_digest,
    ) is None

    # Simulate a future scripts_examples profile digest bump on the live row,
    # including recomputing the compacted [full rationale sha256:...] suffix.
    next_digest = "sha256:" + "a" * 64
    next_profile = replace(scripts_examples.SCRIPT_EXAMPLE_PARTIAL_PROFILE, canonical_digest=next_digest)
    monkeypatch.setattr(scripts_examples, "SCRIPT_EXAMPLE_PARTIAL_PROFILE", next_profile)
    assignment = next(a for a in next_profile.assignments if a.object_id == owner)

    migrated_row = deepcopy(row)
    for decision in assignment.decisions:
        full_reason = (
            f"Audited original-kind profile {next_profile.profile_id} revision {next_profile.revision} "
            f"({next_digest}) binds this object and exact owned source set. "
            f"{assignment.scope_reason} {decision.reason}"
        )
        migrated_row["classification"][decision.kind]["reason"] = (
            namespace_consequences.compiled_classification_reason(decision.status, full_reason)
        )
    assert pkr._recorded_proof_row_matches(migrated_row) is True

    # Stale [full rationale sha256:...] suffix with updated prefix digest must fail.
    stale_suffix = deepcopy(migrated_row)
    data_reason = stale_suffix["classification"]["DATA"]["reason"]
    stale_suffix["classification"]["DATA"]["reason"] = (
        data_reason.rsplit("[full rationale sha256:", 1)[0]
        + "[full rationale sha256:342dae2e08f8c7eb0b90346383c89373226ae655614323aa4fbfe33a6de1041c]"
    )
    assert pkr._recorded_proof_row_matches(stale_suffix) is False

    # Tampering DATA/RECEIPT reason text, substituting an unregistered digest, or duplicating the digest elsewhere fails.
    tampered_text = deepcopy(migrated_row)
    tampered_text["classification"]["DATA"]["reason"] += " extra"
    assert pkr._recorded_proof_row_matches(tampered_text) is False

    wrong_digest = deepcopy(migrated_row)
    bad = "sha256:" + "b" * 64
    wrong_digest["classification"]["DATA"]["reason"] = wrong_digest["classification"]["DATA"]["reason"].replace(next_digest, bad, 1)
    assert pkr._recorded_proof_row_matches(wrong_digest) is False

    leaked_elsewhere = deepcopy(migrated_row)
    leaked_elsewhere["classification"]["ACTUATOR"]["reason"] += f" ({next_digest})"
    assert pkr._recorded_proof_row_matches(leaked_elsewhere) is False


def test_symbol_closure_admits_guarded_frozen_init_vars_and_registered_mechanism(tmp_path) -> None:
    """Verify frozen __init__ object.__setattr__, type-guarded vars(x), and guarded register(x) fail closed."""
    import hashlib
    import json
    from pathlib import Path
    from verifier.runtime import namespace_classification as classification
    from verifier.runtime import package_kind_requirements as pkr
    from verifier.runtime import package_semantic_review_records as records_review

    root = Path(__file__).resolve().parents[1]
    doc = json.loads((root / "objects.vstd").read_bytes())
    namespace = package_polish._semantic_namespace(doc)
    reps = frozenset(row["object_id"] for row in doc["representation_updates"])
    kr = pkr.KindRequirements(root, namespace, _validated_representation_subjects=reps)
    files_map = kr._current_refutation_context["files"]

    pkg_dirs = frozenset({
        "/".join(rel.split("/")[:idx])
        for rel in files_map
        for prefix, _top_pkg in pkr._SYMBOL_CLOSURE_PKG_ROOTS
        if rel.startswith(prefix)
        for base_depth in (len(prefix.rstrip("/").split("/")) + 1,)
        for idx in range(base_depth, len(rel.split("/")[:-1]) + 1)
    })

    expected_owners = {
        "vstd-selected-digest-verifier": (
            ("src/verifier/interoperability/selected_execution.py",),
            ("ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET", "MEASUREMENT", "PROTOCOL", "ROBOT", "SENSOR", "TRANSACTION"),
        ),
        "vstd-digest-validation-policy": (
            ("examples/selected_validation/demo.py", "src/verifier/interoperability/validation_loop.py"),
            ("ACTUATOR", "ASSET", "FINBOT", "LEDGER", "MARKET", "MEASUREMENT", "ROBOT", "SENSOR", "TRANSACTION"),
        ),
    }
    for owner, (paths, roles) in expected_owners.items():
        closure = pkr._sc_build_symbol_closure(root, paths, files_map, pkg_dirs, records_review, fail_fast=False)
        assert closure["status"] == "CLOSED", (owner, closure["open_sites"])
        assert closure["open_sites"] == ()
        assert closure["write_sites"] == ()
        assert closure["vocab"] == frozenset()
        for role in roles:
            entry = kr.documented_source_kind_absence(owner, role)
            assert isinstance(entry, dict), (owner, role)
            assert entry["kind"] == role
            assert entry["status"] == classification.DOCUMENTED
            assert entry["refutation_receipt_digest"].startswith("sha256:")

    # Synthetic positive and fail-closed negative controls in tmp_path.
    syn_files: dict[str, str] = {}

    def write_py(rel: str, body: str) -> str:
        target = tmp_path.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = body.encode("utf-8")
        target.write_bytes(raw)
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        syn_files[rel] = digest
        return rel

    write_py("src/verifier/__init__.py", "")
    write_py("src/verifier/core/__init__.py", "")
    write_py(
        "src/verifier/core/evidence.py",
        "from __future__ import annotations\n"
        "class BytesDigestMechanism:\n"
        "    mechanism_id = 'm'\n"
        "    mechanism_digest = 'sha256:' + '0' * 64\n"
        "class VerificationSession:\n"
        "    def __init__(self, store):\n"
        "        self.store = store\n"
        "        self._mechs = {}\n"
        "    def register(self, mech):\n"
        "        self._mechs[mech.mechanism_id] = mech\n"
        "    def evaluate(self, b):\n"
        "        return b\n"
        "    def evaluate_compound(self, b):\n"
        "        return getattr(b, 'missing', None)\n"
        "    def _snapshot_binding(self, b):\n"
        "        return b\n"
        "    def _unknown(self, b):\n"
        "        return b\n",
    )

    good_cases = (
        write_py(
            "src/verifier/good_init_and_vars.py",
            "from __future__ import annotations\n"
            "from dataclasses import dataclass\n"
            "from verifier.core.evidence import BytesDigestMechanism, VerificationSession\n"
            "@dataclass(frozen=True, init=False)\n"
            "class HostPolicy:\n"
            "    tag: str\n"
            "    mech: BytesDigestMechanism | None\n"
            "    def __init__(self, tag: str, *, mech: BytesDigestMechanism | None = None) -> None:\n"
            "        if mech is not None and (type(mech) is not BytesDigestMechanism or vars(mech)):\n"
            "            raise ValueError('bad mech')\n"
            "        object.__setattr__(self, 'tag', tag)\n"
            "        object.__setattr__(self, 'mech', mech)\n"
            "def run_policy(policy: HostPolicy) -> None:\n"
            "    if type(policy) is not HostPolicy or not policy.tag:\n"
            "        raise ValueError('bad policy')\n"
            "    session = VerificationSession(None)\n"
            "    if policy.mech is not None:\n"
            "        if type(policy.mech) is not BytesDigestMechanism or vars(policy.mech):\n"
            "            raise ValueError('bad registered mech')\n"
            "        session.register(policy.mech)\n"
            "def run_direct(mech: BytesDigestMechanism) -> None:\n"
            "    session = VerificationSession(None)\n"
            "    if type(mech) is not BytesDigestMechanism or vars(mech):\n"
            "        raise ValueError('bad direct mech')\n"
            "    session.register(mech)\n",
        ),
    )

    bad_cases = (
        write_py(
            "src/verifier/bad_setattr_undeclared.py",
            "from __future__ import annotations\nfrom dataclasses import dataclass\n"
            "@dataclass(frozen=True, init=False)\nclass C:\n    x: int\n"
            "    def __init__(self, x: int) -> None:\n        object.__setattr__(self, 'undeclared', x)\n",
        ),
        write_py(
            "src/verifier/bad_setattr_nonfrozen.py",
            "from __future__ import annotations\nfrom dataclasses import dataclass\n"
            "@dataclass(init=False)\nclass C:\n    x: int\n"
            "    def __init__(self, x: int) -> None:\n        object.__setattr__(self, 'x', x)\n",
        ),
        write_py(
            "src/verifier/bad_setattr_othermethod.py",
            "from __future__ import annotations\nfrom dataclasses import dataclass\n"
            "@dataclass(frozen=True)\nclass C:\n    x: int\n"
            "    def mutate(self) -> None:\n        object.__setattr__(self, 'x', 2)\n",
        ),
        write_py(
            "src/verifier/bad_setattr_shadowed_object.py",
            "from __future__ import annotations\nfrom dataclasses import dataclass\n"
            "class Fake:\n    @staticmethod\n    def __setattr__(a, b, c): pass\n"
            "object = Fake\n"
            "@dataclass(frozen=True, init=False)\nclass C:\n    x: int\n"
            "    def __init__(self, x: int) -> None:\n        object.__setattr__(self, 'x', x)\n",
        ),
        write_py(
            "src/verifier/bad_vars_unguarded.py",
            "from __future__ import annotations\nfrom verifier.core.evidence import BytesDigestMechanism\n"
            "def f(m: BytesDigestMechanism):\n    if vars(m):\n        raise ValueError('bad')\n",
        ),
        write_py(
            "src/verifier/bad_vars_isinstance.py",
            "from __future__ import annotations\nfrom verifier.core.evidence import BytesDigestMechanism\n"
            "def f(m: BytesDigestMechanism):\n    if not isinstance(m, BytesDigestMechanism) or vars(m):\n        raise ValueError('bad')\n",
        ),
        write_py(
            "src/verifier/bad_vars_custom_dict.py",
            "from __future__ import annotations\n"
            "class Sneaky:\n    __dict__ = {'x': 1}\n"
            "def f(m):\n    if type(m) is not Sneaky or vars(m):\n        raise ValueError('bad')\n",
        ),
        write_py(
            "src/verifier/bad_vars_shadowed_vars.py",
            "from __future__ import annotations\nfrom verifier.core.evidence import BytesDigestMechanism\n"
            "def f(m, vars=lambda x: {}):\n    if type(m) is not BytesDigestMechanism or vars(m):\n        raise ValueError('bad')\n",
        ),
        write_py(
            "src/verifier/bad_vars_unguarded_dotted.py",
            "from __future__ import annotations\nfrom dataclasses import dataclass\n"
            "from verifier.core.evidence import BytesDigestMechanism\n"
            "@dataclass(frozen=True)\nclass Holder:\n    mech: BytesDigestMechanism\n"
            "def f(h):\n    if type(h.mech) is not BytesDigestMechanism or vars(h.mech):\n        raise ValueError('bad')\n",
        ),
        write_py(
            "src/verifier/bad_session_no_vars.py",
            "from __future__ import annotations\n"
            "from verifier.core.evidence import BytesDigestMechanism, VerificationSession\n"
            "def f(m):\n    s = VerificationSession(None)\n"
            "    if type(m) is not BytesDigestMechanism:\n        raise ValueError('bad')\n"
            "    s.register(m)\n",
        ),
        write_py(
            "src/verifier/bad_session_policy_not_frozen.py",
            "from __future__ import annotations\nfrom dataclasses import dataclass\n"
            "from verifier.core.evidence import BytesDigestMechanism, VerificationSession\n"
            "@dataclass\nclass MutablePolicy:\n    mech: BytesDigestMechanism\n"
            "def f(p):\n    if type(p) is not MutablePolicy:\n        raise ValueError('bad')\n"
            "    s = VerificationSession(None)\n"
            "    if type(p.mech) is not BytesDigestMechanism or vars(p.mech):\n        raise ValueError('bad')\n"
            "    s.register(p.mech)\n",
        ),
        write_py(
            "src/verifier/bad_session_nonadjacent.py",
            "from __future__ import annotations\n"
            "from verifier.core.evidence import BytesDigestMechanism, VerificationSession\n"
            "def f(m, other):\n    s = VerificationSession(None)\n"
            "    if type(m) is not BytesDigestMechanism or vars(m):\n        raise ValueError('bad')\n"
            "    m = other\n    s.register(m)\n",
        ),
        write_py(
            "src/verifier/bad_session_else_branch.py",
            "from __future__ import annotations\n"
            "from verifier.core.evidence import BytesDigestMechanism, VerificationSession\n"
            "def f(m):\n    s = VerificationSession(None)\n"
            "    if type(m) is not BytesDigestMechanism or vars(m):\n        raise ValueError('bad')\n"
            "    else:\n        pass\n"
            "    s.register(m)\n",
        ),
    )

    syn_pkg_dirs = frozenset({"src/verifier", "src/verifier/core"})
    for rel in good_cases:
        res_full = pkr._sc_build_symbol_closure(tmp_path, (rel,), syn_files, syn_pkg_dirs, records_review, fail_fast=False)
        res_fast = pkr._sc_build_symbol_closure(tmp_path, (rel,), syn_files, syn_pkg_dirs, records_review, fail_fast=True)
        assert res_full["status"] == "CLOSED", (rel, res_full)
        assert res_fast == res_full, (rel, res_fast, res_full)
    for rel in bad_cases:
        res_full = pkr._sc_build_symbol_closure(tmp_path, (rel,), syn_files, syn_pkg_dirs, records_review, fail_fast=False)
        res_fast = pkr._sc_build_symbol_closure(tmp_path, (rel,), syn_files, syn_pkg_dirs, records_review, fail_fast=True)
        assert res_full["status"] == "OPEN", (rel, res_full)
        assert res_fast["status"] == "OPEN", (rel, res_fast)


def test_refute_native_runtime_variant_reuses_cached_source_evaluation(
    tmp_path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib
    src = tmp_path / "fixture.py"
    src.write_text("VALUE = 1\n", encoding="utf-8")
    digest = "sha256:" + hashlib.sha256(src.read_bytes()).hexdigest()
    item, kinds, declaration = _fixture(monkeypatch, added=True, added_kind="LEDGER")
    declaration["obligations"] = {
        key: {**row, "evidence": [{"path": "fixture.py", "sha256": digest}]}
        for key, row in declaration["obligations"].items()
    }
    declaration["classification"] = {
        key: {**row, "evidence": [{"path": "fixture.py", "sha256": digest}]}
        for key, row in declaration["classification"].items()
    }
    kinds.census = {"files": [{"path": "fixture.py", "sha256": digest}]}
    kinds.report = {"source_census_digest": value_digest(kinds.census)}
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)
    source_route = contracts._CATALOG[("OBJECT", 1)]
    first_eval = assessment.evaluate(item, source_route)
    assert first_eval["status"] == "PASS"
    first_eval["observations"]["mutated"] = True

    eval_calls = 0
    validate_calls = 0
    orig_eval = assessment.evaluate
    orig_validate = contracts.validate_applicability_binding

    def spy_eval(subject, route):
        nonlocal eval_calls
        eval_calls += 1
        return orig_eval(subject, route)

    def spy_validate(route):
        nonlocal validate_calls
        validate_calls += 1
        return orig_validate(route)

    monkeypatch.setattr(assessment, "evaluate", spy_eval)
    monkeypatch.setattr(contracts, "validate_applicability_binding", spy_validate)
    native_route = next(
        row for row in manifest_gate.obligation_catalog()
        if row["object_kind"] == "OBJECT" and row["tier"] == 1
        and row.get("applicability", {}).get("mode") == "CONDITIONAL"
        and not contracts.is_route(row)
        and package_execution.route_mechanism(row) is None
    )
    first = assessment.refute_native_runtime_variant(item, native_route, object_kind="OBJECT", tier=1)
    second = assessment.refute_native_runtime_variant(item, native_route, object_kind="OBJECT", tier=1)
    assert first == second and first is not None
    assert "mutated" not in assessment._cache[(item.object_id, "OBJECT", 1)]["observations"]
    assert first["adaptation_result_digest"] == value_digest(assessment._cache[(item.object_id, "OBJECT", 1)])
    assert eval_calls == 0
    assert validate_calls == 2


def test_import_closure_reuses_cached_import_nodes_and_detects_disk_edits(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import ast
    import hashlib

    py = tmp_path / "pkg.py"
    py.write_text("import json\nVALUE = 1\n", encoding="utf-8")
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\nname = "demo"\n', encoding="utf-8")
    files = {
        "pkg.py": "sha256:" + hashlib.sha256(py.read_bytes()).hexdigest(),
        "pyproject.toml": "sha256:" + hashlib.sha256(pyproject.read_bytes()).hexdigest(),
    }
    owned = frozenset({"pkg.py"})
    memo: dict = {}
    errors1: list[str] = []
    obs1 = contracts._import_closure(tmp_path, ["pkg.py"], files, owned, errors1, memo)
    assert errors1 == []
    assert obs1["closure_stdlib_import_count"] == 1
    assert len(memo["parsed"][("pkg.py", files["pkg.py"])]) == 3

    def fail_walk(_tree):
        raise AssertionError("ast.walk must not re-run for unchanged memoized file")

    monkeypatch.setattr(ast, "walk", fail_walk)
    errors2: list[str] = []
    obs2 = contracts._import_closure(tmp_path, ["pkg.py"], files, owned, errors2, memo)
    assert errors2 == [] and obs2 == obs1

    # Editing the Python file on disk must invalidate the stat stamp and report drift.
    py.write_text("import json\nVALUE = 2\n", encoding="utf-8")
    errors3: list[str] = []
    contracts._import_closure(tmp_path, ["pkg.py"], files, owned, errors3, memo)
    assert contracts._CLOSURE_CHANGED in errors3

    # Restore pkg.py and edit pyproject.toml: declaration index cache must detect it.
    py.write_text("import json\nVALUE = 1\n", encoding="utf-8")
    pyproject.write_text('[project]\nname = "demo"\ndependencies = ["requests"]\n', encoding="utf-8")
    errors4: list[str] = []
    contracts._import_closure(tmp_path, ["pkg.py"], files, owned, errors4, memo)
    assert contracts._CLOSURE_CHANGED in errors4


def test_source_contract_assessment_reuses_object_level_base_interfaces_and_statics(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    import hashlib

    src = tmp_path / "fixture.py"
    src.write_text("VALUE = 1\n", encoding="utf-8")
    digest = "sha256:" + hashlib.sha256(src.read_bytes()).hexdigest()
    item, kinds, declaration = _fixture(monkeypatch, added=True, added_kind="LEDGER")
    declaration["obligations"] = {
        key: {**row, "evidence": [{"path": "fixture.py", "sha256": digest}]}
        for key, row in declaration["obligations"].items()
    }
    declaration["classification"] = {
        key: {**row, "evidence": [{"path": "fixture.py", "sha256": digest}]}
        for key, row in declaration["classification"].items()
    }
    kinds.census = {"files": [{"path": "fixture.py", "sha256": digest}]}
    kinds.report = {"source_census_digest": value_digest(kinds.census)}
    assessment = contracts.SourceContractAssessment(tmp_path, (item,), kinds)

    calls = {"base": 0, "interfaces": 0, "statics": 0}
    orig_base = assessment._base
    orig_ifaces = assessment._interfaces
    orig_statics = assessment._statics

    def spy_base(*args, **kwargs):
        calls["base"] += 1
        return orig_base(*args, **kwargs)

    def spy_ifaces(*args, **kwargs):
        calls["interfaces"] += 1
        return orig_ifaces(*args, **kwargs)

    def spy_statics(*args, **kwargs):
        calls["statics"] += 1
        return orig_statics(*args, **kwargs)

    monkeypatch.setattr(assessment, "_base", spy_base)
    monkeypatch.setattr(assessment, "_interfaces", spy_ifaces)
    monkeypatch.setattr(assessment, "_statics", spy_statics)

    r_obj = assessment.evaluate(item, contracts._CATALOG[("OBJECT", 3)])
    r_led = assessment.evaluate(item, contracts._CATALOG[("LEDGER", 3)])
    assert r_obj["status"] == r_led["status"] == "PASS"
    r_obj["observations"]["negative_controls"]["mutated"] = True
    r_led2 = assessment.evaluate(item, contracts._CATALOG[("LEDGER", 4)])
    assert r_led2["status"] == "PASS"
    assert "mutated" not in r_led2["observations"]["negative_controls"]
    assert calls == {"base": 1, "interfaces": 1, "statics": 1}
