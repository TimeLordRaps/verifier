"""Pinned requirement coverage for Verifier Standard (VSTD) polish assessment.

JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256).
Counts are dimensionless; encoded input limits use bytes. This gate compares an
externally selected numbered inventory, then invokes the existing native polish
assessment. It cannot authenticate that inventory or establish its exhaustiveness.
It never issues polished status and contains no pluggable authority callback.
"""
from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any

from verifier.core.certificate import canonical_bytes
from verifier.core.namespace import NamespaceObject, ObjectCoordinate, ObjectKind
from verifier.domains.contracts.current_object_routes import (
    CurrentObjectRouteRefusal, current_object_route_catalog, select_current_object_route,
)
from verifier.runtime import polish
from verifier.runtime.polish_capacity import Budget, CapacityExceeded, CEILINGS

INVENTORY_VERSION = "verifier-polish-requirements-inventory-1"
ASSESSMENT_VERSION = "verifier-polish-requirements-assessment-1"
MAX_INVENTORY_BYTES = 4 * 1024 * 1024
BOUNDARY = (
    "Coverage of a separately pinned finite declared numbered inventory only. "
    "Digest selection is not inventory authentication or exhaustive applicability. "
    "Native replay, authority, public checkability and polished issuance remain distinct."
)


class RequirementRefusal(ValueError):
    """Fixed diagnostic; never carry input witnesses or exception text."""


class MechanismBindingUnavailable(ValueError):
    """Installed metadata cannot bind the mechanism; coverage remains UNKNOWN."""


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise RequirementRefusal(reason)


def requirements_catalog_digest() -> str:
    """Pin the installed registered propositions, not an exhaustive requirement set."""
    rows = sorted(current_object_route_catalog(), key=lambda row: (row["semantic_version"], row["objective"]))
    return polish._digest(canonical_bytes(rows))


def registered_objective_binding(semantic_version: str, coordinate: str, represented_kind: str) -> dict[str, str]:
    """Read metadata from the already registered native function's actual module.

    No submitted import path, function, module or callback is executed. The native
    checker still validates its policy and evidence during assess_polish.
    """
    _require(type(semantic_version) is str and semantic_version ==
             "verifier-current-object-obligations-1", "SEMANTIC_VERSION_UNSUPPORTED")
    route = select_current_object_route(semantic_version=semantic_version,
        objective=coordinate, represented_kind=represented_kind)
    module = inspect.getmodule(route.replay)
    if module is None or not callable(getattr(module, "mechanism_digest", None)):
        raise MechanismBindingUnavailable("installed mechanism binding unavailable")
    # This is a registered source module, never a submitted dispatcher. Security
    # binds each selected kind in its mechanism; legacy native mechanisms do not.
    args = (represented_kind,) if module.__name__ == "verifier.domains.contracts.subject_security" else ()
    try:
        inspect.signature(module.mechanism_digest).bind(*args)
    except (TypeError, ValueError) as exc:
        raise MechanismBindingUnavailable("installed mechanism signature unsupported") from exc
    return {"mechanism_id": polish._text(module.MECHANISM_ID),
            "mechanism_digest": polish._hash(module.mechanism_digest(*args)),
            "proposition_digest": polish._hash(route.module.PROPOSITION_DIGEST)}


def mechanism_digest() -> str:
    """Bind this gate, its packaged specification and the delegated polish checker."""
    spec = Path(__file__).parents[1] / "standard" / "POLISH_REQUIREMENTS.md"
    return polish._digest(canonical_bytes({
        "gate": polish._digest(Path(__file__).read_bytes()),
        "specification": polish._digest(spec.read_bytes()),
        "native_polish": polish.mechanism_digest(),
    }))


def _indexed_rows(rows: Any, subjects: dict[str, Any], *, inventory: bool, cap: int) -> dict[tuple[str, int], dict[str, Any]]:
    _require(type(rows) is list and len(rows) <= cap, "REQUIREMENT_ROW_BOUND_INVALID")
    result = {}
    for row in rows:
        polish._keys(row, "object_id tier applicability objectives " + ("rationale_digest" if inventory else "rationale"))
        object_id, tier = polish._text(row["object_id"]), row["tier"]
        _require(object_id in subjects and type(tier) is int and 1 <= tier <= 9, "REQUIREMENT_SUBJECT_OR_TIER_DIFFERS")
        _require((object_id, tier) not in result, "DUPLICATE_REQUIREMENT_ROW")
        _require(row["applicability"] in ("REQUIRED", "NOT_APPLICABLE", "UNKNOWN"), "APPLICABILITY_INVALID")
        _require(type(row["objectives"]) is list, "OBJECTIVE_LIST_REQUIRED")
        _require(row["applicability"] == "REQUIRED" or not row["objectives"], "NON_REQUIRED_ROW_HAS_OBJECTIVES")
        if inventory:
            polish._hash(row["rationale_digest"])
        else:
            polish._text(row["rationale"])
        result[object_id, tier] = row
    return result


def _preflight(bundle: dict[str, Any], request: dict[str, Any], inventory: dict[str, Any], version: str,
               budget: Budget | None = None) -> dict[str, Any]:
    polish._keys(inventory, "schema_version semantic_version catalog_digest root_id collection_digest subjects requirements")
    _require(inventory["schema_version"] == INVENTORY_VERSION, "INVENTORY_VERSION_UNSUPPORTED")
    _require(polish._hash(inventory["catalog_digest"]) == requirements_catalog_digest(), "REGISTERED_CATALOG_DIFFERS")
    semantic = polish._text(inventory["semantic_version"])
    _require(semantic in {row["semantic_version"] for row in current_object_route_catalog()}, "SEMANTIC_VERSION_UNSUPPORTED")
    polish._keys(request, "schema_version root_id collection_digest bundle_digest requirements" + (" limits" if version == "2" else ""))
    polish._keys(bundle, "schema_version objects certificates" + (" evidence_payloads" if version == "2" else ""))
    _require(request["schema_version"] == "verifier-polish-request-" + version
        and bundle["schema_version"] == "verifier-polish-bundle-" + version, "POLISH_CONTRACT_VERSION_DIFFERS")
    _require(inventory["root_id"] == request["root_id"]
        and polish._hash(inventory["collection_digest"]) == request["collection_digest"], "SELECTED_COLLECTION_DIFFERS")
    object_cap = polish.MAX_OBJECTS if version == "1" else CEILINGS["objects"]
    objective_cap = polish.MAX_OBJECTIVES if version == "1" else CEILINGS["objectives"]
    _require(type(bundle["objects"]) is list and 1 <= len(bundle["objects"]) <= object_cap, "OBJECT_BOUND_INVALID")
    _require(type(inventory["subjects"]) is list
        and len(inventory["subjects"]) == len(bundle["objects"]), "INVENTORY_SUBJECT_SET_DIFFERS")
    if budget is not None:
        # Charge both selected lists before constructing any namespace object.
        # The maximum is the admitted obligation count, not a cumulative charge
        # for reading its inventory and submitted-request representations twice.
        budget.charge("objects", len(bundle["objects"]))
        rows = (inventory["requirements"], request["requirements"])
        _require(all(type(values) is list for values in rows), "REQUIREMENT_ROW_BOUND_INVALID")
        budget.charge("requirements", max(len(values) for values in rows))
        counts = []
        for values in rows:
            _require(all(type(row) is dict and type(row.get("objectives")) is list for row in values),
                     "OBJECTIVE_LIST_REQUIRED")
            counts.append(sum(len(row["objectives"]) for row in values))
        budget.charge("objectives", max(counts))
    objects = {}
    for record in bundle["objects"]:
        polish._keys(record, "object_id kind payload operands")
        item = NamespaceObject.create(record["object_id"], record["kind"], record["payload"], record["operands"])
        _require(item.object_id not in objects, "DUPLICATE_SUBJECT")
        objects[item.object_id] = item
    subjects = {}
    for row in inventory["subjects"]:
        polish._keys(row, "object_id object_kind object_digest")
        object_id = polish._text(row["object_id"])
        _require(object_id not in subjects, "DUPLICATE_SUBJECT")
        _require(object_id in objects, "INVENTORY_SUBJECT_SET_DIFFERS")
        _require(row["object_kind"] in {kind.value for kind in ObjectKind}
            and row["object_kind"] == objects[object_id].kind.value
            and polish._hash(row["object_digest"]) == objects[object_id].digest, "INVENTORY_SUBJECT_BINDING_DIFFERS")
        subjects[object_id] = row
    expected = _indexed_rows(inventory["requirements"], subjects, inventory=True, cap=object_cap * 9)
    supplied = _indexed_rows(request["requirements"], subjects, inventory=False, cap=object_cap * 9)
    full = {(key, tier) for key in subjects for tier in range(1, 10)}
    _require(set(expected) == full, "INVENTORY_TIER_OMISSION")
    _require(set(supplied) == full, "REQUEST_TIER_SET_DIFFERS")
    _require(sum(len(row["objectives"]) for row in expected.values()) <= objective_cap
        and sum(len(row["objectives"]) for row in supplied.values()) <= objective_cap, "OBJECTIVE_BOUND_INVALID")
    gaps, binding_gaps, open_slots, count = [], [], [], 0
    bindings = {}
    catalog_keys = {(row["semantic_version"], row["objective"]) for row in current_object_route_catalog()}
    for key in sorted(full):
        wanted, actual = expected[key], supplied[key]
        _require(wanted["applicability"] == actual["applicability"]
            and wanted["rationale_digest"] == polish._digest(canonical_bytes(actual["rationale"])), "APPLICABILITY_DECLARATION_DIFFERS")
        if wanted["applicability"] == "REQUIRED" and not wanted["objectives"]:
            open_slots.append({"object_id": key[0], "tier": key[1]})
        selected = {}
        for objective in actual["objectives"]:
            polish._keys(objective, "semantic_version coordinate request policy certificate_digest")
            _require(objective["semantic_version"] == semantic, "SEMANTIC_VERSION_DIFFERS")
            coordinate = polish._text(objective["coordinate"])
            _require(coordinate not in selected, "DUPLICATE_OBJECTIVE")
            selected[coordinate] = objective
        required = {}
        for objective in wanted["objectives"]:
            polish._keys(objective, "coordinate mechanism_id mechanism_digest proposition_digest request_digest policy_digest certificate_digest")
            coordinate = polish._text(objective["coordinate"])
            _require(coordinate not in required, "DUPLICATE_OBJECTIVE")
            address = ObjectCoordinate.parse(coordinate)
            _require(address.tier.value == key[1] and address.object_kind.value in ("OBJECT", subjects[key[0]]["object_kind"]), "OBJECTIVE_KIND_OR_TIER_DIFFERS")
            polish._text(objective["mechanism_id"])
            for field in ("mechanism_digest", "proposition_digest", "request_digest", "policy_digest", "certificate_digest"):
                polish._hash(objective[field])
            required[coordinate] = objective
        _require(set(required) == set(selected), "REQUEST_OBJECTIVE_SET_DIFFERS")
        for coordinate, objective in required.items():
            supplied_objective = selected[coordinate]
            _require(objective["request_digest"] == polish._digest(canonical_bytes(supplied_objective["request"]))
                and objective["policy_digest"] == polish._digest(canonical_bytes(supplied_objective["policy"]))
                and objective["certificate_digest"] == supplied_objective["certificate_digest"], "OBJECTIVE_EVIDENCE_SELECTION_DIFFERS")
            count += 1
            if (semantic, coordinate) not in catalog_keys:
                gaps.append({"object_id": key[0], "tier": key[1], "coordinate": coordinate, "reason": "UNREGISTERED_OBJECTIVE"})
                continue
            cache_key = (semantic, coordinate, subjects[key[0]]["object_kind"])
            try:
                if cache_key not in bindings:
                    bindings[cache_key] = registered_objective_binding(*cache_key)
            except CurrentObjectRouteRefusal as exc:
                raise RequirementRefusal("REGISTERED_OBJECTIVE_KIND_DIFFERS") from exc
            except MechanismBindingUnavailable:
                binding_gaps.append({"object_id": key[0], "tier": key[1], "coordinate": coordinate,
                    "reason": "NATIVE_MECHANISM_BINDING_UNAVAILABLE"})
                continue
            _require(all(objective[field] == value for field, value in bindings[cache_key].items()), "REGISTERED_MECHANISM_OR_PROPOSITION_DIFFERS")
    return {"selected_objective_count": count, "unregistered_objectives": gaps,
        "mechanism_binding_gaps": binding_gaps, "open_required_slots": open_slots}


def assess_polish_inventory(bundle_bytes: bytes, *, request_bytes: bytes, inventory_bytes: bytes,
                           expected_inventory_digest: str, contract_version: str = "1") -> dict[str, Any]:
    """Compare independent obligations before delegating actual native replay.

    The caller must select the expected inventory digest independently. Neither
    this function nor the command-line caller may infer it from a submitted file.
    """
    report: dict[str, Any] = {"schema_version": ASSESSMENT_VERSION, "status": "UNKNOWN",
        "declared_coverage": "UNKNOWN", "polished": False,
        "objective_inventory_closure": "NOT_ESTABLISHED",
        "inventory_authentication": "NOT_ESTABLISHED", "claim_boundary": BOUNDARY,
        "mechanism_digest": mechanism_digest()}
    budget = None
    try:
        _require(type(contract_version) is str and contract_version in ("1", "2"), "POLISH_CONTRACT_VERSION_UNSUPPORTED")
        polish._hash(expected_inventory_digest)
        inventory = polish._load(inventory_bytes, MAX_INVENTORY_BYTES)
        _require(polish._digest(inventory_bytes) == expected_inventory_digest, "EXTERNAL_INVENTORY_DIGEST_DIFFERS")
        request = polish._load(request_bytes, polish.MAX_REQUEST_BYTES if contract_version == "1" else CEILINGS["request_bytes"])
        _require(type(bundle_bytes) is bytes, "IMMUTABLE_BUNDLE_BYTES_REQUIRED")
        if contract_version == "2":
            polish._keys(request, "schema_version root_id collection_digest bundle_digest requirements limits")
            _require(request["schema_version"] == "verifier-polish-request-2", "POLISH_CONTRACT_VERSION_DIFFERS")
            budget = Budget(request["limits"])
            budget.charge("request_bytes", len(request_bytes))
            budget.charge("bundle_bytes", len(bundle_bytes))
        _require(polish._hash(request.get("bundle_digest")) == polish._digest(bundle_bytes), "SELECTED_BUNDLE_DIFFERS")
        bundle = polish._load(bundle_bytes, polish.MAX_BUNDLE_BYTES if contract_version == "1" else CEILINGS["bundle_bytes"])
        compared = _preflight(bundle, request, inventory, contract_version, budget)
        # Reuse native subject binding, finite dependency composition, certificate
        # byte checks, version-2 capacity and objective-specific replay unchanged.
        native = polish.assess_polish(bundle_bytes, request_bytes=request_bytes, contract_version=contract_version)
        _require(native.get("polished") is False and native.get("objective_inventory_closure") == "NOT_ESTABLISHED",
                 "NATIVE_POLISH_BOUNDARY_CHANGED")
        _require(native.get("status") in ("FAIL", "UNKNOWN"), "NATIVE_POLISH_STATUS_UNSUPPORTED")
        results = native.get("objectives", [])
        covered = (compared["selected_objective_count"] > 0
            and not compared["unregistered_objectives"]
            and not compared["mechanism_binding_gaps"]
            and len(results) == compared["selected_objective_count"]
            and all(row.get("status") == "PASS" for row in results))
        report.update(compared, native_assessment=native,
            inventory_digest=expected_inventory_digest,
            request_digest=polish._digest(request_bytes), bundle_digest=polish._digest(bundle_bytes),
            declared_coverage="FAIL" if native["status"] == "FAIL" else "PASS" if covered else "UNKNOWN",
            status=native["status"])
    except CapacityExceeded as exc:
        report.update(status="UNKNOWN", declared_coverage="UNKNOWN", reason="RESOURCE_LIMIT_EXCEEDED",
            exhausted_resource=exc.resource, resource_stage="REQUIREMENTS_PREFLIGHT")
    except RequirementRefusal as exc:
        report.update(status="FAIL", declared_coverage="FAIL", reason=str(exc))
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError, OverflowError):
        report.update(status="FAIL", declared_coverage="FAIL", reason="INVALID_REQUIREMENTS_OR_SELECTION")
    report["assessment_digest"] = polish._digest(canonical_bytes(report))
    return report


__all__ = ["MAX_INVENTORY_BYTES", "assess_polish_inventory", "requirements_catalog_digest", "registered_objective_binding", "mechanism_digest"]
