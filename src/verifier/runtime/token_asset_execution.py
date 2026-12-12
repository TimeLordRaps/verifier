"""Finite source-bound ASSET checks for retained capability-token mechanics.

The selected implementation is the existing TOKEN checker, exercised in a
closed worker and rechecked by the parent.  These propositions establish only
finite retained-record behavior.  They never promote a recorded capability to
issuer authority, physical custody, financial backing or actual enforcement.
"""
from __future__ import annotations

import base64
from hashlib import sha256
from typing import Any

from verifier.core.namespace import NamespaceObject
from verifier.core.receipt import strict_json_loads
from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest


ADAPTER = "verifier-token-asset-1"
SEMANTIC_VERSION = "verifier-token-asset-obligations-1"
IMPLEMENTATION = "src/verifier/domains/contracts/token_checks.py"
WORKER = "token_asset_worker.py"
REQUEST_SCHEMA = "verifier-token-asset-request-1"
OBSERVATION_SCHEMA = "verifier-token-asset-observations-1"
BOUNDARY = (
    "Fresh bounded replay of the exact owned retained capability-token checker. "
    "The replay covers typed record identity, declared integer units, retained "
    "lifecycle folds, delegation restrictions and reconciliation of the selected "
    "finite inventory. It does not establish issuer authority, signature validity, "
    "real custody, holding completeness, redemption, application enforcement, "
    "supply conservation, backing, complete ASSET conformance or package polish."
)
CLAIM_BOUNDARY = {
    "issuer_authority": "NOT_ESTABLISHED",
    "signature_validity": "NOT_ESTABLISHED",
    "real_custody": "NOT_ESTABLISHED",
    "holding_completeness": "NOT_ESTABLISHED",
    "redemption": "NOT_ESTABLISHED",
    "application_enforcement": "NOT_ESTABLISHED",
    "supply_conservation": "NOT_ESTABLISHED",
    "backing": "NOT_ESTABLISHED",
}
_CONTRACTS = (
    (
        "ASSET-1.1",
        "capability-identity-units-and-precision",
        1,
        "An asset record cannot support a quantity or capability claim unless its exact identity, declared unit and numeric precision are bound and type checked.",
        "The selected retained TOKEN subject reconstructs exactly with a declared microsecond clock and dimensionless integer counts; cross-objective, non-integer and unadmitted-unit variants do not PASS.",
    ),
    (
        "ASSET-2.1",
        "issuance-lifecycle-and-redemption-boundary",
        2,
        "Issuance, suspension, revocation and redemption have different consequences; a retained lifecycle must not imply an authority or redemption event that was not observed.",
        "One declared birth and its contiguous retained epoch fold reproduce exactly, suspension halts accrual and revocation is irreversible; redemption and actual application remain explicitly NOT_ESTABLISHED.",
    ),
    (
        "ASSET-3.1",
        "capability-encumbrance-and-reconciliation",
        3,
        "Custody and encumbrance claims require reconciliation of the selected inventory and must not allow delegated scope, time, quota, caveats or soulbound restrictions to widen.",
        "The finite selected delegation inventory resolves through acyclic parent paths and reconciles narrowing scopes, windows, quotas, caveats and soulbound restrictions; real custody, completeness, supply conservation and backing remain NOT_ESTABLISHED.",
    ),
)
_RESULT_BOUNDARY = {
    "object_profile_conformance": "NOT_ESTABLISHED",
    "authority": "NOT_ESTABLISHED",
    "signature_validity": "NOT_ESTABLISHED",
    "physical_clock": "NOT_ESTABLISHED",
    "holding_completeness": "NOT_ESTABLISHED",
    "actual_execution": "NOT_ESTABLISHED",
}
_DECLARATION = {
    "record_model": "retained-capability-token-records",
    "window_unit": "declared-microsecond-integer",
    "quantity_unit": "dimensionless-integer",
    "precision": "exact-integer-replay",
}


def catalog() -> list[dict[str, Any]]:
    """Name the finite ASSET propositions; none is a whole-kind waiver."""
    return [
        {
            "coordinate": coordinate,
            "obligation_id": coordinate + "-" + slug,
            "obligation_name": slug.replace("-", " ").capitalize(),
            "object_kind": "ASSET",
            "tier": tier,
            "reason": reason,
            "exact_claim": claim,
            "semantic_version": SEMANTIC_VERSION,
            "proposition_digest": value_digest(
                {"coordinate": coordinate, "claim": claim, "boundary": BOUNDARY}
            ),
            "checking_mechanism": "verifier.runtime.token_asset_execution.evaluate",
            "scope": "retained_token_asset_" + slug.replace("-", "_"),
            "adapter": ADAPTER,
        }
        for coordinate, slug, tier, reason, claim in _CONTRACTS
    ]


def _equal(left: Any, right: Any) -> bool:
    """Keep booleans distinct from integers at the parent evidence boundary."""
    return canonical_bytes(left) == canonical_bytes(right)


def _certificate(row: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Recheck worker bytes and return the reproduced result and evidence."""
    from verifier.domains.contracts import token_checks

    if type(row) is not dict or set(row) != {
        "check", "request", "policy", "certificate", "reported_result"
    }:
        raise ValueError("TOKEN_ASSET_OBSERVATION_FIELDS_DIFFER")
    if type(row["certificate"]) is not str or len(row["certificate"]) > 12 * 1024 * 1024:
        raise ValueError("TOKEN_ASSET_CERTIFICATE_BOUND_DIFFERS")
    try:
        certificate = base64.b64decode(row["certificate"], validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("TOKEN_ASSET_CERTIFICATE_ENCODING_DIFFERS") from exc
    result = token_checks.recheck_token_checks_certificate(
        certificate, expected_request=row["request"], policy=row["policy"]
    )
    if not _equal(result, row["reported_result"]):
        raise ValueError("TOKEN_ASSET_REPORTED_RESULT_DIFFERS")
    if row["check"] not in token_checks.CHECKS:
        raise ValueError("TOKEN_ASSET_CHECK_DIFFERS")
    if row["request"].get("check") != row["check"]:
        raise ValueError("TOKEN_ASSET_REQUEST_CHECK_DIFFERS")
    envelope = strict_json_loads(certificate.decode("utf-8"))
    payloads = envelope["evidence_payloads"]
    if type(payloads) is not dict or set(payloads) != {row["request"]["evidence_ref"]}:
        raise ValueError("TOKEN_ASSET_EVIDENCE_SELECTION_DIFFERS")
    evidence = strict_json_loads(
        base64.b64decode(payloads[row["request"]["evidence_ref"]], validate=True).decode("utf-8")
    )
    return result, evidence


def _verified(observed: dict[str, Any]) -> dict[str, tuple[dict[str, Any], dict[str, Any]]]:
    if type(observed) is not dict or set(observed) != {
        "boundary", "declaration", "checks", "controls"
    }:
        raise ValueError("TOKEN_ASSET_OBSERVATION_SHAPE_DIFFERS")
    if not _equal(observed["boundary"], CLAIM_BOUNDARY):
        raise ValueError("TOKEN_ASSET_CLAIM_BOUNDARY_DIFFERS")
    if not _equal(observed["declaration"], _DECLARATION):
        raise ValueError("TOKEN_ASSET_DECLARED_UNIT_DIFFERS")
    checks = observed["checks"]
    if type(checks) is not dict or set(checks) != {"tenure", "windows", "delegation"}:
        raise ValueError("TOKEN_ASSET_CHECK_COVERAGE_DIFFERS")
    verified = {name: _certificate(row) for name, row in checks.items()}
    requests = [checks[name]["request"] for name in sorted(checks)]
    for field in ("subject_id", "object_digest", "collection_digest", "evidence_ref"):
        if len({request[field] for request in requests}) != 1:
            raise ValueError("TOKEN_ASSET_SELECTED_IDENTITY_DIFFERS")
    for result, evidence in verified.values():
        if result["status"] != "PASS" or any(
            result[field] != value for field, value in _RESULT_BOUNDARY.items()
        ):
            raise ValueError("TOKEN_ASSET_BASE_REPLAY_DIFFERS")
        if (
            type(evidence) is not dict
            or set(evidence) != {"schema_version", "objects", "inputs"}
            or type(evidence["objects"]) is not list
            or len(evidence["objects"]) != 1
        ):
            raise ValueError("TOKEN_ASSET_EVIDENCE_SHAPE_DIFFERS")
        subject = evidence["objects"][0]
        payload = subject.get("payload", {})
        if (
            subject.get("kind") != "TOKEN"
            or payload.get("scope") != _DECLARATION["record_model"]
            or payload.get("clock_unit") != "microsecond"
        ):
            raise ValueError("TOKEN_ASSET_SUBJECT_MAPPING_DIFFERS")
    return verified


def _control(observed: dict[str, Any], name: str, status: str) -> dict[str, Any]:
    controls = observed["controls"]
    if type(controls) is not dict or set(controls) != {
        "boolean_integer", "unadmitted_unit", "revival", "widened_scope", "unsupported_asset"
    }:
        raise ValueError("TOKEN_ASSET_CONTROL_COVERAGE_DIFFERS")
    result, _ = _certificate(controls[name])
    if result["status"] != status or any(
        result[field] != value for field, value in _RESULT_BOUNDARY.items()
    ):
        raise ValueError("TOKEN_ASSET_CONTROL_OUTCOME_DIFFERS")
    return result


def check_observations(coordinate: str, observed: dict[str, Any]) -> bool:
    """Recompute certificates and inspect semantic effects, never worker verdicts."""
    verified = _verified(observed)
    tenure = verified["tenure"][0]["evaluation"]["observations"]["token"]
    windows = verified["windows"][0]["evaluation"]["observations"]["token"]
    delegation = verified["delegation"][0]["evaluation"]["observations"]["token"]
    if coordinate == "ASSET-1.1":
        return (
            _equal(windows, {"leases": 2, "narrowest": 600, "skew": 30,
                             "unbounded_windows": [], "windows": 2})
            and _control(observed, "boolean_integer", "FAIL")["status"] == "FAIL"
            and _control(observed, "unadmitted_unit", "UNKNOWN")["status"] == "UNKNOWN"
        )
    if coordinate == "ASSET-2.1":
        return (
            _equal(tenure, {"active_epochs": 2, "aging_tokens": 1, "birth_epoch": 4,
                "head": "sha256:8ee9c8c60da94dc0986cd5c4ea4b8d6278f71f5ffa372d9e1e0c72565341eb2e",
                "last_epoch": 8, "revoked_at": 8, "suspended_epochs": [6]})
            and _control(observed, "revival", "FAIL")["status"] == "FAIL"
            and _control(observed, "unsupported_asset", "UNKNOWN")["status"] == "UNKNOWN"
        )
    if coordinate == "ASSET-3.1":
        return (
            _equal(delegation, {"delegation_depth": 2, "leases": 2,
                "root_leases": 1, "scopes_conveyed": ["read", "write"], "soulbound": []})
            and windows["windows"] == 2
            and _control(observed, "widened_scope", "FAIL")["status"] == "FAIL"
        )
    raise ValueError("PACKAGE_EXECUTION_COORDINATE_UNREGISTERED")


_SELECTED_CHECKS = {
    "ASSET-1.1": "windows", "ASSET-2.1": "tenure", "ASSET-3.1": "delegation",
    "TOKEN-2.1": "tenure", "TOKEN-3.1": "windows",
}
_NATIVE_TOKEN_COORDINATES = frozenset({"TOKEN-2.1", "TOKEN-3.1"})
_SELECTED_INPUTS_SUFFIX = ".token-asset-inputs.json"
_MAX_SELECTED_INPUTS = 128 * 1024


PACKAGE_SPECIMEN_PATH = 'src/verifier/domains/contracts/token_vstd-token.token-asset-inputs.json'
PACKAGE_SPECIMEN_SHA256 = 'sha256:4d7c84a9f3123aef157adc9e12187c291a0cb7371ea6de132d4beeca40c6a1d2'


def _selected_evidence(raw: bytes, item: NamespaceObject | None = None) -> dict[str, Any]:
    from verifier.domains.contracts import token_checks

    evidence = strict_json_loads(raw.decode("utf-8"))
    if (
        type(evidence) is not dict
        or set(evidence) != {"schema_version", "objects", "inputs"}
        or evidence["schema_version"] != token_checks.EVIDENCE_VERSION
        or type(evidence["objects"]) is not list
        or len(evidence["objects"]) != 1
        or type(evidence["inputs"]) is not dict
        or set(evidence["inputs"]) != {"tokens", "epochs"}
        or raw not in (canonical_bytes(evidence), canonical_bytes(evidence) + b"\n")
        or (item is not None and evidence["objects"] != [item.to_dict()])
    ):
        raise ValueError("PACKAGE_TOKEN_ASSET_SELECTED_INPUTS_DIFFERS")
    return evidence


def read_package_specimen(root: Any) -> NamespaceObject:
    """Select the one explicitly enrolled documentary Verifier self-test."""
    from verifier.runtime import package_source_profile_carry

    raw = package_source_profile_carry._read_review_source(root, PACKAGE_SPECIMEN_PATH)
    if "sha256:" + sha256(raw).hexdigest() != PACKAGE_SPECIMEN_SHA256:
        raise ValueError("PACKAGE_TOKEN_SPECIMEN_SOURCE_DIFFERS")
    record, = _selected_evidence(raw)["objects"]
    item = NamespaceObject.create(**record)
    if item.object_id != "vstd-token" or not _typed_selected_token(item):
        raise ValueError("PACKAGE_TOKEN_SPECIMEN_SUBJECT_DIFFERS")
    return item


def _typed_selected_token(item: NamespaceObject) -> bool:
    payload = item.payload
    return (item.kind.value == "TOKEN" and set(payload) == {"scope", "clock_unit", "artifact"}
            and payload["scope"] == _DECLARATION["record_model"])


def requires_native_token_selection(item: NamespaceObject, route: dict[str, Any]) -> bool:
    return route.get("coordinate") in _NATIVE_TOKEN_COORDINATES and _typed_selected_token(item)


def disallows_source_nontrigger(item: NamespaceObject, route: dict[str, Any]) -> bool:
    return ((route.get("coordinate") in _NATIVE_TOKEN_COORDINATES or route.get("coordinate") == "TOKEN-1.1")
            and _typed_selected_token(item))


def _replay_selected_subject(
    snapshot: Any, item: NamespaceObject, selection: dict[str, Any], coordinate: str
) -> dict[str, Any] | None:
    """Replay one owned retained TOKEN inventory for the exact selected record."""
    from verifier.core.namespace import composition_digest
    from verifier.domains.contracts import token_checks

    if not _typed_selected_token(item):
        return None
    names = {item.object_id + _SELECTED_INPUTS_SUFFIX, "token_" + item.object_id + _SELECTED_INPUTS_SUFFIX}
    candidates = [ref for ref in selection["evidence"] if ref["path"].rsplit("/", 1)[-1] in names]
    if not candidates:
        return None
    if (
        len(candidates) != 1
        or "file:" + candidates[0]["path"] not in snapshot.rows[item.object_id]["surfaces"]
        or sum(obj == item for obj in snapshot.objects) != 1
    ):
        raise ValueError("PACKAGE_TOKEN_ASSET_SELECTED_BINDING_DIFFERS")
    ref = candidates[0]
    raw = snapshot._read(ref, _MAX_SELECTED_INPUTS)
    selected = _selected_evidence(raw, item)
    snapshot.read(ref)  # Include the selected input in the ordinary closing source capture.
    policy = token_checks.token_checks_policy(trust_roots=["package:source-bound-selected-token-asset"])
    request = token_checks.token_checks_request(
        check=_SELECTED_CHECKS[coordinate], subject_id=item.object_id, object_digest=item.digest,
        collection_digest=composition_digest([item]), evidence_ref=value_digest(selected), policy=policy,
    )
    certificate = token_checks.build_token_checks_certificate(request, canonical_bytes(selected), policy=policy)
    replay = token_checks.recheck_token_checks_certificate(certificate, expected_request=request, policy=policy)
    if replay["status"] not in {"PASS", "FAIL", "UNKNOWN"} or any(
        replay.get(field) != value for field, value in _RESULT_BOUNDARY.items()
    ):
        raise ValueError("PACKAGE_TOKEN_ASSET_SELECTED_REPLAY_BOUNDARY_DIFFERS")
    try:
        stable = snapshot._read(ref, _MAX_SELECTED_INPUTS) == raw
    except (OSError, ValueError):
        stable = False
    if not stable:
        raise OSError("PACKAGE_TOKEN_ASSET_SELECTED_INPUTS_CHANGED")
    return {"source": dict(ref), "collection_digest": snapshot.collection_digest,
            "request": request, "policy": policy,
            "certificate": base64.b64encode(certificate).decode("ascii"), "result": replay}


def evaluate_native_token_selection(snapshot: Any, item: NamespaceObject, route: dict[str, Any]) -> dict[str, Any]:
    """A typed selected TOKEN triggers its two native predicates independently of ASSET."""
    from verifier.domains.contracts import current_object_routes, token_checks
    from verifier.runtime.package_execution import _obligation_result

    coordinate = route["coordinate"]
    if not requires_native_token_selection(item, route):
        raise ValueError("PACKAGE_TOKEN_NATIVE_ROUTE_DIFFERS")
    registered = current_object_routes.select_current_object_route(
        semantic_version=route["semantic_version"], objective=coordinate, represented_kind="TOKEN",
    )
    check = _SELECTED_CHECKS[coordinate]
    if registered.fixed_kind != "TOKEN" or registered.scope != route["scope"] or (
        route["proposition_digest"] != token_checks.proposition_digest(check)
    ):
        raise ValueError("PACKAGE_TOKEN_NATIVE_ROUTE_DIFFERS")
    selection = snapshot.execution_checks.get((item.object_id, ADAPTER))
    result = {"status": "UNKNOWN", "evidence_origin": "MANIFEST_SELECTED_INSTANCE",
              "object_id": item.object_id, "object_digest": item.digest, "collection_digest": snapshot.collection_digest,
              "coordinate": coordinate, "obligation_id": route.get("obligation_id", coordinate),
              "semantic_version": route["semantic_version"],
              "proposition_digest": route["proposition_digest"], "checking_mechanism": route["checking_mechanism"],
              "selection": selection, "selection_digest": value_digest(selection), "replay": None,
              "reason": "The selected typed TOKEN requires independently bound retained inputs.",
              "applicability_established": True,
              "applicability_reason": "This is an explicit typed retained TOKEN record with the registered finite capability-token scope."}
    if selection is None:
        return result
    try:
        for ref in selection["evidence"]:
            snapshot.read(ref)
        proof = _replay_selected_subject(snapshot, item, selection, coordinate)
        if proof is not None:
            result.update(status=proof["result"]["status"], replay=proof, reason=proof["result"]["evaluation"]["details"])
    except (OSError, ImportError, MemoryError, RecursionError) as exc:
        result["status"], result["reason"] = _obligation_result(exc, "UNKNOWN")
    except (ValueError, TypeError, KeyError, OverflowError) as exc:
        result["status"], result["reason"] = _obligation_result(exc, "FAIL")
    return result


def _execute(snapshot: Any, item: NamespaceObject, selection: dict[str, Any]) -> dict[str, Any]:
    from verifier.runtime.package_execution import execute_bound

    return execute_bound(snapshot, item, selection)


def evaluate(snapshot: Any, item: NamespaceObject, route: dict[str, Any]) -> dict[str, Any] | None:
    from verifier.runtime.package_execution import _obligation_result, _post_verdict_stable, evaluate_selected

    result = evaluate_selected(snapshot, item, route)
    if result is not None and result.get("status") == "PASS":
        try:
            proof = _replay_selected_subject(snapshot, item, result["selection"], route["coordinate"])
            if proof is not None:
                _post_verdict_stable(snapshot, (item.object_id, ADAPTER), result["replay"])
        except (OSError, ImportError, MemoryError, RecursionError) as exc:
            result["status"], result["reason"] = _obligation_result(exc, "UNKNOWN")
            return result
        except (ValueError, TypeError, KeyError, OverflowError) as exc:
            result["status"], result["reason"] = _obligation_result(exc, "FAIL")
            return result
        if proof is not None:
            status = proof["result"]["status"]
            result.update(status=status, selected_subject_replay=proof, reason=(
                "Selected retained TOKEN evidence was certified and rechecked separately from the fixed worker controls. "
                + BOUNDARY if status == "PASS" else proof["result"]["evaluation"]["details"]
            ))
            return result
        # The worker's TOKEN evidence is a fixed internal fixture.  The outer
        # transport binds this execution to the selected source carrier, but
        # it does not select that carrier's TOKEN payload as the checked TOKEN.
        # Keep the successful fixture replay visible without turning it into
        # selected-subject fulfillment.
        result.update(
            status="UNKNOWN",
            reason=(
                "The fixed TOKEN fixture passed its bounded checker; the selected "
                "carrier's TOKEN subject was not bound to that fixture evidence; "
                "selected-subject fulfillment is NOT_ESTABLISHED."
            ),
        )
    return result

