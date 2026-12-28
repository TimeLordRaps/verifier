"""Source-bound provenance POLICY checks for Verifier Standard (VSTD).

These propositions concern the actual installed decision engine on recorded
graph facts. They do not establish those facts, license authority, enforcement
by downstream applications or complete kind conformance. Unsupported variants
remain UNKNOWN. The parent rechecks control certificates through the independent kernel.
Terminology: conjunctive normal form (CNF); grounded decision certificate (GDC).
"""
from __future__ import annotations

from typing import Any

from verifier.core.namespace import NamespaceObject
from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest


ADAPTER = "verifier-provenance-policy-1"
SEMANTIC_VERSION = "verifier-provenance-policy-obligations-1"
IMPLEMENTATION = "src/verifier/data/policy.py"
WORKER = "provenance_policy_worker.py"
REQUEST_SCHEMA = "verifier-provenance-policy-request-1"
OBSERVATION_SCHEMA = "verifier-provenance-policy-observations-1"
BOUNDARY = ("Fresh finite executions of the exact owned provenance-policy implementation on synthetic recorded graphs. "
            "Not provenance truth, license validity or authority, downstream enforcement, full kind conformance or package polish.")
DECLARED_RULE_ROUTE = "POLICY-3.4"
_CONTRACTS = (
    (DECLARED_RULE_ROUTE, "provenance-rule-selection-and-precedence", 3,
     "Each of the three recorded predicates depends on its selected lineage. Structural and encoding failures must precede a successful decision.",
     "On a two-edge lineage with a disconnected revoked artifact, all three predicates give the expected "
     "36 decisions across six grandparent statuses and two source licenses. One-edge, joined-root, missing-target, "
     "invalid-structure, explicit-license, solver-conflict and certificate controls must also pass. "
     "For each public predicate, positive and negative decisions bind a replayable certificate to its rule and target. "
     "Missing targets and rootless license questions yield no certificate. Override arguments are refused. License selections apply to one call. Reusing a graph after upstream revocation changes both status predicates and preserves the license decision."),
    ("POLICY-1.1", "provenance-input-scope", 1,
     "A decision must identify its selected target and rule; an absent target cannot supply evidence of compliance.",
     "All three policies retain exact target/rule identities and return INDETERMINATE for an unrecorded target."),
    ("POLICY-1.2", "provenance-rule-defaults", 1,
     "No-revoked and all-valid are different rules; unknown or challenged metadata must not silently mean explicitly valid.",
     "All 36 pairs of the six recorded status classes obey their distinct predicates; an unrelated revoked artifact does not enter the selected lineage."),
    ("POLICY-2.1", "provenance-decision-encoding", 2,
     "A reported decision must encode every selected lineage member, not just return the expected status word.",
     "Each status-pair execution emits the exact target assertion, member dependencies and positive or negative facts with the corresponding variable map."),
    ("POLICY-2.2", "license-selection", 2,
     "An explicit allowed-license selection must govern the decision without falling back to defaults or unrelated artifact metadata.",
     "Seven executions distinguish default/custom/empty license selections, missing rights, disallowed roots and a non-root target's different license."),
    ("POLICY-3.1", "incomplete-lineage", 3,
     "Missing graph members or missing root-source evidence must not produce a vacuous successful policy decision.",
     "Every policy refuses a dangling lineage; a rootless cycle is INDETERMINATE for source-license approval."),
    ("POLICY-3.2", "encoding-contradiction", 3,
     "Disagreement among rule computation, solver and grounded encoding must be exposed rather than selecting whichever result passes.",
     "Passing and refuting controls retain kernel-checkable bound certificates; contradictory solver/direct inputs refuse, and four underbound or duplicated encodings cannot certify."),
)
_STATUSES = ("VALID", "CHALLENGED", "STALE", "SUPERSEDED", "REVOKED", "UNKNOWN")
_IDS = {"no_revoked": "POL-NO-REVOKED-ANCESTORS", "all_valid": "POL-ALL-ANCESTORS-VALID",
        "licenses": "POL-APPROVED-LICENSES"}


def catalog() -> list[dict[str, Any]]:
    return [{"coordinate": coordinate, "obligation_id": coordinate + "-" + slug,
             "obligation_name": slug.replace("-", " ").capitalize(), "object_kind": "POLICY",
             "tier": tier, "reason": reason, "exact_claim": claim, "semantic_version": SEMANTIC_VERSION,
             "proposition_digest": value_digest({"coordinate": coordinate, "claim": claim, "boundary": BOUNDARY}),
             "checking_mechanism": "verifier.runtime.provenance_policy_execution.evaluate",
             "scope": "fresh_provenance_policy_" + slug.replace("-", "_"), "adapter": ADAPTER}
            for coordinate, slug, tier, reason, claim in _CONTRACTS]


def _decision(row: dict[str, Any], name: str, target: str, expected: bool | None) -> bool:
    return (row["policy_id"] == _IDS[name] and row["target_artifact_id"] == target
            and row["passed"] is (expected is True)
            and row["verdict"] == ("INDETERMINATE" if expected is None else "VERIFIED" if expected else "FALSIFIED"))


def _matrix(observed: dict[str, Any]) -> bool:
    return (observed["status_values"] == list(_STATUSES)
            and [(row["root"], row["target"]) for row in observed["matrix"]]
                == [(root, target) for root in _STATUSES for target in _STATUSES])


def _certificate(value: Any, passed: bool) -> bool:
    from verifier.core.certificate import (certificate_from_dict, canonical_digest,
        ClaimBinding, ClaimCoordinate, ResourceBounds)
    from verifier.core.kernel import check, reference_descriptor
    clauses = [[-1, 2], [2 if passed else -2], [1]]
    binding = ClaimBinding("POL-CONTROL", ClaimCoordinate("target", "POL-CONTROL"),
        canonical_digest(clauses), canonical_digest(["POL-CONTROL", "target"]), reference_descriptor(),
        ResourceBounds(verification_cost_bound=7, memory_bound=3, certificate_size_bound=0))
    try:
        certificate = certificate_from_dict(value)
        return (sorted(certificate.formula) == sorted(tuple(row) for row in clauses)
                and certificate.header.verdict.value == ("PASS" if passed else "FAIL")
                and check(certificate, binding=binding, budget=1000).accepted)
    except (ValueError, TypeError, KeyError):
        return False


def _license_grounds(row: dict[str, Any], root_results: tuple[tuple[str, bool], ...]) -> bool:
    """Check recorded root formulas independently of the worker's returned verdict."""
    from verifier.data.policy import PolicyDecisionEvidence, check_policy_decision

    variable_map = {"TARGET_LICENSE_COMPLIANT": 1}
    clauses = []
    member_values = {}
    for index, (root, approved) in enumerate(root_results, 2):
        variable_map["APPROVED_" + root] = index
        clauses.extend(([-1, index], [index if approved else -index]))
        if not approved:
            member_values[root] = "UNAPPROVED"
    clauses.append([1])
    passed = all(approved for _, approved in root_results)
    result = row.get("result")
    if type(result) is not dict:
        return False
    try:
        if (not _decision(result, "licenses", "target", passed)
                or canonical_bytes([result["clauses"], result["variable_map"]])
                != canonical_bytes([clauses, variable_map])):
            return False
        evidence = PolicyDecisionEvidence.from_dict(row["evidence"])
    except (KeyError, TypeError, ValueError):
        return False
    return (
        evidence.policy_id == _IDS["licenses"]
        and evidence.target_artifact_id == "target"
        and evidence.passed is passed
        and evidence.clauses == tuple(tuple(clause) for clause in clauses)
        and dict(evidence.variable_map) == variable_map
        and dict(evidence.member_values) == member_values
        and check_policy_decision(evidence)
    )


def _check_policy_calls(rows: Any) -> bool:
    from verifier.data.policy import PolicyDecisionEvidence, check_policy_decision

    if type(rows) is not dict or set(rows) != {"no_revoked", "all_valid", "licenses"}:
        return False
    for name, row in rows.items():
        if (row["override_returned"] is not False
                or not _decision(row["after_revocation"], name, "target", name == "licenses")):
            return False
        for case, passed in (("positive", True), ("negative", False), ("absent", None)):
            record = row[case]
            summary = record["summary"]
            target = "absent" if passed is None else "target"
            summary_fields = {"policy_id", "policy_name", "target_artifact_id", "passed",
                              "verdict", "clauses", "variable_map", "explanation"}
            if set(summary) != summary_fields or not _decision(summary, name, target, passed):
                return False
            if passed is None:
                if record["evidence"] is not None:
                    return False
                continue
            evidence = PolicyDecisionEvidence.from_dict(record["evidence"])
            if (
                evidence.policy_id != summary["policy_id"]
                or evidence.target_artifact_id != target
                or evidence.passed is not passed
                or dict(evidence.variable_map) != summary["variable_map"]
                or [list(clause) for clause in evidence.clauses] != summary["clauses"]
                or not check_policy_decision(evidence)
            ):
                return False
        if name == "licenses":
            selections = row["selections"]
            expected = (True, False, True, True, True)
            if len(selections) != len(expected) or not all(
                _decision(result, name, "target", passed)
                for result, passed in zip(selections, expected)
            ):
                return False
    return True


def _checked_rule_profile(observed: dict[str, Any]) -> bool:
    cases = observed.get("deep_lineages")
    expected = [(status, license_name) for status in _STATUSES for license_name in ("MIT", "PROPRIETARY")]
    if type(cases) is not list or len(cases) != len(expected):
        return False
    for case, (status, license_name) in zip(cases, expected):
        if (type(case) is not dict or case.get("root_status") != status or case.get("root_license") != license_name
                or type(case.get("decisions")) is not dict or set(case["decisions"]) != set(_IDS)):
            return False
        answers = {"no_revoked": status != "REVOKED", "all_valid": status == "VALID", "licenses": license_name == "MIT"}
        if any(not _decision(case["decisions"][name], name, "target", answer) for name, answer in answers.items()):
            return False
    controls = ("POLICY-1.1", "POLICY-1.2", "POLICY-2.1", "POLICY-2.2", "POLICY-3.1", "POLICY-3.2")
    return ("rootless_evidence" in observed and observed["rootless_evidence"] is None
            and _check_policy_calls(observed.get("policy_calls"))
            and all(check_observations(control, observed) for control in controls))


def check_observations(coordinate: str, observed: dict[str, Any]) -> bool:
    """Independent finite truth table and formula oracle, not subject reuse."""
    rows = observed["matrix"]
    if coordinate == DECLARED_RULE_ROUTE:
        return _checked_rule_profile(observed)
    if coordinate == "POLICY-1.1":
        return (_matrix(observed) and set(observed["missing"]) == set(_IDS)
                and all(_decision(observed["missing"][name], name, "absent", None) for name in _IDS)
                and all(row[name]["target_artifact_id"] == "target" and row[name]["policy_id"] == _IDS[name]
                        for row in rows for name in ("no_revoked", "all_valid")))
    if coordinate == "POLICY-1.2":
        return (_matrix(observed) and all(
            _decision(row["no_revoked"], "no_revoked", "target", "REVOKED" not in (row["root"], row["target"]))
            and _decision(row["all_valid"], "all_valid", "target", row["root"] == row["target"] == "VALID") for row in rows))
    if coordinate == "POLICY-2.1":
        if not _matrix(observed):
            return False
        for row in rows:
            for name, prefix in (("no_revoked", "CLEAN"), ("all_valid", "VALID")):
                clauses = []
                mapping = {"TARGET_ADMISSIBLE": 1}
                for index, member in enumerate(("root", "target"), 2):
                    good = row[member] != "REVOKED" if name == "no_revoked" else row[member] == "VALID"
                    mapping[prefix + "_" + member] = index
                    clauses.extend(([-1, index], [index if good else -index]))
                if canonical_bytes([row[name]["clauses"], row[name]["variable_map"]]) != canonical_bytes([clauses + [[1]], mapping]):
                    return False
        return True
    if coordinate == "POLICY-2.2":
        expected = [("MIT", None, "MIT", True), ("PROPRIETARY", None, "MIT", False),
                    (None, None, "MIT", False), ("PROPRIETARY", ["PROPRIETARY"], "MIT", True),
                    ("MIT", [], "MIT", False), ("MIT", ["Apache-2.0"], "MIT", False),
                    ("MIT", None, "PROPRIETARY", True)]
        single = observed.get("licenses")
        joined = observed.get("joined_licenses")
        joined_expected = [
            (["MIT", "Apache-2.0"], True),
            (["Apache-2.0", "MIT"], True),
            (["MIT"], False),
        ]
        return (
            type(single) is list and len(single) == len(expected)
            and all(type(row) is dict
                    and set(row) == {"license", "allowed", "target_license", "result", "evidence"}
                    and (row["license"], row["allowed"], row["target_license"]) == fields[:3]
                    and _license_grounds(row, (("root", fields[3]),))
                    for row, fields in zip(single, expected))
            and type(joined) is list and len(joined) == len(joined_expected)
            and all(type(row) is dict and set(row) == {"allowed", "result", "evidence"}
                    and row["allowed"] == selection
                    and _license_grounds(row, (("root", True), ("root-extra", extra_approved)))
                    for row, (selection, extra_approved) in zip(joined, joined_expected))
        )
    if coordinate == "POLICY-3.1":
        return (set(observed["invalid"]) == set(_IDS)
                and all(canonical_bytes(row) == canonical_bytes({"returned": False, "exception": "PolicyEncodingError"})
                        for row in observed["invalid"].values())
                and _decision(observed["cycle"], "licenses", "target", None))
    if coordinate == "POLICY-3.2":
        controls = observed["controls"]
        for name, passed in (("pass", True), ("fail", False), ("direct-conflict", False), ("solver-conflict", False)):
            row = controls[name]
            returned = name in {"pass", "fail"}
            if (row["returned"] is not returned or row["passed"] is not (passed if returned else None)
                    or row["exception"] != (None if returned else "PolicyEncodingError")
                    or not _certificate(row["certificate"], passed)):
                return False
        return all(canonical_bytes(controls[name]) == canonical_bytes(
                       {"returned": False, "exception": "PolicyEncodingError", "passed": None, "certificate": None})
                   for name in ("missing-fact", "missing-dependency", "missing-target", "duplicate-fact"))
    raise ValueError("PACKAGE_EXECUTION_COORDINATE_UNREGISTERED")


def _execute(snapshot: Any, item: NamespaceObject, selection: dict[str, Any]) -> dict[str, Any]:
    from verifier.runtime.package_execution import execute_bound
    return execute_bound(snapshot, item, selection)


def evaluate(snapshot: Any, item: NamespaceObject, route: dict[str, Any]) -> dict[str, Any] | None:
    from verifier.runtime.package_execution import evaluate_selected
    return evaluate_selected(snapshot, item, route)
