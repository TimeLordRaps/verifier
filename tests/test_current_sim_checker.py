"""Current bounded native Simulation (SIM) checker dynamics certificate tests.

JavaScript Object Notation (JSON); command-line interface (CLI). Synthetic state,
action and time values count steps. Expected outcomes are analytic test oracles.
"""
from __future__ import annotations

from copy import deepcopy
import importlib
import json
from pathlib import Path
from typing import Any

import pytest

from verifier.core.certificate import canonical_bytes
from verifier.domains.common import digest
from verifier.domains.contracts.current_object_routes import current_object_route_catalog, replay_current_object_certificate
from verifier.runtime.public_cli import main


VERSION = "verifier-current-object-obligations-1"


def test_native_checker_dynamics_objective_is_publicly_registered() -> None:
    rows = [row for row in current_object_route_catalog() if row["objective"] == "VERIFIER-2.1"]
    assert len(rows) == 1
    assert rows[0]["semantic_version"] == VERSION
    assert rows[0]["represented_kind_rule"] == "VERIFIER"
    assert rows[0]["object_profile_conformance"] == "NOT_ESTABLISHED"


@pytest.fixture
def contract() -> Any:
    return importlib.import_module("verifier.domains.contracts.sim_checker")


def case() -> dict[str, Any]:
    inputs = {"states": [{"x": 0.0}, {"x": 1.0}], "entropy": [1.0], "times": [0.0, 1.0],
              "observations": [{"position": 0.0}, {"position": 1.0}], "actions": [{"action": 1.0}]}
    artifact = {"transition": {"x": {"op": "add", "args": [{"var": "x"}, {"var": "entropy"}]}},
                "initial_state": {"x": 0.0}, "trajectory_digest": digest(inputs["states"]),
                "entropy_digest": digest(inputs["entropy"]), "times_digest": digest(inputs["times"]),
                "invariants": [{"op": "le", "args": [{"var": "x"}, 1.0]}],
                "observation": {"position": {"var": "x"}},
                "action_bounds": {"action": {"minimum": 0.0, "maximum": 1.0}}}
    return {"artifact": artifact, "inputs": inputs}


def inputs(contract: Any) -> tuple[dict, dict, bytes]:
    valid = case()
    invalid = deepcopy(valid)
    invalid["inputs"]["states"][1]["x"] = 2.0
    invalid["artifact"]["trajectory_digest"] = digest(invalid["inputs"]["states"])
    suite = {"schema_version": contract.EVIDENCE_VERSION, "cases": {"valid": valid, "invalid": invalid}}
    encoded = canonical_bytes(suite)
    policy = contract.sim_checker_policy(trust_roots=["selected-installed-native-checker"])
    expected = [
        {"case_id": "valid", "check": "invariants", "input_digest": digest(valid),
         "expected": {"status": "PASS", "result": {"states": 2, "transitions": 1}}, "max_operations": 10000},
        {"case_id": "valid", "check": "channels", "input_digest": digest(valid),
         "expected": {"status": "PASS", "result": {"states": 2, "transitions": 1}}, "max_operations": 10000},
        {"case_id": "invalid", "check": "invariants", "input_digest": digest(invalid),
         "expected": {"status": "FAIL", "reason": "transition replay differs"}, "max_operations": 10000},
    ]
    request = contract.sim_checker_request(object_id="checker:counter", evidence_digest=digest(suite),
                                           expectations=expected, policy=policy)
    return request, policy, encoded


def replay(contract: Any, request: dict, policy: dict, encoded: bytes | None) -> tuple[bytes, dict]:
    certificate = contract.build_sim_checker_certificate(request, encoded, policy=policy)
    result = contract.recheck_sim_checker_certificate(certificate, expected_request=request, policy=policy)
    return certificate, result


def test_positive_and_refutation_oracles_replay_without_scope_promotion(contract: Any) -> None:
    request, policy, encoded = inputs(contract)
    certificate, result = replay(contract, request, policy, encoded)
    assert result["status"] == "PASS"
    assert [row["outcome"]["status"] for row in result["observations"]] == ["PASS", "PASS", "FAIL"]
    for key in ("class_wide_soundness", "historical_execution", "public_checkability", "object_profile_conformance", "authority"):
        assert result[key] == "NOT_ESTABLISHED"
    observed = replay_current_object_certificate(certificate, semantic_version=VERSION,
        objective="VERIFIER-2.1", represented_kind="VERIFIER", expected_request=request, policy=policy)
    assert observed["computational_status"] == "PASS"
    assert certificate == replay(contract, request, policy, encoded)[0]


def test_missing_evidence_stays_unknown(contract: Any) -> None:
    request, policy, _ = inputs(contract)
    _, result = replay(contract, request, policy, None)
    assert result["status"] == "UNKNOWN" and result["observations"] == []


@pytest.mark.parametrize("field", ["max_total_operations", "max_evidence_bytes"])
def test_selected_resource_exhaustion_stays_unknown(contract: Any, field: str) -> None:
    request, policy, encoded = inputs(contract)
    request["limits"][field] = 1
    _, result = replay(contract, request, policy, encoded)
    assert result["status"] == "UNKNOWN"


def test_per_check_budget_exhaustion_stays_unknown(contract: Any) -> None:
    request, policy, encoded = inputs(contract)
    request["expectations"][0]["max_operations"] = 1
    _, result = replay(contract, request, policy, encoded)
    assert result["status"] == "UNKNOWN"
    assert result["observations"][0]["outcome"]["status"] == "UNKNOWN"


def test_wrong_selected_expected_outcome_is_refuted(contract: Any) -> None:
    request, policy, encoded = inputs(contract)
    request["expectations"][0]["expected"]["result"]["transitions"] = 7
    _, result = replay(contract, request, policy, encoded)
    assert result["status"] == "FAIL"


def test_selected_refutation_is_not_promoted_to_simulation_validity(contract: Any) -> None:
    request, policy, encoded = inputs(contract)
    request["expectations"][2]["expected"] = {"status": "PASS", "result": {"states": 2, "transitions": 1}}
    _, result = replay(contract, request, policy, encoded)
    assert result["status"] == "FAIL"


@pytest.mark.parametrize("change", ["check", "implementation", "request", "kind", "version"])
def test_external_selection_substitution_refuses(contract: Any, change: str) -> None:
    request, policy, encoded = inputs(contract)
    certificate, _ = replay(contract, request, policy, encoded)
    selected = {"semantic_version": VERSION, "objective": "VERIFIER-2.1", "represented_kind": "VERIFIER"}
    if change == "check":
        request["expectations"][0]["check"] = "invariant"
    elif change == "implementation":
        policy["mechanism_digest"] = "sha256:" + "0" * 64
    elif change == "request":
        request["object_id"] = "checker:other"
    elif change == "kind":
        selected["represented_kind"] = "SIM"
    else:
        selected["semantic_version"] = "legacy"
    with pytest.raises(ValueError):
        replay_current_object_certificate(certificate, **selected, expected_request=request, policy=policy)


@pytest.mark.parametrize("substitution", ["result", "evidence", "request"])
def test_rehashed_certificate_substitution_refuses(contract: Any, substitution: str) -> None:
    request, policy, encoded = inputs(contract)
    certificate, _ = replay(contract, request, policy, encoded)
    document = json.loads(certificate)
    if substitution == "result":
        document["result"]["status"] = "FAIL"
    elif substitution == "evidence":
        document["evidence_payloads"] = {}
    else:
        document["request"]["expectations"][0]["max_operations"] = 9999
    document["digest"] = digest({key: value for key, value in document.items() if key != "digest"})
    with pytest.raises(ValueError):
        contract.recheck_sim_checker_certificate(canonical_bytes(document), expected_request=request, policy=policy)


@pytest.mark.parametrize("change", ["extra", "missing", "wrong_input_digest", "duplicate_expectation"])
def test_case_inventory_and_bindings_cannot_be_omitted_or_substituted(contract: Any, change: str) -> None:
    request, policy, encoded = inputs(contract)
    suite = json.loads(encoded)
    if change == "extra":
        suite["cases"]["extra"] = case()
    elif change == "missing":
        del suite["cases"]["invalid"]
    elif change == "wrong_input_digest":
        request["expectations"][0]["input_digest"] = "sha256:" + "0" * 64
    else:
        request["expectations"].append(deepcopy(request["expectations"][0]))
    encoded = canonical_bytes(suite)
    request["evidence_digest"] = digest(suite)
    if change == "duplicate_expectation":
        with pytest.raises(ValueError):
            replay(contract, request, policy, encoded)
    else:
        assert replay(contract, request, policy, encoded)[1]["status"] == "FAIL"


def test_noncanonical_and_duplicate_key_evidence_is_refuted(contract: Any) -> None:
    request, policy, encoded = inputs(contract)
    encoded = encoded.replace(b'{"cases":', b'{"cases":{},"cases":', 1)
    import hashlib
    request["evidence_digest"] = "sha256:" + hashlib.sha256(encoded).hexdigest()
    assert replay(contract, request, policy, encoded)[1]["status"] == "FAIL"


def test_request_and_policy_captured_before_digest_callback(contract: Any, monkeypatch: Any) -> None:
    request, policy, encoded = inputs(contract)
    original = contract.mechanism_digest
    expected_object = request["object_id"]
    def mutate() -> str:
        request["object_id"] = "checker:mutated"
        request["expectations"][0]["expected"]["result"]["states"] = 99
        return original()
    monkeypatch.setattr(contract, "mechanism_digest", mutate)
    certificate = contract.build_sim_checker_certificate(request, encoded, policy=policy)
    document = json.loads(certificate)
    assert document["request"]["object_id"] == expected_object
    assert document["result"]["status"] == "PASS"


def test_public_command_executes_new_native_route(contract: Any, tmp_path: Path, capsys: Any) -> None:
    request, policy, encoded = inputs(contract)
    certificate, _ = replay(contract, request, policy, encoded)
    for name, value in (("certificate", certificate), ("request", canonical_bytes(request)), ("policy", canonical_bytes(policy))):
        (tmp_path/name).write_bytes(value)
    assert main(["current-object", "check", str(tmp_path/"certificate"),
        "--semantic-version", VERSION, "--objective", "VERIFIER-2.1", "--represented-kind", "VERIFIER",
        "--request", str(tmp_path/"request"), "--policy", str(tmp_path/"policy"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["computational_status"] == "PASS"
