"""Verifier Standard (VSTD) simulation bundle adversarial contract tests."""
from __future__ import annotations

from copy import deepcopy

import pytest

from verifier.domains.certification import build_domain_certificate, domain_policy, domain_request
from verifier.domains.common import Refuted, digest
from verifier.domains.simulation_bundle import build_simulation_bundle, recheck_simulation_bundle, reference_trace

RUNTIME = "sha256:" + "a" * 64


def fixture() -> tuple[dict, dict]:
    """Portable scalar-integrator fixture for other language implementations."""
    model = {"transition": {"x": {"op": "add", "args": [{"var": "x"}, 1.0]}},
             "initial_state": {"x": 0.0}, "units": {"x": "m"},
             "parameters": {"x": {"minimum": 0.0, "maximum": 2.0}},
             "time": {"unit": "s", "step": 0.5, "max_steps": 8},
             "numerics": {"reference": "binary64", "absolute_tolerance": 0.0}, "capabilities": []}
    entropy = [0.0, 0.0]
    states = reference_trace(model, entropy)
    times = [0.0, 0.5, 1.0]
    evidence = {"schema_version": "VSTD-DOMAIN-EVIDENCE-1", "domain": "SIM", "subject_id": "scalar-integrator",
                "artifact": {"transition": model["transition"], "initial_state": model["initial_state"],
                             "trajectory_digest": digest(states), "entropy_digest": digest(entropy),
                             "times_digest": digest(times), "invariants": [{"op": "ge", "args": [{"var": "x"}, 0.0]}]},
                "inputs": {"states": states, "entropy": entropy, "times": times}}
    policy = domain_policy(trust_roots=["fixture:retained-finite-trace"])
    request = domain_request(evidence, target_depth=2)
    cert = build_domain_certificate(request, evidence, policy=policy)
    return build_simulation_bundle(simulation_id="scalar-integrator",
        description={"title": "Scalar integrator", "license": "MIT", "provenance": ["Synthetic finite fixture"], "limitations": ["No physical validity claim"]}, model=model, request=request,
        certificate=cert, policy=policy, runtime_digest=RUNTIME), policy


def check(bundle: dict, policy: dict, **kw: object) -> dict:
    return recheck_simulation_bundle(bundle, expected_bundle_digest=bundle["bundle_digest"],
        expected_request=bundle["request"], policy=policy, runtime_digest=RUNTIME, **kw)


def rehash(bundle: dict) -> None:
    bundle.pop("bundle_digest")
    bundle["bundle_digest"] = digest(bundle)


def test_finite_bundle_replays_and_preserves_unknown_device_scope() -> None:
    bundle, policy = fixture()
    result = check(bundle, policy)
    assert result["status"] == "PASS", result
    assert result["states"] == 3
    assert result["domain_depth"] == 2
    assert result["device_execution"] == "NOT_ESTABLISHED"
    assert result["parameter_sweep"] == "NOT_ESTABLISHED"


@pytest.mark.parametrize("mutation", ["model", "initial", "runtime", "capability", "files", "extra", "time", "steps", "subject", "result", "request", "unit", "parameter", "nan", "unknown_var", "ast_extra"])
def test_rehashed_substitutions_are_rejected(mutation: str) -> None:
    bundle, policy = fixture()
    if mutation == "model": bundle["model"]["transition"]["x"] = 3
    elif mutation == "initial": bundle["model"]["initial_state"]["x"] = 1
    elif mutation == "runtime": bundle["execution"]["runtime_digest"] = "sha256:" + "b"*64
    elif mutation == "capability": bundle["model"]["capabilities"] = ["network"]
    elif mutation == "files": bundle["files"] = [{"path": "main.js", "source": "alert(1)"}]
    elif mutation == "extra": bundle["model"]["script"] = "arbitrary()"
    elif mutation == "time": bundle["model"]["time"]["step"] = 1
    elif mutation == "steps": bundle["model"]["time"]["max_steps"] = 1
    elif mutation == "subject": bundle["simulation_id"] = "substituted"
    elif mutation == "result": bundle["certificate"]["result"]["domain_depth"] = 5
    elif mutation == "request": bundle["request"]["target_depth"] = 1
    elif mutation == "unit": bundle["model"]["units"] = {}
    elif mutation == "parameter": bundle["model"]["parameters"]["x"]["minimum"] = 1
    elif mutation == "nan": bundle["model"]["initial_state"]["x"] = float("nan")
    elif mutation == "unknown_var": bundle["model"]["transition"]["x"] = {"var": "unknown"}
    elif mutation == "ast_extra": bundle["model"]["transition"]["x"]["source"] = "bad"
    if mutation != "nan": rehash(bundle)
    assert check(bundle, policy)["status"] == "REJECTED"


def test_external_bundle_coordinate_cannot_be_replaced() -> None:
    bundle, policy = fixture()
    original = bundle["bundle_digest"]
    bundle["model"]["units"]["x"] = "km"
    rehash(bundle)
    result = recheck_simulation_bundle(bundle, expected_bundle_digest=original,
        expected_request=bundle["request"], policy=policy, runtime_digest=RUNTIME)
    assert result["status"] == "REJECTED"


def test_checker_minimum_depth_cannot_be_downgraded() -> None:
    bundle, policy = fixture()
    assert check(bundle, policy, minimum_depth=3)["status"] == "REJECTED"


def test_reference_parameter_execution_is_bounded_without_certifying_sweep() -> None:
    bundle, _ = fixture()
    assert reference_trace(bundle["model"], [0.0], parameters={"x": 2.0})[-1] == {"x": 3.0}
    with pytest.raises(Refuted, match="outside bounds"):
        reference_trace(bundle["model"], [0.0], parameters={"x": 3.0})
    with pytest.raises(Refuted, match="undeclared"):
        reference_trace(bundle["model"], [0.0], parameters={"y": 1.0})
    with pytest.raises(Refuted, match="step bound"):
        reference_trace(bundle["model"], [0.0]*9)


def test_unsupported_expression_is_unknown() -> None:
    bundle, policy = fixture()
    bundle["model"]["transition"]["x"] = {"op": "eval", "args": [1, 2]}
    rehash(bundle)
    assert check(bundle, policy)["status"] == "UNKNOWN"


def test_recursive_expression_work_is_bounded() -> None:
    bundle, policy = fixture()
    tree = {"var": "x"}
    for _ in range(34): tree = {"op": "neg", "args": [tree]}
    bundle["model"]["transition"]["x"] = tree
    # Document nesting limit rejects before evaluating adversarial recursive work.
    assert check(bundle, policy)["status"] in {"UNKNOWN", "REJECTED"}


def test_independently_selected_request_and_policy_are_enforced() -> None:
    bundle, policy = fixture()
    request = deepcopy(bundle["request"])
    request["subject_id"] = "another-object"
    assert recheck_simulation_bundle(bundle, expected_bundle_digest=bundle["bundle_digest"],
        expected_request=request, policy=policy, runtime_digest=RUNTIME)["status"] == "REJECTED"
    alternate = deepcopy(policy)
    alternate["trust_roots"] = ["different:external-root"]
    assert check(bundle, alternate)["status"] == "REJECTED"


def test_reproduced_failed_invariant_is_not_relabeled_pass() -> None:
    bundle, policy = fixture()
    evidence = deepcopy(bundle["certificate"]["evidence"])
    evidence["artifact"]["invariants"] = [{"op": "lt", "args": [{"var": "x"}, 0.0]}]
    bundle["request"] = domain_request(evidence, target_depth=2)
    bundle["certificate"] = build_domain_certificate(bundle["request"], evidence, policy=policy)
    rehash(bundle)
    assert check(bundle, policy)["status"] == "FAIL"


def test_model_is_copied_before_parameter_changes() -> None:
    bundle, policy = fixture()
    original = deepcopy(bundle)
    reference_trace(bundle["model"], [0.0], parameters={"x": 2.0})
    assert bundle == original
    assert check(bundle, policy)["status"] == "PASS"


@pytest.mark.parametrize("description", [None, {}, {"title": "x", "license": "MIT", "provenance": [], "limitations": ["bound"]}, {"title": "x", "license": "MIT", "provenance": ["retained"], "limitations": ["x"*2049]}])
def test_description_is_mandatory_and_bounded(description: object) -> None:
    bundle, policy = fixture()
    bundle["description"] = description
    rehash(bundle)
    assert check(bundle, policy)["status"] == "REJECTED"

def test_published_schema_accepts_native_fixture_and_rejects_executable_surface() -> None:
    """JavaScript Object Notation (JSON) Schema checks shape, not certificate truth."""
    import json
    from pathlib import Path
    from jsonschema import Draft202012Validator
    schema = json.loads((Path(__file__).resolve().parents[1] / "standard" / "schemas" / "vstd-sim-bundle-1.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    bundle, _ = fixture()
    validator.validate(bundle)
    for mutate in (lambda value: value.update(script="arbitrary code"),
                   lambda value: value["model"].update(capabilities=["network"]),
                   lambda value: value.update(files=[{"path": "untrusted.js"}])):
        changed = deepcopy(bundle)
        mutate(changed)
        assert list(validator.iter_errors(changed))
