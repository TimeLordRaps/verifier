"""Portable Verifier Standard (VSTD) generative simulation (SIM) bundles.

JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256).
The reference arithmetic is binary64; units are declared per state and time.
A replay pass covers retained traces, never universal correctness or device safety.
"""
from __future__ import annotations

import re
from typing import Any

from .certification import _hash, _snapshot, recheck_domain_certificate
from .common import Budget, Refuted, Unavailable, digest, integer, number, obj, same, text
from .sim import transition

PROFILE = "vstd.sim.declarative.binary64.1"
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
_OPS = {"abs", "neg", "add", "sub", "mul", "div", "min", "max", "le", "lt", "eq", "ge", "gt", "and", "or"}
_SCOPE = "Exact declarative model and externally bound native SIM certificate; retained finite trace only"


def _tree(node: Any, names: set[str], budget: Budget, depth: int = 0) -> None:
    budget.tick()
    if depth > 32:
        raise Unavailable("expression nesting bound exceeded")
    if type(node) in (int, float):
        number(node)
        return
    node = obj(node)
    if set(node) == {"var"}:
        if type(node["var"]) is not str or node["var"] not in names:
            raise Refuted("undeclared expression variable")
        return
    obj(node, {"op", "args"})
    if type(node["op"]) is not str or node["op"] not in _OPS:
        raise Unavailable("unsupported expression operator")
    args = node["args"]
    if type(args) is not list or len(args) != (1 if node["op"] in {"abs", "neg"} else 2):
        raise Refuted("expression arity mismatch")
    for arg in args:
        _tree(arg, names, budget, depth + 1)


def _model(value: Any) -> dict:
    model = obj(value, {"transition", "initial_state", "units", "parameters", "time", "numerics", "capabilities"})
    program = obj(model["transition"])
    if not 1 <= len(program) <= 64 or any(not _NAME.fullmatch(k) or k == "entropy" for k in program):
        raise Refuted("state inventory must contain 1..64 nonreserved identifiers")
    initial = obj(model["initial_state"], set(program))
    units = obj(model["units"], set(program))
    budget = Budget(16384)
    for key, tree in program.items():
        number(initial[key])
        if len(text(units[key])) > 128:
            raise Refuted("unit label too long")
        _tree(tree, set(program) | {"entropy"}, budget)
    parameters = obj(model["parameters"])
    if not set(parameters) <= set(program):
        raise Refuted("parameters must name initial state variables")
    for key, value in parameters.items():
        bounds = obj(value, {"minimum", "maximum"})
        if not number(bounds["minimum"]) <= number(initial[key]) <= number(bounds["maximum"]):
            raise Refuted("initial parameter outside bounds")
    time = obj(model["time"], {"unit", "step", "max_steps"})
    if len(text(time["unit"])) > 128 or number(time["step"]) <= 0:
        raise Refuted("time unit and positive step required")
    integer(time["max_steps"], 1, 4096)
    numerics = obj(model["numerics"], {"reference", "absolute_tolerance"})
    same(numerics["reference"], "binary64", "unsupported reference arithmetic")
    if not 0 <= number(numerics["absolute_tolerance"]) <= 0.0001:
        raise Refuted("numerical tolerance outside profile bounds")
    same(model["capabilities"], [], "declarative profile grants no executable capabilities")
    return model


def reference_trace(model: dict, entropy: list, *, parameters: dict | None = None) -> list[dict]:
    """Execute finite reference transitions; parameter changes carry no certificate claim."""
    model = _model(_snapshot(model))
    if type(entropy) is not list or not 1 <= len(entropy) <= model["time"]["max_steps"]:
        raise Refuted("entropy length outside declared step bound")
    current = dict(model["initial_state"])
    if parameters is not None:
        parameters = obj(_snapshot(parameters))
        if not set(parameters) <= set(model["parameters"]):
            raise Refuted("undeclared parameter override")
        for key, value in parameters.items():
            bounds = model["parameters"][key]
            if not bounds["minimum"] <= number(value) <= bounds["maximum"]:
                raise Refuted("parameter override outside bounds")
            current[key] = value
    states = [current]
    budget = Budget(1000000)
    for value in entropy:
        current = transition(model["transition"], current, number(value), budget)
        states.append(current)
    return states


def build_simulation_bundle(*, simulation_id: str, description: dict, model: dict, request: dict,
                            certificate: dict, policy: dict, runtime_digest: str,
                            minimum_depth: int = 2) -> dict:
    """Bind an existing grounded certificate; never manufacture a passing receipt."""
    bundle = _snapshot({"schema_version": "VSTD-SIM-BUNDLE-1", "simulation_id": simulation_id,
                        "description": description, "execution": {"profile": PROFILE, "runtime_digest": runtime_digest},
                        "model": model, "request": request, "certificate": certificate, "files": []})
    bundle["bundle_digest"] = digest(bundle)
    result = recheck_simulation_bundle(bundle, expected_bundle_digest=bundle["bundle_digest"],
        expected_request=request, policy=policy, runtime_digest=runtime_digest, minimum_depth=minimum_depth)
    if result["status"] != "PASS":
        raise Refuted("simulation bundle not admitted: " + result.get("reason", result["status"]))
    return bundle


def recheck_simulation_bundle(bundle: dict, *, expected_bundle_digest: str,
                              expected_request: dict, policy: dict, runtime_digest: str,
                              minimum_depth: int = 2) -> dict:
    """Replay under external intent, mechanism policy and trusted runtime coordinate."""
    try:
        bundle = obj(_snapshot(bundle), {"schema_version", "simulation_id", "description", "execution", "model", "request", "certificate", "files", "bundle_digest"})
        same(bundle["schema_version"], "VSTD-SIM-BUNDLE-1", "unsupported simulation bundle")
        if len(text(bundle["simulation_id"])) > 256:
            raise Refuted("simulation identifier too long")
        description = obj(bundle["description"], {"title", "license", "provenance", "limitations"})
        for field in ("title", "license"):
            if len(text(description[field])) > 256:
                raise Refuted("producer description text too long")
        for field in ("provenance", "limitations"):
            values = description[field]
            if type(values) is not list or not 1 <= len(values) <= 16:
                raise Refuted("producer assertion list outside bounds")
            if any(len(text(value)) > 2048 for value in values):
                raise Refuted("producer assertion text too long")
        body = dict(bundle)
        carried = body.pop("bundle_digest")
        same(digest(body), _hash(carried), "bundle digest differs")
        same(carried, _hash(expected_bundle_digest), "bundle differs from consumer intent")
        execution = obj(bundle["execution"], {"profile", "runtime_digest"})
        same(execution["profile"], PROFILE, "unsupported execution profile")
        same(_hash(execution["runtime_digest"]), _hash(runtime_digest), "runtime not admitted")
        same(bundle["files"], [], "declarative profile forbids uploaded files")
        model = _model(bundle["model"])
        request = obj(bundle["request"])
        same(request, expected_request, "request differs from consumer intent")
        same(request["domain"], "SIM", "simulation domain required")
        same(request["subject_id"], bundle["simulation_id"], "simulation subject differs")
        integer(minimum_depth, 1, 5)
        if integer(request["target_depth"], 1, 5) < minimum_depth:
            raise Refuted("certificate depth below consumer minimum")
        certificate = obj(bundle["certificate"])
        result = recheck_domain_certificate(certificate, expected_request=expected_request, policy=policy)
        if result["status"] != "PASS":
            return {"status": result["status"], "reason": "native simulation certificate did not pass replay", "scope": _SCOPE}
        evidence = certificate["evidence"]
        artifact, inputs = evidence["artifact"], evidence["inputs"]
        same(model["transition"], artifact["transition"], "executable model differs from certified transition")
        same(model["initial_state"], artifact["initial_state"], "executable initial state differs")
        if model["numerics"]["absolute_tolerance"] > policy["max_tolerance"]:
            raise Refuted("numerical tolerance exceeds consumer policy")
        if "tolerance" in artifact:
            same(model["numerics"]["absolute_tolerance"], artifact["tolerance"], "model and certificate tolerance differ")
        states = reference_trace(model, inputs["entropy"])
        same(states, inputs["states"], "executable reference trace differs")
        expected_times = [i * number(model["time"]["step"]) for i in range(len(states))]
        same(expected_times, inputs["times"], "retained time convention differs")
        return {"status": "PASS", "bundle_digest": carried, "runtime_digest": runtime_digest,
                "domain_depth": result["domain_depth"], "states": len(states), "scope": _SCOPE,
                "device_execution": "NOT_ESTABLISHED", "parameter_sweep": "NOT_ESTABLISHED",
                "object_profile_conformance": "NOT_ESTABLISHED"}
    except Unavailable as exc:
        return {"status": "UNKNOWN", "reason": str(exc), "scope": _SCOPE}
    except (ValueError, TypeError, KeyError, ArithmeticError, RecursionError) as exc:
        return {"status": "REJECTED", "reason": str(exc), "scope": _SCOPE}
