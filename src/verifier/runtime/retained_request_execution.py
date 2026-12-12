"""Finite fresh caller-selection and replay checks for retained typed-facet requests."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile

ADAPTER = "verifier-retained-typed-request-exchange-1"
OWNER = "vstd-retained-typed-facet-requests"
IMPLEMENTATION = ".vstd/instance-evidence/bounded-structural-20261013/verifier-core-self-VERIFIER-1.1.request.json"
WORKER = "retained_request_execution.py"
REQUEST_SCHEMA = ADAPTER + "-request"
OBSERVATION_SCHEMA = ADAPTER + "-observations"
ROSTER = "sha256:a99a3542060c19e741d382b338d1d9bc6c29119666cd8eb04ec3862aa1e2bc9c"
AUTHORITY = "PROTOCOL-2.3"
RECOVERY = "PROTOCOL-3.3"
BOUNDARY = "Only caller selection and finite local completion are checked. Historical issuer identity, external authority, network progress and elapsed-time guarantees remain unestablished."


def catalog():
    from verifier.runtime.tier_zero_profile import value_digest

    result = []
    for coordinate, slug, title, claim in (
        (AUTHORITY, "retained-request-selection", "Retained typed request selection",
         "For all 56 enrolled requests, the current consumer rejects a historical policy or a different subject in place of the independently selected current request."),
        (RECOVERY, "retained-request-recovery", "Fresh bounded request recovery",
         "For all 56 enrolled requests the current consumer refuses wrong evidence, then a fresh bounded invocation with the correct bytes reproduces the identical certificate and checks it successfully."),
    ):
        result.append({"coordinate": coordinate, "obligation_id": coordinate + "-" + slug,
            "obligation_name": title, "object_kind": "PROTOCOL", "tier": int(coordinate.split("-")[1][0]),
            "reason": claim, "exact_claim": claim + " " + BOUNDARY, "semantic_version": ADAPTER,
            "proposition_digest": value_digest([coordinate, claim, BOUNDARY, ROSTER]),
            "checking_mechanism": "verifier.runtime.retained_request_execution.evaluate",
            "scope": slug.replace("-", "_"), "adapter": ADAPTER})
    return result


def _enrolled_pairs():
    from verifier.runtime import package_original_kind_catalog_repository_assets as assets
    from verifier.runtime.tier_zero_profile import value_digest

    requests = assets._document_policy_record("DOC_POLICY_JSON_TYPED_FACET_REQUESTS")
    certificates = assets._document_policy_record("DOC_POLICY_JSON_REPO_DATA_ARTIFACTS")
    paths = requests["owned"][OWNER]
    mates = certificates["owned"]["vstd-retained-typed-facet-certificates"]
    pairs = [(path, path.replace("request.json", "certificate.json")) for path in paths]
    roster = [(p, requests["pins"][p], certificates["pins"][c]) for p, c in pairs]
    if len(roster) != 56 or {c for _, c in pairs} != set(mates) or value_digest(roster) != ROSTER:
        raise ValueError("RETAINED_REQUEST_ROSTER_DIFFERS")
    return [(p, ph, c, ch) for (p, c), (_, ph, ch) in zip(pairs, roster)]


def stage_inputs(snapshot, item, destination):
    if item.object_id != OWNER:
        raise ValueError("RETAINED_REQUEST_OWNER_DIFFERS")
    pairs = _enrolled_pairs()
    surfaces = {s[5:] for s in snapshot.rows[OWNER]["surfaces"] if s.startswith("file:")}
    if surfaces != {p for p, _, _, _ in pairs}:
        raise ValueError("RETAINED_REQUEST_SOURCE_SET_DIFFERS")
    for index, (request, rh, certificate, ch) in enumerate(pairs):
        for suffix, path, digest in (("request", request, rh), ("certificate", certificate, ch)):
            raw = snapshot.read({"path": path, "sha256": digest})
            (destination / f"{index}.{suffix}").write_bytes(raw)


def _refusal(call):
    from verifier.domains.contracts.typed_facets import TypedFacetsError
    try:
        call()
    except TypedFacetsError as exc:
        return str(exc)
    return "accepted"


def observe(directory):
    from verifier.core.certificate import canonical_bytes
    from verifier.core.receipt import strict_json_loads
    from verifier.domains.contracts import typed_facets
    from verifier.runtime.tier_zero_profile import value_digest

    policy = typed_facets.typed_facets_policy(trust_roots=["caller-selected-local-request-replay"])
    observed = []
    for index, (path, rh, _, ch) in enumerate(_enrolled_pairs()):
        req_raw = (directory / f"{index}.request").read_bytes()
        cert_raw = (directory / f"{index}.certificate").read_bytes()
        if ["sha256:" + hashlib.sha256(v).hexdigest() for v in (req_raw, cert_raw)] != [rh, ch]:
            raise ValueError("RETAINED_REQUEST_INPUT_MOVED")
        request = strict_json_loads(req_raw.decode("utf-8"))
        certificate = strict_json_loads(cert_raw.decode("utf-8"))
        if canonical_bytes(request) != req_raw or canonical_bytes(certificate) != cert_raw or certificate["request"] != request:
            raise ValueError("RETAINED_REQUEST_PAIR_DIFFERS")
        data = base64.b64decode(certificate["evidence_payloads"][request["evidence_ref"]], validate=True)
        fresh = {**request, "policy_digest": value_digest(policy)}
        def build(payload):
            return typed_facets.build_typed_facets_certificate(fresh, payload, policy=policy)
        def check(encoded, expected):
            return typed_facets.recheck_typed_facets_certificate(encoded, expected_request=expected, policy=policy)
        first = build(data)
        historical = _refusal(lambda: check(first, request))
        other = _refusal(lambda: check(first, {**fresh, "subject_id": fresh["subject_id"] + "-other"}))
        wrong = _refusal(lambda: build(b"substituted local evidence"))
        second = build(data)
        result = check(second, fresh)
        observed.append([path, rh, ch, historical, other, wrong, first == second, result["status"], result["authority"]])
    return observed


def check_observations(coordinate, observed):
    if coordinate not in (AUTHORITY, RECOVERY) or type(observed) is not list:
        return False
    expected = [[path, rh, ch, "certificate differs from selected request", "certificate differs from selected request",
                 "evidence differs from selected byte reference", True, "PASS", "NOT_ESTABLISHED"]
                for path, rh, _, ch in _enrolled_pairs()]
    return observed == expected


def _execute(snapshot, item, selection):
    from verifier.runtime.package_execution import execute_bound
    return execute_bound(snapshot, item, selection)


def evaluate(snapshot, item, route):
    from verifier.runtime.package_execution import evaluate_selected
    return evaluate_selected(snapshot, item, route)


def main():
    data = sys.stdin.buffer.read(16385)
    if len(data) > 16384:
        raise ValueError("RETAINED_REQUEST_WORKER_LIMIT")
    request = json.loads(data)
    if (type(request) is not dict or set(request) != {"schema_version", "nonce", "object_id", "object_digest", "collection_digest"}
            or request["schema_version"] != REQUEST_SCHEMA or request["object_id"] != OWNER
            or any(type(value) is not str or not 1 <= len(value) <= 256 for value in request.values())):
        raise ValueError("RETAINED_REQUEST_WORKER_INPUT_DIFFERS")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from verifier.runtime.local_ledger_worker import source_pins
    before = source_pins()
    observed = observe(Path(tempfile.gettempdir()))
    if before != source_pins():
        raise ValueError("RETAINED_REQUEST_WORKER_SOURCE_MOVED")
    print(json.dumps({"schema_version": OBSERVATION_SCHEMA, "request": request,
                      "source_pins": before, "observations": observed}, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
