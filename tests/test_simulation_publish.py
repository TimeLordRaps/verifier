"""Verifier Standard (VSTD) simulation local replay and transport boundaries.

The command-line interface (CLI) dispatch must preserve native replay and result status.
"""
import hashlib
import json
from copy import deepcopy

import pytest

from test_simulation_bundle import fixture, RUNTIME
from verifier.core.certificate import canonical_bytes
from verifier.domains.common import digest
from verifier.interoperability.claim_garden import ClaimGardenClientError, TransportResponse
from verifier.interoperability.simulation_publish import publish_simulation, read_simulation_document


def options(tmp_path, bundle, policy):
    credential = tmp_path / "credential"
    credential.write_text("x" * 48)
    return dict(expected_request=deepcopy(bundle["request"]), policy=policy, runtime_digest=RUNTIME,
        expected_bundle_digest=bundle["bundle_digest"], publisher_id="publisher:sha256:" + "b" * 64,
        credential_file=credential)


def test_transmits_native_replayed_bundle_and_checks_quarantine_coordinate(tmp_path):
    bundle, policy = fixture()
    def transport(request):
        packet = json.loads(request.body)
        assert request.url == "https://claimgarden.com/v1/simulations/publish"
        assert json.loads(packet["bundle_json"]) == bundle
        assert packet["bundle_json"].encode() == canonical_bytes(bundle)
        response = storage_response(bundle, policy, packet["publisher_id"])
        return TransportResponse(201, {"content-type": "application/json"}, json.dumps(response).encode())
    result = publish_simulation(bundle, **options(tmp_path, bundle, policy), transport=transport)
    assert result["state"] == "PENDING_REVIEW"


@pytest.mark.parametrize("mutation", ["program", "certificate", "runtime", "policy", "request"])
def test_forgery_rejected_before_any_network(tmp_path, mutation):
    bundle, policy = fixture()
    kw = options(tmp_path, bundle, policy)
    if mutation == "program": bundle["model"]["transition"]["x"] = 999.0
    if mutation == "certificate": bundle["certificate"]["result"]["domain_depth"] = 5
    if mutation == "runtime": kw["runtime_digest"] = "sha256:" + "f" * 64
    if mutation == "policy": kw["policy"] = dict(policy, trust_roots=["attacker"])
    if mutation == "request": kw["expected_request"]["subject_id"] = "replacement"
    def forbidden(_): pytest.fail("rejected bundle reached transport")
    with pytest.raises(ClaimGardenClientError, match="local replay"):
        publish_simulation(bundle, **kw, transport=forbidden)


def test_unbound_server_success_is_rejected(tmp_path):
    bundle, policy = fixture()
    with pytest.raises(ClaimGardenClientError, match="storage response"):
        publish_simulation(bundle, **options(tmp_path, bundle, policy),
            transport=lambda _: TransportResponse(201, {"content-type": "application/json"}, b'{"state":"PUBLISHED"}'))


def test_duplicate_json_and_nonfinite_values_are_refused(tmp_path):
    path = tmp_path / "bundle.json"
    for source in ['{"a":1,"a":2}', '{"a":NaN}', '[1,2]']:
        path.write_text(source)
        with pytest.raises(ClaimGardenClientError): read_simulation_document(path)

def test_public_command_reaches_native_simulation_replay_and_quarantine(tmp_path, monkeypatch, capsys):
    """The command-line interface (CLI) argument routing reaches actual replay before transport."""
    from verifier.runtime.public_cli import main
    import verifier.interoperability.simulation_publish as module
    bundle, policy = fixture()
    kw = options(tmp_path, bundle, policy)
    paths = {}
    for name, value in (("bundle", bundle), ("policy", policy), ("request", bundle["request"])):
        paths[name] = tmp_path / (name + ".json")
        paths[name].write_bytes(canonical_bytes(value))
    sent = []
    def transport(request):
        packet = json.loads(request.body)
        sent.append(packet)
        return TransportResponse(201, {"content-type": "application/json"},
                                 canonical_bytes(storage_response(bundle, policy, packet["publisher_id"])))
    original = module.publish_simulation
    monkeypatch.setattr(module, "publish_simulation", lambda *args, **kwargs: original(*args, **kwargs, transport=transport))
    args = ["publish", str(paths["bundle"]), "--simulation", "--simulation-policy", str(paths["policy"]),
        "--simulation-request", str(paths["request"]), "--runtime-digest", RUNTIME,
        "--bundle-digest", bundle["bundle_digest"], "--publisher-id", kw["publisher_id"],
        "--credential-file", str(kw["credential_file"]), "--json"]
    result = main(args)
    output = capsys.readouterr().out
    assert result == 0, output
    assert json.loads(output)["state"] == "PENDING_REVIEW"
    assert len(sent) == 1
    assert sent[0]["expected_request_json"].encode() == canonical_bytes(bundle["request"])
    # The public command must reject missing external intent before any transport.
    args.remove("--simulation")
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)["result"] == "REJECTED"
    assert len(sent) == 1


def storage_response(bundle, policy, publisher_id):
    return {"schema_version": "CLAIM-GARDEN-SIMULATION-SUBMISSION-1", "state": "PENDING_REVIEW",
            "source_digest": "sha256:" + hashlib.sha256(canonical_bytes(bundle)).hexdigest(),
            "bundle_digest": bundle["bundle_digest"], "runtime_digest": RUNTIME, "policy_digest": digest(policy),
            "publisher_id": publisher_id, "checker_coordinate": "sha256:" + "c" * 64,
            "review_digest": "sha256:" + "d" * 64, "publication_gate": "HUMAN_REVIEW_REQUIRED"}


@pytest.mark.parametrize("field,value", [
    ("schema_version", "CLAIM-GARDEN-SIMULATION-1"),
    ("publisher_id", "publisher:sha256:" + "e" * 64),
    ("publication_gate", "NO_STATE_TRANSITION"),
    ("checker_coordinate", "sha256:" + "C" * 64), ("checker_coordinate", None),
    ("review_digest", "sha256:" + "d" * 63), ("review_digest", 123),
    ("source_digest", "sha256:" + "e" * 64), ("bundle_digest", "sha256:" + "e" * 64),
    ("runtime_digest", "sha256:" + "e" * 64), ("policy_digest", "sha256:" + "e" * 64),
])
def test_storage_response_rejects_substituted_or_malformed_fields(tmp_path, field, value):
    bundle, policy = fixture()
    kw = options(tmp_path, bundle, policy)
    response = storage_response(bundle, policy, kw["publisher_id"])
    response[field] = value
    with pytest.raises(ClaimGardenClientError, match="storage response"):
        publish_simulation(bundle, **kw, transport=lambda _: TransportResponse(
            201, {"content-type": "application/json"}, canonical_bytes(response)))


@pytest.mark.parametrize("field", ["schema_version", "state", "source_digest", "bundle_digest", "publisher_id",
                                  "policy_digest", "runtime_digest", "checker_coordinate", "review_digest",
                                  "publication_gate", "extra"])
def test_storage_response_requires_exact_fields(tmp_path, field):
    bundle, policy = fixture()
    kw = options(tmp_path, bundle, policy)
    response = storage_response(bundle, policy, kw["publisher_id"])
    if field == "extra":
        response["extra"] = "unsupported"
    else:
        del response[field]
    with pytest.raises(ClaimGardenClientError, match="storage response"):
        publish_simulation(bundle, **kw, transport=lambda _: TransportResponse(
            201, {"content-type": "application/json"}, canonical_bytes(response)))
