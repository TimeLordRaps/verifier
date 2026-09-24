"""Terminology: command-line interface (CLI); JavaScript Object Notation (JSON);
Secure Hash Algorithm 256-bit (SHA-256); Verifier Standard (VSTD);
generative simulation specification (VSTD-SIM).

Fail-closed preflight and transmission tests for VSTD-SIM publication.

The fixtures here are built by hand rather than exported from a simulator. The
client's responsibility is structural: it checks what the bundle says about
itself, and refuses to spend a round trip on a bundle Claim Garden's replay
would reject anyway. Whether the declared model actually replays is the
checker's responsibility, on the far side of the network.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from verifier.core.certificate import canonical_bytes
from verifier.interoperability.claim_garden import (
    ClaimGardenClientError,
    TransportRequest,
    TransportResponse,
    SIMULATION_PROFILE,
    fetch_simulation,
    publish_simulation,
    simulation_catalog,
    simulation_requirements,
)
from verifier.runtime.public_cli import main

PUBLISHER = "publisher:sha256:" + "a" * 64
RUNTIME = "sha256:" + hashlib.sha256(b"runtime").hexdigest()
POLICY = "sha256:" + hashlib.sha256(b"policy").hexdigest()
CHECKER = "sha256:" + hashlib.sha256(b"checker").hexdigest()
TOKEN = "t" * 64


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()


def _bundle(**overrides: Any) -> dict[str, Any]:
    """A structurally complete bundle. Overrides are applied before sealing."""
    simulation_id = overrides.pop("simulation_id", "example/declarative-decay/v1")
    target_depth = overrides.pop("target_depth", 2)
    domain_depth = overrides.pop("domain_depth", 2)
    status = overrides.pop("status", "PASS")
    evidence = {
        "schema_version": "VSTD-DOMAIN-EVIDENCE-1",
        "domain": "SIM",
        "subject_id": simulation_id,
        "artifact": {"initial_state": {"x": 1.0}, "transition": {"x": {"var": "x"}}},
        "inputs": {"entropy": [0.0], "states": [{"x": 1.0}, {"x": 1.0}], "times": [0.0, 1.0]},
    }
    request = {
        "schema_version": "VSTD-DOMAIN-REQUEST-1",
        "domain": "SIM",
        "subject_id": simulation_id,
        "artifact_digest": _digest(evidence["artifact"]),
        "target_depth": target_depth,
    }
    request = overrides.pop("request", request)
    certificate = {
        "schema_version": "VSTD-DOMAIN-CERTIFICATION-1",
        "request": overrides.pop("certified_request", request),
        "evidence": evidence,
        "policy_digest": POLICY,
        "mechanism_digest": "sha256:" + hashlib.sha256(b"mechanism").hexdigest(),
        "specification_digest": "sha256:" + hashlib.sha256(b"specification").hexdigest(),
        "result": {"status": status, "domain_depth": domain_depth, "scope": "retained trace only",
                   "object_profile_conformance": "NOT_ESTABLISHED", "checks": {}},
    }
    certificate["certificate_digest"] = _digest(certificate)
    if "certificate_digest" in overrides:
        certificate["certificate_digest"] = overrides.pop("certificate_digest")
    bundle = {
        "schema_version": "VSTD-SIM-BUNDLE-1",
        "simulation_id": simulation_id,
        "description": {"title": "Declarative decay", "license": "Apache-2.0",
                        "provenance": ["hand-built fixture"], "limitations": ["retained trace only"]},
        "execution": {"profile": SIMULATION_PROFILE, "runtime_digest": RUNTIME},
        "model": {"transition": {"x": {"var": "x"}}, "initial_state": {"x": 1.0},
                  "units": {"x": "1"}, "parameters": {},
                  "time": {"unit": "s", "step": 1.0, "max_steps": 4},
                  "numerics": {"reference": "binary64", "absolute_tolerance": 1e-8},
                  "capabilities": []},
        "request": request,
        "certificate": certificate,
        "files": [],
    }
    sealed = overrides.pop("seal", True)
    bundle.update(overrides)
    bundle["bundle_digest"] = _digest(bundle) if sealed else "sha256:" + "0" * 64
    return bundle


def _credential(tmp_path: Path) -> Path:
    path = tmp_path / "credential"
    path.write_text(TOKEN, encoding="ascii")
    return path


def _write(tmp_path: Path, bundle: dict[str, Any], name: str = "bundle.json") -> Path:
    path = tmp_path / name
    path.write_bytes(canonical_bytes(bundle))
    return path


class _Hub:
    """Accepts one submission and acknowledges exactly what it received."""

    def __init__(self, *, status: int = 201, **overrides: Any) -> None:
        self.status = status
        self.overrides = overrides
        self.requests: list[TransportRequest] = []

    def __call__(self, request: TransportRequest) -> TransportResponse:
        self.requests.append(request)
        payload = json.loads(request.body)
        body = {
            "schema_version": "CLAIM-GARDEN-SIMULATION-SUBMISSION-1",
            "state": "PENDING_REVIEW",
            "source_digest": "sha256:" + hashlib.sha256(payload["bundle_json"].encode("utf-8")).hexdigest(),
            "bundle_digest": payload["expected_bundle_digest"],
            "publisher_id": payload["publisher_id"],
            "policy_digest": POLICY,
            "runtime_digest": RUNTIME,
            "checker_coordinate": CHECKER,
            "review_digest": "sha256:" + "0" * 64,
            "publication_gate": "HUMAN_REVIEW_REQUIRED",
        }
        body.update(self.overrides)
        return TransportResponse(self.status, {"Content-Type": "application/json"}, canonical_bytes(body))


def _reads(payload: dict[str, Any], status: int = 200) -> Any:
    def transport(request: TransportRequest) -> TransportResponse:
        transport.url = request.url  # type: ignore[attr-defined]
        return TransportResponse(status, {"Content-Type": "application/json"}, canonical_bytes(payload))

    return transport


def test_publish_simulation_transmits_the_bytes_the_checker_will_recompute(tmp_path: Path) -> None:
    bundle = _bundle()
    hub = _Hub()
    result = publish_simulation(_write(tmp_path, bundle), publisher_id=PUBLISHER,
                                credential_file=_credential(tmp_path), transport=hub)

    assert result["result"] == "SUBMITTED"
    assert result["state"] == "PENDING_REVIEW"
    assert result["publication"] == "NOT_ESTABLISHED"
    assert result["publication_gate"] == "HUMAN_REVIEW_REQUIRED"
    assert result["transport_performed"] is True

    (sent,) = hub.requests
    assert sent.url == "https://claimgarden.com/v1/simulations/publish"
    assert sent.headers["Authorization"] == f"Bearer {TOKEN}"
    payload = json.loads(sent.body)
    assert set(payload) == {"bundle_json", "expected_bundle_digest", "expected_request_json", "publisher_id"}
    # The hub recomputes both digests from these exact strings, so they must be
    # the canonical serialization and nothing else.
    assert payload["bundle_json"].encode("ascii") == canonical_bytes(bundle)
    assert payload["expected_request_json"].encode("ascii") == canonical_bytes(bundle["request"])
    assert payload["expected_bundle_digest"] == bundle["bundle_digest"]
    assert result["source_digest"] == "sha256:" + hashlib.sha256(canonical_bytes(bundle)).hexdigest()
    assert result["request_digest"] == _digest(bundle["request"])


def test_dry_run_reports_the_submission_without_transmitting_it(tmp_path: Path) -> None:
    def refuse(request: TransportRequest) -> TransportResponse:
        raise AssertionError("dry run must not reach the network")

    result = publish_simulation(_write(tmp_path, _bundle()), publisher_id=PUBLISHER,
                                credential_file=tmp_path / "absent", dry_run=True, transport=refuse)
    assert result["result"] == "PREFLIGHT_PASSED"
    assert result["transport_performed"] is False
    assert result["state"] == "NOT_SUBMITTED"
    assert result["backend_replay"] == "NOT_PERFORMED"
    assert result["endpoint"] == "https://claimgarden.com/v1/simulations/publish"


def test_a_directory_of_one_bundle_is_accepted(tmp_path: Path) -> None:
    _write(tmp_path, _bundle())
    result = publish_simulation(tmp_path, publisher_id=PUBLISHER,
                                credential_file=tmp_path / "absent", dry_run=True)
    assert result["result"] == "PREFLIGHT_PASSED"


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"schema_version": "VSTD-SIM-BUNDLE-2"}, "schema must be VSTD-SIM-BUNDLE-1"),
        ({"execution": {"profile": "other", "runtime_digest": RUNTIME}}, "execution profile must be"),
        ({"execution": {"profile": SIMULATION_PROFILE, "runtime_digest": "not-a-digest"}}, "runtime_digest must be"),
        ({"files": ["extra.bin"]}, "forbids uploaded files"),
        ({"target_depth": 1}, "target_depth of at least 2"),
        ({"domain_depth": 1}, "below the required 2"),
        ({"status": "UNKNOWN"}, "certificate did not pass"),
        ({"status": "FAIL"}, "certificate did not pass"),
        ({"certificate_digest": "sha256:" + "f" * 64}, "certificate digest mismatch"),
        ({"simulation_id": "mismatch/v1", "seal": True}, "subject_id differs"),
    ],
)
def test_preflight_refuses_before_any_network_activity(tmp_path: Path, overrides: dict[str, Any],
                                                       message: str) -> None:
    def refuse(request: TransportRequest) -> TransportResponse:
        raise AssertionError("preflight must fail before transmission")

    # `simulation_id` alone changes the bundle but not the request it carries,
    # which is exactly the mismatch being tested.
    if overrides.get("simulation_id"):
        bundle = _bundle()
        bundle["simulation_id"] = overrides["simulation_id"]
        bundle["bundle_digest"] = _digest({k: v for k, v in bundle.items() if k != "bundle_digest"})
    else:
        bundle = _bundle(**overrides)
    with pytest.raises(ClaimGardenClientError, match=message):
        publish_simulation(_write(tmp_path, bundle), publisher_id=PUBLISHER,
                           credential_file=_credential(tmp_path), transport=refuse)


def test_an_edited_bundle_fails_its_own_digest(tmp_path: Path) -> None:
    bundle = _bundle()
    bundle["description"]["title"] = "Relabelled after export"
    with pytest.raises(ClaimGardenClientError, match="bundle digest mismatch"):
        publish_simulation(_write(tmp_path, bundle), publisher_id=PUBLISHER,
                           credential_file=_credential(tmp_path), dry_run=True)


def test_a_certificate_for_another_request_is_refused(tmp_path: Path) -> None:
    other = _bundle(simulation_id="other/v1")["request"]
    bundle = _bundle(certified_request=other)
    with pytest.raises(ClaimGardenClientError, match="certifies a different request"):
        publish_simulation(_write(tmp_path, bundle), publisher_id=PUBLISHER,
                           credential_file=_credential(tmp_path), dry_run=True)


def test_a_supplied_request_must_be_the_one_the_bundle_binds(tmp_path: Path) -> None:
    bundle = _bundle()
    intent = dict(bundle["request"])
    intent["target_depth"] = 3
    with pytest.raises(ClaimGardenClientError, match="differs from the request bound into the bundle"):
        publish_simulation(_write(tmp_path, bundle), publisher_id=PUBLISHER,
                           credential_file=_credential(tmp_path), request=intent, dry_run=True)


def test_a_claim_packet_is_named_rather_than_misparsed(tmp_path: Path) -> None:
    packet = tmp_path / "packet.json"
    packet.write_bytes(canonical_bytes({"claim": {"claim_id": "X"}, "receipt": {"verdict": "VERIFIED"}}))
    with pytest.raises(ClaimGardenClientError, match="this is a claim packet"):
        publish_simulation(packet, publisher_id=PUBLISHER,
                           credential_file=_credential(tmp_path), dry_run=True)


def test_a_malformed_publisher_identifier_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ClaimGardenClientError, match="publisher:sha256:"):
        publish_simulation(_write(tmp_path, _bundle()), publisher_id="publisher:sha256:short",
                           credential_file=_credential(tmp_path), dry_run=True)


def test_a_malformed_credential_never_reaches_the_network(tmp_path: Path) -> None:
    def refuse(request: TransportRequest) -> TransportResponse:
        raise AssertionError("a malformed credential must not be transmitted")

    credential = tmp_path / "credential"
    credential.write_text("short", encoding="ascii")
    with pytest.raises(ClaimGardenClientError, match="credential is malformed"):
        publish_simulation(_write(tmp_path, _bundle()), publisher_id=PUBLISHER,
                           credential_file=credential, transport=refuse)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"source_digest": "sha256:" + "b" * 64}, "acknowledged a different bundle"),
        ({"bundle_digest": "sha256:" + "c" * 64}, "acknowledged a different bundle digest"),
        ({"publisher_id": "publisher:sha256:" + "d" * 64}, "different publisher"),
        ({"schema_version": "CLAIM-GARDEN-SIMULATION-SUBMISSION-2"}, "response is invalid"),
    ],
)
def test_a_substituted_acknowledgement_is_refused(tmp_path: Path, overrides: dict[str, Any],
                                                  message: str) -> None:
    with pytest.raises(ClaimGardenClientError, match=message):
        publish_simulation(_write(tmp_path, _bundle()), publisher_id=PUBLISHER,
                           credential_file=_credential(tmp_path), transport=_Hub(**overrides))


def test_read_surfaces_are_bounded_and_bind_what_they_return() -> None:
    requirements = {"schema_version": "CLAIM-GARDEN-SIMULATION-REQUIREMENTS-1",
                    "publication_gate": "HUMAN_REVIEW_REQUIRED"}
    assert simulation_requirements(transport=_reads(requirements)) == requirements

    catalog = {"entries": [], "next_cursor": None}
    assert simulation_catalog(transport=_reads(catalog)) == catalog
    cursor = "sha256:" + "e" * 64
    reader = _reads(catalog)
    simulation_catalog(after=cursor, transport=reader)
    assert reader.url.endswith("/v1/simulations?after=sha256%3A" + "e" * 64)

    with pytest.raises(ClaimGardenClientError, match="cursor must be"):
        simulation_catalog(after="not-a-digest", transport=_reads(catalog))

    source = "sha256:" + "1" * 64
    assert fetch_simulation(source, transport=_reads({"source_digest": source}))["source_digest"] == source
    with pytest.raises(ClaimGardenClientError, match="a different simulation"):
        fetch_simulation(source, transport=_reads({"source_digest": "sha256:" + "2" * 64}))
    with pytest.raises(ClaimGardenClientError, match="source digest must be"):
        fetch_simulation("nope", transport=_reads({}))


def test_publish_cli_detects_a_simulation_and_dry_runs_it(tmp_path: Path,
                                                          capsys: pytest.CaptureFixture[str]) -> None:
    path = _write(tmp_path, _bundle())
    assert main(["publish", str(path), "--publisher-id", PUBLISHER, "--dry-run", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["result"] == "PREFLIGHT_PASSED"
    assert data["simulation_id"] == "example/declarative-decay/v1"
    assert data["transport_performed"] is False


def test_publish_cli_refuses_to_cross_claim_and_simulation_options(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write(tmp_path, _bundle())
    cases = [
        (["publish", str(path), "--publisher-id", PUBLISHER, "--genesis", "--dry-run"],
         "--genesis applies to claim publication only"),
        (["publish", str(path), "--dry-run"], "--publisher-id is required"),
        (["publish", str(path), "--publisher-id", PUBLISHER],
         "--credential-file is required"),
        (["publish"], "a payload path is required"),
        (["publish", "--requirements", "--catalog"], "mutually exclusive"),
        (["publish", str(path), "--requirements"], "takes no payload argument"),
    ]
    for argv in (case[0] for case in cases):
        capsys.readouterr()
        assert main([*argv, "--json"]) == 1
    for argv, message in cases:
        capsys.readouterr()
        main([*argv, "--json"])
        assert message in json.loads(capsys.readouterr().out)["error"]


def test_publish_cli_keeps_claim_only_options_off_the_simulation_path(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    receipt = tmp_path / "receipt.json"
    receipt.write_bytes(canonical_bytes({"verdict": "VERIFIED"}))
    assert main(["publish", str(receipt), "--publisher-id", PUBLISHER, "--json"]) == 1
    assert "--publisher-id applies to simulation publication only" in json.loads(capsys.readouterr().out)["error"]
