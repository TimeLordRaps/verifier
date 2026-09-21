"""Verifier Standard (VSTD) simulation publication with native local replay.

JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256).
Successful submission means quarantined storage, never moderation or hosting.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping

from verifier.core.certificate import canonical_bytes
from verifier.domains.common import digest
from verifier.domains.simulation_bundle import recheck_simulation_bundle
from .claim_garden import (
    ClaimGardenClientError, MAX_CREDENTIAL_BYTES, Transport, TransportRequest,
    _TOKEN, _base_url, _default_transport, _parse_claim_garden_response,
)
from .network import _read_bounded_regular

MAX_BUNDLE_BYTES = 4 * 1024 * 1024


def _object(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ClaimGardenClientError("duplicate simulation document field")
        result[key] = value
    return result


def read_simulation_document(path: str | Path) -> dict:
    """Read a bounded local regular file, preserving native JSON number types."""
    try:
        raw = _read_bounded_regular(path, MAX_BUNDLE_BYTES, "simulation document")
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))
        if type(value) is not dict:
            raise ValueError("object required")
        return value
    except (ValueError, OSError, RecursionError) as exc:
        raise ClaimGardenClientError("simulation document unreadable or malformed") from exc


def publish_simulation(
    bundle: str | Path | Mapping[str, Any], *, expected_request: dict,
    policy: dict, runtime_digest: str, expected_bundle_digest: str,
    publisher_id: str, credential_file: str | Path,
    endpoint: str = "https://claimgarden.com", transport: Transport = _default_transport,
) -> Mapping[str, Any]:
    """Replay against caller-selected expectations before sending any bytes.

    The endpoint independently rechecks under its own configured policy. The
    transport's response is coordinate-checked; it is not a signed hosting grant.
    """
    value = read_simulation_document(bundle) if isinstance(bundle, (str, Path)) else bundle
    checked = recheck_simulation_bundle(value, expected_bundle_digest=expected_bundle_digest,
        expected_request=expected_request, policy=policy, runtime_digest=runtime_digest)
    if checked.get("status") != "PASS":
        raise ClaimGardenClientError("simulation local replay did not PASS: " + str(checked.get("status")))
    if not isinstance(publisher_id, str) or not re.fullmatch(r"publisher:sha256:[0-9a-f]{64}", publisher_id):
        raise ClaimGardenClientError("simulation publisher coordinate required")
    base = _base_url(endpoint)
    try:
        token = _read_bounded_regular(credential_file, MAX_CREDENTIAL_BYTES, "publisher credential").decode("ascii").strip()
    except (ValueError, OSError) as exc:
        raise ClaimGardenClientError("publisher credential unreadable") from exc
    if not _TOKEN.fullmatch(token):
        raise ClaimGardenClientError("publisher credential malformed")
    source = canonical_bytes(value)
    if len(source) > MAX_BUNDLE_BYTES:
        raise ClaimGardenClientError("simulation bundle exceeds byte limit")
    source_digest = "sha256:" + hashlib.sha256(source).hexdigest()
    packet = {"publisher_id": publisher_id, "bundle_json": source.decode("utf-8"),
              "expected_bundle_digest": expected_bundle_digest,
              "expected_request_json": canonical_bytes(expected_request).decode("utf-8")}
    response = transport(TransportRequest("POST", base + "/v1/simulations/publish",
        {"Accept": "application/json", "Content-Type": "application/json", "Authorization": "Bearer " + token},
        canonical_bytes(packet)))
    parsed = _parse_claim_garden_response(response, (200, 201))
    expected_fields = {"schema_version", "state", "source_digest", "bundle_digest", "publisher_id",
                       "policy_digest", "runtime_digest", "checker_coordinate", "review_digest", "publication_gate"}
    if (set(parsed) != expected_fields
        or parsed.get("schema_version") != "CLAIM-GARDEN-SIMULATION-SUBMISSION-1"
        or parsed.get("publisher_id") != publisher_id
        or parsed.get("publication_gate") != "HUMAN_REVIEW_REQUIRED"
        or any(not isinstance(parsed.get(field), str)
               or not re.fullmatch(r"sha256:[0-9a-f]{64}", parsed[field])
               for field in ("checker_coordinate", "review_digest"))
        or parsed.get("state") != "PENDING_REVIEW" or parsed.get("source_digest") != source_digest
        or parsed.get("bundle_digest") != expected_bundle_digest
        or parsed.get("runtime_digest") != runtime_digest or parsed.get("policy_digest") != digest(policy)):
        raise ClaimGardenClientError("simulation storage response does not bind submitted coordinate")
    return parsed
