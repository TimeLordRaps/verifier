"""Experimental Claim Garden transport adapter for inert verifier silo records.

Terminology: command-line interface (CLI);
Hypertext Transfer Protocol Secure (HTTPS); JavaScript Object
Notation (JSON); uniform resource locator (URL); Verifier Standard (VSTD).
Submission ends at pending human review. It does not authorize moderation or
establish publication.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Callable, Mapping
import urllib.error
import urllib.parse
import urllib.request

from ..core.receipt import canonical_json_dumps
from .network import (
    MAX_PRIVATE_KEY_BYTES, ContentAddressedStore,
    NetworkError, PublisherRecord, SignedHead, SiloCommit, _base64url_encode,
    _crypto, _read_bounded_regular, canonical_bytes, digest_bytes, rebuild_silo,
)

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_CREDENTIAL_BYTES = 512
_TOKEN = re.compile(r"[A-Za-z0-9_-]{40,512}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_TRANSACTION = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


class ClaimGardenClientError(NetworkError):
    """A bounded Claim Garden request or response failed closed."""


@dataclass(frozen=True)
class TransportRequest:
    method: str
    url: str
    headers: Mapping[str, str]
    body: bytes


@dataclass(frozen=True)
class TransportResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes


Transport = Callable[[TransportRequest], TransportResponse]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any, **__: Any) -> None:
        return None


def _base_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment
            or parsed.path not in {"", "/"}):
        raise ClaimGardenClientError("Claim Garden base URL must be a credential-free HTTPS origin")
    return urllib.parse.urlunsplit(("https", parsed.netloc, "", "", ""))


def _default_transport(request: TransportRequest) -> TransportResponse:
    client = urllib.request.build_opener(_NoRedirect())
    native = urllib.request.Request(request.url, data=request.body, method=request.method, headers=dict(request.headers))
    try:
        response = client.open(native, timeout=10)
        with response:
            final_url = response.geturl()
            if final_url != request.url:
                raise ClaimGardenClientError("authenticated request changed URL")
            length = response.headers.get("Content-Length")
            if length is not None and (not length.isdigit() or int(length) > MAX_RESPONSE_BYTES):
                raise ClaimGardenClientError("Claim Garden response exceeds its declared bound")
            body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES or (length is not None and len(body) != int(length)):
                raise ClaimGardenClientError("Claim Garden response exceeds its byte bound or is truncated")
            return TransportResponse(response.status, dict(response.headers), body)
    except ClaimGardenClientError:
        raise
    except (OSError, urllib.error.URLError, urllib.error.HTTPError) as exc:
        raise ClaimGardenClientError("Claim Garden request failed without a retry") from exc


def _json_response(response: TransportResponse, expected_status: int) -> Mapping[str, Any]:
    content_type = next((value for key, value in response.headers.items() if key.lower() == "content-type"), "")
    if content_type.split(";", 1)[0].strip().lower() != "application/json":
        raise ClaimGardenClientError("Claim Garden response is not JSON")
    if len(response.body) > MAX_RESPONSE_BYTES:
        raise ClaimGardenClientError("Claim Garden response exceeds its byte bound")
    try:
        value = json.loads(response.body, object_pairs_hook=lambda pairs: _unique(pairs))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ClaimGardenClientError("Claim Garden response is malformed") from exc
    if not isinstance(value, Mapping) or canonical_bytes(value) != response.body:
        raise ClaimGardenClientError("Claim Garden response is not canonical JSON")
    if response.status != expected_status:
        code = value.get("error")
        raise ClaimGardenClientError(f"Claim Garden refused request: {code if isinstance(code, str) else response.status}")
    return value


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ClaimGardenClientError("Claim Garden response contains a duplicate JSON key")
        result[key] = value
    return result


def _request(transport: Transport, method: str, url: str, body: Mapping[str, Any] | bytes,
             *, token: str | None = None, headers: Mapping[str, str] | None = None) -> TransportResponse:
    payload = canonical_bytes(body) if isinstance(body, Mapping) else body
    request_headers = {"Accept": "application/json", "Content-Type": "application/json", **(headers or {})}
    if token is not None:
        request_headers["Authorization"] = f"Bearer {token}"
    return transport(TransportRequest(method, url, request_headers, payload))


def _records(root: Path) -> tuple[Mapping[str, Any], PublisherRecord, SiloCommit, SignedHead, ContentAddressedStore]:
    with tempfile.TemporaryDirectory() as temporary:
        manifest = rebuild_silo(root, Path(temporary) / "validated")
    store = ContentAddressedStore(root)
    publisher = PublisherRecord.from_dict(store.read_record("publishers", manifest["publisher_digest"]))
    commit = SiloCommit.from_dict(store.read_record("commits", manifest["commit_digest"]))
    head = SignedHead.from_dict(store.read_record("heads", manifest["head_digest"]))
    return manifest, publisher, commit, head, store


def _private_key(path: str | Path) -> Any:
    _, serialization, (PrivateKey, _) = _crypto()
    key = serialization.load_pem_private_key(_read_bounded_regular(path, MAX_PRIVATE_KEY_BYTES, "publisher private key"), password=None)
    if not isinstance(key, PrivateKey):
        raise ClaimGardenClientError("publisher private key must use Ed25519")
    return key


def register_publisher(export_root: str | Path, base_url: str, private_key: str | Path,
                       issued_at: str, credential_output: str | Path,
                       *, endpoints: tuple[str, ...] = (), transport: Transport = _default_transport) -> Mapping[str, Any]:
    _, publisher, _, _, _ = _records(Path(export_root))
    if publisher.key_continuity_digests:
        raise ClaimGardenClientError("initial registration does not accept an existing key-continuity history")
    key = _private_key(private_key)
    _, serialization, _ = _crypto()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if "publisher:" + digest_bytes(raw) != publisher.publisher_id:
        raise ClaimGardenClientError("registration private key does not match the publisher")
    payload = {"schema_version": "CLAIM-GARDEN-REGISTRATION-1", "publisher": publisher.to_dict(),
               "endpoints": list(endpoints), "issued_at": issued_at}
    envelope = {**payload, "signature_base64url": _base64url_encode(key.sign(canonical_bytes(payload)))}
    target = Path(credential_output)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(target, flags, 0o600)
    except OSError as exc:
        raise ClaimGardenClientError("credential destination must be absent and writable") from exc
    try:
        response = _json_response(_request(transport, "POST", _base_url(base_url) + "/v1/publishers/register", envelope), 201)
        if set(response) != {"publisher_id", "access_token"} or response["publisher_id"] != publisher.publisher_id or not isinstance(response["access_token"], str) or not _TOKEN.fullmatch(response["access_token"]):
            raise ClaimGardenClientError("Claim Garden registration response is invalid")
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(response["access_token"].encode("ascii"))
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        target.unlink(missing_ok=True)
        raise
    return {"result": "REGISTERED", "publisher_id": publisher.publisher_id, "credential_path": str(target),
            "transport_performed": True, "publication": "NOT_ESTABLISHED"}


def submit_candidate(export_root: str | Path, base_url: str, credential_file: str | Path,
                     *, expected_head_digest: str | None, genesis: bool,
                     transport: Transport = _default_transport) -> Mapping[str, Any]:
    if genesis == (expected_head_digest is not None):
        raise ClaimGardenClientError("select exactly one of genesis or expected head")
    if expected_head_digest is not None and not _DIGEST.fullmatch(expected_head_digest):
        raise ClaimGardenClientError("expected head digest is malformed")
    manifest, publisher, commit, head, store = _records(Path(export_root))
    if head.previous_head_digest != expected_head_digest:
        raise ClaimGardenClientError("selected head does not descend from the declared expected head")
    token_bytes = _read_bounded_regular(credential_file, MAX_CREDENTIAL_BYTES, "publisher credential")
    try:
        token = token_bytes.decode("ascii")
    except UnicodeError as exc:
        raise ClaimGardenClientError("publisher credential is malformed") from exc
    if not _TOKEN.fullmatch(token):
        raise ClaimGardenClientError("publisher credential is malformed")
    base = _base_url(base_url)
    opened = _json_response(_request(transport, "POST", base + "/v1/pushes", {
        "schema_version": "CLAIM-GARDEN-OPEN-PUSH-1", "publisher_id": publisher.publisher_id,
        "expected_head_digest": expected_head_digest,
    }, token=token), 201)
    transaction_id = opened.get("id")
    if not isinstance(transaction_id, str) or not _TRANSACTION.fullmatch(transaction_id):
        raise ClaimGardenClientError("Claim Garden open-push response is invalid")
    try:
        seen: set[str] = set()
        for entry in commit.census:
            record = entry.object_record
            if record.object_digest in seen:
                continue
            seen.add(record.object_digest)
            response = _request(transport, "PUT", base + "/v1/pushes/" + transaction_id + "/objects/" + record.object_digest,
                                store.read_object(record), token=token,
                                headers={"Content-Type": record.media_type, "X-Publisher-Id": publisher.publisher_id,
                                         "X-Object-Declaration": canonical_bytes(record.to_dict()).decode("utf-8")})
            _json_response(response, 201)
        finalized = _json_response(_request(transport, "POST", base + "/v1/pushes/" + transaction_id + "/finalize", {
            "schema_version": "CLAIM-GARDEN-FINALIZE-1", "publisher_id": publisher.publisher_id,
            "commit": commit.to_dict(), "head": head.to_dict(),
        }, token=token), 202)
        if finalized.get("state") != "PENDING_REVIEW" or finalized.get("commit_digest") != manifest["commit_digest"] or finalized.get("head_digest") != manifest["head_digest"]:
            raise ClaimGardenClientError("Claim Garden finalize response does not bind the submitted candidate")
        return {"result": "SUBMITTED", "state": "PENDING_REVIEW", "transaction_id": transaction_id,
                "publisher_id": publisher.publisher_id, "commit_digest": manifest["commit_digest"],
                "head_digest": manifest["head_digest"], "transport_performed": True,
                "publication": "NOT_ESTABLISHED"}
    except Exception as exc:
        return {"result": "INDETERMINATE", "state": "UNKNOWN", "transaction_id": transaction_id,
                "publisher_id": publisher.publisher_id, "commit_digest": manifest["commit_digest"],
                "head_digest": manifest["head_digest"], "transport_performed": True,
                "publication": "NOT_ESTABLISHED", "reason": type(exc).__name__}


def _read_json_object(path: str | Path) -> Mapping[str, Any]:
    content = _read_bounded_regular(path, MAX_RESPONSE_BYTES, "JSON payload")
    try:
        value = json.loads(content, object_pairs_hook=lambda pairs: _unique(pairs))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ClaimGardenClientError(f"malformed JSON in {path}") from exc
    if not isinstance(value, Mapping):
        raise ClaimGardenClientError(f"JSON in {path} must be an object")
    return value


def _parse_claim_garden_response(response: TransportResponse, expected_status: int) -> Mapping[str, Any]:
    content_type = next((value for key, value in response.headers.items() if key.lower() == "content-type"), "")
    if content_type.split(";", 1)[0].strip().lower() != "application/json":
        raise ClaimGardenClientError("Claim Garden response is not JSON")
    if len(response.body) > MAX_RESPONSE_BYTES:
        raise ClaimGardenClientError("Claim Garden response exceeds its byte bound")
    try:
        value = json.loads(response.body, object_pairs_hook=lambda pairs: _unique(pairs))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ClaimGardenClientError("Claim Garden response is malformed") from exc
    if not isinstance(value, Mapping):
        raise ClaimGardenClientError("Claim Garden response must be a JSON object")
    if response.status != expected_status:
        code = value.get("error") or value.get("message")
        raise ClaimGardenClientError(f"Claim Garden refused request: {code if code else response.status}")
    return value


def _canonical_json_bytes(value: Any) -> bytes:
    return canonical_json_dumps(value).encode("utf-8")


def publish_claim(
    receipt: str | Path | Mapping[str, Any],
    *,
    claim: str | Path | Mapping[str, Any] | None = None,
    endpoint: str = "https://claimgarden.com",
    credential_file: str | Path | None = None,
    expected_head: str | None = None,
    genesis: bool = False,
    transport: Transport = _default_transport,
) -> Mapping[str, Any]:
    """Publish a verified computational claim and receipt to Claim Garden.

    Evaluates local preflight checks before any network activity:
    1. Verdict verification: must be VERIFIED.
    2. Statement count verification: statements checked must be greater than 0.
    3. Digest verification: recomputed canonical claim digest must match receipt's claim_digest.
    4. Receipt digest integrity: recomputed canonical digest must match if present.
    """
    claim_dict: Mapping[str, Any] | None = None
    receipt_dict: Mapping[str, Any] | None = None

    if isinstance(receipt, (str, Path)):
        receipt_path = Path(receipt)
        if receipt_path.is_dir():
            if (receipt_path / "packet.json").is_file():
                packet_data = _read_json_object(receipt_path / "packet.json")
                if isinstance(packet_data.get("claim"), Mapping) and isinstance(packet_data.get("receipt"), Mapping):
                    claim_dict = packet_data["claim"]
                    receipt_dict = packet_data["receipt"]
            elif (receipt_path / "receipt.json").is_file():
                receipt_dict = _read_json_object(receipt_path / "receipt.json")
                if (receipt_path / "claim.json").is_file() and claim is None:
                    claim_dict = _read_json_object(receipt_path / "claim.json")
            else:
                raise ClaimGardenClientError(f"no readable receipt found in directory: {receipt}")
        elif receipt_path.is_file():
            loaded = _read_json_object(receipt_path)
            if isinstance(loaded.get("claim"), Mapping) and isinstance(loaded.get("receipt"), Mapping):
                claim_dict = loaded["claim"]
                receipt_dict = loaded["receipt"]
            else:
                receipt_dict = loaded
        else:
            raise ClaimGardenClientError(f"receipt path does not exist: {receipt}")
    elif isinstance(receipt, Mapping):
        if "claim" in receipt and "receipt" in receipt and isinstance(receipt["claim"], Mapping) and isinstance(receipt["receipt"], Mapping):
            claim_dict = receipt["claim"]
            receipt_dict = receipt["receipt"]
        else:
            receipt_dict = receipt
    else:
        raise ClaimGardenClientError("receipt must be an existing path or dictionary")

    if claim is not None:
        if isinstance(claim, (str, Path)):
            claim_dict = _read_json_object(claim)
        elif isinstance(claim, Mapping):
            claim_dict = claim
        else:
            raise ClaimGardenClientError("claim must be an existing path or dictionary")

    if claim_dict is None and receipt_dict is not None and isinstance(receipt_dict.get("claim"), Mapping):
        claim_dict = receipt_dict["claim"]

    if claim_dict is None:
        raise ClaimGardenClientError("claim must be provided or bundled with receipt")
    if receipt_dict is None:
        raise ClaimGardenClientError("receipt must be provided")

    # --- Preflight check 1: Verdict verification ---
    verdict = (
        receipt_dict.get("verdict")
        or receipt_dict.get("independent_audit", {}).get("overall_verdict")
        or receipt_dict.get("status")
    )
    if verdict != "VERIFIED":
        raise ClaimGardenClientError(
            f"cannot publish unverified claim; verdict is {verdict!r}, only VERIFIED claims may be published"
        )

    # --- Preflight check 2: Statement count verification (> 0) ---
    statements_checked: int | None = None
    if isinstance(receipt_dict.get("execution_metrics"), Mapping):
        val = receipt_dict["execution_metrics"].get("statements_checked")
        if isinstance(val, int):
            statements_checked = val
    if statements_checked is None and "statements_checked" in receipt_dict:
        val = receipt_dict["statements_checked"]
        if isinstance(val, int):
            statements_checked = val
    if statements_checked is None and "statement_count" in receipt_dict:
        val = receipt_dict["statement_count"]
        if isinstance(val, int):
            statements_checked = val

    if statements_checked is not None:
        if statements_checked <= 0:
            raise ClaimGardenClientError(
                f"statement count must be greater than 0, got {statements_checked}"
            )
    else:
        count = 0
        if isinstance(receipt_dict.get("statements"), (list, tuple)):
            count = len(receipt_dict["statements"])
        elif isinstance(receipt_dict.get("evidence", {}).get("atomic_reasons"), (list, tuple)):
            count = len(receipt_dict["evidence"]["atomic_reasons"])
        elif isinstance(receipt_dict.get("evidence", {}).get("clauses"), (list, tuple)):
            count = len(receipt_dict["evidence"]["clauses"])
        elif isinstance(claim_dict.get("proposition", {}).get("statement"), str) and claim_dict["proposition"]["statement"].strip():
            count = 1
        elif isinstance(claim_dict.get("statement"), str) and claim_dict["statement"].strip():
            count = 1
        if count <= 0:
            raise ClaimGardenClientError("statement count must be greater than 0")

    # --- Preflight check 3: Claim digest verification ---
    expected_claim_digest = hashlib.sha256(_canonical_json_bytes(claim_dict)).hexdigest()
    if "claim_digest" in receipt_dict:
        declared_digest = str(receipt_dict["claim_digest"])
        normalized_declared = declared_digest[7:] if declared_digest.startswith("sha256:") else declared_digest
        if normalized_declared != expected_claim_digest:
            raise ClaimGardenClientError(
                f"claim digest mismatch: expected sha256:{expected_claim_digest}, got {declared_digest}"
            )

    # --- Preflight check 4: Receipt canonical digest verification (if present) ---
    if "canonical_digest" in receipt_dict:
        declared_receipt_digest = str(receipt_dict["canonical_digest"])
        normalized_declared_receipt = declared_receipt_digest[7:] if declared_receipt_digest.startswith("sha256:") else declared_receipt_digest
        if receipt_dict.get("schema_version") == "VSTD-1" and receipt_dict.get("receipt_kind") == "claim_mechanics":
            stable = {
                "schema_version": receipt_dict.get("schema_version"),
                "receipt_kind": receipt_dict.get("receipt_kind"),
                "receipt_id": receipt_dict.get("receipt_id"),
                "claim": receipt_dict.get("claim"),
                "evidence": receipt_dict.get("evidence"),
                "target_result": receipt_dict.get("target_result"),
                "independent_audit": receipt_dict.get("independent_audit"),
                "provenance_stable": {
                    "target_name": receipt_dict.get("provenance", {}).get("target_name"),
                    "portable_repository_id": receipt_dict.get("provenance", {}).get("portable_repository_id"),
                    "git_commit_sha": receipt_dict.get("provenance", {}).get("git", {}).get("commit_sha"),
                    "git_branch": receipt_dict.get("provenance", {}).get("git", {}).get("branch"),
                    "git_is_dirty": receipt_dict.get("provenance", {}).get("git", {}).get("is_dirty"),
                    "git_dirty_files": list(receipt_dict.get("provenance", {}).get("git", {}).get("dirty_files", [])),
                    "source_file_hashes": dict(receipt_dict.get("provenance", {}).get("source_file_hashes", {})),
                    "runtime_python_version": receipt_dict.get("provenance", {}).get("runtime", {}).get("python_version"),
                },
                "reproducibility": receipt_dict.get("reproducibility"),
            }
            computed_receipt_digest = hashlib.sha256(_canonical_json_bytes(stable)).hexdigest()
            if normalized_declared_receipt != computed_receipt_digest:
                raise ClaimGardenClientError(
                    f"receipt canonical digest mismatch: expected sha256:{computed_receipt_digest}, got {declared_receipt_digest}"
                )

    # --- Preflight check 5: Notary binding verification (if present) ---
    if "notary_binding" in receipt_dict:
        nb = receipt_dict["notary_binding"]
        if not isinstance(nb, Mapping) or not nb.get("signature") or not nb.get("notary_key_id"):
            raise ClaimGardenClientError("preflight check failed: unsigned receipt missing notary binding")

    # --- Packaging phase ---
    packet = {
        "claim": claim_dict,
        "receipt": receipt_dict,
    }

    # --- Transmission phase ---
    base = _base_url(endpoint)
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    token: str | None = None
    if credential_file is not None:
        token_bytes = _read_bounded_regular(credential_file, MAX_CREDENTIAL_BYTES, "publisher credential")
        try:
            token = token_bytes.decode("ascii").strip()
        except UnicodeError as exc:
            raise ClaimGardenClientError("publisher credential is malformed") from exc
        if not _TOKEN.fullmatch(token):
            raise ClaimGardenClientError("publisher credential is malformed")
        headers["Authorization"] = f"Bearer {token}"

    req = TransportRequest("POST", base + "/v1/claims/publish", headers, _canonical_json_bytes(packet))
    resp = transport(req)
    parsed = _parse_claim_garden_response(resp, 201)

    return {
        "result": "SUBMITTED",
        "status": parsed.get("status", "ADMITTED"),
        "claim_id": parsed.get("claim_id", claim_dict.get("claim_id")),
        "receipt_id": parsed.get("receipt_id", receipt_dict.get("receipt_id")),
        "claim_digest": parsed.get("claim_digest", receipt_dict.get("claim_digest", "sha256:" + expected_claim_digest)),
        "state": parsed.get("state", "PENDING_REVIEW"),
        "publication_gate": parsed.get("publication_gate", "CLI_VERIFIED_TAMPER_LOCKED"),
        "transport_performed": True,
        "publication": "NOT_ESTABLISHED",
    }


# --- Generative simulation (SIM) publication -------------------------------
#
# A generative simulation specification (VSTD-SIM) bundle is not a claim packet. It carries a declarative model, the
# domain request that binds the retained evidence, and an already-grounded
# domain certificate. Claim Garden replays it independently before any human
# sees it, so everything checkable locally is checked locally first: a bundle
# that cannot pass there should never cost a round trip.

SIMULATION_BUNDLE_SCHEMA = "VSTD-SIM-BUNDLE-1"
SIMULATION_CERTIFICATE_SCHEMA = "VSTD-DOMAIN-CERTIFICATION-1"
SIMULATION_PROFILE = "vstd.sim.declarative.binary64.1"
SIMULATION_MINIMUM_DEPTH = 2
MAX_SIMULATION_BUNDLE_BYTES = 2 * 1024 * 1024
MAX_SIMULATION_REQUEST_BYTES = 65536
_PUBLISHER_ID = re.compile(r"publisher:sha256:[0-9a-f]{64}")
_SIMULATION_BUNDLE_FIELDS = frozenset({
    "bundle_digest", "certificate", "description", "execution", "files",
    "model", "request", "schema_version", "simulation_id",
})


def _domain_canonical_bytes(value: Any) -> bytes:
    """The exact serialization the simulation checker compares its input against.

    Not `canonical_bytes` from the silo transport: that one emits non-ASCII
    literally, and the checker rejects any byte string it did not itself produce.
    """
    from ..core.certificate import canonical_bytes as domain_canonical_bytes

    return domain_canonical_bytes(value)


def _domain_digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_domain_canonical_bytes(value)).hexdigest()


def _simulation_object(raw: bytes, label: str) -> Mapping[str, Any]:
    try:
        value = json.loads(raw, object_pairs_hook=lambda pairs: _unique(pairs))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ClaimGardenClientError(f"malformed JSON in {label}") from exc
    if not isinstance(value, Mapping):
        raise ClaimGardenClientError(f"{label} must be a JSON object")
    return value


def _load_simulation_bundle(source: str | Path | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(source, Mapping):
        return source
    if not isinstance(source, (str, Path)):
        raise ClaimGardenClientError("simulation bundle must be an existing path or dictionary")
    path = Path(source)
    if path.is_dir():
        candidates = [path / name for name in ("bundle.json", "simulation.json")]
        found = next((item for item in candidates if item.is_file()), None)
        if found is None:
            raise ClaimGardenClientError(f"no bundle.json or simulation.json in directory: {source}")
        path = found
    if not path.is_file():
        raise ClaimGardenClientError(f"simulation bundle path does not exist: {source}")
    raw = _read_bounded_regular(path, MAX_SIMULATION_BUNDLE_BYTES, "simulation bundle")
    return _simulation_object(raw, str(path))


def _simulation_preflight(bundle: Mapping[str, Any],
                          request: Mapping[str, Any] | None) -> dict[str, Any]:
    """Every check that needs no network, in the order that names the fault best.

    Returns the exact bytes and digests the hub will recompute, so a caller can
    inspect a submission without sending it.
    """
    declared = bundle.get("schema_version")
    if declared != SIMULATION_BUNDLE_SCHEMA:
        if isinstance(bundle.get("claim"), Mapping) or "claim_digest" in bundle:
            raise ClaimGardenClientError(
                "this is a claim packet, not a simulation bundle; publish it without --kind simulation"
            )
        raise ClaimGardenClientError(
            f"simulation bundle schema must be {SIMULATION_BUNDLE_SCHEMA}, got {declared!r}"
        )
    missing = sorted(_SIMULATION_BUNDLE_FIELDS - set(bundle))
    unexpected = sorted(set(bundle) - _SIMULATION_BUNDLE_FIELDS)
    if missing or unexpected:
        detail = ", ".join(
            part for part in (
                f"missing {missing}" if missing else "",
                f"unexpected {unexpected}" if unexpected else "",
            ) if part
        )
        raise ClaimGardenClientError(f"simulation bundle field set is wrong: {detail}")

    execution = bundle["execution"]
    if not isinstance(execution, Mapping) or set(execution) != {"profile", "runtime_digest"}:
        raise ClaimGardenClientError("simulation bundle execution must declare profile and runtime_digest")
    if execution["profile"] != SIMULATION_PROFILE:
        raise ClaimGardenClientError(
            f"execution profile must be {SIMULATION_PROFILE}, got {execution['profile']!r}"
        )
    if not isinstance(execution["runtime_digest"], str) or not _DIGEST.fullmatch(execution["runtime_digest"]):
        raise ClaimGardenClientError("execution runtime_digest must be a sha256 digest reference")
    if bundle["files"] != []:
        raise ClaimGardenClientError("the declarative profile forbids uploaded files")

    # The bundle digest covers every field except itself. Recomputing it here is
    # the same arithmetic the checker performs, so a bundle edited after export
    # fails before transmission rather than after.
    carried = bundle["bundle_digest"]
    if not isinstance(carried, str) or not _DIGEST.fullmatch(carried):
        raise ClaimGardenClientError("bundle_digest must be a sha256 digest reference")
    body = {key: value for key, value in bundle.items() if key != "bundle_digest"}
    recomputed = _domain_digest(body)
    if recomputed != carried:
        raise ClaimGardenClientError(
            f"bundle digest mismatch: recomputed {recomputed}, bundle declares {carried}"
        )

    bound_request = bundle["request"]
    if not isinstance(bound_request, Mapping):
        raise ClaimGardenClientError("simulation bundle request must be an object")
    if request is not None and _domain_canonical_bytes(request) != _domain_canonical_bytes(bound_request):
        raise ClaimGardenClientError("supplied request differs from the request bound into the bundle")
    if bound_request.get("domain") != "SIM":
        raise ClaimGardenClientError(
            f"request domain must be SIM, got {bound_request.get('domain')!r}"
        )
    if bound_request.get("subject_id") != bundle["simulation_id"]:
        raise ClaimGardenClientError("request subject_id differs from the bundle simulation_id")
    depth = bound_request.get("target_depth")
    if not isinstance(depth, int) or isinstance(depth, bool) or not 1 <= depth <= 5:
        raise ClaimGardenClientError("request target_depth must be an integer in [1, 5]")
    if depth < SIMULATION_MINIMUM_DEPTH:
        raise ClaimGardenClientError(
            f"Claim Garden requires target_depth of at least {SIMULATION_MINIMUM_DEPTH}, bundle declares {depth}"
        )

    certificate = bundle["certificate"]
    if not isinstance(certificate, Mapping):
        raise ClaimGardenClientError("simulation bundle certificate must be an object")
    if certificate.get("schema_version") != SIMULATION_CERTIFICATE_SCHEMA:
        raise ClaimGardenClientError(
            f"bound certificate schema must be {SIMULATION_CERTIFICATE_SCHEMA}, "
            f"got {certificate.get('schema_version')!r}"
        )
    certificate_digest = certificate.get("certificate_digest")
    if not isinstance(certificate_digest, str) or not _DIGEST.fullmatch(certificate_digest):
        raise ClaimGardenClientError("certificate_digest must be a sha256 digest reference")
    certificate_body = {key: value for key, value in certificate.items() if key != "certificate_digest"}
    recomputed_certificate = _domain_digest(certificate_body)
    if recomputed_certificate != certificate_digest:
        raise ClaimGardenClientError(
            f"certificate digest mismatch: recomputed {recomputed_certificate}, "
            f"certificate declares {certificate_digest}"
        )
    if _domain_canonical_bytes(certificate.get("request")) != _domain_canonical_bytes(bound_request):
        raise ClaimGardenClientError("bound certificate certifies a different request")

    result = certificate.get("result")
    if not isinstance(result, Mapping):
        raise ClaimGardenClientError("bound certificate carries no result")
    status = result.get("status")
    if status != "PASS":
        raise ClaimGardenClientError(
            f"cannot publish a simulation whose certificate did not pass; status is {status!r}"
        )
    established = result.get("domain_depth")
    if not isinstance(established, int) or isinstance(established, bool):
        raise ClaimGardenClientError("bound certificate declares no established domain_depth")
    if established < SIMULATION_MINIMUM_DEPTH:
        raise ClaimGardenClientError(
            f"established domain depth {established} is below the required {SIMULATION_MINIMUM_DEPTH}"
        )

    bundle_bytes = _domain_canonical_bytes(bundle)
    request_bytes = _domain_canonical_bytes(bound_request)
    if len(bundle_bytes) > MAX_SIMULATION_BUNDLE_BYTES:
        raise ClaimGardenClientError(
            f"canonical bundle is {len(bundle_bytes)} bytes, over the {MAX_SIMULATION_BUNDLE_BYTES} byte bound"
        )
    if len(request_bytes) > MAX_SIMULATION_REQUEST_BYTES:
        raise ClaimGardenClientError(
            f"canonical request is {len(request_bytes)} bytes, over the {MAX_SIMULATION_REQUEST_BYTES} byte bound"
        )
    return {
        "bundle_json": bundle_bytes.decode("ascii"),
        "expected_bundle_digest": carried,
        "expected_request_json": request_bytes.decode("ascii"),
        "simulation_id": bundle["simulation_id"],
        "source_digest": "sha256:" + hashlib.sha256(bundle_bytes).hexdigest(),
        "request_digest": _domain_digest(bound_request),
        "certificate_digest": certificate_digest,
        "domain_depth": established,
        "runtime_digest": execution["runtime_digest"],
        "bundle_bytes": len(bundle_bytes),
        "request_bytes": len(request_bytes),
    }


def _publisher_credential(credential_file: str | Path) -> str:
    token_bytes = _read_bounded_regular(credential_file, MAX_CREDENTIAL_BYTES, "publisher credential")
    try:
        token = token_bytes.decode("ascii").strip()
    except UnicodeError as exc:
        raise ClaimGardenClientError("publisher credential is malformed") from exc
    if not _TOKEN.fullmatch(token):
        raise ClaimGardenClientError("publisher credential is malformed")
    return token


def simulation_requirements(*, endpoint: str = "https://claimgarden.com",
                            transport: Transport = _default_transport) -> Mapping[str, Any]:
    """Read the target's declared simulation policy and runtime coordinates.

    Configuration only. It establishes neither checker availability nor that any
    particular bundle will be admitted.
    """
    response = _request(transport, "GET", _base_url(endpoint) + "/v1/simulations/requirements", b"")
    return _parse_claim_garden_response(response, 200)


def publish_simulation(
    bundle: str | Path | Mapping[str, Any],
    *,
    publisher_id: str,
    credential_file: str | Path,
    request: str | Path | Mapping[str, Any] | None = None,
    endpoint: str = "https://claimgarden.com",
    dry_run: bool = False,
    transport: Transport = _default_transport,
) -> Mapping[str, Any]:
    """Submit a VSTD-SIM bundle for independent replay and human review.

    Local preflight runs before any network activity:
    1. Bundle shape, execution profile and empty file list.
    2. Recomputed bundle digest matches the one the bundle carries.
    3. Bound request is the one supplied, names domain SIM and this subject.
    4. Bound certificate digest recomputes, certifies that request and passed.
    5. Established domain depth meets the hub minimum.
    6. Canonical bundle and request fit the hub's byte bounds.

    `dry_run` stops after preflight and returns what would be transmitted.
    Submission ends at pending human review; it does not establish publication.
    """
    if not isinstance(publisher_id, str) or not _PUBLISHER_ID.fullmatch(publisher_id):
        raise ClaimGardenClientError("publisher_id must be of the form publisher:sha256:<64 hex>")
    loaded = _load_simulation_bundle(bundle)
    intent: Mapping[str, Any] | None = None
    if request is not None:
        if isinstance(request, Mapping):
            intent = request
        elif isinstance(request, (str, Path)):
            path = Path(request)
            if not path.is_file():
                raise ClaimGardenClientError(f"request path does not exist: {request}")
            intent = _simulation_object(
                _read_bounded_regular(path, MAX_SIMULATION_REQUEST_BYTES, "simulation request"), str(path)
            )
        else:
            raise ClaimGardenClientError("request must be an existing path or dictionary")
    checked = _simulation_preflight(loaded, intent)

    payload = {
        "bundle_json": checked["bundle_json"],
        "expected_bundle_digest": checked["expected_bundle_digest"],
        "expected_request_json": checked["expected_request_json"],
        "publisher_id": publisher_id,
    }
    summary = {
        "result": "PREFLIGHT_PASSED",
        "simulation_id": checked["simulation_id"],
        "source_digest": checked["source_digest"],
        "bundle_digest": checked["expected_bundle_digest"],
        "request_digest": checked["request_digest"],
        "certificate_digest": checked["certificate_digest"],
        "runtime_digest": checked["runtime_digest"],
        "domain_depth": checked["domain_depth"],
        "bundle_bytes": checked["bundle_bytes"],
        "request_bytes": checked["request_bytes"],
        "publisher_id": publisher_id,
    }
    if dry_run:
        return {
            **summary,
            "endpoint": _base_url(endpoint) + "/v1/simulations/publish",
            "transport_performed": False,
            "state": "NOT_SUBMITTED",
            "publication_gate": "HUMAN_REVIEW_REQUIRED",
            "publication": "NOT_ESTABLISHED",
            "backend_replay": "NOT_PERFORMED",
        }

    token = _publisher_credential(credential_file)
    response = _request(transport, "POST", _base_url(endpoint) + "/v1/simulations/publish",
                        payload, token=token)
    parsed = _parse_claim_garden_response(response, 201)
    if parsed.get("schema_version") != "CLAIM-GARDEN-SIMULATION-SUBMISSION-1":
        raise ClaimGardenClientError("Claim Garden simulation submission response is invalid")
    if parsed.get("source_digest") != checked["source_digest"]:
        raise ClaimGardenClientError("Claim Garden acknowledged a different bundle than the one submitted")
    if parsed.get("bundle_digest") != checked["expected_bundle_digest"]:
        raise ClaimGardenClientError("Claim Garden acknowledged a different bundle digest")
    if parsed.get("publisher_id") != publisher_id:
        raise ClaimGardenClientError("Claim Garden attributed the submission to a different publisher")
    return {
        **summary,
        "result": "SUBMITTED",
        "state": parsed.get("state", "PENDING_REVIEW"),
        "review_digest": parsed.get("review_digest"),
        "policy_digest": parsed.get("policy_digest"),
        "checker_coordinate": parsed.get("checker_coordinate"),
        "backend_runtime_digest": parsed.get("runtime_digest"),
        "publication_gate": parsed.get("publication_gate", "HUMAN_REVIEW_REQUIRED"),
        "transport_performed": True,
        "backend_replay": "PASS",
        "publication": "NOT_ESTABLISHED",
    }


def simulation_catalog(*, endpoint: str = "https://claimgarden.com", after: str | None = None,
                       transport: Transport = _default_transport) -> Mapping[str, Any]:
    """List published simulations. Metadata only; each detail read rechecks bytes."""
    url = _base_url(endpoint) + "/v1/simulations"
    if after is not None:
        if not _DIGEST.fullmatch(after):
            raise ClaimGardenClientError("catalog cursor must be a sha256 digest reference")
        url += "?after=" + urllib.parse.quote(after, safe="")
    return _parse_claim_garden_response(_request(transport, "GET", url, b""), 200)


def fetch_simulation(source_digest: str, *, endpoint: str = "https://claimgarden.com",
                     transport: Transport = _default_transport) -> Mapping[str, Any]:
    """Read one published simulation, rechecked by the hub at read time."""
    if not isinstance(source_digest, str) or not _DIGEST.fullmatch(source_digest):
        raise ClaimGardenClientError("source digest must be of the form sha256:<64 hex>")
    url = _base_url(endpoint) + "/v1/simulations/" + urllib.parse.quote(source_digest, safe="")
    parsed = _parse_claim_garden_response(_request(transport, "GET", url, b""), 200)
    if parsed.get("source_digest") != source_digest:
        raise ClaimGardenClientError("Claim Garden returned a different simulation than the one requested")
    return parsed


__all__ = [
    "ClaimGardenClientError",
    "SIMULATION_BUNDLE_SCHEMA",
    "SIMULATION_MINIMUM_DEPTH",
    "SIMULATION_PROFILE",
    "TransportRequest",
    "TransportResponse",
    "fetch_simulation",
    "publish_claim",
    "publish_simulation",
    "register_publisher",
    "simulation_catalog",
    "simulation_requirements",
    "submit_candidate",
]

