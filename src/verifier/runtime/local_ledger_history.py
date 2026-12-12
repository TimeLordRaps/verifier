"""Parent-commissioned, private local history probe for the installed invocation ledger.

The authority for a worker reply is independent of the authority for an append.
Uncommissioned callers retain the ordinary ledger worker observations.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from pathlib import Path

from verifier.core.artifact_delegation import MAX_RECORD_BYTES, PARENT_SCHEMA, verify_artifact_delegation
from verifier.core.receipt import strict_json_loads
from verifier.core.namespace import composition_digest
from verifier.runtime import polish_invocation_ledger as ledger
from verifier.runtime.package_instance_evidence import HostWorkerAuthority
from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest


OWNER = "vstd-invocation-ledger"
ADAPTER = "verifier-local-invocation-ledger-1"
DIRECTORY = "host-selected-local-history"
PROPOSAL = "bounded-append.json"
LEDGER_ID = "vstd:qualified-local-history"
DOMAIN = "vstd:local-append-review"
_STATUS = value_digest({"policy": "local-history-probe", "external_authentication": "NOT_ESTABLISHED"})
_SEAL_KEY = secrets.token_bytes(32)


def _selection(path):
    return ledger.IssuerLedgerSelection(str(path / "history.sqlite"), LEDGER_ID, DOMAIN, 1, True)


def append_action(verifier, item, collection):
    """Construct the exact operation the host may commission before dispatch."""
    proposal = {"schema_version": "verifier-host-local-history-1", "verifier_id": verifier.object_id,
                "verifier_digest": verifier.digest, "object_id": item.object_id, "object_digest": item.digest,
                "collection_digest": collection, "writer_digest": ledger.mechanism_digest()}
    invocation = value_digest(proposal)
    target = ledger.append_target_digest(_selection(Path(".")), invocation_id=invocation,
                                         proposal_digest=invocation, authority_status_digest=_STATUS)
    return proposal, {"subject_digest": proposal["writer_digest"], "operation": ledger.APPEND_OPERATION,
                      "target_digest": target}


def _current(snapshot, item):
    host = getattr(snapshot, "host_worker_authority", None)
    if item.object_id != OWNER or not isinstance(host, HostWorkerAuthority):
        return None
    verifier = next((obj for obj in snapshot.objects if obj.object_id == host.verifier_id), None)
    if (verifier is None or [obj for obj in snapshot.objects if obj.object_id == OWNER] != [item]
            or snapshot.collection_digest != composition_digest(snapshot.objects)):
        return None
    authority = host.bind(verifier, snapshot.collection_digest)
    if authority is not snapshot.worker_exchange_authority:
        return None
    proposal, grant = append_action(verifier, item, snapshot.collection_digest)
    # An ordinary worker-reply commission must not incur an extra lifecycle
    # lookup. This fast absence check can suppress work; only the kernel admits it.
    parent_bytes = authority.parent_bytes
    if type(parent_bytes) is not bytes or len(parent_bytes) > MAX_RECORD_BYTES:
        return None
    parent = strict_json_loads(parent_bytes.decode("utf-8"))
    if (type(parent) is not dict or parent.get("schema_version") != PARENT_SCHEMA
            or type(parent.get("grants")) is not list or grant not in parent["grants"]):
        return None
    lifecycle, lifecycle_digest, instant = authority.read_current_lifecycle()
    delegate = ledger.LedgerDelegation(authority.parent_bytes, lifecycle, authority.expected_parent_digest,
                                      lifecycle_digest)
    trace = verify_artifact_delegation(delegate.parent_bytes, delegate.lifecycle_bytes,
                                       expected_parent_digest=delegate.expected_parent_digest,
                                       expected_lifecycle_digest=lifecycle_digest,
                                       evaluation_time=instant, **grant)
    if trace["status"] != "PASS":
        return None
    return proposal, delegate, trace


def prepare(snapshot, item, directory):
    """Provision a disposable database only when the caller independently selected this append."""
    try:
        state = _current(snapshot, item)
    except (OSError, ValueError, TypeError):
        return None
    if state is None:
        return None
    proposal, delegate, trace = state
    private = directory / DIRECTORY
    private.mkdir()
    selection = _selection(private)
    ledger.provision_issuance_ledger(selection, delegation=delegate)
    return private, selection, proposal, delegate, trace


def start(snapshot, item, request, preparation):
    """Write the optional instruction only after a new check immediately before launch."""
    private, selection, proposal, earlier_policy, earlier_grant = preparation
    try:
        current = _current(snapshot, item)
    except (OSError, TypeError, ValueError):
        return None
    if current is None:
        return None
    current_proposal, policy, trace = current
    if (current_proposal != proposal or earlier_policy != policy
            or trace["evaluation_time"] < earlier_grant["evaluation_time"]):
        return None
    (private / PROPOSAL).write_bytes(canonical_bytes({
        "request_digest": value_digest(request), "proposal": proposal, "commit_time": trace["evaluation_time"],
    }))
    return private, selection, proposal, trace


def append_in_worker(directory, request):
    """Perform the selected write using only the fixed parent-provisioned local database."""
    private = directory / DIRECTORY
    if not (private / PROPOSAL).is_file():
        return None
    with (private / PROPOSAL).open("rb") as source:
        raw = source.read(4097)
    if len(raw) > 4096:
        raise ValueError("PACKAGE_LEDGER_PROBE_REQUEST_LIMIT")
    document = json.loads(raw)
    if (canonical_bytes(document) != raw or set(document) != {"request_digest", "proposal", "commit_time"}
            or document["request_digest"] != value_digest(request)
            or request["object_id"] != OWNER):
        raise ValueError("PACKAGE_LEDGER_PROBE_REQUEST_DIFFERS")
    proposal = document["proposal"]
    if (proposal["object_id"] != request["object_id"] or proposal["object_digest"] != request["object_digest"]
            or proposal["collection_digest"] != request["collection_digest"]
            or proposal["writer_digest"] != ledger.mechanism_digest()):
        raise ValueError("PACKAGE_LEDGER_PROBE_PROPOSAL_DIFFERS")
    digest = value_digest(proposal)
    return ledger.commit_issuance(canonical_bytes(proposal), expected_proposal_digest=digest,
                                  invocation_id=digest, authority_status_digest=_STATUS,
                                  commit_time=document["commit_time"], selection=_selection(private))


def _seal(body):
    return hmac.new(_SEAL_KEY, canonical_bytes(body), hashlib.sha256).hexdigest()


def accept(snapshot, item, selection, request, report, preparation):
    """Independently read the committed row before destroying its private filesystem."""
    private, selected_ledger, proposal, admitted = preparation
    if (report.get("request") != request or not private.is_dir()
            or report.get("schema_version") != "verifier-local-ledger-execution-observations-1"):
        return
    receipt = report.get("observations", {}).get("host_commissioned_append")
    if type(receipt) is not dict or receipt.get("status") != "PASS":
        return
    digest = value_digest(proposal)
    replay = ledger.recheck_issuance_commit(canonical_bytes(receipt), proposal_bytes=canonical_bytes(proposal),
                                            expected_proposal_digest=digest, selection=selected_ledger)
    if (replay.get("status") != "PASS" or replay.get("artifact_delegation") != admitted
            or receipt.get("artifact_delegation_digest") != value_digest(admitted)
            or receipt.get("invocation_id") != digest or receipt.get("authority_status_digest") != _STATUS
            or receipt.get("commit_time") != admitted["evaluation_time"]):
        return
    # Retain this historical observation even when later current authority is absent.
    body = {"object_digest": item.digest, "collection_digest": snapshot.collection_digest,
            "selection_digest": value_digest(selection), "request_digest": value_digest(request),
            "reply_digest": value_digest(report), "receipt_digest": receipt["receipt_digest"], "append_authority": admitted}
    snapshot.ledger_history_checks[item.object_id, ADAPTER] = (body, _seal(body))


def current_evidence(snapshot, item, selection, executed):
    """Check the host's current independent selection on every consumption, including cached execution."""
    record = getattr(snapshot, "ledger_history_checks", {}).get((item.object_id, ADAPTER))
    if record is None:
        return None
    body, seal = record
    if not hmac.compare_digest(_seal(body), seal):
        return None
    if (body["object_digest"] != item.digest or body["collection_digest"] != snapshot.collection_digest
            or body["selection_digest"] != value_digest(selection) or body["reply_digest"] != value_digest(executed)
            or body["request_digest"] != value_digest(executed["request"])):
        return None
    try:
        current = _current(snapshot, item)
    except (OSError, ValueError, TypeError):
        return None
    if current is None:
        return None
    historical = body["append_authority"]
    trace = current[2]
    if (trace["parent_digest"] != historical["parent_digest"] or trace["grant_digest"] != historical["grant_digest"]
            or trace["lifecycle_digest"] != historical["lifecycle_digest"]
            or trace["evaluation_time"] < historical["evaluation_time"]):
        return None
    return {**{key: body[key] for key in ("object_digest", "collection_digest", "selection_digest",
                                         "request_digest", "reply_digest", "receipt_digest")},
            "historical_kernel_binding": historical["binding_digest"], "current_parent_digest": trace["parent_digest"],
            "grant_digest": trace["grant_digest"], "operation": ledger.APPEND_OPERATION,
            "writer_digest": current[0]["writer_digest"], "lifecycle_digest": historical["lifecycle_digest"],
            "commit_evaluation_time": historical["evaluation_time"], "local_history": "READ_ONLY_REPLAYED",
            "external_host_identity": "NOT_ESTABLISHED", "physical_ledger_uniqueness": "NOT_ESTABLISHED"}
