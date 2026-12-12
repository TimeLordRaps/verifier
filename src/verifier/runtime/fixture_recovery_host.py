"""Host observations for two separately authorized private publication operations."""
import hashlib
import hmac
import secrets
from verifier.runtime import fixture_corpus_execution as adapter
from verifier.runtime import fixture_recovery_journal as journal
from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest
from verifier.core import owned_process


_PARENT_SEAL_KEY = secrets.token_bytes(32)


def _parent_seal(receipt):
    return hmac.new(_PARENT_SEAL_KEY, canonical_bytes(receipt), hashlib.sha256).hexdigest()


def _grant(snapshot, item, pins, phase):
    from verifier.runtime.fixture_recovery_inputs import historical_source_archive
    snapshot.read({"path": "src/verifier/profiles/packaging-current-owner-fixture-inputs-1.json", "sha256": "sha256:12d228db873d9106729e24dd58530215bd4a9c07a75d3930417134eb86c9f929"})
    historical_source_archive()
    host = snapshot.host_worker_authority
    if host is None:
        raise OSError("PACKAGE_FIXTURE_HOST_AUTHORITY_REQUIRED")
    verifier = next((obj for obj in snapshot.objects if obj.object_id == host.verifier_id), None)
    if verifier is None or host.exchange is not snapshot.worker_exchange_authority:
        raise ValueError("PACKAGE_FIXTURE_CALLER_SCOPE_DIFFERS")
    result = host.fixture_phase_grant(verifier, snapshot.objects, item, pins["runtime/" + adapter.WORKER], phase)
    if result["status"] == "UNKNOWN":
        raise OSError("PACKAGE_FIXTURE_PHASE_AUTHORITY_UNKNOWN")
    if result["status"] != "PASS":
        raise ValueError("PACKAGE_FIXTURE_PHASE_AUTHORITY_REFUSED")
    return result


def _consecutive(first, second, *, same_phase=True):
    if (first["evaluation_time"] > second["evaluation_time"] or first["parent_digest"] != second["parent_digest"]
            or (same_phase and first["grant_digest"] != second["grant_digest"])):
        raise OSError("PACKAGE_FIXTURE_PHASE_AUTHORITY_CHANGED")


def prepare(snapshot, item, pins, request, directory, command, parameters):
    from verifier.runtime.package_execution import _run_package_worker
    from verifier.runtime.fixture_recovery_inputs import stage

    _grant(snapshot, item, pins, "prepare")
    root, before = stage(snapshot, item, directory, request)
    (directory / "phase").write_bytes(b"prepare")
    dispatch = _grant(snapshot, item, pins, "prepare")
    result = _run_package_worker(command, parameters, directory)
    if (result.status != owned_process.STATUS_EXITED or result.cleanup != owned_process.CLEANUP_CONFIRMED
            or not result.streams_complete or result.returncode != 23 or result.stdout or result.stderr):
        raise OSError("PACKAGE_FIXTURE_PREPARATION_UNAVAILABLE")
    accepted = _grant(snapshot, item, pins, "prepare")
    _consecutive(dispatch, accepted)
    path, prepared = journal.read_prepared(root, directory / "journal", request, before)
    (directory / "phase").write_bytes(b"recover")
    recovery = _grant(snapshot, item, pins, "recover")
    _consecutive(accepted, recovery, same_phase=False)
    return root, before, path, prepared, dispatch, accepted, recovery


def accept(snapshot, item, pins, request, state, report):
    from verifier.runtime import package_manifest_refresh as refresh
    root, before, path, prepared, first, second, third = state
    fourth = _grant(snapshot, item, pins, "recover")
    _consecutive(third, fourth)
    if report["request"] != request:
        raise ValueError("PACKAGE_FIXTURE_RECOVERY_REQUEST_DIFFERS")
    recovered = journal.read_committed(path, request, prepared, root, before, report["observations"])
    if refresh._source_coordinate(root)[0] != prepared["source_census"]:
        raise OSError("PACKAGE_FIXTURE_SOURCE_CHANGED")
    receipt = {"report_digest": value_digest(report),
        "journal": recovered, "authority": {"prepare": [first, second], "recover": [third, fourth]}}
    snapshot.fixture_phase_receipts[item.object_id] = {"receipt": receipt, "seal": _parent_seal(receipt)}


def verify(snapshot, item, pins, report):
    entry = snapshot.fixture_phase_receipts.get(item.object_id)
    if not isinstance(entry, dict) or set(entry) != {"receipt", "seal"} or type(entry["seal"]) is not str:
        raise OSError("PACKAGE_FIXTURE_PARENT_OBSERVATION_UNAVAILABLE")
    result = entry["receipt"]
    if not hmac.compare_digest(_parent_seal(result), entry["seal"]) or result["report_digest"] != value_digest(report):
        raise OSError("PACKAGE_FIXTURE_PARENT_OBSERVATION_UNAVAILABLE")
    for phase in ("prepare", "recover"):
        _consecutive(result["authority"][phase][1], _grant(snapshot, item, pins, phase))
    return result
