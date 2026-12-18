"""Commissioned recovery of a single selected historical fixture in a private registry."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile

ADAPTER = "verifier-fixture-corpus-recovery-1"
WORKER = "fixture_corpus_execution.py"
OWNER = "vstd-test-owner-source-review-corpus"
IMPLEMENTATION = "tests/fixtures/packaging_current_owner_review/provenance.json"
REQUEST_SCHEMA = ADAPTER + "-request"
OBSERVATION_SCHEMA = ADAPTER + "-observations"
WORKER_TIMEOUT_SECONDS = 90
COORDINATE = "TRANSACTION-2.5"
BOUNDARY = "One explicitly commissioned local fixture publication and its recovery. External publication, power-loss durability, external authority and eventual recovery remain unestablished."


def catalog():
    from verifier.runtime.tier_zero_profile import value_digest

    claim = "Under separate host phase grants, a fresh worker recovers the private registry transition identified by the prepared journal observed after the first process exits."
    return [{"coordinate": COORDINATE, "obligation_id": COORDINATE + "-fixture-publication-recovery",
             "obligation_name": "Commissioned private fixture publication and recovery", "object_kind": "TRANSACTION",
             "tier": 2, "reason": claim, "exact_claim": claim + " " + BOUNDARY, "semantic_version": ADAPTER,
             "proposition_digest": value_digest([COORDINATE, claim, BOUNDARY]),
             "checking_mechanism": "verifier.runtime.fixture_corpus_execution.evaluate",
             "scope": "fixture_publication_recovery", "adapter": ADAPTER}]


def owned_records():
    from verifier.runtime.package_semantic_review_partitions import FIXTURE_CORPUS_REVIEW_SOURCE_DIGESTS
    return dict(FIXTURE_CORPUS_REVIEW_SOURCE_DIGESTS)


def check_observations(coordinate, observed):
    return (coordinate == COORDINATE and type(observed) is dict
            and observed == {"status": "UNKNOWN", "fulfillment": "NOT_ESTABLISHED",
                             "manifest_write_status": "WRITTEN"})


def _execute(snapshot, item, selection):
    from verifier.runtime.package_execution import execute_bound
    return execute_bound(snapshot, item, selection)


def evaluate(snapshot, item, route):
    from verifier.runtime.package_execution import evaluate_selected
    return evaluate_selected(snapshot, item, route)


def main():
    import os
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from verifier.core.receipt import strict_json_loads
    from verifier.runtime import package_manifest_refresh as refresh
    from verifier.runtime.local_ledger_worker import source_pins
    from verifier.runtime.tier_zero_profile import canonical_bytes

    directory = Path(tempfile.gettempdir()).resolve(strict=True)
    subject = directory / "subject"
    wire = sys.stdin.buffer.read(16385)
    request = strict_json_loads(wire.decode())
    if (len(wire) > 16384 or canonical_bytes(request) != wire or request.get("schema_version") != REQUEST_SCHEMA
            or request.get("object_id") != OWNER or (subject / "fixture-commission.json").read_bytes() != refresh._canonical(request)):
        raise ValueError("PACKAGE_FIXTURE_WORKER_REQUEST_DIFFERS")
    pins = source_pins()
    phase = (directory / "phase").read_bytes()
    if phase == b"prepare":
        exclusive = refresh._exclusive_or_equal
        def interrupt_prepared(path, payload):
            exclusive(path, payload)
            if path.name == "prepared.json":
                os._exit(23)
        refresh._exclusive_or_equal = interrupt_prepared
    elif phase != b"recover":
        raise ValueError("PACKAGE_FIXTURE_WORKER_PHASE_DIFFERS")
    result = refresh.review_packaging_current_owner_source(subject, mode="auto", journal_root=directory / "journal")
    if phase != b"recover" or source_pins() != pins:
        raise ValueError("PACKAGE_FIXTURE_WORKER_SOURCE_CHANGED")
    observed = {key: result[key] for key in ("status", "fulfillment", "manifest_write_status")}
    sys.stdout.buffer.write(canonical_bytes({"schema_version": OBSERVATION_SCHEMA, "request": request,
                                             "source_pins": pins, "observations": observed}))


if __name__ == "__main__":
    main()
