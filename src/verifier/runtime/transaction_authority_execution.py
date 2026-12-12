"""Fresh keyed request authorization for the registered in-memory transaction coordinator."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile

ADAPTER = "verifier-transaction-coordinator-authority-1"
IMPLEMENTATION = "src/verifier/runtime/transaction_execution.py"
WORKER = "transaction_authority_execution.py"
REQUEST_SCHEMA = ADAPTER + "-request"
OBSERVATION_SCHEMA = ADAPTER + "-observations"
BOUNDARY = (
    "Only the named in-process key and canonical request body are authenticated. "
    "External identity, delegated authority and settlement remain unestablished."
)
DECLARED_AUTHORIZATION = (
    "A keyed tag from a named authorizer over the canonical request body; the key registry is in process, "
    "so real authorizer identity is not established."
)
COORDINATE = "TRANSACTION-1.5"


def catalog():
    from verifier.runtime.tier_zero_profile import value_digest

    claim = (
        "The coordinator prepares the correctly tagged request, refuses a wrong key, "
        "unknown authorizer, substituted effect or operation, and preserves both "
        "resources and its journal on those refusals."
    )
    return [{
        "coordinate": COORDINATE, "obligation_id": COORDINATE + "-keyed-request-authority",
        "obligation_name": "Keyed request authority", "object_kind": "TRANSACTION", "tier": 1,
        "reason": "Bind the exact proposed effects and operation to the selected in-process key.",
        "exact_claim": claim, "semantic_version": ADAPTER,
        "proposition_digest": value_digest({"coordinate": COORDINATE, "claim": claim, "boundary": BOUNDARY}),
        "checking_mechanism": "verifier.runtime.transaction_authority_execution.evaluate",
        "scope": "in_memory_coordinator_keyed_request_authority", "adapter": ADAPTER,
    }]


def check_observations(coordinate, observed):
    from verifier.runtime import transaction_execution

    # The in-model observation oracle uses its auxiliary coordinate. Its exact
    # expected cases include each refused substitution and a subsequent valid prepare.
    return coordinate == COORDINATE and transaction_execution.check_observations(
        "TRANSACTION-1.1", observed
    )


def _execute(snapshot, item, selection):
    from verifier.runtime.package_execution import execute_bound

    return execute_bound(snapshot, item, selection)


def evaluate(snapshot, item, route):
    from verifier.runtime.package_execution import evaluate_selected

    return evaluate_selected(snapshot, item, route)


def main():
    data = sys.stdin.buffer.read(16385)
    if len(data) > 16384:
        raise ValueError("Coordinator worker request exceeds size limit")
    request = json.loads(data)
    if (type(request) is not dict
            or set(request) != {"schema_version", "nonce", "object_id", "object_digest", "collection_digest"}
            or request["schema_version"] != REQUEST_SCHEMA
            or any(type(value) is not str or not 1 <= len(value) <= 256 for value in request.values())):
        raise ValueError("Invalid coordinator worker request")
    with tempfile.TemporaryDirectory() as temporary:
        sys.pycache_prefix = str(Path(temporary) / "bytecode")
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        from verifier.runtime.local_ledger_worker import source_pins

        before = source_pins()
        from verifier.runtime import transaction_execution

        observed = transaction_execution.observe()
        if before != source_pins():
            raise ValueError("Coordinator worker source changed")
        result = {"schema_version": OBSERVATION_SCHEMA, "request": request,
                  "source_pins": before, "observations": observed}
        print(json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
