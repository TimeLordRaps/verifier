"""Check one exact artifact-inscribed delegation against a selected lifecycle snapshot.

Integer times are seconds since the Unix epoch. Digests use Secure Hash Algorithm
256-bit (SHA-256). The caller supplies independently selected parent and current
snapshot coordinates, the actual action, and its observed time. A retained result
is historical evidence only. Present authority requires a fresh selection and replay.
"""

from __future__ import annotations

import hashlib
import re

from typing import Any

from . import kernel
from .certificate import (
    CertificateHeader, ClaimBinding, ClaimCoordinate, ClauseGrounding, CostTier,
    DecisionBlock, DecisionCertificate, EncodingRule, GroundedFact, Grounding,
    PropagationStep, ResourceBounds, UnitPropagationProof, VariableGrounding,
    Verdict, canonical_bytes,
)
from .receipt import strict_json_loads


PARENT_SCHEMA = "vstd-artifact-authority-1"
LIFECYCLE_SCHEMA = "vstd-artifact-authority-lifecycle-1"
MAX_RECORD_BYTES = 1024 * 1024
_HASH = re.compile(r"sha256:[0-9a-f]{64}")
_GRANT_KEYS = {"subject_digest", "operation", "target_digest"}


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _is_digest(value: Any) -> bool:
    return type(value) is str and _HASH.fullmatch(value) is not None


def _is_time(value: Any) -> bool:
    return type(value) is int and 0 <= value < 2**63


def _valid_grant(grant: Any) -> bool:
    return (
        type(grant) is dict and grant.keys() == _GRANT_KEYS
        and _is_digest(grant["subject_digest"]) and _is_digest(grant["target_digest"])
        and type(grant["operation"]) is str and 0 < len(grant["operation"]) <= 256
    )


def _decode(raw: bytes, keys: set[str], schema: str) -> dict[str, Any]:
    record = strict_json_loads(raw.decode("utf-8"))
    if (type(record) is not dict or record.keys() != keys
            or record["schema_version"] != schema or canonical_bytes(record) != raw):
        raise ValueError("invalid canonical authority record")
    return record


def _check_facts(binding: ClaimBinding, facts: tuple[tuple[str, str, bool], ...]) -> tuple[str, str, str]:
    """Require each observed fact; a negative observation contradicts its required unit."""
    rules = (
        EncodingRule("affirm", ("x",), ((1, "x"),)),
        EncodingRule("deny", ("x",), ((-1, "x"),)),
    )
    variables, clauses, formula = [], [], []
    conflict = None
    for var, (subject, predicate, observed) in enumerate(facts, 1):
        variables.append(VariableGrounding(var, GroundedFact(subject, predicate, "true")))
        for polarity in (observed, True):
            index = len(formula)
            formula.append((var if polarity else -var,))
            clauses.append(ClauseGrounding(index, "affirm" if polarity else "deny",
                                          {"x": var}, {"x": subject}))
        if not observed and conflict is None:
            conflict = UnitPropagationProof((PropagationStep(index - 1, -var),), index)
    verdict = Verdict.PASS if conflict is None else Verdict.FAIL
    decision = (DecisionBlock(model={v.var: True for v in variables}) if conflict is None
                else DecisionBlock(propagation=conflict))
    certificate = DecisionCertificate(
        CertificateHeader(verdict, CostTier.UP, len(variables), len(formula), len(formula),
                          int(conflict is not None), binding.digest()),
        tuple(formula), Grounding(tuple(variables), tuple(clauses), rules), decision,
    )
    result = kernel.check(certificate, binding=binding)
    return verdict.value if result.accepted else "UNKNOWN", certificate.digest(), result.details


def verify_artifact_delegation(parent_bytes, lifecycle_bytes, *, expected_parent_digest,
                               expected_lifecycle_digest, subject_digest, operation,
                               target_digest, evaluation_time):
    """Return the kernel verdict for an exact grant, under host-selected coordinates."""
    grant = {"subject_digest": subject_digest, "operation": operation, "target_digest": target_digest}
    trace = {"parent_digest": expected_parent_digest, "lifecycle_digest": expected_lifecycle_digest,
             "grant_digest": None, "evaluation_time": evaluation_time}

    def finish(status: str, reason: str) -> dict[str, Any]:
        return {**trace, "status": status, "reason": reason}

    if not all(_is_digest(d) for d in (expected_parent_digest, expected_lifecycle_digest)):
        return finish("UNKNOWN", "missing or invalid independently selected coordinate")
    if not _valid_grant(grant) or not _is_time(evaluation_time):
        return finish("UNKNOWN", "invalid action coordinate or evaluation time")
    trace["grant_digest"] = _digest(canonical_bytes(grant))
    for raw, expected in ((parent_bytes, expected_parent_digest),
                          (lifecycle_bytes, expected_lifecycle_digest)):
        if type(raw) is not bytes or len(raw) > MAX_RECORD_BYTES:
            return finish("UNKNOWN", "authority evidence missing or exceeds checking bound")
        if _digest(raw) != expected:
            return finish("FAIL", "authority evidence differs from selected bytes")
    try:
        parent = _decode(parent_bytes, {"schema_version", "grants"}, PARENT_SCHEMA)
        life = _decode(lifecycle_bytes, {"schema_version", "parent_digest", "valid_from",
                                        "valid_until", "revoked_grant_digests"}, LIFECYCLE_SCHEMA)
    except (ValueError, RecursionError):
        return finish("FAIL", "malformed authority evidence")
    grants = parent["grants"]
    revoked = life["revoked_grant_digests"]
    start, end = life["valid_from"], life["valid_until"]
    if (type(grants) is not list or not all(_valid_grant(g) for g in grants)
            or type(revoked) is not list or not all(_is_digest(d) for d in revoked)
            or not _is_time(start) or not _is_time(end) or end <= start):
        return finish("FAIL", "malformed grants or lifecycle")
    if life["parent_digest"] != expected_parent_digest:
        return finish("FAIL", "lifecycle selected for a different parent")
    if not start <= evaluation_time < end:
        return finish("UNKNOWN", "snapshot does not cover evaluation time")

    grant_digest = trace["grant_digest"]
    facts = ((expected_parent_digest, "inscribes:" + grant_digest, grant in grants),
             (expected_lifecycle_digest, "unrevoked:" + grant_digest, grant_digest not in revoked))
    binding = ClaimBinding(
        "artifact-inscribed authority at selected snapshot",
        ClaimCoordinate(subject_digest, operation, {"target_digest": target_digest,
                                                   "evaluation_time": str(evaluation_time)}),
        expected_parent_digest, expected_lifecycle_digest, kernel.reference_descriptor(),
        ResourceBounds(5, 4, 16384),
    )
    status, certificate_digest, details = _check_facts(binding, facts)
    trace.update(binding_digest="sha256:" + binding.digest(), certificate_digest="sha256:" + certificate_digest)
    return finish(status, details)
