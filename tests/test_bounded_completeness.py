"""Adversarial bounded-completeness tests for Verifier Standard (VSTD).

JavaScript Object Notation (JSON), Secure Hash Algorithm 256-bit (SHA-256), and
identifier (ID) records here establish only finite, externally grounded disposition coverage.
"""

from __future__ import annotations

import json

import pytest

from verifier.interoperability import bounded_completeness as completeness
from verifier.interoperability import source_grounding as grounding


VOCABULARY_DIGEST = "sha256:" + "a" * 64
PRODUCER = "test:bounded-completeness-source-producer@0.1"


def _grounding(
    source: bytes,
    *,
    path: list[str],
    expected: object,
    proposition_id: str,
    evidence: dict[str, bytes],
) -> dict[str, str]:
    source_value = json.loads(source)
    declaration_value = {
        "assumptions": ["source uses the declared bounded vocabulary"],
        "certificate": {
            "certificate_kind": "DERIVATION",
            "digest": "sha256:" + "0" * 64,
            "size_bytes": 0,
        },
        "declarer_coordinate": "test:bounded-completeness-declarer@0.1",
        "ground_proposition": {
            "expected": expected,
            "path": path,
            "predicate": "JSON_POINTER_EQUALS",
            "proposition_id": proposition_id,
        },
        "interpretation": {
            "checker_coordinate": grounding.current_checker_coordinate().to_dict(),
            "mechanism_id": grounding.MECHANISM_ID,
            "mechanism_profile_digest": grounding.source_grounding_mechanism_profile_digest(),
            "profile_id": grounding.INTERPRETATION_PROFILE,
        },
        "schema_version": grounding.DECLARATION_SCHEMA,
        "semantic_frame": {
            "facets": sorted(source_value),
            "frame_id": "CANONICAL-JSON-OBJECT-0.1",
            "proposition_language": "CANONICAL_JSON_OBJECT",
            "vocabulary_digest": VOCABULARY_DIGEST,
        },
        "source": {
            "digest": grounding.digest_bytes(source),
            "size_bytes": len(source),
        },
    }
    provisional = grounding.decode_source_grounding_declaration(
        grounding.canonical_bytes(declaration_value)
    )
    certificate = grounding.expected_source_grounding_certificate(
        provisional, source, PRODUCER
    )
    declaration_value["certificate"] = {
        "certificate_kind": "DERIVATION",
        "digest": grounding.digest_bytes(certificate),
        "size_bytes": len(certificate),
    }
    declaration = grounding.canonical_bytes(declaration_value)
    grounding_evidence = {
        grounding.digest_bytes(source): source,
        grounding.digest_bytes(certificate): certificate,
    }
    receipt = grounding.build_source_grounding_receipt(
        declaration, grounding_evidence
    )
    declaration_digest = grounding.digest_bytes(declaration)
    receipt_digest = grounding.digest_bytes(receipt)
    evidence.update(grounding_evidence)
    evidence[declaration_digest] = declaration
    evidence[receipt_digest] = receipt
    ground_proposition_digest = grounding.digest_bytes(
        grounding.canonical_bytes(provisional.ground_proposition.to_dict())
    )
    return {
        "declaration_digest": declaration_digest,
        "ground_proposition_digest": ground_proposition_digest,
        "receipt_digest": receipt_digest,
        "source_digest": grounding.digest_bytes(source),
    }


def _fixture(
    *,
    omitted_member: str | None = None,
    profile_id: str = completeness.PROFILE_ID,
) -> tuple[bytes, dict[str, bytes], dict[str, dict[str, str]]]:
    evidence: dict[str, bytes] = {}
    first_source = grounding.canonical_bytes({"value": "ready"})
    second_source = grounding.canonical_bytes({"value": "stopped"})
    first = _grounding(
        first_source,
        path=["value"],
        expected="ready",
        proposition_id="first-is-ready",
        evidence=evidence,
    )
    second = _grounding(
        second_source,
        path=["value"],
        expected="ready",
        proposition_id="second-is-ready",
        evidence=evidence,
    )
    references = {"first": first, "second": second}
    denominator = completeness.canonical_bytes(
        {
            "members": [
                {
                    "ground_proposition_digest": references[name]["ground_proposition_digest"],
                    "grounding_declaration_digest": references[name]["declaration_digest"],
                    "member_id": name,
                }
                for name in ("first", "second")
            ],
            "profile_id": profile_id,
            "schema_version": completeness.DENOMINATOR_SCHEMA,
            "subject_id": "test:finite-verification-surface",
        }
    )
    denominator_grounding = _grounding(
        denominator,
        path=["profile_id"],
        expected=profile_id,
        proposition_id="denominator-has-declared-profile",
        evidence=evidence,
    )
    observations = completeness.canonical_bytes(
        {
            "denominator_digest": completeness.digest_bytes(denominator),
            "members": [
                {
                    "grounding_declaration_digest": references[name]["declaration_digest"],
                    "grounding_receipt_digest": references[name]["receipt_digest"],
                    "member_id": name,
                }
                for name in ("first", "second")
                if name != omitted_member
            ],
            "procedure_id": "source-grounding-replay-v1",
            "profile_id": profile_id,
            "schema_version": completeness.OBSERVATIONS_SCHEMA,
        }
    )
    evidence[completeness.digest_bytes(denominator)] = denominator
    evidence[completeness.digest_bytes(observations)] = observations
    declaration = completeness.canonical_bytes(
        {
            "declarer_coordinate": "test:bounded-completeness-declarer@0.1",
            "denominator": {
                "digest": completeness.digest_bytes(denominator),
                "size_bytes": len(denominator),
            },
            "denominator_grounding": {
                "declaration_digest": denominator_grounding["declaration_digest"],
                "ground_proposition_digest": denominator_grounding[
                    "ground_proposition_digest"
                ],
                "receipt_digest": denominator_grounding["receipt_digest"],
            },
            "observations": {
                "digest": completeness.digest_bytes(observations),
                "size_bytes": len(observations),
            },
            "profile_id": profile_id,
            "schema_version": completeness.DECLARATION_SCHEMA,
        }
    )
    references["denominator"] = denominator_grounding
    return declaration, evidence, references


def test_decisive_established_and_refuted_members_complete_the_finite_surface() -> None:
    declaration, evidence, _references = _fixture()

    receipt = completeness.assess_bounded_completeness(declaration, evidence)

    assert receipt.result is completeness.CompletenessResult.COMPLETE
    assert [item.grounding_result for item in receipt.member_assessments] == [
        "ESTABLISHED",
        "REFUTED",
    ]
    assert {item.disposition for item in receipt.member_assessments} == {"DISPOSED"}
    assert dict(receipt.effectiveness)["termination"] == "TERMINATED"
    assert "ABSOLUTE_UNIVERSE_NOT_ESTABLISHED" in receipt.residual_obligations


def test_missing_denominator_member_observation_is_incomplete() -> None:
    declaration, evidence, _references = _fixture(omitted_member="second")

    receipt = completeness.assess_bounded_completeness(declaration, evidence)

    assert receipt.result is completeness.CompletenessResult.INCOMPLETE
    assert dict(receipt.checks)["member_binding"] == "INCOMPLETE"
    assert receipt.member_assessments[1].disposition == "NOT_CHECKED"


def test_missing_member_receipt_cannot_be_counted_as_a_disposition() -> None:
    declaration, evidence, references = _fixture()
    evidence.pop(references["second"]["receipt_digest"])

    receipt = completeness.assess_bounded_completeness(declaration, evidence)

    assert receipt.result is completeness.CompletenessResult.INCOMPLETE
    assert receipt.member_assessments[1].grounding_result == "UNKNOWN"
    assert "GROUNDING_BYTES_MISSING" in receipt.reason_codes


def test_missing_external_denominator_grounding_keeps_scope_unknown() -> None:
    declaration, evidence, references = _fixture()
    evidence.pop(references["denominator"]["receipt_digest"])

    receipt = completeness.assess_bounded_completeness(declaration, evidence)

    assert receipt.result is completeness.CompletenessResult.UNKNOWN
    assert dict(receipt.checks)["denominator_grounding"] == "UNKNOWN"


def test_substituted_member_source_is_invalid() -> None:
    declaration, evidence, references = _fixture()
    evidence[references["first"]["source_digest"]] += b" "

    receipt = completeness.assess_bounded_completeness(declaration, evidence)

    assert receipt.result is completeness.CompletenessResult.INVALID
    assert receipt.member_assessments[0].grounding_result == "INVALID"


def test_observation_cannot_substitute_another_members_declaration() -> None:
    declaration, evidence, references = _fixture()
    record = json.loads(evidence[json.loads(declaration)["observations"]["digest"]])
    record["members"][0]["grounding_declaration_digest"] = references["second"][
        "declaration_digest"
    ]
    observations = completeness.canonical_bytes(record)
    declaration_value = json.loads(declaration)
    old_digest = declaration_value["observations"]["digest"]
    evidence.pop(old_digest)
    declaration_value["observations"] = {
        "digest": completeness.digest_bytes(observations),
        "size_bytes": len(observations),
    }
    evidence[completeness.digest_bytes(observations)] = observations

    receipt = completeness.assess_bounded_completeness(
        completeness.canonical_bytes(declaration_value), evidence
    )

    assert receipt.result is completeness.CompletenessResult.INVALID
    assert receipt.member_assessments[0].disposition == "INVALID"


def test_unsupported_profile_remains_unknown_even_with_exact_bytes() -> None:
    declaration, evidence, _references = _fixture(profile_id="unregistered-profile")

    receipt = completeness.assess_bounded_completeness(declaration, evidence)

    assert receipt.result is completeness.CompletenessResult.UNKNOWN
    assert "PROFILE_UNSUPPORTED" in receipt.reason_codes


def test_evidence_budget_exhaustion_is_unknown_not_complete(monkeypatch: pytest.MonkeyPatch) -> None:
    declaration, evidence, _references = _fixture()
    monkeypatch.setattr(completeness, "MAX_EVIDENCE_BYTES", 100)

    receipt = completeness.assess_bounded_completeness(declaration, evidence)

    assert receipt.result is completeness.CompletenessResult.UNKNOWN
    assert "LIMIT" in dict(receipt.checks).values() or "EVIDENCE_BUDGET_EXHAUSTED" in receipt.reason_codes


def test_denominator_member_bound_is_enforced_before_assessment() -> None:
    members = [
        {
            "ground_proposition_digest": f"sha256:{index:064x}",
            "grounding_declaration_digest": f"sha256:{index + 1000:064x}",
            "member_id": f"member-{index:03d}",
        }
        for index in range(completeness.MAX_MEMBERS + 1)
    ]
    data = completeness.canonical_bytes(
        {
            "members": members,
            "profile_id": completeness.PROFILE_ID,
            "schema_version": completeness.DENOMINATOR_SCHEMA,
            "subject_id": "over-limit",
        }
    )

    with pytest.raises(completeness.BoundedCompletenessError):
        completeness._denominator(data)


def test_noncanonical_or_extended_declarations_fail_closed() -> None:
    declaration, _evidence, _references = _fixture()
    with pytest.raises(completeness.BoundedCompletenessError):
        completeness.decode_bounded_completeness_declaration(declaration + b" ")
    extended = json.loads(declaration)
    extended["asserted_complete"] = True
    with pytest.raises(completeness.BoundedCompletenessError):
        completeness.decode_bounded_completeness_declaration(
            completeness.canonical_bytes(extended)
        )


def test_receipt_recheck_rejects_a_relabelled_result() -> None:
    declaration, evidence, _references = _fixture()
    receipt = completeness.build_bounded_completeness_receipt(declaration, evidence)
    forged = json.loads(receipt)
    forged["result"] = "INCOMPLETE"

    with pytest.raises(completeness.BoundedCompletenessError):
        completeness.recheck_bounded_completeness_receipt(
            declaration, completeness.canonical_bytes(forged), evidence
        )


def test_receipt_round_trip_is_exact_and_deterministic() -> None:
    declaration, evidence, _references = _fixture()
    first = completeness.build_bounded_completeness_receipt(declaration, evidence)
    second = completeness.build_bounded_completeness_receipt(
        declaration, dict(reversed(list(evidence.items())))
    )

    assert first == second
    assert completeness.recheck_bounded_completeness_receipt(
        declaration, first, evidence
    ).result is completeness.CompletenessResult.COMPLETE
