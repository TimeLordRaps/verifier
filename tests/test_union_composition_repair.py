from __future__ import annotations

import dataclasses
from copy import deepcopy

from verifier.runtime import core_application_authority as binding
import pytest
import test_application_authority_binding as owner


def _reselect(inputs, claim, profile, authority, contributions):
    union_bytes = owner.cb(authority)
    contribution_bytes = owner.cb(contributions)
    profile["union_authority_digest"] = owner.digest(union_bytes)
    profile["union_contributions_digest"] = owner.digest(contribution_bytes)
    profile_bytes = owner.cb(profile)
    claim["authority_profile_digest"] = owner.digest(profile_bytes)
    inputs["host_selection"] = dataclasses.replace(
        inputs["host_selection"],
        profile_bytes=profile_bytes,
        expected_profile_digest=owner.digest(profile_bytes),
        union_authority_bytes=union_bytes,
        expected_union_authority_digest=owner.digest(union_bytes),
        union_contributions_bytes=contribution_bytes,
        expected_union_contributions_digest=owner.digest(contribution_bytes),
    )
    inputs["applicability_claim_bytes"] = owner.cb(claim)


def test_exactly_reselected_invalid_union_dependency_fails_binding():
    inputs, _, claim, profile, authority = owner.fixture()
    contributions = binding._decode_list(
        inputs["host_selection"].union_contributions_bytes, "test")
    dependency = authority["families"][0]["dependency_selection"]
    dependency["status"] = "PASS"
    dependency["producer_source_coordinate_digest"] = "sha256:" + "0" * 64
    contributions[0]["dependency_binding"] = deepcopy(dependency)
    _reselect(inputs, claim, profile, authority, contributions)

    report = binding.assess_application_authority_binding(**inputs)

    assert report["status"] == "FAIL"
    assert report["binding_status"] == "FAIL"
    assert "UNION_VALIDATION_FAILED" in report["blockers"]
    assert "UNSUPPORTED_COMPLETENESS_ASSERTION" in report["union_validation"]["issue_codes"]
    assert "DEPENDENCY_COORDINATE_MISMATCH" in report["union_validation"]["issue_codes"]


def test_reselected_missing_contribution_snapshot_fails_union_coverage():
    inputs, _, claim, profile, authority = owner.fixture()
    _reselect(inputs, claim, profile, authority, [])

    report = binding.assess_application_authority_binding(**inputs)

    assert report["status"] == "FAIL"
    assert "UNION_VALIDATION_FAILED" in report["blockers"]
    assert report["union_validation"]["candidate_coverage"] == "MISMATCH"


@pytest.mark.parametrize(("profile_field", "host_field", "observed_field", "blocker"), (
    ("application_mechanism_digest", "expected_application_mechanism_digest",
     "observed_application_mechanism_digest", "APPLICATION_MECHANISM_DIFFERS"),
    ("compiler_mechanism_digest", "expected_compiler_mechanism_digest",
     "observed_compiler_mechanism_digest", "COMPILER_MECHANISM_DIFFERS"),
    ("union_validator_digest", "expected_union_validator_digest",
     "observed_union_validator_digest", "UNION_VALIDATOR_DIFFERS"),
))
def test_self_consistent_caller_mechanism_reselection_cannot_replace_installed_source(
        profile_field, host_field, observed_field, blocker):
    inputs, _, claim, profile, authority = owner.fixture()
    fake = "sha256:" + "0" * 64
    profile[profile_field] = fake
    profile_bytes = owner.cb(profile)
    claim["authority_profile_digest"] = owner.digest(profile_bytes)
    inputs["host_selection"] = dataclasses.replace(
        inputs["host_selection"], profile_bytes=profile_bytes,
        expected_profile_digest=owner.digest(profile_bytes), **{host_field: fake})
    inputs["applicability_claim_bytes"] = owner.cb(claim)
    inputs[observed_field] = fake

    report = binding.assess_application_authority_binding(**inputs)

    assert report["status"] == "FAIL"
    assert blocker in report["blockers"]
