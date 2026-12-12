"""Kernel checks for one parent-inscribed, scope-bound delegation."""

import hashlib

import pytest

from verifier.core import artifact_delegation as delegation
from verifier.core.certificate import canonical_bytes


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


@pytest.fixture
def evidence():
    grant = {"subject_digest": digest(b"worker"), "operation": "ledger.append",
             "target_digest": digest(b"ledger")}
    parent = canonical_bytes({"schema_version": delegation.PARENT_SCHEMA, "grants": [grant]})
    lifecycle = {"schema_version": delegation.LIFECYCLE_SCHEMA, "parent_digest": digest(parent),
                 "valid_from": 5, "valid_until": 9, "revoked_grant_digests": []}
    return grant, parent, lifecycle


def check(grant, parent, lifecycle, **overrides):
    snapshot = canonical_bytes(lifecycle)
    params = {**grant, "expected_parent_digest": digest(parent),
              "expected_lifecycle_digest": digest(snapshot), "evaluation_time": 5, **overrides}
    return delegation.verify_artifact_delegation(parent, snapshot, **params)


@pytest.mark.parametrize("name,value", [
    ("operation", "ledger.delete"), ("target_digest", digest(b"substitute-ledger")),
    ("subject_digest", digest(b"substitute-worker")),
])
def test_substitution_refuted_by_bound_kernel(evidence, name, value):
    original = check(*evidence)
    changed = check(*evidence, **{name: value})
    assert original["status"] == "PASS"
    assert changed["status"] == "FAIL"
    assert original["binding_digest"] != changed["binding_digest"]
    assert original["certificate_digest"] != changed["certificate_digest"]


def test_current_revocation_and_replay(evidence):
    grant, parent, active = evidence
    revoked = {**active, "revoked_grant_digests": [digest(canonical_bytes(grant))]}
    before = check(grant, parent, active)
    after = check(grant, parent, revoked)
    assert before["status"] == "PASS"
    assert after["status"] == "FAIL"
    assert after["parent_digest"] == before["parent_digest"]
    assert after["certificate_digest"] != before["certificate_digest"]
    assert check(grant, parent, active, expected_lifecycle_digest=after["lifecycle_digest"])["status"] == "FAIL"
    assert check(grant, parent, {**active, "revoked_grant_digests": [digest(b"another grant")]})["status"] == "PASS"


def test_parent_substitution_and_lifecycle_cross_binding(evidence):
    grant, parent, lifecycle = evidence
    replaced = canonical_bytes({"schema_version": delegation.PARENT_SCHEMA, "grants": []})
    assert check(grant, replaced, lifecycle, expected_parent_digest=digest(parent))["status"] == "FAIL"
    assert check(grant, replaced, lifecycle)["status"] == "FAIL"
    assert check(*evidence, expected_parent_digest=None)["status"] == "UNKNOWN"


@pytest.mark.parametrize("observed", [4, 9, True])
def test_currentness_requires_covered_host_time(evidence, observed):
    assert check(*evidence, evaluation_time=observed)["status"] == "UNKNOWN"


def test_ambiguous_or_unrecognized_evidence_fail_closed(evidence):
    grant, parent, lifecycle = evidence
    duplicate = parent.replace(b'"grants":', b'"grants":[],"grants":')
    assert check(grant, duplicate, lifecycle)["status"] == "FAIL"
    assert check(grant, parent, {**lifecycle, "revoked_grant_digests": "none"})["status"] == "FAIL"


def test_kernel_refusal_never_yields_authority(evidence, monkeypatch):
    def refuse(*args, **kwargs):
        return delegation.kernel.KernelResult(delegation.kernel.KernelOutcome.REFUSED, None, 0, 0, None, "unavailable")

    monkeypatch.setattr(delegation.kernel, "check", refuse)
    assert check(*evidence)["status"] == "UNKNOWN"
