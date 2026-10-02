"""Pending checkpoint truth never supplies promotion evidence.

Terminology: continuous integration (CI); pull request (PR). All records below are inert
unit-test fixtures; they create no hosted run, acceptance, or authorization.
"""
from __future__ import annotations

import pytest

from test_pr_description_gate import _load_gate
import test_pr_policy as fixtures


def test_exact_pending_run_is_a_valid_checkpoint_description_state() -> None:
    findings: list[str] = []
    _load_gate().check_machine_read_fields_are_parseable(
        "- Repository-check run: PENDING\n", findings)
    assert findings == []


@pytest.mark.parametrize("value", ["", "0", "pending", "PENDING — passed", "123 — completed"])
def test_malformed_checkpoint_run_field_still_fails_closed(value: str) -> None:
    findings: list[str] = []
    _load_gate().check_machine_read_fields_are_parseable(
        "- Repository-check run: " + value + "\n", findings)
    assert findings


def test_pending_checkpoint_cannot_pass_complete_promotion_policy() -> None:
    body = fixtures._body().replace(
        "- Repository-check run: " + fixtures.RUN_ID,
        "- Repository-check run: PENDING")
    with pytest.raises(fixtures._module().PullRequestPolicyError):
        fixtures._validate(body, comments=[])


@pytest.mark.parametrize("fault", ["missing", "failure", "cancelled", "timed_out", "running"])
def test_checkpoint_cannot_promote_without_completed_successful_ci(fault: str) -> None:
    run = fixtures._run()
    if fault == "missing":
        run = {}
    elif fault == "running":
        run["status"] = "in_progress"
        run["conclusion"] = None
    else:
        run["conclusion"] = fault
    body = fixtures._body()
    with pytest.raises(fixtures._module().PullRequestPolicyError,
                       match="recorded successful run"):
        fixtures._module().validate(
            fixtures._event(body), reviews=[], comments=[],
            ci_coordinate=fixtures._coordinate(), repository_run=run,
            test_evidence_manifest=fixtures._manifest())


def test_completed_ci_without_trusted_acceptance_cannot_promote() -> None:
    with pytest.raises(fixtures._module().PullRequestPolicyError,
                       match="acceptance evidence"):
        fixtures._validate(fixtures._body(), comments=[], reviews=[])
