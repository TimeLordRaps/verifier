"""Fail-closed public Statics promotion and native replay regression gates."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from verifier.runtime.public_cli import main
from verifier.runtime import core_obligation_union as binding
from verifier.runtime import self_polish_statics as statics
from verifier.runtime import self_polish_tiers as tiers
from verifier.domains.contracts import graph_statics

ROOT = Path(__file__).resolve().parents[1]
PIN = "sha256:" + "a" * 64


def _tier3_membership():
    registry, cases = statics._registry()
    row = deepcopy(registry["memberships"][0])
    return row, cases[row["obligation_id"]]


def _reseal_evidence(evidence):
    evidence["evidence_digest"] = binding.value_digest({
        key: value for key, value in evidence.items()
        if key != "evidence_digest"
    })
    return evidence


_GRAPH = "GRAPH:GRAPH-3.1"
_ACTOR = "ACTOR:ACTOR-3.3"
_MODEL_HARDWARE = "MODEL:MODEL-3.2"
_KEEP = {_GRAPH, _ACTOR, _MODEL_HARDWARE}


def _membership(result, obligation_id):
    return next(row for row in result["memberships"] if row["obligation_id"] == obligation_id)


def _statuses(result):
    return {row["obligation_id"]: row["status"] for row in result["memberships"]}


def _wrap_checker(monkeypatch, suffix, transform):
    """Let transform see one native checker's honest result, or raise in its place."""
    resolve = statics.native._resolve_mechanism

    def wrapped(root, dotted):
        function, path, digest = resolve(root, dotted)
        if not dotted.endswith(suffix):
            return function, path, digest
        original = function

        def checked(*args, **kwargs):
            return transform(original(*args, **kwargs))

        return checked, path, digest

    monkeypatch.setattr(statics.native, "_resolve_mechanism", wrapped)


def _replay_subset(monkeypatch, keep, *, review=None):
    """Replay only the kept memberships; the cases and digests stay the installed ones."""
    registry, cases = statics._registry()
    subset = deepcopy(registry)
    subset["memberships"] = [row for row in registry["memberships"] if row["obligation_id"] in keep]
    monkeypatch.setattr(statics, "_registry", lambda: (subset, cases))
    if review is not None:
        monkeypatch.setattr(statics.specimens, "installed_source_review", lambda: review)
    return statics.replay_statics(ROOT, source_coordinate_digest=PIN)


def _synthetic_retained_graph_review():
    """Exercise retained-UNKNOWN mechanics without keeping live Graph stale."""
    review = statics.specimens.installed_source_review()
    selected = statics.specimens.installed_case_inputs()[_GRAPH]
    row = review[_GRAPH]
    row.update({
        "disposition": "RETAIN_UNKNOWN",
        "change_class": ["TEST_SYNTHETIC_DRIFT"],
        "prior_mechanism_digest": selected["policy"]["mechanism_digest"],
        "reviewed_mechanism_digest": PIN,
        "retained_case_digest": binding.value_digest(selected),
    })
    return review


def test_public_tier3_help_names_fresh_prerequisites(capsys):
    with pytest.raises(SystemExit) as stopped:
        main(["polish", "3", "--help"])
    assert stopped.value.code == 0
    text = " ".join(capsys.readouterr().out.split()).lower()
    assert "statics" in text
    assert "fresh" in text and "0" in text and "1" in text and "2" in text
    assert "--source-root" in text
    assert "--cancelled" in text


def test_native_statics_exact_routes_controls_reasons_and_boundaries():
    # Current-tree state: all 31 reviewed triads execute. MODEL:MODEL-3.7
    # replays genuinely: its selected MODEL-3.4 and TRAIN-1.5 children carry
    # live nested pins in the installed fixture.
    result = statics.replay_statics(ROOT, source_coordinate_digest=PIN)
    assert result["status"] == "PASS", result["blockers"]
    assert result["blockers"] == []
    assert result["membership_count"] == 31
    assert result["case_count"] == 93
    assert result["reasoned_route_count"] == 31
    assert len({row["object_kind"] for row in result["memberships"]}) == 26
    assert result["full_application_status"] == "UNKNOWN"
    assert result["release_authorized"] is False
    statuses = {row["obligation_id"]: row["status"] for row in result["memberships"]}
    assert sum(status == "PASS" for status in statuses.values()) == 31
    assert statuses["GRAPH:GRAPH-3.1"] == "PASS"
    assert statuses["MODEL:MODEL-3.7"] == "PASS"
    for row in result["memberships"]:
        assert row["applicability"]["mode"] == "CONDITIONAL"
        assert row["reason"]["classification"] == "NECESSARY"
        assert row["reason"]["condition_status"] == "TRIGGERED"
        assert row["reason"]["fulfillment_required"] is True
        assert row["reason"]["applicability_declaration"] == row["applicability"]
        assert row["reason"]["applicability_digest"] == row["applicability_digest"]
        assert row["reason"]["condition_evidence_digest"].startswith("sha256:")
        assert row["reason"]["necessity_reason"].strip()
        assert row["reason"]["applicability_reason"].strip()
        assert row["retention"] is None
        assert row["status"] == "PASS"
        assert [case["native_status"] for case in row["cases"]] == ["PASS", "FAIL", "UNKNOWN"]
        assert all(case["status"] == "PASS" for case in row["cases"])
    sim = next(row for row in result["memberships"] if row["obligation_id"] == "SIM:SIM-3.4")
    assert sim["cases"][0]["native_result"]["physical_law_truth"] == "NOT_ESTABLISHED"
    assert "physical" in sim["reason"]["scope_limit"]


def test_native_statics_evaluates_conditional_trigger_from_bound_selection():
    row, selected = _tier3_membership()
    assert row["applicability"]["mode"] == "CONDITIONAL"
    evidence = statics._native_applicability_evidence(
        row, selected, source_coordinate_digest=PIN,
    )
    assessment = statics._assess_membership_applicability(row, evidence)
    assert assessment == {
        "status": "PASS",
        "classification": "NECESSARY",
        "condition_status": "TRIGGERED",
        "fulfillment_required": True,
        "reason": evidence["reason"],
        "declaration": row["applicability"],
        "applicability_digest": row["applicability_digest"],
        "condition_evidence_digest": evidence["evidence_digest"],
    }


def test_conditional_non_trigger_requires_source_bound_adaptation_and_reason():
    row, selected = _tier3_membership()
    evidence = statics._native_applicability_evidence(
        row, selected, source_coordinate_digest=PIN,
    )
    evidence.update({
        "evidence_origin": "INSTALLED_SOURCE_VARIANT_APPLICABILITY_REVIEW",
        "condition_status": "NOT_TRIGGERED",
        "classification": "CONDITION_NOT_MET",
        "reason": (
            "The exact source-owned representation selected the necessary Tier-3 "
            "source adaptation instead of this retained runtime-domain variant."
        ),
        "selected_input_digest": None,
        "adaptation_obligation_id": (
            f"{row['object_kind']}-3.90-source-representation-statics"
        ),
        "adaptation_result_digest": PIN,
    })
    assessment = statics._assess_membership_applicability(
        row, _reseal_evidence(evidence),
    )
    assert assessment["status"] == "PASS"
    assert assessment["classification"] == "CONDITION_NOT_MET"
    assert assessment["condition_status"] == "NOT_TRIGGERED"
    assert assessment["fulfillment_required"] is False
    assert assessment["reason"] == evidence["reason"]


@pytest.mark.parametrize("evidence", [None, {}, {"condition_status": "UNKNOWN"}])
def test_missing_conditional_evidence_is_unknown_and_never_exempts(evidence):
    row, _ = _tier3_membership()
    assessment = statics._assess_membership_applicability(row, evidence)
    assert assessment["status"] == "UNKNOWN"
    assert assessment["classification"] == "UNDETERMINED"
    assert assessment["condition_status"] == "UNKNOWN"
    assert assessment["fulfillment_required"] is True


def test_object_relabel_cannot_bypass_native_membership_identity():
    row, selected = _tier3_membership()
    evidence = statics._native_applicability_evidence(
        row, selected, source_coordinate_digest=PIN,
    )
    row["object_kind"] = "OBJECT"
    row["obligation_id"] = f"OBJECT:{row['coordinate']}"
    evidence.update(object_kind="OBJECT", obligation_id=row["obligation_id"])
    assessment = statics._assess_membership_applicability(
        row, _reseal_evidence(evidence),
    )
    assert assessment["status"] == "FAIL"
    assert assessment["classification"] == "UNDETERMINED"
    assert assessment["fulfillment_required"] is True
    assert "identity" in assessment["reason"].lower()


def test_contradictory_conditional_classification_fails_closed():
    row, selected = _tier3_membership()
    evidence = statics._native_applicability_evidence(
        row, selected, source_coordinate_digest=PIN,
    )
    evidence["classification"] = "CONDITION_NOT_MET"
    assessment = statics._assess_membership_applicability(
        row, _reseal_evidence(evidence),
    )
    assert assessment["status"] == "FAIL"
    assert assessment["classification"] == "UNDETERMINED"
    assert assessment["fulfillment_required"] is True
    assert "contradicts" in assessment["reason"]


@pytest.mark.parametrize("mutation,code", [
    ("reason_missing", "STATICS_NECESSITY_REASON_COVERAGE_DIFFERS"),
    ("reason_empty", "STATICS_NECESSITY_REASON_COVERAGE_DIFFERS"),
    ("case_missing", "STATICS_CASE_DENOMINATOR_DIFFERS"),
    ("case_extra", "STATICS_CASE_DENOMINATOR_DIFFERS"),
    ("request_substituted", "STATICS_REQUEST_BINDING_DIFFERS"),
    ("policy_substituted", "STATICS_REQUEST_BINDING_DIFFERS"),
    ("adapter_substituted", "STATICS_CASE_BINDING_DIFFERS"),
    ("catalog_substituted", "STATICS_OBJECTIVE_BINDING_DIFFERS"),
    ("applicability_missing", "STATICS_APPLICABILITY_DECLARATION_MISSING"),
    ("applicability_digest", "STATICS_APPLICABILITY_DECLARATION_INVALID"),
    ("applicability_reason", "STATICS_APPLICABILITY_REASON_MISSING"),
    ("applicability_extra", "STATICS_APPLICABILITY_DECLARATION_DENOMINATOR_DIFFERS"),
])
def test_registry_rejects_missing_or_substituted_selection(monkeypatch, mutation, code):
    cases = statics.specimens.installed_case_inputs()
    declarations = statics.core_tier_progression.installed_core_route_declarations()
    first = next(iter(cases))
    reasons = dict(statics._NECESSITY)
    if mutation == "reason_missing":
        reasons.pop(next(iter(reasons)))
    elif mutation == "reason_empty":
        reasons[next(iter(reasons))] = " "
    elif mutation == "case_missing":
        cases.pop(first)
    elif mutation == "case_extra":
        cases["OTHER:OTHER-3.1"] = deepcopy(cases[first])
    elif mutation == "request_substituted":
        cases[first]["request"]["proposition_digest"] = PIN
    elif mutation == "policy_substituted":
        cases[first]["policy"]["mechanism_digest"] = PIN
    elif mutation == "adapter_substituted":
        cases[first]["unknown_adapter"] = "HYPER_CLOSURE_OPERATION_BUDGET"
    elif mutation == "catalog_substituted":
        catalog = deepcopy(statics.polish.polish_catalog())
        next(r for r in catalog["routes"] if r["objective"] == "SIM-3.4")["scope"] = "physical_truth"
        monkeypatch.setattr(statics.polish, "polish_catalog", lambda: catalog)
    elif mutation == "applicability_missing":
        declarations.pop(next(key for key in declarations if key[1] == 3))
    elif mutation == "applicability_digest":
        first_key = next(key for key in declarations if key[1] == 3)
        declarations[first_key]["applicability_digest"] = PIN
    elif mutation == "applicability_reason":
        first_key = next(key for key in declarations if key[1] == 3)
        declarations[first_key]["reason"] = " "
    elif mutation == "applicability_extra":
        first_key = next(key for key in declarations if key[1] == 3)
        declarations[("OBJECT", 3, "OBJECT-3.99")] = deepcopy(
            declarations[first_key]
        )
    monkeypatch.setattr(statics, "_NECESSITY", reasons)
    monkeypatch.setattr(statics.specimens, "installed_case_inputs", lambda: cases)
    monkeypatch.setattr(
        statics.core_tier_progression,
        "installed_core_route_declarations",
        lambda: declarations,
    )
    with pytest.raises(statics.native.NativeReplayError, match=code):
        statics._registry()


@pytest.mark.parametrize("pin", [None, True, "a" * 64, "sha256:" + "A" * 64])
def test_replay_rejects_invalid_source_pin(pin):
    result = statics.replay_statics(ROOT, source_coordinate_digest=pin)
    assert result["status"] == "FAIL"
    assert result["memberships"] == []
    assert "STATICS_SOURCE_PIN_INVALID" in result["blockers"]


def test_replay_refuses_different_selected_source(tmp_path):
    result = statics.replay_statics(tmp_path, source_coordinate_digest=PIN)
    assert result["status"] == "FAIL"
    assert "STATICS_INSTALLED_SOURCE_DIFFERS" in result["blockers"]


@pytest.mark.parametrize("outcome", ["UNKNOWN", "FAIL"])
def test_positive_unavailable_or_refuted_never_becomes_control_pass(monkeypatch, outcome):
    _wrap_checker(monkeypatch, "recheck_model_hardware_certificate",
                  lambda result: {**result, "status": outcome} if result["status"] == "PASS" else result)
    result = statics.replay_statics(ROOT, source_coordinate_digest=PIN)
    member = _membership(result, "MODEL:MODEL-3.2")
    assert member["status"] == outcome
    assert [case["status"] for case in member["cases"]] == [outcome, "PASS", "PASS"]
    assert f"MODEL:MODEL-3.2:POSITIVE:{outcome}" in result["blockers"]
    # MODEL-3.7 is a genuine PASS, so only the injected outcome and the retained
    # GRAPH-3.1 UNKNOWN decide the aggregate: FAIL dominates, otherwise UNKNOWN.
    assert result["status"] == ("FAIL" if outcome == "FAIL" else "UNKNOWN")
    assert "MODEL:MODEL-3.7:POSITIVE:FAIL" not in result["blockers"]


@pytest.mark.parametrize("outage", [False, True])
def test_wrong_negative_is_failure_even_when_later_source_check_unavailable(monkeypatch, outage):
    resolve = statics.native._resolve_mechanism

    def wrapped(root, dotted):
        function, path, digest = resolve(root, dotted)
        if dotted.endswith("recheck_actor_decision_record_certificate"):
            original = function

            def function(*args, **kwargs):
                result = original(*args, **kwargs)
                return {**result, "status": "PASS"} if result["status"] == "FAIL" else result
        return function, path, digest

    monkeypatch.setattr(statics.native, "_resolve_mechanism", wrapped)
    if outage:
        before = statics._package_source_binding
        count = 0

        def binding_then_outage(root):
            nonlocal count
            count += 1
            if count > 1:
                raise OSError("synthetic outage")
            return before(root)

        monkeypatch.setattr(statics, "_package_source_binding", binding_then_outage)
    result = statics.replay_statics(ROOT, source_coordinate_digest=PIN)
    assert result["status"] == "FAIL"
    assert "ACTOR:ACTOR-3.3:NEGATIVE:FAIL" in result["blockers"]


def test_cancelled_does_not_execute_or_claim_prerequisites(monkeypatch):
    monkeypatch.setattr(statics, "_capture_coordinate", lambda *_: pytest.fail("must not execute"))
    result = tiers.assess_self_polish_tier(3, source_root=ROOT, cancelled=True)
    assert result["status"] == "UNKNOWN"
    assert result["prerequisites"] == {}
    assert result["selected_depth"] == 0
    assert result["blockers"] == ["STATICS_CANCELLED"]


def test_tier3_rejects_caller_prerequisite_verdict():
    with pytest.raises(ValueError, match="all prerequisites are fresh"):
        tiers.assess_self_polish_tier(3, source_root=ROOT, tier1_report_bytes=b'{"status":"PASS"}')


def _fake_prerequisites(monkeypatch, *, failure_tier=None, failure_status="FAIL", recapture="PASS"):
    coordinate = {"source_head": "1" * 40, "source_tree": "2" * 40,
                  "source_worktree_status_digest": PIN, "source_manifest_digest": PIN}
    monkeypatch.setattr(statics, "_capture_coordinate", lambda root: coordinate)
    monkeypatch.setattr(statics, "mechanism_digest", lambda: PIN)
    calls = []

    def run(tier, **kwargs):
        calls.append(tier)
        status = failure_status if tier == failure_tier else "PASS"
        return statics._seal({"status": status, "selected_tier_status": status,
            "whole_tier_conformance": status, "polished": False, "release_authorized": False,
            "source_coordinate": coordinate, "source_coordinate_digest": binding.value_digest(coordinate),
            "post_replay_full_source_recapture": "PASS", "repository_package_estate_closure": "PASS",
            "blockers": [] if status == "PASS" else ["SYNTHETIC_PREREQUISITE"]}, "report_digest")

    monkeypatch.setattr(statics.tier_zero, "assess_tier_zero", lambda root: run(0))
    monkeypatch.setattr(tiers, "assess_self_polish_tier", run)
    monkeypatch.setattr(tiers, "_post_replay_source_recapture", lambda *args: {"status": recapture})
    return calls


@pytest.mark.parametrize("tier", [0, 1, 2])
@pytest.mark.parametrize("status", ["FAIL", "UNKNOWN"])
def test_fresh_prerequisite_failure_blocks_statics(monkeypatch, tier, status):
    calls = _fake_prerequisites(monkeypatch, failure_tier=tier, failure_status=status)
    monkeypatch.setattr(statics, "replay_statics", lambda *a, **k: pytest.fail("must not replay"))
    result = statics.assess_self_polish_statics(ROOT)
    assert result["status"] == result["selected_tier_status"] == status
    assert calls == list(range(tier + 1))
    assert result["selected_depth"] < 3
    assert f"TIER{tier}_FRESH_PASS_REQUIRED" in result["blockers"]
    assert set(result["tier_execution"]) == {"0", "1", "2", "3"}
    for executed_tier in range(tier + 1):
        record = result["tier_execution"][str(executed_tier)]
        assert record["execution_status"] == "EXECUTED"
        assert record["status"] == (status if executed_tier == tier else "PASS")
        assert record["evidence_digest"] == result["prerequisites"][str(executed_tier)]["report_digest"]
        assert record["blocking_prerequisite"] is None
        assert record["execution_record_digest"] == binding.value_digest({
            key: value for key, value in record.items()
            if key != "execution_record_digest"
        })
    for skipped_tier in range(tier + 1, 4):
        record = result["tier_execution"][str(skipped_tier)]
        assert record["execution_status"] == "NOT_RUN"
        assert record["status"] == "UNKNOWN"
        assert record["evidence_digest"] is None
        assert record["blocking_prerequisite"] == {
            "tier": tier,
            "tier_name": statics._TIER_NAMES[tier],
            "required_status": "PASS",
            "observed_status": status,
            "report_digest": result["prerequisites"][str(tier)]["report_digest"],
            "blockers": ["SYNTHETIC_PREREQUISITE"],
        }
        assert f"Tier {tier}" in record["reason"]
        assert status in record["reason"]
        assert record["execution_record_digest"] == binding.value_digest({
            key: value for key, value in record.items()
            if key != "execution_record_digest"
        })
    assert result["complete_tier_evidence_replay"] is None


@pytest.mark.parametrize("failed_tier", [0, 1])
def test_prerequisite_exception_retains_complete_fail_closed_execution_ledger(
        monkeypatch, failed_tier):
    calls = _fake_prerequisites(monkeypatch)

    if failed_tier == 0:
        class SyntheticUnexpected(Exception):
            pass

        def fail_tier_zero(_root):
            calls.append(0)
            raise SyntheticUnexpected("must not escape the fail-closed report")

        monkeypatch.setattr(statics.tier_zero, "assess_tier_zero", fail_tier_zero)
        expected_blocker = "STATICS_ASSESSMENT_UNEXPECTED_EXCEPTION"
        expected_exception_type = "SyntheticUnexpected"
    else:
        original = tiers.assess_self_polish_tier

        def fail_tier_one(tier, **kwargs):
            if tier == 1:
                calls.append(1)
                raise RuntimeError("SYNTHETIC_TIER1_EXCEPTION")
            return original(tier, **kwargs)

        monkeypatch.setattr(tiers, "assess_self_polish_tier", fail_tier_one)
        expected_blocker = "SYNTHETIC_TIER1_EXCEPTION"
        expected_exception_type = "RuntimeError"

    monkeypatch.setattr(statics, "replay_statics",
                        lambda *a, **k: pytest.fail("must not replay"))
    result = statics.assess_self_polish_statics(ROOT)

    assert result["status"] == result["selected_tier_status"] == "FAIL"
    assert result["blockers"] == [expected_blocker]
    assert calls == list(range(failed_tier + 1))
    assert set(result["tier_execution"]) == {"0", "1", "2", "3"}
    for tier in range(failed_tier):
        record = result["tier_execution"][str(tier)]
        assert record["execution_status"] == "EXECUTED"
        assert record["status"] == "PASS"
        assert record["evidence_digest"] == result["prerequisites"][str(tier)]["report_digest"]
        assert record["blocking_prerequisite"] is None
    expected_stage = f"TIER{failed_tier}_{statics._TIER_NAMES[failed_tier]}_ASSESSMENT"
    for tier in range(failed_tier, 4):
        record = result["tier_execution"][str(tier)]
        assert record["execution_status"] == "NOT_RUN"
        assert record["status"] == "UNKNOWN"
        assert record["evidence_digest"] is None
        assert record["blocking_prerequisite"] == {
            "tier": failed_tier,
            "tier_name": statics._TIER_NAMES[failed_tier],
            "required_status": "PASS",
            "observed_status": "UNKNOWN",
            "report_digest": None,
            "blockers": [expected_blocker],
            "failure_stage": expected_stage,
            "exception_type": expected_exception_type,
        }
        assert expected_stage in record["reason"]
        assert record["execution_record_digest"] == binding.value_digest({
            key: value for key, value in record.items()
            if key != "execution_record_digest"
        })
    assert result["complete_tier_evidence_replay"] is None
    assert result["report_digest"] == binding.value_digest({
        key: value for key, value in result.items() if key != "report_digest"
    })


@pytest.mark.parametrize("recapture,expected", [("PASS", "PASS"), ("FAIL", "FAIL"), ("NOT_ESTABLISHED", "UNKNOWN")])
def test_final_source_recapture_is_required(monkeypatch, recapture, expected):
    calls = _fake_prerequisites(monkeypatch, recapture=recapture)
    monkeypatch.setattr(statics, "replay_statics", lambda *a, **k: {"status": "PASS", "blockers": []})
    result = statics.assess_self_polish_statics(ROOT)
    assert calls == [0, 1, 2]
    assert set(result["tier_execution"]) == {"0", "1", "2", "3"}
    assert all(record["execution_status"] == "EXECUTED"
               for record in result["tier_execution"].values())
    assert result["status"] == expected
    assert result["selected_depth"] == (3 if expected == "PASS" else 2)
    assert result["full_application_status"] == "UNKNOWN"
    assert result["application_authority"]["obligation"]["condition_status"] == "NOT_TRIGGERED"
    assert result["release_authorized"] is result["polished"] is False


@pytest.mark.parametrize("status,exit_code", [("PASS", 2), ("FAIL", 1), ("UNKNOWN", 2)])
def test_cli_report_capacity_preserves_failure(monkeypatch, capsys, status, exit_code):
    monkeypatch.setattr(tiers, "assess_self_polish_tier", lambda *a, **k: {"status": status})
    monkeypatch.setattr(statics, "MAX_REPORT_BYTES", 1)
    assert main(["polish", "3", "--native-specimens", "--json"]) == exit_code
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == ("FAIL" if status == "FAIL" else "UNKNOWN")
    assert result["whole_tier_conformance"] == "NOT_ESTABLISHED"
    assert result["blockers"] == ["STATICS_REPORT_CAPACITY_EXHAUSTED"]


@pytest.mark.parametrize("outcome", ["UNKNOWN", "FAIL"])
def test_isolated_positive_outcome_sets_exact_aggregate(monkeypatch, outcome):
    _wrap_checker(monkeypatch, "recheck_model_hardware_certificate",
                  lambda result: {**result, "status": outcome} if result["status"] == "PASS" else result)
    result = _replay_subset(monkeypatch, {_MODEL_HARDWARE})
    assert result["status"] == outcome
    assert result["blockers"] == [f"MODEL:MODEL-3.2:POSITIVE:{outcome}"]


def test_unknown_only_aggregate_is_exact_unknown(monkeypatch):
    _wrap_checker(monkeypatch, "recheck_model_hardware_certificate",
                  lambda result: {**result, "status": "UNKNOWN"} if result["status"] == "PASS" else result)
    result = _replay_subset(monkeypatch, _KEEP)
    assert result["status"] == "UNKNOWN"
    assert _statuses(result) == {_ACTOR: "PASS", _GRAPH: "PASS", _MODEL_HARDWARE: "UNKNOWN"}
    assert result["blockers"] == ["MODEL:MODEL-3.2:POSITIVE:UNKNOWN"]
    assert "FAIL" not in {case["status"] for row in result["memberships"] for case in row["cases"]}


def test_fail_only_aggregate_is_exact_fail_for_a_stale_unretained_pin(monkeypatch):
    monkeypatch.setattr(graph_statics, "mechanism_digest", lambda: PIN)
    result = _replay_subset(monkeypatch, _KEEP)
    assert result["status"] == "FAIL"
    assert _statuses(result) == {_ACTOR: "PASS", _GRAPH: "FAIL", _MODEL_HARDWARE: "PASS"}
    assert result["blockers"] == [
        "GRAPH:GRAPH-3.1:NEGATIVE:FAIL",
        "GRAPH:GRAPH-3.1:POSITIVE:FAIL",
        "GRAPH:GRAPH-3.1:UNKNOWN:FAIL",
        "STATICS_NATIVE_CASE_CONTRACT_REJECTED",
    ]
    graph = _membership(result, _GRAPH)
    assert all(case["exception_type"] == "GraphStaticsError"
               and case["contract_detail"] == "policy differs from installed mechanism"
               and case["native_status"] == "NOT_EXECUTED"
               for case in graph["cases"])
    assert "UNKNOWN" not in {case["status"] for row in result["memberships"] for case in row["cases"]}


def test_fail_dominates_unknown_and_keeps_both_exact_blockers(monkeypatch):
    monkeypatch.setattr(graph_statics, "mechanism_digest", lambda: PIN)
    _wrap_checker(monkeypatch, "recheck_model_hardware_certificate",
                  lambda result: {**result, "status": "UNKNOWN"} if result["status"] == "PASS" else result)
    result = _replay_subset(monkeypatch, _KEEP)
    assert result["status"] == "FAIL"
    assert _statuses(result) == {_ACTOR: "PASS", _GRAPH: "FAIL", _MODEL_HARDWARE: "UNKNOWN"}
    assert "MODEL:MODEL-3.2:POSITIVE:UNKNOWN" in result["blockers"]
    assert "GRAPH:GRAPH-3.1:POSITIVE:FAIL" in result["blockers"]


def test_multiple_unknowns_yield_a_deterministic_sorted_receipt(monkeypatch):
    _wrap_checker(monkeypatch, "recheck_actor_decision_record_certificate",
                  lambda result: {**result, "status": "UNKNOWN"} if result["status"] == "PASS" else result)
    _wrap_checker(monkeypatch, "recheck_model_hardware_certificate",
                  lambda result: {**result, "status": "UNKNOWN"} if result["status"] == "PASS" else result)
    first = _replay_subset(monkeypatch, _KEEP)
    second = statics.replay_statics(ROOT, source_coordinate_digest=PIN)
    assert first["status"] == second["status"] == "UNKNOWN"
    assert first["blockers"] == second["blockers"] == sorted(first["blockers"])
    assert first["blockers"][0] == "ACTOR:ACTOR-3.3:POSITIVE:UNKNOWN"
    assert first["receipt_digest"] == second["receipt_digest"]


def test_retained_graph_checker_is_never_invoked_even_if_it_would_pass(monkeypatch):
    registry, _ = statics._registry()
    row = next(item for item in registry["memberships"] if item["obligation_id"] == _GRAPH)
    checker_name = row["checking_mechanism"]
    module, symbol = checker_name.rsplit(".", 1)
    builder_name = module + "." + symbol.replace("recheck_", "build_", 1)
    calls = []
    resolve = statics.native._resolve_mechanism

    def wrapped(root, dotted):
        function, path, digest = resolve(root, dotted)
        if dotted not in (checker_name, builder_name):
            return function, path, digest

        def spy(*args, **kwargs):
            calls.append(dotted)
            return {"status": "PASS"} if dotted == checker_name else b"forged"

        return spy, path, digest

    monkeypatch.setattr(statics.native, "_resolve_mechanism", wrapped)
    result = _replay_subset(
        monkeypatch, {_GRAPH}, review=_synthetic_retained_graph_review(),
    )
    assert calls == []
    assert result["status"] == "UNKNOWN"
    graph = _membership(result, _GRAPH)
    assert graph["status"] == "UNKNOWN"
    assert [case["status"] for case in graph["cases"]] == ["UNKNOWN"] * 3
    assert all(case["native_result"] is None and case["native_status"] == "NOT_EXECUTED"
               for case in graph["cases"])
    assert "GRAPH:GRAPH-3.1:POSITIVE:PASS" not in result["blockers"]


@pytest.mark.parametrize("mutation,code", [
    ("digest", "STATICS_RETAINED_CASE_BINDING_DIFFERS"),
    ("prior_pin", "STATICS_RETAINED_CASE_BINDING_DIFFERS"),
    ("missing_route", "STATICS_SOURCE_REVIEW_ROUTE_MISSING"),
    ("invalid_disposition", "STATICS_SOURCE_REVIEW_DISPOSITION_INVALID"),
])
def test_retained_review_corruption_is_typed_fail_not_unknown(monkeypatch, mutation, code):
    review = _synthetic_retained_graph_review()
    if mutation == "digest":
        review["GRAPH:GRAPH-3.1"]["retained_case_digest"] = PIN
    elif mutation == "prior_pin":
        review["GRAPH:GRAPH-3.1"]["prior_mechanism_digest"] = PIN
    elif mutation == "missing_route":
        review.pop("GRAPH:GRAPH-3.1")
    else:
        review["GRAPH:GRAPH-3.1"]["disposition"] = "MAYBE"
    result = _replay_subset(monkeypatch, {_GRAPH}, review=review)
    graph = _membership(result, _GRAPH)
    assert result["status"] == graph["status"] == "FAIL"
    assert [case["contract_code"] for case in graph["cases"]] == [code] * 3
    assert result["blockers"] == sorted([
        "GRAPH:GRAPH-3.1:NEGATIVE:FAIL", "GRAPH:GRAPH-3.1:POSITIVE:FAIL",
        "GRAPH:GRAPH-3.1:UNKNOWN:FAIL", code,
    ])


@pytest.mark.parametrize("replacement", [None, {"status": "MAYBE"}])
def test_invalid_checker_shape_is_a_typed_positive_fail(monkeypatch, replacement):
    _wrap_checker(monkeypatch, "recheck_actor_decision_record_certificate",
                  lambda result: replacement if result["status"] == "PASS" else result)
    result = _replay_subset(monkeypatch, {_ACTOR})
    actor = _membership(result, _ACTOR)
    assert result["status"] == "FAIL"
    assert [case["status"] for case in actor["cases"]] == ["FAIL", "PASS", "PASS"]
    assert actor["cases"][0]["contract_code"] == "STATICS_NATIVE_OUTCOME_INVALID"
    assert result["blockers"] == ["ACTOR:ACTOR-3.3:POSITIVE:FAIL", "STATICS_NATIVE_OUTCOME_INVALID"]


@pytest.mark.parametrize("error,code,exception_type", [
    (ValueError("free text rejection"), "STATICS_NATIVE_CASE_CONTRACT_REJECTED", "ValueError"),
    (statics.native.NativeReplayError("SYNTHETIC_CHECKER_CONTRACT"),
     "SYNTHETIC_CHECKER_CONTRACT", "NativeReplayError"),
])
def test_checker_exception_fails_only_that_polarity_and_keeps_others(
        monkeypatch, error, code, exception_type):
    def raise_on_pass(result):
        if result["status"] == "PASS":
            raise error
        return result

    _wrap_checker(monkeypatch, "recheck_actor_decision_record_certificate", raise_on_pass)
    result = _replay_subset(monkeypatch, {_ACTOR, _MODEL_HARDWARE})
    actor = _membership(result, _ACTOR)
    assert result["status"] == "FAIL"
    assert result["blockers"] == sorted(["ACTOR:ACTOR-3.3:POSITIVE:FAIL", code])
    assert actor["cases"][0]["exception_type"] == exception_type
    assert actor["cases"][0]["contract_detail"] == str(error)
    assert _statuses(result)[_MODEL_HARDWARE] == "PASS"


@pytest.mark.parametrize("statuses,expected", [
    ([], "UNKNOWN"),
    (["PASS"], "PASS"),
    (["PASS", "PASS"], "PASS"),
    (["UNKNOWN"], "UNKNOWN"),
    (["PASS", "UNKNOWN"], "UNKNOWN"),
    (["FAIL"], "FAIL"),
    (["UNKNOWN", "FAIL"], "FAIL"),
    (["FAIL", "UNKNOWN", "PASS"], "FAIL"),
])
def test_aggregate_join_is_fail_dominant_and_never_passes_unknown(statuses, expected):
    assert statics._join(statuses) == expected


def _seal(value, key):
    value[key] = binding.value_digest(value)
    return value


def _report(status="FAIL", *, additional_cases=0):
    coordinate = {"repository": "fixture", "revision": "a" * 40}
    source_digest = binding.value_digest(coordinate)
    prerequisites = {
        "0": _seal({"status": "PASS", "obligation_count": 9,
                    "obligations": [{"coordinate": f"VSTD-T0.{i}", "status": "PASS"}
                                    for i in range(1, 10)]}, "report_digest"),
        "1": _seal({"status": "PASS", "source_coordinate_digest": source_digest,
                    "post_replay_full_source_recapture": "PASS"}, "report_digest"),
        "2": _seal({"status": "PASS", "source_coordinate_digest": source_digest,
                    "post_replay_full_source_recapture": "PASS"}, "report_digest"),
    }
    cases = [
        {"case_kind": "NEGATIVE", "status": "PASS", "native_status": "FAIL",
         "contract_code": None, "exception_type": None, "contract_detail": None},
    ]
    if status != "PASS":
        cases.append({"case_kind": "POSITIVE", "status": status,
                      "contract_code": "STATICS_NATIVE_CASE_CONTRACT_REJECTED",
                      "exception_type": "ReceiptStaticsError",
                      "contract_detail": "policy differs from installed mechanism"})
    cases.extend({"case_kind": "UNKNOWN", "status": "UNKNOWN", "contract_code": None,
                  "exception_type": None, "contract_detail": "unavailable"}
                 for _ in range(additional_cases))
    replay = _seal({"status": status, "blockers": [], "memberships": [{
        "coordinate": "RECEIPT-3.1", "status": status, "cases": cases,
    }]}, "receipt_digest")
    execution = {}
    for tier in range(4):
        source = prerequisites[str(tier)] if tier < 3 else replay
        digest_key = "report_digest" if tier < 3 else "receipt_digest"
        execution[str(tier)] = statics._tier_execution_record(
            tier, execution_status="EXECUTED", status=source["status"],
            reason="Fixture execution.", evidence_digest=source[digest_key],
        )
    return _seal({"schema_version": statics.REPORT_SCHEMA, "tier": 3,
                  "status": status, "source_coordinate": coordinate,
                  "source_coordinate_digest": source_digest,
                  "post_replay_full_source_recapture": "PASS",
                  "prerequisites": prerequisites, "tier_execution": execution,
                  "complete_tier_evidence_replay": replay, "blockers": [],
                  "padding": "x" * 20000}, "report_digest")


@pytest.mark.parametrize(("status", "expected", "code"), [
    ("FAIL", "FAIL", 1), ("UNKNOWN", "UNKNOWN", 2), ("PASS", "UNKNOWN", 2),
])
def test_oversized_native_cli_retains_bounded_reference(monkeypatch, capsysbinary, status, expected, code):
    report = _report(status)
    source_wire = tiers._json_report_wire_bytes(report)
    monkeypatch.setattr(tiers, "assess_self_polish_tier", lambda *a, **k: report)
    monkeypatch.setattr(statics, "MAX_REPORT_BYTES", 8000)
    assert main(["polish", "3", "--native-specimens", "--json"]) == code
    emitted = capsysbinary.readouterr().out
    result = json.loads(emitted)
    assert emitted == tiers._json_report_wire_bytes(result)
    assert len(emitted) <= 8000
    assert result["status"] == expected
    assert result["whole_tier_conformance"] == "NOT_ESTABLISHED"
    assert not result["polished"] and not result["release_authorized"]
    diagnostic = result["capacity_diagnostic"]
    assert diagnostic["source_report_digest"] == report["report_digest"]
    assert diagnostic["source_report_wire_bytes"] == len(source_wire)
    assert diagnostic["producer_status_observed"] == status
    assert [item["status"] for item in diagnostic["tier_execution"]] == ["PASS", "PASS", "PASS", status]
    assert diagnostic["nonpass_case_count"] == (0 if status == "PASS" else 1)
    if status != "PASS":
        case = diagnostic["nonpass_cases"][0]
        assert case["case_kind"] == "POSITIVE" and case["coordinate"] == "RECEIPT-3.1"
        assert case["contract_detail"] == "policy differs from installed mechanism"
        assert case["contract_code"] == "STATICS_NATIVE_CASE_CONTRACT_REJECTED"
    assert result["report_digest"] == binding.value_digest({k: v for k, v in result.items() if k != "report_digest"})


def test_truncation_has_count_and_digest_for_every_nonpass_case():
    report = _report(additional_cases=40)
    raw = tiers._json_report_wire_bytes(report)
    diagnostic = tiers._native_capacity_diagnostic(report, len(raw))
    assert diagnostic["nonpass_case_count"] == 41
    assert len(diagnostic["nonpass_cases"]) == 32
    result, emitted = tiers._native_capacity_refusal(report, raw, 4000)
    output = result["capacity_diagnostic"]
    assert len(emitted) <= 4000
    assert output["omitted_nonpass_case_count"] == 41 - len(output["nonpass_cases"])
    assert output["nonpass_cases_digest"] == diagnostic["nonpass_cases_digest"]
    expected = hashlib.sha256()
    for index in range(1, 42):
        item = {
            "path": f"$.complete_tier_evidence_replay.memberships[0].cases[{index}]",
            "coordinate": "RECEIPT-3.1",
            "case_kind": "POSITIVE" if index == 1 else "UNKNOWN",
            "status": "FAIL" if index == 1 else "UNKNOWN",
            "contract_code": "STATICS_NATIVE_CASE_CONTRACT_REJECTED" if index == 1 else None,
            "exception_type": "ReceiptStaticsError" if index == 1 else None,
            "contract_detail": "policy differs from installed mechanism" if index == 1 else "unavailable",
            "detail_redacted": False,
        }
        raw_item = json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        expected.update(len(raw_item).to_bytes(8, "big"))
        expected.update(raw_item)
    assert output["nonpass_cases_digest"] == "sha256:" + expected.hexdigest()


@pytest.mark.parametrize("damage", ["report_digest", "source_coordinate", "tier_record", "prerequisite", "replay"])
def test_invalid_provenance_uses_minimal_refusal(damage):
    report = _report()
    if damage == "report_digest":
        report["report_digest"] = "sha256:" + "0" * 64
    else:
        if damage == "source_coordinate":
            report["source_coordinate"]["revision"] = "different"
        elif damage == "tier_record":
            report["tier_execution"]["2"]["status"] = "FAIL"
        elif damage == "prerequisite":
            report["prerequisites"]["1"]["status"] = "FAIL"
        else:
            report["complete_tier_evidence_replay"]["memberships"][0]["cases"][1]["contract_detail"] = "forged"
        report.pop("report_digest")
        _seal(report, "report_digest")
    result, _ = tiers._native_capacity_refusal(report, tiers._json_report_wire_bytes(report), 8000)
    assert result["status"] == "FAIL"
    assert "capacity_diagnostic" not in result


@pytest.mark.parametrize("detail", ["source " + "E:" + r"\private\file.py differs",
                                    "/" + "home/person/private.py differs"],
                         ids=["drive-path", "unix-path"])
def test_absolute_exception_paths_are_redacted(detail):
    report = _report()
    replay = report["complete_tier_evidence_replay"]
    replay["memberships"][0]["cases"][1]["contract_detail"] = detail
    replay.pop("receipt_digest")
    _seal(replay, "receipt_digest")
    execution = report["tier_execution"]["3"]
    execution["evidence_digest"] = replay["receipt_digest"]
    execution.pop("execution_record_digest")
    _seal(execution, "execution_record_digest")
    report.pop("report_digest")
    _seal(report, "report_digest")
    result, emitted = tiers._native_capacity_refusal(report, tiers._json_report_wire_bytes(report), 8000)
    case = result["capacity_diagnostic"]["nonpass_cases"][0]
    assert case["detail_redacted"] and case["contract_detail"] is None
    assert b"private" not in emitted


def test_impossible_limit_retains_legacy_minimal_refusal():
    report = _report("PASS")
    result, emitted = tiers._native_capacity_refusal(report, tiers._json_report_wire_bytes(report), 1)
    assert result["status"] == "UNKNOWN"
    assert result["blockers"] == ["STATICS_REPORT_CAPACITY_EXHAUSTED"]
    assert "capacity_diagnostic" not in result
    assert len(emitted) > 1  # Even the mandatory minimal refusal cannot fit.


def test_capacity_reference_retains_post_recapture_blocker_without_promoting_pass():
    report = _report("PASS")
    report.update(status="FAIL", post_replay_full_source_recapture="FAIL",
                  blockers=["STATICS_FULL_SOURCE_RECAPTURE_NOT_PASS"])
    report.pop("report_digest")
    _seal(report, "report_digest")
    result, _ = tiers._native_capacity_refusal(report, tiers._json_report_wire_bytes(report), 8000)
    detail = result["capacity_diagnostic"]
    assert result["status"] == "FAIL"
    assert detail["producer_blockers"] == [{"value": "STATICS_FULL_SOURCE_RECAPTURE_NOT_PASS", "redacted": False}]
    assert detail["nonpass_case_count"] == 0  # Expected negative controls passed.


@pytest.mark.parametrize("tier", [0, 1, 2])
@pytest.mark.parametrize("status", ["FAIL", "UNKNOWN"])
def test_capacity_reference_preserves_sealed_nonpass_prerequisite(tier, status):
    report = _report("PASS")
    prior = report["prerequisites"][str(tier)]
    prior["status"] = status
    if tier == 0:
        prior["obligations"][3]["status"] = status
    prior["blockers"] = ["PREREQUISITE_EVIDENCE_NONPASS"]
    prior.pop("report_digest")
    _seal(prior, "report_digest")
    blocking = {"tier": tier, "tier_name": ("ADMISSION", "FACETS", "DYNAMICS")[tier], "required_status": "PASS",
                "observed_status": status, "report_digest": prior["report_digest"],
                "blockers": prior["blockers"]}
    report["prerequisites"] = {str(i): report["prerequisites"][str(i)] for i in range(tier + 1)}
    report["tier_execution"][str(tier)] = statics._tier_execution_record(
        tier, execution_status="EXECUTED", status=status, reason="Fresh prerequisite.",
        evidence_digest=prior["report_digest"])
    for later_tier in range(tier + 1, 4):
        report["tier_execution"][str(later_tier)] = statics._tier_execution_record(
            later_tier, execution_status="NOT_RUN", status="UNKNOWN", reason="Prerequisite blocked.",
            blocking_prerequisite=blocking)
    report.update(status=status, complete_tier_evidence_replay=None,
                  blockers=[f"TIER{tier}:PREREQUISITE_EVIDENCE_NONPASS", f"TIER{tier}_FRESH_PASS_REQUIRED"])
    report.pop("report_digest")
    _seal(report, "report_digest")
    result, _ = tiers._native_capacity_refusal(report, tiers._json_report_wire_bytes(report), 8000)
    detail = result["capacity_diagnostic"]
    assert result["status"] == status
    assert [row["execution_status"] for row in detail["tier_execution"]] == ["EXECUTED"] * (tier + 1) + ["NOT_RUN"] * (3 - tier)
    assert [row["value"] for row in detail["producer_blockers"]] == report["blockers"]
    assert detail["nonpass_case_count"] == 0


def test_capacity_reference_redacts_and_accounts_for_omitted_blockers():
    report = _report("FAIL")
    report["blockers"] = ["RECEIPT:RECEIPT-3.1:POSITIVE:FAIL"] * 40
    report["blockers"][0] = "error at " + "E:" + r"\private\artifact"
    report.pop("report_digest")
    _seal(report, "report_digest")
    result, emitted = tiers._native_capacity_refusal(report, tiers._json_report_wire_bytes(report), 4000)
    detail = result["capacity_diagnostic"]
    assert len(emitted) <= 4000
    assert detail["producer_blocker_count"] == 40
    assert detail["omitted_producer_blocker_count"] == 40 - len(detail["producer_blockers"])
    assert detail["producer_blockers"][0] == {"value": None, "redacted": True}
    assert b"private" not in emitted
    expected = hashlib.sha256()
    for index in range(40):
        entry = ({"value": None, "redacted": True} if index == 0 else
                 {"value": "RECEIPT:RECEIPT-3.1:POSITIVE:FAIL", "redacted": False})
        raw_entry = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        expected.update(len(raw_entry).to_bytes(8, "big"))
        expected.update(raw_entry)
    assert detail["producer_blockers_digest"] == "sha256:" + expected.hexdigest()


def test_capacity_reference_rejects_forged_incomplete_prefix():
    report = _report("PASS")
    record = report["tier_execution"]["1"]
    record.update(execution_status="NOT_RUN", status="UNKNOWN", evidence_digest=None,
                  blocking_prerequisite={"tier": 0, "required_status": "PASS"})
    record.pop("execution_record_digest")
    _seal(record, "execution_record_digest")
    report.update(status="UNKNOWN", blockers=["SYNTHETIC_BLOCKER"])
    report.pop("report_digest")
    _seal(report, "report_digest")
    result, _ = tiers._native_capacity_refusal(report, tiers._json_report_wire_bytes(report), 8000)
    assert "capacity_diagnostic" not in result


def test_capacity_reference_preserves_sealed_exceptional_exit():
    report = _report("PASS")
    report.update(status="FAIL", prerequisites={}, tier_execution={},
                  complete_tier_evidence_replay=None, blockers=["STATICS_ASSESSMENT_CONTRACT_REJECTED"])
    statics._record_incomplete_tier_execution(
        report, failed_tier=0, failure_stage="TIER0_ADMISSION_ASSESSMENT",
        blocker="STATICS_ASSESSMENT_CONTRACT_REJECTED", exception_type="RuntimeError")
    report.pop("report_digest")
    _seal(report, "report_digest")
    result, _ = tiers._native_capacity_refusal(report, tiers._json_report_wire_bytes(report), 8000)
    detail = result["capacity_diagnostic"]
    assert result["status"] == "FAIL"
    assert all(row["execution_status"] == "NOT_RUN" for row in detail["tier_execution"])
    assert detail["producer_blockers"] == [{"value": "STATICS_ASSESSMENT_CONTRACT_REJECTED", "redacted": False}]


def _reseal_native_replay(report):
    replay = report["complete_tier_evidence_replay"]
    replay.pop("receipt_digest")
    _seal(replay, "receipt_digest")
    execution = report["tier_execution"]["3"]
    execution["status"] = replay["status"]
    execution["evidence_digest"] = replay["receipt_digest"]
    execution.pop("execution_record_digest")
    _seal(execution, "execution_record_digest")
    report.pop("report_digest")
    _seal(report, "report_digest")


@pytest.mark.parametrize("producer_status", ["PASS", "UNKNOWN"])
def test_capacity_rejects_resealed_fail_case_under_nonfail_replay(producer_status):
    report = _report(producer_status)
    report["complete_tier_evidence_replay"]["memberships"][0]["cases"].append({
        "case_kind": "POSITIVE", "status": "FAIL", "contract_code": None,
        "exception_type": None, "contract_detail": None,
    })
    _reseal_native_replay(report)
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


@pytest.mark.parametrize("location", ["report", "replay"])
def test_capacity_rejects_resealed_pass_with_blockers(location):
    report = _report("PASS")
    if location == "replay":
        report["complete_tier_evidence_replay"]["blockers"] = ["REPLAY_NONPASS"]
        _reseal_native_replay(report)
    else:
        report["blockers"] = ["STATICS_FULL_SOURCE_RECAPTURE_NOT_PASS"]
        report.pop("report_digest")
        _seal(report, "report_digest")
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


def test_capacity_retains_fail_after_many_unknown_cases():
    report = _report("FAIL", additional_cases=40)
    cases = report["complete_tier_evidence_replay"]["memberships"][0]["cases"]
    cases.append(cases.pop(1))
    _reseal_native_replay(report)
    result, emitted = tiers._native_capacity_refusal(report, tiers._json_report_wire_bytes(report), 4000)
    detail = result["capacity_diagnostic"]
    assert len(emitted) <= 4000
    assert detail["nonpass_case_count"] == 41
    assert any(row["status"] == "FAIL" for row in detail["nonpass_cases"])
    assert detail["omitted_nonpass_case_count"] == 41 - len(detail["nonpass_cases"])


@pytest.mark.parametrize("detail", ["cannot open " + r"\Users\private\file.py",
                                    "Users" + r"\private\file.py"],
                         ids=["rooted", "relative"])
def test_capacity_redacts_single_backslash_paths(detail):
    report = _report("FAIL")
    report["complete_tier_evidence_replay"]["memberships"][0]["cases"][1]["contract_detail"] = detail
    report["blockers"] = [detail]
    _reseal_native_replay(report)
    result, emitted = tiers._native_capacity_refusal(report, tiers._json_report_wire_bytes(report), 8000)
    diagnostic = result["capacity_diagnostic"]
    assert diagnostic["nonpass_cases"][0]["detail_redacted"] is True
    assert diagnostic["producer_blockers"][0]["redacted"] is True
    assert b"private" not in emitted


@pytest.mark.parametrize("report", [None, [], "invalid"])
def test_capacity_refusal_handles_nondict_report(report):
    result, _ = tiers._native_capacity_refusal(report, b"x" * 9000, 8000)
    assert result["status"] == "UNKNOWN"
    assert "capacity_diagnostic" not in result


def test_capacity_rejects_missing_producer_blockers():
    report = _report("FAIL")
    del report["blockers"]
    report.pop("report_digest")
    _seal(report, "report_digest")
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


@pytest.mark.parametrize(("field", "value"), [
    ("contract_code", "not valid code"),
    ("exception_type", "not valid type"),
    ("contract_code", 7),
    ("exception_type", []),
])
def test_capacity_rejects_malformed_nonpass_case_fields(field, value):
    report = _report("FAIL")
    report["complete_tier_evidence_replay"]["memberships"][0]["cases"][1][field] = value
    _reseal_native_replay(report)
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


@pytest.mark.parametrize(("detail", "redacted"), [("x" * 512, False), ("x" * 513, True), (7, True)])
def test_capacity_detail_length_and_type_boundary(detail, redacted):
    report = _report("FAIL")
    report["complete_tier_evidence_replay"]["memberships"][0]["cases"][1]["contract_detail"] = detail
    _reseal_native_replay(report)
    diagnostic = tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report)))
    case = diagnostic["nonpass_cases"][0]
    assert case["detail_redacted"] is redacted
    assert case["contract_detail"] == (None if redacted else detail)


def test_capacity_rejects_resealed_execution_status_mismatch():
    report = _report("FAIL")
    record = report["tier_execution"]["2"]
    record["status"] = "FAIL"
    record.pop("execution_record_digest")
    _seal(record, "execution_record_digest")
    report.pop("report_digest")
    _seal(report, "report_digest")
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


def test_capacity_rejects_resealed_prerequisite_coordinate_mismatch():
    report = _report("FAIL")
    prerequisite = report["prerequisites"]["1"]
    prerequisite["source_coordinate_digest"] = "sha256:" + "0" * 64
    prerequisite.pop("report_digest")
    _seal(prerequisite, "report_digest")
    record = report["tier_execution"]["1"]
    record["evidence_digest"] = prerequisite["report_digest"]
    record.pop("execution_record_digest")
    _seal(record, "execution_record_digest")
    report.pop("report_digest")
    _seal(report, "report_digest")
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


def test_capacity_rejects_execution_after_valid_not_run_anchor():
    report = _report("FAIL")
    anchor = {"tier": 1, "tier_name": "FACETS", "required_status": "PASS",
              "observed_status": "UNKNOWN", "report_digest": None,
              "blockers": ["STATICS_ASSESSMENT_UNAVAILABLE"],
              "failure_stage": "TIER1_FACETS_ASSESSMENT", "exception_type": "OSError"}
    report["tier_execution"]["1"] = statics._tier_execution_record(
        1, execution_status="NOT_RUN", status="UNKNOWN", reason="Fixture failed.",
        blocking_prerequisite=anchor)
    # Tier 2 remains a fully sealed EXECUTED record, despite Tier 1 being NOT_RUN.
    report.pop("report_digest")
    _seal(report, "report_digest")
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


def test_capacity_rejects_resealed_unknown_case_under_pass_replay():
    report = _report("PASS", additional_cases=1)
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


@pytest.mark.parametrize("location", ["top", "record"])
def test_capacity_rejects_noninteger_tier_even_if_resealed(location):
    report = _report("FAIL")
    if location == "top":
        report["tier"] = 3.0
    else:
        record = report["tier_execution"]["1"]
        record["tier"] = True
        record.pop("execution_record_digest")
        _seal(record, "execution_record_digest")
    report.pop("report_digest")
    _seal(report, "report_digest")
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


def test_capacity_rejects_unknown_report_with_failed_source_recapture():
    report = _report("UNKNOWN")
    report["post_replay_full_source_recapture"] = "FAIL"
    report["blockers"] = ["STATICS_FULL_SOURCE_RECAPTURE_NOT_PASS"]
    report.pop("report_digest")
    _seal(report, "report_digest")
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


@pytest.mark.parametrize("membership_status", ["FAIL", "UNKNOWN"])
def test_capacity_rejects_nonpass_membership_under_pass_replay(membership_status):
    report = _report("PASS")
    report["complete_tier_evidence_replay"]["memberships"][0]["status"] = membership_status
    _reseal_native_replay(report)
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


def test_capacity_rejects_unknown_resource_exit_after_membership_failure():
    # A completed applicability failure survives a later resource error.
    report = _report("UNKNOWN")
    replay = report["complete_tier_evidence_replay"]
    replay["memberships"][0]["status"] = "FAIL"
    replay["blockers"] = ["STATICS_REPLAY_UNAVAILABLE"]
    report["blockers"] = ["STATICS_REPLAY_UNAVAILABLE"]
    _reseal_native_replay(report)
    diagnostic = tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report)))
    assert diagnostic is None


def test_resource_failure_preserves_completed_applicability_failure(monkeypatch):
    original_applicability = statics._assess_membership_applicability
    original_replay = statics._replay_membership
    calls = []

    def refuted_applicability(*args, **kwargs):
        return {**original_applicability(*args, **kwargs), "status": "FAIL"}

    def replay_then_exhaust(*args, **kwargs):
        calls.append(True)
        if len(calls) > 1:
            raise MemoryError("synthetic exhaustion after completed membership")
        return original_replay(*args, **kwargs)

    monkeypatch.setattr(statics, "_assess_membership_applicability", refuted_applicability)
    monkeypatch.setattr(statics, "_replay_membership", replay_then_exhaust)
    result = _replay_subset(monkeypatch, _KEEP)
    assert len(result["memberships"]) == 1
    member = result["memberships"][0]
    assert member["reason"]["applicability_status"] == "FAIL"
    assert all(case["status"] == "PASS" for case in member["cases"])
    assert member["status"] == "FAIL"
    assert "STATICS_REPLAY_UNAVAILABLE" in result["blockers"]
    assert result["status"] == "FAIL"


def test_resource_failure_without_completed_failure_remains_unknown(monkeypatch):
    def exhaust(*args, **kwargs):
        raise MemoryError("synthetic exhaustion before membership")

    monkeypatch.setattr(statics, "_replay_membership", exhaust)
    result = _replay_subset(monkeypatch, _KEEP)
    assert result["memberships"] == []
    assert result["status"] == "UNKNOWN"
    assert result["blockers"] == ["STATICS_REPLAY_UNAVAILABLE"]


@pytest.mark.parametrize("membership_status", ["PASS", "UNKNOWN"])
def test_capacity_rejects_resealed_member_hiding_failed_case(membership_status):
    report = _report("FAIL")
    membership = report["complete_tier_evidence_replay"]["memberships"][0]
    assert membership["cases"][1]["status"] == "FAIL"
    membership["status"] = membership_status
    _reseal_native_replay(report)
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


def test_capacity_allows_membership_failure_due_to_applicability():
    report = _report("FAIL")
    membership = report["complete_tier_evidence_replay"]["memberships"][0]
    membership["cases"][1]["status"] = "PASS"
    membership["reason"] = {"applicability_status": "FAIL"}
    _reseal_native_replay(report)
    diagnostic = tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report)))
    assert diagnostic is not None
    assert diagnostic["producer_status_observed"] == "FAIL"
    assert diagnostic["nonpass_case_count"] == 0


@pytest.mark.parametrize("status", ["FAIL", "UNKNOWN"])
def test_capacity_rejects_unexplained_nonpass_report(status):
    report = _report("PASS")
    report["status"] = status
    report.pop("report_digest")
    _seal(report, "report_digest")
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


def test_capacity_rejects_replay_blocker_not_carried_by_report():
    report = _report("FAIL")
    report["complete_tier_evidence_replay"]["blockers"] = ["REPLAY_FAILURE_DETAIL"]
    _reseal_native_replay(report)
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None


def test_capacity_redacts_relative_forward_slash_paths():
    report = _report("FAIL")
    detail = "cannot open Users/private/file.py"
    report["blockers"] = [detail]
    report["complete_tier_evidence_replay"]["memberships"][0]["cases"][1]["contract_detail"] = detail
    _reseal_native_replay(report)
    result, emitted = tiers._native_capacity_refusal(report, tiers._json_report_wire_bytes(report), 8000)
    assert result["capacity_diagnostic"]["producer_blockers"][0]["redacted"]
    assert result["capacity_diagnostic"]["nonpass_cases"][0]["detail_redacted"]
    assert b"private" not in emitted


def test_capacity_nonascii_case_digest_uses_canonical_utf8():
    report = _report("FAIL")
    report["complete_tier_evidence_replay"]["memberships"][0]["cases"][1]["contract_detail"] = "café differs"
    _reseal_native_replay(report)
    diagnostic = tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report)))
    item = diagnostic["nonpass_cases"][0]
    raw = json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    expected = hashlib.sha256(len(raw).to_bytes(8, "big") + raw).hexdigest()
    assert diagnostic["nonpass_cases_digest"] == "sha256:" + expected


def test_capacity_diagnostic_memory_error_uses_minimal_refusal(monkeypatch):
    report = _report("FAIL")
    raw = tiers._json_report_wire_bytes(report)
    original = binding.value_digest
    calls = []

    def exhaust_once(value):
        calls.append(True)
        if len(calls) == 1:
            raise MemoryError("synthetic diagnostic exhaustion")
        return original(value)

    monkeypatch.setattr(binding, "value_digest", exhaust_once)
    result, _ = tiers._native_capacity_refusal(report, raw, 8000)
    assert result["status"] == "FAIL"
    assert "capacity_diagnostic" not in result


def test_capacity_retains_replay_blocker_when_report_mirrors_it():
    report = _report("FAIL")
    report["complete_tier_evidence_replay"]["blockers"] = ["REPLAY_FAILURE_DETAIL"]
    report["blockers"] = ["REPLAY_FAILURE_DETAIL"]
    _reseal_native_replay(report)
    diagnostic = tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report)))
    assert diagnostic is not None
    assert diagnostic["producer_blockers"] == [{"value": "REPLAY_FAILURE_DETAIL", "redacted": False}]


@pytest.mark.parametrize(("length", "redacted"), [(512, False), (513, True)])
def test_capacity_producer_blocker_length_boundary(length, redacted):
    report = _report("FAIL")
    report["blockers"] = ["é" * length]
    report.pop("report_digest")
    _seal(report, "report_digest")
    diagnostic = tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report)))
    item = diagnostic["producer_blockers"][0]
    assert item == {"value": None if redacted else "é" * length, "redacted": redacted}
    raw = json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert diagnostic["producer_blockers_digest"] == "sha256:" + hashlib.sha256(len(raw).to_bytes(8, "big") + raw).hexdigest()


def test_capacity_drops_last_fail_only_if_needed_to_fit():
    report = _report("FAIL")
    report["blockers"] = ["ONE_BLOCKER"]
    report.pop("report_digest")
    _seal(report, "report_digest")
    raw = tiers._json_report_wire_bytes(report)
    for limit in range(1500, 6000, 16):
        result, emitted = tiers._native_capacity_refusal(report, raw, limit)
        detail = result.get("capacity_diagnostic")
        if detail is not None and not detail["nonpass_cases"]:
            assert len(emitted) <= limit
            assert detail["nonpass_case_count"] == detail["omitted_nonpass_case_count"] == 1
            assert detail["producer_blocker_count"] == detail["omitted_producer_blocker_count"] == 1
            assert detail["producer_blockers"] == []
            break
    else:
        pytest.fail("no limit admitted the diagnostic after omitting its last FAIL case")


def test_capacity_rejects_invalid_anchor_with_other_prefix_fields_consistent():
    report = _report("PASS")
    anchor = {"tier": 1, "tier_name": "FACETS", "required_status": "FAIL",
              "observed_status": "UNKNOWN", "report_digest": None,
              "blockers": ["STATICS_ASSESSMENT_UNAVAILABLE"],
              "failure_stage": "TIER1_FACETS_ASSESSMENT", "exception_type": "OSError"}
    report["prerequisites"] = {"0": report["prerequisites"]["0"]}
    for tier in range(1, 4):
        report["tier_execution"][str(tier)] = statics._tier_execution_record(
            tier, execution_status="NOT_RUN", status="UNKNOWN", reason="Fixture failed.",
            blocking_prerequisite=anchor)
    report.update(status="UNKNOWN", complete_tier_evidence_replay=None,
                  blockers=["STATICS_ASSESSMENT_UNAVAILABLE"])
    report.pop("report_digest")
    _seal(report, "report_digest")
    assert tiers._native_capacity_diagnostic(report, len(tiers._json_report_wire_bytes(report))) is None
