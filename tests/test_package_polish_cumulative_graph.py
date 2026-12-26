from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from verifier.core.namespace import NamespaceObject
from verifier.runtime import core_obligation_union as binding
from verifier.runtime import manifest_gate
from verifier.runtime import package_execution
from verifier.runtime import package_manifest_refresh
from verifier.runtime import package_polish
from verifier.runtime import self_polish_tiers


DIGEST = "sha256:" + "a" * 64


def _route(tier: int) -> dict:
    coordinate = f"OBJECT-{tier}.1"
    return {
        "object_kind": "OBJECT",
        "tier": tier,
        "coordinate": coordinate,
        "obligation_id": f"{coordinate}-cumulative-gate-{tier}",
        "obligation_name": f"Cumulative gate {tier}",
        "semantic_version": "1.0.0",
        "proposition_digest": DIGEST,
        "checking_mechanism": "tests.synthetic.package_graph_gate",
        "scope": "selected package graph source",
        "reason": f"Package gate {tier} must pass for this exact object.",
    }


def _preflight_index(item: NamespaceObject, routes: list[dict]) -> list[dict]:
    rows = []
    for route in routes:
        identity = {
            "object_id": item.object_id,
            "object_digest": item.digest,
            "coordinate": route["coordinate"],
            "tier": route["tier"],
            "proposition_digest": route["proposition_digest"],
        }
        rows.append({
            "object_id": item.object_id,
            "object_kind": route["object_kind"],
            "coordinate": route["coordinate"],
            "tier": route["tier"],
            "instance_digest": binding.value_digest(identity),
        })
    return rows


class _Evidence:
    def __init__(self, calls: list[str], fail_at: int | None) -> None:
        self.calls = calls
        self.fail_at = fail_at

    def evaluate(self, _item, route):
        self.calls.append(route["coordinate"])
        status = "FAIL" if route["tier"] == self.fail_at else "PASS"
        return {
            "status": status,
            "reason": (
                "The exact Tier-1 package object contradicts its selected check."
                if status == "FAIL"
                else "The selected package object passed."
            ),
            "applicability_established": True,
            "applicability_reason": "This exact package object requires the route.",
            "evidence_origin": "PACKAGE_GRAPH_BOUND_FRESH_REPLAY",
        }


def _run_synthetic_instance_prefix(
    monkeypatch, requested_tier: int, *, fail_at: int | None = 1
):
    item = NamespaceObject.create("package-object", "OBJECT", {})
    verifier = NamespaceObject.create("package-verifier", "VERIFIER", {})
    routes = [_route(tier) for tier in range(1, requested_tier + 1)]
    cells = [
        {
            "object_kind": "OBJECT",
            "tier": route["tier"],
            "registered_route_memberships": [route],
        }
        for route in routes
    ]

    def preflight(
        tier, _objects, _kinds, coordinates, obligation_reasons, required_reasons_by_object,
    ):
        assert obligation_reasons is None
        assert required_reasons_by_object == {}
        selected_routes = [
            route
            for route in routes
            if route["tier"] <= tier
            and (coordinates is None or route["coordinate"] in coordinates)
        ]
        selected_cells = [
            cell
            for cell in cells
            if cell["registered_route_memberships"][0] in selected_routes
        ]
        return selected_cells, _preflight_index(item, selected_routes)

    monkeypatch.setattr(
        package_polish, "_obligation_selection_preflight", preflight
    )
    monkeypatch.setattr(
        package_polish.tier_zero_reasons,
        "installed_reason_ledger",
        lambda _root: {"objectives": {}},
    )
    monkeypatch.setattr(
        package_polish, "_route_applies_to_record", lambda *_args: True
    )
    mechanism = SimpleNamespace(BOUNDARY="Synthetic package-graph route.")
    monkeypatch.setattr(
        package_execution, "route_mechanism", lambda _route: mechanism
    )
    monkeypatch.setattr(
        package_execution,
        "evaluate",
        lambda evidence, selected, route: evidence.evaluate(selected, route),
    )

    calls: list[str] = []
    commitment: dict = {}
    rows = package_polish._instance_obligations(
        requested_tier,
        (item,),
        Path("."),
        verifier,
        {"results": []},
        evidence=_Evidence(calls, fail_at),
        selection_commitment=commitment,
    )
    return rows, calls, commitment, routes


def test_package_graph_gate_prefix_is_literal_and_cumulative() -> None:
    assert package_polish._cumulative_gate_depths(1) == (0, 1)
    assert package_polish._cumulative_gate_depths(2) == (0, 1, 2)
    assert package_polish._cumulative_gate_depths(3) == (0, 1, 2, 3)
    with pytest.raises(ValueError, match="PACKAGE_TIER_UNSUPPORTED"):
        package_polish._cumulative_gate_depths(0)


@pytest.mark.parametrize(
    ("requested_tier", "expected_calls"),
    [
        (1, ["OBJECT-1.1"]),
        (2, ["OBJECT-1.1", "OBJECT-2.1"]),
        (3, ["OBJECT-1.1", "OBJECT-2.1", "OBJECT-3.1"]),
    ],
)
def test_package_instance_prefix_executes_each_selected_gate_in_order(
    monkeypatch, requested_tier, expected_calls
) -> None:
    rows, calls, commitment, _routes = _run_synthetic_instance_prefix(
        monkeypatch, requested_tier, fail_at=None
    )

    assert calls == expected_calls
    assert [row["tier"] for row in rows] == list(
        range(1, requested_tier + 1)
    )
    assert all(row["status"] == "PASS" for row in rows)
    assert commitment["status"] == "COMMITTED"


def test_lower_package_gate_failure_stops_higher_graph_execution(
    monkeypatch,
) -> None:
    rows, calls, commitment, _routes = _run_synthetic_instance_prefix(
        monkeypatch, 3
    )

    assert calls == ["OBJECT-1.1"]
    assert [row["tier"] for row in rows] == [1, 2, 3]
    assert rows[0]["status"] == "FAIL"
    for row in rows[1:]:
        assert row["checker_status"] == "NOT_RUN"
        assert row["status"] == "UNKNOWN"
        assert "PACKAGE_INSTANCE_SELECTION_UNAVAILABLE" in row["blockers"]
        assert "required package gate 1 status was FAIL" in (
            row["selected_package_check"]["reason"]
        )
    assert commitment["status"] == "COMMITTED"
    assert commitment["selected_instance_count"] == 3


def _original_kind_tier_zero_report(status: str) -> dict:
    """One sealed Tier-0 prerequisite with an exact catalog closure locus."""

    object_id = "vstd-simulation"
    classification_kind = "MODEL"
    obligation_id = "VSTD-T0.2-object-denominator-closure"
    code = (
        "PACKAGE_ORIGINAL_KIND_CATALOG_CONTRADICTION:"
        if status == "FAIL"
        else "PACKAGE_ORIGINAL_KIND_CATALOG_UNRESOLVED:"
    ) + object_id + ":" + classification_kind
    reason = (
        "The original-kind applicability cell for object vstd-simulation and "
        "kind MODEL is not source-closed."
    )
    next_action = (
        "Audit this exact object/kind against its owned current source, then "
        "bind the source-audited decision."
    )
    finding = {
        "scope": "object",
        "object_id": object_id,
        "object_kind": "SIM",
        "classification_kind": classification_kind,
        "coordinate": "VSTD-T0.2",
        "obligation_id": obligation_id,
        "gate_id": "object-inventory",
        "status": status,
        "code": code,
        "reason": reason,
        "explanation": reason,
        "next_action": next_action,
        "rerun_argv": [
            "vstd", "gate", "--object", object_id,
            "--obligation", obligation_id,
        ],
    }
    obligations = []
    for index in range(1, 10):
        selected_status = status if index == 2 else "PASS"
        obligations.append({
            "coordinate": f"VSTD-T0.{index}",
            "status": selected_status,
            "assessment_reason": (
                reason if index == 2 else "Synthetic prerequisite passed."
            ),
        })
    counts = {
        selected: sum(row["status"] == selected for row in obligations)
        for selected in ("PASS", "FAIL", "UNKNOWN")
    }
    body = {
        "status": status,
        "manifest_digest": DIGEST,
        "obligation_count": 9,
        "obligation_status_counts": counts,
        "obligations": obligations,
        "blockers": [code],
        "findings": [finding],
    }
    return {**body, "report_digest": binding.value_digest(body)}


@pytest.mark.parametrize("status", ["UNKNOWN", "FAIL"])
@pytest.mark.parametrize("requested_tier", [1, 2, 3])
def test_original_kind_tier_zero_nonpass_stops_exact_cumulative_prefix(
    monkeypatch: pytest.MonkeyPatch,
    status: str,
    requested_tier: int,
) -> None:
    """No numeric polish may execute above a non-PASS admission closure."""

    zero = _original_kind_tier_zero_report(status)
    monkeypatch.setattr(
        package_polish.tier_zero, "assess_tier_zero", lambda _root: zero,
    )
    monkeypatch.setattr(
        package_polish.self_polish_tiers,
        "assess_self_polish_tier",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("a higher native tier ran after Tier-0 non-PASS")
        ),
    )

    if requested_tier < 3:
        diagnostics = package_polish._run_native_diagnostics(
            requested_tier, Path("."),
        )
    else:
        blocking = {
            "tier": 0,
            "tier_name": "ADMISSION",
            "required_status": "PASS",
            "observed_status": status,
            "report_digest": zero["report_digest"],
            "blockers": zero["blockers"],
        }
        execution = {
            "0": package_polish._native_execution_record(
                0,
                execution_status="EXECUTED",
                status=status,
                reason="Fresh Tier 0 admission was executed.",
                evidence_digest=zero["report_digest"],
            ),
            **{
                str(depth): package_polish._native_execution_record(
                    depth,
                    execution_status="NOT_RUN",
                    status="UNKNOWN",
                    reason="Tier 0 did not pass.",
                    blocking_prerequisite=blocking,
                )
                for depth in range(1, 4)
            },
        }
        body = {
            "status": status,
            "prerequisites": {"0": zero},
            "tier_execution": execution,
            "complete_tier_evidence_replay": None,
            "post_replay_full_source_recapture": "UNKNOWN",
            "claim_scope": "SOURCE_NATIVE_DIAGNOSTICS_NOT_PACKAGE_INSTANCES",
        }
        diagnostics = {**body, "report_digest": binding.value_digest(body)}

    assert diagnostics["status"] == status
    assert set(diagnostics["prerequisites"]) == {"0"}
    assert diagnostics["tier_execution"]["0"]["execution_status"] == "EXECUTED"
    for depth in range(1, requested_tier + 1):
        skipped = diagnostics["tier_execution"][str(depth)]
        assert skipped["execution_status"] == "NOT_RUN"
        assert skipped["status"] == "UNKNOWN"
        assert skipped["blocking_prerequisite"]["tier"] == 0
        assert skipped["blocking_prerequisite"]["observed_status"] == status

    reference = package_polish._native_diagnostic_reference(diagnostics)
    records = reference["prerequisites"]["0"]["nonpass_records"]
    selected = next(
        row for row in records
        if row.get("path") == "$.prerequisites.0.findings[0]"
    )
    source = zero["findings"][0]
    for field in (
        "gate_id", "object_id", "object_kind", "classification_kind",
        "obligation_id", "reason", "next_action", "rerun_argv",
    ):
        assert selected[field] == source[field]

    findings = package_polish._package_findings_with_exact_native_focus({
        "status": status,
        "obligation_instances": [],
        "kind_requirements": {},
        "blockers": ["PACKAGE_NATIVE_DIAGNOSTICS_NOT_PASS"],
        "native_diagnostics": reference,
    })
    promoted = next(
        row for row in findings
        if row.get("diagnostic_path")
        == "$.prerequisites.0.findings[0]"
    )
    for field in (
        "gate_id", "object_id", "object_kind", "classification_kind",
        "obligation_id", "reason", "next_action", "rerun_argv",
    ):
        assert promoted[field] == source[field]

    assert package_polish._native_execution_prefix_complete(
        diagnostics,
        requested_tier=requested_tier,
        source_coordinate_digest=DIGEST,
        manifest_digest=DIGEST,
    )


def test_lower_gate_finding_retains_exact_focus_and_action(monkeypatch) -> None:
    rows, _calls, _commitment, routes = _run_synthetic_instance_prefix(
        monkeypatch, 3
    )
    finding = manifest_gate.instance_findings(rows[0], routes[0])[0]

    assert finding["gate_id"] == "instance-evidence"
    assert finding["object_id"] == "package-object"
    assert finding["obligation_id"] == "OBJECT-1.1-cumulative-gate-1"
    assert (
        "The exact Tier-1 package object contradicts its selected check."
        in finding["reason"]
    )
    assert finding["next_action"]
    assert finding["rerun_argv"] == [
        "vstd",
        "gate",
        "--object",
        "package-object",
        "--obligation",
        "OBJECT-1.1-cumulative-gate-1",
    ]


@pytest.mark.parametrize("tier", [1, 2, 3])
def test_default_numeric_dispatch_selects_root_package_graph_not_native(
    monkeypatch, tmp_path, tier
) -> None:
    refresh_digest = "sha256:" + "b" * 64
    monkeypatch.setattr(
        package_manifest_refresh,
        "ensure_current_manifest",
        lambda source_root, **_kwargs: {
            "schema_version": package_manifest_refresh.RECEIPT_SCHEMA,
            "status": "CURRENT",
            "before_digest": refresh_digest,
            "after_digest": refresh_digest,
            "backup_digest": None,
            "source_census_digest": DIGEST,
            "migration_mechanism_digest": DIGEST,
            "refresh_is_admission": False,
            "refresh_is_polish": False,
        },
    )

    class DispatchObserved(Exception):
        pass

    def selected(requested_tier, source_root, *, cancelled):
        assert requested_tier == tier
        assert Path(source_root) == tmp_path
        assert cancelled is False
        raise DispatchObserved

    monkeypatch.setattr(package_polish, "assess_package_polish", selected)
    monkeypatch.setattr(
        self_polish_tiers,
        "assess_self_polish_tier",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("default numeric Polish selected native specimens")
        ),
    )

    with pytest.raises(DispatchObserved):
        self_polish_tiers.handle_self_polish_tier_argv([
            str(tier),
            "--source-root",
            str(tmp_path),
            "--manifest-refresh",
            "check",
        ])



def _blocking_rows(failures: int, unknowns: int) -> list[dict]:
    rows = [
        {"object_id": f"fixture-object-with-a-long-identifier-{index:05d}",
         "coordinate": f"OBJECT-2.{index % 7}", "status": status}
        for index, status in enumerate(
            ["FAIL"] * failures + ["UNKNOWN"] * unknowns)
    ]
    rows.append({"object_id": "passing-object", "coordinate": "OBJECT-2.1",
                 "status": "PASS"})
    return rows


def test_blocked_gate_reason_names_a_small_blocking_set_in_full() -> None:
    reason = package_polish._blocked_gate_reason(
        2, "FAIL", _blocking_rows(2, 1), 3)

    assert "Package gate 3 was not executed because required package gate 2 " \
        "status was FAIL." in reason
    for index in range(3):
        assert f"fixture-object-with-a-long-identifier-{index:05d}" in reason
    assert "passing-object" not in reason
    assert "more" not in reason


def test_blocked_gate_reason_stays_bounded_for_a_large_blocking_set() -> None:
    """Thousands of skipped rows copy this text twice, so its size is a wire cost."""
    rows = _blocking_rows(87, 1500)

    reason = package_polish._blocked_gate_reason(2, "FAIL", rows, 3)

    assert len(reason.encode("utf-8")) <= 2048
    assert "required package gate 2 status was FAIL" in reason
    # Refuting instances come first; the rest are counted and digest-bound, and
    # each one remains a full row at the blocking tier in the same report.
    assert "fixture-object-with-a-long-identifier-00000" in reason
    assert "87 FAIL" in reason and "1500 UNKNOWN" in reason
    expected = binding.value_digest([
        f"{row['object_id']}:{row['coordinate']}={row['status']}"
        for row in rows if row["status"] != "PASS"
    ])
    assert expected in reason


def test_blocked_gate_reason_is_deterministic_for_the_same_blocking_set() -> None:
    rows = _blocking_rows(30, 30)

    assert package_polish._blocked_gate_reason(1, "FAIL", rows, 2) == \
        package_polish._blocked_gate_reason(1, "FAIL", list(rows), 2)


class _CountingPath(str):
    """A diagnostic path that counts how often a lookup compares it."""

    comparisons = 0

    def __eq__(self, other):
        type(self).comparisons += 1
        return str.__eq__(self, other)

    __hash__ = str.__hash__


def _native_focus_fixture(count: int):
    findings, records = [], []
    for index in range(count):
        object_id = f"object-{index:05d}"
        path = f"$.prerequisites.0.obligations[{index}]"
        findings.append({
            "scope": "object", "diagnostic_path": path, "object_id": object_id,
            "obligation_id": "VSTD-T0.2-namespace-admission", "gate_id": "namespace-admission",
            "status": "UNKNOWN", "code": "PACKAGE_NATIVE_DIAGNOSTIC_NONPASS",
            "reason": "generic", "explanation": "generic", "next_action": "generic",
            "rerun_argv": None,
        })
        records.append({
            "path": _CountingPath(path), "object_id": object_id,
            "obligation_id": "VSTD-T0.2-namespace-admission",
            "gate_id": "namespace-admission", "coordinate": "VSTD-T0.2",
            "reason": f"exact reason {index}", "next_action": f"exact action {index}",
            "rerun_argv": ["vstd", "gate", "--object", object_id,
                           "--obligation", "VSTD-T0.2-namespace-admission"],
        })
    return findings, records


def _focused(monkeypatch, findings, records):
    monkeypatch.setattr(manifest_gate, "package_findings", lambda _report: findings)
    return package_polish._package_findings_with_exact_native_focus({
        "blockers": [], "requested_tier": 3,
        "native_diagnostics": {"prerequisites": {"0": {"nonpass_records": records}}},
    })


def test_native_focus_restores_each_findings_exact_record(monkeypatch) -> None:
    findings, records = _native_focus_fixture(40)
    focused = _focused(monkeypatch, findings, records)
    assert [row["reason"] for row in focused] == [f"exact reason {i}" for i in range(40)]
    assert [row["next_action"] for row in focused] == [f"exact action {i}" for i in range(40)]
    assert all(row["coordinate"] == "VSTD-T0.2" for row in focused)


def test_native_focus_takes_the_first_record_that_matches_every_condition(monkeypatch) -> None:
    findings, records = _native_focus_fixture(3)
    wrong_argv = {**records[1], "reason": "wrong argv", "rerun_argv": ["x"]}
    later = {**records[1], "reason": "later duplicate"}
    focused = _focused(monkeypatch, findings, [records[0], wrong_argv, records[1], later, records[2]])
    assert focused[1]["reason"] == "exact reason 1"


def test_native_focus_cost_is_linear_in_findings_and_records(monkeypatch) -> None:
    """A repository-scale report holds ~30k findings and ~16k records."""
    findings, records = _native_focus_fixture(1500)
    _CountingPath.comparisons = 0
    _focused(monkeypatch, findings, records)
    # A scan per finding compares ~n/2 record paths each: over a million comparisons.
    assert _CountingPath.comparisons < 20 * len(records)


def _synthetic_native_tier3(manifest_digest: str) -> dict:
    """A sealed Tier 0-3 native report: real records, synthetic lower bodies."""
    coordinate = {"source_head": "1" * 40, "source_tree": "2" * 40,
                  "source_manifest_digest": DIGEST, "source_worktree_status_digest": DIGEST}
    coordinate_digest = binding.value_digest(coordinate)
    zero = {
        "status": "PASS", "manifest_digest": manifest_digest, "obligation_count": 9,
        "obligation_status_counts": {"PASS": 9, "FAIL": 0, "UNKNOWN": 0},
        "obligations": [{"coordinate": f"VSTD-T0.{index}", "status": "PASS",
                         "assessment_reason": "Synthetic repository admission passed."}
                        for index in range(1, 10)],
    }
    prerequisites = {"0": {**zero, "report_digest": binding.value_digest(zero)}}
    for depth in (1, 2):
        lower = {"schema_version": package_polish.self_polish_tiers.REPORT_SCHEMA, "tier": depth,
                 "status": "PASS", "source_coordinate": coordinate,
                 "source_coordinate_digest": coordinate_digest,
                 "post_replay_full_source_recapture": "PASS"}
        prerequisites[str(depth)] = {**lower, "report_digest": binding.value_digest(lower)}
    replay = {"status": "PASS", "blockers": [], "receipt_digest": "sha256:" + "b" * 64}
    execution = {
        str(depth): package_polish._native_execution_record(
            depth, execution_status="EXECUTED", status="PASS",
            reason=f"Synthetic native Tier {depth} execution passed.",
            evidence_digest=(prerequisites[str(depth)]["report_digest"] if depth <= 2
                             else replay["receipt_digest"]))
        for depth in range(4)
    }
    body = {"tier": 3, "status": "PASS", "source_coordinate": coordinate,
            "source_coordinate_digest": coordinate_digest,
            "post_replay_full_source_recapture": "PASS", "prerequisites": prerequisites,
            "tier_execution": execution, "complete_tier_evidence_replay": replay,
            "claim_scope": "SOURCE_NATIVE_DIAGNOSTICS_NOT_PACKAGE_INSTANCES"}
    return {**body, "report_digest": binding.value_digest(body)}


def test_tier4_native_execution_prefix_binds_fresh_closure_replay() -> None:
    import json
    from copy import deepcopy

    import jsonschema
    from verifier.runtime import self_polish_native_extension_replay as extension_replay

    root = Path(__file__).resolve().parents[1]
    tier3 = _synthetic_native_tier3(DIGEST)
    assert package_polish._native_execution_prefix_complete(
        tier3, requested_tier=3, source_coordinate_digest=tier3["source_coordinate_digest"],
        manifest_digest=DIGEST)
    # A fresh replay of every installed Tier 4 triad on this source tree.
    closure = extension_replay.replay_closure(
        root, source_coordinate_digest=tier3["source_coordinate_digest"])
    assert closure["status"] == "PASS" and closure["blockers"] == []
    assert closure["membership_count"] == 32 and closure["case_count"] == 96
    assert all([case["status"] for case in row["cases"]] == ["PASS"] * 3
               for row in closure["memberships"])

    def assembled(replay: dict, *, evidence: str | None = None) -> dict:
        body = {key: value for key, value in tier3.items() if key != "report_digest"}
        body["tier"] = 4
        body["prerequisites"] = {**tier3["prerequisites"], "3": tier3}
        body["tier_execution"] = {**tier3["tier_execution"], "4": package_polish._native_execution_record(
            4, execution_status="EXECUTED", status=replay["status"],
            reason="Synthetic Tier 4 CLOSURE execution.",
            evidence_digest=evidence or replay["receipt_digest"])}
        body["tier4_closure_replay"] = replay
        body["tier4_extension_case_count"] = replay["membership_count"]
        return {**body, "report_digest": binding.value_digest(body)}

    def accepted(report: dict) -> bool:
        return package_polish._native_execution_prefix_complete(
            report, requested_tier=4,
            source_coordinate_digest=report["source_coordinate_digest"],
            manifest_digest=DIGEST,
        )

    diagnostic = assembled(closure)
    assert accepted(diagnostic)
    # The record must bind the replay receipt, not the static membership list.
    assert not accepted(assembled(closure, evidence=binding.value_digest(
        closure["registry"]["memberships"])))
    # A replay whose content no longer matches its receipt is refused.
    tampered = deepcopy(closure)
    tampered["memberships"][0]["cases"][0]["status"] = "FAIL"
    assert not accepted(assembled(tampered, evidence=closure["receipt_digest"]))
    # A Tier 4 record without its replay is refused.
    missing = deepcopy(diagnostic)
    missing.pop("tier4_closure_replay")
    missing.pop("report_digest")
    missing["report_digest"] = binding.value_digest(missing)
    assert not accepted(missing)

    package_schema = json.loads((
        root / "src/verifier/schemas/verifier-manifest-package-polish-2.schema.json"
    ).read_bytes())
    native_schema = {
        "$schema": package_schema["$schema"],
        "$defs": package_schema["$defs"],
        "$ref": "#/$defs/closureNativeDiagnostics",
    }
    jsonschema.Draft202012Validator(native_schema).validate(
        package_polish._native_diagnostic_reference(diagnostic)
    )


def _reuse_fixture(tmp_path, monkeypatch):
    """A source tree whose coordinate is its exact bytes, and a counting fresh run."""
    source = tmp_path / "source"
    source.mkdir(parents=True)
    (source / "objects.vstd").write_bytes(b"{}\n")
    (source / "reasons.vstd").write_bytes(b"# reasons\n")
    (source / "a.py").write_bytes(b"A = 1\n")
    store = tmp_path / "store"

    def coordinate(root):
        files = sorted(path for path in Path(root).rglob("*") if path.is_file())
        return {"source_manifest_digest": binding.value_digest(
            {path.relative_to(root).as_posix(): binding.bytes_digest(path.read_bytes())
             for path in files})}

    monkeypatch.setattr(package_polish.self_polish_statics, "_capture_coordinate", coordinate)
    calls = []

    def fresh(tier, source_root=".", *, cancelled=False, worker_authority=None, closing=None,
              blockers=(), extra=None):
        calls.append(tier)
        digest = coordinate(Path(source_root))["source_manifest_digest"]
        if closing is not None:
            closing.update(blockers=list(blockers), post_replay_source_recapture="PASS",
                           post_replay_manifest_recapture="PASS")
        body = {"requested_tier": tier, "status": "UNKNOWN", "blockers": list(blockers),
                "evaluated_source": digest, "run": len(calls), **(extra or {})}
        return {**body, "report_digest": binding.value_digest(body)}

    monkeypatch.setattr(package_polish, "_assess_package_polish_fresh", fresh)
    return source, store, calls


def test_polish_reuse_returns_the_retained_report_only_for_identical_inputs(
        tmp_path, monkeypatch) -> None:
    source, store, calls = _reuse_fixture(tmp_path, monkeypatch)
    first = package_polish.assess_package_polish(4, source, reuse_store=store)
    assert calls == [4] and len(list(store.glob("*.json"))) == 1
    # Nothing changed: the retained report is returned and nothing re-executes.
    second = package_polish.assess_package_polish(4, source, reuse_store=store)
    assert calls == [4] and second == first
    # Another tier is another input.
    package_polish.assess_package_polish(3, source, reuse_store=store)
    assert calls == [4, 3]
    # One changed byte anywhere in the source reruns the assessment.
    (source / "a.py").write_bytes(b"A = 2\n")
    third = package_polish.assess_package_polish(4, source, reuse_store=store)
    assert calls == [4, 3, 4] and third["evaluated_source"] != first["evaluated_source"]
    # Restoring the bytes reuses the first retained report again.
    (source / "a.py").write_bytes(b"A = 1\n")
    assert package_polish.assess_package_polish(4, source, reuse_store=store) == first
    assert calls == [4, 3, 4]
    # Without a store every call is fresh.
    package_polish.assess_package_polish(4, source)
    assert calls == [4, 3, 4, 4]


def test_polish_reuse_refuses_altered_entries_inner_stores_and_transient_reports(
        tmp_path, monkeypatch) -> None:
    source, store, calls = _reuse_fixture(tmp_path, monkeypatch)
    first = package_polish.assess_package_polish(4, source, reuse_store=store)
    entry, = store.glob("*.json")
    # An altered retained report is never returned.
    entry.write_bytes(entry.read_bytes().replace(b'"run":1', b'"run":9'))
    again = package_polish.assess_package_polish(4, source, reuse_store=store)
    assert calls == [4, 4] and again["run"] == 2 and again != first
    # A store inside the source would move its own coordinate: no reuse.
    inner = source / "store"
    package_polish.assess_package_polish(4, source, reuse_store=inner)
    package_polish.assess_package_polish(4, source, reuse_store=inner)
    assert calls == [4, 4, 4, 4] and not inner.exists()

    # A report that depends on a transient condition, or carries a blocker
    # that is free text rather than a code, is not retained, wherever in the
    # report the blocker sits.  The second case is the report a crashed
    # worker start produced in the first real-repository trial.
    cases = (
        {"blockers": ["PACKAGE_ASSESSMENT_UNAVAILABLE"]},
        {"blockers": ["\n An attempt has been made to start a new process ...\n",
                      "PACKAGE_NATIVE_DIAGNOSTICS_NOT_RUN"]},
        {"blockers": ["PACKAGE_NATIVE_DIAGNOSTICS_NOT_RUN"]},
        {"extra": {"native": {"tier_blockers": ["RUNNER_EXTENSION_EXIT_TIMEOUT"]}}},
        {"extra": {"stage": {"blocker": None}}},
    )
    for index, case in enumerate(cases):
        other, other_store, other_calls = _reuse_fixture(tmp_path / f"t{index}", monkeypatch)
        real = package_polish._assess_package_polish_fresh
        monkeypatch.setattr(package_polish, "_assess_package_polish_fresh",
                            lambda *args, _real=real, _case=case, **kwargs: _real(*args, **kwargs, **_case))
        package_polish.assess_package_polish(4, other, reuse_store=other_store)
        package_polish.assess_package_polish(4, other, reuse_store=other_store)
        assert other_calls == [4, 4] and not list(other_store.glob("*.json")), case
    # A deterministic coded verdict is still retained.
    kept, kept_store, kept_calls = _reuse_fixture(tmp_path / "kept", monkeypatch)
    real = package_polish._assess_package_polish_fresh
    monkeypatch.setattr(package_polish, "_assess_package_polish_fresh",
                        lambda *args, **kwargs: real(*args, **kwargs, blockers=[
                            "REPORT_CAPACITY_EXHAUSTED", "PACKAGE_ORIGINAL_KIND_CATALOG_REFUSED:X"]))
    package_polish.assess_package_polish(4, kept, reuse_store=kept_store)
    package_polish.assess_package_polish(4, kept, reuse_store=kept_store)
    assert kept_calls == [4] and len(list(kept_store.glob("*.json"))) == 1


def test_polish_reuse_requires_worker_authority_inside_its_lifecycle(
        tmp_path, monkeypatch) -> None:
    import json

    source, store, calls = _reuse_fixture(tmp_path, monkeypatch)
    window = {"now": 100}
    lifecycle = json.dumps({"valid_from": 50, "valid_until": 200}).encode()

    authority = SimpleNamespace(
        verifier_id="v", verifier_digest=DIGEST, collection_digest=DIGEST,
        exchange=SimpleNamespace(
            parent_bytes=b"parent", expected_parent_digest=binding.bytes_digest(b"parent"),
            read_current_lifecycle=lambda: (lifecycle, binding.bytes_digest(lifecycle), window["now"]),
            fixture_only=True))
    first = package_polish.assess_package_polish(4, source, worker_authority=authority, reuse_store=store)
    assert package_polish.assess_package_polish(
        4, source, worker_authority=authority, reuse_store=store) == first
    assert calls == [4]
    # After the lifecycle window a fresh run decides the authority again.
    window["now"] = 250
    package_polish.assess_package_polish(4, source, worker_authority=authority, reuse_store=store)
    assert calls == [4, 4]


def test_fresh_polish_runs_inside_exact_input_scopes_and_releases_them(
    monkeypatch,
) -> None:
    from verifier.runtime import (
        namespace_discovery,
        package_contract_profiles,
        package_semantic_review_admission,
    )

    seen = []

    def unscoped(tier, source_root=".", *, cancelled=False, worker_authority=None,
                 closing=None):
        seen.append((
            namespace_discovery._SCOPE_DEPTH,
            package_contract_profiles._SCOPE_DEPTH,
            package_semantic_review_admission._SCOPE_DEPTH,
        ))
        # Inside the scope every lookup is the document an unscoped call builds,
        # and a caller's edit to its copy never reaches the next caller.
        kind = sorted(package_contract_profiles.document()["profiles"])[0]
        first = package_contract_profiles.profile(kind)
        first["source_routes"] = {}
        assert package_contract_profiles.profile(kind) \
            == package_contract_profiles._build_document()["profiles"][kind]
        if tier == 9:
            raise RuntimeError("stopped")
        return {"requested_tier": tier}

    monkeypatch.setattr(package_polish, "_assess_package_polish_unscoped", unscoped)
    assert package_polish._assess_package_polish_fresh(4, ".") == {"requested_tier": 4}
    with pytest.raises(RuntimeError, match="stopped"):
        package_polish._assess_package_polish_fresh(9, ".")
    assert seen == [(1, 1, 1), (1, 1, 1)]
    # Nothing is kept once the command ends, whether it returned or raised.
    assert namespace_discovery._SCOPE_DEPTH == 0
    assert package_contract_profiles._SCOPE_DEPTH == 0
    assert package_contract_profiles._SCOPED_DOCUMENT is None
    assert package_semantic_review_admission._SCOPE_DEPTH == 0
    assert package_semantic_review_admission._SCOPED_ANALYSES == {}


def test_closure_declared_names_are_kept_only_per_exact_bytes(tmp_path) -> None:
    from verifier.runtime import package_source_contracts as contracts

    lock = b'version = 1\n[[package]]\nname = "Alpha_Pkg"\n[[package]]\nname = "beta"\n'
    changed = lock.replace(b'"beta"', b'"gamma"')
    pyproject = b'[project]\ndependencies = ["Delta>=1"]\n'
    for name, raw, direct in (
        ("uv.lock", lock, contracts._closure_lock_names(lock)),
        ("uv.lock", changed, contracts._closure_lock_names(changed)),
        ("pyproject.toml", pyproject, contracts._closure_pyproject_names(pyproject)),
    ):
        digest = contracts._closure_digest(raw)
        assert contracts._closure_declared_names(name, raw, digest) == frozenset(direct)
        # A second lookup returns the same names without parsing again.
        assert contracts._closure_declared_names(name, raw, digest) == frozenset(direct)
    assert contracts._closure_declared_names(
        "uv.lock", lock, contracts._closure_digest(lock)) \
        != contracts._closure_declared_names(
            "uv.lock", changed, contracts._closure_digest(changed))

    # The index still reads and matches the bytes on every build, so a file that
    # changed after its census was taken is refused even when its old names are kept.
    (tmp_path / "uv.lock").write_bytes(lock)
    files = {"uv.lock": contracts._closure_digest(lock)}
    assert contracts._ClosureIndex(tmp_path, files).errors == []
    (tmp_path / "uv.lock").write_bytes(changed)
    rebuilt = contracts._ClosureIndex(tmp_path, files)
    assert rebuilt.errors == [contracts._CLOSURE_CHANGED]
    assert rebuilt.distributions == frozenset()


def test_import_closure_memo_keeps_answers_and_still_refuses_changed_bytes(tmp_path) -> None:
    from verifier.runtime import package_source_contracts as contracts

    (tmp_path / "src" / "pkg").mkdir(parents=True)
    sources = {
        "pyproject.toml": b'[project]\nname = "pkg"\ndependencies = ["requests"]\n',
        "src/pkg/__init__.py": b"",
        "src/pkg/a.py": b"import os\nimport requests\nfrom pkg import b\nfrom . import b as c\n",
        "src/pkg/b.py": b"try:\n    import missing_optional\nexcept ImportError:\n    pass\nimport absent\n",
    }
    for path, raw in sources.items():
        (tmp_path / path).write_bytes(raw)
    files = {path: contracts._closure_digest(raw) for path, raw in sources.items()}
    owned = frozenset(files)
    paths = sorted(files)

    def closure(memo):
        errors: list[str] = []
        return contracts._import_closure(tmp_path, paths, files, owned, errors, memo), errors

    fresh = closure(None)
    memo: dict = {}
    assert closure(memo) == fresh
    # The second call reuses the layout and the parses, and answers the same.
    assert set(memo) == {"layout", "parsed"} and len(memo["parsed"]) == 3
    assert closure(memo) == fresh
    assert fresh[0]["closure_guarded_optional_import_count"] == 1
    assert any("absent" in error for error in fresh[1])

    # A byte changed after the census is still refused with the memo in place.
    (tmp_path / "src/pkg/a.py").write_bytes(b"import os\n")
    changed_result, changed_errors = closure(memo)
    assert changed_errors == closure(None)[1]
    assert contracts._CLOSURE_CHANGED in changed_errors
    (tmp_path / "pyproject.toml").write_bytes(b"[project]\n")
    assert contracts._CLOSURE_CHANGED in closure(memo)[1]


def _reference_unshadowed_import_target(head, tree, aliases, params, local_assigned, expected_targets):
    import ast as _ast
    from verifier.runtime import package_kind_requirements as kinds_req

    target = aliases.get(head)
    if (target not in expected_targets or head in params or head in local_assigned
            or kinds_req._sc_name_rebound_at_module_level(tree, head)):
        return None
    seen_targets = set()
    for sub in _ast.walk(tree):
        if isinstance(sub, _ast.Import):
            for alias in sub.names:
                bound = alias.asname or alias.name.split(".")[0]
                if bound == head:
                    seen_targets.add(alias.name if alias.asname else alias.name.split(".")[0])
        elif isinstance(sub, _ast.ImportFrom):
            for alias in sub.names:
                bound = alias.asname or alias.name
                if bound == head:
                    if sub.level or not sub.module or alias.name == "*":
                        return None
                    seen_targets.add(sub.module + "." + alias.name)
    return target if seen_targets == {target} else None


def test_indexed_import_targets_answer_as_the_full_walk_does_on_every_source() -> None:
    import ast as _ast
    from verifier.runtime import package_kind_requirements as kinds_req

    root = Path(__file__).resolve().parents[1]
    checked = 0
    sources = sorted((root / "src").rglob("*.py")) + [None]
    for path in sources:
        if path is None:
            text = (
                "from . import enum\nimport enum as e\nfrom enum import Enum\n"
                "from os import *\nimport os.path\nimport os\n"
                "def f():\n    from dataclasses import dataclass\n"
            )
        else:
            text = path.read_text(encoding="utf-8")
        tree = _ast.parse(text)
        aliases = {}
        for sub in _ast.walk(tree):
            if isinstance(sub, _ast.Import):
                for alias in sub.names:
                    aliases.setdefault(alias.asname or alias.name.split(".")[0],
                                       alias.name if alias.asname else alias.name.split(".")[0])
            elif isinstance(sub, _ast.ImportFrom):
                for alias in sub.names:
                    aliases.setdefault(alias.asname or alias.name,
                                       f"{sub.module}.{alias.name}")
        heads = sorted(set(aliases) | {"enum", "os", "*", "missing"})
        for head in heads:
            for expected in (frozenset({aliases.get(head)}), frozenset({"enum", "os"})):
                for params in (set(), {head}):
                    assert kinds_req._sc_unshadowed_import_target(
                        head, tree, aliases, params, set(), expected,
                    ) == _reference_unshadowed_import_target(
                        head, tree, aliases, params, set(), expected,
                    ), (path, head, expected)
                    checked += 1
    assert checked > 1000


def test_inert_class_vocab_answer_is_kept_on_the_cached_module_load() -> None:
    import hashlib

    from verifier.runtime import package_kind_requirements as kinds_req
    from verifier.runtime import package_semantic_review_records as records_review

    root = Path(__file__).resolve().parents[1]
    rel = "src/verifier/runtime/package_contract_profiles.py"
    raw = (root / rel).read_bytes()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    info = kinds_req._sc_load_module(root, rel, digest, records_review._PRIVATE_CALLABLE_NAMES)
    assert info is not None
    fresh = kinds_req._sc_unreferenced_inert_class_vocab_targets_uncached(info)
    assert kinds_req._sc_unreferenced_inert_class_vocab_targets(info) == fresh
    assert info["_sc_unreferenced_inert_class_vocab_targets"] == fresh
    assert kinds_req._sc_unreferenced_inert_class_vocab_targets(info) is (
        info["_sc_unreferenced_inert_class_vocab_targets"])
    # Changed bytes never reach the kept load.
    assert kinds_req._sc_load_module(root, rel, "sha256:" + "0" * 64, frozenset()) is None


def _unreviewed_absence_stub(decision):
    import json

    from verifier.runtime.package_kind_requirements import KindRequirements

    stub = object.__new__(KindRequirements)
    row = {"object_id": "obj", "surfaces": ["file:src/a.py", "file:src/b.py"],
           "classification": {} if decision is None else {"ROBOT": decision}}
    stub.declarations = {"obj": row}
    stub._discovered_surface_paths = {"file:src/a.py": "src/a.py", "file:src/b.py": "src/b.py"}
    stub._current_refutation_context = {"files": {"src/a.py": "sha256:" + "a" * 64,
                                                  "src/b.py": "sha256:" + "b" * 64}}
    seen = []

    def replay(object_id, kind):
        seen.append((object_id, kind, json.loads(json.dumps(row["classification"].get(kind)))))
        return {"kind": kind, "status": "DOCUMENTED",
                "refutation_receipt_digest": "sha256:" + "c" * 64, "source_census_digest": "sha256:" + "d" * 64}

    stub.documented_source_kind_absence = replay
    return stub, row, seen


def test_unreviewed_absence_replays_only_an_unanswered_role_and_restores_the_row() -> None:
    import copy

    for decision in (None, {"status": "UNRESOLVED", "reason": "UNRESOLVED.", "evidence": []}):
        stub, row, seen = _unreviewed_absence_stub(decision)
        before = copy.deepcopy(row)
        assert stub.unreviewed_source_kind_absence("obj", "ROBOT")["status"] == "DOCUMENTED"
        assert row == before
        assert seen[0][2]["status"] == "DOES_NOT_APPLY"
        assert seen[0][2]["evidence"] == [{"path": "src/a.py", "sha256": "sha256:" + "a" * 64},
                                          {"path": "src/b.py", "sha256": "sha256:" + "b" * 64}]
    for status in ("APPLIES", "DOES_NOT_APPLY"):
        stub, row, seen = _unreviewed_absence_stub({"status": status, "reason": "x", "evidence": []})
        assert stub.unreviewed_source_kind_absence("obj", "ROBOT") is None
        assert seen == []
    stub, row, seen = _unreviewed_absence_stub(None)
    stub._current_refutation_context = {"files": {"src/a.py": "sha256:" + "a" * 64}}
    assert stub.unreviewed_source_kind_absence("obj", "ROBOT") is None
    assert seen == []


def test_unreviewed_absence_counts_only_a_documented_receipt_for_this_census() -> None:
    from verifier.runtime import package_contract_coverage as coverage

    class Kinds:
        report = {"source_census_digest": "sha256:" + "d" * 64}

        def __init__(self, answer):
            self.answer = answer

        def unreviewed_source_kind_absence(self, object_id, kind):
            return self.answer

    good = {"kind": "ROBOT", "status": "DOCUMENTED",
            "refutation_receipt_digest": "sha256:" + "c" * 64, "source_census_digest": "sha256:" + "d" * 64}
    assert coverage._proven_unreviewed_owned_source_absence(Kinds(good), "obj", "ROBOT") == "sha256:" + "c" * 64
    for bad in (None, {**good, "status": "UNKNOWN"}, {**good, "kind": "MARKET"},
                {**good, "source_census_digest": "sha256:" + "e" * 64}, {**good, "extra": 1},
                {**good, "refutation_receipt_digest": "c"}):
        assert coverage._proven_unreviewed_owned_source_absence(Kinds(bad), "obj", "ROBOT") is None
