"""Terminology: command-line interface (CLI); Verifier Standard (VSTD).

Tests for the target-neutral public CLI surface."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from verifier.runtime.public_cli import build_parser, main
from verifier.runtime.self_polish_estate import EstateError


def _manifest(project: Path) -> Path:
    (project / "input.txt").write_text("21", encoding="utf-8")
    (project / "double.py").write_text(
        "import json, sys\n"
        "value = int(open(sys.argv[1], encoding='utf-8').read())\n"
        "json.dump({'doubled': value * 2}, open(sys.argv[2], 'w', encoding='utf-8'))\n",
        encoding="utf-8",
    )
    manifest = {
        "claim": {
            "id": "RUN-PUBLIC-TEST",
            "title": "Public CLI test",
            "statement": "The declared command doubles the input integer.",
            "scope": "test fixture",
            "limitations": ["single integer"],
            "falsification_condition": "the declared output is absent or changes on rerun",
        },
        "command": [sys.executable, "double.py", "input.txt", "output.json"],
        "cwd": ".",
        "inputs": [
            {"path": "double.py", "role": "entrypoint_source"},
            {"path": "input.txt", "role": "primary_input"},
        ],
        "outputs": [{"path": "output.json", "role": "primary_output"}],
        "determinism_declared": "DETERMINISTIC",
    }
    path = project / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def test_public_parser_has_no_target_specific_generation_commands() -> None:
    parser = build_parser()
    assert parser.parse_args(["validate", "receipt.json"]).command == "validate"
    assert parser.parse_args(["data", "export", "receipt.json"]).data_command == "export"
    assert parser.parse_args(["plan", "manifest.json"]).command == "plan"
    assert parser.parse_args(["demo"]).command == "demo"
    assert (
        parser.parse_args(["compare-platforms", "linux", "windows", "macos"]).command
        == "compare-platforms"
    )
    surface = parser.parse_args(["surface", "analyze", "geometry.json", "--plan"])
    assert surface.command == "surface"
    assert surface.surface_command == "analyze"
    assert surface.plan is True
    assert (
        parser.parse_args(["artifact", "verify", "bundle"]).artifact_command
        == "verify"
    )
    assert (
        parser.parse_args(["experiment", "validate", "experiment.json"]).experiment_command
        == "validate"
    )


def test_public_cli_flagship_demo_is_side_effect_free_and_machine_readable(
    tmp_path: Path, capsys
) -> None:
    assert main(["demo", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["demo"] == "verifier-flagship-1"
    assert report["status"] == "OK"
    assert report["scenario_count"] == 4
    assert report["successful_scenarios"] == 4
    assert list(tmp_path.iterdir()) == []


def test_public_cli_can_emit_one_demo_specimen(tmp_path: Path, capsys) -> None:
    assert main(
        [
            "demo",
            "--scenario",
            "honest-unknown",
            "--emit-specimens",
            str(tmp_path),
        ]
    ) == 0
    assert "[DEMO OK]" in capsys.readouterr().out
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "honest-unknown.json",
        "index.json",
    ]


def test_surface_analyze_is_deterministic_nonexecuting_and_machine_readable(
    tmp_path: Path, capsys
) -> None:
    source = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "verification_geometry_residual"
        / "geometry.json"
    )
    geometry = tmp_path / "geometry.json"
    geometry.write_bytes(source.read_bytes())
    before = geometry.read_bytes()

    assert main(["surface", "analyze", str(geometry), "--json"]) == 0
    first = capsys.readouterr()
    assert main(["surface", "analyze", str(geometry), "--json"]) == 0
    second = capsys.readouterr()

    assert first.err == second.err == ""
    assert first.out == second.out
    report = json.loads(first.out)
    assert report["geometry_id"] == "geometry:formatter-v1"
    assert report["scope"] == "MODELED_SURFACE_ONLY"
    assert report["strict_wire_loading_status"] == "SUPPORTED"
    assert report["holes"]
    assert "does not establish" in report["claim_boundary"]
    assert geometry.read_bytes() == before


def test_surface_analyze_rejects_malformed_geometry(tmp_path: Path, capsys) -> None:
    geometry = tmp_path / "geometry.json"
    geometry.write_text('{"schema_version":"VSTD-2","extra":true}', encoding="utf-8")

    assert main(["surface", "analyze", str(geometry), "--json"]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "missing required fields" in output.err


def test_surface_plan_matches_reference_component_without_execution(
    tmp_path: Path, capsys
) -> None:
    source = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "verification_geometry_residual"
        / "geometry.json"
    )
    geometry = tmp_path / "geometry.json"
    geometry.write_text(
        source.read_text(encoding="utf-8").replace(
            "mechanism:fixture-test", "mechanism:vstd2-geometry-validation"
        ),
        encoding="utf-8",
    )

    assert main(["surface", "analyze", str(geometry), "--plan", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)

    assert report["catalog"]["component_count"] == 43
    assert report["catalog"]["implementation_family_count"] == 19
    assert "does not execute" in report["catalog"]["claim_boundary"]
    assert report["plan"]["plan_only"] is True
    assert report["plan"]["execution_performed"] is False
    assert any(
        candidate["component_id"] == "component:vstd2-geometry-loader"
        and candidate["status"] == "CANDIDATE"
        for candidate in report["plan"]["candidates"]
    )


def test_public_cli_plan_is_side_effect_free_and_reports_scope(
    tmp_path: Path, capsys
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    manifest = _manifest(project)
    assert main(["plan", str(manifest), "--json"]) == 0

    plan = json.loads(capsys.readouterr().out)
    assert plan["executes_without_sandbox"] is True
    assert plan["cwd"]["outside_manifest_directory"] is False
    assert plan["inputs"][0]["present_before_execution"] is True
    assert not (project / "output.json").exists()


def test_public_cli_plan_discloses_external_paths(tmp_path: Path, capsys) -> None:
    project = tmp_path / "project"
    project.mkdir()
    manifest_path = _manifest(project)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["repo_dir"] = ".."
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    assert main(["plan", str(manifest_path), "--json"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["repo_dir"]["outside_manifest_directory"] is True


def test_public_cli_generic_run_lifecycle(tmp_path: Path, capsys) -> None:
    manifest = _manifest(tmp_path)
    receipt_dir = tmp_path / "receipt"
    assert main(["run", str(manifest), "--output", str(receipt_dir)]) == 0
    assert main(["validate", str(receipt_dir)]) == 0
    assert main(["inspect", str(receipt_dir)]) == 0
    assert main(["reproduce", str(receipt_dir), "--rerun"]) == 0
    assert "[UNSANDBOXED EXECUTION]" in capsys.readouterr().err


def test_generic_receipt_validate_and_inspect_honor_json(tmp_path: Path, capsys) -> None:
    manifest = _manifest(tmp_path)
    receipt_dir = tmp_path / "receipt"
    assert main(["run", str(manifest), "--output", str(receipt_dir)]) == 0
    capsys.readouterr()

    for command in ("validate", "inspect"):
        assert main([command, str(receipt_dir), "--json"]) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["command"] == command
        assert result["receipt_kind"] == "generic_computational_run"
        assert result["result"] == "COMPLETED"
        assert result["exit_code"] == 0


def test_unknown_receipt_failure_honors_json(tmp_path: Path, capsys) -> None:
    path = tmp_path / "receipt.json"
    path.write_text('{"schema_version": "UNKNOWN"}', encoding="utf-8")

    assert main(["validate", str(path), "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["result"] == "FAILED"
    assert result["errors"] == ["Unsupported receipt kind or schema"]


def test_public_cli_rejects_unknown_receipt(tmp_path: Path) -> None:
    path = tmp_path / "receipt.json"
    path.write_text('{"schema_version": "UNKNOWN"}', encoding="utf-8")
    assert main(["validate", str(path)]) == 1


@pytest.mark.parametrize(
    ("exception_factory", "expected_status", "expected_exit", "expected_gate"),
    (
        (lambda: ValueError("SYNTHETIC_GATE_CONTRACT_REJECTED"),
         "FAIL", 1, "command-dispatch"),
        (lambda: EstateError("CANDIDATE_SOURCE_MUTATED"),
         "UNKNOWN", 2, "source-freshness"),
        (lambda: EstateError("PYPROJECT_PARSER_UNAVAILABLE"),
         "UNKNOWN", 2, "source-freshness"),
    ),
)
def test_outer_json_exception_boundary_is_structured(
        exception_factory, expected_status, expected_exit, expected_gate,
        monkeypatch, capsys):
    from verifier.runtime import gate

    def rejected(_args):
        raise exception_factory()

    monkeypatch.setattr(gate, "handle_gate_command", rejected)
    argv = [
        "gate", "--object", "vstd-amd-live-sensor", "--obligation",
        "VSTD-T0.7-source-and-mechanism-freshness", "--json",
    ]

    assert main(argv) == expected_exit
    captured = capsys.readouterr()
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["status"] == expected_status
    finding = report["findings"][0]
    assert finding["status"] == expected_status
    assert finding["gate_id"] == expected_gate
    assert finding["object_id"] == "vstd-amd-live-sensor"
    assert finding["obligation_id"] == (
        "VSTD-T0.7-source-and-mechanism-freshness"
    )
    assert finding["reason"] == finding["explanation"]
    assert finding["next_action"].strip()
    if finding["code"] == "PYPROJECT_PARSER_UNAVAILABLE":
        assert "parser is unavailable" in finding["reason"]
        assert "source changed" not in finding["reason"]
        assert "discovery-toml" in finding["next_action"]
    assert finding["rerun_argv"] == [
        "vstd", "gate", "--object", "vstd-amd-live-sensor",
        "--obligation", "VSTD-T0.7-source-and-mechanism-freshness",
    ]


def test_polish_outer_exception_preserves_safe_partition_locus(
        monkeypatch, capsys):
    from verifier.runtime import self_polish_tiers

    def rejected(_argv):
        raise ValueError(
            "PARTITION_ORIGINAL_KIND_SOURCE_PATH_DRIFT:"
            "vstd-test-runtime-execution-regressions"
        )

    monkeypatch.setattr(
        self_polish_tiers, "handle_self_polish_tier_argv", rejected,
    )

    assert main(["polish", "3", "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    finding = report["findings"][0]
    assert report["blockers"] == [
        "PARTITION_ORIGINAL_KIND_SOURCE_PATH_DRIFT"
    ]
    assert finding["gate_id"] == "original-kind-source-binding"
    assert finding["object_id"] == "vstd-test-runtime-execution-regressions"
    assert finding["obligation_id"] == (
        "PACKAGE-PREREQUISITE-original-kind-catalog-source-binding"
    )
    assert finding["reason"] == finding["explanation"]
    assert finding["next_action"].strip()
    assert finding["rerun_argv"] == ["vstd", "polish", "3", "--json"]


@pytest.mark.parametrize(
    "unsafe",
    (
        pytest.param(
            "PARTITION_ORIGINAL_KIND_SOURCE_PATH_DRIFT:../outside",
            id="parent-segment",
        ),
        pytest.param(
            "PARTITION_ORIGINAL_KIND_SOURCE_PATH_DRIFT:row\nforged",
            id="newline",
        ),
        pytest.param(
            "PARTITION_ORIGINAL_KIND_SOURCE_PATH_DRIFT:C:" "\\outside",
            id="drive-path",
        ),
        pytest.param(
            "PARTITION_ORIGINAL_KIND_SOURCE_PATH_DRIFT:row:extra",
            id="extra-separator",
        ),
    ),
)
def test_polish_outer_exception_does_not_expose_unsafe_partition_locus(
        unsafe, monkeypatch, capsys):
    from verifier.runtime import self_polish_tiers

    def rejected(_argv):
        raise ValueError(unsafe)

    monkeypatch.setattr(
        self_polish_tiers, "handle_self_polish_tier_argv", rejected,
    )

    assert main(["polish", "3", "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["blockers"] == ["PUBLIC_CLI_COMMAND_REJECTED"]
    assert report["object_id"] == "repository-root"
    assert unsafe not in json.dumps(report)


@pytest.mark.parametrize(
    ("refusal", "safe_refusal"),
    (
        pytest.param("PYPROJECT_PARSER_UNAVAILABLE", "PYPROJECT_PARSER_UNAVAILABLE", id="parser-unavailable"),
        pytest.param("CANDIDATE_SOURCE_MUTATED", "CANDIDATE_SOURCE_MUTATED", id="fixed-source-refusal"),
        pytest.param("private failure at " + "".join(("C", ":", "/", "private", "/", "workspace")),
                     "UNCLASSIFIED", id="private-refusal-sanitized"),
    ),
)
def test_refresh_source_refusal_preserves_only_fixed_parser_cause(
    refusal: str, safe_refusal: str, tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from verifier.runtime import package_manifest_refresh as refresh

    def unavailable(_root: Path) -> tuple[str, dict[str, Any]]:
        raise EstateError(refusal)

    monkeypatch.setattr(refresh.package_manifest_migration, "source_refresh_coordinate", unavailable)
    with pytest.raises(refresh.ManifestRefreshError) as observed:
        refresh._source_coordinate(tmp_path)
    assert observed.value.status == "UNKNOWN"
    assert observed.value.code == "MANIFEST_REFRESH_SOURCE_UNAVAILABLE"
    expected = {"source_refusal": safe_refusal}
    if safe_refusal == "PYPROJECT_PARSER_UNAVAILABLE":
        expected["cause"] = safe_refusal
    assert observed.value.details == expected
    assert "private" not in json.dumps(observed.value.details)


@pytest.mark.parametrize("tier", [0, 1, 2, 3])
@pytest.mark.parametrize("mode", ["auto", "check"])
def test_numeric_polish_keeps_parser_unavailability_explicit_and_unexecuted(
    tier: int, mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from verifier.runtime import package_manifest_refresh as refresh
    from verifier.runtime import self_polish_estate as estate_module
    from verifier.runtime import self_polish_tiers

    raw = refresh._canonical({"repository": {"remote": refresh.VERIFIER_REMOTE}})
    (tmp_path / "objects.vstd").write_bytes(raw)
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "fixture"\n', encoding="utf-8")
    snapshot = {"files": [{"path": "pyproject.toml", "sha256": "sha256:" + "0" * 64}]}
    monkeypatch.setattr(estate_module, "_toml_backend", lambda: None)
    # Stipulate the unrelated installed-source boundary to isolate the real
    # parser -> estate refusal -> refresh -> numeric command projection.
    monkeypatch.setattr(refresh, "_require_installed_source_match", lambda root: None)

    def selected_coordinate(root: Path) -> tuple[str, dict[str, Any]]:
        estate_module._pyproject_rows(root, snapshot)
        raise AssertionError("UNAVAILABLE_PARSER_ACCEPTED")

    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("ASSESSMENT_OR_PUBLICATION_REACHED")

    monkeypatch.setattr(refresh.package_manifest_migration, "source_refresh_coordinate", selected_coordinate)
    monkeypatch.setattr(refresh, "publish_manifest_refresh", forbidden)
    monkeypatch.setattr(self_polish_tiers, "_package_polish_modules", forbidden)
    assert main(["polish", str(tier), "--json", "--source-root", str(tmp_path),
                 "--manifest-refresh", mode]) == 2
    captured = capsys.readouterr()
    assert captured.err == ""
    report = json.loads(captured.out)
    assert self_polish_tiers._valid_manifest_refresh_blocked_report(report)
    assert report["status"] == "UNKNOWN"
    assert report["assessment_execution_status"] == "NOT_RUN"
    assert report["refresh_is_admission"] is False
    assert report["refresh_is_polish"] is False
    assert report["blockers"] == [
        "MANIFEST_REFRESH_SOURCE_UNAVAILABLE",
        "MANIFEST_REFRESH_SOURCE_UNAVAILABLE:PYPROJECT_PARSER_UNAVAILABLE",
    ]
    assert any(row["code"].endswith(":PYPROJECT_PARSER_UNAVAILABLE") for row in report["findings"])
    assert "UNCLASSIFIED" not in captured.out
    if tier:
        assert all(row["execution_status"] == "NOT_RUN" for row in report["tier_results"])
    assert (tmp_path / "objects.vstd").read_bytes() == raw
