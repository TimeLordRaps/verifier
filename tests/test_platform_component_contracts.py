"""Machine-check the bounded cross-platform component-contract surface.

Terminology: 64-bit Arm instruction-set architecture (ARM64);
continuous integration (CI); identifier (ID);
JavaScript Object Notation (JSON); Java unit test report format (JUnit);
Secure Hash Algorithm 256-bit (SHA-256); Verifier Standard (VSTD).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from verifier.interoperability.reference_catalog import reference_component_registry
from scripts import build_platform_component_report as report_builder


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "docs" / "platform-component-contracts.json"
REPORT_BUILDER_PATH = ROOT / "scripts" / "build_platform_component_report.py"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "ci.yml"
MATRIX_PATH = ROOT / "docs" / "PLATFORM_INTEROPERABILITY.md"
MECHANISM_COMPONENTS = {
    "component:artifact-network-bounded-completeness-assessor": "tests/test_bounded_completeness.py",
    "component:artifact-network-bounded-completeness-receipt-rechecker": "tests/test_bounded_completeness.py",
    "component:artifact-network-deriver-self-status-rechecker": "tests/test_deriver_self_status.py",
    "component:artifact-network-deriver-session-recorder": "tests/test_deriver_self_status.py",
    "component:artifact-network-global-cycle-assessor": "tests/test_global_cycle_assessment.py",
    "component:artifact-network-global-cycle-receipt-rechecker": "tests/test_global_cycle_assessment.py",
    "component:artifact-network-relation-boundary-assessor": "tests/test_relation_boundary.py",
    "component:artifact-network-relation-boundary-receipt-rechecker": "tests/test_relation_boundary.py",
    "component:artifact-network-runtime-authority-correspondence-assessor": "tests/test_runtime_authority_correspondence.py",
    "component:artifact-network-runtime-authority-correspondence-receipt-rechecker": "tests/test_runtime_authority_correspondence.py",
    "component:artifact-network-source-grounding-assessor": "tests/test_source_grounding.py",
    "component:artifact-network-source-grounding-receipt-rechecker": "tests/test_source_grounding.py",
}

def _manifest() -> dict:
    return report_builder.load_manifest(MANIFEST_PATH)


def _environment(**updates: str) -> dict[str, str]:
    value = {
        "platform_system": "Linux",
        "platform_machine": "x86_64",
        "python_implementation": "CPython",
        "python_version": "3.12.10",
        "runner_os": "Linux",
        "runner_arch": "X64",
        "image_os": "ubuntu24",
        "image_version": "20260901.1",
        "executed_git_sha": "a" * 40,
        "git_ref": "refs/pull/31/merge",
        "event_name": "pull_request",
        "run_id": "33788300817",
        "run_attempt": "1",
        "pull_request_head_sha": "b" * 40,
        "pull_request_base_sha": "c" * 40,
    }
    value.update(updates)
    return value


def _loaded_environment(**updates: str) -> dict[str, str]:
    value = _environment(**updates)
    value[report_builder.ENVIRONMENT_DOCUMENT_DIGEST_FIELD] = "sha256:" + "d" * 64
    return value


def _mapped_test_modules() -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                test_module
                for component in _manifest()["components"]
                for test_module in component["test_modules"]
            }
        )
    )


def _write_junit(
    path: Path,
    *,
    failure: bool = False,
    modules: tuple[str, ...] | None = None,
    skipped_module: str | None = None,
) -> None:
    modules = modules or _mapped_test_modules()
    cases = []
    for index, test_module in enumerate(modules):
        classname = test_module.removesuffix(".py").replace("/", ".")
        child = ""
        if failure and index == 0:
            child = '<failure message="failed" />'
        elif test_module == skipped_module:
            child = '<skipped message="not available" />'
        cases.append(
            f'<testcase classname="{classname}" name="test_contract_{index}">{child}</testcase>'
        )
    result = (
        f'<testsuites><testsuite name="platform" tests="{len(cases)}" '
        f'failures="{1 if failure else 0}">' + "".join(cases) + "</testsuite></testsuites>"
    )
    path.write_text(result, encoding="utf-8")


def test_manifest_exactly_covers_reference_catalog_and_four_coordinates() -> None:
    manifest = _manifest()
    registry = reference_component_registry()

    assert tuple(item["coordinate_id"] for item in manifest["coordinates"]) == (
        "linux-x64",
        "windows-x64",
        "macos-x64",
        "macos-arm64",
    )
    assert [item["component_id"] for item in manifest["components"]] == [
        item.component_id for item in registry.components
    ]
    assert len(manifest["components"]) == len(registry.components) == 43
    assert len(
        {
            family
            for component in registry.components
            for family in component.verifier_family_ids
        }
    ) == 19
    assert all(
        set(item["coordinate_intent"])
        == {coordinate["coordinate_id"] for coordinate in manifest["coordinates"]}
        for item in manifest["components"]
    )
    assert {
        state
        for item in manifest["components"]
        for state in item["coordinate_intent"].values()
    } == {"CONFIGURED_UNRUN"}
    assert "PASS" not in MANIFEST_PATH.read_text(encoding="utf-8")


def test_six_mechanism_pairs_are_explicit_unrun_intent_with_fail_closed_scope() -> None:
    components = {item["component_id"]: item for item in _manifest()["components"]}

    assert set(MECHANISM_COMPONENTS) <= set(components)
    for component_id, mechanism_test in MECHANISM_COMPONENTS.items():
        record = components[component_id]
        assert record["dependency_profiles"] == ["test"]
        assert record["catalog_optional_dependencies"] == []
        assert record["coverage_kind"] == "BEHAVIOR"
        assert set(record["test_modules"]) == {
            mechanism_test,
            "tests/test_mechanism_catalog.py",
        }
        assert set(record["coordinate_intent"].values()) == {"CONFIGURED_UNRUN"}
        for boundary in (
            "authorization",
            "execution",
            "verification geometry",
            "TypeScript support",
            "universal platform support",
        ):
            assert boundary in record["test_scope"]


def test_raw_platform_evidence_is_boundary_checked_before_public_upload() -> None:
    workflow = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["platform-python-contracts"]["steps"]
    boundary = next(
        step for step in steps if step.get("id") == "platform-evidence-boundary"
    )
    upload = next(
        step for step in steps
        if step.get("with", {}).get("name", "").startswith("platform-python-contracts-")
    )
    assert boundary["if"] == "always()"
    assert " ".join(boundary["run"].split()) == (
        "python scripts/check_release_boundary.py "
        '"${{ runner.temp }}/platform-environment.json" "${{ runner.temp }}/platform-contracts.xml"'
    )
    assert upload["if"] == (
        "always() && steps.platform-evidence-boundary.outcome == 'success'"
    )
    assert steps.index(boundary) < steps.index(upload)


def test_formation_contracts_are_explicit_unrun_intent_not_source_proofs() -> None:
    components = {item["component_id"]: item for item in _manifest()["components"]}
    for role in ("producer", "checker", "session-mechanism"):
        record = components[f"component:artifact-network-typed-formation-{role}"]
        assert record["dependency_profiles"] == ["test"]
        assert record["catalog_optional_dependencies"] == []
        assert "tests/test_formation_catalog.py" in record["test_modules"]
        assert "tests/test_typed_formation.py" in record["test_modules"]
        if role == "session-mechanism":
            assert "tests/test_formation_mechanism.py" in record["test_modules"]
            assert "tests/test_session_binding_snapshots.py" in record["test_modules"]
        assert set(record["coordinate_intent"].values()) == {"CONFIGURED_UNRUN"}
        for boundary in ("source self-derivation", "completeness", "agency preservation",
                         "TypeScript support", "universal platform support"):
            assert boundary in record["test_scope"]


def test_finite_composition_qualifier_is_explicit_unrun_intent() -> None:
    components = {item["component_id"]: item for item in _manifest()["components"]}
    record = components["component:artifact-network-finite-composition-qualifier"]

    assert record["dependency_profiles"] == ["test"]
    assert record["catalog_optional_dependencies"] == []
    assert record["test_modules"] == [
        "tests/test_composition_qualification.py",
        "tests/test_composition_qualification_catalog.py",
    ]
    assert set(record["coordinate_intent"].values()) == {"CONFIGURED_UNRUN"}
    for boundary in (
        "atomic snapshot",
        "portable replay receipt",
        "source proof",
        "runtime/model correspondence",
        "general composed agency",
        "automatic execution",
        "six-axis status upgrade",
    ):
        assert boundary in record["test_scope"]


def test_runtime_report_rendering_is_platform_neutral() -> None:
    rendered = report_builder.render_report_bytes(
        {"schema_version": report_builder.REPORT_SCHEMA_VERSION, "value": "line\nfeed"}
    )

    assert b"\r" not in rendered
    assert rendered.endswith(b"\n")
    assert rendered == report_builder.render_report_bytes(
        {"value": "line\nfeed", "schema_version": report_builder.REPORT_SCHEMA_VERSION}
    )


def test_manifest_declares_behavior_scope_and_optional_profiles() -> None:
    components = {
        item["component_id"]: item for item in _manifest()["components"]
    }

    artifact = components["component:artifact-bundle-verifier"]
    assert artifact["coverage_kind"] == "BEHAVIOR"
    assert artifact["dependency_profiles"] == ["seal", "test"]
    assert artifact["catalog_optional_dependencies"] == [
        "cryptography for seal verification"
    ]
    assert artifact["test_modules"] == ["tests/test_artifact_control.py"]
    assert "privileged-write prevention" in artifact["test_scope"]
    artifact_network = components["component:artifact-network-transfer-materializer"]
    assert artifact_network["dependency_profiles"] == ["seal", "test"]
    assert artifact_network["test_modules"] == ["tests/test_artifact_network.py"]
    assert "does not establish a deployed endpoint" in artifact_network["test_scope"]
    declaration = components["component:artifact-network-composition-declaration-decoder"]
    builder = components["component:artifact-network-composition-receipt-builder"]
    rechecker = components["component:artifact-network-composition-receipt-rechecker"]
    assert declaration["dependency_profiles"] == builder["dependency_profiles"] == rechecker["dependency_profiles"] == ["test"]
    assert declaration["test_modules"] == builder["test_modules"] == rechecker["test_modules"] == [
        "tests/test_silo_composition_fixture.py",
        "tests/test_silo_composition_receipt.py",
    ]
    assert "does not resolve commit bytes" in declaration["test_scope"]
    assert "does not provide an independently implemented checker" in builder["test_scope"]
    assert "same Python reference mechanism only" in rechecker["test_scope"]
    assert all("TypeScript support" in item["test_scope"] for item in (declaration, builder, rechecker))
    for role in ("assessor", "rechecker"):
        transfer = components[f"component:artifact-network-proposition-transfer-{role}"]
        assert transfer["dependency_profiles"] == ["test"]
        assert transfer["catalog_optional_dependencies"] == []
        assert transfer["test_modules"] == [
            "tests/test_proposition_transfer.py",
            "tests/test_proposition_transfer_catalog.py",
            "tests/test_proposition_transfer_fixture.py",
        ]
        assert "six-axis silo completeness" in transfer["test_scope"]
        assert "TypeScript support" in transfer["test_scope"]
        assert set(transfer["coordinate_intent"].values()) == {"CONFIGURED_UNRUN"}
    untraversability = components["component:composed-untraversability-analyzer"]
    assert untraversability["test_modules"] == [
        "tests/test_untraversable.py",
        "tests/test_untraversable_graph_binding.py",
    ]
    assert {item["coverage_kind"] for item in components.values()} == {"BEHAVIOR"}


def test_manifest_tests_exist_and_are_in_the_four_coordinate_ci_command() -> None:
    manifest = _manifest()
    workflow = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    job = workflow["jobs"]["platform-python-contracts"]
    matrix = job["strategy"]["matrix"]["include"]

    expected_coordinates = {
        (
            item["coordinate_id"],
            item["runner_label"],
            item["operating_system"],
            item["machine_family"],
            item["runner_architecture"],
            item["python_version"],
        )
        for item in manifest["coordinates"]
    }
    configured_coordinates = {
        (
            item["coordinate"],
            item["runner"],
            item["expected_platform"],
            item["expected_machine"],
            item["expected_runner_arch"],
            "3.12.10",
        )
        for item in matrix
    }
    assert configured_coordinates == expected_coordinates

    test_step = next(
        step
        for step in job["steps"]
        if step.get("name")
        == "Exercise the complete Python contract suite and optional integrations"
    )
    command = test_step["run"]
    mapped_tests = {
        test_module
        for component in manifest["components"]
        for test_module in component["test_modules"]
    }
    assert mapped_tests
    assert command.strip().startswith(
        "python -u -m pytest -vv -s --durations=10 --timeout=60"
    )
    assert "tests/test_" not in command
    normalized = " ".join(command.split())
    report_path = '--junitxml="${{ runner.temp }}/platform-contracts.xml"'
    assert normalized.endswith(" " + report_path)
    # The portable report records test scope with the report basename.
    # The workflow's runner-local destination is checked separately above.
    canonical = normalized.removesuffix(report_path) + "--junitxml=platform-contracts.xml"
    assert canonical == report_builder.TEST_COMMAND
    assert 'testpaths = ["tests"]' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for test_module in mapped_tests:
        assert (ROOT / test_module).is_file()
    required_profiles = {
        profile
        for component in manifest["components"]
        for profile in component["dependency_profiles"]
    }
    assert required_profiles == {"test", "seal", "scitt"}
    install_step = next(
        step
        for step in job["steps"]
        if 'pip install ".[test,seal,scitt]"' in str(step.get("run", ""))
    )
    assert install_step

    source_step = next(
        step
        for step in job["steps"]
        if step.get("name") == "Configure experimental Intel macOS source builds"
    )
    assert source_step["if"] == "matrix.coordinate == 'macos-x64'"
    assert source_step["shell"] == "bash"
    assert job["steps"].index(source_step) < job["steps"].index(install_step)
    assert 'brew --prefix openssl@3' in source_step["run"]
    assert 'OPENSSL_STATIC=1' in source_step["run"]
    assert 'PIP_NO_BINARY=cryptography,cbor2' in source_step["run"]
    assert '>> "$GITHUB_ENV"' in source_step["run"]


def test_workflow_builds_report_after_tests_and_uploads_only_boundary_checked_evidence() -> None:
    workflow = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["platform-python-contracts"]["steps"]
    test_index = next(
        index
        for index, step in enumerate(steps)
        if step.get("name")
        == "Exercise the complete Python contract suite and optional integrations"
    )
    report_index = next(
        index
        for index, step in enumerate(steps)
        if step.get("name") == "Build bounded platform-component report"
    )
    uploads = [
        step for step in steps if "upload-artifact@" in str(step.get("uses", ""))
    ]
    raw_upload = next(
        step
        for step in uploads
        if step["with"]["name"].startswith("platform-python-contracts-")
    )
    report_upload = next(
        step
        for step in uploads
        if step["with"]["name"].startswith("platform-component-contract-")
    )

    assert report_index > test_index
    assert steps[report_index].get("if", "success()") == "success()"
    assert "--coordinate ${{ matrix.coordinate }}" in steps[report_index]["run"]
    assert raw_upload["if"] == (
        "always() && steps.platform-evidence-boundary.outcome == 'success'"
    )
    assert "${{ github.run_id }}-${{ github.run_attempt }}" in raw_upload["with"][
        "name"
    ]
    assert raw_upload["with"]["retention-days"] == 30
    assert set(raw_upload["with"]["path"].splitlines()) == {
        "${{ runner.temp }}/platform-environment.json",
        "${{ runner.temp }}/platform-contracts.xml",
    }
    assert report_upload["if"] == "success()"
    assert "${{ github.run_id }}-${{ github.run_attempt }}" in report_upload[
        "with"
    ]["name"]
    assert report_upload["with"]["retention-days"] == 30
    assert report_upload["with"]["path"] == "platform-component-contract.json"


def test_documented_component_table_is_exactly_rendered_from_manifest() -> None:
    manifest = _manifest()
    document = MATRIX_PATH.read_text(encoding="utf-8")
    begin = "<!-- BEGIN GENERATED PLATFORM COMPONENT CONTRACTS -->"
    end = "<!-- END GENERATED PLATFORM COMPONENT CONTRACTS -->"

    assert document.count(begin) == document.count(end) == 1
    rendered = document.split(begin, 1)[1].split(end, 1)[0].strip() + "\n"
    assert rendered == report_builder.render_component_table(manifest)
    assert "macOS Intel x86-64" in rendered
    assert "macOS Apple ARM64" in rendered
    assert (
        f"independent verifier counted in the {len(manifest['components'])}-component inventory below."
        in document
    )


def test_runtime_report_is_deterministic_and_binds_catalog_manifest_and_run(
    tmp_path: Path,
) -> None:
    manifest = _manifest()
    junit = tmp_path / "platform-contracts.xml"
    _write_junit(junit)
    summary = report_builder.junit_summary(junit, _mapped_test_modules())
    environment = _loaded_environment()

    first = report_builder.build_report(
        manifest,
        coordinate_id="linux-x64",
        environment=environment,
        test_summary=summary,
    )
    second = report_builder.build_report(
        manifest,
        coordinate_id="linux-x64",
        environment=environment,
        test_summary=summary,
    )

    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert first["observed_test_status"] == "TEST_COMMAND_SUCCEEDED"
    assert first["verification_effect"] == "NONE"
    assert first["junit"]["document_digest"].startswith("sha256:")
    assert [
        item["test_module"] for item in first["junit"]["mapped_module_results"]
    ] == list(_mapped_test_modules())
    assert all(
        item["passed"] >= 1
        for item in first["junit"]["mapped_module_results"]
    )
    assert first["environment"]["executed_git_sha"] == "a" * 40
    assert first["environment"]["source_document_sha256"] == "sha256:" + "d" * 64
    assert first["catalog"]["schema_version"] == reference_component_registry().schema_version
    assert first["catalog"]["registry_version"] == reference_component_registry().registry_version
    assert first["catalog"]["canonical_digest"] == (
        "sha256:" + reference_component_registry().canonical_digest()
    )
    assert first["source_manifest"]["canonical_digest"] == report_builder.manifest_digest(
        manifest
    )
    assert first["source_workflow"] == {
        "path": ".github/workflows/ci.yml",
        "canonical_digest": report_builder._sha256(WORKFLOW_PATH.read_bytes()),
        "test_command": report_builder.TEST_COMMAND,
    }
    assert [item["component_id"] for item in first["component_test_mapping"]] == [
        item.component_id for item in reference_component_registry().components
    ]
    assert "does not establish universal platform support" in first["claim_boundary"]


def test_runtime_report_rejects_failed_tests_and_environment_substitution(
    tmp_path: Path,
) -> None:
    junit = tmp_path / "failed.xml"
    _write_junit(junit, failure=True)
    with pytest.raises(report_builder.PlatformComponentReportError, match="not successful"):
        report_builder.junit_summary(junit, _mapped_test_modules())

    contradictory = tmp_path / "contradictory.xml"
    contradictory.write_text(
        '<testsuites><testsuite tests="1" failures="1" errors="0" skipped="0">'
        '<testcase classname="tests.test_platform_comparison" name="test_claimed_pass" />'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    with pytest.raises(
        report_builder.PlatformComponentReportError,
        match="failures count contradicts contained test evidence",
    ):
        report_builder.junit_summary(contradictory)

    contradictory_tests = tmp_path / "contradictory-tests.xml"
    contradictory_tests.write_text(
        '<testsuites><testsuite tests="2" failures="0">'
        '<testcase classname="tests.test_platform_comparison" name="test_claimed_pass" />'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    with pytest.raises(
        report_builder.PlatformComponentReportError,
        match="tests count contradicts contained test evidence",
    ):
        report_builder.junit_summary(contradictory_tests)

    malformed_count = tmp_path / "malformed-count.xml"
    malformed_count.write_text(
        '<testsuites><testsuite tests="one">'
        '<testcase classname="tests.test_platform_comparison" name="test_claimed_pass" />'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    with pytest.raises(
        report_builder.PlatformComponentReportError,
        match="tests count is not a nonnegative integer",
    ):
        report_builder.junit_summary(malformed_count)

    missing_module = tmp_path / "missing-module.xml"
    _write_junit(missing_module, modules=_mapped_test_modules()[:-1])
    with pytest.raises(
        report_builder.PlatformComponentReportError,
        match="no cases for mapped module",
    ):
        report_builder.junit_summary(missing_module, _mapped_test_modules())

    skipped_module = tmp_path / "skipped-module.xml"
    _write_junit(
        skipped_module,
        skipped_module=_mapped_test_modules()[0],
    )
    with pytest.raises(
        report_builder.PlatformComponentReportError,
        match="no non-skipped case for mapped module",
    ):
        report_builder.junit_summary(skipped_module, _mapped_test_modules())

    successful = tmp_path / "successful.xml"
    _write_junit(successful)
    successful_summary = report_builder.junit_summary(
        successful, _mapped_test_modules()
    )

    with pytest.raises(
        report_builder.PlatformComponentReportError,
        match="does not match the declared coordinate",
    ):
        report_builder.build_report(
            _manifest(),
            coordinate_id="linux-x64",
            environment=_loaded_environment(platform_machine="arm64"),
            test_summary=successful_summary,
        )

    missing_pull_request_coordinate = tmp_path / "missing-pull-request.json"
    missing_pull_request_coordinate.write_text(
        json.dumps(_environment(pull_request_head_sha="")), encoding="utf-8"
    )
    with pytest.raises(
        report_builder.PlatformComponentReportError,
        match="requires exact head and base object IDs",
    ):
        report_builder.load_environment(missing_pull_request_coordinate)

    unexpected_field = tmp_path / "unexpected-field.json"
    unexpected = _environment()
    unexpected["unbound_extra_field"] = "not permitted"
    unexpected_field.write_text(json.dumps(unexpected), encoding="utf-8")
    with pytest.raises(
        report_builder.PlatformComponentReportError,
        match="environment evidence keys mismatch",
    ):
        report_builder.load_environment(unexpected_field)

    duplicate_key = tmp_path / "duplicate-key.json"
    duplicate_key.write_text(
        json.dumps(_environment())[:-1] + ', "run_id": "33788300817"}',
        encoding="utf-8",
    )
    with pytest.raises(
        report_builder.PlatformComponentReportError,
        match="duplicate key 'run_id'",
    ):
        report_builder.load_environment(duplicate_key)


def test_report_builder_cli_writes_deterministic_exact_coordinate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    environment_path = tmp_path / "platform-environment.json"
    junit_path = tmp_path / "platform-contracts.xml"
    output_path = tmp_path / "platform-component-contract.json"
    environment_path.write_text(
        json.dumps(
            _environment(
                platform_system="Windows",
                platform_machine="AMD64",
                runner_os="Windows",
            )
        ),
        encoding="utf-8",
    )
    _write_junit(junit_path)
    arguments = [
        "--coordinate",
        "windows-x64",
        "--environment",
        str(environment_path),
        "--junit",
        str(junit_path),
        "--manifest",
        str(MANIFEST_PATH),
        "--output",
        str(output_path),
    ]

    assert report_builder.main(arguments) == 0
    first = output_path.read_bytes()
    assert report_builder.main(arguments) == 0
    second = output_path.read_bytes()

    assert first == second
    report = json.loads(second)
    assert report["coordinate"]["coordinate_id"] == "windows-x64"
    assert report["environment"]["platform_system"] == "Windows"
    assert "REPORT WRITTEN" in capsys.readouterr().out
