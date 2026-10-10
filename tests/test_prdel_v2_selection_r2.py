"""Refutations for non-circular PRDEL version-two source coordinates."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
CHECKER_PATH = ROOT / "scripts/check_prdel_v2_selection_r2.py"
NATIVE_PROFILE = ROOT / "src/verifier/profiles/prdel-native-v2-selection-2.json"
CLI_PROFILE = ROOT / "src/verifier/profiles/prdel-native-v2-cli-selection-2.json"

SPEC = importlib.util.spec_from_file_location("prdel_v2_selection_checker_r2", CHECKER_PATH)
assert SPEC is not None and SPEC.loader is not None
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)

EXPECTED_MEMBER_PATHS = {
    "scripts/build_component_index.py",
    "scripts/check_prdel_v2_selection.py",
    "scripts/check_prdel_v2_selection_r2.py",
    "src/verifier/runtime/gate.py",
    "src/verifier/runtime/prdel.py",
    "src/verifier/runtime/prdel_coverage.py",
    "src/verifier/runtime/prdel_graph.py",
    "src/verifier/runtime/prdel_rules.py",
    "src/verifier/runtime/prdel_v2_shards.py",
    "src/verifier/schemas/verifier-prdel-2.schema.json",
    "src/verifier/schemas/verifier-prdel-cli-2.schema.json",
    "src/verifier/schemas/verifier-prdel-v2-document-shard-1.schema.json",
    "src/verifier/schemas/verifier-prdel-v2-shard-manifest-1.schema.json",
    "tests/test_prdel_frontier_redefinition.py",
    "tests/test_prdel_graph_budget.py",
    "tests/test_prdel_graph_source_bound.py",
    "tests/test_prdel_graph_variadic_annotations.py",
    "tests/test_prdel_large_window.py",
    "tests/test_prdel_v2_cli_overlay.py",
    "tests/test_prdel_v2_native.py",
    "tests/test_prdel_v2_selection.py",
    "tests/test_prdel_v2_selection_r2.py",
    "tests/test_prdel_v2_shards.py",
}

DECLARED_METADATA = {
    "ancestor_coordinate_sha256": (
        "2312413c8610fc0e4a7f8fd147e3af4ac8c5d6e557ea77bfaadbd3261e6ecade"
    ),
    "accepted_overlay_patch_sha256": [
        "504b090a9c48629a109150fb0ee0d3c38b75e0223b421fc1f6b6f94e557b0925",
        "5f7fbdd075c30695ee1e81469ed81418a60580293e696ce14aca8a0e9309cf27",
        "b0b17035099841d79d2c1d159557704449220da641cd20440ac9e247c59609d1",
    ],
    "semantic_completeness": "UNKNOWN",
    "release_authorized": False,
}


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _subject(native_profile: Path, cli_profile: Path) -> dict[str, Any]:
    native = _load(native_profile)
    return {
        "schema_version": "verifier-prdel-v2-release-subject-1",
        "candidate_status": "DEVELOPMENT_CANDIDATE",
        "implementation_coordinate": native["implementation_coordinate"],
        "profiles": [
            {
                "kind": "NATIVE_V2",
                "path": "src/verifier/profiles/prdel-native-v2-selection-2.json",
                "bytes": native_profile.stat().st_size,
                "sha256": hashlib.sha256(native_profile.read_bytes()).hexdigest(),
            },
            {
                "kind": "NATIVE_V2_CLI",
                "path": "src/verifier/profiles/prdel-native-v2-cli-selection-2.json",
                "bytes": cli_profile.stat().st_size,
                "sha256": hashlib.sha256(cli_profile.read_bytes()).hexdigest(),
            },
        ],
        "declared_metadata": copy.deepcopy(DECLARED_METADATA),
    }


def _write_subject(
    root: Path,
    value: dict[str, Any],
) -> tuple[Path, str]:
    path = root / "HOST_RELEASE_SUBJECT.json"
    _write_json(path, value)
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def _codes(report: dict[str, Any]) -> set[str]:
    return {item["code"] for item in report["findings"]}


def _fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    selected = tmp_path / "candidate"
    for relative in sorted(EXPECTED_MEMBER_PATHS):
        source = ROOT / relative
        destination = selected / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    for relative in (
        "src/verifier/profiles/prdel-native-v2-selection-2.json",
        "src/verifier/profiles/prdel-native-v2-cli-selection-2.json",
        "src/verifier/standard/PRDEL_NATIVE_V2_COORDINATES.md",
        "src/verifier/standard/PRDEL_NATIVE_V2.md",
        "src/verifier/standard/PRDEL_NATIVE_V2_CLI.md",
    ):
        source = ROOT / relative
        destination = selected / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    return (
        selected,
        selected / "src/verifier/profiles/prdel-native-v2-selection-2.json",
        selected / "src/verifier/profiles/prdel-native-v2-cli-selection-2.json",
    )


def test_exact_host_selected_two_coordinate_contract_passes(tmp_path: Path) -> None:
    assert set(CHECKER.IMPLEMENTATION_MEMBERS) == EXPECTED_MEMBER_PATHS
    subject, expected_b = _write_subject(tmp_path, _subject(NATIVE_PROFILE, CLI_PROFILE))
    report = CHECKER.check_selection(
        ROOT,
        NATIVE_PROFILE,
        CLI_PROFILE,
        host_release_subject=subject,
        expected_release_subject_sha256=expected_b,
    )
    assert report["status"] == "PASS"
    assert report["checked_files"] == 23
    assert report["findings"] == []


def test_coordinate_binds_runtime_coverage_and_named_adversarial_checks() -> None:
    assert {
        "src/verifier/runtime/prdel_coverage.py",
        "tests/test_prdel_graph_variadic_annotations.py",
        "tests/test_prdel_large_window.py",
    } <= set(CHECKER.IMPLEMENTATION_MEMBERS)


def test_code_mutation_invalidates_implementation_coordinate(tmp_path: Path) -> None:
    root, native, cli = _fixture(tmp_path)
    selected = root / "src/verifier/runtime/prdel_graph.py"
    selected.write_bytes(selected.read_bytes() + b"\n")
    subject, expected_b = _write_subject(tmp_path / "host", _subject(native, cli))
    report = CHECKER.check_selection(
        root,
        native,
        cli,
        host_release_subject=subject,
        expected_release_subject_sha256=expected_b,
    )
    assert report["status"] == "FAIL"
    assert {"IMPLEMENTATION_BYTES", "IMPLEMENTATION_SHA256", "IMPLEMENTATION_COORDINATE"} <= _codes(report)


def test_profile_mutation_changes_b_but_not_a_and_stale_binding_fails(tmp_path: Path) -> None:
    root, native, cli = _fixture(tmp_path)
    coordinate_before = CHECKER.compute_implementation_coordinate(root)
    old_subject, old_b = _write_subject(tmp_path / "old", _subject(native, cli))
    value = _load(native)
    value["claim_boundary"] += " Additive host-review marker."
    _write_json(native, value)
    coordinate_after = CHECKER.compute_implementation_coordinate(root)
    new_subject, new_b = _write_subject(tmp_path / "new", _subject(native, cli))
    assert coordinate_after == coordinate_before
    assert new_b != old_b
    report = CHECKER.check_selection(
        root,
        native,
        cli,
        host_release_subject=old_subject,
        expected_release_subject_sha256=old_b,
    )
    assert report["status"] == "FAIL"
    assert {"CLI_NATIVE_PROFILE", "RELEASE_PROFILE_BINDING"} <= _codes(report)
    assert new_subject.is_file()


def test_foreign_implementation_coordinate_fails(tmp_path: Path) -> None:
    root, native, cli = _fixture(tmp_path)
    value = _load(cli)
    value["implementation_coordinate"]["sha256"] = "0" * 64
    _write_json(cli, value)
    subject, expected_b = _write_subject(tmp_path / "host", _subject(native, cli))
    report = CHECKER.check_selection(
        root,
        native,
        cli,
        host_release_subject=subject,
        expected_release_subject_sha256=expected_b,
    )
    assert report["status"] == "FAIL"
    assert "CLI_IMPLEMENTATION_COORDINATE" in _codes(report)


def test_foreign_host_selected_b_fails(tmp_path: Path) -> None:
    subject, _ = _write_subject(tmp_path, _subject(NATIVE_PROFILE, CLI_PROFILE))
    report = CHECKER.check_selection(
        ROOT,
        NATIVE_PROFILE,
        CLI_PROFILE,
        host_release_subject=subject,
        expected_release_subject_sha256="0" * 64,
    )
    assert report["status"] == "FAIL"
    assert "HOST_RELEASE_SUBJECT" in _codes(report)


def test_substituted_profile_binding_fails_even_when_b_matches(tmp_path: Path) -> None:
    value = _subject(NATIVE_PROFILE, CLI_PROFILE)
    value["profiles"][0]["sha256"] = "0" * 64
    subject, expected_b = _write_subject(tmp_path, value)
    report = CHECKER.check_selection(
        ROOT,
        NATIVE_PROFILE,
        CLI_PROFILE,
        host_release_subject=subject,
        expected_release_subject_sha256=expected_b,
    )
    assert report["status"] == "FAIL"
    assert "RELEASE_PROFILE_BINDING" in _codes(report)


def test_absent_host_selection_remains_unknown(tmp_path: Path) -> None:
    subject, _ = _write_subject(tmp_path, _subject(NATIVE_PROFILE, CLI_PROFILE))
    report = CHECKER.check_selection(
        ROOT,
        NATIVE_PROFILE,
        CLI_PROFILE,
        host_release_subject=subject,
        expected_release_subject_sha256=None,
    )
    assert report["status"] == "UNKNOWN"
    assert "HOST_SELECTION_REQUIRED" in _codes(report)


def test_candidate_cannot_embed_and_reselect_its_own_b(tmp_path: Path) -> None:
    value = _subject(NATIVE_PROFILE, CLI_PROFILE)
    value["expected_release_subject_sha256"] = "0" * 64
    subject, _ = _write_subject(tmp_path, value)
    report = CHECKER.check_selection(
        ROOT,
        NATIVE_PROFILE,
        CLI_PROFILE,
        host_release_subject=subject,
        expected_release_subject_sha256=None,
    )
    assert report["status"] == "FAIL"
    assert "RELEASE_SUBJECT_FIELDS" in _codes(report)
