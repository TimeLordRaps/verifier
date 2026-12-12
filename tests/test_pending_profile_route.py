from __future__ import annotations

import json
from pathlib import Path

import pytest
from verifier.runtime import package_manifest_refresh as refresh
from verifier.runtime import self_polish_tiers
from verifier.runtime import package_source_profile_diagnostic as route
from verifier.runtime import public_cli as cli
from verifier.runtime import manifest_gate as stage
from test_package_source_answer_reopening import _incomplete_topology_document, _topology_bytes

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def modules():
    runtime = ROOT / 'src/verifier/runtime'
    assert Path(route.__file__).resolve() == runtime / 'package_source_profile_diagnostic.py'
    assert Path(cli.__file__).resolve() == runtime / 'public_cli.py'
    return route, cli


@pytest.fixture
def selected(tmp_path, monkeypatch):
    selected = tmp_path / 'selected'
    selected.mkdir()
    (selected / 'objects.vstd').write_bytes(_topology_bytes(_incomplete_topology_document(selected)))
    monkeypatch.setattr(refresh, '_source_coordinate', lambda root: ('sha256:' + 'a' * 64, {}))
    def incomplete(root):
        assert root == selected.resolve()
        raise refresh.ManifestRefreshError('MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE', status='FAIL')
    monkeypatch.setattr(refresh, 'inspect_manifest_refresh', incomplete)
    return selected


EXPECTED_KEYS = {'schema_version', 'status', 'diagnostic', 'before_digest',
                 'source_census_digest', 'pending_count', 'pending_digest',
                 'authorization', 'publication_authorized'}


def test_public_entrypoint_emits_bounded_unknown_without_changing_selected_files(modules, selected, capsys):
    route, cli = modules
    before = {p.relative_to(selected): p.read_bytes() for p in selected.rglob('*') if p.is_file()}
    assert cli.main(['source-profile-pending', '--root', str(selected)]) == 2
    report = json.loads(capsys.readouterr().out)
    assert set(report) == EXPECTED_KEYS
    assert report['schema_version'] == 'verifier-incomplete-source-profile-diagnostic-1'
    assert report['status'] == 'UNKNOWN' and report['diagnostic'] == 'PENDING_ASSOCIATIONS'
    assert report['pending_count'] == 1 and report['authorization'] == 'NOT_ESTABLISHED'
    assert report['publication_authorized'] is False
    assert {p.relative_to(selected): p.read_bytes() for p in selected.rglob('*') if p.is_file()} == before
    assert str(selected) not in json.dumps(report)


def test_wrong_root_is_not_assumed_to_be_selected(modules, selected, tmp_path):
    wrong = tmp_path / 'other'; wrong.mkdir()
    report = modules[0].inspect_selected_root(wrong)
    assert report['status'] == 'UNKNOWN' and report['diagnostic'] == 'UNAVAILABLE'
    assert report['pending_count'] is None and report['publication_authorized'] is False


@pytest.mark.parametrize('drift', ['source', 'target'])
def test_observed_drift_discards_all_pending_results(modules, selected, monkeypatch, drift):
    route, _ = modules
    calls = []
    def source(root):
        calls.append(root)
        if drift == 'target' and len(calls) == 2:
            (selected / 'objects.vstd').write_bytes(b'changed')
        return ('sha256:' + ('b' if drift == 'source' and len(calls) == 2 else 'a') * 64, {})
    monkeypatch.setattr(refresh, '_source_coordinate', source)
    report = route.inspect_selected_root(selected)
    assert report['status'] == 'UNKNOWN'
    assert report['diagnostic'] == ('SOURCE_OR_TARGET_CHANGED' if drift == 'source' else 'UNAVAILABLE')
    assert report['pending_count'] is None and report['publication_authorized'] is False


def test_malformed_before_is_unavailable(modules, selected):
    (selected / 'objects.vstd').write_text('{"not":"a valid profile"}')
    report = modules[0].inspect_selected_root(selected)
    assert report['status'] == 'UNKNOWN' and report['pending_count'] is None
    assert not report['publication_authorized']


def test_existing_finding_and_closed_schema_remain_accepted(modules, monkeypatch):
    import verifier.runtime as runtime
    import verifier.runtime.manifest_gate
    assert Path(stage.__file__).resolve() == ROOT / 'src/verifier/runtime/manifest_gate.py'
    monkeypatch.setattr(runtime, 'manifest_gate', stage)
    finding = stage.repository_finding('MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE', 'UNKNOWN', tier=0)
    finding['gate_id'] = 'manifest-refresh'
    assert 'vstd source-profile-pending --root <selected-root>' in finding['next_action']
    assert self_polish_tiers._valid_manifest_refresh_finding(finding, tier=0)
    finding['pending_count'] = 1
    assert not self_polish_tiers._valid_manifest_refresh_finding(finding, tier=0)


def test_well_formed_manifest_with_malformed_profile_is_not_reported(modules, selected):
    document = _incomplete_topology_document(selected)
    graph = next(row for row in document['namespace']['objects'] if row['object_id'] == 'vstd-package-graph')
    graph['payload']['source_semantic_profile']['digest'] = 'sha256:' + '0' * 64
    (selected / 'objects.vstd').write_bytes(_topology_bytes(document))
    report = modules[0].inspect_selected_root(selected)
    assert report['diagnostic'] == 'UNAVAILABLE' and report['pending_count'] is None
    assert report['status'] == 'UNKNOWN' and report['publication_authorized'] is False


def test_other_refusal_and_non_incomplete_success_never_create_pending_report(modules, selected, monkeypatch):
    route, _ = modules
    def other(root):
        raise refresh.ManifestRefreshError('MANIFEST_REFRESH_TARGET_UNSAFE')
    monkeypatch.setattr(refresh, 'inspect_manifest_refresh', other)
    assert route.inspect_selected_root(selected)['diagnostic'] == 'UNAVAILABLE'
    monkeypatch.setattr(refresh, 'inspect_manifest_refresh', lambda root: {'status': 'CURRENT'})
    report = route.inspect_selected_root(selected)
    assert report['diagnostic'] == 'NOT_APPLICABLE' and report['pending_count'] is None
    assert report['status'] == 'UNKNOWN' and report['publication_authorized'] is False



@pytest.mark.parametrize("operation,write_status", [("CARRIED", "WRITTEN"), ("ALREADY_CARRIED", "NOT_WRITTEN")])
def test_explicit_carry_routes_local_write_and_projects_safe_outcome(
    modules: tuple[object, object], selected: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], operation: str, write_status: str,
) -> None:
    _, cli = modules
    calls = []
    def carry(root: str | Path, *, mode: str) -> dict[str, object]:
        calls.append((root, mode))
        return {"schema_version": "verifier-source-profile-carry-outcome-1",
                "status": "UNKNOWN", "authorization": "NOT_ESTABLISHED",
                "operation_status": operation, "manifest_write_status": write_status,
                "before_digest": "sha256:" + "a" * 64, "after_digest": "sha256:" + ("b" if operation == "CARRIED" else "a") * 64,
                "pending_association_count": 7, "pending_answer_count": 3,
                "source_freshness": "NOT_ESTABLISHED", "refresh_is_admission": False,
                "refresh_is_polish": False, "receipt": {"backup": str(selected / "private-backup")}}
    monkeypatch.setattr(refresh, "carry_pending_manifest", carry, raising=False)
    assert cli.main(["source-profile-pending", "--root", str(selected), "--carry"]) == 2
    wire = capsys.readouterr().out
    result = json.loads(wire)
    assert calls == [(str(selected), "auto")]
    assert result["status"] == "UNKNOWN" and result["manifest_write_status"] == write_status
    assert result["operation_status"] == operation and result["pending_association_count"] == 7
    assert result["authorization"] == "NOT_ESTABLISHED" and result["refresh_is_admission"] is False
    assert "publication_authorized" not in result and "receipt" not in result
    assert str(selected) not in wire and "private-backup" not in wire


@pytest.mark.parametrize("extra", [["--coordinates"], ["--page-size", "4"], ["--cursor", "{}"]])
def test_carry_refuses_paging_options_before_any_write(
    modules: tuple[object, object], selected: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], extra: list[str],
) -> None:
    _, cli = modules
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("Conflicting carry options reached the writer")
    monkeypatch.setattr(refresh, "carry_pending_manifest", forbidden, raising=False)
    assert cli.main(["source-profile-pending", "--root", str(selected), "--carry", *extra]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["operation_status"] == "OPTIONS_INVALID"
    assert result["manifest_write_status"] == "NOT_WRITTEN" and result["status"] == "UNKNOWN"


@pytest.mark.parametrize("error_status", ["FAIL", "UNKNOWN"])
def test_carry_error_preserves_failure_without_guessing_write_or_leaking(
    modules: tuple[object, object], selected: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], error_status: str,
) -> None:
    _, cli = modules
    def refused(*args: object, **kwargs: object) -> None:
        raise refresh.ManifestRefreshError("PRIVATE_PATH_" + str(selected), status=error_status)
    monkeypatch.setattr(refresh, "carry_pending_manifest", refused, raising=False)
    assert cli.main(["source-profile-pending", "--root", str(selected), "--carry"]) == (1 if error_status == "FAIL" else 2)
    wire = capsys.readouterr().out;result = json.loads(wire)
    assert result["status"] == error_status and result["manifest_write_status"] == "UNKNOWN"
    assert result["operation_status"] == "CARRY_REFUSED"
    assert str(selected) not in wire and "PRIVATE_PATH" not in wire


def test_carry_rejects_malformed_output_instead_of_claiming_write(
    modules: tuple[object, object], selected: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _, cli = modules
    monkeypatch.setattr(refresh, "carry_pending_manifest", lambda *a, **k: {"status": "PASS", "path": str(selected)}, raising=False)
    assert cli.main(["source-profile-pending", "--root", str(selected), "--carry"]) == 2
    wire = capsys.readouterr().out;result = json.loads(wire)
    assert result["status"] == "UNKNOWN" and result["operation_status"] == "RESULT_INVALID"
    assert result["manifest_write_status"] == "UNKNOWN" and str(selected) not in wire



def test_carried_default_and_coordinate_routes_preserve_pending_without_refresh(
    modules: tuple[object, object], selected: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from test_package_source_profile_pending import _carry_fixture
    from verifier.runtime.tier_zero_profile import canonical_bytes
    from verifier.runtime.package_manifest_migration import bytes_digest
    carry, document, _, _ = _carry_fixture()
    raw, _ = carry.adopt_document(canonical_bytes(document) + b"\n")
    (selected / "objects.vstd").write_bytes(raw)
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("A carried diagnostic attempted normal manifest refresh")
    monkeypatch.setattr(refresh, "inspect_manifest_refresh", forbidden)
    _, cli = modules
    assert cli.main(["source-profile-pending", "--root", str(selected)]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "UNKNOWN" and result["diagnostic"] == "PENDING_ASSOCIATIONS"
    assert result["pending_count"] == 1 and result["before_digest"] == bytes_digest(raw)
    assert result["publication_authorized"] is False
    assert cli.main(["source-profile-pending", "--root", str(selected), "--coordinates", "--page-size", "1"]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "UNKNOWN" and result["total"] == 1
    assert len(result["associations"]) == 1 and result["before_digest"] == bytes_digest(raw)
    assert (selected / "objects.vstd").read_bytes() == raw


def test_carried_diagnostic_rejects_resealed_authority_claim(
    modules: tuple[object, object], selected: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    from test_package_source_profile_pending import _carry_fixture
    from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest
    carry, document, _, _ = _carry_fixture()
    raw, _ = carry.adopt_document(canonical_bytes(document) + b"\n")
    changed = json.loads(raw)
    graph = next(row for row in changed["namespace"]["objects"] if row["object_id"] == "vstd-package-graph")
    profile = graph["payload"]["source_semantic_profile"]
    profile["authorization"] = "ESTABLISHED"
    profile["digest"] = value_digest({k: v for k, v in profile.items() if k != "digest"})
    (selected / "objects.vstd").write_bytes(canonical_bytes(changed) + b"\n")
    _, cli = modules
    assert cli.main(["source-profile-pending", "--root", str(selected)]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "UNKNOWN" and result["pending_count"] is None
    assert result["diagnostic"] == "UNAVAILABLE" and result["publication_authorized"] is False
