import copy
import json
from pathlib import Path

import pytest
import verifier.runtime as runtime
from verifier.runtime import package_manifest_refresh as refresh
from verifier.runtime import package_source_profile_diagnostic as original
from verifier.runtime import package_source_profile_pending_view as view
from verifier.runtime import public_cli as cli
from verifier.runtime import manifest_gate as candidate
from test_package_source_answer_reopening import _incomplete_topology_document, _topology_bytes

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def stage():
    path = ROOT / 'src/verifier/runtime'
    assert Path(view.__file__).resolve() == path / 'package_source_profile_pending_view.py'
    assert Path(original.__file__).resolve() == path / 'package_source_profile_diagnostic.py'
    assert Path(cli.__file__).resolve() == path / 'public_cli.py'
    return view, original, cli


@pytest.fixture
def selected(tmp_path, monkeypatch):
    root = tmp_path / 'root'; root.mkdir()
    document = _incomplete_topology_document(root)
    owner = next(row for row in document['namespace']['objects'] if row['object_id'] == 'vstd-owner-a')
    template = owner['obligations']['POLICY-0.3-recovered']
    for i in range(20): owner['obligations'][f'POLICY-é-{i:02d}'] = copy.deepcopy(template)
    (root / 'objects.vstd').write_bytes(_topology_bytes(document))
    monkeypatch.setattr(refresh, '_source_coordinate', lambda root: ('sha256:'+'a'*64, {}))
    def incomplete(selected):
        assert selected == root.resolve()
        raise refresh.ManifestRefreshError('MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE', status='FAIL')
    monkeypatch.setattr(refresh, 'inspect_manifest_refresh', incomplete)
    return root


def run(cli, root, capfd, *extra):
    assert cli.main(['source-profile-pending', '--root', str(root), *extra]) == 2
    captured = capfd.readouterr()
    assert captured.err == ''
    return captured.out


def test_count_only_output_is_exactly_compatible(stage, selected, capfd):
    _, _, cli = stage
    baseline = original.inspect_selected_root(selected)
    assert set(baseline) == {'schema_version', 'status', 'diagnostic', 'before_digest',
                             'source_census_digest', 'pending_count', 'pending_digest',
                             'authorization', 'publication_authorized'}
    assert baseline['schema_version'] == 'verifier-incomplete-source-profile-diagnostic-1'
    assert baseline['status'] == 'UNKNOWN' and baseline['pending_count'] == 21
    assert baseline['authorization'] == 'NOT_ESTABLISHED' and not baseline['publication_authorized']
    expected = json.dumps(baseline, sort_keys=True, separators=(',', ':')) + '\n'
    assert run(cli, selected, capfd) == expected


def test_public_page_wire_is_exact_and_cursor_continues_without_leaks(stage, selected, capfd):
    view, _, cli = stage
    before = {p.relative_to(selected): p.read_bytes() for p in selected.rglob('*') if p.is_file()}
    wire = run(cli, selected, capfd, '--coordinates', '--page-size', '8')
    page = json.loads(wire)
    assert wire.encode('utf-8') == view.page_wire_bytes(page)
    assert page['status'] == 'UNKNOWN' and page['publication_authorized'] is False
    assert page['start'] == 0 and page['end'] == 8 and page['total'] == 21
    assert all(row['status'] == 'UNKNOWN' for row in page['associations'])
    assert str(selected) not in wire and 'é' in wire
    cursor = json.dumps(page['next_cursor'], sort_keys=True, separators=(',', ':'))
    second = json.loads(run(cli, selected, capfd, '--coordinates', '--page-size', '8', '--cursor', cursor))
    assert second['start'] == 8 and second['end'] == 16
    assert second['prior_page_consumption'] == 'NOT_ESTABLISHED'
    assert {p.relative_to(selected): p.read_bytes() for p in selected.rglob('*') if p.is_file()} == before


@pytest.mark.parametrize('args', [
    ['--coordinates', '--page-size', '0'], ['--coordinates', '--page-size', '2049'],
    ['--coordinates', '--page-size', 'not-a-number'], ['--cursor', '{}'],
    ['--coordinates', '--cursor', '{"a":1,"a":2}'],
    ['--coordinates', '--cursor', 'x'*2049],
], ids=['zero-size', 'oversize', 'bad-size', 'missing-mode', 'duplicate-keys', 'long-cursor'])
def test_bad_cursor_and_size_are_bounded_unknown(stage, selected, capfd, args):
    view, _, cli = stage
    wire = run(cli, selected, capfd, *args)
    result = json.loads(wire)
    assert result['diagnostic'] == 'UNAVAILABLE' and result['status'] == 'UNKNOWN'
    assert result['associations'] == [] and result['total'] is None
    assert result['publication_authorized'] is False and wire.encode('utf-8') == view.page_wire_bytes(result)


def test_source_change_discards_page(stage, selected, monkeypatch, capfd):
    _, _, cli = stage
    calls = []
    def source(root):
        calls.append(1)
        return ('sha256:' + ('a' if len(calls) == 1 else 'b') * 64, {})
    monkeypatch.setattr(refresh, '_source_coordinate', source)
    result = json.loads(run(cli, selected, capfd, '--coordinates'))
    assert result['status'] == 'UNKNOWN' and result['diagnostic'] == 'SOURCE_OR_TARGET_CHANGED'
    assert result['associations'] == [] and result['total'] is None


def test_cursor_is_invalid_after_source_change(stage, selected, monkeypatch, capfd):
    _, _, cli = stage
    first = json.loads(run(cli, selected, capfd, '--coordinates', '--page-size', '8'))
    cursor = json.dumps(first['next_cursor'], sort_keys=True, separators=(',', ':'))
    monkeypatch.setattr(refresh, '_source_coordinate', lambda root: ('sha256:'+'b'*64, {}))
    second = json.loads(run(cli, selected, capfd, '--coordinates', '--page-size', '8', '--cursor', cursor))
    assert second['status'] == 'UNKNOWN' and second['diagnostic'] == 'UNAVAILABLE'
    assert second['associations'] == []


def test_finding_retains_closed_validator(stage, monkeypatch):
    from verifier.runtime import self_polish_tiers
    from verifier.runtime import manifest_gate
    assert Path(candidate.__file__).resolve() == ROOT / 'src/verifier/runtime/manifest_gate.py'
    monkeypatch.setattr(runtime, 'manifest_gate', candidate)
    finding = candidate.repository_finding('MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE', 'UNKNOWN')
    finding['gate_id'] = 'manifest-refresh'
    assert '--coordinates' in finding['next_action']
    assert self_polish_tiers._valid_manifest_refresh_finding(finding, tier=0)
    finding['total'] = 1
    assert not self_polish_tiers._valid_manifest_refresh_finding(finding, tier=0)


def test_over_nested_cursor_is_bounded_unknown(stage, selected, capfd):
    _, _, cli = stage
    nested = '[' * 900 + '0' + ']' * 900
    result = json.loads(run(cli, selected, capfd, '--coordinates', '--cursor', nested))
    assert result['status'] == 'UNKNOWN' and result['diagnostic'] == 'UNAVAILABLE'
    assert result['associations'] == []


def test_other_selected_root_never_reuses_first_root(stage, selected, tmp_path, capfd):
    _, _, cli = stage
    other = tmp_path / 'unselected'; other.mkdir()
    result = json.loads(run(cli, other, capfd, '--coordinates'))
    assert result['status'] == 'UNKNOWN' and result['associations'] == []
    assert result['diagnostic'] == 'UNAVAILABLE' and result['total'] is None


def test_registry_change_discards_page(stage, selected, monkeypatch, capfd):
    _, _, cli = stage
    calls = []
    def source(root):
        calls.append(1)
        if len(calls) == 2:
            (selected / 'objects.vstd').write_bytes(b'changed')
        return ('sha256:'+'a'*64, {})
    monkeypatch.setattr(refresh, '_source_coordinate', source)
    result = json.loads(run(cli, selected, capfd, '--coordinates'))
    assert result['status'] == 'UNKNOWN' and result['associations'] == []
    assert result['diagnostic'] in {'UNAVAILABLE', 'SOURCE_OR_TARGET_CHANGED'}
    assert result['total'] is None
