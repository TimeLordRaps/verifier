"""Opt-in source compression preserves all bytes, admission and legacy transport.

ZIP archive format (ZIP); JavaScript Object Notation (JSON); Verifier Standard
(VSTD). Sizes count bytes; compression ratio is dimensionless. Replay is scoped
to the exact interpreter/compression-library environment, not all environments.
"""
from io import BytesIO
import importlib.util
import json
from pathlib import Path
import sys
import zipfile

import pytest

from verifier.interoperability.component_index import load_component_index
from verifier.interoperability.storage import ComponentPackageError, MAX_CONTENT_BYTES, load_component_package

ROOT = Path(__file__).resolve().parents[1]


class UntrustedCompression(str):
    """Even a value-compatible subclass is not an admitted plain selector."""


def load(relative, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def exporter():
    return load('examples/stored_components/build_reference_package.py', 'compressed_source_export_fixture')


def fixture():
    return {'src/verifier/a.py': b'captured = True\n' * 1000, 'src/verifier/b.py': b'other = 1\n' * 1000}


def unpack(encoded):
    with zipfile.ZipFile(BytesIO(encoded)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def test_default_stored_archive_characterization_remains_unchanged():
    module = exporter()
    captured = fixture()
    encoded = module._source_archive(captured, set(captured))
    assert encoded == module._source_archive(dict(reversed(list(captured.items()))), set(captured))
    with zipfile.ZipFile(BytesIO(encoded)) as archive:
        assert all(item.compress_type == zipfile.ZIP_STORED for item in archive.infolist())
        assert all(item.date_time == (1980, 1, 1, 0, 0, 0) for item in archive.infolist())
        for name, raw in captured.items():
            assert archive.read(name) == raw


def test_opt_in_deflate_retains_exact_inventory_and_every_raw_byte():
    module = exporter()
    captured = fixture()
    stored = module._source_archive(captured, set(captured))
    compressed = module._source_archive(captured, set(captured), archive_compression='deflate')
    assert unpack(stored) == unpack(compressed)
    assert len(compressed) < len(stored)
    assert compressed == module._source_archive(dict(reversed(list(captured.items()))), set(captured), archive_compression='deflate')
    with zipfile.ZipFile(BytesIO(compressed)) as archive:
        assert all(item.compress_type == zipfile.ZIP_DEFLATED for item in archive.infolist())
        assert all(item.date_time == (1980, 1, 1, 0, 0, 0) for item in archive.infolist())
    assert json.loads(unpack(compressed)['source-inventory.json'])['schema_version'] == 'verifier-reference-source-archive-1'


@pytest.mark.parametrize('selection', [True, 3, '', 'gzip', 'DEFLATE', UntrustedCompression('deflate')])
def test_unknown_compression_selection_refuses_before_source_callback(selection):
    class Forbidden(dict):
        def items(self):
            raise AssertionError('invalid selector reached source')
    with pytest.raises(ValueError):
        exporter()._source_archive(Forbidden(), set(), archive_compression=selection)


@pytest.mark.parametrize('selection', [True, UntrustedCompression('deflate')])
def test_package_selector_refuses_before_capture(monkeypatch, selection):
    module = exporter()
    def forbidden(*args, **kwargs):
        raise AssertionError('invalid selector reached source capture')
    monkeypatch.setattr(module, '_capture_snapshot', forbidden)
    with pytest.raises(ValueError):
        module.build_package(ROOT, 'local-selector-probe', archive_compression=selection)


@pytest.mark.parametrize('selection', [True, UntrustedCompression('deflate')])
def test_index_selector_refuses_before_source_binding(monkeypatch, tmp_path, selection):
    module = load('scripts/build_component_index.py', 'invalid_compression_index_fixture')
    def forbidden():
        raise AssertionError('invalid selector reached source binding')
    monkeypatch.setattr(module, '_bind_checkout_source', forbidden)
    with pytest.raises(module.ComponentIndexBuildError):
        module.build(tmp_path / 'components', source_ref='WORKTREE', archive_compression=selection)


@pytest.mark.parametrize('excess, reason', [
    (0, 'total retained artifact bytes'),
    (1, 'artifact content must be bounded immutable bytes'),
])
def test_opt_in_cannot_hide_original_uncompressed_package_capacity_refusal(monkeypatch, excess, reason):
    module = exporter()
    original = module._source_archive
    calls = []
    def oversized(captured, paths, *, archive_compression='stored'):
        calls.append(archive_compression)
        if archive_compression == 'stored':
            return b'x' * (MAX_CONTENT_BYTES + excess)
        return original(captured, paths, archive_compression=archive_compression)
    monkeypatch.setattr(module, '_source_archive', oversized)
    with pytest.raises(ComponentPackageError, match=reason):
        module.build_package(ROOT, 'local-capacity-probe', archive_compression='deflate')
    assert calls == ['stored']


def test_actual_compressed_index_preserves_default_package_artifacts_and_bindings(tmp_path):
    builder = load('scripts/build_component_index.py', 'compressed_component_index_fixture')
    stored = builder._reference_exporter().build_package(ROOT, '2.0.0')
    output = tmp_path / 'components'
    builder.build(output, source_ref='WORKTREE', archive_compression='deflate')
    index = load_component_index(output / 'index.json')
    entry, = index.packages
    compressed = load_component_package(output / entry.package_path, expected_digest=entry.package_sha256)
    assert stored.package_id == compressed.package_id and stored.package_version == compressed.package_version
    assert stored.registry == compressed.registry
    assert stored.dependencies == compressed.dependencies and stored.implementations == compressed.implementations
    before = {item.path: item.content for item in stored.artifacts}
    after = {item.path: item.content for item in compressed.artifacts}
    assert set(before) == set(after)
    archive = 'source-archive/exact-public-source.zip'
    assert {name: value for name, value in before.items() if name != archive} == {name: value for name, value in after.items() if name != archive}
    assert unpack(before[archive]) == unpack(after[archive])
    assert (output / entry.package_path).stat().st_size <= 8 * 1024 * 1024


def test_actual_pages_build_fits_unchanged_limits_with_opt_in_archive(tmp_path):
    builder = load('scripts/build_pages.py', 'compressed_pages_fixture')
    output = tmp_path / 'pages'
    builder.build(output, source_ref='WORKTREE')
    manifest = json.loads((output / 'deployment-manifest.json').read_bytes())
    assert builder.MAX_DEPLOYMENT_FILE_BYTES == 8 * 1024 * 1024
    for entry in manifest['files']:
        assert entry['size'] <= 8 * 1024 * 1024
    index = load_component_index(output / 'components/index.json')
    entry, = index.packages
    package = load_component_package(output / 'components' / entry.package_path, expected_digest=entry.package_sha256)
    archive, = [artifact for artifact in package.artifacts if artifact.path == 'source-archive/exact-public-source.zip']
    with zipfile.ZipFile(BytesIO(archive.content)) as retained:
        assert all(item.compress_type == zipfile.ZIP_DEFLATED for item in retained.infolist())
