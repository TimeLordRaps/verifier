import copy
from pathlib import Path

import pytest
from verifier.runtime import package_manifest_migration as migration
from test_package_source_answer_reopening import _incomplete_topology_document, _topology_bytes

ROOT = Path(__file__).resolve().parents[1]
from verifier.runtime import package_source_profile_pending as codec
from verifier.runtime import package_source_profile_pending_view as imported_view


@pytest.fixture
def subject(monkeypatch, tmp_path):
    view = imported_view
    assert Path(view.__file__).resolve() == ROOT / 'src/verifier/runtime/package_source_profile_pending_view.py'
    document = _incomplete_topology_document(tmp_path)
    owner = next(row for row in document['namespace']['objects'] if row['object_id'] == 'vstd-owner-a')
    template = owner['obligations']['POLICY-0.3-recovered']
    for i in range(22):
        owner['obligations'][f'POLICY-{i:02d}'] = copy.deepcopy(template)
    raw = _topology_bytes(document)
    return view, raw, migration.bytes_digest(raw)


def page(subject, cursor=None, source='sha256:'+'a'*64):
    view, raw, digest = subject
    return view.pending_coordinate_page(raw, expected_before_digest=digest, source_census_digest=source, page_size=8, cursor=cursor)


def test_pagination_covers_exact_ordered_denominator_without_authority(subject):
    view, raw, digest = subject
    result = []
    cursor = None
    pages = []
    while True:
        current = page(subject, cursor)
        assert current['status'] == 'UNKNOWN' and not current['publication_authorized']
        assert current['authorization'] == current['prior_page_consumption'] == 'NOT_ESTABLISHED'
        assert current['start'] == len(result) and current['end'] == len(result) + len(current['associations'])
        assert len(current['associations']) <= 8 and current['total'] == 23
        assert len(migration.canonical_bytes(current)) < 65_536
        assert all(item['status'] == 'UNKNOWN' for item in current['associations'])
        result.extend({k: v for k, v in item.items() if k != 'status'} for item in current['associations'])
        pages.append(current)
        cursor = current['next_cursor']
        if cursor is None:
            break
    # Enumerate the fixture's expected additions without the production reconstruction.
    expected = [
        {'path': 'a.py', 'object_id': 'vstd-owner-a', 'scope': 'obligations', 'answer': answer}
        for answer in ['POLICY-0.3-recovered', *(f'POLICY-{index:02d}' for index in range(22))]
    ]
    key = lambda row: (row['path'], row['object_id'], row['scope'], row['answer'])
    assert result == sorted(expected, key=key)
    assert len(result) == len({key(item) for item in result}) == 23
    assert page(subject) == pages[0]


@pytest.mark.parametrize('field,value', [('offset', 16), ('offset', True), ('offset', 999), ('page_size', 1), ('source_census_digest', 'sha256:'+'b'*64), ('pending_digest', 'sha256:'+'b'*64), ('before_digest', 'sha256:'+'b'*64), ('digest', 'sha256:'+'b'*64)], ids=['offset-jump', 'offset-bool', 'offset-range', 'page-size', 'source-digest', 'pending-digest', 'before-digest', 'cursor-digest'])
def test_unresigned_cursor_mutation_is_refused(subject, field, value):
    cursor = copy.deepcopy(page(subject)['next_cursor'])
    cursor[field] = value
    with pytest.raises(ValueError):
        page(subject, cursor)


def test_changed_source_or_predecessor_invalidates_cursor(subject, tmp_path):
    view, raw, digest = subject
    cursor = page(subject)['next_cursor']
    with pytest.raises(ValueError):
        page(subject, cursor, source='sha256:'+'b'*64)
    document = _incomplete_topology_document(tmp_path)
    changed = _topology_bytes(document)
    with pytest.raises(ValueError):
        view.pending_coordinate_page(changed, expected_before_digest=migration.bytes_digest(changed), source_census_digest='sha256:'+'a'*64, page_size=8, cursor=cursor)


def test_resigned_valid_offset_is_only_a_slice_not_traversal_proof(subject):
    view, _, digest = subject
    first = page(subject)
    cursor = view._cursor(digest, first['pending_digest'], first['source_census_digest'], 16, 8)
    result = page(subject, cursor)
    assert result['start'] == 16 and result['prior_page_consumption'] == 'NOT_ESTABLISHED'
    assert result['status'] == 'UNKNOWN' and result['publication_authorized'] is False


def test_extra_or_noncanonical_cursor_fails_even_resigned(subject):
    view, _, digest = subject
    first = page(subject)
    for offset in (-8, True, 24):
        cursor = view._cursor(digest, first['pending_digest'], first['source_census_digest'], offset, 8)
        with pytest.raises(ValueError):
            page(subject, cursor)
    cursor = copy.deepcopy(first['next_cursor'])
    cursor['extra'] = 'x'
    with pytest.raises(ValueError):
        page(subject, cursor)



def test_one_reconstruction_per_page(subject, monkeypatch):
    original = migration.reconstruct_predecessor_profile_topology
    calls = []
    def counted(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)
    monkeypatch.setattr(migration, 'reconstruct_predecessor_profile_topology', counted)
    result = page(subject)
    assert len(calls) == 1 and result['total'] == 23


@pytest.mark.parametrize('size', [0, -1, True, 2049, '8'])
def test_invalid_page_size_is_refused(subject, size):
    view, raw, digest = subject
    with pytest.raises(ValueError, match='PENDING_PAGE_SIZE_INVALID'):
        view.pending_coordinate_page(raw, expected_before_digest=digest,
                                     source_census_digest='sha256:'+'a'*64, page_size=size)


def test_serialized_cap_shortens_pages_without_omission(subject, monkeypatch):
    view, raw, digest = subject
    monkeypatch.setattr(view, 'MAX_REPORT_BYTES', 5500)
    cursor = None
    result = []
    while True:
        current = view.pending_coordinate_page(raw, expected_before_digest=digest,
                         source_census_digest='sha256:'+'a'*64, page_size=23, cursor=cursor)
        assert len(migration.canonical_bytes(current)) <= 5500
        assert current['start'] == len(result)
        result.extend(current['associations'])
        assert current['end'] == len(result)
        cursor = current['next_cursor']
        if cursor is None:
            break
        assert cursor['offset'] == len(result)
        assert len(result) < 23
    assert len(result) == current['total'] == 23
    assert len({(r['path'], r['object_id'], r['scope'], r['answer']) for r in result}) == 23


def test_no_room_for_one_record_refuses_instead_of_empty_continuation(subject, monkeypatch):
    view, _, _ = subject
    monkeypatch.setattr(view, 'MAX_REPORT_BYTES', view.ENVELOPE_RESERVE_BYTES)
    with pytest.raises(ValueError, match='PENDING_PAGE_REPORT_CAPACITY'):
        page(subject)


def test_predecessor_and_cursor_bounds_precede_reconstruction(subject, monkeypatch):
    view, raw, digest = subject
    good = page(subject)['next_cursor']
    monkeypatch.setattr(migration, 'reconstruct_predecessor_profile_topology', lambda *a, **k: pytest.fail('reconstruction ran'))
    for bad_before in (b'', b'x' * (view.tier_zero_manifest.MAX_PACKAGE_MANIFEST_BYTES + 1), 'not-bytes'):
        with pytest.raises(ValueError, match='PENDING_PAGE_PREDECESSOR_BOUND'):
            view.pending_coordinate_page(bad_before, expected_before_digest=digest, source_census_digest='sha256:'+'a'*64)
    for mutate in ('large_extra', 'large_digest', 'boolean_offset', 'bad_schema', 'bad_page_size'):
        cursor = copy.deepcopy(good)
        if mutate == 'large_extra': cursor['extra'] = 'x' * 1_000_000
        elif mutate == 'large_digest': cursor['digest'] = 'x' * 1_000_000
        elif mutate == 'boolean_offset': cursor['offset'] = True
        elif mutate == 'bad_schema': cursor['schema_version'] = 'bad'
        else: cursor['page_size'] = True
        with pytest.raises(ValueError, match='PENDING_PAGE_CURSOR_INVALID'):
            view.pending_coordinate_page(raw, expected_before_digest=digest, source_census_digest='sha256:'+'a'*64, page_size=8, cursor=cursor)


def test_unicode_wire_bytes_and_newline_respect_exact_cap(subject, tmp_path, monkeypatch):
    view, _, _ = subject
    document = _incomplete_topology_document(tmp_path)
    owner = next(row for row in document['namespace']['objects'] if row['object_id'] == 'vstd-owner-a')
    answer = owner['obligations'].pop('POLICY-0.3-recovered')
    for i in range(25): owner['obligations'][f'POLICY-ééé-{i:02d}'] = copy.deepcopy(answer)
    raw = _topology_bytes(document); digest = migration.bytes_digest(raw)
    monkeypatch.setattr(view, 'MAX_REPORT_BYTES', 5500)
    current = view.pending_coordinate_page(raw, expected_before_digest=digest,
                    source_census_digest='sha256:'+'a'*64, page_size=25)
    wire = view.page_wire_bytes(current)
    assert wire.endswith(b'\n') and len(wire) <= 5500
    assert b'\xc3\xa9' in wire and b'\\u00e9' not in wire
    assert current['next_cursor']['offset'] == current['end'] < 25


@pytest.mark.parametrize('identifier', [chr(92).join(("C:", "example", "private-file")), "/".join(("", "home", "private-file")), 'file:///private', 'private\nname'], ids=['windows-path', 'posix-path', 'file-url', 'control'])
def test_path_like_and_control_identifiers_refuse_whole_page(subject, tmp_path, identifier):
    view, _, _ = subject
    document = _incomplete_topology_document(tmp_path)
    owner = next(row for row in document['namespace']['objects'] if row['object_id'] == 'vstd-owner-a')
    owner['obligations'][identifier] = owner['obligations'].pop('POLICY-0.3-recovered')
    raw = _topology_bytes(document)
    with pytest.raises(ValueError, match='PENDING_PAGE_IDENTIFIER_UNSAFE'):
        view.pending_coordinate_page(raw, expected_before_digest=migration.bytes_digest(raw), source_census_digest='sha256:'+'a'*64)


def test_colon_and_unicode_identifier_remain_supported(subject, tmp_path):
    view, _, _ = subject
    document = _incomplete_topology_document(tmp_path)
    owner = next(row for row in document['namespace']['objects'] if row['object_id'] == 'vstd-owner-a')
    owner['obligations']['POLICY:é-1.2'] = owner['obligations'].pop('POLICY-0.3-recovered')
    raw = _topology_bytes(document)
    result = view.pending_coordinate_page(raw, expected_before_digest=migration.bytes_digest(raw), source_census_digest='sha256:'+'a'*64)
    assert result['associations'][0]['answer'] == 'POLICY:é-1.2'
    assert result['status'] == 'UNKNOWN'


def test_oversized_cursor_dictionary_refused_before_key_set(subject, monkeypatch):
    view, raw, digest = subject
    monkeypatch.setattr(view, 'set', lambda value: pytest.fail('oversized key set allocated'), raising=False)
    with pytest.raises(ValueError, match='PENDING_PAGE_CURSOR_INVALID'):
        view.pending_coordinate_page(raw, expected_before_digest=digest,
                     source_census_digest='sha256:'+'a'*64, cursor=dict.fromkeys(range(10000)))
