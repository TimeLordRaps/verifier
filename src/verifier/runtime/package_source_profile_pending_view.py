# Terminology: Unicode Transformation Format, 8-bit (UTF-8).
"""Bounded predecessor-derived coordinates; never review or publication authority.

The caller must bind supplied bytes to the selected root and independently check
source and target endpoints. Cursors do not authenticate prior page consumption.
"""
from __future__ import annotations

from verifier.runtime import package_manifest_migration as migration
from verifier.runtime import package_source_profile_pending as pending
from verifier.runtime import tier_zero_manifest

DEFAULT_PAGE_SIZE = 256
MAX_PAGE_SIZE = 2048
MAX_RECORD_BYTES = 4096
MAX_REPORT_BYTES = 512 * 1024
ENVELOPE_RESERVE_BYTES = 4096
PAGE_SCHEMA = 'verifier-pending-association-page-1'
CURSOR_SCHEMA = 'verifier-pending-association-cursor-1'


def _cursor(before_digest, pending_digest, source_digest, offset, page_size):
    body = {'schema_version': CURSOR_SCHEMA, 'before_digest': before_digest,
            'pending_digest': pending_digest, 'source_census_digest': source_digest,
            'offset': offset, 'page_size': page_size}
    return {**body, 'digest': migration.value_digest(body)}


def page_wire_bytes(report: dict) -> bytes:
    """Return the exact canonical UTF-8 wire bytes, including one newline."""
    wire = migration.canonical_bytes(report) + b"\n"
    if len(wire) > MAX_REPORT_BYTES:
        raise ValueError('PENDING_PAGE_REPORT_CAPACITY')
    return wire


def _digest_shape(value):
    return type(value) is str and len(value) == 71 and migration._is_sha256_digest(value)


def _identifier_is_safe(value):
    # Preserve exact identifiers; refuse path-like/control forms rather than redact.
    return bool(value) and not any(ch in value for ch in ('/', '\\')) and all(ord(ch) >= 32 and ord(ch) != 127 for ch in value)


def _cursor_shape(cursor, page_size):
    fields = {'schema_version', 'before_digest', 'pending_digest', 'source_census_digest', 'offset', 'page_size', 'digest'}
    return (type(cursor) is dict and len(cursor) == len(fields) and set(cursor) == fields
            and cursor['schema_version'] == CURSOR_SCHEMA
            and all(_digest_shape(cursor[k]) for k in ('before_digest', 'pending_digest', 'source_census_digest', 'digest'))
            and type(cursor['offset']) is int and 0 < cursor['offset'] < pending.MAX_PENDING_ASSOCIATIONS
            and type(cursor['page_size']) is int and cursor['page_size'] == page_size)


def pending_coordinate_page(before: bytes, *, expected_before_digest: str,
                            source_census_digest: str, page_size: int = DEFAULT_PAGE_SIZE,
                            cursor: dict | None = None) -> dict:
    """Return one size-bounded slice without claiming prior page consumption."""
    if (type(before) is not bytes or not 0 < len(before) <= tier_zero_manifest.MAX_PACKAGE_MANIFEST_BYTES
            or not _digest_shape(expected_before_digest)):
        raise ValueError('PENDING_PAGE_PREDECESSOR_BOUND')
    if not _digest_shape(source_census_digest):
        raise ValueError('PENDING_PAGE_SOURCE_DIGEST_INVALID')
    if type(page_size) is not int or not 1 <= page_size <= MAX_PAGE_SIZE:
        raise ValueError('PENDING_PAGE_SIZE_INVALID')
    if cursor is not None and not _cursor_shape(cursor, page_size):
        raise ValueError('PENDING_PAGE_CURSOR_INVALID')
    reconstruction = migration.reconstruct_predecessor_profile_topology(before, expected_before_digest=expected_before_digest)
    answers = reconstruction['additions']
    keys = ('path', 'object_id', 'scope', 'answer')
    if type(answers) is not list or len(answers) > pending.MAX_PENDING_ASSOCIATIONS:
        raise ValueError('PENDING_PAGE_DENOMINATOR_INVALID')
    if any(type(row) is not dict or set(row) != set(keys) or any(type(row[k]) is not str for k in keys) for row in answers):
        raise ValueError('PENDING_PAGE_RECORD_INVALID')
    ordered = sorted(answers, key=lambda row: tuple(row[k] for k in keys))
    if len({tuple(row[k] for k in keys) for row in ordered}) != len(ordered):
        raise ValueError('PENDING_PAGE_DUPLICATE')
    indexed = pending._encode_indexed_profile(reconstruction['reconstructed_profile'])
    pending_map = pending._pending_associations(reconstruction, indexed)
    count = len(ordered)
    if pending_map['association_count'] != count:
        raise ValueError('PENDING_PAGE_DENOMINATOR_INVALID')
    pending_digest = pending_map['digest']
    offset = 0
    if cursor is not None:
        offset = cursor['offset']
        if (type(offset) is not int or offset <= 0 or offset >= count
                or cursor != _cursor(expected_before_digest, pending_digest, source_census_digest, offset, page_size)):
            raise ValueError('PENDING_PAGE_CURSOR_INVALID')
    records = []
    used = 2
    for row in ordered[offset:offset + page_size]:
        if not all(_identifier_is_safe(row[k]) for k in ('object_id', 'answer')):
            raise ValueError('PENDING_PAGE_IDENTIFIER_UNSAFE')
        if sum(len(row[k]) for k in keys) > MAX_RECORD_BYTES:
            raise ValueError('PENDING_PAGE_RECORD_TOO_LARGE')
        record = {**row, 'status': 'UNKNOWN'}
        record_size = len(migration.canonical_bytes(record))
        if record_size > MAX_RECORD_BYTES:
            raise ValueError('PENDING_PAGE_RECORD_TOO_LARGE')
        if used + record_size + 1 > MAX_REPORT_BYTES - ENVELOPE_RESERVE_BYTES:
            if not records:
                raise ValueError('PENDING_PAGE_REPORT_CAPACITY')
            break
        records.append(record)
        used += record_size + 1
    end = offset + len(records)
    report = {'schema_version': PAGE_SCHEMA, 'status': 'UNKNOWN',
              'authorization': 'NOT_ESTABLISHED', 'publication_authorized': False,
              'before_digest': expected_before_digest, 'pending_digest': pending_digest,
              'source_census_digest': source_census_digest, 'total': count,
              'page_size_limit': page_size, 'start': offset, 'end': end, 'associations': records,
              'next_cursor': _cursor(expected_before_digest, pending_digest, source_census_digest, end, page_size)
                             if end < count else None,
              'prior_page_consumption': 'NOT_ESTABLISHED'}
    page_wire_bytes(report)
    return report
