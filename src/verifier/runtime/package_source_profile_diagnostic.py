"""Selected-root diagnostics and explicit pending-association carry.

Default diagnostics read the selected registry. The explicit ``--carry`` action
replaces local generated registry bytes while retaining unresolved associations.
Endpoint checks do not establish atomic source capture, historical review,
obligation fulfillment, or authority for release or downstream publication.
"""
from __future__ import annotations

from argparse import Namespace
import json
import sys
from pathlib import Path
from typing import Any

from verifier.runtime import namespace_manifest, package_manifest_refresh as refresh
from verifier.runtime import package_manifest_migration as migration
from verifier.runtime import package_source_profile_pending as pending
from verifier.runtime import package_source_profile_pending_view as view

SCHEMA = 'verifier-incomplete-source-profile-diagnostic-1'


def inspect_selected_root(root: str | Path) -> dict:
    """Diagnose incomplete version-1 or explicitly pending version-2 associations."""
    report = {'schema_version': SCHEMA, 'status': 'UNKNOWN',
              'diagnostic': 'UNAVAILABLE', 'before_digest': None,
              'source_census_digest': None, 'pending_count': None,
              'pending_digest': None, 'authorization': 'NOT_ESTABLISHED',
              'publication_authorized': False}
    try:
        selected = Path(root).resolve(strict=True)
        if not selected.is_dir():
            return report
        target = selected / 'objects.vstd'
        metadata = refresh._target_is_safe(target)
        before, document = namespace_manifest.read_manifest(target)
        source, _ = refresh._source_coordinate(selected)
        if not _carried_profile(document):
            try:
                refresh.inspect_manifest_refresh(selected)
            except refresh.ManifestRefreshError as error:
                if error.code != 'MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE':
                    return report
            else:
                report['diagnostic'] = 'NOT_APPLICABLE'
                return report
        digest = migration.bytes_digest(before)
        candidate = pending.construct_pending_diagnostic(before, expected_before_digest=digest)
        result = pending.inspect_pending_diagnostic(candidate, before=before, expected_before_digest=digest)
        closing, _ = refresh._source_coordinate(selected)
        final_metadata = refresh._target_is_safe(target)
        after, _ = namespace_manifest.read_manifest(target)
        if (source != closing or before != after or
                (metadata.st_dev, metadata.st_ino) != (final_metadata.st_dev, final_metadata.st_ino)):
            report['diagnostic'] = 'SOURCE_OR_TARGET_CHANGED'
            return report
        report.update(diagnostic='PENDING_ASSOCIATIONS', before_digest=digest,
                      source_census_digest=source, pending_count=result['pending_count'],
                      pending_digest=result['pending_digest'])
        return report
    except (OSError, RuntimeError, TypeError, ValueError, KeyError):
        return report



def _page_failure(diagnostic='UNAVAILABLE') -> dict:
    return {'schema_version': view.PAGE_SCHEMA, 'status': 'UNKNOWN',
            'diagnostic': diagnostic, 'authorization': 'NOT_ESTABLISHED',
            'publication_authorized': False, 'before_digest': None,
            'pending_digest': None, 'source_census_digest': None,
            'total': None, 'page_size_limit': None, 'start': None, 'end': None,
            'associations': [], 'next_cursor': None,
            'prior_page_consumption': 'NOT_ESTABLISHED'}


def _decode_cursor(value: str | None) -> dict | None:
    if value is None:
        return None
    if type(value) is not str or len(value) > 2048 or not value.isascii():
        raise ValueError('PENDING_PAGE_CURSOR_INVALID')
    def unique(pairs):
        result = {}
        for key, item in pairs:
            if key in result:
                raise ValueError('PENDING_PAGE_CURSOR_INVALID')
            result[key] = item
        return result
    parsed = json.loads(value, object_pairs_hook=unique)
    if type(parsed) is not dict:
        raise ValueError('PENDING_PAGE_CURSOR_INVALID')
    return parsed


def inspect_selected_page(root: str | Path, *, page_size: int, cursor: dict | None) -> dict:
    """Return a selected-root slice after observing matching endpoints."""
    try:
        selected = Path(root).resolve(strict=True)
        if not selected.is_dir():
            return _page_failure()
        target = selected / 'objects.vstd'
        metadata = refresh._target_is_safe(target)
        before, document = namespace_manifest.read_manifest(target)
        source, _ = refresh._source_coordinate(selected)
        if not _carried_profile(document):
            try:
                refresh.inspect_manifest_refresh(selected)
            except refresh.ManifestRefreshError as error:
                if error.code != 'MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE':
                    return _page_failure()
            else:
                return _page_failure('NOT_APPLICABLE')
        digest = migration.bytes_digest(before)
        result = view.pending_coordinate_page(before, expected_before_digest=digest,
                     source_census_digest=source, page_size=page_size, cursor=cursor)
        closing, _ = refresh._source_coordinate(selected)
        final_metadata = refresh._target_is_safe(target)
        after, _ = namespace_manifest.read_manifest(target)
        if (source != closing or before != after or
                (metadata.st_dev, metadata.st_ino) != (final_metadata.st_dev, final_metadata.st_ino)):
            return _page_failure('SOURCE_OR_TARGET_CHANGED')
        result['diagnostic'] = 'PENDING_ASSOCIATIONS'
        view.page_wire_bytes(result)
        return result
    except (OSError, RuntimeError, TypeError, ValueError, KeyError):
        return _page_failure()


def handle_pending_profile(args: Namespace) -> int:
    if getattr(args, "carry", False):
        if args.coordinates or args.page_size is not None or args.cursor is not None:
            report = _carry_failure("OPTIONS_INVALID", write_status="NOT_WRITTEN")
        else:
            report = _carry_selected_root(args.root)
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))
        return 1 if report["status"] == "FAIL" else 2
    if not args.coordinates and args.page_size is None and args.cursor is None:
        print(json.dumps(inspect_selected_root(args.root), sort_keys=True, separators=(',', ':')))
        return 2
    try:
        if not args.coordinates:
            raise ValueError('PENDING_PAGE_OPTIONS_INVALID')
        raw_size = args.page_size
        if raw_size is None:
            size = view.DEFAULT_PAGE_SIZE
        elif len(raw_size) <= 4 and raw_size.isascii() and raw_size.isdecimal():
            size = int(raw_size)
        else:
            raise ValueError('PENDING_PAGE_SIZE_INVALID')
        if not 1 <= size <= view.MAX_PAGE_SIZE:
            raise ValueError('PENDING_PAGE_SIZE_INVALID')
        cursor = _decode_cursor(args.cursor)
        report = inspect_selected_page(args.root, page_size=size, cursor=cursor)
    except (TypeError, ValueError, RecursionError):
        report = _page_failure()
    sys.stdout.buffer.write(view.page_wire_bytes(report))
    return 2


CARRY_OUTCOME_SCHEMA = "verifier-source-profile-carry-outcome-1"


def _carry_failure(code: str = "UNAVAILABLE", *, write_status: str = "UNKNOWN") -> dict[str, Any]:
    """Describe a carry refusal without guessing whether replacement occurred."""
    return {"schema_version": CARRY_OUTCOME_SCHEMA, "status": "UNKNOWN",
            "authorization": "NOT_ESTABLISHED", "operation_status": code,
            "manifest_write_status": write_status, "before_digest": None,
            "after_digest": None, "pending_association_count": None,
            "pending_answer_count": None, "source_freshness": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False}


def _carry_selected_root(root: str | Path) -> dict[str, Any]:
    """Project the local write result without serializing journal paths or errors."""
    try:
        value = refresh.carry_pending_manifest(root, mode="auto")
        if (type(value) is not dict or value.get("schema_version") != CARRY_OUTCOME_SCHEMA
                or value.get("status") != "UNKNOWN"
                or value.get("authorization") != "NOT_ESTABLISHED"
                or value.get("source_freshness") != "NOT_ESTABLISHED"
                or value.get("refresh_is_admission") is not False
                or value.get("refresh_is_polish") is not False):
            return _carry_failure("RESULT_INVALID")
        operation, write_status = value.get("operation_status"), value.get("manifest_write_status")
        if (operation, write_status) not in {
            ("CARRY_REQUIRED", "NOT_WRITTEN"), ("CARRIED", "WRITTEN"),
            ("ALREADY_CARRIED", "NOT_WRITTEN"),
        }:
            return _carry_failure("RESULT_INVALID")
        associations, answers = value.get("pending_association_count"), value.get("pending_answer_count")
        if (type(associations) is not int or not 0 < associations <= 250_000
                or type(answers) is not int or not 0 < answers <= associations
                or any(not migration._is_sha256_digest(value.get(key))
                       for key in ("before_digest", "after_digest"))):
            return _carry_failure("RESULT_INVALID")
        report = _carry_failure(operation, write_status=write_status)
        report.update(before_digest=value["before_digest"], after_digest=value["after_digest"],
                      pending_association_count=associations, pending_answer_count=answers)
        return report
    except refresh.ManifestRefreshError as error:
        report = _carry_failure("CARRY_REFUSED")
        if error.status == "FAIL":
            report["status"] = "FAIL"
        return report
    except (OSError, RuntimeError, TypeError, ValueError, KeyError, RecursionError):
        return _carry_failure()



def _carried_profile(document: dict[str, Any]) -> bool:
    """Recognize only exact validated pending state; confer no review authority."""
    from verifier.runtime import package_source_profile_carry as carry
    profile = refresh._selected_source_semantic_profile(document)
    if type(profile) is not dict or profile.get("schema_version") != carry.SCHEMA:
        return False
    namespace = refresh._normalized_transport_namespace(document)
    carry.inspect_profile(profile, namespace["objects"])
    return True
