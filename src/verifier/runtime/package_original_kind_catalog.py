"""Compose every source-owned original-kind audit without hiding unknowns.

Terminology: application programming interface (API); JavaScript Object
Notation (JSON).

The eight feature-near catalogs deliberately remain independently reviewable.
This module is the package boundary: it proves that their object denominators
are disjoint and exhaustive, exposes the exact unresolved cells, and refuses to
construct a full-closure profile while even one applicability question remains
unanswered.  A collection of partial green checks is therefore never confused
with Tier-0 repository admission.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping
from concurrent.futures import ProcessPoolExecutor
from copy import deepcopy
from dataclasses import fields as dataclass_fields
from dataclasses import is_dataclass, replace
from hashlib import sha256
import json
import multiprocessing
import os
from pathlib import Path
import re
from typing import Any

from verifier.runtime import (
    package_original_kind_catalog_domains as domains,
    package_original_kind_catalog_experiments_hardware as experiments_hardware,
    package_original_kind_catalog_python_apps_public_cli as python_apps_public_cli,
    package_original_kind_catalog_repository_assets as repository_assets,
    package_original_kind_catalog_retained as retained,
    package_original_kind_catalog_runtime as runtime,
    package_original_kind_catalog_scripts_examples as scripts_examples,
    package_original_kind_catalog_tests_normative as tests_normative,
)
from verifier.runtime.package_original_kind_profiles import (
    APPLIES,
    DOES_NOT_APPLY,
    ORIGINAL_NON_OBJECT_KINDS,
    VERIFIER_PACKAGE_OBJECT_DENOMINATOR,
    OriginalKindAssignment,
    OriginalKindDecision,
    OriginalKindProfile,
    seal_profile,
    validate_full_closure,
    validate_profile,
)
from verifier.runtime.package_original_kind_review import (
    apply_original_kind_profile,
    audit_closed_effects,
    closed_effect_audit_document,
)


FULL_PROFILE_ID = "verifier-package-original-kind-full-closure"
FULL_PROFILE_REVISION = 1
FULL_PROFILE_BOUNDARY = (
    "Exact current Verifier package applicability over all original non-OBJECT "
    "kinds. This is Tier-0 classification evidence only; it does not execute "
    "mechanisms or establish Polish tiers 1 through 3."
)
ORIGINAL_KIND_QUESTION_DENOMINATOR = (
    VERIFIER_PACKAGE_OBJECT_DENOMINATOR * len(ORIGINAL_NON_OBJECT_KINDS)
)


_PARALLEL_AUDIT_THRESHOLD = 128
_MAX_AUDIT_WORKERS = 8


# Reviewed package consequence-graph successor (Polish 4): the edges are
# unchanged; the only difference is the effect evidence digest of
# src/verifier/runtime/tier_zero_reasoning/integration.py, whose sole change is
# the root-reason ledger limit rising from 32 MiB to 64 MiB
# (ac3af73b... -> aa4cb34c...). Both digests are bound to exact graph bytes.
_REVIEWED_PACKAGE_CONSEQUENCE_GRAPHS = frozenset({
    "sha256:a57cb33526603117b9ea7fa250979b8a8ea9474d1b3e626d0cdff298fe29f587",
    "sha256:4c3ebb192253dc0a1b0018ab0a20530a4a13f60c7c47f0b2703c492b57ed0b67",
})


def _catalog_audit_task(
    task: tuple[str, tuple[str, ...], dict[str, str]],
) -> dict[str, Any]:
    """Run one exact closed-effect audit and retain its prior error boundary."""
    root, paths, expected = task
    try:
        return {
            "audit": closed_effect_audit_document(
                audit_closed_effects(
                    root,
                    paths,
                    expected_source_digests=expected,
                )
            ),
            "error_type": None,
            "error": None,
        }
    except Exception as error:
        return {
            "audit": None,
            "error_type": type(error).__name__,
            "error": str(error),
        }


def _catalog_audit_results(
    tasks: list[tuple[str, tuple[str, ...], dict[str, str]]],
) -> list[dict[str, Any]]:
    workers = min(_MAX_AUDIT_WORKERS, os.cpu_count() or 1, len(tasks))
    if len(tasks) < _PARALLEL_AUDIT_THRESHOLD or workers == 1:
        return [_catalog_audit_task(task) for task in tasks]
    with ProcessPoolExecutor(
        max_workers=workers,
        mp_context=multiprocessing.get_context("spawn"),
    ) as executor:
        return list(executor.map(_catalog_audit_task, tasks, chunksize=4))


_CATALOGS: tuple[tuple[str, Any, OriginalKindProfile], ...] = (
    ("retained", retained, retained.RETAINED_PARTIAL_PROFILE),
    ("runtime", runtime, runtime.RUNTIME_PARTIAL_PROFILE),
    ("domains", domains, domains.DOMAIN_ORIGINAL_KIND_PROFILE),
    (
        "experiments_hardware",
        experiments_hardware,
        experiments_hardware.EXPERIMENTS_HARDWARE_PARTIAL_PROFILE,
    ),
    (
        "python_apps_public_cli",
        python_apps_public_cli,
        python_apps_public_cli.PARTIAL_PROFILE,
    ),
    (
        "repository_assets",
        repository_assets,
        repository_assets.REPOSITORY_ASSET_PARTIAL_PROFILE,
    ),
    (
        "scripts_examples",
        scripts_examples,
        scripts_examples.SCRIPT_EXAMPLE_PARTIAL_PROFILE,
    ),
    ("tests_normative", tests_normative, tests_normative.PARTIAL_PROFILE),
)
_CANONICAL_CATALOG_NAMES = tuple(name for name, _module, _profile in _CATALOGS)


_EVIDENCE_SCHEMA = "verifier-package-original-kind-catalog-evidence-1"
_EVIDENCE_CLAIM_BOUNDARY = (
    "Closed-effect status is supporting source evidence only. CLOSED never "
    "assigns an original kind or proves DOES_NOT_APPLY; UNKNOWN preserves "
    "unsupported assets, import escapes, dynamic execution, callbacks, and "
    "other unclosed effects without exempting any applicability question."
)
_SOURCE_BINDING_BLOCKERS = (
    "EXPECTED_SOURCE_DENOMINATOR_DIFFERS",
    "SOURCE_DIGEST_DIFFERS:",
    "SOURCE_UNAVAILABLE:",
    "SOURCE_CHANGED_DURING_AUDIT:",
)
_SOURCE_VALIDATOR_CATALOGS = frozenset({
    "runtime",
    "experiments_hardware",
    "python_apps_public_cli",
    "repository_assets",
    "scripts_examples",
    "tests_normative",
})
# Execution order is dependency order: behavioral bytes, then declared-source
# bytes, then the composite runtime review.  This mirrors the order that
# ``validate_runtime_review`` applies internally.
_EXTRA_VALIDATOR_NAMES = {
    "runtime": (
        "validate_behavioral_evidence",
        "validate_declared_source_bytes",
        "validate_runtime_review",
    ),
    "python_apps_public_cli": ("validate_owned_source_bytes",),
}
_DELEGATED_VALIDATOR_NAMES = {
    # validate_source_partition calls this once for every exact source row.
    "python_apps_public_cli": frozenset({"validate_audit_row"}),
}
_EFFECTIVE_REVIEW_ERROR = "PACKAGE_ORIGINAL_KIND_CATALOG_EFFECTIVE_REVIEW_INVALID:"
_OVERLAY_UNBOUND_ERROR = "PACKAGE_ORIGINAL_KIND_CATALOG_OVERLAY_UNBOUND:"
_OVERLAY_REASON_PREFIX = "Behavior overlay "
_VALIDATED_REVIEW_HOOKS = {
    # The runtime component's plain review validates semantic coordinates, but
    # only this hook binds behavioral claims to the current source bytes.
    "runtime": "validate_runtime_review",
}
_VALIDATED_ROOT_REQUIRED = (
    "PACKAGE_ORIGINAL_KIND_CATALOG_VALIDATED_ROOT_REQUIRED"
)
# Counted beside a refused DOES_NOT_APPLY whose validated cell is still UNRESOLVED,
# so the report shows that the validated view could not be exempted by a manifest.
_VALIDATED_UNRESOLVED_BLOCKER = "VALIDATED_UNRESOLVED"
# Denominator-level refusals of a manifest DOES_NOT_APPLY.  Each keeps its cell
# UNRESOLVED and reports the exact cause here; the cell reason itself stays one
# of the decision-binding codes that the manifest gate already renders.
_DOES_NOT_APPLY_BLOCKER_ACTIONS = {
    "DOES_NOT_APPLY_DENOMINATOR_INCOMPLETE": (
        "Cite every owned file of this object, each once with its current "
        "sha256, in one DOES_NOT_APPLY refutation; until then the cell stays "
        "UNRESOLVED."
    ),
    "DOES_NOT_APPLY_EVIDENCE_PATH_DUPLICATED": (
        "List each owned file of this object exactly once in the refutation's "
        "evidence."
    ),
    "DOES_NOT_APPLY_OWNER_CLOSURE_UNKNOWN": (
        "Restore this object's validated owned-file set and its current source "
        "census, then rerun this gate."
    ),
    "DOES_NOT_APPLY_SOURCE_DRIFT": (
        "Re-audit the owned files at their current bytes, record their fresh "
        "digests, and rerun from a quiescent tree."
    ),
    "DOES_NOT_APPLY_EFFECT_BOUNDARY_UNCLOSED": (
        "Close the named effect boundary (dynamic execution, unsupported "
        "language, callbacks, or unresolved imports) in the owned source, or "
        "keep this cell UNRESOLVED."
    ),
}


def _canonical_value(value: Any) -> Any:
    """Reduce validator output to deterministic JSON without provider types."""
    if value is None or type(value) in {bool, int, float, str}:
        return value
    if isinstance(value, Path):
        return value.as_posix()
    if isinstance(value, Mapping):
        return {
            str(key): _canonical_value(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, (tuple, list)):
        return [_canonical_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        selected = [_canonical_value(item) for item in value]
        return sorted(
            selected,
            key=lambda item: json.dumps(
                item, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ),
        )
    if is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _canonical_value(getattr(value, field.name))
            for field in dataclass_fields(value)
        }
    namespace = getattr(value, "__dict__", None)
    if type(namespace) is dict:
        return {
            name: _canonical_value(item)
            for name, item in sorted(namespace.items())
            if not name.startswith("_")
        }
    return {"type": type(value).__qualname__, "value": str(value)}


def _value_digest(value: Any) -> str:
    raw = json.dumps(
        _canonical_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return "sha256:" + sha256(raw).hexdigest()


def _json_value_digest(value: Any) -> str:
    """Hash an already-canonical JSON tree without recursively copying it."""
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return "sha256:" + sha256(raw).hexdigest()


def _validator_success(name: str, result: Any) -> dict[str, Any]:
    try:
        count = len(result)
    except TypeError:
        count = 0 if result is None else 1
    return {
        "name": name,
        "status": "PASS",
        "result_count": count,
        "result_digest": _value_digest(result),
    }


def _validator_failure(
    catalog_name: str,
    name: str,
    error: Exception,
) -> tuple[dict[str, Any], str]:
    diagnostic = (
        "VALIDATOR_FAILED:"
        + catalog_name
        + ":"
        + name
        + ":"
        + type(error).__name__
        + ":"
        + str(error)
    )
    return (
        {
            "name": name,
            "status": "FAIL",
            "diagnostic": diagnostic,
        },
        diagnostic,
    )


def _validator_missing(
    catalog_name: str,
    name: str,
) -> tuple[dict[str, Any], str]:
    diagnostic = "VALIDATOR_MISSING:" + catalog_name + ":" + name
    return (
        {
            "name": name,
            "status": "MISSING",
            "diagnostic": diagnostic,
        },
        diagnostic,
    )


def _source_partition_validator(
    catalog_name: str,
    module: Any,
    root: Path,
) -> tuple[dict[str, Any], tuple[Any, ...], str | None]:
    """Run a partition's declaration validator and retain its exact rows."""
    current = getattr(module, "current_source_partition", None)
    validator = getattr(module, "validate_source_partition", None)
    if not callable(current):
        record, blocker = _validator_missing(
            catalog_name, "current_source_partition"
        )
        record["name"] = "validate_source_partition"
        return record, (), blocker
    if not callable(validator):
        record, blocker = _validator_missing(
            catalog_name, "validate_source_partition"
        )
        return record, (), blocker
    try:
        source_rows = tuple(current())
    except Exception as error:
        record, blocker = _validator_failure(
            catalog_name, "current_source_partition", error
        )
        record["name"] = "validate_source_partition"
        return record, (), blocker
    try:
        if catalog_name == "scripts_examples":
            result = validator(source_rows, root=root)
        else:
            result = validator(source_rows)
        return _validator_success("validate_source_partition", result), source_rows, None
    except Exception as error:
        record, blocker = _validator_failure(
            catalog_name, "validate_source_partition", error
        )
        return record, (), blocker


def _extra_partition_validators(
    catalog_name: str,
    module: Any,
    root: Path,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Invoke every feature-near byte/evidence validator known to the boundary."""
    records: list[dict[str, Any]] = []
    blockers: list[str] = []
    expected: tuple[tuple[str, Any], ...]
    if catalog_name == "runtime":
        expected = (
            ("validate_behavioral_evidence", (root,)),
            ("validate_declared_source_bytes", (root,)),
            ("validate_runtime_review", (root,)),
        )
    elif catalog_name == "python_apps_public_cli":
        # Its aggregate source validator already calls ``validate_audit_row``
        # once for every exact source row; the byte validator is the separate
        # capability that must not be treated as optional here.
        expected = (("validate_owned_source_bytes", (),),)
    elif catalog_name == "domains":
        snapshot = getattr(module, "_source_snapshot", None)
        audits = getattr(module, "DOMAIN_ORIGINAL_KIND_AUDITS", None)
        if not callable(snapshot):
            record, blocker = _validator_missing(catalog_name, "_source_snapshot")
            return [record], [blocker]
        if audits is None:
            record, blocker = _validator_missing(
                catalog_name, "DOMAIN_ORIGINAL_KIND_AUDITS"
            )
            return [record], [blocker]
        try:
            result = tuple(
                (audit.object_id, snapshot(root, audit))
                for audit in sorted(tuple(audits), key=lambda row: row.object_id)
            )
            return [_validator_success("_source_snapshot", result)], []
        except Exception as error:
            record, blocker = _validator_failure(
                catalog_name, "_source_snapshot", error
            )
            return [record], [blocker]
    else:
        expected = ()
    for name, positional in expected:
        validator = getattr(module, name, None)
        if not callable(validator):
            record, blocker = _validator_missing(catalog_name, name)
            records.append(record)
            blockers.append(blocker)
            continue
        try:
            if name == "validate_owned_source_bytes":
                result = validator(root=root)
            else:
                result = validator(*positional)
            records.append(_validator_success(name, result))
        except Exception as error:
            record, blocker = _validator_failure(catalog_name, name, error)
            records.append(record)
            blockers.append(blocker)
    return records, blockers


def _partition_requires_source_validator(catalog_name: str) -> bool:
    return catalog_name in _SOURCE_VALIDATOR_CATALOGS


def _unplanned_validator_names(catalog_name: str, module: Any) -> tuple[str, ...]:
    """Reject a newly added source validator until the boundary invokes it."""
    module_name = getattr(module, "__name__", None)
    if type(module_name) is not str:
        return ()
    available = {
        name
        for name in dir(module)
        if name.startswith("validate_")
        and callable(getattr(module, name))
        and getattr(getattr(module, name), "__module__", None) == module_name
    }
    planned = set(_EXTRA_VALIDATOR_NAMES.get(catalog_name, ()))
    planned.update(_DELEGATED_VALIDATOR_NAMES.get(catalog_name, ()))
    if _partition_requires_source_validator(catalog_name):
        planned.add("validate_source_partition")
    return tuple(sorted(available - planned))


def _unbound_planned_validator_names(catalog_name: str, module: Any) -> tuple[str, ...]:
    """Reject a planned validator that was removed, renamed, or substituted.

    A planned name must resolve to a callable owned by the partition's own
    module.  A foreign callable, such as a test double or a forged success
    function, fails here even though it is callable.  Synthetic namespaces have
    no module identity, so they are judged only by the execution records.
    """
    module_name = getattr(module, "__name__", None)
    if type(module_name) is not str:
        return ()
    return tuple(
        name
        for name in _EXTRA_VALIDATOR_NAMES.get(catalog_name, ())
        if not (
            callable(getattr(module, name, None))
            and getattr(getattr(module, name), "__module__", None) == module_name
        )
    )


def _owned_paths(
    catalog_name: str,
    object_id: str,
    row: Mapping[str, Any],
    source_rows: Mapping[str, Any],
) -> tuple[str, ...]:
    selected = row.get("expected_owned_paths")
    if selected is None:
        source = source_rows.get(object_id)
        selected = getattr(source, "owned_paths", None)
    if not isinstance(selected, (tuple, list)) or any(
        type(path) is not str for path in selected
    ):
        raise ValueError(
            "OWNED_PATHS_UNAVAILABLE:" + catalog_name + ":" + object_id
        )
    paths = tuple(sorted(selected))
    if not paths or len(paths) != len(set(paths)):
        raise ValueError("OWNED_PATHS_INVALID:" + catalog_name + ":" + object_id)
    return paths


def _effect_source_binding_blockers(
    catalog_name: str,
    object_id: str,
    audit: Mapping[str, Any],
) -> list[str]:
    return [
        "SOURCE_BINDING_INVALID:"
        + catalog_name
        + ":"
        + object_id
        + ":"
        + blocker
        for blocker in audit["blockers"]
        if any(blocker.startswith(prefix) for prefix in _SOURCE_BINDING_BLOCKERS)
    ]


def catalog_evidence_report(
    root: str | Path,
    files: Mapping[str, str],
) -> dict[str, Any]:
    """Validate every catalog evidence hook and audit exact owned source effects.

    Effect closure is evidence, never a decision engine.  In particular, this
    report does not translate CLOSED into DOES_NOT_APPLY or UNKNOWN into an
    exemption.  Source-byte drift and unavailable required validators fail the
    report; static effect uncertainty remains explicitly visible to reviewers.
    """
    selected_root = Path(root).resolve(strict=True)
    if type(files) is not dict or any(
        type(path) is not str or type(digest) is not str
        for path, digest in files.items()
    ):
        raise ValueError("PACKAGE_ORIGINAL_KIND_CATALOG_FILES_INVALID")

    partitions: list[dict[str, Any]] = []
    object_slots: list[dict[str, Any] | None] = []
    blockers: list[str] = []
    object_owners: dict[str, str] = {}
    owned_path_universe: set[str] = set()
    effect_counts = {"CLOSED": 0, "UNKNOWN": 0}
    audit_indexes: dict[
        tuple[tuple[str, ...], tuple[tuple[str, str], ...]], int
    ] = {}
    audit_tasks: list[tuple[str, tuple[str, ...], dict[str, str]]] = []
    pending_audits: list[
        tuple[int, int, str, str, tuple[str, ...], list[str]]
    ] = []

    for catalog_name, module, _profile in _CATALOGS:
        partition_blockers: list[str] = []
        validators: list[dict[str, Any]] = []
        source_sequence: tuple[Any, ...] = ()
        if catalog_name not in _CANONICAL_CATALOG_NAMES:
            partition_blockers.append(
                "VALIDATOR_PLAN_MISSING:" + catalog_name
            )
        partition_blockers.extend(
            "VALIDATOR_PLAN_MISSING:" + catalog_name + ":" + name
            for name in _unplanned_validator_names(catalog_name, module)
        )
        partition_blockers.extend(
            "VALIDATOR_PLAN_UNBOUND:" + catalog_name + ":" + name
            for name in _unbound_planned_validator_names(catalog_name, module)
        )
        if _partition_requires_source_validator(catalog_name):
            validator, source_sequence, blocker = _source_partition_validator(
                catalog_name, module, selected_root
            )
            validators.append(validator)
            if blocker is not None:
                partition_blockers.append(blocker)
        extra_records, extra_blockers = _extra_partition_validators(
            catalog_name, module, selected_root
        )
        validators.extend(extra_records)
        partition_blockers.extend(extra_blockers)
        executed = {record["name"] for record in validators}
        partition_blockers.extend(
            "VALIDATOR_PLAN_UNEXECUTED:" + catalog_name + ":" + name
            for name in _EXTRA_VALIDATOR_NAMES.get(catalog_name, ())
            if name not in executed
        )

        document_hook = getattr(module, "review_document", None)
        if not callable(document_hook):
            partition_blockers.append(
                "REVIEW_DOCUMENT_MISSING:" + catalog_name
            )
            document: Mapping[str, Any] = {}
        else:
            try:
                candidate = document_hook()
                if type(candidate) is not dict:
                    raise ValueError("DOCUMENT_INVALID")
                document = candidate
            except Exception as error:
                partition_blockers.append(
                    "REVIEW_DOCUMENT_FAILED:"
                    + catalog_name
                    + ":"
                    + type(error).__name__
                    + ":"
                    + str(error)
                )
                document = {}

        source_by_id = {
            spec.object_id: spec
            for spec in source_sequence
            if type(getattr(spec, "object_id", None)) is str
        }
        for object_id in sorted(document):
            row = document[object_id]
            try:
                if type(object_id) is not str or type(row) is not dict:
                    raise ValueError(
                        "REVIEW_ROW_INVALID:" + catalog_name + ":" + str(object_id)
                    )
                previous = object_owners.get(object_id)
                if previous is not None:
                    raise ValueError(
                        "REVIEW_OBJECT_OVERLAP:"
                        + object_id
                        + ":"
                        + previous
                        + ":"
                        + catalog_name
                    )
                object_owners[object_id] = catalog_name
                paths = _owned_paths(catalog_name, object_id, row, source_by_id)
                owned_path_universe.update(paths)
                expected = {path: files.get(path, "") for path in paths}
                cache_key = (paths, tuple(sorted(expected.items())))
                audit_index = audit_indexes.get(cache_key)
                if audit_index is None:
                    audit_index = len(audit_tasks)
                    audit_indexes[cache_key] = audit_index
                    audit_tasks.append((str(selected_root), paths, expected))
                slot = len(object_slots)
                object_slots.append(None)
                pending_audits.append((
                    slot,
                    audit_index,
                    catalog_name,
                    object_id,
                    paths,
                    partition_blockers,
                ))
            except Exception as error:
                diagnostic = (
                    "EFFECT_AUDIT_FAILED:"
                    + catalog_name
                    + ":"
                    + str(object_id)
                    + ":"
                    + type(error).__name__
                    + ":"
                    + str(error)
                )
                partition_blockers.append(diagnostic)
                effect_counts["UNKNOWN"] += 1
                object_slots.append(
                    {
                        "catalog": catalog_name,
                        "object_id": str(object_id),
                        "expected_owned_paths": [],
                        "source_binding_status": "FAIL",
                        "closed_effect_audit": {
                            "status": "UNKNOWN",
                            "blockers": [diagnostic],
                            "evidence_digest": _value_digest([diagnostic]),
                        },
                    }
                )

        partitions.append(
            {
                "catalog": catalog_name,
                "status": "PENDING",
                "object_count": len(document),
                "validators": validators,
                "blockers": partition_blockers,
            }
        )

    audit_results = _catalog_audit_results(audit_tasks)
    for (
        slot,
        audit_index,
        catalog_name,
        object_id,
        paths,
        partition_blockers,
    ) in pending_audits:
        result = audit_results[audit_index]
        audit_document = result["audit"]
        if audit_document is None:
            diagnostic = (
                "EFFECT_AUDIT_FAILED:"
                + catalog_name
                + ":"
                + object_id
                + ":"
                + result["error_type"]
                + ":"
                + result["error"]
            )
            partition_blockers.append(diagnostic)
            effect_counts["UNKNOWN"] += 1
            object_slots[slot] = {
                "catalog": catalog_name,
                "object_id": object_id,
                "expected_owned_paths": [],
                "source_binding_status": "FAIL",
                "closed_effect_audit": {
                    "status": "UNKNOWN",
                    "blockers": [diagnostic],
                    "evidence_digest": _value_digest([diagnostic]),
                },
            }
            continue
        effect_counts[audit_document["status"]] += 1
        binding_blockers = _effect_source_binding_blockers(
            catalog_name, object_id, audit_document
        )
        partition_blockers.extend(binding_blockers)
        object_slots[slot] = {
            "catalog": catalog_name,
            "object_id": object_id,
            "expected_owned_paths": list(paths),
            "source_binding_status": "FAIL" if binding_blockers else "PASS",
            "closed_effect_audit": audit_document,
        }

    objects = [row for row in object_slots if row is not None]
    if len(objects) != len(object_slots):
        raise ValueError("PACKAGE_ORIGINAL_KIND_AUDIT_RESULT_MISSING")
    for partition in partitions:
        partition["status"] = "FAIL" if partition["blockers"] else "PASS"
        blockers.extend(partition["blockers"])

    selected_names = tuple(name for name, _module, _profile in _CATALOGS)
    if selected_names == _CANONICAL_CATALOG_NAMES and len(object_owners) != (
        VERIFIER_PACKAGE_OBJECT_DENOMINATOR
    ):
        blockers.append(
            "OBJECT_DENOMINATOR_DIFFERS:" + str(len(object_owners))
        )

    # A package report can take longer than one object audit. Re-sample the
    # complete owned-path union at return time so a receipt cannot straddle a
    # source edit that happened after an earlier per-object closing snapshot.
    closing_sources: list[dict[str, str]] = []
    for path in sorted(owned_path_universe):
        try:
            target = (selected_root / path).resolve(strict=True)
            target.relative_to(selected_root)
            if not target.is_file():
                raise ValueError(path)
            digest = "sha256:" + sha256(target.read_bytes()).hexdigest()
        except (OSError, ValueError):
            blockers.append("CATALOG_SOURCE_CLOSING_UNAVAILABLE:" + path)
            continue
        closing_sources.append({"path": path, "sha256": digest})
        if files.get(path) != digest:
            blockers.append("CATALOG_SOURCE_CLOSING_DIFFERS:" + path)

    body = {
        "schema_version": _EVIDENCE_SCHEMA,
        "status": "FAIL" if blockers else "PASS",
        "partition_count": len(partitions),
        "object_count": len(objects),
        "closed_effect_status_counts": effect_counts,
        "partitions": partitions,
        "objects": objects,
        "closing_source_set_digest": _json_value_digest(closing_sources),
        "blockers": blockers,
        "claim_boundary": _EVIDENCE_CLAIM_BOUNDARY,
    }
    return {**body, "receipt_digest": _json_value_digest(body)}


def validate_catalog_evidence(
    root: str | Path,
    files: Mapping[str, str],
) -> dict[str, Any]:
    """Return the sealed report or reject before profile application begins."""
    report = catalog_evidence_report(root, files)
    if report["status"] != "PASS":
        raise ValueError(
            "PACKAGE_ORIGINAL_KIND_CATALOG_EVIDENCE_INVALID:"
            + report["blockers"][0]
        )
    return report


def partial_profiles() -> tuple[OriginalKindProfile, ...]:
    """Return validated, object-disjoint profiles in deterministic order.

    The human review rows add feature-near scope to some source decision
    reasons.  The sealed decision's exact reason must therefore be preserved
    as a literal part of that fuller explanation, rather than requiring both
    representations to be byte-identical.
    """
    profiles: list[OriginalKindProfile] = []
    owners: dict[str, str] = {}
    for catalog_name, module, profile in _CATALOGS:
        selected = validate_profile(profile)
        document = module.review_document()
        for assignment in selected.assignments:
            previous = owners.setdefault(assignment.object_id, catalog_name)
            if previous != catalog_name:
                raise ValueError(
                    "PACKAGE_ORIGINAL_KIND_CATALOG_PROFILE_OVERLAP:"
                    + assignment.object_id
                    + ":"
                    + previous
                    + ":"
                    + catalog_name
                )
            row = document.get(assignment.object_id)
            if type(row) is not dict or type(row.get("questions")) is not dict:
                raise ValueError(
                    "PACKAGE_ORIGINAL_KIND_CATALOG_PROFILE_ROW_MISSING:"
                    + assignment.object_id
                )
            decided = {
                kind: decision
                for kind, decision in row["questions"].items()
                if decision.get("status") != "UNRESOLVED"
            }
            profile_decisions = {
                decision.kind: decision for decision in assignment.decisions
            }
            if set(decided) != set(profile_decisions):
                raise ValueError(
                    "PACKAGE_ORIGINAL_KIND_CATALOG_PROFILE_DECISIONS_DIFFER:"
                    + assignment.object_id
                )
            for kind, decision in profile_decisions.items():
                documented = decided[kind]
                if (
                    documented.get("status") != decision.status
                    or decision.reason not in documented.get("reason", "")
                ):
                    raise ValueError(
                        "PACKAGE_ORIGINAL_KIND_CATALOG_PROFILE_DECISION_DIFFERS:"
                        + assignment.object_id
                        + ":"
                        + kind
                    )
        profiles.append(selected)
    return tuple(profiles)


def _overlay_reason(
    catalog_name: str,
    object_id: str,
    entry: Mapping[str, Any] | None,
    kind: str,
    status: str,
) -> str:
    """Return the overlay's own text for one cell; no cell is decided without it."""
    if entry is not None:
        if status == APPLIES:
            for applied_kind, reason, _cites in entry["applies"]:
                if applied_kind == kind:
                    return _OVERLAY_REASON_PREFIX + "APPLIES: " + reason
        elif kind in entry["dne"]:
            return (
                _OVERLAY_REASON_PREFIX
                + "DOES_NOT_APPLY: "
                + entry["auditor_closure"]
            )
    raise ValueError(
        _EFFECTIVE_REVIEW_ERROR
        + catalog_name
        + ":UNSUPPORTED:"
        + object_id
        + ":"
        + kind
    )


def _effective_cell_view(
    catalog_name: str,
    module: Any,
    document: Mapping[str, Any],
    *,
    source_validated: bool = False,
) -> dict[str, Any]:
    """Overlay a component's effective review onto its exact source rows.

    The component's own ``effective_review_document`` is the only route to
    overlay decisions.  Source decisions are never overridden, the overlay may
    decide only cells the source left UNRESOLVED, and each decided cell must
    carry the overlay's own reason.  Any failure raises; nothing falls back to
    a weaker view.
    """
    hook = getattr(module, "effective_review_document", None)
    if not callable(hook):
        return dict(document)
    if not source_validated:
        current = getattr(module, "current_source_partition", None)
        validator = getattr(module, "validate_source_partition", None)
        if not callable(current) or not callable(validator):
            raise ValueError(
                _EFFECTIVE_REVIEW_ERROR
                + catalog_name
                + ":SOURCE_VALIDATOR_MISSING"
            )
        try:
            validator(tuple(current()))
        except Exception as error:
            raise ValueError(
                _EFFECTIVE_REVIEW_ERROR
                + catalog_name
                + ":SOURCE_VALIDATOR:"
                + type(error).__name__
                + ":"
                + str(error)
            ) from error
    overlay = getattr(module, "BEHAVIOR_OVERLAY", None)
    try:
        effective = hook()
    except Exception as error:
        raise ValueError(
            _EFFECTIVE_REVIEW_ERROR
            + catalog_name
            + ":"
            + type(error).__name__
            + ":"
            + str(error)
        ) from error
    if type(effective) is not dict or set(effective) != set(document):
        raise ValueError(
            _EFFECTIVE_REVIEW_ERROR + catalog_name + ":OBJECT_DENOMINATOR"
        )
    selected: dict[str, Any] = {}
    for object_id, row in document.items():
        questions = row.get("questions") if type(row) is dict else None
        view = effective[object_id]
        if (
            type(questions) is not dict
            or type(view) is not dict
            or set(view) != set(questions)
        ):
            raise ValueError(
                _EFFECTIVE_REVIEW_ERROR + catalog_name + ":KINDS:" + object_id
            )
        entry = overlay.get(object_id) if isinstance(overlay, Mapping) else None
        decided: dict[str, Any] = {}
        for kind, decision in questions.items():
            status = view[kind]
            source_status = decision.get("status") if type(decision) is dict else None
            if status not in {APPLIES, DOES_NOT_APPLY, "UNRESOLVED"}:
                raise ValueError(
                    _EFFECTIVE_REVIEW_ERROR
                    + catalog_name
                    + ":STATUS:"
                    + object_id
                    + ":"
                    + kind
                )
            if source_status not in {APPLIES, DOES_NOT_APPLY, "UNRESOLVED"}:
                raise ValueError(
                    _EFFECTIVE_REVIEW_ERROR
                    + catalog_name
                    + ":SOURCE:"
                    + object_id
                    + ":"
                    + kind
                )
            if source_status != "UNRESOLVED":
                if status != source_status:
                    raise ValueError(
                        _EFFECTIVE_REVIEW_ERROR
                        + catalog_name
                        + ":SOURCE_OVERRIDDEN:"
                        + object_id
                        + ":"
                        + kind
                    )
                decided[kind] = decision
            elif status == "UNRESOLVED":
                decided[kind] = decision
            else:
                decided[kind] = {
                    "status": status,
                    "reason": _overlay_reason(
                        catalog_name, object_id, entry, kind, status
                    ),
                }
        selected[object_id] = {**row, "questions": decided}
    return selected


def _compose_review_documents(
    documents: Mapping[str, Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Validate and compose already-selected component documents exactly once."""

    result: dict[str, dict[str, Any]] = {}
    for catalog_name, _module, _profile in _CATALOGS:
        document = documents.get(catalog_name)
        if type(document) is not dict:
            raise ValueError(
                "PACKAGE_ORIGINAL_KIND_CATALOG_DOCUMENT_INVALID:" + catalog_name
            )
        for object_id, row in document.items():
            if type(object_id) is not str or type(row) is not dict:
                raise ValueError(
                    "PACKAGE_ORIGINAL_KIND_CATALOG_ROW_INVALID:" + catalog_name
                )
            if object_id in result:
                raise ValueError(
                    "PACKAGE_ORIGINAL_KIND_CATALOG_OBJECT_OVERLAP:" + object_id
                )
            questions = row.get("questions")
            if type(questions) is not dict or tuple(questions) != tuple(
                ORIGINAL_NON_OBJECT_KINDS
            ):
                raise ValueError(
                    "PACKAGE_ORIGINAL_KIND_CATALOG_QUESTION_DENOMINATOR_DIFFERS:"
                    + object_id
                )
            for kind, decision in questions.items():
                if (
                    type(decision) is not dict
                    or decision.get("status")
                    not in {APPLIES, DOES_NOT_APPLY, "UNRESOLVED"}
                    or type(decision.get("reason")) is not str
                    or not decision["reason"].strip()
                ):
                    raise ValueError(
                        "PACKAGE_ORIGINAL_KIND_CATALOG_DECISION_INVALID:"
                        + object_id
                        + ":"
                        + kind
                    )
            selected = dict(row)
            selected["catalog"] = catalog_name
            result[object_id] = selected
    if len(result) != VERIFIER_PACKAGE_OBJECT_DENOMINATOR:
        raise ValueError(
            "PACKAGE_ORIGINAL_KIND_CATALOG_OBJECT_DENOMINATOR_DIFFERS:"
            + str(len(result))
        )
    return result


def _validated_component_document(
    catalog_name: str,
    module: Any,
    root: Path,
) -> dict[str, Any]:
    """Return one component only through its strongest declared review route."""

    source_validated = False
    if _partition_requires_source_validator(catalog_name):
        record, _source_rows, blocker = _source_partition_validator(
            catalog_name, module, root
        )
        if blocker is not None:
            raise ValueError(blocker)
        if record["status"] != "PASS":
            raise ValueError(
                "VALIDATOR_FAILED:"
                + catalog_name
                + ":validate_source_partition"
            )
        source_validated = True

    selected_hook = _VALIDATED_REVIEW_HOOKS.get(catalog_name)
    if selected_hook is None:
        hook = getattr(module, "review_document", None)
        hook_name = "review_document"
        positional: tuple[Any, ...] = ()
    else:
        hook = getattr(module, selected_hook, None)
        hook_name = selected_hook
        positional = (root,)
    if not callable(hook):
        raise ValueError(
            "PACKAGE_ORIGINAL_KIND_CATALOG_VALIDATED_REVIEW_MISSING:"
            + catalog_name
            + ":"
            + hook_name
        )
    try:
        candidate = hook(*positional)
    except Exception as error:
        raise ValueError(
            "PACKAGE_ORIGINAL_KIND_CATALOG_VALIDATED_REVIEW_FAILED:"
            + catalog_name
            + ":"
            + hook_name
            + ":"
            + type(error).__name__
            + ":"
            + str(error)
        ) from error
    if type(candidate) is not dict:
        raise ValueError(
            "PACKAGE_ORIGINAL_KIND_CATALOG_VALIDATED_REVIEW_INVALID:"
            + catalog_name
            + ":"
            + hook_name
        )
    return _effective_cell_view(
        catalog_name,
        module,
        candidate,
        source_validated=source_validated,
    )


def _validate_document_source_inventory(
    root: Path,
    files: Mapping[str, str],
    document: Mapping[str, Mapping[str, Any]],
) -> None:
    """Close the validated view against the same inventory used by admission."""

    paths: set[str] = set()
    for row in document.values():
        selected = row.get("expected_owned_paths")
        if not isinstance(selected, (tuple, list)) or any(
            type(path) is not str for path in selected
        ):
            raise ValueError("PACKAGE_ORIGINAL_KIND_CATALOG_OWNED_PATHS_INVALID")
        paths.update(selected)
    for path in sorted(paths):
        expected = files.get(path)
        if type(expected) is not str or _SHA256_TEXT.fullmatch(expected) is None:
            raise ValueError("SOURCE_DIGEST_INVALID:" + path)
        try:
            target = (root / path).resolve(strict=True)
            target.relative_to(root)
            if not target.is_file():
                raise ValueError(path)
            observed = "sha256:" + sha256(target.read_bytes()).hexdigest()
        except (OSError, ValueError) as error:
            raise ValueError("SOURCE_UNAVAILABLE:" + path) from error
        if observed != expected:
            raise ValueError("SOURCE_DIGEST_DIFFERS:" + path)


def _overlay_decided_cells() -> tuple[tuple[str, str], ...]:
    """Return every cell the behavior overlay decides beyond the source rows."""
    cells: list[tuple[str, str]] = []
    for catalog_name, module, _profile in _CATALOGS:
        source = module.review_document()
        effective = _effective_cell_view(catalog_name, module, source)
        for object_id in sorted(source):
            for kind, decision in source[object_id]["questions"].items():
                if (
                    decision["status"] == "UNRESOLVED"
                    and effective[object_id]["questions"][kind]["status"]
                    != "UNRESOLVED"
                ):
                    cells.append((object_id, kind))
    return tuple(cells)


def review_document() -> dict[str, dict[str, Any]]:
    """Return the semantic 472-by-25 audit for inspection, not admission.

    Each component contributes its effective review where one exists, so
    overlay-decided cells appear with the overlay's reason.  Source decisions
    are preserved exactly, and any effective-view failure raises.  This
    rootless view cannot validate behavior evidence bytes; admission must use
    :func:`validated_review_document`.
    """
    documents: dict[str, dict[str, Any]] = {}
    for catalog_name, module, _profile in _CATALOGS:
        document = module.review_document()
        if type(document) is not dict:
            raise ValueError(
                "PACKAGE_ORIGINAL_KIND_CATALOG_DOCUMENT_INVALID:" + catalog_name
            )
        documents[catalog_name] = _effective_cell_view(
            catalog_name, module, document
        )
    return _compose_review_documents(documents)


def validated_review_document(
    root: str | Path,
    files: Mapping[str, str],
) -> dict[str, dict[str, Any]]:
    """Return the aggregate only after every component and source byte binds.

    The evidence preflight rejects missing or failing component validators and
    stale opening bytes.  Each component is then read through its strongest
    declared review API (for example ``validate_runtime_review`` or an
    effective overlay after source-partition validation).  A final byte pass
    over the exact owned-path union prevents mid-flight mutation from exposing
    a partially validated decision set.
    """

    selected_root = Path(root).resolve(strict=True)
    if type(files) is not dict or any(
        type(path) is not str or type(digest) is not str
        for path, digest in files.items()
    ):
        raise ValueError("PACKAGE_ORIGINAL_KIND_CATALOG_FILES_INVALID")
    validate_catalog_evidence(selected_root, files)
    documents = {
        catalog_name: _validated_component_document(
            catalog_name, module, selected_root
        )
        for catalog_name, module, _profile in _CATALOGS
    }
    selected = _compose_review_documents(documents)
    _validate_document_source_inventory(selected_root, files, selected)
    return selected


def unresolved_questions() -> dict[str, tuple[str, ...]]:
    """Expose every unanswered applicability question; omission is impossible."""
    return {
        object_id: tuple(
            kind
            for kind, decision in row["questions"].items()
            if decision["status"] == "UNRESOLVED"
        )
        for object_id, row in review_document().items()
        if any(
            decision["status"] == "UNRESOLVED"
            for decision in row["questions"].values()
        )
    }


def unresolved_cells() -> tuple[tuple[str, str], ...]:
    """Return each unresolved cell as one exact object/kind coordinate."""
    return tuple(
        (object_id, kind)
        for object_id, kinds in unresolved_questions().items()
        for kind in kinds
    )


def full_closure_profile() -> OriginalKindProfile:
    """Seal one full profile only after every ORIGINAL_KIND_QUESTION_DENOMINATOR question is decided.

    Overlay decisions are reviewable but cannot seal closure here.  This path
    takes no root and performs no byte recapture of the overlay's evidence set,
    so any overlay-decided cell refuses the seal rather than manufacturing it.
    """
    unresolved = unresolved_cells()
    if unresolved:
        object_id, kind = unresolved[0]
        raise ValueError(
            "PACKAGE_ORIGINAL_KIND_CATALOG_UNRESOLVED:"
            + object_id
            + ":"
            + kind
        )
    overlay_cells = _overlay_decided_cells()
    if overlay_cells:
        object_id, kind = overlay_cells[0]
        raise ValueError(_OVERLAY_UNBOUND_ERROR + object_id + ":" + kind)
    assignments = tuple(
        sorted(
            (
                assignment
                for profile in partial_profiles()
                for assignment in profile.assignments
            ),
            key=lambda row: row.object_id,
        )
    )
    selected = seal_profile(
        FULL_PROFILE_ID,
        FULL_PROFILE_REVISION,
        FULL_PROFILE_BOUNDARY,
        assignments,
    )
    return validate_full_closure(
        selected,
        tuple(sorted(review_document())),
        expected_object_count=VERIFIER_PACKAGE_OBJECT_DENOMINATOR,
    )



# The ordinary catalog authority predates these bounded source enrollments.
_GRAPH_SOURCE_CATALOG_AUTHORITY = {
    experiments_hardware._GRAPH_TOPOLOGY_OWNER: (
        "experiments_hardware",
        "sha256:37d16ee892e5153852e62cafb00b8f46be40bcfc4a09d8b8bc2b1e479669e924",
    ),
    "vstd-untraversability-verifier": (
        "experiments_hardware",
        "sha256:7d4f843e4b13f130071bed82c8d9cb01c803d910a91d29626d3f0c649c9469be",
    ),
    "vstd-certificate-dependency-controller": (
        "domains",
        "sha256:bded3f3c727be0c299f0bde71063bf75c1ae0821d817bcc29cbf7a85ab610448",
    ),
    "vstd-global-cycle-verifier": (
        "experiments_hardware",
        "sha256:b803dcac40871455d83a05fff43b14ccac442aeb90f8d23f74c32afcd676ff26",
    ),
    "vstd-authority-composition-verifier": (
        "experiments_hardware",
        "sha256:1c3b0086a25573421f2380178545e9f170a8a693a846996b3a77093f34706d96",
    ),
    experiments_hardware._GEOMETRY_GRAPH_OWNER: (
        "experiments_hardware",
        "sha256:c4a1c6ce1462100fca5d0babcf0dfcc5dcd89b05c35c6716206e39bf686eaa95",
    ),
}


def _selected_graph_source_owners(rows: Mapping[str, Mapping[str, Any]]) -> tuple[str, ...]:
    return tuple(
        owner for owner in _GRAPH_SOURCE_CATALOG_AUTHORITY
        if isinstance(answer := rows.get(owner, {}).get("classification", {}).get("GRAPH"), dict)
        and answer.get("status") == APPLIES
    )


def _retained_graph_source_answers(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    *,
    selection_namespace: dict[str, Any] | None = None,
    reason_selection: Any = None,
) -> dict[str, dict[str, Any]]:
    """Reproduce each enrolled original-kind GRAPH answer at the selected root."""
    owners = _selected_graph_source_owners(rows)
    if not owners:
        return {}

    from verifier.runtime import namespace_manifest, package_manifest
    from verifier.runtime.tier_zero_reasoning.integration import select_root_reasons

    selected_root = Path(root).resolve(strict=True)
    if selection_namespace is None:
        path = selected_root / "objects.vstd"
        if path.resolve(strict=True) != path:
            raise ValueError("GRAPH_TOPOLOGY_INSTALLED_NAMESPACE_DIFFERS")
        _, package = namespace_manifest.read_manifest(path)
        package_manifest.validate_bridge(package)
        selection_namespace = namespace_manifest.normalize_manifest(package["namespace"])
    selected_rows = selection_namespace.get("objects")
    if type(selected_rows) is not list:
        raise ValueError("GRAPH_TOPOLOGY_INSTALLED_NAMESPACE_DIFFERS")
    bound = {row["object_id"]: row for row in selected_rows}
    if len(bound) != len(selected_rows) or bound.keys() != rows.keys():
        raise ValueError("GRAPH_TOPOLOGY_INSTALLED_NAMESPACE_DIFFERS")
    if (_selected_graph_source_owners(bound) != owners
            or any(bound[owner]["classification"]["GRAPH"] != rows[owner]["classification"]["GRAPH"]
                   for owner in owners)):
        raise ValueError("GRAPH_TOPOLOGY_INSTALLED_CELL_DIFFERS")
    if reason_selection is None:
        reason_selection = select_root_reasons(selected_root)
    compilers = {
        experiments_hardware._GRAPH_TOPOLOGY_OWNER: experiments_hardware.compile_graph_topology_source,
        "vstd-untraversability-verifier": experiments_hardware.compile_untraversability_graph_source,
        "vstd-certificate-dependency-controller": domains.compile_certificate_dependency_graph_source,
        "vstd-global-cycle-verifier": experiments_hardware.compile_global_cycle_graph_source,
        "vstd-authority-composition-verifier": experiments_hardware.compile_authority_composition_graph_source,
        experiments_hardware._GEOMETRY_GRAPH_OWNER: experiments_hardware.compile_geometry_consistency_graph_source,
    }
    return {
        owner: compilers[owner](selected_root, rows, files, selection_namespace, reason_selection)
        for owner in owners
    }


_RECEIPT_SOURCE_CATALOG_AUTHORITY = {'vstd-proposition-transfer-verifier': 'sha256:be151498fc5f1c32501f7b44cc93b12b8b8c3c212e3267a5f2466523498bb694',
 'vstd-relation-boundary-verifier': 'sha256:3e499f031fa10a4009d2dac3fe233dde24f52517518114408eff58cbc65f83af'}


def _receipt_source_selection_context(
    root: str | Path, selection_namespace: dict[str, Any] | None, reason_selection: Any,
) -> tuple[dict[str, Any], Any]:
    """Use the checked inputs for a selected receipt or read the ordinary rooted pair."""
    from verifier.runtime import namespace_manifest, package_manifest
    from verifier.runtime.tier_zero_reasoning.integration import select_root_reasons

    selected_root = Path(root).resolve(strict=True)
    if selection_namespace is None:
        path = selected_root / "objects.vstd"
        if path.resolve(strict=True) != path:
            raise ValueError("RECEIPT_SOURCE_INSTALLED_NAMESPACE_DIFFERS")
        _, package = namespace_manifest.read_manifest(path)
        package_manifest.validate_bridge(package)
        selection_namespace = namespace_manifest.normalize_manifest(package["namespace"])
    if reason_selection is None:
        reason_selection = select_root_reasons(selected_root)
    return selection_namespace, reason_selection


def _validate_receipt_source_catalog_questions(
    document: Mapping[str, Any], compiled: Mapping[str, Any],
) -> None:
    for owner in compiled:
        ordinary = document[owner]
        if (ordinary.get("catalog") != "experiments_hardware"
                or _json_value_digest(ordinary["questions"]["RECEIPT"])
                != _RECEIPT_SOURCE_CATALOG_AUTHORITY[owner]):
            raise ValueError("RECEIPT_SOURCE_CATALOG_AUTHORITY_DIFFERS:" + owner)




def apply_partial_profiles(
    root: str | Path,
    rows: Mapping[str, dict[str, Any]],
    files: Mapping[str, str],
    *,
    record_gaps: bool = False,
    documented_retention_keys: frozenset[tuple[str, str]] = frozenset(),
) -> dict[str, dict[str, Any]]:
    """Apply every partition's decided cells as one externally atomic operation.

    ``record_gaps`` selects the receipt-producing policy for all three review gaps
    (an unsupported primary label, paths added after review, a refutation that
    cited applicability supersedes).  Each is recorded, never forgiven; the default
    refuses, as maintainers need.

    Every partition validator and per-object source/effect audit completes
    before the first applicator is called.  A defensive copy then prevents a
    later semantic conflict from mutating the caller's draft.  The domain
    catalog additionally repeats its stricter source-pin checks while applying.
    """
    validate_catalog_evidence(root, files)
    policy = "record" if record_gaps else "refuse"
    selected: Mapping[str, dict[str, Any]] = deepcopy(rows)
    retained_receipts = {}
    if experiments_hardware.selected_receipt_source_owners(rows):
        namespace, reasons = _receipt_source_selection_context(root, None, None)
        retained_receipts = experiments_hardware.compile_owned_receipt_sources(
            root, rows, files, namespace, reasons,
        )
        retained_graph = _retained_graph_source_answers(
            root, rows, files, selection_namespace=namespace, reason_selection=reasons,
        )
    else:
        retained_graph = _retained_graph_source_answers(root, rows, files)
    # Historic partitions run with the separately reproduced enrollments withheld.
    for owner in retained_receipts:
        del selected[owner]["classification"]["RECEIPT"]
    for graph_owner in retained_graph:
        if graph_owner == domains._CERTIFICATE_DEPENDENCY_GRAPH_OWNER:
            # The domain applicator requires the complete question vector. Its
            # separate graph source answer was reproduced above and returns below.
            selected[graph_owner]["classification"]["GRAPH"] = {
                "status": "UNRESOLVED", "reason": "Reserved for the reproduced dependency graph review.", "evidence": [],
            }
        else:
            del selected[graph_owner]["classification"]["GRAPH"]
    profiles = partial_profiles()
    if len(profiles) != len(_CATALOGS):
        raise ValueError("PACKAGE_ORIGINAL_KIND_CATALOG_PARTITION_COUNT_DIFFERS")
    for (catalog_name, module, expected_profile), profile in zip(
        _CATALOGS, profiles, strict=True
    ):
        if profile is not validate_profile(expected_profile):
            raise ValueError(
                "PACKAGE_ORIGINAL_KIND_CATALOG_PROFILE_IDENTITY_DIFFERS:"
                + catalog_name
            )
        if module is domains:
            domain_retention = ({"documented_retention_keys": documented_retention_keys}
                                if record_gaps and documented_retention_keys else {})
            selected = module.apply_domain_original_kind_profile(
                root, selected, files, **domain_retention
            )
            continue
        retention = (
            {"documented_retention_keys": documented_retention_keys}
            if documented_retention_keys
            else {}
        )
        carried_behavior = {}
        if module is experiments_hardware:
            carried_behavior = module.retained_behavior_answers(root, selected, files)
            for owner, kind in carried_behavior:
                del selected[owner]["classification"][kind]
        selected = apply_original_kind_profile(
            root,
            selected,
            files,
            profile,
            unestablished_primary=policy,
            unreviewed_paths=policy,
            superseded_refutations=policy,
            **retention,
        )
        for (owner, kind), answer in carried_behavior.items():
            selected[owner]["classification"][kind] = answer
    for graph_owner in retained_graph:
        selected[graph_owner]["classification"]["GRAPH"] = deepcopy(
            rows[graph_owner]["classification"]["GRAPH"],
        )
    for owner in retained_receipts:
        selected[owner]["classification"]["RECEIPT"] = deepcopy(
            rows[owner]["classification"]["RECEIPT"],
        )
    return dict(selected)


UNRESOLVED_SAMPLE_LIMIT = 16
_SHA256_TEXT = re.compile(r"sha256:[0-9a-f]{64}")


def _surface_file_paths(row: Any) -> frozenset[str]:
    """Return the object's manifest-declared owned files; malformed means none."""
    surfaces = row.get("surfaces") if isinstance(row, Mapping) else None
    if type(surfaces) is not list:
        return frozenset()
    return frozenset(
        item.removeprefix("file:")
        for item in surfaces
        if type(item) is str and item.startswith("file:")
    )


def _decision_binding_blocker(
    row: Any,
    decision: Any,
    source_inventory: Mapping[str, str] | None,
) -> str | None:
    """Return the first fail-closed reason a decided cell is not byte-bound.

    A decision binds only when every evidence reference names an object-owned
    file that is present in the current source inventory, whose canonical
    sha256 equals the current bytes.  Presence of a nonempty digest is never
    sufficient.
    """
    if (
        not isinstance(decision, Mapping)
        or decision.get("status") not in {APPLIES, DOES_NOT_APPLY}
        or type(decision.get("reason")) is not str
        or not decision["reason"].strip()
        or type(decision.get("evidence")) is not list
        or not decision["evidence"]
    ):
        return "DECISION_UNRESOLVED"
    references = decision["evidence"]
    if any(
        type(reference) is not dict
        or set(reference) != {"path", "sha256"}
        or type(reference["path"]) is not str
        or not reference["path"]
        or type(reference["sha256"]) is not str
        for reference in references
    ):
        return "EVIDENCE_MALFORMED"
    if any(
        _SHA256_TEXT.fullmatch(reference["sha256"]) is None
        for reference in references
    ):
        return "EVIDENCE_DIGEST_MALFORMED"
    if source_inventory is None:
        return "SOURCE_INVENTORY_ABSENT"
    owned = _surface_file_paths(row)
    if any(reference["path"] not in owned for reference in references):
        return "EVIDENCE_PATH_UNOWNED"
    if any(reference["path"] not in source_inventory for reference in references):
        return "EVIDENCE_PATH_NOT_IN_INVENTORY"
    if any(
        source_inventory[reference["path"]] != reference["sha256"]
        for reference in references
    ):
        return "EVIDENCE_DIGEST_STALE"
    return None


def _document_owned_paths(row: Any) -> tuple[str, ...] | None:
    """Return one object's validated owned-file denominator, or None if unknown."""
    selected = row.get("expected_owned_paths") if isinstance(row, Mapping) else None
    if (
        not isinstance(selected, (tuple, list))
        or not selected
        or any(type(path) is not str or not path for path in selected)
        or len(set(selected)) != len(selected)
    ):
        return None
    return tuple(sorted(selected))


def _owned_effect_closure(
    root: str | Path,
    owned_paths: tuple[str, ...],
    source_inventory: Mapping[str, str],
) -> str | None:
    """Re-audit the whole owned set at its current bytes; None means CLOSED.

    The census must name every owned file, and the static effect audit must be
    CLOSED over exactly those bytes.  Source drift and an unclosed effect
    boundary are reported separately so the next action is specific.
    """
    if any(path not in source_inventory for path in owned_paths):
        return "DOES_NOT_APPLY_OWNER_CLOSURE_UNKNOWN"
    try:
        audit = closed_effect_audit_document(
            audit_closed_effects(
                root,
                owned_paths,
                expected_source_digests={
                    path: source_inventory[path] for path in owned_paths
                },
            )
        )
    except (OSError, ValueError):
        return "DOES_NOT_APPLY_OWNER_CLOSURE_UNKNOWN"
    if audit["status"] == "CLOSED":
        return None
    if any(
        blocker.startswith(_SOURCE_BINDING_BLOCKERS)
        for blocker in audit["blockers"]
    ):
        return "DOES_NOT_APPLY_SOURCE_DRIFT"
    return "DOES_NOT_APPLY_EFFECT_BOUNDARY_UNCLOSED"


def _does_not_apply_refusal(
    root: str | Path,
    decision: Mapping[str, Any],
    owned_paths: tuple[str, ...] | None,
    source_inventory: Mapping[str, str],
    closures: dict[tuple[str, ...], str | None],
) -> tuple[str, str | None] | None:
    """Return (cell reason, denominator detail) when a refutation is inadmissible.

    Only a refutation that cites the exact validated owned denominator, each file
    once, over a CLOSED owner/effect audit at current bytes may establish
    DOES_NOT_APPLY.  Partial, duplicated, foreign, or unclosed coverage leaves
    the cell UNRESOLVED; none of it is ever an exemption.
    """
    if owned_paths is None:
        return "DECISION_UNRESOLVED", "DOES_NOT_APPLY_OWNER_CLOSURE_UNKNOWN"
    cited = [reference["path"] for reference in decision["evidence"]]
    if any(path not in owned_paths for path in cited):
        return "EVIDENCE_PATH_UNOWNED", None
    if len(set(cited)) != len(cited):
        return "DECISION_UNRESOLVED", "DOES_NOT_APPLY_EVIDENCE_PATH_DUPLICATED"
    if set(cited) != set(owned_paths):
        return "DECISION_UNRESOLVED", "DOES_NOT_APPLY_DENOMINATOR_INCOMPLETE"
    if owned_paths not in closures:
        closures[owned_paths] = _owned_effect_closure(
            root, owned_paths, source_inventory
        )
    closure = closures[owned_paths]
    if closure is None:
        return None
    return "DECISION_UNRESOLVED", closure


def bounded_unresolved_summary(
    unresolved: list[dict[str, str]],
    reasons: list[str],
    details: list[str | None] | None = None,
) -> dict[str, Any]:
    """Summarize an unresolved set without emitting every cell.

    The digest covers the sorted (object, kind, reason) set, so it is independent
    of enumeration order yet changes when any omitted cell changes.  A refused
    DOES_NOT_APPLY keeps its cell reason and adds its exact denominator detail to
    the digest and sample.  The sample is the denominator-ordered prefix, so its
    first entry is the exact focus.
    """
    selected_details = [None] * len(reasons) if details is None else details
    if len(unresolved) != len(reasons) or len(selected_details) != len(reasons):
        raise ValueError("PACKAGE_ORIGINAL_KIND_CATALOG_UNRESOLVED_SUMMARY_INVALID")
    triples = sorted(
        (
            item["object_id"],
            item["kind"],
            reason if detail is None else reason + ":" + detail,
        )
        for item, reason, detail in zip(
            unresolved, reasons, selected_details, strict=True
        )
    )
    sample: list[dict[str, str]] = []
    for item, reason, detail in zip(
        unresolved[:UNRESOLVED_SAMPLE_LIMIT],
        reasons[:UNRESOLVED_SAMPLE_LIMIT],
        selected_details[:UNRESOLVED_SAMPLE_LIMIT],
        strict=True,
    ):
        entry = {**item, "reason": reason}
        if detail is not None:
            entry["denominator_blocker"] = detail
            entry["next_action"] = _DOES_NOT_APPLY_BLOCKER_ACTIONS[detail]
        sample.append(entry)
    return {
        "unresolved_digest": _value_digest(triples),
        "unresolved_reason_counts": dict(sorted(Counter(reasons).items())),
        "unresolved_sample": sample,
        "unresolved_sample_limit": UNRESOLVED_SAMPLE_LIMIT,
        "unresolved_truncated": len(unresolved) > UNRESOLVED_SAMPLE_LIMIT,
    }


def _unknown_admission_closure(
    diagnostic: str,
    *,
    focus: Mapping[str, str] | None,
) -> dict[str, Any]:
    """Return a bounded all-UNKNOWN denominator without consulting weak review.

    Missing source authority and denominator disagreement prevent any cell from
    being admitted.  The report retains one exact retry focus and a digest of
    the reason, but deliberately does not materialize every duplicate row.
    """

    selected_focus = dict(focus) if focus is not None else None
    sample = (
        []
        if selected_focus is None
        else [{**selected_focus, "reason": diagnostic}]
    )
    return {
        "status": "UNKNOWN",
        "question_count": ORIGINAL_KIND_QUESTION_DENOMINATOR,
        "decided_count": 0,
        "unresolved_count": ORIGINAL_KIND_QUESTION_DENOMINATOR,
        "unresolved": [],
        "next_unresolved": selected_focus,
        "conflict_count": 0,
        "conflicts": [],
        "next_conflict": None,
        "diagnostic": diagnostic,
        "source_inventory_bound": False,
        "denominator_first": selected_focus,
        "unresolved_digest": _value_digest(
            {
                "diagnostic": diagnostic,
                "question_count": ORIGINAL_KIND_QUESTION_DENOMINATOR,
                "focus": selected_focus,
            }
        ),
        "unresolved_reason_counts": {
            diagnostic: ORIGINAL_KIND_QUESTION_DENOMINATOR
        },
        "unresolved_sample": sample,
        "unresolved_sample_limit": UNRESOLVED_SAMPLE_LIMIT,
        "unresolved_truncated": True,
        "blocker_counts": {},
    }



_FIXTURE_LEDGER_OWNER = "vstd-artifact-network-fixture-ledger"
_FIXTURE_LEDGER_KIND = "ACTOR"
_FIXTURE_LEDGER_COMPONENT = "scripts_examples"
_FIXTURE_LEDGER_OPEN_QUESTION = "sha256:9019371103c40e3f556297b611d57e7ad92ed8d642cdbda9d638256244c1f561"
_FIXTURE_LEDGER_PROFILE_ID = "verifier-fixture-ledger-actor-source-contribution"
_FIXTURE_LEDGER_SEAL = "sha256:2ce42abff2e68a73755b5253c15c88fcfcf541b5c05d0e198d53ab2c3a9016cc"
_FIXTURE_LEDGER_BASE_PROFILE = "sha256:b19c74615ef82ca1b904b5a9070185afccda3d6c0d6f2b14a94ac8e20701495a"
_FIXTURE_LEDGER_REASON_ID = "tier0-actor-vstd-artifact-network-fixture-ledger-0aa8fba2bc47"
_FIXTURE_LEDGER_ANCHORS = {
    "examples/artifact-network/README.md":
        "sha256:54e590df213c2368bdbc9f1541fb0c58f9e4b584159e828dfd408423ee21b4a7",
    "examples/artifact-network/canonical-proposition-transfer-fixture.json":
        "sha256:8efca183520fd2abdbf588621838b2d8efbdf69df7cf89acc367e0f8cad80843",
    "examples/artifact-network/canonical-silo-composition-fixture.json":
        "sha256:a66c915fcf0c98562c7c928496f7e0375ed452c69db643370d905bc3d1578348",
    "examples/artifact-network/canonical-wire-fixture.json":
        "sha256:ad483654d186a39216aa95fdd60fbf3123be73da11848bf632d12bc22bcbb290",
    "examples/artifact-network/canonical-wire-negative-corpus.json":
        "sha256:072b25f72c12464ea490b7e2c676aec08b5302e8634ef2c19cb1bbd73f583e37",
}
_FIXTURE_LEDGER_REASON = (
    "The five owned files are deterministic example bytes scoped to this fixture ledger. "
    "A current complete owned-file closure check reports no registered ACTOR boundary "
    "identifier and no open owned effect audit. This is a bounded documentary source "
    "observation about the fixture ledger, while reasons.vstd retains the ACTOR obligations."
)


def fixture_ledger_actor_selected(rows: Mapping[str, Mapping[str, Any]]) -> bool:
    """Detect the fixed fixture contribution in a compiled decision."""
    owner = rows.get(_FIXTURE_LEDGER_OWNER)
    classifications = owner.get("classification") if isinstance(owner, Mapping) else None
    decision = classifications.get(_FIXTURE_LEDGER_KIND) if isinstance(classifications, Mapping) else None
    reason = decision.get("reason") if isinstance(decision, Mapping) else None
    return type(reason) is str and reason.startswith(
        "Audited original-kind profile " + _FIXTURE_LEDGER_PROFILE_ID + " "
    )


def require_current_fixture_ledger_actor(
    rows: Mapping[str, Mapping[str, Any]], compiled: Mapping[str, Any],
) -> None:
    """Validate the exact full or compact enrolled cell before ordinary refresh."""
    from verifier.runtime.namespace_consequences import compiled_classification_reason

    opening = rows[_FIXTURE_LEDGER_OWNER]["classification"][_FIXTURE_LEDGER_KIND]
    compact = {**compiled, "reason": compiled_classification_reason(compiled["status"], compiled["reason"])}
    if opening not in (compiled, compact):
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_COMPILED_DECISION_DIFFERS")


def _fixture_ledger_base_assignment(base: OriginalKindProfile) -> OriginalKindAssignment:
    """Select the immutable fixture assignment from either reviewed whole-profile image."""
    validate_profile(base)
    if base.canonical_digest not in (
        _FIXTURE_LEDGER_BASE_PROFILE,
        # Two other owners gained RECEIPT decisions and the five-path review digest advanced.
        "sha256:5857e7dc964804bcf6c332ea15a0077813a5ee523955e3a7f73204903d1dbbc8",
        "sha256:ecb92a742bc7cda9cbc314df227cf7104a458b2893dd4faa3e8622ab7086b865",
        "sha256:f0a36a20f190a22d700a08d5d9bfdc8f02a589e10e39747cfabd60c2303b0043",
        "sha256:77ccf80d563f562eb64376065f1244f2ae02f5c45ba20b514c27f83e6715e5ef",
        "sha256:8883121ef6d04b87bb625bda0b7d4303cd08d54d245b27f8c212e4e7a42e455a",
        "sha256:ae3c36b4ac2785d70a9198b6e50ec2bba59968c43c44ab3b7bce79ae6997b984",
        "sha256:f9a29cd5131fb291219df19ef35c259e20ce0ad62598854a285f363db0635753",
        "sha256:c793faef46841e6563d4785e6f88f7e030e57d5204963eb81e9f3067faadfb7f",
        "sha256:1125cda95c7b7d354e8400f5b3dc76476a0ea93960fe1abd9cca4ede529cfac0",
        "sha256:bf6170d8fcf002d6ca8ee6877df11c9609ea2fad213090236443c3efe29f2bc8",
        "sha256:538b73f06ae8cb8a95a13262b1c6a934bc6cd2cfae5a5a839e9a47d23e6a6356",
        "sha256:973927854dcad6e4b60f903c795253ceba94fae5b35c13dbf3b26413cab46c11",
        "sha256:fc1e5ce8e5d854712cf147b9a83a94efb0b9b8a2521e7f38d3bcce1ae9911ca4",
        "sha256:3b85884f5a31768b6b1c7e1d73e1ed8c4d5ba66f5fc1d131ba09f33f1f49e2f3",
        "sha256:43fc4ae07e78c38724b09beaaecc52a510b6c21ddfa8be522d2ffda87a32284e",
        "sha256:00a1042288662ff0598492200ebc9c7d54494cf788b70e1a29d82b5cf783facd",
        "sha256:eb014785a44a85c05039f99865dbf876adb231e9144b049b60de8451ec086c02",
        "sha256:2b51492124643d27b96ca22ca9c96ca4d49b2a53b12a8289ecd7a579fc9f5d44",
        "sha256:a8d7019eb1fe16bbdebdfb7b915d0f30598e814610ce72ae3c505ff4d30e8b21",
        "sha256:ecc58ca5a77e80ba0bddad45077505fb35e0ec5db1a38d467fa11da71624553f",
        "sha256:3a494394bb370b38664780beb46f9c854f8b60abec6ef623d64ab3abc62a11c5",
        "sha256:d6d973030fa4aa32dbc37460ba9316fb4067b249458288289e25fc28e7b32276",
        "sha256:0ad6cc024e79f0428f146cecbadb3b9a0c36bdf46a1c69e1f791d9aace8a1534",
        "sha256:8df82dc876253a7acefb7399836356aa280eb1171173898afc392bacb31a13eb",
        "sha256:22c1bfc68f04cf0d89b493e4650523d85e8a162690700e4f09f0be8269e3d731",
        "sha256:409655799dcd0079b5ec24ae1703a526c677b97f878e96fe9d377dfdee4e8d83",
        "sha256:f9084605805d66f1f662f3b2ac8265401e42417160a63d99e66bf10179e0dcd0",
        "sha256:5e2cee694f6965a53ef1f1e4164f4ccff735256dbffb3a6e16aa33dad4211016",
        "sha256:977eda76218dcbee1926016cdc7d50f29796d58ef10f099ad2b6197c6503e65a",
        "sha256:7a7d99accf99d17a44d5a0ca0f3dc61701f5f1cce8fe367c2cbef13d47a32eaa",
        "sha256:fbbb9c055157ee7f99f841294ec02571046635618661fe54f6d82d8bec532f2b",
        "sha256:9db17a17d379df2b6f6534366fa5489c7b422c067486e5d13712c30114a1a7b1",
        "sha256:56c376b2df2bd38bacb3e2df9773f2fc3a25b52924065ff271187ddc82173529",
        "sha256:e4e9be0411ea1eabf9fb97cd2a4f47bf1878fbee601e52a9e5772fd200d36f33",
        "sha256:36fbce33bdb0759e18ca332dc837c831ed1830816b65788f945a6a3b1e7636ce",
        "sha256:3f4c213316aaa91686b678aa2974b7fbb192268b1fa35466b99084ec7f91faad",
        "sha256:67921a23d81690aa3fbaa9da1a1823df9321bd2488be14b139e6c93d93ee486a",
        "sha256:4ffce00529fb68200a7d71875d79a102d542a80d62f9676cc5c9c79722a034ed",
        "sha256:b54fb2bc8383f739f948962fa602827ef1838074fa4185897f6dca0ca6b4c301",
        "sha256:e9d4b24f92e6f21c5efb6286a57e811e6d20df0a42abd45f0da4da310b5214fb",
        "sha256:a84967fde8aa49e75782d8b69858e49565a2d3203c03f25d4fd1121bcec2e556",
        "sha256:200cdd59ccbebe67b439be5e3fdb1348a0211686ad497dc61056f6f89da92c5b",
        "sha256:6673b1c91c2434130994243f77f4cffa044b4ab4e91c92c5f315ee984c804458",
        "sha256:66535948a33a7f0a577bb099c21c14d90b824d89e3c3cc58aabebdece3d701ff",
        "sha256:f6dd7fa81d14f1527c36125946cb65d014b4b4bb5d5d37101a3f8ea2d1b9d148",
        "sha256:b41629ef91d7571a7d16b3b78fb9f4c1526580691b01b17446ef57888d6aeb8b",
        "sha256:a5319f585b392fbb1b7a919f24c60538ece0d3f34d101e708da163cc0454e3cc",
        "sha256:2057549560fac8832fa9bca89a0870258755de529f798db36aeec2f21f309d74",
        "sha256:542832746f9360d59d515aed20c186f0e8c6c72e16fac8c4e43c89d63e7f1b89",
        "sha256:bfe6d8fe4fcd999ece7897059acdfd47dff0a554c1cba63bad7b37287b7683b8",
        "sha256:c66b6e1ab64fca73d977933a1a65070da5e6433aede007ed1c0c113395501a9e",
        "sha256:59ee22dd0a1cd767e7a3f6e1319df09f8ce8e41880dd14c84d048654acfaae30",
        "sha256:6325fef43562a692cbe11fc18ac08ad2db91c7b74a648e40136fc591ac280ff6",
        "sha256:2668433f6cebacb1aa01c56537e1d3e90009f951b49f2dba73dbff4309cfcec6",
        "sha256:860bbd112aa06046dffe5b85702447236588e992b58ebf78cc3e6f2967f536c6",
        "sha256:a94cea5b3f6cd49c777bbc561cb0f9f0ef98da7673827fa420e53b3fc855d80a",
        "sha256:fe95d47fcc9cecad7b92faa765c239c5f017aa048e06e210338153e036f7bb47",
        "sha256:6df4b5d5c4963ff9ef46407ad4554753577bcba333300aeaa16e14e4f553d069",
        "sha256:df56a6f05a81623a458666a4109763d2140fa7c31eafcd0a1bc4e1601f07995e",
        "sha256:c26047750cd60740c9b36080f25f4a412638e3ca81f686b7758d610a1141d85c",
        "sha256:589236166be30d27cee725de1a2f860c293acccf34b7ac2c361617ef7e991b5d",
        "sha256:1915ac9f2f5d21d826ea213a6a403e561f3bda3ee9afe72747e562961de5137f",
        "sha256:368ac9bb49d41d74d11fccc3191499cf6a0bb1dea66bf06f85785531e7cb76e4",
        "sha256:38816cb79184acda2702ee83e3fae91ff8b123a1807b88987a366a9eb72f6087",
        "sha256:ddf9a540005df726c4b8535f1686f6eafd57932422100b9900c3af2e002e7e60",
        "sha256:5b18b862fce24f25cf23779381753d5e545691d5662e7a5e0c7cc968fe47a29f",
        "sha256:ac2566af14873ee68d5664ac1846aec92829328bf4916ee21efc8ff97ae194f4",
        "sha256:16b42f4f247083112bbdf1c5bf3f16f4dff7de6635b4495d6fc3e86af9a1a453",
        "sha256:3a620508721ed3641a81b03fa2207be684f60bbb509e4b3de7c558a913e66573",
        "sha256:3a7bcc8456e560f098ba575cc76e10d4ec3529d22828c073a5410bb861039e70",
        "sha256:7059091e8e32aa2301d3ab46f2c464cbd0ce4a1e41ee7d27d6276caff0bb3cb3",
        "sha256:8b639f3dbc2cd5d9a60d075b86d7bf77c9656ecf2b4522d5a2e820f4854a6695",
        "sha256:90c1f42b71842644a85e055c4f047ebf216ddbd9363273c1ee880be0cd0c5e4c",
        "sha256:36eb60a26fbf5d8618c228634d4e0b6324aa76c6a7a416eab962394070fad1eb",
        "sha256:8e69b172d1e5cc48d0c551b21705868c66efd2934dccdce0e0c9bb88150eaaca",
        "sha256:ea703f79d6eae0c3cc429a6834e15c39c8243d22c1d5b7b88493260e2704375b",
        "sha256:6ff34456d36289d0718c17852355ff41e6b616cf0dcbef92cab8fb9ab6afd1f1",
        "sha256:33d46184790a27f405c68d97e171ae081f1017302db717957bff016e5181ef81",
        "sha256:c68bfadf96b4e2463235fd8dcd8a1c1fea4a4791bb398217334228136d575961",
        "sha256:96c6ea18a5116fc27cd851255fd3fdc4133890c999f49c097ef0cc8c06a57daf",
        "sha256:679f86cf767cdef244b5a46b02cab89e5cf10025d16c0ed2c54cc2ab31999ca2",
        "sha256:c36b058c311d7d54e29b395c46955ec4f90429d6d6e19183ad60e7fa95f12b67",
        "sha256:4a17f7aba84ee1c0f62914e0293be9536938b99392b6f7cb840da0344b914ef7",
        "sha256:00edd0a413ed5fd2ba9e4d0664d74415d259c3b3e1a57d44b7827f5b8da48ee3",
        "sha256:0d742dac639073586e8b31e6b8313377cfb0d29f7b84eabce01a4e0c193d7be2",
        "sha256:83f14ad1cdcb725da64512494c27ac3672a5b22c2e57e79ae34eadf7c6760840",
        "sha256:173428770160d393262fcf5855045ae4891ba01a8923685c1040e3fd5adea775",
        "sha256:c631050209d540dffd6b4e968a8354a6e0564b1a36f0904ea54e3e644a4630fc",
        "sha256:7465997db8d8a8e32cab2b38ff6df2f958dfc3a7e8f1f1ed49c3aff0dee53402",
        "sha256:4e4190a1e601fd483ff5b3d7d975d37816beac0a5c0c753907bfb357b1505ef2",
        "sha256:7582b529543a62b330ed76cebbfef62fbff71f15f2e443d3817de2a3749a86fc",
        "sha256:ad95ddb8066045c411793d8deebf8ccdcb55f20fd23ea63fb3da39111760caaf",
        "sha256:f6aa74b8668b441251c3caddee450663f12dc678cb6a720e09ec0fbb0129c59f",
        "sha256:d7a8f68d7a021b2724e3e0e8d2b68dc54ff72894dcbf61c6bc0100c9f4286f89",
        "sha256:1fb70b3743f9c8a9a7d6eef1e999b88e15cd5ec8a69aba65557b6a03a77f857b",
        "sha256:c96751616f757cf77dc6024495632add82be3c9e839e4d8a30301fde18c1882f",
        "sha256:0bf7b5c323130231df33999d370f013e5010183b1a4978dec97ae026959aebfe",
        "sha256:12d61e8ad6b8071a82a4c69207dceb961b4a014981931b84950872af9ea300f2",
        "sha256:c3b43e13fe147bc7ce6e494f984c983069687c06d14ca9f4a4db717cab854b9f",
        "sha256:75e23f5437e2a8fb99b379db18246380387649aecd7afaa011d2b94360efdc63",
        "sha256:8c5f4dee37997ae8ea468a15399de34ca1961a705e5d1dbe978fc9b5de0f6de8",
        "sha256:0c1ef86a81b057d9736957b815c3ac8ce9b8ce99ff4f82b03ab3853c7140cb30",
        "sha256:12e6efc089cce2d59f209812a26be85d34cf8a0449541bcea3561961c7f7308a",
        "sha256:1ed52374213f3d846abec159e91fcd3cd38a4edef2dfb8cd34e8a7094e81d086",
        "sha256:db1100e267a6e26026afab054c235449a05df5da7267bf513ceaa7e2cd8919ba",
        "sha256:43f07d192133887fc96738e014a6fec3fb376754e47430561f30d57671e5a7b7",
        "sha256:a389d99fed7452ce9a7da9fe516a740b3cba0b8e526acce08c4feeea34c71cb8",
        "sha256:bf2e320016d7617efcab85e7e9a7cf1588aa1316b245501ee0e7cdcf8928f9f4",
        "sha256:53fa94833fda7c1fac8d18d576b70a7e369599a032a34a8113f34ea16350908c",
        "sha256:1bcd4bdc0d01b272b3d6af8027f844e4b0ccd4c1e95a0ab5e544be67500c995c",
        "sha256:4b7c36dd81af78f6509b18a9524f28e11bb1e15628a11add54447a19a2846313",
        "sha256:6905e885bb805049d7f1318c3682fd62bff1f7b0d78072268b0394f544614957",
        "sha256:d0999e006b2aa89eb8f727a2b77207ddf757fd72da6014412a79b66a4cb1d2ba",
        "sha256:41e2fd8fff1374131fe4eadfafecf42b5757a8d1e19a2a92db854646d5a7e126",
        "sha256:11a808c79c5de9c42dc37194b4b8a6ce55ff2b08fa1501c9827ab12e061e58e1",
        "sha256:919cd04af2721c48bd5bd1bdf0cada092d1beedc2ce75baf1672e435356c91cc",
        "sha256:e4a140efeb67f54eb002f3479720bd4188057e62595a0c4dd6766737c0e6d316",
        "sha256:963a3c8cd2c52cb20f69d2abca4c040344805f82b4fdd079fc1ae712abb52a1c",
        "sha256:1f38a2663e91cd76563376061ab6f7e7a8d7e6b090cc0b32130bcf6b9a0ade6b",
        "sha256:2ec7e67a15efe04383a1b9985f3313f8100f5a34cfd36874ef8e1fc983a37b25",
        "sha256:80f6c476c1c46d5903d7d00c8f156e37885de1094fb9419313c8cad1f53107e0",
        "sha256:ea27fc225f200ce2894f62677b684ec870d4d9eded74a623247b6aa8c40f1e6a",
        "sha256:acf0193e3f75ffcbee2a701e5dcd0284f0f89f4fabaf7d0b7fca9e1b72b2e5e3",
        "sha256:87378fe8a53cbade123cfbfb2a61a49f02fab07047039e99aebabbbc4efb4a35",
        "sha256:853e4f3198b13995d28a38ddfd3e0b85291ff06375da70232ae73094f1b126b1",
        "sha256:12928f7a0dfaa76da499e17a8d62b90ac31a1fda79ff20e98dd20914896e1026",
        "sha256:8ceffaf06eb05b7f446a985ee3b9a451195d008319d2a53e87d2fd517e554536",
        "sha256:05183ac69c3475822f5e7e834738182a4c159d03805793383c766e34d57c69a8",
        "sha256:49e79dfddcf0efe5a632be103610d3a0cf01613f3081120400759c6c947d2af5",
        "sha256:2f72bc31fe08587929d65d981b1f67c55e18f1131ef3bf5c01be9756e0a7d094",
        "sha256:a1fcd855db98c317f75f11a50149130e31c26f25f148987a47b7a500b96017e4",
        "sha256:fe8dda624b30fd6f1f84f1cab1b4bab9161be9c36f2c70fc00b96a7076ff1b20",
        "sha256:2bf83e3f6333c481ea091433534f9d6fe4ae9170d777b00b26f783103f486a44",
        "sha256:be31abbf60dedeea29183829b2bb7446f0a774bfc8c3ed14c58084db8f4b1728",
        "sha256:fd7bd89171cd2e045987e330f0bb82b251af494967d0d13f968146844261c74d",
        "sha256:01699bf24eb079ef7953e329def3454a8e116d4d28950dc4f5d2d6d05f707b40",
        "sha256:529f22c6591158332dcc350367048681aabf26bd2d103e83feca8e7346a5e0af",
        "sha256:d48d88300331f9abb69398584520a318142cc37cfa962be4ad725be85b22e060",
        "sha256:b8bb834b8f122e7a4360cd79fec3cb53ab0ae0644cbaf912bf1ad8a82e57ca7d",
        "sha256:3dfa5be492e36c88c6e7dc0406629620a2c8d78cff66f58fd177c28ed79db997",
        "sha256:aeec8c034b33da5254b61cb7603b8ff59b9a626e07c043db4fc52a2bc98320cf",
        "sha256:803f51acf4b137ea8c976c25f7dfe1450b3bd66ec0857c32f323ffaed6c97ac8",
        "sha256:ec19439e7c10894a3e1a69de3139f543f38b1df2017fe2bb1f3c311f3bbb5602",
        "sha256:b7d58676e3f54f68e0a9466a727c073ba6e8fa1f9499c6e05ce62591c8394a3d",
        "sha256:9e6c634e86ab52cf35a422c20cab25cdb0fffbe43f2724f471741d492253aa95",
        "sha256:761a43a44a45aabd1e297195000729b2445214061a0b7b11c58fe8c4c2210a88",
        "sha256:0df36339a0293d4892c82de80bc1bd9a4e531da4f26cf22d39afb6c43c331cd1",
        "sha256:121d2b7ce7f69e934d98295752b09a5e97850544a1b07eb8f2e734b5ced3af4e",
        "sha256:3b3d85981b4d21a7e81c34e8b957013d0b5f68d0a8b808fcc592bb7e8282848e",
        "sha256:851de1472403e0f4c0d6bd86db103d218485a972b73fcdb3844adf28c21f161e",
        "sha256:ce8641a8c715b0e17f05f40b8f4db9dfb6df6744716e6880a0597d4d1bdf2846",
        "sha256:d22d2245b6a14b73a2e1b1e589697016aa93197759406dc9344c173d6ffecbcb",
        "sha256:018f3355e5eac4c92ab92f689d64d261f9a8e2aaf7fa3251808f53d9e8103a3b",
        "sha256:81a208bfe44fa771eed3d80c7ab13b43099003bb5484850c56538f30e93b5af3",
        "sha256:9538b961388dfd538d6144ae86e58663ca48e1604becbf88d19da14b0d663544",
        "sha256:d623e4012488694359f9326633d3d72f23aedfcb04da373b09fddbb0b91573c8",
        "sha256:abc279e31d3c3a52ee6c87950ba0e268900a7c23be167e5f8ba39766ee875a01",
        "sha256:8eed33b189e1c9a3288d6a8dcd7b637dd99bbc85d3d6415740ca2e97e5c72628",
        "sha256:600a995ea54a5ce9aaec16e6bba8601a79436138aed0e3751304ab6dd155a4ac",
        "sha256:aa6f6478960ff3ee003080301d112f13b147934c63e2fd1761bbcb2ee0c4b89f",
        "sha256:bdf8cebcc256bd17f51a9e9bbe3a2edfd117390702305f1649785d52dd3b1cae",
        "sha256:fee207b146470dd82d25b0477982eca22c3851a3a5803f2ac89ceec61f80f048",
        "sha256:8b6d1aa06edfd30abf72ac0871e6f82f8c187b465454121c08d701de01e32b1d",
        "sha256:198b2a1d4ba2752dafb9dd387953d33b2f6d58408bdab14588151e3851d00a16",
        "sha256:ae1733acc048dc2e82c0b5c864d3b04b8a18d701b5a004176eaf4011059b537d",
        "sha256:370a57b4afdadd33b61923d3e3c16a28a2bc0c3b63f149401d1ea4b4a1e70e2d",
        "sha256:a06eed3cf6745cb7d822ef18dde7d1f6792e2f5116c3b5068bc56609176ee79d",
        "sha256:e283ed341ad10a73bb52cf5e0c6db69750796b8715103405aa8d1394b99fd6ba",
        "sha256:4795bcfbea146a970b0bdc3d780a4a7398d6f04a6966aff89b51a2b9c5984bfc",
        "sha256:a1fa05029b27c410d8a4af9571f322bfe27e8c4e64d8f2bbddcd10d40050245f",
        "sha256:80a0c75b2e82dcaed56e17d9794fb9a7b51c3e1f3dc72104281f8aa99e0e238d",
        "sha256:f898aa69da44bd7055a3879677f6ac4c37732fd1ce6ea190844ac7c223a124c4",
        "sha256:65f954553b412dccd780c2150ffe699cc707e680d5ea0b26bdb9108dca768d5b",
        "sha256:25108186f90be618ace97721a11c85916c3d9704e361f0b403e282ea5eafe1d4",
        "sha256:e9da64c474bc397a880609217c601589b1a349ae2a697eb60887b4e4bcc97d1c",
        "sha256:4aeb948b75617f9726279c965d127aaf48ddfd2f1262d79cfee818fa8f78077f",
        "sha256:243eabd6289acbff97e1be184fae571e74eaf0e5d5abbc4c41567778f86d4785",
        "sha256:2bef18773575f10ecad5e7a2843efcd85b26edd5b90c3c64d4224ad8e19309a1",
        "sha256:18be2445e997337b66ec317e2e44b82a55193cd43b860e6a8f2893734006169d",
        "sha256:623183d6831cb1569263f4a379e5a21b67f01d862242e9bf85bcc31ccb85a45d",
        "sha256:6ea72cb92bfc70d293de74199f1c1f0c99451a2ca92b17013a3dd5bf1e31c632",
        "sha256:fa4f288c3d35874108132fa86c455c843b2998cf5d60a388e0db1265fe56121e",
        "sha256:3dce84e19ee3a6b7bc42e1a8d846bc974ef7ee5556106e1fd2decb712f25442d",
        "sha256:acca124c062ce0136543fecdb04f673e98f938a44cba8072d1ca6947dc44619c",
        "sha256:36110fc6cbbb6f65529676776d60d2be56b6d5f86521fb23cdc2ec98f8288480",
        "sha256:91810e615c5910e9b52ef36cc5b8c16bc90a4cfeb365e7a2bd3ac04191f5acb9",
        "sha256:27539181209ad67196323068d3f83adf430aa4404e2e202ba228a9d2be5b03b6",
        "sha256:2965b04686faf2ccb9c3b95cd0f0872b895da4eeb1ef2c7b40c36212da1db7f2",
        "sha256:ebd7e3beef50ec6ace361c202c6d5f329850d9c337059ece6552f3b018a23f35",
        "sha256:a536b1d094eceaa7a356ad0a3b347a2e4030b4c973ab16370827fa589326383e",
        "sha256:34c75433dc2852ea3c17f588dd2a18fcb85703eee58b837d01476028bddf0baf",
        "sha256:e9ad0eb98704a841dc7dab2557a3cbedc0f153d2a05128fabf3fcb0ff1c1d2e5",
        "sha256:61d920b6faafed3ebece38f0d8829ad7e30f10337299f855b7ec585c4fc2e9bc",
        "sha256:34969d493a90272c93cab28f765324b0b38536e919d4dc88eae5ef0d96bb3c70",
        "sha256:9770a20b680800f7efe5ea6ea5fe1e935ae3a84b3bf04144dba4a7c4d3ea57f9",
        "sha256:492ef0103e00606550ef285e024e8a12c99c369b79e833e672d1d6f2b096ecf0",
        "sha256:7d0fc5b559f7074ddc26f37108489acafe1ecc820924514c6f43dbfb56c92eb9",
        "sha256:083bbec2765438200b9488fef3a23794476019058b9363773e10ea33cccd9066",
        "sha256:be479893233162906496f298cf2d1d4af52f8c688ca4fde6e424d16b9d664b32",
        "sha256:cccc74b10561b10628a72f7f1bc775bcc7219bf709ee188bbd5d61767b2adb22",
        "sha256:b372c450ac93c6a7db380bcd18a07f1c93ce367594263c44a9d3ccde465ccba7",
        "sha256:0b237194ef6557978be78e01b797eb4b9a114823b69d2243f59b19446718822e",
        "sha256:f93a5afce136e6f6f33b7d9b20a3fb04edfcdb981704b16833c32e2cbc2c09d5",
        "sha256:e7da62f7f0597fae370349c0c334f5792ccfbe46272e7862fb1322c42c4a1679",
        "sha256:c97b39cb894031124d3e12cb3193cb38d4dc7c575de9c4b6551af598f35edb5e",
        "sha256:85ae5831c9c774a3fb0ecba414b1b9507052ac5638945cf29e08b1ff540a7076",
        "sha256:352ddb5d8ffc3a84a9cf4daadaff0af98b069714bdddb5f88852925a3de37427",
        "sha256:8f5edc71a7054c14320ea0bfe6e9f6039b14617732074a6398ccb82d87511f5c",
        "sha256:262221507f3f30e975f9f41e0a45b710175b4a23ebff5ef8c1639d19efb9100b",
        "sha256:a125a96173f676d93aab5025563955ead4434bb6cdcd1ff3c3cac06ef947e0a5",
        "sha256:072558f3935305528faa0facdf58cd1c463be4532a550fea0fcbe6c889eba0ca",
        "sha256:ba4b7cb4978025ad777b24a4960c3e6a62abe68021ed3d3ddacf544f38c8010c",
        "sha256:dc7de6823422d736a1c7eb8e707ee618d6945d23ff08b43a0e12eb653e04d1f0",
        "sha256:af31eee03495a938d5374035ba1554c69e64491d71490cadd3eb5ab1a1876d2a",
        "sha256:584c04ae49338f50b5024d2fad58b28d4dcf6c6f178b9d45577db9ee21c7c6cc",
        "sha256:a80081e5603c7aac342a7c9042de670c29e93f3605dec6636e4a4d5ee1f6a20d",
        "sha256:c2fa2c60bf523f6308176457ba3bd37f09254693cd5d217b7350fe643eca1299",
    ):
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_BASE_PROFILE_CHANGED")
    return next(item for item in base.assignments if item.object_id == _FIXTURE_LEDGER_OWNER)


def compile_fixture_ledger_actor(
    root: str | Path,
    rows: Mapping[str, Mapping[str, Any]],
    files: Mapping[str, str],
    consequence_graph: dict[str, Any] | None,
    *,
    reason_selection: Any = None,
) -> dict[str, Any]:
    """Reproduce the fixed negative source cell while retaining the ledger demand."""
    from verifier.runtime import (
        namespace_admission, namespace_classification, namespace_consequences,
        namespace_contracts, namespace_discovery,
    )
    from verifier.runtime.tier_zero_profile import value_digest
    from verifier.runtime.tier_zero_reasoning import integration

    owner, kind = _FIXTURE_LEDGER_OWNER, _FIXTURE_LEDGER_KIND
    row = rows.get(owner)
    surfaces = {"file:" + path for path in _FIXTURE_LEDGER_ANCHORS}
    if (type(row) is not dict or row.get("kind") != "LEDGER"
            or set(row.get("surfaces", ())) != surfaces
            or len(row["surfaces"]) != len(surfaces)):
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_OWNERSHIP_DIFFERS")
    if type(consequence_graph) is not dict:
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_CONSEQUENCE_GRAPH_REQUIRED")
    opening = row["classification"][kind]
    if not (
        (opening["status"] == "UNRESOLVED" and opening["evidence"] == [])
        or fixture_ledger_actor_selected(rows)
    ):
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_EXISTING_DECISION")
    selected_root = Path(root).resolve(strict=True)
    entries = []
    for path, expected in _FIXTURE_LEDGER_ANCHORS.items():
        leaf = selected_root / path
        if (files.get(path) != expected or leaf.resolve(strict=True) != leaf
                or not leaf.is_file()):
            raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_SOURCE_DIFFERS:" + path)
        raw = leaf.read_bytes()
        if "sha256:" + sha256(raw).hexdigest() != expected:
            raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_SOURCE_DIFFERS:" + path)
        entries.append({"path": path, "sha256": expected, "size": len(raw)})
    selected_files = {"files": entries}
    observed = namespace_discovery._discover_census(selected_root, {
        **selected_files, "census_digest": value_digest(selected_files),
    })
    if (observed["gaps"] or observed["source_import_bindings"] or observed["export_bindings"]
            or {value["surface_id"] for value in observed["surfaces"]} != surfaces):
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_DISCOVERY_DIFFERS")
    source_kinds = {
        label for entry in observed["surfaces"] for label in entry["source_kinds"]
        if label in ORIGINAL_NON_OBJECT_KINDS
    }
    if kind in source_kinds or any(kind in entry["hints"] for entry in observed["surfaces"]):
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_SOURCE_ROLE_PRESENT")
    namespace_consequences.validate_graph(consequence_graph, set(rows))
    graph = namespace_consequences.derive_consequences(
        list(rows.values()), namespace_contracts.namespace_registry(), observed, consequence_graph,
    )
    if (kind in graph["required_kinds"].get(owner, ())
            or any(owner in (edge["source"], edge["target"]) for edge in consequence_graph["edges"])
            or any(effect["object_id"] == owner for effect in consequence_graph["effects"])):
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_CONSEQUENCE_PRESENT_OR_REFUSED")
    ledger = reason_selection if reason_selection is not None else integration.select_root_reasons(selected_root)
    ledger_path = selected_root / "reasons.vstd"
    if "sha256:" + sha256(ledger_path.read_bytes()).hexdigest() != ledger.authority["sha256"]:
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_REASON_SOURCE_DIFFERS")
    retained = tuple(
        answer for answer in integration.documented_applicability_answers(ledger, [row])
        if (answer["object_id"], answer["object_kind"]) == (owner, kind)
    )
    if (len(retained) != 1 or retained[0]["decision"] != APPLIES
            or retained[0]["reason_id"] != _FIXTURE_LEDGER_REASON_ID):
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_LEDGER_DEMAND_ABSENT")
    assignment = _fixture_ledger_base_assignment(scripts_examples.SCRIPT_EXAMPLE_PARTIAL_PROFILE)
    previous_question = scripts_examples.review_document()[owner]["questions"][kind]
    if _json_value_digest(previous_question) != _FIXTURE_LEDGER_OPEN_QUESTION:
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_CATALOG_AUTHORITY_CHANGED")
    contribution = seal_profile(
        _FIXTURE_LEDGER_PROFILE_ID, 1,
        "One selected documentary ACTOR classification over the five existing fixture-ledger "
        "source files; preserve all prior catalog decisions and authored demand.",
        (replace(assignment, decisions=tuple(sorted((
            *assignment.decisions, OriginalKindDecision(kind, DOES_NOT_APPLY, _FIXTURE_LEDGER_REASON),
        ), key=lambda decision: decision.kind))),),
    )
    if contribution.canonical_digest != _FIXTURE_LEDGER_SEAL:
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_CONTRIBUTION_CHANGED")
    compiled = apply_original_kind_profile(
        selected_root, {owner: row}, dict(_FIXTURE_LEDGER_ANCHORS), contribution,
        source_applies={owner: tuple(sorted(source_kinds))},
        documented_retention_keys=frozenset({(owner, kind)}),
        selected_object_ids=(owner,),
    )[owner]["classification"][kind]
    compact = {
        **compiled, "reason": namespace_consequences.compiled_classification_reason(
            compiled["status"], compiled["reason"],
        ),
    }
    if fixture_ledger_actor_selected(rows):
        require_current_fixture_ledger_actor(rows, compiled)
    context = namespace_classification.refutation_context(
        observed, value_digest(namespace_admission.mechanism_binding()), root=selected_root,
    )
    verdict = namespace_classification._non_applicability_verdict(
        owner, kind, compact, set(_FIXTURE_LEDGER_ANCHORS), context,
    )
    if (verdict.status != namespace_classification.DOCUMENTED
            or verdict.code != namespace_classification.DOCUMENTED_CODE
            or verdict.receipt is None):
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_SOURCE_CLOSURE_UNAVAILABLE")
    return compiled


def _fixture_ledger_actor_catalog(
    document: dict[str, dict[str, Any]],
    rows: Mapping[str, Mapping[str, Any]],
    root: str | Path,
    files: Mapping[str, str],
    consequence_graph: dict[str, Any] | None,
    reason_selection: Any = None,
) -> dict[str, dict[str, Any]]:
    owner, kind = _FIXTURE_LEDGER_OWNER, _FIXTURE_LEDGER_KIND
    if not fixture_ledger_actor_selected(rows):
        return document
    ordinary = document[owner]
    opening = ordinary["questions"][kind]
    if (ordinary.get("catalog") != _FIXTURE_LEDGER_COMPONENT
            or _json_value_digest(opening) != _FIXTURE_LEDGER_OPEN_QUESTION):
        raise ValueError("PACKAGE_FIXTURE_LEDGER_ACTOR_CATALOG_AUTHORITY_CHANGED")
    compiled = compile_fixture_ledger_actor(root, rows, files, consequence_graph, reason_selection=reason_selection)
    questions = {**ordinary["questions"], kind: {
        "status": compiled["status"], "reason": compiled["reason"],
    }}
    return {**document, owner: {**ordinary, "questions": questions}}


_EXPLANATION_SCHEMA_ACTOR_OWNER = "vstd-explanation-definition-data-assets"
_EXPLANATION_SCHEMA_ACTOR_KIND = "ACTOR"
_EXPLANATION_SCHEMA_PATH = "src/verifier/schemas/verifier-explanation-definitions-1.schema.json"
_EXPLANATION_SCHEMA_PROFILE = "verifier-explanation-definition-schema-actor-source-proof"
_EXPLANATION_SCHEMA_SEAL = "sha256:7f4e2d2525a502408cb2f666f8748f122873483b62a837759515d9ffde584150"
_EXPLANATION_SCHEMA_REASON = "tier0-actor-vstd-explanation-definition-data-assets-25d53ad306db"
_EXPLANATION_SCHEMA_SOURCES = {
    _EXPLANATION_SCHEMA_PATH: "sha256:8bf994c3f4f66ba8afeb43d7b0e9069e05fe37855e74d8f1c40a1f09b39bb8bf",
    "src/verifier/runtime/package_polish_schema_validation.py":
        "sha256:fb687061db7cf623f771c7aca606c1b716a5b87926118359585dc6fc3585e127",
    "src/verifier/runtime/explanation_projection.py":
        "sha256:bacaae61fcb927d78018366d66a1ff7d7936f1dd4bcb6c5ea6fb099d2337d91c",
}
_EXPLANATION_SCHEMA_KEYWORDS = frozenset({
    "$schema", "$id", "$defs", "$ref", "title", "description", "type",
    "additionalProperties", "properties", "items", "required", "const",
    "pattern", "maxItems", "minLength", "maxLength", "uniqueItems",
})
_EXPLANATION_SCHEMA_SOURCE_REASON = (
    "The exact owned file is a closed, local-reference-only structural schema for authored "
    "explanation definitions. It carries identifier, source target, and free-text statement "
    "data. No conforming operation or inferred authorization is assigned to this schema. "
    "The actual explanation projection leaves executable syntax unchanged for the selected "
    "statement fixture. This bounded observation concerns the schema's own ACTOR source role. "
    "The sole reasons.vstd ledger retains ACTOR applicability and every existing obligation."
)


_COMPONENT_INDEX_SCHEMA_ACTOR_OWNER = "vstd-component-index-data-assets"
_COMPONENT_INDEX_SCHEMA_PATH = "src/verifier/schemas/verifier-component-index-1.schema.json"
_COMPONENT_INDEX_SCHEMA_PROFILE = "verifier-component-index-schema-actor-exact-review"
_COMPONENT_INDEX_SCHEMA_SEAL = "sha256:ef520fd483abcae95d36946869ea820b0be5734ae13921e029d1060c4ca98693"
_COMPONENT_INDEX_SCHEMA_REASON = "tier0-actor-vstd-component-index-data-assets-7229085c2eb4"
_COMPONENT_INDEX_SCHEMA_SOURCES = {
    _COMPONENT_INDEX_SCHEMA_PATH: "sha256:6eaff0fcd8589c6ab83b1af3026b56b50da165224dddf321c2249dad7b31cd85",
    "src/verifier/interoperability/component_index.py":
        "sha256:688650d05e2cae81c811a26f688ccf4c331d89dd68b41164d72b7aed52ab79d3",
    "src/verifier/interoperability/catalog.py":
        "sha256:6a2a56c55687f32a6719576339bc4f8f595bd0187f0583fa07ed79860280b5f5",
    "src/verifier/interoperability/storage.py":
        "sha256:d61ef07e4634a031089c5d2704914ddb4dda4cce157999d642e03e8dc9c9d02a",
    "src/verifier/runtime/package_polish_schema_validation.py":
        "sha256:fb687061db7cf623f771c7aca606c1b716a5b87926118359585dc6fc3585e127",
}
_COMPONENT_INDEX_SCHEMA_SOURCE_REASON = (
    "This exact source is an inert local-reference schema for the stored component index. "
    "The selected digest-bound index loader reads only the index; its local exact lookup "
    "does not open the listed package or perform execution, and its publisher field is "
    "an unsigned declaration, not authorization or accountable actor evidence. "
    "The source-only owner role observation preserves the ledger's ACTOR demand."
)


def _component_index_schema_actor_tree(raw: bytes) -> dict[str, Any]:
    """Recognize the finite validation grammar of the reviewed component-index schema."""
    from verifier.core.receipt import strict_json_loads
    from verifier.runtime import package_polish_schema_validation as schema_validation

    schema = strict_json_loads(raw.decode("utf-8"))
    nodes = [("/", schema)]
    annotations = set()
    references: dict[str, set[str]] = {}
    allowed_annotations = {
        ("/", "$comment"), ("/", "description"),
        ("/$defs/package/properties/license", "description"),
        ("/$defs/package/properties/publisher", "description"),
    }
    while nodes:
        path, node = nodes.pop()
        if node is False and path.endswith("/additionalProperties"):
            continue
        if type(node) is not dict or (path != "/" and set(node) & {"$schema", "$id", "$defs"}):
            raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_GRAMMAR_REFUSED")
        for field in ("$comment", "description"):
            if field in node:
                if (path, field) not in allowed_annotations or type(node[field]) is not str:
                    raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_ANNOTATION_REFUSED")
                annotations.add((path, field))
                del node[field]
        if "$ref" in node:
            ref = node["$ref"]
            if (type(ref) is not str or not ref.startswith("#/$defs/")
                    or type(schema_validation._resolve_ref(schema, ref)) is not dict):
                raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_REFERENCE_REFUSED")
            origin = path.split("/")[2] if path.startswith("/$defs/") else "/"
            references.setdefault(origin, set()).add(ref.removeprefix("#/$defs/"))
        nodes.extend((path.rstrip("/") + "/" + name, child)
                     for name, child in schema_validation._schema_children(node))
    if (annotations != allowed_annotations or schema_validation._check_schema_document(schema)
            or set(schema["$defs"]) != {
                "nonemptyText", "optionalText", "digest", "stringList", "package", "registry", "descriptor",
            }):
        raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_GRAMMAR_REFUSED")
    if references != {
        "/": {"nonemptyText", "package"},
        "descriptor": {"nonemptyText", "optionalText", "stringList"},
        "optionalText": {"nonemptyText"},
        "package": {"digest", "nonemptyText", "registry"},
        "registry": {"descriptor", "nonemptyText"},
        "stringList": {"nonemptyText"},
    }:
        raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_REFERENCE_REFUSED")
    return schema


def _component_index_schema_actor_effect(root: Path, files: Mapping[str, str]) -> str:
    """Check the registered metadata case through its actual consumer without filesystem writes."""
    from verifier.interoperability import catalog, component_index, storage
    from verifier.runtime import package_polish_schema_validation as schema_validation

    sources = _COMPONENT_INDEX_SCHEMA_SOURCES
    raws = {}
    for path, expected in sources.items():
        selected = root / path
        stat_info = selected.lstat()
        if (files.get(path) != expected or selected.resolve(strict=True) != selected
                or not selected.is_file() or stat_info.st_nlink != 1
                or getattr(stat_info, "st_file_attributes", 0) & 0x400
                or stat_info.st_size > 1024 * 1024):
            raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_SOURCE_DIFFERS:" + path)
        raw = selected.read_bytes()
        if len(raw) != stat_info.st_size or "sha256:" + sha256(raw).hexdigest() != expected:
            raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_SOURCE_DIFFERS:" + path)
        raws[path] = raw
    for selected_module in (catalog, component_index, storage, schema_validation):
        name = "src/" + selected_module.__name__.replace(".", "/") + ".py"
        if Path(selected_module.__file__).read_bytes() != raws[name]:
            raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_EXECUTING_SOURCE_DIFFERS:" + name)
    schema = _component_index_schema_actor_tree(raws[_COMPONENT_INDEX_SCHEMA_PATH])
    descriptor = catalog.InteroperabilityComponentDescriptor(
        component_id="component:schema-fixture", label="Stored schema fixture",
        kind=catalog.ComponentKind.CHECKER, lifecycle=catalog.ComponentLifecycle.EXPERIMENTAL,
        implementation_ref="fixture:check", accepted_schema_ids=(),
        planning_surface_schema_ids=("verifier-fixture-1",),
        supported_relations=("relation:equal",), mechanism_ids=("mechanism:fixture",),
        interaction_modes=(catalog.InteractionMode.STATIC,),
        claim_boundary="An unsigned discovery fixture for the bounded source role check.",
    )
    registry = catalog.InteroperabilityComponentRegistry("registry:schema-fixture", (descriptor,))
    digest = "1" * 64
    entry = component_index.IndexedComponentPackage(
        "package:schema-fixture", "1", digest, 1, f"packages/sha256/{digest}.json",
        "Unsigned fixture publisher", "Apache-2.0", "Nonexecuting discovery fixture.",
        registry, registry.canonical_digest(),
    )
    fixture = component_index.StoredComponentIndex(
        "index:schema-fixture", "1", "Stored metadata source review.", (entry,),
    )
    wire = fixture.to_dict()
    issues = schema_validation._Issues()
    schema_validation._validate(wire, schema, schema, "/", issues, 0, schema_validation._WorkBudget())
    checked = component_index.StoredComponentIndex.from_dict(wire)
    inspection = checked.inspect()
    lookup = checked.search_exact(
        schema_id="verifier-fixture-1", interaction_mode=catalog.InteractionMode.STATIC,
        mechanism_id="mechanism:fixture",
    )
    if (issues.values or checked != fixture or lookup["match_count"] != 1
            or any(result["execution_performed"] is not False or result["package_availability"] != "NOT_CHECKED"
                   or result["native_qualification"] != "NOT_ESTABLISHED" for result in (inspection, lookup))):
        raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_CONSUMER_REFUSED")
    if any((root / path).read_bytes() != raw for path, raw in raws.items()):
        raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_SOURCE_CHANGED")
    return _value_digest({
        "mechanism": "EXACT_COMPONENT_INDEX_SCHEMA_ACTOR_EFFECT_1",
        "owner": _COMPONENT_INDEX_SCHEMA_ACTOR_OWNER, "kind": "ACTOR",
        "source_pins": sources, "schema": _value_digest(schema),
        "index": checked.canonical_digest(), "inspection": _value_digest(inspection),
        "lookup": _value_digest(lookup), "selected_consumer_claim": "DECLARED_METADATA_ONLY",
    })




def _literal_schema_role_selected(
    rows: Mapping[str, Mapping[str, Any]], owner_id: str, profile_id: str, kind: str = "ACTOR",
) -> bool:
    owner = rows.get(owner_id)
    classifications = owner.get("classification") if isinstance(owner, Mapping) else None
    decision = classifications.get(kind) if isinstance(classifications, Mapping) else None
    reason = decision.get("reason") if isinstance(decision, Mapping) else None
    return type(reason) is str and reason.startswith("Audited original-kind profile " + profile_id + " ")


def explanation_schema_actor_selected(rows: Mapping[str, Mapping[str, Any]]) -> bool:
    return _literal_schema_role_selected(rows, _EXPLANATION_SCHEMA_ACTOR_OWNER, _EXPLANATION_SCHEMA_PROFILE)


def component_index_schema_actor_selected(rows: Mapping[str, Mapping[str, Any]]) -> bool:
    return _literal_schema_role_selected(rows, _COMPONENT_INDEX_SCHEMA_ACTOR_OWNER, _COMPONENT_INDEX_SCHEMA_PROFILE)


def _explanation_schema_actor_tree(raw: bytes) -> dict[str, Any]:
    from verifier.core.receipt import strict_json_loads
    from verifier.runtime import package_polish_schema_validation as schema_validation

    schema = strict_json_loads(raw.decode("utf-8"))
    if type(schema) is not dict:
        raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_GRAMMAR_REFUSED")
    nodes = [("/", schema)]
    references: dict[str, set[str]] = {}
    annotations = set()
    selected_annotations = {
        "/", "/$defs/definition/properties/target/properties/path",
        "/$defs/definition/properties/target/properties/symbol",
    }
    while nodes:
        location, node = nodes.pop()
        if node is False and location.endswith("/additionalProperties"):
            continue
        if type(node) is not dict or set(node) - _EXPLANATION_SCHEMA_KEYWORDS:
            raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_GRAMMAR_REFUSED")
        if location != "/" and set(node) & {"$schema", "$id", "$defs"}:
            raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_GRAMMAR_REFUSED")
        if "description" in node:
            if location not in selected_annotations or type(node["description"]) is not str:
                raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_ANNOTATION_REFUSED")
            annotations.add(location)
            del node["description"]
        if "$ref" in node:
            ref = node["$ref"]
            if (set(node) != {"$ref"} or not ref.startswith("#/$defs/")
                    or type(schema_validation._resolve_ref(schema, ref)) is not dict):
                raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_REFERENCE_REFUSED")
            origin = location.split("/")[2] if location.startswith("/$defs/") else "/"
            references.setdefault(origin, set()).add(ref.removeprefix("#/$defs/"))
        nodes.extend(
            (location.rstrip("/") + "/" + name, child)
            for name, child in schema_validation._schema_children(node)
        )
    if references != {"/": {"definition"}, "definition": {"identifier", "nonemptyText", "text"}}:
        raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_REFERENCE_REFUSED")
    if annotations != selected_annotations or schema_validation._check_schema_document(schema):
        raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_GRAMMAR_REFUSED")
    return schema


def _explanation_schema_actor_effect(root: Path, files: Mapping[str, str]) -> str:
    """Check the selected passive schema projection without generalizing the Python effect gate."""
    import ast
    from verifier.runtime import explanation_projection, package_polish_schema_validation as schema_validation

    sources = _EXPLANATION_SCHEMA_SOURCES
    raws = {}
    for path, pin in sources.items():
        selected = root / path
        if (files.get(path) != pin or selected.resolve(strict=True) != selected or not selected.is_file()
                or selected.stat().st_size > 1024 * 1024):
            raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_SOURCE_DIFFERS:" + path)
        raw = selected.read_bytes()
        if "sha256:" + sha256(raw).hexdigest() != pin:
            raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_SOURCE_DIFFERS:" + path)
        raws[path] = raw
    for module, path in (
        (schema_validation, "src/verifier/runtime/package_polish_schema_validation.py"),
        (explanation_projection, "src/verifier/runtime/explanation_projection.py"),
    ):
        if Path(module.__file__).read_bytes() != raws[path]:
            raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_EXECUTING_SOURCE_DIFFERS:" + path)
    schema = _explanation_schema_actor_tree(raws[_EXPLANATION_SCHEMA_PATH])
    intent = "actor.perform_action() is an example statement."
    fixture = {
        "schema_version": explanation_projection.DEFINITION_SCHEMA,
        "definitions": [{
            "id": "ex.local", "target": {"path": "sample.py", "symbol": "calculate"},
            "intent": intent, "requirement_ids": ["req.finite"],
            "invariants": ["Preserve selected input."], "limits": ["No result or state change is claimed."],
        }],
    }
    issues = schema_validation._Issues()
    schema_validation._validate(
        fixture, schema, schema, "/", issues, 0, schema_validation._WorkBudget(),
    )
    decoded = explanation_projection.load_definitions(explanation_projection.canonical_definitions(fixture))
    original = b"def calculate(x):\n    return x + 1\n"
    projected = explanation_projection.project_comments({"sample.py": original}, decoded)
    rendered = projected["files"]["sample.py"]
    syntax = ast.dump(ast.parse(original))
    if (issues.values or decoded != fixture or projected["status"] != "PASS"
            or intent.encode("utf-8") not in rendered or ast.dump(ast.parse(rendered)) != syntax):
        raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_PROJECTION_REFUSED")
    if any((root / path).read_bytes() != raw for path, raw in raws.items()):
        raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_SOURCE_CHANGED")
    return _value_digest({
        "mechanism": "EXACT_EXPLANATION_SCHEMA_ACTOR_SOURCE_EFFECT_1",
        "owner": _EXPLANATION_SCHEMA_ACTOR_OWNER, "kind": _EXPLANATION_SCHEMA_ACTOR_KIND,
        "source_pins": sources, "schema": _value_digest(schema),
        "selected_definition": _value_digest(decoded), "compiled_syntax": _value_digest(syntax),
    })


def _compile_literal_schema_role(
    root: str | Path, rows: Mapping[str, Mapping[str, Any]], files: Mapping[str, str],
    consequence_graph: dict[str, Any] | None, reason_selection: Any,
    *, owner: str, kind: str, paths: tuple[str, ...], profile_id: str, profile_seal: str, profile_boundary: str,
    sources: Mapping[str, str], source_reason: str, reason_id: str,
    effect_reader: Callable[[Path, Mapping[str, str]], str], error: str,
    fixed_assignment: OriginalKindAssignment | None = None,
) -> tuple[dict[str, Any], str]:
    """Compile one explicitly registered schema cell with its own exact evidence."""
    from verifier.runtime import (
        namespace_admission, namespace_classification, namespace_consequences, namespace_contracts, namespace_discovery,
    )
    from verifier.runtime.tier_zero_reasoning import integration

    enrolled = _literal_schema_role_selected(rows, owner, profile_id, kind)
    row = rows.get(owner)
    wire_bench = (
        (owner, kind) == repository_assets._ARTIFACT_NETWORK_WIRE_BENCH
        and paths == (repository_assets._ARTIFACT_NETWORK_WIRE_PATH,)
        and profile_id == repository_assets._ARTIFACT_NETWORK_WIRE_PROFILE
        and profile_seal == repository_assets._ARTIFACT_NETWORK_WIRE_PROFILE_SEAL
        and sources == repository_assets._ARTIFACT_NETWORK_WIRE_SOURCES
        and effect_reader is repository_assets._artifact_network_wire_bench_effect
    )
    spacetime_review = repository_assets._TEST_SPACETIME_TRAIN_REVIEW
    spacetime_train = (
        (owner, kind) == repository_assets._TEST_SPACETIME_TRAIN
        and paths == (repository_assets._TEST_SPACETIME_PATH,)
        and profile_id == spacetime_review["profile"]
        and profile_seal == spacetime_review["seal"]
        and sources == spacetime_review["sources"]
        and effect_reader is repository_assets._test_spacetime_schema_train_effect
    )
    fixed = wire_bench or spacetime_train
    if (fixed != (fixed_assignment is not None)
            or (fixed and type(fixed_assignment) is not OriginalKindAssignment)):
        raise ValueError(error + "_FIXED_ASSIGNMENT_SCOPE_DIFFERS")
    primary_kind = "PROTOCOL" if fixed else "DATA"
    specializations = row.get("specializations") if type(row) is dict else None
    specializations_differ = specializations != ["POLICY"] if spacetime_train else bool(specializations)
    if (type(row) is not dict or row.get("kind") != primary_kind or specializations_differ or row.get("operands")
            or row.get("surfaces") != ["file:" + path for path in paths] or type(consequence_graph) is not dict):
        raise ValueError(error + "_OWNERSHIP_DIFFERS")
    opening = row["classification"][kind]
    if not (opening == {"reason": "UNRESOLVED.", "status": "UNRESOLVED", "evidence": []}
            or enrolled):
        raise ValueError(error + "_EXISTING_DECISION")
    namespace_consequences.validate_graph(consequence_graph, set(rows))
    if (any(owner in (edge["source"], edge["target"]) for edge in consequence_graph["edges"])
            or any(effect["object_id"] == owner for effect in consequence_graph["effects"])):
        raise ValueError(error + "_CONSEQUENCE_PRESENT")
    selected_root = Path(root).resolve(strict=True)
    effect = effect_reader(selected_root, files)
    census = {"files": [{"path": path, "sha256": sources[path], "size": (selected_root / path).stat().st_size}
                        for path in paths]}
    observed = namespace_discovery._discover_census(selected_root, {**census, "census_digest": _value_digest(census)})
    if (any(observed[field] for field in ("gaps", "source_import_bindings", "export_bindings"))
            or [surface["surface_id"] for surface in observed["surfaces"]] != row["surfaces"]
            or any(surface["source_kinds"] or surface["hints"] for surface in observed["surfaces"])):
        raise ValueError(error + "_DISCOVERY_DIFFERS")
    graph = namespace_consequences.derive_consequences(
        list(rows.values()), namespace_contracts.namespace_registry(), observed, consequence_graph,
    )
    if graph["required_kinds"].get(owner) or graph["reachable_effects"].get(owner):
        raise ValueError(error + "_CONSEQUENCE_PRESENT")
    ledger = reason_selection if reason_selection is not None else integration.select_root_reasons(selected_root)
    reason_digest = "sha256:" + sha256((selected_root / "reasons.vstd").read_bytes()).hexdigest()
    if reason_digest != ledger.authority["sha256"]:
        raise ValueError(error + "_LEDGER_SOURCE_DIFFERS")
    retained = [answer for answer in integration.documented_applicability_answers(ledger, [row])
                if answer["object_kind"] == kind]
    if retained != [{"object_id": owner, "object_kind": kind, "decision": APPLIES, "reason_id": reason_id}]:
        raise ValueError(error + "_LEDGER_DEMAND_ABSENT")
    if fixed_assignment is None:
        [assignment] = [item for item in tests_normative.PARTIAL_PROFILE.assignments if item.object_id == owner]
    else:
        assignment = fixed_assignment
    contribution = seal_profile(
        profile_id, 1,
        profile_boundary,
        (replace(assignment, decisions=tuple(sorted((
            *assignment.decisions, OriginalKindDecision(kind, DOES_NOT_APPLY, source_reason),
        ), key=lambda decision: decision.kind))),),
    )
    if contribution.canonical_digest != profile_seal:
        raise ValueError(error + "_CONTRIBUTION_CHANGED")
    compiled = apply_original_kind_profile(
        selected_root, {owner: row}, dict(sources), contribution,
        documented_retention_keys=frozenset() if wire_bench else frozenset({(owner, kind)}),
        selected_object_ids=(owner,),
    )[owner]["classification"][kind]
    context = namespace_classification.refutation_context(
        observed, _value_digest(namespace_admission.mechanism_binding()), root=selected_root,
    )
    verdict = namespace_classification._non_applicability_verdict(owner, kind, compiled, set(paths), context)
    if (verdict.status != namespace_classification.DOCUMENTED or verdict.code != namespace_classification.DOCUMENTED_CODE
            or verdict.receipt is None):
        raise ValueError(error + "_STOCK_CLOSURE_REFUSED:" + verdict.code)
    if enrolled:
        _require_current_literal_schema_role(rows, compiled, owner, error, kind)
    return compiled, _value_digest({
        "effect_scope": effect, "applies_reason": retained[0], "sole_ledger": reason_digest,
        "consequence_graph": graph["graph_digest"], "compiled_decision": _value_digest(compiled),
        "stock_closure": verdict.receipt["receipt_digest"],
    })





def _require_current_literal_schema_role(
    rows: Mapping[str, Mapping[str, Any]], compiled: Mapping[str, Any], owner: str, error: str, kind: str = "ACTOR",
) -> None:
    """Keep a previously reviewed exact schema cell pinned through migration."""
    from verifier.runtime.namespace_consequences import compiled_classification_reason

    opening = rows[owner]["classification"][kind]
    compact = {**compiled, "reason": compiled_classification_reason(compiled["status"], compiled["reason"])}
    if opening not in (compiled, compact):
        raise ValueError(error + "_COMPILED_DECISION_DIFFERS")


def compile_explanation_schema_actor(
    root: str | Path, rows: Mapping[str, Mapping[str, Any]], files: Mapping[str, str],
    consequence_graph: dict[str, Any] | None, reason_selection: Any = None,
) -> tuple[dict[str, Any], str]:
    return _compile_literal_schema_role(
        root, rows, files, consequence_graph, reason_selection,
        owner=_EXPLANATION_SCHEMA_ACTOR_OWNER, kind="ACTOR", paths=(_EXPLANATION_SCHEMA_PATH,),
        profile_id=_EXPLANATION_SCHEMA_PROFILE, profile_seal=_EXPLANATION_SCHEMA_SEAL,
        profile_boundary="Selected documentary ACTOR source evidence for the exact explanation definition schema.",
        sources=_EXPLANATION_SCHEMA_SOURCES, source_reason=_EXPLANATION_SCHEMA_SOURCE_REASON,
        reason_id=_EXPLANATION_SCHEMA_REASON, effect_reader=_explanation_schema_actor_effect,
        error="PACKAGE_EXPLANATION_SCHEMA_ACTOR",
    )


def compile_component_index_schema_actor(
    root: str | Path, rows: Mapping[str, Mapping[str, Any]], files: Mapping[str, str],
    consequence_graph: dict[str, Any] | None, reason_selection: Any = None,
) -> tuple[dict[str, Any], str]:
    return _compile_literal_schema_role(
        root, rows, files, consequence_graph, reason_selection,
        owner=_COMPONENT_INDEX_SCHEMA_ACTOR_OWNER, kind="ACTOR", paths=(_COMPONENT_INDEX_SCHEMA_PATH,),
        profile_id=_COMPONENT_INDEX_SCHEMA_PROFILE, profile_seal=_COMPONENT_INDEX_SCHEMA_SEAL,
        profile_boundary="One component-index DATA owner ACTOR source observation under retained applicability.",
        sources=_COMPONENT_INDEX_SCHEMA_SOURCES, source_reason=_COMPONENT_INDEX_SCHEMA_SOURCE_REASON,
        reason_id=_COMPONENT_INDEX_SCHEMA_REASON, effect_reader=_component_index_schema_actor_effect,
        error="PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR",
    )


def require_current_explanation_schema_actor(
    rows: Mapping[str, Mapping[str, Any]], compiled: Mapping[str, Any],
) -> None:
    _require_current_literal_schema_role(
        rows, compiled, _EXPLANATION_SCHEMA_ACTOR_OWNER, "PACKAGE_EXPLANATION_SCHEMA_ACTOR",
    )


def require_current_component_index_schema_actor(
    rows: Mapping[str, Mapping[str, Any]], compiled: Mapping[str, Any],
) -> None:
    _require_current_literal_schema_role(
        rows, compiled, _COMPONENT_INDEX_SCHEMA_ACTOR_OWNER, "PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR",
    )


_REPOSITORY_OVERVIEW_ACTOR = "vstd-repository-overview"
_REPOSITORY_OVERVIEW_ACTOR_REASON = "tier0-actor-vstd-repository-overview-7ee7eba6113a"
_REPOSITORY_OVERVIEW_ACTOR_ROW = "sha256:067fa25ebe26810cf5884da4eb4455d57861d65967284a9d646caed6427c967c"
_REPOSITORY_OVERVIEW_ACTOR_SOURCE = "sha256:3c60faee394a8ff6b62921f0b88fe76f6aadb79547b75fa1babb23fb51a06b92"


def _repository_overview_actor_selected(rows, selection):
    return _REPOSITORY_OVERVIEW_ACTOR in rows and any(
        record == {"object_id": _REPOSITORY_OVERVIEW_ACTOR, "object_kind": "ACTOR",
                   "decision": DOES_NOT_APPLY, "reason_id": _REPOSITORY_OVERVIEW_ACTOR_REASON}
        for record in getattr(selection, "classification_decisions", ())
    )


def _registered_repository_overview_actor(document, rows, root, files, graph, selection):
    """Independently close this exact README ACTOR cell in the passive package reader."""
    import re
    from verifier.runtime import (
        namespace_admission, namespace_classification, namespace_consequences, namespace_contracts, namespace_discovery,
    )
    from verifier.runtime.tier_zero_reasoning import integration

    owner = _REPOSITORY_OVERVIEW_ACTOR
    code = "PACKAGE_REPOSITORY_OVERVIEW_ACTOR"
    row = rows.get(owner)
    opening = document.get(owner, {})
    if (not _repository_overview_actor_selected(rows, selection)
            or _value_digest(row) != _REPOSITORY_OVERVIEW_ACTOR_ROW
            or opening.get("catalog") != "repository_assets"
            or _json_value_digest(opening.get("questions", {}).get("ACTOR"))
            != "sha256:a9aee7f9cb9e26b29200836c07da3cfd6695eba901c1f9e8a8f61c4b66e54041"):
        raise ValueError(code + "_OWNER_DIFFERS")
    selected_root = Path(root).resolve(strict=True)
    path = "README.md"
    if files.get(path) != _REPOSITORY_OVERVIEW_ACTOR_SOURCE:
        raise ValueError(code + "_SOURCE_DIFFERS")
    if repository_assets._document_policy_bytes_digest(selected_root, path) != _REPOSITORY_OVERVIEW_ACTOR_SOURCE:
        raise ValueError(code + "_SOURCE_DIFFERS")
    raw = (selected_root / path).read_bytes()
    if "sha256:" + sha256(raw).hexdigest() != _REPOSITORY_OVERVIEW_ACTOR_SOURCE:
        raise ValueError(code + "_SOURCE_DIFFERS")
    ledger_path = "reasons.vstd"
    ledger = repository_assets._document_policy_bytes_digest(selected_root, ledger_path)
    if (type(selection) is not integration.RootReasonSelection or files.get(ledger_path) != ledger
            or selection.authority != {
                "schema_version": integration.ROOT_REASON_AUTHORITY_SCHEMA,
                "path": ledger_path,
                "sha256": ledger,
                "authored_input_count": 1,
                "objects_registry_path": "objects.vstd",
                "only_authored_reason_input": True,
            }):
        raise ValueError(code + "_SOLE_LEDGER_DIFFERS")
    coordinates = [item for item in selection.obligation_decisions
                   if item["object_id"] == owner and item["coordinate"].startswith("ACTOR-")]
    if _value_digest(coordinates) != "sha256:9740359cc3a73c8903905c1e630b79cec45c4e3321d33a8b9907cadd7496a3ec":
        raise ValueError(code + "_LEDGER_DEMAND_DIFFERS")
    # Pin the complete parsed denial and numbered reasons. The projection above
    # omits fields such as assumptions and falsifiers.
    reason_ids = [_REPOSITORY_OVERVIEW_ACTOR_REASON, *(item["reason_id"] for item in coordinates)]
    reason_order = {identifier: index for index, identifier in enumerate(reason_ids)}
    authored = sorted(
        (item for item in selection.ir["reasons"] if item["id"] in reason_order),
        key=lambda item: reason_order[item["id"]],
    )
    if _value_digest(authored) != "sha256:95dd85f607fd348f5cafe8b88ae86901aaaaba10571b2eeae21845bedb3bf3b3":
        raise ValueError(code + "_LEDGER_DEMAND_DIFFERS")
    if _value_digest(graph) not in _REVIEWED_PACKAGE_CONSEQUENCE_GRAPHS:
        raise ValueError(code + "_GRAPH_DIFFERS")
    namespace_consequences.validate_graph(graph, set(rows))
    membership = [(key, role) for key, obj in rows.items() for role, values in obj["operands"].items() if owner in values]
    if membership != [("vstd-package-graph", "members")]:
        raise ValueError(code + "_GRAPH_MEMBERSHIP_DIFFERS")
    # Exact badges and one image are retained presentation references. The
    # selected reader consumes text only and never follows those resources.
    carriers = [[number, line] for number, line in enumerate(raw.decode("utf-8", errors="strict").splitlines(), 1)
                if "![" in line or re.search(r"<img\b", line, re.I)]
    if _value_digest(carriers) != "sha256:d212978642a9a6f57ce181a3f869a3277e783c468e45435a7a0b4dd2ab27888a":
        raise ValueError(code + "_PRESENTATION_SCOPE_DIFFERS")
    census = {"files": [{"path": path, "sha256": _REPOSITORY_OVERVIEW_ACTOR_SOURCE, "size": len(raw)}]}
    observed = namespace_discovery._discover_census(selected_root, {**census, "census_digest": _value_digest(census)})
    if (any(observed[key] for key in ("gaps", "source_import_bindings", "export_bindings"))
            or [surface["surface_id"] for surface in observed["surfaces"]] != row["surfaces"]
            or any(surface["source_kinds"] or surface["hints"] for surface in observed["surfaces"])):
        raise ValueError(code + "_DISCOVERY_DIFFERS")
    derived = namespace_consequences.derive_consequences(
        list(rows.values()), namespace_contracts.namespace_registry(), observed, graph,
    )
    if "ACTOR" in derived["required_kinds"].get(owner, ()) or derived["reachable_effects"].get(owner):
        raise ValueError(code + "_CONSEQUENCE_PRESENT")
    decision = row["classification"]["ACTOR"]
    context = namespace_classification.refutation_context(
        observed, _value_digest(namespace_admission.mechanism_binding()), root=selected_root,
    )
    check = namespace_classification._non_applicability_verdict(owner, "ACTOR", decision, {path}, context)
    if (check.status != namespace_classification.DOCUMENTED
            or check.code != namespace_classification.DOCUMENTED_CODE or check.receipt is None
            or (selected_root / path).read_bytes() != raw):
        raise ValueError(code + "_STOCK_CLOSURE_REFUSED")
    if repository_assets._document_policy_bytes_digest(selected_root, ledger_path) != ledger:
        raise ValueError(code + "_SOLE_LEDGER_DIFFERS")
    return {**document, owner: {**opening, "questions": {**opening["questions"],
            "ACTOR": {"status": decision["status"], "reason": decision["reason"]}}}}, (owner, "ACTOR")


def literal_schema_actor_admission_context(
    rows: Mapping[str, Mapping[str, Any]],
    consequence_graph: dict[str, Any] | None,
    reason_selection: Any,
    *, selection_namespace: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Transport context to the exact registered schema cases for full validation."""
    choices = (
        (explanation_schema_actor_selected, "explanation_schema_reason_selection"),
        (component_index_schema_actor_selected, "component_index_schema_reason_selection"),
        (repository_assets.metadata_schema_roles_selected, "metadata_schema_reason_selection"),
        (repository_assets.document_policy_enrollment_present, "document_policy_reason_selection"),
    )
    selected = {key: reason_selection for predicate, key in choices if predicate(rows)}
    if _repository_overview_actor_selected(rows, reason_selection):
        selected["repository_overview_actor_reason_selection"] = reason_selection
    if selected:
        selected["consequence_graph"] = consequence_graph
    if "metadata_schema_reason_selection" in selected:
        selected["metadata_schema_selection_namespace"] = selection_namespace
    if "document_policy_reason_selection" in selected:
        selected["document_policy_selection_namespace"] = selection_namespace
    if _selected_graph_source_owners(rows):
        selected["graph_topology_reason_selection"] = reason_selection
        selected["graph_topology_selection_namespace"] = selection_namespace
    if experiments_hardware.selected_receipt_source_owners(rows):
        selected["receipt_source_reason_selection"] = reason_selection
        selected["receipt_source_selection_namespace"] = selection_namespace
    return selected



def _registered_metadata_schema_admission(
    document: dict[str, Any], rows: Mapping[str, Mapping[str, Any]],
    root: str | Path, source_inventory: Mapping[str, str],
    consequence_graph: dict[str, Any] | None, reason_selection: Any, *, selection_namespace: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], set[tuple[str, str]]]:
    """Bind exact reviewed metadata cells before ordinary effect refusal handling."""
    closed_documentary_cells: set[tuple[str, str]] = set()
    for owner, kind in repository_assets.metadata_schema_roles_selected(rows):
        ordinary = document[owner]
        catalog = "repository_assets" if (owner, kind) == repository_assets._REPOSITORY_CITATION_BENCH else "tests_normative"
        if (ordinary.get("catalog") != catalog
                or _json_value_digest(ordinary["questions"][kind])
                != repository_assets.metadata_schema_opening_question(owner, kind)):
            raise ValueError("PACKAGE_METADATA_SCHEMA_CATALOG_AUTHORITY_CHANGED:" + owner + ":" + kind)
        selected, _ = repository_assets.compile_metadata_schema_role(
            root, rows, source_inventory, consequence_graph, owner, kind, reason_selection,
            selection_namespace=selection_namespace,
        )
        document = {**document, owner: {**ordinary, "questions": {
            **ordinary["questions"], kind: {"status": selected["status"], "reason": selected["reason"]},
        }}}
        closed_documentary_cells.add((owner, kind))
    return document, closed_documentary_cells


_CURRENT_WIRE_ROLES={
 'certificate':('vstd-current-marker-lineage-certificates','DATA'),
 'policy':('vstd-current-marker-lineage-policy-inputs','POLICY'),
 'request':('vstd-current-marker-lineage-request-inputs','PROTOCOL'),
}

_CURRENT_WIRE_SUBJECTS=frozenset('vstd-'+s+'-package-marker' for s in ('domain-contracts','domains','runtime','schema','scitt-native','vgsat'))

_CURRENT_WIRE_PREFIX='.vstd/instance-evidence/proposed-marker-lineage/'

_CURRENT_WIRE_FIELDS=frozenset(('schema','kind','owner','evidence_role','coordinate','proposition_digest','semantic_version','scope','derived_paths','static_anchor_is_not_a_verdict','contract_claims'))

def _checked_current_wire_cohort(root, namespace, *, objects, source_inventory, representation_updates):
    """Bind exact source identities and replay, without adding or changing decisions."""
    from verifier.core.certificate import canonical_bytes
    from verifier.core.namespace import composition_digest
    from verifier.core.receipt import strict_json_loads
    from verifier.domains.contracts import object_lineage as lineage
    from verifier.runtime.manifest_gate import obligation_catalog
    from verifier.runtime.namespace_admission import mechanism_binding
    from verifier.runtime.namespace_classification import _non_applicability_verdict
    from verifier.runtime.namespace_contracts import namespace_registry
    from verifier.runtime.package_instance_evidence import InstanceEvidence, validate_checks
    from verifier.runtime.tier_zero_profile import value_digest

    def digest(raw: bytes) -> str:
        return "sha256:" + sha256(raw).hexdigest()

    def require(condition: bool, code: str) -> None:
        if not condition:
            raise ValueError(code)

    root = Path(root).resolve(strict=True)
    registry = namespace_registry(namespace['extensions'])
    rows = {r['object_id']: r for r in namespace['objects']}
    owners = {oid for oid, _ in _CURRENT_WIRE_ROLES.values()}
    require(owners <= rows.keys(), 'CURRENT_WIRE_OWNER_SET_DIFFERS')
    by_id = {obj.object_id: obj for obj in objects}
    require(set(by_id) == set(rows), 'CURRENT_WIRE_COMPOSITION_SET_DIFFERS')
    graphrow = rows['vstd-package-graph']
    member = list(graphrow['operands']['members'])
    require(len(member) == len(set(member)) and owners <= set(member), 'CURRENT_WIRE_GRAPH_SCOPE_DIFFERS')
    graph = namespace['consequence_graph']
    require(not any((owners & {e['source'], e['target']} for e in graph['edges'])) and (not any((e['object_id'] in owners for e in graph['effects']))), 'CURRENT_WIRE_GRAPH_EFFECT')
    require(not any((owners & set(xs) for ident, r in rows.items() if ident != 'vstd-package-graph' for xs in r['operands'].values())), 'CURRENT_WIRE_EXECUTION_SCOPE')
    paths_seen = set()
    checks = namespace['instance_checks']
    require(len(checks) == 6 and {c['object_id'] for c in checks} == _CURRENT_WIRE_SUBJECTS, 'CURRENT_WIRE_SELECTION_SET_DIFFERS')
    validate_checks(checks, namespace['objects'], registry)
    files = {}

    def read(path):
        p = (root / path).resolve(strict=True)
        require(p.is_relative_to(root) and p.suffix == '.json' and (p.relative_to(root).as_posix() == path), 'CURRENT_WIRE_PATH_OUTSIDE_SCOPE')
        with p.open('rb') as f:
            data = f.read(4 * 1024 * 1024 + 1)
        require(len(data) <= 4 * 1024 * 1024 and source_inventory.get(path) == digest(data), 'CURRENT_WIRE_SOURCE_CHANGED')
        return data
    census = {}
    for slot, (owner, kind) in _CURRENT_WIRE_ROLES.items():
        row = rows[owner]
        require(row['kind'] == kind and (not row['operands']) and (not row['specializations']), 'CURRENT_WIRE_ROLE_DIFFERS')
        anchorpath = 'docs/verification/marker-lineage-' + slot + '-source.json'
        anchors = read(anchorpath)
        anchor = strict_json_loads(anchors.decode())
        require(canonical_bytes(anchor) == anchors and set(anchor) == _CURRENT_WIRE_FIELDS and (anchor['owner'] == owner) and (anchor['kind'] == kind) and (anchor['evidence_role'] == slot) and (anchor['static_anchor_is_not_a_verdict'] is True) and (anchor['schema'] == 'current-marker-lineage-ownership-source-1') and (anchor['coordinate'] == lineage.COORDINATE) and (anchor['semantic_version'] == lineage.SEMANTIC_VERSION) and (anchor['proposition_digest'] == lineage.PROPOSITION_DIGEST), 'CURRENT_WIRE_ANCHOR_DIFFERS')
        actual = {}
        for c in checks:
            ref = c[slot]
            p = ref['path']
            require(p == _CURRENT_WIRE_PREFIX + c['object_id'] + '.' + slot + '.json' and c['coordinate'] == lineage.COORDINATE, 'CURRENT_WIRE_ARTIFACT_SCOPE')
            data = read(p)
            require(ref['sha256'] == digest(data) and canonical_bytes(strict_json_loads(data.decode())) == data, 'CURRENT_WIRE_ARTIFACT_CHANGED')
            actual[p] = digest(data)
        require(len(actual) == 6 and len(anchor['derived_paths']) == 6 and (set(anchor['derived_paths']) == actual.keys()), 'CURRENT_WIRE_DENOMINATOR_DIFFERS')
        expected_paths = set(actual) | {anchorpath}
        require(set(row['surfaces']) == {'file:' + p for p in expected_paths} and len(row['surfaces']) == 7, 'CURRENT_WIRE_OWNER_PATHS_DIFFERS')
        require(not set(paths_seen) & expected_paths and (not any((set(row['surfaces']) & set(r['surfaces']) for i, r in rows.items() if i != owner))), 'CURRENT_WIRE_OWNERSHIP_OVERLAP')
        paths_seen |= expected_paths
        files.update(actual)
        files[anchorpath] = digest(anchors)
        census[owner] = (anchorpath, expected_paths)
    require(not any((e['object_id'] in owners or any((ref['path'] in paths_seen for ref in e['evidence'])) for e in namespace['execution_checks'])), 'CURRENT_WIRE_EXECUTION_SELECTION')
    require(not any((ref['path'] in paths_seen for c in checks for ref in c['evidence'])), 'CURRENT_WIRE_RECURSIVE_REFERENCE')
    route, = (r for r in obligation_catalog() if r['coordinate'] == 'OBJECT-2.1')
    reader = InstanceEvidence(root, objects, namespace, representation_updates=representation_updates)
    candidates = {}
    for c in checks:
        sid = c['object_id']
        result = reader.evaluate(by_id[sid], route)
        require(bool(result) and result['status'] == 'PASS' and (result['collection_digest'] == composition_digest(objects)), 'CURRENT_WIRE_NATIVE_REPLAY_FAILED')
    reader.recapture()
    ctx = dict(files=files, mechanism_digest=value_digest(mechanism_binding()), read=read, root=root, memo={}, audit_memo={})
    for owner, (anchor, owned) in census.items():
        for k, d in rows[owner]['classification'].items():
            if k not in ORIGINAL_NON_OBJECT_KINDS or d['status'] != 'DOES_NOT_APPLY':
                continue
            require(d['evidence'] == [{'path': anchor, 'sha256': files[anchor]}] and bool(d['reason'].strip()), 'CURRENT_WIRE_BOUND_REASON_DIFFERS')
            verdict = _non_applicability_verdict(owner, k, d, owned, ctx)
            candidates[owner, k] = {'code': verdict.code, 'receipt': None if verdict.receipt is None else verdict.receipt['receipt_digest']}
    for path, expected in files.items():
        require(digest(read(path)) == expected, 'CURRENT_WIRE_RECAPTURE_CHANGED')
    return candidates


def _current_wire_catalog(root, rows, inventory, consequence_graph):
    """Enroll the exact static lineup from the installed namespace, never a caller subset."""
    from verifier.runtime import namespace_manifest, package_manifest

    root = Path(root).resolve(strict=True)
    path = root / "objects.vstd"
    if path.resolve(strict=True) != path:
        raise ValueError("CURRENT_WIRE_NAMESPACE_PATH_DIFFERS")
    _, package = namespace_manifest.read_manifest(path)
    namespace = namespace_manifest.normalize_manifest(package["namespace"])
    installed = {row["object_id"]: row for row in namespace["objects"]}
    if installed != rows or (
        consequence_graph is not None and consequence_graph != namespace["consequence_graph"]
    ):
        raise ValueError("CURRENT_WIRE_NAMESPACE_CONTEXT_DIFFERS")

    document = {}
    expected_denials = set()
    for slot, (owner, declared_kind) in _CURRENT_WIRE_ROLES.items():
        row = installed[owner]
        anchor = f"docs/verification/marker-lineage-{slot}-source.json"
        anchor_digest = inventory.get(anchor)
        if not isinstance(anchor_digest, str) or not _SHA256_TEXT.fullmatch(anchor_digest):
            raise ValueError("CURRENT_WIRE_ANCHOR_MISSING")
        if row["kind"] != declared_kind:
            raise ValueError("CURRENT_WIRE_PRIMARY_DIFFERS")
        questions = {}
        for kind in ORIGINAL_NON_OBJECT_KINDS:
            expected = APPLIES if slot == "certificate" and kind == "DATA" else DOES_NOT_APPLY
            cell = row["classification"].get(kind, {})
            if (
                cell.get("status") != expected
                or cell.get("evidence") != [{"path": anchor, "sha256": anchor_digest}]
                or not isinstance(cell.get("reason"), str)
                or not cell["reason"].strip()
            ):
                raise ValueError("CURRENT_WIRE_CLASSIFICATION_DIFFERS:" + owner + ":" + kind)
            if expected == DOES_NOT_APPLY:
                expected_denials.add((owner, kind))
            questions[kind] = {"status": expected, "reason": cell["reason"]}
        document[owner] = {
            "catalog": "bounded-current-lineage-source-audit",
            "expected_owned_paths": sorted(_surface_file_paths(row)),
            "questions": questions,
        }
    receipts = _checked_current_wire_cohort(
        root, namespace, objects=package_manifest.validate_bridge(package),
        source_inventory=inventory, representation_updates=package["representation_updates"],
    )
    if receipts.keys() != expected_denials or any(
        result["code"] != "DOCUMENTED_BOUNDED_ABSENCE"
        or not isinstance(result["receipt"], str)
        or not _SHA256_TEXT.fullmatch(result["receipt"])
        for result in receipts.values()
    ):
        raise ValueError("CURRENT_WIRE_ABSENCE_NOT_ESTABLISHED")
    return document, frozenset(expected_denials)


def admission_closure_report(
    rows: Mapping[str, Mapping[str, Any]],
    *,
    root: str | Path | None = None,
    source_inventory: Mapping[str, str] | None = None,
    documented_retention_keys: frozenset[tuple[str, str]] | None = None,
    consequence_graph: dict[str, Any] | None = None,
    experiment_catalog_reason_selection: Any = None,
    fixture_ledger_reason_selection: Any = None,
    explanation_schema_reason_selection: Any = None,
    component_index_schema_reason_selection: Any = None,
    metadata_schema_reason_selection: Any = None,
    metadata_schema_selection_namespace: dict[str, Any] | None = None,
    document_policy_reason_selection: Any = None,
    repository_overview_actor_reason_selection: Any = None,
    document_policy_selection_namespace: dict[str, Any] | None = None,
    graph_topology_reason_selection: Any = None,
    graph_topology_selection_namespace: dict[str, Any] | None = None,
    receipt_source_reason_selection: Any = None,
    receipt_source_selection_namespace: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assess the exact ORIGINAL_KIND_QUESTION_DENOMINATOR-cell admission denominator.

    ``root`` is mandatory because rootless component review cannot validate
    mechanism evidence bytes.  ``source_inventory`` maps each current source
    path to its canonical sha256 at this Tier-0 snapshot.  Without an inventory
    no decided cell can bind; the semantic inspection view is used only to
    enumerate the all-UNKNOWN denominator.  DOES_NOT_APPLY is admissible only
    when its evidence cites the exact validated owned-file set, each file once,
    at current census bytes, and that owned set's effect audit is CLOSED.
    Partial, duplicated, foreign, stale, or unclosed coverage stays UNRESOLVED
    and is named in ``blocker_counts`` and in the sample's
    ``denominator_blocker``.  A checked root-ledger APPLIES answer may retain
    demand for an exactly open cell, or for a byte-bound DOES_NOT_APPLY whose
    owner/effect denominator cannot establish absence.  It never repairs stale,
    malformed, foreign, or otherwise unbound source evidence and never changes
    the source classification.  A manifest decision that contradicts a
    validated component decision is FAIL, even when its own evidence bytes bind.
    ``unresolved`` retains the full coordinate list for internal
    reviewers; callers that publish the report should use the bounded
    ``unresolved_*`` fields instead.
    """
    if root is None:
        raise ValueError(_VALIDATED_ROOT_REQUIRED)
    row_ids = set(rows)
    first_row = min(row_ids) if row_ids else None
    first_focus = (
        None
        if first_row is None
        else {"object_id": first_row, "kind": ORIGINAL_NON_OBJECT_KINDS[0]}
    )
    if source_inventory is None:
        return _unknown_admission_closure(
            "PACKAGE_ORIGINAL_KIND_SOURCE_INVENTORY_ABSENT",
            focus=first_focus,
        )
    document = _fixture_ledger_actor_catalog(
        validated_review_document(root, source_inventory), rows, root, source_inventory,
        consequence_graph, fixture_ledger_reason_selection,
    )
    if experiments_hardware.experiment_catalog_documentary_selected(rows):
        if consequence_graph is None:
            raise ValueError("EXPERIMENT_CATALOG_CONSEQUENCE_GRAPH_REQUIRED")
        experiment_cells = experiments_hardware.compile_experiment_catalog_documentary(
            root, rows, source_inventory, consequence_graph, experiment_catalog_reason_selection,
        )
        experiment_owner = experiments_hardware._EXPERIMENT_CATALOG_OWNER
        if any(document[experiment_owner]["questions"][kind]["status"] != DOES_NOT_APPLY
               for kind in experiment_cells):
            raise ValueError("EXPERIMENT_CATALOG_EXPECTED_REVIEW_DIFFERS")
    if experiments_hardware.selected_receipt_source_owners(rows):
        receipt_namespace, receipt_reasons = _receipt_source_selection_context(
            root, receipt_source_selection_namespace, receipt_source_reason_selection,
        )
        if (consequence_graph is not None
                and consequence_graph != receipt_namespace.get("consequence_graph")):
            raise ValueError("RECEIPT_SOURCE_CONSEQUENCE_CONTEXT_DIFFERS")
        if _selected_graph_source_owners(rows):
            graph_namespace = (graph_topology_selection_namespace
                               if graph_topology_selection_namespace is not None
                               else document_policy_selection_namespace)
            graph_reasons = (graph_topology_reason_selection
                             if graph_topology_reason_selection is not None
                             else document_policy_reason_selection)
            if ((graph_namespace is not None and graph_namespace != receipt_namespace)
                    or (graph_reasons is not None and graph_reasons != receipt_reasons)):
                raise ValueError("RECEIPT_SOURCE_GRAPH_CONTEXT_DIFFERS")
        receipts = experiments_hardware.compile_owned_receipt_sources(
            root, rows, source_inventory, receipt_namespace, receipt_reasons,
        )
        _validate_receipt_source_catalog_questions(document, receipts)
        graph_topology_selection_namespace = receipt_namespace
        graph_topology_reason_selection = receipt_reasons
    graph_sources = _retained_graph_source_answers(
        root, rows, source_inventory,
        selection_namespace=(graph_topology_selection_namespace
                             if graph_topology_selection_namespace is not None
                             else document_policy_selection_namespace),
        reason_selection=(graph_topology_reason_selection
                          if graph_topology_reason_selection is not None
                          else document_policy_reason_selection),
    )
    for owner in graph_sources:
        catalog, ordinary_seal = _GRAPH_SOURCE_CATALOG_AUTHORITY[owner]
        ordinary = document[owner]
        if (ordinary.get("catalog") != catalog
                or _json_value_digest(ordinary["questions"]["GRAPH"]) != ordinary_seal):
            raise ValueError("GRAPH_TOPOLOGY_CATALOG_AUTHORITY_DIFFERS")
    closed_documentary_cells: set[tuple[str, str]] = set()
    if explanation_schema_actor_selected(rows):
        owner, kind = _EXPLANATION_SCHEMA_ACTOR_OWNER, _EXPLANATION_SCHEMA_ACTOR_KIND
        ordinary = document[owner]
        if (ordinary.get("catalog") != "tests_normative"
                or _json_value_digest(ordinary["questions"][kind])
                != "sha256:f493e2500cd604cb4662a922b04906b9f106b447ae953f722517247e825368af"):
            raise ValueError("PACKAGE_EXPLANATION_SCHEMA_ACTOR_CATALOG_AUTHORITY_CHANGED")
        schema_decision, _ = compile_explanation_schema_actor(
            root, rows, source_inventory, consequence_graph,
            explanation_schema_reason_selection,
        )
        document = {**document, owner: {**ordinary, "questions": {
            **ordinary["questions"], kind: {"status": schema_decision["status"], "reason": schema_decision["reason"]},
        }}}
        closed_documentary_cells.add((owner, kind))
    if component_index_schema_actor_selected(rows):
        owner, kind = _COMPONENT_INDEX_SCHEMA_ACTOR_OWNER, "ACTOR"
        ordinary = document[owner]
        if (ordinary.get("catalog") != "tests_normative"
                or _json_value_digest(ordinary["questions"][kind])
                != "sha256:28ddbfa8f62376a27178dfb317f38893f4a1f8eaefd13a9303b5a1768d2f0bca"):
            raise ValueError("PACKAGE_COMPONENT_INDEX_SCHEMA_ACTOR_CATALOG_AUTHORITY_CHANGED")
        schema_decision, _ = compile_component_index_schema_actor(
            root, rows, source_inventory, consequence_graph, component_index_schema_reason_selection,
        )
        document = {**document, owner: {**ordinary, "questions": {
            **ordinary["questions"], kind: {"status": schema_decision["status"], "reason": schema_decision["reason"]},
        }}}
        closed_documentary_cells.add((owner, kind))
    document, metadata_schema_cells = _registered_metadata_schema_admission(
        document, rows, root, source_inventory, consequence_graph, metadata_schema_reason_selection,
        selection_namespace=metadata_schema_selection_namespace,
    )
    closed_documentary_cells.update(metadata_schema_cells)
    if repository_overview_actor_reason_selection is not None:
        document, key = _registered_repository_overview_actor(
            document, rows, root, source_inventory, consequence_graph, repository_overview_actor_reason_selection,
        )
        closed_documentary_cells.add(key)
    for scope in repository_assets.document_policy_cohorts():
        if repository_assets.retained_document_policy_selected(rows, scope):
            keys = repository_assets.document_policy_role_keys(scope)
            if (any(document[owner].get("catalog") != repository_assets.document_policy_opening_catalog(scope)
                    for owner, _ in keys)
                    or _json_value_digest([[owner, kind, document[owner]["questions"][kind]] for owner, kind in keys])
                    != repository_assets.document_policy_opening_question_digest(scope)):
                raise ValueError("DOCUMENT_POLICY_CATALOG_AUTHORITY_CHANGED")
            compiled = repository_assets.compile_document_policy_denials(
                root, rows, source_inventory, consequence_graph, document_policy_reason_selection, scope=scope,
                selection_namespace=document_policy_selection_namespace,
            )
            for owner, decisions in compiled.items():
                ordinary = document[owner]
                updated = {kind: {"status": cell["status"], "reason": cell["reason"]} for kind, cell in decisions.items()}
                document = {**document, owner: {**ordinary, "questions": {**ordinary["questions"], **updated}}}
                closed_documentary_cells.update((owner, kind) for kind in decisions)
    enrolled_wire_denials = frozenset()
    wire_owners = {owner for owner, _ in _CURRENT_WIRE_ROLES.values()}
    if row_ids == (set(document) | wire_owners) and not (document.keys() & wire_owners):
        enrolled, enrolled_wire_denials = _current_wire_catalog(
            root, rows, source_inventory, consequence_graph,
        )
        document = {**document, **enrolled}
    document_ids = set(document)
    retention_keys = (
        frozenset()
        if documented_retention_keys is None
        else documented_retention_keys
    )
    if type(retention_keys) is not frozenset or any(
        type(key) is not tuple
        or len(key) != 2
        or type(key[0]) is not str
        or key[0] not in document_ids
        or type(key[1]) is not str
        or key[1] not in ORIGINAL_NON_OBJECT_KINDS
        for key in retention_keys
    ):
        raise ValueError("PACKAGE_ORIGINAL_KIND_DOCUMENTED_RETENTION_INVALID")
    if row_ids != document_ids:
        missing = sorted(document_ids - row_ids)
        extra = sorted(row_ids - document_ids)
        object_id = missing[0] if missing else extra[0]
        mismatch = "MISSING" if missing else "EXTRA"
        return _unknown_admission_closure(
            "PACKAGE_ORIGINAL_KIND_CATALOG_OBJECT_DENOMINATOR_"
            + mismatch
            + ":"
            + object_id,
            focus={"object_id": object_id, "kind": ORIGINAL_NON_OBJECT_KINDS[0]},
        )
    unresolved: list[dict[str, str]] = []
    reasons: list[str] = []
    details: list[str | None] = []
    conflicts: list[dict[str, str]] = []
    blocker_counts: Counter[str] = Counter()
    closures: dict[tuple[str, ...], str | None] = {}
    decided_count = 0
    documented_retention_applied_count = 0
    for object_id in document:
        row = rows.get(object_id)
        owned_paths = _document_owned_paths(document[object_id])
        classification = row.get("classification") if isinstance(row, Mapping) else None
        for kind in ORIGINAL_NON_OBJECT_KINDS:
            decision = (
                classification.get(kind)
                if isinstance(classification, Mapping)
                else None
            )
            expected_status = document[object_id]["questions"][kind].get("status")
            blocker = _decision_binding_blocker(row, decision, source_inventory)
            binding_blocker = blocker
            detail: str | None = None
            if (
                blocker is None
                and isinstance(decision, Mapping)
                and decision["status"] == DOES_NOT_APPLY
            ):
                refusal = _does_not_apply_refusal(
                    root, decision, owned_paths, source_inventory, closures
                )
                schema_effect_bound = (
                    (object_id, kind) in closed_documentary_cells
                    and refusal == ("DECISION_UNRESOLVED", "DOES_NOT_APPLY_EFFECT_BOUNDARY_UNCLOSED")
                )
                wire_effect_bound = (
                    (object_id, kind) in enrolled_wire_denials
                    and refusal == ("DECISION_UNRESOLVED", "DOES_NOT_APPLY_DENOMINATOR_INCOMPLETE")
                )
                if refusal is not None and not (schema_effect_bound or wire_effect_bound):
                    blocker, detail = refusal
            retained_open = (
                (object_id, kind) in retention_keys
                and isinstance(decision, Mapping)
                and decision.get("status") == "UNRESOLVED"
                and type(decision.get("reason")) is str
                and bool(decision["reason"].strip())
                and decision.get("evidence") == []
            )
            retained_denial = (
                (object_id, kind) in retention_keys
                and isinstance(decision, Mapping)
                and decision.get("status") == DOES_NOT_APPLY
                and binding_blocker is None
                and blocker == "DECISION_UNRESOLVED"
                and detail is not None
            )
            if blocker is not None and (retained_open or retained_denial):
                blocker = None
                detail = None
                documented_retention_applied_count += 1
            if blocker is None:
                decided_count += 1
            else:
                unresolved.append({"object_id": object_id, "kind": kind})
                reasons.append(blocker)
                details.append(detail)
                if detail is not None:
                    blocker_counts[detail] += 1
                    if expected_status == "UNRESOLVED":
                        blocker_counts[_VALIDATED_UNRESOLVED_BLOCKER] += 1
            actual_status = (
                decision.get("status") if isinstance(decision, Mapping) else None
            )
            if (
                expected_status in {APPLIES, DOES_NOT_APPLY}
                and actual_status in {APPLIES, DOES_NOT_APPLY}
                and actual_status != expected_status
            ):
                conflicts.append(
                    {
                        "object_id": object_id,
                        "kind": kind,
                        "expected_status": expected_status,
                        "actual_status": actual_status,
                    }
                )
    first = unresolved[0] if unresolved else None
    first_conflict = conflicts[0] if conflicts else None
    diagnostic = (
        "PACKAGE_ORIGINAL_KIND_CATALOG_CONFLICT:"
        + first_conflict["object_id"]
        + ":"
        + first_conflict["kind"]
        if first_conflict is not None
        else None
        if first is None
        else "PACKAGE_ORIGINAL_KIND_CATALOG_UNRESOLVED:"
        + first["object_id"]
        + ":"
        + first["kind"]
    )
    return {
        "status": "FAIL" if conflicts else "UNKNOWN" if unresolved else "PASS",
        "question_count": len(document) * len(ORIGINAL_NON_OBJECT_KINDS),
        "decided_count": decided_count,
        "unresolved_count": len(unresolved),
        "unresolved": unresolved,
        "next_unresolved": first,
        "conflict_count": len(conflicts),
        "conflicts": conflicts,
        "next_conflict": first_conflict,
        "diagnostic": diagnostic,
        "source_inventory_bound": source_inventory is not None,
        "documented_retention_selected_count": len(retention_keys),
        "documented_retention_applied_count": documented_retention_applied_count,
        "documented_retention_digest": _value_digest(sorted(retention_keys)),
        "denominator_first": (
            None
            if not document
            else {
                "object_id": next(iter(document)),
                "kind": ORIGINAL_NON_OBJECT_KINDS[0],
            }
        ),
        "blocker_counts": dict(sorted(blocker_counts.items())),
        **bounded_unresolved_summary(unresolved, reasons, details),
    }

__all__ = [
    "FULL_PROFILE_BOUNDARY",
    "FULL_PROFILE_ID",
    "FULL_PROFILE_REVISION",
    "ORIGINAL_KIND_QUESTION_DENOMINATOR",
    "UNRESOLVED_SAMPLE_LIMIT",
    "admission_closure_report",
    "apply_partial_profiles",
    "bounded_unresolved_summary",
    "catalog_evidence_report",
    "full_closure_profile",
    "partial_profiles",
    "review_document",
    "unresolved_cells",
    "unresolved_questions",
    "validate_catalog_evidence",
    "validated_review_document",
]
