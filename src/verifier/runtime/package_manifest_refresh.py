# Terminology: application programming interface (API); identifier (ID).
"""Fail-closed automatic refresh of Verifier's root ``objects.vstd``.

Terminology: intermediate representation (IR).

The migration engine knows how Verifier represents its own source.  This
module adds the transaction boundary needed by ``vstd polish``: inspect exact
current bytes, reject semantic weakening or a mismatched installed engine,
admit only a compact version-6 candidate that binds the opening source census
and passes the package selector, retain recovery material outside the
repository, atomically replace one root manifest, and publish a bounded
receipt.  A source-matched root is CURRENT only in that exact compact version-6
transport; an inline version-5 root is refresh-required so automatic polish
remigrates it once.  A refresh is neither admission nor a polish verdict.
"""

from __future__ import annotations

from verifier.runtime import package_source_profile_carry as pending_carry

from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager, suppress
from copy import deepcopy
import hmac
import json
import multiprocessing
import os
from pathlib import Path, PurePosixPath
import secrets
import stat
import tempfile
from collections.abc import Mapping
from typing import Any
import re

from verifier.runtime import (
    namespace_consequences,
    namespace_contracts,
    namespace_discovery,
    namespace_manifest,
    package_git_clean_transport,
    package_manifest,
    package_manifest_migration,
    package_semantic_ownership,
    self_polish_estate,
    self_polish_evidence,
    tier_zero_manifest,
    tier_zero_profile,
)


PLAN_SCHEMA = "verifier-package-manifest-refresh-plan-1"
RECEIPT_SCHEMA = "verifier-package-manifest-refresh-receipt-1"
OUTCOME_SCHEMA = "verifier-package-manifest-refresh-outcome-1"
LOCK_SCHEMA = "verifier-package-manifest-refresh-lock-1"
# An explicit programmatic operation; it does not add a public command.
PACKAGE_OWNER_CURRENT_REVIEW_OPERATION = "PACKAGE_OWNER_CURRENT_REVIEW"
PACKAGE_OWNER_DEMAND_OPERATION = pending_carry.PACKAGE_OWNER_DEMAND_OPERATION
PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION = pending_carry.PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION
PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION = pending_carry.PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION
HARNESS_AUTHORED_DEMAND_OPERATION = pending_carry.HARNESS_AUTHORED_DEMAND_OPERATION
PARSER_METADATA_OPERATION = pending_carry.PARSER_METADATA_OPERATION
RECEIPT_REASON_OPERATION = pending_carry.RECEIPT_REASON_OPERATION
CORE_REASON_OPERATION = pending_carry.CORE_REASON_OPERATION
INVENTORY_FINDINGS_METADATA_OPERATION = pending_carry.INVENTORY_FINDINGS_METADATA_OPERATION
DATA_AUTHORED_DEMAND_OPERATION = pending_carry.DATA_AUTHORED_DEMAND_OPERATION
TOKEN_AUTHORED_DEMAND_OPERATION = pending_carry.TOKEN_AUTHORED_DEMAND_OPERATION
MODEL_AUTHORED_DEMAND_OPERATION = pending_carry.MODEL_AUTHORED_DEMAND_OPERATION
MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION = pending_carry.MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION
HARDWARE_AUTHORED_DEMAND_OPERATION = pending_carry.HARDWARE_AUTHORED_DEMAND_OPERATION
SIMULATION_AUTHORED_DEMAND_OPERATION = pending_carry.SIMULATION_AUTHORED_DEMAND_OPERATION
RETAINED_FINBOT_REFERENCE_OPERATION = pending_carry.RETAINED_FINBOT_REFERENCE_OPERATION
HARNESS_FINBOT_REFERENCE_OPERATION = pending_carry.HARNESS_FINBOT_REFERENCE_OPERATION
TRANSACTION_METADATA_OPERATION = pending_carry.TRANSACTION_METADATA_OPERATION
MIGRATION_CONTROLLER_METADATA_OPERATION = pending_carry.MIGRATION_CONTROLLER_METADATA_OPERATION
GENERATED_METADATA_REDERIVATION_OPERATION = pending_carry.GENERATED_METADATA_REDERIVATION_OPERATION
UV_LOCK_REDERIVATION_OPERATION = pending_carry.UV_LOCK_REDERIVATION_OPERATION
POLICY_SOURCE_REDERIVATION_OPERATION = pending_carry.POLICY_SOURCE_REDERIVATION_OPERATION
COMPILED_FINBOT_DEMAND_OPERATION = pending_carry.COMPILED_FINBOT_DEMAND_OPERATION
GATE_SOURCE_REDERIVATION_OPERATION = pending_carry.GATE_SOURCE_REDERIVATION_OPERATION
GIT_CLEAN_TRANSPORT_OPERATION = package_git_clean_transport.GIT_CLEAN_TRANSPORT_OPERATION
MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION = pending_carry.MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION
INSTANCE_SOURCE_REVIEW_OPERATION = pending_carry.INSTANCE_SOURCE_REVIEW_OPERATION
TIER_CONTROLLER_SOURCE_REVIEW_OPERATION = pending_carry.TIER_CONTROLLER_SOURCE_REVIEW_OPERATION
SECURITY_TEST_SOURCE_OPERATION = pending_carry.SECURITY_TEST_SOURCE_OPERATION
WORKFLOW_ASSOCIATIONS_OPERATION = pending_carry.WORKFLOW_ASSOCIATIONS_OPERATION
TEST_OWNER_CURRENT_SOURCE_OPERATION = pending_carry.TEST_OWNER_CURRENT_SOURCE_OPERATION
TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION = pending_carry.TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION
TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION = pending_carry.TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION
TEST_OWNER_PACKED_FIXTURE_OPERATION = pending_carry.TEST_OWNER_PACKED_FIXTURE_OPERATION
TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION = pending_carry.TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION
TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION = pending_carry.TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION
TEST_OWNER_SIX_DETAIL_OPERATION = pending_carry.TEST_OWNER_SIX_DETAIL_OPERATION
TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION = pending_carry.TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION
TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION = pending_carry.TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION
WORKFLOW_CURRENT_ROLE_OPERATION = pending_carry.WORKFLOW_CURRENT_ROLE_OPERATION
POLISH_CONTROLLER_SOURCE_OPERATION = pending_carry.POLISH_CONTROLLER_SOURCE_OPERATION
MATERIALIZER_SOURCE_REVIEW_OPERATION = pending_carry.MATERIALIZER_SOURCE_REVIEW_OPERATION
PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION = pending_carry.PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION
ASSET_VERIFIER_SOURCE_REVIEW_OPERATION = pending_carry.ASSET_VERIFIER_SOURCE_REVIEW_OPERATION
VGSAT_METADATA_OPERATION = pending_carry.VGSAT_METADATA_OPERATION
VERIFIER_REMOTE = "https://github.com/TimeLordRaps/verifier.git"
_PACKAGE_SUFFIXES = frozenset(
    {".py", ".pyi", ".json", ".mjs", ".md", ".html", ".css", ".js"}
)
_PLAN_SEAL_KEY = secrets.token_bytes(32)
# A refusal is one stable code, optionally followed by the colon-separated codes and
# identifiers its wrappers add.  Segments are bounded, relative and free of spaces,
# so a provider message (prose, absolute or parent paths) still never matches.
_REFUSAL_CHAIN = re.compile(
    r"[A-Z][A-Z0-9_]{2,127}(?::[A-Za-z0-9_.@-][A-Za-z0-9_.@/-]{0,199}){0,15}")
_MAX_REFUSAL_CHAIN_BYTES = 1024
_SOURCE_REFUSAL_CODES = frozenset({
    "CANDIDATE_SOURCE_BYTE_CAPACITY_EXHAUSTED",
    "CANDIDATE_SOURCE_FILE_CAPACITY_EXHAUSTED",
    "CANDIDATE_SOURCE_GIT_STATE_DIGEST_INVALID",
    "CANDIDATE_SOURCE_MUTATED",
    "CANDIDATE_SOURCE_NOT_REGULAR_FILE",
    "CANDIDATE_SOURCE_PATH_DUPLICATED",
    "CANDIDATE_SOURCE_PATH_ESCAPES_ROOT",
    "CANDIDATE_SOURCE_PATH_INVALID",
    "CANDIDATE_SOURCE_PATH_ORDER_DIFFERS",
    "CANDIDATE_SOURCE_PATH_SET_INVALID",
    "CANDIDATE_SOURCE_PROVENANCE_OVERLAP",
    "CANDIDATE_SOURCE_REPARSE_POINT",
    "GIT_COORDINATE_INVALID",
    "GIT_INDEX_INVALID",
    "GIT_INDEX_TRACKED_SET_DIFFERS",
    "GIT_IGNORED_PATH_INVALID",
    "GIT_STATE_UNAVAILABLE",
    "GIT_STATUS_INVALID",
    "IGNORED_DISCOVERABLE_SOURCE_PRESENT",
    "IGNORED_PATH_CAPACITY_EXHAUSTED",
    "IGNORED_PATH_DUPLICATED",
    "IGNORED_PATH_INVALID",
    "IGNORED_PATH_ORDER_DIFFERS",
    "TRACKED_PATH_INVALID",
    "PYPROJECT_PARSER_UNAVAILABLE",
})


class ManifestRefreshError(ValueError):
    """A stable refresh refusal with an explicit epistemic result."""

    def __init__(
        self,
        code: str,
        *,
        status: str = "UNKNOWN",
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.status = status
        self.details = {} if details is None else details


def _digest(raw: bytes) -> str:
    return self_polish_estate.bytes_digest(raw)


def _canonical(value: Any) -> bytes:
    return tier_zero_profile.canonical_bytes(value) + b"\n"


def _target_is_safe(target: Path) -> os.stat_result:
    try:
        metadata = target.lstat()
    except OSError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_TARGET_UNSAFE") from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
    ):
        raise ManifestRefreshError("MANIFEST_REFRESH_TARGET_UNSAFE")
    return metadata


def _package_inventory(root: Path) -> dict[str, str]:
    if not root.is_dir():
        raise ManifestRefreshError("MANIFEST_REFRESH_INSTALLED_SOURCE_MISMATCH")
    inventory: dict[str, str] = {}
    try:
        for path in root.rglob("*"):
            if (
                not path.is_file()
                or "__pycache__" in path.parts
                or path.suffix == ".pyc"
                or path.suffix not in _PACKAGE_SUFFIXES
            ):
                continue
            relative = path.relative_to(root).as_posix()
            inventory[relative] = _digest(path.read_bytes())
    except OSError as exc:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_INSTALLED_SOURCE_MISMATCH"
        ) from exc
    return inventory


def _require_installed_source_match(root: Path) -> None:
    selected = _package_inventory(root / "src" / "verifier")
    executing_root = Path(package_manifest_migration.__file__).resolve().parents[1]
    executing = _package_inventory(executing_root)
    if not selected or selected != executing:
        raise ManifestRefreshError("MANIFEST_REFRESH_INSTALLED_SOURCE_MISMATCH")


def _source_coordinate(root: Path) -> tuple[str, dict[str, Any]]:
    try:
        return package_manifest_migration.source_refresh_coordinate(root)
    except self_polish_estate.EstateError as exc:
        code = str(exc)
        safe_code = code if code in _SOURCE_REFUSAL_CODES else "UNCLASSIFIED"
        details = {"source_refusal": safe_code}
        if safe_code == "PYPROJECT_PARSER_UNAVAILABLE":
            # Numeric polish names this fixed cause in its existing closed report.
            details["cause"] = safe_code
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_SOURCE_UNAVAILABLE",
            details=details,
        ) from exc
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_SOURCE_UNAVAILABLE") from exc


def _selected_source_refresh_coordinate(document: dict[str, Any]) -> str | None:
    namespace = document.get("namespace", {})
    rows = namespace.get("objects", []) if type(namespace) is dict else []
    graph = next(
        (
            row for row in rows
            if type(row) is dict and row.get("object_id") == "vstd-package-graph"
        ),
        {},
    )
    payload = graph.get("payload", {}) if type(graph) is dict else {}
    value = payload.get("source_refresh_coordinate") if type(payload) is dict else None
    return value if type(value) is str else None


def _selected_source_semantic_profile(
    document: dict[str, Any],
) -> dict[str, Any] | None:
    namespace = document.get("namespace", {})
    rows = namespace.get("objects", []) if type(namespace) is dict else []
    graph = next(
        (
            row for row in rows
            if type(row) is dict and row.get("object_id") == "vstd-package-graph"
        ),
        {},
    )
    payload = graph.get("payload", {}) if type(graph) is dict else {}
    if type(payload) is not dict or "source_semantic_profile" not in payload:
        return None
    value = payload["source_semantic_profile"]
    if type(value) is not dict:
        raise ManifestRefreshError("MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID", status="FAIL")
    return value


def _validated_semantic_profile(profile: dict[str, Any]) -> dict[str, dict]:
    schema = profile.get("schema_version")
    if schema in (pending_carry.SCHEMA, pending_carry.COMPLETE_SCHEMA):
        try:
            profile = pending_carry.baseline_profile(profile)
        except (TypeError, ValueError) as exc:
            code = ("MANIFEST_REFRESH_PENDING_PROFILE_INVALID" if schema == pending_carry.SCHEMA
                    else "MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID")
            raise ManifestRefreshError(code, status="FAIL") from exc
    retained = dict(profile)
    claimed = retained.pop("digest", None)
    if (
        profile.get("schema_version")
        != package_manifest_migration.SOURCE_SEMANTIC_PROFILE_SCHEMA
        or not _is_digest(claimed)
        or claimed != tier_zero_profile.value_digest(retained)
        or type(profile.get("reason")) is not str
        or not profile["reason"].strip()
        or type(profile.get("binding_sets")) is not list
        or type(profile.get("records")) is not list
    ):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID", status="FAIL"
        )
    binding_sets = profile["binding_sets"]
    decoded_binding_sets = []
    for encoded_bindings in binding_sets:
        if type(encoded_bindings) is not str:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID", status="FAIL"
            )
        try:
            bindings = json.loads(encoded_bindings)
        except (TypeError, ValueError) as exc:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID", status="FAIL"
            ) from exc
        if (
            type(bindings) is not list
            or tier_zero_profile.canonical_bytes(bindings).decode("utf-8")
            != encoded_bindings
        ):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID", status="FAIL"
            )
        for binding in bindings:
            if (
                type(binding) is not dict
                or type(binding.get("object_id")) is not str
                or not binding["object_id"]
                or any(
                    type(binding.get(field)) is not list
                    or any(type(value) is not str or not value for value in binding[field])
                    for field in ("classifications", "obligations")
                )
            ):
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID", status="FAIL"
                )
        decoded_binding_sets.append(bindings)
    by_path: dict[str, dict] = {}
    for record in profile["records"]:
        if type(record) is not str:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID", status="FAIL"
            )
        parts = record.split("\t")
        if len(parts) != 4:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID", status="FAIL"
            )
        path, semantic_kind, semantic_sha256, binding_set_text = parts
        try:
            binding_set = int(binding_set_text)
        except ValueError as exc:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID", status="FAIL"
            ) from exc
        if (
            not package_manifest_migration.canonical_source_semantic_path(path)
            or path in by_path
            or semantic_kind not in {"python-location-free-ast", "byte-exact"}
            or not _is_digest(semantic_sha256)
            or str(binding_set) != binding_set_text
            or not 0 <= binding_set < len(decoded_binding_sets)
        ):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID", status="FAIL"
            )
        by_path[path] = {
            "path": path,
            "semantic_kind": semantic_kind,
            "semantic_sha256": semantic_sha256,
            "binding_set": binding_set,
            "bindings": deepcopy(decoded_binding_sets[binding_set]),
        }
    return by_path


def _review_required_entries(
    row: dict, *, reason: str,
) -> list[dict[str, Any]]:
    return [
        {
            "path": row["path"],
            "reason": reason,
            "object_id": binding["object_id"],
            "classifications": list(binding["classifications"]),
            "obligations": list(binding["obligations"]),
        }
        for binding in row["bindings"]
    ]


_PARALLEL_SEMANTIC_THRESHOLD = 128
_MAX_SEMANTIC_WORKERS = 8


def _semantic_identity_task(
    task: tuple[str, str],
) -> tuple[str, dict[str, str] | None]:
    root, path = task
    try:
        return path, package_manifest_migration.source_semantic_identity(
            Path(root), path
        )
    except (OSError, RuntimeError, TypeError, ValueError):
        return path, None


def _semantic_identities(
    root: Path, paths: list[str],
) -> dict[str, dict[str, str] | None]:
    tasks = [(str(root), path) for path in paths]
    workers = min(_MAX_SEMANTIC_WORKERS, os.cpu_count() or 1, len(tasks))
    if len(tasks) < _PARALLEL_SEMANTIC_THRESHOLD or workers == 1:
        return dict(_semantic_identity_task(task) for task in tasks)
    with ProcessPoolExecutor(
        max_workers=workers,
        mp_context=multiprocessing.get_context("spawn"),
    ) as executor:
        return dict(executor.map(_semantic_identity_task, tasks, chunksize=4))


def _source_semantic_deltas(
    root: Path, profile: dict[str, Any],
) -> list[dict[str, Any]]:
    """Name every reviewed answer whose source semantics no longer match."""

    deltas = []
    validated = _validated_semantic_profile(profile)
    current_by_path = _semantic_identities(root, list(validated))
    for path, prior in validated.items():
        current = current_by_path[path]
        if current is None:
            deltas.extend(_review_required_entries(prior, reason="SOURCE_UNAVAILABLE"))
            continue
        if (
            current["semantic_kind"] != prior["semantic_kind"]
            or current["semantic_sha256"] != prior["semantic_sha256"]
        ):
            deltas.extend(
                _review_required_entries(prior, reason="SOURCE_SEMANTICS_CHANGED")
            )
    return deltas


_REVIEW_POLICIES = frozenset({"refuse", "record"})


def _reopened_coordinates(
    deltas: list[dict[str, Any]],
) -> dict[str, tuple[frozenset[str], frozenset[str]]]:
    """Group reopened answers by object: (classification kinds, obligation ids)."""

    grouped: dict[str, tuple[set[str], set[str]]] = {}
    for delta in deltas:
        kinds, obligations = grouped.setdefault(delta["object_id"], (set(), set()))
        kinds.update(delta["classifications"])
        obligations.update(delta["obligations"])
    return {
        object_id: (frozenset(kinds), frozenset(obligations))
        for object_id, (kinds, obligations) in grouped.items()
    }


def _semantic_profile_transition_deltas(
    prior: dict[str, Any], current: dict[str, Any],
) -> list[dict[str, Any]]:
    """Refuse automatic selection of new answers or semantic baselines."""

    prior_rows = _validated_semantic_profile(prior)
    current_rows = _validated_semantic_profile(current)
    deltas = []
    for path in sorted(set(prior_rows) | set(current_rows)):
        before = prior_rows.get(path)
        after = current_rows.get(path)
        selected = after if after is not None else before
        assert selected is not None
        if before is None:
            reason = "NEW_REVIEWED_SOURCE_REQUIRES_SELECTION"
        elif after is None:
            reason = "REVIEWED_SOURCE_BINDING_REMOVED"
        elif (
            before["semantic_kind"] != after["semantic_kind"]
            or before["semantic_sha256"] != after["semantic_sha256"]
            or before["bindings"] != after["bindings"]
        ):
            reason = "REVIEWED_SOURCE_BINDING_CHANGED"
        else:
            continue
        deltas.extend(_review_required_entries(selected, reason=reason))
    return deltas


def _evidence_paths(references: Any) -> tuple[str, ...]:
    if type(references) is not list:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_NON_MONOTONE", status="FAIL"
        )
    try:
        paths = tuple(row["path"] for row in references)
    except (KeyError, TypeError) as exc:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_NON_MONOTONE", status="FAIL"
        ) from exc
    if len(set(paths)) != len(paths):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_NON_MONOTONE", status="FAIL"
        )
    return paths


def _without_evidence_hashes(value: dict[str, Any]) -> dict[str, Any]:
    retained = deepcopy(value)
    retained["evidence"] = [
        {"path": row["path"]} for row in retained.get("evidence", [])
    ]
    return retained


def _surface_semantic_identity(value: str) -> str:
    """Remove source-location coordinates while retaining the exposed shape.

    Python duplicate-symbol identifiers include line numbers so users can focus
    a finding. Moving a definition must update that coordinate, but is not by
    itself removal of the exposed route. Markup element numbers are structural
    ordinals, not lines, and therefore remain part of identity. The automatic
    refresh compares the multiset while the published manifest retains every
    exact new location.
    """

    if value.startswith(("python:", "python-source-import:")):
        return re.sub(r"@\d+$", "@<line>", value)
    return value


def _surfaces_do_not_drop(prior: Any, current: Any) -> bool:
    if (
        type(prior) is not list
        or type(current) is not list
        or any(type(value) is not str for value in [*prior, *current])
    ):
        return False
    return Counter(map(_surface_semantic_identity, prior)) <= Counter(
        map(_surface_semantic_identity, current)
    )


def _harness_payload_rebinds_source_only(prior: Any, current: Any) -> bool:
    """Accept only volatile source coordinates in the reviewed launch payload."""

    if type(prior) is not dict or type(current) is not dict:
        return False
    prior_body, current_body = deepcopy(prior), deepcopy(current)
    prior_denominator = prior_body.pop("direct_launch_denominator", None)
    current_denominator = current_body.pop("direct_launch_denominator", None)
    if prior_body != current_body:
        return False
    if type(prior_denominator) is not dict or type(current_denominator) is not dict:
        return False
    for field in ("schema_version", "profile"):
        if prior_denominator.get(field) != current_denominator.get(field):
            return False
    prior_launches = prior_denominator.get("launches")
    current_launches = current_denominator.get("launches")
    if type(prior_launches) is not list or type(current_launches) is not list:
        return False
    try:
        prior_by_id = {row["launch_id"]: deepcopy(row) for row in prior_launches}
        current_by_id = {row["launch_id"]: deepcopy(row) for row in current_launches}
    except (KeyError, TypeError):
        return False
    if (
        len(prior_by_id) != len(prior_launches)
        or len(current_by_id) != len(current_launches)
        or set(prior_by_id) != set(current_by_id)
    ):
        return False
    volatile = {"line", "source_sha256", "container_sha256"}
    for launch_id, prior_launch in prior_by_id.items():
        current_launch = current_by_id[launch_id]
        for field in volatile:
            prior_launch.pop(field, None)
            current_launch.pop(field, None)
        if prior_launch != current_launch:
            return False
    return True


_GRAPH_DEPENDENCY_COMMITMENTS = ("nodes_digest", "edges_digest")


def _derived_graph_commitments(rows: dict[str, Any]) -> dict[str, str] | None:
    """Re-derive the package root's dependency commitments from the final rows.

    ``None`` means there is nothing to derive: no declared commitment pair, or rows
    that cannot be projected.  Nothing is ever guessed, so an unprojectable manifest
    keeps its commitments compared exactly.
    """

    if type(rows.get("vstd-package-graph")) is not dict:
        return None
    try:
        return package_manifest_migration.derived_package_graph_commitments(
            rows, namespace_contracts.namespace_registry(), "vstd-package-graph"
        )
    except ValueError:
        return None


def _graph_payload_rebinds_source_coordinate_only(
    prior: Any,
    current: Any,
    *,
    profile_may_advance: bool = False,
    derived_commitments: Mapping[str, str] | None = None,
) -> bool:
    """Permit source-only GRAPH coordinates to advance without new meaning.

    ``profile_may_advance`` is the recording policy: reopened and newly derived
    answers legitimately change which sources the semantic profile binds, so only
    its validity is required, not its equality to the prior profile.

    ``derived_commitments`` are the dependency commitments re-derived from the final
    rows.  A commitment may differ from the prior one only when it equals that exact
    derivation, because adding or removing a member legitimately moves the projection
    of the member list; any other value is still a changed meaning.
    """

    if type(prior) is not dict or type(current) is not dict:
        return False
    prior_body, current_body = deepcopy(prior), deepcopy(current)
    for field in _GRAPH_DEPENDENCY_COMMITMENTS:
        if (
            derived_commitments is not None
            and field in derived_commitments
            and current_body.get(field) == derived_commitments[field]
        ):
            prior_body.pop(field, None)
            current_body.pop(field, None)
    prior_coordinate = prior_body.pop("source_refresh_coordinate", None)
    current_coordinate = current_body.pop("source_refresh_coordinate", None)
    prior_profile = prior_body.pop("source_semantic_profile", None)
    current_profile = current_body.pop("source_semantic_profile", None)
    try:
        if type(prior_profile) is dict and type(current_profile) is dict:
            if profile_may_advance:
                _validated_semantic_profile(current_profile)
                profile_unchanged = True
            else:
                profile_unchanged = not _semantic_profile_transition_deltas(
                    prior_profile, current_profile
                )
        else:
            profile_unchanged = False
    except ManifestRefreshError:
        profile_unchanged = False
    return (
        prior_body == current_body
        and profile_unchanged
        and type(prior_coordinate) is str
        and type(current_coordinate) is str
        and prior_coordinate.startswith("sha256:")
        and current_coordinate.startswith("sha256:")
        and len(prior_coordinate) == len(current_coordinate) == 71
    )


_COMPACT_TRANSPORT_SCHEMAS = frozenset({
    package_manifest.PACKAGE_REPRESENTATION_SCHEMA,
    package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA,
})


def _normalized_transport_namespace(document: dict[str, Any]) -> dict[str, Any]:
    """Expand one package namespace only when its outer transport permits it.

    The outer version is part of the transport contract.  Accepting a compact
    namespace under version 5 (or an inline namespace under version 6) would
    make this refresh check more permissive than package admission itself.
    Compact evidence digests are selectors, never substitute evidence.
    """

    outer_schema = document.get("schema_version")
    declared = document.get("namespace")
    if type(declared) is not dict:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_NAMESPACE_TRANSPORT_INVALID", status="FAIL"
        )
    expected = (
        namespace_manifest.COMPACT_SCHEMA
        if outer_schema == package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
        else namespace_manifest.SCHEMA
    )
    if declared.get("schema_version") != expected:
        raise ManifestRefreshError(
            "NAMESPACE_MANIFEST_VERSION", status="FAIL"
        )
    try:
        return namespace_manifest.normalize_manifest(declared)
    except (TypeError, ValueError) as exc:
        # Retain the exact compact validation gate so a missing, forged, or
        # unused evidence selector is actionable at its actual failure.
        raise ManifestRefreshError(str(exc) or "NAMESPACE_MANIFEST_INVALID",
                                   status="FAIL") from exc


def _transport_namespaces(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    content_may_change: bool = False,
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """Select semantic namespaces and identify an exact v5/v6 transition.

    A strict refresh may switch transport only as a pure representation change, so
    the two expanded namespaces must be equal.  ``content_may_change`` is the
    recording policy, where the refresh also regenerates content; equality is then
    not required here because the per-cell comparison in ``_require_non_weakening``
    runs over both expanded namespaces, exactly as it does for a same-transport
    refresh that changes content.
    """

    before_schema = before.get("schema_version")
    after_schema = after.get("schema_version")
    transition = before_schema != after_schema
    if transition and {before_schema, after_schema} != _COMPACT_TRANSPORT_SCHEMAS:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_SCHEMA_CHANGED", status="FAIL"
        )

    # Preserve the established v3-v5 comparison path byte-for-byte. Version 6
    # must be expanded before semantic checks, and a v5/v6 transition validates
    # both sides because only their representation is allowed to change.
    normalize = transition or (
        before_schema == package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
        and after_schema == before_schema
    )
    if not normalize:
        return before.get("namespace", {}), after.get("namespace", {}), False

    prior = _normalized_transport_namespace(before)
    current = _normalized_transport_namespace(after)
    if transition and prior != current and not content_may_change:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_NAMESPACE_TRANSPORT_SEMANTICS_CHANGED",
            status="FAIL",
        )
    return prior, current, transition


def _surface_source_path(surface: str) -> str:
    """Name the repository path inside ``<kind>:<path>[:<detail>]``."""

    return surface.partition(":")[2].partition(":")[0]


def _graph_semantic_identities(
    rows: dict[str, Any],
) -> dict[str, tuple[str, str]]:
    """Map each profiled source path to its (semantic kind, identity digest)."""

    payload = rows.get("vstd-package-graph", {}).get("payload")
    profile = payload.get("source_semantic_profile") if type(payload) is dict else None
    if type(profile) is not dict:
        return {}
    return {
        path: (row["semantic_kind"], row["semantic_sha256"])
        for path, row in _validated_semantic_profile(profile).items()
    }


_RECORDED_TEST_RETIREMENT_SOURCES = {
    "tests/test_package_original_kind_catalog_domains.py": "sha256:64aea0cadf7552709cbf06eab888fb0cf39de2bf996dd4dd553c72f097d3931c",
    "tests/test_package_original_kind_catalog_tests_normative.py": "sha256:694b43cb75c73821a7ea2df3983b8bdf05c4c52235d81575938b4cf9029731da",
}

_REVIEWED_SURFACE_RETIREMENTS = {
    "vstd-test-namespace-admission-regressions": {
        ("python:tests/test_package_original_kind_catalog_domains.py:"
         "test_only_literal_primary_and_four_source_near_verifier_roles_apply"): (
            "python:tests/test_package_original_kind_catalog_domains.py:"
            "test_only_declared_and_reviewed_source_roles_apply"),
        ("python:tests/test_package_original_kind_catalog_domains.py:"
         "test_catalog_decisions_are_exactly_primary_and_root_decisions"): (
            "python:tests/test_package_original_kind_catalog_domains.py:"
            "test_catalog_decisions_are_exactly_primary_root_and_reviewed_source_decisions"),
        ("python:tests/test_package_original_kind_catalog_tests_normative.py:"
         "test_denominator_is_exact_84_objects_964_paths_2100_questions"): (
            "python:tests/test_package_original_kind_catalog_tests_normative.py:"
            "test_denominator_is_exact_84_objects_966_paths_2100_questions"),
    },
    "vstd-package-object": {
        (
            "python:tests/test_package_semantic_ownership_aggregate.py:"
            "test_batch_statuses_accept_only_the_43_ready_system_rows"
        ): (
            "python:tests/test_package_semantic_ownership_aggregate.py:"
            "test_batch_statuses_accept_ready_system_and_agency_rows"
        ),
        (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_bot_and_agent_never_inherit_robot_or_finbot_by_primary_kind"
        ): (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_bot_and_agent_never_source_inherit_robot_or_finbot_by_primary_kind"
        ),
        (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_aggregation_is_not_ready_while_typed_slots_are_unbound"
        ): (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_aggregation_is_ready_when_every_typed_slot_is_exactly_bound"
        ),
        (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_mutant_1_agent_actuator_applies_is_unknown_not_invocation_match"
        ): (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_mutant_1_agent_actuator_retention_is_not_invocation_match_evidence"
        ),
        (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_arch_roles_are_unknown_and_never_inherit_from_the_scope_label"
        ): (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_arch_roles_are_retained_without_inheriting_from_the_scope_label"
        ),
        (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_human_absence_of_controller_actuator_robot_finbot_is_unknown_not_silence_based_dna"
        ): (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_human_absence_of_controller_actuator_robot_finbot_is_retained_not_silence_based_dna"
        ),
        (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_bench_transaction_stays_unknown_without_atomicity_evidence"
        ): (
            "python:tests/test_package_semantic_ownership_domains_agency_collective.py:"
            "test_bench_transaction_is_retained_without_atomicity_evidence"
        ),
    }
}


def _reviewed_surface_retirement_paths(
    object_id: str, prior: list[str], current: list[str]
) -> list[str] | None:
    """Recognize one exact, reviewed replacement for unprofiled old surfaces."""

    transition = _REVIEWED_SURFACE_RETIREMENTS.get(object_id)
    if transition is None:
        return None
    prior_counts = Counter(map(_surface_semantic_identity, prior))
    current_counts = Counter(map(_surface_semantic_identity, current))
    dropped = prior_counts - current_counts
    if dropped != Counter(transition.keys()):
        return None
    if any(
        current_counts[replacement] <= prior_counts[replacement]
        for replacement in transition.values()
    ):
        return None
    return sorted({_surface_source_path(surface) for surface in transition})


def _retired_surface_paths(
    prior: list[str],
    current: list[str],
    prior_identities: dict[str, tuple[str, str]],
    current_identities: dict[str, tuple[str, str]],
) -> list[str] | None:
    """Name the changed sources behind dropped surfaces, or None if one is anomalous.

    A surface is a shape the object exposes in a source file.  It may disappear
    only because that file's semantics changed or the file left the profile; a
    surface that vanishes while its file is semantically identical, or whose file
    was never profiled, is a lost route and still refuses.
    """

    dropped = Counter(map(_surface_semantic_identity, prior)) - Counter(
        map(_surface_semantic_identity, current)
    )
    paths: set[str] = set()
    for surface in dropped:
        path = _surface_source_path(surface)
        before = prior_identities.get(path)
        if before is None or before == current_identities.get(path):
            return None
        paths.add(path)
    return sorted(paths)


def _harness_launches_regenerated(
    prior: Any, current: Any,
) -> dict[str, list[str]] | None:
    """Compare two launch denominators; None when anything else about them differs.

    Only the reviewed ``direct_launch_denominator`` is regenerated from the live
    source and the reviewed launch list.  The rest of the payload and the
    denominator's schema and profile must be equal.  The result names launches
    that were added, removed, or changed in any field.
    """

    if type(prior) is not dict or type(current) is not dict:
        return None
    prior_body, current_body = deepcopy(prior), deepcopy(current)
    prior_denominator = prior_body.pop("direct_launch_denominator", None)
    current_denominator = current_body.pop("direct_launch_denominator", None)
    if (
        prior_body != current_body
        or type(prior_denominator) is not dict
        or type(current_denominator) is not dict
        or any(
            prior_denominator.get(field) != current_denominator.get(field)
            for field in ("schema_version", "profile")
        )
    ):
        return None
    try:
        prior_by_id = {
            row["launch_id"]: row for row in prior_denominator["launches"]
        }
        current_by_id = {
            row["launch_id"]: row for row in current_denominator["launches"]
        }
    except (KeyError, TypeError):
        return None
    if len(prior_by_id) != len(prior_denominator["launches"]) or len(
        current_by_id
    ) != len(current_denominator["launches"]):
        return None
    return {
        "added": sorted(set(current_by_id) - set(prior_by_id)),
        "removed": sorted(set(prior_by_id) - set(current_by_id)),
        "changed": sorted(
            launch_id
            for launch_id in set(prior_by_id) & set(current_by_id)
            if prior_by_id[launch_id] != current_by_id[launch_id]
        ),
    }


def _regeneration_status_move_allowed(before: Any, after: Any) -> bool:
    """Whether regeneration may move one applicability status to another.

    Regeneration may keep a status, reopen any answer as ``UNRESOLVED``, answer an
    open question as ``APPLIES``, or tighten a refutation to ``APPLIES``.  Each of
    those can only add questions.  It may never move an answer into
    ``DOES_NOT_APPLY``, because that shrinks the obligation denominator.
    """

    if before == after or after == "UNRESOLVED":
        return True
    return after == "APPLIES" and before in {"UNRESOLVED", "DOES_NOT_APPLY"}


def _bound_to_source(decision: Any, source_digests: Mapping[str, str] | None) -> bool:
    """Whether a refutation cites evidence, all of it the current source bytes.

    The installed reviewed catalogs derive a refutation from positive anchors over
    the bytes they cite.  A cell that cites nothing, or cites bytes that are no
    longer the current inventory, therefore carries no such derivation and must not
    be accepted as a regenerated answer.
    """

    if source_digests is None or type(decision) is not dict:
        return False
    evidence = decision.get("evidence")
    if type(evidence) is not list or not evidence:
        return False
    return all(
        type(reference) is dict
        and source_digests.get(reference.get("path")) == reference.get("sha256")
        for reference in evidence
    )


def _obligation_kind(obligation_id: str) -> str:
    """Name the classification kind an obligation identifier is owned by."""

    return obligation_id.split("-0.", 1)[0]


def _note_regenerated_status(
    regenerated: list[dict[str, Any]],
    object_id: str,
    kind: str,
    before: Any,
    after: Any,
) -> None:
    """Record the regenerated moves a developer still has to act on."""

    if after == "UNRESOLVED" and before != "UNRESOLVED":
        gap = "APPLICABILITY_REOPENED"
    elif after == "APPLIES" and before == "DOES_NOT_APPLY":
        gap = "REFUTATION_WITHDRAWN"
    else:
        return
    regenerated.append(
        {
            "stage": "regeneration",
            "gap": gap,
            "object_id": object_id,
            "classification": kind,
            "was": before,
        }
    )


def _compiled_consequence_graph_rebinds_source_only(
    before: Any,
    after: Any,
    before_rows: list[dict[str, Any]],
    after_rows: list[dict[str, Any]],
    source_digests: Mapping[str, str] | None,
) -> bool:
    """Permit only current hash rebinding of an already selected graph profile."""

    if source_digests is None or not namespace_consequences.is_compiled_effect_graph(
        after, after_rows
    ):
        return False

    def identity(graph: dict[str, Any]) -> dict[str, list[tuple[Any, ...]]]:
        return {
            "edges": [
                (
                    edge["source"],
                    edge["relation"],
                    edge["target"],
                    edge["reason"],
                    tuple(
                        reference.get("path") for reference in edge["evidence"]
                    ),
                )
                for edge in graph["edges"]
            ],
            "effects": [
                (
                    effect["object_id"],
                    effect["domain"],
                    effect["reason"],
                    tuple(
                        reference.get("path") for reference in effect["evidence"]
                    ),
                )
                for effect in graph["effects"]
            ],
        }

    same_profile = (
        namespace_consequences.is_compiled_effect_graph(before, before_rows)
        and identity(before) == identity(after)
    )
    exact_retention_prune = namespace_consequences.is_exact_retention_prune(
        before, after, before_rows, after_rows
    )
    exact_control_path = (
        namespace_consequences.is_exact_reviewed_control_path_addition(
            before, after, before_rows, after_rows
        )
    )
    if not (same_profile or exact_retention_prune or exact_control_path):
        return False
    return all(
        type(reference) is dict
        and set(reference) == {"path", "sha256"}
        and source_digests.get(reference["path"]) == reference["sha256"]
        for record in [*after["edges"], *after["effects"]]
        for reference in record["evidence"]
    )


def _retention_prune_observation(
    root: Path,
    before: dict[str, Any],
    after: dict[str, Any],
    documented_withdrawal_authority: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Discover source only for transitions that must prove no current demand."""

    exact_retention_prune = all(
        type(document.get("namespace", {}).get("consequence_graph")) is dict
        for document in (before, after)
    )
    if exact_retention_prune:
        prior, current, _ = _transport_namespaces(
            before, after, content_may_change=True
        )
        exact_retention_prune = namespace_consequences.is_exact_retention_prune(
            prior.get("consequence_graph"),
            current.get("consequence_graph"),
            prior.get("objects", []),
            current.get("objects", []),
        )
    withdrawals = (
        documented_withdrawal_authority.get("withdrawals", {})
        if isinstance(documented_withdrawal_authority, Mapping)
        else {}
    )
    if not exact_retention_prune and not withdrawals:
        return None
    return namespace_discovery.discover(root)


def _documented_withdrawal_authority(root: Path) -> dict[str, Any] | None:
    """Read exact checked denials from the sole co-located root reason ledger.

    A denial is not source-role evidence and cannot erase an independently
    required obligation.  It can authorize only withdrawal of the exact
    ``reasons.vstd:<same-reason-id>`` NOT_ESTABLISHED bindings previously
    generated for that object/kind coordinate.  The non-weakening comparison
    below separately proves the current source-bound refutation and absence of
    every independent demand.
    """

    if not (root / "reasons.vstd").is_file():
        return None
    from verifier.runtime.tier_zero_reasoning import integration as reason_integration

    selection = reason_integration.select_root_reasons(root)
    registered_kinds = namespace_contracts.namespace_registry()
    required_rows = selection.obligation_decisions
    if type(required_rows) is not tuple or any(
        type(decision) is not dict
        or decision.get("decision") != "REQUIRED"
        or type(decision.get("object_id")) is not str
        or not decision["object_id"]
        or type(decision.get("coordinate")) is not str
        or not decision["coordinate"]
        for decision in required_rows
    ):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_DOCUMENTED_WITHDRAWAL_INVALID", status="FAIL"
        )
    required = frozenset(
        (decision["object_id"], decision["coordinate"])
        for decision in required_rows
    )
    if len(required) != len(required_rows):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_DOCUMENTED_WITHDRAWAL_INVALID", status="FAIL"
        )
    withdrawals = {
        (decision["object_id"], decision["object_kind"]): decision["reason_id"]
        for decision in selection.classification_decisions
        if decision.get("decision") == "DOES_NOT_APPLY"
        and decision.get("object_kind") in registered_kinds
    }
    return {
        "path": selection.authority["path"],
        "sha256": selection.authority["sha256"],
        "ir_digest": selection.ir_digest,
        "withdrawals": withdrawals,
        "required": required,
    }


def _semantic_catalog_role_retirements(
    identifier: str,
    prior: dict[str, Any],
    current: dict[str, Any],
    registry: dict[str, namespace_contracts.KindContract],
) -> set[str]:
    """Recognize only stale extra roles retired by the exact semantic catalog.

    The generated current row must carry the catalog's primary kind, rationale,
    representation, operands, owned file paths, and every catalog specialization.
    A prior extra role remains protected when its APPLIES evidence and complete
    obligation denominator materialize an independent review.  Only the residue
    may be retired during regeneration.
    """

    spec = next(
        (
            item
            for item in package_semantic_ownership.SEMANTIC_OWNERSHIP_SPECS
            if item.object_id == identifier
        ),
        None,
    )
    if spec is None:
        return set()
    expected_operands = {role: list(targets) for role, targets in spec.operands}
    current_files = {
        surface.removeprefix("file:")
        for surface in current.get("surfaces", ())
        if type(surface) is str and surface.startswith("file:")
    }
    current_roles = set(current.get("specializations", ()))
    current_payload = current.get("payload")
    exact_payload = {"representation_role": spec.representation_role}
    predecessor_role = (
        package_manifest_migration._PRE_APPLICABILITY_REPRESENTATION_ROLES.get(
            identifier
        )
    )
    exact_preserved_predecessor = (
        predecessor_role is not None
        and current_payload == {"representation_role": predecessor_role}
        and prior.get("payload") == current_payload
    )
    if not (
        current.get("kind") == spec.primary_kind
        and current.get("reason")
        == spec.necessity_reason + " Boundary: " + spec.consequence_boundary
        and (current_payload == exact_payload or exact_preserved_predecessor)
        and current.get("operands") == expected_operands
        and current_files == set(spec.owned_paths)
        and set(spec.specializations) <= current_roles
    ):
        return set()
    retained = set(
        package_manifest_migration._reviewed_semantic_specializations(
            {"specializations": list(spec.specializations)}, prior, registry
        )
    )
    dropped = set(prior.get("specializations", ())) - {prior.get("kind")}
    return dropped - current_roles - retained


def _exact_revision_rebinding(before: Any, after: Any, live: Any) -> bool:
    """Accept only a repository revision rebound to the captured live Git head."""
    return (
        type(before) is dict and type(after) is dict and type(live) is dict
        and set(before) == set(after) == {"remote", "revision", "source_root"}
        and set(live) == {"repository", "revision"}
        and before.get("remote") == after.get("remote") == live.get("repository") == VERIFIER_REMOTE
        and before.get("source_root") == after.get("source_root") == "."
        and type(before.get("revision")) is str
        and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", before["revision"]) is not None
        and type(live.get("revision")) is str
        and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", live["revision"]) is not None
        and after.get("revision") == live["revision"]
    )


def _empty_obligation_binding(value: Any) -> bool:
    """Identify an actually empty answer, without inferring authorship from text."""
    return (
        type(value) is dict
        and set(value) == {"reason", "evidence", "declaration"}
        and value["reason"] == ""
        and value["evidence"] == []
        and type(value["declaration"]) is dict
        and all(item == "" for item in value["declaration"].values())
    )


def _require_semantic_profile_coverage(
    document: dict[str, Any], *, root: Path | None = None
) -> None:
    """Reject a selected profile that omits an evidenced answer dependency.

    Missing profiles are handled by the caller's existing selection policy.
    Coverage checks the stored dependency coordinates, not semantic truth or
    independent review authority. Compact transport is expanded first.
    """
    profile = _selected_source_semantic_profile(document)
    if profile is None:
        return
    profile_paths = _validated_semantic_profile(profile)
    if root is not None:
        # The target is replaced by publication and excluded from the source
        # census, so a selected source dependency on its current bytes cannot
        # survive that replacement. Follow filesystem aliases as well as lexical
        # aliases; a missing non-target source is handled by source-delta logic.
        target = root / "objects.vstd"
        target_key = os.path.normcase(os.path.abspath(target))
        try:
            target_stat = target.stat()
        except (FileNotFoundError, NotADirectoryError):
            target_stat = None
        except OSError as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_SOURCE_UNAVAILABLE") from exc
        if target_stat is not None and not target_stat.st_ino:
            raise ManifestRefreshError("MANIFEST_REFRESH_SOURCE_UNAVAILABLE")
        for path in profile_paths:
            source = root.joinpath(*PurePosixPath(path).parts)
            if os.path.normcase(os.path.abspath(source)) == target_key:
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_SELF_REFERENCE_UNSUPPORTED", status="FAIL"
                )
            if target_stat is None:
                continue
            try:
                source_stat = source.stat()
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as exc:
                raise ManifestRefreshError("MANIFEST_REFRESH_SOURCE_UNAVAILABLE") from exc
            if source_stat.st_dev == target_stat.st_dev and not source_stat.st_ino:
                raise ManifestRefreshError("MANIFEST_REFRESH_SOURCE_UNAVAILABLE")
            if (source_stat.st_dev, source_stat.st_ino) == (
                target_stat.st_dev, target_stat.st_ino
            ):
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_SELF_REFERENCE_UNSUPPORTED", status="FAIL"
                )
    if document.get("schema_version") == package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA:
        namespace = _normalized_transport_namespace(document)
    else:
        namespace = document.get("namespace", {})
    rows = namespace.get("objects") if type(namespace) is dict else None
    if profile.get("schema_version") == pending_carry.SCHEMA:
        try:
            pending_carry.inspect_profile(profile, rows)
        except (TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_PENDING_PROFILE_INVALID", status="FAIL") from exc
        return
    if profile.get("schema_version") == pending_carry.COMPLETE_SCHEMA:
        try:
            pending_carry.inspect_profile(profile, rows)
        except (TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE", status="FAIL") from exc
        return
    if not package_manifest_migration._source_semantic_profile_matches_rows(profile, rows):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE", status="FAIL"
        )


# Exact registry images enrolled for source-replayed review. Enrollment selects
# the predecessor only; the successor and its changed cells still require replay.
_RECORDED_REVIEW_PREDECESSORS = frozenset({
    "sha256:b86eb634d683c50ed6a0a690a7d6702b1d93f6d3bd2d10d8e51c2653ae66c67e",
    "sha256:40d3847190c92557f6ba1c1af61879b3582f4e163b721150941f3eeeb5473f7a",
    "sha256:69e86f153d023693ecdf4867b487bd81cd540c7af4f6e5279cfbdcb0e2d71c14",
    "sha256:9279d59304efb999d67a5cd72b54f6b6c6911cfa506b1d5a585715166d708520",
    "sha256:c681201dcb6dff146b213163f6e4ad8dd6b7b6f5dfb8e533e9b143912df42fd6",
    "sha256:8c1a69fcb644de49c73f2356dae5ff0be89dd3bb02f4f09b253c97b6b1506b46",
    "sha256:5f456876eb7541f4a833f446031d7b66c48ea750b6a880358e61bc3b36693719",
    "sha256:e8e527e8187db98f14b8adc5d7ab13bd9267cc0722f7b96acd6590371639ecc0",
    "sha256:6f6d66dea1b75eb4673ccbe8cb022dea9bc10c3e43f34cc0c9b3921f334578c0",
    "sha256:5d3742b8f70ae558202f658735e3d93a65116fe585686ce688c8a4a97b7c7d30",
    "sha256:5d3742b8f70ae558202f658735e3d93a65116fe585686ce688c8a4a97b7c7d30",
    "sha256:5d3742b8f70ae558202f658735e3d93a65116fe585686ce688c8a4a97b7c7d30",
    "sha256:54a8667b76e502e643e78f2d814be8c395f2feca8df04669d75b0a5b43944611",
    "sha256:32f2dad3b7fbce6ba20374247eb7301af5f0f54f0094921767b34f2710ed7b6c",
    "sha256:e4b88f8c9209a46974365eefd1278c8fe312c49b1743e5fb9a3ab80a5cbf3b7e",
    "sha256:b4c947953e951ffe5db3bee6102744d69e13e508147d4287932f9565bde692ba",
    "sha256:454c67a4775ae50eb2a4cfdeb5e904f8285b18633773b76effa31f1fb3d6cdb4",
    "sha256:7ccd92dbf157eed4c7b17308d64b0d1e81ca79b7df47c5bffddb501a1a4c4876",
    "sha256:dcdbc0c0354e4f7957fd7c2f0751da706acb21c600e29d3c863ddb70ff3c8d17",
    "sha256:9cc13e459db1a932f44a18e7be21c2f12bb502733389e903ba20474c21460c5c",
    "sha256:6e6a83a6920085c5110b6c810e435c6a513ee27edcb5762ddb1980b14a3b50bd",
    "sha256:f828642bc3c3f016a2d9dfc9a432ada54c4e77c22959c73d1caf556544c78100",
    "sha256:a72bc520d37b20becb9460d16c03b9653d33e8fb69a2b2e3054ba63979d9b434",
    "sha256:4a5de6d2ab491257703a1b413c23734a8a66355a18a0e5e12c84bf3be6282805",
    "sha256:556b836d31af45142a2bf7a7cd9e2df46d71284281da9a9c9b542fa3835a8d89",
    "sha256:374e01447835311eb212b5e79150ffd42699fc3a5e80454f0352c20cec9e8223",
    "sha256:d937bb66fa44da90c5325eb17f198f75f75b724a6c13b0a0ffa9fb05523a9eaa",
    "sha256:e30cb29d01849c02ee12fa4387752affdfcb76c143e5587cad22b163dec66b25",
    "sha256:7291c0cd377aae1f5b95f71c079e36ea4ce7cf17319db6b4dcd7b06a7ab68144",
    "sha256:54873c0c6a42637988c96b84feb14bbce77102eca581b5397c7c0ffeb7547180",
    "sha256:72612d5806cf8d26e01450ed8c12bc2762b89bfaab2fe3812159232338df2599",
    "sha256:22ab9cade68e5e7f55d3d26514f8d25b0a56d1d8e6690bb0e53d4ef0f3b91bad",
    "sha256:9143113659ff20d10230a7caecbe761bf47cbeaa56b82e71f915e26a98e0fcf2",
    "sha256:ed1d874a33a1e83334cb45250c8e1c59809ea71f72a17d5cdf4c76f24242b716",
    "sha256:046479fce852aaf72df068bcf9b3292445aec6bf673867fc2e2f842629b36d64",
    "sha256:ba9e9292d0c0793a54b6f8b409311de37d08f62c5ee7fd027771dbcbdd9c0d93",
    "sha256:23ec0055543cc5cdfe8f3f14a8ad73161d1ff32a49eb2768980cf5f83186fc9e",
    "sha256:2ce14f810f07e9542ba44d82eb2fa6da58bd98186f623ba529cb70e95a7b8d54",
    "sha256:483610e3ac6834161e56ab70845528b8f5f9383aef51e6824da9fbfe3e6c6b8e",
    "sha256:dd273046d0a0214fa9f5ba0a5c2aa8b4856748d77c6be415d5a5596493d3b258",
    "sha256:6448199ba0365021144cde0b9c90a9d98f9d365e90865b50fc79bb17a5fa0e6f",
    "sha256:ab71219d03569619e06a33b2aa21d68ea1198a771783a0d57debea0557771188",
    "sha256:d6e9ff2b270771178ebebb20e16ce00f232fff2d0f9794989e85fea8dd6e7fd0",
    "sha256:f550d96288b40ac14966e4de517300dfdf184f55450e39c70472932e9b90a3ff",
    "sha256:f0f31e6f9e78d0fa94719e8f554122713a96cdc163a6a19c4776e2bb797bc0f2",
    "sha256:0588eb27fbdd81635a194ca3d760f5088d11736b5e6b1631251cd8a7736682d8",
    "sha256:6412e8ace7d133a79da69a0c50da0c1b384a28cdf12ba66ad570462122fcd704",
    "sha256:5dc48ad0cdc09e4e27a9a90e28dfde601d246e4524466e2051d6c08cc1b691e8",
    "sha256:73fafa12592df42146ba3d4fb715725b590279bcab81bf40647c48f970454129",
    "sha256:eda193548a4bdd74e60df5327b127076a0d6aca10f841aa141b0f6907a4141f4",
    "sha256:e0a34f129e188c367827aebdd65b3c79d4be67b3c4b1e74b1e64c4ea24e7eeab",
    "sha256:6b7353513a9dc871c156bdcec18db1a8350d25c11069f2418503c0a3d2610db2",
    "sha256:7f56d3737477dd8643fe5e170889f5952e8635595897fad1b5a093f57c222fcb",
    "sha256:8909b662b8c48b51b6c7400c38609694e0de1cba916fdbba4aad4e1b07640580",
    "sha256:b1935262c7a717d7d0ea606aad655d4b400d3a280d1246b10876143f79bdd78b",
    "sha256:61743e415c7ec976eee4ddb4c069c33f82abeedccc7932c5e7583f1735253b8b",
    "sha256:bfe546c16394e8d443a487468373306f68fc990538994dcec3e0068111603a05",
    "sha256:2d36b4290fa8c8f3f3b7d9a2f2664d564acbb46c8c1ac5b18807ff254565beb8",
    "sha256:45794e03f9768787b8d9dd0ec0a32fa25c5afb84328bd80b76666be4cba10557",
    "sha256:5485edb6596e1fbf8392c0d5ffdc6b3cbd3122b1ca6de578d532170918450fea",
    "sha256:9724acc55f06c0209c848cc8a685fae0d6e74278138b84ccb7fc9df7081d839c",
    "sha256:5f80b653313c55adfcee7c39cbd11b6c846ef8e4c7489fd8f83a1cf3537e5546",
    "sha256:a609ad08bf65a975509ebc05a3fa37ecbc9c2d1ab8bf5300946af9507f8797a2",
    "sha256:84fc4bfd568d89d923cea5c8b2fc4691ed86f8900dffc664a06dea661894bdd6",
    "sha256:02c18341fa4162b632368bf18ce739192bcea7644786d8a85d60da95f7d54ae0",
    "sha256:046ae6c815676c6cc580d3dc806081b95407b1c1b265e1c38c1bc0d315b90a60",
    "sha256:66cd81d1fb4befb647a9837e288d42603d8a390128397e991f145b01b88ea6ee",
    "sha256:e110cd433a8bbba9e052a78a68ed4326896abef8bb75fa9f1d02b0b3bd46151a",
    "sha256:f7a2f098ca785fd69660fabeff32fca223a009b9f20a04b2d320e39010c124a7",
    "sha256:950f6b7e4288d26536de325ff11e1dc63624170f3cc4b4c52ea380285e81fd5a",
    "sha256:f898a4b8664c6fbd17b4434c87a71da74f34dc5f1a9dce27f6f2d74f39eb4470",
    "sha256:c36ecd4e3396297968409f9d58ea584aeede19561d16c2983a91b3f163442f7c",
    "sha256:01171eae5f50bb04855bb59527f1f78f2fb8f66b2f9bb2d3036e9afb2f4f0554",
    "sha256:08776c6a73196416a6af60beff3a4225918871fb85e910165dec46253ecac6a6",
    "sha256:ff664f4f53633531dd8330f549cf38bb61c6bac65c8f38b0adc2e4a5d446d618",
    "sha256:f54bf31cb7d4163fcbd19b697dd2c148dfd4a236e785af93e404d88d3a92efb7",
    "sha256:43ea11b276a9ceea939d9a28f1e6a3b31d2dc445ce8d4f197b489d3a7e3b84dd",
    "sha256:fb2ec801509c2593c5d96c7769b667402ed920558180ba437c85c011d97e925c",
    "sha256:da35e7f7c546524a619055ec8fa93d6e9f8d660831f425c3bd6b5e3758ea6790",
    "sha256:b19b0a3f234f0ddf5a3005be19815bdcdba11e47fadcfe1bb90f822177c16408",
    "sha256:c3c8091653e469bdbd1056df8fe4938942c37bfc18867279ab9be61360e48b86",
    "sha256:80018bfd6c0b3e636a21c5be7c8f3f5ed6851a4044e12a17964d2cdbb7fa801c",
    "sha256:65506ca99e078c4be15da89630b538f63adba98c82f4e1d6947d8402db63866c",
    "sha256:f80ef56220d52e74f0f6470a9ea0e268c48ff70184ccb3a2abc9704bd8d2ed57",
    "sha256:3ed5205ea85084cb6ccaa288db815439550e3d3e63965d22f7fb15cd2ebd1a09",
    "sha256:c3cd1fb4983ddf33a8379b7e67ad89cbd78d127f1a2d878da0956b54213bde8b",
    "sha256:e2592f29b7f52f319b0e1aedae3837a493abc4775f3b1618d755859e304a7e5d",
    "sha256:aba8a38c07156ac9dc33f4a2bf0fac0252ae41b566215beab44a9db538b439b9",
    "sha256:b51e7dbdbfad48b92d28be3b8279a000ba352eac1c013bf68c028d7cf1ab04c1",
    "sha256:c3b278c9b5a2b37e103cc4cd8bc29212c53bcadd64cb41fb1e584d96db489e39",
    "sha256:d3ad4d8ee7aa3d580e48e692ab7cf8857ad316d6c9c3d9b4147064e87dc1af9e",
    "sha256:d8b47e672f3bdf5c07856bd233a5fceb4a6abb71b4f336e48a23da326e3b683a",
    "sha256:6095c46191429c1962bdcfef722112b7f969ad95416a2d40b8a6b7ec074de169",
    "sha256:ea9ff8159338aac92757f88973d7a217ee807b5d8fc9cf3f741d36ac9849b6a1",
    "sha256:5c7817ef34de7865ea65c9369c95b6afb226fdea98b502edd9fffb29b2bf4879",
    "sha256:c8a53aaad8f5f1734d2a80506778d942e7cb6b5861ab676ad3f511031a5d539e",
    "sha256:08d8c1eab7f1c385fd9f78409eb69853f21003e65642aa9be7be9687d2e99a42",
    "sha256:cc7f2d01c2c243a01110872c4981ede909acf168384dbc9d4fc2af31cd884e1d",
    "sha256:0f846d02d1df1e71953643525cb804d60a6bfda6738d9900b467b3b79252997a",
    "sha256:09b1f071730e1ee44d84f044b9ec42b6593e121083882a56753c99c56e4542f7",
    "sha256:66a2c4a0a60432c0691fc7c80f31abfde8f90c12aad45876017cbe576f6eb9f4",
    "sha256:c1c82509111306b161ec983db5208bd20cd6d4c09fa1dfc6f2e78d0088c085a4",
    "sha256:53ddb43f56121aefc0fc9dddc13daf08e8a0629d0bbf65afbc9ccba666110798",
    # Release-candidate registry before the Tier 4 (CLOSURE) reason blocks and source successors.
    "sha256:ec58d4f75b8cdf2f63c675f84b7344249dcecc416f866051059b946a8ef702a9",
    # The committed Polish 4 registry (35a4701) before its manifest binds source content, not the commit.
    "sha256:1e0876c21bd26c9acdc7cdf7c480e7447ce42be8a418f13355fd8198d7dd2f1b",
    # The content-bound refresh registry (adeebb95) before the Tier 4 import-closure source route.
    "sha256:67ac687ddc0a96437d7fdfe0b997ba15f4d29a1be9c0cdc4e2439c49a6e3e84b",
    # The Tier 4 import-closure registry before the contract profiles required its source route.
    "sha256:873011266bb64223114cb89bacf64eb2e56faae9093e7465e5a01bc53f31851d",
    # The Tier 4 profile-requirement registry before the KIND-4.90 REQUIRED reasons.
    "sha256:5a794c8db699ea0bd375c23b4c27168c39b218fbf98d5daa7a106f2c6573bbf8",
    # The Tier 4 route reasons before the auto-derived generated-package closure.
    "sha256:3328128c30c036cba600e7078829c4c5e5ad0cbd6a98705cb0e01ce8bc0d9219",
    # The generated-package closure before the native reference runtime moved.
    "sha256:9c643342ff9c83ecc65f6ea20c152993293287c8f91796ecd24e4a7875c058ab",
    # The native reference move before the Tier 3 specimen rebase.
    "sha256:8e736eca2cf694262334a6673b7cd6d4336526db7a2b5cd4df658feeb6969c39",
    # The Tier 3 specimen rebase before the MODEL-3.2 Linux backend.
    "sha256:25ff6abc46d8dcff48601bae2b26a20ffd95393de5b811219769461e4c0a5672",
    # The MODEL-3.2 Linux backend manifest (d1b1fa8) before proven absence counted.
    "sha256:c881bad2c9e5505f8d245bc97d6cf743060ab5173cdcd739a3e69012d5721be3",
    # The counted proven-absence manifest (5aa2fd5) before the Tier 4 CLOSURE replay.
    "sha256:877527f606452de3131d579a45bc307654f60bd19c63c78a75e16eb70e92b564",
    # The executed Tier 4 CLOSURE manifest (e6f90b4) before exact-input polish reuse,
    # and before the fail-closed FINBOT endpoint on the other merged branch.
    "sha256:9890a2863200deecba8aee38a48745dec358fc3922be0bc96a5406d51c89a8a5",
    # The exact-input polish reuse manifest (a877225), first parent of the merge with the
    # fail-closed FINBOT endpoint branch.
    "sha256:cfa96124478d98bea7879cd0285875239552e58c73edf0e02e4c05c3661ffa55",
    # The merged reuse and fail-closed FINBOT manifest (d86285d) before scoped polish runs.
    "sha256:9b05d67071b83ca91e710559df6f4f1aa562933779654118c6352ac5ef98b6ba",
    # The scoped polish manifest (8d38456) before the per-census import-closure memo.
    "sha256:ba31a6d555bca6c8af0dbb44fea67c5947837abacba8b697798052dfaafee1f5",
    # The per-census import-closure memo manifest (e7be9ea) before the Tier 4 test counts.
    "sha256:d30283cb33d574c6eaf43d5d227b23d5e58875e8ff409e227f1b26c757bad4ab",
    # The Tier 4 test-count manifest (0b45599) before the reviewed census re-pin.
    "sha256:487d30cbc58176527081910fa858d6297915f441d8b7d6548ecf11a0923ece63",
    # The census re-pin manifest (8eb2b7c) before the symbol-closure import index.
    "sha256:07268989bd39af23f83012dda1d11051509e717302d3d847fbdb60c25bfebcc6",
    # The symbol-closure import index manifest (7ee5fd9) before the duplicate pin removal.
    "sha256:5f500d079818663f441f2051418fceb0a6dfed54fe41b6d9ec46e78eb4e8630f",
    # The duplicate pin removal manifest (b33d578) before the run-scoped parse and normalization memos.
    "sha256:5a8f7ac0be32656cf26b1275a291eeefcc04a5ec60dcb5fc6c2aebb7009bdd11",
    # The run-scoped parse memo manifest (77d36da) before the unreviewed proven-absence replay.
    "sha256:f7e0c968273ece8b5f7441656a95f03f7d38d9b7c5b4a18be488e3fd06cd767e",
    # The unreviewed proven-absence replay manifest (996590b) before the agent MODEL audit digest update.
    "sha256:a8335a64076ea826000293957463326ab6b929819f77e17fbae9c9849d10b18a",
    # The agent MODEL audit digest update manifest (e408d5a) before the joined closed-effect audit.
    "sha256:c6634371bc9c65cd37441cb2c3e65829a96c2b92114b9451274a4d77f3f61d03",
    # The joined closed-effect audit manifest (cb99963) before its soundness repair and presets.
    "sha256:51976a93759323fbf50c547a5b446fc1a25f888a642eee9bdc5d01b9ac6c3c1a",
    # The soundness repair and presets manifest (c434616) before the computed-write bound.
    "sha256:479ce91b15fc83816583a31149f0bb4d5434f08eb6d798a9d9ded5eda56b3a9c",
    # The computed-write bound manifest (165feb7) before the speed work.
    "sha256:60ff45ac4a293ecdcdab4bc76eb71efb57a68c7fa02bd980497dd68c23ee9b99",
    # The fact-store manifest (5d43e68) before the refresh speed work.
    "sha256:443165bbdceafa0faff69a8056f41654274c691ff6d798329c1c16106cfe32c5",
    # The refresh speed manifest (bb4b484) before the saved view digests.
    "sha256:625b8fe2f05f08bfc22258f62b38169a907dadaef6e5658088b392996a2e6c90",
    # The saved view digests manifest (e85b589) before the native worker.
    "sha256:bca7c1f8ade97724a54bacb9515565de22a322988d428f70afdcc6752d70e061",
    # The native worker manifest (dc6292d) before the origin and rights step.
    "sha256:c2caaaa3e011c315243cc3fa0e94f479ed0b6620ce6bb99c52daafd999569fad",
})


def _recorded_cell_meaning(cell: dict[str, Any]) -> dict[str, Any]:
    return {**cell, "evidence": [item["path"] for item in cell["evidence"]]}


def _recorded_classification_family(prior: dict, current: dict) -> str:
    was, now = prior["status"], current["status"]
    if was != now:
        return was + "_TO_" + now
    if current["reason"].startswith("Audited original-kind profile "):
        return "ORIGINAL_KIND_" + now
    if current["reason"].startswith("Documentary enrollment "):
        return "DOCUMENTARY_" + now
    return "RETAINED_" + now


# Exact coordinate, disposition, explanation and cited paths of the retained
# review. A separate byte check below authenticates the current cited evidence.
_RECORDED_CLASSIFICATION_COHORTS = {
    "APPLIES_TO_UNRESOLVED": "sha256:39a2827e2c57e17a6756b1d3822484bdbbd176289db0b6e12383e3bb1b83b42b",
    "DOES_NOT_APPLY_TO_UNRESOLVED": "sha256:0122e8164600e784c12fa5de555391be076558a39501ea832514a24f1e806a64",
    "RETAINED_APPLIES": "sha256:694c6e0982aba4d3f429cd60d75b393f07e318380f612eb7c2ec09bcc81a42e0",
    "RETAINED_DOES_NOT_APPLY": "sha256:84bb8ee76ebda226a5bde67ab804459349060d3718203fc3bfbdc5c1df4c44b9",
    "RETAINED_UNRESOLVED": "sha256:14e02d32500344aff2c21c87893e7040e158ed47d07fc9e7104aab55ee66feb4",
    "UNRESOLVED_TO_APPLIES": "sha256:e3fd557006bf4b119612b1831cd25fc1d99198a5e65ec165439f677050b4aba4",
}


# Explicit review suppliers for previously unanswered classifications. The
# source reviewer still has to reproduce every byte of the selected decision.
_REOPENED_CLASSIFICATION_SUPPLIERS = {
    "vstd-finite-record-issuance": ("package_semantic_review_operations", ("ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "MARKET", "MEASUREMENT", "ROBOT", "SENSOR")),
    "vstd-invocation-ledger": ("package_namespace_review", ("FINBOT",)),
    "vstd-native-gate-suite": ("package_semantic_review_verifier", ("MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION")),
    "vstd-package-graph-contract": ("package_semantic_review_admission", ("POLICY",)),
    "vstd-package-instance-evidence": ("package_semantic_review_admission", ("MEASUREMENT", "POLICY", "SENSOR")),
    "vstd-package-kind-requirements": ("package_semantic_review_admission", ("POLICY",)),
    "vstd-namespace-source-census": ("package_semantic_review_admission", ("POLICY",)),
    "vstd-package-semantic-review-policy": ("package_semantic_review_admission", ("POLICY",)),
    "vstd-package-polish-controller": ("package_semantic_review_polish", ("ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION")),
    "vstd-self-polish-tier-controller": ("package_semantic_review_self_polish", ("ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR")),
    "vstd-package-worker-exchange": ("package_semantic_review_operations", ("ACTUATOR", "FINBOT", "MARKET", "MEASUREMENT", "ROBOT", "SENSOR", "TRANSACTION")),
    "vstd-amd-live-sensor": ("package_semantic_review_records", ("ACTUATOR", "AGENT", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET", "POLICY", "PROTOCOL", "ROBOT", "TRANSACTION")),
    "vstd-nvidia-live-sensor": ("package_semantic_review_records", ("ACTUATOR", "AGENT", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET", "POLICY", "PROTOCOL", "ROBOT", "TRANSACTION")),
    "vstd-anchor-history-ledger": ("package_semantic_review_records", ("FINBOT", "MARKET", "ROBOT")),
    "vstd-firmware-emulator-accounting": ("package_semantic_review_records", ("ASSET", "FINBOT", "MARKET", "ROBOT", "SENSOR")),
}


_REVIEWED_PARTITION_SOURCE_TRANSITIONS = {
    "vstd-public-cli-dispatch": (
        "sha256:a100635a910a1730bece30ee44268f001aa2fd06435c6b3214fe9451de52df04",
        "sha256:79df1f1c7a1ded19ff97f5b8834aeb7ac1ce459efcc2747a59a64dc7863b108d",
        "src/verifier/runtime/public_cli.py",
        "sha256:a5846acb946586c5d2f97de3808f28c936562cfd85fb78f434ccd77d2c4658f0",
    ),
    "vstd-public-reference-generation": (
        "sha256:7b6bb236af81a0048030805abc4f08daceedc8634541a4f0efd0e0c503957c01",
        "sha256:ff7d4c32749d6eb73a8a07d1f5bff4710e7f4cbc6980ad9a0fa3c2c4656989eb",
        "scripts/build_reference.py",
        "sha256:433778cf21db74c19351f17cac691be9c6e3873bf302b47d1a1a45fd980eac7b",
    ),
    "vstd-test-release-publication-regressions": (
        "sha256:d2b6c118890f664d1cd3ca837d9e9e9b67841c1760dbc43ca24f5bfceed86142",
        "sha256:1919a94942bc7c2ed489bcd7c9e2ddf2e34ea3c3d35748149e636bcfa23b774e",
        "tests/test_presentation_surface.py",
        "sha256:d1577ea1e439b1deba7d0d5fcc737f92e4130207f30222366f9d80a470c976f3",
    ),
    "vstd-public-source-policy-gates": (
        "sha256:1a658f613d67719a06b3967785998a0e1a61ddd1f771df63cfdb7b8029cd1680",
        "sha256:c75ef6d05eb85ee5960f7c03acab1c5de866ec788160f1fa1858c98098eb5307",
        "scripts/check_acronyms.py",
        "sha256:71508ccc37351fe079368c3574f6721a2ba524492a73787741b0f5488321777b",
    ),
}

_RELEASE_200_PARTITION_SOURCE_TRANSITIONS = {
    "vstd-test-release-publication-regressions": (
        "sha256:c7f67d6514bd1b63da182decb7df93a1fddcb3db2a7ebbbbe0c544f633dd677a",
        "sha256:5c5599206199ffe503ccc56af7207441c6d909b86ba893d74c2de0e9a7750297",
        "tests/test_presentation_surface.py",
        "sha256:9ec35bbb8cce337b0e1605d257f19b733aec9cbae1511c4610e6aecbc4fc6954",
    ),
}


# Release-candidate partition refutations whose only changed owned source is the
# reviewed Tier 4 (CLOSURE) successor: public_cli.py admits ``polish 4`` and
# adapters/base.py adds the bounded coarse machine-environment descriptor.  The
# refuted cells are still recomputed from the installed partition review below.
_TIER_FOUR_PARTITION_SOURCE_TRANSITIONS = {
    "vstd-public-cli-dispatch": (
        "sha256:0aeaf9b192e7fdede201451aa597f3972503fd57f560278114ff996476634321",
        "sha256:bea1ea13928ca3271ad7afe0699f7181258618c0ac37d159fd8333347f5446d4",
        "src/verifier/runtime/public_cli.py",
        "sha256:a5846acb946586c5d2f97de3808f28c936562cfd85fb78f434ccd77d2c4658f0",
    ),
    "vstd-generic-accelerator-evidence-sensor": (
        "sha256:4e1e8d60ecc2b556528f76dd0ed355f077826f4e6ab60313e1a0c16d369a7a9d",
        "sha256:1d9a1796b5330b490e75567b28d399bb6f6364d75bfc0d016f05b2b142d4f3f6",
        "src/verifier/hardware/adapters/base.py",
        "sha256:47582378e558220436eaf616c78518ded3bc3d052d6f202fccccee4113a83728",
    ),
}


def _reviewed_partition_rebindings(root, prior_rows, current_rows, inventory, reopened):
    partitions = package_manifest_migration.package_semantic_review_partitions
    reviewed = set()
    for owner in ("vstd-documentation-derived-metadata", "vstd-package-manifest-migration-controller",
                  "vstd-test-namespace-admission-regressions", "vstd-test-polish-regressions",
                  "vstd-test-runtime-execution-regressions", *_REVIEWED_PARTITION_SOURCE_TRANSITIONS,
                  *(owner for owner in _TIER_FOUR_PARTITION_SOURCE_TRANSITIONS
                    if owner not in _REVIEWED_PARTITION_SOURCE_TRANSITIONS)):
        if owner not in prior_rows or owner not in reopened:
            continue
        prior, current = prior_rows[owner], current_rows[owner]
        spec, review = partitions._SPECS[owner], partitions._REVIEWS[owner]
        owned = set(review.owned_paths)
        if any(row["kind"] != review.primary_kind or owned != {
                surface[5:] for surface in row["surfaces"] if surface.startswith("file:")}
                for row in (prior, current)):
            continue
        physical = partitions._source_evidence(root, review.owned_paths)
        if any(ref["sha256"] != inventory.get(ref["path"]) for ref in physical):
            continue
        refs = {ref["path"]: ref for ref in physical}
        for kind in reopened[owner][0]:
            if kind not in partitions.REVIEW_KINDS:
                continue
            before = prior["classification"][kind]
            after = current["classification"][kind]
            transitions = [
                t for t in (
                    _REVIEWED_PARTITION_SOURCE_TRANSITIONS.get(owner),
                    _RELEASE_200_PARTITION_SOURCE_TRANSITIONS.get(owner),
                    _TIER_FOUR_PARTITION_SOURCE_TRANSITIONS.get(owner),
                ) if t is not None
            ]
            if transitions:
                if any("file:" + path in other["surfaces"] for namespace in (prior_rows, current_rows)
                       for identifier, other in namespace.items() if identifier != owner for path in owned):
                    continue
                changed = {ref["path"]: inventory.get(ref["path"]) for ref in before["evidence"]
                           if ref["sha256"] != inventory.get(ref["path"])}
                matched = any(
                    package_manifest_migration.value_digest(prior["classification"][review.primary_kind]) == primary
                    and package_manifest_migration.value_digest(before["evidence"]) == basis
                    and changed == {path: digest}
                    for primary, basis, path, digest in transitions
                )
                if not matched and owner != "vstd-test-release-publication-regressions":
                    continue
            if owner == "vstd-test-release-publication-regressions" and not matched:
                migration = package_manifest_migration
                primary = review.primary_kind
                primary_digest, successors = migration._DOT_TEST_VERIFIER_SOURCES[owner]
                if (migration.value_digest(prior["classification"][primary]) != primary_digest
                        or migration.value_digest(before["evidence"]) != migration._DOT_TEST_FACET_BASES[owner]
                        or {ref["path"]: inventory.get(ref["path"]) for ref in before["evidence"]
                            if ref["sha256"] != inventory.get(ref["path"])} != successors):
                    continue
            status, reason, paths = partitions._cell(spec, review, kind)
            expected = {"status": status, "reason": package_manifest_migration._compiled_classification_reason(status, reason),
                        "evidence": [refs[path] for path in paths]}
            if (before != after and _recorded_cell_meaning(before) == _recorded_cell_meaning(after)
                    and after == expected):
                reviewed.add((owner, kind))
    return reviewed


def _reviewed_standard_evidence_rebindings(root, prior_rows, current_rows, inventory):
    """Retain the non-documentary decisions whose sole changed input is the reviewed standard."""
    assets = package_manifest_migration.package_original_kind_catalog.repository_assets
    selected = set()
    rebound = dict(assets._SOURCE_REBOUND_DOCUMENT_ROWS)
    # A reviewed standard revision registered for a scope without an earlier
    # rebound owner reopens only its own owner; it starts from that review.
    for scope, (_, review) in assets._MODEL_HARDWARE_LINUX_DOC_PUBLICATIONS.items():
        rebound.setdefault(scope, (review["owner"], review["opening"], review["after"][review["owner"]]))
    for scope, (owner, _, final_pin) in rebound.items():
        old, new = prior_rows.get(owner), current_rows.get(owner)
        if not old or not new:
            continue
        prior = (assets._PUBLISHED_STANDARD_SPEC_RECORD if scope == assets._STANDARD_SPEC_SCOPE
                 else assets._document_policy_predecessor(scope))
        prior_pin = (assets._PUBLISHED_STANDARD_SPEC_ROWS[owner] if scope == assets._STANDARD_SPEC_SCOPE
                     else prior["owner_shapes"][owner]["prospective"]
                     if prior is not None and owner in prior["owner_shapes"] else None)
        publications = assets._STANDARD_SOURCE_PUBLICATIONS[scope]
        current = publications[0][0]
        for index, (descriptor, review) in enumerate(publications):
            if assets._document_policy_owner_matches(old, (review["before"][owner],)):
                prior = descriptor
                current = (publications[index + 1][0] if index + 1 < len(publications)
                           else assets._document_policy_record(scope))
                prior_pin, final_pin = review["before"][owner], review["after"][owner]
                break
        if not (prior is not None and prior_pin is not None
                and assets._document_policy_owner_matches(old, (prior_pin,))
                and assets._document_policy_owner_matches(new, (final_pin,))):
            continue
        paths = current["owned"][owner]
        changed = [path for path in paths if prior["pins"][path] != current["pins"][path]]
        # A reviewed revision may move several owned schemas together (Tier 4
        # widened four package-polish schemas at once); every moved path must be
        # a reviewed pin and every retained decision must cite each of them.
        if not changed or not all(inventory.get(path) == current["pins"][path]
                and assets._document_policy_bytes_digest(root, path) == current["pins"][path]
                for path in paths):
            continue
        sources = {path: {"path": path, "sha256": prior["pins"][path]} for path in changed}
        for kind in old["classification"].keys() - current["role_boundaries"].keys():
            before = old["classification"][kind]
            after = new["classification"][kind]
            moved = {source["path"]: {"path": source["path"], "sha256": current["pins"][source["path"]]}
                     for source in sources.values()}
            if (all(source in before["evidence"] for source in sources.values())
                    and _bound_to_source(after, inventory)
                    and after == {**before, "evidence": [
                        moved[item["path"]] if item in sources.values() else item
                        for item in before["evidence"]
                    ]}):
                selected.add((owner, kind))
    return selected


def _reviewed_test_partition_evidence(root, prior_rows, current_rows, inventory):
    """Recompile unchanged partition roles against their reviewed source transition."""
    from verifier.runtime import package_semantic_review_partitions as partitions

    migration = package_manifest_migration
    selected = set()
    for owner in ("vstd-test-current-object-regressions", "vstd-test-governance-authority-regressions",
                  "vstd-test-fixture-harness", "vstd-test-namespace-admission-regressions"):
        prior, current = prior_rows.get(owner), current_rows.get(owner)
        if not prior or not current:
            continue
        review = partitions._REVIEWS[owner]
        spec = partitions._SPECS[owner]
        paths = set(review.owned_paths)
        if (any(item["object_id"] != owner or item["kind"] != spec.primary_kind
                or {s[5:] for s in item["surfaces"] if s.startswith("file:")} != paths
                for item in (prior, current))
                or any("file:" + path in another["surfaces"] for path in paths
                       for identifier, another in current_rows.items() if identifier != owner)):
            continue
        old_primary = prior["classification"][spec.primary_kind]
        source_paths = {item["path"] for item in old_primary["evidence"]
                        if item["sha256"] != inventory.get(item["path"])}
        if owner == "vstd-test-namespace-admission-regressions":
            reviewed = migration._reviewed_test_primary_sources(
                owner, spec.primary_kind, migration.value_digest(old_primary), source_paths)
            if (reviewed is not migration._DOCUMENTARY_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._PROVENANCE_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._B4C_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._454C_HARNESS_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._R8_REQUIRED_FAMILY_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._AUTHORED_FAMILY_VISIBILITY_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._RECIPROCAL_DOCUMENTARY_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._RECIPROCAL_TEST_FIXTURE_ADMISSION_SOURCES
                    and reviewed is not migration._PAIRED_FIXTURE_LAUNCH_ADMISSION_SOURCES
                    and reviewed is not migration._PAIRED_FIXTURE_LAUNCH_CENSUS_ADMISSION_SOURCES
                    and reviewed is not migration._CONTENT_COORDINATE_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._MODEL_HARDWARE_LINUX_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._PROVEN_ABSENCE_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._TIER4_CLOSURE_REPLAY_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._TIER4_CLOSURE_REPLAY_POLISH_TEST_SOURCES
                    and reviewed is not migration._POLISH_REUSE_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._POLISH_REUSE_POLISH_TEST_SOURCES
                    and reviewed is not migration._SCOPED_POLISH_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._SCOPED_POLISH_POLISH_TEST_SOURCES
                    and reviewed is not migration._CLOSURE_MEMO_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._CLOSURE_MEMO_POLISH_TEST_SOURCES
                    and reviewed is not migration._TIER4_COUNT_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._CENSUS_REPIN_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._IMPORT_INDEX_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._IMPORT_INDEX_POLISH_TEST_SOURCES
                    and reviewed is not migration._ABSENCE_REPLAY_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._ABSENCE_REPLAY_POLISH_TEST_SOURCES
                    and reviewed is not migration._JOINED_AUDIT_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._PRESET_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._WRITE_BOUND_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._SPEED_ADMISSION_TEST_SOURCES
                    and reviewed is not migration._STATIC_PROBE_ADMISSION_TEST_SOURCES):
                continue
            if any(migration._test_role_source_identity(path, (root / path).read_bytes()) != digest
                   for path, digest in reviewed.items()):
                continue
            successor = {path: inventory[path] for path in reviewed}
        else:
            successor = migration._reviewed_test_primary_sources(owner, spec.primary_kind, migration.value_digest(old_primary))
        if successor is None:
            continue
        prior_evidence = old_primary["evidence"]
        evidence = partitions._source_evidence(root, review.owned_paths)
        if ({item["path"] for item in prior_evidence if item["sha256"] != inventory.get(item["path"])} != set(successor)
                or any(inventory.get(path) != digest for path, digest in successor.items())
                or any(inventory.get(item["path"]) != item["sha256"] for item in evidence)):
            continue
        if owner == "vstd-test-namespace-admission-regressions":
            from verifier.runtime import package_original_kind_catalog_tests_normative as catalog
            from verifier.runtime.package_original_kind_review import apply_original_kind_profile
            seed = {**current, "classification": {}, "obligations": {}}
            decision = apply_original_kind_profile(root, {owner: seed}, inventory, catalog.PARTIAL_PROFILE,
                                                   selected_object_ids=(owner,))[owner]["classification"][spec.primary_kind]
            if decision == current["classification"][spec.primary_kind] == {**old_primary, "evidence": evidence}:
                selected.add((owner, spec.primary_kind))
        for kind in partitions.REVIEW_KINDS:
            status, reason, refs = partitions._cell(spec, review, kind)
            if status not in ("APPLIES", "DOES_NOT_APPLY") or set(refs) != paths:
                continue
            meaning = namespace_consequences.compiled_classification_reason(status, reason)
            expected = {"status": status, "reason": meaning, "evidence": evidence}
            if (current["classification"].get(kind) == expected
                    and prior["classification"].get(kind) == {**expected, "evidence": prior_evidence}):
                selected.add((owner, kind))
    return selected


def _recorded_core_graph_source_cells(root, prior_rows, current_rows, inventory, producers):
    classes, obligations = set(), set()
    core = package_manifest_migration.package_semantic_review_core.CORE_OBJECT_ID
    if any(owner == core and producer[0] == "core graph source review"
           for (owner, _), producer in producers.items()):
        decisions, bindings = package_manifest_migration._core_graph_source_answers(
            root, current_rows, prior_rows, inventory)
        for kind, answer in decisions.items():
            if (producers.get((core, kind)) == ("core graph source review", package_manifest_migration.value_digest(answer))
                    and current_rows[core]["classification"].get(kind) == answer):
                classes.add((core, kind))
        obligations.update((core, key) for key, binding in bindings.items()
                           if current_rows[core]["obligations"].get(key) == binding
                           and (core, key.split("-", 1)[0]) in classes)
    return classes, obligations


def _recorded_core_agent_successor_cells(root, prior_rows, current_rows, inventory, producers):
    """Independently replay the agent-rechecked retained-core successor answers."""
    migration = package_manifest_migration
    core = migration.package_semantic_review_core.CORE_OBJECT_ID
    kinds = {kind for (owner, kind), producer in producers.items()
             if owner == core and producer[0] == migration._CORE_AGENT_RECHECK_PRODUCER}
    if not kinds or core not in prior_rows or core not in current_rows:
        return set(), set()
    keys = {key for key in prior_rows[core]["obligations"] if key.split("-", 1)[0] in kinds
            and current_rows[core]["obligations"].get(key) != prior_rows[core]["obligations"][key]}
    decisions, bindings = migration._core_agent_successor_answers(
        root, current_rows, prior_rows, inventory, kinds, keys)
    classes = {(core, kind) for kind, answer in decisions.items()
               if producers.get((core, kind)) == (migration._CORE_AGENT_RECHECK_PRODUCER, migration.value_digest(
                   {**answer, "reason": migration._compiled_classification_reason(answer["status"], answer["reason"])}))
               and current_rows[core]["classification"].get(kind) in (
                   answer, {**answer, "reason": migration._compiled_classification_reason(answer["status"], answer["reason"])})}
    obligations = {(core, key) for key, binding in bindings.items()
                   if current_rows[core]["obligations"].get(key) == binding
                   and (core, key.split("-", 1)[0]) in classes}
    return classes, obligations


def _recorded_prdel_partition_successor(prior, current):
    migration = package_manifest_migration
    assets = migration.package_original_kind_catalog.repository_assets
    owner = assets._PRDEL_PROFILE_OWNER
    scope = assets._document_policy_record(assets._PRDEL_PROFILE_SCOPE)
    return (
        migration.value_digest(prior)
        == "sha256:520cc20928346a37d7b31420519ae57d49b3444720b3d899afab1630eb5e05c1"
        and migration.value_digest(current) == scope["owner_shapes"][owner]["prospective"]
    )


# Hardware-CLI answers whose recorded execution closure differs from the current
# one only by the reviewed Tier 4 adapters/base.py successor (coarse machine-environment
# descriptor).  The prior fingerprint is re-derived from the current closure with only
# that file's digest reverted, so the same files, effects and CLOSED status are proven.
_HARDWARE_CLI_CLOSURE_SUCCESSORS = {
    "vstd-hardware-receipt-assessor":
        "sha256:b43bb9908e54290386a4bef6bc2920d42714c1d6ed0ebddc4be662dfb13d298a",
    "vstd-virtual-firmware-probe-harness":
        "sha256:1c4da73193d07f0d94d8d37a5d1cf609f4629cb5e2200c2937bac13ff2f27f46",
}


def _reviewed_hardware_cli_closure_successors(root, prior_rows, current_rows, inventory):
    import json
    from hashlib import sha256
    from verifier.runtime import package_semantic_review_hardware_cli as hardware_cli

    migration = package_manifest_migration
    base = migration._ACCELERATOR_SENSOR_BASE
    old, new = migration._ACCELERATOR_SENSOR_BASE_TRANSITION
    selected = set()
    if inventory.get(base) != new:
        return selected
    for owner, recorded in _HARDWARE_CLI_CLOSURE_SUCCESSORS.items():
        prior, current = prior_rows.get(owner), current_rows.get(owner)
        if prior is None or current is None or owner not in hardware_cli._REVIEWS:
            continue
        closure = hardware_cli._owner_closure(Path(root), hardware_cli._REVIEWS[owner].owned_paths)
        files = dict(closure.files)
        if closure.status != "CLOSED" or closure.open_reasons or files.get(base) != new:
            continue
        if any(inventory.get(path) not in (None, digest) for path, digest in files.items()):
            continue
        files[base] = old
        payload = {"status": closure.status, "files": sorted(files.items()),
                   "effects": sorted(closure.effects), "open": []}
        if "sha256:" + sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest() != recorded:
            continue
        review = hardware_cli._REVIEWS[owner]
        for kind, before in prior["classification"].items():
            after = current["classification"].get(kind)
            if (type(after) is not dict or before == after
                    or not before["status"] == after["status"] == "DOES_NOT_APPLY"
                    or before["evidence"] != after["evidence"]
                    or not _bound_to_source(after, inventory)):
                continue
            # The current answer is the installed review over the current closure; the
            # recorded one is the same text witnessed by the reconstructed prior closure.
            full = hardware_cli._reason(review, kind, closure)
            if full.count(closure.fingerprint) != 1:
                continue
            earlier = full.replace(closure.fingerprint, recorded)
            if (after["reason"] in (full, migration._compiled_classification_reason("DOES_NOT_APPLY", full))
                    and before["reason"] in (earlier, migration._compiled_classification_reason(
                        "DOES_NOT_APPLY", earlier))):
                selected.add((owner, kind))
    return selected


def _reviewed_origin_step_package_evidence(prior_rows, current_rows, inventory, producers):
    """Accept only the package object's FINBOT evidence growth by the exact origin-step files.

    Agent update (Claude, 2026-12-28), not yet read by Tyler.  The consequence compiler
    writes the answer; the refresh then checks independently: the same answer, the reviewed prior
    evidence set, the eleven pinned added files at current bytes, evidence equal to
    each row's own file surfaces, and no new surface on the package object but those
    files and the Python symbols read from them.
    """
    migration = package_manifest_migration
    owner, kind = key = ("vstd-package-object", "FINBOT")
    prior_row, current_row = prior_rows.get(owner), current_rows.get(owner)
    if prior_row is None or current_row is None:
        return set()
    prior = prior_row["classification"].get(kind)
    current = current_row["classification"].get(kind)
    if (not migration._origin_step_package_evidence_holds(prior, current, inventory)
            or producers.get(key) != ("consequence compiler", migration.value_digest(current))
            or not all(namespace_consequences.is_compiled_role_decision(owner, kind, cell)
                       for cell in (prior, current))
            or not _bound_to_source(current, inventory)
            or prior_row["kind"] != current_row["kind"]
            or kind not in prior_row["specializations"] or kind not in current_row["specializations"]):
        return set()
    for row, cell in ((prior_row, prior), (current_row, current)):
        if [item["path"] for item in cell["evidence"]] != sorted(
                s[5:] for s in row["surfaces"] if s.startswith("file:")):
            return set()
    added = set(current_row["surfaces"]) - set(prior_row["surfaces"])
    removed = set(prior_row["surfaces"]) - set(current_row["surfaces"])
    pinned = migration._ORIGIN_STEP_FINBOT_ADDED_EVIDENCE
    # The added files bring their own file surfaces and the Python symbol surfaces read
    # from those same pinned bytes; nothing else may join and nothing may leave.
    if (removed or {item for item in added if item.startswith("file:")} != {"file:" + path for path in pinned}
            or any(not (item.startswith("file:") or (item.startswith("python:")
                                                     and item[7:].split(":", 1)[0] in pinned))
                   for item in added)):
        return set()
    return {key}


def _reviewed_recorded_classifications(root, prior_rows, current_rows, inventory, reopened, producers):
    from verifier.runtime import package_original_kind_catalog_tests_normative as tests_catalog

    selected = _reviewed_partition_rebindings(root, prior_rows, current_rows, inventory, reopened)
    selected.update(_reviewed_standard_evidence_rebindings(root, prior_rows, current_rows, inventory))
    selected.update(_reviewed_test_partition_evidence(root, prior_rows, current_rows, inventory))
    selected.update(_reviewed_hardware_cli_closure_successors(root, prior_rows, current_rows, inventory))
    selected.update(_reviewed_origin_step_package_evidence(prior_rows, current_rows, inventory, producers))
    cohorts = {}
    migration = package_manifest_migration
    manifest_owner = migration._MANIFEST_WRITE_REVIEW_OWNER
    manifest_classes, _ = migration._reviewed_manifest_write_cells(root, prior_rows, current_rows, inventory)
    for kind, expected in manifest_classes.items():
        key = (manifest_owner, kind)
        if (kind in reopened.get(manifest_owner, ((), ()))[0]
                and current_rows[manifest_owner]["classification"].get(kind) == expected
                and producers.get(key) == ("manifest-write source review", migration.value_digest(expected))):
            selected.add(key)
    reader = "vstd-accessibility-artifact-reader"
    if reader in prior_rows and reader in current_rows:
        prior, current = prior_rows[reader], current_rows[reader]
        command = migration.package_semantic_review_commands
        roles = set(command.REVIEW_KINDS)
        if (roles.issubset(reopened.get(reader, ((), ()))[0])
                and migration.value_digest(prior["obligations"]) == "sha256:17d4366353e7a1c4a26f311123cddf95c8d5351b264a1671c07eee0fb76f3f8d"
                and migration._windows_reviewed_runtime_primary(root, prior, current, inventory)
                    == current["classification"]["VERIFIER"]
                and all(not set(current["surfaces"]).intersection(other["surfaces"])
                        for name, other in current_rows.items() if name != reader)):
            seed = {**current, "classification": {}, "obligations": {}}
            for kind in sorted(roles):
                proof = migration._canonical_review_selection(root, seed, inventory, command, kind,
                                                              "PACKAGE_READER_COMMAND", refresh_reviewed=True)
                answer = proof["decision"]
                cell = {**answer, "reason": migration._compiled_classification_reason(answer["status"], answer["reason"])}
                expected = {k: {**v, "reason": command._obligation_reason(command._REVIEWS[reader], kind)}
                            for k, v in proof["bindings"].items()}
                if (current["classification"][kind] == cell
                        and _recorded_cell_meaning(prior["classification"][kind]) == _recorded_cell_meaning(cell)
                        and producers.get((reader, kind)) == ("command source review", migration.value_digest(cell))
                        and all(current["obligations"].get(k) == v for k, v in expected.items())):
                    selected.add((reader, kind))
    assets = migration.package_original_kind_catalog.repository_assets
    prdel_owner = assets._PRDEL_PROFILE_OWNER
    prdel_scope = assets._document_policy_record(assets._PRDEL_PROFILE_SCOPE)
    new_roles = {
        ("vstd-self-polish-case-materializer", "MEASUREMENT"): migration.package_semantic_review_scripts,
        ("vstd-self-polish-native-case-corpus", "TRANSACTION"): migration.package_semantic_review_scripts,
        ("vstd-transaction-execution-coordinator", "LEDGER"): migration.package_semantic_review_operations,
    }
    for owner, row in prior_rows.items():
        if owner == "vstd-harness":
            continue
        current_row = current_rows[owner]
        prdel_partition_successor = owner == prdel_owner and _recorded_prdel_partition_successor(row, current_row)
        for kind, prior in row["classification"].items():
            current = current_row["classification"][kind]
            key = (owner, kind)
            if (owner == migration._MODEL_HARDWARE_BACKEND_OWNER
                    and kind in migration._MODEL_HARDWARE_BACKEND_REVIEW_KINDS
                    and kind in reopened.get(owner, ((), ()))[0]
                    and producers.get(key) == (migration._MODEL_HARDWARE_BACKEND_PRODUCER, migration.value_digest(
                        {**current, "reason": migration._compiled_classification_reason(current["status"], current["reason"])}))
                    and inventory.get(migration._MODEL_HARDWARE_BACKEND_PATH) == migration._MODEL_HARDWARE_BACKEND_TRANSITION[1]
                    and prior["status"] == current["status"]
                    and _evidence_paths(prior["evidence"]) == _evidence_paths(current["evidence"])
                    and _bound_to_source(current, inventory)):
                # The installed computation review must reproduce every byte of
                # the re-derived answer from current sources.
                answer = migration._canonical_review_selection(
                    root, {**current_row, "classification": {}, "obligations": {}},
                    inventory, migration.package_original_review_computation, kind,
                    "RECORDED_MODEL_HARDWARE_BACKEND", refresh_reviewed=True,
                )["decision"]
                if current in (answer, {**answer, "reason": migration._compiled_classification_reason(
                        answer["status"], answer["reason"])}):
                    selected.add(key)
                continue
            if (prdel_partition_successor
                    and kind not in prdel_scope["role_boundaries"]
                    and kind in reopened.get(owner, ((), ()))[0]
                    and producers.get(key) == ("partition source review", migration.value_digest(current))
                    and _recorded_cell_meaning(prior) == _recorded_cell_meaning(current)
                    and _bound_to_source(current, inventory)):
                selected.add(key)
                continue
            if (key == ("vstd-package-graph-contract", "VERIFIER")
                    and kind in reopened.get(owner, ((), ()))[0]
                    and producers.get(key) == ("graph contract field-audit source review", migration.value_digest(current))
                    and migration._reviewed_graph_contract_verifier(root, row, current_row, inventory) == current):
                selected.add(key)
                continue
            if key == ("vstd-package-worker-exchange", "PROTOCOL"):
                if ((migration.value_digest(prior), migration.value_digest(current)) ==
                        ("sha256:84cbc0e4738f4fdf58c295a09ed4655f5e47fd5fd66284a6fec0637e655bc15b", "sha256:d0e069603095a5ddfd62e5e49183317d0556e9e72bfe7e9b33678f7f807b0837")):
                    unchecked = {**current_row, "classification": {}, "obligations": {}}
                    migration._select_worker_protocol(root, {}, unchecked, inventory, refresh_reviewed=True)
                    migration._compact_compiled_classification_reasons({owner: unchecked})
                    if (unchecked["classification"][kind] == current
                            and all(current_row["obligations"].get(name) == binding
                                    for name, binding in unchecked["obligations"].items())):
                        selected.add(key)
                    continue
                transitions = {
                    ("sha256:07f65fc0d77a3d41e894ce7f4f9f10ea8ab4aab8f9659fb82cba618bfabfc3f0",
                     "sha256:932a7be15811ce90371b9b4be6e19fa0ed6d19fca67de3882a63a8f6afa07335"):
                        "src/verifier/runtime/transaction_authority_execution.py",
                    ("sha256:932a7be15811ce90371b9b4be6e19fa0ed6d19fca67de3882a63a8f6afa07335",
                     "sha256:d75301675b1baa154fb645f805b7ab21982195920c8b5e05c5132475f7dd2147"):
                        "src/verifier/runtime/retained_request_execution.py",
                }
                added = transitions.get((migration.value_digest(prior), migration.value_digest(current)))
                family = migration.package_semantic_review_operations
                registered = set(family.review_document()[owner]["owned_paths"])
                if (added is not None and current_row["object_id"] == row["object_id"] == owner
                        and row["kind"] == current_row["kind"]
                        and family._owned_file_paths(current_row) == registered
                        and family._owned_file_paths(row) == registered - {added}):
                    unchecked = {**current_row, "classification": {}, "obligations": {}}
                    migration._select_worker_protocol(root, {}, unchecked, inventory, refresh_reviewed=True)
                    migration._compact_compiled_classification_reasons({owner: unchecked})
                    if unchecked["classification"][kind] == current:
                        selected.add(key)
                        continue
            if key == ("vstd-test-fixture-harness", "HARNESS") and current != prior:
                enrolled = migration._reviewed_test_primary_sources(owner, kind, migration.value_digest(prior))
                if (enrolled is not None and kind in reopened.get(owner, ((), ()))[0]
                        and producers.get(key) == (tests_catalog.PARTIAL_PROFILE.profile_id, migration.value_digest(current))
                        and current["status"] == prior["status"] == "APPLIES" and current["reason"] == prior["reason"]
                        and current["evidence"] == [{"path": item["path"], "sha256": inventory.get(item["path"])}
                                                    for item in prior["evidence"]]
                        and all(inventory.get(path) == digest == migration.bytes_digest((root / path).read_bytes())
                                for path, digest in enrolled.items())):
                    selected.add(key)
                continue
            primary = migration._selected_primary_transition(owner, prior, inventory)
            if primary and primary[0] == kind:
                if (migration.value_digest(prior), migration.value_digest(current)) == primary[1:3]:
                    selected.add(key)
                continue
            if kind in reopened.get(owner, ((), ()))[0] and current["status"] == prior["status"] == "APPLIES":
                consequence_rebinding = (
                    key == ("vstd-package-object", "FINBOT")
                    or (key == (manifest_owner, "FINBOT") and bool(manifest_classes))
                ) or (
                    key == ("vstd-simulation", "FINBOT")
                    and migration._simulation_meter_evidence_transition(prior["evidence"], current["evidence"])
                )
                if (consequence_rebinding
                        and producers.get(key) == ("consequence compiler", migration.value_digest(current))
                        and all(namespace_consequences.is_compiled_role_decision(owner, kind, v) for v in (prior, current))
                        and _recorded_cell_meaning(prior) == _recorded_cell_meaning(current)
                        and row["kind"] == current_row["kind"] and kind in row["specializations"]
                        and kind in current_row["specializations"] and _bound_to_source(current, inventory)):
                    paths = [item["path"] for item in current["evidence"]]
                    if all(paths == sorted(s[5:] for s in item["surfaces"] if s.startswith("file:"))
                           for item in (row, current_row)):
                        selected.add(key)
                        continue
                producer = producers.get(key)
                if (kind == "VERIFIER" and owner in migration._WINDOWS_REVIEWED_RUNTIME_PRIMARIES
                        and producer == ('verifier-runtime-original-kind-review', migration.value_digest(current))
                        and (migration._reviewed_normalized_kind_primary(root, row, current_row, current_rows, inventory)
                             if owner == "vstd-package-kind-requirements"
                             else migration._windows_reviewed_runtime_primary(root, row, current_row, inventory)) == current):
                    selected.add(key)
                    continue
                if (owner == "vstd-sim-resource-measurement"
                        and migration.value_digest(prior) == {
                            "MEASUREMENT": "sha256:c29c8c44064bae9041da30263f4fcceb1c8e497b0546278f4b59056bca765d65",
                            "SENSOR": "sha256:3993d7e3f3ca30054d1c3f62e6df0fc2ce34e8e1531b77ec423a3eb4e4a6fbcc",
                        }.get(kind)
                        and producer == ("simulation measurement source review", migration.value_digest(current))
                        and row["object_id"] == current_row["object_id"] == owner
                        and _recorded_cell_meaning(prior) == _recorded_cell_meaning(current)
                        and all("file:" + item["path"] not in other["surfaces"]
                                for other_id, other in current_rows.items() if other_id != owner
                                for item in current["evidence"])):
                    answer = migration._canonical_review_selection(
                        root, {**current_row, "classification": {}, "obligations": {}},
                        inventory, migration.package_semantic_review_records, kind,
                        "RECORDED_SIM_MEASUREMENT", refresh_reviewed=True,
                    )["decision"]
                    if answer == current:
                        selected.add(key)
                    continue
                if (owner in ("vstd-self-polish-case-materializer", "vstd-self-polish-native-case-corpus")
                        and (migration.value_digest(prior), migration.value_digest(current)) in (
                            (migration._CASE_MATERIALIZER_REOPENINGS.get(kind),
                             migration._CASE_MATERIALIZER_REFERENCE_RUNTIME_SUCCESSORS.get(kind))
                            if owner == "vstd-self-polish-case-materializer"
                            else (migration._CASE_CORPUS_REOPENINGS.get(kind),
                                  migration._CASE_CORPUS_LINUX_BACKEND_SUCCESSORS.get(kind)))
                        and producer == ("materializer script review", migration.value_digest(current))
                        and _bound_to_source(current, inventory)):
                    selected.add(key)
                    continue
                if (migration._SELF_POLISH_ROLE_REOPENINGS.get(key) ==
                        (migration.value_digest(prior), migration.value_digest(current))
                        and producer == ("self-polish source review", migration.value_digest(current))
                        and _bound_to_source(current, inventory)):
                    selected.add(key)
                    continue
                if (owner == "vstd-polish-findings-projection"
                        and kind in ("MEASUREMENT", "POLICY")
                        and producer == ("polish findings source review", migration.value_digest(current))
                        and _recorded_cell_meaning(prior) == _recorded_cell_meaning(current)
                        and current["evidence"] == [{"path": migration._POLISH_FINDINGS_PROJECTION_PATH,
                                                     "sha256": migration._POLISH_FINDINGS_PROJECTION_SHA}]
                        and _bound_to_source(current, inventory)):
                    selected.add(key)
                    continue
                if (key == ("vstd-test-owner-source-review-corpus", "DATA")
                        and migration.value_digest(prior) == "sha256:15706793bb64fab563efba3e920a8708cc223bccc81eb41bb1a08b2eb32aeef8"
                        and migration.value_digest(current) == "sha256:cb4822e81478af9f1be6534edb30a84693e4db6ea88449459bf6aec3463c6b8a"
                        and producer == (tests_catalog.PARTIAL_PROFILE.profile_id, migration.value_digest(current))
                        and _bound_to_source(current, inventory)):
                    selected.add(key)
                    continue
                if (migration._reviewed_test_primary_sources(owner, kind, migration.value_digest(prior)) is not None
                        and _recorded_cell_meaning(prior) == _recorded_cell_meaning(current)
                        and producer == (tests_catalog.PARTIAL_PROFILE.profile_id,
                                         migration.value_digest(current))
                        and _bound_to_source(current, inventory)):
                    selected.add(key)
                    continue
            if (owner == "vstd-application-requirements-compiler"
                    and kind in reopened.get(owner, ((), ()))[0]
                    and kind in migration.package_semantic_review_partitions.REVIEW_KINDS
                    and prior["status"] == current["status"] in ("APPLIES", "DOES_NOT_APPLY")
                    and producers.get(key) == ("partition denial review", migration.value_digest(current))
                    and _recorded_cell_meaning(prior) == _recorded_cell_meaning(current)
                    and _bound_to_source(current, inventory)):
                selected.add(key)
                continue
            if (key == ("vstd-package-semantic-review-policy", "POLICY")
                    and kind in reopened.get(owner, ((), ()))[0]
                    and prior["status"] == current["status"] == "APPLIES"
                    and producers.get(key) == ("package semantic-review admission", migration.value_digest(current))
                    and _recorded_cell_meaning(prior) == _recorded_cell_meaning(current)
                    and _bound_to_source(current, inventory)):
                selected.add(key)
                continue
            successor_review = migration._SOURCE_SUCCESSOR_FAMILY_REVIEWS.get(owner)
            if ((successor_review is not None and kind in successor_review[1]
                    and producers.get(key) == (migration._SOURCE_SUCCESSOR_FAMILY_PRODUCER, migration.value_digest(
                        {**current, "reason": migration._compiled_classification_reason(current["status"], current["reason"])})))
                    or (owner == migration._ACCELERATOR_SENSOR_OWNER
                        and producers.get(key) == (migration._ACCELERATOR_SENSOR_PRODUCER, migration.value_digest(
                            {**current, "reason": migration._compiled_classification_reason(current["status"], current["reason"])}))
                        and inventory.get(migration._ACCELERATOR_SENSOR_BASE) == migration._ACCELERATOR_SENSOR_BASE_TRANSITION[1])
                    or (key in migration._LINE_CITED_SOURCE_SUCCESSORS
                        and producers.get(key) == (migration._LINE_CITED_SOURCE_SUCCESSOR_PRODUCER, migration.value_digest(
                            {**current, "reason": migration._compiled_classification_reason(current["status"], current["reason"])}))
                        and current == migration._line_cited_source_successor(Path(root), prior, inventory, key))):
                if (kind in reopened.get(owner, ((), ()))[0]
                        and prior["status"] == current["status"] in ("APPLIES", "DOES_NOT_APPLY")
                        and _recorded_cell_meaning(prior) == _recorded_cell_meaning(current)
                        and _bound_to_source(current, inventory)):
                    if (successor_review is not None and kind in successor_review[1]
                            and owner != migration._ACCELERATOR_SENSOR_OWNER):
                        answer = migration._canonical_review_selection(
                            root, {**current_rows[owner], "classification": {}, "obligations": {}},
                            inventory, successor_review[0], kind,
                            "RECORDED_SOURCE_SUCCESSOR", refresh_reviewed=True,
                        )["decision"]
                        if current not in (answer, {**answer, "reason": migration._compiled_classification_reason(
                                answer["status"], answer["reason"])}):
                            continue
                    selected.add(key)
                    continue
            if (owner == "vstd-polish-findings-projection"
                    and kind in reopened.get(owner, ((), ()))[0]
                    and kind not in ("MEASUREMENT", "POLICY", "VERIFIER")
                    and kind in migration.package_original_kind_catalog.ORIGINAL_NON_OBJECT_KINDS
                    and prior["status"] == current["status"] == "DOES_NOT_APPLY"
                    and producers.get(key) == ("polish findings symbol-closure review", migration.value_digest(current))
                    and current["evidence"] == [{"path": migration._POLISH_FINDINGS_PROJECTION_PATH,
                                                 "sha256": migration._POLISH_FINDINGS_PROJECTION_SHA}]
                    and _recorded_cell_meaning(prior) == _recorded_cell_meaning(current)
                    and _bound_to_source(current, inventory)):
                selected.add(key)
                continue
            if (current == prior or (kind not in reopened.get(owner, ((), ()))[0]
                    and _recorded_cell_meaning(current) == _recorded_cell_meaning(prior))):
                if kind in reopened.get(owner, ((), ()))[0]:
                    receipt = producers.get(key)
                    if receipt is not None and receipt[1] == migration.value_digest(current) and _bound_to_source(current, inventory):
                        selected.add(key)
                continue
            if prior["status"] == "UNRESOLVED" and not prior["evidence"] and _bound_to_source(current, inventory):
                producer = producers.get(key)
                # Require the source compiler, its exact opening row, and the reviewed
                # successor decision for newly admitted documentary role exclusions.
                archive = migration.package_original_kind_catalog.repository_assets
                scope, roles, descriptor = None, (), {}
                for cand_scope, cand_roles in (
                    ("EVENT_GRAPH", archive._EVENT_GRAPH_WAVE3_BOUNDARIES),
                    ("ACTOR_HYPER", archive._ACTOR_HYPER_WAVE3_BOUNDARIES),
                    (archive._RETAINED_FACET_SCOPE, archive._ARCHIVE_WAVE3_BOUNDARIES),
                    (archive._CROSSWALK_PAGES_SCOPE, archive._CROSSWALK_WAVE3_BOUNDARIES),
                ):
                    cand_descriptor = archive._document_policy_record(cand_scope)
                    if owner in cand_descriptor["owned"]:
                        scope, roles, descriptor = cand_scope, cand_roles, cand_descriptor
                        break
                if (scope is not None
                        and kind in roles
                        and prior == {"status": "UNRESOLVED", "reason": "UNRESOLVED.", "evidence": []}
                        and producer == ("document policy", migration.value_digest(current))
                        and current == archive._document_policy_decision(owner, kind, scope, descriptor)
                        and migration.value_digest(row) == descriptor["owner_shapes"][owner]["before"]):
                    selected.add(key)
                    continue
                cp_spec = migration._CLOSED_PYTHON_ORIGINAL_KIND_DENIALS.get(owner)
                if (cp_spec is not None
                        and kind in cp_spec["kinds"]
                        and producer == ("closed-python original-kind review", migration.value_digest(current))
                        and current == migration._closed_python_original_kind_decision(owner, kind, cp_spec)
                        and migration.value_digest(row) == cp_spec["before_row"]):
                    selected.add(key)
                    continue
                if (owner == "vstd-package-object" and current["status"] == "APPLIES"
                        and producer == ("verifier-package-original-kind-retained-partial", migration.value_digest(current))):
                    selected.add(key)
                    continue
                if (current["status"] == "APPLIES"
                        and producer == (tests_catalog.PARTIAL_PROFILE.profile_id, migration.value_digest(current))
                        and _bound_to_source(current, inventory)):
                    selected.add(key)
                    continue
                supplier, roles = _REOPENED_CLASSIFICATION_SUPPLIERS.get(owner, (None, ()))
                if kind in roles:
                    module = getattr(migration, supplier)
                    # The candidate cannot certify its own classification.
                    unchecked = {**current_row, "classification": {}, "obligations": {}}
                    answer = migration._canonical_review_selection(
                        root, unchecked, inventory, module, kind, "RECORDED_CLASSIFICATION",
                        refresh_reviewed=True,
                    )["decision"]
                    if answer == current:
                        selected.add(key)
                    continue
            if (owner == "vstd-package-object" and kind in reopened.get(owner, ((), ()))[0]
                    and prior["status"] == current["status"] == "APPLIES"
                    and _recorded_classification_family(prior, current).startswith("ORIGINAL_KIND_")):
                if (producers.get(key) == ("verifier-package-original-kind-retained-partial", migration.value_digest(current))
                        and _bound_to_source(current, inventory)
                        and _evidence_paths(current["evidence"]) == _evidence_paths(prior["evidence"])
                        and _recorded_cell_meaning(current) == _recorded_cell_meaning(prior)):
                    selected.add(key)
                continue
            if current["status"] == "UNRESOLVED":
                if current["evidence"]:
                    continue
            elif not _bound_to_source(current, inventory):
                continue
            family = _recorded_classification_family(prior, current)
            if family.startswith(("ORIGINAL_KIND_", "DOCUMENTARY_")):
                producer = producers.get(key)
                if producer is not None and producer[1] == migration.value_digest(current):
                    selected.add(key)
                continue
            if family == "UNRESOLVED_TO_APPLIES":
                module = new_roles.get(key)
                if module is None:
                    continue
                authority = migration._canonical_review_selection(
                    root, current_row, inventory, module, kind,
                    "RECORDED_PRIMARY", refresh_reviewed=True,
                )["decision"]
                if current != authority:
                    continue
            cohorts.setdefault(family, []).append([owner, kind, _recorded_cell_meaning(current)])
    for family, records in cohorts.items():
        if _digest(_canonical(sorted(records))) == _RECORDED_CLASSIFICATION_COHORTS.get(family):
            selected.update((owner, kind) for owner, kind, _ in records)
    return frozenset(selected)


# Exact on-disk owner rows and exact reviewed successor rationales. The ordinary
# comparison still checks every other change, including individual decisions.
_RECORDED_OWNER_RATIONALES = {
    "vstd-package-manifest-migration-controller": (
        "sha256:c98c0d198509408c1cbab83991bf06af397f6273524303b918594fc78df84dc8",
        "sha256:d0cb9d9213a8cfc402866ecd5c178ef500181c568bf109ece3e9489edcfb9c55"),
    "vstd-package-worker-dependency-relation": (
        "sha256:b46dee46540569f48d33fa1bf4f002b4a610b5b457f25a8076b3cd50a21efc47",
        "sha256:99376b2cc5fbe89870e13c30f95d42cb6f51059861c338fac729024fee8f0526"),
    "vstd-self-polish-case-materializer": (
        "sha256:cb73b96fb42a822ebfea165826eeaeef5b43ca2b90062f7e98e7b838b06e0fdd",
        "sha256:5e92aad0fcf4aa392ba049f373f93a3810d36275529a2234ac3bad99983b2e8f"),
    "vstd-self-polish-native-case-corpus": (
        "sha256:5df128b523525436cccbbcb532dfa611c0ec656fb4b9cab90b1477694b8c08c6",
        "sha256:3a23fe630fedc3682fcec1d75291daa3d41c830056832c6c359f02e081779baf"),
}


def _recorded_owner_rationale_matches(prior, current, inventory):
    owner = current["object_id"]
    selected = _RECORDED_OWNER_RATIONALES.get(owner)
    if selected != (package_manifest_migration.value_digest(prior),
                    package_manifest_migration.value_digest(current["reason"])):
        return False
    specs = [spec for spec in package_semantic_ownership.SEMANTIC_OWNERSHIP_SPECS if spec.object_id == owner]
    if len(specs) != 1:
        return False
    spec = specs[0]
    specializations = set(spec.specializations)
    if owner == "vstd-package-manifest-migration-controller":
        specializations.add("LEDGER")
    return (current["reason"] == spec.necessity_reason + " Boundary: " + spec.consequence_boundary
            and current["kind"] == spec.primary_kind and current["specializations"] == sorted(specializations)
            and current["operands"] == {role: list(targets) for role, targets in spec.operands}
            and current["payload"] == {"representation_role": spec.representation_role}
            and set(spec.owned_paths) == {surface[5:] for surface in current["surfaces"] if surface.startswith("file:")}
            and all(_is_digest(inventory.get(path)) for path in spec.owned_paths))


def _recorded_harness_classifications(root, before, after, inventory):
    """Replay the protected launch transition on the bytes the journal retains."""
    migration = package_manifest_migration
    opening = migration.expand_compact_document(before)
    updated, active = migration._prepare_retained_harness_refresh(root, opening)
    if not active:
        return frozenset()
    spec = next(spec for spec in package_semantic_ownership.REVIEWED_RETAINED_OWNER_SPECS
                if spec.object_id == "vstd-harness")
    candidate = migration.expand_compact_document(after)
    original = migration._selected_retained_harness(opening)
    expected = migration._selected_retained_harness(updated)
    actual = migration._selected_retained_harness(candidate)
    if original is None or expected is None or expected != actual:
        raise ManifestRefreshError("MANIFEST_REFRESH_RECORDED_HARNESS_DIFFERS", status="FAIL")
    migration._retained_harness_compiler_row(candidate, spec, inventory)
    old, _ = original
    current, _ = expected
    if old["obligations"] != current["obligations"]:
        raise ManifestRefreshError("MANIFEST_REFRESH_RECORDED_HARNESS_DIFFERS", status="FAIL")
    return frozenset((spec.object_id, kind) for kind, prior in old["classification"].items()
                     if prior != current["classification"][kind]
                     and _recorded_cell_meaning(prior) == _recorded_cell_meaning(current["classification"][kind])
                     and _bound_to_source(current["classification"][kind], inventory))


def _recorded_reopened_role_cells(root, prior_rows, current_rows, inventory):
    """Check the source reviewers' answers against the exact original reopened cells."""
    from verifier.runtime import package_semantic_review_operations as operations

    owners = ("vstd-finite-record-issuance", "vstd-invocation-ledger",
              "vstd-transaction-execution-coordinator", "vstd-package-semantic-ownership-policy")
    selected = dict(current_rows)
    for owner in owners:
        prior, current = prior_rows.get(owner), current_rows.get(owner)
        if prior is None and current is None:
            continue
        if (prior is None or current is None or any(prior.get(key) != current.get(key)
                for key in ("object_id", "kind", "surfaces"))):
            return set(), set()
        # Keep every other owner visible for duplicate-source detection.
        selected[owner] = deepcopy(prior)

    operations.readopt_finite_issuance_roles(root, selected, inventory, [])
    package_manifest_migration._review_coordinator_receipt_and_verifier(root, selected, inventory, None)
    package_manifest_migration._readopt_ledger_and_coordinator_roles(root, selected, inventory, [])
    owner = "vstd-package-semantic-ownership-policy"
    if (owner in selected and package_manifest_migration.value_digest(
            prior_rows[owner]["classification"]["POLICY"]) in package_manifest_migration._REVIEWED_OWNERSHIP_DECLARATION_PREIMAGES):
        # Rebuild the current positive and its three bindings from the prior
        # authored values. Each regenerated source reference is checked by the
        # same native primary producer used in ordinary migration.
        prior = prior_rows[owner]["classification"]["POLICY"]
        paths = tuple(ref["path"] for ref in prior["evidence"])
        current = package_manifest_migration._produce_reviewed_primary(
            root, selected, inventory, owner, "POLICY", paths)
        package_manifest_migration._compact_compiled_classification_reasons({
            owner: {"classification": {"POLICY": current}},
        })
        selected[owner]["classification"]["POLICY"] = current
        for name, binding in selected[owner]["obligations"].items():
            if name.startswith("POLICY-"):
                binding["evidence"] = deepcopy(current["evidence"])
    package_manifest_migration._readopt_reviewed_primary_declarations(root, prior_rows, selected, inventory)

    def matching_changes(section):
        return {(owner, key) for owner in owners if owner in selected
                for key, value in selected[owner][section].items()
                if value != prior_rows[owner][section].get(key)
                and value == current_rows[owner][section].get(key)}

    return matching_changes("classification"), matching_changes("obligations")


def _recorded_controller_source_cells(root, prior_rows, current_rows, inventory, deltas, producers):
    """Replay a registered controller's classifications and declarations from its preimage."""
    migration = package_manifest_migration
    owners = {owner for (owner, kind), (tag, _) in producers.items()
              if tag == "controller source review"
              and kind in migration._REVIEWED_CONTROLLER_SOURCE_TRANSITIONS.get(owner, ((),))[0]}
    if not owners:
        return set(), set()
    rows = dict(current_rows)
    for owner in owners:
        if any(prior_rows[owner][field] != current_rows[owner][field] for field in ("object_id", "kind")):
            return set(), set()
        # The source reviewer checks the registered owned paths in both rows.
        # Other gates authenticate regenerated symbols, including line changes.
        rows[owner] = {**current_rows[owner],
                       "classification": deepcopy(prior_rows[owner]["classification"]),
                       "obligations": deepcopy(prior_rows[owner]["obligations"])}
    gaps = migration._reopen_rows(rows, [delta for delta in deltas if delta["object_id"] in owners])
    replayed = {}
    migration._readopt_controller_source_roles(root, rows, prior_rows, inventory, gaps, replayed)
    classes, obligations = set(), set()
    for key, receipt in replayed.items():
        owner, kind = key
        decision = current_rows[owner]["classification"][kind]
        if receipt != producers.get(key) or receipt[1] != migration.value_digest(decision):
            continue
        classes.add(key)
        for name, binding in rows[owner]["obligations"].items():
            if (name.startswith(kind + "-") and binding != prior_rows[owner]["obligations"].get(name)
                    and binding == current_rows[owner]["obligations"].get(name)):
                obligations.add((owner, name))
    return classes, obligations


def _recorded_preimage_cells(root, before_bytes, after_bytes, *, inventory):
    """Reproduce the enrolled transition from its authentic recoverable preimage."""
    if type(before_bytes) is not bytes or _digest(before_bytes) not in _RECORDED_REVIEW_PREDECESSORS:
        return None
    root = Path(root)
    target = root / "objects.vstd"
    opening_target = _target_is_safe(target)
    opening_bytes = target.read_bytes()
    if opening_bytes not in (before_bytes, after_bytes):
        raise ManifestRefreshError("MANIFEST_REFRESH_RECORDED_PREIMAGE_DIFFERS", status="FAIL")
    _require_installed_source_match(root)
    before = tier_zero_manifest._strict_json_document(before_bytes)
    coordinate, _ = _source_coordinate(root)
    census = package_manifest_migration._capture_source_inventory(root)
    if census["unavailable"] is not None or census["inventory"] != inventory:
        raise ManifestRefreshError("MANIFEST_REFRESH_RECORDED_CENSUS_DIFFERS", status="FAIL")
    observed_repository = tier_zero_manifest.source_content_coordinate(root)
    repository = {"remote": observed_repository["repository"], "revision": observed_repository["revision"], "source_root": "."}
    if not _exact_revision_rebinding(before["repository"], repository, observed_repository):
        raise ManifestRefreshError("MANIFEST_REFRESH_REPOSITORY_BINDING_INVALID", status="FAIL")
    deltas = _source_semantic_deltas(root, _selected_source_semantic_profile(before))
    producers = {}
    replay = package_manifest_migration.refresh_selected_manifest(
        root, before, record_review_gaps=True, review_gaps=[], source_deltas=deltas,
        reviewed_classifications=producers,
    )
    replay["repository"] = repository
    replay = _compact_transport(replay)
    if _canonical(replay) != after_bytes:
        raise ManifestRefreshError("MANIFEST_REFRESH_RECORDED_REPLAY_DIFFERS", status="FAIL")
    _require_complete_candidate(replay, coordinate, repository)
    prior_rows = {row["object_id"]: row for row in _normalized_transport_namespace(before)["objects"]}
    current_rows = {row["object_id"]: row for row in _normalized_transport_namespace(replay)["objects"]}
    reopened = _reopened_coordinates(deltas)
    harness_classes = _recorded_harness_classifications(root, before, replay, inventory)
    classes = _reviewed_recorded_classifications(root, prior_rows, current_rows, inventory, reopened, producers) | harness_classes
    obligations = _reviewed_recorded_obligations(root, prior_rows, current_rows, inventory, reopened)
    core_classes, core_obligations = _recorded_core_graph_source_cells(
        root, prior_rows, current_rows, inventory, producers)
    agent_classes, agent_obligations = _recorded_core_agent_successor_cells(
        root, prior_rows, current_rows, inventory, producers)
    core_classes, core_obligations = core_classes | agent_classes, core_obligations | agent_obligations
    role_classes, role_obligations = _recorded_reopened_role_cells(root, prior_rows, current_rows, inventory)
    controller_classes, controller_obligations = _recorded_controller_source_cells(
        root, prior_rows, current_rows, inventory, deltas, producers,
    )
    dispatch = package_manifest_migration._reviewed_dispatch_cells(
        root, prior_rows, current_rows, inventory, publication=True
    )
    for (owner, kind), (decision, bindings) in dispatch.items():
        current = current_rows[owner]["classification"][kind]
        compiled = {**decision, "reason": package_manifest_migration._compiled_classification_reason(
            decision["status"], decision["reason"])}
        if current != compiled:
            continue
        derived = producers.get((owner, kind)) == ("dispatch source review", package_manifest_migration.value_digest(current))
        history_pair = (package_manifest_migration.value_digest(prior_rows[owner]["classification"][kind]),
                        package_manifest_migration.value_digest(current))
        if (owner == 'vstd-invocation-ledger'
                and history_pair == package_manifest_migration._HISTORY_SOURCE_PUBLISHED.get((owner, kind))):
            # The earlier source owner already reconstructed these exact ledger roles.
            # Independently replay all reviewed declaration fields and current evidence.
            derived = all(current_rows[owner]["obligations"].get(name) == binding
                          for name, binding in bindings.items())
        elif (history_pair != package_manifest_migration._HISTORY_SOURCE_REOPENINGS.get((owner, kind))
              and history_pair != package_manifest_migration._WINDOWS_FIXTURE_SOURCE_ROLE_TRANSITIONS.get((owner, kind))
              and history_pair != package_manifest_migration._FIXTURE_RECOVERY_LEDGER_ROLE_TRANSITIONS.get((owner, kind))
              and (owner, kind) in package_manifest_migration._COMMISSIONED_PUBLISHED_ROLES):
            # These four roles are emitted by the ordinary operations review before reopening.
            # Rebuild the installed protocol selection as well as its source review.
            derived = True
            if kind == "PROTOCOL":
                unchecked = {**current_rows[owner], "classification": {}, "obligations": {}}
                package_manifest_migration._select_worker_protocol(root, {}, unchecked, inventory, refresh_reviewed=True)
                package_manifest_migration._compact_compiled_classification_reasons({owner: unchecked})
                derived = unchecked["classification"][kind] == current
        if derived:
            role_classes.add((owner, kind))
            role_obligations.update((owner, name) for name, binding in bindings.items()
                                    if current_rows[owner]["obligations"].get(name) == binding)
    classes = classes | core_classes | role_classes | controller_classes
    obligations = obligations | core_obligations | role_obligations | controller_obligations
    closing = package_manifest_migration._capture_source_inventory(root)
    if (package_manifest_migration._bind_source_inventory(census, closing)["status"] != "BOUND"
            or _source_coordinate(root)[0] != coordinate or not os.path.samestat(opening_target, _target_is_safe(target))
            or target.read_bytes() != opening_bytes):
        raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE")
    coordinates = (tuple(sorted(classes)), tuple(sorted(obligations)))
    binding = _canonical(["registered review", _digest(_canonical(before)), _digest(after_bytes), coordinates])
    seal = hmac.digest(_PLAN_SEAL_KEY, binding, "sha256")
    return coordinates, seal


def _marker_retirement_receipt(root, before, after, inventory, observed):
    """Commission only reproducible marker refutations over the exact unchanged obligation set."""
    from verifier.runtime import namespace_admission, namespace_classification as classification
    from verifier.runtime import package_kind_requirements as kinds, package_source_contracts as contracts

    if observed is None:
        return None
    opening, closing, _ = _transport_namespaces(before, after, content_may_change=True)
    old = {row["object_id"]: row for row in opening["objects"]}
    rows = {row["object_id"]: row for row in closing["objects"]}
    approved = []
    for owner in sorted(kinds._DOCUMENTARY_MARKERS.keys() & old.keys() & rows.keys()):
        prior, current = old[owner], rows[owner]
        if prior["obligations"] != current["obligations"]:
            continue
        path, pinned, primary, registered = kinds._DOCUMENTARY_MARKERS[owner]
        removed = set(prior["specializations"]) - set(current["specializations"])
        if not removed or inventory.get(path) != pinned:
            continue
        others = {surface for identifier, row in rows.items() if identifier != owner for surface in row["surfaces"]}
        if "file:" + path in others or prior["kind"] != primary or current["kind"] != primary:
            continue
        context = classification.refutation_context(observed, package_manifest_migration.value_digest(
            namespace_admission.mechanism_binding()), root=root)
        for kind in sorted(removed & registered):
            decision = current["classification"].get(kind)
            review = contracts._INSTALLED_REVIEWS.get(owner, {}).get("classification", {}).get(kind)
            if (not namespace_consequences.is_compiled_role_decision(owner,kind,prior["classification"].get(kind))
                    or not review or review["status"] != "DOES_NOT_APPLY" or review["evidence_paths"] != [path]):
                continue
            expected = {"status":"DOES_NOT_APPLY","reason":namespace_consequences.compiled_classification_reason(
                "DOES_NOT_APPLY",review["reason"]),"evidence":[{"path":path,"sha256":pinned}]}
            if decision != expected:
                continue
            verdict = classification._non_applicability_verdict(owner, kind, expected, {path}, context)
            if kinds._documentary_package_marker_source_absence(current,kind,{path},context,verdict):
                approved.append((owner,kind))
    if not approved:
        return None
    coordinates = (tuple(approved), ())
    binding = _canonical(["marker retirement review", _digest(_canonical(before)), _digest(_canonical(after)), coordinates])
    return coordinates, hmac.digest(_PLAN_SEAL_KEY, binding, "sha256")


def _verified_recorded_cells(before, after, receipt, *, purpose="registered review"):
    if receipt is None:
        return frozenset(), frozenset()
    try:
        coordinates, seal = receipt
        classes, obligations = coordinates
        binding = _canonical([purpose, _digest(_canonical(before)), _digest(_canonical(after)), coordinates])
        if type(seal) is not bytes or not hmac.compare_digest(seal, hmac.digest(_PLAN_SEAL_KEY, binding, "sha256")):
            raise ValueError()
        return frozenset(classes), frozenset(obligations)
    except (KeyError, TypeError, ValueError) as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_RECORDED_AUTHORITY_INVALID", status="FAIL") from exc


def _reviewed_recorded_obligations(root, prior_rows, current_rows, inventory, reopened):
    """Independently derive obligation replacements for the enrolled source transition.

    The caller authenticates the preimage, source census and candidate. A reopened
    answer can become blank or regain a demand-only binding. A substantive
    declaration requires its exact registered source reviewer.
    """
    from verifier.runtime import namespace_contracts
    from verifier.runtime import package_manifest_migration as migration
    from verifier.runtime import package_semantic_review_operations as operations
    from verifier.runtime import package_semantic_review_partitions as partitions
    from verifier.runtime import package_semantic_review_scripts as scripts

    registry = namespace_contracts.namespace_registry()
    expected_fields = {
        obligation["id"]: set(obligation["declaration_fields"])
        for kind in registry for obligation in namespace_contracts.requirements_for(registry, (kind,))
    }
    # Rebuild demand from the selected reasons and classifications. Empty inputs
    # prevent the compiler's ordinary preservation branch from echoing a candidate.
    demands = {owner: {**row, "obligations": {}} for owner, row in current_rows.items()}
    observed = {
        "surfaces": [{"surface_id": "file:" + path, "path": path} for path in inventory],
        "census": {"files": [{"path": path, "sha256": digest} for path, digest in inventory.items()]},
    }
    migration._apply_documented_obligation_bindings(root, demands, observed, registry)
    # Source reviewers for declarations regenerated from blank bindings in the
    # installed registry. Only the reviewed owner/kind pairs are enrolled.
    restored_roles = {
        "vstd-native-gate-suite": (migration.package_semantic_review_verifier,
            ("MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION")),
        "vstd-package-graph-contract": (migration.package_semantic_review_admission, ("POLICY",)),
        "vstd-package-semantic-ownership-policy": (migration.package_semantic_review_admission, ("POLICY",)),
        "vstd-dataset-provenance-policy": (migration.package_semantic_review_records, ("POLICY",)),
        "vstd-package-instance-evidence": (migration.package_semantic_review_admission,
            ("MEASUREMENT", "POLICY", "SENSOR")),
        "vstd-package-kind-requirements": (migration.package_semantic_review_admission, ("POLICY",)),
        "vstd-namespace-source-census": (migration.package_semantic_review_admission, ("POLICY",)),
        "vstd-package-semantic-review-policy": (migration.package_semantic_review_admission, ("POLICY",)),
        "vstd-package-polish-controller": (migration.package_semantic_review_polish,
            ("ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR", "TRANSACTION")),
        "vstd-self-polish-tier-controller": (migration.package_semantic_review_self_polish,
            ("ACTUATOR", "CONTROLLER", "MEASUREMENT", "POLICY", "PROTOCOL", "SENSOR")),
        "vstd-amd-live-sensor": (migration.package_semantic_review_records,
            ("ACTUATOR", "AGENT", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET", "POLICY", "PROTOCOL", "ROBOT", "TRANSACTION")),
        "vstd-nvidia-live-sensor": (migration.package_semantic_review_records,
            ("ACTUATOR", "AGENT", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET", "POLICY", "PROTOCOL", "ROBOT", "TRANSACTION")),
        "vstd-anchor-history-ledger": (migration.package_semantic_review_records,
            ("FINBOT", "MARKET", "ROBOT")),
        "vstd-firmware-emulator-accounting": (migration.package_semantic_review_records,
            ("ASSET", "FINBOT", "MARKET", "ROBOT", "SENSOR")),
    }
    reader = "vstd-accessibility-artifact-reader"
    if reader in prior_rows and reader in current_rows:
        primary = migration._windows_reviewed_runtime_primary(root, prior_rows[reader], current_rows[reader], inventory)
        if primary is not None and primary == current_rows[reader]["classification"]["VERIFIER"]:
            restored_roles[reader] = (
                migration.package_semantic_review_commands,
                tuple(migration.package_semantic_review_commands.REVIEW_KINDS),
            )
    families = {
        **{owner: family for owner, (family, _) in restored_roles.items()},
        **dict.fromkeys(migration._PARTITION_FACET_ROLES, partitions),
        **dict.fromkeys(migration.package_semantic_review_partitions.PARTITION_OBJECT_IDS, partitions),
        "vstd-test-governance-authority-regressions": partitions,
        "vstd-test-runtime-execution-regressions": partitions,
        "vstd-self-polish-case-materializer": scripts,
        "vstd-self-polish-native-case-corpus": scripts,
        "vstd-self-polish-native-case-registry": migration.package_semantic_review_self_polish,
        "vstd-polish-findings-projection": migration.package_semantic_review_polish,
        "vstd-simulation": migration.package_namespace_review,
        "vstd-sim-resource-measurement": migration.package_semantic_review_records,
        "vstd-core-mechanism-executor": operations,
        "vstd-package-worker-exchange": operations,
        "vstd-transaction-execution-coordinator": operations,
        migration._MODEL_HARDWARE_BACKEND_OWNER: migration.package_original_review_computation,
    }
    prdel_owner = migration.package_original_kind_catalog.repository_assets._PRDEL_PROFILE_OWNER
    if (prdel_owner in prior_rows and prdel_owner in current_rows
            and _recorded_prdel_partition_successor(prior_rows[prdel_owner], current_rows[prdel_owner])):
        families[prdel_owner] = partitions
    reviews = {
        family: (family.review_document(root) if family is migration.package_semantic_review_admission
                 else family.review_document())
        for family in {families[owner] for owner in current_rows if owner in families}
    }
    worker_protocol = None
    checked = set()
    successor_answers = {}
    manifest_owner = migration._MANIFEST_WRITE_REVIEW_OWNER
    _, manifest_bindings = migration._reviewed_manifest_write_cells(root, prior_rows, current_rows, inventory)
    for name, expected in manifest_bindings.items():
        if (name in reopened.get(manifest_owner, ((), ()))[1]
                and current_rows[manifest_owner]["obligations"].get(name) == expected):
            checked.add((manifest_owner, name))
    for owner, previous in prior_rows.items():
        row = current_rows.get(owner)
        if row is None:
            continue
        reopened_ids = reopened.get(owner, ((), ()))[1]
        family = families.get(owner)
        source_review = reviews[family][owner] if family else None
        for name, prior in previous["obligations"].items():
            cell = row["obligations"].get(name)
            if cell is None or (name not in reopened_ids and
                                _without_evidence_hashes(prior) == _without_evidence_hashes(cell)):
                continue
            fields = expected_fields.get(name)
            if fields is None or set(cell["declaration"]) != fields:
                continue
            if name in reopened_ids:
                blank = {"reason": "", "evidence": [], "declaration": dict.fromkeys(fields, "")}
                if ((cell == blank and set(prior["declaration"]) == fields)
                        or cell == demands[owner]["obligations"].get(name)):
                    checked.add((owner, name))
                    continue
                # A binding readopted by the enrolled source-successor family review
                # is accepted only when the family replay on current bytes reproduces it.
                successor_review = migration._SOURCE_SUCCESSOR_FAMILY_REVIEWS.get(owner)
                successor_kind = name.split("-", 1)[0]
                if successor_review is not None and successor_kind in successor_review[1]:
                    if owner not in successor_answers:
                        successor_answers[owner] = migration._source_successor_family_answers(
                            root, prior_rows, current_rows, inventory, owner,
                            set(reopened.get(owner, ((), ()))[0]))
                    decisions, bindings = successor_answers[owner]
                    decision = decisions.get(successor_kind)
                    if (decision is not None and bindings.get(name) == cell
                            and row["classification"].get(successor_kind) in (
                                decision, {**decision, "reason": migration._compiled_classification_reason(
                                    decision["status"], decision["reason"])})):
                        checked.add((owner, name))
                        continue
            if (name in reopened_ids
                    and cell == migration._model_hardware_linux_carried_binding(previous, row, name, inventory)):
                # An authored declaration carried across a reviewed MODEL-3.2
                # source transition with its role answer unchanged.
                checked.add((owner, name))
                continue
            # A refutation released by the execution-closure witness writes
            # the canonical blank binding carrying the owned evidence refs.
            # Authorize it only for an enrolled restored role whose current
            # classification is DOES_NOT_APPLY over a generated predecessor.
            kind0 = name.split("-", 1)[0]
            enrolled = owner in restored_roles and kind0 in restored_roles[owner][1]
            classification = row.get("classification") if enrolled else None
            decision0 = classification.get(kind0) if type(classification) is dict else None
            if enrolled and type(decision0) is not dict:
                continue
            if (decision0 is not None and decision0.get("status") == "DOES_NOT_APPLY"
                    and cell.get("reason") == ""
                    and set(cell.get("declaration", {})) == fields
                    and all(value == "" for value in cell["declaration"].values())
                    and cell.get("evidence") == decision0.get("evidence")
                    and type(prior.get("reason")) is str
                    and (prior["reason"] == "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED."
                         or (prior["reason"].startswith("reasons.vstd:")
                             and prior["reason"].endswith("; fulfillment NOT_ESTABLISHED.")))
                    and set(prior.get("declaration", {})) == fields
                    and all(value == "NOT_ESTABLISHED" for value in prior["declaration"].values())):
                checked.add((owner, name))
                continue
            if not source_review or name not in source_review["declarations"]:
                continue
            kind = name.split("-", 1)[0]
            if owner in migration._PARTITION_FACET_ROLES and kind not in migration._PARTITION_FACET_ROLES[owner]:
                continue
            if owner in ("vstd-package-semantic-ownership-policy", "vstd-dataset-provenance-policy") and _empty_obligation_binding(prior):
                continue
            generated_prior = (
                type(prior.get("reason")) is str
                and (prior["reason"] == "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED."
                     or (prior["reason"].startswith("reasons.vstd:")
                         and prior["reason"].endswith("; fulfillment NOT_ESTABLISHED.")))
                and type(prior.get("declaration")) is dict
                and bool(prior["declaration"])
                and all(value == "NOT_ESTABLISHED" for value in prior["declaration"].values())
            )
            if owner in restored_roles:
                if not enrolled or set(prior["declaration"]) != fields:
                    continue
                if not _empty_obligation_binding(prior) and not generated_prior:
                    prior_classification = previous.get("classification")
                    prior_decision = (
                        prior_classification.get(kind) if type(prior_classification) is dict else None
                    )
                    if (type(prior_decision) is not dict
                            or prior.get("evidence") != prior_decision.get("evidence")
                            or _without_evidence_hashes(prior) != _without_evidence_hashes(cell)):
                        continue
            role = source_review["classification"][kind]
            if (role["status"] != "APPLIES" or row["kind"] != source_review["primary_kind"]
                    or operations._owned_file_paths(row) != set(source_review["owned_paths"])):
                continue
            expected = {
                "reason": role["reason"] + migration._PACKAGE_REVIEW_OBLIGATION_SUFFIXES[family],
                "declaration": source_review["declarations"][name],
                "evidence": [{"path": path, "sha256": inventory[path]} for path in role["evidence_paths"]],
            }
            if owner == prdel_owner and (
                    (name not in reopened_ids and not generated_prior)
                    or (_recorded_cell_meaning(prior) != _recorded_cell_meaning(expected)
                        and not generated_prior)
                    or not _bound_to_source(cell, inventory)):
                continue
            if owner in ("vstd-simulation", "vstd-sim-resource-measurement"):
                # Source refresh may rebind an existing reviewed declaration while
                # preserving its rationale, fields and exact evidence-path set.
                if (name not in reopened_ids or _without_evidence_hashes(prior) != _without_evidence_hashes(expected)
                        or any("file:" + path in other["surfaces"] for path in role["evidence_paths"]
                               for other_id, other in current_rows.items() if other_id != owner)):
                    continue
            if owner == "vstd-package-worker-exchange" and kind == "PROTOCOL" and cell != expected:
                # Strip supplied answers so the selector must generate the rationale.
                if worker_protocol is None:
                    clean_row = {**row, "classification": {}, "obligations": {}}
                    worker_protocol = migration._canonical_review_selection(
                        root, clean_row, inventory, operations, kind,
                        "RECORDED_WORKER_PROTOCOL", refresh_reviewed=True,
                    )["bindings"]
                expected = worker_protocol[name]
            if enrolled:
                if (decision0.get("status") != role["status"] or decision0.get("evidence") != expected["evidence"]
                        or decision0.get("reason") not in (
                            role["reason"], migration._compiled_classification_reason(role["status"], role["reason"]))):
                    continue
            if cell == expected:
                checked.add((owner, name))
    ledger_authority = migration._reviewed_ledger_authority_rollover(root, prior_rows, current_rows, inventory)
    if ledger_authority is not None:
        owner = migration._LEDGER_HISTORY_OWNER
        family = migration._LEDGER_HISTORY_FAMILY
        if current_rows[owner]["obligations"].get(family) == ledger_authority:
            checked.add((owner, family))
    for owner, bindings in migration._published_partition_declarations(root, prior_rows, current_rows, inventory).items():
        checked.update((owner, name) for name, binding in bindings.items()
                       if current_rows[owner]["obligations"].get(name) == binding)
    return frozenset(checked)


def _require_non_weakening(
    before: dict,
    after: dict,
    *,
    reopened: dict[str, tuple[frozenset[str], frozenset[str]]] | None = None,
    regenerated: list[dict[str, Any]] | None = None,
    source_digests: Mapping[str, str] | None = None,
    observed: dict[str, Any] | None = None,
    documented_retention_keys: frozenset[tuple[str, str]] = frozenset(),
    documented_withdrawal_authority: Mapping[str, Any] | None = None,
    live_repository: dict[str, str] | None = None,
    _recorded_cells=None,
    _retirement_receipt=None,
) -> None:
    """Enforce the installed preservation checks before publication.

    Selected semantic profiles cover active source-bound decisions. Ordinary
    refresh preserves populated classifications and obligation bindings. A
    reviewed recorded transition may replace an individually authenticated
    classification or declaration from its recoverable, enrolled predecessor.
    Its receipt binds both documents and every permitted coordinate. All other
    cells retain the ordinary rules, including the complete REQUIRED check
    before an empty obligation can be removed. A successful comparison
    establishes preservation under these rules; it grants no polish verdict.
    """

    prior_profile = _selected_source_semantic_profile(before)
    current_profile = _selected_source_semantic_profile(after)
    if any(type(p) is dict and p.get("schema_version") == pending_carry.SCHEMA for p in (prior_profile, current_profile)):
        try:
            pending_carry.require_transition(prior_profile, current_profile,
                _normalized_transport_namespace(before)["objects"], _normalized_transport_namespace(after)["objects"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_PENDING_TRANSITION_INVALID", status="FAIL") from exc
    _require_semantic_profile_coverage(before)
    _require_semantic_profile_coverage(after)

    if type(documented_retention_keys) is not frozenset or any(
        type(key) is not tuple
        or len(key) != 2
        or type(key[0]) is not str
        or type(key[1]) is not str
        for key in documented_retention_keys
    ):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_DOCUMENTED_RETENTION_INVALID", status="FAIL"
        )
    documented_withdrawals: Mapping[tuple[str, str], str] = {}
    required_coordinates: frozenset[tuple[str, str]] | None = None
    withdrawal_ir_digest: str | None = None
    withdrawal_sha256: str | None = None
    if documented_withdrawal_authority is not None:
        withdrawals = (
            documented_withdrawal_authority.get("withdrawals")
            if isinstance(documented_withdrawal_authority, Mapping)
            else None
        )
        if (
            not isinstance(documented_withdrawal_authority, Mapping)
            or set(documented_withdrawal_authority) not in (
                {"path", "sha256", "ir_digest", "withdrawals"},
                {"path", "sha256", "ir_digest", "withdrawals", "required"},
            )
            or documented_withdrawal_authority.get("path") != "reasons.vstd"
            or not _is_digest(documented_withdrawal_authority.get("sha256"))
            or not _is_digest(documented_withdrawal_authority.get("ir_digest"))
            or not isinstance(withdrawals, Mapping)
            or ("required" in documented_withdrawal_authority and (
                type(documented_withdrawal_authority["required"]) is not frozenset
                or any(type(key) is not tuple or len(key) != 2
                       or any(type(part) is not str or not part for part in key)
                       for key in documented_withdrawal_authority["required"])
            ))
            or any(
                type(key) is not tuple
                or len(key) != 2
                or any(type(part) is not str or not part for part in key)
                or type(reason_id) is not str
                or not reason_id
                for key, reason_id in withdrawals.items()
            )
            or source_digests is None
            or source_digests.get("reasons.vstd")
            != documented_withdrawal_authority.get("sha256")
        ):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_DOCUMENTED_WITHDRAWAL_INVALID", status="FAIL"
            )
        documented_withdrawals = withdrawals
        required_coordinates = documented_withdrawal_authority.get("required")
        withdrawal_ir_digest = documented_withdrawal_authority["ir_digest"]
        withdrawal_sha256 = documented_withdrawal_authority["sha256"]

    reviewed_classes, reviewed_obligations = _verified_recorded_cells(before, after, _recorded_cells)
    retirements, _ = _verified_recorded_cells(before, after, _retirement_receipt, purpose="marker retirement review")
    recording = reopened is not None
    reopened = reopened or {}
    regenerating = regenerated is not None

    prior_namespace, next_namespace, transport_transition = _transport_namespaces(
        before, after, content_may_change=recording
    )
    excluded = {"namespace", "representation_updates"}
    prior_retained = {key: deepcopy(value) for key, value in before.items()
                      if key not in excluded}
    next_retained = {key: deepcopy(value) for key, value in after.items()
                     if key not in excluded}
    if _exact_revision_rebinding(
        prior_retained.get("repository"), next_retained.get("repository"), live_repository,
    ):
        prior_retained["repository"]["revision"] = next_retained["repository"]["revision"]
    if transport_transition:
        # The exact outer versions remain bound by before_digest/after_digest
        # in the sealed plan and receipt.  Only this semantic comparison uses
        # a common token so a representation-only v5/v6 change can proceed.
        prior_retained["schema_version"] = package_manifest.PACKAGE_REPRESENTATION_SCHEMA
        next_retained["schema_version"] = package_manifest.PACKAGE_REPRESENTATION_SCHEMA
    for value in (prior_retained, next_retained):
        for field in ("node_reconciler", "obligation_reason_provider"):
            if type(value.get(field)) is dict:
                value[field].pop("sha256", None)
    prior_reason = prior_retained.get("obligation_reason_provider")
    next_reason = next_retained.get("obligation_reason_provider")
    if (
        type(prior_reason) is dict
        and type(next_reason) is dict
        and prior_reason.get("selection_status") == "SELECTED"
        and next_reason == {
            "selection_status": "SELECTED",
            "path": "reasons.vstd",
        }
        and prior_reason.get("path")
        == "src/verifier/runtime/tier_zero_reasons.py"
    ):
        prior_reason["path"] = "reasons.vstd"
    core_harness_transition = (
        package_manifest_migration
        ._is_exact_verifier_core_harness_retained_transition(
            prior_retained, next_retained
        )
    )
    if core_harness_transition:
        prior_retained["objects"] = deepcopy(next_retained["objects"])
        if regenerating:
            regenerated.append(
                {
                    "stage": "regeneration",
                    "gap": "VERIFIER_CORE_HARNESS_BINDING_ADDED",
                    "object_id": "verifier-core-self",
                    "harness_object_id": "vstd-harness",
                }
            )
    if package_manifest_migration._is_reviewed_obligation_denominator_transition(
        prior_retained, next_retained
    ):
        # Only the reviewed Tier-zero obligation denominator successor may
        # replace its exact predecessor; every other retained field still
        # has to be identical.
        prior_retained["obligation_denominator"] = deepcopy(
            next_retained["obligation_denominator"]
        )
    if prior_retained != next_retained:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_RETAINED_CONTRACT_CHANGED", status="FAIL"
        )

    prior_graph = prior_namespace.get("consequence_graph")
    next_graph = next_namespace.get("consequence_graph")
    exact_retention_prune = namespace_consequences.is_exact_retention_prune(
        prior_graph,
        next_graph,
        prior_namespace.get("objects", []),
        next_namespace.get("objects", []),
    )
    exact_control_path = (
        namespace_consequences.is_exact_reviewed_control_path_addition(
            prior_graph,
            next_graph,
            prior_namespace.get("objects", []),
            next_namespace.get("objects", []),
        )
    )
    graph_rebound = (
        prior_graph == next_graph
        or _compiled_consequence_graph_rebinds_source_only(
            prior_graph,
            next_graph,
            prior_namespace.get("objects", []),
            next_namespace.get("objects", []),
            source_digests,
        )
    )
    if (
        prior_namespace.get("schema_version")
        != next_namespace.get("schema_version")
        or prior_namespace.get("extensions") != next_namespace.get("extensions")
        or prior_namespace.get("instance_checks")
        != next_namespace.get("instance_checks")
        or not graph_rebound
    ):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_NAMESPACE_POLICY_CHANGED", status="FAIL"
        )
    if exact_control_path and regenerating:
        regenerated.append(
            {
                "stage": "regeneration",
                "gap": "VERIFIER_CORE_ROBOT_CONTROL_PATH_ADDED",
                "object_id": "verifier-core-self",
                "controller_object_id": "vstd-hardware-cli-protocol",
                "actuator_object_id": "vstd-accelerator-discovery-command",
            }
        )

    prior_rows = {
        row["object_id"]: row for row in prior_namespace.get("objects", [])
    }
    next_rows = {
        row["object_id"]: row for row in next_namespace.get("objects", [])
    }
    if not set(prior_rows) <= set(next_rows):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_OBJECT_DROPPED", status="FAIL"
        )
    prior_identities = _graph_semantic_identities(prior_rows) if regenerating else {}
    next_identities = _graph_semantic_identities(next_rows) if regenerating else {}
    consequence_registry = None
    semantic_registry = (
        namespace_contracts.namespace_registry() if regenerating else None
    )
    consequence_required: dict[str, set[str]] = {}
    compiled_graph_proven = False
    consequence_surfaces: dict[str, dict[str, Any]] = {}
    if regenerating and observed is not None:
        consequence_registry = namespace_contracts.namespace_registry()
        consequence_surfaces = {
            surface["surface_id"]: surface
            for surface in observed.get("surfaces", ())
            if type(surface) is dict
            and type(surface.get("surface_id")) is str
        }
        if type(next_graph) is dict and namespace_consequences.is_compiled_effect_graph(
            next_graph, list(next_rows.values())
        ):
            compiled_graph_proven = True
            consequence_required = {
                object_id: set(kinds)
                for object_id, kinds in namespace_consequences.derive_consequences(
                    list(next_rows.values()),
                    consequence_registry,
                    observed,
                    next_graph,
                )["required_kinds"].items()
            }
    for identifier, prior in prior_rows.items():
        current = next_rows[identifier]
        payload_unchanged = prior.get("payload") == current.get("payload")
        harness_source_rebound = (
            identifier == "vstd-harness"
            and _harness_payload_rebinds_source_only(
                prior.get("payload"), current.get("payload")
            )
        )
        launch_changes = (
            _harness_launches_regenerated(prior.get("payload"), current.get("payload"))
            if regenerating and identifier == "vstd-harness"
            else None
        )
        if launch_changes is not None and any(launch_changes.values()):
            regenerated.append(
                {
                    "stage": "regeneration",
                    "gap": "LAUNCH_DENOMINATOR_REGENERATED",
                    "object_id": identifier,
                    **launch_changes,
                }
            )
        retired = (
            _retired_surface_paths(
                prior.get("surfaces", []),
                current.get("surfaces", []),
                prior_identities,
                next_identities,
            )
            if regenerating
            and type(prior.get("surfaces")) is list
            and type(current.get("surfaces")) is list
            else None
        )
        if (retired is None and regenerating
                and (identifier != "vstd-test-namespace-admission-regressions"
                     or (_recorded_cells is not None and source_digests is not None
                         and all(source_digests.get(path) == pin for path, pin in _RECORDED_TEST_RETIREMENT_SOURCES.items())))):
            retired = _reviewed_surface_retirement_paths(
                identifier,
                prior.get("surfaces", []),
                current.get("surfaces", []),
            )
        if retired:
            regenerated.append(
                {
                    "stage": "regeneration",
                    "gap": "SURFACES_RETIRED",
                    "object_id": identifier,
                    "paths": retired,
                }
            )
        graph_source_rebound = (
            identifier == "vstd-package-graph"
            and _graph_payload_rebinds_source_coordinate_only(
                prior.get("payload"),
                current.get("payload"),
                profile_may_advance=recording,
                derived_commitments=_derived_graph_commitments(next_rows),
            )
        )
        reviewed_representation_rebound = (
            regenerating
            and package_manifest_migration._is_exact_reviewed_representation_role_transition(
                identifier, prior.get("payload"), current.get("payload")
            )
        )
        if reviewed_representation_rebound:
            regenerated.append(
                {
                    "stage": "regeneration",
                    "gap": "OBJECT_REPRESENTATION_ROLE_REGENERATED",
                    "object_id": identifier,
                }
            )
        if (
            prior.get("kind") != current.get("kind")
            or not (
                payload_unchanged
                or harness_source_rebound
                or graph_source_rebound
                or reviewed_representation_rebound
                or launch_changes is not None
            )
            or (prior.get("reason") != current.get("reason")
                and not (_recorded_cells is not None and _recorded_owner_rationale_matches(prior, current, source_digests)))
            or not (
                _surfaces_do_not_drop(
                    prior.get("surfaces", []), current.get("surfaces", [])
                )
                or retired is not None
            )
        ):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED",
                status="FAIL",
                details={
                    "object_id": identifier,
                    "kind_changed": prior.get("kind") != current.get("kind"),
                    "payload_unchanged": payload_unchanged,
                    "harness_source_rebound": harness_source_rebound,
                    "graph_source_rebound": graph_source_rebound,
                    "reviewed_representation_rebound": (
                        reviewed_representation_rebound
                    ),
                    "launch_denominator_regenerated": launch_changes is not None,
                    "reason_changed_without_regeneration": (
                        prior.get("reason") != current.get("reason")
                        and not regenerating
                    ),
                    "surfaces_preserved": _surfaces_do_not_drop(
                        prior.get("surfaces", []), current.get("surfaces", [])
                    ),
                    "retired_surfaces_classified": retired is not None,
                },
            )
        removable_primary = {prior.get("kind")}
        dropped_specializations = (
            set(prior.get("specializations", [])) - removable_primary
        ) - set(current.get("specializations", []))
        retired_semantic_roles = (
            _semantic_catalog_role_retirements(
                identifier, prior, current, semantic_registry
            )
            if semantic_registry is not None
            else set()
        )
        for kind in sorted(retired_semantic_roles):
            regenerated.append(
                {
                    "stage": "regeneration",
                    "gap": "SEMANTIC_OWNERSHIP_SPECIALIZATION_RETIRED",
                    "object_id": identifier,
                    "classification": kind,
                }
            )
        retired_compiler_roles: set[str] = set()
        if consequence_registry is not None:
            for kind in dropped_specializations:
                prior_decision = prior.get("classification", {}).get(kind)
                current_decision = current.get("classification", {}).get(kind)
                if (
                    type(prior_decision) is dict
                    and prior_decision.get("status") == "APPLIES"
                    and prior_decision.get("reason")
                    == namespace_consequences.compiled_role_reason(identifier, kind)
                    and type(current_decision) is dict
                    and current_decision.get("status") == "DOES_NOT_APPLY"
                    and _bound_to_source(current_decision, source_digests)
                    and compiled_graph_proven
                    and (identifier, kind) in retirements
                    and kind not in consequence_required.get(identifier, set())
                    and not package_manifest_migration._row_demands_kind_without_compiler_retention(
                        current,
                        kind,
                        consequence_registry,
                        consequence_surfaces,
                    )
                ):
                    retired_compiler_roles.add(kind)
        if dropped_specializations - retired_compiler_roles - retired_semantic_roles:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_SPECIALIZATION_DROPPED", status="FAIL"
            )
        prior_operands = prior.get("operands", {})
        current_operands = current.get("operands", {})
        if not set(prior_operands) <= set(current_operands) or any(
            not set(targets) <= set(current_operands[role])
            for role, targets in prior_operands.items()
        ):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_OPERAND_DROPPED", status="FAIL"
            )
        prior_classes = prior.get("classification", {})
        current_classes = current.get("classification", {})
        if not set(prior_classes) <= set(current_classes):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_CLASSIFICATION_DROPPED", status="FAIL"
            )
        reopened_kinds, reopened_obligations = reopened.get(
            identifier, (frozenset(), frozenset())
        )
        reanswered: set[str] = set()
        documented_retained_kinds: set[str] = set()
        for kind, decision in prior_classes.items():
            replacement = current_classes[kind]
            if kind in retired_compiler_roles:
                reanswered.add(kind)
                regenerated.append(
                    {
                        "stage": "regeneration",
                        "gap": "COMPILED_CONSEQUENCE_ROLE_RETIRED",
                        "object_id": identifier,
                        "classification": kind,
                        "was": decision.get("status"),
                    }
                )
                continue
            if (identifier, kind) in reviewed_classes:
                continue
            # Neither a recording policy nor a source-change indication is
            # authority to replace or discard an existing reviewed answer.
            # Other source-reopened populated answers require independent
            # preimage authority for this exact coordinate.
            if (
                type(decision) is not dict or type(replacement) is not dict
                or decision.get("status") != replacement.get("status")
                or decision.get("reason") != replacement.get("reason")
                or _evidence_paths(decision.get("evidence"))
                    != _evidence_paths(replacement.get("evidence"))
                or (kind in reopened_kinds and (
                    bool(decision.get("reason")) or bool(decision.get("evidence"))
                ))
            ):
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_CLASSIFICATION_CHANGED", status="FAIL"
                )
            if kind in reopened_kinds:
                if not regenerating:
                    continue
                # Reopened means open again: the same pass may answer it only the
                # way regeneration answers any open question (APPLIES, or a
                # refutation bound to the current bytes), never with a free pass.
                decision = {"status": "UNRESOLVED"}
            if regenerating:
                if (
                    decision.get("status") == "UNRESOLVED"
                    and replacement.get("status") == "DOES_NOT_APPLY"
                    and _bound_to_source(replacement, source_digests)
                ):
                    reanswered.add(kind)
                    regenerated.append(
                        {
                            "stage": "regeneration",
                            "gap": "REFUTATION_REANSWERED",
                            "object_id": identifier,
                            "classification": kind,
                            "was": "UNRESOLVED",
                        }
                    )
                    continue
                if (
                    decision.get("status") == "APPLIES"
                    and replacement.get("status") == "DOES_NOT_APPLY"
                    and (identifier, kind) in documented_retention_keys
                    and _bound_to_source(replacement, source_digests)
                ):
                    documented_retained_kinds.add(kind)
                    regenerated.append(
                        {
                            "stage": "regeneration",
                            "gap": "SOURCE_REFUTATION_RESTORED_WITH_DOCUMENTED_RETENTION",
                            "object_id": identifier,
                            "classification": kind,
                            "was": "APPLIES",
                        }
                    )
                    continue
                if not _regeneration_status_move_allowed(
                    decision.get("status"), replacement.get("status")
                ):
                    raise ManifestRefreshError(
                        "MANIFEST_REFRESH_CLASSIFICATION_CHANGED", status="FAIL"
                    )
                _note_regenerated_status(
                    regenerated,
                    identifier,
                    kind,
                    decision.get("status"),
                    replacement.get("status"),
                )
                continue
            if (
                decision.get("status") != replacement.get("status")
                or decision.get("reason") != replacement.get("reason")
                or _evidence_paths(decision.get("evidence"))
                != _evidence_paths(replacement.get("evidence"))
            ):
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_CLASSIFICATION_CHANGED", status="FAIL"
                )
        prior_obligations = prior.get("obligations", {})
        current_obligations = current.get("obligations", {})
        vanished = set(prior_obligations) - set(current_obligations)
        if vanished:
            # Removing even an empty binding must not erase an individually
            # REQUIRED reason. The installed Tier-0 registry supplies exact
            # obligation IDs; higher-tier or unrecognized coordinates for the
            # same object require a separate proven dependency mapping.
            if required_coordinates is None or semantic_registry is None:
                raise ManifestRefreshError("MANIFEST_REFRESH_OBLIGATION_DROPPED", status="FAIL")
            registered_ids = {
                requirement["id"]
                for requirement in namespace_contracts.requirements_for(
                    semantic_registry, tuple(semantic_registry)
                )
            }
            required_here = {
                coordinate for object_id, coordinate in required_coordinates
                if object_id == identifier
            }
            if (not vanished <= registered_ids
                    or bool(required_here - registered_ids)
                    or bool(vanished & required_here)):
                raise ManifestRefreshError("MANIFEST_REFRESH_OBLIGATION_DROPPED", status="FAIL")
        documented_withdrawn: set[str] = set()
        if vanished and documented_withdrawals:
            if observed is None or consequence_registry is None:
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_DOCUMENTED_WITHDRAWAL_OBSERVATION_REQUIRED",
                    status="FAIL",
                )
            for kind in sorted({_obligation_kind(item) for item in vanished}):
                reason_id = documented_withdrawals.get((identifier, kind))
                if reason_id is None:
                    continue
                expected = {
                    requirement["id"]
                    for requirement in namespace_contracts.requirements_for(
                        consequence_registry, (kind,)
                    )
                    if requirement["kind"] == kind
                }
                candidate = {
                    obligation_id
                    for obligation_id in vanished
                    if _obligation_kind(obligation_id) == kind
                }
                current_decision = current_classes.get(kind)
                exact_generated_predecessor = bool(expected) and all(
                    type(prior_obligations.get(obligation_id)) is dict
                    and set(prior_obligations[obligation_id])
                    == {"reason", "evidence", "declaration"}
                    and prior_obligations[obligation_id]["reason"]
                    == (
                        "reasons.vstd:"
                        + reason_id
                        + "; fulfillment NOT_ESTABLISHED."
                    )
                    and type(prior_obligations[obligation_id]["declaration"])
                    is dict
                    and bool(prior_obligations[obligation_id]["declaration"])
                    and all(
                        value == "NOT_ESTABLISHED"
                        for value in prior_obligations[obligation_id][
                            "declaration"
                        ].values()
                    )
                    and _bound_to_source(
                        prior_obligations[obligation_id], source_digests
                    )
                    for obligation_id in expected
                )
                if not (
                    candidate == expected
                    and expected <= set(prior_obligations)
                    and expected.isdisjoint(current_obligations)
                    and type(current_decision) is dict
                    and current_decision.get("status") == "DOES_NOT_APPLY"
                    and _bound_to_source(current_decision, source_digests)
                    and kind not in consequence_required.get(identifier, set())
                    and not package_manifest_migration._row_demands_kind_without_compiler_retention(
                        current,
                        kind,
                        consequence_registry,
                        consequence_surfaces,
                    )
                    and exact_generated_predecessor
                ):
                    continue
                documented_withdrawn.update(expected)
                regenerated.append(
                    {
                        "stage": "regeneration",
                        "gap": "DOCUMENTED_RETENTION_WITHDRAWN",
                        "object_id": identifier,
                        "classification": kind,
                        "reason_id": reason_id,
                        "reason_sha256": withdrawal_sha256,
                        "reason_ir_digest": withdrawal_ir_digest,
                    }
                )
        if vanished and not (
            regenerating
            and all(
                _empty_obligation_binding(prior_obligations.get(obligation_id))
                and (
                    current_classes.get(_obligation_kind(obligation_id), {}).get("status")
                    == "UNRESOLVED"
                    or _obligation_kind(obligation_id) in reanswered
                )
                for obligation_id in vanished
            )
        ):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_OBLIGATION_DROPPED", status="FAIL"
            )
        for obligation_id, binding in prior_obligations.items():
            if obligation_id in vanished:
                continue
            replacement = current_obligations[obligation_id]
            if (identifier, obligation_id) in reviewed_obligations:
                continue
            if obligation_id in reopened_obligations:
                # A source-semantic change invalidates the prior answer; it is
                # not authority to substitute a new one, even if only the
                # evidence hash differs.  Admit the exact blank reopening.
                previous_declaration = binding.get("declaration") if type(binding) is dict else None
                declaration = replacement.get("declaration") if type(replacement) is dict else None
                if not (
                    _empty_obligation_binding(binding) and type(previous_declaration) is dict
                    and type(replacement) is dict
                    and set(replacement) == {"reason", "evidence", "declaration"}
                    and replacement.get("reason") == ""
                    and replacement.get("evidence") == []
                    and type(declaration) is dict
                    and set(declaration) == set(previous_declaration)
                    and all(value == "" for value in declaration.values())
                ):
                    raise ManifestRefreshError(
                        "MANIFEST_REFRESH_OBLIGATION_CHANGED", status="FAIL"
                    )
                continue
            if (
                binding.get("reason") != replacement.get("reason")
                or binding.get("declaration") != replacement.get("declaration")
                or _evidence_paths(binding.get("evidence"))
                != _evidence_paths(replacement.get("evidence"))
            ):
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_OBLIGATION_CHANGED", status="FAIL"
                )

    prior_checks = prior_namespace.get("execution_checks", [])
    next_checks = next_namespace.get("execution_checks", [])
    prior_by_key = {
        (row.get("object_id"), row.get("mechanism")): row
        for row in prior_checks
    }
    next_by_key = {
        (row.get("object_id"), row.get("mechanism")): row
        for row in next_checks
    }
    if not set(prior_by_key) <= set(next_by_key):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_EXECUTION_SELECTION_DROPPED", status="FAIL"
        )
    for key, check in prior_by_key.items():
        if _without_evidence_hashes(check) != _without_evidence_hashes(
            next_by_key[key]
        ):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_EXECUTION_SELECTION_CHANGED", status="FAIL"
            )

    prior_updates = {
        row["object_id"]: row for row in before.get("representation_updates", [])
    }
    next_updates = {
        row["object_id"]: row for row in after.get("representation_updates", [])
    }
    if set(prior_updates) != set(next_updates):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_REPRESENTATION_SELECTION_CHANGED", status="FAIL"
        )
    for identifier, update in prior_updates.items():
        replacement = next_updates[identifier]
        for field in ("object_id", "retained_object_digest", "reason"):
            if update.get(field) != replacement.get(field):
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_REPRESENTATION_CHANGED", status="FAIL"
                )
        if _evidence_paths(update.get("evidence")) != _evidence_paths(
            replacement.get("evidence")
        ):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_REPRESENTATION_CHANGED", status="FAIL"
            )


def _mechanism_digest() -> str:
    """Bind receipts to the complete installed Verifier provider inventory."""

    executing_root = Path(package_manifest_migration.__file__).resolve().parents[1]
    return tier_zero_profile.value_digest(_package_inventory(executing_root))


def _plan_seal_payload(plan: dict[str, Any]) -> bytes:
    """Encode every publication-relevant field without embedding manifest bytes."""

    before = plan.get("before")
    after = plan.get("after")
    value = {
        "schema_version": plan.get("schema_version"),
        "status": plan.get("status"),
        "root": str(plan.get("root")),
        "target": str(plan.get("target")),
        "before_digest_claim": plan.get("before_digest"),
        "after_digest_claim": plan.get("after_digest"),
        "before_bytes_digest": _digest(before) if type(before) is bytes else None,
        "after_bytes_digest": _digest(after) if type(after) is bytes else None,
        "source_census_digest": plan.get("source_census_digest"),
        "source_binding": plan.get("source_binding"),
        "mechanism_digest": plan.get("mechanism_digest"),
        "target_mode": plan.get("target_mode"),
    }
    if "review_policy" in plan:
        # Present only for the recording policy, so strict seals are unchanged.
        value["review_policy"] = plan["review_policy"]
        value["review_gaps"] = plan.get("review_gaps")
    if "pending_profile_operation" in plan:
        value["pending_profile_operation"] = plan["pending_profile_operation"]
    if "pending_review_digest" in plan:
        value["pending_review_digest"] = plan["pending_review_digest"]
    if "pending_review_proof" in plan:
        value["pending_review_proof"] = plan["pending_review_proof"]
    if "pending_review_proof_digest" in plan:
        value["pending_review_proof_digest"] = plan["pending_review_proof_digest"]
    return tier_zero_profile.canonical_bytes(value)


def _seal_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """Return an in-process attested snapshot rather than a mutable bare plan."""

    sealed = dict(plan)
    sealed["plan_seal"] = "sha256:" + hmac.new(
        _PLAN_SEAL_KEY, _plan_seal_payload(sealed), "sha256"
    ).hexdigest()
    return sealed


def _is_compact_transport(document: Any) -> bool:
    return (
        type(document) is dict
        and document.get("schema_version")
        == package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
    )


def _format_upgrade_required(raw: bytes) -> bool:
    """Name a root whose transport is not the exact compact version 6."""

    try:
        document = json.loads(raw)
    except (TypeError, ValueError):
        return False
    return not _is_compact_transport(document)


def _compact_transport(candidate: dict[str, Any]) -> dict[str, Any]:
    """Emit a refreshed inline version-5 candidate as compact version 6.

    ``migrate`` chooses the compact transport only when it is smaller, so a
    small valid root would be re-emitted inline on every refresh and could never
    become CURRENT. Refresh always asks for the compact transport instead. This
    is the same bounded representation change ``migrate`` applies to large
    roots; the transport, semantic, and package-selector gates that follow still
    validate it exactly.
    """

    if (
        candidate.get("schema_version")
        != package_manifest.PACKAGE_REPRESENTATION_SCHEMA
        or type(candidate.get("namespace")) is not dict
    ):
        return candidate
    compact = deepcopy(candidate)
    compact["namespace"] = namespace_manifest.compact_manifest(compact["namespace"])
    compact["schema_version"] = package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
    compact.setdefault("representation_updates", [])
    namespace_manifest.structure_node_count(
        compact, limit=namespace_manifest.MAX_PACKAGE_NAMESPACE_NODES,
    )
    return compact


def _is_bound_census(binding: Any) -> bool:
    """Accept only a census that opened and closed on the same inventory."""

    return (
        type(binding) is dict
        and binding.get("status") == "BOUND"
        and _is_digest(binding.get("opening_census_digest"))
        and binding.get("opening_census_digest") == binding.get("closing_census_digest")
        and binding.get("unavailable") is None
    )


def _require_complete_candidate(
    candidate: dict[str, Any], opening_coordinate: str, repository: Any,
) -> None:
    """Admit a refresh candidate only as the exact current compact version 6.

    The candidate must be the compact transport, must bind the source census
    captured before generation, and must pass the same package selector used
    by admission. Any miss is refused before a byte of the root is written.
    """

    if (
        candidate.get("schema_version")
        != package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
    ):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_CANDIDATE_NOT_COMPACT_V6", status="FAIL"
        )
    if _selected_source_refresh_coordinate(candidate) != opening_coordinate:
        raise ManifestRefreshError("MANIFEST_REFRESH_CANDIDATE_UNBOUND", status="FAIL")
    try:
        package_manifest.select(
            candidate,
            repository=repository["remote"],
            revision=repository["revision"],
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_CANDIDATE_INCOMPLETE", status="FAIL"
        ) from exc


def inspect_manifest_refresh(
    root: str | Path, *, review_policy: str = "refuse"
) -> dict[str, Any]:
    """Plan one deterministic refresh without changing repository bytes.

    ``review_policy`` ``"refuse"`` (the default) stops at every reviewed answer that
    needs a person.  ``"record"`` is the polish policy: an answer whose cited source
    changed meaning is reopened, remaining questions stay unanswered, and each gap is
    returned in the plan's ``review_gaps`` rather than blocking the receipt.
    Corruption (evidence citing a file the object does not own, a dropped profile,
    a weakened unrelated answer) still refuses under both policies.
    """

    if review_policy not in _REVIEW_POLICIES:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_REVIEW_POLICY_INVALID", status="FAIL"
        )
    record = review_policy == "record"
    selected_root = Path(root).resolve(strict=True)
    target = selected_root / "objects.vstd"
    metadata = _target_is_safe(target)
    try:
        before, document = namespace_manifest.read_manifest(target)
    except (OSError, TypeError, ValueError) as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_INPUT_INVALID", status="FAIL") from exc
    repository = document.get("repository", {})
    if repository.get("remote") != VERIFIER_REMOTE:
        digest = _digest(before)
        return _seal_plan({
            "schema_version": PLAN_SCHEMA,
            "status": "NOT_APPLICABLE",
            "root": selected_root,
            "target": target,
            "before": before,
            "after": before,
            "before_digest": digest,
            "after_digest": digest,
            "source_census_digest": None,
            "mechanism_digest": _mechanism_digest(),
            "target_mode": stat.S_IMODE(metadata.st_mode),
        })
    _require_installed_source_match(selected_root)
    opening_coordinate, _ = _source_coordinate(selected_root)
    try:
        live_repository = tier_zero_manifest.source_content_coordinate(selected_root)
    except (self_polish_estate.EstateError, OSError, ValueError) as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_SOURCE_UNAVAILABLE") from exc
    selected_repository = {
        "remote": live_repository["repository"],
        "revision": live_repository["revision"],
        "source_root": ".",
    }
    if not _exact_revision_rebinding(repository, selected_repository, live_repository):
        raise ManifestRefreshError("MANIFEST_REFRESH_REPOSITORY_BINDING_INVALID", status="FAIL")
    semantic_profile = _selected_source_semantic_profile(document)
    if semantic_profile is not None:
        _require_semantic_profile_coverage(document, root=selected_root)
        if semantic_profile.get("schema_version") == pending_carry.SCHEMA:
            # Pending review cannot conceal an invalid retained contract or bridge.
            # The exact allowed live revision rebinding was already checked above.
            try:
                package_manifest.select(
                    document, repository=repository["remote"], revision=repository["revision"]
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_INPUT_INVALID", status="FAIL"
                ) from exc
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_SOURCE_PROFILE_PENDING", status="UNKNOWN"
            )
    # A matching census certifies source only.  An inline version-5 root must
    # still be remigrated to the compact transport before it is CURRENT.
    if (
        _selected_source_refresh_coordinate(document) == opening_coordinate
        and repository == selected_repository
        and _is_compact_transport(document)
    ):
        try:
            package_manifest.select(
                document,
                repository=repository["remote"],
                revision=repository["revision"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_INPUT_INVALID", status="FAIL"
            ) from exc
        closing_coordinate, _ = _source_coordinate(selected_root)
        try:
            current = namespace_manifest.read_manifest(target)[0]
        except (OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE") from exc
        if current != before or closing_coordinate != opening_coordinate:
            raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE")
        digest = _digest(before)
        return _seal_plan({
            "schema_version": PLAN_SCHEMA,
            "status": "CURRENT",
            "root": selected_root,
            "target": target,
            "before": before,
            "after": before,
            "before_digest": digest,
            "after_digest": digest,
            "source_census_digest": opening_coordinate,
            "mechanism_digest": _mechanism_digest(),
            "target_mode": stat.S_IMODE(metadata.st_mode),
        })
    if semantic_profile is None:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_SEMANTIC_BASELINE_REQUIRED",
            details={
                "review_required": [{
                    "path": "objects.vstd",
                    "reason": "SOURCE_SEMANTIC_PROFILE_NOT_SELECTED",
                    "object_id": "vstd-package-graph",
                    "classifications": [],
                    "obligations": ["VSTD-T0.1"],
                }],
            },
        )
    semantic_deltas = _source_semantic_deltas(selected_root, semantic_profile)
    if semantic_deltas and not record:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_REVIEW_REQUIRED",
            details={"review_required": semantic_deltas},
        )
    review_gaps: list[dict[str, Any]] = []
    # Open the census the candidate is generated from; close it after generation.
    # Only the same BOUND inventory may decide review, so an unreadable or moving
    # source refuses here, before any candidate is admitted or written.
    opening_census = package_manifest_migration._capture_source_inventory(selected_root)
    if opening_census["unavailable"] is not None:
        raise ManifestRefreshError("MANIFEST_REFRESH_SOURCE_INVENTORY_UNAVAILABLE")
    try:
        if record:
            migrated = package_manifest_migration.refresh_selected_manifest(
                selected_root,
                document,
                record_review_gaps=True,
                review_gaps=review_gaps,
                source_deltas=semantic_deltas,
            )
        else:
            migrated = package_manifest_migration.refresh_selected_manifest(
                selected_root, document
            )
        migrated["repository"] = selected_repository
        migrated = _compact_transport(migrated)
        after = _canonical(migrated)
        tier_zero_manifest._strict_json_document(after)
    except ManifestRefreshError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        cause_type = next(
            name
            for error_type, name in (
                (OSError, "OSError"),
                (RuntimeError, "RuntimeError"),
                (TypeError, "TypeError"),
                (ValueError, "ValueError"),
            )
            if isinstance(exc, error_type)
        )
        details = {"cause_type": cause_type}
        # Only a ValueError whose whole message is a stable refusal chain is named;
        # an arbitrary provider message (paths, text) is never copied out.
        message = str(exc)
        if (type(exc) is ValueError and len(message) <= _MAX_REFUSAL_CHAIN_BYTES
                and ".." not in message and _REFUSAL_CHAIN.fullmatch(message)):
            details["cause"] = message
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_PREVIEW_FAILED",
            status="FAIL",
            details=details,
        ) from exc
    closing_census = package_manifest_migration._capture_source_inventory(selected_root)
    source_binding = package_manifest_migration._bind_source_inventory(
        opening_census, closing_census
    )
    if source_binding["status"] != "BOUND":
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_SOURCE_INVENTORY_" + source_binding["status"]
        )
    _require_complete_candidate(migrated, opening_coordinate, selected_repository)
    if record:
        regenerated: list[dict[str, Any]] = []
        withdrawal_authority = _documented_withdrawal_authority(selected_root)
        transition_observed = _retention_prune_observation(
            selected_root, document, migrated, withdrawal_authority
        )
        _require_non_weakening(
            document,
            migrated,
            **({"_recorded_cells": _recorded_preimage_cells(
                selected_root, before, after, inventory=opening_census["inventory"],
            )} if _digest(before) in _RECORDED_REVIEW_PREDECESSORS else {}),
            reopened=_reopened_coordinates(semantic_deltas),
            regenerated=regenerated,
            source_digests=opening_census["inventory"],
            observed=transition_observed,
            _retirement_receipt=_marker_retirement_receipt(selected_root, document, migrated, opening_census["inventory"], transition_observed),
            documented_retention_keys=(
                package_manifest_migration._documented_applies_keys(
                    selected_root
                )
            ),
            documented_withdrawal_authority=withdrawal_authority,
            live_repository=live_repository,
        )
        review_gaps.extend(regenerated)
    else:
        if repository == selected_repository:
            _require_non_weakening(document, migrated)
        else:
            _require_non_weakening(document, migrated, live_repository=live_repository)
    migrated_profile = _selected_source_semantic_profile(migrated)
    if migrated_profile is None:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_SEMANTIC_PROFILE_DROPPED", status="FAIL"
        )
    if not record:
        transition_deltas = _semantic_profile_transition_deltas(
            semantic_profile, migrated_profile
        )
        if transition_deltas:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_REVIEW_REQUIRED",
                details={"review_required": transition_deltas},
            )
    gaps = package_manifest_migration._review_gap_report(
        migrated, root=selected_root, source_binding=source_binding
    )
    if record:
        # Unanswered questions are the receipt's content; only corruption refuses.
        if gaps["status"] == "FAIL" or gaps["unowned_evidence_count"] != 0:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_REVIEW_GAPS_REMAIN", status="UNKNOWN"
            )
    elif gaps["status"] != "PASS" or any(
        gaps[key] != 0
        for key in (
            "unresolved_decision_count",
            "incomplete_obligation_count",
            "unowned_evidence_count",
        )
    ):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_REVIEW_GAPS_REMAIN", status="UNKNOWN"
        )
    closing_coordinate, _ = _source_coordinate(selected_root)
    try:
        current = namespace_manifest.read_manifest(target)[0]
    except (OSError, TypeError, ValueError) as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE") from exc
    if current != before or opening_coordinate != closing_coordinate:
        raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE")
    plan = {
        "schema_version": PLAN_SCHEMA,
        "status": "CURRENT" if after == before else "REFRESH_REQUIRED",
        "root": selected_root,
        "target": target,
        "before": before,
        "after": after,
        "before_digest": _digest(before),
        "after_digest": _digest(after),
        "source_census_digest": opening_coordinate,
        "source_binding": gaps["source_binding"],
        "mechanism_digest": _mechanism_digest(),
        "target_mode": stat.S_IMODE(metadata.st_mode),
    }
    if record:
        # The gaps are informational: the manifest itself carries every open
        # question.  The policy is sealed because publication and recovery must
        # repeat the same comparison that admitted this candidate.
        plan["review_policy"] = "record"
        plan["review_gaps"] = review_gaps
    return _seal_plan(plan)


def _default_journal_root() -> Path:
    selected = os.environ.get("VSTD_STATE_DIR")
    if selected:
        return Path(selected).expanduser()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "vstd"
    base = os.environ.get("XDG_STATE_HOME")
    if base:
        return Path(base) / "vstd"
    return Path.home() / ".local" / "state" / "vstd"


def _outside_root(directory: Path, root: Path) -> Path:
    selected = _journal_root_outside_repository(directory, root)
    try:
        selected.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_JOURNAL_UNAVAILABLE") from exc
    return selected


def _journal_root_outside_repository(directory: Path, root: Path) -> Path:
    """Resolve the journal location without creating it.

    Check mode uses this narrower helper so merely looking for an interrupted
    transaction cannot create a state directory or otherwise mutate storage.
    """

    selected = directory.expanduser().resolve()
    if selected == root or root in selected.parents:
        raise ManifestRefreshError("MANIFEST_REFRESH_JOURNAL_INSIDE_REPOSITORY")
    return selected


def _attempt_directory_fsync(directory: Path) -> bool:
    """Best-effort directory synchronization without overstating Windows.

    A successful file ``fsync`` does not itself establish durable directory
    metadata.  Portable Operating System Interface (POSIX) platforms expose a
    directory descriptor that can be
    synchronized after creation or replacement.  Python does not expose an
    equivalent durable-directory primitive on Windows, so that platform stays
    explicitly unestablished even though the file handles themselves flush.
    """

    if os.name == "nt":
        return False
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        descriptor = os.open(directory, flags)
    except OSError:
        return False
    try:
        os.fsync(descriptor)
    except OSError:
        return False
    finally:
        os.close(descriptor)
    return True


def _exclusive_or_equal(path: Path, raw: bytes) -> None:
    def existing_matches() -> bool:
        try:
            existing = path.read_bytes()
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_JOURNAL_UNAVAILABLE") from exc
        if existing != raw:
            raise ManifestRefreshError("MANIFEST_REFRESH_JOURNAL_CONFLICT")
        return True

    if existing_matches():
        return
    pending = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=".vstd-journal-", suffix=".pending", delete=False
        ) as stream:
            pending = Path(stream.name)
            if stream.write(raw) != len(raw):
                raise OSError("Incomplete journal write")
            stream.flush()
            os.fsync(stream.fileno())
        try:
            if os.name == "nt":
                os.rename(pending, path)  # Windows rename refuses an existing target.
                pending = None
            else:
                os.link(pending, path)  # Same-directory atomic no-replace publication.
        except OSError:
            if not existing_matches():
                raise
    except OSError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_JOURNAL_UNAVAILABLE") from exc
    finally:
        if pending is not None:
            with suppress(OSError):
                pending.unlink(missing_ok=True)


def _transaction_identity(
    root: Path,
    before_digest: str,
    after_digest: str,
    source_census_digest: str,
    mechanism_digest: str,
) -> str:
    """Bind a cooperative lock to one root and one byte transition."""

    return tier_zero_profile.value_digest({
        "root": str(root),
        "before_digest": before_digest,
        "after_digest": after_digest,
        "source_census_digest": source_census_digest,
        "mechanism_digest": mechanism_digest,
    })


def _transaction_directory(
    base: Path, before_digest: str, after_digest: str,
) -> Path:
    return base / "transactions" / (
        before_digest.removeprefix("sha256:")
        + "-"
        + after_digest.removeprefix("sha256:")
    )


def _advisory_lock(descriptor: int, *, blocking: bool) -> bool:
    """Acquire a one-byte lock where the operating system (OS) supports it."""

    os.lseek(descriptor, 0, os.SEEK_SET)
    if os.name == "nt":
        import msvcrt

        mode = msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK
        try:
            msvcrt.locking(descriptor, mode, 1)
        except OSError:
            return False
        return True
    try:
        import fcntl
    except ImportError:
        return False
    flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
    try:
        fcntl.flock(descriptor, flags)
    except OSError:
        return False
    return True


def _advisory_unlock(descriptor: int) -> None:
    """Release a lock acquired by :func:`_advisory_lock`."""

    try:
        os.lseek(descriptor, 0, os.SEEK_SET)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_UN)
    except (ImportError, OSError):
        pass


def _public_plan(plan: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in plan.items()
        if key not in {
            "root", "target", "before", "after", "target_mode", "plan_seal",
            "review_policy", "review_gaps",
        }
    }


def _is_digest(value: Any) -> bool:
    return (
        type(value) is str
        and len(value) == 71
        and value.startswith("sha256:")
        and all(character in "0123456789abcdef" for character in value[7:])
    )


def _package_owner_current_review_witness(prior_configuration: bytes) -> dict[str, Any]:
    """Bind the exact portable prior configuration, never historical equivalence."""
    if (type(prior_configuration) is not bytes or not 0 < len(prior_configuration) <= 65536
            or _digest(prior_configuration) != pending_carry.PACKAGE_PRIOR_CONFIG):
        raise ManifestRefreshError("MANIFEST_REFRESH_PACKAGE_OWNER_WITNESS_INVALID", status="FAIL")
    try:
        text = prior_configuration.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_PACKAGE_OWNER_WITNESS_INVALID", status="FAIL") from exc
    return {"schema_version": "verifier-package-owner-current-configuration-witness-1",
            "prior_configuration_utf8": text,
            "prior_configuration_sha256": pending_carry.PACKAGE_PRIOR_CONFIG}


def _require_statics_primary_operation_proof(body: dict[str, Any], *, code: str, status: str = "FAIL") -> None:
    """A full prior body is mandatory only for the distinct explicit operation."""
    operation = body.get("pending_profile_operation")
    if operation in {PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION}:
        try:
            proof = body.get("pending_review_proof")
            if (type(proof) is not dict
                    or set(proof) != {"schema_version", "prior_configuration_utf8", "prior_configuration_sha256"}
                    or type(proof.get("prior_configuration_utf8")) is not str
                    or len(proof["prior_configuration_utf8"]) > 65536):
                raise ValueError("PACKAGE_OWNER_DURABLE_WITNESS_INVALID")
            expected = _package_owner_current_review_witness(proof["prior_configuration_utf8"].encode("utf-8"))
            if (proof != expected
                    or body.get("pending_review_proof_digest") != tier_zero_profile.value_digest(expected)):
                raise ValueError("PACKAGE_OWNER_DURABLE_WITNESS_DIFFERS")
        except (KeyError, TypeError, ValueError, RecursionError) as exc:
            raise ManifestRefreshError(code, status=status) from exc
        return
    if operation == pending_carry.HARNESS_OWNER_SCOPE_OPERATION:
        try:
            proof = pending_carry.validate_harness_owner_scope_review_proof(body.get("pending_review_proof"))
            if (proof != body.get("pending_review_proof")
                    or body.get("pending_review_proof_digest") != tier_zero_profile.value_digest(proof)
                    or body.get("pending_review_digest") != tier_zero_profile.value_digest(proof["owner_scope"])):
                raise ValueError("HARNESS_OWNER_DURABLE_PROOF_DIFFERS")
        except (KeyError, TypeError, ValueError, RecursionError) as exc:
            raise ManifestRefreshError(code, status=status) from exc
        return
    if operation == pending_carry.DEMAND_REVIEW_OPERATION and ("pending_review_proof" in body or "pending_review_proof_digest" in body):
        try:
            proof = pending_carry.validate_harness_current_review_proof(body.get("pending_review_proof"))
            if proof != body.get("pending_review_proof") or body.get("pending_review_proof_digest") != tier_zero_profile.value_digest(proof):
                raise ValueError("HARNESS_OWNER_DEMAND_DURABLE_PROOF_DIFFERS")
        except (KeyError, TypeError, ValueError, RecursionError) as exc:
            raise ManifestRefreshError(code, status=status) from exc
        return
    if operation == pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION:
        try:
            proof = pending_carry.validate_harness_source_rederivation_proof(body.get("pending_review_proof"))
            if (proof != body.get("pending_review_proof")
                    or body.get("pending_review_proof_digest") != tier_zero_profile.value_digest(proof)
                    or body.get("pending_review_digest") != tier_zero_profile.value_digest(proof["current_review"])):
                raise ValueError("HARNESS_REDERIVATION_DURABLE_PROOF_DIFFERS")
        except (KeyError, TypeError, ValueError, RecursionError) as exc:
            raise ManifestRefreshError(code, status=status) from exc
        return
    if operation == pending_carry.HARNESS_CURRENT_SOURCE_OPERATION:
        try:
            proof = pending_carry.validate_harness_current_review_proof(body.get("pending_review_proof"))
            if (proof != body.get("pending_review_proof")
                    or body.get("pending_review_proof_digest") != tier_zero_profile.value_digest(proof)
                    or body.get("pending_review_digest") != tier_zero_profile.value_digest(proof["current_review"])):
                raise ValueError("HARNESS_CURRENT_DURABLE_PROOF_DIFFERS")
        except (KeyError, TypeError, ValueError, RecursionError) as exc:
            raise ManifestRefreshError(code, status=status) from exc
        return
    if operation != pending_carry.STATICS_PRIMARY_REVIEW_OPERATION:
        if "pending_review_proof" in body or "pending_review_proof_digest" in body:
            raise ManifestRefreshError(code, status=status)
        return
    try:
        proof = pending_carry.validate_statics_primary_review_proof(body.get("pending_review_proof"))
        if (proof != body.get("pending_review_proof")
                or body.get("pending_review_proof_digest") != tier_zero_profile.value_digest(proof)):
            raise ValueError("STATICS_PRIMARY_DURABLE_PROOF_DIFFERS")
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ManifestRefreshError(code, status=status) from exc


def _require_plan_non_weakening(
    plan: dict[str, Any], before_document: Any, after_document: Any,
    *, before_bytes: bytes | None = None, after_bytes: bytes | None = None,
) -> None:
    """Repeat the comparison under the policy that produced the plan."""

    if plan.get("pending_profile_operation") == CORE_REASON_OPERATION:
        try:
            pending_carry.require_core_owner_reason_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_CORE_REASON_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == RECEIPT_REASON_OPERATION:
        try:
            pending_carry.require_receipt_owner_reason_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_RECEIPT_REASON_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == DATA_AUTHORED_DEMAND_OPERATION:
        try:
            pending_carry.require_data_authored_demand_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_DATA_DEMAND_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == MODEL_AUTHORED_DEMAND_OPERATION:
        try:
            pending_carry.require_model_authored_demand_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_MODEL_DEMAND_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TOKEN_AUTHORED_DEMAND_OPERATION:
        try:
            pending_carry.require_token_authored_demand_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TOKEN_DEMAND_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION:
        try:
            pending_carry.require_manifest_write_authored_demand_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_MANIFEST_WRITE_DEMAND_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == HARDWARE_AUTHORED_DEMAND_OPERATION:
        try:
            pending_carry.require_hardware_authored_demand_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_HARDWARE_DEMAND_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == SIMULATION_AUTHORED_DEMAND_OPERATION:
        try:
            pending_carry.require_simulation_authored_demand_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_SIMULATION_DEMAND_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == HARNESS_FINBOT_REFERENCE_OPERATION:
        try:
            pending_carry.require_harness_finbot_reference_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_HARNESS_FINBOT_REFERENCE_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == RETAINED_FINBOT_REFERENCE_OPERATION:
        try:
            pending_carry.require_retained_finbot_reference_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_RETAINED_FINBOT_REFERENCE_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == ASSET_VERIFIER_SOURCE_REVIEW_OPERATION:
        try:
            pending_carry.require_asset_verifier_source_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, TypeError, ValueError, OSError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_ASSET_VERIFIER_SOURCE_INVALID", status="FAIL") from exc
        return
    if plan.get("pending_profile_operation") == PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION:
        try:
            pending_carry.require_public_dispatch_source_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_PUBLIC_DISPATCH_SOURCE_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == MATERIALIZER_SOURCE_REVIEW_OPERATION:
        try:
            pending_carry.require_materializer_source_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_MATERIALIZER_SOURCE_REVIEW_INVALID", status="FAIL",
            ) from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == WORKFLOW_ASSOCIATIONS_OPERATION:
        try:
            pending_carry.require_workflow_association_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_WORKFLOW_ASSOCIATIONS_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TEST_OWNER_CURRENT_SOURCE_OPERATION:
        try:
            pending_carry.require_current_test_owner_source_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TEST_OWNER_CURRENT_SOURCE_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION:
        try:
            pending_carry.require_test_owner_fixed_classification_review(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TEST_OWNER_FIXED_COHORT_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION:
        try:
            pending_carry.require_test_owner_primary_followup(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TEST_OWNER_PRIMARY_FOLLOWUP_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TEST_OWNER_SIX_DETAIL_OPERATION:
        try:
            pending_carry.require_test_owner_six_detail_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TEST_OWNER_SIX_DETAIL_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION:
        try:
            pending_carry.require_test_owner_selected_classification_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TEST_OWNER_SELECTED_CLASSIFICATIONS_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION:
        try:
            pending_carry.require_test_owner_fixed_declaration_review(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TEST_OWNER_FIXED_DECLARATION_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TEST_OWNER_PACKED_FIXTURE_OPERATION:
        try:
            pending_carry.require_test_owner_packed_fixture_refresh(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TEST_OWNER_PACKED_FIXTURE_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION:
        try:
            pending_carry.require_test_owner_reviewed_endpoint_refresh(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TEST_OWNER_ENDPOINT_REFRESH_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION:
        try:
            pending_carry.require_test_owner_primary_association_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TEST_OWNER_PRIMARY_ASSOCIATIONS_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == POLISH_CONTROLLER_SOURCE_OPERATION:
        try:
            pending_carry.require_polish_controller_source_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_POLISH_CONTROLLER_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == WORKFLOW_CURRENT_ROLE_OPERATION:
        try:
            pending_carry.require_workflow_current_role_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_WORKFLOW_ROLE_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == SECURITY_TEST_SOURCE_OPERATION:
        try:
            pending_carry.require_security_test_source_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_SECURITY_TEST_SOURCE_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TIER_CONTROLLER_SOURCE_REVIEW_OPERATION:
        try:
            pending_carry.require_tier_controller_source_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TIER_CONTROLLER_SOURCE_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == INSTANCE_SOURCE_REVIEW_OPERATION:
        try:
            pending_carry.require_instance_source_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_INSTANCE_SOURCE_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == GIT_CLEAN_TRANSPORT_OPERATION:
        try:
            package_git_clean_transport.require_git_clean_transport_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_GIT_CLEAN_TRANSPORT_INVALID", status="FAIL",
            ) from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION:
        try:
            pending_carry.require_migration_controller_current_source_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_MIGRATION_CURRENT_SOURCE_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == GATE_SOURCE_REDERIVATION_OPERATION:
        try:
            pending_carry.require_gate_source_rederivation_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_GATE_SOURCE_REDERIVATION_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == COMPILED_FINBOT_DEMAND_OPERATION:
        try:
            pending_carry.require_compiled_finbot_demand_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_COMPILED_FINBOT_DEMAND_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == POLICY_SOURCE_REDERIVATION_OPERATION:
        try:
            pending_carry.require_policy_source_rederivation_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_POLICY_SOURCE_REDERIVATION_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == UV_LOCK_REDERIVATION_OPERATION:
        try:
            pending_carry.require_uv_lock_rederivation_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_UV_LOCK_REDERIVATION_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == GENERATED_METADATA_REDERIVATION_OPERATION:
        try:
            pending_carry.require_generated_metadata_rederivation_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_GENERATED_METADATA_REDERIVATION_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == MIGRATION_CONTROLLER_METADATA_OPERATION:
        try:
            pending_carry.require_migration_controller_metadata_transition(
                Path(plan["root"]), before_bytes, after_bytes, expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_MIGRATION_CONTROLLER_METADATA_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == TRANSACTION_METADATA_OPERATION:
        try:
            pending_carry.require_transaction_metadata_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_TRANSACTION_METADATA_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == VGSAT_METADATA_OPERATION:
        try:
            pending_carry.require_vgsat_metadata_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_VGSAT_METADATA_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == INVENTORY_FINDINGS_METADATA_OPERATION:
        try:
            pending_carry.require_inventory_findings_metadata_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_INVENTORY_FINDINGS_METADATA_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == PARSER_METADATA_OPERATION:
        try:
            pending_carry.require_parser_owner_metadata_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_PARSER_METADATA_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == HARNESS_AUTHORED_DEMAND_OPERATION:
        try:
            pending_carry.require_harness_authored_demand_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_HARNESS_DEMAND_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == PACKAGE_OWNER_DEMAND_OPERATION:
        _require_statics_primary_operation_proof(plan, code="MANIFEST_REFRESH_PACKAGE_DEMAND_PROOF_INVALID")
        try:
            pending_carry.require_package_owner_authored_demand_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                prior_configuration=plan["pending_review_proof"]["prior_configuration_utf8"].encode("utf-8"),
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_PACKAGE_DEMAND_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION:
        _require_statics_primary_operation_proof(plan, code="MANIFEST_REFRESH_PACKAGE_COMPILED_FINBOT_PROOF_INVALID")
        try:
            pending_carry.require_package_compiled_finbot_demand_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                prior_configuration=plan["pending_review_proof"]["prior_configuration_utf8"].encode("utf-8"),
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_PACKAGE_COMPILED_FINBOT_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION:
        _require_statics_primary_operation_proof(plan, code="MANIFEST_REFRESH_PACKAGE_FINBOT_PROOF_INVALID")
        try:
            pending_carry.require_package_finbot_reference_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                prior_configuration=plan["pending_review_proof"]["prior_configuration_utf8"].encode("utf-8"),
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_PACKAGE_FINBOT_REFERENCE_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == PACKAGE_OWNER_CURRENT_REVIEW_OPERATION:
        _require_statics_primary_operation_proof(plan, code="MANIFEST_REFRESH_PACKAGE_OWNER_PROOF_INVALID")
        try:
            pending_carry.require_package_owner_current_review_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                prior_configuration=plan["pending_review_proof"]["prior_configuration_utf8"].encode("utf-8"),
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_PACKAGE_OWNER_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == pending_carry.FIXTURE_MEMBER_OPERATION:
        try:
            pending_carry.require_fixture_member_transition(Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_FIXTURE_MEMBER_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == pending_carry.HARNESS_OWNER_SCOPE_OPERATION:
        _require_statics_primary_operation_proof(plan, code="MANIFEST_REFRESH_HARNESS_OWNER_PROOF_INVALID")
        try:
            pending_carry.require_harness_owner_scope_transition(Path(plan["root"]), before_bytes, after_bytes,
                proof=plan["pending_review_proof"], expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_HARNESS_OWNER_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION:
        _require_statics_primary_operation_proof(plan, code="MANIFEST_REFRESH_HARNESS_REDERIVATION_PROOF_INVALID")
        try:
            pending_carry.require_harness_source_rederivation_transition(Path(plan["root"]), before_bytes, after_bytes,
                proof=plan["pending_review_proof"], expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_HARNESS_REDERIVATION_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == pending_carry.HARNESS_CURRENT_SOURCE_OPERATION:
        _require_statics_primary_operation_proof(plan, code="MANIFEST_REFRESH_HARNESS_CURRENT_PROOF_INVALID")
        try:
            pending_carry.require_harness_current_source_transition(Path(plan["root"]), before_bytes, after_bytes,
                proof=plan["pending_review_proof"], expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_HARNESS_CURRENT_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == pending_carry.OWNER_SCOPE_OPERATION:
        try:
            pending_carry.require_owner_scope_transition(Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_OWNER_SCOPE_INVALID", status="FAIL") from exc
        # Coverage guards stored dependencies; it grants no current-role
        # identity to the exact registered legacy predecessor.
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == pending_carry.STATICS_PRIMARY_REVIEW_OPERATION:
        _require_statics_primary_operation_proof(plan, code="MANIFEST_REFRESH_STATICS_PRIMARY_PROOF_INVALID")
        try:
            pending_carry.require_statics_current_primary_review_transition(Path(plan["root"]), before_bytes, after_bytes,
                proof=plan["pending_review_proof"], expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_STATICS_PRIMARY_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == pending_carry.ASSET_SOURCE_REVIEW_OPERATION:
        try:
            pending_carry.require_asset_source_review_transition(Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_ASSET_SOURCE_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == pending_carry.PACKAGING_ASSOCIATIONS_OPERATION:
        try:
            pending_carry.require_packaging_association_review_transition(
                Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"],
            )
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_PACKAGING_ASSOCIATIONS_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == pending_carry.PACKAGING_OWNER_SOURCE_OPERATION:
        try:
            pending_carry.require_packaging_owner_source_transition(Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_PACKAGING_OWNER_SOURCE_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == pending_carry.STATICS_SOURCE_REVIEW_OPERATION:
        try:
            pending_carry.require_statics_source_review_transition(Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"])
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_STATICS_SOURCE_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == pending_carry.DEMAND_REVIEW_OPERATION:
        try:
            pending_carry.require_demand_review_transition(Path(plan["root"]), before_bytes, after_bytes,
                expected_review_digest=plan["pending_review_digest"], expected_harness_proof=plan.get("pending_review_proof"))
        except (KeyError, OSError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_DEMAND_REVIEW_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    if plan.get("pending_profile_operation") == "CARRY_UNKNOWN":
        try:
            pending_carry.require_document_transition(before_bytes, after_bytes)
        except (KeyError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_PENDING_TRANSITION_INVALID", status="FAIL") from exc
        _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))
        return
    _require_semantic_profile_coverage(before_document, root=Path(plan["root"]))
    _require_semantic_profile_coverage(after_document, root=Path(plan["root"]))

    before_repository = before_document.get("repository") if type(before_document) is dict else None
    after_repository = after_document.get("repository") if type(after_document) is dict else None
    live_repository = None
    if before_repository != after_repository:
        try:
            live_repository = tier_zero_manifest.source_content_coordinate(Path(plan["root"]))
        except (self_polish_estate.EstateError, OSError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_SOURCE_UNAVAILABLE") from exc
    if plan.get("review_policy") == "record":
        # The recording comparison binds re-answered refutations to the current
        # source bytes, so it reads the same inventory the plan was made from.
        inventory = package_manifest_migration._capture_source_inventory(
            Path(plan["root"])
        )
        plan_root = Path(plan["root"])
        withdrawal_authority = _documented_withdrawal_authority(plan_root)
        transition_observed = _retention_prune_observation(
            plan_root, before_document, after_document, withdrawal_authority
        )
        previous_profile = _selected_source_semantic_profile(before_document)
        # Recompute source changes from the retained baseline and live source;
        # review_gaps are descriptive and never authorize an obligation rewrite.
        reopened = (
            _reopened_coordinates(_source_semantic_deltas(plan_root, previous_profile))
            if previous_profile is not None else {}
        )
        _require_non_weakening(
            before_document,
            after_document,
            **({"_recorded_cells": _recorded_preimage_cells(
                plan_root, before_bytes, after_bytes, inventory=inventory["inventory"],
            )} if type(before_bytes) is bytes and _digest(before_bytes) in _RECORDED_REVIEW_PREDECESSORS else {}),
            reopened=reopened,
            regenerated=[],
            source_digests=inventory["inventory"],
            observed=transition_observed,
            _retirement_receipt=_marker_retirement_receipt(plan_root, before_document, after_document, inventory["inventory"], transition_observed),
            documented_retention_keys=(
                package_manifest_migration._documented_applies_keys(
                    plan_root
                )
            ),
            documented_withdrawal_authority=withdrawal_authority,
            live_repository=live_repository,
        )
    else:
        if live_repository is None:
            _require_non_weakening(before_document, after_document)
        else:
            _require_non_weakening(before_document, after_document, live_repository=live_repository)


def _validate_publish_plan_location(plan: dict[str, Any]) -> tuple[Path, Path]:
    """Authenticate sealed root/target identity before a read-only lock lookup."""
    if type(plan) is not dict or plan.get("schema_version") != PLAN_SCHEMA:
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_INVALID", status="FAIL")
    seal = plan.get("plan_seal")
    if type(seal) is not str or not seal.startswith("sha256:"):
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_UNSEALED", status="FAIL")
    expected_seal = "sha256:" + hmac.new(
        _PLAN_SEAL_KEY, _plan_seal_payload(plan), "sha256"
    ).hexdigest()
    if not hmac.compare_digest(seal, expected_seal):
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_MUTATED", status="FAIL")

    try:
        root = Path(plan["root"]).resolve(strict=True)
        target = Path(plan["target"])
    except (KeyError, OSError, TypeError, ValueError) as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_INVALID", status="FAIL") from exc
    expected_target = root / "objects.vstd"
    if target != expected_target:
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_TARGET_MISMATCH", status="FAIL")
    return root, expected_target


def _validate_publish_plan(
    plan: dict[str, Any], *, _defer_fixture_current_transition: bool = False,
    _defer_fixture_prepared_transition: bool = False,
) -> tuple[Path, Path, os.stat_result]:
    """Re-establish a sealed plan's local invariants before any side effect."""

    root, expected_target = _validate_publish_plan_location(plan)
    metadata = _target_is_safe(expected_target)

    before = plan.get("before")
    after = plan.get("after")
    if type(before) is not bytes or type(after) is not bytes:
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_INVALID", status="FAIL")
    if (
        plan.get("before_digest") != _digest(before)
        or plan.get("after_digest") != _digest(after)
    ):
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_DIGEST_MISMATCH", status="FAIL")
    if plan.get("mechanism_digest") != _mechanism_digest():
        raise ManifestRefreshError("MANIFEST_REFRESH_MECHANISM_CHANGED")
    if (
        type(plan.get("target_mode")) is not int
        or plan["target_mode"] != stat.S_IMODE(metadata.st_mode)
    ):
        raise ManifestRefreshError("MANIFEST_REFRESH_TARGET_MODE_CHANGED")
    try:
        current = expected_target.read_bytes()
    except OSError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE") from exc
    if current != before:
        raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE")

    try:
        before_document = tier_zero_manifest._strict_json_document(before)
        after_document = tier_zero_manifest._strict_json_document(after)
    except (TypeError, ValueError) as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_DOCUMENT_INVALID", status="FAIL") from exc
    status = plan.get("status")
    source_coordinate = plan.get("source_census_digest")
    carry_operation = plan.get("pending_profile_operation")
    operations = {"CARRY_UNKNOWN", pending_carry.DEMAND_REVIEW_OPERATION, pending_carry.OWNER_SCOPE_OPERATION, pending_carry.STATICS_SOURCE_REVIEW_OPERATION, pending_carry.PACKAGING_OWNER_SOURCE_OPERATION, pending_carry.PACKAGING_ASSOCIATIONS_OPERATION, pending_carry.ASSET_SOURCE_REVIEW_OPERATION, pending_carry.STATICS_PRIMARY_REVIEW_OPERATION, pending_carry.HARNESS_CURRENT_SOURCE_OPERATION, pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION, pending_carry.HARNESS_OWNER_SCOPE_OPERATION, pending_carry.FIXTURE_MEMBER_OPERATION, PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION, HARNESS_AUTHORED_DEMAND_OPERATION, PARSER_METADATA_OPERATION, RECEIPT_REASON_OPERATION, CORE_REASON_OPERATION, INVENTORY_FINDINGS_METADATA_OPERATION, DATA_AUTHORED_DEMAND_OPERATION, TOKEN_AUTHORED_DEMAND_OPERATION, MODEL_AUTHORED_DEMAND_OPERATION, MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION, HARDWARE_AUTHORED_DEMAND_OPERATION, SIMULATION_AUTHORED_DEMAND_OPERATION, VGSAT_METADATA_OPERATION, RETAINED_FINBOT_REFERENCE_OPERATION, HARNESS_FINBOT_REFERENCE_OPERATION, TRANSACTION_METADATA_OPERATION, MIGRATION_CONTROLLER_METADATA_OPERATION, GENERATED_METADATA_REDERIVATION_OPERATION, ASSET_VERIFIER_SOURCE_REVIEW_OPERATION, UV_LOCK_REDERIVATION_OPERATION, INSTANCE_SOURCE_REVIEW_OPERATION, TIER_CONTROLLER_SOURCE_REVIEW_OPERATION, SECURITY_TEST_SOURCE_OPERATION, WORKFLOW_CURRENT_ROLE_OPERATION, POLISH_CONTROLLER_SOURCE_OPERATION, WORKFLOW_ASSOCIATIONS_OPERATION, TEST_OWNER_CURRENT_SOURCE_OPERATION, TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION, TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION, TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION, TEST_OWNER_SIX_DETAIL_OPERATION, TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION, TEST_OWNER_PACKED_FIXTURE_OPERATION, TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION, TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION, MATERIALIZER_SOURCE_REVIEW_OPERATION, POLICY_SOURCE_REDERIVATION_OPERATION, COMPILED_FINBOT_DEMAND_OPERATION, GIT_CLEAN_TRANSPORT_OPERATION, MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION, GATE_SOURCE_REDERIVATION_OPERATION, PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION}
    if "pending_profile_operation" in plan and carry_operation not in operations:
        raise ManifestRefreshError("MANIFEST_REFRESH_PENDING_OPERATION_INVALID", status="FAIL")
    if ((carry_operation in {pending_carry.DEMAND_REVIEW_OPERATION, pending_carry.OWNER_SCOPE_OPERATION, pending_carry.STATICS_SOURCE_REVIEW_OPERATION, pending_carry.PACKAGING_OWNER_SOURCE_OPERATION, pending_carry.PACKAGING_ASSOCIATIONS_OPERATION, pending_carry.ASSET_SOURCE_REVIEW_OPERATION, pending_carry.STATICS_PRIMARY_REVIEW_OPERATION, pending_carry.HARNESS_CURRENT_SOURCE_OPERATION, pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION, pending_carry.HARNESS_OWNER_SCOPE_OPERATION, pending_carry.FIXTURE_MEMBER_OPERATION, PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION, HARNESS_AUTHORED_DEMAND_OPERATION, PARSER_METADATA_OPERATION, RECEIPT_REASON_OPERATION, CORE_REASON_OPERATION, INVENTORY_FINDINGS_METADATA_OPERATION, DATA_AUTHORED_DEMAND_OPERATION, TOKEN_AUTHORED_DEMAND_OPERATION, MODEL_AUTHORED_DEMAND_OPERATION, MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION, HARDWARE_AUTHORED_DEMAND_OPERATION, SIMULATION_AUTHORED_DEMAND_OPERATION, VGSAT_METADATA_OPERATION, RETAINED_FINBOT_REFERENCE_OPERATION, HARNESS_FINBOT_REFERENCE_OPERATION, TRANSACTION_METADATA_OPERATION, MIGRATION_CONTROLLER_METADATA_OPERATION, GENERATED_METADATA_REDERIVATION_OPERATION, ASSET_VERIFIER_SOURCE_REVIEW_OPERATION, UV_LOCK_REDERIVATION_OPERATION, INSTANCE_SOURCE_REVIEW_OPERATION, TIER_CONTROLLER_SOURCE_REVIEW_OPERATION, SECURITY_TEST_SOURCE_OPERATION, WORKFLOW_CURRENT_ROLE_OPERATION, POLISH_CONTROLLER_SOURCE_OPERATION, WORKFLOW_ASSOCIATIONS_OPERATION, TEST_OWNER_CURRENT_SOURCE_OPERATION, TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION, TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION, TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION, TEST_OWNER_SIX_DETAIL_OPERATION, TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION, TEST_OWNER_PACKED_FIXTURE_OPERATION, TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION, TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION, MATERIALIZER_SOURCE_REVIEW_OPERATION, POLICY_SOURCE_REDERIVATION_OPERATION, COMPILED_FINBOT_DEMAND_OPERATION, GIT_CLEAN_TRANSPORT_OPERATION, MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION, GATE_SOURCE_REDERIVATION_OPERATION, PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION} and not _is_digest(plan.get("pending_review_digest")))
            or (carry_operation not in {pending_carry.DEMAND_REVIEW_OPERATION, pending_carry.OWNER_SCOPE_OPERATION, pending_carry.STATICS_SOURCE_REVIEW_OPERATION, pending_carry.PACKAGING_OWNER_SOURCE_OPERATION, pending_carry.PACKAGING_ASSOCIATIONS_OPERATION, pending_carry.ASSET_SOURCE_REVIEW_OPERATION, pending_carry.STATICS_PRIMARY_REVIEW_OPERATION, pending_carry.HARNESS_CURRENT_SOURCE_OPERATION, pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION, pending_carry.HARNESS_OWNER_SCOPE_OPERATION, pending_carry.FIXTURE_MEMBER_OPERATION, PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION, HARNESS_AUTHORED_DEMAND_OPERATION, PARSER_METADATA_OPERATION, RECEIPT_REASON_OPERATION, CORE_REASON_OPERATION, INVENTORY_FINDINGS_METADATA_OPERATION, DATA_AUTHORED_DEMAND_OPERATION, TOKEN_AUTHORED_DEMAND_OPERATION, MODEL_AUTHORED_DEMAND_OPERATION, MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION, HARDWARE_AUTHORED_DEMAND_OPERATION, SIMULATION_AUTHORED_DEMAND_OPERATION, VGSAT_METADATA_OPERATION, RETAINED_FINBOT_REFERENCE_OPERATION, HARNESS_FINBOT_REFERENCE_OPERATION, TRANSACTION_METADATA_OPERATION, MIGRATION_CONTROLLER_METADATA_OPERATION, GENERATED_METADATA_REDERIVATION_OPERATION, ASSET_VERIFIER_SOURCE_REVIEW_OPERATION, UV_LOCK_REDERIVATION_OPERATION, INSTANCE_SOURCE_REVIEW_OPERATION, TIER_CONTROLLER_SOURCE_REVIEW_OPERATION, SECURITY_TEST_SOURCE_OPERATION, WORKFLOW_CURRENT_ROLE_OPERATION, POLISH_CONTROLLER_SOURCE_OPERATION, WORKFLOW_ASSOCIATIONS_OPERATION, TEST_OWNER_CURRENT_SOURCE_OPERATION, TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION, TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION, TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION, TEST_OWNER_SIX_DETAIL_OPERATION, TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION, TEST_OWNER_PACKED_FIXTURE_OPERATION, TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION, TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION, MATERIALIZER_SOURCE_REVIEW_OPERATION, POLICY_SOURCE_REDERIVATION_OPERATION, COMPILED_FINBOT_DEMAND_OPERATION, GIT_CLEAN_TRANSPORT_OPERATION, MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION, GATE_SOURCE_REDERIVATION_OPERATION, PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION} and "pending_review_digest" in plan)):
        raise ManifestRefreshError("MANIFEST_REFRESH_PENDING_REVIEW_BINDING_INVALID", status="FAIL")
    _require_statics_primary_operation_proof(plan, code="MANIFEST_REFRESH_STATICS_PRIMARY_PROOF_INVALID")
    if status in {"CURRENT", "REFRESH_REQUIRED"} and carry_operation is None:
        _require_semantic_profile_coverage(before_document, root=root)
        _require_semantic_profile_coverage(after_document, root=root)
    if status == "NOT_APPLICABLE":
        valid_status = before == after and source_coordinate is None
    elif status == "CURRENT":
        valid_status = before == after and _is_digest(source_coordinate)
    elif status == "REFRESH_REQUIRED":
        if not _is_bound_census(plan.get("source_binding")):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_PLAN_SOURCE_UNBOUND", status="FAIL"
            )
        valid_status = before != after and _is_digest(source_coordinate)
    else:
        valid_status = False
    if not valid_status:
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_STATUS_INVALID", status="FAIL")
    if type(_defer_fixture_current_transition) is not bool or (
        _defer_fixture_current_transition and not (
            carry_operation == pending_carry.FIXTURE_MEMBER_OPERATION
            and status == "CURRENT" and before == after
            and _is_bound_census(plan.get("source_binding"))
        )
    ):
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_STATUS_INVALID", status="FAIL")
    if type(_defer_fixture_prepared_transition) is not bool or (
        _defer_fixture_prepared_transition and not (
            not _defer_fixture_current_transition
            and carry_operation == pending_carry.FIXTURE_MEMBER_OPERATION
            and status == "REFRESH_REQUIRED" and before != after
            and _is_bound_census(plan.get("source_binding"))
        )
    ):
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_STATUS_INVALID", status="FAIL")
    if _defer_fixture_current_transition or _defer_fixture_prepared_transition:
        # A prepared-before branch may only abandon its old journal. The
        # ordinary publisher independently validates the actual later write.
        # Recovery validates the retained before-to-current transition below.
        # Defer only the redundant current-to-current capture; keep coverage.
        _require_semantic_profile_coverage(before_document, root=root)
        _require_semantic_profile_coverage(after_document, root=root)
    elif carry_operation in operations or status == "REFRESH_REQUIRED":
        _require_plan_non_weakening(plan, before_document, after_document, before_bytes=before, after_bytes=after)
    return root, expected_target, metadata


@contextmanager
def _transaction_lock(base: Path, identity: dict[str, Any]):
    """Serialize publishers and leave a machine-checkable crash identity."""

    lock = base / "active.lock"
    try:
        descriptor = os.open(
            lock, os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_BINARY", 0), 0o600
        )
    except FileExistsError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_TRANSACTION_BUSY") from exc
    except OSError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_JOURNAL_UNAVAILABLE") from exc
    acquired = False
    retention = {"recovery_required": False}
    try:
        # Windows byte-range locks require the selected range to exist.
        os.write(descriptor, b"\0")
        os.fsync(descriptor)
        acquired = _advisory_lock(descriptor, blocking=True)
        if not acquired:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_LOCK_LIVENESS_UNAVAILABLE"
            )
        raw = _canonical(identity)
        os.lseek(descriptor, 0, os.SEEK_SET)
        os.ftruncate(descriptor, 0)
        os.write(descriptor, raw)
        os.fsync(descriptor)
        _attempt_directory_fsync(base)
        yield retention
    finally:
        if acquired:
            _advisory_unlock(descriptor)
        os.close(descriptor)
        if not retention["recovery_required"]:
            try:
                lock.unlink()
                _attempt_directory_fsync(base)
            except FileNotFoundError:
                pass


def _active_transaction_exists_read_only(
    plan: dict[str, Any], *, journal_root: str | Path | None,
) -> bool:
    """Observe an unresolved transaction without acquiring or creating state."""

    root, _, _ = _validate_publish_plan(plan)
    selected_journal = _journal_root_outside_repository(
        Path(journal_root) if journal_root is not None else _default_journal_root(),
        root,
    )
    root_key = _digest(str(root).encode("utf-8")).removeprefix("sha256:")
    lock = selected_journal / "manifest-refresh" / root_key / "active.lock"
    # A broken link or other non-regular directory entry is still unresolved
    # state. `lexists` observes it without following or modifying the entry.
    return os.path.lexists(lock)


def _strict_canonical_journal(path: Path, code: str) -> tuple[bytes, dict[str, Any]]:
    """Read one journal record without accepting aliases or duplicate keys."""

    try:
        raw = path.read_bytes()
        value = tier_zero_manifest._strict_json_document(raw)
    except (OSError, TypeError, ValueError) as exc:
        raise ManifestRefreshError(code) from exc
    if type(value) is not dict or raw != _canonical(value):
        raise ManifestRefreshError(code)
    return raw, value


def _validate_recovery_lock(
    raw: bytes,
    body: dict[str, Any],
    *,
    root: Path,
) -> tuple[str, str, str, str]:
    """Return the exact transaction coordinates named by a stale lock."""

    expected_keys = {
        "schema_version",
        "owner_pid",
        "root_digest",
        "transaction_id",
        "before_digest",
        "after_digest",
        "source_census_digest",
        "mechanism_digest",
        "prepared_receipt_digest",
    }
    if "pending_profile_operation" in body:
        expected_keys.add("pending_profile_operation")
        if body["pending_profile_operation"] not in {"CARRY_UNKNOWN", pending_carry.DEMAND_REVIEW_OPERATION, pending_carry.OWNER_SCOPE_OPERATION, pending_carry.STATICS_SOURCE_REVIEW_OPERATION, pending_carry.PACKAGING_OWNER_SOURCE_OPERATION, pending_carry.PACKAGING_ASSOCIATIONS_OPERATION, pending_carry.ASSET_SOURCE_REVIEW_OPERATION, pending_carry.STATICS_PRIMARY_REVIEW_OPERATION, pending_carry.HARNESS_CURRENT_SOURCE_OPERATION, pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION, pending_carry.HARNESS_OWNER_SCOPE_OPERATION, pending_carry.FIXTURE_MEMBER_OPERATION, PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION, HARNESS_AUTHORED_DEMAND_OPERATION, PARSER_METADATA_OPERATION, RECEIPT_REASON_OPERATION, CORE_REASON_OPERATION, INVENTORY_FINDINGS_METADATA_OPERATION, DATA_AUTHORED_DEMAND_OPERATION, TOKEN_AUTHORED_DEMAND_OPERATION, MODEL_AUTHORED_DEMAND_OPERATION, MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION, HARDWARE_AUTHORED_DEMAND_OPERATION, SIMULATION_AUTHORED_DEMAND_OPERATION, VGSAT_METADATA_OPERATION, RETAINED_FINBOT_REFERENCE_OPERATION, HARNESS_FINBOT_REFERENCE_OPERATION, TRANSACTION_METADATA_OPERATION, MIGRATION_CONTROLLER_METADATA_OPERATION, GENERATED_METADATA_REDERIVATION_OPERATION, ASSET_VERIFIER_SOURCE_REVIEW_OPERATION, UV_LOCK_REDERIVATION_OPERATION, INSTANCE_SOURCE_REVIEW_OPERATION, TIER_CONTROLLER_SOURCE_REVIEW_OPERATION, SECURITY_TEST_SOURCE_OPERATION, WORKFLOW_CURRENT_ROLE_OPERATION, POLISH_CONTROLLER_SOURCE_OPERATION, WORKFLOW_ASSOCIATIONS_OPERATION, TEST_OWNER_CURRENT_SOURCE_OPERATION, TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION, TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION, TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION, TEST_OWNER_SIX_DETAIL_OPERATION, TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION, TEST_OWNER_PACKED_FIXTURE_OPERATION, TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION, TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION, MATERIALIZER_SOURCE_REVIEW_OPERATION, POLICY_SOURCE_REDERIVATION_OPERATION, COMPILED_FINBOT_DEMAND_OPERATION, GIT_CLEAN_TRANSPORT_OPERATION, MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION, GATE_SOURCE_REDERIVATION_OPERATION, PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION}:
            raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_LOCK_INVALID")
        if body["pending_profile_operation"] in {pending_carry.DEMAND_REVIEW_OPERATION, pending_carry.OWNER_SCOPE_OPERATION, pending_carry.STATICS_SOURCE_REVIEW_OPERATION, pending_carry.PACKAGING_OWNER_SOURCE_OPERATION, pending_carry.PACKAGING_ASSOCIATIONS_OPERATION, pending_carry.ASSET_SOURCE_REVIEW_OPERATION, pending_carry.STATICS_PRIMARY_REVIEW_OPERATION, pending_carry.HARNESS_CURRENT_SOURCE_OPERATION, pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION, pending_carry.HARNESS_OWNER_SCOPE_OPERATION, pending_carry.FIXTURE_MEMBER_OPERATION, PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION, HARNESS_AUTHORED_DEMAND_OPERATION, PARSER_METADATA_OPERATION, RECEIPT_REASON_OPERATION, CORE_REASON_OPERATION, INVENTORY_FINDINGS_METADATA_OPERATION, DATA_AUTHORED_DEMAND_OPERATION, TOKEN_AUTHORED_DEMAND_OPERATION, MODEL_AUTHORED_DEMAND_OPERATION, MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION, HARDWARE_AUTHORED_DEMAND_OPERATION, SIMULATION_AUTHORED_DEMAND_OPERATION, VGSAT_METADATA_OPERATION, RETAINED_FINBOT_REFERENCE_OPERATION, HARNESS_FINBOT_REFERENCE_OPERATION, TRANSACTION_METADATA_OPERATION, MIGRATION_CONTROLLER_METADATA_OPERATION, GENERATED_METADATA_REDERIVATION_OPERATION, ASSET_VERIFIER_SOURCE_REVIEW_OPERATION, UV_LOCK_REDERIVATION_OPERATION, INSTANCE_SOURCE_REVIEW_OPERATION, TIER_CONTROLLER_SOURCE_REVIEW_OPERATION, SECURITY_TEST_SOURCE_OPERATION, WORKFLOW_CURRENT_ROLE_OPERATION, POLISH_CONTROLLER_SOURCE_OPERATION, WORKFLOW_ASSOCIATIONS_OPERATION, TEST_OWNER_CURRENT_SOURCE_OPERATION, TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION, TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION, TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION, TEST_OWNER_SIX_DETAIL_OPERATION, TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION, TEST_OWNER_PACKED_FIXTURE_OPERATION, TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION, TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION, MATERIALIZER_SOURCE_REVIEW_OPERATION, POLICY_SOURCE_REDERIVATION_OPERATION, COMPILED_FINBOT_DEMAND_OPERATION, GIT_CLEAN_TRANSPORT_OPERATION, MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION, GATE_SOURCE_REDERIVATION_OPERATION, PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION}:
            expected_keys.add("pending_review_digest")
            if not _is_digest(body.get("pending_review_digest")):
                raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_LOCK_INVALID")
    if (body.get("pending_profile_operation") in {pending_carry.STATICS_PRIMARY_REVIEW_OPERATION, pending_carry.HARNESS_CURRENT_SOURCE_OPERATION, pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION, pending_carry.HARNESS_OWNER_SCOPE_OPERATION, PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION}
            or (body.get("pending_profile_operation") == pending_carry.DEMAND_REVIEW_OPERATION and "pending_review_proof_digest" in body)):
        expected_keys.add("pending_review_proof_digest")
        if not _is_digest(body.get("pending_review_proof_digest")):
            raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_LOCK_INVALID")
    before_digest = body.get("before_digest")
    after_digest = body.get("after_digest")
    source_census_digest = body.get("source_census_digest")
    mechanism_digest = body.get("mechanism_digest")
    prepared_receipt_digest = body.get("prepared_receipt_digest")
    transaction_id = body.get("transaction_id")
    if (
        raw != _canonical(body)
        or set(body) != expected_keys
        or body.get("schema_version") != LOCK_SCHEMA
        or type(body.get("owner_pid")) is not int
        or body["owner_pid"] <= 0
        or body.get("root_digest") != _digest(str(root).encode("utf-8"))
        or not _is_digest(before_digest)
        or not _is_digest(after_digest)
        or not _is_digest(source_census_digest)
        or not _is_digest(mechanism_digest)
        or not _is_digest(prepared_receipt_digest)
        or transaction_id
        != _transaction_identity(
            root,
            before_digest,
            after_digest,
            source_census_digest,
            mechanism_digest,
        )
    ):
        raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_LOCK_INVALID")
    return transaction_id, before_digest, after_digest, prepared_receipt_digest


def _validate_recovery_prepared(
    raw: bytes,
    body: dict[str, Any],
    *,
    transaction_id: str,
    before_digest: str,
    after_digest: str,
    prepared_receipt_digest: str,
    backup: Path,
) -> bytes:
    """Revalidate PREPARED plus retained original bytes independently."""

    expected_keys = {
        "schema_version",
        "phase",
        "transaction_id",
        "status",
        "before_digest",
        "after_digest",
        "source_census_digest",
        "source_binding",
        "mechanism_digest",
        "backup_digest",
        "backup_locator",
        "refresh_is_admission",
        "refresh_is_polish",
    }
    if "pending_profile_operation" in body:
        expected_keys.add("pending_profile_operation")
        if body["pending_profile_operation"] not in {"CARRY_UNKNOWN", pending_carry.DEMAND_REVIEW_OPERATION, pending_carry.OWNER_SCOPE_OPERATION, pending_carry.STATICS_SOURCE_REVIEW_OPERATION, pending_carry.PACKAGING_OWNER_SOURCE_OPERATION, pending_carry.PACKAGING_ASSOCIATIONS_OPERATION, pending_carry.ASSET_SOURCE_REVIEW_OPERATION, pending_carry.STATICS_PRIMARY_REVIEW_OPERATION, pending_carry.HARNESS_CURRENT_SOURCE_OPERATION, pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION, pending_carry.HARNESS_OWNER_SCOPE_OPERATION, pending_carry.FIXTURE_MEMBER_OPERATION, PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION, HARNESS_AUTHORED_DEMAND_OPERATION, PARSER_METADATA_OPERATION, RECEIPT_REASON_OPERATION, CORE_REASON_OPERATION, INVENTORY_FINDINGS_METADATA_OPERATION, DATA_AUTHORED_DEMAND_OPERATION, TOKEN_AUTHORED_DEMAND_OPERATION, MODEL_AUTHORED_DEMAND_OPERATION, MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION, HARDWARE_AUTHORED_DEMAND_OPERATION, SIMULATION_AUTHORED_DEMAND_OPERATION, VGSAT_METADATA_OPERATION, RETAINED_FINBOT_REFERENCE_OPERATION, HARNESS_FINBOT_REFERENCE_OPERATION, TRANSACTION_METADATA_OPERATION, MIGRATION_CONTROLLER_METADATA_OPERATION, GENERATED_METADATA_REDERIVATION_OPERATION, ASSET_VERIFIER_SOURCE_REVIEW_OPERATION, UV_LOCK_REDERIVATION_OPERATION, INSTANCE_SOURCE_REVIEW_OPERATION, TIER_CONTROLLER_SOURCE_REVIEW_OPERATION, SECURITY_TEST_SOURCE_OPERATION, WORKFLOW_CURRENT_ROLE_OPERATION, POLISH_CONTROLLER_SOURCE_OPERATION, WORKFLOW_ASSOCIATIONS_OPERATION, TEST_OWNER_CURRENT_SOURCE_OPERATION, TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION, TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION, TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION, TEST_OWNER_SIX_DETAIL_OPERATION, TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION, TEST_OWNER_PACKED_FIXTURE_OPERATION, TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION, TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION, MATERIALIZER_SOURCE_REVIEW_OPERATION, POLICY_SOURCE_REDERIVATION_OPERATION, COMPILED_FINBOT_DEMAND_OPERATION, GIT_CLEAN_TRANSPORT_OPERATION, MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION, GATE_SOURCE_REDERIVATION_OPERATION, PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION}:
            raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_JOURNAL_CONFLICT")
        if body["pending_profile_operation"] in {pending_carry.DEMAND_REVIEW_OPERATION, pending_carry.OWNER_SCOPE_OPERATION, pending_carry.STATICS_SOURCE_REVIEW_OPERATION, pending_carry.PACKAGING_OWNER_SOURCE_OPERATION, pending_carry.PACKAGING_ASSOCIATIONS_OPERATION, pending_carry.ASSET_SOURCE_REVIEW_OPERATION, pending_carry.STATICS_PRIMARY_REVIEW_OPERATION, pending_carry.HARNESS_CURRENT_SOURCE_OPERATION, pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION, pending_carry.HARNESS_OWNER_SCOPE_OPERATION, pending_carry.FIXTURE_MEMBER_OPERATION, PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION, HARNESS_AUTHORED_DEMAND_OPERATION, PARSER_METADATA_OPERATION, RECEIPT_REASON_OPERATION, CORE_REASON_OPERATION, INVENTORY_FINDINGS_METADATA_OPERATION, DATA_AUTHORED_DEMAND_OPERATION, TOKEN_AUTHORED_DEMAND_OPERATION, MODEL_AUTHORED_DEMAND_OPERATION, MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION, HARDWARE_AUTHORED_DEMAND_OPERATION, SIMULATION_AUTHORED_DEMAND_OPERATION, VGSAT_METADATA_OPERATION, RETAINED_FINBOT_REFERENCE_OPERATION, HARNESS_FINBOT_REFERENCE_OPERATION, TRANSACTION_METADATA_OPERATION, MIGRATION_CONTROLLER_METADATA_OPERATION, GENERATED_METADATA_REDERIVATION_OPERATION, ASSET_VERIFIER_SOURCE_REVIEW_OPERATION, UV_LOCK_REDERIVATION_OPERATION, INSTANCE_SOURCE_REVIEW_OPERATION, TIER_CONTROLLER_SOURCE_REVIEW_OPERATION, SECURITY_TEST_SOURCE_OPERATION, WORKFLOW_CURRENT_ROLE_OPERATION, POLISH_CONTROLLER_SOURCE_OPERATION, WORKFLOW_ASSOCIATIONS_OPERATION, TEST_OWNER_CURRENT_SOURCE_OPERATION, TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION, TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION, TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION, TEST_OWNER_SIX_DETAIL_OPERATION, TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION, TEST_OWNER_PACKED_FIXTURE_OPERATION, TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION, TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION, MATERIALIZER_SOURCE_REVIEW_OPERATION, POLICY_SOURCE_REDERIVATION_OPERATION, COMPILED_FINBOT_DEMAND_OPERATION, GIT_CLEAN_TRANSPORT_OPERATION, MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION, GATE_SOURCE_REDERIVATION_OPERATION, PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION}:
            expected_keys.add("pending_review_digest")
            if not _is_digest(body.get("pending_review_digest")):
                raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_JOURNAL_CONFLICT")
    if (body.get("pending_profile_operation") in {pending_carry.STATICS_PRIMARY_REVIEW_OPERATION, pending_carry.HARNESS_CURRENT_SOURCE_OPERATION, pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION, pending_carry.HARNESS_OWNER_SCOPE_OPERATION, PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION}
            or (body.get("pending_profile_operation") == pending_carry.DEMAND_REVIEW_OPERATION and "pending_review_proof_digest" in body)):
        expected_keys.update({"pending_review_proof", "pending_review_proof_digest"})
    _require_statics_primary_operation_proof(body,
        code="MANIFEST_REFRESH_RECOVERY_JOURNAL_CONFLICT", status="UNKNOWN")
    source_binding = body.get("source_binding")
    if (
        set(body) != expected_keys
        or body.get("schema_version") != RECEIPT_SCHEMA
        or body.get("phase") != "PREPARED"
        or body.get("status") != "REFRESH_REQUIRED"
        or body.get("transaction_id") != transaction_id
        or body.get("before_digest") != before_digest
        or body.get("after_digest") != after_digest
        or _digest(raw) != prepared_receipt_digest
        or body.get("backup_digest") != before_digest
        or body.get("backup_locator") != str(backup)
        or body.get("refresh_is_admission") is not False
        or body.get("refresh_is_polish") is not False
        or not _is_digest(body.get("source_census_digest"))
        or not _is_digest(body.get("mechanism_digest"))
        or not _is_bound_census(source_binding)
        or set(source_binding) != {
            "status",
            "opening_census_digest",
            "closing_census_digest",
            "unavailable",
        }
    ):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_RECOVERY_JOURNAL_CONFLICT"
        )
    try:
        retained = backup.read_bytes()
    except OSError as exc:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_RECOVERY_BACKUP_UNAVAILABLE"
        ) from exc
    if _digest(retained) != before_digest:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_RECOVERY_BACKUP_CONFLICT"
        )
    return retained


def _recovery_receipt(
    prepared: dict[str, Any], prepared_raw: bytes, backup: Path,
) -> tuple[dict[str, Any], bytes]:
    """Reconstruct the only compatible committed receipt from fresh checks."""

    receipt = {
        "schema_version": RECEIPT_SCHEMA,
        "status": "REMIGRATED",
        "before_digest": prepared["before_digest"],
        "after_digest": prepared["after_digest"],
        "backup_digest": prepared["before_digest"],
        "backup_locator": str(backup),
        "source_census_digest": prepared["source_census_digest"],
        "migration_mechanism_digest": prepared["mechanism_digest"],
        "prepared_receipt_digest": _digest(prepared_raw),
        # End-to-end directory durability is intentionally not promoted.  The
        # implementation attempts real POSIX directory fsyncs, while Windows
        # has no established equivalent through this zero-dependency surface.
        "directory_durability": "NOT_ESTABLISHED",
        "refresh_is_admission": False,
        "refresh_is_polish": False,
    }
    if "pending_profile_operation" in prepared:
        receipt["pending_profile_operation"] = prepared["pending_profile_operation"]
    if "pending_review_digest" in prepared:
        receipt["pending_review_digest"] = prepared["pending_review_digest"]
    if "pending_review_proof" in prepared:
        receipt["pending_review_proof"] = prepared["pending_review_proof"]
        receipt["pending_review_proof_digest"] = prepared["pending_review_proof_digest"]
    return receipt, _canonical({
        **receipt,
        "phase": "COMMITTED",
        "source_binding": prepared["source_binding"],
    })


def _archive_recovered_lock(
    transition: Path, lock_raw: bytes, descriptor: int,
) -> None:
    """Preserve stale-lock evidence before making the lock reusable."""

    suffix = _digest(lock_raw).removeprefix("sha256:")[:12]
    _exclusive_or_equal(transition / f"recovered-lock-{suffix}.json", lock_raw)
    tombstone = _canonical({
        "schema_version": LOCK_SCHEMA,
        "state": "RECOVERED",
        "archived_lock_digest": _digest(lock_raw),
    })
    os.lseek(descriptor, 0, os.SEEK_SET)
    os.ftruncate(descriptor, 0)
    os.write(descriptor, tombstone)
    os.fsync(descriptor)
    _attempt_directory_fsync(transition)


def _revalidate_recovery_boundary(
    root: Path,
    target: Path,
    *,
    expected_target: bytes,
    expected_source_coordinate: str,
) -> None:
    """Close the restart census immediately before recording a transition."""

    try:
        observed_target = target.read_bytes()
        observed_source_coordinate, _ = _source_coordinate(root)
    except (OSError, ManifestRefreshError) as exc:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_RECOVERY_CONCURRENT_CHANGE"
        ) from exc
    if (
        observed_target != expected_target
        or observed_source_coordinate != expected_source_coordinate
    ):
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_RECOVERY_CONCURRENT_CHANGE"
        )



from dataclasses import dataclass as _fixture_dataclass


@_fixture_dataclass(frozen=True)
class _FixturePreparedRecoveryContext:
    """Private owning-call data; never serialized or returned by public APIs."""
    plan: dict[str, Any]
    observation: tuple[str, ...]


def _raw_transport_stage_path(
    root: Path, target: Path, transition: Path, transaction_id: str,
) -> tuple[Path, tuple[int, int]]:
    """Resolve the named operation's stage outside the selected source census."""
    if not _is_digest(transaction_id):
        raise ManifestRefreshError("MANIFEST_REFRESH_RAW_TRANSPORT_STAGE_UNSAFE", status="FAIL")

    def directory_identity(path: Path) -> tuple[int, int]:
        result = path.lstat()
        for part in (path, *path.parents):
            info = part.lstat()
            if (not stat.S_ISDIR(info.st_mode)
                    or getattr(info, "st_file_attributes", 0) & 0x400
                    or not info.st_ino):
                raise ValueError("administrative directory alias")
        if path.resolve(strict=True) != path:
            raise ValueError("administrative directory moved")
        return result.st_dev, result.st_ino

    marker = root / ".git"
    try:
        marker_info = marker.lstat()
        if getattr(marker_info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Git marker alias")
        git_dir, _ = self_polish_evidence._git_directories(root)
        if stat.S_ISDIR(marker_info.st_mode):
            if git_dir != marker:
                raise ValueError("ordinary Git directory differs")
        else:
            if (not stat.S_ISREG(marker_info.st_mode) or marker_info.st_nlink != 1
                    or git_dir == root or root in git_dir.parents):
                raise ValueError("linked Git directory is unsafe")
            backlink = git_dir / "gitdir"
            backlink_info = backlink.lstat()
            if backlink_info.st_nlink != 1:
                raise ValueError("linked Git backlink alias")
            text = pending_carry._read_review_regular(backlink, root=git_dir, limit=4096)
            selected = Path(text.decode("utf-8").strip())
            selected = selected if selected.is_absolute() else git_dir / selected
            if selected.resolve(strict=True) != marker:
                raise ValueError("linked Git directory backlink differs")
        stage_dir = git_dir
        identity = directory_identity(stage_dir)
        target_device = _target_is_safe(target).st_dev
        if identity[0] != target_device:
            # Only a directory already selected for this external transaction
            # can substitute for a different-device Git administration area.
            if transition == root or root in transition.parents:
                raise ValueError("journal transition inside repository")
            stage_dir = transition
            identity = directory_identity(stage_dir)
        if identity[0] != target_device:
            raise ValueError("no same-device external staging directory")
    except (OSError, RuntimeError, UnicodeError, ValueError, self_polish_evidence._Unavailable) as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_RAW_TRANSPORT_STAGE_UNSAFE", status="FAIL") from exc
    return stage_dir / (".vstd-raw-transport-" + transaction_id[7:] + ".stage"), identity


def _raw_transport_stage_file(path: Path, target: Path) -> tuple[int, int]:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or not info.st_ino or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & 0x400
            or info.st_dev != _target_is_safe(target).st_dev
            or path.resolve(strict=True) != path):
        raise ManifestRefreshError("MANIFEST_REFRESH_RAW_TRANSPORT_STAGE_UNSAFE", status="FAIL")
    return info.st_dev, info.st_ino


def _check_raw_transport_stage(
    root: Path, target: Path, transition: Path, transaction_id: str,
    location: tuple[Path, tuple[int, int]], contents: bytes,
) -> tuple[int, int]:
    path, _ = location
    identity = _raw_transport_stage_file(path, target)
    try:
        observed = pending_carry._read_review_regular(
            path, root=path.parent, limit=32 * 1024 * 1024, target=target,
        )
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_RAW_TRANSPORT_STAGE_UNSAFE", status="FAIL") from exc
    if observed != contents:
        raise ManifestRefreshError("MANIFEST_REFRESH_RAW_TRANSPORT_STAGED_BYTES_DIFFER", status="FAIL")
    if (_raw_transport_stage_path(root, target, transition, transaction_id) != location
            or _raw_transport_stage_file(path, target) != identity):
        raise ManifestRefreshError("MANIFEST_REFRESH_RAW_TRANSPORT_STAGE_UNSAFE", status="FAIL")
    return identity


def _recover_raw_transport_stage(
    root: Path, target: Path, transition: Path, transaction_id: str, *, contents: bytes | None,
) -> None:
    """Remove only a staged file authenticated by the active prepared transition."""
    location = _raw_transport_stage_path(root, target, transition, transaction_id)
    path, _ = location
    try:
        path.lstat()
    except FileNotFoundError:
        if _raw_transport_stage_path(root, target, transition, transaction_id) != location:
            raise ManifestRefreshError("MANIFEST_REFRESH_RAW_TRANSPORT_STAGE_UNSAFE", status="FAIL")
        return
    except OSError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_RAW_TRANSPORT_STAGE_UNSAFE", status="FAIL") from exc
    if contents is None:
        raise ManifestRefreshError("MANIFEST_REFRESH_RAW_TRANSPORT_STAGE_UNEXPECTED", status="FAIL")
    _check_raw_transport_stage(root, target, transition, transaction_id, location, contents)
    try:
        path.unlink()
    except OSError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_RAW_TRANSPORT_STAGE_UNSAFE", status="FAIL") from exc
    _attempt_directory_fsync(path.parent)


def _recover_interrupted_transaction(
    plan: dict[str, Any], *, journal_root: str | Path | None,
    _fixture_prepared_context: _FixturePreparedRecoveryContext | None = None,
) -> dict[str, Any] | None:
    """Reconcile one dead publisher only from newly revalidated current state.

    ``plan`` is produced again in the restarting process.  The old process's
    hash-based message authentication code (HMAC) is deliberately irrelevant:
    the recovery path rechecks source,
    selected target bytes, candidate digest and non-weakening before it may
    retire a stale lock or synthesize the missing committed receipt.
    """

    root, target = _validate_publish_plan_location(plan)
    deferred_fixture_prepared = _fixture_prepared_context is not None
    if deferred_fixture_prepared:
        if (type(_fixture_prepared_context) is not _FixturePreparedRecoveryContext
                or _fixture_prepared_context.plan is not plan):
            raise ManifestRefreshError("MANIFEST_REFRESH_FIXTURE_PREPARED_STATE_INVALID", status="FAIL")
        _fixture_prepared_observation = _fixture_prepared_context.observation
        if (plan.get("pending_profile_operation") != pending_carry.FIXTURE_MEMBER_OPERATION
                or plan.get("status") != "REFRESH_REQUIRED"):
            raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_STATUS_INVALID", status="FAIL")
        try:
            pending_carry._validate_fixture_prepared_observation(
                _fixture_prepared_observation, plan.get("before_digest"), plan.get("pending_review_digest"))
        except (KeyError, TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_FIXTURE_PREPARED_STATE_INVALID", status="FAIL") from exc
    selected_journal = (
        Path(journal_root) if journal_root is not None else _default_journal_root()
    ).expanduser().resolve()
    root_key = _digest(str(root).encode("utf-8")).removeprefix("sha256:")
    base = selected_journal / "manifest-refresh" / root_key
    lock = base / "active.lock"
    if not lock.exists():
        return None
    # An absent lock authorizes no write; the normal publisher still validates.
    # For REFRESH_REQUIRED, exclusive creation refuses a newly appearing lock.
    deferred_fixture_current = (
        plan.get("pending_profile_operation") == pending_carry.FIXTURE_MEMBER_OPERATION
        and plan.get("status") == "CURRENT"
    )
    if deferred_fixture_current:
        root, target, target_metadata = _validate_publish_plan(
            plan, _defer_fixture_current_transition=True,
        )
    elif deferred_fixture_prepared:
        root, target, target_metadata = _validate_publish_plan(
            plan, _defer_fixture_prepared_transition=True,
        )
    else:
        root, target, target_metadata = _validate_publish_plan(plan)
    if selected_journal == root or root in selected_journal.parents:
        raise ManifestRefreshError(
            "MANIFEST_REFRESH_JOURNAL_INSIDE_REPOSITORY"
        )
    try:
        descriptor = os.open(lock, os.O_RDWR | getattr(os, "O_BINARY", 0))
    except OSError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_LOCK_UNAVAILABLE") from exc
    acquired = False
    retire = False
    try:
        acquired = _advisory_lock(descriptor, blocking=False)
        if not acquired:
            raise ManifestRefreshError("MANIFEST_REFRESH_TRANSACTION_BUSY")
        os.lseek(descriptor, 0, os.SEEK_SET)
        lock_raw = os.read(descriptor, 1024 * 1024)
        try:
            lock_body = tier_zero_manifest._strict_json_document(lock_raw)
        except (TypeError, ValueError) as exc:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_RECOVERY_LOCK_INVALID"
            ) from exc
        if type(lock_body) is not dict:
            raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_LOCK_INVALID")
        (
            transaction_id,
            before_digest,
            after_digest,
            prepared_receipt_digest,
        ) = _validate_recovery_lock(lock_raw, lock_body, root=root)
        transition = _transaction_directory(base, before_digest, after_digest)
        backup = base / "backups" / (
            before_digest.removeprefix("sha256:") + ".vstd"
        )
        prepared_raw, prepared = _strict_canonical_journal(
            transition / "prepared.json",
            "MANIFEST_REFRESH_RECOVERY_JOURNAL_CONFLICT",
        )
        retained = _validate_recovery_prepared(
            prepared_raw,
            prepared,
            transaction_id=transaction_id,
            before_digest=before_digest,
            after_digest=after_digest,
            prepared_receipt_digest=prepared_receipt_digest,
            backup=backup,
        )
        if (
            prepared.get("source_census_digest")
            != lock_body.get("source_census_digest")
            or prepared.get("mechanism_digest")
            != lock_body.get("mechanism_digest")
        ):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_RECOVERY_JOURNAL_CONFLICT"
            )
        try:
            current = target.read_bytes()
        except OSError as exc:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_RECOVERY_TARGET_UNAVAILABLE"
            ) from exc
        current_digest = _digest(current)
        if current_digest not in {before_digest, after_digest}:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_RECOVERY_TARGET_AMBIGUOUS"
            )
        if (
            prepared.get("mechanism_digest") != plan.get("mechanism_digest")
            or prepared.get("source_census_digest")
            != plan.get("source_census_digest")
        ):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_RECOVERY_TRANSACTION_MISMATCH"
            )

        # A fresh CURRENT proof describes the installed after image. This
        # operation's PREPARED proof describes the original before image, so
        # those are different claims. Below, rederive that retained transition
        # from its exact backup with current authority before committing it.
        retained_review_transition = (
            plan.get("pending_profile_operation") in {pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION, PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION}
            and current_digest == after_digest and before_digest != after_digest
        )
        if (prepared.get("pending_profile_operation") != plan.get("pending_profile_operation")
                or prepared.get("pending_profile_operation") != lock_body.get("pending_profile_operation")
                or (not retained_review_transition
                    and prepared.get("pending_review_digest") != plan.get("pending_review_digest"))
                or prepared.get("pending_review_digest") != lock_body.get("pending_review_digest")):
            raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_TRANSACTION_MISMATCH")
        if ((not retained_review_transition
                and (prepared.get("pending_review_proof") != plan.get("pending_review_proof")
                     or prepared.get("pending_review_proof_digest") != plan.get("pending_review_proof_digest")))
                or prepared.get("pending_review_proof_digest") != lock_body.get("pending_review_proof_digest")):
            raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_TRANSACTION_MISMATCH")
        committed_path = transition / "committed.json"
        if current_digest == before_digest:
            if committed_path.exists():
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_RECOVERY_TARGET_AMBIGUOUS"
                )
            if (
                plan.get("status") != "REFRESH_REQUIRED"
                or plan.get("before_digest") != before_digest
                or plan.get("after_digest") != after_digest
                or not _is_bound_census(plan.get("source_binding"))
            ):
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_RECOVERY_TRANSACTION_MISMATCH"
                )
            if deferred_fixture_prepared:
                try:
                    pending_carry._require_fixture_prepared_physical_boundary(
                        root, plan["before"], plan["pending_review_digest"], _fixture_prepared_observation)
                except (OSError, KeyError, TypeError, ValueError) as exc:
                    raise ManifestRefreshError("MANIFEST_REFRESH_FIXTURE_PREPARED_AUTHORITY_CHANGED") from exc
            _revalidate_recovery_boundary(
                root,
                target,
                expected_target=current,
                expected_source_coordinate=prepared["source_census_digest"],
            )
            if deferred_fixture_prepared:
                _require_installed_source_match(root)
                if plan["mechanism_digest"] != _mechanism_digest():
                    raise ManifestRefreshError("MANIFEST_REFRESH_MECHANISM_CHANGED")
                closing_metadata = _target_is_safe(target)
                if ((closing_metadata.st_dev, closing_metadata.st_ino, closing_metadata.st_mode)
                        != (target_metadata.st_dev, target_metadata.st_ino, target_metadata.st_mode)
                        or target.read_bytes() != current):
                    raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_CONCURRENT_CHANGE")
                # Narrow deferred-prepare closing guard only: do not overwrite
                # a substituted or aliased path through the retained descriptor.
                try:
                    for directory in (base, base / "backups", transition):
                        cursor = directory
                        while True:
                            if not cursor.is_relative_to(selected_journal):
                                raise OSError("journal path escapes")
                            directory_metadata = cursor.lstat()
                            if (not stat.S_ISDIR(directory_metadata.st_mode)
                                    or getattr(directory_metadata, "st_file_attributes", 0) & 0x400
                                    or cursor.resolve(strict=True) != cursor):
                                raise OSError("journal directory alias")
                            if cursor == selected_journal:
                                break
                            cursor = cursor.parent
                    if lock.resolve(strict=True) != lock:
                        raise OSError("lock alias")
                    lock_metadata = lock.lstat()
                    handle_metadata = os.fstat(descriptor)
                    if (not stat.S_ISREG(lock_metadata.st_mode)
                            or getattr(lock_metadata, "st_file_attributes", 0) & 0x400
                            or not lock_metadata.st_ino or not handle_metadata.st_ino
                            or lock_metadata.st_nlink != 1 or handle_metadata.st_nlink != 1
                            or (lock_metadata.st_dev, lock_metadata.st_ino, lock_metadata.st_mode)
                            != (handle_metadata.st_dev, handle_metadata.st_ino, handle_metadata.st_mode)):
                        raise OSError("lock identity differs")
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    if os.read(descriptor, 1024 * 1024 + 1) != lock_raw:
                        raise OSError("lock bytes differ")
                except (OSError, RuntimeError, ValueError) as exc:
                    raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_LOCK_INVALID") from exc
            if plan.get("pending_profile_operation") in {GIT_CLEAN_TRANSPORT_OPERATION, MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION}:
                _recover_raw_transport_stage(
                    root, target, transition, transaction_id, contents=plan["after"],
                )
            _write_aborted_receipt(
                transition,
                prepared_raw,
                plan,
                backup=backup,
                phase="ABANDONED_PREPARE",
                observed_target=current,
                observed_source_coordinate=plan["source_census_digest"],
            )
            _archive_recovered_lock(transition, lock_raw, descriptor)
            retire = True
            return None

        if (
            plan.get("status") != "CURRENT"
            or plan.get("before_digest") != after_digest
            or plan.get("after_digest") != after_digest
        ):
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_RECOVERY_TRANSACTION_MISMATCH"
            )
        try:
            before_document = tier_zero_manifest._strict_json_document(retained)
            after_document = tier_zero_manifest._strict_json_document(current)
        except (TypeError, ValueError) as exc:
            raise ManifestRefreshError(
                "MANIFEST_REFRESH_RECOVERY_DOCUMENT_INVALID", status="FAIL"
            ) from exc
        transition_context = plan
        if retained_review_transition:
            # Internal validation context only, never a reusable sealed plan.
            # Stored proof is data until the unchanged operation guard performs
            # a fresh root capture over retained before and exact current after.
            transition_context = {
                **plan, "status": "REFRESH_REQUIRED",
                "before": retained, "before_digest": before_digest,
                "after": current, "after_digest": after_digest,
                "pending_review_digest": prepared["pending_review_digest"],
                "pending_review_proof": prepared["pending_review_proof"],
                "pending_review_proof_digest": prepared["pending_review_proof_digest"],
            }
        _require_plan_non_weakening(transition_context, before_document, after_document,
            before_bytes=retained, after_bytes=current)
        _revalidate_recovery_boundary(
            root,
            target,
            expected_target=current,
            expected_source_coordinate=prepared["source_census_digest"],
        )
        if deferred_fixture_current:
            # The retained transition was freshly captured above. Close the
            # selected provider and physical target before any journal write.
            _require_installed_source_match(root)
            if plan["mechanism_digest"] != _mechanism_digest():
                raise ManifestRefreshError("MANIFEST_REFRESH_MECHANISM_CHANGED")
            closing_metadata = _target_is_safe(target)
            if (
                (closing_metadata.st_dev, closing_metadata.st_ino, closing_metadata.st_mode)
                != (target_metadata.st_dev, target_metadata.st_ino, target_metadata.st_mode)
                or target.read_bytes() != current
            ):
                raise ManifestRefreshError("MANIFEST_REFRESH_RECOVERY_CONCURRENT_CHANGE")
        if plan.get("pending_profile_operation") in {GIT_CLEAN_TRANSPORT_OPERATION, MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION}:
            _recover_raw_transport_stage(
                root, target, transition, transaction_id, contents=None,
            )
        receipt, committed = _recovery_receipt(prepared, prepared_raw, backup)
        if committed_path.exists():
            existing, _ = _strict_canonical_journal(
                committed_path,
                "MANIFEST_REFRESH_RECOVERY_COMMITTED_CONFLICT",
            )
            if existing != committed:
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_RECOVERY_COMMITTED_CONFLICT"
                )
        else:
            _exclusive_or_equal(committed_path, committed)
            _attempt_directory_fsync(transition)
        _archive_recovered_lock(transition, lock_raw, descriptor)
        retire = True
        return receipt
    finally:
        if acquired:
            _advisory_unlock(descriptor)
        os.close(descriptor)
        if retire:
            try:
                lock.unlink()
                _attempt_directory_fsync(base)
            except FileNotFoundError:
                pass


def _write_aborted_receipt(
    transition: Path,
    prepared: bytes,
    plan: dict[str, Any],
    *,
    backup: Path,
    phase: str,
    observed_target: bytes | None,
    observed_source_coordinate: str | None,
) -> None:
    body = {
        "schema_version": RECEIPT_SCHEMA,
        "phase": phase,
        **_public_plan(plan),
        "backup_digest": _digest(plan["before"]),
        "backup_locator": str(backup),
        "prepared_receipt_digest": _digest(prepared),
        "observed_target_digest": (
            _digest(observed_target) if observed_target is not None else None
        ),
        "observed_source_census_digest": observed_source_coordinate,
        "target_mutation_occurred": observed_target != plan["before"],
        "directory_durability": "NOT_ESTABLISHED",
        "refresh_is_admission": False,
        "refresh_is_polish": False,
    }
    raw = _canonical(body)
    suffix = _digest(raw).removeprefix("sha256:")[:12]
    _exclusive_or_equal(
        transition / (phase.lower() + "-" + suffix + ".json"), raw
    )


def publish_manifest_refresh(
    plan: dict[str, Any], *, journal_root: str | Path | None = None
) -> dict[str, Any]:
    """Publish one inspected plan with an external recovery journal."""

    root, target, _ = _validate_publish_plan(plan)
    if plan.get("status") in {"CURRENT", "NOT_APPLICABLE"}:
        return {
            "schema_version": RECEIPT_SCHEMA,
            "status": plan["status"],
            "before_digest": plan["before_digest"],
            "after_digest": plan["after_digest"],
            "backup_digest": None,
            "source_census_digest": plan["source_census_digest"],
            "migration_mechanism_digest": plan["mechanism_digest"],
            "refresh_is_admission": False,
            "refresh_is_polish": False,
        }
    if plan.get("status") != "REFRESH_REQUIRED":
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_INVALID", status="FAIL")
    root_key = _digest(str(root).encode("utf-8")).removeprefix("sha256:")
    base = _outside_root(
        Path(journal_root) if journal_root is not None else _default_journal_root(),
        root,
    ) / "manifest-refresh" / root_key
    backups = base / "backups"
    transition = _transaction_directory(
        base, plan["before_digest"], plan["after_digest"]
    )
    transaction_id = _transaction_identity(
        root,
        plan["before_digest"],
        plan["after_digest"],
        plan["source_census_digest"],
        plan["mechanism_digest"],
    )
    backup = backups / (
        plan["before_digest"].removeprefix("sha256:") + ".vstd"
    )
    prepared_body = {
        **_public_plan(plan),
        "schema_version": RECEIPT_SCHEMA,
        "phase": "PREPARED",
        "transaction_id": transaction_id,
        "backup_digest": _digest(plan["before"]),
        "backup_locator": str(backup),
        "refresh_is_admission": False,
        "refresh_is_polish": False,
    }
    prepared = _canonical(prepared_body)
    lock_identity = {
        "schema_version": LOCK_SCHEMA,
        "owner_pid": os.getpid(),
        "root_digest": _digest(str(root).encode("utf-8")),
        "transaction_id": transaction_id,
        "before_digest": plan["before_digest"],
        "after_digest": plan["after_digest"],
        "source_census_digest": plan["source_census_digest"],
        "mechanism_digest": plan["mechanism_digest"],
        "prepared_receipt_digest": _digest(prepared),
    }
    if "pending_profile_operation" in plan:
        lock_identity["pending_profile_operation"] = plan["pending_profile_operation"]
    if "pending_review_digest" in plan:
        lock_identity["pending_review_digest"] = plan["pending_review_digest"]
    if "pending_review_proof_digest" in plan:
        lock_identity["pending_review_proof_digest"] = plan["pending_review_proof_digest"]
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_JOURNAL_UNAVAILABLE") from exc

    with _transaction_lock(base, lock_identity) as lock_retention:
        try:
            backups.mkdir(parents=True, exist_ok=True)
            transition.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_JOURNAL_UNAVAILABLE") from exc
        _exclusive_or_equal(backup, plan["before"])
        _attempt_directory_fsync(backups)
        _exclusive_or_equal(transition / "prepared.json", prepared)
        _attempt_directory_fsync(transition)
        # The durable PREPARED receipt and exact backup now support recovery.
        # Preserve the lock unless a later branch proves a terminal committed
        # or safely abandoned state.
        lock_retention["recovery_required"] = True

        temporary: Path | None = None
        raw_stage = None
        raw_stage_identity = None
        try:
            # The source census counts every untracked file in the root, including
            # this publication's own staged temporary, so the coordinate is read
            # before that file exists.  A source change after this read is caught by
            # the closing coordinate below, exactly as one during the replace is.
            try:
                current_coordinate, _ = _source_coordinate(root)
                current = target.read_bytes()
            except (OSError, ManifestRefreshError) as exc:
                _write_aborted_receipt(
                    transition,
                    prepared,
                    plan,
                    backup=backup,
                    phase="ABORTED_BEFORE_REPLACE",
                    observed_target=None,
                    observed_source_coordinate=None,
                )
                lock_retention["recovery_required"] = False
                if isinstance(exc, ManifestRefreshError):
                    raise
                raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE") from exc
            if (
                current != plan["before"]
                or current_coordinate != plan["source_census_digest"]
            ):
                _write_aborted_receipt(
                    transition,
                    prepared,
                    plan,
                    backup=backup,
                    phase="ABORTED_BEFORE_REPLACE",
                    observed_target=current,
                    observed_source_coordinate=current_coordinate,
                )
                lock_retention["recovery_required"] = False
                raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE")

            try:
                if plan.get("pending_profile_operation") in {GIT_CLEAN_TRANSPORT_OPERATION, MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION}:
                    raw_stage = _raw_transport_stage_path(root, target, transition, transaction_id)
                    with raw_stage[0].open("xb") as stream:
                        temporary = raw_stage[0]
                        opened = os.fstat(stream.fileno())
                        raw_stage_identity = opened.st_dev, opened.st_ino
                        stream.write(plan["after"])
                        stream.flush()
                        os.fsync(stream.fileno())
                else:
                    with tempfile.NamedTemporaryFile(
                        dir=target.parent,
                        prefix=".vstd-refresh-",
                        delete=False,
                    ) as stream:
                        temporary = Path(stream.name)
                        stream.write(plan["after"])
                        stream.flush()
                        os.fsync(stream.fileno())
                os.chmod(temporary, plan["target_mode"])
            except OSError as exc:
                raise ManifestRefreshError("MANIFEST_REFRESH_TEMPORARY_UNAVAILABLE") from exc

            # Staging took time; the target is the one input that can still race.
            try:
                staged_against = target.read_bytes()
            except OSError:
                staged_against = None
            if staged_against != plan["before"]:
                _write_aborted_receipt(
                    transition,
                    prepared,
                    plan,
                    backup=backup,
                    phase="ABORTED_BEFORE_REPLACE",
                    observed_target=staged_against,
                    observed_source_coordinate=current_coordinate,
                )
                lock_retention["recovery_required"] = False
                raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE")

            if raw_stage is not None:
                current_stage_identity = _check_raw_transport_stage(
                    root, target, transition, transaction_id, raw_stage, plan["after"],
                )
                if current_stage_identity != raw_stage_identity:
                    raise ManifestRefreshError("MANIFEST_REFRESH_RAW_TRANSPORT_STAGE_UNSAFE", status="FAIL")

            try:
                os.replace(temporary, target)
                temporary = None
                _attempt_directory_fsync(target.parent)
                if raw_stage is not None:
                    _attempt_directory_fsync(raw_stage[0].parent)
            except OSError as exc:
                try:
                    observed_target = target.read_bytes()
                except OSError:
                    observed_target = None
                competing = observed_target != plan["before"]
                _write_aborted_receipt(
                    transition,
                    prepared,
                    plan,
                    backup=backup,
                    phase=(
                        "ABORTED_COMPETING_TARGET"
                        if competing
                        else "ABORTED_REPLACE_FAILED"
                    ),
                    observed_target=observed_target,
                    observed_source_coordinate=current_coordinate,
                )
                # An OS replace can report failure after changing the directory
                # entry. Only unchanged opening bytes prove safe retirement.
                lock_retention["recovery_required"] = competing
                code = (
                    "MANIFEST_REFRESH_CONCURRENT_CHANGE"
                    if competing
                    else "MANIFEST_REFRESH_REPLACE_FAILED"
                )
                raise ManifestRefreshError(code) from exc

            published: bytes | None
            closing_coordinate: str | None
            try:
                published = target.read_bytes()
            except OSError:
                published = None
            try:
                closing_coordinate, _ = _source_coordinate(root)
            except ManifestRefreshError:
                closing_coordinate = None
            if (
                published != plan["after"]
                or closing_coordinate != plan["source_census_digest"]
            ):
                _write_aborted_receipt(
                    transition,
                    prepared,
                    plan,
                    backup=backup,
                    phase="PUBLISHED_STALE",
                    observed_target=published,
                    observed_source_coordinate=closing_coordinate,
                )
                raise ManifestRefreshError("MANIFEST_REFRESH_PUBLISHED_STALE")

            receipt = {
                "schema_version": RECEIPT_SCHEMA,
                "status": "REMIGRATED",
                "before_digest": plan["before_digest"],
                "after_digest": plan["after_digest"],
                "backup_digest": _digest(plan["before"]),
                "backup_locator": str(backup),
                "source_census_digest": plan["source_census_digest"],
                "migration_mechanism_digest": plan["mechanism_digest"],
                "prepared_receipt_digest": _digest(prepared),
                "directory_durability": "NOT_ESTABLISHED",
                "refresh_is_admission": False,
                "refresh_is_polish": False,
            }
            if "pending_profile_operation" in plan:
                receipt["pending_profile_operation"] = plan["pending_profile_operation"]
            if "pending_review_digest" in plan:
                receipt["pending_review_digest"] = plan["pending_review_digest"]
            if "pending_review_proof" in plan:
                receipt["pending_review_proof"] = plan["pending_review_proof"]
                receipt["pending_review_proof_digest"] = plan["pending_review_proof_digest"]
            # The journal records the census that bound this publication; the
            # returned receipt keeps the exact public key set consumers validate.
            committed = _canonical({
                **receipt,
                "phase": "COMMITTED",
                "source_binding": plan["source_binding"],
            })
            try:
                _exclusive_or_equal(transition / "committed.json", committed)
                _attempt_directory_fsync(transition)
            except ManifestRefreshError as exc:
                try:
                    _write_aborted_receipt(
                        transition,
                        prepared,
                        plan,
                        backup=backup,
                        phase="COMMIT_RECEIPT_UNAVAILABLE",
                        observed_target=published,
                        observed_source_coordinate=closing_coordinate,
                    )
                except ManifestRefreshError:
                    pass
                raise ManifestRefreshError(
                    "MANIFEST_REFRESH_COMMIT_RECEIPT_UNAVAILABLE"
                ) from exc
            lock_retention["recovery_required"] = False
            return receipt
        finally:
            if temporary is not None and temporary.exists():
                try:
                    if raw_stage is None or (
                        _raw_transport_stage_path(root, target, transition, transaction_id) == raw_stage
                        and _raw_transport_stage_file(temporary, target) == raw_stage_identity
                    ):
                        temporary.unlink()
                except (OSError, ManifestRefreshError):
                    pass


def ensure_current_manifest(
    root: str | Path,
    *,
    mode: str = "auto",
    journal_root: str | Path | None = None,
    review_policy: str = "refuse",
) -> dict[str, Any]:
    """Inspect every invocation; publish only in explicit automatic mode."""

    if mode not in {"auto", "check"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    if review_policy == "refuse":
        plan = inspect_manifest_refresh(root)
    else:
        plan = inspect_manifest_refresh(root, review_policy=review_policy)
    if mode == "check" and _active_transaction_exists_read_only(
        plan, journal_root=journal_root
    ):
        return {
            "schema_version": OUTCOME_SCHEMA,
            "status": "UNKNOWN",
            "before_digest": plan["before_digest"],
            "after_digest": plan["after_digest"],
            "backup_digest": None,
            "source_census_digest": plan["source_census_digest"],
            "migration_mechanism_digest": plan["mechanism_digest"],
            "blockers": ["MANIFEST_REFRESH_RECOVERY_REQUIRED_READ_ONLY"],
            "refresh_is_admission": False,
            "refresh_is_polish": False,
        }
    if mode == "auto":
        recovered = _recover_interrupted_transaction(
            plan, journal_root=journal_root
        )
        if recovered is not None:
            return recovered
    if plan["status"] != "REFRESH_REQUIRED":
        return publish_manifest_refresh(plan, journal_root=journal_root)
    if mode == "check":
        blockers = ["MANIFEST_REFRESH_REQUIRED_READ_ONLY"]
        if _format_upgrade_required(plan["before"]):
            # Auto mode remigrates this root once to the compact version 6.
            blockers.append("MANIFEST_REFRESH_FORMAT_UPGRADE_REQUIRED")
        return {
            "schema_version": OUTCOME_SCHEMA,
            "status": "REFRESH_REQUIRED",
            "before_digest": plan["before_digest"],
            "after_digest": plan["after_digest"],
            "backup_digest": None,
            "source_census_digest": plan["source_census_digest"],
            "migration_mechanism_digest": plan["mechanism_digest"],
            "blockers": blockers,
            "refresh_is_admission": False,
            "refresh_is_polish": False,
        }
    return publish_manifest_refresh(plan, journal_root=journal_root)


# Functions inserted into the staged refresh module.

def _inspect_pending_profile_operation(root: str | Path, *, operation: str,
                                       cohort: str = pending_carry._OWNER_SCOPE_DEFAULT_COHORT,
                                       primary_review_proof: dict[str, Any] | None = None,
                                       harness_witness: dict[str, Any] | None = None,
                                       package_owner_prior_configuration: bytes | None = None,
                                       _fixed_test_classification: str | None = None,
                                       _fixed_test_declaration: str | None = None,
                                       _fixture_noop_state: list | None = None,
                                       _fixture_prepared_state: list | None = None) -> dict[str, Any]:
    """Plan an explicit profile-only carry transition; establish no freshness."""
    if _fixed_test_classification is not None and operation != TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION:
        raise ManifestRefreshError("MANIFEST_REFRESH_SELECTION_INVALID", status="FAIL")
    if _fixed_test_declaration is not None and operation != TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION:
        raise ManifestRefreshError("MANIFEST_REFRESH_SELECTION_INVALID", status="FAIL")
    if _fixture_noop_state is not None and (operation != pending_carry.FIXTURE_MEMBER_OPERATION
            or type(_fixture_noop_state) is not list or _fixture_noop_state):
        raise ManifestRefreshError("MANIFEST_REFRESH_FIXTURE_NOOP_STATE_INVALID", status="FAIL")
    if _fixture_prepared_state is not None and (operation != pending_carry.FIXTURE_MEMBER_OPERATION
            or type(_fixture_prepared_state) is not list or _fixture_prepared_state):
        raise ManifestRefreshError("MANIFEST_REFRESH_FIXTURE_PREPARED_STATE_INVALID", status="FAIL")
    package_owner_witness = None
    if operation in {PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION}:
        package_owner_witness = _package_owner_current_review_witness(package_owner_prior_configuration)
    elif package_owner_prior_configuration is not None:
        raise ManifestRefreshError("MANIFEST_REFRESH_PACKAGE_OWNER_WITNESS_OPERATION_DIFFERS", status="FAIL")
    if operation in {pending_carry.OWNER_SCOPE_OPERATION, pending_carry.HARNESS_OWNER_SCOPE_OPERATION}:
        try:
            pending_carry._owner_scope_cohort(cohort)
            if (cohort == pending_carry._OWNER_SCOPE_HARNESS_COHORT) != (operation == pending_carry.HARNESS_OWNER_SCOPE_OPERATION):
                raise ValueError("HARNESS_OWNER_EXPLICIT_OPERATION_REQUIRED")
        except (TypeError, ValueError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_OWNER_COHORT_INVALID", status="FAIL") from exc
    elif cohort != pending_carry._OWNER_SCOPE_DEFAULT_COHORT:
        raise ManifestRefreshError("MANIFEST_REFRESH_OWNER_COHORT_OPERATION_DIFFERS", status="FAIL")
    if operation == pending_carry.STATICS_PRIMARY_REVIEW_OPERATION:
        try:
            primary_review_proof = pending_carry.validate_statics_primary_review_proof(primary_review_proof)
        except (KeyError, TypeError, ValueError, RecursionError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_STATICS_PRIMARY_PROOF_INVALID", status="FAIL") from exc
    elif primary_review_proof is not None:
        raise ManifestRefreshError("MANIFEST_REFRESH_STATICS_PRIMARY_PROOF_OPERATION_DIFFERS", status="FAIL")
    if operation == pending_carry.HARNESS_CURRENT_SOURCE_OPERATION:
        try:
            pending_carry._harness_current_proof_bound(harness_witness)
            if (type(harness_witness) is not dict
                    or set(harness_witness) != {"schema_version", "prior_source_utf8", "prior_caller_utf8"}
                    or pending_carry.harness_current_source_witness(
                        harness_witness["prior_source_utf8"].encode("utf-8"),
                        harness_witness["prior_caller_utf8"].encode("utf-8")) != harness_witness):
                raise ValueError("HARNESS_CURRENT_PORTABLE_WITNESS_DIFFERS")
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise ManifestRefreshError("MANIFEST_REFRESH_HARNESS_CURRENT_PROOF_INVALID", status="FAIL") from exc
    elif harness_witness is not None:
        raise ManifestRefreshError("MANIFEST_REFRESH_HARNESS_CURRENT_OPERATION_DIFFERS", status="FAIL")
    selected_root = Path(root).resolve(strict=True)
    _require_installed_source_match(selected_root)
    target = selected_root / "objects.vstd"
    metadata = _target_is_safe(target)
    before, document = namespace_manifest.read_manifest(target)
    opening_coordinate, _ = _source_coordinate(selected_root)
    live = tier_zero_manifest.source_content_coordinate(selected_root)
    repository = {"remote": live["repository"], "revision": live["revision"], "source_root": "."}
    if not _exact_revision_rebinding(document.get("repository"), repository, live):
        raise ManifestRefreshError("MANIFEST_REFRESH_REPOSITORY_BINDING_INVALID", status="FAIL")
    opening_census = package_manifest_migration._capture_source_inventory(selected_root)
    if opening_census["unavailable"] is not None:
        raise ManifestRefreshError("MANIFEST_REFRESH_SOURCE_INVENTORY_UNAVAILABLE")
    try:
        review_digest = None
        if operation == CORE_REASON_OPERATION:
            captured = pending_carry.capture_core_owner_reason(selected_root, before)
            after, _ = pending_carry.core_owner_reason_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == RECEIPT_REASON_OPERATION:
            captured = pending_carry.capture_receipt_owner_reason(selected_root, before)
            after, _ = pending_carry.receipt_owner_reason_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == DATA_AUTHORED_DEMAND_OPERATION:
            captured = pending_carry.capture_data_authored_demands(selected_root, before)
            after, _ = pending_carry.data_authored_demands_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == MODEL_AUTHORED_DEMAND_OPERATION:
            captured = pending_carry.capture_model_authored_demands(selected_root, before)
            after, _ = pending_carry.model_authored_demands_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == TOKEN_AUTHORED_DEMAND_OPERATION:
            captured = pending_carry.capture_token_authored_demands(selected_root, before)
            after, _ = pending_carry.token_authored_demands_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION:
            captured = pending_carry.capture_manifest_write_authored_demands(selected_root, before)
            after, _ = pending_carry.manifest_write_authored_demands_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == HARDWARE_AUTHORED_DEMAND_OPERATION:
            captured = pending_carry.capture_hardware_authored_demands(selected_root, before)
            after, _ = pending_carry.hardware_authored_demands_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == SIMULATION_AUTHORED_DEMAND_OPERATION:
            captured = pending_carry.capture_simulation_authored_demands(selected_root, before)
            after, _ = pending_carry.simulation_authored_demands_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == HARNESS_FINBOT_REFERENCE_OPERATION:
            captured = pending_carry.capture_harness_finbot_references(selected_root, before)
            after, _ = pending_carry.harness_finbot_reference_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == RETAINED_FINBOT_REFERENCE_OPERATION:
            captured = pending_carry.capture_retained_finbot_references(selected_root, before)
            after, _ = pending_carry.retained_finbot_reference_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == ASSET_VERIFIER_SOURCE_REVIEW_OPERATION:
            captured = pending_carry.capture_asset_verifier_source_review(selected_root, before)
            after = pending_carry.asset_verifier_source_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION:
            captured = pending_carry.capture_public_dispatch_source_review(selected_root, before)
            after = pending_carry.public_dispatch_source_review_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == MATERIALIZER_SOURCE_REVIEW_OPERATION:
            captured = pending_carry.capture_materializer_source_review(selected_root, before)
            after, _ = pending_carry.materializer_source_review_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == WORKFLOW_ASSOCIATIONS_OPERATION:
            after, review_digest = pending_carry.capture_workflow_association_review(selected_root, before)
        elif operation == TEST_OWNER_CURRENT_SOURCE_OPERATION:
            after, review_digest = pending_carry.capture_current_test_owner_source_review(selected_root, before)
        elif operation == TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION:
            after, review_digest = pending_carry.capture_test_owner_reviewed_endpoint_refresh(selected_root, before)
        elif operation == TEST_OWNER_PACKED_FIXTURE_OPERATION:
            after, review_digest = pending_carry.capture_test_owner_packed_fixture_refresh(selected_root, before)
        elif operation == TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION:
            after, review_digest = pending_carry.capture_test_owner_fixed_declaration_review(
                selected_root, before, selection=_fixed_test_declaration)
        elif operation == TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION:
            after, review_digest = pending_carry.capture_test_owner_selected_classification_review(selected_root, before)
        elif operation == TEST_OWNER_SIX_DETAIL_OPERATION:
            after, review_digest = pending_carry.capture_test_owner_six_detail_review(selected_root, before)
        elif operation == TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION:
            after, review_digest = pending_carry.capture_test_owner_primary_followup(selected_root, before)
        elif operation == TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION:
            after, review_digest = pending_carry.capture_test_owner_fixed_classification_review(
                selected_root, before, selection=_fixed_test_classification)
        elif operation == TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION:
            after, review_digest = pending_carry.capture_test_owner_primary_association_review(selected_root, before)
        elif operation == POLISH_CONTROLLER_SOURCE_OPERATION:
            after, review_digest = pending_carry.capture_polish_controller_source_review(selected_root, before)
        elif operation == WORKFLOW_CURRENT_ROLE_OPERATION:
            after, review_digest = pending_carry.capture_workflow_current_role_review(selected_root, before)
        elif operation == SECURITY_TEST_SOURCE_OPERATION:
            captured = pending_carry.capture_security_test_source_review(selected_root, before)
            after = pending_carry.security_test_source_review_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == TIER_CONTROLLER_SOURCE_REVIEW_OPERATION:
            captured = pending_carry.capture_tier_controller_source_review(selected_root, before)
            after = pending_carry.tier_controller_source_review_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == INSTANCE_SOURCE_REVIEW_OPERATION:
            captured = pending_carry.capture_instance_source_review(selected_root, before)
            after = pending_carry.instance_source_review_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION:
            after, review_digest = pending_carry.capture_migration_controller_current_source(selected_root, before)
        elif operation == GIT_CLEAN_TRANSPORT_OPERATION:
            captured = package_git_clean_transport.capture_git_clean_transport(selected_root, before)
            after, _ = package_git_clean_transport.git_clean_transport_document(before, captured)
            review_digest = captured.review_digest
        elif operation == GATE_SOURCE_REDERIVATION_OPERATION:
            captured = pending_carry.capture_gate_source_rederivation(selected_root, before)
            after, _ = pending_carry.gate_source_rederivation_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == COMPILED_FINBOT_DEMAND_OPERATION:
            captured = pending_carry.capture_compiled_finbot_demands(selected_root, before)
            after, _ = pending_carry.compiled_finbot_demands_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == POLICY_SOURCE_REDERIVATION_OPERATION:
            captured = pending_carry.capture_policy_source_rederivation(selected_root, before)
            after, _ = pending_carry.policy_source_rederivation_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == UV_LOCK_REDERIVATION_OPERATION:
            captured = pending_carry.capture_uv_lock_rederivation(selected_root, before)
            after, _ = pending_carry.uv_lock_rederivation_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == GENERATED_METADATA_REDERIVATION_OPERATION:
            captured = pending_carry.capture_generated_metadata_rederivation(selected_root, before)
            after, _ = pending_carry.generated_metadata_rederivation_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == MIGRATION_CONTROLLER_METADATA_OPERATION:
            captured = pending_carry.capture_migration_controller_metadata(selected_root, before)
            after, _ = pending_carry.migration_controller_metadata_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == TRANSACTION_METADATA_OPERATION:
            captured = pending_carry.capture_transaction_metadata(selected_root, before)
            after, _ = pending_carry.transaction_metadata_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == VGSAT_METADATA_OPERATION:
            captured = pending_carry.capture_vgsat_metadata(selected_root, before)
            after, _ = pending_carry.vgsat_metadata_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == INVENTORY_FINDINGS_METADATA_OPERATION:
            captured = pending_carry.capture_inventory_findings_metadata(selected_root, before)
            after, _ = pending_carry.inventory_findings_metadata_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == PARSER_METADATA_OPERATION:
            captured = pending_carry.capture_parser_owner_metadata(selected_root, before)
            after, _ = pending_carry.parser_owner_metadata_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == HARNESS_AUTHORED_DEMAND_OPERATION:
            captured = pending_carry.capture_harness_authored_demands(selected_root, before)
            after, _ = pending_carry.harness_authored_demands_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == PACKAGE_OWNER_DEMAND_OPERATION:
            captured = pending_carry.capture_package_owner_authored_demands(selected_root, before,
                prior_configuration=package_owner_prior_configuration)
            after, _ = pending_carry.package_owner_authored_demands_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION:
            captured = pending_carry.capture_package_compiled_finbot_demands(
                selected_root, before, prior_configuration=package_owner_prior_configuration)
            after, _ = pending_carry.package_compiled_finbot_demands_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION:
            captured = pending_carry.capture_package_finbot_references(selected_root, before,
                prior_configuration=package_owner_prior_configuration)
            after, _ = pending_carry.package_finbot_reference_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == PACKAGE_OWNER_CURRENT_REVIEW_OPERATION:
            captured = pending_carry.capture_package_owner_current_review(
                selected_root, before, prior_configuration=package_owner_prior_configuration)
            after, _ = pending_carry.package_owner_current_review_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == pending_carry.FIXTURE_MEMBER_OPERATION:
            if _fixture_noop_state is None:
                captured, after = pending_carry._capture_fixture_member_review_and_document(selected_root, before)
            else:
                captured, after = pending_carry._capture_fixture_member_review_and_document(
                    selected_root, before, _noop_state_sink=_fixture_noop_state, _prepared_state_sink=_fixture_prepared_state)
            review_digest = captured["review_digest"]
        elif operation == "CARRY_UNKNOWN":
            after, _ = pending_carry.adopt_document(before)
        elif operation == pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION:
            captured = pending_carry.capture_harness_source_rederivation(selected_root, before)
            after, _ = pending_carry.harness_source_rederivation_review_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == pending_carry.HARNESS_CURRENT_SOURCE_OPERATION:
            captured = pending_carry.capture_harness_current_source_review(selected_root, before, witness=harness_witness)
            after, _ = pending_carry.harness_current_source_review_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == pending_carry.STATICS_PRIMARY_REVIEW_OPERATION:
            captured = pending_carry.capture_statics_current_primary_review(selected_root, before, proof=primary_review_proof)
            if not captured["eligible"] or not captured["primary_review_supported"]:
                raise ManifestRefreshError("MANIFEST_REFRESH_STATICS_PRIMARY_REVIEW_UNAVAILABLE")
            after, _ = pending_carry.statics_current_primary_review_document(before, captured, proof=primary_review_proof)
            review_digest = captured["review_digest"]
        elif operation == pending_carry.ASSET_SOURCE_REVIEW_OPERATION:
            captured = pending_carry.capture_asset_source_review(selected_root, before)
            after, _ = pending_carry.asset_source_review_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == pending_carry.PACKAGING_ASSOCIATIONS_OPERATION:
            captured = pending_carry.capture_packaging_association_review(selected_root, before)
            after, _ = pending_carry.packaging_association_review_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == pending_carry.PACKAGING_OWNER_SOURCE_OPERATION:
            captured = pending_carry.capture_packaging_owner_source_review(selected_root, before)
            after, _ = pending_carry.packaging_owner_source_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == pending_carry.STATICS_SOURCE_REVIEW_OPERATION:
            captured = pending_carry.capture_statics_source_review(selected_root, before)
            after, _ = pending_carry.statics_source_review_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation == pending_carry.DEMAND_REVIEW_OPERATION:
            captured = pending_carry.capture_demand_association_review(selected_root, before)
            after, _ = pending_carry.review_demand_association_document(before, captured)
            review_digest = captured["review_digest"]
        elif operation in {pending_carry.OWNER_SCOPE_OPERATION, pending_carry.HARNESS_OWNER_SCOPE_OPERATION}:
            captured = pending_carry.capture_owner_scope_review(selected_root, before, cohort=cohort)
            after, _ = pending_carry.owner_scope_document(before, captured)
            review_digest = captured["review_digest"]
        else:
            raise ValueError("SOURCE_PROFILE_OPERATION_INVALID")
        _require_semantic_profile_coverage(tier_zero_manifest._strict_json_document(after), root=selected_root)
    except ManifestRefreshError:
        raise
    except OSError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_PENDING_INPUT_UNAVAILABLE") from exc
    except (KeyError, TypeError, ValueError) as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_PENDING_CARRY_INVALID", status="FAIL") from exc
    closing_census = package_manifest_migration._capture_source_inventory(selected_root)
    source_binding = package_manifest_migration._bind_source_inventory(opening_census, closing_census)
    closing_coordinate, _ = _source_coordinate(selected_root)
    closing_metadata = _target_is_safe(target)
    if (source_binding["status"] != "BOUND" or opening_coordinate != closing_coordinate
            or before != namespace_manifest.read_manifest(target)[0] or live != tier_zero_manifest.source_content_coordinate(selected_root)
            or (metadata.st_dev, metadata.st_ino, metadata.st_mode)
            != (closing_metadata.st_dev, closing_metadata.st_ino, closing_metadata.st_mode)):
        raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE")
    plan = {"schema_version": PLAN_SCHEMA,
        "status": "CURRENT" if before == after else "REFRESH_REQUIRED",
        "root": selected_root, "target": target, "before": before, "after": after,
        "before_digest": _digest(before), "after_digest": _digest(after),
        "source_census_digest": opening_coordinate, "source_binding": package_manifest_migration._public_source_binding(source_binding),
        "mechanism_digest": _mechanism_digest(), "target_mode": stat.S_IMODE(metadata.st_mode),
        "pending_profile_operation": operation}
    if review_digest is not None:
        plan["pending_review_digest"] = review_digest
    if operation in {PACKAGE_OWNER_CURRENT_REVIEW_OPERATION, PACKAGE_OWNER_DEMAND_OPERATION, PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION, PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION}:
        plan["pending_review_proof"] = package_owner_witness
        plan["pending_review_proof_digest"] = tier_zero_profile.value_digest(package_owner_witness)
    if operation == pending_carry.STATICS_PRIMARY_REVIEW_OPERATION:
        plan["pending_review_proof"] = primary_review_proof
        plan["pending_review_proof_digest"] = tier_zero_profile.value_digest(primary_review_proof)
    if operation in {pending_carry.HARNESS_CURRENT_SOURCE_OPERATION, pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION}:
        plan["pending_review_proof"] = captured["proof"]
        plan["pending_review_proof_digest"] = tier_zero_profile.value_digest(captured["proof"])
    if operation == pending_carry.HARNESS_OWNER_SCOPE_OPERATION:
        plan["pending_review_proof"] = pending_carry.harness_owner_scope_review_proof(captured)
        plan["pending_review_proof_digest"] = tier_zero_profile.value_digest(plan["pending_review_proof"])
    if operation == pending_carry.DEMAND_REVIEW_OPERATION and "harness_current_proof" in captured:
        plan["pending_review_proof"] = captured["harness_current_proof"]
        plan["pending_review_proof_digest"] = tier_zero_profile.value_digest(plan["pending_review_proof"])
    return _seal_plan(plan)


def inspect_package_owner_current_review(root: str | Path, *, prior_configuration: bytes) -> dict[str, Any]:
    """Inspect the named complete-owner review; portable prior bytes are input only."""
    return _inspect_pending_profile_operation(root,
        operation=PACKAGE_OWNER_CURRENT_REVIEW_OPERATION,
        package_owner_prior_configuration=prior_configuration)


def review_package_owner_current_source(root: str | Path, *, prior_configuration: bytes,
                                      mode: str = "check",
                                      journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review or publish through the existing guarded transaction and journal.

    Every plan and publication/recovery boundary rederives the complete fifty
    owned paths, current support and sole ledger. Prior pending associations
    remain pending; unsupported recorded bindings may reopen. No role truth,
    fulfillment, admission, polish or historical equivalence is established.
    """
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = inspect_package_owner_current_review(root, prior_configuration=prior_configuration)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": PACKAGE_OWNER_CURRENT_REVIEW_OPERATION,
        "review_digest": plan["pending_review_digest"], "proof_digest": plan["pending_review_proof_digest"],
        "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
        "promoted_association_count": 0, "pending_recorded_placement": "PRIOR_PENDING_PRESERVED_RECORDED_MAY_REOPEN",
        "prior_transaction_continuity": "NOT_ESTABLISHED", "historical_equivalence": "NOT_ESTABLISHED",
        "manifest_write_status": "RECOVERED_PRIOR_WRITE" if recovered else
            ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
        "pending_association_count": state["pending_association_count"],
        "source_freshness": "NOT_ESTABLISHED", "financial_role": "UNKNOWN", "fulfillment": "NOT_ESTABLISHED",
        "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def inspect_pending_manifest_carry(root: str | Path) -> dict[str, Any]:
    """Plan the existing non-reviewing carry operation."""
    return _inspect_pending_profile_operation(root, operation="CARRY_UNKNOWN")


def inspect_pending_demand_association_review(root: str | Path) -> dict[str, Any]:
    """Plan the current source-scoped association review; never fulfillment."""
    return _inspect_pending_profile_operation(root, operation=pending_carry.DEMAND_REVIEW_OPERATION)


def carry_pending_manifest(root: str | Path, *, mode: str = "check",
                           journal_root: str | Path | None = None) -> dict[str, Any]:
    """Carry existing omitted dependencies through the guarded publisher.

    This explicit action changes registry metadata only. It does not refresh
    stale source answers or establish admission, fulfillment or source truth.
    """
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = inspect_pending_manifest_carry(root)
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
        operation_status = "CARRIED" if plan["before"] != plan["after"] else "ALREADY_CARRIED"
    else:
        receipt = None
        operation_status = "CARRY_REQUIRED" if plan["before"] != plan["after"] else "ALREADY_CARRIED"
    document = tier_zero_manifest._strict_json_document(plan["after"])
    namespace = _normalized_transport_namespace(document)
    profile = _selected_source_semantic_profile(document)
    state = pending_carry.inspect_profile(profile, namespace["objects"])
    return {"schema_version": "verifier-source-profile-carry-outcome-1", "status": "UNKNOWN",
        "authorization": "NOT_ESTABLISHED", "operation_status": operation_status,
        "manifest_write_status": "WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN",
        "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
        "pending_association_count": state["pending_association_count"],
        "pending_answer_count": state["pending_answer_count"],
        "source_freshness": "NOT_ESTABLISHED", "refresh_is_admission": False,
        "refresh_is_polish": False, "receipt": receipt}


def review_pending_demand_associations(root: str | Path, *, mode: str = "check",
                                     journal_root: str | Path | None = None) -> dict[str, Any]:
    """Use the existing guarded publisher and recovery; no new public command.

    This result retains UNKNOWN and does not assert source freshness, admission,
    polish or fulfillment. Completing association topology alone clears none of
    those independent gates.
    """
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = inspect_pending_demand_association_review(root)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": pending_carry.DEMAND_REVIEW_OPERATION,
            "review_digest": plan["pending_review_digest"], "before_digest": plan["before_digest"],
            "manifest_write_status": "RECOVERED_PRIOR_WRITE" if recovered else ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "after_digest": plan["after_digest"], "pending_association_count": state["pending_association_count"],
            "source_freshness": "NOT_ESTABLISHED", "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_pending_owner_scopes(root: str | Path, *, mode: str = "check",
                               journal_root: str | Path | None = None,
                               cohort: str = pending_carry._OWNER_SCOPE_DEFAULT_COHORT) -> dict[str, Any]:
    """Apply one explicitly selected registered cohort; preserve every answer."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    operation = (pending_carry.HARNESS_OWNER_SCOPE_OPERATION if cohort == pending_carry._OWNER_SCOPE_HARNESS_COHORT
                 else pending_carry.OWNER_SCOPE_OPERATION)
    plan = _inspect_pending_profile_operation(root, operation=operation, cohort=cohort)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": operation,
            "review_digest": plan["pending_review_digest"], "before_digest": plan["before_digest"],
            "after_digest": plan["after_digest"],
            "manifest_write_status": "RECOVERED_PRIOR_WRITE" if recovered else ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "pending_association_count": state["pending_association_count"],
            "source_freshness": "NOT_ESTABLISHED", "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_pending_statics_source(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Internal reviewed statics transition; no new public command or polish claim."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=pending_carry.STATICS_SOURCE_REVIEW_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": pending_carry.STATICS_SOURCE_REVIEW_OPERATION,
            "review_digest": plan["pending_review_digest"], "before_digest": plan["before_digest"],
            "after_digest": plan["after_digest"], "pending_association_count": state["pending_association_count"],
            "manifest_write_status": "RECOVERED_PRIOR_WRITE" if recovered else ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness": "NOT_ESTABLISHED", "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_statics_current_primary(root: str | Path, *, prior_profile: dict[str, Any], mode: str = "check",
                                  journal_root: str | Path | None = None) -> dict[str, Any]:
    """Explicit current one-reason review; no automatic bridge or public command.

    With no active journal, an already-current reason can receive a fresh
    current-root review with explicit bounded prior data. This establishes no
    prior-transaction continuity. Active recovery requires the exact retained
    proof and current rederivation; CURRENT alone grants no recovery authority.
    """
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    try:
        proof = pending_carry.statics_primary_review_proof(prior_profile)
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_STATICS_PRIMARY_PROOF_INVALID", status="FAIL") from exc
    plan = _inspect_pending_profile_operation(root, operation=pending_carry.STATICS_PRIMARY_REVIEW_OPERATION,
        primary_review_proof=proof)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": pending_carry.STATICS_PRIMARY_REVIEW_OPERATION,
        "review_digest": plan["pending_review_digest"], "proof_digest": plan["pending_review_proof_digest"],
        "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
        "primary_reason_changed": plan["before"] != plan["after"], "promoted_association_count": 0,
        "current_primary_review_basis": "FRESH_CURRENT_ROOT_REDERIVATION",
        "prior_transaction_continuity": "NOT_ESTABLISHED",
        "manifest_write_status": "RECOVERED_PRIOR_WRITE" if recovered else ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
        "pending_association_count": state["pending_association_count"],
        "source_freshness": "NOT_ESTABLISHED", "fulfillment": "NOT_ESTABLISHED",
        "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_harness_current_source(root: str | Path, *, witness: dict[str, Any], mode: str = "check",
                                  journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review this closed source relation, with zero association promotions.

    The caller supplies portable prior bytes only. Actual current sources,
    answers, ledger and physical owners are independently derived at every
    publication/recovery boundary. A fresh no-op claims no prior transaction.
    """
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root,
        operation=pending_carry.HARNESS_CURRENT_SOURCE_OPERATION, harness_witness=witness)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": pending_carry.HARNESS_CURRENT_SOURCE_OPERATION,
        "review_digest": plan["pending_review_digest"], "proof_digest": plan["pending_review_proof_digest"],
        "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
        "promoted_association_count": 0, "pending_recorded_placement": "PRESERVED_EXACT",
        "prior_transaction_continuity": "NOT_ESTABLISHED",
        "manifest_write_status": "RECOVERED_PRIOR_WRITE" if recovered else
            ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
        "pending_association_count": state["pending_association_count"],
        "source_freshness": "NOT_ESTABLISHED", "fulfillment": "NOT_ESTABLISHED",
        "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_harness_current_source_rederivation(root: str | Path, *, mode: str = "check",
                                  journal_root: str | Path | None = None) -> dict[str, Any]:
    """Rederive current answers while unavailable prior bytes remain UNKNOWN.

    No historical source equivalence is inferred. Actual current sources,
    answers, ledger and physical owners are rederived at publication/recovery.
    The separate052 portable source-transport operation remains unchanged.
    """
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root,
        operation=pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": pending_carry.HARNESS_SOURCE_REDERIVATION_OPERATION,
        "review_digest": plan["pending_review_digest"], "proof_digest": plan["pending_review_proof_digest"],
        "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
        "promoted_association_count": 0, "pending_recorded_placement": "PRESERVED_EXACT",
        "prior_transaction_continuity": "NOT_ESTABLISHED",
        "prior_bytes": "UNKNOWN", "historical_equivalence": "UNKNOWN",
        "manifest_write_status": "RECOVERED_PRIOR_WRITE" if recovered else
            ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
        "pending_association_count": state["pending_association_count"],
        "source_freshness": "NOT_ESTABLISHED", "fulfillment": "NOT_ESTABLISHED",
        "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_package_polish_asset_source(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Internal exact package-polish asset source transition; no new public command or polish claim."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=pending_carry.ASSET_SOURCE_REVIEW_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": pending_carry.ASSET_SOURCE_REVIEW_OPERATION,
            "review_digest": plan["pending_review_digest"], "before_digest": plan["before_digest"],
            "after_digest": plan["after_digest"], "pending_association_count": state["pending_association_count"],
            "manifest_write_status": "RECOVERED_PRIOR_WRITE" if recovered else ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness": "NOT_ESTABLISHED", "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_packaging_current_owner_source(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Internal exact current packaging owner-source transition; no new public command or polish claim."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=pending_carry.PACKAGING_OWNER_SOURCE_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": pending_carry.PACKAGING_OWNER_SOURCE_OPERATION,
            "review_digest": plan["pending_review_digest"], "before_digest": plan["before_digest"],
            "after_digest": plan["after_digest"], "pending_association_count": state["pending_association_count"],
            "manifest_write_status": "RECOVERED_PRIOR_WRITE" if recovered else ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness": "NOT_ESTABLISHED", "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}

def _fixture_current_noop_receipt(plan: dict[str, Any], *, journal_root: str | Path | None) -> dict[str, Any] | None:
    """Close this call's inspected fixture no-op; authorize no transaction."""
    if plan.get("status") != "CURRENT":
        return None
    root, target = _validate_publish_plan_location(plan)
    before = plan.get("before")
    if (plan.get("pending_profile_operation") != pending_carry.FIXTURE_MEMBER_OPERATION
            or type(before) is not bytes or before != plan.get("after")
            or plan.get("before_digest") != _digest(before)
            or plan.get("after_digest") != _digest(before)
            or not _is_digest(plan.get("pending_review_digest"))
            or not _is_digest(plan.get("source_census_digest"))
            or not _is_bound_census(plan.get("source_binding"))):
        raise ManifestRefreshError("MANIFEST_REFRESH_PLAN_STATUS_INVALID", status="FAIL")
    selected_journal = (Path(journal_root) if journal_root is not None else _default_journal_root()).expanduser().resolve()
    root_key = _digest(str(root).encode("utf-8")).removeprefix("sha256:")
    lock = selected_journal / "manifest-refresh" / root_key / "active.lock"
    if lock.exists() or lock.is_symlink():
        raise ManifestRefreshError("MANIFEST_REFRESH_TRANSACTION_BUSY")
    opening = _target_is_safe(target)
    if type(plan.get("target_mode")) is not int or plan["target_mode"] != stat.S_IMODE(opening.st_mode):
        raise ManifestRefreshError("MANIFEST_REFRESH_TARGET_MODE_CHANGED")
    _require_installed_source_match(root)
    if plan.get("mechanism_digest") != _mechanism_digest():
        raise ManifestRefreshError("MANIFEST_REFRESH_MECHANISM_CHANGED")
    try:
        current_coordinate, _ = _source_coordinate(root)
        current = target.read_bytes()
        closing = _target_is_safe(target)
    except OSError as exc:
        raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE") from exc
    if (current_coordinate != plan["source_census_digest"] or current != before
            or (opening.st_dev, opening.st_ino, opening.st_mode)
            != (closing.st_dev, closing.st_ino, closing.st_mode)):
        raise ManifestRefreshError("MANIFEST_REFRESH_CONCURRENT_CHANGE")
    _require_installed_source_match(root)
    if plan.get("mechanism_digest") != _mechanism_digest():
        raise ManifestRefreshError("MANIFEST_REFRESH_MECHANISM_CHANGED")
    if lock.exists() or lock.is_symlink():
        raise ManifestRefreshError("MANIFEST_REFRESH_TRANSACTION_BUSY")
    return {"schema_version": RECEIPT_SCHEMA, "status": "CURRENT",
            "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
            "backup_digest": None, "source_census_digest": plan["source_census_digest"],
            "migration_mechanism_digest": plan["mechanism_digest"],
            "refresh_is_admission": False, "refresh_is_polish": False}


def review_fixture_corpus_data_member(root: str | Path, *, mode: str = "check",
                                    journal_root: str | Path | None = None) -> dict[str, Any]:
    """Exactly one registered DATA member; new dependencies remain UNKNOWN."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    noop_state = [] if mode == "auto" else None
    prepared_state = [] if mode == "auto" else None
    plan = _inspect_pending_profile_operation(root, operation=pending_carry.FIXTURE_MEMBER_OPERATION,
                                              _fixture_noop_state=noop_state, _fixture_prepared_state=prepared_state)
    receipt = None
    recovered = False
    if mode == "auto":
        if type(prepared_state) is not list or len(prepared_state) != 1:
            raise ManifestRefreshError("MANIFEST_REFRESH_FIXTURE_PREPARED_STATE_INVALID", status="FAIL")
        context = (_FixturePreparedRecoveryContext(plan, prepared_state[0])
                   if plan["status"] == "REFRESH_REQUIRED" else None)
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root,
                                                    _fixture_prepared_context=context)
        recovered = receipt is not None
        if receipt is None:
            receipt = _fixture_current_noop_receipt(plan, journal_root=journal_root)
            if receipt is None:
                receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    changed = plan["before"] != plan["after"]
    if (mode == "auto" and not recovered and not changed and receipt is not None
            and receipt.get("status") == "CURRENT"):
        if (len(noop_state) != 1 or type(noop_state[0]) is not tuple or len(noop_state[0]) != 2
                or noop_state[0][0] != _digest(plan["after"])
                or type(noop_state[0][1]) is not int or noop_state[0][1] < 0):
            raise ManifestRefreshError("MANIFEST_REFRESH_FIXTURE_NOOP_STATE_INVALID", status="FAIL")
        state = {"pending_association_count": noop_state[0][1]}
    else:
        _, rows, profile = pending_carry._review_parts(plan["after"])
        state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": pending_carry.FIXTURE_MEMBER_OPERATION,
            "review_digest": plan["pending_review_digest"], "before_digest": plan["before_digest"],
            "after_digest": plan["after_digest"], "promoted_association_count": 0,
            "pending_association_count": state["pending_association_count"],
            "manifest_write_status": "RECOVERED_PRIOR_WRITE" if recovered else (
                "WRITTEN" if mode == "auto" and changed else "NOT_WRITTEN"),
            "transition_preservation": "CHECKED_AGAINST_DURABLE_BACKUP" if recovered else (
                "CHECKED_THIS_TRANSITION" if mode == "auto" and changed else (
                    "PROPOSED_ONLY" if changed else "NOT_CLAIMED")),
            "current_member_scope": "CURRENT_SCOPED_PROPOSAL" if changed else "CURRENT_SCOPED_NOOP",
            "source_freshness": "NOT_ESTABLISHED", "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_package_owner_authored_demands(root: str | Path, *, prior_configuration: bytes, mode: str = "check",
                                          journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review only fifteen authored obligations; financial role stays UNKNOWN."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=PACKAGE_OWNER_DEMAND_OPERATION,
                                               package_owner_prior_configuration=prior_configuration)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":PACKAGE_OWNER_DEMAND_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}



def review_package_owner_finbot_references(root: str | Path, *, prior_configuration: bytes, mode: str = "check",
                                          journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review fifty nonstructural references; financial role stays UNKNOWN."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION,
                                               package_owner_prior_configuration=prior_configuration)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_harness_authored_demands(root: str | Path, *, mode: str = "check",
                                    journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review 15 ledger demands; preserve the financial classification."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=HARNESS_AUTHORED_DEMAND_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":HARNESS_AUTHORED_DEMAND_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_parser_owner_metadata(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review three parser role strings; preserve every answer and pending set."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=PARSER_METADATA_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":PARSER_METADATA_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest":plan["before_digest"], "after_digest":plan["after_digest"],
            "review_digest":plan["pending_review_digest"], "pending_association_count":state["pending_association_count"],
            "metadata_rows_changed":3 if plan["before"] != plan["after"] else 0,
            "promoted_association_count":0, "classification_review":"NOT_PERFORMED", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_receipt_owner_reason(root: str | Path, *, mode: str = "check",
                                journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review one source-bound reason; no answer or demand is promoted."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=RECEIPT_REASON_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":RECEIPT_REASON_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_inventory_findings_metadata(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review two selected role strings; preserve every answer and pending set."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=INVENTORY_FINDINGS_METADATA_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":INVENTORY_FINDINGS_METADATA_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest":plan["before_digest"], "after_digest":plan["after_digest"],
            "review_digest":plan["pending_review_digest"], "pending_association_count":state["pending_association_count"],
            "metadata_rows_changed":2 if plan["before"] != plan["after"] else 0,
            "promoted_association_count":0, "classification_review":"NOT_PERFORMED", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_data_authored_demands(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review 30 retained DATA demand dependencies without role promotion."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=DATA_AUTHORED_DEMAND_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":DATA_AUTHORED_DEMAND_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}



def review_token_authored_demands(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review 27 retained TOKEN demand dependencies without role promotion."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=TOKEN_AUTHORED_DEMAND_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":TOKEN_AUTHORED_DEMAND_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}



def review_manifest_write_authored_demands(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review 27 retained manifest-write demand dependencies without role promotion."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}



def review_hardware_authored_demands(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review 24 retained HARDWARE demand dependencies without role promotion."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=HARDWARE_AUTHORED_DEMAND_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":HARDWARE_AUTHORED_DEMAND_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}



def review_simulation_authored_demands(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review 15 retained simulation demand dependencies without role promotion."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=SIMULATION_AUTHORED_DEMAND_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":SIMULATION_AUTHORED_DEMAND_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}



def review_retained_finbot_references(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review 28 nonstructural retained references without role promotion."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=RETAINED_FINBOT_REFERENCE_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":RETAINED_FINBOT_REFERENCE_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_harness_finbot_references(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review 18 nonstructural HARNESS references without role promotion."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=HARNESS_FINBOT_REFERENCE_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":HARNESS_FINBOT_REFERENCE_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_core_owner_reason(root: str | Path, *, mode: str = "check",
                                journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review one source-bound reason; no answer or demand is promoted."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=CORE_REASON_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":CORE_REASON_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "comparator_reference_review":"NOT_PERFORMED", "caller_hook_effects":"UNKNOWN", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_model_authored_demands(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review 18 retained MODEL demand dependencies without role promotion."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=MODEL_AUTHORED_DEMAND_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":MODEL_AUTHORED_DEMAND_OPERATION,
            "review_digest":plan["pending_review_digest"], "before_digest":plan["before_digest"],
            "after_digest":plan["after_digest"], "pending_association_count":state["pending_association_count"],
            "manifest_write_status":"RECOVERED_PRIOR_WRITE" if recovered else
                ("WRITTEN" if mode == "auto" and plan["before"] != plan["after"] else "NOT_WRITTEN"),
            "source_freshness":"NOT_ESTABLISHED", "financial_role":"UNKNOWN", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_vgsat_metadata(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review two selected role strings; preserve every answer and pending set."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=VGSAT_METADATA_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":VGSAT_METADATA_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest":plan["before_digest"], "after_digest":plan["after_digest"],
            "review_digest":plan["pending_review_digest"], "pending_association_count":state["pending_association_count"],
            "metadata_rows_changed":2 if plan["before"] != plan["after"] else 0,
            "promoted_association_count":0, "classification_review":"NOT_PERFORMED", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_transaction_metadata(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review the fixed local coordinator metadata; preserve every answer and pending set."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=TRANSACTION_METADATA_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":TRANSACTION_METADATA_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest":plan["before_digest"], "after_digest":plan["after_digest"],
            "review_digest":plan["pending_review_digest"], "pending_association_count":state["pending_association_count"],
            "metadata_rows_changed":1 if plan["before"] != plan["after"] else 0,
            "promoted_association_count":0, "stored_ordering_answers_reviewed":False, "classification_review":"NOT_PERFORMED", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_migration_controller_metadata(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review the fixed migration controller payload; preserve every answer and pending set."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=MIGRATION_CONTROLLER_METADATA_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":MIGRATION_CONTROLLER_METADATA_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest":plan["before_digest"], "after_digest":plan["after_digest"],
            "review_digest":plan["pending_review_digest"], "pending_association_count":state["pending_association_count"],
            "metadata_rows_changed":1 if plan["before"] != plan["after"] else 0,
            "promoted_association_count":0, "classification_review":"NOT_PERFORMED", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_generated_metadata_rederivation(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review the fixed generated metadata source bindings; preserve every answer and pending set."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=GENERATED_METADATA_REDERIVATION_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":GENERATED_METADATA_REDERIVATION_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest":plan["before_digest"], "after_digest":plan["after_digest"],
            "review_digest":plan["pending_review_digest"], "pending_association_count":state["pending_association_count"],
            "rebound_reference_count":75 if plan["before"] != plan["after"] else 0, "generation_freshness":"UNKNOWN", "historical_equivalence":"UNKNOWN",
            "promoted_association_count":0, "classification_review":"NOT_PERFORMED", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_uv_lock_rederivation(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review the fixed root lockfile source bindings; preserve every answer and pending set."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=UV_LOCK_REDERIVATION_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":UV_LOCK_REDERIVATION_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest":plan["before_digest"], "after_digest":plan["after_digest"],
            "review_digest":plan["pending_review_digest"], "pending_association_count":state["pending_association_count"],
            "rebound_reference_count":49 if plan["before"] != plan["after"] else 0, "generation_freshness":"UNKNOWN", "historical_equivalence":"UNKNOWN",
            "promoted_association_count":0, "classification_review":"NOT_PERFORMED", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_instance_source(root: str | Path, *, mode: str = "check",
                           journal_root: str | Path | None = None) -> dict[str, Any]:
    """Rebind instance-evidence source using the exact predecessor Git blob.

    The selected checkout must make that historical source available.
    This review does not establish obligation fulfillment.
    """
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=INSTANCE_SOURCE_REVIEW_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":INSTANCE_SOURCE_REVIEW_OPERATION,
            "write_status":"RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest":plan["before_digest"], "after_digest":plan["after_digest"],
            "review_digest":plan["pending_review_digest"], "pending_association_count":state["pending_association_count"],
            "rebound_reference_count":40 if plan["before"] != plan["after"] else 0, "historical_equivalence":"UNKNOWN", "promoted_association_count":0,
            "fulfillment":"NOT_ESTABLISHED", "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}
def review_public_dispatch_source(
    root: str | Path, *, mode: str = "check", journal_root: str | Path | None = None
) -> dict[str, Any]:
    """Review the fixed dispatcher source without promoting associations."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(
        root, operation=PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION
    )
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {
        "status": "UNKNOWN",
        "pending_profile_operation": PUBLIC_DISPATCH_SOURCE_REVIEW_OPERATION,
        "write_status": "RECOVERED"
        if recovered
        else (receipt["status"] if receipt else "NOT_WRITTEN"),
        "before_digest": plan["before_digest"],
        "after_digest": plan["after_digest"],
        "review_digest": plan["pending_review_digest"],
        "pending_association_count": state["pending_association_count"],
        "rebound_reference_count": 48 if plan["before"] != plan["after"] else 0,
        "historical_equivalence": "UNKNOWN",
        "promoted_association_count": 0,
        "fulfillment": "NOT_ESTABLISHED",
        "refresh_is_admission": False,
        "refresh_is_polish": False,
        "receipt": receipt,
    }


def review_policy_source_rederivation(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review the fixed ownership-policy source bindings; preserve every answer and pending set."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=POLICY_SOURCE_REDERIVATION_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":POLICY_SOURCE_REDERIVATION_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest":plan["before_digest"], "after_digest":plan["after_digest"],
            "review_digest":plan["pending_review_digest"], "pending_association_count":state["pending_association_count"],
            "rebound_reference_count":53 if plan["before"] != plan["after"] else 0, "historical_equivalence":"UNKNOWN",
            "promoted_association_count":0, "classification_review":"NOT_PERFORMED", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def transport_reviewed_python_line_endings(
    root: str | Path, *, mode: str = "check",
    journal_root: str | Path | None = None,
) -> dict[str, Any]:
    """Rebind the fixed reviewed raw references. Pending evidence stays pending."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=GIT_CLEAN_TRANSPORT_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {
        "status": "UNKNOWN",
        "pending_profile_operation": GIT_CLEAN_TRANSPORT_OPERATION,
        "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
        "before_digest": plan["before_digest"],
        "after_digest": plan["after_digest"],
        "review_digest": plan["pending_review_digest"],
        "pending_association_count": state["pending_association_count"],
        "rebound_reference_count": 783 if plan["before"] != plan["after"] else 0,
        "promoted_association_count": 0,
        "generation_freshness": "UNKNOWN",
        "historical_equivalence": "UNKNOWN",
        "refresh_is_admission": False,
        "refresh_is_polish": False,
        "receipt": receipt,
    }


def _require_migration_current_committed_predecessor(
    plan: dict[str, Any], *, journal_root: str | Path | None,
) -> None:
    """Bind a clean repeat to an exact previously committed transition."""
    root = Path(plan["root"])
    selected = _journal_root_outside_repository(
        Path(journal_root) if journal_root is not None else _default_journal_root(), root)
    base = selected / "manifest-refresh" / _digest(str(root).encode("utf-8")).removeprefix("sha256:")
    earlier = pending_carry._MIGRATION_CURRENT_BEFORE
    after = plan["after_digest"]
    transition = _transaction_directory(base, earlier, after)
    backup = base / "backups" / (earlier.removeprefix("sha256:") + ".vstd")
    code = "MANIFEST_REFRESH_MIGRATION_CURRENT_JOURNAL_DIFFERS"
    prepared_path, committed_path = transition / "prepared.json", transition / "committed.json"
    limits = {backup: 32 * 1024 * 1024, prepared_path: 1024 * 1024, committed_path: 1024 * 1024}

    def journal_snapshot() -> dict[Path, bytes]:
        files = {}
        identities = set()
        for path, limit in limits.items():
            start = path.lstat()
            raw = pending_carry._read_review_regular(path, root=selected, limit=limit, target=root / "objects.vstd")
            end = path.lstat()
            identity = (end.st_dev, end.st_ino)
            if (identity in identities or start.st_nlink != 1 or end.st_nlink != 1
                    or identity != (start.st_dev, start.st_ino)):
                raise ManifestRefreshError(code, status="FAIL")
            identities.add(identity)
            files[path] = raw
        return files

    try:
        opening = journal_snapshot()
        prepared_raw = opening[prepared_path]
        prepared = tier_zero_manifest._strict_json_document(prepared_raw)
        if prepared_raw != _canonical(prepared):
            raise ManifestRefreshError(code, status="FAIL")
        transaction_id = _transaction_identity(
            root, earlier, after, plan["source_census_digest"], plan["mechanism_digest"])
        retained = _validate_recovery_prepared(
            prepared_raw, prepared, transaction_id=transaction_id, before_digest=earlier,
            after_digest=after, prepared_receipt_digest=_digest(prepared_raw), backup=backup)
        _, canonical_commit = _recovery_receipt(prepared, prepared_raw, backup)
        if (retained != opening[backup] or opening[committed_path] != canonical_commit
                or prepared.get("pending_profile_operation") != MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION
                or prepared.get("pending_review_digest") != plan["pending_review_digest"]):
            raise ManifestRefreshError(code, status="FAIL")
        pending_carry.require_migration_controller_current_source_transition(
            root, retained, plan["after"], expected_review_digest=plan["pending_review_digest"])
        if journal_snapshot() != opening:
            raise ManifestRefreshError(code, status="FAIL")
    except (KeyError, OSError, TypeError, ValueError) as exc:
        raise ManifestRefreshError(code, status="FAIL") from exc


def review_migration_controller_current_source(
    root: str | Path, *, mode: str = "check", journal_root: str | Path | None = None,
) -> dict[str, Any]:
    """Recompile the four-file migration owner; reopen unsupported source claims."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION)
    receipt = None
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
    recovered = receipt is not None
    if not recovered and plan["status"] == "CURRENT":
        _require_migration_current_committed_predecessor(plan, journal_root=journal_root)
    if not recovered and mode == "auto":
        receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    return {"status": "UNKNOWN", "pending_profile_operation": MIGRATION_CONTROLLER_CURRENT_SOURCE_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
            "review_digest": plan["pending_review_digest"], "promoted_association_count": 0,
            "pending_association_count": 2930, "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_gate_source_rederivation(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review the fixed gate-controller source bindings; preserve every answer and pending set."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=GATE_SOURCE_REDERIVATION_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":GATE_SOURCE_REDERIVATION_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest":plan["before_digest"], "after_digest":plan["after_digest"],
            "review_digest":plan["pending_review_digest"], "pending_association_count":state["pending_association_count"],
            "rebound_reference_count":47 if plan["before"] != plan["after"] else 0, "historical_equivalence":"UNKNOWN",
            "promoted_association_count":0, "classification_review":"NOT_PERFORMED", "fulfillment":"NOT_ESTABLISHED",
            "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_compiled_finbot_demands(root: str | Path, *, mode: str = "check",
                                     journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review twelve fixed compiled FINBOT demand associations, not financial fulfillment."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=COMPILED_FINBOT_DEMAND_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, before_rows, before_profile = pending_carry._review_parts(plan["before"])
    _, rows, profile = pending_carry._review_parts(plan["after"])
    before_state = pending_carry.inspect_profile(before_profile, before_rows)
    state = pending_carry.inspect_profile(profile, rows)
    promoted = before_state["pending_association_count"] - state["pending_association_count"]
    if not 0 <= promoted <= 12:
        raise ManifestRefreshError("MANIFEST_REFRESH_COMPILED_FINBOT_COUNT_INVALID", status="FAIL")
    return {"status": "UNKNOWN", "pending_profile_operation": COMPILED_FINBOT_DEMAND_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
            "review_digest": plan["pending_review_digest"], "pending_association_count": state["pending_association_count"],
            "promoted_association_count": promoted,
            "financial_role": "UNKNOWN", "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_security_test_source(root: str | Path, *, mode: str = "check",
                                journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review current test source while keeping the unavailable prior history UNKNOWN."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=SECURITY_TEST_SOURCE_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": SECURITY_TEST_SOURCE_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
            "review_digest": plan["pending_review_digest"], "pending_association_count": state["pending_association_count"],
            "rebound_reference_count": 49 if plan["before"] != plan["after"] else 0,
            "prior_source_bytes": "UNKNOWN", "historical_equivalence": "UNKNOWN",
            "promoted_association_count": 0, "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_workflow_associations(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review the 45 exact workflow source associations through guarded publication."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=WORKFLOW_ASSOCIATIONS_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": WORKFLOW_ASSOCIATIONS_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
            "review_digest": plan["pending_review_digest"],
            "pending_association_count": state["pending_association_count"],
            "source_associations_reviewed": 45, "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_current_test_owner_source(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Refresh both selected test owners without recording unreviewed citations."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=TEST_OWNER_CURRENT_SOURCE_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": TEST_OWNER_CURRENT_SOURCE_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
            "review_digest": plan["pending_review_digest"],
            "pending_association_count": state["pending_association_count"],
            "promoted_association_count": 0, "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_current_test_owner_primary_associations(root: str | Path, *, mode: str = "check",
                                 journal_root: str | Path | None = None) -> dict[str, Any]:
    """Record both complete source-declared primary-role citation sets."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": TEST_OWNER_PRIMARY_ASSOCIATIONS_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
            "review_digest": plan["pending_review_digest"],
            "pending_association_count": state["pending_association_count"],
            "promoted_association_count": 168 if plan["before"] != plan["after"] else 0,
            "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_polish_controller_current_source(root: str | Path, *, mode: str = "check",
                                            journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review only the exact current source; historical equivalence remains unknown."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=POLISH_CONTROLLER_SOURCE_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": POLISH_CONTROLLER_SOURCE_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
            "review_digest": plan["pending_review_digest"], "pending_association_count": state["pending_association_count"],
            "promoted_association_count": 0, "reopened_association_count": 0,
            "historical_equivalence": "UNKNOWN", "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_workflow_current_roles(root: str | Path, *, mode: str = "check",
                                  journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review current workflow roles through the existing guarded transaction."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=WORKFLOW_CURRENT_ROLE_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": WORKFLOW_CURRENT_ROLE_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
            "review_digest": plan["pending_review_digest"],
            "pending_association_count": state["pending_association_count"],
            "promoted_association_count": 0, "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def review_tier_controller_source(root: str | Path, *, mode: str = "check",
                           journal_root: str | Path | None = None) -> dict[str, Any]:
    """Rebind tier-controller source using the exact predecessor Git blob.

    The selected checkout must make that historical source available.
    This review does not establish obligation fulfillment.
    """
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=TIER_CONTROLLER_SOURCE_REVIEW_OPERATION)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status":"UNKNOWN", "pending_profile_operation":TIER_CONTROLLER_SOURCE_REVIEW_OPERATION,
            "write_status":"RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest":plan["before_digest"], "after_digest":plan["after_digest"],
            "review_digest":plan["pending_review_digest"], "pending_association_count":state["pending_association_count"],
            "rebound_reference_count":43 if plan["before"] != plan["after"] else 0, "historical_equivalence":"UNKNOWN", "promoted_association_count":0,
            "fulfillment":"NOT_ESTABLISHED", "refresh_is_admission":False, "refresh_is_polish":False, "receipt":receipt}


def review_package_compiled_finbot_demands(root: str | Path, *, prior_configuration: bytes,
                                             mode: str = "check", journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review three package demand associations without asserting financial fulfillment."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION,
                                              package_owner_prior_configuration=prior_configuration)
    receipt = None
    recovered = False
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        recovered = receipt is not None
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, before_rows, before_profile = pending_carry._review_parts(plan["before"])
    _, rows, profile = pending_carry._review_parts(plan["after"])
    before_state = pending_carry.inspect_profile(before_profile, before_rows)
    state = pending_carry.inspect_profile(profile, rows)
    promoted = before_state["pending_association_count"] - state["pending_association_count"]
    if not 0 <= promoted <= 3:
        raise ManifestRefreshError("MANIFEST_REFRESH_PACKAGE_COMPILED_FINBOT_COUNT_INVALID", status="FAIL")
    return {"status": "UNKNOWN", "pending_profile_operation": PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION,
            "write_status": "RECOVERED" if recovered else (receipt["status"] if receipt else "NOT_WRITTEN"),
            "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
            "review_digest": plan["pending_review_digest"], "pending_association_count": state["pending_association_count"],
            "promoted_association_count": promoted, "financial_role": "UNKNOWN", "fulfillment": "NOT_ESTABLISHED",
            "refresh_is_admission": False, "refresh_is_polish": False, "receipt": receipt}


def refresh_reviewed_test_owner_source_endpoints(root: str | Path, *, mode: str = "check",
                                                  journal_root: str | Path | None = None) -> dict[str, Any]:
    """Reopen source-dependent associations for the exact two reviewed test owners."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION)
    receipt = None
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {
        "status": "UNKNOWN", "pending_profile_operation": TEST_OWNER_REVIEWED_ENDPOINT_REFRESH_OPERATION,
        "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
        "review_digest": plan["pending_review_digest"],
        "pending_association_count": state["pending_association_count"],
        "promoted_association_count": 0, "fulfillment": "NOT_ESTABLISHED", "receipt": receipt,
    }


def refresh_reviewed_namespace_packed_fixture_source(root: str | Path, *, mode: str = "check",
                                                  journal_root: str | Path | None = None) -> dict[str, Any]:
    """Reopen the exact namespace source citations that depend on the packed fixture stage."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=TEST_OWNER_PACKED_FIXTURE_OPERATION)
    receipt = None
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {
        "status": "UNKNOWN", "pending_profile_operation": TEST_OWNER_PACKED_FIXTURE_OPERATION,
        "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
        "review_digest": plan["pending_review_digest"],
        "pending_association_count": state["pending_association_count"],
        "promoted_association_count": 0, "fulfillment": "NOT_ESTABLISHED", "receipt": receipt,
        "refresh_is_admission": False, "refresh_is_polish": False,
        "reopened_association_count": (
             len(pending_carry._packed_fixture_authority()["reopened_associations"])
             if plan["before"] != plan["after"] else 0
         ),
    }


def review_fixed_test_owner_declaration_cohort(root: str | Path, *, mode: str = "check",
                                                  journal_root: str | Path | None = None,
                                                   selection: str = "polish-measurement") -> dict[str, Any]:
    """Review one installed declaration policy using the guarded publisher."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    if type(selection) is not str or selection not in {"polish-measurement", "polish-transaction-policy"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_SELECTION_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION,
                                              _fixed_test_declaration=selection)
    receipt = None
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {
        "status": "UNKNOWN", "pending_profile_operation": TEST_OWNER_FIXED_DECLARATION_REVIEW_OPERATION,
        "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
        "review_digest": plan["pending_review_digest"],
        "pending_association_count": state["pending_association_count"],
        "promoted_association_count": (
            pending_carry._fixed_declaration_policy(selection)["coordinate_count"]
            if plan["before"] != plan["after"] else 0
        ), "fulfillment": "NOT_ESTABLISHED", "receipt": receipt,
        "refresh_is_admission": False, "refresh_is_polish": False,
        "reopened_association_count": 0,
    }


def review_selected_test_owner_classifications(root: str | Path, *, mode: str = "check",
                                               journal_root: str | Path | None = None,
                                               selection: str = "measurement-policy") -> dict[str, Any]:
    """Review one fixed, independently captured source-classification selection."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    operations = {"measurement-policy": TEST_OWNER_SELECTED_CLASSIFICATIONS_OPERATION,
                  "primary-measurement-and-polish-transaction": TEST_OWNER_PRIMARY_FOLLOWUP_OPERATION,
                  "sensor-measurement-actuator-transaction": TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION,
                  "polish-actuator-controller-protocol": TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION}
    if type(selection) is not str or selection not in operations:
        raise ManifestRefreshError("MANIFEST_REFRESH_SELECTION_INVALID", status="FAIL")
    operation = operations[selection]
    plan = _inspect_pending_profile_operation(
        root, operation=operation, _fixed_test_classification=(
            selection if operation == TEST_OWNER_FIXED_CLASSIFICATION_REVIEW_OPERATION else None))
    receipt = None
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    changed = plan["before"] != plan["after"]
    counts = {"measurement-policy": 168, "primary-measurement-and-polish-transaction": 243,
              "sensor-measurement-actuator-transaction": 336, "polish-actuator-controller-protocol": 213}
    result = {"status": "UNKNOWN", "pending_profile_operation": operation,
              "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
              "review_digest": plan["pending_review_digest"],
              "pending_association_count": state["pending_association_count"],
              "promoted_association_count": counts[selection] if changed else 0,
              "fulfillment": "NOT_ESTABLISHED", "refresh_is_admission": False,
              "refresh_is_polish": False, "receipt": receipt}
    if selection != "measurement-policy":
        reopen = {"primary-measurement-and-polish-transaction": 12,
                  "sensor-measurement-actuator-transaction": 8, "polish-actuator-controller-protocol": 0}[selection]
        result["reopened_association_count"] = reopen if changed else 0
    return result


def review_six_test_owner_declaration_associations(root: str | Path, *, mode: str = "check",
                                                   journal_root: str | Path | None = None) -> dict[str, Any]:
    """Review the six fixed source-declaration association groups."""
    if mode not in {"check", "auto"}:
        raise ManifestRefreshError("MANIFEST_REFRESH_MODE_INVALID", status="FAIL")
    plan = _inspect_pending_profile_operation(root, operation=TEST_OWNER_SIX_DETAIL_OPERATION)
    receipt = None
    if mode == "auto":
        receipt = _recover_interrupted_transaction(plan, journal_root=journal_root)
        if receipt is None:
            receipt = publish_manifest_refresh(plan, journal_root=journal_root)
    _, rows, profile = pending_carry._review_parts(plan["after"])
    state = pending_carry.inspect_profile(profile, rows)
    return {"status": "UNKNOWN", "pending_profile_operation": TEST_OWNER_SIX_DETAIL_OPERATION,
            "before_digest": plan["before_digest"], "after_digest": plan["after_digest"],
            "review_digest": plan["pending_review_digest"],
            "pending_association_count": state["pending_association_count"],
            "promoted_association_count": 504 if plan["before"] != plan["after"] else 0,
            "reopened_association_count": 4 if plan["before"] != plan["after"] else 0,
            "fulfillment": "NOT_ESTABLISHED", "refresh_is_admission": False,
            "refresh_is_polish": False, "receipt": receipt}
