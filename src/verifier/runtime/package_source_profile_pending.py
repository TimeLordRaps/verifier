"""Diagnostic encoding of predecessor-derived source associations.

This module does not select, adopt, refresh, publish, or authorize a profile.
The caller must independently bind the supplied predecessor digest and bytes to
its selected target and preserved backup, including after restart or recovery.
Existing version-1 readers do not accept this diagnostic encoding.
"""
from __future__ import annotations

from collections import defaultdict
import json
from typing import Any

from verifier.runtime import package_manifest_migration as migration
from verifier.runtime import tier_zero_manifest
from verifier.runtime.package_instance_evidence import (
    _source_semantic_profile, canonical_source_semantic_path,
)

INDEX_SCHEMA = "verifier-source-semantic-index-profile-2"
PENDING_SCHEMA = "verifier-source-semantic-pending-associations-1"
DIAGNOSTIC_SCHEMA = "verifier-source-semantic-pending-diagnostic-1"
PENDING_STATE = "UNKNOWN_PRIOR_REVIEW"
MAX_ITEMS = 10_000
MAX_SYMBOL_CHARS = 4_096
MAX_INPUT_CHARS = 1_048_576
MAX_V1_CHARS = 2_097_152
MAX_EXPANDED_BYTES = 8_388_608
MAX_PENDING_ASSOCIATIONS = 100_000


def _bounded_strings(value: object, *, maximum: int = MAX_ITEMS) -> list[str]:
    if type(value) is not list or len(value) > maximum:
        raise ValueError("SOURCE_PROFILE_COUNT_BOUND")
    if any(type(item) is not str for item in value):
        raise ValueError("SOURCE_PROFILE_STRING_INVALID")
    return value


def _encode_indexed_profile(profile: dict[str, Any]) -> dict[str, Any]:
    """Encode a validated v1 profile without changing any path identity."""
    if type(profile) is not dict or type(profile.get("reason")) is not str or len(profile["reason"]) > MAX_SYMBOL_CHARS:
        raise ValueError("SOURCE_PROFILE_REASON_BOUND")
    sets = _bounded_strings(profile.get("binding_sets"))
    records = _bounded_strings(profile.get("records"))
    if any(len(item) > MAX_INPUT_CHARS for item in (*sets, *records)):
        raise ValueError("SOURCE_PROFILE_STRING_BOUND")
    if len(profile["reason"]) + sum(map(len, sets)) + sum(map(len, records)) > MAX_V1_CHARS:
        raise ValueError("SOURCE_PROFILE_INPUT_BOUND")
    _source_semantic_profile(profile)
    if any(not canonical_source_semantic_path(record.split("\t")[0]) for record in records):
        raise ValueError("SOURCE_PROFILE_PATH_INVALID")
    decoded = [json.loads(encoded) for encoded in sets]
    rows = [row for group in decoded for row in group]
    for group in decoded:
        object_ids = [row["object_id"] for row in group]
        if object_ids != sorted(set(object_ids)):
            raise ValueError("SOURCE_PROFILE_BINDING_ORDER_INVALID")
    tables = {
        "object_ids": sorted({row["object_id"] for row in rows}),
        "classification_ids": sorted({item for row in rows for item in row["classifications"]}),
        "obligation_ids": sorted({item for row in rows for item in row["obligations"]}),
    }
    if any(len(values) > MAX_ITEMS or any(len(value) > MAX_SYMBOL_CHARS for value in values)
           for values in tables.values()):
        raise ValueError("SOURCE_PROFILE_DICTIONARY_BOUND")
    indexes = {key: {value: i for i, value in enumerate(values)} for key, values in tables.items()}
    encoded_sets = [
        migration.canonical_bytes([
            [indexes["object_ids"][row["object_id"]],
             [indexes["classification_ids"][item] for item in row["classifications"]],
             [indexes["obligation_ids"][item] for item in row["obligations"]]]
            for row in group
        ]).decode("utf-8")
        for group in decoded
    ]
    body = {"schema_version": INDEX_SCHEMA, "reason": profile["reason"], **tables,
            "binding_sets": encoded_sets, "records": records}
    return {**body, "digest": migration.value_digest(body)}


def _decode_indexed_profile(profile: dict[str, Any]) -> dict[str, Any]:
    """Decode one canonical representation under finite allocation bounds."""
    fields = {"schema_version", "reason", "object_ids", "classification_ids",
              "obligation_ids", "binding_sets", "records", "digest"}
    if type(profile) is not dict or set(profile) != fields or profile["schema_version"] != INDEX_SCHEMA:
        raise ValueError("SOURCE_PROFILE_INDEX_SCHEMA_INVALID")
    reason = profile["reason"]
    if type(reason) is not str or not reason.strip() or len(reason) > MAX_SYMBOL_CHARS:
        raise ValueError("SOURCE_PROFILE_REASON_BOUND")
    total = len(reason)
    for key in ("object_ids", "classification_ids", "obligation_ids", "binding_sets", "records"):
        values = _bounded_strings(profile[key])
        if key.endswith("_ids") and any(len(value) > MAX_SYMBOL_CHARS for value in values):
            raise ValueError("SOURCE_PROFILE_SYMBOL_BOUND")
        total += sum(map(len, values))
        if total > MAX_INPUT_CHARS:
            raise ValueError("SOURCE_PROFILE_INPUT_BOUND")
    if not migration._is_sha256_digest(profile["digest"]) or profile["digest"] != migration.value_digest({k: v for k, v in profile.items() if k != "digest"}):
        raise ValueError("SOURCE_PROFILE_INDEX_DIGEST_INVALID")
    for key in ("object_ids", "classification_ids", "obligation_ids"):
        values = profile[key]
        if any(not value for value in values) or values != sorted(set(values)):
            raise ValueError("SOURCE_PROFILE_DICTIONARY_INVALID")
    for record in profile["records"]:
        parts = record.split("\t")
        if len(parts) != 4 or not canonical_source_semantic_path(parts[0]):
            raise ValueError("SOURCE_PROFILE_PATH_INVALID")
    costs = {key: [len(migration.canonical_bytes(value)) for value in profile[key]]
             for key in ("object_ids", "classification_ids", "obligation_ids")}
    decoded = []
    expanded_cost = 0
    for encoded in profile["binding_sets"]:
        group = json.loads(encoded)
        if type(group) is not list or migration.canonical_bytes(group).decode("utf-8") != encoded:
            raise ValueError("SOURCE_PROFILE_BINDING_ENCODING_INVALID")
        rows = []
        for row in group:
            if type(row) is not list or len(row) != 3 or type(row[0]) is not int or not 0 <= row[0] < len(profile["object_ids"]):
                raise ValueError("SOURCE_PROFILE_BINDING_INDEX_INVALID")
            expanded_cost += 80 + costs["object_ids"][row[0]]
            values = []
            for selected, table in zip(row[1:], ("classification_ids", "obligation_ids")):
                if (type(selected) is not list or any(type(i) is not int or not 0 <= i < len(profile[table]) for i in selected)
                        or selected != sorted(set(selected))):
                    raise ValueError("SOURCE_PROFILE_BINDING_INDEX_INVALID")
                expanded_cost += sum(costs[table][i] + 1 for i in selected)
                if expanded_cost > MAX_EXPANDED_BYTES:
                    raise ValueError("SOURCE_PROFILE_EXPANSION_BOUND")
                values.append([profile[table][i] for i in selected])
            rows.append({"object_id": profile["object_ids"][row[0]],
                         "classifications": values[0], "obligations": values[1]})
        names = [row["object_id"] for row in rows]
        if names != sorted(set(names)):
            raise ValueError("SOURCE_PROFILE_BINDING_ORDER_INVALID")
        decoded.append(migration.canonical_bytes(rows).decode("utf-8"))
    body = {"schema_version": migration.SOURCE_SEMANTIC_PROFILE_SCHEMA, "reason": reason,
            "binding_sets": decoded, "records": profile["records"]}
    expanded = {**body, "digest": migration.value_digest(body)}
    _source_semantic_profile(expanded)
    if _encode_indexed_profile(expanded) != profile:
        raise ValueError("SOURCE_PROFILE_NONCANONICAL")
    return expanded


def _pending_associations(result: dict[str, Any], indexed: dict[str, Any]) -> dict[str, Any]:
    table_indexes = {key: {value: i for i, value in enumerate(indexed[key])}
                     for key in ("object_ids", "classification_ids", "obligation_ids")}
    groups: dict[str, Any] = defaultdict(lambda: defaultdict(lambda: {"classifications": set(), "obligations": set()}))
    for answer in result["additions"]:
        groups[answer["path"]][answer["object_id"]][answer["scope"]].add(answer["answer"])
    encoded = {
        path: migration.canonical_bytes([
            [table_indexes["object_ids"][obj],
             sorted(table_indexes["classification_ids"][item] for item in cells["classifications"]),
             sorted(table_indexes["obligation_ids"][item] for item in cells["obligations"])]
            for obj, cells in sorted(rows.items())
        ]).decode("utf-8") for path, rows in groups.items()
    }
    by_digest: dict[str, str] = {}
    for value in encoded.values():
        digest = migration.bytes_digest(value.encode("utf-8"))
        previous = by_digest.setdefault(digest, value)
        if previous != value:
            raise ValueError("SOURCE_PROFILE_PENDING_DIGEST_COLLISION")
    ordered = sorted(by_digest)
    positions = {digest: i for i, digest in enumerate(ordered)}
    body = {"schema_version": PENDING_SCHEMA, "before_digest": result["before_digest"],
            "prior_profile_digest": result["prior_profile_digest"], "association_state": PENDING_STATE,
            "association_count": len(result["additions"]),
            "binding_sets": [by_digest[digest] for digest in ordered],
            "records": [path + "\t" + str(positions[migration.bytes_digest(encoded[path].encode("utf-8"))])
                        for path in sorted(encoded)]}
    return {**body, "digest": migration.value_digest(body)}


def construct_pending_diagnostic(before: bytes, *, expected_before_digest: str) -> dict[str, Any]:
    """Build a deterministic diagnostic; the supplied coordinate is not authority."""
    if type(before) is not bytes or not 0 < len(before) <= tier_zero_manifest.MAX_PACKAGE_MANIFEST_BYTES:
        raise ValueError("SOURCE_PROFILE_PREDECESSOR_BOUND")
    result = migration.reconstruct_predecessor_profile_topology(before, expected_before_digest=expected_before_digest)
    indexed = _encode_indexed_profile(result["reconstructed_profile"])
    body = {"schema_version": DIAGNOSTIC_SCHEMA, "indexed_profile": indexed,
            "pending_associations": _pending_associations(result, indexed)}
    return {**body, "digest": migration.value_digest(body)}


def inspect_pending_diagnostic(value: dict[str, Any], *, before: bytes, expected_before_digest: str) -> dict[str, Any]:
    """Check exact predecessor consistency only; never authorize publication."""
    if type(value) is not dict or set(value) != {"schema_version", "indexed_profile", "pending_associations", "digest"} or value["schema_version"] != DIAGNOSTIC_SCHEMA:
        raise ValueError("SOURCE_PROFILE_DIAGNOSTIC_SCHEMA_INVALID")
    pending = value["pending_associations"]
    fields = {"schema_version", "before_digest", "prior_profile_digest", "association_state", "association_count", "binding_sets", "records", "digest"}
    if type(pending) is not dict or set(pending) != fields or pending["schema_version"] != PENDING_SCHEMA or pending["association_state"] != PENDING_STATE:
        raise ValueError("SOURCE_PROFILE_PENDING_STATE_INVALID")
    if any(not migration._is_sha256_digest(pending[key]) for key in ("before_digest", "prior_profile_digest", "digest")) or not migration._is_sha256_digest(value["digest"]):
        raise ValueError("SOURCE_PROFILE_PENDING_DIGEST_INVALID")
    if type(before) is not bytes or not 0 < len(before) <= tier_zero_manifest.MAX_PACKAGE_MANIFEST_BYTES or not migration._is_sha256_digest(expected_before_digest):
        raise ValueError("SOURCE_PROFILE_PREDECESSOR_BOUND")
    if type(pending["association_count"]) is not int or not 0 <= pending["association_count"] <= MAX_PENDING_ASSOCIATIONS:
        raise ValueError("SOURCE_PROFILE_PENDING_COUNT_BOUND")
    for key in ("binding_sets", "records"):
        values = _bounded_strings(pending[key])
        if sum(map(len, values)) > MAX_INPUT_CHARS:
            raise ValueError("SOURCE_PROFILE_PENDING_INPUT_BOUND")
    expanded = _decode_indexed_profile(value["indexed_profile"])
    if value["digest"] != migration.value_digest({key: item for key, item in value.items() if key != "digest"}):
        raise ValueError("SOURCE_PROFILE_DIAGNOSTIC_DIGEST_INVALID")
    expected = construct_pending_diagnostic(before, expected_before_digest=expected_before_digest)
    if value != expected:
        raise ValueError("SOURCE_PROFILE_PREDECESSOR_DIFFERS")
    return {"status": "UNKNOWN" if pending["association_count"] else "NO_PENDING_ASSOCIATIONS",
            "authorization": "NOT_ESTABLISHED", "before_digest": expected_before_digest,
            "prior_profile_digest": pending["prior_profile_digest"],
            "indexed_profile_digest": value["indexed_profile"]["digest"],
            "expanded_profile_digest": expanded["digest"],
            "pending_digest": pending["digest"], "pending_count": pending["association_count"]}
