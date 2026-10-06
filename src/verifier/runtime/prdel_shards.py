"""Bounded Pull Request Domain Explanation Language (PRDEL) document shards.

Terminology: identifier (ID); Secure Hash Algorithm 256-bit (SHA-256). This separate wire
retains every exact selected obligation and compilation finding. Partitioning
does not establish source predicates, execution evidence or promotion clearance.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from verifier.runtime import prdel, prdel_rules

MANIFEST_VERSION = "verifier-prdel-compilation-manifest-1"
SHARD_VERSION = "verifier-prdel-document-shard-1"
_DOCUMENT_FIELDS = {"schema_version", "binding", "requirements", "source_obligations", "impact_graph", "records", "evidence"}


def partition_compilation(compilation: dict[str, Any]) -> dict[str, Any]:
    """Partition one already bounded compilation; never omit an oversized row."""
    document = compilation.get("document")
    if not isinstance(document, dict) or set(document) != _DOCUMENT_FIELDS:
        if compilation.get("status") == "FAIL":
            raise prdel.PrdelError("Known compilation failure; no complete retained document for sharding.")
        raise prdel.PrdelUnavailable("Complete retained document required for sharding.")
    rows, records = document["source_obligations"], document["records"]
    if len(rows) > prdel.MAX_REGIONS * 4 or len(records) != len(rows):
        raise prdel.PrdelError("Obligation/record count exceeds the existing document grammar.")
    by_id = {row["id"]: row for row in rows}
    by_record = {row["id"]: row for row in records}
    if len(by_id) != len(rows) or len(by_record) != len(records) or set(by_id) != set(by_record):
        raise prdel.PrdelError("Each selected obligation requires exactly one record.")
    operations = compilation["counters"]["operations"]
    if operations + 2 * len(rows) > prdel_rules.MAX_RULE_OPERATIONS:
        raise prdel.PrdelUnavailable("Existing explanation operation budget cannot complete sharding.")
    limit = prdel_rules.MAX_COMPILED_BYTES
    selected = sorted(identifier for identifier, row in by_id.items() if row["kind"] == "source")
    shards: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []

    def empty() -> dict[str, Any]:
        return {"schema_version": SHARD_VERSION, "binding": document["binding"],
            "index": len(shards), "source_obligations": [], "records": []}

    current = empty()
    size = len(prdel.canonical(current))
    for identifier in sorted(by_id):
        row, record = by_id[identifier], by_record[identifier]
        added = len(prdel.canonical(row)) + len(prdel.canonical(record)) + (2 if current["records"] else 0)
        if size + added > limit and current["records"]:
            shards.append(current)
            current = empty()
            size = len(prdel.canonical(current))
            added = len(prdel.canonical(row)) + len(prdel.canonical(record))
        if size + added > limit:
            raise prdel.PrdelUnavailable("One selected obligation/record exceeds the unchanged artifact byte bound.")
        current["source_obligations"].append(row)
        current["records"].append(record)
        size += added
    if current["records"]:
        shards.append(current)
    for shard in shards:
        raw = prdel.canonical(shard)
        if len(raw) > limit:
            raise prdel.PrdelUnavailable("Shard byte bound exhausted.")
        entries.append({"index": shard["index"], "sha256": prdel.digest(raw), "bytes": len(raw),
            "obligation_ids": [row["id"] for row in shard["source_obligations"]]})
    manifest = {"schema_version": MANIFEST_VERSION,
        "document_header": {key: value for key, value in document.items() if key not in {"source_obligations", "records"}},
        "compilation_header": {key: value for key, value in compilation.items() if key != "document"},
        "selected_source_ids": selected, "obligation_ids": sorted(by_id), "shards": entries,
        "partition_operations": 2 * len(rows), "max_artifact_bytes": limit,
        "scope": "EXPLANATION_COMPILATION_ONLY", "gate_status": "NOT_ASSESSED"}
    if len(prdel.canonical(manifest)) > limit:
        raise prdel.PrdelUnavailable("Manifest exceeds the unchanged artifact byte bound.")
    return {"manifest": manifest, "shards": shards}


def compile_prdel_shards(root: Path, base: str, head: str,
        requirements_bytes: bytes | None = None,
        expected_requirements_digest: str | None = None,
        definition: dict[str, Any] | None = None) -> dict[str, Any]:
    """Compile the same scope/rules with a separate bounded artifact representation."""
    compilation = prdel_rules._compile_prdel(root, base, head, requirements_bytes,
        expected_requirements_digest, definition, retain_document=True)
    return partition_compilation(compilation)


def reconstruct_compilation(manifest_bytes: bytes, shard_bytes: list[bytes]) -> dict[str, Any]:
    """Verify closed manifests, exact bytes and one occurrence of every selected ID."""
    manifest = prdel.decode(manifest_bytes)
    fields = {"schema_version", "document_header", "compilation_header", "selected_source_ids", "obligation_ids", "shards", "partition_operations", "max_artifact_bytes", "scope", "gate_status"}
    if prdel.canonical(manifest) != manifest_bytes or set(manifest) != fields or manifest["schema_version"] != MANIFEST_VERSION or manifest["scope"] != "EXPLANATION_COMPILATION_ONLY" or manifest["gate_status"] != "NOT_ASSESSED":
        raise prdel.PrdelError("Separate closed compilation manifest required.")
    limit = prdel_rules.MAX_COMPILED_BYTES
    if manifest["max_artifact_bytes"] != limit or len(manifest_bytes) > limit or type(shard_bytes) is not list:
        raise prdel.PrdelError("Selected artifact bound differs.")
    entries = manifest["shards"]
    if type(entries) is not list or len(entries) != len(shard_bytes) or not entries or len(entries) > prdel.MAX_REGIONS * 4:
        raise prdel.PrdelError("Complete bounded shard inventory required.")
    rows, records, ids = [], [], []
    header = manifest["document_header"]
    if set(header) != _DOCUMENT_FIELDS - {"source_obligations", "records"}:
        raise prdel.PrdelError("Complete closed document header required.")
    for index, (entry, raw) in enumerate(zip(entries, shard_bytes)):
        if set(entry) != {"index", "sha256", "bytes", "obligation_ids"} or type(entry["index"]) is not int or entry["index"] != index or type(raw) is not bytes or len(raw) > limit or entry["bytes"] != len(raw) or entry["sha256"] != prdel.digest(raw):
            raise prdel.PrdelError("Missing, reordered or substituted shard bytes.")
        shard = prdel.decode(raw)
        if prdel.canonical(shard) != raw or set(shard) != {"schema_version", "binding", "index", "source_obligations", "records"} or shard["schema_version"] != SHARD_VERSION or type(shard["index"]) is not int or shard["index"] != index or shard["binding"] != header["binding"]:
            raise prdel.PrdelError("Shard wire or exact binding differs.")
        current = [row["id"] for row in shard["source_obligations"]]
        if current != entry["obligation_ids"] or current != [record["id"] for record in shard["records"]]:
            raise prdel.PrdelError("Shard obligation/record coverage differs.")
        rows.extend(shard["source_obligations"]);records.extend(shard["records"]);ids.extend(current)
        if len(ids) > prdel.MAX_REGIONS * 4:
            raise prdel.PrdelError("Existing obligation count bound exhausted.")
    if ids != sorted(set(ids)) or ids != manifest["obligation_ids"]:
        raise prdel.PrdelError("Omitted or duplicate selected obligation.")
    selected = sorted(row["id"] for row in rows if row["kind"] == "source")
    if selected != manifest["selected_source_ids"] or manifest["partition_operations"] != 2 * len(ids):
        raise prdel.PrdelError("Complete selected source inventory differs.")
    compilation = manifest["compilation_header"]
    if set(compilation) != prdel_rules._ENVELOPE_FIELDS - {"document"} or compilation["binding"] != header["binding"]:
        raise prdel.PrdelError("Compilation header or exact binding differs.")
    if compilation["counters"]["operations"] + manifest["partition_operations"] > prdel_rules.MAX_RULE_OPERATIONS:
        raise prdel.PrdelError("Existing explanation operation budget exhausted.")
    return {**compilation, "document": {**header, "source_obligations": rows, "records": records}}


def validate_prdel_shards(manifest_bytes: bytes, shard_bytes: list[bytes], root: Path,
        base: str, head: str, requirements_bytes: bytes | None = None,
        expected_requirements_digest: str | None = None,
        definition: dict[str, Any] | None = None) -> dict[str, Any]:
    """Independently replay the selected source; retention alone gives no validity."""
    try:
        carried = reconstruct_compilation(manifest_bytes, shard_bytes)
        expected = compile_prdel_shards(root, base, head, requirements_bytes,
            expected_requirements_digest, definition)
        if manifest_bytes != prdel.canonical(expected["manifest"]) or shard_bytes != [prdel.canonical(shard) for shard in expected["shards"]]:
            raise prdel.PrdelError("Sharded compilation differs from exact independently selected replay.")
        return {"status": carried["status"], "residuals": carried["residuals"],
            "scope": "EXPLANATION_COMPILATION_ONLY", "gate_status": "NOT_ASSESSED"}
    except (prdel.PrdelUnavailable, OSError) as exc:
        return {"status": "UNKNOWN", "reason": str(exc), "gate_status": "NOT_ASSESSED"}
    except (prdel.PrdelError, ValueError, TypeError, KeyError, RecursionError, OverflowError) as exc:
        return {"status": "FAIL", "reason": str(exc), "gate_status": "NOT_ASSESSED"}
