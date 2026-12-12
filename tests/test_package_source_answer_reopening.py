"""A reviewed answer whose source meaning changed is reopened, never inherited."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import pytest

from verifier.runtime import package_manifest_migration as migration
from verifier.runtime.namespace_contracts import namespace_registry
from test_package_namespace_migration import _migration_fixture

_DIGEST = "sha256:" + "a" * 64


def _compiler_reopening_fixture():
    registry = namespace_registry()
    old_digest = "sha256:" + "a" * 64
    new_digest = "sha256:" + "b" * 64
    sibling_digest = "sha256:" + "c" * 64
    rows = {
        "subject": {
            "object_id": "subject",
            "kind": "AGENT",
            "specializations": [],
            "payload": {},
            "operands": {},
            "surfaces": ["file:subject.py", "file:sibling.py"],
            "reason": "Synthetic owner.",
            "classification": {
                "FINBOT": {"status": "DOES_NOT_APPLY", "reason": "Prior local review.", "evidence": []}
            },
            "obligations": {},
        }
    }

    def observation(digest):
        return {
            "surfaces": [
                {"surface_id": "file:subject.py", "path": "subject.py", "source_kinds": []},
                {"surface_id": "file:sibling.py", "path": "sibling.py", "source_kinds": []},
            ],
            "census": {"files": [
                {"path": "subject.py", "sha256": digest},
                {"path": "sibling.py", "sha256": sibling_digest},
            ]},
        }

    migration._apply_required_consequence_kinds(
        rows, {}, observation(old_digest), registry, {"subject": ["FINBOT"]}
    )
    target, sibling = sorted(rows["subject"]["obligations"])[:2]
    for obligation_id, path, digest in (
        (target, "subject.py", old_digest),
        (sibling, "sibling.py", sibling_digest),
    ):
        binding = rows["subject"]["obligations"][obligation_id]
        binding["reason"] = "Reviewed predecessor answer for " + path
        binding["evidence"] = [{"path": path, "sha256": digest}]
        binding["declaration"] = {field: "Prior substantive answer." for field in binding["declaration"]}
    return rows, observation(new_digest), registry, target, sibling


def _reopen_compiled_obligation(rows, previous, target):
    return migration._reopen_rows(
        rows,
        [{"path": "subject.py", "object_id": "subject", "classifications": [], "obligations": [target]}],
        previous,
    )


def _compiled_gap_coordinates(gaps):
    result = {}
    for gap in gaps:
        result.setdefault(gap["object_id"], set()).update(gap["obligations"])
    return result


def test_compiler_does_not_restore_a_source_reopened_obligation():
    rows, observed, registry, target, sibling = _compiler_reopening_fixture()
    previous = deepcopy(rows)
    migration._prepare_local_reviews_without_compiled_consequences(rows, previous)
    assert target not in rows["subject"]["obligations"]
    gaps = _reopen_compiled_obligation(rows, previous, target)
    assert gaps[0]["obligations"] == [target]

    migration._apply_required_consequence_kinds(
        rows, previous, observed, registry, {"subject": ["FINBOT"]},
        reopened_obligations=_compiled_gap_coordinates(gaps),
    )

    result = rows["subject"]["obligations"][target]
    assert result["reason"] == "" and result["evidence"] == []
    assert all(value == "" for value in result["declaration"].values())
    assert rows["subject"]["obligations"][sibling] == previous["subject"]["obligations"][sibling]


def test_compiler_preserves_prior_obligation_without_source_delta():
    rows, observed, registry, target, _ = _compiler_reopening_fixture()
    observed["census"]["files"][0]["sha256"] = _DIGEST
    previous = deepcopy(rows)
    migration._prepare_local_reviews_without_compiled_consequences(rows, previous)
    migration._apply_required_consequence_kinds(
        rows, previous, observed, registry, {"subject": ["FINBOT"]}
    )
    assert rows["subject"]["obligations"][target] == previous["subject"]["obligations"][target]


def test_compiler_preserves_substantively_readopted_obligation():
    rows, observed, registry, target, _ = _compiler_reopening_fixture()
    previous = deepcopy(rows)
    migration._prepare_local_reviews_without_compiled_consequences(rows, previous)
    fresh = deepcopy(previous["subject"]["obligations"][target])
    fresh["reason"] = "A separately reviewed current answer."
    fresh["evidence"][0]["sha256"] = "sha256:" + "b" * 64
    rows["subject"]["obligations"][target] = fresh
    gaps = _reopen_compiled_obligation(rows, previous, target)
    assert gaps[0]["obligations"] == []
    assert gaps[0]["readopted_obligations"] == [target]
    migration._apply_required_consequence_kinds(
        rows, previous, observed, registry, {"subject": ["FINBOT"]},
        reopened_obligations=_compiled_gap_coordinates(gaps),
    )
    assert rows["subject"]["obligations"][target] == fresh


def test_reopened_compiler_binding_materializes_only_not_established(monkeypatch):
    from verifier.runtime.tier_zero_reasoning import integration as reason_integration

    rows, observed, registry, target, _ = _compiler_reopening_fixture()
    previous = deepcopy(rows)
    migration._prepare_local_reviews_without_compiled_consequences(rows, previous)
    gaps = _reopen_compiled_obligation(rows, previous, target)
    migration._apply_required_consequence_kinds(
        rows, previous, observed, registry, {"subject": ["FINBOT"]},
        reopened_obligations=_compiled_gap_coordinates(gaps),
    )
    monkeypatch.setattr(reason_integration, "select_root_reasons", lambda root: object())
    monkeypatch.setattr(reason_integration, "documented_applicability_answers", lambda selection, objects: ())
    migration._apply_documented_obligation_bindings(Path("."), rows, observed, registry)

    binding = rows["subject"]["obligations"][target]
    assert binding["reason"] == "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED."
    assert all(value == "NOT_ESTABLISHED" for value in binding["declaration"].values())
    current_files = {item["path"]: item["sha256"] for item in observed["census"]["files"]}
    assert binding["evidence"]
    assert all(ref["sha256"] == current_files[ref["path"]] for ref in binding["evidence"])


def _exercise_migrate_reopened_compiler_obligation(tmp_path, monkeypatch):
    from verifier.runtime import namespace_discovery

    module, document = _migration_fixture(tmp_path, monkeypatch)
    observed = namespace_discovery.discover(tmp_path)
    path = "src/verifier/domains/agent.py"
    observed["surfaces"].append(
        {"path": path, "surface_id": "file:" + path, "hints": [], "source_kinds": []}
    )
    observed["census"]["files"].append({"path": path, "sha256": _DIGEST})
    monkeypatch.setattr(namespace_discovery, "discover", lambda root: deepcopy(observed))
    previous = module.migrate(tmp_path, document)
    rows = {row["object_id"]: row for row in previous["namespace"]["objects"]}
    agent = next(row for row in rows.values() if row["kind"] == "AGENT")
    object_id = agent["object_id"]
    module._apply_required_consequence_kinds(
        rows, {}, observed, namespace_registry(), {object_id: ["FINBOT"]}
    )
    obligation_id = sorted(
        item for item in agent["obligations"] if item.startswith("FINBOT-")
    )[0]
    binding = agent["obligations"][obligation_id]
    binding["reason"] = "Predecessor source answer."
    binding["evidence"] = [{"path": path, "sha256": _DIGEST}]
    binding["declaration"] = {field: "Predecessor value." for field in binding["declaration"]}
    observed["census"]["files"][-1]["sha256"] = "sha256:" + "b" * 64
    gaps = []
    result = module.migrate(
        tmp_path, previous, record_review_gaps=True, review_gaps=gaps,
        reopen_source_deltas=[{
            "path": path, "object_id": object_id,
            "classifications": [], "obligations": [obligation_id],
        }],
    )
    row = next(item for item in result["namespace"]["objects"] if item["object_id"] == object_id)
    assert any(obligation_id in gap.get("obligations", []) for gap in gaps)
    binding = row["obligations"][obligation_id]
    assert binding["reason"] == "", "source-reopened obligation inherited predecessor"
    assert binding["evidence"] == []
    assert all(value == "" for value in binding["declaration"].values())


def test_migrate_keeps_compiled_source_reopened_obligation_open(tmp_path, monkeypatch):
    _exercise_migrate_reopened_compiler_obligation(tmp_path, monkeypatch)


def test_migrate_regression_detects_discarded_reopened_coordinates(tmp_path, monkeypatch):
    original = migration._apply_required_consequence_kinds

    def discard_coordinates(*args, **kwargs):
        kwargs.pop("reopened_obligations", None)
        return original(*args, **kwargs)

    monkeypatch.setattr(migration, "_apply_required_consequence_kinds", discard_coordinates)
    with pytest.raises(AssertionError, match="source-reopened obligation inherited predecessor"):
        _exercise_migrate_reopened_compiler_obligation(tmp_path, monkeypatch)


def _profile_order_fixture(tmp_path, monkeypatch, *, retained_binding=None):
    from verifier.core.namespace import NamespaceObject
    from verifier.runtime import namespace_discovery, package_manifest, tier_zero_manifest

    _, document = _migration_fixture(tmp_path, monkeypatch)
    observed = namespace_discovery.discover(tmp_path)
    path = "src/verifier/domains/agent.py"
    observed["surfaces"].append(
        {"path": path, "surface_id": "file:" + path, "hints": [], "source_kinds": []}
    )
    observed["census"]["files"].append({"path": path, "sha256": _DIGEST})
    for item in observed["census"]["files"]:
        source = tmp_path / item["path"]
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text("def synthetic():\n    return 1\n", encoding="utf-8")
        item["sha256"] = migration.bytes_digest(source.read_bytes())
    monkeypatch.setattr(namespace_discovery, "discover", lambda root: deepcopy(observed))
    previous = migration.migrate(tmp_path, document)
    rows = {row["object_id"]: row for row in previous["namespace"]["objects"]}
    if retained_binding is not None:
        coordinate, binding = retained_binding
        rows["vstd-agent"]["obligations"][coordinate] = binding
    graph = rows["vstd-package-graph"]
    graph["payload"]["source_semantic_profile"] = migration.source_semantic_profile(tmp_path, rows)
    assert migration._source_semantic_profile_matches_rows(
        graph["payload"]["source_semantic_profile"], list(rows.values())
    )
    retained_graph = next(
        item for item in tier_zero_manifest._namespace_objects(previous["objects"])
        if item.kind.value == "GRAPH"
    )
    previous["schema_version"] = package_manifest.REPRESENTATION_SCHEMA
    previous["representation_updates"] = [{
        "object_id": graph["object_id"],
        "retained_object_digest": retained_graph.digest,
        "current_object_digest": NamespaceObject.create(
            graph["object_id"], "GRAPH", graph["payload"], graph["operands"]
        ).digest,
        "reason": "Synthetic current graph representation.",
        "evidence": [deepcopy(observed["census"]["files"][0])],
    }]
    package_manifest.validate_bridge(previous)
    return previous, observed, path


def test_migrate_profiles_final_compiled_answers_before_representation(tmp_path, monkeypatch):
    from verifier.core.namespace import NamespaceObject
    from verifier.runtime import namespace_consequences, package_manifest
    from verifier.runtime.tier_zero_reasoning import integration as reason_integration

    previous, observed, _ = _profile_order_fixture(tmp_path, monkeypatch)
    derive = namespace_consequences.derive_consequences

    def require_finbot(*args, **kwargs):
        result = derive(*args, **kwargs)
        result["required_kinds"].setdefault("vstd-agent", []).append("FINBOT")
        return result

    monkeypatch.setattr(namespace_consequences, "derive_consequences", require_finbot)
    selection = reason_integration.RootReasonSelection({}, {}, _DIGEST, (), ())
    monkeypatch.setattr(reason_integration, "select_root_reasons", lambda root: selection)
    monkeypatch.setattr(reason_integration, "documented_applicability_answers", lambda selection, objects: ())
    materialize = migration._apply_documented_obligation_bindings

    def materialize_agent(root, rows, observed, registry):
        return materialize(root, {"vstd-agent": rows["vstd-agent"]}, observed, registry)

    monkeypatch.setattr(migration, "_apply_documented_obligation_bindings", materialize_agent)
    (tmp_path / "objects.vstd").write_bytes(b"synthetic presence only")
    result = migration.migrate(tmp_path, previous, select_source_semantic_profile=True)
    rows = result["namespace"]["objects"]
    graph = next(row for row in rows if row["object_id"] == "vstd-package-graph")
    agent = next(row for row in rows if row["object_id"] == "vstd-agent")
    assert agent["classification"]["FINBOT"]["status"] == "APPLIES"
    assert any(
        binding["reason"] == "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED."
        for key, binding in agent["obligations"].items() if key.startswith("FINBOT-")
    )
    update = next(item for item in result["representation_updates"] if item["object_id"] == graph["object_id"])
    assert update["current_object_digest"] == NamespaceObject.create(
        graph["object_id"], "GRAPH", graph["payload"], graph["operands"]
    ).digest
    package_manifest.validate_bridge(result)
    assert migration._source_semantic_profile_matches_rows(
        graph["payload"]["source_semantic_profile"], rows
    )


@pytest.mark.parametrize("refuse_projection", [False, True])
def test_migrate_carries_required_documentary_binding_before_graph_commitments(
    tmp_path, monkeypatch, refuse_projection,
):
    from verifier.runtime import namespace_admission, package_manifest
    from verifier.runtime.namespace_contracts import requirements_for
    from verifier.runtime.tier_zero_reasoning.integration import RootReasonSelection

    owner, kind = "vstd-agent", "FINBOT"
    contract = next(row for row in requirements_for(namespace_registry(), (kind,)) if row["kind"] == kind)
    coordinate = contract["id"]
    binding = {
        "reason": "reasons.vstd:reviewed-absence; fulfillment NOT_ESTABLISHED.",
        "evidence": [{"path": "src/verifier/domains/agent.py", "sha256": migration.bytes_digest(
            b"def synthetic():\n    return 1\n",
        )}],
        "declaration": dict.fromkeys(contract["declaration_fields"], "NOT_ESTABLISHED"),
    }
    prior, _, _ = _profile_order_fixture(tmp_path, monkeypatch, retained_binding=(coordinate, binding))
    old_registry = deepcopy(prior)
    reason = {"object_id": owner, "coordinate": coordinate, "decision": "REQUIRED",
              "reason_id": "exact-numbered-reason"}
    selection = RootReasonSelection(
        {"sha256": namespace_admission._DOCUMENTARY_REQUIRED_REASON_EPOCH}, {}, _DIGEST, (), (reason,),
    )

    def compile_without_binding(root, rows, observed, registry):
        rows[owner]["obligations"].pop(coordinate, None)
        return selection

    def checked_projection(manifest, represented, selected, observed, context, consequence):
        row = next(row for row in manifest["objects"] if row["object_id"] == owner)
        assert represented == frozenset({"vstd-package-graph"})
        assert selected is selection
        assert row["obligations"][coordinate] == binding
        return (() if refuse_projection else (reason,)), {}

    monkeypatch.setattr(migration, "_apply_documented_obligation_bindings", compile_without_binding)
    monkeypatch.setattr(namespace_admission, "_DOCUMENTARY_REQUIRED_ROLES", {(owner, kind): _DIGEST})
    monkeypatch.setattr(namespace_admission, "_checked_documentary_required_projection", checked_projection)
    (tmp_path / "objects.vstd").touch()
    if refuse_projection:
        with pytest.raises(ValueError, match="PACKAGE_MIGRATION_DOCUMENTARY_REQUIRED_BINDING_SCOPE_DIFFERS"):
            migration.migrate(tmp_path, prior, select_source_semantic_profile=True)
        assert prior == old_registry
        return

    migrated = migration.migrate(tmp_path, prior, select_source_semantic_profile=True)
    rows = {row["object_id"]: row for row in migrated["namespace"]["objects"]}
    assert rows[owner]["obligations"][coordinate] == binding
    profile = rows["vstd-package-graph"]["payload"]["source_semantic_profile"]
    assert migration._source_semantic_profile_matches_rows(profile, list(rows.values()))
    package_manifest.validate_bridge(migrated)
    assert prior == old_registry


def test_migrate_refuses_incomplete_input_profile_before_resealing(tmp_path, monkeypatch):
    previous, observed, path = _profile_order_fixture(tmp_path, monkeypatch)
    agent = next(row for row in previous["namespace"]["objects"] if row["object_id"] == "vstd-agent")
    agent["classification"]["FINBOT"] = {
        "status": "APPLIES", "reason": "An answer omitted from the prior profile.",
        "evidence": [{"path": path, "sha256": observed["census"]["files"][-1]["sha256"]}],
    }
    with pytest.raises(ValueError, match="PACKAGE_MIGRATION_SOURCE_SEMANTIC_PROFILE_DIFFERS"):
        migration.migrate(tmp_path, previous, select_source_semantic_profile=True)


def test_migrate_refuses_changed_profiled_source_before_resealing(tmp_path, monkeypatch):
    previous, _, _ = _profile_order_fixture(tmp_path, monkeypatch)
    graph = next(row for row in previous["namespace"]["objects"] if row["object_id"] == "vstd-package-graph")
    path = graph["payload"]["source_semantic_profile"]["records"][0].split("\t", 1)[0]
    (tmp_path / path).write_text("def synthetic():\n    return 2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="PACKAGE_MIGRATION_SOURCE_SEMANTICS_CHANGED"):
        migration.migrate(tmp_path, previous, select_source_semantic_profile=True)


def test_source_profile_detects_objects_manifest_self_reference_after_change(tmp_path):
    target = tmp_path / "objects.vstd"
    target.write_bytes(b"first manifest bytes")
    rows = {
        "vstd-owner-a": _row("vstd-owner-a", "VERIFIER", ["objects.vstd"]),
        "vstd-package-graph": {
            "object_id": "vstd-package-graph", "kind": "GRAPH", "specializations": [],
            "payload": {}, "operands": {}, "surfaces": [], "reason": "Graph.",
            "classification": {}, "obligations": {},
        },
    }
    rows["vstd-package-graph"]["payload"]["source_semantic_profile"] = migration.source_semantic_profile(tmp_path, rows)
    document = {"namespace": {"objects": list(rows.values())}}
    migration._validate_source_semantic_refresh(tmp_path, document)
    target.write_bytes(b"changed manifest bytes")
    with pytest.raises(ValueError, match="PACKAGE_MIGRATION_SOURCE_SEMANTICS_CHANGED:objects.vstd"):
        migration._validate_source_semantic_refresh(tmp_path, document)


def _write(root: Path, path: str, text: str) -> None:
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text, encoding="utf-8")


def _row(object_id: str, kind: str, paths: list[str]) -> dict:
    return {
        "object_id": object_id,
        "kind": kind,
        "specializations": [],
        "payload": {},
        "operands": {},
        "surfaces": ["file:" + path for path in paths],
        "reason": "Synthetic owner.",
        "classification": {
            "POLICY": {
                "status": "APPLIES",
                "reason": "Reviewed policy role.",
                "evidence": [{"path": path, "sha256": _DIGEST} for path in paths],
            },
            "ASSET": {
                "status": "DOES_NOT_APPLY",
                "reason": "Reviewed refutation.",
                "evidence": [{"path": paths[0], "sha256": _DIGEST}],
            },
            "MARKET": {"status": "UNRESOLVED", "reason": "Open.", "evidence": []},
        },
        "obligations": {
            "POLICY-0.1-scope": {
                "reason": "Reviewed scope.",
                "evidence": [{"path": paths[0], "sha256": _DIGEST}],
                "declaration": {"scope": "Authored scope text."},
            },
            "POLICY-0.2-other": {
                "reason": "",
                "evidence": [],
                "declaration": {"other": ""},
            },
        },
    }


def _document(root: Path) -> dict:
    _write(root, "a.py", "def a():\n    return 1\n")
    _write(root, "b.py", "def b():\n    return 2\n")
    rows = {
        "vstd-owner-a": _row("vstd-owner-a", "VERIFIER", ["a.py"]),
        "vstd-owner-b": _row("vstd-owner-b", "VERIFIER", ["b.py"]),
        "vstd-package-graph": {
            "object_id": "vstd-package-graph",
            "kind": "GRAPH",
            "specializations": [],
            "payload": {},
            "operands": {},
            "surfaces": [],
            "reason": "Graph.",
            "classification": {},
            "obligations": {},
        },
    }
    rows["vstd-package-graph"]["payload"]["source_semantic_profile"] = (
        migration.source_semantic_profile(root, rows)
    )
    return {"namespace": {"objects": list(rows.values())}}


def _deltas(root: Path, document: dict) -> list[dict]:
    from verifier.runtime import package_manifest_refresh as refresh

    profile = next(
        row["payload"]["source_semantic_profile"]
        for row in document["namespace"]["objects"]
        if row["object_id"] == "vstd-package-graph"
    )
    return refresh._source_semantic_deltas(root, profile)


def _by_id(document: dict) -> dict:
    return {row["object_id"]: row for row in document["namespace"]["objects"]}


def _incomplete_topology_document(tmp_path):
    document = _document(tmp_path)
    owner = _by_id(document)["vstd-owner-a"]
    owner["obligations"]["POLICY-0.3-recovered"] = {
        "reason": "Prior bounded answer.",
        "evidence": [{"path": "a.py", "sha256": _DIGEST}],
        "declaration": {"scope": "NOT_ESTABLISHED"},
    }
    return document


def _topology_bytes(document):
    from verifier.runtime.tier_zero_profile import canonical_bytes

    return canonical_bytes(document) + b"\n"


def test_predecessor_topology_reconstruction_is_pure_and_preserves_identities(tmp_path, monkeypatch):
    document = _incomplete_topology_document(tmp_path)
    raw = _topology_bytes(document)
    before = deepcopy(document)
    prior_profile = _by_id(document)["vstd-package-graph"]["payload"]["source_semantic_profile"]
    expected = migration.bytes_digest(raw)
    monkeypatch.setattr(Path, "read_bytes", lambda self: pytest.fail("pure reconstruction read a file"))

    result = migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest=expected)

    assert document == before
    assert result["status"] == "TOPOLOGY_RECONSTRUCTION_DIAGNOSTIC"
    assert result["authorization"] == "NOT_ESTABLISHED"
    assert result["before_digest"] == expected
    assert result["prior_profile_digest"] == prior_profile["digest"]
    assert result["additions"] == [{
        "path": "a.py", "object_id": "vstd-owner-a", "scope": "obligations",
        "answer": "POLICY-0.3-recovered",
    }]
    profile = result["reconstructed_profile"]
    assert migration._source_semantic_profile_matches_rows(profile, document["namespace"]["objects"])
    before_identities = {r.split("\t")[0]: r.split("\t")[1:3] for r in prior_profile["records"]}
    after_identities = {r.split("\t")[0]: r.split("\t")[1:3] for r in profile["records"]}
    assert before_identities == after_identities
    assert result == migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest=expected)


def test_predecessor_topology_refuses_substituted_or_noncanonical_input(tmp_path):
    raw = _topology_bytes(_incomplete_topology_document(tmp_path))
    with pytest.raises(ValueError, match="PREDECESSOR_DIGEST"):
        migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest="sha256:" + "0" * 64)
    noncanonical = raw.rstrip(b"\n")
    with pytest.raises(ValueError):
        migration.reconstruct_predecessor_profile_topology(
            noncanonical, expected_before_digest=migration.bytes_digest(noncanonical)
        )
    duplicate = b'{"namespace":{},"namespace":{}}\n'
    with pytest.raises(ValueError):
        migration.reconstruct_predecessor_profile_topology(
            duplicate, expected_before_digest=migration.bytes_digest(duplicate)
        )


def test_predecessor_topology_refuses_missing_identity_and_duplicate_evidence(tmp_path):
    document = _incomplete_topology_document(tmp_path)
    binding = _by_id(document)["vstd-owner-a"]["obligations"]["POLICY-0.3-recovered"]
    binding["evidence"][0]["path"] = "not-profiled.py"
    raw = _topology_bytes(document)
    with pytest.raises(ValueError, match="UNPROFILED"):
        migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest=migration.bytes_digest(raw))
    binding["evidence"][0]["path"] = "a.py"
    binding["evidence"].append(deepcopy(binding["evidence"][0]))
    raw = _topology_bytes(document)
    with pytest.raises(ValueError, match="EVIDENCE"):
        migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest=migration.bytes_digest(raw))


def test_predecessor_topology_refuses_duplicate_objects_and_profile_records(tmp_path):
    document = _incomplete_topology_document(tmp_path)
    document["namespace"]["objects"].append(deepcopy(document["namespace"]["objects"][0]))
    raw = _topology_bytes(document)
    with pytest.raises(ValueError, match="OBJECT"):
        migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest=migration.bytes_digest(raw))
    document["namespace"]["objects"].pop()
    profile = _by_id(document)["vstd-package-graph"]["payload"]["source_semantic_profile"]
    profile["records"].append(profile["records"][0])
    profile["digest"] = migration.value_digest({k: v for k, v in profile.items() if k != "digest"})
    raw = _topology_bytes(document)
    with pytest.raises(ValueError, match="PROFILE"):
        migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest=migration.bytes_digest(raw))


def test_predecessor_topology_refuses_duplicate_profile_bindings(tmp_path):
    from verifier.runtime.tier_zero_profile import canonical_bytes

    document = _incomplete_topology_document(tmp_path)
    profile = _by_id(document)["vstd-package-graph"]["payload"]["source_semantic_profile"]
    binding_sets = [json.loads(item) for item in profile["binding_sets"]]
    binding_sets[0].append(deepcopy(binding_sets[0][0]))
    ordered = sorted((migration.value_digest(item), canonical_bytes(item).decode("utf-8"), index)
                     for index, item in enumerate(binding_sets))
    remap = {old_index: new_index for new_index, (_, _, old_index) in enumerate(ordered)}
    profile["binding_sets"] = [encoded for _, encoded, _ in ordered]
    for index, record in enumerate(profile["records"]):
        parts = record.split("\t")
        parts[3] = str(remap[int(parts[3])])
        profile["records"][index] = "\t".join(parts)
    profile["digest"] = migration.value_digest({k: v for k, v in profile.items() if k != "digest"})
    raw = _topology_bytes(document)
    with pytest.raises(ValueError, match="DUPLICATED_BINDING"):
        migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest=migration.bytes_digest(raw))


def test_predecessor_topology_refuses_malformed_evidence_digest(tmp_path):
    document = _incomplete_topology_document(tmp_path)
    _by_id(document)["vstd-owner-a"]["obligations"]["POLICY-0.3-recovered"]["evidence"][0]["sha256"] = "not-a-digest"
    raw = _topology_bytes(document)
    with pytest.raises(ValueError, match="EVIDENCE"):
        migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest=migration.bytes_digest(raw))


@pytest.mark.parametrize("path", [
    pytest.param("./a.py", id="leading-dot"),
    pytest.param("nested//a.py", id="empty-segment"),
    pytest.param(":/".join(("C", "escape.py")), id="drive-form"),
    pytest.param("a/./file.py", id="dot-segment"),
    pytest.param("a/", id="trailing-separator"),
    pytest.param("/absolute.py", id="absolute"),
    pytest.param("dir\\file.py", id="backslash"),
    pytest.param("a:stream.py", id="colon"),
    pytest.param("a.py\x00", id="nul"),
    pytest.param("a.py\x7f", id="delete-control"),
])
def test_predecessor_topology_refuses_noncanonical_profile_paths(tmp_path, path):
    document = _document(tmp_path)
    owner = _by_id(document)["vstd-owner-a"]
    for name in ("classification", "obligations"):
        for answer in owner[name].values():
            for reference in answer["evidence"]:
                if reference["path"] == "a.py":
                    reference["path"] = path
    profile = _by_id(document)["vstd-package-graph"]["payload"]["source_semantic_profile"]
    records = []
    for record in profile["records"]:
        parts = record.split("\t")
        if parts[0] == "a.py":
            parts[0] = path
        records.append("\t".join(parts))
    profile["records"] = sorted(records)
    profile["digest"] = migration.value_digest({key: value for key, value in profile.items() if key != "digest"})
    from verifier.runtime import package_instance_evidence, package_manifest_refresh
    with pytest.raises(package_manifest_refresh.ManifestRefreshError, match="SEMANTIC_PROFILE_INVALID"):
        package_manifest_refresh._require_semantic_profile_coverage(document)
    with pytest.raises(ValueError, match="SOURCE_SEMANTIC_PROFILE_INVALID"):
        package_instance_evidence._source_semantic_profile(profile)
    raw = _topology_bytes(document)
    with pytest.raises(ValueError, match="PACKAGE_PREDECESSOR_PROFILE_PATH_INVALID"):
        migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest=migration.bytes_digest(raw))


def test_all_semantic_profile_readers_accept_valid_relative_paths(tmp_path):
    from verifier.runtime import package_instance_evidence, package_manifest_refresh
    document = _document(tmp_path)
    profile = _by_id(document)["vstd-package-graph"]["payload"]["source_semantic_profile"]
    assert package_instance_evidence._source_semantic_profile(profile) == profile
    package_manifest_refresh._require_semantic_profile_coverage(document)
    raw = _topology_bytes(document)
    result = migration.reconstruct_predecessor_profile_topology(
        raw, expected_before_digest=migration.bytes_digest(raw)
    )
    assert result["authorization"] == "NOT_ESTABLISHED"


@pytest.mark.parametrize("path", [
    pytest.param("", id="empty"),
    pytest.param(".", id="dot"),
    pytest.param("../a.py", id="parent"),
    pytest.param("nested\\a.py", id="backslash"),
    pytest.param("a.py\x00", id="nul"),
])
def test_predecessor_topology_refuses_malformed_evidence_paths(tmp_path, path):
    document = _incomplete_topology_document(tmp_path)
    _by_id(document)["vstd-owner-a"]["obligations"]["POLICY-0.3-recovered"]["evidence"][0]["path"] = path
    raw = _topology_bytes(document)
    with pytest.raises(ValueError):
        migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest=migration.bytes_digest(raw))


def test_predecessor_topology_refuses_resigned_identity_substitution(tmp_path):
    document = _incomplete_topology_document(tmp_path)
    raw = _topology_bytes(document)
    expected = migration.bytes_digest(raw)
    profile = _by_id(document)["vstd-package-graph"]["payload"]["source_semantic_profile"]
    parts = profile["records"][0].split("\t")
    parts[2] = "sha256:" + "0" * 64
    profile["records"][0] = "\t".join(parts)
    profile["digest"] = migration.value_digest({k: v for k, v in profile.items() if k != "digest"})
    substituted = _topology_bytes(document)
    with pytest.raises(ValueError, match="PREDECESSOR_DIGEST"):
        migration.reconstruct_predecessor_profile_topology(substituted, expected_before_digest=expected)


def test_predecessor_topology_already_complete_is_unchanged(tmp_path):
    document = _document(tmp_path)
    raw = _topology_bytes(document)
    profile = _by_id(document)["vstd-package-graph"]["payload"]["source_semantic_profile"]
    result = migration.reconstruct_predecessor_profile_topology(raw, expected_before_digest=migration.bytes_digest(raw))
    assert result["additions"] == []
    assert result["reconstructed_profile"] == profile


def test_unchanged_sources_reopen_nothing(tmp_path):
    document = _document(tmp_path)
    reopened, gaps = migration.reopen_changed_source_answers(tmp_path, document, [])
    assert reopened == document
    assert gaps == []


def test_changed_source_reopens_only_the_answers_bound_to_it(tmp_path):
    document = _document(tmp_path)
    original = deepcopy(document)
    _write(tmp_path, "a.py", "def a():\n    return 99\n")

    deltas = _deltas(tmp_path, document)
    reopened, gaps = migration.reopen_changed_source_answers(
        tmp_path, document, deltas
    )

    assert document == original
    rows = _by_id(reopened)
    a, b = rows["vstd-owner-a"], rows["vstd-owner-b"]
    assert b == _by_id(original)["vstd-owner-b"]
    assert a["classification"]["POLICY"]["status"] == "UNRESOLVED"
    assert a["classification"]["POLICY"]["evidence"] == []
    assert "a.py" in a["classification"]["POLICY"]["reason"]
    assert a["classification"]["ASSET"]["status"] == "UNRESOLVED"
    # An open question stays exactly as it was.
    assert a["classification"]["MARKET"] == original_row(original, "vstd-owner-a")[
        "classification"
    ]["MARKET"]
    scope = a["obligations"]["POLICY-0.1-scope"]
    assert scope == {"reason": "", "evidence": [], "declaration": {"scope": ""}}
    assert a["obligations"]["POLICY-0.2-other"] == original_row(
        original, "vstd-owner-a"
    )["obligations"]["POLICY-0.2-other"]
    assert gaps == [
        {
            "stage": "source_semantics",
            "gap": "SOURCE_SEMANTICS_CHANGED",
            "path": "a.py",
            "object_id": "vstd-owner-a",
            "classifications": ["ASSET", "POLICY"],
            "obligations": ["POLICY-0.1-scope"],
        }
    ]


def original_row(document: dict, object_id: str) -> dict:
    return _by_id(document)[object_id]


def test_the_profile_is_regenerated_over_the_remaining_answers(tmp_path):
    document = _document(tmp_path)
    _write(tmp_path, "a.py", "def a():\n    return 99\n")
    deltas = _deltas(tmp_path, document)
    reopened, _ = migration.reopen_changed_source_answers(tmp_path, document, deltas)

    profile = _by_id(reopened)["vstd-package-graph"]["payload"][
        "source_semantic_profile"
    ]
    assert [record.split("\t")[0] for record in profile["records"]] == ["b.py"]
    # The reopened document now passes the strict refusal it would otherwise hit.
    migration._validate_source_semantic_refresh(tmp_path, reopened)
    with pytest.raises(ValueError, match="SOURCE_SEMANTICS_CHANGED:a.py"):
        migration._validate_source_semantic_refresh(tmp_path, document)


def test_a_deleted_source_reopens_its_answers_too(tmp_path):
    document = _document(tmp_path)
    (tmp_path / "b.py").unlink()
    deltas = _deltas(tmp_path, document)
    assert {delta["reason"] for delta in deltas} == {"SOURCE_UNAVAILABLE"}

    reopened, gaps = migration.reopen_changed_source_answers(
        tmp_path, document, deltas
    )
    assert _by_id(reopened)["vstd-owner-b"]["classification"]["POLICY"][
        "status"
    ] == "UNRESOLVED"
    assert [gap["path"] for gap in gaps] == ["b.py"]


def test_a_comment_only_edit_changes_no_semantics_and_reopens_nothing(tmp_path):
    document = _document(tmp_path)
    _write(tmp_path, "a.py", "# a note\ndef a():\n    return 1\n")
    assert _deltas(tmp_path, document) == []


def test_new_source_digest_alone_does_not_prove_semantic_rereview(tmp_path):
    document = _document(tmp_path)
    previous = _by_id(deepcopy(document))
    _write(tmp_path, "a.py", "def a():\n    return 99\n")
    deltas = _deltas(tmp_path, document)
    rows = _by_id(deepcopy(document))
    owner = rows["vstd-owner-a"]
    current_digest = migration.bytes_digest((tmp_path / "a.py").read_bytes())
    owner["classification"]["POLICY"]["evidence"][0]["sha256"] = current_digest
    owner["obligations"]["POLICY-0.1-scope"]["evidence"][0]["sha256"] = current_digest

    gaps = migration._reopen_rows(rows, deltas, previous)

    assert owner["classification"]["POLICY"]["status"] == "UNRESOLVED"
    assert owner["obligations"]["POLICY-0.1-scope"] == {
        "reason": "", "evidence": [], "declaration": {"scope": ""},
    }
    assert "POLICY" in gaps[0]["classifications"]
    assert "POLICY-0.1-scope" in gaps[0]["obligations"]
    assert "readopted_classifications" not in gaps[0]
    assert "readopted_obligations" not in gaps[0]


def test_a_substantively_changed_answer_is_recorded_as_readopted(
    tmp_path,
):
    document = _document(tmp_path)
    previous = _by_id(deepcopy(document))
    _write(tmp_path, "a.py", "def a():\n    return 99\n")
    deltas = _deltas(tmp_path, document)
    rows = _by_id(deepcopy(document))
    owner = rows["vstd-owner-a"]
    fresh = [{"path": "a.py", "sha256": "sha256:" + "b" * 64}]
    # This exercises the existing changed-answer route, not independent review authority.
    owner["classification"]["POLICY"] = {
        "status": "APPLIES", "reason": "Changed policy role.", "evidence": fresh,
    }
    owner["obligations"]["POLICY-0.1-scope"] = {
        "reason": "Changed scope.",
        "evidence": fresh,
        "declaration": {"scope": "Authored scope text."},
    }

    gaps = migration._reopen_rows(rows, deltas, previous)

    assert owner["classification"]["POLICY"]["evidence"] == fresh
    assert owner["obligations"]["POLICY-0.1-scope"]["declaration"] == {
        "scope": "Authored scope text."
    }
    # The refutation nothing re-derived is still the inherited answer, so it reopens.
    assert owner["classification"]["ASSET"]["status"] == "UNRESOLVED"
    assert gaps == [
        {
            "stage": "source_semantics",
            "gap": "SOURCE_SEMANTICS_CHANGED",
            "path": "a.py",
            "object_id": "vstd-owner-a",
            "classifications": ["ASSET"],
            "obligations": [],
            "readopted_classifications": ["POLICY"],
            "readopted_obligations": ["POLICY-0.1-scope"],
        }
    ]


def test_reopening_comparison_preserves_path_order_and_other_fields():
    before = {"reason": "Original.", "evidence": [
        {"path": "a.py", "sha256": _DIGEST},
        {"path": "b.py", "sha256": _DIGEST},
    ], "declaration": {"scope": "Original."}}
    updated = deepcopy(before)
    updated["evidence"][0]["sha256"] = "sha256:" + "b" * 64
    assert not migration._answer_changed_beyond_evidence_digests(before, updated)
    reordered = deepcopy(updated)
    reordered["evidence"].reverse()
    assert migration._answer_changed_beyond_evidence_digests(before, reordered)
    changed_path = deepcopy(updated)
    changed_path["evidence"][0]["path"] = "other.py"
    assert migration._answer_changed_beyond_evidence_digests(before, changed_path)
    changed_field = deepcopy(updated)
    changed_field["declaration"]["scope"] = "Changed."
    assert migration._answer_changed_beyond_evidence_digests(before, changed_field)
    malformed = deepcopy(changed_field)
    del malformed["evidence"][0]["sha256"]
    assert not migration._answer_changed_beyond_evidence_digests(before, malformed)


@pytest.mark.parametrize("mutation", ["blank-path", "invalid-digest", "duplicate-path", "extra-field"])
def test_malformed_evidence_never_demonstrates_a_changed_answer(mutation):
    before = {"reason": "Original.", "evidence": [{"path": "a.py", "sha256": _DIGEST}]}
    changed = deepcopy(before)
    changed["reason"] = "Different."
    if mutation == "blank-path":
        changed["evidence"][0]["path"] = " "
    elif mutation == "invalid-digest":
        changed["evidence"][0]["sha256"] = "not-a-digest"
    elif mutation == "duplicate-path":
        changed["evidence"].append(deepcopy(changed["evidence"][0]))
    else:
        changed["evidence"][0]["extra"] = "not allowed"
    assert not migration._answer_changed_beyond_evidence_digests(before, changed)


def test_an_inherited_answer_is_reopened_even_when_previous_rows_are_supplied(tmp_path):
    document = _document(tmp_path)
    previous = _by_id(deepcopy(document))
    _write(tmp_path, "a.py", "def a():\n    return 99\n")
    deltas = _deltas(tmp_path, document)
    rows = _by_id(deepcopy(document))

    gaps = migration._reopen_rows(rows, deltas, previous)

    owner = rows["vstd-owner-a"]
    assert owner["classification"]["POLICY"]["status"] == "UNRESOLVED"
    assert owner["obligations"]["POLICY-0.1-scope"]["evidence"] == []
    assert gaps[0]["classifications"] == ["ASSET", "POLICY"]
    assert gaps[0]["obligations"] == ["POLICY-0.1-scope"]
    assert "readopted_classifications" not in gaps[0]
    assert "readopted_obligations" not in gaps[0]
