"""Predecessor-bound source-profile diagnostic; no publication authority.

Terminology: application programming interface (API); abstract syntax tree (AST);
command-line interface (CLI);
Supply Chain Integrity, Transparency, and Trust (SCITT); software development kit (SDK).
"""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

import pytest

import verifier.runtime as runtime_package
from verifier.runtime import package_manifest_migration as migration
from verifier.runtime import package_source_profile_pending as codec
from test_package_source_answer_reopening import _incomplete_topology_document, _topology_bytes

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "src/verifier/runtime/package_source_profile_pending.py"
assert Path(codec.__file__).resolve() == PATH


@pytest.fixture
def selected(tmp_path):
    document = _incomplete_topology_document(tmp_path)
    before = _topology_bytes(document)
    digest = migration.bytes_digest(before)
    candidate = codec.construct_pending_diagnostic(before, expected_before_digest=digest)
    return document, before, digest, candidate


def _resign(candidate):
    pending = candidate["pending_associations"]
    pending["digest"] = migration.value_digest({k: v for k, v in pending.items() if k != "digest"})
    candidate["digest"] = migration.value_digest({k: v for k, v in candidate.items() if k != "digest"})


def test_exact_predecessor_reconstruction_preserves_unknown_without_authority(selected):
    document, before, digest, candidate = selected
    first = codec.inspect_pending_diagnostic(candidate, before=before, expected_before_digest=digest)
    assert first["status"] == "UNKNOWN" and first["authorization"] == "NOT_ESTABLISHED"
    assert "expanded_profile" not in first and "pending_associations" not in first
    assert all(type(value) in (str, int) for value in first.values())
    assert first["pending_count"] == 1
    assert migration._source_semantic_profile_matches_rows(codec._decode_indexed_profile(candidate["indexed_profile"]), document["namespace"]["objects"])
    assert codec._encode_indexed_profile(codec._decode_indexed_profile(candidate["indexed_profile"])) == candidate["indexed_profile"]
    assert migration.bytes_digest(before) == digest


@pytest.mark.parametrize("change", ["omit", "drop_all", "relabel", "add", "wrong_before", "substitute_identity"])
def test_resigning_does_not_authorize_changed_pending_map(selected, change):
    _, before, digest, candidate = selected
    candidate = deepcopy(candidate)
    pending = candidate["pending_associations"]
    if change == "omit":
        pending["records"].pop()
    elif change == "drop_all":
        pending["records"] = []
        pending["binding_sets"] = []
        pending["association_count"] = 0
    elif change == "relabel":
        pending["association_state"] = "REVIEWED"
    elif change == "add":
        pending["records"].append(pending["records"][-1])
    elif change == "wrong_before":
        digest = "sha256:" + "0" * 64
    else:
        index = candidate["indexed_profile"]
        parts = index["records"][0].split("\t")
        parts[2] = "sha256:" + "0" * 64
        index["records"][0] = "\t".join(parts)
        index["digest"] = migration.value_digest({k: v for k, v in index.items() if k != "digest"})
    _resign(candidate)
    with pytest.raises(ValueError):
        codec.inspect_pending_diagnostic(candidate, before=before, expected_before_digest=digest)


@pytest.mark.parametrize("case", ["outer_extra", "pending_extra", "pending_count", "index_count", "before_size"])
def test_bounds_refuse_before_digest_allocation(selected, monkeypatch, case):
    _, before, digest, candidate = selected
    candidate = deepcopy(candidate)
    if case == "outer_extra":
        candidate["unexpected"] = "x" * 2_000_000
    elif case == "pending_extra":
        candidate["pending_associations"]["unexpected"] = "x" * 2_000_000
    elif case == "pending_count":
        candidate["pending_associations"]["records"] = ["x"] * (codec.MAX_ITEMS + 1)
    elif case == "index_count":
        candidate["indexed_profile"]["object_ids"] = ["x"] * (codec.MAX_ITEMS + 1)
    else:
        before = b"x" * (codec.tier_zero_manifest.MAX_PACKAGE_MANIFEST_BYTES + 1)
    monkeypatch.setattr(migration, "value_digest", lambda value: pytest.fail("digest ran before bounds"))
    with pytest.raises(ValueError):
        codec.inspect_pending_diagnostic(candidate, before=before, expected_before_digest=digest)


@pytest.mark.parametrize("path", [":/".join(("C", "escape.py")), "a//b", "a/./b", "a/../b", "a\\b", "a/\x01b"], ids=["drive", "double-slash", "dot", "parent", "backslash", "control"])
def test_writer_refuses_noncanonical_path_without_normalizing(selected, path):
    _, before, digest, _ = selected
    result = migration.reconstruct_predecessor_profile_topology(before, expected_before_digest=digest)
    profile = result["reconstructed_profile"]
    parts = profile["records"][0].split("\t")
    parts[0] = path
    profile["records"][0] = "\t".join(parts)
    profile["records"].sort()
    profile["digest"] = migration.value_digest({k: v for k, v in profile.items() if k != "digest"})
    with pytest.raises(ValueError):
        codec._encode_indexed_profile(profile)


def test_expansion_amplification_refused_before_materializing(selected):
    _, _, _, candidate = selected
    index = deepcopy(candidate["indexed_profile"])
    index["object_ids"] = ["object-" + str(i).zfill(4) for i in range(3000)]
    index["classification_ids"] = ["z" * codec.MAX_SYMBOL_CHARS]
    index["obligation_ids"] = []
    index["binding_sets"] = [migration.canonical_bytes([[i, [0], []] for i in range(3000)]).decode("utf-8")]
    index["digest"] = migration.value_digest({k: v for k, v in index.items() if k != "digest"})
    with pytest.raises(ValueError, match="SOURCE_PROFILE_EXPANSION_BOUND"):
        codec._decode_indexed_profile(index)


def test_restart_rederives_from_supplied_before_and_still_has_no_authority(selected, tmp_path):
    _, before, digest, candidate = selected
    before_path, candidate_path = tmp_path / "before.json", tmp_path / "candidate.json"
    before_path.write_bytes(before)
    candidate_path.write_text(json.dumps(candidate), encoding="utf-8")
    child = """import json, sys
from pathlib import Path
root = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root / 'src'))
if len(sys.argv) > 5: sys.path.insert(0, sys.argv[5])
from verifier.runtime import package_source_profile_pending as codec
assert Path(codec.__file__).resolve() == root / 'src/verifier/runtime/package_source_profile_pending.py', 'SELECTED_CODEC_ORIGIN_DIFFERS'
with open(sys.argv[2], 'rb') as source: before = source.read()
with open(sys.argv[3], encoding='utf-8') as source: selected = json.load(source)
result = codec.inspect_pending_diagnostic(selected, before=before, expected_before_digest=sys.argv[4])
assert result['status'] == 'UNKNOWN' and result['authorization'] == 'NOT_ESTABLISHED'
"""
    command = [sys.executable, "-I", "-B", "-c", child, str(ROOT), str(before_path), str(candidate_path), digest]
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    wrong_src = tmp_path / "wrong" / "src"
    wrong_runtime = wrong_src / "verifier" / "runtime"
    wrong_runtime.mkdir(parents=True)
    (wrong_src / "verifier" / "__init__.py").write_text("")
    (wrong_runtime / "__init__.py").write_text("")
    (wrong_runtime / "package_source_profile_pending.py").write_text("")
    wrong_origin = subprocess.run(command + [str(wrong_src)], capture_output=True, text=True, timeout=30)
    assert wrong_origin.returncode != 0 and "SELECTED_CODEC_ORIGIN_DIFFERS" in wrong_origin.stderr
    candidate["digest"] = "sha256:" + "0" * 64
    candidate_path.write_text(json.dumps(candidate), encoding="utf-8")
    refused = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert refused.returncode != 0 and "SOURCE_PROFILE_DIAGNOSTIC_DIGEST_INVALID" in refused.stderr

@pytest.mark.parametrize("kind", ["schema", "digest", "duplicate_dictionary", "unsorted_dictionary", "unused_dictionary", "negative", "bool", "out_of_range", "duplicate_binding", "duplicate_index", "noncanonical_set", "reordered_sets", "added_set", "path_dot", "path_double_slash", "path_parent", "path_drive", "path_backslash"])
def test_noncanonical_index_encodings_are_refused(selected, kind):
    _, _, _, candidate = selected
    index = deepcopy(candidate["indexed_profile"])
    if kind == "schema":
        index["schema_version"] = "unrecognized"
    elif kind == "digest":
        index["digest"] = "sha256:" + "0" * 64
    elif kind == "duplicate_dictionary":
        index["object_ids"].append(index["object_ids"][-1])
    elif kind == "unsorted_dictionary":
        index["object_ids"][0], index["object_ids"][1] = index["object_ids"][1], index["object_ids"][0]
    elif kind == "unused_dictionary":
        index["object_ids"].append("zzzz-unused")
    elif kind in {"negative", "bool", "out_of_range", "duplicate_binding", "duplicate_index", "noncanonical_set"}:
        pos = next(i for i, value in enumerate(index["binding_sets"]) if json.loads(value))
        rows = json.loads(index["binding_sets"][pos])
        if kind == "negative":
            rows[0][0] = -1
        elif kind == "bool":
            rows[0][0] = True
        elif kind == "out_of_range":
            rows[0][0] = len(index["object_ids"])
        elif kind == "duplicate_binding":
            rows.append(rows[0])
        elif kind == "duplicate_index":
            row = next(row for row in rows if row[1] or row[2])
            part = 1 if row[1] else 2
            row[part].append(row[part][-1])
        if kind == "noncanonical_set":
            index["binding_sets"][pos] = " " + index["binding_sets"][pos]
        else:
            index["binding_sets"][pos] = migration.canonical_bytes(rows).decode("utf-8")
    elif kind == "reordered_sets":
        index["binding_sets"][0], index["binding_sets"][1] = index["binding_sets"][1], index["binding_sets"][0]
    elif kind == "added_set":
        index["binding_sets"].append(index["binding_sets"][0])
    else:
        path, semantic_kind, semantic_digest, number = index["records"][0].split("\t")
        path = {"path_dot": "a/./b", "path_double_slash": "a//b", "path_parent": "a/../b", "path_drive": "C:/b", "path_backslash": "a\\b"}[kind]
        index["records"][0] = "\t".join((path, semantic_kind, semantic_digest, number))
    if kind != "digest":
        index["digest"] = migration.value_digest({key: value for key, value in index.items() if key != "digest"})
    with pytest.raises(ValueError):
        codec._decode_indexed_profile(index)


def test_changed_source_and_pending_association_remain_distinct(selected, tmp_path):
    from verifier.runtime import package_manifest_refresh as refresh
    _, before, digest, candidate = selected
    result = codec.inspect_pending_diagnostic(candidate, before=before, expected_before_digest=digest)
    (tmp_path / "a.py").write_text("def a():\n    return 99\n", encoding="utf-8")
    profile = codec._decode_indexed_profile(candidate["indexed_profile"])
    deltas = refresh._source_semantic_deltas(tmp_path, profile)
    assert any(row["path"] == "a.py" and row["reason"] == "SOURCE_SEMANTICS_CHANGED" for row in deltas)
    assert result["pending_count"] == 1
    assert result["status"] == "UNKNOWN" and result["authorization"] == "NOT_ESTABLISHED"


def test_existing_v1_reader_keeps_legacy_schema_and_refuses_diagnostic(selected):
    document, _, _, candidate = selected
    graph = next(row for row in document["namespace"]["objects"] if row["object_id"] == "vstd-package-graph")
    legacy = graph["payload"]["source_semantic_profile"]
    assert migration._validated_source_semantic_profile(legacy) == legacy
    with pytest.raises(ValueError, match="PACKAGE_GRAPH_SOURCE_SEMANTIC_PROFILE_INVALID"):
        migration._validated_source_semantic_profile(candidate)


def test_pending_set_digest_collision_is_refused(selected, monkeypatch):
    _, before, digest, candidate = selected
    result = migration.reconstruct_predecessor_profile_topology(before, expected_before_digest=digest)
    result["additions"] = [
        {"path": "a.py", "object_id": "vstd-owner-a", "scope": "classifications", "answer": "POLICY"},
        {"path": "b.py", "object_id": "vstd-owner-b", "scope": "classifications", "answer": "ASSET"},
    ]
    monkeypatch.setattr(migration, "bytes_digest", lambda value: "sha256:" + "0" * 64)
    with pytest.raises(ValueError, match="SOURCE_PROFILE_PENDING_DIGEST_COLLISION"):
        codec._pending_associations(result, candidate["indexed_profile"])


def _carry_fixture() -> tuple[object, dict, dict, list]:
    from verifier.core.namespace import NamespaceObject
    from verifier.runtime import namespace_manifest, package_manifest, package_source_profile_carry as carry
    from verifier.runtime.namespace_contracts import namespace_registry, registry_document
    from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest
    evidence = [{"path": "a.py", "sha256": "sha256:" + "a" * 64}]
    bindings = [{"object_id": "subject", "classifications": ["OBJECT"], "obligations": []}]
    body = {"schema_version": "verifier-source-semantic-review-profile-1", "reason": "Recorded fixture baseline.",
            "binding_sets": [canonical_bytes(bindings).decode()],
            "records": ["a.py\tbyte-exact\tsha256:" + "a" * 64 + "\t0"]}
    profile = {**body, "digest": value_digest(body)}
    retained = [{"object_id": "subject", "object_kind": "OBJECT", "role": "subject", "edges": {}},
                {"object_id": "vstd-package-graph", "object_kind": "GRAPH", "role": "graph", "edges": {"members": ["subject"]}}]
    rows = [{"object_id": "subject", "kind": "OBJECT", "specializations": [],
             "payload": {"representation_role": "subject"}, "operands": {}, "surfaces": ["file:a.py"], "reason": "Fixture subject.",
             "classification": {"OBJECT": {"status": "APPLIES", "reason": "Recorded object.", "evidence": deepcopy(evidence)}},
             "obligations": {"POLICY-0.3-recovered": {"reason": "Prior bounded answer.", "evidence": deepcopy(evidence), "declaration": {"scope": "NOT_ESTABLISHED"}}}},
            {"object_id": "vstd-package-graph", "kind": "GRAPH", "specializations": [],
             "payload": {"representation_role": "graph", "element_kind": "OBJECT", "source_semantic_profile": profile},
             "operands": {"members": ["subject"]}, "surfaces": [], "reason": "Fixture graph.", "classification": {}, "obligations": {}}]
    graph = rows[1]
    old_graph = NamespaceObject.create("vstd-package-graph", "GRAPH", {"representation_role": "graph", "element_kind": "OBJECT"}, graph["operands"])
    current_graph = NamespaceObject.create(graph["object_id"], graph["kind"], graph["payload"], graph["operands"])
    document = {"schema_version": package_manifest.PACKAGE_REPRESENTATION_SCHEMA,
                "repository": {"remote": "https://github.com/TimeLordRaps/verifier.git", "revision": "1" * 40, "source_root": "."},
                "objects": retained,
                "namespace": {"schema_version": namespace_manifest.SCHEMA,
                              "registry_digest": registry_document(namespace_registry())["digest"], "extensions": [], "objects": rows},
                "representation_updates": [{"object_id": graph["object_id"], "retained_object_digest": old_graph.digest,
                                            "current_object_digest": current_graph.digest, "reason": "Fixture current graph.", "evidence": deepcopy(evidence)}]}
    package_manifest.validate_bridge(document)
    return carry, document, profile, rows


def test_carry_profile_exact_gap_preserves_baseline_and_unknown() -> None:
    carry, document, profile, rows = _carry_fixture()
    from verifier.runtime.tier_zero_profile import canonical_bytes
    untouched = canonical_bytes(rows)
    carried = carry.carry_profile(profile, rows, predecessor_digest="sha256:" + "b" * 64)
    assert carry.baseline_profile(carried) == profile
    assert carry._unpack(carried["pending"]) == [["a.py", "subject", "obligations", "POLICY-0.3-recovered"]]
    state = carry.inspect_profile(carried, rows)
    assert state["status"] == "UNKNOWN" and state["authorization"] == "NOT_ESTABLISHED"
    assert state["recorded_association_count"] == 1 and state["pending_association_count"] == 1
    assert canonical_bytes(rows) == untouched
    assert carry.carry_profile(carried, rows, predecessor_digest="sha256:" + "c" * 64) == carried
    with pytest.raises(ValueError, match="COVERAGE_DIFFERS"):
        carry.inspect_profile(profile, rows)
    with pytest.raises(ValueError):
        carry._source_semantic_profile(carried)


@pytest.mark.parametrize("case", ["missing", "duplicate", "recorded", "owner", "scope", "path", "claim", "profile", "remove_field"])
def test_carry_resealed_map_corruption_refuses(case: str) -> None:
    carry, _, profile, rows = _carry_fixture()
    from verifier.runtime.tier_zero_profile import value_digest
    value = carry.carry_profile(profile, rows, predecessor_digest="sha256:" + "b" * 64)
    value["pending"] = carry._unpack(value["pending"])
    value["recorded_profile"] = carry.baseline_profile(carry.carry_profile(profile, rows, predecessor_digest="sha256:" + "b" * 64))
    if case == "missing": value["pending"] = []
    elif case == "duplicate": value["pending"] *= 2
    elif case == "recorded": value["pending"] = [["a.py", "subject", "classifications", "OBJECT"]]
    elif case == "owner": value["pending"][0][1] = "other"
    elif case == "scope": value["pending"][0][2] = []
    elif case == "path": value["pending"][0][0] = ":/".join(("C", "outside.py"))
    elif case == "claim": value["authorization"] = "REVIEWED"
    elif case == "profile": value["recorded_profile"]["records"] = []
    else: value.pop("pending")
    if "pending" in value: value["pending"] = carry._pack(value["pending"])
    value["recorded_profile"] = carry._pack(value["recorded_profile"])
    value["digest"] = value_digest({k: v for k, v in value.items() if k != "digest"})
    with pytest.raises(ValueError):
        carry.inspect_profile(value, rows)


@pytest.mark.parametrize("case", ["trailing", "truncated", "oversized"])
def test_carry_compressed_transport_refuses_bad_stream(case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64
    import zlib
    carry, _, _, _ = _carry_fixture()
    raw = zlib.compress(b"[]")
    if case == "trailing": raw += b"extra"
    elif case == "truncated": raw = raw[:-1]
    else:
        monkeypatch.setattr(carry, "MAX_DECODED_BYTES", 8)
        raw = zlib.compress(b"[" + b"0," * 100 + b"0]")
    with pytest.raises(ValueError):
        carry._unpack(base64.b85encode(raw).decode())


@pytest.mark.parametrize("boundary", ["strict_json_loads", "canonical_bytes"])
def test_carry_compressed_recursion_errors_are_stable_refusal(boundary: str, monkeypatch: pytest.MonkeyPatch) -> None:
    carry, _, _, _ = _carry_fixture()
    encoded = carry._pack([])
    def exhausted(value: object) -> object:
        raise RecursionError("simulated provider recursion exhaustion")
    monkeypatch.setattr(carry, boundary, exhausted)
    with pytest.raises(ValueError, match="SOURCE_PROFILE_TRANSPORT_INVALID"):
        carry._unpack(encoded)


def test_carry_compressed_deep_profile_shape_is_refused() -> None:
    import base64
    import zlib
    from verifier.runtime.tier_zero_profile import value_digest
    carry, _, profile, rows = _carry_fixture()
    encoded = base64.b85encode(zlib.compress(b"[" * 2000 + b"0" + b"]" * 2000)).decode()
    value = carry.carry_profile(profile, rows, predecessor_digest="sha256:" + "b" * 64)
    value["pending"] = encoded
    value["digest"] = value_digest({key: item for key, item in value.items() if key != "digest"})
    with pytest.raises(ValueError):
        carry.validate_profile(value)


def test_carry_compressor_provider_change_refuses_exact_rederivation(monkeypatch: pytest.MonkeyPatch) -> None:
    import base64
    import zlib
    from verifier.runtime.tier_zero_profile import canonical_bytes
    carry, document, _, _ = _carry_fixture()
    before = canonical_bytes(document) + b"\n"
    after, _ = carry.adopt_document(before)
    monkeypatch.setattr(carry, "_pack", lambda value: base64.b85encode(zlib.compress(canonical_bytes(value), level=0)).decode())
    different, _ = carry.adopt_document(before)
    assert different != after
    with pytest.raises(ValueError, match="TRANSITION_DIFFERS"):
        carry.require_document_transition(before, after)


def test_carry_existing_diagnostic_codec_and_page_preserve_v2_pending() -> None:
    from verifier.runtime import package_manifest_migration as migration, package_source_profile_pending as codec
    from verifier.runtime import package_source_profile_pending_view as view
    from verifier.runtime.tier_zero_profile import canonical_bytes
    carry, document, _, _ = _carry_fixture()
    before = canonical_bytes(document) + b"\n"
    after, _ = carry.adopt_document(before)
    digest = migration.bytes_digest(after)
    projected = migration.reconstruct_predecessor_profile_topology(after, expected_before_digest=digest)
    legacy = migration.reconstruct_predecessor_profile_topology(before, expected_before_digest=migration.bytes_digest(before))
    assert projected["additions"] == legacy["additions"]
    assert projected["before_digest"] == digest and projected["authorization"] == "NOT_ESTABLISHED"
    diagnostic = codec.construct_pending_diagnostic(after, expected_before_digest=digest)
    state = codec.inspect_pending_diagnostic(diagnostic, before=after, expected_before_digest=digest)
    assert state["status"] == "UNKNOWN" and state["pending_count"] == 1
    page = view.pending_coordinate_page(after, expected_before_digest=digest, source_census_digest="sha256:" + "d" * 64, page_size=1)
    assert page["status"] == "UNKNOWN" and page["total"] == 1 and page["before_digest"] == digest


@pytest.mark.parametrize("case", ["reason", "evidence", "declaration", "omit", "new_answer"])
def test_carry_transition_preserves_full_pending_answer(case: str) -> None:
    carry, _, profile, rows = _carry_fixture()
    carried = carry.carry_profile(profile, rows, predecessor_digest="sha256:" + "b" * 64)
    changed = deepcopy(rows)
    answer = changed[0]["obligations"]["POLICY-0.3-recovered"]
    if case == "reason": answer["reason"] = "Different reason."
    elif case == "evidence": answer["evidence"][0]["sha256"] = "sha256:" + "c" * 64
    elif case == "declaration": answer["declaration"]["scope"] = "Reviewed scope."
    elif case == "omit": changed[0]["obligations"].clear()
    else: changed[0]["obligations"]["POLICY-0.4-added"] = deepcopy(answer)
    with pytest.raises(ValueError):
        carry.require_transition(carried, carried, rows, changed)


@pytest.mark.parametrize("compact", [False, True])
def test_carry_document_actual_bridge_and_exact_preservation(compact: bool) -> None:
    carry, document, profile, rows = _carry_fixture()
    from verifier.runtime import namespace_manifest, package_manifest
    from verifier.runtime.tier_zero_profile import canonical_bytes
    if compact:
        document["schema_version"] = package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
        document["namespace"] = namespace_manifest.compact_manifest(document["namespace"])
    before = canonical_bytes(document) + b"\n"
    after, state = carry.adopt_document(before)
    parsed = json.loads(after)
    package_manifest.validate_bridge(parsed)
    assert state["status"] == "UNKNOWN" and state["pending_association_count"] == 1
    carry.require_document_transition(before, after)
    assert carry.adopt_document(after)[0] == after
    actual = parsed["namespace"]["objects"][1]["payload"]["source_semantic_profile"]
    parsed["namespace"]["objects"][1]["payload"]["source_semantic_profile"] = profile
    parsed["representation_updates"][0]["current_object_digest"] = document["representation_updates"][0]["current_object_digest"]
    assert parsed == document
    assert carry.baseline_profile(actual) == profile
    changed = json.loads(after)
    changed["namespace"]["objects"][0]["reason"] += " Changed."
    with pytest.raises(ValueError, match="TRANSITION_DIFFERS"):
        carry.require_document_transition(before, canonical_bytes(changed) + b"\n")


def _carry_transaction_fixture(tmp_path: "Path", monkeypatch: pytest.MonkeyPatch) -> tuple[object, object, "Path", "Path"]:
    from verifier.runtime import package_manifest_refresh as refresh
    from verifier.runtime.tier_zero_profile import canonical_bytes
    carry, document, _, _ = _carry_fixture()
    root = tmp_path / "repository"
    root.mkdir()
    (root / "a.py").write_bytes(b"fixture\n")
    (root / "reasons.vstd").write_bytes(b"unparsed fixture ledger\n")
    (root / "objects.vstd").write_bytes(canonical_bytes(document) + b"\n")
    census = "sha256:" + "d" * 64
    monkeypatch.setattr(refresh, "_require_installed_source_match", lambda root: None)
    monkeypatch.setattr(refresh, "_source_coordinate", lambda root: (census, {}))
    monkeypatch.setattr(refresh.self_polish_estate, "_git_coordinate", lambda root: {
        "repository": document["repository"]["remote"], "revision": document["repository"]["revision"]})
    monkeypatch.setattr(refresh.package_manifest_migration, "_capture_source_inventory", lambda root: {
        "inventory": {"a.py": "sha256:" + "a" * 64}, "census_digest": census, "unavailable": None})
    return carry, refresh, root, tmp_path / "journal"


def test_carry_plan_publish_and_repeated_operation_preserve_unknown(tmp_path: "Path", monkeypatch: pytest.MonkeyPatch) -> None:
    carry, refresh, root, journal = _carry_transaction_fixture(tmp_path, monkeypatch)
    before = (root / "objects.vstd").read_bytes()
    ledger = (root / "reasons.vstd").read_bytes()
    check = refresh.carry_pending_manifest(root)
    assert check["operation_status"] == "CARRY_REQUIRED" and check["manifest_write_status"] == "NOT_WRITTEN"
    assert (root / "objects.vstd").read_bytes() == before
    actual = refresh.carry_pending_manifest(root, mode="auto", journal_root=journal)
    assert actual["status"] == "UNKNOWN" and actual["operation_status"] == "CARRIED"
    assert actual["manifest_write_status"] == "WRITTEN" and actual["source_freshness"] == "NOT_ESTABLISHED"
    after = (root / "objects.vstd").read_bytes()
    carry.require_document_transition(before, after)
    assert (root / "reasons.vstd").read_bytes() == ledger
    repeated = refresh.carry_pending_manifest(root, mode="auto", journal_root=journal)
    assert repeated["operation_status"] == "ALREADY_CARRIED" and repeated["manifest_write_status"] == "NOT_WRITTEN"
    assert repeated["status"] == "UNKNOWN" and (root / "objects.vstd").read_bytes() == after
    prepared = list(journal.rglob("prepared.json"))
    committed = list(journal.rglob("committed.json"))
    assert len(prepared) == len(committed) == 1
    assert json.loads(prepared[0].read_bytes())["pending_profile_operation"] == "CARRY_UNKNOWN"
    assert json.loads(committed[0].read_bytes())["pending_profile_operation"] == "CARRY_UNKNOWN"


def test_carry_public_command_publishes_then_reads_exact_pending_state(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    from verifier.runtime import public_cli
    from verifier.runtime.package_manifest_migration import bytes_digest
    carry, refresh, root, journal = _carry_transaction_fixture(tmp_path, monkeypatch)
    monkeypatch.setenv("VSTD_STATE_DIR", str(journal))
    before = (root / "objects.vstd").read_bytes()
    ledger = (root / "reasons.vstd").read_bytes()
    source = (root / "a.py").read_bytes()
    assert public_cli.main(["source-profile-pending", "--root", str(root), "--carry"]) == 2
    written_wire = capsys.readouterr().out
    written = json.loads(written_wire)
    assert written["status"] == "UNKNOWN" and written["authorization"] == "NOT_ESTABLISHED"
    assert written["operation_status"] == "CARRIED" and written["manifest_write_status"] == "WRITTEN"
    assert written["pending_association_count"] == written["pending_answer_count"] == 1
    assert "receipt" not in written and str(root) not in written_wire and str(journal) not in written_wire
    after = (root / "objects.vstd").read_bytes()
    carry.require_document_transition(before, after)
    assert len(list(journal.rglob("committed.json"))) == 1
    assert public_cli.main(["source-profile-pending", "--root", str(root)]) == 2
    count = json.loads(capsys.readouterr().out)
    assert count["diagnostic"] == "PENDING_ASSOCIATIONS" and count["pending_count"] == 1
    assert public_cli.main(["source-profile-pending", "--root", str(root), "--coordinates", "--page-size", "1"]) == 2
    page = json.loads(capsys.readouterr().out)
    assert page["total"] == 1 and len(page["associations"]) == 1
    assert page["status"] == count["status"] == "UNKNOWN"
    assert page["before_digest"] == count["before_digest"] == bytes_digest(after)
    assert page["publication_authorized"] is count["publication_authorized"] is False
    assert public_cli.main(["source-profile-pending", "--root", str(root), "--carry"]) == 2
    repeated = json.loads(capsys.readouterr().out)
    assert repeated["operation_status"] == "ALREADY_CARRIED" and repeated["manifest_write_status"] == "NOT_WRITTEN"
    assert (root / "objects.vstd").read_bytes() == after
    assert (root / "reasons.vstd").read_bytes() == ledger and (root / "a.py").read_bytes() == source


def test_carry_operation_marker_is_sealed(tmp_path: "Path", monkeypatch: pytest.MonkeyPatch) -> None:
    _, refresh, root, _ = _carry_transaction_fixture(tmp_path, monkeypatch)
    plan = refresh.inspect_pending_manifest_carry(root)
    plan["pending_profile_operation"] = "REVIEWED"
    with pytest.raises(refresh.ManifestRefreshError, match="PLAN_MUTATED"):
        refresh._validate_publish_plan(plan)


def test_carry_pending_profile_refuses_self_reference_alias(tmp_path: "Path", monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    _, refresh, root, _ = _carry_transaction_fixture(tmp_path, monkeypatch)
    (root / "a.py").unlink()
    try:
        os.link(root / "objects.vstd", root / "a.py")
    except OSError:
        pytest.skip("Hard links unavailable in the selected temporary filesystem.")
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_TARGET_UNSAFE"):
        refresh.inspect_pending_manifest_carry(root)
    before = (root / "objects.vstd").read_bytes()
    after, _ = refresh.pending_carry.adopt_document(before)
    with pytest.raises(refresh.ManifestRefreshError, match="SELF_REFERENCE_UNSUPPORTED"):
        refresh._require_semantic_profile_coverage(json.loads(after), root=root)


@pytest.mark.parametrize("where", ["before_replace", "after_replace"])
def test_carry_interrupted_publish_recovers_from_exact_preimage(tmp_path: "Path", monkeypatch: pytest.MonkeyPatch, where: str) -> None:
    carry, refresh, root, journal = _carry_transaction_fixture(tmp_path, monkeypatch)
    before = (root / "objects.vstd").read_bytes()
    original = refresh._exclusive_or_equal
    if where == "before_replace":
        original_replace = refresh.os.replace
        def interrupted_replace(source: object, target: object) -> None:
            raise KeyboardInterrupt("synthetic interruption before replace")
        monkeypatch.setattr(refresh.os, "replace", interrupted_replace)
    else:
        def interrupted_receipt(path: "Path", raw: bytes) -> None:
            if path.name == "committed.json":
                raise KeyboardInterrupt("synthetic interruption after replace")
            return original(path, raw)
        monkeypatch.setattr(refresh, "_exclusive_or_equal", interrupted_receipt)
    with pytest.raises(KeyboardInterrupt):
        refresh.carry_pending_manifest(root, mode="auto", journal_root=journal)
    assert list(journal.rglob("active.lock"))
    if where == "before_replace":
        assert (root / "objects.vstd").read_bytes() == before
        monkeypatch.setattr(refresh.os, "replace", original_replace)
    else:
        assert (root / "objects.vstd").read_bytes() != before
        monkeypatch.setattr(refresh, "_exclusive_or_equal", original)
    monkeypatch.setattr(refresh, "_PLAN_SEAL_KEY", b"restarted-interpreter-secret")
    recovered = refresh.carry_pending_manifest(root, mode="auto", journal_root=journal)
    assert recovered["status"] == "UNKNOWN"
    carry.require_document_transition(before, (root / "objects.vstd").read_bytes())
    assert not list(journal.rglob("active.lock"))


def test_carry_pending_denial_holds_admission_before_classification(tmp_path: "Path", monkeypatch: pytest.MonkeyPatch) -> None:
    from verifier.runtime import namespace_admission as admission
    from verifier.runtime.tier_zero_profile import canonical_bytes
    carry, document, _, rows = _carry_fixture()
    rows[0]["classification"]["FINBOT"] = {"status": "DOES_NOT_APPLY", "reason": "Unreviewed stored denial.",
        "evidence": [{"path": "a.py", "sha256": "sha256:" + "a" * 64}]}
    after, _ = carry.adopt_document(canonical_bytes(document) + b"\n")
    (tmp_path / "objects.vstd").write_bytes(after)
    monkeypatch.setattr(admission.classification, "assess_classification", lambda *a, **k: pytest.fail("pending denial interpreted"))
    actual = admission.assess(tmp_path)
    assert actual["status"] == "UNKNOWN" and actual["object_assessments"] == []
    assert "NAMESPACE_SOURCE_PROFILE_PENDING" in actual["blockers"]
    assert any("2 stored answer dependencies" in row["explanation"] for row in actual["findings"])


def test_carry_numeric_hold_report_matches_existing_schema(tmp_path: "Path", monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace
    from verifier.runtime import package_manifest, package_polish as polish, package_polish_schema_validation as validation
    from verifier.runtime.tier_zero_profile import canonical_bytes
    carry, document, _, _ = _carry_fixture()
    after, _ = carry.adopt_document(canonical_bytes(document) + b"\n")
    selected = json.loads(after)
    (tmp_path / "objects.vstd").write_bytes(after)
    monkeypatch.setattr(polish.reason_integration, "select_root_reasons", lambda root: SimpleNamespace(authority=None))
    monkeypatch.setattr(polish.self_polish_estate, "_git_coordinate", lambda root: {"repository": document["repository"]["remote"], "revision": document["repository"]["revision"]})
    monkeypatch.setattr(package_manifest, "select", lambda document, **kwargs: (document, {}, package_manifest.validate_bridge(document)))
    actual = polish.assess_package_polish(3, tmp_path)
    assert actual["status"] == "UNKNOWN" and "PACKAGE_SOURCE_PROFILE_PENDING" in actual["blockers"]
    assert actual["obligation_instances"] == []
    checked = validation.validate_package_polish_report(actual)
    assert checked.valid, checked.errors


_CARRY_RESTART_CODE = r'''
import json, os, sys
from pathlib import Path
from verifier.runtime import package_manifest_refresh as refresh
root, journal, phase = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
census = "sha256:" + "d" * 64
refresh._require_installed_source_match = lambda root: None
refresh._source_coordinate = lambda root: (census, {})
refresh.self_polish_estate._git_coordinate = lambda root: {"repository": refresh.VERIFIER_REMOTE, "revision": "1" * 40}
refresh.tier_zero_manifest.source_content_coordinate = refresh.self_polish_estate._git_coordinate
refresh.package_manifest_migration._capture_source_inventory = lambda root: {"inventory": {"a.py": "sha256:" + "a" * 64}, "census_digest": census, "unavailable": None}
if phase in ("before_replace", "after_replace"):
    original = refresh.os.replace
    def interrupted(source: object, target: object) -> None:
        if phase == "after_replace":
            original(source, target)
        os._exit(91)
    refresh.os.replace = interrupted
result = refresh.carry_pending_manifest(root, mode="auto", journal_root=journal)
print(json.dumps({k: result[k] for k in ("status", "operation_status", "manifest_write_status", "pending_association_count")}))
'''


@pytest.mark.parametrize("phase", ["before_replace", "after_replace"])
def test_carry_fresh_process_recovery_ignores_previous_seal_key(tmp_path: "Path", phase: str) -> None:
    import os
    import subprocess
    import sys
    from verifier.core import owned_process
    from verifier.runtime.tier_zero_profile import canonical_bytes
    carry, document, _, _ = _carry_fixture()
    root, journal = tmp_path / "repository", tmp_path / "journal"
    root.mkdir()
    before = canonical_bytes(document) + b"\n"
    (root / "objects.vstd").write_bytes(before)
    (root / "a.py").write_bytes(b"fixture\n")
    (root / "reasons.vstd").write_bytes(b"preserved fixture ledger\n")
    arguments = [sys.executable, "-B", "-c", _CARRY_RESTART_CODE, str(root), str(journal)]
    child = owned_process.run_owned_process(arguments + [phase], cwd=tmp_path, environment=os.environ.copy(),
        stdin=b"", timeout_seconds=30, stdout_limit=65536, stderr_limit=65536)
    assert child.returncode == 91 and child.cleanup == "CONFIRMED" and child.streams_complete
    observed = (root / "objects.vstd").read_bytes()
    assert (observed == before) == (phase == "before_replace")
    restarted = owned_process.run_owned_process(arguments + ["recover"], cwd=tmp_path, environment=os.environ.copy(),
        stdin=b"", timeout_seconds=30, stdout_limit=65536, stderr_limit=65536)
    assert restarted.returncode == 0 and restarted.cleanup == "CONFIRMED" and restarted.streams_complete, restarted.stderr
    result = json.loads(restarted.stdout)
    assert result["status"] == "UNKNOWN" and result["pending_association_count"] == 1
    carry.require_document_transition(before, (root / "objects.vstd").read_bytes())
    assert (root / "reasons.vstd").read_bytes() == b"preserved fixture ledger\n"
    assert not list(journal.rglob("active.lock"))


def _normal_refresh_profile_fixture(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch, *, carried: bool, matched: bool,
) -> tuple[object, object, "Path", "Path"]:
    from pathlib import Path
    from verifier.core.namespace import NamespaceObject
    from verifier.runtime import namespace_manifest, package_manifest, tier_zero_manifest
    from verifier.runtime.tier_zero_profile import canonical_bytes, installed_tier_zero_profile
    carry, refresh, root, journal = _carry_transaction_fixture(tmp_path, monkeypatch)
    tiny = json.loads((root / "objects.vstd").read_bytes())
    subject = tiny["namespace"]["objects"][0]
    if not carried:
        subject["obligations"].clear()
    profile = installed_tier_zero_profile()
    retained = {
        "schema_version": tier_zero_manifest.MANIFEST_SCHEMA,
        "profile_id": profile["profile_id"], "profile_digest": profile["profile_digest"],
        "repository": tiny["repository"], "objects": tier_zero_manifest.installed_object_declarations(),
        "obligation_denominator": tier_zero_manifest.installed_obligation_denominator(),
        "surface_rules": [{"category": category,
            "disposition": "EXCLUDED" if category == "unresolved_surface" else "OWNED",
            "owner_object_id": None if category == "unresolved_surface" else "verifier-core-self",
            "reason": "Synthetic selected census category."}
            for category in refresh.self_polish_estate.REQUIRED_CATEGORIES],
        "obligation_reason_provider": {"selection_status": "SELECTED", "path": "reasons.vstd",
            "sha256": refresh._digest((root / "reasons.vstd").read_bytes())},
        "node_reconciler": {"selection_status": "SELECTED", "path": "src/verifier/runtime/tier_zero_reconcile.mjs",
            "sha256": refresh._digest(Path(tier_zero_manifest.__file__).with_name("tier_zero_reconcile.mjs").read_bytes())},
        "claim_boundary": profile["claim_boundary"],
    }
    old_objects = tier_zero_manifest._namespace_objects(retained["objects"])
    rows = [{**item.to_dict(), "specializations": [], "surfaces": [],
        "reason": "Synthetic retained role.", "classification": {}, "obligations": {}}
        for item in old_objects]
    rows.append(subject)
    graph = next(row for row in rows if row["object_id"] == "vstd-package-graph")
    old_graph = next(item for item in old_objects if item.object_id == graph["object_id"])
    graph["payload"]["source_semantic_profile"] = tiny["namespace"]["objects"][1]["payload"]["source_semantic_profile"]
    graph["payload"]["source_refresh_coordinate"] = "sha256:" + ("d" if matched else "e") * 64
    graph["operands"]["members"].append(subject["object_id"])
    graph_digest = NamespaceObject.create(graph["object_id"], graph["kind"], graph["payload"], graph["operands"]).digest
    namespace = {**tiny["namespace"], "objects": rows}
    document = {**retained, "schema_version": package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA,
        "namespace": namespace_manifest.compact_manifest(namespace),
        "representation_updates": [{"object_id": graph["object_id"], "retained_object_digest": old_graph.digest,
            "current_object_digest": graph_digest, "reason": "Synthetic current graph.",
            "evidence": [{"path": "a.py", "sha256": "sha256:" + "a" * 64}]}]}
    selected = package_manifest.select(document, repository=retained["repository"]["remote"],
        revision=retained["repository"]["revision"])
    assert selected[1]["status"] == "PASS" and len(selected[2]) == len(old_objects) + 1
    raw = canonical_bytes(document) + b"\n"
    if carried:
        raw, _ = carry.adopt_document(raw)
        assert package_manifest.select(json.loads(raw), repository=retained["repository"]["remote"],
            revision=retained["repository"]["revision"])[1]["status"] == "PASS"
    (root / "objects.vstd").write_bytes(raw)
    return carry, refresh, root, journal


@pytest.mark.parametrize("review_policy", ["refuse", "record"])
@pytest.mark.parametrize("matched", [False, True])
@pytest.mark.parametrize("mode", ["check", "auto"])
def test_normal_refresh_pending_profile_is_unknown_before_current_migration_or_publication(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch, review_policy: str, matched: bool, mode: str,
) -> None:
    _, refresh, root, journal = _normal_refresh_profile_fixture(tmp_path, monkeypatch, carried=True, matched=matched)
    before = {name: (root / name).read_bytes() for name in ("objects.vstd", "reasons.vstd", "a.py")}
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("Normal pending refresh reached migration, recovery or publication")
    monkeypatch.setattr(refresh.package_manifest_migration, "refresh_selected_manifest", forbidden)
    monkeypatch.setattr(refresh, "publish_manifest_refresh", forbidden)
    monkeypatch.setattr(refresh, "_recover_interrupted_transaction", forbidden)
    with pytest.raises(refresh.ManifestRefreshError) as selected:
        refresh.ensure_current_manifest(root, mode=mode, review_policy=review_policy, journal_root=journal)
    assert selected.value.code == "MANIFEST_REFRESH_SOURCE_PROFILE_PENDING"
    assert selected.value.status == "UNKNOWN" and selected.value.details == {}
    assert {name: (root / name).read_bytes() for name in before} == before and not journal.exists()
    carried = refresh.carry_pending_manifest(root)
    assert carried["status"] == "UNKNOWN" and carried["operation_status"] == "ALREADY_CARRIED"


@pytest.mark.parametrize("corruption", ["unregistered-kind", "duplicate-object"])
def test_raw_namespace_pending_profile_does_not_hide_manifest_corruption(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch, corruption: str,
) -> None:
    from verifier.runtime import namespace_admission as admission, namespace_manifest
    from verifier.runtime.tier_zero_profile import canonical_bytes
    _, _, root, _ = _normal_refresh_profile_fixture(tmp_path, monkeypatch, carried=True, matched=True)
    document = json.loads((root / "objects.vstd").read_bytes())
    manifest = namespace_manifest.normalize_manifest(document["namespace"])
    subject = next(row for row in manifest["objects"] if row["object_id"] == "subject")
    if corruption == "unregistered-kind":
        subject["kind"] = "UNREGISTERED_TEST_KIND"
    else:
        manifest["objects"].append(deepcopy(subject))
    selected = root / "namespace.vstd"
    raw = canonical_bytes(manifest) + b"\n"
    selected.write_bytes(raw)
    report = admission.assess(root, manifest_path=selected)
    assert report["status"] == "FAIL"
    assert "NAMESPACE_SOURCE_PROFILE_PENDING" not in report["blockers"]
    assert not report["finalization"]["complete"] and not report["finalization"]["finalized"]
    assert selected.read_bytes() == raw


def test_valid_raw_namespace_pending_profile_remains_unknown_without_discovery(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch,
) -> None:
    from verifier.runtime import namespace_admission as admission, namespace_manifest
    from verifier.runtime.tier_zero_profile import canonical_bytes
    _, _, root, _ = _normal_refresh_profile_fixture(tmp_path, monkeypatch, carried=True, matched=True)
    document = json.loads((root / "objects.vstd").read_bytes())
    manifest = namespace_manifest.normalize_manifest(document["namespace"])
    selected = root / "namespace.vstd"
    raw = canonical_bytes(manifest) + b"\n"
    selected.write_bytes(raw)
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("Pending raw namespace reached discovery")
    monkeypatch.setattr(admission.discovery, "discover", forbidden)
    report = admission.assess(root, manifest_path=selected)
    assert report["status"] == "UNKNOWN" and "NAMESPACE_SOURCE_PROFILE_PENDING" in report["blockers"]
    assert not report["assessment_executed"] and report["object_assessments"] == []
    assert not report["finalization"]["complete"] and not report["finalization"]["finalized"]
    assert all(row["status"] == "UNKNOWN" for row in report["obligations"] if row["coordinate"] != "VSTD-T0.9")
    assert selected.read_bytes() == raw


def test_normal_refresh_malformed_pending_profile_remains_fail(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch,
) -> None:
    from verifier.core.namespace import NamespaceObject
    from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest
    _, refresh, root, _ = _normal_refresh_profile_fixture(tmp_path, monkeypatch, carried=True, matched=True)
    document = json.loads((root / "objects.vstd").read_bytes())
    graph = next(row for row in document["namespace"]["objects"] if row["object_id"] == "vstd-package-graph")
    profile = graph["payload"]["source_semantic_profile"]
    profile["authorization"] = "ESTABLISHED"
    profile["digest"] = value_digest({key: value for key, value in profile.items() if key != "digest"})
    document["representation_updates"][0]["current_object_digest"] = NamespaceObject.create(
        graph["object_id"], graph["kind"], graph["payload"], graph["operands"]).digest
    (root / "objects.vstd").write_bytes(canonical_bytes(document) + b"\n")
    with pytest.raises(refresh.ManifestRefreshError) as selected:
        refresh.inspect_manifest_refresh(root)
    assert selected.value.status == "FAIL"
    assert selected.value.code == "MANIFEST_REFRESH_PENDING_PROFILE_INVALID"


@pytest.mark.parametrize("matched", [False, True])
def test_normal_refresh_invalid_retained_denominator_is_not_hidden_by_pending(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch, matched: bool,
) -> None:
    from verifier.runtime.tier_zero_profile import canonical_bytes
    _, refresh, root, _ = _normal_refresh_profile_fixture(tmp_path, monkeypatch, carried=True, matched=matched)
    document = json.loads((root / "objects.vstd").read_bytes())
    document["obligation_denominator"]["slot_count"] -= 1
    raw = canonical_bytes(document) + b"\n"
    (root / "objects.vstd").write_bytes(raw)
    with pytest.raises(refresh.ManifestRefreshError) as selected:
        refresh.inspect_manifest_refresh(root)
    assert selected.value.status == "FAIL" and selected.value.code == "MANIFEST_REFRESH_INPUT_INVALID"
    assert str(selected.value.__cause__) == "TIER_ZERO_OBLIGATION_DENOMINATOR_DIFFERS"
    assert (root / "objects.vstd").read_bytes() == raw


def test_normal_refresh_pending_retained_validation_allows_exact_revision_rebinding(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, refresh, root, _ = _normal_refresh_profile_fixture(tmp_path, monkeypatch, carried=True, matched=True)
    monkeypatch.setattr(refresh.self_polish_estate, "_git_coordinate", lambda selected: {
        "repository": refresh.VERIFIER_REMOTE, "revision": "2" * 40})
    with pytest.raises(refresh.ManifestRefreshError) as selected:
        refresh.inspect_manifest_refresh(root)
    assert selected.value.status == "UNKNOWN" and selected.value.code == "MANIFEST_REFRESH_SOURCE_PROFILE_PENDING"


@pytest.mark.parametrize("review_policy", ["refuse", "record"])
def test_normal_refresh_complete_v1_retains_current_fast_path(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch, review_policy: str,
) -> None:
    _, refresh, root, journal = _normal_refresh_profile_fixture(tmp_path, monkeypatch, carried=False, matched=True)
    before = (root / "objects.vstd").read_bytes()
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("Legacy current path unexpectedly migrated or published")
    monkeypatch.setattr(refresh.package_manifest_migration, "refresh_selected_manifest", forbidden)
    monkeypatch.setattr(refresh, "publish_manifest_refresh", forbidden)
    plan = refresh.inspect_manifest_refresh(root, review_policy=review_policy)
    assert plan["status"] == "CURRENT" and plan["before"] == plan["after"] == before
    assert not journal.exists()


@pytest.mark.parametrize("tier", [0, 1, 2, 3])
def test_numeric_public_command_pending_profile_is_closed_unknown_not_run(
    tmp_path: "Path", monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tier: int,
) -> None:
    from verifier.runtime import public_cli, package_polish, self_polish_tiers
    _, refresh, root, journal = _normal_refresh_profile_fixture(tmp_path, monkeypatch, carried=True, matched=True)
    before = {name: (root / name).read_bytes() for name in ("objects.vstd", "reasons.vstd", "a.py")}
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("A pending normal refresh reached the package assessor or publisher")
    monkeypatch.setattr(package_polish, "assess_package_polish", forbidden)
    monkeypatch.setattr(refresh.package_manifest_migration, "refresh_selected_manifest", forbidden)
    monkeypatch.setattr(refresh, "publish_manifest_refresh", forbidden)
    assert public_cli.main(["polish", str(tier), "--source-root", str(root), "--json",
        "--manifest-refresh", "check", "--manifest-refresh-journal", str(journal)]) == 2
    wire = capsys.readouterr().out
    report = json.loads(wire)
    assert self_polish_tiers._valid_manifest_refresh_blocked_report(report)
    assert report["status"] == report["refresh_outcome_status"] == "UNKNOWN"
    assert report["blockers"] == ["MANIFEST_REFRESH_SOURCE_PROFILE_PENDING"]
    action = report["findings"][0]["next_action"]
    assert "vstd source-profile-pending --root <selected-root> --coordinates" in action
    assert "review" in action.lower()
    assert report["assessment_execution_status"] == "NOT_RUN"
    assert not report["polished"] and not report["release_authorized"] and not report["deployment_authorized"]
    assert all(row["execution_status"] == "NOT_RUN" and row["status"] == "UNKNOWN"
               for row in report.get("native_executions", []))
    assert str(root) not in wire and str(journal) not in wire
    assert {name: (root / name).read_bytes() for name in before} == before and not journal.exists()


"""Prospective current demand association review; no fulfilled obligations."""

from copy import deepcopy
from pathlib import Path
import json
import subprocess
import sys

import pytest

from verifier.core.namespace import NamespaceObject
from verifier.runtime import namespace_contracts, namespace_manifest, package_manifest
from verifier.runtime import package_manifest_refresh as refresh
from verifier.runtime import package_source_profile_carry as carry
from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest

SOURCE_BYTES = b'{\n  "creators": [\n    {\n      "name": "Roost, Tyler"\n    }\n  ],\n  "description": "Unpublished alpha release-candidate metadata. Version 2.0.0 of a verification-domain language and Python reference implementation that packages bounded computational claims with explicit evidence, checking mechanisms, limits, refutation conditions, provenance, and reproducibility information. It does not replace native domain verifiers or strengthen their results.",\n  "keywords": [\n    "verification",\n    "provenance",\n    "reproducibility",\n    "artificial intelligence",\n    "software supply chain",\n    "accelerator accountability",\n    "refutability",\n    "proof certificates",\n    "bounded claims"\n  ],\n  "license": "Apache-2.0",\n  "title": "Verifier Standard (VSTD): Bounded, Refutable Evidence for Computational Claims",\n  "version": "2.0.0",\n  "upload_type": "software"\n}\n'
OWNERSHIP_BYTES = b'SPECS = (ownership_spec(\n        "vstd-experiment-catalog-records",\n        "DATA",\n        ("experiments/INDEX.md", "experiments/README.md"),\n        "Repository citation and prospective archival-deposit metadata.",\n        "The files retain how a selected source coordinate asks to be cited and described by compatible services.",\n        "Metadata presence does not establish a deposit, publication, persistent identifier, authorship verification, endorsement or release authority.",\n    ),)\n'
OBLIGATION_IDS = ('ACTUATOR-0.1-command-to-effect', 'ACTUATOR-0.2-response-and-limits', 'ACTUATOR-0.3-feedback-and-interlocks', 'ASSET-0.1-identity-and-quantity', 'ASSET-0.2-issuance-and-redemption', 'ASSET-0.3-custody-and-encumbrance', 'CONTROLLER-0.1-feedback-and-authority', 'CONTROLLER-0.2-timing-and-stability', 'CONTROLLER-0.3-intervention-and-failure', 'FINBOT-0.1-agent-and-financial-authority', 'FINBOT-0.2-financial-exposure-and-dependencies', 'FINBOT-0.3-decisions-effects-and-recovery', 'LEDGER-0.1-authoritative-history', 'LEDGER-0.2-accounting-invariants', 'LEDGER-0.3-correction-and-recovery', 'MARKET-0.1-orders-and-access', 'MARKET-0.2-matching-and-allocation', 'MARKET-0.3-settlement-and-disruption', 'MEASUREMENT-0.1-phenomenon-and-method', 'MEASUREMENT-0.2-units-time-and-uncertainty', 'MEASUREMENT-0.3-validity-and-missingness', 'POLICY-0.1-rules-and-precedence', 'POLICY-0.2-authority-and-exceptions', 'POLICY-0.3-enforcement-and-decisions', 'PROTOCOL-0.1-participants-and-states', 'PROTOCOL-0.2-ordering-and-replay', 'PROTOCOL-0.3-failures-and-progress', 'ROBOT-0.1-agent-to-actuator-binding', 'ROBOT-0.2-physical-reach-and-observation', 'ROBOT-0.3-consequences-and-intervention', 'SENSOR-0.1-acquisition-and-observations', 'SENSOR-0.2-calibration-and-envelope', 'SENSOR-0.3-sampling-and-faults', 'TRANSACTION-0.1-effects-and-authority', 'TRANSACTION-0.2-commit-and-failure', 'TRANSACTION-0.3-retry-and-replay')
OWNER = "vstd-experiment-catalog-records"


def _demand_wire(document: dict) -> bytes:
    return canonical_bytes(document) + b"\n"


def _demand_replace_graph_profile(document: dict, profile: dict) -> None:
    graph = next(row for row in document["namespace"]["objects"] if row["object_id"] == "vstd-package-graph")
    graph["payload"]["source_semantic_profile"] = profile
    document["representation_updates"][0]["current_object_digest"] = NamespaceObject.create(
        graph["object_id"], graph["kind"], graph["payload"], graph["operands"]).digest


def _demand_fixture(tmp_path: Path, *, residual: bool = True) -> tuple[Path, bytes]:
    root = tmp_path / "selected"
    root.mkdir()
    (root / "experiments").mkdir()
    (root / "experiments/INDEX.md").write_bytes(SOURCE_BYTES)
    (root / "experiments/README.md").write_bytes(b"Synthetic citation fixture.\n")
    owned = root / "src/verifier/runtime/package_semantic_ownership_repository_assets.py"
    owned.parent.mkdir(parents=True)
    owned.write_bytes(OWNERSHIP_BYTES)
    registry = namespace_contracts.namespace_registry()
    requirements = {r["id"]: r for r in namespace_contracts.requirements_for(registry, tuple(registry))}
    kinds = sorted({requirements[key]["kind"] for key in OBLIGATION_IDS})
    reason_blocks = []
    for kind in kinds:
        reason_blocks.append(f"reason applies-{kind.lower()}\n  about {OWNER}\n  claim applies {OWNER} {kind}\n  basis declared objects.vstd\n  note Current conservative demand only.\n\n")
    obligations = {}
    evidence = [{"path": "experiments/INDEX.md", "sha256": carry._review_bytes_digest(SOURCE_BYTES)}]
    for index, key in enumerate(OBLIGATION_IDS):
        requirement = requirements[key]
        reason_blocks.append(f"reason required-{index}\n  about {OWNER}\n  claim obligation {OWNER} {key} REQUIRED\n  basis declared objects.vstd\n  note This exact individual obligation remains required.\n\n")
        obligations[key] = {"reason": f"reasons.vstd:applies-{requirement['kind'].lower()}; fulfillment NOT_ESTABLISHED.",
                            "evidence": deepcopy(evidence),
                            "declaration": {field: "NOT_ESTABLISHED" for field in requirement["declaration_fields"]}}
    (root / "reasons.vstd").write_text("".join(reason_blocks), encoding="utf-8")
    classes = {kind: {"status": "UNRESOLVED", "reason": "UNRESOLVED.", "evidence": []} for kind in registry}
    classes["DATA"] = {"status": "APPLIES", "reason": "Current static metadata.", "evidence": deepcopy(evidence)}
    from verifier.runtime import package_semantic_ownership as ownership
    spec = next(item for item in ownership.SEMANTIC_OWNERSHIP_SPECS if item.object_id == OWNER)
    owner_row = {"object_id": OWNER, "kind": "DATA", "specializations": [], "payload": {"representation_role": "citation metadata"},
                 "operands": {}, "surfaces": ["file:experiments/INDEX.md", "file:experiments/README.md"], "reason": "Current citation metadata fixture.",
                 "classification": classes, "obligations": obligations}
    owner_row.update(payload={"representation_role": spec.representation_role}, reason=spec.necessity_reason + " Boundary: " + spec.consequence_boundary, operands={role: list(targets) for role, targets in spec.operands}, specializations=list(spec.specializations))
    base_bindings = [{"object_id": OWNER, "classifications": ["DATA"], "obligations": []}]
    path_bindings = {"experiments/INDEX.md": base_bindings}
    if residual:
        path_bindings["experiments/README.md"] = []
        owner_row["classification"]["OBJECT"] = {
            "status": "APPLIES", "reason": "Separate conservative pending classification.",
            "evidence": [{"path": "experiments/README.md", "sha256": carry._review_bytes_digest((root / "experiments/README.md").read_bytes())}]}
    sets = {value_digest(bindings): canonical_bytes(bindings).decode() for bindings in path_bindings.values()}
    order = sorted(sets)
    baseline_body = {"schema_version": "verifier-source-semantic-review-profile-1", "reason": "Fixture current associations, never fulfillment.",
                     "binding_sets": [sets[key] for key in order],
                     "records": [path + "\tbyte-exact\t" + carry._review_bytes_digest((root / path).read_bytes()) + "\t" + str(order.index(value_digest(bindings)))
                                 for path, bindings in sorted(path_bindings.items())]}
    baseline = {**baseline_body, "digest": value_digest(baseline_body)}
    graph = {"object_id": "vstd-package-graph", "kind": "GRAPH", "specializations": [],
             "payload": {"representation_role": "graph", "element_kind": "OBJECT", "source_semantic_profile": baseline},
             "operands": {"members": [OWNER]}, "surfaces": [], "reason": "Fixture graph.", "classification": {}, "obligations": {}}
    rows = [owner_row, graph]
    retained = [{"object_id": OWNER, "object_kind": "DATA", "role": spec.representation_role, "edges": {}},
                {"object_id": "vstd-package-graph", "object_kind": "GRAPH", "role": "graph", "edges": {"members": [OWNER]}}]
    old_graph = NamespaceObject.create(graph["object_id"], graph["kind"], {"representation_role": "graph", "element_kind": "OBJECT"}, graph["operands"])
    current_graph = NamespaceObject.create(graph["object_id"], graph["kind"], graph["payload"], graph["operands"])
    document = {"schema_version": package_manifest.PACKAGE_REPRESENTATION_SCHEMA,
                "repository": {"remote": "https://github.com/TimeLordRaps/verifier.git", "revision": "1" * 40, "source_root": "."},
                "objects": retained, "namespace": {"schema_version": namespace_manifest.SCHEMA,
                    "registry_digest": namespace_contracts.registry_document(registry)["digest"], "extensions": [], "objects": rows},
                "representation_updates": [{"object_id": graph["object_id"], "retained_object_digest": old_graph.digest,
                    "current_object_digest": current_graph.digest, "reason": "Fixture graph representation.", "evidence": deepcopy(evidence)}]}
    document = _demand_complete_selected(document, root)
    package_manifest.validate_bridge(document)
    (root / "objects.vstd").write_bytes(_demand_wire(document))
    before, _ = carry.adopt_document(_demand_wire(document))
    (root / "objects.vstd").write_bytes(before)
    return root, before


@pytest.mark.parametrize("residual", [True, False])
def test_demand_exact_batch_preserves_answers_and_residual_unknown(tmp_path: Path, residual: bool) -> None:
    root, before = _demand_fixture(tmp_path, residual=residual)
    captured = carry.capture_demand_association_review(root, before)
    after, state = carry.review_demand_association_document(before, captured)
    assert state["promoted_association_count"] == 36
    assert state["pending_association_count"] == int(residual)
    assert state["status"] == ("UNKNOWN" if residual else "RECORDED_BASELINE_ONLY")
    assert state["fulfillment"] == "NOT_ESTABLISHED"
    carry.require_demand_review_transition(root, before, after, expected_review_digest=captured["review_digest"])
    old_document, old_rows, old_profile = carry._review_parts(before)
    new_document, new_rows, new_profile = carry._review_parts(after)
    assert [row for row in old_rows if row["object_id"] != "vstd-package-graph"] == [row for row in new_rows if row["object_id"] != "vstd-package-graph"]
    assert (root / "objects.vstd").read_bytes() == before
    assert carry._recorded(carry.baseline_profile(new_profile)) - carry._recorded(carry.baseline_profile(old_profile)) == {
        ("experiments/INDEX.md", OWNER, "obligations", key) for key in OBLIGATION_IDS}
    new_capture = carry.capture_demand_association_review(root, after)
    assert new_capture["review_digest"] == captured["review_digest"]
    assert carry.review_demand_association_document(after, new_capture)[0] == after
    assert new_profile["schema_version"] == (carry.SCHEMA if residual else "verifier-source-semantic-review-profile-1")


@pytest.mark.parametrize("change", ["source", "reason_id", "fields", "value", "primary_status", "demand", "applies", "owner"])
def test_demand_current_predicate_tamper_refuses(tmp_path: Path, change: str) -> None:
    root, before = _demand_fixture(tmp_path)
    document = json.loads(before)
    owner = next(row for row in document["namespace"]["objects"] if row["object_id"] == OWNER)
    answer = owner["obligations"][OBLIGATION_IDS[0]]
    if change == "source":
        (root / "experiments/INDEX.md").write_bytes(SOURCE_BYTES + b"\n")
    elif change == "reason_id":
        answer["reason"] = "reasons.vstd:other; fulfillment NOT_ESTABLISHED."
    elif change == "fields":
        answer["declaration"]["extra"] = "NOT_ESTABLISHED"
    elif change == "value":
        answer["declaration"][next(iter(answer["declaration"]))] = "PASS"
    elif change == "primary_status":
        owner["classification"]["DATA"]["status"] = "DOES_NOT_APPLY"
    elif change == "demand":
        raw = (root / "reasons.vstd").read_text(encoding="utf-8")
        (root / "reasons.vstd").write_text(raw.replace(" REQUIRED\n", " NOT_REQUIRED\n", 1), encoding="utf-8")
    elif change == "applies":
        raw = (root / "reasons.vstd").read_text(encoding="utf-8")
        (root / "reasons.vstd").write_text(raw.replace("claim applies ", "claim denial ", 1), encoding="utf-8")
    else:
        owner["surfaces"].remove("file:experiments/INDEX.md")
    if change == "demand":
        with pytest.raises(ValueError):
            carry.capture_demand_association_review(root, _demand_wire(document))
    else:
        captured = carry.capture_demand_association_review(root, _demand_wire(document))
        assert not any(item["coordinate"][3] == OBLIGATION_IDS[0] for item in captured["answers"])



def test_demand_resealed_capture_does_not_authorize_publisher(tmp_path: Path) -> None:
    root, before = _demand_fixture(tmp_path)
    captured = carry.capture_demand_association_review(root, before)
    after, _ = carry.review_demand_association_document(before, captured)
    changed = json.loads(after)
    changed["namespace"]["objects"][0]["reason"] += " Forged unrelated replacement."
    with pytest.raises(ValueError, match="DOCUMENT_TRANSITION_DIFFERS"):
        carry.require_demand_review_transition(root, before, _demand_wire(changed), expected_review_digest=captured["review_digest"])
    (root / "reasons.vstd").write_bytes((root / "reasons.vstd").read_bytes() + b"\n# valid syntax changed authority\n")
    with pytest.raises(ValueError, match="INPUT_BINDING_DIFFERS"):
        carry.require_demand_review_transition(root, before, after, expected_review_digest=captured["review_digest"])


def _demand_publisher_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, residual: bool = True) -> tuple[Path, bytes, Path]:
    root, before = _demand_fixture(tmp_path, residual=residual)
    census = "sha256:" + "d" * 64
    monkeypatch.setattr(refresh, "_require_installed_source_match", lambda root: None)
    monkeypatch.setattr(refresh, "_source_coordinate", lambda root: (census, {}))
    monkeypatch.setattr(refresh.self_polish_estate, "_git_coordinate", lambda root: {
        "repository": "https://github.com/TimeLordRaps/verifier.git", "revision": "1" * 40})
    return root, before, tmp_path / "journal"


@pytest.mark.parametrize("residual", [True, False])
def test_demand_actual_publisher_checks_review_and_keeps_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, residual: bool) -> None:
    root, before, journal = _demand_publisher_fixture(tmp_path, monkeypatch, residual=residual)
    plan = refresh.inspect_pending_demand_association_review(root)
    assert plan["pending_profile_operation"] == carry.DEMAND_REVIEW_OPERATION
    assert plan["before"] == before
    receipt = refresh.publish_manifest_refresh(plan, journal_root=journal)
    assert receipt["pending_review_digest"] == plan["pending_review_digest"]
    assert receipt["refresh_is_polish"] is False
    state = refresh.review_pending_demand_associations(root, mode="check", journal_root=journal)
    assert state["status"] == "UNKNOWN" and state["pending_association_count"] == int(residual)
    assert state["fulfillment"] == "NOT_ESTABLISHED"
    backups = list(journal.rglob("*.vstd"))
    assert len(backups) == 1 and backups[0].read_bytes() == before
    prepared = json.loads(next(journal.rglob("prepared.json")).read_bytes())
    assert prepared["pending_review_digest"] == plan["pending_review_digest"]
    assert prepared["before_digest"] == carry._review_bytes_digest(before)
    assert carry._review_parts(backups[0].read_bytes())[2]["schema_version"] == carry.SCHEMA


def test_demand_validly_resealed_plan_cannot_bypass_new_ledger_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, before, journal = _demand_publisher_fixture(tmp_path, monkeypatch)
    plan = refresh.inspect_pending_demand_association_review(root)
    (root / "reasons.vstd").write_bytes((root / "reasons.vstd").read_bytes() + b"\n# changed authority\n")
    with pytest.raises(refresh.ManifestRefreshError, match="DEMAND_REVIEW_INVALID"):
        refresh.publish_manifest_refresh(plan, journal_root=journal)
    assert (root / "objects.vstd").read_bytes() == before


def test_demand_review_digest_is_sealed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, _, journal = _demand_publisher_fixture(tmp_path, monkeypatch)
    plan = refresh.inspect_pending_demand_association_review(root)
    plan["pending_review_digest"] = "sha256:" + "0" * 64
    with pytest.raises(refresh.ManifestRefreshError, match="PLAN_MUTATED"):
        refresh.publish_manifest_refresh(plan, journal_root=journal)


def test_demand_post_replace_recovery_rederives_exact_review(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, before, journal = _demand_publisher_fixture(tmp_path, monkeypatch)
    plan = refresh.inspect_pending_demand_association_review(root)
    original_replace = refresh.os.replace
    def replace_and_interrupt(source: object, destination: object) -> None:
        original_replace(source, destination)
        raise KeyboardInterrupt("interrupt after replacement")
    monkeypatch.setattr(refresh.os, "replace", replace_and_interrupt)
    with pytest.raises(KeyboardInterrupt):
        refresh.publish_manifest_refresh(plan, journal_root=journal)
    monkeypatch.setattr(refresh.os, "replace", original_replace)
    assert (root / "objects.vstd").read_bytes() == plan["after"]
    recovered = refresh.review_pending_demand_associations(root, mode="auto", journal_root=journal)
    assert recovered["status"] == "UNKNOWN"
    assert recovered["receipt"]["pending_review_digest"] == plan["pending_review_digest"]
    assert (root / "objects.vstd").read_bytes() != before


@pytest.mark.parametrize("where,residual,change_authority", [("prepared", True, None), ("after", True, None), ("prepared", False, None), ("after", False, None), ("after", True, "source"), ("after", True, "ledger"), ("staged", True, None)])
def test_demand_fresh_child_recovery_binds_current_authority(tmp_path: Path, where: str, residual: bool, change_authority: str | None) -> None:
    # Only outer Git/census/provider-location observations are fixture mocks.
    # Sole-ledger parsing, current source/owner review, compiler, exact transform,
    # guarded publisher, preserved backup and fresh recovery are actual calls.
    root, _ = _demand_fixture(tmp_path, residual=residual)
    journal = tmp_path / "journal"
    child = r'''
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
import verifier.runtime
from verifier.runtime import package_manifest_refresh as refresh
root, journal = Path(sys.argv[2]), Path(sys.argv[3])
census = "sha256:" + "d" * 64
refresh._require_installed_source_match = lambda root: None
refresh._source_coordinate = lambda root: (census, {})
refresh.self_polish_estate._git_coordinate = lambda root: {"repository": "https://github.com/TimeLordRaps/verifier.git", "revision": "1" * 40}
refresh.tier_zero_manifest.source_content_coordinate = refresh.self_polish_estate._git_coordinate
def fixture_inventory(root: Path) -> dict:
    files = {p.relative_to(root).as_posix(): refresh._digest(p.read_bytes()) for p in root.rglob("*") if p.is_file()}
    return {"inventory": files, "census_digest": refresh.tier_zero_profile.value_digest(files), "unavailable": None}
refresh.package_manifest_migration._capture_source_inventory = fixture_inventory
if sys.argv[4].startswith("interrupt"):
    import os
    if sys.argv[4].endswith("prepared"):
        write_original = refresh._exclusive_or_equal
        def write_and_exit(path: Path, raw: bytes) -> None:
            write_original(path, raw)
            if path.name == "prepared.json":
                os._exit(23)
        refresh._exclusive_or_equal = write_and_exit
    original = refresh.os.replace
    def interrupted(source: object, destination: object) -> None:
        if sys.argv[4].endswith("staged"):
            os._exit(23)
        original(source, destination)
        os._exit(23)
    refresh.os.replace = interrupted
    try:
        refresh.review_pending_demand_associations(root, mode="auto", journal_root=journal)
    except KeyboardInterrupt:
        sys.exit(23)
else:
    try:
        result = refresh.review_pending_demand_associations(root, mode="auto", journal_root=journal)
    except refresh.ManifestRefreshError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(24)
    assert result["status"] == "UNKNOWN" and result["receipt"]["pending_review_digest"] == result["review_digest"]
'''
    baseline_source = str(Path(namespace_contracts.__file__).resolve().parents[2])
    args = [sys.executable, "-I", "-B", "-c", child, baseline_source, str(root), str(journal)]
    first = subprocess.run([*args, "interrupt-" + where], capture_output=True, text=True, timeout=30)
    assert first.returncode == 23, first.stderr
    if change_authority == "source":
        source_path = root / "experiments/INDEX.md"
        source_path.write_bytes(source_path.read_bytes() + b"\n")
    elif change_authority:
        reason_path = root / "reasons.vstd"
        reason_path.write_bytes(reason_path.read_bytes() + b"\n# independently changed authority\n")
    second = subprocess.run([*args, "recover"], capture_output=True, text=True, timeout=30)
    assert second.returncode == (24 if change_authority or where == "staged" else 0), second.stderr


@pytest.mark.parametrize("path,size", [("reasons.vstd", 32 * 1024 * 1024 + 1)])
def test_demand_oversize_file_refuses_before_selector(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str, size: int) -> None:
    from verifier.runtime.tier_zero_reasoning import integration
    root, before = _demand_fixture(tmp_path)
    with (root / path).open("wb") as stream:
        stream.truncate(size)
    if path == "reasons.vstd":
        monkeypatch.setattr(integration, "select_root_reasons", lambda root: pytest.fail("selector invoked before bounded read"))
    with pytest.raises(ValueError, match="FILE_BOUND"):
        carry.capture_demand_association_review(root, before)


def test_demand_target_hardlink_cannot_be_review_evidence(tmp_path: Path) -> None:
    import os
    root, before = _demand_fixture(tmp_path)
    selected = root / "experiments/INDEX.md"
    selected.unlink()
    os.link(root / "objects.vstd", selected)
    captured = carry.capture_demand_association_review(root, before)
    assert not captured["answers"]


@pytest.mark.parametrize("corruption", ["extra", "recursive", "oversize"])
def test_demand_untrusted_capture_bounds_before_canonicalization(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, corruption: str) -> None:
    root, before = _demand_fixture(tmp_path)
    captured = carry.capture_demand_association_review(root, before)
    if corruption == "extra":
        captured["unbounded"] = "x" * 10000
    elif corruption == "recursive":
        captured["sources"] = captured
    else:
        captured["sources"] = ["x"] * (carry.MAX_ASSOCIATIONS + 1)
    monkeypatch.setattr(carry, "value_digest", lambda value: pytest.fail("canonicalization ran before bounds"))
    with pytest.raises(ValueError, match="CAPTURE_(FIELDS_INVALID|BOUND)"):
        carry.review_demand_association_document(before, captured)


def test_demand_no_op_compiler_cannot_count_preserved_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, before = _demand_fixture(tmp_path)
    monkeypatch.setattr(migration, "_apply_documented_obligation_bindings", lambda *args, **kwargs: None)
    captured = carry.capture_demand_association_review(root, before)
    assert not captured["answers"]
    after, state = carry.review_demand_association_document(before, captured)
    assert after == before and state["promoted_association_count"] == 0


@pytest.mark.parametrize("change", ["missing", "directory"])
def test_demand_uncited_current_owned_path_must_be_available(tmp_path: Path, change: str) -> None:
    root, before = _demand_fixture(tmp_path)
    uncited = root / "experiments/README.md"
    uncited.unlink()
    if change == "directory":
        uncited.mkdir()
    captured = carry.capture_demand_association_review(root, before)
    assert not captured["answers"]
    after, state = carry.review_demand_association_document(before, captured)
    assert after == before and state["promoted_association_count"] == 0


@pytest.mark.parametrize("provider", ["carry", "integration", "catalog", "partition"])
def test_demand_split_provider_origin_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, provider: str) -> None:
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_semantic_ownership_experiments as partition
    from verifier.runtime.tier_zero_reasoning import integration
    root, before = _demand_fixture(tmp_path)
    module = {"carry": carry, "integration": integration, "catalog": ownership, "partition": partition}[provider]
    off_package = tmp_path / "off-package" / Path(module.__file__).name
    monkeypatch.setattr(module, "__file__", str(off_package))
    with pytest.raises(ValueError, match="SOURCE_REVIEW_PROVIDER_ORIGIN_DIFFERS"):
        carry.capture_demand_association_review(root, before)


@pytest.mark.parametrize("origin", ["current", "retained", "manifest"])
def test_demand_physical_alias_owned_outside_current_row_is_held(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, origin: str) -> None:
    import os
    from types import SimpleNamespace
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_original_kind_catalog_retained as retained
    from verifier.runtime.package_semantic_ownership_model import ownership_spec
    root, before = _demand_fixture(tmp_path)
    os.link(root / "experiments/INDEX.md", root / "alias.bin")
    if origin == "current":
        spec = ownership_spec("other-owner", "DATA", ("alias.bin",), "Other role.", "Other necessity.", "Other boundary.")
        monkeypatch.setattr(ownership, "SEMANTIC_OWNERSHIP_SPECS", (*ownership.SEMANTIC_OWNERSHIP_SPECS, spec))
    elif origin == "retained":
        audit = SimpleNamespace(object_id="other-owner", expected_primary="DATA", expected_owned_paths=("alias.bin",), source_sha256=())
        monkeypatch.setattr(retained, "RETAINED_ORIGINAL_KIND_AUDITS", (*retained.RETAINED_ORIGINAL_KIND_AUDITS, audit))
    else:
        document = json.loads(before)
        graph = next(row for row in document["namespace"]["objects"] if row["object_id"] == "vstd-package-graph")
        graph["surfaces"].append("file:alias.bin")
        before = _demand_wire(document)
    captured = carry.capture_demand_association_review(root, before)
    assert not captured["answers"]


def test_demand_other_owner_existing_alias_outside_census_is_held(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime.package_semantic_ownership_model import ownership_spec
    root, before = _demand_fixture(tmp_path)
    os.link(root / "experiments/INDEX.md", root / "off-census.bin")
    spec = ownership_spec("other-owner", "DATA", ("off-census.bin",), "Other role.", "Other need.", "Other boundary.")
    monkeypatch.setattr(ownership, "SEMANTIC_OWNERSHIP_SPECS", (*ownership.SEMANTIC_OWNERSHIP_SPECS, spec))
    original = migration._capture_source_inventory
    def missing_alias(selected: Path) -> dict:
        captured = original(selected)
        files = {path: value for path, value in captured["inventory"].items() if path != "off-census.bin"}
        return {"inventory": files, "census_digest": value_digest(files), "unavailable": None}
    monkeypatch.setattr(migration, "_capture_source_inventory", missing_alias)
    captured = carry.capture_demand_association_review(root, before)
    assert not captured["answers"]


def test_demand_stale_second_reference_cannot_hide_behind_first(tmp_path: Path) -> None:
    root, before = _demand_fixture(tmp_path)
    document = json.loads(before)
    owner = next(row for row in document["namespace"]["objects"] if row["object_id"] == OWNER)
    answer = owner["obligations"][OBLIGATION_IDS[0]]
    answer["evidence"].append({"path": "experiments/README.md", "sha256": "sha256:" + "0" * 64})
    # The original topology needs the added answer/reference association carried.
    _, rows, profile = carry._review_parts(before)
    graph = next(row for row in document["namespace"]["objects"] if row["object_id"] == "vstd-package-graph")
    body = {key: value for key, value in profile.items() if key != "digest"}
    keys = carry._unpack(body["pending"])
    keys.append(["experiments/README.md", OWNER, "obligations", OBLIGATION_IDS[0]])
    body["pending"] = carry._pack(sorted(keys))
    _demand_replace_graph_profile(document, {**body, "digest": value_digest(body)})
    captured = carry.capture_demand_association_review(root, _demand_wire(document))
    assert not any(item["coordinate"][3] == OBLIGATION_IDS[0] for item in captured["answers"])


def test_demand_resealed_capture_cannot_add_ineligible_pending_association(tmp_path: Path) -> None:
    root, before = _demand_fixture(tmp_path)
    document = json.loads(before)
    owner = next(row for row in document["namespace"]["objects"] if row["object_id"] == OWNER)
    answer_id = OBLIGATION_IDS[0]
    owner["obligations"][answer_id]["reason"] = "Authored UNKNOWN, outside exact demand shape."
    before = _demand_wire(document)
    captured = carry.capture_demand_association_review(root, before)
    document, rows, _ = carry._review_parts(before)
    owner = next(row for row in rows if row["object_id"] == OWNER)
    answer = owner["obligations"][answer_id]
    captured["answers"].append({"coordinate": ["experiments/INDEX.md", OWNER, "obligations", answer_id],
        "answer_digest": value_digest(answer), "reason_id": "forged", "kind": "DATA"})
    captured["answers"].sort(key=lambda item: item["coordinate"])
    body = {key: value for key, value in captured.items() if key not in {"before_digest", "review_digest"}}
    captured["review_digest"] = value_digest(body)
    after, _ = carry.review_demand_association_document(before, captured)
    with pytest.raises(ValueError, match="INPUT_BINDING_DIFFERS"):
        carry.require_demand_review_transition(root, before, after, expected_review_digest=captured["review_digest"])


def test_demand_target_transport_is_not_stable_review_authority(tmp_path: Path) -> None:
    root, before = _demand_fixture(tmp_path)
    captured = carry.capture_demand_association_review(root, before)
    after, state = carry.review_demand_association_document(before, captured)
    (root / "objects.vstd").write_bytes(after)
    second = carry.capture_demand_association_review(root, after)
    assert second["review_digest"] == captured["review_digest"]
    assert second["before_digest"] != captured["before_digest"]
    assert "objects.vstd" not in captured["compiler_owned_sources"]
    assert state["pending_association_count"] == 1


def test_demand_current_owner_role_change_holds_all_answers(tmp_path: Path) -> None:
    root, before = _demand_fixture(tmp_path)
    document = json.loads(before)
    owner = next(row for row in document["namespace"]["objects"] if row["object_id"] == OWNER)
    owner["reason"] += " Changed ownership boundary."
    captured = carry.capture_demand_association_review(root, _demand_wire(document))
    assert not captured["answers"]


@pytest.mark.parametrize("source", ["ledger", "provider"])
def test_demand_unavailable_review_input_is_bounded_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str) -> None:
    root, before, journal = _demand_publisher_fixture(tmp_path, monkeypatch)
    if source == "ledger":
        (root / "reasons.vstd").unlink()
    else:
        original = carry._read_review_regular
        def unavailable(*args: object, **kwargs: object) -> bytes:
            if Path(args[0]).name == "package_manifest_migration.py":
                raise OSError("untrusted private provider path")
            return original(*args, **kwargs)
        monkeypatch.setattr(carry, "_read_review_regular", unavailable)
    with pytest.raises(refresh.ManifestRefreshError) as caught:
        refresh.review_pending_demand_associations(root, mode="auto", journal_root=journal)
    assert caught.value.status == "UNKNOWN"
    assert str(caught.value) == "MANIFEST_REFRESH_PENDING_INPUT_UNAVAILABLE"
    assert (root / "objects.vstd").read_bytes() == before
    assert not journal.exists()


def _demand_complete_selected(tiny: dict, root: Path, *, owner_id: str = OWNER) -> dict:
    from verifier.runtime import tier_zero_manifest
    from verifier.runtime.tier_zero_profile import installed_tier_zero_profile
    profile = installed_tier_zero_profile()
    retained = {"schema_version": tier_zero_manifest.MANIFEST_SCHEMA,
        "profile_id": profile["profile_id"], "profile_digest": profile["profile_digest"],
        "repository": tiny["repository"], "objects": tier_zero_manifest.installed_object_declarations(),
        "obligation_denominator": tier_zero_manifest.installed_obligation_denominator(),
        "surface_rules": [{"category": category,
            "disposition": "EXCLUDED" if category == "unresolved_surface" else "OWNED",
            "owner_object_id": None if category == "unresolved_surface" else "verifier-core-self",
            "reason": "Synthetic source category."} for category in refresh.self_polish_estate.REQUIRED_CATEGORIES],
        "obligation_reason_provider": {"selection_status": "SELECTED", "path": "reasons.vstd",
            "sha256": refresh._digest((root / "reasons.vstd").read_bytes())},
        "node_reconciler": {"selection_status": "SELECTED", "path": "src/verifier/runtime/tier_zero_reconcile.mjs",
            "sha256": refresh._digest(Path(tier_zero_manifest.__file__).with_name("tier_zero_reconcile.mjs").read_bytes())},
        "claim_boundary": profile["claim_boundary"]}
    old = tier_zero_manifest._namespace_objects(retained["objects"])
    rows = [{**item.to_dict(), "specializations": [], "surfaces": [], "reason": "Synthetic retained role.",
             "classification": {}, "obligations": {}} for item in old]
    subject = next(row for row in tiny["namespace"]["objects"] if row["object_id"] == owner_id)
    rows.append(subject)
    graph = next(row for row in rows if row["object_id"] == "vstd-package-graph")
    old_graph = next(item for item in old if item.object_id == graph["object_id"])
    graph["payload"]["source_semantic_profile"] = tiny["namespace"]["objects"][1]["payload"]["source_semantic_profile"]
    graph["operands"]["members"].append(owner_id)
    current = NamespaceObject.create(graph["object_id"], graph["kind"], graph["payload"], graph["operands"])
    document = {**retained, "schema_version": package_manifest.PACKAGE_REPRESENTATION_SCHEMA,
        "namespace": {**tiny["namespace"], "objects": rows}, "representation_updates": [{
            "object_id": graph["object_id"], "retained_object_digest": old_graph.digest,
            "current_object_digest": current.digest, "reason": "Synthetic graph profile.",
            "evidence": deepcopy(subject["classification"]["DATA"]["evidence"])}]}
    assert package_manifest.select(document, repository=tiny["repository"]["remote"], revision=tiny["repository"]["revision"])[1]["status"] == "PASS"
    return document


@pytest.fixture(autouse=True)
def _demand_unit_inventory(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if not request.node.name.startswith("test_demand_"):
        return
    def inventory(root: Path) -> dict:
        files = {p.relative_to(root).as_posix(): carry._review_bytes_digest(p.read_bytes())
                 for p in root.rglob("*") if p.is_file()}
        return {"inventory": files, "census_digest": value_digest(files), "unavailable": None}
    monkeypatch.setattr(migration, "_capture_source_inventory", inventory)

# Reviewed retained-owner metadata is an explicit transition, not a fallback.
def _owner_scope_test_rows(owner: str, *, cohort: str = "event-space-time") -> tuple[object, dict, dict]:
    from verifier.runtime import package_source_profile_carry as carry
    from verifier.runtime import package_semantic_ownership as ownership
    specs, _, installed = carry._owner_scope_context(cohort)
    spec, old = specs[owner], installed[owner]
    legacy = {"object_id": owner, "kind": spec.primary_kind,
        "specializations": list(ownership._reviewed_stored_specializations(spec)), "payload": dict(old.payload),
        "operands": {role: list(targets) for role, targets in spec.operands},
        "surfaces": list(dict(ownership.REVIEWED_RETAINED_OWNER_SURFACES)[owner]),
        "reason": "Retained package role: " + old.payload["representation_role"]
            + ". Source ownership enumerates its representation; operational truth remains a higher-tier question."}
    current = deepcopy(legacy)
    current["payload"] = {"representation_role": spec.representation_role}
    current["reason"] = spec.necessity_reason + " Boundary: " + spec.consequence_boundary
    return spec, legacy, current


@pytest.mark.parametrize("owner", ["vstd-space", "vstd-event", "vstd-time"])
def test_reviewed_owner_compiler_gate_requires_explicit_metadata(owner: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    spec, legacy, current = _owner_scope_test_rows(owner)
    _, _, installed = carry._owner_scope_context()
    assert carry._owner_scope_metadata(legacy, spec, installed[owner]) == "LEGACY"
    assert carry._owner_scope_metadata(current, spec, installed[owner]) == "CURRENT"
    assert not migration._reviewed_retained_owner_scope_installed([legacy], spec)
    assert migration._reviewed_retained_owner_scope_installed([current], spec)
    assert spec.root_role_decisions == ()


@pytest.mark.parametrize("owner", ["vstd-space", "vstd-event", "vstd-time"])
@pytest.mark.parametrize("change", ["payload", "reason", "missing_file", "missing_symbol", "missing_binding", "missing_export", "extra_symbol", "reorder", "transfer"])
def test_reviewed_owner_gate_refuses_old_metadata_or_scope_transfer(owner: str, change: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    spec, legacy, current = _owner_scope_test_rows(owner)
    rows = [deepcopy(current)]
    if change in {"payload", "reason"}:
        rows[0][change] = legacy[change]
    elif change == "missing_file":
        rows[0]["surfaces"].remove("file:" + spec.owned_paths[0])
    elif change == "missing_symbol":
        rows[0]["surfaces"].remove(next(item for item in rows[0]["surfaces"] if item.startswith("python:")))
    elif change == "missing_binding":
        rows[0]["surfaces"].remove(next(item for item in rows[0]["surfaces"] if item.startswith("python-binding:")))
    elif change == "missing_export":
        rows[0]["surfaces"].remove(next(item for item in rows[0]["surfaces"] if item.startswith("python-export:")))
    elif change == "extra_symbol":
        rows[0]["surfaces"].append("python:" + spec.owned_paths[0] + ":__foreign_symbol__")
    elif change == "reorder":
        rows[0]["surfaces"].reverse()
    else:
        rows.append({"object_id": "off-catalog-owner", "surfaces": ["file:" + spec.owned_paths[0]]})
    assert not migration._reviewed_retained_owner_scope_installed(rows, spec)
    if change != "transfer":
        _, _, installed = carry._owner_scope_context()
        with pytest.raises(ValueError):
            carry._owner_scope_metadata(rows[0], spec, installed[owner])


def test_reviewed_owner_handoff_preserves_complete_retained_audit() -> None:
    from dataclasses import replace
    from verifier.runtime import package_original_kind_catalog_retained as retained
    from verifier.runtime import package_semantic_ownership as ownership
    all_rows = retained.RETAINED_ORIGINAL_KIND_AUDITS
    current, active = retained.CURRENT_OWNER_ORIGINAL_KIND_AUDITS, retained.ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS
    selected = {"vstd-event", "vstd-space", "vstd-time", "vstd-hypergraph", "vstd-owner", "vstd-training", "vstd-identity", 'vstd-actor', 'vstd-agent', 'vstd-architecture', 'vstd-benchmark', 'vstd-bot', 'vstd-collective', 'vstd-human', 'vstd-receipt', 'vstd-role', 'vstd-environment', 'vstd-package-graph', 'vstd-harness'}
    assert {row.object_id for row in current} == selected and len(current) == len(selected) == 19
    assert {spec.object_id for spec in ownership.REVIEWED_RETAINED_OWNER_SPECS} == selected
    assert len(all_rows) == 27 and sum(len(row.questions) for row in all_rows) == 675
    historical = {row.object_id: row for row in all_rows}
    assert len(historical) == 27
    historical_harness = historical["vstd-harness"]
    current_harness = next(row for row in current if row.object_id == "vstd-harness")
    source_path = "src/verifier/runtime/package_harness_applicability.py"
    assert historical_harness.expected_owned_paths.count(source_path) == 1
    index = historical_harness.expected_owned_paths.index(source_path)
    assert len(historical_harness.expected_owned_paths) == len(historical_harness.source_sha256) == len(current_harness.source_sha256) == 18
    assert historical_harness.source_sha256[index] == "sha256:052f68ab25eda6dfd30f7491d9e31199ca532c5343458e523b7de4883d272118"
    assert current_harness.source_sha256[index] == "sha256:e5883277739da2d64a5f92e9614ca1ddbda54100b656d4b05ff64e3fae59b283"
    assert {position for position, (old, new) in enumerate(zip(historical_harness.source_sha256, current_harness.source_sha256)) if old != new} == {index}
    assert replace(current_harness, source_sha256=historical_harness.source_sha256) == historical_harness
    assert current_harness is not historical_harness and current_harness.questions is historical_harness.questions
    assert len([row for row in current if row.object_id != "vstd-harness"]) == 18
    assert all(row is historical[row.object_id] for row in current if row.object_id != "vstd-harness")
    assert {row.object_id for row in active} == set(historical) - selected
    assert all(row is historical[row.object_id] for row in active)
    # Project only the exact reviewed HARNESS source view back to its immutable
    # historical object; this is not evidence of an actual runtime handoff.
    projected_current = tuple(historical_harness if row.object_id == "vstd-harness" else row for row in current)
    assert len(active) == 8 and set(map(id, projected_current)).isdisjoint(map(id, active))
    assert set(map(id, projected_current)) | set(map(id, active)) == set(map(id, all_rows))


def test_reviewed_owner_review_identity_binds_complete_surface_vector(monkeypatch: pytest.MonkeyPatch) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    from verifier.runtime import package_semantic_ownership as ownership
    specs, _, _ = carry._owner_scope_context()
    original = carry._owner_scope_spec_digest(specs)
    vectors = list(ownership.REVIEWED_RETAINED_OWNER_SURFACES)
    owner, surfaces = vectors[0]
    vectors[0] = (owner, tuple(reversed(surfaces)))
    monkeypatch.setattr(ownership, "REVIEWED_RETAINED_OWNER_SURFACES", tuple(vectors))
    assert carry._owner_scope_spec_digest(specs) != original


"""Current statics source-delta review: associations, never fulfillment."""


def _statics_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, bytes]:
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_semantic_review_self_polish as reviews

    root = tmp_path / "statics-selected"
    root.mkdir()
    source_path = carry._STATICS_SOURCE_PATH
    source = root / source_path
    source.parent.mkdir(parents=True)
    source.write_bytes((ROOT / source_path).read_bytes())
    owner = carry._STATICS_SOURCE_OWNER
    spec = next(item for item in ownership.SEMANTIC_OWNERSHIP_SPECS if item.object_id == owner)
    review = reviews._REVIEWS[owner]
    descriptions = reviews._declarations(review)
    registry = namespace_contracts.namespace_registry()
    requirements = {item["id"]: item for item in namespace_contracts.requirements_for(registry, tuple(registry))}
    demand_ids = sorted(set(OBLIGATION_IDS) - set(descriptions))
    assert len(descriptions) == 21 and len(demand_ids) == 15
    evidence = [{"path": source_path, "sha256": carry._STATICS_SOURCE_POLICY["old_source_sha256"]}]
    classes = {kind: {"status": "UNRESOLVED", "reason": "UNRESOLVED.", "evidence": []} for kind in registry}
    classes["VERIFIER"] = {"status": "APPLIES", "reason": carry._STATICS_OLD_PRIMARY_REASON, "evidence": deepcopy(evidence)}
    for kind in review.applicable:
        classes[kind] = {"status": "APPLIES", "reason": migration._compiled_classification_reason(
            "APPLIES", reviews._classification_reason(review, kind)), "evidence": deepcopy(evidence)}
    obligations = {key: {"reason": reviews._obligation_reason(review, requirements[key]["kind"]),
                        "declaration": deepcopy(value), "evidence": deepcopy(evidence)} for key, value in descriptions.items()}
    blocks = []
    for kind in sorted({requirements[key]["kind"] for key in demand_ids}):
        blocks.append(f"reason statics-applies-{kind.lower()}\n  about {owner}\n  claim applies {owner} {kind}\n  basis declared objects.vstd\n  note Demand dependency only, not fulfillment.\n\n")
    for number, key in enumerate(demand_ids):
        requirement = requirements[key]
        blocks.append(f"reason statics-required-{number}\n  about {owner}\n  claim obligation {owner} {key} REQUIRED\n  basis declared objects.vstd\n  note This individual demand remains required.\n\n")
        obligations[key] = {"reason": f"reasons.vstd:statics-applies-{requirement['kind'].lower()}; fulfillment NOT_ESTABLISHED.",
            "declaration": {field: "NOT_ESTABLISHED" for field in requirement["declaration_fields"]}, "evidence": deepcopy(evidence)}
    (root / "reasons.vstd").write_text("".join(blocks), encoding="utf-8")
    subject = {"object_id": owner, "kind": spec.primary_kind, "specializations": list(spec.specializations),
        "payload": {"representation_role": spec.representation_role}, "operands": {name: list(targets) for name, targets in spec.operands},
        "surfaces": ["file:" + path for path in spec.owned_paths],
        "reason": spec.necessity_reason + " Boundary: " + spec.consequence_boundary,
        "classification": classes, "obligations": obligations}
    bindings = [{"object_id": owner, "classifications": sorted({"VERIFIER", *review.applicable}), "obligations": sorted(descriptions)}]
    body = {"schema_version": "verifier-source-semantic-review-profile-1", "reason": "Synthetic predecessor source bindings, never fulfillment.",
        "binding_sets": [canonical_bytes(bindings).decode()], "records": ["\t".join((source_path,
            carry._STATICS_SOURCE_POLICY["semantic_kind"], carry._STATICS_SOURCE_POLICY["old_semantic_sha256"], "0"))]}
    profile = {**body, "digest": value_digest(body)}
    graph = {"object_id": "vstd-package-graph", "kind": "GRAPH", "specializations": [], "surfaces": [],
        "payload": {"representation_role": "graph", "element_kind": "OBJECT", "source_semantic_profile": profile},
        "operands": {"members": [owner]}, "reason": "Synthetic graph.", "classification": {}, "obligations": {}}
    tiny = {"repository": {"remote": "https://github.com/TimeLordRaps/verifier.git", "revision": "1" * 40, "source_root": "."},
            "namespace": {"schema_version": namespace_manifest.SCHEMA, "registry_digest": namespace_contracts.registry_document(registry)["digest"],
                          "extensions": [], "objects": [subject, graph]}}
    document = _demand_complete_selected(tiny, root, owner_id=owner)
    before, _ = carry.adopt_document(_demand_wire(document))
    (root / "objects.vstd").write_bytes(before)

    def inventory(selected: Path) -> dict:
        files = {path.relative_to(selected).as_posix(): carry._review_bytes_digest(path.read_bytes())
                 for path in selected.rglob("*") if path.is_file()}
        return {"inventory": files, "census_digest": value_digest(files), "unavailable": None}

    monkeypatch.setattr(migration, "_capture_source_inventory", inventory)
    return root, before


def test_statics_projection_preserves_entire_unrelated_document_and_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, before = _statics_fixture(tmp_path, monkeypatch)
    context = carry._statics_source_context(before)
    after, state = carry._statics_source_projection(before, promote=True)
    _, _, profile = carry._review_parts(after)
    assert state["promoted_association_count"] == 15 and state["fulfillment"] == "NOT_ESTABLISHED"
    old = deepcopy(context["document"])
    restored = json.loads(after)
    row = next(item for item in restored["namespace"]["objects"] if item["object_id"] == carry._STATICS_SOURCE_OWNER)
    for _, _, scope, key in context["selected"]:
        row["classification" if scope == "classifications" else "obligations"][key]["evidence"][0]["sha256"] = carry._STATICS_SOURCE_POLICY["old_source_sha256"]
    row["classification"]["VERIFIER"]["reason"] = carry._STATICS_OLD_PRIMARY_REASON
    _demand_replace_graph_profile(restored, context["profile"])
    assert restored == old
    assert carry._recorded(carry.baseline_profile(profile)) == context["recorded"] | context["demand_keys"]
    assert carry._statics_source_projection(after, promote=True)[0] == after
    assert (root / "objects.vstd").read_bytes() == before


@pytest.mark.parametrize("change", ["spec-and-row", "audit"])
def test_statics_current_primary_requires_selected_audit_coordinate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str,
) -> None:
    from dataclasses import replace
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_original_kind_catalog_runtime as catalog
    _, before = _statics_fixture(tmp_path, monkeypatch)
    context = carry._statics_source_context(before)
    spec = next(item for item in ownership.SEMANTIC_OWNERSHIP_SPECS if item.object_id == carry._STATICS_SOURCE_OWNER)
    assert carry._statics_primary_review_supported(context["row"], spec)
    if change == "spec-and-row":
        spec = replace(spec, representation_role=spec.representation_role + " unreviewed changed role")
        document = json.loads(before)
        row = next(item for item in document["namespace"]["objects"] if item["object_id"] == spec.object_id)
        row["payload"] = {"representation_role": spec.representation_role}
        assert carry._current_review_owner_matches(row, spec)
        monkeypatch.setattr(ownership, "SEMANTIC_OWNERSHIP_SPECS", tuple(
            spec if item.object_id == spec.object_id else item for item in ownership.SEMANTIC_OWNERSHIP_SPECS))
        assert not carry._statics_source_context(_demand_wire(document))["primary_review_supported"]
    else:
        row = context["row"]
        monkeypatch.setattr(catalog, "RUNTIME_ORIGINAL_KIND_AUDITS", tuple(
            replace(item, scope_reason=item.scope_reason + " unreviewed") if item.object_id == spec.object_id else item
            for item in catalog.RUNTIME_ORIGINAL_KIND_AUDITS))
    assert not carry._statics_primary_review_supported(row, spec)


@pytest.mark.parametrize("change", ["none", "missing-required", "mutated-required", "mutated-applies"])
def test_statics_sole_ledger_gate_is_individual_demand_authority_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str,
) -> None:
    from types import SimpleNamespace
    from verifier.runtime.tier_zero_reasoning import integration
    root, before = _statics_fixture(tmp_path, monkeypatch)
    context = carry._statics_source_context(before)
    selection = integration.select_root_reasons(root)
    classes, demands = deepcopy(selection.classification_decisions), deepcopy(selection.obligation_decisions)
    assert not any(item["object_id"] == carry._STATICS_SOURCE_OWNER and item["object_kind"] == "VERIFIER" for item in classes)
    key = sorted(context["demand_keys"])[0][3]
    if change == "missing-required":
        demands = [item for item in demands if item["coordinate"] != key]
    elif change == "mutated-required":
        next(item for item in demands if item["coordinate"] == key)["decision"] = "NOT_REQUIRED"
    elif change == "mutated-applies":
        classes[0]["decision"] = "DOES_NOT_APPLY"
    supported, _ = carry._statics_ledger_demand_proof(context, SimpleNamespace(
        classification_decisions=classes, obligation_decisions=demands))
    assert supported is (change == "none")
    assert all(value == "NOT_ESTABLISHED" for coordinate in context["demand_keys"]
               for value in context["row"]["obligations"][coordinate[3]]["declaration"].values())


def test_statics_current_capture_uses_compiler_and_retains_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, before = _statics_fixture(tmp_path, monkeypatch)
    identity = migration.source_semantic_identity(root, carry._STATICS_SOURCE_PATH)
    if identity["semantic_sha256"] != carry._STATICS_SOURCE_POLICY["new_semantic_sha256"]:
        # The closed transition cannot adopt a different parser's identity.
        with pytest.raises(ValueError, match="STATICS_SOURCE_CURRENT_BYTES_DIFFERS"):
            carry.capture_statics_source_review(root, before)
        return
    captured = carry.capture_statics_source_review(root, before)
    assert captured["eligible"]
    after, state = carry.statics_source_review_document(before, captured)
    assert state["promoted_association_count"] == 15 and state["fulfillment"] == "NOT_ESTABLISHED"
    carry.require_statics_source_review_transition(root, before, after, expected_review_digest=captured["review_digest"])
    assert (root / "objects.vstd").read_bytes() == before


@pytest.mark.parametrize("owner", ["vstd-hypergraph", "vstd-owner", "vstd-training"])
def test_second_owner_gate_requires_exact_explicit_metadata(owner: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    spec, legacy, current = _owner_scope_test_rows(owner, cohort="hyper-owner-train")
    _, _, installed = carry._owner_scope_context("hyper-owner-train")
    assert carry._owner_scope_metadata(legacy, spec, installed[owner]) == "LEGACY"
    assert carry._owner_scope_metadata(current, spec, installed[owner]) == "CURRENT"
    assert not migration._reviewed_retained_owner_scope_installed([legacy], spec)
    assert migration._reviewed_retained_owner_scope_installed([current], spec)
    assert spec.root_role_decisions == ()


@pytest.mark.parametrize("owner", ["vstd-hypergraph", "vstd-owner", "vstd-training"])
@pytest.mark.parametrize("change", ["payload", "reason", "missing_file", "missing_symbol",
                                  "missing_binding", "missing_export", "extra_symbol", "reorder", "transfer"])
def test_second_owner_gate_refuses_foreign_surface_or_owner(owner: str, change: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    spec, legacy, current = _owner_scope_test_rows(owner, cohort="hyper-owner-train")
    rows = [deepcopy(current)]
    if change in {"payload", "reason"}:
        rows[0][change] = legacy[change]
    elif change == "missing_file":
        rows[0]["surfaces"].remove("file:" + spec.owned_paths[0])
    elif change in {"missing_symbol", "missing_binding", "missing_export"}:
        prefix = {"missing_symbol": "python:", "missing_binding": "python-binding:",
                  "missing_export": "python-export:"}[change]
        rows[0]["surfaces"].remove(next(item for item in rows[0]["surfaces"] if item.startswith(prefix)))
    elif change == "extra_symbol":
        rows[0]["surfaces"].append("python:" + spec.owned_paths[0] + ":__foreign_symbol__")
    elif change == "reorder":
        rows[0]["surfaces"].reverse()
    else:
        rows.append({"object_id": "off-catalog-owner", "surfaces": ["file:" + spec.owned_paths[0]]})
    assert not migration._reviewed_retained_owner_scope_installed(rows, spec)
    if change != "transfer":
        _, _, installed = carry._owner_scope_context("hyper-owner-train")
        with pytest.raises(ValueError):
            carry._owner_scope_metadata(rows[0], spec, installed[owner])


def _owner_cohort_recipe(cohort: str, ledger_digest: str) -> dict:
    from verifier.runtime import package_source_profile_carry as carry
    specs, audits, _installed = carry._owner_scope_context(cohort)
    return carry._owner_scope_stable_body(specs, audits, cohort=cohort, ledger_digest=ledger_digest)


def test_owner_cohort_default_recipe_preserves_the_prior_nine_source_identity() -> None:
    from verifier.runtime import package_source_profile_carry as carry
    # This is the previously qualified recipe identity, not ledger authority.
    ledger_digest = "sha256:331b91c04ed942df8333eb264bf1eb6884065ad53c218f10a5d7c88438dffa57"
    first = _owner_cohort_recipe("event-space-time", ledger_digest)
    second = _owner_cohort_recipe("hyper-owner-train", ledger_digest)
    assert value_digest(first) == "sha256:1db6a55d3a55e8180cad03024e128fdab22e9ae46b6522ed72f15f087f8623c4"
    assert value_digest(first) != value_digest(second)
    assert len(first["source_bindings"]) == 9 and len(second["source_bindings"]) == 11
    assert set(carry._owner_scope_context()[0]) == {"vstd-event", "vstd-space", "vstd-time"}
    assert set(carry._owner_scope_context("hyper-owner-train")[0]) == {"vstd-hypergraph", "vstd-owner", "vstd-training"}
    assert carry._owner_scope_cohort_for_policy_digest(first["policy_digest"]) == "event-space-time"
    assert carry._owner_scope_cohort_for_policy_digest(second["policy_digest"]) == "hyper-owner-train"


@pytest.mark.parametrize("cohort", ["", "unreviewed", "event-space-time ", "hyper-owner-train "])
def test_owner_cohort_selector_refuses_unknown_labels(cohort: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    with pytest.raises(ValueError, match="OWNER_SCOPE_COHORT_INVALID"):
        carry._owner_scope_cohort(cohort)


def test_owner_cohort_policy_resolution_refuses_ambiguous_registered_policies(monkeypatch: pytest.MonkeyPatch) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    cohorts = dict(carry._OWNER_SCOPE_COHORTS)
    ids, _policy = cohorts["hyper-owner-train"]
    cohorts["hyper-owner-train"] = (ids, carry._OWNER_SCOPE_POLICY)
    monkeypatch.setattr(carry, "_OWNER_SCOPE_COHORTS", cohorts)
    with pytest.raises(ValueError, match="OWNER_SCOPE_COHORT_POLICY_DIFFERS"):
        carry._owner_scope_cohort_for_policy_digest(value_digest(carry._OWNER_SCOPE_POLICY))


def test_owner_cohort_policy_resolution_refuses_unknown_digest() -> None:
    from verifier.runtime import package_source_profile_carry as carry
    with pytest.raises(ValueError, match="OWNER_SCOPE_COHORT_POLICY_DIFFERS"):
        carry._owner_scope_cohort_for_policy_digest("sha256:" + "0" * 64)


@pytest.mark.parametrize("cohort", ["event-space-time", "hyper-owner-train"])
def test_owner_cohort_digest_resolution_is_unique_and_ledger_bound(tmp_path: Path, cohort: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    # Synthetic hash inputs only; these bytes declare no reasons or obligations.
    ledger = b"synthetic-ledger-binding-one"
    (tmp_path / "reasons.vstd").write_bytes(ledger)
    (tmp_path / "objects.vstd").write_bytes(b"selected-target")
    body = _owner_cohort_recipe(cohort, carry._review_bytes_digest(ledger))
    expected = value_digest(body)
    assert carry._owner_scope_cohort_for_review_digest(tmp_path, expected) == cohort
    (tmp_path / "reasons.vstd").write_bytes(b"synthetic-ledger-binding-two")
    with pytest.raises(ValueError, match="OWNER_SCOPE_INPUT_BINDING_DIFFERS"):
        carry._owner_scope_cohort_for_review_digest(tmp_path, expected)
    assert (tmp_path / "objects.vstd").read_bytes() == b"selected-target"


def test_owner_recipe_resolution_never_bypasses_selected_root_capture(tmp_path: Path) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    ledger, before = b"synthetic-ledger-binding", b"selected-target"
    (tmp_path / "reasons.vstd").write_bytes(ledger)
    (tmp_path / "objects.vstd").write_bytes(before)
    body = _owner_cohort_recipe("hyper-owner-train", carry._review_bytes_digest(ledger))
    assert carry._owner_scope_cohort_for_review_digest(tmp_path, value_digest(body)) == "hyper-owner-train"
    with pytest.raises(ValueError, match="OWNER_SCOPE_PROVIDER_ORIGIN_DIFFERS"):
        carry.require_owner_scope_transition(tmp_path, before, before, expected_review_digest=value_digest(body))
    assert (tmp_path / "objects.vstd").read_bytes() == before


@pytest.mark.parametrize("tampered", ["event-space-time", "hyper-owner-train"])
def test_owner_cohort_surface_identity_cannot_borrow_the_other_group(monkeypatch: pytest.MonkeyPatch, tampered: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    from verifier.runtime import package_semantic_ownership as ownership
    before = {cohort: carry._owner_scope_spec_digest(carry._owner_scope_context(cohort)[0])
              for cohort in ("event-space-time", "hyper-owner-train")}
    owner = "vstd-event" if tampered == "event-space-time" else "vstd-hypergraph"
    vectors = tuple((name, tuple(reversed(surfaces)) if name == owner else surfaces)
                    for name, surfaces in ownership.REVIEWED_RETAINED_OWNER_SURFACES)
    monkeypatch.setattr(ownership, "REVIEWED_RETAINED_OWNER_SURFACES", vectors)
    for cohort, prior in before.items():
        current = carry._owner_scope_spec_digest(carry._owner_scope_context(cohort)[0])
        assert (current != prior) == (cohort == tampered)


def test_owner_refresh_rejects_unknown_cohort_before_target_access(tmp_path: Path) -> None:
    from verifier.runtime import package_manifest_refresh as refresh
    from verifier.runtime import package_source_profile_carry as carry
    absent = tmp_path / "absent-root"
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OWNER_COHORT_INVALID") as caught:
        refresh._inspect_pending_profile_operation(absent, operation=carry.OWNER_SCOPE_OPERATION, cohort="unreviewed")
    assert caught.value.status == "FAIL" and not absent.exists()


def test_non_owner_operation_cannot_accept_a_hidden_cohort_selector(tmp_path: Path) -> None:
    from verifier.runtime import package_manifest_refresh as refresh
    absent = tmp_path / "absent-root"
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OWNER_COHORT_OPERATION_DIFFERS") as caught:
        refresh._inspect_pending_profile_operation(absent, operation="CARRY_UNKNOWN", cohort="hyper-owner-train")
    assert caught.value.status == "FAIL" and not absent.exists()


def _owner_cohort_transition_fixture(tmp_path: Path) -> tuple[dict, bytes]:
    """Use a real selected synthetic document; this grants no root authority."""
    root, before = _demand_fixture(tmp_path)
    document, rows, _profile = carry._review_parts(before)
    for cohort in ("event-space-time", "hyper-owner-train"):
        for owner in carry._owner_scope_context(cohort)[0]:
            _spec, legacy, _current = _owner_scope_test_rows(owner, cohort=cohort)
            row = next(item for item in rows if item["object_id"] == owner)
            row.update(legacy)
    before = _demand_wire(document)
    package_manifest.validate_bridge(document)
    carry._review_parts(before)
    ledger_digest = carry._review_bytes_digest((root / "reasons.vstd").read_bytes())
    return {name: _owner_cohort_recipe(name, ledger_digest)
            for name in ("event-space-time", "hyper-owner-train")}, before


def _owner_cohort_captured(recipe: dict, before: bytes) -> dict:
    return {**deepcopy(recipe), "before_digest": carry._review_bytes_digest(before),
            "review_digest": value_digest(recipe)}


def test_owner_cohort_pure_transitions_preserve_answers_and_each_other(tmp_path: Path) -> None:
    recipes, before = _owner_cohort_transition_fixture(tmp_path)
    initial_document, initial_rows, initial_profile = carry._review_parts(before)
    first, first_state = carry.owner_scope_document(
        before, _owner_cohort_captured(recipes["event-space-time"], before))
    after, second_state = carry.owner_scope_document(
        first, _owner_cohort_captured(recipes["hyper-owner-train"], first))
    document, rows, profile = carry._review_parts(after)
    assert first_state["status"] == second_state["status"] == "UNKNOWN"
    assert first_state["fulfillment"] == second_state["fulfillment"] == "NOT_ESTABLISHED"
    assert canonical_bytes(profile) == canonical_bytes(initial_profile)
    original = {row["object_id"]: row for row in initial_rows}
    current = {row["object_id"]: row for row in rows}
    owners = set(carry._owner_scope_context()[0]) | set(carry._owner_scope_context("hyper-owner-train")[0])
    assert set(original) == set(current)
    for owner, old in original.items():
        assert canonical_bytes(old["classification"]) == canonical_bytes(current[owner]["classification"])
        assert canonical_bytes(old["obligations"]) == canonical_bytes(current[owner]["obligations"])
        if owner in owners:
            assert {key: value for key, value in old.items() if key not in {"payload", "reason"}} == {
                key: value for key, value in current[owner].items() if key not in {"payload", "reason"}}
        else:
            assert old == current[owner]
    assert {key: value for key, value in initial_document.items() if key not in {"namespace", "representation_updates"}} == {
        key: value for key, value in document.items() if key not in {"namespace", "representation_updates"}}
    for cohort, recipe in recipes.items():
        repeated, state = carry.owner_scope_document(after, _owner_cohort_captured(recipe, after))
        assert repeated == after and state["owner_scope_operation_status"] == "ALREADY_CURRENT_SCOPE"
        assert state["status"] == "UNKNOWN" and state["fulfillment"] == "NOT_ESTABLISHED"
        assert len(carry._owner_scope_context(cohort)[0]) == 3


@pytest.mark.parametrize("cohort", ["event-space-time", "hyper-owner-train"])
def test_owner_cohort_partial_state_is_refused_within_each_group(tmp_path: Path, cohort: str) -> None:
    recipes, before = _owner_cohort_transition_fixture(tmp_path)
    document, rows, _profile = carry._review_parts(before)
    owner = next(iter(carry._owner_scope_context(cohort)[0]))
    whole, _state = carry.owner_scope_document(before, _owner_cohort_captured(recipes[cohort], before))
    whole_document, whole_rows, _whole_profile = carry._review_parts(whole)
    next(row for row in rows if row["object_id"] == owner).update(
        deepcopy(next(row for row in whole_rows if row["object_id"] == owner)))
    document["representation_updates"].append(deepcopy(next(
        update for update in whole_document["representation_updates"] if update["object_id"] == owner)))
    package_manifest.validate_bridge(document)
    mutant = _demand_wire(document)
    carry._review_parts(mutant)
    with pytest.raises(ValueError, match="OWNER_SCOPE_PARTIAL_HANDOFF"):
        carry.owner_scope_document(mutant, _owner_cohort_captured(recipes[cohort], mutant))
    assert canonical_bytes(recipes[cohort]) == canonical_bytes(_owner_cohort_recipe(
        cohort, recipes[cohort]["ledger_sha256"]))


@pytest.mark.parametrize("change", ["borrowed_sources", "borrowed_spec", "unbound_selector", "unknown_policy"])
def test_owner_cohort_captured_fields_cannot_select_a_foreign_transition(tmp_path: Path, change: str) -> None:
    recipes, before = _owner_cohort_transition_fixture(tmp_path)
    captured = _owner_cohort_captured(recipes["hyper-owner-train"], before)
    if change == "borrowed_sources":
        captured["source_bindings"] = recipes["event-space-time"]["source_bindings"]
    elif change == "borrowed_spec":
        captured["spec_digest"] = recipes["event-space-time"]["spec_digest"]
    elif change == "unbound_selector":
        captured["cohort"] = "event-space-time"
    else:
        captured["policy_digest"] = "sha256:" + "0" * 64
    captured["review_digest"] = value_digest({key: value for key, value in captured.items()
                                             if key not in {"review_digest", "before_digest"}})
    with pytest.raises(ValueError):
        carry.owner_scope_document(before, captured)


def test_identity_owner_cohort_requires_explicit_exact_metadata() -> None:
    from verifier.runtime import package_source_profile_carry as carry
    spec, legacy, current = _owner_scope_test_rows("vstd-identity", cohort="identity")
    specs, audits, installed = carry._owner_scope_context("identity")
    assert set(specs) == set(audits) == {"vstd-identity"}
    assert len(spec.owned_paths) == 6 and spec.primary_kind == "IDENTITY"
    assert spec.specializations == ("POLICY", "PROTOCOL") and spec.root_role_decisions == ()
    assert spec.operands == (("actor", ("vstd-actor",)), ("role", ("vstd-role",)))
    assert len(current["surfaces"]) == 204
    assert [sum(item.startswith(prefix) for item in current["surfaces"]) for prefix in ("file:", "python:", "python-binding:", "python-export:")] == [6, 121, 27, 50]
    assert carry._owner_scope_metadata(legacy, spec, installed["vstd-identity"]) == "LEGACY"
    assert carry._owner_scope_metadata(current, spec, installed["vstd-identity"]) == "CURRENT"
    assert not migration._reviewed_retained_owner_scope_installed([legacy], spec)
    assert migration._reviewed_retained_owner_scope_installed([current], spec)


@pytest.mark.parametrize("change", ["payload", "reason", "missing_file", "missing_symbol", "missing_binding", "missing_export", "extra_symbol", "reorder", "transfer", "kind", "controller_role", "missing_role_operand"])
def test_identity_owner_cohort_refuses_surface_layout_or_owner_mutation(change: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    spec, legacy, current = _owner_scope_test_rows("vstd-identity", cohort="identity")
    rows = [deepcopy(current)]
    if change in {"payload", "reason"}:
        rows[0][change] = legacy[change]
    elif change.startswith("missing_") and change != "missing_role_operand":
        prefix = {"missing_file": "file:", "missing_symbol": "python:", "missing_binding": "python-binding:", "missing_export": "python-export:"}[change]
        rows[0]["surfaces"].remove(next(item for item in rows[0]["surfaces"] if item.startswith(prefix)))
    elif change == "extra_symbol":
        rows[0]["surfaces"].append("python:" + spec.owned_paths[0] + ":__foreign_symbol__")
    elif change == "reorder":
        rows[0]["surfaces"].reverse()
    elif change == "transfer":
        rows.append({"object_id": "off-catalog-owner", "surfaces": ["file:" + spec.owned_paths[0]]})
    elif change == "kind":
        rows[0]["kind"] = "ACTOR"
    elif change == "controller_role":
        rows[0]["specializations"].append("CONTROLLER")
    else:
        del rows[0]["operands"]["role"]
    assert not migration._reviewed_retained_owner_scope_installed(rows, spec)
    if change != "transfer":
        _, _, installed = carry._owner_scope_context("identity")
        with pytest.raises(ValueError):
            carry._owner_scope_metadata(rows[0], spec, installed["vstd-identity"])


def test_identity_owner_cohort_recipe_is_separate_and_preserves_prior_groups() -> None:
    from verifier.runtime import package_source_profile_carry as carry
    ledger = "sha256:331b91c04ed942df8333eb264bf1eb6884065ad53c218f10a5d7c88438dffa57"
    recipes = {name: _owner_cohort_recipe(name, ledger) for name in ("event-space-time", "hyper-owner-train", "identity")}
    assert value_digest(recipes["event-space-time"]) == "sha256:1db6a55d3a55e8180cad03024e128fdab22e9ae46b6522ed72f15f087f8623c4"
    assert [len(recipes[name]["source_bindings"]) for name in recipes] == [9, 11, 6]
    assert len({value_digest(recipe) for recipe in recipes.values()}) == 3
    assert len({recipe["policy_digest"] for recipe in recipes.values()}) == 3
    for name, recipe in recipes.items():
        assert carry._owner_scope_cohort_for_policy_digest(recipe["policy_digest"]) == name
    assert set(carry._owner_scope_context()[0]) == {"vstd-event", "vstd-space", "vstd-time"}
    assert set(carry._owner_scope_context("hyper-owner-train")[0]) == {"vstd-hypergraph", "vstd-owner", "vstd-training"}


def _identity_owner_transition_fixture(tmp_path: Path) -> tuple[dict, bytes]:
    from verifier.runtime import package_source_profile_carry as carry
    recipes, before = _owner_cohort_transition_fixture(tmp_path)
    document, rows, _profile = carry._review_parts(before)
    _spec, legacy, _current = _owner_scope_test_rows("vstd-identity", cohort="identity")
    row = next(item for item in rows if item["object_id"] == "vstd-identity")
    row.update(legacy)
    # Synthetic preservation controls only; no reason or fulfillment authority.
    row["classification"]["CONTROLLER"] = {"status": "UNRESOLVED", "reason": "UNRESOLVED.", "evidence": []}
    registry = namespace_contracts.namespace_registry()
    requirements = namespace_contracts.requirements_for(registry, tuple(registry))
    controller = [item for item in requirements if item["kind"] == "CONTROLLER"]
    assert len(controller) == 3
    for item in controller:
        row["obligations"][item["id"]] = {"reason": "Synthetic preserved controller demand; fulfillment NOT_ESTABLISHED.", "evidence": [],
            "declaration": {field: "NOT_ESTABLISHED" for field in item["declaration_fields"]}}
    before = _demand_wire(document)
    package_manifest.validate_bridge(document)
    carry._review_parts(before)
    recipes["identity"] = _owner_cohort_recipe("identity", recipes["event-space-time"]["ledger_sha256"])
    return recipes, before


def test_identity_owner_pure_transition_preserves_every_answer_and_other_groups(tmp_path: Path) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    recipes, before = _identity_owner_transition_fixture(tmp_path)
    initial_document, initial_rows, initial_profile = carry._review_parts(before)
    after, state = carry.owner_scope_document(before, _owner_cohort_captured(recipes["identity"], before))
    document, rows, profile = carry._review_parts(after)
    assert state["status"] == "UNKNOWN" and state["fulfillment"] == "NOT_ESTABLISHED"
    assert canonical_bytes(profile) == canonical_bytes(initial_profile)
    old, current = {row["object_id"]: row for row in initial_rows}, {row["object_id"]: row for row in rows}
    assert set(old) == set(current)
    for owner, row in old.items():
        assert canonical_bytes(row["classification"]) == canonical_bytes(current[owner]["classification"])
        assert canonical_bytes(row["obligations"]) == canonical_bytes(current[owner]["obligations"])
        if owner != "vstd-identity":
            assert row == current[owner]
        else:
            assert {key: value for key, value in row.items() if key not in {"payload", "reason"}} == {key: value for key, value in current[owner].items() if key not in {"payload", "reason"}}
    assert current["vstd-identity"]["classification"]["CONTROLLER"]["status"] == "UNRESOLVED"
    assert all(value == "NOT_ESTABLISHED" for key, answer in current["vstd-identity"]["obligations"].items() if key.startswith("CONTROLLER-") for value in answer["declaration"].values())
    assert {key: value for key, value in initial_document.items() if key not in {"namespace", "representation_updates"}} == {key: value for key, value in document.items() if key not in {"namespace", "representation_updates"}}
    repeated, again = carry.owner_scope_document(after, _owner_cohort_captured(recipes["identity"], after))
    assert repeated == after and again["owner_scope_operation_status"] == "ALREADY_CURRENT_SCOPE"


@pytest.mark.parametrize("change", ["borrowed_sources", "borrowed_spec", "unbound_selector", "unknown_policy", "short_denominator"])
def test_identity_owner_captured_fields_refuse_foreign_or_unbound_recipe(tmp_path: Path, change: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    recipes, before = _identity_owner_transition_fixture(tmp_path)
    captured = _owner_cohort_captured(recipes["identity"], before)
    if change == "borrowed_sources":
        captured["source_bindings"] = recipes["event-space-time"]["source_bindings"]
    elif change == "borrowed_spec":
        captured["spec_digest"] = recipes["hyper-owner-train"]["spec_digest"]
    elif change == "unbound_selector":
        captured["cohort"] = "event-space-time"
    elif change == "unknown_policy":
        captured["policy_digest"] = "sha256:" + "0" * 64
    else:
        captured["source_bindings"] = captured["source_bindings"][:-1]
    captured["review_digest"] = value_digest({key: value for key, value in captured.items() if key not in {"review_digest", "before_digest"}})
    with pytest.raises(ValueError):
        carry.owner_scope_document(before, captured)


def test_identity_owner_review_recipe_does_not_grant_selected_root_authority(tmp_path: Path) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    ledger, before = b"synthetic-ledger-binding", b"selected-target"
    (tmp_path / "reasons.vstd").write_bytes(ledger)
    (tmp_path / "objects.vstd").write_bytes(before)
    recipe = _owner_cohort_recipe("identity", carry._review_bytes_digest(ledger))
    assert carry._owner_scope_cohort_for_review_digest(tmp_path, value_digest(recipe)) == "identity"
    with pytest.raises(ValueError, match="OWNER_SCOPE_PROVIDER_ORIGIN_DIFFERS"):
        carry.require_owner_scope_transition(tmp_path, before, before, expected_review_digest=value_digest(recipe))
    (tmp_path / "reasons.vstd").write_bytes(b"changed-synthetic-ledger")
    with pytest.raises(ValueError, match="OWNER_SCOPE_INPUT_BINDING_DIFFERS"):
        carry._owner_scope_cohort_for_review_digest(tmp_path, value_digest(recipe))
    assert (tmp_path / "objects.vstd").read_bytes() == before


@pytest.mark.parametrize("status", ["APPLIES", "DOES_NOT_APPLY"])
def test_identity_owner_cohort_cannot_resolve_the_controller_question(tmp_path: Path, status: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    recipes, before = _identity_owner_transition_fixture(tmp_path)
    document, rows, _profile = carry._review_parts(before)
    next(row for row in rows if row["object_id"] == "vstd-identity")["classification"]["CONTROLLER"]["status"] = status
    mutated = _demand_wire(document)
    with pytest.raises(ValueError, match="OWNER_SCOPE_IDENTITY_CONTROLLER_DIFFERS"):
        carry.owner_scope_document(mutated, _owner_cohort_captured(recipes["identity"], mutated))


def _statics_primary_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, bytes, dict]:
    from verifier.runtime import package_original_kind_catalog_runtime as catalog
    from verifier.runtime import package_original_kind_profiles as profiles

    root, legacy = _statics_fixture(tmp_path, monkeypatch)
    current, _ = carry._statics_source_projection(legacy, promote=True)
    prior = deepcopy(profiles.profile_document(catalog.RUNTIME_PARTIAL_PROFILE))
    codec = next(row for row in prior["assignments"] if row["object_id"] == "vstd-package-source-profile-pending-codec")
    codec["scope_reason"] += " Explicit synthetic preceding metadata context."
    codec["decisions"][0]["reason"] += " Synthetic preceding reason, no historical authority."
    prior["canonical_digest"] = value_digest({key: value for key, value in prior.items() if key != "canonical_digest"})
    proof = carry.statics_primary_review_proof(prior)
    document = json.loads(current)
    selected = next(row for row in document["namespace"]["objects"] if row["object_id"] == carry._STATICS_SOURCE_OWNER)
    selected["classification"]["VERIFIER"]["reason"] = carry._statics_primary_reason_for_body(prior)
    before = _demand_wire(document)
    (root / "objects.vstd").write_bytes(before)
    return root, before, proof


def _statics_primary_publisher_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, bytes, dict, Path]:
    root, before, proof = _statics_primary_fixture(tmp_path, monkeypatch)
    census = "sha256:" + "d" * 64
    monkeypatch.setattr(refresh, "_require_installed_source_match", lambda selected: None)
    monkeypatch.setattr(refresh, "_source_coordinate", lambda selected: (census, {}))
    monkeypatch.setattr(refresh.self_polish_estate, "_git_coordinate", lambda selected: {
        "repository": "https://github.com/TimeLordRaps/verifier.git", "revision": "1" * 40})
    return root, before, proof, tmp_path / "primary-journal"


def test_statics_primary_explicit_full_body_changes_one_reason_and_no_association(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, before, proof = _statics_primary_fixture(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="STATICS_SOURCE_PARTIAL_PROFILE_TRANSITION"):
        carry._statics_source_context(before)
    captured = carry.capture_statics_current_primary_review(root, before, proof=proof)
    assert captured["eligible"] and captured["primary_review_supported"]
    after, state = carry.statics_current_primary_review_document(before, captured, proof=proof)
    assert state["primary_reason_changed"] and state["promoted_association_count"] == 0
    assert state["fulfillment"] == "NOT_ESTABLISHED"
    original, updated = json.loads(before), json.loads(after)
    prior_reason = next(row for row in original["namespace"]["objects"] if row["object_id"] == carry._STATICS_SOURCE_OWNER)["classification"]["VERIFIER"]["reason"]
    next(row for row in updated["namespace"]["objects"] if row["object_id"] == carry._STATICS_SOURCE_OWNER)["classification"]["VERIFIER"]["reason"] = prior_reason
    assert canonical_bytes(updated) + b"\n" == before
    assert carry._review_parts(before)[2] == carry._review_parts(after)[2]
    assert (root / "objects.vstd").read_bytes() == before
    carry.require_statics_current_primary_review_transition(root, before, after, proof=proof,
        expected_review_digest=captured["review_digest"])
    recaptured = carry.capture_statics_current_primary_review(root, after, proof=proof)
    assert recaptured["review_digest"] == captured["review_digest"]
    assert carry.statics_current_primary_review_document(after, recaptured, proof=proof)[0] == after


@pytest.mark.parametrize("change", ["digest-only", "unsealed", "other-assignment", "selected-assignment", "profile-header", "codec-status", "duplicate-assignment", "oversized"])
def test_statics_primary_full_witness_refuses_unreviewed_or_unbound_content(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    _, before, proof = _statics_primary_fixture(tmp_path, monkeypatch)
    invalid = deepcopy(proof)
    prior = invalid["prior_profile"]
    codec = next(row for row in prior["assignments"] if row["object_id"] == "vstd-package-source-profile-pending-codec")
    if change == "digest-only":
        invalid["prior_profile"] = {"canonical_digest": prior["canonical_digest"]}
    elif change in {"unsealed", "oversized"}:
        codec["scope_reason"] += " altered" if change == "unsealed" else "x" * (256 * 1024)
    elif change == "other-assignment":
        next(row for row in prior["assignments"] if row["object_id"] not in {carry._STATICS_SOURCE_OWNER, codec["object_id"]})["scope_reason"] += " unreviewed"
    elif change == "selected-assignment":
        next(row for row in prior["assignments"] if row["object_id"] == carry._STATICS_SOURCE_OWNER)["scope_reason"] += " unreviewed"
    elif change == "profile-header":
        prior["revision"] += 1
    elif change == "codec-status":
        codec["decisions"][0]["status"] = "UNRESOLVED"
    else:
        prior["assignments"][1] = deepcopy(prior["assignments"][0])
    if change not in {"digest-only", "unsealed"}:
        prior["canonical_digest"] = value_digest({key: value for key, value in prior.items() if key != "canonical_digest"})
    with pytest.raises((TypeError, ValueError)):
        carry._statics_primary_review_context(before, invalid)


def test_statics_primary_requires_all44_recorded_and_refuses_selected_pending(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, before, proof = _statics_primary_fixture(tmp_path, monkeypatch)
    document, rows, profile = carry._review_parts(before)
    baseline = deepcopy(carry.baseline_profile(profile))
    body = {key: value for key, value in baseline.items() if key != "digest"}
    table = [json.loads(value) for value in body["binding_sets"]]
    record = next(value.split("\t") for value in body["records"] if value.split("\t")[0] == carry._STATICS_SOURCE_PATH)
    binding = next(value for value in table[int(record[3])] if value["object_id"] == carry._STATICS_SOURCE_OWNER)
    binding["classifications"].remove("VERIFIER")
    body["binding_sets"] = [canonical_bytes(value).decode() for value in table]
    incomplete = {**body, "digest": value_digest(body)}
    pending = carry.carry_profile(incomplete, rows, predecessor_digest=carry._review_bytes_digest(before))
    assert carry.inspect_profile(pending, rows)["pending_association_count"] == 1
    _demand_replace_graph_profile(document, pending)
    with pytest.raises(ValueError, match="STATICS_SOURCE_PARTIAL_PROFILE_TRANSITION|STATICS_PRIMARY_CURRENT_RECORDED44_REQUIRED"):
        carry._statics_primary_review_context(_demand_wire(document), proof)


@pytest.mark.parametrize("change", ["source", "ledger", "provider-observer", "selected-audit"])
def test_statics_primary_current_inputs_cannot_be_resealed_away(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    from dataclasses import replace
    from verifier.runtime import package_original_kind_catalog_runtime as catalog

    root, before, proof = _statics_primary_fixture(tmp_path, monkeypatch)
    captured = carry.capture_statics_current_primary_review(root, before, proof=proof)
    after, _ = carry.statics_current_primary_review_document(before, captured, proof=proof)
    if change == "source":
        source = root / carry._STATICS_SOURCE_PATH
        source.write_bytes(source.read_bytes() + b"\n# unreviewed source bytes\n")
    elif change == "ledger":
        ledger = root / "reasons.vstd"
        ledger.write_bytes(ledger.read_bytes() + b"\n# changed sole-ledger bytes\n")
    elif change == "selected-audit":
        monkeypatch.setattr(catalog, "RUNTIME_ORIGINAL_KIND_AUDITS", tuple(
            replace(row, scope_reason=row.scope_reason + " unreviewed") if row.object_id == carry._STATICS_SOURCE_OWNER else row
            for row in catalog.RUNTIME_ORIGINAL_KIND_AUDITS))
    else:
        read_original = carry._read_review_regular
        def changed_provider(path: Path, *, root: Path, limit: int, target: Path | None = None) -> bytes:
            raw = read_original(path, root=root, limit=limit, target=target)
            return raw + b"\n# simulated distinct provider observation\n" if path.name == "package_manifest_refresh.py" else raw
        monkeypatch.setattr(carry, "_read_review_regular", changed_provider)
    with pytest.raises((OSError, TypeError, ValueError)):
        carry.require_statics_current_primary_review_transition(root, before, after, proof=proof,
            expected_review_digest=captured["review_digest"])


def test_statics_primary_publisher_seals_full_proof_and_retains_prepared_body(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, before, proof, journal = _statics_primary_publisher_fixture(tmp_path, monkeypatch)
    plan = refresh._inspect_pending_profile_operation(root, operation=carry.STATICS_PRIMARY_REVIEW_OPERATION,
        primary_review_proof=proof)
    changed = dict(plan)
    changed["pending_review_proof"] = deepcopy(proof)
    changed["pending_review_proof"]["prior_profile"]["claim_boundary"] += " changed after seal"
    with pytest.raises(refresh.ManifestRefreshError, match="PLAN_MUTATED"):
        refresh.publish_manifest_refresh(changed, journal_root=journal)
    receipt = refresh.publish_manifest_refresh(plan, journal_root=journal)
    prepared = json.loads(next(journal.rglob("prepared.json")).read_bytes())
    assert prepared["pending_review_proof"] == proof == receipt["pending_review_proof"]
    assert prepared["pending_review_proof_digest"] == value_digest(proof)
    assert prepared["pending_review_digest"] == plan["pending_review_digest"]
    assert next(journal.rglob("*.vstd")).read_bytes() == before
    outcome = refresh.review_statics_current_primary(root, prior_profile=proof["prior_profile"], mode="auto", journal_root=journal)
    assert outcome["status"] == "UNKNOWN" and outcome["manifest_write_status"] == "NOT_WRITTEN"
    assert outcome["promoted_association_count"] == 0 and not outcome["primary_reason_changed"]
    assert outcome["fulfillment"] == "NOT_ESTABLISHED"


def test_statics_primary_resealed_plan_cannot_change_an_unrelated_answer_or_graph(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, before, proof, journal = _statics_primary_publisher_fixture(tmp_path, monkeypatch)
    plan = refresh._inspect_pending_profile_operation(root, operation=carry.STATICS_PRIMARY_REVIEW_OPERATION,
        primary_review_proof=proof)
    document = json.loads(plan["after"])
    document["namespace"]["objects"][0]["reason"] += " unreviewed unrelated value"
    changed = dict(plan, after=_demand_wire(document), after_digest=carry._review_bytes_digest(_demand_wire(document)))
    resealed = refresh._seal_plan(changed)
    with pytest.raises(refresh.ManifestRefreshError, match="STATICS_PRIMARY_REVIEW_INVALID"):
        refresh.publish_manifest_refresh(resealed, journal_root=journal)
    assert (root / "objects.vstd").read_bytes() == before


@pytest.mark.parametrize("where,change", [("prepared", None), ("after", None), ("after", "source"), ("after", "ledger"), ("after", "proof"), ("after", "mechanism")])
def test_statics_primary_fresh_recovery_requires_exact_prior_proof_and_current_authority(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str, change: str | None) -> None:
    root, before, proof = _statics_primary_fixture(tmp_path, monkeypatch)
    journal = tmp_path / "primary-journal"
    proof_file = tmp_path / "prior-profile.json"
    proof_file.write_bytes(canonical_bytes(proof["prior_profile"]))
    child = r'''
from pathlib import Path
import hashlib,json,os,sys
sys.path.insert(0,sys.argv[1])
from verifier.runtime import package_manifest_refresh as refresh
root,journal,proof_file=map(Path,sys.argv[2:5])
refresh._require_installed_source_match=lambda selected:None
refresh._source_coordinate=lambda selected:("sha256:"+"d"*64,{})
refresh.self_polish_estate._git_coordinate=lambda selected:{"repository":"https://github.com/TimeLordRaps/verifier.git","revision":"1"*40}
refresh.tier_zero_manifest.source_content_coordinate=refresh.self_polish_estate._git_coordinate
def inventory(selected:Path)->dict:
    files={path.relative_to(selected).as_posix():refresh._digest(path.read_bytes()) for path in selected.rglob("*") if path.is_file()}
    return {"inventory":files,"census_digest":refresh.tier_zero_profile.value_digest(files),"unavailable":None}
refresh.package_manifest_migration._capture_source_inventory=inventory
if sys.argv[5].startswith("interrupt-"):
    if sys.argv[5].endswith("prepared"):
        original_write=refresh._exclusive_or_equal
        def write_then_exit(path:Path,raw:bytes)->None:
            original_write(path,raw)
            if path.name=="prepared.json":os._exit(23)
        refresh._exclusive_or_equal=write_then_exit
    else:
        original_replace=refresh.os.replace
        def replace_then_exit(source:object,destination:object)->None:
            original_replace(source,destination)
            os._exit(23)
        refresh.os.replace=replace_then_exit
if sys.argv[5]=="recover-mechanism":refresh._mechanism_digest=lambda:"sha256:"+"f"*64
try:
    outcome=refresh.review_statics_current_primary(root,prior_profile=json.loads(proof_file.read_bytes()),mode="auto",journal_root=journal)
except (refresh.ManifestRefreshError,ValueError) as exc:
    print(type(exc).__name__+":"+str(exc),file=sys.stderr)
    sys.exit(24)
assert outcome["status"]=="UNKNOWN" and outcome["promoted_association_count"]==0
print(json.dumps({"key":hashlib.sha256(refresh._PLAN_SEAL_KEY).hexdigest(),"outcome":outcome}))
'''
    source_root = str(Path(namespace_contracts.__file__).resolve().parents[2])
    argv = [sys.executable, "-I", "-B", "-c", child, source_root, str(root), str(journal), str(proof_file)]
    first = subprocess.run([*argv, "interrupt-" + where], capture_output=True, text=True, timeout=30)
    assert first.returncode == 23, first.stderr
    prepared = json.loads(next(journal.rglob("prepared.json")).read_bytes())
    assert prepared["pending_review_proof"] == proof
    before_recovery = (root / "objects.vstd").read_bytes()
    if change == "source":
        source = root / carry._STATICS_SOURCE_PATH
        source.write_bytes(source.read_bytes() + b"\n# unreviewed after replace\n")
    elif change == "ledger":
        ledger = root / "reasons.vstd"
        ledger.write_bytes(ledger.read_bytes() + b"\n# unreviewed after replace\n")
    elif change == "proof":
        altered = deepcopy(proof["prior_profile"])
        codec = next(row for row in altered["assignments"] if row["object_id"] == "vstd-package-source-profile-pending-codec")
        codec["scope_reason"] += " alternative unrecorded prior body"
        altered["canonical_digest"] = value_digest({key: value for key, value in altered.items() if key != "canonical_digest"})
        proof_file.write_bytes(canonical_bytes(altered))
    recovered = subprocess.run([*argv, "recover-" + (change or "same")], capture_output=True, text=True, timeout=30)
    if change is not None:
        assert recovered.returncode == 24, recovered.stdout + recovered.stderr
        if change == "proof":
            assert "MANIFEST_REFRESH_RECOVERY_TRANSACTION_MISMATCH" in recovered.stderr
        assert (root / "objects.vstd").read_bytes() == before_recovery
        assert list(journal.rglob("active.lock"))
    else:
        assert recovered.returncode == 0, recovered.stderr
        result = json.loads(recovered.stdout)
        assert result["outcome"]["manifest_write_status"] in {"WRITTEN", "RECOVERED_PRIOR_WRITE"}
        assert (root / "objects.vstd").read_bytes() != before
        repeat = subprocess.run([*argv, "repeat"], capture_output=True, text=True, timeout=30)
        assert repeat.returncode == 0, repeat.stderr
        repeated = json.loads(repeat.stdout)
        assert repeated["key"] != result["key"]
        assert repeated["outcome"]["manifest_write_status"] == "NOT_WRITTEN"
        assert not list(journal.rglob("active.lock"))


@pytest.mark.parametrize("change", ["unknown-field", "assignment-count", "long-text", "cumulative-text", "escaped-wire", "malformed"])
def test_statics_primary_oversized_proof_refuses_before_serializer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    _, _, proof = _statics_primary_fixture(tmp_path, monkeypatch)
    invalid = deepcopy(proof["prior_profile"])
    if change == "unknown-field":
        invalid["unregistered"] = "x" * 20000
    elif change == "assignment-count":
        invalid["assignments"].append(deepcopy(invalid["assignments"][0]))
    elif change == "long-text":
        invalid["assignments"][0]["scope_reason"] = "x" * 16385
    elif change == "cumulative-text":
        for row in invalid["assignments"]:
            row["scope_reason"] = "x" * 4096
    elif change == "escaped-wire":
        for row in invalid["assignments"][:2]:
            row["scope_reason"] = chr(0x10000) * 16000
    else:
        invalid = {}
    calls = []
    def forbidden_serializer(value: object) -> bytes:
        calls.append(value)
        raise AssertionError("Malformed/oversized proof reached the serializer")
    monkeypatch.setattr(carry, "canonical_bytes", forbidden_serializer)
    with pytest.raises(ValueError, match="STATICS_PRIMARY_PROFILE_"):
        carry._statics_primary_profile_body(invalid)
    assert calls == []


def test_statics_primary_formatter_equals_official_full_profile_applicator_and_compiler(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib
    from verifier.runtime import package_original_kind_catalog_runtime as catalog
    from verifier.runtime import package_original_kind_profiles as profiles
    from verifier.runtime import package_original_kind_review as original_review

    _, _, proof = _statics_primary_fixture(tmp_path, monkeypatch)
    bodies = (proof["prior_profile"], profiles.profile_document(catalog.RUNTIME_PARTIAL_PROFILE))
    root = tmp_path / "official-formatter"
    root.mkdir()
    # These finite synthetic source bytes exercise the official formatter;
    # they establish no semantic review of the other79 profile assignments.
    paths = sorted({path for body in bodies for row in body["assignments"] for path in row["expected_owned_paths"]})
    files = {}
    for path in paths:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = b"# source for official reason-format projection only\n"
        target.write_bytes(raw)
        files[path] = "sha256:" + hashlib.sha256(raw).hexdigest()
    for body in bodies:
        assignments = tuple(profiles.OriginalKindAssignment(
            row["object_id"], row["expected_primary"], tuple(row["expected_owned_paths"]),
            row["expected_owned_path_set_digest"], row["scope_reason"],
            tuple(profiles.OriginalKindDecision(decision["kind"], decision["status"], decision["reason"],
                tuple(decision.get("evidence_paths", []))) for decision in row["decisions"]))
            for row in body["assignments"])
        full_profile = profiles.OriginalKindProfile(body["profile_id"], body["revision"], body["claim_boundary"],
            assignments, body["canonical_digest"])
        assert profiles.profile_document(profiles.validate_profile(full_profile)) == body
        rows = {row["object_id"]: {"object_id": row["object_id"], "kind": row["expected_primary"],
            "specializations": [], "surfaces": ["file:" + path for path in row["expected_owned_paths"]],
            "classification": {kind: {"status": "UNRESOLVED", "reason": "Unresolved formatter fixture; no semantic claim.", "evidence": []}
                for kind in profiles.ORIGINAL_NON_OBJECT_KINDS}} for row in body["assignments"]}
        applied = original_review.apply_original_kind_profile(root, rows, files, full_profile,
            unestablished_primary="record")
        primary = applied[carry._STATICS_SOURCE_OWNER]["classification"]["VERIFIER"]
        assert primary["status"] == "APPLIES"
        expected = migration._compiled_classification_reason(primary["status"], primary["reason"])
        assert carry._statics_primary_reason_for_body(body) == expected


def test_statics_primary_already_current_is_fresh_review_without_prior_transaction_claim(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, before, proof, journal = _statics_primary_publisher_fixture(tmp_path, monkeypatch)
    capture = carry.capture_statics_current_primary_review(root, before, proof=proof)
    current, _ = carry.statics_current_primary_review_document(before, capture, proof=proof)
    # Install the candidate only as fixture data: no prior publication is inferred.
    (root / "objects.vstd").write_bytes(current)
    different = deepcopy(proof["prior_profile"])
    codec = next(row for row in different["assignments"] if row["object_id"] == "vstd-package-source-profile-pending-codec")
    codec["scope_reason"] += " Another explicitly supplied prior context."
    different["canonical_digest"] = value_digest({key: value for key, value in different.items() if key != "canonical_digest"})
    other_proof = carry.statics_primary_review_proof(different)
    other_capture = carry.capture_statics_current_primary_review(root, current, proof=other_proof)
    assert other_capture["eligible"] and other_capture["review_digest"] != capture["review_digest"]
    assert other_capture["proof_digest"] != capture["proof_digest"]
    result = refresh.review_statics_current_primary(root, prior_profile=different, mode="auto", journal_root=journal)
    assert result["manifest_write_status"] == "NOT_WRITTEN" and not result["primary_reason_changed"]
    assert result["promoted_association_count"] == 0
    assert result["current_primary_review_basis"] == "FRESH_CURRENT_ROOT_REDERIVATION"
    assert result["prior_transaction_continuity"] == "NOT_ESTABLISHED"
    assert (root / "objects.vstd").read_bytes() == current


# Frozen prospective status/key data is a synthetic preservation oracle only.
_FINITE9_IDS = ('vstd-actor', 'vstd-agent', 'vstd-architecture', 'vstd-benchmark', 'vstd-bot', 'vstd-collective', 'vstd-human', 'vstd-receipt', 'vstd-role')
_FINITE9_AGENCY_IDS = ('vstd-actor', 'vstd-agent', 'vstd-architecture', 'vstd-benchmark', 'vstd-bot', 'vstd-collective', 'vstd-human')
_FINITE9_STORED_SPECIALIZATIONS = {'vstd-actor': ('POLICY',
                'PROTOCOL',
                'ACTUATOR',
                'ASSET',
                'CONTROLLER',
                'FINBOT',
                'LEDGER',
                'MARKET',
                'MEASUREMENT',
                'ROBOT',
                'SENSOR',
                'TRANSACTION'),
 'vstd-agent': ('POLICY',
                'ACTUATOR',
                'ASSET',
                'CONTROLLER',
                'FINBOT',
                'LEDGER',
                'MARKET',
                'MEASUREMENT',
                'PROTOCOL',
                'ROBOT',
                'SENSOR',
                'TRANSACTION'),
 'vstd-architecture': ('POLICY',
                       'ACTUATOR',
                       'ASSET',
                       'CONTROLLER',
                       'FINBOT',
                       'LEDGER',
                       'MARKET',
                       'MEASUREMENT',
                       'PROTOCOL',
                       'ROBOT',
                       'SENSOR',
                       'TRANSACTION'),
 'vstd-benchmark': ('MEASUREMENT',
                    'POLICY',
                    'ACTUATOR',
                    'ASSET',
                    'CONTROLLER',
                    'FINBOT',
                    'LEDGER',
                    'MARKET',
                    'PROTOCOL',
                    'ROBOT',
                    'SENSOR',
                    'TRANSACTION'),
 'vstd-bot': ('CONTROLLER',
              'ACTUATOR',
              'PROTOCOL',
              'POLICY',
              'ASSET',
              'FINBOT',
              'LEDGER',
              'MARKET',
              'MEASUREMENT',
              'ROBOT',
              'SENSOR',
              'TRANSACTION'),
 'vstd-collective': ('POLICY',
                     'PROTOCOL',
                     'ACTUATOR',
                     'ASSET',
                     'CONTROLLER',
                     'FINBOT',
                     'LEDGER',
                     'MARKET',
                     'MEASUREMENT',
                     'ROBOT',
                     'SENSOR',
                     'TRANSACTION'),
 'vstd-human': ('POLICY',
                'PROTOCOL',
                'ACTUATOR',
                'ASSET',
                'CONTROLLER',
                'FINBOT',
                'LEDGER',
                'MARKET',
                'MEASUREMENT',
                'ROBOT',
                'SENSOR',
                'TRANSACTION')}
_FINITE9_RETAINED_STATUSES = {'vstd-actor': {'ACTOR': 'APPLIES',
                'ACTUATOR': 'APPLIES',
                'AGENT': 'APPLIES',
                'ARCH': 'APPLIES',
                'ASSET': 'APPLIES',
                'BENCH': 'APPLIES',
                'BOT': 'APPLIES',
                'COLLECTIVE': 'APPLIES',
                'CONTROLLER': 'APPLIES',
                'DATA': 'APPLIES',
                'ENV': 'APPLIES',
                'EVENT': 'APPLIES',
                'FINBOT': 'APPLIES',
                'GRAPH': 'APPLIES',
                'HARDWARE': 'APPLIES',
                'HARNESS': 'APPLIES',
                'HUMAN': 'APPLIES',
                'HYPER': 'APPLIES',
                'IDENTITY': 'APPLIES',
                'LEDGER': 'APPLIES',
                'MARKET': 'APPLIES',
                'MEASUREMENT': 'APPLIES',
                'MODEL': 'APPLIES',
                'OWNER': 'APPLIES',
                'POLICY': 'APPLIES',
                'PROTOCOL': 'APPLIES',
                'RECEIPT': 'APPLIES',
                'ROBOT': 'APPLIES',
                'ROLE': 'APPLIES',
                'SENSOR': 'APPLIES',
                'SIM': 'APPLIES',
                'SPACE': 'APPLIES',
                'TIME': 'APPLIES',
                'TOKEN': 'APPLIES',
                'TRAIN': 'APPLIES',
                'TRANSACTION': 'APPLIES',
                'VERIFIER': 'APPLIES'},
 'vstd-agent': {'ACTOR': 'APPLIES',
                'ACTUATOR': 'APPLIES',
                'AGENT': 'APPLIES',
                'ARCH': 'APPLIES',
                'ASSET': 'APPLIES',
                'BENCH': 'APPLIES',
                'BOT': 'APPLIES',
                'COLLECTIVE': 'APPLIES',
                'CONTROLLER': 'APPLIES',
                'DATA': 'APPLIES',
                'ENV': 'APPLIES',
                'EVENT': 'APPLIES',
                'FINBOT': 'APPLIES',
                'GRAPH': 'APPLIES',
                'HARDWARE': 'APPLIES',
                'HARNESS': 'APPLIES',
                'HUMAN': 'APPLIES',
                'HYPER': 'APPLIES',
                'IDENTITY': 'APPLIES',
                'LEDGER': 'APPLIES',
                'MARKET': 'APPLIES',
                'MEASUREMENT': 'APPLIES',
                'MODEL': 'APPLIES',
                'OWNER': 'APPLIES',
                'POLICY': 'APPLIES',
                'PROTOCOL': 'APPLIES',
                'RECEIPT': 'APPLIES',
                'ROBOT': 'APPLIES',
                'ROLE': 'APPLIES',
                'SENSOR': 'APPLIES',
                'SIM': 'APPLIES',
                'SPACE': 'APPLIES',
                'TIME': 'APPLIES',
                'TOKEN': 'APPLIES',
                'TRAIN': 'APPLIES',
                'TRANSACTION': 'APPLIES',
                'VERIFIER': 'APPLIES'},
 'vstd-architecture': {'ACTOR': 'APPLIES',
                       'ACTUATOR': 'APPLIES',
                       'AGENT': 'APPLIES',
                       'ARCH': 'APPLIES',
                       'ASSET': 'APPLIES',
                       'BENCH': 'APPLIES',
                       'BOT': 'APPLIES',
                       'COLLECTIVE': 'APPLIES',
                       'CONTROLLER': 'APPLIES',
                       'DATA': 'APPLIES',
                       'ENV': 'APPLIES',
                       'EVENT': 'APPLIES',
                       'FINBOT': 'APPLIES',
                       'GRAPH': 'APPLIES',
                       'HARDWARE': 'APPLIES',
                       'HARNESS': 'APPLIES',
                       'HUMAN': 'APPLIES',
                       'HYPER': 'APPLIES',
                       'IDENTITY': 'APPLIES',
                       'LEDGER': 'APPLIES',
                       'MARKET': 'APPLIES',
                       'MEASUREMENT': 'APPLIES',
                       'MODEL': 'APPLIES',
                       'OWNER': 'APPLIES',
                       'POLICY': 'APPLIES',
                       'PROTOCOL': 'APPLIES',
                       'RECEIPT': 'APPLIES',
                       'ROBOT': 'APPLIES',
                       'ROLE': 'APPLIES',
                       'SENSOR': 'APPLIES',
                       'SIM': 'APPLIES',
                       'SPACE': 'APPLIES',
                       'TIME': 'APPLIES',
                       'TOKEN': 'APPLIES',
                       'TRAIN': 'APPLIES',
                       'TRANSACTION': 'APPLIES',
                       'VERIFIER': 'APPLIES'},
 'vstd-benchmark': {'ACTOR': 'APPLIES',
                    'ACTUATOR': 'APPLIES',
                    'AGENT': 'APPLIES',
                    'ARCH': 'APPLIES',
                    'ASSET': 'APPLIES',
                    'BENCH': 'APPLIES',
                    'BOT': 'APPLIES',
                    'COLLECTIVE': 'APPLIES',
                    'CONTROLLER': 'APPLIES',
                    'DATA': 'APPLIES',
                    'ENV': 'APPLIES',
                    'EVENT': 'APPLIES',
                    'FINBOT': 'APPLIES',
                    'GRAPH': 'APPLIES',
                    'HARDWARE': 'APPLIES',
                    'HARNESS': 'APPLIES',
                    'HUMAN': 'APPLIES',
                    'HYPER': 'APPLIES',
                    'IDENTITY': 'APPLIES',
                    'LEDGER': 'APPLIES',
                    'MARKET': 'APPLIES',
                    'MEASUREMENT': 'APPLIES',
                    'MODEL': 'APPLIES',
                    'OWNER': 'APPLIES',
                    'POLICY': 'APPLIES',
                    'PROTOCOL': 'APPLIES',
                    'RECEIPT': 'APPLIES',
                    'ROBOT': 'APPLIES',
                    'ROLE': 'APPLIES',
                    'SENSOR': 'APPLIES',
                    'SIM': 'APPLIES',
                    'SPACE': 'APPLIES',
                    'TIME': 'APPLIES',
                    'TOKEN': 'APPLIES',
                    'TRAIN': 'APPLIES',
                    'TRANSACTION': 'APPLIES',
                    'VERIFIER': 'APPLIES'},
 'vstd-bot': {'ACTOR': 'APPLIES',
              'ACTUATOR': 'APPLIES',
              'AGENT': 'APPLIES',
              'ARCH': 'APPLIES',
              'ASSET': 'APPLIES',
              'BENCH': 'APPLIES',
              'BOT': 'APPLIES',
              'COLLECTIVE': 'APPLIES',
              'CONTROLLER': 'APPLIES',
              'DATA': 'APPLIES',
              'ENV': 'APPLIES',
              'EVENT': 'APPLIES',
              'FINBOT': 'APPLIES',
              'GRAPH': 'APPLIES',
              'HARDWARE': 'APPLIES',
              'HARNESS': 'APPLIES',
              'HUMAN': 'APPLIES',
              'HYPER': 'APPLIES',
              'IDENTITY': 'APPLIES',
              'LEDGER': 'APPLIES',
              'MARKET': 'APPLIES',
              'MEASUREMENT': 'APPLIES',
              'MODEL': 'APPLIES',
              'OWNER': 'APPLIES',
              'POLICY': 'APPLIES',
              'PROTOCOL': 'APPLIES',
              'RECEIPT': 'APPLIES',
              'ROBOT': 'APPLIES',
              'ROLE': 'APPLIES',
              'SENSOR': 'APPLIES',
              'SIM': 'APPLIES',
              'SPACE': 'APPLIES',
              'TIME': 'APPLIES',
              'TOKEN': 'APPLIES',
              'TRAIN': 'APPLIES',
              'TRANSACTION': 'APPLIES',
              'VERIFIER': 'APPLIES'},
 'vstd-collective': {'ACTOR': 'APPLIES',
                     'ACTUATOR': 'APPLIES',
                     'AGENT': 'APPLIES',
                     'ARCH': 'APPLIES',
                     'ASSET': 'APPLIES',
                     'BENCH': 'APPLIES',
                     'BOT': 'APPLIES',
                     'COLLECTIVE': 'APPLIES',
                     'CONTROLLER': 'APPLIES',
                     'DATA': 'APPLIES',
                     'ENV': 'APPLIES',
                     'EVENT': 'APPLIES',
                     'FINBOT': 'APPLIES',
                     'GRAPH': 'APPLIES',
                     'HARDWARE': 'APPLIES',
                     'HARNESS': 'APPLIES',
                     'HUMAN': 'APPLIES',
                     'HYPER': 'APPLIES',
                     'IDENTITY': 'APPLIES',
                     'LEDGER': 'APPLIES',
                     'MARKET': 'APPLIES',
                     'MEASUREMENT': 'APPLIES',
                     'MODEL': 'APPLIES',
                     'OWNER': 'APPLIES',
                     'POLICY': 'APPLIES',
                     'PROTOCOL': 'APPLIES',
                     'RECEIPT': 'APPLIES',
                     'ROBOT': 'APPLIES',
                     'ROLE': 'APPLIES',
                     'SENSOR': 'APPLIES',
                     'SIM': 'APPLIES',
                     'SPACE': 'APPLIES',
                     'TIME': 'APPLIES',
                     'TOKEN': 'APPLIES',
                     'TRAIN': 'APPLIES',
                     'TRANSACTION': 'APPLIES',
                     'VERIFIER': 'APPLIES'},
 'vstd-human': {'ACTOR': 'APPLIES',
                'ACTUATOR': 'APPLIES',
                'AGENT': 'APPLIES',
                'ARCH': 'APPLIES',
                'ASSET': 'APPLIES',
                'BENCH': 'APPLIES',
                'BOT': 'APPLIES',
                'COLLECTIVE': 'APPLIES',
                'CONTROLLER': 'APPLIES',
                'DATA': 'APPLIES',
                'ENV': 'APPLIES',
                'EVENT': 'APPLIES',
                'FINBOT': 'APPLIES',
                'GRAPH': 'APPLIES',
                'HARDWARE': 'APPLIES',
                'HARNESS': 'APPLIES',
                'HUMAN': 'APPLIES',
                'HYPER': 'APPLIES',
                'IDENTITY': 'APPLIES',
                'LEDGER': 'APPLIES',
                'MARKET': 'APPLIES',
                'MEASUREMENT': 'APPLIES',
                'MODEL': 'APPLIES',
                'OWNER': 'APPLIES',
                'POLICY': 'APPLIES',
                'PROTOCOL': 'APPLIES',
                'RECEIPT': 'APPLIES',
                'ROBOT': 'APPLIES',
                'ROLE': 'APPLIES',
                'SENSOR': 'APPLIES',
                'SIM': 'APPLIES',
                'SPACE': 'APPLIES',
                'TIME': 'APPLIES',
                'TOKEN': 'APPLIES',
                'TRAIN': 'APPLIES',
                'TRANSACTION': 'APPLIES',
                'VERIFIER': 'APPLIES'},
 'vstd-receipt': {'ACTOR': 'APPLIES',
                  'ACTUATOR': 'DOES_NOT_APPLY',
                  'AGENT': 'APPLIES',
                  'ARCH': 'APPLIES',
                  'ASSET': 'DOES_NOT_APPLY',
                  'BENCH': 'APPLIES',
                  'BOT': 'APPLIES',
                  'COLLECTIVE': 'APPLIES',
                  'CONTROLLER': 'DOES_NOT_APPLY',
                  'DATA': 'APPLIES',
                  'ENV': 'APPLIES',
                  'EVENT': 'APPLIES',
                  'FINBOT': 'DOES_NOT_APPLY',
                  'GRAPH': 'APPLIES',
                  'HARDWARE': 'APPLIES',
                  'HARNESS': 'APPLIES',
                  'HUMAN': 'APPLIES',
                  'HYPER': 'APPLIES',
                  'IDENTITY': 'APPLIES',
                  'LEDGER': 'UNRESOLVED',
                  'MARKET': 'DOES_NOT_APPLY',
                  'MEASUREMENT': 'DOES_NOT_APPLY',
                  'MODEL': 'APPLIES',
                  'OWNER': 'APPLIES',
                  'POLICY': 'APPLIES',
                  'PROTOCOL': 'APPLIES',
                  'RECEIPT': 'APPLIES',
                  'ROBOT': 'DOES_NOT_APPLY',
                  'ROLE': 'APPLIES',
                  'SENSOR': 'DOES_NOT_APPLY',
                  'SIM': 'APPLIES',
                  'SPACE': 'APPLIES',
                  'TIME': 'APPLIES',
                  'TOKEN': 'APPLIES',
                  'TRAIN': 'APPLIES',
                  'TRANSACTION': 'DOES_NOT_APPLY',
                  'VERIFIER': 'APPLIES'},
 'vstd-role': {'ACTOR': 'APPLIES',
               'ACTUATOR': 'DOES_NOT_APPLY',
               'AGENT': 'APPLIES',
               'ARCH': 'APPLIES',
               'ASSET': 'DOES_NOT_APPLY',
               'BENCH': 'APPLIES',
               'BOT': 'APPLIES',
               'COLLECTIVE': 'APPLIES',
               'CONTROLLER': 'DOES_NOT_APPLY',
               'DATA': 'APPLIES',
               'ENV': 'APPLIES',
               'EVENT': 'APPLIES',
               'FINBOT': 'DOES_NOT_APPLY',
               'GRAPH': 'APPLIES',
               'HARDWARE': 'APPLIES',
               'HARNESS': 'APPLIES',
               'HUMAN': 'APPLIES',
               'HYPER': 'APPLIES',
               'IDENTITY': 'APPLIES',
               'LEDGER': 'DOES_NOT_APPLY',
               'MARKET': 'DOES_NOT_APPLY',
               'MEASUREMENT': 'DOES_NOT_APPLY',
               'MODEL': 'APPLIES',
               'OWNER': 'APPLIES',
               'POLICY': 'APPLIES',
               'PROTOCOL': 'APPLIES',
               'RECEIPT': 'APPLIES',
               'ROBOT': 'DOES_NOT_APPLY',
               'ROLE': 'APPLIES',
               'SENSOR': 'DOES_NOT_APPLY',
               'SIM': 'APPLIES',
               'SPACE': 'APPLIES',
               'TIME': 'APPLIES',
               'TOKEN': 'APPLIES',
               'TRAIN': 'APPLIES',
               'TRANSACTION': 'DOES_NOT_APPLY',
               'VERIFIER': 'APPLIES'}}
_FINITE9_RETAINED_OBLIGATION_IDS = ('ACTUATOR-0.1-command-to-effect', 'ACTUATOR-0.2-response-and-limits', 'ACTUATOR-0.3-feedback-and-interlocks', 'ASSET-0.1-identity-and-quantity', 'ASSET-0.2-issuance-and-redemption', 'ASSET-0.3-custody-and-encumbrance', 'CONTROLLER-0.1-feedback-and-authority', 'CONTROLLER-0.2-timing-and-stability', 'CONTROLLER-0.3-intervention-and-failure', 'FINBOT-0.1-agent-and-financial-authority', 'FINBOT-0.2-financial-exposure-and-dependencies', 'FINBOT-0.3-decisions-effects-and-recovery', 'LEDGER-0.1-authoritative-history', 'LEDGER-0.2-accounting-invariants', 'LEDGER-0.3-correction-and-recovery', 'MARKET-0.1-orders-and-access', 'MARKET-0.2-matching-and-allocation', 'MARKET-0.3-settlement-and-disruption', 'MEASUREMENT-0.1-phenomenon-and-method', 'MEASUREMENT-0.2-units-time-and-uncertainty', 'MEASUREMENT-0.3-validity-and-missingness', 'POLICY-0.1-rules-and-precedence', 'POLICY-0.2-authority-and-exceptions', 'POLICY-0.3-enforcement-and-decisions', 'PROTOCOL-0.1-participants-and-states', 'PROTOCOL-0.2-ordering-and-replay', 'PROTOCOL-0.3-failures-and-progress', 'ROBOT-0.1-agent-to-actuator-binding', 'ROBOT-0.2-physical-reach-and-observation', 'ROBOT-0.3-consequences-and-intervention', 'SENSOR-0.1-acquisition-and-observations', 'SENSOR-0.2-calibration-and-envelope', 'SENSOR-0.3-sampling-and-faults', 'TRANSACTION-0.1-effects-and-authority', 'TRANSACTION-0.2-commit-and-failure', 'TRANSACTION-0.3-retry-and-replay')


@pytest.mark.parametrize("owner", ["vstd-role", "vstd-receipt"])
def test_finite9_cohort_requires_exact_explicit_metadata(owner: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    spec, legacy, current = _owner_scope_test_rows(owner, cohort="agency-role-receipt")
    specs, audits, installed = carry._owner_scope_context("agency-role-receipt")
    assert set(specs) == set(audits) == set(_FINITE9_IDS)
    assert len(spec.owned_paths) == (4 if owner == "vstd-role" else 5)
    assert len(current["surfaces"]) == (150 if owner == "vstd-role" else 206)
    assert spec.specializations == ("POLICY", "PROTOCOL") and spec.root_role_decisions == ()
    assert spec.operands == (() if owner == "vstd-role" else (("hardware", ("vstd-hardware",)), ("subject", ("vstd-package-object",))))
    assert carry._owner_scope_metadata(legacy, spec, installed[owner]) == "LEGACY"
    assert carry._owner_scope_metadata(current, spec, installed[owner]) == "CURRENT"
    assert not migration._reviewed_retained_owner_scope_installed([legacy], spec)
    assert migration._reviewed_retained_owner_scope_installed([current], spec)


@pytest.mark.parametrize("owner", ["vstd-role", "vstd-receipt"])
@pytest.mark.parametrize("change", ["payload", "reason", "missing_file", "missing_symbol", "missing_binding", "missing_export", "extra_symbol", "reorder", "transfer", "kind", "specialization"])
def test_finite9_cohort_refuses_foreign_metadata_or_surface(owner: str, change: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    spec, legacy, current = _owner_scope_test_rows(owner, cohort="agency-role-receipt")
    rows = [deepcopy(current)]
    if change in {"payload", "reason"}:
        rows[0][change] = legacy[change]
    elif change.startswith("missing_"):
        prefix = {"missing_file": "file:", "missing_symbol": "python:", "missing_binding": "python-binding:", "missing_export": "python-export:"}[change]
        rows[0]["surfaces"].remove(next(item for item in rows[0]["surfaces"] if item.startswith(prefix)))
    elif change == "extra_symbol":
        rows[0]["surfaces"].append("python:" + spec.owned_paths[0] + ":__foreign_symbol__")
    elif change == "reorder":
        rows[0]["surfaces"].reverse()
    elif change == "transfer":
        rows.append({"object_id": "off-catalog-owner", "surfaces": ["file:" + spec.owned_paths[0]]})
    elif change == "kind":
        rows[0]["kind"] = "OBJECT"
    else:
        rows[0]["specializations"].append("MEASUREMENT")
    assert not migration._reviewed_retained_owner_scope_installed(rows, spec)
    if change != "transfer":
        _, _, installed = carry._owner_scope_context("agency-role-receipt")
        with pytest.raises(ValueError):
            carry._owner_scope_metadata(rows[0], spec, installed[owner])


def test_finite9_recipe_keeps_all_previous_cohorts_separate() -> None:
    from verifier.runtime import package_source_profile_carry as carry
    ledger = "sha256:331b91c04ed942df8333eb264bf1eb6884065ad53c218f10a5d7c88438dffa57"
    names = ("event-space-time", "hyper-owner-train", "identity", "agency-role-receipt")
    recipes = {name: _owner_cohort_recipe(name, ledger) for name in names}
    assert [len(recipes[name]["source_bindings"]) for name in names] == [9, 11, 6, 34]
    assert len({value_digest(row) for row in recipes.values()}) == 4
    assert len({row["policy_digest"] for row in recipes.values()}) == 4
    assert value_digest(recipes["event-space-time"]) == "sha256:1db6a55d3a55e8180cad03024e128fdab22e9ae46b6522ed72f15f087f8623c4"
    for name, recipe in recipes.items():
        assert carry._owner_scope_cohort_for_policy_digest(recipe["policy_digest"]) == name
    assert set(carry._owner_scope_context()[0]) == {"vstd-event", "vstd-space", "vstd-time"}


def _finite9_owner_transition_fixture(tmp_path: Path) -> tuple[dict, bytes]:
    """Synthetic preservation data; no classification or demand authority."""
    from verifier.runtime import package_source_profile_carry as carry
    recipes, before = _identity_owner_transition_fixture(tmp_path)
    document, rows, _profile = carry._review_parts(before)
    registry = namespace_contracts.namespace_registry()
    requirements = {item["id"]: item for item in namespace_contracts.requirements_for(registry, tuple(registry))}
    for owner, statuses in _FINITE9_RETAINED_STATUSES.items():
        _spec, legacy, _current = _owner_scope_test_rows(owner, cohort="agency-role-receipt")
        row = next(item for item in rows if item["object_id"] == owner)
        row.update(legacy)
        row["classification"] = {kind: {"status": status, "reason": "UNRESOLVED." if status == "UNRESOLVED" else "Synthetic preserved answer.", "evidence": []} for kind, status in statuses.items()}
        row["obligations"] = {key: {"reason": "Synthetic preserved declaration; fulfillment NOT_ESTABLISHED.", "evidence": [], "declaration": {field: "NOT_ESTABLISHED" for field in requirements[key]["declaration_fields"]}} for key in _FINITE9_RETAINED_OBLIGATION_IDS}
    before = _demand_wire(document)
    package_manifest.validate_bridge(document)
    carry._review_parts(before)
    recipes["agency-role-receipt"] = _owner_cohort_recipe("agency-role-receipt", recipes["event-space-time"]["ledger_sha256"])
    return recipes, before


def test_finite9_metadata_preserves_all_answers_and_context_discrepancies(tmp_path: Path) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    from verifier.runtime import package_semantic_ownership_domains_context as context
    recipes, before = _finite9_owner_transition_fixture(tmp_path)
    initial, old_rows, old_profile = carry._review_parts(before)
    after, state = carry.owner_scope_document(before, _owner_cohort_captured(recipes["agency-role-receipt"], before))
    document, rows, profile = carry._review_parts(after)
    old, current = {row["object_id"]: row for row in old_rows}, {row["object_id"]: row for row in rows}
    assert state["status"] == "UNKNOWN" and state["fulfillment"] == "NOT_ESTABLISHED"
    assert canonical_bytes(profile) == canonical_bytes(old_profile)
    assert set(old) == set(current)
    assert sum(len(current[owner]["classification"]) for owner in ("vstd-role", "vstd-receipt")) == 74
    assert sum(len(current[owner]["obligations"]) for owner in ("vstd-role", "vstd-receipt")) == 72
    for owner, row in old.items():
        assert canonical_bytes(row["classification"]) == canonical_bytes(current[owner]["classification"])
        assert canonical_bytes(row["obligations"]) == canonical_bytes(current[owner]["obligations"])
        if owner in _FINITE9_IDS:
            assert {key: value for key, value in row.items() if key not in {"payload", "reason"}} == {key: value for key, value in current[owner].items() if key not in {"payload", "reason"}}
        else:
            assert row == current[owner]
    assert {key: value for key, value in initial.items() if key not in {"namespace", "representation_updates"}} == {key: value for key, value in document.items() if key not in {"namespace", "representation_updates"}}
    assert current["vstd-receipt"]["classification"]["LEDGER"]["status"] == "UNRESOLVED"
    assert current["vstd-receipt"]["classification"]["MEASUREMENT"]["status"] == "DOES_NOT_APPLY"
    source_questions = {(decision.object_id, decision.role): decision for decision in context.DOMAIN_CONTEXT_ROLE_DECISIONS}
    assert source_questions[("vstd-receipt", "MEASUREMENT")].status == "UNKNOWN"
    assert source_questions[("vstd-receipt", "LEDGER")].status == "DOES_NOT_APPLY"
    assert any(decision.object_id == "vstd-receipt" and decision.role == "MEASUREMENT" for decision in context.unknown_decisions())
    assert context.aggregation_blockers()
    for owner in _FINITE9_IDS:
        assert all(value == "NOT_ESTABLISHED" for answer in current[owner]["obligations"].values() for value in answer["declaration"].values())
    repeated, again = carry.owner_scope_document(after, _owner_cohort_captured(recipes["agency-role-receipt"], after))
    assert repeated == after and again["owner_scope_operation_status"] == "ALREADY_CURRENT_SCOPE"


@pytest.mark.parametrize("kind,status", [("LEDGER", "APPLIES"), ("LEDGER", "DOES_NOT_APPLY"), ("MEASUREMENT", "APPLIES"), ("MEASUREMENT", "UNRESOLVED")])
def test_finite9_handoff_cannot_resolve_retained_discrepancies(tmp_path: Path, kind: str, status: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    recipes, before = _finite9_owner_transition_fixture(tmp_path)
    document, rows, _profile = carry._review_parts(before)
    next(row for row in rows if row["object_id"] == "vstd-receipt")["classification"][kind]["status"] = status
    mutant = _demand_wire(document)
    with pytest.raises(ValueError, match="OWNER_SCOPE_FINITE9_ANSWERS_DIFFER"):
        carry.owner_scope_document(mutant, _owner_cohort_captured(recipes["agency-role-receipt"], mutant))


@pytest.mark.parametrize("change", ["borrowed_sources", "borrowed_spec", "unbound_selector", "unknown_policy", "short_sources"])
def test_finite9_recipe_refuses_unbound_or_foreign_capture(tmp_path: Path, change: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    recipes, before = _finite9_owner_transition_fixture(tmp_path)
    captured = _owner_cohort_captured(recipes["agency-role-receipt"], before)
    if change == "borrowed_sources":
        captured["source_bindings"] = recipes["event-space-time"]["source_bindings"]
    elif change == "borrowed_spec":
        captured["spec_digest"] = recipes["identity"]["spec_digest"]
    elif change == "unbound_selector":
        captured["cohort"] = "identity"
    elif change == "unknown_policy":
        captured["policy_digest"] = "sha256:" + "0" * 64
    else:
        captured["source_bindings"] = captured["source_bindings"][:-1]
    captured["review_digest"] = value_digest({key: value for key, value in captured.items() if key not in {"review_digest", "before_digest"}})
    with pytest.raises(ValueError):
        carry.owner_scope_document(before, captured)


def test_finite9_handoff_keeps_prior_cohorts_independently_replayable(tmp_path: Path) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    recipes, before = _finite9_owner_transition_fixture(tmp_path)
    after, _state = carry.owner_scope_document(before, _owner_cohort_captured(recipes["agency-role-receipt"], before))
    initial_rows = {row["object_id"]: row for row in carry._review_parts(after)[1]}
    for name in ("event-space-time", "hyper-owner-train", "identity"):
        after, status = carry.owner_scope_document(after, _owner_cohort_captured(recipes[name], after))
        assert status["status"] == "UNKNOWN" and status["fulfillment"] == "NOT_ESTABLISHED"
    final_rows = {row["object_id"]: row for row in carry._review_parts(after)[1]}
    for owner in _FINITE9_IDS:
        assert initial_rows[owner] == final_rows[owner]
    for name, recipe in recipes.items():
        repeated, state = carry.owner_scope_document(after, _owner_cohort_captured(recipe, after))
        assert repeated == after and state["owner_scope_operation_status"] == "ALREADY_CURRENT_SCOPE"


def test_finite9_partial_handoff_is_refused(tmp_path: Path) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    recipes, before = _finite9_owner_transition_fixture(tmp_path)
    after, _state = carry.owner_scope_document(before, _owner_cohort_captured(recipes["agency-role-receipt"], before))
    whole, complete_rows, _profile = carry._review_parts(after)
    document, rows, _profile = carry._review_parts(before)
    owner = "vstd-role"
    next(row for row in rows if row["object_id"] == owner).update(deepcopy(next(row for row in complete_rows if row["object_id"] == owner)))
    document["representation_updates"].append(deepcopy(next(item for item in whole["representation_updates"] if item["object_id"] == owner)))
    package_manifest.validate_bridge(document)
    partial = _demand_wire(document)
    with pytest.raises(ValueError, match="OWNER_SCOPE_PARTIAL_HANDOFF"):
        carry.owner_scope_document(partial, _owner_cohort_captured(recipes["agency-role-receipt"], partial))


@pytest.mark.parametrize("slot", ["hardware", "subject"])
def test_finite9_operand_transfer_is_refused(slot: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    spec, _legacy, current = _owner_scope_test_rows("vstd-receipt", cohort="agency-role-receipt")
    current["operands"][slot] = ["foreign-target"]
    _, _, installed = carry._owner_scope_context("agency-role-receipt")
    with pytest.raises(ValueError, match="OWNER_SCOPE_LAYOUT_DIFFERS"):
        carry._owner_scope_metadata(current, spec, installed["vstd-receipt"])
    assert not migration._reviewed_retained_owner_scope_installed([current], spec)


def test_finite9_recipe_never_grants_selected_root_authority(tmp_path: Path) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    ledger, before = b"synthetic-ledger-binding", b"selected-target"
    (tmp_path / "reasons.vstd").write_bytes(ledger)
    (tmp_path / "objects.vstd").write_bytes(before)
    recipe = _owner_cohort_recipe("agency-role-receipt", carry._review_bytes_digest(ledger))
    assert carry._owner_scope_cohort_for_review_digest(tmp_path, value_digest(recipe)) == "agency-role-receipt"
    with pytest.raises(ValueError, match="OWNER_SCOPE_PROVIDER_ORIGIN_DIFFERS"):
        carry.require_owner_scope_transition(tmp_path, before, before, expected_review_digest=value_digest(recipe))
    (tmp_path / "reasons.vstd").write_bytes(b"changed-synthetic-ledger")
    with pytest.raises(ValueError, match="OWNER_SCOPE_INPUT_BINDING_DIFFERS"):
        carry._owner_scope_cohort_for_review_digest(tmp_path, value_digest(recipe))
    assert (tmp_path / "objects.vstd").read_bytes() == before

"""Source fragment for focused, synthetic finite-owner regression controls."""


@pytest.mark.parametrize("owner", _FINITE9_AGENCY_IDS)
def test_finite9_reuses_complete_source_roots_and_exact_stored_order(owner: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_semantic_ownership_domains_agency_collective as agency
    source = {row.object_id: row for row in agency.SEMANTIC_OWNERSHIP_SPECS}
    specs, _audits, installed = carry._owner_scope_context("agency-role-receipt")
    spec, legacy, current = _owner_scope_test_rows(owner, cohort="agency-role-receipt")
    assert specs[owner] == source[owner] == spec
    assert len(spec.root_role_decisions) == 1
    assert spec.root_role_decisions[0].kind == "VERIFIER" and spec.root_role_decisions[0].status == "APPLIES"
    assert tuple(legacy["specializations"]) == tuple(current["specializations"]) == _FINITE9_STORED_SPECIALIZATIONS[owner]
    assert tuple(sorted(current["specializations"])) == spec.specializations
    assert tuple(current["specializations"]) != spec.specializations
    assert ownership._reviewed_stored_specializations(spec) == _FINITE9_STORED_SPECIALIZATIONS[owner]
    assert carry._owner_scope_metadata(legacy, spec, installed[owner]) == "LEGACY"
    assert carry._owner_scope_metadata(current, spec, installed[owner]) == "CURRENT"
    assert not migration._reviewed_retained_owner_scope_installed([legacy], spec)
    assert migration._reviewed_retained_owner_scope_installed([current], spec)


@pytest.mark.parametrize("owner", _FINITE9_AGENCY_IDS)
@pytest.mark.parametrize("change", ["reorder", "drop", "duplicate", "root_drop", "root_reason"])
def test_finite9_rejects_stored_order_or_root_reinterpretation(owner: str, change: str) -> None:
    from dataclasses import replace
    from verifier.runtime import package_source_profile_carry as carry
    spec, _legacy, current = _owner_scope_test_rows(owner, cohort="agency-role-receipt")
    _, _, installed = carry._owner_scope_context("agency-role-receipt")
    if change == "reorder":
        current["specializations"] = sorted(current["specializations"])
    elif change == "drop":
        current["specializations"].pop()
    elif change == "duplicate":
        current["specializations"].append(current["specializations"][0])
    elif change == "root_drop":
        spec = replace(spec, root_role_decisions=())
    else:
        root = replace(spec.root_role_decisions[0], reason=spec.root_role_decisions[0].reason + " Foreign authority.")
        spec = replace(spec, root_role_decisions=(root,))
    with pytest.raises(ValueError):
        carry._owner_scope_metadata(current, spec, installed[owner])
    assert not migration._reviewed_retained_owner_scope_installed([current], spec)


def test_finite9_aggregate_handoff_conserves_original_ready_batch() -> None:
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_semantic_ownership_domains_agency_collective as agency
    accepted = ownership._AGENCY_ACCEPTED_SPECS
    assert tuple(sorted(row.object_id for row in accepted)) == _FINITE9_AGENCY_IDS
    assert accepted == agency.SEMANTIC_OWNERSHIP_SPECS
    assert ownership._reviewed_agency_rows_for_aggregation(accepted) == ()
    assert ownership._reviewed_agency_rows_for_aggregation(()) == ()
    batch = next(row for row in ownership.AGGREGATE_BATCH_STATUSES if row.name == "agency_collective")
    assert batch.candidate_object_ids == batch.accepted_object_ids == _FINITE9_AGENCY_IDS
    assert batch.blocked_object_ids == () and batch.state == "ACCEPTED"
    current = {row.object_id: row for row in ownership.SEMANTIC_OWNERSHIP_SPECS}
    for owner in _FINITE9_AGENCY_IDS:
        projected = [row for row in ownership.AGGREGATED_SEMANTIC_OWNERSHIP_SPECS if row.object_id == owner]
        assert projected == [current[owner]]
    assert dict(ownership.AGGREGATE_UNRESOLVED_SIDECARS)["agency_collective"] == agency.unresolved_records()
    assert dict(ownership.AGGREGATE_BLOCKER_SIDECARS)["agency_collective"] == agency.integration_blockers()


@pytest.mark.parametrize("change", ["omission", "duplicate", "purpose", "root", "operand"])
def test_finite9_aggregate_handoff_refuses_nonexact_source_rows(change: str) -> None:
    from dataclasses import replace
    from verifier.runtime import package_semantic_ownership as ownership
    rows = list(ownership._AGENCY_ACCEPTED_SPECS)
    if change == "omission":
        rows.pop()
    elif change == "duplicate":
        rows.append(rows[0])
    elif change == "purpose":
        rows[0] = replace(rows[0], representation_role=rows[0].representation_role + " Foreign scope.")
    elif change == "root":
        rows[0] = replace(rows[0], root_role_decisions=())
    else:
        rows[0] = replace(rows[0], operands=(("foreign", ("vstd-package-object",)),))
    with pytest.raises(ValueError, match="REVIEWED_AGENCY_AGGREGATE_SPEC_DIFFERS"):
        ownership._reviewed_agency_rows_for_aggregation(tuple(rows))


def test_finite9_retained_roles_remain_distinct_from_source_effect_decisions() -> None:
    from verifier.runtime import package_semantic_ownership_domains_agency_collective as agency
    source = {(row.object_id, row.role) for row in agency.SOURCE_ROLE_DECISIONS
              if row.role != agency.ROOT_ROLE and row.status == "APPLIES"}
    retained = {(owner, role) for owner, roles in agency.OBLIGATION_RETENTION_APPLIES.items() for role in roles}
    assert len(source) == 4 and len(retained) == 80 and source.isdisjoint(retained)
    assert source | retained == {(owner, role) for owner in _FINITE9_AGENCY_IDS for role in agency.ACCUMULATING_ROLES}
    assert ("vstd-actor", "ACTUATOR") in retained and ("vstd-actor", "ACTUATOR") not in source


def test_environment_owner_registration_preserves_exact_source_roots_and_demands() -> None:
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_source_profile_carry as carry
    from verifier.runtime import package_semantic_ownership_domains_context as context
    specs, audits, installed = carry._owner_scope_context("environment")
    assert tuple(specs) == ("vstd-environment",)
    spec = specs["vstd-environment"]
    source = next(row for row in context.DOMAIN_CONTEXT_OWNERSHIP_SPECS if row.object_id == spec.object_id)
    assert spec == ownership._reviewed_environment_spec()
    assert spec.root_role_decisions == source.root_role_decisions
    assert spec.specializations == ("MEASUREMENT", "POLICY", "SENSOR")
    assert ownership._reviewed_stored_specializations(spec) == ("MEASUREMENT", "SENSOR", "POLICY")
    assert spec.operands == source.operands == ()
    assert len(spec.owned_paths) == len(audits[spec.object_id].source_sha256) == 6
    assert len(dict(ownership.REVIEWED_RETAINED_OWNER_SURFACES)[spec.object_id]) == 183
    assert dict(installed[spec.object_id].payload) == {"representation_role": "execution-environment"}
    decisions = {row.role: row for row in context.DOMAIN_CONTEXT_ROLE_DECISIONS if row.object_id == spec.object_id}
    assert decisions["SENSOR"].status == "APPLIES"
    assert decisions["MEASUREMENT"].status == "UNKNOWN"
    assert dict(ownership.AGGREGATE_UNRESOLVED_SIDECARS)["context"] == context.unknown_decisions()
    assert next(row for row in ownership.AGGREGATE_BATCH_STATUSES if row.name == "context").accepted_object_ids == ()


@pytest.mark.parametrize("change", ["paths", "purpose", "root_reason", "foreign_operand", "drop_sensor", "duplicate"])
def test_environment_owner_source_view_mutations_refuse(monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    from dataclasses import replace
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_semantic_ownership_domains_context as context
    rows = context.DOMAIN_CONTEXT_OWNERSHIP_SPECS
    source = next(row for row in rows if row.object_id == "vstd-environment")
    changed = {
        "paths": replace(source, owned_paths=source.owned_paths[:-1]),
        "purpose": replace(source, necessity_reason=source.necessity_reason + " changed"),
        "root_reason": replace(source, root_role_decisions=(replace(source.root_role_decisions[0], reason="foreign root"),)),
        "foreign_operand": replace(source, operands=(("host", ("vstd-hardware",)),)),
        "drop_sensor": replace(source, specializations=("POLICY",)),
        "duplicate": source,
    }[change]
    replacement = tuple(changed if row.object_id == source.object_id else row for row in rows)
    if change == "duplicate":
        replacement += (source,)
    monkeypatch.setattr(context, "DOMAIN_CONTEXT_OWNERSHIP_SPECS", replacement)
    with pytest.raises(ValueError, match="REVIEWED_ENV_SOURCE_VIEW_DIFFERS"):
        ownership._reviewed_environment_spec()


def test_environment_owner_cannot_resolve_measurement_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    from dataclasses import replace
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_semantic_ownership_domains_context as context
    changed = tuple(replace(row, status="APPLIES") if row.object_id == "vstd-environment" and row.role == "MEASUREMENT" else row
                    for row in context.DOMAIN_CONTEXT_ROLE_DECISIONS)
    monkeypatch.setattr(context, "DOMAIN_CONTEXT_ROLE_DECISIONS", changed)
    with pytest.raises(ValueError, match="REVIEWED_ENV_CONTEXT_POLARITY_DIFFERS"):
        ownership._reviewed_environment_spec()


@pytest.mark.parametrize("change", ["order", "missing_surface", "extra_payload", "foreign_operand", "reason"])
def test_environment_owner_requires_complete_explicit_metadata(change: str) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    from verifier.runtime import package_semantic_ownership as ownership
    specs, _audits, installed = carry._owner_scope_context("environment")
    spec = specs["vstd-environment"]
    row = {"object_id": spec.object_id, "kind": spec.primary_kind,
        "specializations": ["MEASUREMENT", "SENSOR", "POLICY"], "operands": {},
        "surfaces": list(dict(ownership.REVIEWED_RETAINED_OWNER_SURFACES)[spec.object_id]),
        "payload": {"representation_role": spec.representation_role},
        "reason": spec.necessity_reason + " Boundary: " + spec.consequence_boundary}
    assert carry._owner_scope_metadata(row, spec, installed[spec.object_id]) == "CURRENT"
    if change == "order":
        row["specializations"] = sorted(row["specializations"])
    elif change == "missing_surface":
        row["surfaces"].pop()
    elif change == "extra_payload":
        row["payload"]["unreviewed"] = True
    elif change == "foreign_operand":
        row["operands"] = {"host": ["vstd-hardware"]}
    else:
        row["reason"] += " changed"
    with pytest.raises(ValueError):
        carry._owner_scope_metadata(row, spec, installed[spec.object_id])


def test_environment_owner_selection_does_not_combine_prior_cohorts() -> None:
    from verifier.runtime import package_source_profile_carry as carry
    expected = ("event-space-time", "hyper-owner-train", "identity", "agency-role-receipt", "environment", "package-graph", "harness")
    assert tuple(carry._OWNER_SCOPE_COHORTS) == expected
    environment, policy = carry._owner_scope_cohort("environment")
    assert environment == ("vstd-environment",)
    assert all(set(environment).isdisjoint(carry._owner_scope_cohort(name)[0]) for name in expected if name != "environment")
    assert carry._owner_scope_cohort_for_policy_digest(carry.value_digest(policy)) == "environment"
    assert "no" in policy["limit"].lower()


def test_environment_owner_handoff_keeps_all_historical_questions() -> None:
    from verifier.runtime import package_original_kind_catalog_retained as retained
    all_rows = retained.RETAINED_ORIGINAL_KIND_AUDITS
    current = retained.CURRENT_OWNER_ORIGINAL_KIND_AUDITS
    active = retained.ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS
    assert len(all_rows) == 27 and sum(len(row.questions) for row in all_rows) == 675
    assert [row for row in all_rows if row.object_id == "vstd-environment"] == [row for row in current if row.object_id == "vstd-environment"]
    assert "vstd-environment" not in {row.object_id for row in active}
    assert {row.object_id for row in current}.isdisjoint(row.object_id for row in active)
    assert {row.object_id for row in current} | {row.object_id for row in active} == {row.object_id for row in all_rows}


_ENVIRONMENT_RETAINED_STATUSES = {'ACTOR': 'APPLIES', 'ACTUATOR': 'DOES_NOT_APPLY', 'AGENT': 'APPLIES', 'ARCH': 'APPLIES', 'ASSET': 'DOES_NOT_APPLY', 'BENCH': 'APPLIES', 'BOT': 'APPLIES', 'COLLECTIVE': 'APPLIES', 'CONTROLLER': 'DOES_NOT_APPLY', 'DATA': 'APPLIES', 'ENV': 'APPLIES', 'EVENT': 'APPLIES', 'FINBOT': 'DOES_NOT_APPLY', 'GRAPH': 'APPLIES', 'HARDWARE': 'APPLIES', 'HARNESS': 'APPLIES', 'HUMAN': 'APPLIES', 'HYPER': 'APPLIES', 'IDENTITY': 'APPLIES', 'LEDGER': 'UNRESOLVED', 'MARKET': 'DOES_NOT_APPLY', 'MEASUREMENT': 'APPLIES', 'MODEL': 'APPLIES', 'OWNER': 'APPLIES', 'POLICY': 'APPLIES', 'PROTOCOL': 'DOES_NOT_APPLY', 'RECEIPT': 'APPLIES', 'ROBOT': 'DOES_NOT_APPLY', 'ROLE': 'APPLIES', 'SENSOR': 'APPLIES', 'SIM': 'APPLIES', 'SPACE': 'APPLIES', 'TIME': 'APPLIES', 'TOKEN': 'APPLIES', 'TRAIN': 'APPLIES', 'TRANSACTION': 'DOES_NOT_APPLY', 'VERIFIER': 'APPLIES'}


def _environment_owner_document_fixture(tmp_path: Path) -> tuple[dict, bytes]:
    """Full selected synthetic document with exact retained status/key shapes."""
    recipes, before = _finite9_owner_transition_fixture(tmp_path)
    document, rows, _profile = carry._review_parts(before)
    _spec, legacy, _current = _owner_scope_test_rows("vstd-environment", cohort="environment")
    row = next(item for item in rows if item["object_id"] == "vstd-environment")
    row.update(legacy)
    row["classification"] = {kind: {"status": status,
        "reason": "UNRESOLVED." if status == "UNRESOLVED" else "Synthetic preserved ENV answer; no source-review authority.",
        "evidence": []} for kind, status in _ENVIRONMENT_RETAINED_STATUSES.items()}
    registry = namespace_contracts.namespace_registry()
    required_kinds = {kind for kind, status in _ENVIRONMENT_RETAINED_STATUSES.items() if status == "APPLIES"}
    row["obligations"] = {item["id"]: {"reason": "Synthetic preserved ENV declaration; fulfillment NOT_ESTABLISHED.",
        "evidence": [], "declaration": {field: "NOT_ESTABLISHED" for field in item["declaration_fields"]}}
        for item in namespace_contracts.requirements_for(registry, tuple(registry)) if item["kind"] in required_kinds}
    before = _demand_wire(document)
    package_manifest.validate_bridge(document)
    carry._review_parts(before)
    recipe = _owner_cohort_recipe("environment", recipes["event-space-time"]["ledger_sha256"])
    assert len(recipe["source_bindings"]) == 6
    return recipe, before


def test_environment_full_owner_document_accepts_six_bindings_and_preserves_answers(tmp_path: Path) -> None:
    recipe, before = _environment_owner_document_fixture(tmp_path)
    captured = _owner_cohort_captured(recipe, before)
    original, old_rows, old_profile = carry._review_parts(before)
    after, report = carry.owner_scope_document(before, captured)
    candidate, new_rows, new_profile = carry._review_parts(after)
    old = {row["object_id"]: row for row in old_rows}
    new = {row["object_id"]: row for row in new_rows}
    assert report["status"] == "UNKNOWN" and report["fulfillment"] == "NOT_ESTABLISHED"
    assert report["owner_scope_operation_status"] == "SCOPE_METADATA_PROPOSED"
    assert set(old) == set(new) and canonical_bytes(old_profile) == canonical_bytes(new_profile)
    assert len(old["vstd-environment"]["classification"]) == 37
    assert new["vstd-environment"]["classification"] == old["vstd-environment"]["classification"]
    assert new["vstd-environment"]["obligations"] == old["vstd-environment"]["obligations"]
    assert new["vstd-environment"]["specializations"] == ["MEASUREMENT", "SENSOR", "POLICY"]
    assert all(row == new[owner] for owner, row in old.items() if owner != "vstd-environment")
    assert {key: value for key, value in original.items() if key not in {"namespace", "representation_updates"}} == {
        key: value for key, value in candidate.items() if key not in {"namespace", "representation_updates"}}
    assert all(value == "NOT_ESTABLISHED" for answer in new["vstd-environment"]["obligations"].values()
               for value in answer["declaration"].values())
    repeated, again = carry.owner_scope_document(after, _owner_cohort_captured(recipe, after))
    assert repeated == after and again["owner_scope_operation_status"] == "ALREADY_CURRENT_SCOPE"
    from verifier.runtime import package_original_kind_catalog_retained as retained
    assert len(retained.RETAINED_ORIGINAL_KIND_AUDITS) == 27
    assert sum(len(row.questions) for row in retained.RETAINED_ORIGINAL_KIND_AUDITS) == 675


@pytest.mark.parametrize("change", ("missing", "extra", "old_finite9_count", "reordered", "wrong_pin"))
def test_environment_full_owner_document_refuses_wrong_binding_denominator(tmp_path: Path, change: str) -> None:
    recipe, before = _environment_owner_document_fixture(tmp_path)
    captured = _owner_cohort_captured(recipe, before)
    if change == "missing":
        captured["source_bindings"].pop()
    elif change == "extra":
        captured["source_bindings"].append(deepcopy(captured["source_bindings"][0]))
    elif change == "old_finite9_count":
        captured["source_bindings"] = [deepcopy(captured["source_bindings"][0]) for _ in range(34)]
    elif change == "reordered":
        captured["source_bindings"].reverse()
    else:
        captured["source_bindings"][0]["sha256"] = "sha256:" + "0" * 64
    with pytest.raises(ValueError, match="OWNER_SCOPE_CAPTURE_(INVALID|DIFFERS)"):
        carry.owner_scope_document(before, captured)


def _graph_catalog_context_fixture() -> tuple[object, dict]:
    """Synthetic layout only; not a valid manifest or physical review witness."""
    from verifier.runtime import package_semantic_ownership as ownership
    spec = ownership._reviewed_graph_spec()
    graph = {"object_id": spec.object_id, "kind": "GRAPH", "specializations": ["POLICY"],
        "operands": {"members": ["synthetic-z", "synthetic-a"]},
        "payload": {"element_kind": "OBJECT", "scope": "retained_directed_graph",
            "nodes_digest": "sha256:" + "0" * 64, "edges_digest": "sha256:" + "0" * 64,
            "source_refresh_coordinate": "sha256:" + "0" * 64, "source_semantic_profile": {}}}
    rows = [graph, {"object_id": "synthetic-a", "kind": "OBJECT", "payload": {}, "operands": {}},
        {"object_id": "synthetic-z", "kind": "OBJECT", "payload": {}, "operands": {}}]
    return spec, {"namespace": {"objects": rows}}


def test_graph_source_template_requires_explicit_namespace_context(tmp_path: Path) -> None:
    from verifier.runtime import package_semantic_ownership as ownership
    spec = ownership._reviewed_graph_spec()
    assert spec.operands == () and len(spec.owned_paths) == 4
    with pytest.raises(ValueError, match="GRAPH_OWNER_CONTEXT_REQUIRED"):
        ownership._protected_graph_source_context(spec, None)
    with pytest.raises(ValueError, match="GRAPH_OWNER_CONTEXT_REQUIRED"):
        ownership.validate_catalog(tmp_path, specs=(spec,))
    findings = ownership.aggregate_operand_findings((spec,))
    assert any(item.code == "GRAPH_OWNER_CONTEXT_REQUIRED" and item.object_id == spec.object_id for item in findings)


def test_graph_catalog_layout_uses_all_selected_members_and_preserves_order() -> None:
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document = _graph_catalog_context_fixture()
    before = deepcopy(document)
    contextual, layout = ownership._protected_graph_source_context(spec, document)
    assert contextual.operands == (("members", ("synthetic-z", "synthetic-a")),)
    assert dict(layout.operands)["members"] == ("synthetic-z", "synthetic-a")
    assert spec.operands == () and document == before
    assert len(contextual.operands[0][1]) == 2  # No static467/source-catalog/legacy25 substitution.
    assert contextual.owned_paths == spec.owned_paths


@pytest.mark.parametrize("change", ("missing_member", "duplicate_member", "outside_member", "self_member",
    "missing_payload", "extra_payload", "role_only_payload", "duplicate_id"))
def test_graph_catalog_context_rejects_incomplete_or_role_only_layout(change: str) -> None:
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document = _graph_catalog_context_fixture()
    graph = document["namespace"]["objects"][0]
    if change == "missing_member":
        graph["operands"]["members"].pop()
    elif change == "duplicate_member":
        graph["operands"]["members"].append(graph["operands"]["members"][0])
    elif change == "outside_member":
        graph["operands"]["members"][0] = "synthetic-outside"
    elif change == "self_member":
        graph["operands"]["members"][0] = spec.object_id
    elif change == "missing_payload":
        del graph["payload"]["source_semantic_profile"]
    elif change == "extra_payload":
        graph["payload"]["representation_role"] = "unreviewed"
    elif change == "role_only_payload":
        graph["payload"] = {"representation_role": spec.representation_role}
    else:
        document["namespace"]["objects"].append(deepcopy(document["namespace"]["objects"][1]))
    with pytest.raises(ValueError, match="GRAPH_OWNER_"):
        ownership._protected_graph_source_context(spec, document)


def test_graph_generic_match_does_not_infer_current_owner_without_context() -> None:
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document = _graph_catalog_context_fixture()
    graph = document["namespace"]["objects"][0]
    assert not carry._current_review_owner_matches(graph, spec)
    assert not carry._graph_owner_current_matches(graph, spec, None, {})
    assert not carry._graph_owner_current_matches(graph, spec, document, None)


def test_graph_source_scope_keeps_member_ownership_and_historical_questions_separate() -> None:
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_original_kind_catalog_retained as retained
    spec = ownership._reviewed_graph_spec()
    assert spec.owned_paths == tuple("src/verifier/domains/contracts/graph_" + leaf + ".py"
        for leaf in ("closure", "lineage", "order", "statics"))
    assert ownership._reviewed_stored_specializations(spec) == ("POLICY",)
    assert len(dict(ownership.REVIEWED_RETAINED_OWNER_SURFACES)[spec.object_id]) == 162
    assert tuple(row.object_id for row in ownership._domain_context.DOMAIN_CONTEXT_OWNERSHIP_SPECS).count(spec.object_id) == 1
    assert ownership._domain_context.aggregation_blockers()
    assert len(retained.RETAINED_ORIGINAL_KIND_AUDITS) == 27
    assert sum(len(row.questions) for row in retained.RETAINED_ORIGINAL_KIND_AUDITS) == 675
    assert len(retained.CURRENT_OWNER_ORIGINAL_KIND_AUDITS) == 19
    assert len(retained.ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS) == 8



def _graph_compiler_selected_fixture(tmp_path: Path) -> tuple[dict, dict[str, str], object]:
    """Full selected synthetic declaration, not current physical source evidence."""
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_original_kind_catalog_retained as retained
    _recipes, before = _finite9_owner_transition_fixture(tmp_path)
    document, rows, profile = carry._review_parts(before)
    spec = ownership._reviewed_graph_spec()
    graph = next(row for row in rows if row["object_id"] == spec.object_id)
    assert set(graph["operands"]["members"]) == {row["object_id"] for row in rows} - {spec.object_id}
    graph["kind"], graph["specializations"] = "GRAPH", ["POLICY"]
    graph["surfaces"] = list(dict(ownership.REVIEWED_RETAINED_OWNER_SURFACES)[spec.object_id])
    graph["reason"] = spec.necessity_reason + " Boundary: " + spec.consequence_boundary
    registry = namespace_contracts.namespace_registry(document["namespace"]["extensions"])
    required_kinds = {"GRAPH", "POLICY", "VERIFIER"}
    graph["classification"] = {kind: {"status": "APPLIES" if kind in required_kinds else "UNRESOLVED",
        "reason": "Synthetic declared requirement, never fulfillment." if kind in required_kinds else "UNRESOLVED.",
        "evidence": []} for kind in registry if kind != "OBJECT"}
    graph["obligations"] = {item["id"]: {"reason": "Synthetic required declaration; fulfillment NOT_ESTABLISHED.",
        "evidence": [], "declaration": {field: "NOT_ESTABLISHED" for field in item["declaration_fields"]}}
        for item in namespace_contracts.requirements_for(registry, tuple(registry)) if item["kind"] in required_kinds}
    graph["payload"] = {"element_kind": "OBJECT", "scope": "retained_directed_graph",
        "source_refresh_coordinate": "sha256:" + "0" * 64, "source_semantic_profile": deepcopy(profile),
        "nodes_digest": "sha256:" + "0" * 64, "edges_digest": "sha256:" + "0" * 64}
    graph["payload"].update(migration.derived_package_graph_commitments(
        {row["object_id"]: row for row in rows}, registry, spec.object_id))
    files = {}
    for row in rows:
        for section in ("classification", "obligations"):
            for answer in row[section].values():
                for reference in answer.get("evidence", []):
                    assert reference["path"] not in files or files[reference["path"]] == reference["sha256"]
                    files[reference["path"]] = reference["sha256"]
    for update in document["representation_updates"]:
        for reference in update["evidence"]:
            files[reference["path"]] = reference["sha256"]
    audit = next(row for row in retained.CURRENT_OWNER_ORIGINAL_KIND_AUDITS if row.object_id == spec.object_id)
    files.update(zip(audit.expected_owned_paths, audit.source_sha256))
    selected = [update for update in document["representation_updates"] if update["object_id"] == spec.object_id]
    assert len(selected) == 1
    selected[0]["current_object_digest"] = NamespaceObject.create(spec.object_id, "GRAPH", graph["payload"], graph["operands"]).digest
    selected[0]["evidence"] = [{"path": path, "sha256": pin} for path, pin in zip(audit.expected_owned_paths, audit.source_sha256)]
    package_manifest.validate_bridge(document)
    carry._review_parts(_demand_wire(document))
    return document, files, spec


def test_graph_compiler_refuses_current_reason_without_full_selected_context(tmp_path: Path) -> None:
    document, files, spec = _graph_compiler_selected_fixture(tmp_path)
    rows = document["namespace"]["objects"]
    assert not migration._reviewed_retained_owner_scope_installed(rows, spec)
    assert migration._installed_semantic_catalog_ids(rows, {spec.object_id: spec}, permit_stale_reason=True) == set()
    assert migration._installed_semantic_catalog_ids(rows, {spec.object_id: spec},
        permit_stale_reason=True, namespace_document=document) == set()
    with pytest.raises(ValueError, match="PROTECTED_GRAPH_CONTEXT_REQUIRED"):
        migration._protected_graph_compiler_row(document, None, spec)
    assert migration._installed_semantic_catalog_ids(rows, {spec.object_id: spec},
        namespace_document=document, files=files) == {spec.object_id}


def test_graph_current_compiler_row_and_update_preserve_complete_selected_values(tmp_path: Path) -> None:
    document, files, spec = _graph_compiler_selected_fixture(tmp_path)
    before = canonical_bytes(document)
    selected = next(row for row in document["namespace"]["objects"] if row["object_id"] == spec.object_id)
    compiled = migration._protected_graph_compiler_row(document, files, spec)
    assert compiled is not selected and canonical_bytes(compiled) == canonical_bytes(selected)
    assert set(compiled["payload"]) == {"element_kind", "scope", "nodes_digest", "edges_digest",
        "source_refresh_coordinate", "source_semantic_profile"}
    assert compiled["operands"] == selected["operands"]
    assert len(compiled["operands"]["members"]) == len(document["namespace"]["objects"]) - 1
    assert len(compiled["surfaces"]) == 162
    migration._require_protected_graph_compiler_preservation(document, deepcopy(document), files, spec)
    assert canonical_bytes(document) == before
    assert compiled["classification"] == selected["classification"] and compiled["obligations"] == selected["obligations"]


@pytest.mark.parametrize("change", ("role_only", "missing_member", "duplicate_member", "legacy_reason",
    "wrong_source_pin", "wrong_update", "foreign_owner"))
def test_graph_compiler_cannot_accept_tokens_or_stale_incomplete_context(tmp_path: Path, change: str) -> None:
    document, files, spec = _graph_compiler_selected_fixture(tmp_path)
    graph = next(row for row in document["namespace"]["objects"] if row["object_id"] == spec.object_id)
    if change == "role_only":
        graph["payload"] = {"representation_role": spec.representation_role}
    elif change == "missing_member":
        graph["operands"]["members"].pop()
    elif change == "duplicate_member":
        graph["operands"]["members"].append(graph["operands"]["members"][0])
    elif change == "legacy_reason":
        graph["reason"] = carry._GRAPH_OWNER_LEGACY_REASON
    elif change == "wrong_source_pin":
        files[spec.owned_paths[0]] = "sha256:" + "0" * 64
    elif change == "wrong_update":
        update = next(row for row in document["representation_updates"] if row["object_id"] == spec.object_id)
        update["current_object_digest"] = "sha256:" + "0" * 64
    else:
        other = next(row for row in document["namespace"]["objects"] if row["object_id"] != spec.object_id)
        other["surfaces"].append("file:" + spec.owned_paths[0])
    assert not migration._reviewed_retained_owner_scope_installed(document["namespace"]["objects"], spec,
        namespace_document=document, files=files)
    assert migration._installed_semantic_catalog_ids(document["namespace"]["objects"], {spec.object_id: spec},
        permit_stale_reason=True, namespace_document=document, files=files) == set()
    code = "PROTECTED_GRAPH_CURRENT_SOURCE_DIFFERS" if change == "wrong_source_pin" else "PROTECTED_GRAPH_"
    with pytest.raises(ValueError, match=code):
        migration._protected_graph_compiler_row(document, files, spec)


@pytest.mark.parametrize("change", ("member_order", "profile", "classification", "obligation", "update_reason"))
def test_graph_compiler_preservation_guard_refuses_silent_selected_changes(tmp_path: Path, change: str) -> None:
    if change == "member_order":
        from verifier.runtime import package_contract_profiles as profiles
        from verifier.runtime import package_semantic_ownership as ownership
        from verifier.runtime import package_original_kind_catalog_retained as retained
        # Use the existing selected package layout, never enlarge the synthetic fixture.
        # The current reason below is pure test data, not an adopted-root claim.
        _selected_raw, original = profiles._source_package_namespace_context(Path(__file__).resolve().parents[1])
        spec = ownership._reviewed_graph_spec()
        selected_graph = next(row for row in original["namespace"]["objects"] if row["object_id"] == spec.object_id)
        selected_graph["reason"] = spec.necessity_reason + " Boundary: " + spec.consequence_boundary
        selected_update = next(row for row in original["representation_updates"] if row["object_id"] == spec.object_id)
        files = {reference["path"]: reference["sha256"] for reference in selected_update["evidence"]}
        audit = next(row for row in retained.CURRENT_OWNER_ORIGINAL_KIND_AUDITS if row.object_id == spec.object_id)
        files.update(zip(audit.expected_owned_paths, audit.source_sha256))
        migration._protected_graph_compiler_row(original, files, spec)
    else:
        original, files, spec = _graph_compiler_selected_fixture(tmp_path)
    candidate = deepcopy(original)
    graph = next(row for row in candidate["namespace"]["objects"] if row["object_id"] == spec.object_id)
    if change == "member_order":
        members = graph["operands"]["members"]
        retained_ids = {row["object_id"] for row in original["objects"]}
        additional_positions = [index for index, member in enumerate(members) if member not in retained_ids]
        assert len(additional_positions) >= 2  # Explicit existing-layout precondition; no new members.
        left, right = additional_positions[:2]
        members[left], members[right] = members[right], members[left]
        original_members = next(row for row in original["namespace"]["objects"] if row["object_id"] == spec.object_id)["operands"]["members"]
        assert [member for member in members if member in retained_ids] == [member for member in original_members if member in retained_ids]
        assert set(members) == set(original_members) and members != original_members
        # Keep the changed declaration internally valid: the old-order guard,
        # rather than an unrelated stale representation digest, must refuse it.
        next(row for row in candidate["representation_updates"] if row["object_id"] == spec.object_id)["current_object_digest"] = NamespaceObject.create(
            spec.object_id, "GRAPH", graph["payload"], graph["operands"]).digest
    elif change == "profile":
        graph["payload"]["source_semantic_profile"]["unreviewed"] = True
    elif change == "classification":
        graph["classification"]["GRAPH"]["reason"] += " changed"
    elif change == "obligation":
        graph["obligations"][next(iter(graph["obligations"]))]["reason"] += " changed"
    else:
        next(row for row in candidate["representation_updates"] if row["object_id"] == spec.object_id)["reason"] += " changed"
    if change != "profile":
        assert migration._reviewed_retained_owner_scope_installed(candidate["namespace"]["objects"], spec,
            namespace_document=candidate, files=files)
    code = ("PROTECTED_GRAPH_UPDATE_REVIEW_REQUIRED" if change == "update_reason"
            else "PROTECTED_GRAPH_REVIEW_REQUIRED" if change != "profile" else "PROTECTED_GRAPH_")
    with pytest.raises(ValueError, match=code):
        migration._require_protected_graph_compiler_preservation(original, candidate, files, spec)



@pytest.mark.parametrize("compact", (False, True))
def test_package_review_namespace_context_preserves_complete_selected_values(tmp_path: Path, compact: bool) -> None:
    from verifier.runtime import package_contract_profiles as profiles
    document, _files, _spec = _graph_compiler_selected_fixture(tmp_path)
    wire = deepcopy(document)
    if compact:
        wire["namespace"] = namespace_manifest.compact_manifest(wire["namespace"])
        wire["schema_version"] = package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
    raw = canonical_bytes(wire) + b"\n"
    (tmp_path / "objects.vstd").write_bytes(raw)
    observed_raw, observed = profiles._source_package_namespace_context(tmp_path)
    assert observed_raw == raw and observed == document
    graph = next(row for row in observed["namespace"]["objects"] if row["object_id"] == "vstd-package-graph")
    expected = next(row for row in document["namespace"]["objects"] if row["object_id"] == graph["object_id"])
    assert graph == expected and len(graph["surfaces"]) == 162


@pytest.mark.parametrize("change", ("missing", "duplicate_key", "noncanonical", "role_only", "missing_member"))
def test_package_review_namespace_context_refuses_missing_or_incomplete_context(tmp_path: Path, change: str) -> None:
    from verifier.runtime import package_contract_profiles as profiles
    document, _files, spec = _graph_compiler_selected_fixture(tmp_path)
    if change != "missing":
        graph = next(row for row in document["namespace"]["objects"] if row["object_id"] == spec.object_id)
        if change == "role_only":
            graph["payload"] = {"representation_role": spec.representation_role, "element_kind": "OBJECT"}
        elif change == "missing_member":
            graph["operands"]["members"].pop()
        if change in {"role_only", "missing_member"}:
            next(row for row in document["representation_updates"] if row["object_id"] == spec.object_id)["current_object_digest"] = NamespaceObject.create(
                spec.object_id, "GRAPH", graph["payload"], graph["operands"]).digest
        raw = (b'{"schema_version":"duplicate","schema_version":"duplicate"}\n' if change == "duplicate_key"
            else (json.dumps(document, indent=2) + "\n").encode() if change == "noncanonical"
            else canonical_bytes(document) + b"\n")
        (tmp_path / "objects.vstd").write_bytes(raw)
    with pytest.raises((OSError, ValueError)):
        profiles._source_package_namespace_context(tmp_path)


def test_package_review_namespace_context_does_not_reuse_static_profile_scope(tmp_path: Path) -> None:
    from verifier.runtime import package_contract_profiles as profiles
    document, _files, _spec = _graph_compiler_selected_fixture(tmp_path)
    target = tmp_path / "objects.vstd"
    first_raw = canonical_bytes(document) + b"\n"
    target.write_bytes(first_raw)
    with profiles.document_scope():
        static_profiles = profiles.document()
        observed_first, selected_first = profiles._source_package_namespace_context(tmp_path)
        changed = deepcopy(document)
        row = next(row for row in changed["namespace"]["objects"] if row["object_id"] != "vstd-package-graph")
        row["reason"] += " Fresh selected context."
        second_raw = canonical_bytes(changed) + b"\n"
        target.write_bytes(second_raw)
        observed_second, selected_second = profiles._source_package_namespace_context(tmp_path)
        assert profiles.document() == static_profiles
    assert observed_first == first_raw and selected_first == document
    assert observed_second == second_raw and selected_second == changed
    assert observed_second != observed_first and selected_second != selected_first



@pytest.mark.parametrize("wide", [list(range(16384)), {str(index): "" for index in range(8192)}],
                         ids=["list-before-enqueue", "dictionary-before-enqueue"])
def test_harness_current_answer_refuses_wide_container_before_traversal(wide):
    # Integer leaves would produce TYPE if visited. The container must instead
    # fail its pending-node budget before any of those leaves is traversed.
    with pytest.raises(ValueError, match="HARNESS_CURRENT_COMPILER_ANSWER_BOUND"):
        carry._harness_current_answer_bound(wide)


def test_harness_current_answer_exact_node_boundary_and_cycle():
    carry._harness_current_answer_bound([""] * 16383)
    with pytest.raises(ValueError, match="HARNESS_CURRENT_COMPILER_ANSWER_BOUND"):
        carry._harness_current_answer_bound([""] * 16384)
    cyclic = []
    cyclic.append(cyclic)
    with pytest.raises(ValueError, match="HARNESS_CURRENT_COMPILER_ANSWER_CYCLE"):
        carry._harness_current_answer_bound(cyclic)


def test_harness_current_answer_accounts_for_pending_sibling_nodes():
    # Each child is small enough alone; the complete answer exceeds the limit.
    with pytest.raises(ValueError, match="HARNESS_CURRENT_COMPILER_ANSWER_BOUND"):
        carry._harness_current_answer_bound([[""] * 8191, [""] * 8191])


def _original_kind_subset_fixture(tmp_path):
    from verifier.runtime import package_original_kind_profiles as profiles
    rows = {}
    assignments = []
    files = {}
    for suffix in ("a", "b"):
        owner = "subset-owner-" + suffix
        relative = "source-" + suffix + ".py"
        raw = ("VALUE = " + repr(suffix) + "\n").encode()
        (tmp_path / relative).write_bytes(raw)
        files[relative] = migration.bytes_digest(raw)
        rows[owner] = {"object_id": owner, "kind": "VERIFIER", "surfaces": ["file:" + relative],
                       "specializations": [], "classification": {}, "obligations": {},
                       "unrelated": {"value": suffix}}
        assignments.append(profiles.OriginalKindAssignment(
            object_id=owner, expected_primary="VERIFIER", expected_owned_paths=(relative,),
            expected_owned_path_set_digest=profiles.owned_path_set_digest((relative,)),
            scope_reason="Bounded source application, not execution.",
            decisions=(profiles.OriginalKindDecision("VERIFIER", "APPLIES", "Explicit unit source review."),)))
    profile = profiles.seal_profile("verifier-explicit-subset-unit", 1,
                                    "Application-scope test only; no fulfillment.", assignments)
    return rows, files, profile


def test_original_kind_application_default_equals_explicit_full_subset(tmp_path):
    from verifier.runtime import package_original_kind_review as review
    rows, files, profile = _original_kind_subset_fixture(tmp_path)
    before = deepcopy(rows)
    default = review.apply_original_kind_profile(tmp_path, rows, files, profile)
    explicit_none = review.apply_original_kind_profile(tmp_path, rows, files, profile, selected_object_ids=None)
    explicit_all = review.apply_original_kind_profile(tmp_path, rows, files, profile,
        selected_object_ids=tuple(item.object_id for item in profile.assignments))
    assert default == explicit_none == explicit_all
    assert rows == before


def test_original_kind_subset_preserves_unselected_and_full_profile_identity(tmp_path):
    from verifier.runtime import package_original_kind_review as review
    rows, files, profile = _original_kind_subset_fixture(tmp_path)
    before = deepcopy(rows)
    # An unselected assignment remains part of the validated profile identity,
    # but its file is deliberately absent and must not be claimed as applied.
    (tmp_path / "source-b.py").unlink()
    selected = review.apply_original_kind_profile(tmp_path, rows, files, profile,
        selected_object_ids=("subset-owner-a",))
    assert selected["subset-owner-b"] == before["subset-owner-b"]
    assert rows == before
    answer = selected["subset-owner-a"]["classification"]["VERIFIER"]
    assert profile.canonical_digest in answer["reason"]
    assert answer["evidence"] == [{"path": "source-a.py", "sha256": files["source-a.py"]}]
    assert tuple(item.object_id for item in profile.assignments) == ("subset-owner-a", "subset-owner-b")


@pytest.mark.parametrize("scope", [(), [], "subset-owner-a", ("missing",),
    ("subset-owner-a", "subset-owner-a"), ("subset-owner-b", "subset-owner-a"), (None,)],
    ids=["empty", "list", "text", "unknown", "duplicate", "out-of-profile-order", "non-text"])
def test_original_kind_subset_refuses_bad_scope_before_source_reads(tmp_path, monkeypatch, scope):
    from verifier.runtime import package_original_kind_review as review
    rows, files, profile = _original_kind_subset_fixture(tmp_path)
    observed = []
    def unexpected_snapshot(*args, **kwargs):
        observed.append(True)
        raise AssertionError("source read before closed subset validation")
    monkeypatch.setattr(review, "_source_snapshot", unexpected_snapshot)
    with pytest.raises(ValueError, match="PACKAGE_ORIGINAL_KIND_REVIEW_SELECTED_OBJECTS_INVALID"):
        review.apply_original_kind_profile(tmp_path, rows, files, profile, selected_object_ids=scope)
    assert observed == []


def test_original_kind_subset_still_validates_complete_profile_digest(tmp_path):
    from dataclasses import replace
    from verifier.runtime import package_original_kind_review as review
    rows, files, profile = _original_kind_subset_fixture(tmp_path)
    corrupted = replace(profile, canonical_digest="sha256:" + "0" * 64)
    with pytest.raises(ValueError):
        review.apply_original_kind_profile(tmp_path, rows, files, corrupted,
                                          selected_object_ids=("subset-owner-a",))


def test_harness_current_compiler_refuses_unsupported_foreign_reference(tmp_path):
    from types import SimpleNamespace
    poisoned = {"object_id": "foreign-owner", "classification": {}, "obligations": {
        "FOREIGN-1": {"reason": "Caller claims this is reviewed.", "declaration": {"claim": "NOT_ESTABLISHED"},
                      "evidence": [{"path": carry._HARNESS_CURRENT_PATH,
                                    "sha256": carry._HARNESS_CURRENT_PRIOR_SOURCE}]}}}
    with pytest.raises(ValueError, match="HARNESS_CURRENT_COMPILER_SCOPE_UNSUPPORTED"):
        carry._harness_empty_seed_compiler(tmp_path, [poisoned], {}, SimpleNamespace(), {})


def test_harness_current_compiler_cannot_seed_previous_answers(tmp_path, monkeypatch):
    from verifier.runtime import package_original_kind_catalog_retained as retained
    from verifier.runtime import package_original_kind_review as review
    historical = next(item for item in retained.RETAINED_ORIGINAL_KIND_AUDITS
                      if item.object_id == "vstd-harness")
    selected = {"object_id": "vstd-harness", "kind": "HARNESS", "surfaces": [],
        "classification": {"HARNESS": {"status": "APPLIES", "reason": "POISONED_PRIOR_REASON",
            "evidence": [{"path": carry._HARNESS_CURRENT_PATH,
                          "sha256": carry._HARNESS_CURRENT_PRIOR_SOURCE}]}},
        "obligations": {"HARNESS-1.1": {"reason": "POISONED_PRIOR_DECLARATION",
            "evidence": [], "declaration": {"claim": "FULFILLED"}}}}
    before = deepcopy(selected)
    class EmptySeedObserved(RuntimeError):
        pass
    def observe_before_source_reads(root, rows, files, profile, **kwargs):
        assert profile is retained.RETAINED_PARTIAL_PROFILE
        assert kwargs == {"selected_object_ids": ("vstd-harness",)}
        assert rows["vstd-harness"]["classification"] == {}
        assert rows["vstd-harness"]["obligations"] == {}
        raise EmptySeedObserved("official compiler received empty maps")
    monkeypatch.setattr(review, "apply_original_kind_profile", observe_before_source_reads)
    with pytest.raises(EmptySeedObserved, match="official compiler received empty maps"):
        carry._harness_empty_seed_compiler(tmp_path, [selected], {}, historical, {})
    assert selected == before


@pytest.mark.parametrize("refusal_code", [
    "OWNER_SCOPE_PROVIDER_ORIGIN_DIFFERS",
    "GRAPH_OWNER_CONTEXT_REQUIRED",
    "OWNER_SCOPE_SOURCE_BINDING_DIFFERS",
])
def test_owner_digest_graph_fallback_preserves_binding_refusal_cause(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refusal_code: str,
) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    ledger, before = b"synthetic-ledger-routing", b"selected-target"
    (tmp_path / "reasons.vstd").write_bytes(ledger)
    (tmp_path / "objects.vstd").write_bytes(before)
    refusal = ValueError(refusal_code)
    calls = []

    def refused_capture(root: Path, selected: bytes, *, cohort: str) -> dict:
        calls.append((root, selected, cohort))
        raise refusal

    monkeypatch.setattr(carry, "capture_owner_scope_review", refused_capture)
    with pytest.raises(ValueError, match="^OWNER_SCOPE_INPUT_BINDING_DIFFERS$") as observed:
        carry._owner_scope_cohort_for_review_digest(tmp_path, "sha256:" + "0" * 64)
    assert observed.value.__cause__ is refusal
    assert calls == [(tmp_path.resolve(), before, carry._OWNER_SCOPE_GRAPH_COHORT)]
    assert (tmp_path / "reasons.vstd").read_bytes() == ledger
    assert (tmp_path / "objects.vstd").read_bytes() == before


@pytest.mark.parametrize("matching", [True, False])
def test_owner_digest_graph_resolution_uses_full_capture_result_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, matching: bool,
) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    (tmp_path / "reasons.vstd").write_bytes(b"synthetic-ledger-routing")
    before = b"selected-target"
    (tmp_path / "objects.vstd").write_bytes(before)
    expected = "sha256:" + "0" * 64
    calls = []

    def captured_review(root: Path, selected: bytes, *, cohort: str) -> dict:
        # This spy tests routing through the complete capture seam. It is not
        # physical source evidence and cannot authorize a document transition.
        calls.append((root, selected, cohort))
        return {"review_digest": expected if matching else "sha256:" + "1" * 64}

    monkeypatch.setattr(carry, "capture_owner_scope_review", captured_review)
    if matching:
        assert carry._owner_scope_cohort_for_review_digest(tmp_path, expected) == carry._OWNER_SCOPE_GRAPH_COHORT
    else:
        with pytest.raises(ValueError, match="^OWNER_SCOPE_INPUT_BINDING_DIFFERS$"):
            carry._owner_scope_cohort_for_review_digest(tmp_path, expected)
    assert calls == [(tmp_path.resolve(), before, carry._OWNER_SCOPE_GRAPH_COHORT)]
    assert (tmp_path / "objects.vstd").read_bytes() == before


def test_owner_graph_digest_resolution_still_requires_transition_recapture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    (tmp_path / "reasons.vstd").write_bytes(b"synthetic-ledger-routing")
    before = b"selected-target"
    (tmp_path / "objects.vstd").write_bytes(before)
    expected = "sha256:" + "0" * 64
    direct_refusal = ValueError("OWNER_SCOPE_PROVIDER_ORIGIN_DIFFERS")
    calls = []

    def capture_twice(root: Path, selected: bytes, *, cohort: str) -> dict:
        calls.append((root, selected, cohort))
        if len(calls) == 1:
            return {"review_digest": expected}
        raise direct_refusal

    monkeypatch.setattr(carry, "capture_owner_scope_review", capture_twice)
    with pytest.raises(ValueError, match="^OWNER_SCOPE_PROVIDER_ORIGIN_DIFFERS$") as observed:
        carry.require_owner_scope_transition(tmp_path, before, before, expected_review_digest=expected)
    assert observed.value is direct_refusal and observed.value.__cause__ is None
    assert calls == [(tmp_path.resolve(), before, carry._OWNER_SCOPE_GRAPH_COHORT)] * 2
    assert (tmp_path / "objects.vstd").read_bytes() == before


@pytest.mark.parametrize("failure_type", [OSError, MemoryError])
def test_owner_digest_graph_fallback_does_not_translate_operational_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_type: type[Exception],
) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    (tmp_path / "reasons.vstd").write_bytes(b"synthetic-ledger-routing")
    (tmp_path / "objects.vstd").write_bytes(b"selected-target")
    failure = failure_type("inert operational-failure sentinel")

    def unavailable_capture(*args: object, **kwargs: object) -> dict:
        raise failure

    monkeypatch.setattr(carry, "capture_owner_scope_review", unavailable_capture)
    with pytest.raises(failure_type) as observed:
        carry._owner_scope_cohort_for_review_digest(tmp_path, "sha256:" + "0" * 64)
    assert observed.value is failure
    assert (tmp_path / "objects.vstd").read_bytes() == b"selected-target"


@pytest.mark.parametrize("cohort", ["event-space-time", "hyper-owner-train"])
def test_owner_digest_legacy_match_short_circuits_optional_graph_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cohort: str,
) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    ledger = b"synthetic-ledger-routing"
    (tmp_path / "reasons.vstd").write_bytes(ledger)
    (tmp_path / "objects.vstd").write_bytes(b"selected-target")
    expected = value_digest(_owner_cohort_recipe(cohort, carry._review_bytes_digest(ledger)))

    def forbidden_capture(*args: object, **kwargs: object) -> dict:
        pytest.fail("A matched legacy digest must not select optional GRAPH capture")

    monkeypatch.setattr(carry, "capture_owner_scope_review", forbidden_capture)
    assert carry._owner_scope_cohort_for_review_digest(tmp_path, expected) == cohort
    assert (tmp_path / "objects.vstd").read_bytes() == b"selected-target"


def test_owner_digest_resolution_refuses_multiple_legacy_matches_without_graph_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from verifier.runtime import package_source_profile_carry as carry
    (tmp_path / "reasons.vstd").write_bytes(b"synthetic-ledger-routing")
    (tmp_path / "objects.vstd").write_bytes(b"selected-target")
    original_body = carry._owner_scope_stable_body
    shared = {"synthetic": "same candidate digest in two legacy cohorts"}

    def ambiguous_body(specs: dict, audits: dict, *, cohort: str, ledger_digest: str, **kwargs: object) -> dict:
        if cohort in {"event-space-time", "hyper-owner-train"}:
            return shared
        return original_body(specs, audits, cohort=cohort, ledger_digest=ledger_digest, **kwargs)

    def forbidden_capture(*args: object, **kwargs: object) -> dict:
        pytest.fail("Ambiguous legacy matches must refuse without optional GRAPH capture")

    monkeypatch.setattr(carry, "_owner_scope_stable_body", ambiguous_body)
    monkeypatch.setattr(carry, "capture_owner_scope_review", forbidden_capture)
    with pytest.raises(ValueError, match="^OWNER_SCOPE_INPUT_BINDING_DIFFERS$"):
        carry._owner_scope_cohort_for_review_digest(tmp_path, value_digest(shared))
    assert (tmp_path / "objects.vstd").read_bytes() == b"selected-target"


_HARNESS_RETAINED_CONTEXT_FIXTURE = {'object_id': 'vstd-harness', 'kind': 'HARNESS', 'payload': {'direct_launch_denominator': {'launches': [{'call_sha256': 'sha256:6cfc63091a06491789ac3c676cbe47b423835df39be943746e5a77083df1ab3c', 'callee': 'subprocess.run', 'container_sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895', 'embedded_name': 'WORKER', 'launch_id': 'extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=1', 'line': 30, 'necessity_reason': 'The language worker must invoke the selected compiler in its fresh artifact directory.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'extensions/languages/src/vstd_languages/__init__.py', 'scope': '<module>', 'source_ast_sha256': 'sha256:82a52519ba0e871a034cdcdfd7115163aa4f579c92ecbaec154271f3be6514b6', 'source_kind': 'embedded-python-literal', 'source_sha256': 'sha256:fe4424f4ac01a2a2226130960778d36b0d6283de1b02f02ed41b36fde1222014', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment']}, {'call_sha256': 'sha256:90c2f41828557537472707df4d109d92aa923b825c58d4e9ad90a2f53472768a', 'callee': 'subprocess.run', 'container_sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895', 'embedded_name': 'WORKER', 'launch_id': 'extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=2', 'line': 36, 'necessity_reason': 'The Go language branch must build the selected subject in module-off, proxy-disabled mode inside its fresh artifact directory.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 2, 'path': 'extensions/languages/src/vstd_languages/__init__.py', 'scope': '<module>', 'source_ast_sha256': 'sha256:82a52519ba0e871a034cdcdfd7115163aa4f579c92ecbaec154271f3be6514b6', 'source_kind': 'embedded-python-literal', 'source_sha256': 'sha256:fe4424f4ac01a2a2226130960778d36b0d6283de1b02f02ed41b36fde1222014', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment']}, {'call_sha256': 'sha256:d3f44c3b3ab82412bebee799fc161c4b6f2fb4d0f7ead9649c8fc99f3935187d', 'callee': 'subprocess.run', 'container_sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895', 'embedded_name': 'WORKER', 'launch_id': 'extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=3', 'line': 38, 'necessity_reason': 'The Swift language branch must compile the selected subject with the selected swiftc into its fresh artifact directory.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 3, 'path': 'extensions/languages/src/vstd_languages/__init__.py', 'scope': '<module>', 'source_ast_sha256': 'sha256:82a52519ba0e871a034cdcdfd7115163aa4f579c92ecbaec154271f3be6514b6', 'source_kind': 'embedded-python-literal', 'source_sha256': 'sha256:fe4424f4ac01a2a2226130960778d36b0d6283de1b02f02ed41b36fde1222014', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment']}, {'call_sha256': 'sha256:cdbfcc63063de765484751fa921399e4c5a6805c25a81140d64963fe9893dbe1', 'callee': 'subprocess.run', 'container_sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895', 'embedded_name': 'WORKER', 'launch_id': 'extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=4', 'line': 44, 'necessity_reason': 'The C# language branch must query the selected dotnet SDK major version so its temporary project targets the matching framework.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 4, 'path': 'extensions/languages/src/vstd_languages/__init__.py', 'scope': '<module>', 'source_ast_sha256': 'sha256:82a52519ba0e871a034cdcdfd7115163aa4f579c92ecbaec154271f3be6514b6', 'source_kind': 'embedded-python-literal', 'source_sha256': 'sha256:fe4424f4ac01a2a2226130960778d36b0d6283de1b02f02ed41b36fde1222014', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment', 'outer-runner-bounds-only']}, {'call_sha256': 'sha256:45dda0fb988cf3b02c54e647dae84280e8a260bfb0b1edc305166342d60c7c2a', 'callee': 'subprocess.run', 'container_sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895', 'embedded_name': 'WORKER', 'launch_id': 'extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=5', 'line': 55, 'necessity_reason': 'The C# language branch must build the temporary project with the selected dotnet SDK so the private subject copy is compiled for the probed framework.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 5, 'path': 'extensions/languages/src/vstd_languages/__init__.py', 'scope': '<module>', 'source_ast_sha256': 'sha256:82a52519ba0e871a034cdcdfd7115163aa4f579c92ecbaec154271f3be6514b6', 'source_kind': 'embedded-python-literal', 'source_sha256': 'sha256:fe4424f4ac01a2a2226130960778d36b0d6283de1b02f02ed41b36fde1222014', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment', 'package-restore-network-not-disabled']}, {'call_sha256': 'sha256:8ab8c03a43ca545669187e5c9569971be2dc3b916bcd16922c10a3ca5947f025', 'callee': 'subprocess.run', 'container_sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895', 'embedded_name': 'WORKER', 'launch_id': 'extensions/languages/src/vstd_languages/__init__.py::WORKER|scope=<module>|callee=subprocess.run|ordinal=6', 'line': 62, 'necessity_reason': 'The language worker must execute the newly compiled subject to return its exit status.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 6, 'path': 'extensions/languages/src/vstd_languages/__init__.py', 'scope': '<module>', 'source_ast_sha256': 'sha256:82a52519ba0e871a034cdcdfd7115163aa4f579c92ecbaec154271f3be6514b6', 'source_kind': 'embedded-python-literal', 'source_sha256': 'sha256:fe4424f4ac01a2a2226130960778d36b0d6283de1b02f02ed41b36fde1222014', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment']}, {'call_sha256': 'sha256:a7a41b6f65df507eccc4ab68b4f1d8a14aa5dc2045a969d0ce9fe26af2f98a46', 'callee': 'subprocess.Popen', 'embedded_name': None, 'launch_id': 'src/verifier/core/owned_process.py|scope=<module>.<locals>.PosixOwnedTree.<locals>.launch|callee=subprocess.Popen|ordinal=1', 'line': 280, 'necessity_reason': 'The POSIX owned-process primitive must start the child as a new session leader so the parent can address that process group for bounded termination.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/core/owned_process.py', 'scope': '<module>.<locals>.PosixOwnedTree.<locals>.launch', 'source_ast_sha256': 'sha256:737b4d7648e46a34c0178397f92ca43caca3765e54e93ef961e08de7c1c695f1', 'source_kind': 'python-file', 'source_sha256': 'sha256:5aa4b385d4e50f1b42f07fdb00698944ca1832ab241f4f13d21e0549ee5f413d', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'caller-supplied-environment', 'windows-owned-tree-outside-denominator', 'process-group-cleanup-result']}, {'call_sha256': 'sha256:1e86cfeca94b27d3f64224d76644c98e225ef650cc7baddb4d77ecefb060d046', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/core/provenance.py|scope=<module>.<locals>.discover_git_provenance|callee=subprocess.run|ordinal=1', 'line': 154, 'necessity_reason': 'Git work-tree detection is required before repository provenance can be described.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/core/provenance.py', 'scope': '<module>.<locals>.discover_git_provenance', 'source_ast_sha256': 'sha256:ea901942cf44b7125d999ffa57c1a4ab3bc8ed7445c90880834be6d6fd4aff4b', 'source_kind': 'python-file', 'source_sha256': 'sha256:66167ff078cc272298d6fec32ee40165b318a1018e1184d6e73a8cfb282d4f4b', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:fce1e4748ac1f196cd7f5672c307403af57d5434514a36056f255d1336a25e51', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/core/provenance.py|scope=<module>.<locals>.discover_git_provenance|callee=subprocess.run|ordinal=2', 'line': 169, 'necessity_reason': 'The exact Git commit is required for the repository provenance coordinate.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 2, 'path': 'src/verifier/core/provenance.py', 'scope': '<module>.<locals>.discover_git_provenance', 'source_ast_sha256': 'sha256:ea901942cf44b7125d999ffa57c1a4ab3bc8ed7445c90880834be6d6fd4aff4b', 'source_kind': 'python-file', 'source_sha256': 'sha256:66167ff078cc272298d6fec32ee40165b318a1018e1184d6e73a8cfb282d4f4b', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:3141316fd08f0168196bfe951d17914dd374ae8ed54c148279695203126e2e6f', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/core/provenance.py|scope=<module>.<locals>.discover_git_provenance|callee=subprocess.run|ordinal=3', 'line': 179, 'necessity_reason': 'The selected branch name is queried so provenance does not infer it from a commit alone.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 3, 'path': 'src/verifier/core/provenance.py', 'scope': '<module>.<locals>.discover_git_provenance', 'source_ast_sha256': 'sha256:ea901942cf44b7125d999ffa57c1a4ab3bc8ed7445c90880834be6d6fd4aff4b', 'source_kind': 'python-file', 'source_sha256': 'sha256:66167ff078cc272298d6fec32ee40165b318a1018e1184d6e73a8cfb282d4f4b', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:93ada0cd0facddff5ee319d1c0a082b3aa7c1f7e92fb9bd9ab6d61cd76f4221e', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/core/provenance.py|scope=<module>.<locals>.discover_git_provenance|callee=subprocess.run|ordinal=4', 'line': 189, 'necessity_reason': 'The configured remote is queried to distinguish local identity from repository origin.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 4, 'path': 'src/verifier/core/provenance.py', 'scope': '<module>.<locals>.discover_git_provenance', 'source_ast_sha256': 'sha256:ea901942cf44b7125d999ffa57c1a4ab3bc8ed7445c90880834be6d6fd4aff4b', 'source_kind': 'python-file', 'source_sha256': 'sha256:66167ff078cc272298d6fec32ee40165b318a1018e1184d6e73a8cfb282d4f4b', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:efd89269839d5d65da7c7fea949182ed92a3f8fbdfe44b5dca31ad643fa433d0', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/core/provenance.py|scope=<module>.<locals>.discover_git_provenance|callee=subprocess.run|ordinal=5', 'line': 201, 'necessity_reason': 'Git status is required to retain whether the provenance coordinate has local changes.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 5, 'path': 'src/verifier/core/provenance.py', 'scope': '<module>.<locals>.discover_git_provenance', 'source_ast_sha256': 'sha256:ea901942cf44b7125d999ffa57c1a4ab3bc8ed7445c90880834be6d6fd4aff4b', 'source_kind': 'python-file', 'source_sha256': 'sha256:66167ff078cc272298d6fec32ee40165b318a1018e1184d6e73a8cfb282d4f4b', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:83a973550b9c130b65abd23b7e332702dc586a7ce2abb2a84649700093a56926', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/domains/contracts/model_corrigibility.py|scope=<module>.<locals>._invoke_worker|callee=subprocess.run|ordinal=1', 'line': 617, 'necessity_reason': 'MODEL corrigibility checking must launch the installed fixed model_corrigibility_worker.py in a fresh isolated interpreter (-I -S -B -u, no shell, bounded wall time and output) so the reported correction, stop and restart behavior comes from a new process that the parent then reconstructs, not from parent memory.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/domains/contracts/model_corrigibility.py', 'scope': '<module>.<locals>._invoke_worker', 'source_ast_sha256': 'sha256:9f37fd6105203f2aab21b2721609100eda7e0a7b2c78c66b198a64c50ebce7c1', 'source_kind': 'python-file', 'source_sha256': 'sha256:72e0e2ebdf82c61e32505efe1b01943e2f21abc1b573bf8b78d674708e86bb83', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment', 'worker-source-not-bound-by-this-row']}, {'call_sha256': 'sha256:95feab46e5ce02bed8ba1b1796c1e0435efe82c6cc84e600b9f1fd42324d3878', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/domains/contracts/sim_resource.py|scope=<module>.<locals>.assess_fresh_sim_resource|callee=subprocess.run|ordinal=1', 'line': 434, 'necessity_reason': 'SIM resource capture requires a fresh isolated meter process for the selected trajectory.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/domains/contracts/sim_resource.py', 'scope': '<module>.<locals>.assess_fresh_sim_resource', 'source_ast_sha256': 'sha256:17f36f4198fa8887182b363779b33b72cfb76a338515b0e59dfbbe665b29faed', 'source_kind': 'python-file', 'source_sha256': 'sha256:838da6f7729ff4559bd13163ab2bb2586059750ecc113b9037d6746cca3dfde1', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:5688600163e33882502b1f9ae5d8032d46440a92965e5421d5aea34fb311574a', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/domains/contracts/sim_resource_fresh.py|scope=<module>.<locals>._run|callee=subprocess.run|ordinal=1', 'line': 141, 'necessity_reason': 'The fresh SIM mechanism requires a new isolated interpreter for its selected bootstrap.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/domains/contracts/sim_resource_fresh.py', 'scope': '<module>.<locals>._run', 'source_ast_sha256': 'sha256:6653cfcd051b032dff53ac45ea75d6fe6e986a4ecc301edbfd1c8c8c3af0e31a', 'source_kind': 'python-file', 'source_sha256': 'sha256:36a8064c33cc390386aa7093a06a25107458314a58672b44348a2ffb2cbe1e42', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:3a0d35f3425badd9f6402257e0b1b7d26c95775c6e9d00911fa64b2a83c8ab96', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/hardware/adapters/amd.py|scope=<module>.<locals>.AmdAdapter.<locals>.discover|callee=subprocess.run|ordinal=1', 'line': 95, 'necessity_reason': 'Advanced Micro Devices (AMD) device discovery requires the selected vendor utility to report local adapter data.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/hardware/adapters/amd.py', 'scope': '<module>.<locals>.AmdAdapter.<locals>.discover', 'source_ast_sha256': 'sha256:d539f0d0634ec10ca3f9462a10909972242cc7069d4dcb6d7ebe59d3dc636d92', 'source_kind': 'python-file', 'source_sha256': 'sha256:66893bdf5e0c5f52c4f4ebc347e7aa82693e27c1fd885d00257d530fa3b07132', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:39e424678be26a4e0c427f817ae52a4af3a155f47fb87389a691957642a3822d', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/hardware/adapters/nvidia.py|scope=<module>.<locals>.NvidiaAdapter.<locals>.discover|callee=subprocess.run|ordinal=1', 'line': 62, 'necessity_reason': 'NVIDIA device discovery requires the selected vendor utility to report local adapter data.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/hardware/adapters/nvidia.py', 'scope': '<module>.<locals>.NvidiaAdapter.<locals>.discover', 'source_ast_sha256': 'sha256:c329267ebef5ae19ab3f53d44f935b24658189c3f86d7d84bb5d9347f79800a0', 'source_kind': 'python-file', 'source_sha256': 'sha256:af0a8181c16eea3fe42167d195354213443da02c884b6cfcf667d3c50654345e', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:2c72c7be80dcc6ace0eb68bb034b6482833cb2e42f4625d2bc9397872a755bd5', 'callee': 'subprocess.Popen', 'embedded_name': None, 'launch_id': 'src/verifier/interoperability/deriver_self_status.py|scope=<module>.<locals>._execute|callee=subprocess.Popen|ordinal=1', 'line': 449, 'necessity_reason': 'The selected external deriver must run for its bounded self-status transcript to exist.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/interoperability/deriver_self_status.py', 'scope': '<module>.<locals>._execute', 'source_ast_sha256': 'sha256:87feb5bf401b1ff9235f799823b4e87cf01c14c87be99227fe2ca9c772f7748f', 'source_kind': 'python-file', 'source_sha256': 'sha256:dea126b0b249a9fe2b08a4ce369c4eeb5dc45fa8155b7492a8fa87a578c4f4fd', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:71d9998e14fca589b1d516f2fd1def39c9647eb71b591cba0e43b5ff47e37ab4', 'callee': 'subprocess.Popen', 'embedded_name': None, 'launch_id': 'src/verifier/interoperability/deriver_self_status.py|scope=<module>.<locals>._recheck_execute|callee=subprocess.Popen|ordinal=1', 'line': 573, 'necessity_reason': 'Independent deriver recheck requires a separate fresh process rather than replaying one transcript.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/interoperability/deriver_self_status.py', 'scope': '<module>.<locals>._recheck_execute', 'source_ast_sha256': 'sha256:87feb5bf401b1ff9235f799823b4e87cf01c14c87be99227fe2ca9c772f7748f', 'source_kind': 'python-file', 'source_sha256': 'sha256:dea126b0b249a9fe2b08a4ce369c4eeb5dc45fa8155b7492a8fa87a578c4f4fd', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:0a904bb3db7c80f7e1d357ea4afdd0a92a44417ef26690caf85719cff1166137', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/added_kind_behavioral_routes.py|scope=<module>.<locals>.retained_policy_observations|callee=subprocess.run|ordinal=1', 'line': 872, 'necessity_reason': 'The retained policy observation must run the isolated policy oracle once in a fresh no-site interpreter so raw observations and source pins come from the worker, not the parent.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/added_kind_behavioral_routes.py', 'scope': '<module>.<locals>.retained_policy_observations', 'source_ast_sha256': 'sha256:9fac1ad860c73b7223d50edd954db41557788982159b6e3ab5639e8313cf5ae5', 'source_kind': 'python-file', 'source_sha256': 'sha256:19f121645632ef499d6dc60ff5fc8b7ab7c0ed8a3fc34cdf9d023cbf44687775', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment', 'undeclared-filesystem']}, {'call_sha256': 'sha256:fefc3f7b78fdfdd75907e75e1a73a3db06707b3a5cf443bc1396381d4b9e5b49', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/explanation_projection.py|scope=<module>.<locals>._git|callee=subprocess.run|ordinal=1', 'line': 650, 'necessity_reason': 'Explanation projection queries selected Git state rather than guessing repository metadata.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/explanation_projection.py', 'scope': '<module>.<locals>._git', 'source_ast_sha256': 'sha256:01d0ad415a8f2148dfe790a6bce18d9bcb0e44d11bfe440156e6b2af4803b732', 'source_kind': 'python-file', 'source_sha256': 'sha256:bacaae61fcb927d78018366d66a1ff7d7936f1dd4bcb6c5ea6fb099d2337d91c', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:b5ab93e1ce18eae9b36b599466e5a3d25dab8d3f92a1ed0ce5f79e728e0c302d', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/gate.py|scope=<module>.<locals>.run_pr_gate|callee=subprocess.run|ordinal=1', 'line': 525, 'necessity_reason': 'The pull-request gate queries HEAD so its result is bound to an exact repository revision.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/gate.py', 'scope': '<module>.<locals>.run_pr_gate', 'source_ast_sha256': 'sha256:e2cdaeffa92c26e68c1a130f0b49205088d5635d7e40f3aef2786d220be29ff3', 'source_kind': 'python-file', 'source_sha256': 'sha256:944105d4c12e4a0465301e7c52717a4042ab167e6139d231db6e96dab5d60f67', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:1a2351b12918695e6c73f88cf54c5371ea618d235b3557ad46b268b0515a8734', 'callee': 'subprocess.Popen', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/gate_pipeline.py|scope=<module>.<locals>._command|callee=subprocess.Popen|ordinal=1', 'line': 269, 'necessity_reason': 'A declared gate command must run for the pipeline to collect its bounded output and exit status.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/gate_pipeline.py', 'scope': '<module>.<locals>._command', 'source_ast_sha256': 'sha256:b05ad705b33666d429da93787527bd3b39a67febd98059b742b5367ab21e6e73', 'source_kind': 'python-file', 'source_sha256': 'sha256:1f1d8fa869a6efe40a84ab9ab46aae3e79eebbf75458d6b47f3fde73184c41cf', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:78813266fac7fb293b9b790a4e45d3ae2902af1689095ffa94efa8676c68d46b', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/manifest_write_worker.py|scope=<module>.<locals>.observe.<locals>.repository|callee=subprocess.run|ordinal=1', 'line': 47, 'necessity_reason': 'The manifest-write worker creates a private Git repository to observe repository-bound behavior.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/manifest_write_worker.py', 'scope': '<module>.<locals>.observe.<locals>.repository', 'source_ast_sha256': 'sha256:58898ef0065ca5f9bdda4b1406acf1bc77f891125379c512cf520496013f1332', 'source_kind': 'python-file', 'source_sha256': 'sha256:f35b0af2432af8ce488b9e21f294269c1e1013765ef2be0f292f152ca48e69ff', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:288a9016396a98bed557a6110c085d2956fb6c50387276f1891e491e1d31122c', 'callee': 'subprocess.Popen', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._run_bounded_reconciler|callee=subprocess.Popen|ordinal=1', 'line': 270, 'necessity_reason': 'Namespace admission requires the independent Node reconciler under bounded input, output, error, and deadline controls for its cross-runtime comparison.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/namespace_admission.py', 'scope': '<module>.<locals>._run_bounded_reconciler', 'source_ast_sha256': 'sha256:7c1d95849c9e57820d4f8711a0e2923b467756c1c9bd9f09a05e86af47a13984', 'source_kind': 'python-file', 'source_sha256': 'sha256:9de470e6d3005a189a277757620d816603909f6654c0d15aa0073ec7d8aefa8e', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:b4fa577ea2b5c26b7be4e46ab75140952aa6f91a18e7f13a2c01ef08b3b990dc', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/namespace_admission.py|scope=<module>.<locals>._source_revision|callee=subprocess.run|ordinal=1', 'line': 346, 'necessity_reason': 'Namespace admission queries the selected source revision to bind the admission record.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/namespace_admission.py', 'scope': '<module>.<locals>._source_revision', 'source_ast_sha256': 'sha256:7c1d95849c9e57820d4f8711a0e2923b467756c1c9bd9f09a05e86af47a13984', 'source_kind': 'python-file', 'source_sha256': 'sha256:9de470e6d3005a189a277757620d816603909f6654c0d15aa0073ec7d8aefa8e', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:6928fb95ea13a383c0ecf65c968f174acca0bdd973730af670cf3e7f9b8b78fd', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/namespace_javascript.py|scope=<module>.<locals>._run|callee=subprocess.run|ordinal=1', 'line': 31, 'necessity_reason': 'JavaScript namespace inspection requires a fresh fixed Python worker boundary.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/namespace_javascript.py', 'scope': '<module>.<locals>._run', 'source_ast_sha256': 'sha256:4a50bd2bd26421d270080b8a5bd24169565d77475bd46e355d7dd9a4bdd109ee', 'source_kind': 'python-file', 'source_sha256': 'sha256:e84e53346d634512a5d880597248b83a6d1e6cc8fd1ed89ad94c88736f4d1050', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:85fbce03f249538099714f844afccd17f93d1777391b03e35be21fc8fc7ad006', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/namespace_systems.py|scope=<module>.<locals>._run|callee=subprocess.run|ordinal=1', 'line': 91, 'necessity_reason': 'Systems-language namespace inspection requires a fresh fixed Python worker boundary.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/namespace_systems.py', 'scope': '<module>.<locals>._run', 'source_ast_sha256': 'sha256:48bfee0eb4d5b949ed6254ebace478e4674a9eeee70c8fa894696818d95f8dd8', 'source_kind': 'python-file', 'source_sha256': 'sha256:124bc6737eb4d69828c29a12c640dec6846cbf6c188be9fab5910a105e388439', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:4abaacd64144c7ef5c2d7f23020d3203d860df071ebdb7f838f938a200713df2', 'callee': 'subprocess.Popen', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/namespace_workflows.py|scope=<module>.<locals>._run|callee=subprocess.Popen|ordinal=1', 'line': 67, 'necessity_reason': 'Workflow namespace inspection requires a fresh fixed Python worker boundary.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/namespace_workflows.py', 'scope': '<module>.<locals>._run', 'source_ast_sha256': 'sha256:2bdeed1da028f181517561ad0e1448467cf046222a245ec347e5c8b776bd4cbe', 'source_kind': 'python-file', 'source_sha256': 'sha256:81c8eabb6b0b82c6b22ba8ee149e81b662553be793bb23cc63381c9ea2728b33', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:efddd4e037130fe0e623fe3075b338ce202d6fab2f045b41849a94790a285097', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/package_execution.py|scope=<module>.<locals>._run_package_worker|callee=subprocess.run|ordinal=1', 'line': 73, 'necessity_reason': 'A trusted in-process test seam must route the package worker invocation through the injected subprocess.run object; production launches use the owned-process primitive instead.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/package_execution.py', 'scope': '<module>.<locals>._run_package_worker', 'source_ast_sha256': 'sha256:c81bf8df7e3f025abe9ab9ed07ce6ed5a539f896ef02924e11dc5cd8e4e0312e', 'source_kind': 'python-file', 'source_sha256': 'sha256:584b6e0a635b6515f7b22cd6c969f41155de6262e126319f136f7ca14c4dd2c6', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'test-seam-only-when-run-replaced']}, {'call_sha256': 'sha256:df3ba2fd5458b809360ab6fb5fc09afc12b12b8ef33dc6caacb12bfdb77aefad', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/policy_enforcement_execution.py|scope=<module>.<locals>._repository_state|callee=subprocess.run|ordinal=1', 'line': 1268, 'necessity_reason': 'Read-only git status for one bound file must report its dirty or clean state beside its bytes without blessing the file.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/policy_enforcement_execution.py', 'scope': '<module>.<locals>._repository_state', 'source_ast_sha256': 'sha256:a7652b7c001045066923e4fbcdc401db04bd481473ef729efe04f1dd5ad1c4ef', 'source_kind': 'python-file', 'source_sha256': 'sha256:f868d74e9c353b8a2c4b469cc0b79b72d2ab9d2439e97646890954be93a80e92', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment', 'repository-configured-helpers']}, {'call_sha256': 'sha256:06acd7482b62d503200e8b2221126234919a0d4a9d766a20f5ec1ffba8e14659', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/policy_enforcement_routes.py|scope=<module>.<locals>.evaluate_routes|callee=subprocess.run|ordinal=1', 'line': 683, 'necessity_reason': 'The isolated route oracle must run once in a fresh no-site interpreter so route observations come from the worker and are checked against the echoed nonce and source pins.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/policy_enforcement_routes.py', 'scope': '<module>.<locals>.evaluate_routes', 'source_ast_sha256': 'sha256:d29b93fbe00e13a23af6a3d570529e2a1504c7b4b051640fd5cd9dbef41e31b9', 'source_kind': 'python-file', 'source_sha256': 'sha256:5069898d7814d811c41c5938513a3bf88843ce488358bb68cd5fb5f2c911d8af', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment', 'undeclared-filesystem']}, {'call_sha256': 'sha256:3d033cef4f408b37ccbe9085804e4fe31f918ededb5488097f987ee9c0fdcc87', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/polish_requirements.py|scope=<module>.<locals>._git|callee=subprocess.run|ordinal=1', 'line': 164, 'necessity_reason': 'Polish requirement evidence queries Git so repository state is explicit rather than inferred.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/polish_requirements.py', 'scope': '<module>.<locals>._git', 'source_ast_sha256': 'sha256:102e7c619cb5959b289f47be6d48bd09f1564642ec8378bbf3a1a03de3e65ba8', 'source_kind': 'python-file', 'source_sha256': 'sha256:9db0cdd5c87ac777fc8e5ef97f52820c345eee57f36c64995f381732421001cb', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:796e6e983c2502fd1f2a918b8b54dcea185fe04084a689598c584cb389534404', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/prdel.py|scope=<module>.<locals>._git|callee=subprocess.run|ordinal=1', 'line': 153, 'necessity_reason': 'PRDEL metadata queries Git so its source coordinate is captured from the selected repository.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/prdel.py', 'scope': '<module>.<locals>._git', 'source_ast_sha256': 'sha256:d038cda8c61e47cff07428281543349638c416f5d9bc50683a4d1b65d54b5a88', 'source_kind': 'python-file', 'source_sha256': 'sha256:3cbee89fc9fa6c7372b7a90bfa98b90b2717e4436ec87e82cd27faa937efdd0b', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:6572298ae2a9765b625d1679211bc0dc4d2dd22f332b9fd963a0e28d19b99c36', 'callee': 'subprocess.Popen', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/prdel_evidence.py|scope=<module>.<locals>._run_check|callee=subprocess.Popen|ordinal=1', 'line': 389, 'necessity_reason': 'PRDEL evidence requires the selected replay checks to run with bounded streamed output.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/prdel_evidence.py', 'scope': '<module>.<locals>._run_check', 'source_ast_sha256': 'sha256:039a9195872d39915a4a94f564435906082a685b37c6a36e5997fab75aa58238', 'source_kind': 'python-file', 'source_sha256': 'sha256:c777c20300db63c849bb68d2a00b7ee61057c41f01167208b5718dba05631e23', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:89085ee5e6c928276b54d46e4c0f10c6c138c491d4223664832a3539fb7fcdc7', 'callee': 'subprocess.Popen', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/secret_gate.py|scope=<module>.<locals>._process|callee=subprocess.Popen|ordinal=1', 'line': 158, 'necessity_reason': 'Secret scanning requires the selected scanner process to receive content and return bounded output.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/secret_gate.py', 'scope': '<module>.<locals>._process', 'source_ast_sha256': 'sha256:702344ee261072f8d99e0ec4acf8f44374b9e37c9d99e2bdc1e4acb0f35152b5', 'source_kind': 'python-file', 'source_sha256': 'sha256:e797d5d9d74f809a75f75a7c5dcbfa662220e8235ed9a82dba45d7605ffb6aac', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:a7370679af120583456c4198c8f60dd07eef4e184a73ff675f446e1f9b85f4d4', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/self_polish_estate.py|scope=<module>.<locals>._run_git|callee=subprocess.run|ordinal=1', 'line': 241, 'necessity_reason': 'Self-polish estate inventory queries Git to bind repository state and retained source changes.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/self_polish_estate.py', 'scope': '<module>.<locals>._run_git', 'source_ast_sha256': 'sha256:61f99fc1c9d1afd950ea14ba453e6b877fbeb39792acc79d992f0094569cd244', 'source_kind': 'python-file', 'source_sha256': 'sha256:2a1e4727c73da171eac2d902f8e7340b4554a3640b3f4111f29cfbf0bc2a24fd', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:945936464576c96e1cf9ac0442419cfb70e9fbe7f4a0778c667d959039703fc3', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/self_polish_evidence.py|scope=<module>.<locals>._run_pytest|callee=subprocess.run|ordinal=1', 'line': 467, 'necessity_reason': 'Selected self-polish tests must run to produce fresh bounded test evidence.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/self_polish_evidence.py', 'scope': '<module>.<locals>._run_pytest', 'source_ast_sha256': 'sha256:e95f6775c20fa6a1ab1649a8e36efa7cb809d8f62213c5b56d2348af680a04fa', 'source_kind': 'python-file', 'source_sha256': 'sha256:492e32066ffcbcbe8d73d5e4743c6b7be31380dd9595abb2ae483d1cc8f64ef3', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:107329286e428cc7af69aaf409b103ae6b4179e714649552c083cad67e915790', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/tier_zero.py|scope=<module>.<locals>._node_structural_reconciliation|callee=subprocess.run|ordinal=1', 'line': 356, 'necessity_reason': 'Tier-zero structural reconciliation requires the independent Node implementation.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/tier_zero.py', 'scope': '<module>.<locals>._node_structural_reconciliation', 'source_ast_sha256': 'sha256:953cfe60a20be31c4e3a64f2bd0057ff4537d7d32ab9fb9d72a9d4471d49d807', 'source_kind': 'python-file', 'source_sha256': 'sha256:5c6cb5b31c0753979bd2c01670d5fed0d80f4ed69ebfabf2aa961bfc43ea144b', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}, {'call_sha256': 'sha256:1711fa7baf1277551bf452c4259f55e9f36a6e373d902334abd0156d489dbacb', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/tier_zero_reasoning/conditional_dispatch.py|scope=<module>.<locals>._git_python_files|callee=subprocess.run|ordinal=1', 'line': 33, 'necessity_reason': 'Conditional-dispatch analysis queries Git for the exact tracked-plus-unignored Python source denominator before its conservative fallback scan.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/tier_zero_reasoning/conditional_dispatch.py', 'scope': '<module>.<locals>._git_python_files', 'source_ast_sha256': 'sha256:cf2394824eeb5c2bb0139df95b50a42db28fba7f4f1549ca62827c4295ba51fb', 'source_kind': 'python-file', 'source_sha256': 'sha256:99888cd44970250e5882e0ae6c7a1815d4ef7f89e727199493d2c212e4007742', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment', 'repository-configured-helpers', 'fallback-path-set']}, {'call_sha256': 'sha256:d3147cecf7b4a07e14e43f513fe4988847a4e6f2caebbbeb4a370b32f85d55b9', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._git|callee=subprocess.run|ordinal=1', 'line': 228, 'necessity_reason': 'Tier-zero reason integration queries Git to bind the selected source files, revision, branch, and dirty-state coordinate.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/tier_zero_reasoning/integration.py', 'scope': '<module>.<locals>._git', 'source_ast_sha256': 'sha256:df8183fd45448ff3aae49524ebfcd627da5513f0bc2043482da336e0831344a9', 'source_kind': 'python-file', 'source_sha256': 'sha256:ac3af73b6d14d49cc045cf8a28635d0a934c232c1483c55d12db376d62abc1c2', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment', 'repository-configured-helpers', 'caller-supplied-git-arguments']}, {'call_sha256': 'sha256:c0b31aa96aff4705130f2cfb252b4e70bfd27728f85f8cbd2e7f2ff19473be60', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/tier_zero_reasoning/integration.py|scope=<module>.<locals>._step|callee=subprocess.run|ordinal=1', 'line': 272, 'necessity_reason': 'Tier-zero reason integration must execute each selected checker step with its explicit root, environment, output capture, and timeout.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/tier_zero_reasoning/integration.py', 'scope': '<module>.<locals>._step', 'source_ast_sha256': 'sha256:df8183fd45448ff3aae49524ebfcd627da5513f0bc2043482da336e0831344a9', 'source_kind': 'python-file', 'source_sha256': 'sha256:ac3af73b6d14d49cc045cf8a28635d0a934c232c1483c55d12db376d62abc1c2', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'caller-supplied-argv', 'caller-supplied-environment', 'timeout-descendant-cleanup', 'written-log-durability']}, {'call_sha256': 'sha256:5ed7b948da41867f435ff7d6c8ddbd1284b2f39340d7dee08179f5891f4d1e75', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/tier_zero_reasoning/reasons_check.py|scope=<module>.<locals>.coordinate.<locals>.git|callee=subprocess.run|ordinal=1', 'line': 2730, 'necessity_reason': 'Reason checking queries Git so every result receipt is bound to the checked tree revision and dirty-state digest.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/tier_zero_reasoning/reasons_check.py', 'scope': '<module>.<locals>.coordinate.<locals>.git', 'source_ast_sha256': 'sha256:048a8f6d3d858c9aa6ee2a66c2d1565c2b7e0add5ac40dad91090ab66300d9cd', 'source_kind': 'python-file', 'source_sha256': 'sha256:197c54a6749f8c35d9ebe0cf3a43f7947a783ff666f85ed1d854742985156d23', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'inherited-environment', 'repository-configured-helpers']}, {'call_sha256': 'sha256:fd53f6725ec03faf5f7eea22088195baa05a26fe68f7ac6758524ac764b31413', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/tier_zero_reasoning/witness_runner.py|scope=<module>.<locals>.run_one|callee=subprocess.run|ordinal=1', 'line': 118, 'necessity_reason': 'The witness runner starts the fixed receipt-producing Python child for one selected witness specification before evaluating its observed outcome.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/tier_zero_reasoning/witness_runner.py', 'scope': '<module>.<locals>.run_one', 'source_ast_sha256': 'sha256:e55a9641e98bd624609c7b558614410da96707054dfbe0ff3beee9bde8edc7b6', 'source_kind': 'python-file', 'source_sha256': 'sha256:65d0349a7df7bce88596f2f0e71ac43047dcc2274632acb19e86f407990450e5', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary', 'caller-supplied-witness-spec', 'inherited-environment', 'no-wall-time-timeout', 'temporary-artifact-cleanup']}, {'call_sha256': 'sha256:5303f8e6361bad7d97ac89d02d7b1bb866e22e76306b5b934d497b6128aedd0a', 'callee': 'subprocess.run', 'embedded_name': None, 'launch_id': 'src/verifier/runtime/worker_protocol_worker.py|scope=<module>.<locals>.observe.<locals>.capture|callee=subprocess.run|ordinal=1', 'line': 98, 'necessity_reason': 'The worker-protocol control must invoke the original launch function while capturing its arguments.', 'observation_disposition': 'SOURCE_ENUMERATION_ONLY', 'ordinal': 1, 'path': 'src/verifier/runtime/worker_protocol_worker.py', 'scope': '<module>.<locals>.observe.<locals>.capture', 'source_ast_sha256': 'sha256:8f2a55b7851eb0353e59cc16009e92da21afb00f5827a47baa04f4b6c02db5d8', 'source_kind': 'python-file', 'source_sha256': 'sha256:48a143de2b0839d58f6a0c6841dd09af389f7bbbcc521d45f2708398d481e659', 'unobserved_gaps': ['reachability', 'resolved-arguments', 'runtime-outcome', 'child-effects', 'descendants', 'sandboxing', 'process-apis-outside-vocabulary']}], 'profile': 'verifier-self-direct-python-launches-1', 'schema_version': 'verifier-package-harness-launch-denominator-1'}, 'representation_role': 'verification-harness'}, 'operands': {}, 'specializations': ['TRANSACTION', 'MEASUREMENT', 'SENSOR', 'ACTUATOR', 'PROTOCOL', 'POLICY', 'FINBOT'], 'surfaces': ['file:extensions/languages/pyproject.toml', 'file:extensions/languages/src/vstd_languages/__init__.py', 'python:extensions/languages/src/vstd_languages/__init__.py:<module>', 'python:extensions/languages/src/vstd_languages/__init__.py:command', 'file:extensions/languages/src/vstd_languages/extended_batch_three.py', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:<module>', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:command', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:_remote_entry', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:_entry', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:_arguments', 'python:extensions/languages/src/vstd_languages/extended_batch_three.py:_tool', 'python-static-exec:extensions/languages/src/vstd_languages/extended_batch_three.py:_SB3_NAMESPACE.sb3_problem', 'file:extensions/languages/src/vstd_languages/extended_batch_two.py', 'python:extensions/languages/src/vstd_languages/extended_batch_two.py:<module>', 'python:extensions/languages/src/vstd_languages/extended_batch_two.py:command', 'file:src/verifier/core/owned_process.py', 'python:src/verifier/core/owned_process.py:<module>', 'python:src/verifier/core/owned_process.py:OwnedProcessResult', 'python:src/verifier/core/owned_process.py:OwnedProcessResult.streams_complete', 'python:src/verifier/core/owned_process.py:OwnedProcessAbort', 'python:src/verifier/core/owned_process.py:OwnedProcessAbort.__init__', 'python:src/verifier/core/owned_process.py:_windows_job_api', 'python:src/verifier/core/owned_process.py:_windows_job_api.BasicLimit', 'python:src/verifier/core/owned_process.py:_windows_job_api.ExtendedLimit', 'python:src/verifier/core/owned_process.py:_windows_job_api.Accounting', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.__init__', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.launch', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.direct_child_exited', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.returncode', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.terminate_owned', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.owned_members_remain', 'python:src/verifier/core/owned_process.py:WindowsOwnedTree.close', 'python:src/verifier/core/owned_process.py:PosixOwnedTree', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.__init__', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.launch', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.direct_child_exited', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.returncode', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.terminate_owned', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.owned_members_remain', 'python:src/verifier/core/owned_process.py:PosixOwnedTree.close', 'python:src/verifier/core/owned_process.py:_poll_pause', 'python:src/verifier/core/owned_process.py:_file_size', 'python:src/verifier/core/owned_process.py:_read_prefix', 'python:src/verifier/core/owned_process.py:_await_child_end', 'python:src/verifier/core/owned_process.py:_confirm_empty', 'python:src/verifier/core/owned_process.py:_terminate', 'python:src/verifier/core/owned_process.py:run_owned_process', 'file:src/verifier/core/run.py', 'python:src/verifier/core/run.py:<module>', 'python:src/verifier/core/run.py:_digest_if_available', 'python:src/verifier/core/run.py:_implementation_inventory_digest', 'python:src/verifier/core/run.py:_assessment_context', 'python:src/verifier/core/run.py:_now_utc', 'python:src/verifier/core/run.py:_sha256_bytes', 'python:src/verifier/core/run.py:_checked_parent_process_observation', 'python:src/verifier/core/run.py:_UncertainOwnedRun', 'python:src/verifier/core/run.py:_UncertainOwnedRun.__init__', 'python:src/verifier/core/run.py:_WindowsOwnedTree', 'python:src/verifier/core/run.py:_PosixOwnedTree', 'python:src/verifier/core/run.py:_poll_pause', 'python:src/verifier/core/run.py:_await_child_end', 'python:src/verifier/core/run.py:_confirm_owned_tree_empty', 'python:src/verifier/core/run.py:_RunTreeAdapter', 'python:src/verifier/core/run.py:_RunTreeAdapter.__init__', 'python:src/verifier/core/run.py:_RunTreeAdapter.launch', 'python:src/verifier/core/run.py:_RunTreeAdapter.direct_child_exited', 'python:src/verifier/core/run.py:_RunTreeAdapter.returncode', 'python:src/verifier/core/run.py:_RunTreeAdapter.terminate_owned', 'python:src/verifier/core/run.py:_RunTreeAdapter.owned_members_remain', 'python:src/verifier/core/run.py:_RunTreeAdapter.close', 'python:src/verifier/core/run.py:_run_owned_process', 'python:src/verifier/core/run.py:_run_owned_process.factory', 'python:src/verifier/core/run.py:ArtifactRef', 'python:src/verifier/core/run.py:ArtifactRef.to_dict', 'python:src/verifier/core/run.py:ArtifactRef.from_dict', 'python:src/verifier/core/run.py:_hash_artifact', 'python:src/verifier/core/run.py:ExecutionRecord', 'python:src/verifier/core/run.py:ExecutionRecord.to_dict', 'python:src/verifier/core/run.py:EvaluatorClaim', 'python:src/verifier/core/run.py:EvaluatorClaim.to_dict', 'python:src/verifier/core/run.py:ExternalEvaluationEvidence', 'python:src/verifier/core/run.py:ExternalEvaluationEvidence.to_dict', 'python:src/verifier/core/run.py:ExternalEvaluationEvidence.from_manifest', 'python:src/verifier/core/run.py:ProvenanceLinkage', 'python:src/verifier/core/run.py:ProvenanceLinkage.to_dict', 'python:src/verifier/core/run.py:_resolve_provenance_linkage', 'python:src/verifier/core/run.py:RunClaims', 'python:src/verifier/core/run.py:RunClaims.to_dict', 'python:src/verifier/core/run.py:GenericRunReceipt', 'python:src/verifier/core/run.py:GenericRunReceipt.get_stable_payload', 'python:src/verifier/core/run.py:GenericRunReceipt.compute_and_set_digest', 'python:src/verifier/core/run.py:GenericRunReceipt.verify_digest_integrity', 'python:src/verifier/core/run.py:GenericRunReceipt.to_dict', 'python:src/verifier/core/run.py:GenericRunReceipt.save_to_directory', 'python:src/verifier/core/run.py:generate_run_receipt_markdown', 'python:src/verifier/core/run.py:_find_protected_substrate_paths', 'python:src/verifier/core/run.py:_assert_substrate_safety', 'python:src/verifier/core/run.py:capture_run', 'file:src/verifier/core/run_impact.py', 'python:src/verifier/core/run_impact.py:<module>', 'python:src/verifier/core/run_impact.py:compute_blast_radius_impacted_artifacts', 'python:src/verifier/core/run_impact.py:find_run_receipts_impacted_by_revocation', 'file:src/verifier/core/run_inspection.py', 'python:src/verifier/core/run_inspection.py:<module>', 'python:src/verifier/core/run_inspection.py:inspect_run_receipt', 'file:src/verifier/core/run_planning.py', 'python:src/verifier/core/run_planning.py:<module>', 'python:src/verifier/core/run_planning.py:load_manifest', 'python:src/verifier/core/run_planning.py:_validated_command', 'python:src/verifier/core/run_planning.py:describe_run_plan', 'python:src/verifier/core/run_planning.py:describe_run_plan.path_record', 'python:src/verifier/core/run_planning.py:describe_run_plan.artifacts', 'file:src/verifier/core/run_process_observation.py', 'python:src/verifier/core/run_process_observation.py:<module>', 'python:src/verifier/core/run_process_observation.py:ProcessObservationError', 'python:src/verifier/core/run_process_observation.py:_sha256', 'python:src/verifier/core/run_process_observation.py:_value_digest', 'python:src/verifier/core/run_process_observation.py:_canonical_copy', 'python:src/verifier/core/run_process_observation.py:_validated_declared_cwd', 'python:src/verifier/core/run_process_observation.py:_declared_cwd_portability', 'python:src/verifier/core/run_process_observation.py:_resolved_cwd_digest', 'python:src/verifier/core/run_process_observation.py:_validated_argv', 'python:src/verifier/core/run_process_observation.py:_positive_timeout', 'python:src/verifier/core/run_process_observation.py:_retention_limit', 'python:src/verifier/core/run_process_observation.py:ParentProcessLaunch', 'python:src/verifier/core/run_process_observation.py:ParentProcessLaunch.to_dict', 'python:src/verifier/core/run_process_observation.py:_new_parent_process_launch', 'python:src/verifier/core/run_process_observation.py:prepare_parent_process_observation', 'python:src/verifier/core/run_process_observation.py:begin_parent_process_observation', 'python:src/verifier/core/run_process_observation.py:_stream', 'python:src/verifier/core/run_process_observation.py:_exception_type', 'python:src/verifier/core/run_process_observation.py:_validated_error', 'python:src/verifier/core/run_process_observation.py:_cleanup_within', 'python:src/verifier/core/run_process_observation.py:_body', 'python:src/verifier/core/run_process_observation.py:seal_parent_process_observation', 'python:src/verifier/core/run_process_observation.py:observe_completed_process', 'python:src/verifier/core/run_process_observation.py:observe_timeout', 'python:src/verifier/core/run_process_observation.py:observe_output_cap_exceeded', 'python:src/verifier/core/run_process_observation.py:observe_cleanup_not_established', 'python:src/verifier/core/run_process_observation.py:observe_exit_status_unknown', 'python:src/verifier/core/run_process_observation.py:observe_launch_error', 'python:src/verifier/core/run_process_observation.py:observe_post_processing_error', 'python:src/verifier/core/run_process_observation.py:observe_indeterminate_execution_error', 'python:src/verifier/core/run_process_observation.py:observe_missing_input_no_launch', 'python:src/verifier/core/run_process_observation.py:_invalid', 'python:src/verifier/core/run_process_observation.py:_exact_keys', 'python:src/verifier/core/run_process_observation.py:_recheck_launch', 'python:src/verifier/core/run_process_observation.py:_recheck_stream', 'python:src/verifier/core/run_process_observation.py:_recheck_result', 'python:src/verifier/core/run_process_observation.py:_verified_record_digest', 'python:src/verifier/core/run_process_observation.py:_validate_record_payload', 'python:src/verifier/core/run_process_observation.py:validate_parent_process_observation', 'python:src/verifier/core/run_process_observation.py:recheck_parent_process_observation', 'file:src/verifier/core/run_reproduction.py', 'python:src/verifier/core/run_reproduction.py:<module>', 'python:src/verifier/core/run_reproduction.py:reproduce_run_receipt', 'file:src/verifier/core/run_support.py', 'python:src/verifier/core/run_support.py:<module>', 'python:src/verifier/core/run_support.py:RunError', 'python:src/verifier/core/run_support.py:RunOutcome', 'python:src/verifier/core/run_support.py:DeterminismDeclaration', 'file:src/verifier/core/run_validation.py', 'python:src/verifier/core/run_validation.py:<module>', 'python:src/verifier/core/run_validation.py:_parent_process_receipt_binding_errors', 'python:src/verifier/core/run_validation.py:_rebuild_stable_payload_from_dict', 'python:src/verifier/core/run_validation.py:_missing_fields', 'python:src/verifier/core/run_validation.py:_unexpected_fields', 'python:src/verifier/core/run_validation.py:_run_payload_errors', 'python:src/verifier/core/run_validation.py:is_generic_run_receipt', 'python:src/verifier/core/run_validation.py:validate_run_receipt', 'file:src/verifier/domains/contracts/harness_checks.py', 'python:src/verifier/domains/contracts/harness_checks.py:<module>', 'python:src/verifier/domains/contracts/harness_checks.py:_check', 'python:src/verifier/domains/contracts/harness_checks.py:scope', 'python:src/verifier/domains/contracts/harness_checks.py:registration', 'python:src/verifier/domains/contracts/harness_checks.py:proposition_digest', 'python:src/verifier/domains/contracts/harness_checks.py:HarnessDescriptor', 'python:src/verifier/domains/contracts/harness_checks.py:HarnessDescriptor.CERTIFICATE_VERSION', 'python:src/verifier/domains/contracts/harness_checks.py:HarnessDescriptor.PROPOSITION_DIGEST', 'python:src/verifier/domains/contracts/harness_checks.py:HarnessChecksError', 'python:src/verifier/domains/contracts/harness_checks.py:_record', 'python:src/verifier/domains/contracts/harness_checks.py:_hash', 'python:src/verifier/domains/contracts/harness_checks.py:mechanism_digest', 'python:src/verifier/domains/contracts/harness_checks.py:_policy', 'python:src/verifier/domains/contracts/harness_checks.py:harness_checks_policy', 'python:src/verifier/domains/contracts/harness_checks.py:_limits', 'python:src/verifier/domains/contracts/harness_checks.py:_request', 'python:src/verifier/domains/contracts/harness_checks.py:harness_checks_request', 'python:src/verifier/domains/contracts/harness_checks.py:_evaluate', 'python:src/verifier/domains/contracts/harness_checks.py:_parameters', 'python:src/verifier/domains/contracts/harness_checks.py:_HarnessChecksMechanism', 'python:src/verifier/domains/contracts/harness_checks.py:_HarnessChecksMechanism.__init__', 'python:src/verifier/domains/contracts/harness_checks.py:_HarnessChecksMechanism.evaluate', 'python:src/verifier/domains/contracts/harness_checks.py:_build', 'python:src/verifier/domains/contracts/harness_checks.py:build_harness_checks_certificate', 'python:src/verifier/domains/contracts/harness_checks.py:recheck_harness_checks_certificate', 'file:src/verifier/domains/contracts/harness_gap_boundary.py', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:<module>', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:HarnessGapBoundaryError', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:registration', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:HarnessGapBoundaryDescriptor', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_record', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_hash', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:mechanism_digest', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_policy', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:harness_gap_boundary_policy', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_limits', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_request', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:harness_gap_boundary_request', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_evaluate', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_parameters', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_HarnessGapBoundaryMechanism', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_HarnessGapBoundaryMechanism.__init__', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_HarnessGapBoundaryMechanism.evaluate', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:_build', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:build_harness_gap_boundary_certificate', 'python:src/verifier/domains/contracts/harness_gap_boundary.py:recheck_harness_gap_boundary_certificate', 'file:src/verifier/domains/harness.py', 'python:src/verifier/domains/harness.py:<module>', 'python:src/verifier/domains/harness.py:surface', 'python:src/verifier/domains/harness.py:effect_surface', 'python:src/verifier/domains/harness.py:transcript', 'python:src/verifier/domains/harness.py:evaluate', 'file:src/verifier/runtime/language_runners.py', 'python:src/verifier/runtime/language_runners.py:<module>', 'python:src/verifier/runtime/language_runners.py:_single_message', 'python:src/verifier/runtime/language_runners.py:_resource_blocker', 'python:src/verifier/runtime/language_runners.py:_contract_blocker', 'python:src/verifier/runtime/language_runners.py:_ToolIdentityUnknown', 'python:src/verifier/runtime/language_runners.py:_classify', 'python:src/verifier/runtime/language_runners.py:_identity', 'python:src/verifier/runtime/language_runners.py:_walk', 'python:src/verifier/runtime/language_runners.py:_root_holds_identity', 'python:src/verifier/runtime/language_runners.py:_path_search', 'python:src/verifier/runtime/language_runners.py:_held_digest', 'python:src/verifier/runtime/language_runners.py:_open_held_executable', 'python:src/verifier/runtime/language_runners.py:_TrustedTool', 'python:src/verifier/runtime/language_runners.py:_TrustedTool.__init__', 'python:src/verifier/runtime/language_runners.py:_TrustedTool.still_bound', 'python:src/verifier/runtime/language_runners.py:_TrustedTool.describe', 'python:src/verifier/runtime/language_runners.py:_TrustedTool.close', 'python:src/verifier/runtime/language_runners.py:_trusted_executable', 'python:src/verifier/runtime/language_runners.py:_vet_tool', 'python:src/verifier/runtime/language_runners.py:_observe_subject', 'python:src/verifier/runtime/language_runners.py:_no_cwd_exe_search', 'python:src/verifier/runtime/language_runners.py:_StaticExtension', 'python:src/verifier/runtime/language_runners.py:_StaticExtension.load', 'python:src/verifier/runtime/language_runners.py:_extensions', 'python:src/verifier/runtime/language_runners.py:_sandbox_extensions', 'python:src/verifier/runtime/language_runners.py:language_catalog', 'python:src/verifier/runtime/language_runners.py:detect_languages', 'python:src/verifier/runtime/language_runners.py:sandbox_requirements', 'python:src/verifier/runtime/language_runners.py:_observed_parent_process_started', 'python:src/verifier/runtime/language_runners.py:_integrity', 'python:src/verifier/runtime/language_runners.py:_bound_observation', 'python:src/verifier/runtime/language_runners.py:_assess_runner', 'python:src/verifier/runtime/language_runners.py:_blocker_guidance', 'python:src/verifier/runtime/language_runners.py:_outcome_guidance', 'python:src/verifier/runtime/language_runners.py:_with_guidance', 'python:src/verifier/runtime/language_runners.py:_scope', 'python:src/verifier/runtime/language_runners.py:assess_runner', 'python:src/verifier/runtime/language_runners.py:_render_failure', 'python:src/verifier/runtime/language_runners.py:add_runner_parsers', 'python:src/verifier/runtime/language_runners.py:_dump', 'python:src/verifier/runtime/language_runners.py:handle_runner_command', 'file:src/verifier/runtime/package_harness_applicability.py', 'python:src/verifier/runtime/package_harness_applicability.py:<module>', 'python:src/verifier/runtime/package_harness_applicability.py:_digest', 'python:src/verifier/runtime/package_harness_applicability.py:mechanism_digest', 'python:src/verifier/runtime/package_harness_applicability.py:report_digest', 'python:src/verifier/runtime/package_harness_applicability.py:_seal', 'python:src/verifier/runtime/package_harness_applicability.py:_manifest_owner', 'python:src/verifier/runtime/package_harness_applicability.py:denominator_document', 'python:src/verifier/runtime/package_harness_applicability.py:declarations_from_manifest_owner', 'python:src/verifier/runtime/package_harness_applicability.py:integration_findings', 'python:src/verifier/runtime/package_harness_applicability.py:_discovery_issue_unavailable', 'python:src/verifier/runtime/package_harness_applicability.py:assess_selected_repository', 'python:src/verifier/runtime/package_harness_applicability.py:_call_digest', 'python:src/verifier/runtime/package_harness_applicability.py:_ast_digest', 'python:src/verifier/runtime/package_harness_applicability.py:_identity', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.__init__', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._scope', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._issue', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._lookup', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._is_tainted', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._resolve', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._module_reference', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._dynamic_process_callee', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._multiprocessing_start', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._bind_name', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._bind', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_Import', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_ImportFrom', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_Assign', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_AnnAssign', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_NamedExpr', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_Call', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._branch_state', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._restore_branch_state', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._visit_branch', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._merge_branch_states', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_If', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._definition_scope', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor._visit_function', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_FunctionDef', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_AsyncFunctionDef', 'python:src/verifier/runtime/package_harness_applicability.py:_LaunchVisitor.visit_ClassDef', 'python:src/verifier/runtime/package_harness_applicability.py:_parse_python', 'python:src/verifier/runtime/package_harness_applicability.py:_worker_literal', 'python:src/verifier/runtime/package_harness_applicability.py:discover_repository', 'python:src/verifier/runtime/package_harness_applicability.py:declarations_from_discovery', 'python:src/verifier/runtime/package_harness_applicability.py:_declaration_issues', 'python:src/verifier/runtime/package_harness_applicability.py:refresh_source_bindings', 'python:src/verifier/runtime/package_harness_applicability.py:assess_repository', 'python:src/verifier/runtime/package_harness_applicability.py:_frozen', 'python-binding:src/verifier/core/run_process_observation.py:CLAIM_BOUNDARY', 'python-export:src/verifier/core/run_process_observation.py:CLAIM_BOUNDARY', 'python-binding:src/verifier/core/run_process_observation.py:DEFAULT_STDERR_RETENTION_LIMIT_BYTES', 'python-export:src/verifier/core/run_process_observation.py:DEFAULT_STDERR_RETENTION_LIMIT_BYTES', 'python-binding:src/verifier/core/run_process_observation.py:DEFAULT_STDOUT_RETENTION_LIMIT_BYTES', 'python-export:src/verifier/core/run_process_observation.py:DEFAULT_STDOUT_RETENTION_LIMIT_BYTES', 'python-export:src/verifier/core/run_process_observation.py:ParentProcessLaunch', 'python-export:src/verifier/core/run_process_observation.py:ProcessObservationError', 'python-binding:src/verifier/core/run_process_observation.py:SCHEMA_VERSION', 'python-export:src/verifier/core/run_process_observation.py:SCHEMA_VERSION', 'python-binding:src/verifier/core/run_process_observation.py:OWNED_TREE_CLEANUP', 'python-export:src/verifier/core/run_process_observation.py:OWNED_TREE_CLEANUP', 'python-binding:src/verifier/core/run_process_observation.py:UNOBSERVED', 'python-export:src/verifier/core/run_process_observation.py:UNOBSERVED', 'python-export:src/verifier/core/run_process_observation.py:begin_parent_process_observation', 'python-export:src/verifier/core/run_process_observation.py:observe_cleanup_not_established', 'python-export:src/verifier/core/run_process_observation.py:observe_completed_process', 'python-export:src/verifier/core/run_process_observation.py:observe_exit_status_unknown', 'python-export:src/verifier/core/run_process_observation.py:observe_indeterminate_execution_error', 'python-export:src/verifier/core/run_process_observation.py:observe_launch_error', 'python-export:src/verifier/core/run_process_observation.py:observe_missing_input_no_launch', 'python-export:src/verifier/core/run_process_observation.py:observe_output_cap_exceeded', 'python-export:src/verifier/core/run_process_observation.py:observe_post_processing_error', 'python-export:src/verifier/core/run_process_observation.py:observe_timeout', 'python-export:src/verifier/core/run_process_observation.py:prepare_parent_process_observation', 'python-export:src/verifier/core/run_process_observation.py:recheck_parent_process_observation', 'python-export:src/verifier/core/run_process_observation.py:seal_parent_process_observation', 'python-export:src/verifier/core/run_process_observation.py:validate_parent_process_observation', 'python-binding:src/verifier/domains/contracts/harness_checks.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/harness_checks.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/harness_checks.py:CHECKS', 'python-export:src/verifier/domains/contracts/harness_checks.py:CHECKS', 'python-binding:src/verifier/domains/contracts/harness_checks.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/harness_checks.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/harness_checks.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/harness_checks.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/harness_checks.py:registration', 'python-export:src/verifier/domains/contracts/harness_checks.py:scope', 'python-export:src/verifier/domains/contracts/harness_checks.py:HarnessDescriptor', 'python-export:src/verifier/domains/contracts/harness_checks.py:HarnessChecksError', 'python-export:src/verifier/domains/contracts/harness_checks.py:harness_checks_policy', 'python-export:src/verifier/domains/contracts/harness_checks.py:harness_checks_request', 'python-export:src/verifier/domains/contracts/harness_checks.py:build_harness_checks_certificate', 'python-export:src/verifier/domains/contracts/harness_checks.py:recheck_harness_checks_certificate', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:SEMANTIC_VERSION', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:SEMANTIC_VERSION', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:COORDINATE', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:COORDINATE', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:REQUEST_VERSION', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:REQUEST_VERSION', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:POLICY_VERSION', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:POLICY_VERSION', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:CERTIFICATE_VERSION', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:CERTIFICATE_VERSION', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:EVIDENCE_VERSION', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:EVIDENCE_VERSION', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:MECHANISM_ID', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:MECHANISM_ID', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:SCOPE', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:SCOPE', 'python-binding:src/verifier/domains/contracts/harness_gap_boundary.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:PROPOSITION_DIGEST', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:HarnessGapBoundaryDescriptor', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:HarnessGapBoundaryError', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:registration', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:mechanism_digest', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:harness_gap_boundary_policy', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:harness_gap_boundary_request', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:build_harness_gap_boundary_certificate', 'python-export:src/verifier/domains/contracts/harness_gap_boundary.py:recheck_harness_gap_boundary_certificate'], 'reason': 'Retained package role: verification-harness. Source ownership enumerates its representation; operational truth remains a higher-tier question.', 'classification': {'ACTOR': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so ACTOR effects are not proved unreachable. The sole reasons.vstd retains ACTOR; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'ACTUATOR': {'evidence_set_digest': 'sha256:3864129519655d93082bb42a32f9f5497016f294cde76bbf4b43506f78bb1c68', 'reason': 'The HARNESS submits a command to a local process interface. This ACTUATOR role ends at launch submission and parent-visible process state; it does not establish any subject or external effect.', 'status': 'APPLIES'}, 'AGENT': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so AGENT effects are not proved unreachable. The sole reasons.vstd retains AGENT; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'ARCH': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so ARCH effects are not proved unreachable. The sole reasons.vstd retains ARCH; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'ASSET': {'evidence_set_digest': 'sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945', 'reason': 'Migration retains this applicability question. Exact source ownership alone cannot establish or refute a ASSET role.', 'status': 'UNRESOLVED'}, 'BENCH': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. Five named finite checks (problems) emit PASS/FAIL/UNKNOWN (scoring) against digest oracles, with exact tool-to-record coverage and a max_operations budget; absent VERIFIER/DATA operand slots are an admission gap only.', 'status': 'APPLIES'}, 'BOT': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so BOT effects are not proved unreachable. The sole reasons.vstd retains BOT; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'COLLECTIVE': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so COLLECTIVE effects are not proved unreachable. The sole reasons.vstd retains COLLECTIVE; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'CONTROLLER': {'evidence_set_digest': 'sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945', 'reason': 'Migration retains this applicability question. Exact source ownership alone cannot establish or refute a CONTROLLER role.', 'status': 'UNRESOLVED'}, 'DATA': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. The retained transcript is a dataset of records whose fixed schema, channel partitions and payload digests transcript() re-checks against the declared instrumented surface.', 'status': 'APPLIES'}, 'ENV': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. run.py binds the captured runtime (python version, implementation, platform, machine) and declared resource_bounds; run_process_observation.py lists inherited-environment as unobserved.', 'status': 'APPLIES'}, 'EVENT': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': "Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. ExecutionRecord binds one run occurrence's start and end times, cwd, command as the action, and stdout/stderr digests and snippets as payload.", 'status': 'APPLIES'}, 'FINBOT': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'The current source-bound consequence graph requires FINBOT for vstd-harness. This conservative Tier-0 registry adoption keeps its obligations required; it does not establish external mechanism, authority, effect, checker PASS, or Tier-1-plus fulfillment.', 'status': 'APPLIES'}, 'GRAPH': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so GRAPH effects are not proved unreachable. The sole reasons.vstd retains GRAPH; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'HARDWARE': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so HARDWARE effects are not proved unreachable. The sole reasons.vstd retains HARDWARE; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'HARNESS': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness.py partitions declared observation channels into instrumented channels and named declared gaps, with tools, effects and transcript checks over them.', 'status': 'APPLIES'}, 'HUMAN': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so HUMAN effects are not proved unreachable. The sole reasons.vstd retains HUMAN; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'HYPER': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so HYPER effects are not proved unreachable. The sole reasons.vstd retains HYPER; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'IDENTITY': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so IDENTITY effects are not proved unreachable. The sole reasons.vstd retains IDENTITY; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'LEDGER': {'evidence_set_digest': 'sha256:9c608ea6eb1b871754c2d1d6ed022c63f08e97afa8c399071ba814f616b950e0', 'reason': 'All 18 exact owned HARNESS paths are executable review inputs: their positive module-boundary anchors and content digests close the current source denominator around process launch, observation, receipt, validation, applicability, and native-adapter mechanics. That closed surface exposes no authoritative posting history, balance state, issuance or destruction authority, reconciliation, correction history, or duplicate-application ledger; HARNESS receipts remain non-authoritative observations, so LEDGER does not apply. Changed ownership, bytes, or anchors fail closed instead of preserving this refutation.', 'status': 'DOES_NOT_APPLY'}, 'MARKET': {'evidence_set_digest': 'sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945', 'reason': 'Migration retains this applicability question. Exact source ownership alone cannot establish or refute a MARKET role.', 'status': 'UNRESOLVED'}, 'MEASUREMENT': {'evidence_set_digest': 'sha256:f8af81fe487809679906635d8744567eb86ee7ccce56651da4ae0ccca7af5eec', 'reason': 'Parent-side capture records launch state, return code, stream lengths and digests, and declared gaps; those are bounded process-interface observations, not whole-subject truth.', 'status': 'APPLIES'}, 'MODEL': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so MODEL effects are not proved unreachable. The sole reasons.vstd retains MODEL; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'OWNER': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so OWNER effects are not proved unreachable. The sole reasons.vstd retains OWNER; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'POLICY': {'evidence_set_digest': 'sha256:152f69a6bed895ec692f80ca4ec1fbd6de8c2dd298c6ee9d7eaa9a71158ae05c', 'reason': 'Manifest validation, runner selection, object-role controls, timeouts, and observation requirements are installed decision rules enforced before and after launch.', 'status': 'APPLIES'}, 'PROTOCOL': {'evidence_set_digest': 'sha256:fde728c989250ccb3837a890dafc3427308ff1e1b1586d9d764d2692d8bace1f', 'reason': 'Core run, rerun, language-extension, and receipt exchange define local caller, runner, subject, and response states with exact compatibility and failure boundaries.', 'status': 'APPLIES'}, 'RECEIPT': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. GenericRunReceipt binds source state, execution, input and output prerequisites, claims and a reproduction path (run_reproduction.py) as one canonical-digest record.', 'status': 'APPLIES'}, 'ROBOT': {'evidence_set_digest': 'sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945', 'reason': 'Migration retains this applicability question. Exact source ownership alone cannot establish or refute a ROBOT role.', 'status': 'UNRESOLVED'}, 'ROLE': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so ROLE effects are not proved unreachable. The sole reasons.vstd retains ROLE; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'SENSOR': {'evidence_set_digest': 'sha256:f8af81fe487809679906635d8744567eb86ee7ccce56651da4ae0ccca7af5eec', 'reason': 'The parent subprocess interface is the acquisition mechanism for HARNESS process observations and explicitly enumerates descendants, network, undeclared filesystem, and external effects as unobserved.', 'status': 'APPLIES'}, 'SIM': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so SIM effects are not proved unreachable. The sole reasons.vstd retains SIM; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'SPACE': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so SPACE effects are not proved unreachable. The sole reasons.vstd retains SPACE; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'TIME': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. Window endpoints are integer instants of one session clock with half-open intervals and an enforced start-before-end ordering check.', 'status': 'APPLIES'}, 'TOKEN': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so TOKEN effects are not proved unreachable. The sole reasons.vstd retains TOKEN; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'TRAIN': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. harness_checks.py:273 crosses the imported VerificationSession evaluation boundary, so TRAIN effects are not proved unreachable. The sole reasons.vstd retains TRAIN; no such effect, authority or checker PASS is claimed.', 'status': 'APPLIES'}, 'TRANSACTION': {'evidence_set_digest': 'sha256:f6381681afa525471c110f208d98ac23a23b348d4e0156f565fb378e81b942e9', 'reason': 'The HARNESS launches and can relaunch arbitrary subjects and sequentially publishes receipts, requiring explicit effect, authority, partial-failure, and replay boundaries; process exit is not transaction commit or finality.', 'status': 'APPLIES'}, 'VERIFIER': {'evidence_set_digest': 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c', 'reason': 'Audited original-kind profile verifier-package-original-kind-retained-partial revision 2 (sha256:04d05c604d0ecf4464cd13f1ebbbfd2c68407c438c273f4edc8708984a9fb00d) binds this object and exact owned source set. The harness and runner sources define an instrumented observation and effect surface, named gaps, retained transcript and process capture, plus language-runner selection; the built-in process runner is explicitly not a security sandbox and the harness is not the actor. The checker has an exact mechanism digest, a PASS/FAIL/UNKNOWN decision in evaluate(), and bounded recheck of a certificate against its selected request and policy.', 'status': 'APPLIES'}}, 'obligations': {}}


# Exact retained ordered evidence arrays for the37 fixture classifications.
# Fixture transport DATA only; no current-source review or fulfillment claim.
_HARNESS_RETAINED_CLASSIFICATION_EVIDENCE_FIXTURE = {'sha256:152f69a6bed895ec692f80ca4ec1fbd6de8c2dd298c6ee9d7eaa9a71158ae05c': [{'path': 'src/verifier/core/run.py', 'sha256': 'sha256:5b8b4e5aed93cc642db962c048b5ad3102335866e21269a2c0b08da301d70204'}, {'path': 'src/verifier/core/run_validation.py', 'sha256': 'sha256:a22723546e86076a4a853e9d742e01bb84a7a7afecd0bde98ad4c8722368878b'}, {'path': 'src/verifier/core/owned_process.py', 'sha256': 'sha256:5aa4b385d4e50f1b42f07fdb00698944ca1832ab241f4f13d21e0549ee5f413d'}, {'path': 'src/verifier/runtime/language_runners.py', 'sha256': 'sha256:417fb92e4214b1f1d5fa62c2de77988256eb5b0a90b10193ec62a7133a43a02a'}, {'path': 'extensions/languages/src/vstd_languages/__init__.py', 'sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_two.py', 'sha256': 'sha256:c9b0536ae1ed2c458196c4523e3367014d6b7ac0d9f4e659d6f13dd1b6f64dee'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_three.py', 'sha256': 'sha256:026387fcf38f028c23389eb59f0e0127a36206e09f5b92803d6d72a745d6a726'}], 'sha256:3864129519655d93082bb42a32f9f5497016f294cde76bbf4b43506f78bb1c68': [{'path': 'src/verifier/core/run.py', 'sha256': 'sha256:5b8b4e5aed93cc642db962c048b5ad3102335866e21269a2c0b08da301d70204'}, {'path': 'src/verifier/core/owned_process.py', 'sha256': 'sha256:5aa4b385d4e50f1b42f07fdb00698944ca1832ab241f4f13d21e0549ee5f413d'}, {'path': 'src/verifier/runtime/language_runners.py', 'sha256': 'sha256:417fb92e4214b1f1d5fa62c2de77988256eb5b0a90b10193ec62a7133a43a02a'}, {'path': 'extensions/languages/src/vstd_languages/__init__.py', 'sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_two.py', 'sha256': 'sha256:c9b0536ae1ed2c458196c4523e3367014d6b7ac0d9f4e659d6f13dd1b6f64dee'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_three.py', 'sha256': 'sha256:026387fcf38f028c23389eb59f0e0127a36206e09f5b92803d6d72a745d6a726'}], 'sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945': [], 'sha256:588fe2a7a098460dd067f23a01c16c43790d9e7ab49974c1399650938c70ed4c': [{'path': 'extensions/languages/pyproject.toml', 'sha256': 'sha256:8aa5869c187d1a658bc17f4531b9b8450cd101c76b3a22d321593550da09d5a8'}, {'path': 'extensions/languages/src/vstd_languages/__init__.py', 'sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_three.py', 'sha256': 'sha256:026387fcf38f028c23389eb59f0e0127a36206e09f5b92803d6d72a745d6a726'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_two.py', 'sha256': 'sha256:c9b0536ae1ed2c458196c4523e3367014d6b7ac0d9f4e659d6f13dd1b6f64dee'}, {'path': 'src/verifier/core/owned_process.py', 'sha256': 'sha256:5aa4b385d4e50f1b42f07fdb00698944ca1832ab241f4f13d21e0549ee5f413d'}, {'path': 'src/verifier/core/run.py', 'sha256': 'sha256:5b8b4e5aed93cc642db962c048b5ad3102335866e21269a2c0b08da301d70204'}, {'path': 'src/verifier/core/run_impact.py', 'sha256': 'sha256:ce767572ffef1809b89e22dcaa7a68ed0d5c42e0f0b1b3febef46f94162570ed'}, {'path': 'src/verifier/core/run_inspection.py', 'sha256': 'sha256:5d5631128e368f550735dc903371afe80566f071e0351b5534654d9637250ee9'}, {'path': 'src/verifier/core/run_planning.py', 'sha256': 'sha256:4bdcbdfb42a0f73806493a5d4a9361b2e8106e49503c29dd0419e563e27c5c82'}, {'path': 'src/verifier/core/run_process_observation.py', 'sha256': 'sha256:1ad1652672a34b93b51df5c46f21fc1d5404fa092150f62bec8e74ac6577b6dc'}, {'path': 'src/verifier/core/run_reproduction.py', 'sha256': 'sha256:12870325ffd7e8844d132e0b98d90ca5f500b828e2177071c38e618877dcedc8'}, {'path': 'src/verifier/core/run_support.py', 'sha256': 'sha256:28d56179e18bc9135940dff934951de68e6b743c4bb35f03a5d6cb82a77612cb'}, {'path': 'src/verifier/core/run_validation.py', 'sha256': 'sha256:a22723546e86076a4a853e9d742e01bb84a7a7afecd0bde98ad4c8722368878b'}, {'path': 'src/verifier/domains/contracts/harness_checks.py', 'sha256': 'sha256:4b27b7ce1cdb8eaaadf237796687801e07d0b678364322e57ce078fa9ebe378d'}, {'path': 'src/verifier/domains/contracts/harness_gap_boundary.py', 'sha256': 'sha256:6b966ed54b0316f8ff83bf16cf11eb9688756bab7f770f7cae072a14ad9f00b9'}, {'path': 'src/verifier/domains/harness.py', 'sha256': 'sha256:83a9113e509c0664f6600c23ca1ee68eb9b27443438cf40ae77e03c9c66d4a7a'}, {'path': 'src/verifier/runtime/language_runners.py', 'sha256': 'sha256:417fb92e4214b1f1d5fa62c2de77988256eb5b0a90b10193ec62a7133a43a02a'}, {'path': 'src/verifier/runtime/package_harness_applicability.py', 'sha256': 'sha256:925e6675389d0fdf45bfe51c7a94c1aaafce9468bbf2bbd2c01144aecaec482b'}], 'sha256:9c608ea6eb1b871754c2d1d6ed022c63f08e97afa8c399071ba814f616b950e0': [{'path': 'extensions/languages/pyproject.toml', 'sha256': 'sha256:8aa5869c187d1a658bc17f4531b9b8450cd101c76b3a22d321593550da09d5a8'}, {'path': 'extensions/languages/src/vstd_languages/__init__.py', 'sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_two.py', 'sha256': 'sha256:c9b0536ae1ed2c458196c4523e3367014d6b7ac0d9f4e659d6f13dd1b6f64dee'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_three.py', 'sha256': 'sha256:026387fcf38f028c23389eb59f0e0127a36206e09f5b92803d6d72a745d6a726'}, {'path': 'src/verifier/core/owned_process.py', 'sha256': 'sha256:5aa4b385d4e50f1b42f07fdb00698944ca1832ab241f4f13d21e0549ee5f413d'}, {'path': 'src/verifier/core/run.py', 'sha256': 'sha256:5b8b4e5aed93cc642db962c048b5ad3102335866e21269a2c0b08da301d70204'}, {'path': 'src/verifier/core/run_impact.py', 'sha256': 'sha256:ce767572ffef1809b89e22dcaa7a68ed0d5c42e0f0b1b3febef46f94162570ed'}, {'path': 'src/verifier/core/run_inspection.py', 'sha256': 'sha256:5d5631128e368f550735dc903371afe80566f071e0351b5534654d9637250ee9'}, {'path': 'src/verifier/core/run_planning.py', 'sha256': 'sha256:4bdcbdfb42a0f73806493a5d4a9361b2e8106e49503c29dd0419e563e27c5c82'}, {'path': 'src/verifier/core/run_process_observation.py', 'sha256': 'sha256:1ad1652672a34b93b51df5c46f21fc1d5404fa092150f62bec8e74ac6577b6dc'}, {'path': 'src/verifier/core/run_reproduction.py', 'sha256': 'sha256:12870325ffd7e8844d132e0b98d90ca5f500b828e2177071c38e618877dcedc8'}, {'path': 'src/verifier/core/run_support.py', 'sha256': 'sha256:28d56179e18bc9135940dff934951de68e6b743c4bb35f03a5d6cb82a77612cb'}, {'path': 'src/verifier/core/run_validation.py', 'sha256': 'sha256:a22723546e86076a4a853e9d742e01bb84a7a7afecd0bde98ad4c8722368878b'}, {'path': 'src/verifier/domains/harness.py', 'sha256': 'sha256:83a9113e509c0664f6600c23ca1ee68eb9b27443438cf40ae77e03c9c66d4a7a'}, {'path': 'src/verifier/domains/contracts/harness_checks.py', 'sha256': 'sha256:4b27b7ce1cdb8eaaadf237796687801e07d0b678364322e57ce078fa9ebe378d'}, {'path': 'src/verifier/domains/contracts/harness_gap_boundary.py', 'sha256': 'sha256:6b966ed54b0316f8ff83bf16cf11eb9688756bab7f770f7cae072a14ad9f00b9'}, {'path': 'src/verifier/runtime/language_runners.py', 'sha256': 'sha256:417fb92e4214b1f1d5fa62c2de77988256eb5b0a90b10193ec62a7133a43a02a'}, {'path': 'src/verifier/runtime/package_harness_applicability.py', 'sha256': 'sha256:925e6675389d0fdf45bfe51c7a94c1aaafce9468bbf2bbd2c01144aecaec482b'}], 'sha256:f6381681afa525471c110f208d98ac23a23b348d4e0156f565fb378e81b942e9': [{'path': 'src/verifier/core/run.py', 'sha256': 'sha256:5b8b4e5aed93cc642db962c048b5ad3102335866e21269a2c0b08da301d70204'}, {'path': 'src/verifier/core/run_reproduction.py', 'sha256': 'sha256:12870325ffd7e8844d132e0b98d90ca5f500b828e2177071c38e618877dcedc8'}, {'path': 'src/verifier/core/run_process_observation.py', 'sha256': 'sha256:1ad1652672a34b93b51df5c46f21fc1d5404fa092150f62bec8e74ac6577b6dc'}, {'path': 'src/verifier/core/owned_process.py', 'sha256': 'sha256:5aa4b385d4e50f1b42f07fdb00698944ca1832ab241f4f13d21e0549ee5f413d'}, {'path': 'src/verifier/runtime/language_runners.py', 'sha256': 'sha256:417fb92e4214b1f1d5fa62c2de77988256eb5b0a90b10193ec62a7133a43a02a'}, {'path': 'extensions/languages/src/vstd_languages/__init__.py', 'sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_two.py', 'sha256': 'sha256:c9b0536ae1ed2c458196c4523e3367014d6b7ac0d9f4e659d6f13dd1b6f64dee'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_three.py', 'sha256': 'sha256:026387fcf38f028c23389eb59f0e0127a36206e09f5b92803d6d72a745d6a726'}], 'sha256:f8af81fe487809679906635d8744567eb86ee7ccce56651da4ae0ccca7af5eec': [{'path': 'src/verifier/core/run.py', 'sha256': 'sha256:5b8b4e5aed93cc642db962c048b5ad3102335866e21269a2c0b08da301d70204'}, {'path': 'src/verifier/core/run_process_observation.py', 'sha256': 'sha256:1ad1652672a34b93b51df5c46f21fc1d5404fa092150f62bec8e74ac6577b6dc'}, {'path': 'src/verifier/core/owned_process.py', 'sha256': 'sha256:5aa4b385d4e50f1b42f07fdb00698944ca1832ab241f4f13d21e0549ee5f413d'}, {'path': 'src/verifier/runtime/language_runners.py', 'sha256': 'sha256:417fb92e4214b1f1d5fa62c2de77988256eb5b0a90b10193ec62a7133a43a02a'}, {'path': 'extensions/languages/src/vstd_languages/__init__.py', 'sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_two.py', 'sha256': 'sha256:c9b0536ae1ed2c458196c4523e3367014d6b7ac0d9f4e659d6f13dd1b6f64dee'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_three.py', 'sha256': 'sha256:026387fcf38f028c23389eb59f0e0127a36206e09f5b92803d6d72a745d6a726'}], 'sha256:fde728c989250ccb3837a890dafc3427308ff1e1b1586d9d764d2692d8bace1f': [{'path': 'src/verifier/core/run.py', 'sha256': 'sha256:5b8b4e5aed93cc642db962c048b5ad3102335866e21269a2c0b08da301d70204'}, {'path': 'src/verifier/core/run_reproduction.py', 'sha256': 'sha256:12870325ffd7e8844d132e0b98d90ca5f500b828e2177071c38e618877dcedc8'}, {'path': 'src/verifier/core/owned_process.py', 'sha256': 'sha256:5aa4b385d4e50f1b42f07fdb00698944ca1832ab241f4f13d21e0549ee5f413d'}, {'path': 'src/verifier/runtime/language_runners.py', 'sha256': 'sha256:417fb92e4214b1f1d5fa62c2de77988256eb5b0a90b10193ec62a7133a43a02a'}, {'path': 'extensions/languages/src/vstd_languages/__init__.py', 'sha256': 'sha256:31efb5309fd781ce6ab46177b49dae74de3eda0e4211685a6cc6d885ed1fc895'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_two.py', 'sha256': 'sha256:c9b0536ae1ed2c458196c4523e3367014d6b7ac0d9f4e659d6f13dd1b6f64dee'}, {'path': 'extensions/languages/src/vstd_languages/extended_batch_three.py', 'sha256': 'sha256:026387fcf38f028c23389eb59f0e0127a36206e09f5b92803d6d72a745d6a726'}]}


def _harness_compound_context_fixture(*, current=False, compact=False):
    from verifier.runtime import package_semantic_ownership as ownership
    from verifier.runtime import package_original_kind_catalog_retained as retained
    row = deepcopy(_HARNESS_RETAINED_CONTEXT_FIXTURE)
    row["evidence_sets"] = deepcopy(_HARNESS_RETAINED_CLASSIFICATION_EVIDENCE_FIXTURE)
    spec = ownership._reviewed_harness_spec()
    if current:
        row["reason"] = spec.necessity_reason + " Boundary: " + spec.consequence_boundary
    registry = namespace_contracts.namespace_registry()
    applies = {kind for kind, answer in row["classification"].items() if answer["status"] == "APPLIES"}
    row["obligations"] = {item["id"]: {"reason": "Synthetic transport fixture; fulfillment NOT_ESTABLISHED.", "evidence": [],
        "declaration": {field: "NOT_ESTABLISHED" for field in item["declaration_fields"]}}
        for item in namespace_contracts.requirements_for(registry, tuple(registry)) if item["kind"] in applies}
    namespace = {"schema_version": namespace_manifest.COMPACT_SCHEMA, "registry_digest": namespace_contracts.registry_document(registry)["digest"], "extensions": [], "objects": [row]}
    # The literal starts with compact selectors; expand through the unchanged
    # authoritative decoder before labeling or re-encoding inline semantics.
    namespace = namespace_manifest.normalize_manifest(namespace)
    document = {"namespace": namespace_manifest.compact_manifest(namespace) if compact else namespace}
    audit = next(row for row in retained.CURRENT_OWNER_ORIGINAL_KIND_AUDITS if row.object_id == spec.object_id)
    files = dict(zip(audit.expected_owned_paths, audit.source_sha256))
    return spec, document, files


def _harness_compound_structural_proof():
    """Pure transport fixture only; this is deliberately NOT root authority."""
    from verifier.runtime import package_original_kind_catalog_retained as retained
    witness = retained.current_harness_source_witness()
    return {"schema_version": carry.HARNESS_CURRENT_PROOF_SCHEMA,
        "portable_witness": witness,
        "current_review": {"schema_version": carry.HARNESS_CURRENT_CAPTURE_SCHEMA,
            "policy_digest": value_digest(carry._HARNESS_CURRENT_REVIEW_POLICY),
            "root_policy_digest": value_digest(carry._HARNESS_CURRENT_ROOT_POLICY),
            "portable_witness_digest": value_digest(witness)}}


def test_harness_compound_protected_context_accepts_exact_payload_without_effect_claim():
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document, files = _harness_compound_context_fixture()
    old = deepcopy(document)
    context = ownership._protected_harness_source_context(spec, document)
    assert context["metadata_state"] == "LEGACY" and context["launch_count"] == 45
    assert document == old
    assert not carry._current_review_owner_matches(context["row"], spec, namespace_document=document, files=files)
    spec, current, files = _harness_compound_context_fixture(current=True)
    assert carry._current_review_owner_matches(current["namespace"]["objects"][0], spec, namespace_document=current, files=files)
    assert ownership.HARNESS_COMPOUND_CONTEXT_UNKNOWNS[0][:2] == ("AGENT", "UNKNOWN")


@pytest.mark.parametrize("change", ("none", "wrong_digest", "changed_source", "failed_discovery"))
def test_selected_current_harness_applicability_requires_separate_fresh_source_proof(tmp_path, monkeypatch, change):
    from verifier.runtime import package_harness_applicability as applicability
    from verifier.runtime import package_semantic_ownership as ownership

    spec, document, _ = _harness_compound_context_fixture(current=True)
    row = document["namespace"]["objects"][0]
    row["payload"]["direct_launch_denominator"] = applicability.denominator_document(
        deepcopy(list(applicability.PACKAGE_LAUNCH_DECLARATIONS))
    )
    launches = row["payload"]["direct_launch_denominator"]["launches"]
    row["surfaces"] = list(ownership._HARNESS_CURRENT_APPLICABILITY_SURFACES)
    calls = []

    def refresh(root, selected):
        calls.append((root, list(selected)))
        if change == "failed_discovery":
            raise ValueError("PACKAGE_HARNESS_DISCOVERY_NOT_ADMISSIBLE")
        if change == "changed_source":
            amended = deepcopy(list(selected))
            amended[0]["line"] += 1
            return tuple(amended)
        return selected

    monkeypatch.setattr(applicability, "refresh_source_bindings", refresh)
    with pytest.raises(ValueError, match="HARNESS_OWNER_PROTECTED_LAYOUT_DIFFERS"):
        ownership._protected_harness_source_context(spec, document)
    assert calls == []
    if change == "wrong_digest":
        launches[0]["line"] += 1
    error = {
        "wrong_digest": "HARNESS_OWNER_SELECTED45_CHANGED",
        "changed_source": "HARNESS_CURRENT_APPLICABILITY_SOURCE_DIFFERS",
        "failed_discovery": "PACKAGE_HARNESS_DISCOVERY_NOT_ADMISSIBLE",
    }.get(change)
    if error is None:
        ownership._validate_harness_source_context(
            spec, document, current_applicability_root=tmp_path,
        )
    else:
        with pytest.raises(ValueError, match=error):
            ownership._validate_harness_source_context(
                spec, document, current_applicability_root=tmp_path,
            )
    assert calls == ([] if change == "wrong_digest" else [(tmp_path, launches)])


@pytest.mark.parametrize("change", ("missing_context", "missing_denominator", "extra_payload", "launch_row", "launch_order", "launch_annotation", "source_scope", "operand", "specialization", "classification", "reason", "duplicate_owner"))
def test_harness_compound_protected_context_refuses_payload_scope_and_layout_drift(change):
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document, files = _harness_compound_context_fixture(current=True)
    row = document["namespace"]["objects"][0]
    if change == "missing_context": document = None
    elif change == "missing_denominator": row["payload"].pop("direct_launch_denominator")
    elif change == "extra_payload": row["payload"]["extra"] = "unreviewed"
    elif change == "launch_row": row["payload"]["direct_launch_denominator"]["launches"].pop()
    elif change == "launch_order": row["payload"]["direct_launch_denominator"]["launches"].reverse()
    elif change == "launch_annotation": row["payload"]["direct_launch_denominator"]["launches"][0]["annotation"] = "unreviewed"
    elif change == "source_scope": row["surfaces"].pop()
    elif change == "operand": row["operands"]["foreign"] = ["unreviewed"]
    elif change == "specialization": row["specializations"].pop()
    elif change == "classification": row["classification"].pop(next(iter(row["classification"])))
    elif change == "reason": row["reason"] += " unreviewed"
    else: document["namespace"]["objects"].append(deepcopy(row))
    with pytest.raises(ValueError):
        ownership._protected_harness_source_context(spec, document)


@pytest.mark.parametrize("change", ("source_hash", "source_missing", "foreign_same_path", "no_context"))
def test_harness_compound_compiler_refuses_current_tokens_without_full_bindings(change):
    spec, document, files = _harness_compound_context_fixture(current=True)
    if change == "source_hash": files[spec.owned_paths[0]] = "sha256:" + "0" * 64
    elif change == "source_missing": files.pop(spec.owned_paths[0])
    elif change == "foreign_same_path":
        document["namespace"]["objects"].append({"object_id": "foreign-owner", "surfaces": ["file:" + spec.owned_paths[0]]})
    else: document = None
    with pytest.raises(ValueError):
        migration._protected_harness_compiler_row(document, files, spec)


@pytest.mark.parametrize("change", ("payload", "classification", "update"))
def test_harness_compound_ordinary_compiler_never_rewrites_selected_answers(change):
    spec, document, files = _harness_compound_context_fixture(current=True)
    document["representation_updates"] = []
    candidate = deepcopy(document)
    row = candidate["namespace"]["objects"][0]
    if change == "payload": row["payload"]["direct_launch_denominator"]["launches"].pop()
    elif change == "classification": row["classification"][next(iter(row["classification"]))]["reason"] += " changed"
    else: candidate["representation_updates"].append({"object_id": spec.object_id, "reason": "unreviewed"})
    with pytest.raises(ValueError):
        migration._require_protected_harness_compiler_preservation(document, candidate, files, spec)


@pytest.mark.parametrize("change", ("wrong_source", "wrong_caller", "missing", "extra"))
def test_harness_compound_portable_proof_rejects_wrong_prior_bytes(change):
    proof = _harness_compound_structural_proof()
    if change == "wrong_source": proof["portable_witness"]["prior_source_utf8"] += "\n"
    elif change == "wrong_caller": proof["portable_witness"]["prior_caller_utf8"] += "\n"
    elif change == "missing": proof.pop("current_review")
    else: proof["extra"] = "current-looking"
    with pytest.raises(ValueError):
        carry.validate_harness_current_review_proof(proof)


def test_harness_compound_structural_proof_cannot_bypass_actual_root_recapture(tmp_path, monkeypatch):
    from verifier.runtime import package_original_kind_catalog_retained as retained
    witness = retained.current_harness_source_witness()
    proof = _harness_compound_structural_proof()
    assert carry.validate_harness_current_review_proof(proof) == proof
    calls = []
    def refused(root, before, *, witness):
        calls.append((root, before, witness))
        raise ValueError("EXACT_FRESH_ROOT_REVIEW_REQUIRED")
    monkeypatch.setattr(carry, "capture_harness_current_source_review", refused)
    with pytest.raises(ValueError, match="EXACT_FRESH_ROOT_REVIEW_REQUIRED"):
        carry._harness_owner_fresh_source_proof(tmp_path, b"current-looking")
    assert calls == [(tmp_path, b"current-looking", witness)]


def test_harness_compound_fresh_proof_requires_separate_zero_promotion_transport(tmp_path, monkeypatch):
    captured = {"proof": _harness_compound_structural_proof()}
    monkeypatch.setattr(carry, "capture_harness_current_source_review", lambda *args, **kwargs: captured)
    monkeypatch.setattr(carry, "harness_current_source_review_document", lambda *args: (b"different-reference-transport", {"promoted_association_count": 0}))
    with pytest.raises(ValueError, match="HARNESS_OWNER_CURRENT_SOURCE_TRANSPORT_REQUIRED"):
        carry._harness_owner_fresh_source_proof(tmp_path, b"before")


def test_harness_compound_durable_handoff_proof_is_distinct_from_old_transport_and_default():
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document, _files = _harness_compound_context_fixture()
    specs, audits, _installed = carry._owner_scope_context("harness", namespace_document=document)
    recipe = carry._owner_scope_stable_body(specs, audits, cohort="harness", ledger_digest="sha256:" + "1" * 64,
        harness_current_proof=_harness_compound_structural_proof())
    captured = _owner_cohort_captured(recipe, b"synthetic-before")
    proof = carry.harness_owner_scope_review_proof(captured)
    assert carry.validate_harness_owner_scope_review_proof(proof) == proof
    assert len(proof["owner_scope"]["source_bindings"]) == 18
    assert carry.HARNESS_OWNER_SCOPE_OPERATION != carry.HARNESS_CURRENT_SOURCE_OPERATION != carry.OWNER_SCOPE_OPERATION
    assert carry._owner_scope_cohort(carry._OWNER_SCOPE_DEFAULT_COHORT)[0] == ("vstd-event", "vstd-space", "vstd-time")
    assert ownership._reviewed_stored_specializations(spec) == ("TRANSACTION", "MEASUREMENT", "SENSOR", "ACTUATOR", "PROTOCOL", "POLICY", "FINBOT")
    assert carry._owner_scope_cohort_for_policy_digest(recipe["policy_digest"]) == "harness"


def test_harness_compound_recovery_rejects_changed_valid_prior_review(tmp_path, monkeypatch):
    _spec, document, _files = _harness_compound_context_fixture()
    specs, audits, _ = carry._owner_scope_context("harness", namespace_document=document)
    recipe = carry._owner_scope_stable_body(specs, audits, cohort="harness", ledger_digest="sha256:" + "1" * 64,
        harness_current_proof=_harness_compound_structural_proof())
    captured = _owner_cohort_captured(recipe, b"before")
    sealed = carry.harness_owner_scope_review_proof(captured)
    changed = deepcopy(sealed)
    changed["owner_scope"]["harness_current_proof"]["current_review"]["different_review"] = "valid-shaped, not the retained transaction"
    assert carry.validate_harness_owner_scope_review_proof(changed) == changed
    monkeypatch.setattr(carry, "capture_owner_scope_review", lambda *args, **kwargs: captured)
    with pytest.raises(ValueError, match="HARNESS_OWNER_ROOT_PROOF_DIFFERS"):
        carry.require_harness_owner_scope_transition(tmp_path, b"before", b"after", proof=changed,
            expected_review_digest=captured["review_digest"])


def _harness_compound_full_document_fixture(tmp_path):
    """A real transport with synthetic answers; never a root capture authority."""
    from verifier.runtime import tier_zero_manifest
    _root, before = _demand_fixture(tmp_path)
    document, rows, _profile = carry._review_parts(before)
    spec, selected, _files = _harness_compound_context_fixture()
    replacement = selected["namespace"]["objects"][0]
    replacement["classification"] = {kind: {"status": answer["status"],
        "reason": "UNRESOLVED." if answer["status"] == "UNRESOLVED" else "Synthetic preserved HARNESS classification.",
        "evidence": []} for kind, answer in replacement["classification"].items()}
    registry = namespace_contracts.namespace_registry()
    applies = {kind for kind, answer in replacement["classification"].items() if answer["status"] == "APPLIES"}
    replacement["obligations"] = {item["id"]: {"reason": "Synthetic retained HARNESS demand; fulfillment NOT_ESTABLISHED.",
        "evidence": [], "declaration": {field: "NOT_ESTABLISHED" for field in item["declaration_fields"]}}
        for item in namespace_contracts.requirements_for(registry, tuple(registry)) if item["kind"] in applies}
    row = next(row for row in rows if row["object_id"] == spec.object_id)
    row.clear()
    row.update(replacement)
    old = next(item for item in tier_zero_manifest._namespace_objects(tier_zero_manifest.installed_object_declarations())
               if item.object_id == spec.object_id)
    selected_digest = NamespaceObject.create(row["object_id"], row["kind"], row["payload"], row["operands"]).digest
    assert not any(item["object_id"] == spec.object_id for item in document["representation_updates"])
    if selected_digest != old.digest:
        document["representation_updates"].append({"object_id": spec.object_id, "retained_object_digest": old.digest,
            "current_object_digest": selected_digest, "reason": "Synthetic selected HARNESS denominator.", "evidence": []})
    package_manifest.validate_bridge(document)
    before = _demand_wire(document)
    carry._review_parts(before)
    specs, audits, _ = carry._owner_scope_context("harness", namespace_document=document)
    recipe = carry._owner_scope_stable_body(specs, audits, cohort="harness", ledger_digest="sha256:" + "1" * 64,
        harness_current_proof=_harness_compound_structural_proof())
    return before, recipe


def test_harness_compound_full_document_changes_one_reason_and_zero_answers(tmp_path):
    before, recipe = _harness_compound_full_document_fixture(tmp_path)
    captured = _owner_cohort_captured(recipe, before)
    original, old_rows, old_profile = carry._review_parts(before)
    after, report = carry.owner_scope_document(before, captured)
    current, new_rows, new_profile = carry._review_parts(after)
    inverse = deepcopy(current)
    old = next(row for row in old_rows if row["object_id"] == "vstd-harness")
    new = next(row for row in inverse["namespace"]["objects"] if row["object_id"] == old["object_id"])
    new["reason"] = old["reason"]
    assert inverse == original
    assert old_profile == new_profile
    assert report["status"] == "UNKNOWN" and report["promoted_association_count"] == 0
    assert report["fulfillment"] == "NOT_ESTABLISHED"
    repeated, again = carry.owner_scope_document(after, _owner_cohort_captured(recipe, after))
    assert repeated == after and again["owner_scope_operation_status"] == "FRESH_CURRENT_SCOPE_NOT_WRITTEN"
    assert again["prior_transaction_continuity"] == "NOT_ESTABLISHED"


@pytest.mark.parametrize("change", ("missing_proof", "wrong_policy", "wrong_source", "source_omission", "wrong_spec"))
def test_harness_compound_full_document_refuses_resealed_wrong_capture(tmp_path, change):
    before, recipe = _harness_compound_full_document_fixture(tmp_path)
    captured = _owner_cohort_captured(recipe, before)
    if change == "missing_proof": captured.pop("harness_current_proof")
    elif change == "wrong_policy": captured["policy_digest"] = value_digest(carry._OWNER_SCOPE_POLICY)
    elif change == "wrong_source": captured["source_bindings"][0]["sha256"] = "sha256:" + "0" * 64
    elif change == "source_omission": captured["source_bindings"].pop()
    else: captured["spec_digest"] = "sha256:" + "0" * 64
    captured["review_digest"] = value_digest({key: value for key, value in captured.items() if key not in {"before_digest", "review_digest"}})
    with pytest.raises(ValueError):
        carry.owner_scope_document(before, captured)


@pytest.mark.parametrize("compact", (False, True), ids=("expanded-v2", "compact-v3"))
def test_harness_compound_canonical_transport_keeps_caller_bytes_and_both_row_views(compact):
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document, files = _harness_compound_context_fixture(current=True, compact=compact)
    before = canonical_bytes(document)
    context = ownership._protected_harness_source_context(spec, document)
    raw = document["namespace"]["objects"][0]
    normalized = namespace_manifest.normalize_manifest(document["namespace"])["objects"][0]
    assert canonical_bytes(document) == before
    assert context["raw_row"] == raw and context["row"] == normalized
    assert len(normalized["classification"]) == 37
    assert value_digest(normalized["payload"]["direct_launch_denominator"]) == "sha256:5e9dc4950e4db3bde23ffd964cbbe757d91bdefa67143ffc51bfecc0cb4fddfc"
    assert carry._harness_owner_current_matches(raw, spec, document, files)
    assert carry._harness_owner_current_matches(normalized, spec, document, files)
    compiled = migration._protected_harness_compiler_row(document, files, spec)
    assert compiled == normalized and canonical_bytes(document) == before
    rows = document["namespace"]["objects"]
    assert migration._reviewed_retained_owner_scope_installed(rows, spec, namespace_document=document, files=files)
    assert migration._reviewed_retained_owner_scope_installed(context["namespace"]["objects"], spec, namespace_document=document, files=files)
    context["raw_row"]["reason"] += " local result mutation"
    context["row"]["reason"] += " local result mutation"
    assert canonical_bytes(document) == before


@pytest.mark.parametrize("change", ("selector", "evidence_table", "foreign_row"))
def test_harness_compound_compact_transport_rejects_corruption_and_cross_document_rows(change):
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document, files = _harness_compound_context_fixture(current=True, compact=True)
    row = document["namespace"]["objects"][0]
    if change == "foreign_row":
        foreign = namespace_manifest.normalize_manifest(document["namespace"])["objects"][0]
        foreign["classification"]["HARNESS"]["reason"] += " from another document"
        assert not carry._harness_owner_current_matches(foreign, spec, document, files)
        return
    if change == "selector":
        row["classification"]["HARNESS"]["evidence_set_digest"] = "sha256:" + "0" * 64
    else:
        digest = next(iter(row["evidence_sets"]))
        row["evidence_sets"][digest].append({"path": "foreign.py", "sha256": "sha256:" + "0" * 64})
    with pytest.raises(ValueError):
        ownership._protected_harness_source_context(spec, document)


@pytest.mark.parametrize("transport", ("inline", "compact"))
@pytest.mark.parametrize("row_view", ("raw", "normalized"))
def test_graph_owner_row_transport_matches_same_authoritative_namespace(tmp_path, transport, row_view):
    document, files, spec = _graph_compiler_selected_fixture(tmp_path)
    if transport == "compact":
        document["schema_version"] = package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
        document["namespace"] = namespace_manifest.compact_manifest(document["namespace"])
    selected_namespace = (namespace_manifest.normalize_manifest(document["namespace"])
                          if row_view == "normalized" else document["namespace"])
    row = next(item for item in selected_namespace["objects"] if item["object_id"] == spec.object_id)
    before, row_before = canonical_bytes(document), canonical_bytes(row)
    assert carry._owner_scope_metadata(row, spec, None, namespace_document=document, files=files) == "CURRENT"
    assert carry._graph_owner_current_matches(row, spec, document, files)
    assert canonical_bytes(document) == before and canonical_bytes(row) == row_before


@pytest.mark.parametrize("change", ("reason", "bitmap", "evidence"))
def test_graph_owner_row_transport_refuses_detached_caller_values(tmp_path, change):
    document, files, spec = _graph_compiler_selected_fixture(tmp_path)
    document["schema_version"] = package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
    document["namespace"] = namespace_manifest.compact_manifest(document["namespace"])
    normalized = namespace_manifest.normalize_manifest(document["namespace"])
    row = deepcopy(next(item for item in normalized["objects"] if item["object_id"] == spec.object_id))
    if change == "reason":
        row["reason"] += " detached"
    elif change == "bitmap":
        row["classification"].pop(next(iter(row["classification"])))
    else:
        row["classification"][next(iter(row["classification"]))]["evidence"] = [
            {"path": spec.owned_paths[0], "sha256": "sha256:" + "0" * 64}]
    before, row_before = canonical_bytes(document), canonical_bytes(row)
    with pytest.raises(ValueError, match="GRAPH_OWNER_ROW_CONTEXT_DIFFERS"):
        carry._owner_scope_metadata(row, spec, None, namespace_document=document, files=files)
    assert not carry._graph_owner_current_matches(row, spec, document, files)
    assert canonical_bytes(document) == before and canonical_bytes(row) == row_before


@pytest.mark.parametrize("change,code", (
    ("missing-reference", "NAMESPACE_COMPACT_EVIDENCE_SET_REFERENCE_MISSING"),
    ("changed-digest", "NAMESPACE_COMPACT_EVIDENCE_SET_DIGEST_DIFFERS"),
    ("unused-table", "NAMESPACE_COMPACT_EVIDENCE_SET_UNUSED"),
))
def test_graph_owner_row_transport_preserves_compact_selector_refusals(tmp_path, change, code):
    document, _files, spec = _graph_compiler_selected_fixture(tmp_path)
    document["schema_version"] = package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
    document["namespace"] = namespace_manifest.compact_manifest(document["namespace"])
    row = next(item for item in document["namespace"]["objects"] if item["object_id"] == spec.object_id)
    if change == "missing-reference":
        row["classification"][next(iter(row["classification"]))]["evidence_set_digest"] = "sha256:" + "0" * 64
    else:
        evidence = [{"path": spec.owned_paths[0], "sha256": "sha256:" + "0" * 64}]
        if change == "changed-digest":
            row["evidence_sets"][next(iter(row["evidence_sets"]))] = evidence
        else:
            digest = value_digest(evidence)
            assert digest not in row["evidence_sets"]
            row["evidence_sets"][digest] = evidence
    before = canonical_bytes(document)
    with pytest.raises(ValueError, match=code):
        carry._require_graph_owner_selected_row(row, document, row)
    assert canonical_bytes(document) == before


def _selected_full_namespace_regression_document():
    """Verifier Standard (VSTD) test DATA selector; never an authority input.

    Ordinary repository tests use their selected objects.vstd. A private owned
    qualification may supply an immutable whole-package fixture and exact digest
    through these two test-only environment values. No path is embedded here.
    """
    import hashlib
    import os
    import stat
    from verifier.runtime import tier_zero_manifest
    path_text = os.environ.get("VSTD_TEST_FULL_NAMESPACE_PATH")
    expected = os.environ.get("VSTD_TEST_FULL_NAMESPACE_SHA256")
    assert (path_text is None) == (expected is None)
    if path_text is None:
        path = ROOT / "objects.vstd"
    else:
        assert type(expected) is str and len(expected) == 64 and all(char in "0123456789abcdef" for char in expected)
        path = Path(path_text)
        assert path.is_absolute() and ".." not in path.parts
    for component in (path, *path.parents):
        info = component.lstat()
        assert not stat.S_ISLNK(info.st_mode) and not (getattr(info, "st_file_attributes", 0) & 0x400)
    opened = path.lstat()
    assert stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1 and 0 < opened.st_size <= 32 * 1024**2
    raw = path.read_bytes()
    closing = path.lstat()
    identity = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_nlink)
    assert identity(opened) == identity(closing)
    if expected is not None:
        assert hashlib.sha256(raw).hexdigest() == expected
    document = tier_zero_manifest._strict_json_document(raw)
    assert type(document) is dict and type(document.get("namespace")) is dict
    return document


@pytest.mark.parametrize("owner", ("vstd-harness", "vstd-package-graph"), ids=("harness", "graph"))
@pytest.mark.parametrize("row_view", ("raw", "normalized"))
def test_full_selected_namespace_real_decoder_and_same_document_rows(owner, row_view):
    from verifier.runtime import package_semantic_ownership as ownership
    document = _selected_full_namespace_regression_document()
    before = canonical_bytes(document)
    raw_namespace = document["namespace"]
    normalized = namespace_manifest.normalize_manifest(raw_namespace)
    assert normalized["schema_version"] == namespace_manifest.SCHEMA
    assert namespace_manifest.normalize_manifest(normalized) == normalized
    assert len(normalized["objects"]) == len(raw_namespace["objects"])
    raw_selected = [row for row in raw_namespace["objects"] if row["object_id"] == owner]
    normalized_selected = [row for row in normalized["objects"] if row["object_id"] == owner]
    assert len(raw_selected) == len(normalized_selected) == 1
    row = raw_selected[0] if row_view == "raw" else normalized_selected[0]
    if owner == "vstd-package-graph":
        # The full protected source/payload/physical adapter is a separate root
        # capture gate. This checks its exact same-document row boundary only.
        carry._require_graph_owner_selected_row(row, document, raw_selected[0])
    else:
        spec = ownership._reviewed_harness_spec()
        context = ownership._protected_harness_source_context(spec, document)
        assert context["row"] == normalized_selected[0] and context["raw_row"] == raw_selected[0]
        assert len(context["row"]["classification"]) == 37 and len(context["row"]["obligations"]) == 36
        assert value_digest(context["row"]["payload"]["direct_launch_denominator"]) == "sha256:5e9dc4950e4db3bde23ffd964cbbe757d91bdefa67143ffc51bfecc0cb4fddfc"
        assert carry._owner_scope_metadata(row, spec, None, namespace_document=document, files={}) == context["metadata_state"]
    assert canonical_bytes(document) == before


# Source fragment only; appended to existing pending-profile tests by the builder.

@pytest.mark.parametrize("current", (False, True), ids=("legacy-reason", "current-reason"))
@pytest.mark.parametrize("transport", ("inline", "compact", "normalized"))
def test_harness_validation_only_uses_fresh_authoritative_validation_without_returned_alias(monkeypatch, current, transport):
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document, _files = _harness_compound_context_fixture(current=current, compact=transport != "inline")
    if transport == "normalized":
        document["namespace"] = namespace_manifest.normalize_manifest(document["namespace"])
    before = canonical_bytes(document)
    expected = ownership._protected_harness_source_context(spec, document)
    calls = []
    normalize, validate = namespace_manifest.normalize_manifest, namespace_manifest.validate_manifest

    def measured_normalize(value):
        calls.append(("normalize", value is document["namespace"]))
        return normalize(value)

    def measured_validate(value):
        calls.append(("validate", value is document["namespace"]))
        return validate(value)

    monkeypatch.setattr(namespace_manifest, "normalize_manifest", measured_normalize)
    monkeypatch.setattr(namespace_manifest, "validate_manifest", measured_validate)
    assert ownership._validate_harness_source_context(spec, document) is None
    assert calls == [("normalize" if transport == "compact" else "validate", True)]
    assert canonical_bytes(document) == before
    assert expected["metadata_state"] == ("CURRENT" if current else "LEGACY")
    assert len(expected["row"]["classification"]) == 37
    assert value_digest(expected["row"]["payload"]["direct_launch_denominator"]) == "sha256:5e9dc4950e4db3bde23ffd964cbbe757d91bdefa67143ffc51bfecc0cb4fddfc"


@pytest.mark.parametrize("compact", (False, True), ids=("inline", "compact"))
def test_harness_validation_only_refuses_malformed_unrelated_row_with_same_exception(compact):
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document, _files = _harness_compound_context_fixture(compact=compact)
    foreign = deepcopy(document["namespace"]["objects"][0])
    foreign["object_id"] = "unrelated-invalid-owner"
    foreign["kind"] = "UNREGISTERED_KIND"
    document["namespace"]["objects"].append(foreign)
    before = canonical_bytes(document)
    with pytest.raises(ValueError) as original:
        ownership._protected_harness_source_context(spec, document)
    with pytest.raises(ValueError) as validation_only:
        ownership._validate_harness_source_context(spec, document)
    assert type(validation_only.value) is type(original.value)
    assert validation_only.value.args == original.value.args
    assert canonical_bytes(document) == before


@pytest.mark.parametrize("compact", (False, True), ids=("inline", "compact"))
def test_harness_default_context_retains_whole_namespace_independent_copy(compact):
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document, _files = _harness_compound_context_fixture(compact=compact)
    foreign = deepcopy(document["namespace"]["objects"][0])
    foreign["object_id"] = "unrelated-valid-owner"
    document["namespace"]["objects"].append(foreign)
    before = canonical_bytes(document)
    context = ownership._protected_harness_source_context(spec, document)
    context["namespace"]["objects"][1]["payload"]["representation_role"] = "local-return-only"
    context["row"]["classification"]["HARNESS"]["reason"] = "local-return-only"
    context["raw_row"]["reason"] = "local-return-only"
    assert canonical_bytes(document) == before
    returned_namespace = canonical_bytes(context["namespace"])
    document["namespace"]["objects"][1]["reason"] = "later-input-only"
    assert canonical_bytes(context["namespace"]) == returned_namespace


def test_harness_validation_only_preserves_authoritative_validator_exception_identity(monkeypatch):
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document, _files = _harness_compound_context_fixture()
    before = canonical_bytes(document)
    original = ValueError("EXACT_AUTHORITATIVE_VALIDATOR_FAILURE")
    calls = []

    def refusing_validate(value):
        calls.append(value is document["namespace"])
        raise original

    monkeypatch.setattr(namespace_manifest, "validate_manifest", refusing_validate)
    with pytest.raises(ValueError) as observed:
        ownership._validate_harness_source_context(spec, document)
    assert observed.value is original and calls == [True]
    assert canonical_bytes(document) == before


@pytest.mark.parametrize("missing", (False, True), ids=("complete-paths", "missing-path-refuses"))
def test_catalog_harness_validation_only_keeps_strict_physical_path_checks(tmp_path, monkeypatch, missing):
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document, _files = _harness_compound_context_fixture()
    before = canonical_bytes(document)
    for path in spec.owned_paths[:-1] if missing else spec.owned_paths:
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"# Synthetic presence fixture; no source-review authority.\n")

    def forbidden_returning_context(*args, **kwargs):
        pytest.fail("Catalog validation must not construct the unused copied context")

    monkeypatch.setattr(ownership, "_protected_harness_source_context", forbidden_returning_context)
    if missing:
        with pytest.raises(ValueError, match="^PACKAGE_SEMANTIC_OWNERSHIP_PATH_MISSING$"):
            ownership.validate_catalog(tmp_path, (spec,), namespace_document=document)
    else:
        assert ownership.validate_catalog(tmp_path, (spec,), namespace_document=document) == (spec,)
    assert canonical_bytes(document) == before


@pytest.mark.parametrize("mutation", ("selected-classification", "selected-launch45", "source-spec", "reason-state"))
def test_harness_validation_only_preserves_selected_guard_refusal_parity(mutation):
    from dataclasses import replace
    from verifier.runtime import package_semantic_ownership as ownership
    spec, document, _files = _harness_compound_context_fixture()
    row = document["namespace"]["objects"][0]
    if mutation == "selected-classification":
        row["classification"]["HARNESS"]["status"] = "UNRESOLVED"
    elif mutation == "selected-launch45":
        row["payload"]["direct_launch_denominator"]["launches"].pop()
    elif mutation == "source-spec":
        spec = replace(spec, owned_paths=spec.owned_paths[:-1])
    else:
        row["reason"] = "Unreviewed current reason token."
    before = canonical_bytes(document)
    with pytest.raises(ValueError) as original:
        ownership._protected_harness_source_context(spec, document)
    with pytest.raises(ValueError) as validation_only:
        ownership._validate_harness_source_context(spec, document)
    assert type(validation_only.value) is type(original.value)
    assert validation_only.value.args == original.value.args
    assert canonical_bytes(document) == before


@pytest.mark.parametrize("mismatch", ("inline-envelope-compact-namespace", "compact-envelope-inline-namespace"))
def test_graph_owner_protected_context_refuses_mismatched_package_namespace_versions(tmp_path, mismatch):
    document, files, _spec = _graph_compiler_selected_fixture(tmp_path)
    assert document["schema_version"] == package_manifest.PACKAGE_REPRESENTATION_SCHEMA
    assert document["namespace"]["schema_version"] == namespace_manifest.SCHEMA
    if mismatch == "inline-envelope-compact-namespace":
        document["namespace"] = namespace_manifest.compact_manifest(document["namespace"])
    else:
        document["schema_version"] = package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
    before = canonical_bytes(document)
    with pytest.raises(ValueError, match="^NAMESPACE_MANIFEST_VERSION$"):
        carry._graph_owner_protected_context(document, files)
    assert canonical_bytes(document) == before



@pytest.mark.parametrize("transport", ("inline", "compact"))
def test_graph_owner_profile_view_preserves_state_and_raw_graph_identity(tmp_path: Path, transport: str) -> None:
    document, files, spec = _graph_compiler_selected_fixture(tmp_path)
    if transport == "compact":
        document["schema_version"] = package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
        document["namespace"] = namespace_manifest.compact_manifest(document["namespace"])
    raw_graph = next(row for row in document["namespace"]["objects"] if row["object_id"] == spec.object_id)
    before = canonical_bytes(document)
    namespace = (namespace_manifest.normalize_manifest(document["namespace"])
                 if transport == "compact" else document["namespace"])
    expected = carry.inspect_profile(raw_graph["payload"]["source_semantic_profile"], namespace["objects"])
    assert expected["recorded_association_count"] + expected["pending_association_count"] > 0
    assert expected["authorization"] == "NOT_ESTABLISHED" and expected["publication_authorized"] is False
    context = carry._graph_owner_protected_context(document, files)
    assert context["graph"] is raw_graph
    assert context["state"] == expected and context["metadata_state"] == "CURRENT"
    assert canonical_bytes(document) == before


@pytest.mark.parametrize("change,code", (
    ("missing-reference", "NAMESPACE_COMPACT_EVIDENCE_SET_REFERENCE_MISSING"),
    ("changed-digest", "NAMESPACE_COMPACT_EVIDENCE_SET_DIGEST_DIFFERS"),
))
def test_graph_owner_profile_view_refuses_unrelated_compact_evidence_corruption(tmp_path: Path, change: str, code: str) -> None:
    document, files, spec = _graph_compiler_selected_fixture(tmp_path)
    document["schema_version"] = package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
    document["namespace"] = namespace_manifest.compact_manifest(document["namespace"])
    unrelated = next(row for row in document["namespace"]["objects"]
                     if row["object_id"] != spec.object_id and row.get("evidence_sets"))
    assert unrelated["object_id"] in next(row for row in document["namespace"]["objects"]
        if row["object_id"] == spec.object_id)["operands"]["members"]
    if change == "missing-reference":
        answer = unrelated["classification"][next(iter(unrelated["classification"]))]
        assert "evidence_set_digest" in answer
        answer["evidence_set_digest"] = "sha256:" + "0" * 64
    else:
        unrelated["evidence_sets"][next(iter(unrelated["evidence_sets"]))] = [
            {"path": spec.owned_paths[0], "sha256": "sha256:" + "0" * 64}]
    before = canonical_bytes(document)
    with pytest.raises(ValueError, match="^" + code + "$"):
        carry._graph_owner_protected_context(document, files)
    assert canonical_bytes(document) == before


def _observe_review_regular_read(monkeypatch: pytest.MonkeyPatch, path: Path, mutation: str = "none", error: BaseException | None = None) -> list[int]:
    """Observe real opened-file read requests; mutate only this test-owned file."""
    original = carry.os.fdopen
    requests: list[int] = []

    class Observed:
        def __init__(self, stream: object) -> None:
            self.stream = stream

        def __enter__(self) -> object:
            self.stream.__enter__()
            return self

        def __exit__(self, *args: object) -> object:
            return self.stream.__exit__(*args)

        def fileno(self) -> int:
            return self.stream.fileno()

        def read(self, count: int) -> bytes:
            requests.append(count)
            if error is not None:
                raise error
            if mutation == "growth":
                with path.open("ab") as changed:
                    changed.write(b"new bytes")
            elif mutation == "truncate":
                path.write_bytes(b"")
            return self.stream.read(count)

    def observed(*args: object, **kwargs: object) -> object:
        return Observed(original(*args, **kwargs))

    monkeypatch.setattr(carry.os, "fdopen", observed)
    return requests


@pytest.mark.parametrize("shape", ("empty", "short", "exact-limit"))
def test_review_regular_read_request_tracks_validated_opened_size(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shape: str) -> None:
    payload = b"" if shape == "empty" else b"selected bytes" if shape == "short" else b"x" * 64
    source = tmp_path / "selected.py"
    source.write_bytes(payload)
    requests = _observe_review_regular_read(monkeypatch, source)
    assert carry._read_review_regular(source, root=tmp_path, limit=64) == payload
    assert requests == [len(payload) + 1]


@pytest.mark.parametrize("mutation", ("growth", "truncate"))
def test_review_regular_sized_read_preserves_growth_and_truncation_refusal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str) -> None:
    source = tmp_path / "selected.py"
    source.write_bytes(b"selected bytes")
    opened_size = source.stat().st_size
    requests = _observe_review_regular_read(monkeypatch, source, mutation)
    with pytest.raises(ValueError, match="^SOURCE_REVIEW_FILE_BOUND$"):
        carry._read_review_regular(source, root=tmp_path, limit=64)
    assert requests == [opened_size + 1]


@pytest.mark.parametrize("case", ("false", "true", "float", "int-subclass", "index-object", "zero", "negative", "over-cap", "huge"))
def test_review_regular_limit_domain_refuses_before_path_access(case: str) -> None:
    class IntegerSubclass(int):
        pass

    class IndexOnly:
        def __index__(self) -> int:
            raise AssertionError("Malformed limit must not invoke index conversion")

    values = {"false": False, "true": True, "float": 1.0, "int-subclass": IntegerSubclass(64),
              "index-object": IndexOnly(), "zero": 0, "negative": -1,
              "over-cap": 32 * 1024 * 1024 + 1, "huge": 1 << 100}
    with pytest.raises(ValueError, match="^SOURCE_REVIEW_READ_BOUND_INVALID$"):
        carry._read_review_regular(object(), root=object(), limit=values[case])


@pytest.mark.parametrize("boundary", ("opened", "closing"))
def test_review_regular_sized_read_preserves_opened_and_closing_identity_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, boundary: str) -> None:
    from types import SimpleNamespace
    source = tmp_path / "selected.py"
    source.write_bytes(b"selected bytes")
    original = carry.os.fstat
    calls = []

    def changed(descriptor: int) -> object:
        current = original(descriptor)
        calls.append(descriptor)
        if len(calls) == (1 if boundary == "opened" else 2):
            fields = {name: getattr(current, name) for name in
                      ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")}
            fields["st_mtime_ns"] += 1
            return SimpleNamespace(**fields)
        return current

    monkeypatch.setattr(carry.os, "fstat", changed)
    with pytest.raises(ValueError, match="^SOURCE_REVIEW_FILE_MOVED$"):
        carry._read_review_regular(source, root=tmp_path, limit=64)


@pytest.mark.parametrize("kind", ("os-error", "memory-error"))
def test_review_regular_sized_read_preserves_read_error_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    source = tmp_path / "selected.py"
    source.write_bytes(b"selected bytes")
    error = OSError("selected read failure") if kind == "os-error" else MemoryError("selected read failure")
    requests = _observe_review_regular_read(monkeypatch, source, error=error)
    with pytest.raises(type(error)) as observed:
        carry._read_review_regular(source, root=tmp_path, limit=64)
    assert observed.value is error
    assert requests == [len(b"selected bytes") + 1]


def test_review_regular_sized_read_keeps_file_cap_and_target_alias_refusal(tmp_path: Path) -> None:
    source = tmp_path / "selected.py"
    source.write_bytes(b"x" * 65)
    with pytest.raises(ValueError, match="^SOURCE_REVIEW_FILE_BOUND$"):
        carry._read_review_regular(source, root=tmp_path, limit=64)
    source.write_bytes(b"selected bytes")
    with pytest.raises(ValueError, match="^SOURCE_REVIEW_TARGET_ALIAS$"):
        carry._read_review_regular(source, root=tmp_path, limit=64, target=source)


def test_statics_primary_reason_path_copy_avoids_whole_document_deepcopy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, before, proof = _statics_primary_fixture(tmp_path, monkeypatch)
    original = carry.deepcopy

    def bounded_copy(value: object, *args: object, **kwargs: object) -> object:
        if type(value) is dict and "namespace" in value:
            raise AssertionError("Primary reason rewrite copied the whole selected document")
        return original(value, *args, **kwargs)

    monkeypatch.setattr(carry, "deepcopy", bounded_copy)
    context = carry._statics_primary_review_context(before, proof)
    assert context["primary_reason_changed"] and context["primary_review_supported"]
    assert canonical_bytes(context["document"]) + b"\n" == context["projected"]
    assert (root / "objects.vstd").read_bytes() == before


def test_statics_primary_reason_path_copy_keeps_input_and_returned_context_independent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, before, proof = _statics_primary_fixture(tmp_path, monkeypatch)
    original = carry._review_parts
    parsed = []

    def observed(raw: bytes) -> tuple[dict, list, dict]:
        result = original(raw)
        parsed.append(result[0])
        return result

    monkeypatch.setattr(carry, "_review_parts", observed)
    context = carry._statics_primary_review_context(before, proof)
    original_document = parsed[0]
    expected = context["projected"]
    assert canonical_bytes(original_document) + b"\n" == before
    assert context["document"] is not original_document
    original_rows = {row["object_id"]: row for row in original_document["namespace"]["objects"]}
    updated_rows = {row["object_id"]: row for row in context["document"]["namespace"]["objects"]}
    for owner, row in updated_rows.items():
        assert row is not original_rows[owner]
        if owner != carry._STATICS_SOURCE_OWNER:
            assert row == original_rows[owner]
    selected = updated_rows[carry._STATICS_SOURCE_OWNER]
    selected["classification"]["VERIFIER"]["reason"] = "Untrusted mutation of a returned local context"
    context["document"]["namespace"]["objects"].reverse()
    assert canonical_bytes(original_document) + b"\n" == before
    assert carry._statics_primary_review_context(before, proof)["projected"] == expected


@pytest.mark.parametrize("kind", ("os-error", "memory-error"))
def test_statics_primary_reason_path_copy_preserves_candidate_bridge_error_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    from verifier.runtime import package_manifest

    _, before, proof = _statics_primary_fixture(tmp_path, monkeypatch)
    previous = next(row for row in json.loads(before)["namespace"]["objects"]
                    if row["object_id"] == carry._STATICS_SOURCE_OWNER)["classification"]["VERIFIER"]["reason"]
    original = package_manifest.validate_bridge
    error = OSError("selected candidate bridge failure") if kind == "os-error" else MemoryError("selected candidate bridge failure")
    calls = []

    def fail_current(document: dict) -> object:
        row = next(row for row in document["namespace"]["objects"] if row["object_id"] == carry._STATICS_SOURCE_OWNER)
        calls.append(row["classification"]["VERIFIER"]["reason"])
        if calls[-1] != previous:
            raise error
        return original(document)

    monkeypatch.setattr(package_manifest, "validate_bridge", fail_current)
    with pytest.raises(type(error)) as observed:
        carry._statics_primary_review_context(before, proof)
    assert observed.value is error
    assert len(calls) == 2 and calls[0] == previous and calls[1] != previous


def _harness925_reviewed_source(raw):
    """Restore the exact historical scanner from its reviewed location-free AST successor."""
    if migration.bytes_digest(raw) == carry._HARNESS_CURRENT_SOURCE:
        return raw
    assert migration.bytes_digest(raw) == "sha256:3915017e104d15fd008756c3a6a0766a7395fc58062d3422e7946390ae61314e"
    # Half-open line intervals refer to the pinned successor. Apply backwards
    # so restoring later intervals cannot change the coordinates of earlier ones.
    edits = (
        (21, 22, b''),
        (287, 312, b''),
        (313, 314, b'    encoded = ast.dump(node, annotate_fields=True, include_attributes=False).encode("utf-8")\n    return _digest(encoded)\n'),
        (317, 319, b'    """Bind parsed Python semantics while ignoring comments and coordinates."""\n\n    encoded = ast.dump(node, annotate_fields=True, include_attributes=False).encode(\n        "utf-8"\n    )\n    return _digest(encoded)\n'),
        (1161, 1163, b'        "<module>.<locals>._run", "subprocess.run", 1, 141,\n        "sha256:36a8064c33cc390386aa7093a06a25107458314a58672b44348a2ffb2cbe1e42",\n'),
        (1165, 1166, b'        source_ast_sha256="sha256:6653cfcd051b032dff53ac45ea75d6fe6e986a4ecc301edbfd1c8c8c3af0e31a",\n'),
        (1210, 1217, b''),
        (1219, 1220, b'        "sha256:944105d4c12e4a0465301e7c52717a4042ab167e6139d231db6e96dab5d60f67",\n'),
        (1222, 1223, b'        source_ast_sha256="sha256:e2cdaeffa92c26e68c1a130f0b49205088d5635d7e40f3aef2786d220be29ff3",\n'),
        (1239, 1241, b'        "<module>.<locals>._run_bounded_reconciler", "subprocess.Popen", 1, 270,\n        "sha256:9de470e6d3005a189a277757620d816603909f6654c0d15aa0073ec7d8aefa8e",\n'),
        (1243, 1244, b'        source_ast_sha256="sha256:7c1d95849c9e57820d4f8711a0e2923b467756c1c9bd9f09a05e86af47a13984",\n'),
        (1246, 1248, b'        "<module>.<locals>._source_revision", "subprocess.run", 1, 346,\n        "sha256:9de470e6d3005a189a277757620d816603909f6654c0d15aa0073ec7d8aefa8e",\n'),
        (1250, 1251, b'        source_ast_sha256="sha256:7c1d95849c9e57820d4f8711a0e2923b467756c1c9bd9f09a05e86af47a13984",\n'),
        (1274, 1276, b'        "<module>.<locals>._run_package_worker", "subprocess.run", 1, 73,\n        "sha256:584b6e0a635b6515f7b22cd6c969f41155de6262e126319f136f7ca14c4dd2c6",\n'),
        (1278, 1279, b'        source_ast_sha256="sha256:c81bf8df7e3f025abe9ab9ed07ce6ed5a539f896ef02924e11dc5cd8e4e0312e",\n'),
        (1341, 1342, b'        "sha256:5c6cb5b31c0753979bd2c01670d5fed0d80f4ed69ebfabf2aa961bfc43ea144b",\n'),
        (1344, 1345, b'        source_ast_sha256="sha256:953cfe60a20be31c4e3a64f2bd0057ff4537d7d32ab9fb9d72a9d4471d49d807",\n'),
        (1387, 1389, b'        "<module>.<locals>.observe.<locals>.capture", "subprocess.run", 1, 98,\n        "sha256:48a143de2b0839d58f6a0c6841dd09af389f7bbbcc521d45f2708398d481e659",\n'),
        (1391, 1392, b'        source_ast_sha256="sha256:8f2a55b7851eb0353e59cc16009e92da21afb00f5827a47baa04f4b6c02db5d8",\n'),
    )
    lines = raw.splitlines(keepends=True)
    for start, stop, replacement in reversed(edits):
        lines[start:stop] = [replacement]
    restored = b"".join(lines)
    assert migration.bytes_digest(restored) == carry._HARNESS_CURRENT_SOURCE
    return restored


def _harness925_rederivation_projection_fixture(tmp_path):
    """Pure proposal fixture with exact selected925/c542 metadata, no prior bytes.

    Supplied compiler rows exercise projection only. They are not fresh Root
    compiler authority, which the separate capture/transition tests require.
    """
    before, _recipe = _harness_compound_full_document_fixture(tmp_path)
    document, rows, profile = carry._review_parts(before)
    row = next(item for item in rows if item["object_id"] == "vstd-harness")
    assert row["classification"]["FINBOT"]["status"] == "APPLIES"
    row["classification"]["FINBOT"]["evidence"] = [{"path": carry._HARNESS_CURRENT_PATH,
        "sha256": carry._HARNESS_REDERIVATION_PRIOR_SOURCE}]
    baseline = carry.baseline_profile(profile)
    bindings = [json.loads(value) for value in baseline["binding_sets"]]
    indexed = {value_digest(value): canonical_bytes(value).decode() for value in [*bindings, []]}
    ordered = sorted(indexed)
    records = []
    for record in baseline["records"]:
        parts = record.split("\t")
        assert parts[0] != carry._HARNESS_CURRENT_PATH
        parts[3] = str(ordered.index(value_digest(bindings[int(parts[3])])))
        records.append("\t".join(parts))
    records.append("\t".join((carry._HARNESS_CURRENT_PATH, "python-location-free-ast",
        carry._HARNESS_REDERIVATION_PRIOR_SEMANTIC, str(ordered.index(value_digest([]))))))
    body = {**{key: deepcopy(value) for key, value in baseline.items() if key != "digest"},
        "records": sorted(records), "binding_sets": [indexed[key] for key in ordered]}
    exact = {**body, "digest": value_digest(body)}
    selected = carry.carry_profile(exact, rows, predecessor_digest=carry._review_bytes_digest(before))
    document["namespace"]["objects"] = rows
    _demand_replace_graph_profile(document, selected)
    before = _demand_wire(document)
    carry._review_parts(before)
    source = _harness925_reviewed_source((ROOT / carry._HARNESS_CURRENT_PATH).read_bytes())
    caller = (ROOT / carry._HARNESS_CURRENT_CALLER).read_bytes()
    compiled = deepcopy(row)
    compiled["classification"]["FINBOT"]["evidence"][0]["sha256"] = carry._HARNESS_CURRENT_SOURCE
    return before, source, caller, [compiled]


def test_harness925_projection_preserves_all_other_state_and_zero_promotions(tmp_path):
    before, source, caller, compiled = _harness925_rederivation_projection_fixture(tmp_path)
    original, prior_rows, prior_profile = carry._review_parts(before)
    after, report = carry.harness_source_rederivation_document(before, source, caller, compiled)
    current, next_rows, next_profile = carry._review_parts(after)
    assert report["status"] == report["prior_bytes"] == report["historical_equivalence"] == "UNKNOWN"
    assert report["promoted_association_count"] == 0 and report["fulfillment"] == "NOT_ESTABLISHED"
    assert carry._recorded(carry.baseline_profile(next_profile)) == carry._recorded(carry.baseline_profile(prior_profile))
    assert next_profile["pending"] == prior_profile["pending"]
    inverse = deepcopy(current)
    harness = next(row for row in inverse["namespace"]["objects"] if row["object_id"] == "vstd-harness")
    harness["classification"]["FINBOT"]["evidence"][0]["sha256"] = carry._HARNESS_REDERIVATION_PRIOR_SOURCE
    _demand_replace_graph_profile(inverse, prior_profile)
    assert inverse == original
    assert prior_rows != next_rows
    repeat, repeated = carry.harness_source_rederivation_document(after, source, caller, compiled)
    assert repeat == after and repeated["prior_transaction_continuity"] == "NOT_ESTABLISHED"
    assert repeated["prior_bytes"] == repeated["historical_equivalence"] == "UNKNOWN"


@pytest.mark.parametrize("change", ("status", "reason", "declaration", "other_evidence"))
def test_harness925_projection_refuses_nonidentical_current_answer(tmp_path, change):
    before, source, caller, compiled = _harness925_rederivation_projection_fixture(tmp_path)
    cell = compiled[0]["classification"]["FINBOT"]
    if change == "status": cell["status"] = "DOES_NOT_APPLY"
    elif change == "reason": cell["reason"] += " unreviewed"
    elif change == "declaration": cell["declaration"] = {"claim": "NOT_ESTABLISHED"}
    else: cell["evidence"].append({"path": "extra.py", "sha256": "sha256:" + "0" * 64})
    with pytest.raises(ValueError, match="HARNESS_REDERIVATION_ANSWER_REVIEW_REQUIRED"):
        carry.harness_source_rederivation_document(before, source, caller, compiled)


def test_harness925_old_portable_transport_still_refuses_selected_metadata(tmp_path):
    from verifier.runtime import package_original_kind_catalog_retained as retained
    before, source, caller, compiled = _harness925_rederivation_projection_fixture(tmp_path)
    witness = retained.current_harness_source_witness()
    with pytest.raises(ValueError, match="HARNESS_CURRENT_MIXED_REFERENCES_OR_PARSER_IDENTITY_UNSUPPORTED"):
        carry.harness_current_source_document(before, witness, source, caller, compiled)


@pytest.mark.parametrize("change", ("source", "caller", "recorded_identity"))
def test_harness925_projection_refuses_changed_source_or_retained_identity(tmp_path, change):
    before, source, caller, compiled = _harness925_rederivation_projection_fixture(tmp_path)
    if change == "source": source += b"\n# altered current source\n"
    elif change == "caller": caller += b"\n# altered caller\n"
    else:
        document, _rows, profile = carry._review_parts(before)
        baseline = carry.baseline_profile(profile)
        body = {key: deepcopy(value) for key, value in baseline.items() if key != "digest"}
        body["records"] = [record.replace(carry._HARNESS_REDERIVATION_PRIOR_SEMANTIC, "sha256:" + "0" * 64)
                           for record in body["records"]]
        rebound = {**body, "digest": value_digest(body)}
        profile_body = {key: deepcopy(value) for key, value in profile.items() if key != "digest"}
        profile_body["recorded_profile"] = carry._pack(rebound)
        _demand_replace_graph_profile(document, {**profile_body, "digest": value_digest(profile_body)})
        before = _demand_wire(document)
    with pytest.raises(ValueError, match="HARNESS_(CURRENT_SOURCE_BYTES_DIFFER|REDERIVATION_MIXED_REFERENCES_OR_PARSER_IDENTITY_UNSUPPORTED)"):
        carry.harness_source_rederivation_document(before, source, caller, compiled)


def _harness925_structural_proof():
    """Envelope only, deliberately not actual current Root capture authority."""
    body = {"schema_version": carry.HARNESS_SOURCE_REDERIVATION_CAPTURE_SCHEMA,
        "policy_digest": value_digest(carry._HARNESS_REDERIVATION_POLICY),
        "root_policy_digest": value_digest(carry._HARNESS_REDERIVATION_ROOT_POLICY),
        "before_digest": carry._review_bytes_digest(b"before"), "prior_bytes": "UNKNOWN",
        "historical_equivalence": "UNKNOWN", "promoted_association_count": 0, "fulfillment": "NOT_ESTABLISHED"}
    return {"schema_version": carry.HARNESS_SOURCE_REDERIVATION_PROOF_SCHEMA, "current_review": body}


@pytest.mark.parametrize("changed", (False, True))
def test_harness925_publication_and_recovery_require_fresh_exact_capture(tmp_path, monkeypatch, changed):
    proof = _harness925_structural_proof()
    supplied = deepcopy(proof)
    if changed: supplied["current_review"]["unreviewed"] = "still only caller data"
    calls = []
    def fresh(root, before):
        calls.append((root, before))
        return {"proof": proof, "review_digest": value_digest(proof["current_review"])}
    monkeypatch.setattr(carry, "capture_harness_source_rederivation", fresh)
    monkeypatch.setattr(carry, "harness_source_rederivation_review_document", lambda *args: (b"after", {}))
    if changed:
        with pytest.raises(ValueError, match="HARNESS_CURRENT_ROOT_REDERIVATION_DIFFERS"):
            carry.require_harness_source_rederivation_transition(tmp_path, b"before", b"after", proof=supplied,
                expected_review_digest=value_digest(proof["current_review"]))
    else:
        carry.require_harness_source_rederivation_transition(tmp_path, b"before", b"after", proof=supplied,
            expected_review_digest=value_digest(proof["current_review"]))
    assert calls == [(tmp_path, b"before")]


@pytest.mark.parametrize("new_operation", (False, True))
def test_harness925_distinct_operation_rejects_other_proof_schema(new_operation):
    proof = _harness_compound_structural_proof() if new_operation else _harness925_structural_proof()
    operation = carry.HARNESS_SOURCE_REDERIVATION_OPERATION if new_operation else carry.HARNESS_CURRENT_SOURCE_OPERATION
    body = {"pending_profile_operation": operation, "pending_review_proof": proof,
        "pending_review_proof_digest": value_digest(proof), "pending_review_digest": value_digest(proof["current_review"])}
    with pytest.raises(refresh.ManifestRefreshError):
        refresh._require_statics_primary_operation_proof(body, code="HARNESS925_SCHEMA_CROSSOVER")


def test_harness925_current_audit_retains_canonical_full_source_scope():
    from verifier.runtime import package_original_kind_catalog_retained as retained
    source = _harness925_reviewed_source((ROOT / carry._HARNESS_CURRENT_PATH).read_bytes())
    caller = (ROOT / carry._HARNESS_CURRENT_CALLER).read_bytes()
    audit, record = carry._harness_rederivation_current_audit(source, caller)
    assert audit is next(row for row in retained.CURRENT_OWNER_ORIGINAL_KIND_AUDITS if row.object_id == "vstd-harness")
    assert len(audit.expected_owned_paths) == len(audit.source_sha256) == 18
    assert record["prior_bytes"] == record["historical_equivalence"] == "UNKNOWN"


# Private prepared fixture-corpus regressions: native execution remains NOT_RUN.
from copy import deepcopy as _fixture_corpus_profile_deepcopy
import json as _fixture_corpus_profile_json
import pytest as _fixture_corpus_profile_pytest
from verifier.runtime import package_source_profile_carry as _fixture_corpus_profile_carry

def _fixture_corpus_profile_fixture():
    source = 'sha256:' + 'a' * 64
    old = {'object_id': 'old-owner', 'classification': {'DATA': {'status': 'APPLIES', 'reason': 'Retained data role.', 'evidence': [{'path': 'old.py', 'sha256': source}]}}, 'obligations': {'OLD-0.1-contract': {'reason': 'Required; fulfillment NOT_ESTABLISHED.', 'evidence': [{'path': 'pending.py', 'sha256': source}], 'declaration': {'contract': 'NOT_ESTABLISHED'}}}}
    records = {'old.py': [{'object_id': 'old-owner', 'classifications': ['DATA'], 'obligations': []}], 'pending.py': []}
    binding_sets = {_fixture_corpus_profile_carry.value_digest(value): _fixture_corpus_profile_carry.canonical_bytes(value).decode() for value in records.values()}
    order = sorted(binding_sets)
    baseline = {'schema_version': 'verifier-source-semantic-review-profile-1', 'reason': 'Bounded regression baseline only.', 'binding_sets': [binding_sets[key] for key in order], 'records': ['\t'.join((path, 'python-location-free-ast', source, str(order.index(_fixture_corpus_profile_carry.value_digest(bindings))))) for path, bindings in sorted(records.items())]}
    baseline['digest'] = _fixture_corpus_profile_carry.value_digest(baseline)
    old_pending = ('pending.py', 'old-owner', 'obligations', 'OLD-0.1-contract')
    profile = {'schema_version': _fixture_corpus_profile_carry.SCHEMA, 'recorded_profile': _fixture_corpus_profile_carry._pack(baseline), 'pending': _fixture_corpus_profile_carry._pack([list(old_pending)]), 'predecessor_digest': 'sha256:' + 'b' * 64, 'authorization': 'NOT_ESTABLISHED'}
    profile['digest'] = _fixture_corpus_profile_carry.value_digest(profile)
    new = {'object_id': _fixture_corpus_profile_carry._FIXTURE_MEMBER, 'classification': {'DATA': {'status': 'APPLIES', 'reason': 'Retained regression input data only.', 'evidence': [{'path': path, 'sha256': pin} for path, pin in sorted(_fixture_corpus_profile_carry._FIXTURE_MEMBER_SOURCES.items())]}}, 'obligations': {}}
    return (profile, [old], [_fixture_corpus_profile_deepcopy(old), new], old_pending)

def test_fixture_corpus_profile_new_byte_exact_paths_are_pending_without_recorded_authority():
    profile, before, after, old_pending = _fixture_corpus_profile_fixture()
    untouched = _fixture_corpus_profile_deepcopy((profile, before, after))
    result, added = _fixture_corpus_profile_carry._fixture_member_profile(profile, before, after)
    old_baseline = _fixture_corpus_profile_carry.baseline_profile(profile)
    new_baseline = _fixture_corpus_profile_carry.baseline_profile(result)
    assert (profile, before, after) == untouched
    assert _fixture_corpus_profile_carry._recorded(new_baseline) == _fixture_corpus_profile_carry._recorded(old_baseline)
    assert added == {(path, _fixture_corpus_profile_carry._FIXTURE_MEMBER, 'classifications', 'DATA') for path in _fixture_corpus_profile_carry._FIXTURE_MEMBER_SOURCES}
    assert {tuple(key) for key in _fixture_corpus_profile_carry._unpack(result['pending'])} == added | {old_pending}
    assert result['predecessor_digest'] == profile['predecessor_digest']
    for record in new_baseline['records']:
        path, kind, identity, index = record.split('\t')
        if path in _fixture_corpus_profile_carry._FIXTURE_MEMBER_SOURCES:
            assert (kind, identity) == ('byte-exact', _fixture_corpus_profile_carry._FIXTURE_MEMBER_SOURCES[path])
            assert _fixture_corpus_profile_json.loads(new_baseline['binding_sets'][int(index)]) == []
    assert _fixture_corpus_profile_carry.inspect_profile(result, after)['status'] == 'UNKNOWN'

@_fixture_corpus_profile_pytest.mark.parametrize('field', ['classification', 'obligations'])
def test_fixture_corpus_profile_existing_recorded_or_pending_answer_cannot_change(field):
    profile, before, after, _ = _fixture_corpus_profile_fixture()
    first = next(iter(after[0][field]))
    after[0][field][first]['reason'] = 'Changed answer under old authority.'
    with _fixture_corpus_profile_pytest.raises(ValueError, match='FIXTURE_MEMBER_PRIOR_ANSWER_CHANGED'):
        _fixture_corpus_profile_carry._fixture_member_profile(profile, before, after)

def test_fixture_corpus_profile_extra_owner_cannot_hide_behind_no_active_associations():
    profile, before, after, _ = _fixture_corpus_profile_fixture()
    after.append({'object_id': 'unreviewed-second-owner', 'classification': {}, 'obligations': {}})
    with _fixture_corpus_profile_pytest.raises(ValueError, match='FIXTURE_MEMBER_PROFILE_OWNER_SET_DIFFERS'):
        _fixture_corpus_profile_carry._fixture_member_profile(profile, before, after)

def test_fixture_corpus_profile_existing_fixture_identity_is_not_silently_rebound():
    profile, before, after, _ = _fixture_corpus_profile_fixture()
    baseline = _fixture_corpus_profile_carry.baseline_profile(profile)
    empty_index = next((index for index, value in enumerate(baseline['binding_sets']) if value == '[]'))
    path = next(iter(_fixture_corpus_profile_carry._FIXTURE_MEMBER_SOURCES))
    baseline['records'].append('\t'.join((path, 'byte-exact', 'sha256:' + 'f' * 64, str(empty_index))))
    baseline['records'].sort()
    baseline['digest'] = _fixture_corpus_profile_carry.value_digest({key: value for key, value in baseline.items() if key != 'digest'})
    profile['recorded_profile'] = _fixture_corpus_profile_carry._pack(baseline)
    profile['digest'] = _fixture_corpus_profile_carry.value_digest({key: value for key, value in profile.items() if key != 'digest'})
    with _fixture_corpus_profile_pytest.raises(ValueError, match='FIXTURE_MEMBER_SOURCE_ALREADY_PROFILED'):
        _fixture_corpus_profile_carry._fixture_member_profile(profile, before, after)

@_fixture_corpus_profile_pytest.mark.parametrize('value', [object(), {'bad': 1.5}, {1: 'bad key'}, ['x' * (256 * 1024 + 1)]])
def test_fixture_corpus_profile_capture_bounds_precede_serialization(monkeypatch, value):

    def serialization_must_not_run(_):
        raise AssertionError('Unbounded capture reached serialization')
    monkeypatch.setattr(_fixture_corpus_profile_carry, 'canonical_bytes', serialization_must_not_run)
    with _fixture_corpus_profile_pytest.raises(ValueError, match='HARNESS_CURRENT_PROOF'):
        _fixture_corpus_profile_carry.fixture_member_document(b'', value)

def test_fixture_corpus_profile_noop_current_profile_proves_only_current_pending_placement():
    profile, before, after, _ = _fixture_corpus_profile_fixture()
    current_profile, _ = _fixture_corpus_profile_carry._fixture_member_profile(profile, before, after)
    held = _fixture_corpus_profile_deepcopy((current_profile, after))
    _fixture_corpus_profile_carry._fixture_member_current_profile(current_profile, after, after[-1])
    assert (current_profile, after) == held
    assert _fixture_corpus_profile_carry.inspect_profile(current_profile, after)['status'] == 'UNKNOWN'


# Private prepared fixture-corpus regressions: native execution remains NOT_RUN.
import base64 as _fixture_corpus_native_base64
import hashlib as _fixture_corpus_native_hashlib
import json as _fixture_corpus_native_json
import os as _fixture_corpus_native_os
from pathlib import Path as _fixture_corpus_native_Path
import shutil as _fixture_corpus_native_shutil
import stat as _fixture_corpus_native_stat
import subprocess as _fixture_corpus_native_subprocess
import sys as _fixture_corpus_native_sys
import time as _fixture_corpus_native_time
import zlib as _fixture_corpus_native_zlib
import io as _fixture_corpus_native_io
from types import FunctionType as _fixture_corpus_native_FunctionType
from verifier.core import owned_process as _fixture_corpus_native_owned_process
import pytest as _fixture_corpus_native_pytest
_fixture_corpus_native_OWNER = 'vstd-test-owner-source-review-corpus'
_fixture_corpus_native_SOURCE = 'tests/fixtures/package_polish_asset_source_review/provenance.json'

# Test-only observation budgets. One real optimized Windows check took 145.75 s
# and one cold apply took 304.31 s. Full-case and recovery fit remain unmeasured.
# Keep the complete selected source and fresh transaction checks. These limits
# do not change product bounds or imply that every hosted job fits its ceiling.
_fixture_corpus_native_SOURCE_BYTE_CAP = 128 * 1024 * 1024
_fixture_corpus_native_PACK_INVENTORY_SECONDS = 60
_fixture_corpus_native_PREPARE_SECONDS = 120
_fixture_corpus_native_OPERATION_SECONDS = 360
_fixture_corpus_native_CLEANUP_RESERVE_SECONDS = 60
_fixture_corpus_native_SETUP_AND_ASSERTIONS_SECONDS = 240
# Allow three individually bounded operations after fixture setup, including
# the no-op repeat following a recovery. Keep separate owned-tree cleanup time.
_fixture_corpus_native_CASE_SECONDS = (
    _fixture_corpus_native_SETUP_AND_ASSERTIONS_SECONDS
    + _fixture_corpus_native_PREPARE_SECONDS
    + 3 * _fixture_corpus_native_OPERATION_SECONDS
    + _fixture_corpus_native_CLEANUP_RESERVE_SECONDS
)
_fixture_corpus_native_CHILD = "\nfrom pathlib import Path\nimport json,os,sys\nroot,journal=map(Path,sys.argv[1:3])\nsys.path.insert(0,str(root/'src'))\nfrom verifier.runtime import package_manifest_refresh as refresh\nmode=sys.argv[3]\nif mode=='crash-prepared':\n original=refresh._exclusive_or_equal\n def stop(path,raw):\n  original(path,raw)\n  if path.name=='prepared.json':os._exit(23)\n refresh._exclusive_or_equal=stop\nif mode=='crash-after':\n original=refresh.os.replace\n def stop(source,target):\n  original(source,target)\n  if Path(target)==root/'objects.vstd':os._exit(23)\n refresh.os.replace=stop\ntry:\n result=refresh.review_fixture_corpus_data_member(root,mode='check' if mode=='check' else 'auto',journal_root=journal)\nexcept (refresh.ManifestRefreshError,ValueError,OSError) as error:\n print(type(error).__name__+':'+str(error),file=sys.stderr);sys.exit(24)\nprint(json.dumps(result,sort_keys=True))\n"
_fixture_corpus_native_PREPARE_CHILD = "\nfrom pathlib import Path\nfrom copy import deepcopy\nimport json,sys\nroot=Path(sys.argv[1]);sys.path.insert(0,str(root/'src'))\nfrom verifier.runtime import package_source_profile_carry as carry\nfrom verifier.runtime import package_manifest_migration as migration\nfrom verifier.runtime import namespace_manifest,namespace_contracts,package_manifest,self_polish_estate,tier_zero_manifest\nfrom verifier.core.namespace import NamespaceObject\n\nimport os as _prepare_os\nimport stat as _prepare_stat\n\ndef _fixture_prepare_dirty_target(target, selected_input):\n # This temporary write is confined to the fresh disposable fixture. Its outer\n # finally removes that tree on every setup failure; it is not a publication.\n assert target.name == 'objects.vstd'\n assert type(selected_input) is bytes and 0 < len(selected_input) < 32 * 1024 * 1024\n root = target.parent.resolve(strict=True)\n assert target.parent == root\n opening = target.lstat()\n def ordinary(value):\n  return (_prepare_stat.S_ISREG(value.st_mode) and value.st_nlink == 1\n          and not getattr(value, 'st_file_attributes', 0) & 1024)\n def identity(value):\n  return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink)\n assert ordinary(opening) and opening.st_ino != 0\n flags = _prepare_os.O_RDWR | getattr(_prepare_os, 'O_BINARY', 0) | getattr(_prepare_os, 'O_NOFOLLOW', 0)\n descriptor = _prepare_os.open(target, flags)\n with _prepare_os.fdopen(descriptor, 'r+b') as stream:\n  opened = _prepare_os.fstat(stream.fileno())\n  assert ordinary(opened) and identity(opened) == identity(opening)\n  assert identity(target.lstat()) == identity(opening)\n  assert opened.st_size == len(selected_input) and stream.read() == selected_input\n  dirty = selected_input + b'\\n'\n  assert json.loads(dirty) == json.loads(selected_input)\n  status_before = self_polish_estate._run_git(root, 'status', '--porcelain=v2', '-z', '--untracked-files=all')\n  assert status_before == b'', 'Preparation requires the fresh committed fixture to be clean'\n  stream.seek(0)\n  assert stream.write(dirty) == len(dirty)\n  stream.truncate()\n  stream.flush()\n  stream.seek(0)\n  assert stream.read() == dirty\n  closing = target.lstat()\n  assert ordinary(closing) and identity(closing) == identity(opening)\n assert target.read_bytes() == dirty\n status_after = self_polish_estate._run_git(root, 'status', '--porcelain=v2', '-z', '--untracked-files=all')\n assert status_after and migration._source_refresh_status_bytes(status_after) == status_before\n\n\ndef _fixture_pending_baseline(profile, rows):\n carry.inspect_profile(profile, rows)\n pending={tuple(key) for key in carry._unpack(profile['pending'])} if profile['schema_version']==carry.SCHEMA else set()\n if any(key[1]!=carry._FIXTURE_MEMBER for key in pending):\n  return profile, None\n seed=('src/verifier/core/receipt.py','vstd-core-receipt-transaction','classifications','TRANSACTION')\n baseline=carry.baseline_profile(profile);recorded=carry._recorded(baseline)\n assert seed in recorded and seed in carry.expected_associations(rows), 'Synthetic pending seed must be recorded and active'\n assert seed[0] not in carry._FIXTURE_MEMBER_SOURCES and seed[1]!=carry._FIXTURE_MEMBER\n expanded={}\n for record in baseline['records']:\n  path,kind,identity,index=record.split('\\t')\n  bindings=json.loads(baseline['binding_sets'][int(index)])\n  if path==seed[0]:\n   selected=[binding for binding in bindings if binding['object_id']==seed[1]]\n   assert len(selected)==1 and selected[0][seed[2]].count(seed[3])==1\n   selected[0][seed[2]].remove(seed[3])\n   bindings=[binding for binding in bindings if binding['classifications'] or binding['obligations']]\n  expanded[path]=(kind,identity,bindings)\n sets={carry.value_digest(value[2]):carry.canonical_bytes(value[2]).decode() for value in expanded.values()}\n order=sorted(sets);indexes={key:index for index,key in enumerate(order)}\n result={key:deepcopy(value) for key,value in baseline.items() if key not in {'records','binding_sets','digest'}}\n result['binding_sets']=[sets[key] for key in order]\n result['records']=['\\t'.join((path,kind,identity,str(indexes[carry.value_digest(bindings)]))) for path,(kind,identity,bindings) in sorted(expanded.items())]\n result['digest']=carry.value_digest(result)\n carry.validate_profile(result)\n assert carry._recorded(result)==recorded-{seed}\n assert [record.split('\\t')[:3] for record in result['records']]==[record.split('\\t')[:3] for record in baseline['records']]\n return result, seed\n\ntarget=root/'objects.vstd';selected_input=target.read_bytes()\ndocument,rows,profile=carry._review_parts(selected_input)\nselected_recorded=carry._recorded(carry.baseline_profile(profile))\nselected_pending={tuple(key) for key in carry._unpack(profile['pending'])} if profile['schema_version']==carry.SCHEMA else set()\nprovenance={'selected_input_digest':carry._review_bytes_digest(selected_input),'selected_profile_digest':profile['digest'],\n 'selected_profile_schema':profile['schema_version'],'synthetic_withdrawal':None,'synthetic_predecessor_digest':None}\nbaseline,synthetic_seed=_fixture_pending_baseline(profile,rows)\nif synthetic_seed is not None:\n synthetic_document=deepcopy(document)\n synthetic_graph=next(row for row in synthetic_document['namespace']['objects'] if row['object_id']=='vstd-package-graph')\n synthetic_graph['payload']['source_semantic_profile']=carry.complete_profile_for_payload(synthetic_graph['payload'],baseline)\n update,=[item for item in synthetic_document['representation_updates'] if item['object_id']==synthetic_graph['object_id']]\n update['current_object_digest']=NamespaceObject.create(synthetic_graph['object_id'],synthetic_graph['kind'],synthetic_graph['payload'],synthetic_graph['operands']).digest\n package_manifest.validate_bridge(synthetic_document)\n synthetic_before=carry.canonical_bytes(synthetic_document)+b'\\n'\n adopted,state=carry.adopt_document(synthetic_before)\n document=json.loads(adopted);rows=namespace_manifest.normalize_manifest(document['namespace'])['objects']\n profile=next(row for row in rows if row['object_id']=='vstd-package-graph')['payload']['source_semantic_profile']\n assert profile['predecessor_digest']==carry._review_bytes_digest(synthetic_before)\n assert carry._recorded(carry.baseline_profile(profile))==selected_recorded-{synthetic_seed}\n assert {tuple(key) for key in carry._unpack(profile['pending'])}==selected_pending|{synthetic_seed}\n provenance.update(synthetic_withdrawal=list(synthetic_seed),synthetic_predecessor_digest=profile['predecessor_digest'])\nassert profile['schema_version']==carry.SCHEMA\noriginal=deepcopy(rows);owner=carry._FIXTURE_MEMBER;paths=set(carry._FIXTURE_MEMBER_SOURCES)\nfor row in rows:\n if row['object_id']!=owner:\n  assert all(ref['path'] not in paths for field in ('classification','obligations') for answer in row[field].values() for ref in answer['evidence'])\nbaseline=carry.baseline_profile(profile);old_recorded=carry._recorded(baseline)\npending={tuple(key) for key in carry._unpack(profile['pending'])}\nexpanded={}\nfor record in baseline['records']:\n path,kind,identity,index=record.split('\\t');bindings=json.loads(baseline['binding_sets'][int(index)])\n if path in paths:\n  assert all(binding['object_id']==owner for binding in bindings)\n  continue\n assert all(binding['object_id']!=owner for binding in bindings)\n expanded[path]=(kind,identity,bindings)\nassert all(key[1]==owner for key in pending if key[0] in paths)\nassert all(key[0] in paths for key in pending|old_recorded if key[1]==owner)\nsets={carry.value_digest(value[2]):carry.canonical_bytes(value[2]).decode() for value in expanded.values()}\norder=sorted(sets);indexes={key:index for index,key in enumerate(order)}\nbase={key:deepcopy(value) for key,value in baseline.items() if key not in {'records','binding_sets','digest'}}\nbase['binding_sets']=[sets[key] for key in order]\nbase['records']=['\\t'.join((path,kind,identity,str(indexes[carry.value_digest(bindings)]))) for path,(kind,identity,bindings) in sorted(expanded.items())]\nbase['digest']=carry.value_digest(base)\nassert carry._recorded(base)=={key for key in old_recorded if key[1]!=owner}\nnew_pending={key for key in pending if key[1]!=owner};assert new_pending\nnew_profile={key:deepcopy(value) for key,value in profile.items() if key!='digest'}\nnew_profile.update(recorded_profile=carry._pack(base),pending=carry._pack([list(key) for key in sorted(new_pending)]))\nnew_profile['digest']=carry.value_digest(new_profile)\nrows=[row for row in rows if row['object_id']!=owner]\ngraph=next(row for row in rows if row['object_id']=='vstd-package-graph')\ngraph['operands']['members']=[identifier for identifier in graph['operands']['members'] if identifier!=owner]\ngraph['payload']['source_semantic_profile']=new_profile\nregistry=namespace_contracts.namespace_registry(document['namespace'].get('extensions',[]))\ngraph['payload'].update(migration.derived_package_graph_commitments({row['object_id']:row for row in rows},registry,graph['object_id']))\nlive=tier_zero_manifest.source_content_coordinate(root)\ndocument['repository']={'remote':live['repository'],'revision':live['revision'],'source_root':'.'}\ndef write():\n namespace=namespace_manifest.normalize_manifest(document['namespace']);namespace['objects']=rows\n # The disposable predecessor excludes the fixture owner and its selected execution.\n if 'execution_checks' in namespace:\n  namespace['execution_checks']=[check for check in namespace['execution_checks'] if check['object_id']!=owner]\n document['namespace']=namespace_manifest.compact_manifest(namespace) if document['schema_version']==package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA else namespace\n updates=[item for item in document['representation_updates'] if item['object_id']==graph['object_id']];assert len(updates)==1\n updates[0]['current_object_digest']=NamespaceObject.create(graph['object_id'],graph['kind'],graph['payload'],graph['operands']).digest\n package_manifest.validate_bridge(document);carry.inspect_profile(new_profile,rows)\n target.write_bytes(carry.canonical_bytes(document)+b'\\n')\n_fixture_prepare_dirty_target(target, selected_input) # Only the ordinary target content edit is omitted from the coordinate.\ngraph['payload']['source_refresh_coordinate']=migration.source_refresh_coordinate(root)[0]\nwrite()\nassert graph['payload']['source_refresh_coordinate']==migration.source_refresh_coordinate(root)[0]\nassert all(row==next(old for old in original if old['object_id']==row['object_id']) for row in rows if row['object_id']!='vstd-package-graph')\n_,final_rows,final_profile=carry._review_parts(target.read_bytes())\nremoved={key for key in selected_recorded if key[1]==owner}|({synthetic_seed} if synthetic_seed is not None else set())\nassert carry._recorded(carry.baseline_profile(final_profile))==selected_recorded-removed\nassert {tuple(key) for key in carry._unpack(final_profile['pending'])}=={key for key in selected_pending if key[1]!=owner}|({synthetic_seed} if synthetic_seed is not None else set())\nassert carry.inspect_profile(final_profile,final_rows)['pending_association_count']>0\nprint(json.dumps({'status':'SYNTHETIC_PROTOCOL_INPUT','historical_root_preimage':'NOT_CLAIMED','fixture_profile_provenance':provenance}))\n"

# Keep the product lifetime/stream owner; this adapter adds no-window launch only.
def _fixture_corpus_native_tree_factory():
    owner = _fixture_corpus_native_owned_process
    if _fixture_corpus_native_os.name != 'nt':
        return owner.PosixOwnedTree
    original = owner.WindowsOwnedTree.launch
    private_globals = dict(original.__globals__)
    private_globals['_CREATE_SUSPENDED'] |= _fixture_corpus_native_subprocess.CREATE_NO_WINDOW
    hidden_launch = _fixture_corpus_native_FunctionType(
        original.__code__, private_globals, original.__name__, original.__defaults__, original.__closure__)
    class _FixtureCorpusNativeHiddenTree(owner.WindowsOwnedTree):
        launch = hidden_launch

    return _FixtureCorpusNativeHiddenTree


# The owned child has no console. Direct subprocess children, including Git,
# also get no-window creation without changing any product module on disk.
_fixture_corpus_native_HIDDEN_CHILD = """
import os as _fixture_os, subprocess as _fixture_subprocess
if _fixture_os.name == 'nt':
 class _FixtureHiddenPopen(_fixture_subprocess.Popen):
  def __init__(self, *args, **kwargs):
   kwargs['creationflags'] = kwargs.get('creationflags', 0) | _fixture_subprocess.CREATE_NO_WINDOW
   super().__init__(*args, **kwargs)
 _fixture_subprocess.Popen = _FixtureHiddenPopen
"""


def _fixture_corpus_native_native(root, journal, mode, deadline):
    owner = _fixture_corpus_native_owned_process
    arguments = [_fixture_corpus_native_sys.executable, '-I', '-B', '-c',
                 _fixture_corpus_native_HIDDEN_CHILD + _fixture_corpus_native_CHILD,
                 str(root), str(journal), mode]
    timeout = min(_fixture_corpus_native_OPERATION_SECONDS, _fixture_corpus_native_remaining(deadline))
    try:
        result = owner.run_owned_process(
            arguments, cwd=_fixture_corpus_native_Path.cwd(),
            environment=_fixture_corpus_native_os.environ.copy(), stdin=b'',
            timeout_seconds=timeout, stdout_limit=2 * 1024 * 1024, stderr_limit=2 * 1024 * 1024,
            tree_factory=_fixture_corpus_native_tree_factory())
    except owner.OwnedProcessAbort as interrupted:
        # Preserve interruption type and the owner's explicit cleanup evidence.
        interrupted.cause.owned_process_result = interrupted.result
        raise interrupted.cause from interrupted
    assert result.cleanup == owner.CLEANUP_CONFIRMED, (
        'Native fixture owned-tree cleanup not confirmed', result.status, result.cleanup)
    if result.status == owner.STATUS_TIMEOUT:
        raise _fixture_corpus_native_subprocess.TimeoutExpired(
            arguments, timeout, output=result.stdout, stderr=result.stderr)
    assert result.status == owner.STATUS_EXITED and result.streams_complete, (
        'Native fixture output incomplete', result.status,
        result.stdout_overflowed, result.stderr_overflowed)
    assert result.returncode is not None
    # Match subprocess text mode, including strict decoding and newline handling.
    def text(raw):
        with _fixture_corpus_native_io.TextIOWrapper(_fixture_corpus_native_io.BytesIO(raw)) as stream:
            return stream.read()
    return _fixture_corpus_native_subprocess.CompletedProcess(
        arguments, result.returncode, text(result.stdout), text(result.stderr))

def _fixture_corpus_native_remaining(deadline):
    remaining = deadline - _fixture_corpus_native_time.monotonic()
    assert remaining > 0, 'Native test exhausted its fixture envelope (60 seconds reserved for cleanup)'
    return remaining

def _fixture_corpus_native_files(root, deadline):
    result = {}
    for path in root.rglob('*'):
        _fixture_corpus_native_remaining(deadline)
        relative = path.relative_to(root)
        if path.is_file() and '.git' not in relative.parts and (relative.as_posix() != 'objects.vstd'):
            result[relative.as_posix()] = _fixture_corpus_native_hashlib.sha256(path.read_bytes()).hexdigest()
    return result

def _fixture_corpus_native_associations(raw):
    document = _fixture_corpus_native_json.loads(raw)
    graph = next((row for row in document['namespace']['objects'] if row['object_id'] == 'vstd-package-graph'))
    profile = graph['payload']['source_semantic_profile']
    baseline = _fixture_corpus_native_json.loads(_fixture_corpus_native_zlib.decompress(_fixture_corpus_native_base64.b85decode(profile['recorded_profile'])))
    pending = {tuple(row) for row in _fixture_corpus_native_json.loads(_fixture_corpus_native_zlib.decompress(_fixture_corpus_native_base64.b85decode(profile['pending'])))}
    recorded = set()
    for record in baseline['records']:
        path, _, _, index = record.split('\t')
        for binding in _fixture_corpus_native_json.loads(baseline['binding_sets'][int(index)]):
            for scope in ('classifications', 'obligations'):
                recorded.update(((path, binding['object_id'], scope, name) for name in binding[scope]))
    return (recorded, pending)

def _fixture_corpus_native_remove_owned_tree(resolved):
    """Retry only a read-only regular file inside the already checked fixture root."""
    def remove_readonly(function, name, error_info):
        error = error_info[1]
        if function is not _fixture_corpus_native_os.unlink or not isinstance(error, PermissionError):
            raise error
        path = _fixture_corpus_native_Path(name)
        assert path.resolve(strict=True).is_relative_to(resolved)
        for component in (path, *path.parents):
            if component == resolved:
                break
            metadata = component.lstat()
            assert not _fixture_corpus_native_stat.S_ISLNK(metadata.st_mode)
            assert not getattr(metadata, 'st_file_attributes', 0) & 1024
        metadata = path.lstat()
        assert _fixture_corpus_native_stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
        assert not metadata.st_mode & _fixture_corpus_native_stat.S_IWRITE
        _fixture_corpus_native_os.chmod(path, metadata.st_mode | _fixture_corpus_native_stat.S_IWRITE)
        function(path)
    _fixture_corpus_native_shutil.rmtree(resolved, onerror=remove_readonly)


def test_fixture_corpus_native_cleanup_removes_readonly_git_object(tmp_path):
    root = tmp_path / 'subject'
    obj = root / '.git' / 'objects' / '00' / 'fixture-object'
    obj.parent.mkdir(parents=True)
    obj.write_bytes(b'fixture-owned Git object')
    obj.chmod(_fixture_corpus_native_stat.S_IREAD)
    _fixture_corpus_native_remove_owned_tree(root.resolve(strict=True))
    assert not root.exists()


@_fixture_corpus_native_pytest.mark.parametrize('boundary', ['outside', 'hardlink', 'directory', 'writable'])
def test_fixture_corpus_native_cleanup_refuses_unsafe_retry(tmp_path, monkeypatch, boundary):
    root = tmp_path / 'subject'
    root.mkdir()
    outside = tmp_path / 'outside'
    outside.write_bytes(b'preserved')
    path = outside
    if boundary == 'hardlink':
        path = root / 'alias'
        _fixture_corpus_native_os.link(outside, path)
    elif boundary == 'directory':
        path = root / 'directory'
        path.mkdir()
    elif boundary == 'writable':
        path = root / 'writable'
        path.write_bytes(b'preserved writable file')
    held = outside.read_bytes(), outside.stat().st_mode
    def rejected_remove(target, *, onerror):
        assert target == root.resolve(strict=True)
        error = PermissionError('fixture refusal')
        onerror(_fixture_corpus_native_os.unlink, str(path), (PermissionError, error, None))
    monkeypatch.setattr(_fixture_corpus_native_shutil, 'rmtree', rejected_remove)
    with _fixture_corpus_native_pytest.raises(AssertionError):
        _fixture_corpus_native_remove_owned_tree(root.resolve(strict=True))
    assert (outside.read_bytes(), outside.stat().st_mode) == held
    assert path.exists()


def _fixture_corpus_native_copy_selected_source(selected_checkout, root, names, copy_deadline):
    """Reuse mkdir only within this fresh fixture; recheck each direct parent."""
    parents = {}
    for name in names:
        assert _fixture_corpus_native_time.monotonic() <= copy_deadline, 'Source copy exceeds remaining test envelope'
        target = root / name
        parent = target.parent
        if parent not in parents:
            parent.mkdir(parents=True, exist_ok=True)
        metadata = parent.lstat()
        assert _fixture_corpus_native_stat.S_ISDIR(metadata.st_mode)
        assert not getattr(metadata, 'st_file_attributes', 0) & 1024
        identity = (metadata.st_dev, metadata.st_ino)
        if parent in parents:
            assert parents[parent] == identity, 'Fixture copy parent identity changed'
        else:
            parents[parent] = identity
        try:
            target.lstat()
        except FileNotFoundError:
            pass
        else:
            raise AssertionError('Fixture copy target already exists')
        _fixture_corpus_native_shutil.copy2(selected_checkout / name, target)


_fixture_corpus_native_GIT_ORIGIN = "https://github.com/TimeLordRaps/verifier.git"


def _fixture_corpus_native_git_environment():
    """Keep the fixture's configured filters and isolate Git's process-local redirects."""
    return {
        name: value for name, value in _fixture_corpus_native_os.environ.items()
        if not name.upper().startswith("GIT_")
    }


def _fixture_corpus_native_packed_git_add(root, names, git, deadline):
    """Pack bounded raw candidates. Git still selects, filters and stages the files."""
    git_dir = root / ".git"
    assert git_dir.resolve(strict=True) == git_dir and git_dir.is_dir()
    assert not getattr(git_dir.lstat(), "st_file_attributes", 0) & 1024
    object_dir = git_dir / "objects"
    assert object_dir.resolve(strict=True) == object_dir and object_dir.is_dir()
    assert not getattr(object_dir.lstat(), "st_file_attributes", 0) & 1024
    assert not (object_dir / "info" / "alternates").exists()
    assert not (git_dir / "index").exists()
    assert git(root, "config", "--local", "--get", "remote.origin.url", stage_deadline=deadline).strip() == (
        _fixture_corpus_native_GIT_ORIGIN.encode("ascii")
    )

    assert 0 < len(names) <= 20_000 and len(set(names)) == len(names)
    stream = bytearray(b"feature done\n")
    seen, observed = set(), {}
    remaining_bytes = _fixture_corpus_native_SOURCE_BYTE_CAP
    opening_deadline = min(deadline, _fixture_corpus_native_time.monotonic()
                           + _fixture_corpus_native_PACK_INVENTORY_SECONDS)
    for name in names:
        _fixture_corpus_native_remaining(opening_deadline)
        path = root / name
        raw, identity = _fixture_corpus_native_git_blob(root, path, remaining_bytes)
        remaining_bytes -= len(raw)
        digest = _fixture_corpus_native_hashlib.sha256(raw).digest()
        observed[path] = (identity, digest)
        if digest not in seen:
            seen.add(digest)
            stream.extend(b"blob\ndata " + str(len(raw)).encode("ascii") + b"\n")
            stream.extend(raw)
            stream.extend(b"\n")
    _fixture_corpus_native_remaining(opening_deadline)
    stream.extend(b"done\n")
    git(root, "-c", "pack.compression=1", "-c", "fastimport.unpackLimit=1",
        "fast-import", "--quiet", "--depth=0", "--done", input_bytes=stream, stage_deadline=deadline)
    del stream
    assert not (git_dir / "index").exists()
    git(root, "-c", "core.compression=0", "add", "--all", "--force", stage_deadline=deadline)

    records = git(root, "ls-files", "--stage", "-z", stage_deadline=deadline).split(b"\x00")
    assert records.pop() == b""
    indexed = []
    for entry in records:
        header, path = entry.split(b"\t", 1)
        mode, _, stage = header.split(b" ")
        assert mode in (b"100644", b"100755") and stage == b"0"
        indexed.append(path.decode("utf-8"))
    assert sorted(indexed) == names
    closing_deadline = min(deadline, _fixture_corpus_native_time.monotonic()
                           + _fixture_corpus_native_PACK_INVENTORY_SECONDS)
    for path, (identity, digest) in observed.items():
        _fixture_corpus_native_remaining(closing_deadline)
        current, current_identity = _fixture_corpus_native_git_blob(root, path, identity[3])
        assert current_identity == identity and _fixture_corpus_native_hashlib.sha256(current).digest() == digest
    _fixture_corpus_native_remaining(closing_deadline)


def _fixture_corpus_native_git_blob(root, path, limit):
    """Read one ordinary fixture file and bind its opened handle to the path."""
    assert path.is_relative_to(root) and path.resolve(strict=True) == path
    for component in (path, *path.parents):
        if component == root:
            break
        assert not getattr(component.lstat(), "st_file_attributes", 0) & 1024

    def identity(item):
        assert _fixture_corpus_native_stat.S_ISREG(item.st_mode)
        assert item.st_ino and item.st_nlink == 1
        return (item.st_dev, item.st_ino, item.st_mode, item.st_size, item.st_mtime_ns)

    expected = identity(path.lstat())
    assert 0 <= expected[3] <= limit
    flags = _fixture_corpus_native_os.O_RDONLY | getattr(_fixture_corpus_native_os, "O_BINARY", 0)
    flags |= getattr(_fixture_corpus_native_os, "O_NOFOLLOW", 0)
    descriptor = _fixture_corpus_native_os.open(path, flags)
    with _fixture_corpus_native_os.fdopen(descriptor, "rb") as source:
        opened = _fixture_corpus_native_os.fstat(source.fileno())
        assert identity(opened) == expected
        raw = source.read(expected[3] + 1)
        closed = _fixture_corpus_native_os.fstat(source.fileno())
    assert identity(closed) == expected == identity(path.lstat())
    assert opened.st_ctime_ns == closed.st_ctime_ns and len(raw) == expected[3]
    return raw, expected


@_fixture_corpus_native_pytest.fixture
def _fixture_corpus_native_native_subject(tmp_path, historical_source_review_ledger):
    deadline = _fixture_corpus_native_time.monotonic() + (_fixture_corpus_native_CASE_SECONDS - _fixture_corpus_native_CLEANUP_RESERVE_SECONDS)
    selected_checkout = _fixture_corpus_native_Path(__file__).resolve().parents[1]
    flags = _fixture_corpus_native_subprocess.CREATE_NO_WINDOW if _fixture_corpus_native_os.name == 'nt' else 0

    fixture_git_environment = _fixture_corpus_native_git_environment()
    fixture_git = _fixture_corpus_native_shutil.which('git', path=fixture_git_environment.get('PATH'))
    assert fixture_git is not None and _fixture_corpus_native_Path(fixture_git).is_absolute()

    def git(cwd, *args, input_bytes=None, stage_deadline=deadline):
        result = _fixture_corpus_native_subprocess.run([fixture_git, *(['-c', 'core.longpaths=true'] if _fixture_corpus_native_os.name == 'nt' else []), *args], cwd=cwd, env=fixture_git_environment, input=input_bytes, capture_output=True, timeout=min(30, _fixture_corpus_native_remaining(stage_deadline)), creationflags=flags)
        assert result.returncode == 0, result.stderr.decode(errors='replace')
        return result.stdout
    selected = git(selected_checkout, 'ls-files', '--cached', '--others', '--exclude-standard', '-z')
    names = sorted(set((name.decode('utf-8') for name in selected.split(b'\x00') if name)))
    count = size = 0
    started = _fixture_corpus_native_time.monotonic()
    for name in names:
        path = selected_checkout / name
        assert path.resolve(strict=True).is_relative_to(selected_checkout) and '.git' not in _fixture_corpus_native_Path(name).parts
        for component in (path, *path.parents):
            if component == selected_checkout:
                break
            metadata = component.lstat()
            assert not _fixture_corpus_native_stat.S_ISLNK(metadata.st_mode) and (not getattr(metadata, 'st_file_attributes', 0) & 1024)
        assert path.is_file()
        count += 1
        size += path.stat().st_size
        assert count <= 20000 and size <= _fixture_corpus_native_SOURCE_BYTE_CAP, 'Selected source exceeds bounded fixture copy'
        assert _fixture_corpus_native_time.monotonic() - started <= 30, 'Source inventory exceeds30second bound'
        _fixture_corpus_native_remaining(deadline)
    root = tmp_path / 'subject'
    journal = tmp_path / 'journal'
    copy_deadline = min(deadline, _fixture_corpus_native_time.monotonic() + 30)
    try:
        root.mkdir()
        _fixture_corpus_native_copy_selected_source(selected_checkout, root, names, copy_deadline)
        # The historical carry checker selects its original ledger and provenance bytes.
        # Restore those inputs only in this independently copied, disposable checkout.
        (root / "reasons.vstd").write_bytes(historical_source_review_ledger)
        provenance = root / "tests/fixtures/packaging_current_owner_review/provenance.json"
        historic = provenance.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        assert _fixture_corpus_native_hashlib.sha256(historic).hexdigest() == (
            "6c147693b0b5fa3ddacf21f849f572d3cbcc6934dd545133b6a66665c6070050"
        )
        provenance.write_bytes(historic)
        git(root, 'init', '--quiet')
        git(root, 'remote', 'add', 'origin', 'https://github.com/TimeLordRaps/verifier.git')
        if _fixture_corpus_native_os.name == 'nt':
            # Git retains its individual timeout after the source inventory pass.
            _fixture_corpus_native_packed_git_add(root, names, git, deadline)
        else:
            git(root, '-c', 'core.compression=0', 'add', '--all', '--force')
        git(root, '-c', 'user.name=VSTD Protocol Fixture', '-c', 'user.email=fixture' + '@' + 'example.invalid', '-c', 'core.hooksPath=.no-fixture-hooks', '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Synthetic protocol fixture')
        prepared = _fixture_corpus_native_subprocess.run([_fixture_corpus_native_sys.executable, '-I', '-B', '-c', _fixture_corpus_native_PREPARE_CHILD, str(root)], capture_output=True, text=True, timeout=min(_fixture_corpus_native_PREPARE_SECONDS, _fixture_corpus_native_remaining(deadline)), creationflags=flags)
        assert prepared.returncode == 0, prepared.stdout + prepared.stderr
        assert _fixture_corpus_native_json.loads(prepared.stdout)['historical_root_preimage'] == 'NOT_CLAIMED'
        before = (root / 'objects.vstd').read_bytes()
        assert _fixture_corpus_native_OWNER not in {row['object_id'] for row in _fixture_corpus_native_json.loads(before)['namespace']['objects']}
        yield (root, before, journal, deadline)
    finally:
        for target in (root, journal):
            if target.exists():
                resolved = target.resolve(strict=True)
                assert resolved.parent == tmp_path.resolve(strict=True) and resolved != selected_checkout
                assert not target.is_symlink() and (not getattr(target.lstat(), 'st_file_attributes', 0) & 1024)
                _fixture_corpus_native_remove_owned_tree(resolved)

def _fixture_corpus_native_result(process):
    assert process.returncode == 0, process.stdout + process.stderr
    return _fixture_corpus_native_json.loads(process.stdout)

def _fixture_corpus_native_assert_scope(before, after):
    left, right = (_fixture_corpus_native_json.loads(before), _fixture_corpus_native_json.loads(after))
    old = {row['object_id']: row for row in left['namespace']['objects']}
    new = {row['object_id']: row for row in right['namespace']['objects']}
    assert set(new) == set(old) | {_fixture_corpus_native_OWNER}
    assert all((new[key] == row for key, row in old.items() if key != 'vstd-package-graph'))
    assert new[_fixture_corpus_native_OWNER]['kind'] == 'DATA' and new[_fixture_corpus_native_OWNER]['specializations'] == []
    assert new['vstd-package-graph']['operands']['members'] == old['vstd-package-graph']['operands']['members'] + [_fixture_corpus_native_OWNER]
    before_recorded, before_pending = _fixture_corpus_native_associations(before)
    after_recorded, after_pending = _fixture_corpus_native_associations(after)
    assert before_recorded == after_recorded
    assert before_pending < after_pending
    assert all((key[1] == _fixture_corpus_native_OWNER for key in after_pending - before_pending))
    assert not any((key[1] == _fixture_corpus_native_OWNER for key in after_recorded))

@_fixture_corpus_native_pytest.mark.timeout(_fixture_corpus_native_CASE_SECONDS)
def test_fixture_corpus_native_native_check_apply_repeat_noop_preserves_unknown(_fixture_corpus_native_native_subject):
    root, before, journal, deadline = _fixture_corpus_native_native_subject
    held = _fixture_corpus_native_files(root, deadline)
    check = _fixture_corpus_native_result(_fixture_corpus_native_native(root, journal, 'check', deadline))
    assert (root / 'objects.vstd').read_bytes() == before and (not journal.exists())
    applied = _fixture_corpus_native_result(_fixture_corpus_native_native(root, journal, 'auto', deadline))
    after = (root / 'objects.vstd').read_bytes()
    _fixture_corpus_native_assert_scope(before, after)
    repeated = _fixture_corpus_native_result(_fixture_corpus_native_native(root, journal, 'auto', deadline))
    assert check['review_digest'] == applied['review_digest'] == repeated['review_digest']
    assert applied['manifest_write_status'] == 'WRITTEN'
    assert repeated['manifest_write_status'] == 'NOT_WRITTEN'
    assert repeated['transition_preservation'] == 'NOT_CLAIMED'
    assert repeated['current_member_scope'] == 'CURRENT_SCOPED_NOOP'
    assert all((item['status'] == 'UNKNOWN' and item['promoted_association_count'] == 0 for item in (check, applied, repeated)))
    assert (root / 'objects.vstd').read_bytes() == after and _fixture_corpus_native_files(root, deadline) == held
    assert len(list(journal.rglob('committed.json'))) == 1 and (not list(journal.rglob('active.lock')))

@_fixture_corpus_native_pytest.mark.parametrize('boundary', ['prepared', 'after'])
@_fixture_corpus_native_pytest.mark.timeout(_fixture_corpus_native_CASE_SECONDS)
def test_fixture_corpus_native_native_real_crash_recovery_then_repeat(_fixture_corpus_native_native_subject, boundary):
    root, before, journal, deadline = _fixture_corpus_native_native_subject
    held = _fixture_corpus_native_files(root, deadline)
    initial = _fixture_corpus_native_native(root, journal, 'crash-' + boundary, deadline)
    assert initial.returncode == 23, initial.stdout + initial.stderr
    assert len(list(journal.rglob('prepared.json'))) == 1
    after_crash = (root / 'objects.vstd').read_bytes()
    assert (after_crash == before) is (boundary == 'prepared')
    recovered = _fixture_corpus_native_result(_fixture_corpus_native_native(root, journal, 'auto', deadline))
    after = (root / 'objects.vstd').read_bytes()
    _fixture_corpus_native_assert_scope(before, after)
    if boundary == 'after':
        assert after == after_crash
        assert recovered['manifest_write_status'] == 'RECOVERED_PRIOR_WRITE'
        assert recovered['transition_preservation'] == 'CHECKED_AGAINST_DURABLE_BACKUP'
    else:
        assert recovered['manifest_write_status'] == 'WRITTEN'
    repeat = _fixture_corpus_native_result(_fixture_corpus_native_native(root, journal, 'auto', deadline))
    assert repeat['manifest_write_status'] == 'NOT_WRITTEN'
    assert recovered['review_digest'] == repeat['review_digest']
    assert _fixture_corpus_native_files(root, deadline) == held and (not list(journal.rglob('active.lock')))
    assert len(list(journal.rglob('committed.json'))) == 1

@_fixture_corpus_native_pytest.mark.parametrize('changed', ['source', 'ledger', 'neither-target'])
@_fixture_corpus_native_pytest.mark.timeout(_fixture_corpus_native_CASE_SECONDS)
def test_fixture_corpus_native_native_after_replace_drift_refuses_without_rewrite(_fixture_corpus_native_native_subject, changed):
    root, _, journal, deadline = _fixture_corpus_native_native_subject
    initial = _fixture_corpus_native_native(root, journal, 'crash-after', deadline)
    assert initial.returncode == 23, initial.stdout + initial.stderr
    if changed == 'neither-target':
        path = root / 'objects.vstd'
        document = _fixture_corpus_native_json.loads(path.read_bytes())
        document['claim_boundary'] += ' Unreviewed third state.'
        path.write_bytes((_fixture_corpus_native_json.dumps(document, separators=(',', ':'), sort_keys=True) + '\n').encode())
    else:
        path = root / (_fixture_corpus_native_SOURCE if changed == 'source' else 'reasons.vstd')
        path.write_bytes(path.read_bytes() + b'\n# unreviewed fixture drift\n')
    held = (root / 'objects.vstd').read_bytes()
    refused = _fixture_corpus_native_native(root, journal, 'auto', deadline)
    assert refused.returncode == 24, refused.stdout + refused.stderr
    assert (root / 'objects.vstd').read_bytes() == held
    assert list(journal.rglob('active.lock')) and (not list(journal.rglob('committed.json')))


# FINBOT is the registered financial-automation kind. These finite checks keep
# reference freshness distinct from financial-role truth and fulfillment.
def _finbot_retention_synthetic_inputs(*, changed_reference=False):
    """Pure consistency inputs; the owner callbacks are not physical evidence."""
    from verifier.runtime import namespace_classification, namespace_consequences

    registry = namespace_contracts.namespace_registry()
    registered = {
        item["id"]: item
        for item in namespace_contracts.requirements_for(registry, tuple(registry))
    }
    rows, demands, files, current, prior, identities, owned = [], {}, {}, {}, {}, {}, {}
    expected = set()
    for owner, count in carry.OWNERS.items():
        refs = []
        owned[owner] = set()
        for index in range(count):
            path = f"src/{owner}/{index}.py"
            raw = b"VALUE = 1\n# current\n"
            old = b"VALUE = 1\n# prior\n" if changed_reference and owner == "vstd-hardware" and index == 0 else raw
            current[path], prior[path] = raw, old
            identity = carry.semantic_identity(path, raw)
            identities[path] = identity["semantic_kind"], identity["semantic_sha256"]
            files[path] = identity["source_sha256"]
            owned[owner].add(path)
            refs.append({"path": path, "sha256": carry.byte_digest(old)})
            expected.add((path, owner, "classifications", "FINBOT"))
        obligations = {
            key: {
                "reason": "Retained demand; fulfillment NOT_ESTABLISHED.",
                "evidence": [],
                "declaration": {field: "NOT_ESTABLISHED" for field in registered[key]["declaration_fields"]},
            }
            for key in carry.COMPILED
        }
        obligations["OBJECT-0.1"] = {"reason": "Unrelated demand stays required.", "evidence": [], "declaration": {"answer": "NOT_ESTABLISHED"}}
        rows.append({
            "object_id": owner, "kind": "OBJECT", "payload": {"unrelated": "preserved"},
            "operands": {}, "surfaces": ["file:" + path for path in sorted(owned[owner])],
            "classification": {"FINBOT": {"status": "APPLIES", "reason": namespace_consequences.compiled_role_reason(owner, "FINBOT"), "evidence": refs}},
            "obligations": obligations,
        })
        for key in carry.AUTHORED:
            demands[(owner, key)] = {
                "object_id": owner, "coordinate": key, "decision": "REQUIRED", "evidence": ["objects.vstd"],
                "reason": "Required by objects.vstd; no checker PASS is claimed.", "reason_id": "synthetic-" + owner + "-" + key,
            }

    def owner_paths(owner, row):
        return set(owned[owner])

    def source_proof(owner, path, old_digest):
        return carry.reference_proof_from_bytes(path, old_digest, current[path], prior[path], identities[path])

    inputs = (rows, expected, registered, {}, demands, files, owner_paths, source_proof)
    callbacks = {"binding_status": namespace_classification.binding_status, "is_compiled_role_decision": namespace_consequences.is_compiled_role_decision}
    unrelated = ("unrelated.py", "other-owner", "obligations", "OBJECT-0.1")
    binding_sets = ["[]", json.dumps([{"object_id": "other-owner", "classifications": [], "obligations": ["OBJECT-0.1"]}], sort_keys=True, separators=(",", ":"))]
    records = ["\t".join((path, *identities[path], "0")) for path in sorted(current)]
    records.append("\t".join(("unrelated.py", "byte-exact", "sha256:" + "f" * 64, "1")))
    baseline = {"schema_version": "verifier-source-semantic-review-profile-1", "binding_sets": binding_sets, "records": records, "reason": "Synthetic consistency fixture, not capture authority."}
    baseline["digest"] = carry.digest(baseline)
    return inputs, callbacks, baseline, expected | {unrelated}


@pytest.mark.parametrize("changed_reference", [False, True])
def test_finbot_retention_actual_module_preserves_exact_reference_and_demand_partition(changed_reference):
    expected_origin = Path(migration.__file__).resolve().with_name("package_source_profile_carry.py")
    assert Path(carry.__file__).resolve() == expected_origin
    assert carry.__spec__ is not None
    assert Path(carry.__spec__.origin).resolve() == expected_origin
    for operation in (carry.capture_finbot_retention_dependency_review, carry.finbot_retention_reference_document, carry.require_finbot_retention_reference_transition):
        assert operation.__module__ == carry.__name__
        assert Path(operation.__code__.co_filename).resolve() == expected_origin
    inputs, callbacks, baseline, expected = _finbot_retention_synthetic_inputs(changed_reference=changed_reference)
    before = deepcopy(inputs[0])
    demands_before = deepcopy(inputs[4])
    checked = carry.check_answers(*inputs, **callbacks)
    after, state = carry.propose_rows(inputs[0], checked)
    assert checked["compiled_tier_zero_obligations"] == 15
    assert checked["authored_required_obligations"] == 45
    assert len(checked["coordinates"]) == 96
    assert checked["semantic_applicability"] == checked["financial_role"] == checked["graph_prose_truth"] == "UNKNOWN"
    assert checked["fulfillment"] == checked["publication_authority"] == "NOT_ESTABLISHED"
    assert state["rebound_reference_count"] == int(changed_reference)
    assert state["promoted_association_count"] == 0
    assert inputs[0] == before
    assert inputs[4] == demands_before
    restored = deepcopy(after)
    for row, original in zip(restored, before):
        assert row["obligations"] == original["obligations"]
        assert row["classification"]["FINBOT"]["status"] == original["classification"]["FINBOT"]["status"]
        assert row["classification"]["FINBOT"]["reason"] == original["classification"]["FINBOT"]["reason"]
        row["classification"]["FINBOT"]["evidence"] = deepcopy(original["classification"]["FINBOT"]["evidence"])
    assert restored == before
    reviewed, residual, count = carry.propose_profile(baseline, set(inputs[1]), expected, checked)
    assert count == 96 and residual == set()
    assert carry.profile_associations(reviewed) == expected
    assert carry.propose_profile(reviewed, set(), expected, checked) == (reviewed, set(), 0)
    # This result is an out-of-place consistency proposal, not native capture.
    with pytest.raises(ValueError, match="^FINITE_ACTUAL_CAPTURE_REQUIRED$"):
        carry.finbot_retention_reference_document(b"{}", None)


@pytest.mark.parametrize("field,value", [
    ("semantic_applicability", "PROVED"), ("financial_role", "PROVED"), ("graph_prose_truth", "PROVED"),
    ("fulfillment", "PASS"), ("publication_authority", "PASS"),
    ("compiled_tier_zero_obligations", 45), ("authored_required_obligations", 15),
])
def test_finbot_retention_rehashed_claims_cannot_raise_the_typed_ceiling(field, value):
    inputs, callbacks, baseline, expected = _finbot_retention_synthetic_inputs()
    checked = carry.check_answers(*inputs, **callbacks)
    checked[field] = value
    checked["consistency_digest"] = carry.digest({key: item for key, item in checked.items() if key != "consistency_digest"})
    with pytest.raises(ValueError, match="^FINITE_CLAIM_CEILING_DIFFERS$"):
        carry.propose_rows(inputs[0], checked)
    with pytest.raises(ValueError, match="^FINITE_CLAIM_CEILING_DIFFERS$"):
        carry.propose_profile(baseline, set(inputs[1]), expected, checked)


@pytest.mark.parametrize("change,code", [
    ("owner", "FINITE_FIVE_OWNERS_REQUIRED"),
    ("association", "FINITE_EXACT_96_ASSOCIATIONS_REQUIRED"),
    ("ledger-demand", "FINITE_NINE_AUTHORED_DEMANDS_REQUIRED"),
    ("compiler-marker", "FINITE_EXACT_COMPILER_MARKER_REQUIRED"),
    ("owner-evidence", "FINITE_CURRENT_COMPLETE_OWNER_REQUIRED"),
    ("reference-evidence", "FINITE_CURRENT_SOURCE_PROOF_REQUIRED"),
])
def test_finbot_retention_incomplete_current_evidence_refuses(change, code):
    inputs, callbacks, _, _ = _finbot_retention_synthetic_inputs()
    inputs = list(inputs)
    if change == "owner":
        inputs[0].pop()
    elif change == "association":
        inputs[1].remove(sorted(inputs[1])[0])
    elif change == "ledger-demand":
        del inputs[4][sorted(inputs[4])[0]]
    elif change == "compiler-marker":
        inputs[0][0]["classification"]["FINBOT"]["reason"] += " Financial role proved."
    elif change == "owner-evidence":
        inputs[6] = lambda owner, row: None
    else:
        inputs[7] = lambda owner, path, old: None
    with pytest.raises(ValueError, match="^" + code + "$"):
        carry.check_answers(*inputs, **callbacks)


def test_finbot_retention_configuration_change_requires_new_semantic_review():
    old = b'[project]\nname = "fixture"\nversion = "1"\n'
    current = b'[project]\nname = "fixture"\nversion = "2"\n'
    old_digest = carry.byte_digest(old)
    retained = ("byte-exact", old_digest)
    exact = carry.reference_proof_from_bytes("pyproject.toml", old_digest, old, None, retained)
    assert exact["source_sha256"] == old_digest
    with pytest.raises(ValueError, match="^FINITE_SEMANTIC_REVIEW_REQUIRED$"):
        carry.reference_proof_from_bytes("pyproject.toml", old_digest, current, old, retained)
    with pytest.raises(ValueError, match="^FINITE_PRIOR_SOURCE_REQUIRED$"):
        carry.reference_proof_from_bytes("pyproject.toml", old_digest, current, None, retained)
    with pytest.raises(ValueError, match="^FINITE_PRIOR_BYTES_DIFFER$"):
        carry.reference_proof_from_bytes("pyproject.toml", old_digest, current, current, retained)


def test_finbot_retention_native_capture_refuses_unavailable_census_without_writes(tmp_path):
    root, before = _demand_fixture(tmp_path)
    reasons = (root / "reasons.vstd").read_bytes()
    # Unlike test_demand_ unit tests, this path never substitutes the census.
    assert migration._capture_source_inventory(root)["unavailable"] is not None
    with pytest.raises(ValueError, match="^SOURCE_REVIEW_SOURCE_CENSUS_UNAVAILABLE$"):
        carry.capture_finbot_retention_dependency_review(root, before)
    assert (root / "objects.vstd").read_bytes() == before
    assert (root / "reasons.vstd").read_bytes() == reasons


@pytest.mark.parametrize("change,code", [
    ("origin", "SOURCE_REVIEW_PROVIDER_ORIGIN_DIFFERS"),
    ("preimage", "FINITE_ROOT_PREIMAGE_DIFFERS"),
])
def test_finbot_retention_native_capture_rejects_origin_or_preimage_change(tmp_path, monkeypatch, change, code):
    root, before = _demand_fixture(tmp_path)
    if change == "origin":
        monkeypatch.setattr(carry, "__file__", str(tmp_path / "off-package" / "package_source_profile_carry.py"))
        supplied = before
    else:
        supplied = before + b" "
    with pytest.raises(ValueError, match="^" + code + "$"):
        carry.capture_finbot_retention_dependency_review(root, supplied)
    assert (root / "objects.vstd").read_bytes() == before


def test_finbot_retention_transition_requires_fresh_capture_before_candidate_acceptance(tmp_path):
    root, before = _demand_fixture(tmp_path)
    assert migration._capture_source_inventory(root)["unavailable"] is not None
    with pytest.raises(ValueError, match="^SOURCE_REVIEW_SOURCE_CENSUS_UNAVAILABLE$"):
        carry.require_finbot_retention_reference_transition(
            root, before, before, expected_review_digest="sha256:" + "0" * 64)
    assert (root / "objects.vstd").read_bytes() == before



@pytest.mark.parametrize("field", ["before_answer_digest", "obligations_digest"])
def test_finbot_retention_rehashed_stale_row_preimage_refuses(field):
    inputs, callbacks, _, _ = _finbot_retention_synthetic_inputs()
    checked = carry.check_answers(*inputs, **callbacks)
    checked["answers"][0][field] = "sha256:" + "0" * 64
    checked["consistency_digest"] = carry.digest({key: item for key, item in checked.items() if key != "consistency_digest"})
    with pytest.raises(ValueError, match="^FINITE_PREIMAGE_DIFFERS$"):
        carry.propose_rows(inputs[0], checked)


def test_finbot_retention_resealed_stale_document_preimage_refuses():
    # A structural negative specimen is deliberately not native capture proof.
    before = b"{}"
    body = {
        "schema_version": "private-finite-finbot-root-capture-1", "policy_digest": value_digest(carry.POLICY),
        "checked": None, "reasons_sha256": "sha256:" + "1" * 64,
        "reason_ir_digest": "sha256:" + "2" * 64, "registry_digest": "sha256:" + "3" * 64,
        "source_census_digest": "sha256:" + "4" * 64, "ownership_digest": "sha256:" + "5" * 64,
        "retained_ownership_digest": "sha256:" + "6" * 64, "mechanism_sources": {},
        "harness_current_proof": _harness_compound_structural_proof(), "prior_source_witnesses": {},
        "source_role_truth": "UNKNOWN", "fulfillment": "NOT_ESTABLISHED", "publication_authority": "NOT_ESTABLISHED",
    }
    captured = {**body, "review_digest": value_digest(body), "before_digest": "sha256:" + "0" * 64}
    with pytest.raises(ValueError, match="^FINITE_CAPTURE_COORDINATE_OR_CEILING$"):
        carry.finbot_retention_reference_document(before, captured)


# Exact public predecessor configuration; it is a review input, not equivalence.
_PACKAGE_OWNER_PRIOR_CONFIGURATION = b'[build-system]\nrequires = ["setuptools==84.0.0", "wheel==0.48.0"]\nbuild-backend = "setuptools.build_meta"\n\n[project]\nname = "verifier-standard"\nversion = "2.0.0"\ndescription = "Verification-domain language and reference implementation for bounded computational claims."\nreadme = "README.md"\nrequires-python = ">=3.10"\nlicense = "Apache-2.0"\nlicense-files = ["LICENSE", "NOTICE"]\nauthors = [{name = "TimeLordRaps"}]\nkeywords = [\n  "verification",\n  "evidence",\n  "provenance",\n  "refutability",\n  "reproducibility",\n  "software-supply-chain",\n  "artificial-intelligence",\n]\nclassifiers = [\n  "Development Status :: 3 - Alpha",\n  "Programming Language :: Python :: 3",\n  "Programming Language :: Python :: 3.10",\n  "Programming Language :: Python :: 3.11",\n  "Programming Language :: Python :: 3.12",\n  "Programming Language :: Python :: 3.13",\n]\ndependencies = ["tomli>=2.0.1; python_version < \'3.11\'"]\n\n[project.urls]\nHomepage = "https://github.com/TimeLordRaps/verifier"\nDocumentation = "https://timelordraps.github.io/verifier/"\n"API Policy" = "https://github.com/TimeLordRaps/verifier/blob/main/docs/API_STABILITY.md"\nIssues = "https://github.com/TimeLordRaps/verifier/issues"\nSpecification = "https://github.com/TimeLordRaps/verifier/tree/main/src/verifier/standard"\nChangelog = "https://github.com/TimeLordRaps/verifier/blob/main/CHANGELOG.md"\nSecurity = "https://github.com/TimeLordRaps/verifier/security/policy"\n\n[project.optional-dependencies]\ndiscovery-javascript = ["tree-sitter==0.25.2", "tree-sitter-javascript==0.25.0"]\ndiscovery-workflows = ["PyYAML==6.0.3"]\ndiscovery-rust = ["tree-sitter==0.25.2", "tree-sitter-rust==0.24.2"]\ndiscovery-shell = ["tree-sitter==0.25.2", "tree-sitter-bash==0.25.1"]\nyaml = ["pyyaml>=6.0"]\nllguidance = ["llguidance==1.8.0"]\ntorch = ["torch>=2.2"]\nconstraints = ["llguidance==1.8.0", "torch>=2.2", "transformers"]\njsonschema = ["jsonschema>=4.18"]\nseal = ["cryptography==50.0.0"]\nscitt = [\n  "scitt-cose==0.2.2",\n  "cbor2==6.1.4",\n  "cryptography==50.0.0",\n]\n# The SCITT requirement checker selects exactly this packaging parser; pytest installs packaging unpinned.\nscitt-requirements = ["packaging==26.3"]\ntest = ["pytest>=8.0", "pytest-timeout==2.4.0", "coverage==7.15.4", "pyyaml>=6.0", "jsonschema>=4.18", "build==1.5.0", "cryptography==50.0.0"]\nrelease = ["build==1.5.0", "twine==7.0.0"]\n\n[project.scripts]\n# `vstd` is the canonical cross-platform CLI. On Windows, `verifier.exe` is the\n# operating system\'s Driver Verifier utility, so that alias can be shadowed.\nvstd = "verifier.runtime.public_cli:main"\n# Retain the project-name alias for compatibility on platforms where it is unambiguous.\nverifier = "verifier.runtime.public_cli:main"\n# `verifiable` is retained as a deprecated alias and MUST NOT be removed: receipts\n# published in the v0.1.0 and v0.2.0 release artifacts, which predate the rename, bind\n# falsification conditions that invoke it by name. Removing it would render those\n# already-published refutation instructions unrunnable. No file in the current tree\n# binds it. The alias is a command name only; it no longer corresponds to any import\n# package.\nverifiable = "verifier.runtime.public_cli:main"\n\n[tool.setuptools.package-data]\nverifier = ["artifact_control/*.json", "hardware/*.json", "profiles/*.json", "runtime/*.mjs", "schemas/*.json", "standard/*.md"]\n\n[tool.pytest.ini_options]\npythonpath = ["src"]\ntestpaths = ["tests"]\nnorecursedirs = ["artifacts_tmp", "build", "dist", ".git", ".venv"]\n'


# Complete package-owner review: 19 conservative demand interpretations and six
# documentary interpretations. POLICY is configuration support; FINBOT is the
# registered financial-automation kind, retained as demand rather than role truth.


def _package_owner_current_review_reseal(captured):
    captured["review_digest"] = value_digest({
        key: value for key, value in captured.items()
        if key not in {"review_digest", "before_digest"}
    })


@pytest.fixture(scope="module")
def _package_owner_current_review_native_capture():
    """One genuine capture shared only as immutable input to consistency tests.

    This fixture grants no continuing source authority. The positive test still
    performs the independent fresh transition capture before exporting evidence.
    Every consumer receives its own deep copy of the captured data.
    """
    expected_origin = Path(migration.__file__).resolve().with_name("package_source_profile_carry.py")
    assert Path(carry.__file__).resolve() == expected_origin
    assert carry.__spec__ is not None
    assert Path(carry.__spec__.origin).resolve() == expected_origin
    for operation in (carry.capture_package_owner_current_review,
                      carry.package_owner_current_review_document,
                      carry.require_package_owner_current_review_transition):
        assert operation.__module__ == carry.__name__
        assert Path(operation.__code__.co_filename).resolve() == expected_origin
    root = expected_origin.parents[3]
    assert root == ROOT
    before = (root / "objects.vstd").read_bytes()
    reasons_before = (root / "reasons.vstd").read_bytes()
    assert carry._review_bytes_digest(_PACKAGE_OWNER_PRIOR_CONFIGURATION) == carry.PACKAGE_PRIOR_CONFIG
    captured = carry.capture_package_owner_current_review(
        root, before, prior_configuration=_PACKAGE_OWNER_PRIOR_CONFIGURATION)
    return root, before, reasons_before, captured


# Two complete current-source captures intentionally include independent opening
# and closing census, owner, provider and sole-ledger checks. This integration
# Allow up to 420 seconds for two captures and full-registry comparisons.
# Each capture performs its own opening and closing checks.
@pytest.mark.timeout(420)
def test_package_owner_current_review_real_capture_preserves_scope_and_pending(_package_owner_current_review_native_capture):
    root, before, reasons_before, fixture_capture = _package_owner_current_review_native_capture
    captured = deepcopy(fixture_capture)
    capture_before = canonical_bytes(captured)
    after, state = carry.package_owner_current_review_document(before, captured)
    # Both immutable documents have already passed the real capture and
    # public projection bridge checks. Decode their rows for assertions;
    # production validation and the later fresh capture remain unchanged.
    from verifier.runtime import namespace_manifest
    def decoded_parts(raw):
        namespace = namespace_manifest.normalize_manifest(json.loads(raw)["namespace"])
        rows = namespace["objects"]
        graphs = [row for row in rows if row["object_id"] == "vstd-package-graph"]
        assert len(graphs) == 1
        return rows, graphs[0]["payload"]["source_semantic_profile"]
    old_rows, old_profile = decoded_parts(before)
    new_rows, new_profile = decoded_parts(after)
    old_by_id = {row["object_id"]: row for row in old_rows}
    new_by_id = {row["object_id"]: row for row in new_rows}
    owner = "vstd-package-object"
    old_owner, new_owner = old_by_id[owner], new_by_id[owner]
    paths = sorted(surface[5:] for surface in old_owner["surfaces"] if surface.startswith("file:"))
    assert len(paths) == 50 and len(set(paths)) == 50
    assert sorted(captured["current_files"]) == sorted(captured["identities"]) == paths
    assert old_owner["operands"] == new_owner["operands"] == {}
    assert old_owner["payload"] == new_owner["payload"] == {"representation_role": "package-subject"}
    assert len(captured["documented_retention"]) == 19
    assert {row["object_kind"] for row in captured["documented_retention"]} == set(carry.PACKAGE_RETAINED_DEMAND_KINDS)
    assert len(carry.PACKAGE_DOCUMENTARY_KINDS) == 6
    assert len(captured["required_decisions"]) == 311
    assert {row["coordinate"] for row in captured["required_decisions"] if row["coordinate"].startswith("FINBOT-")} == carry.AUTHORED
    review = captured["review"]
    assert review["compiled_tier_zero_obligations"] == 3
    assert review["authored_finbot_obligations"] == 9
    assert review["limits"] == {
        "financial_role": "UNKNOWN", "graph_truth": "UNKNOWN", "fulfillment": "NOT_ESTABLISHED",
        "original_source_interpretations": "CURRENT_NAMED_REVIEW_ONLY",
        "historical_equivalence": "NOT_CLAIMED", "publication": "NOT_AUTHORIZED",
        "promoted_associations": 0,
    }
    assert captured["configuration_relation"] == "DISTINCT_CURRENT_REVIEW_NOT_EQUIVALENCE"
    assert captured["prior_configuration_sha256"] != captured["current_configuration_sha256"]
    file_surfaces = {"file:" + path for path in paths}
    component_surfaces = set(captured["component_row"]["surfaces"])
    assert len(captured["component_row"]["surfaces"]) == len(component_surfaces) == 9
    assert {surface for surface in new_owner["surfaces"] if surface.startswith("file:")} == file_surfaces
    assert component_surfaces < file_surfaces and len(file_surfaces - component_surfaces) == 41
    # File-path scope does not discard semantic surfaces or their order.
    assert new_owner["surfaces"] == old_owner["surfaces"]
    assert set(old_by_id) == set(new_by_id)
    # No reason, status, declaration, fulfillment or unrelated row field changes.
    restored_owner = deepcopy(new_owner)
    for field in ("classification", "obligations"):
        assert set(new_owner[field]) == set(old_owner[field])
        for answer_id, answer in old_owner[field].items():
            restored_owner[field][answer_id]["evidence"] = deepcopy(answer["evidence"])
    assert restored_owner == old_owner
    for object_id in old_by_id.keys() - {owner, "vstd-package-graph"}:
        assert new_by_id[object_id] == old_by_id[object_id]
    restored_graph = deepcopy(new_by_id["vstd-package-graph"])
    restored_graph["payload"]["source_semantic_profile"] = old_profile
    assert restored_graph == old_by_id["vstd-package-graph"]
    old_pending = {tuple(row) for row in carry._unpack(old_profile["pending"])}
    new_pending = {tuple(row) for row in carry._unpack(new_profile["pending"])}
    old_recorded = carry._recorded(carry.baseline_profile(old_profile))
    new_recorded = carry._recorded(carry.baseline_profile(new_profile))
    assert old_pending <= new_pending
    assert new_recorded <= old_recorded
    assert new_pending - old_pending == old_recorded - new_recorded
    assert carry.expected_associations(new_rows) == carry.expected_associations(old_rows)
    assert state["promoted_associations"] == 0
    assert state["financial_role"] == "UNKNOWN" and state["fulfillment"] == "NOT_ESTABLISHED"
    assert state["prior_pending_preserved"] == len(old_pending)
    assert canonical_bytes(captured) == capture_before
    # This is a second genuine capture; no injected capture, origin or census.
    carry.require_package_owner_current_review_transition(
        root, before, after, prior_configuration=_PACKAGE_OWNER_PRIOR_CONFIGURATION,
        expected_review_digest=captured["review_digest"])
    assert (root / "objects.vstd").read_bytes() == before
    assert (root / "reasons.vstd").read_bytes() == reasons_before
    # The existing stdout transport retains this complete bounded capsule.
    # The independent reader must bind a successful native receipt, exact source
    # and saved before bytes, then reproduce the whole afterimage and its digest.
    # Export does not authorize publication, and no afterimage is installed.
    print("\n" + _package_owner_current_review_export(before, after, captured))


@pytest.mark.parametrize("change", ["operand", "subject", "extra-payload", "missing-operands", "missing-payload"])
def test_package_owner_current_review_rejects_changed_semantic_context(change):
    prior = {"object_id": "vstd-package-object", "kind": "OBJECT",
             "operands": {}, "payload": {"representation_role": "package-subject"}}
    if change == "operand":
        prior["operands"] = {"subject": "another-object"}
    elif change == "subject":
        prior["payload"]["representation_role"] = "another-subject"
    elif change == "extra-payload":
        prior["payload"]["claim"] = "approved"
    elif change == "missing-operands":
        del prior["operands"]
    else:
        del prior["payload"]
    # An exact early semantic precondition; these are deliberately not complete
    # capture specimens and do not claim the later census gates were reached.
    with pytest.raises(ValueError, match="^PACKAGE_CURRENT_DECLARED_ROW_CONTEXT_REQUIRED$"):
        carry._package_owner_current_row(prior, paths=[], current_files={},
            component=deepcopy(prior), compiled=deepcopy(prior), original_review=deepcopy(prior),
            support_text={}, documented=[], required_decisions=[])


@pytest.mark.parametrize("change,code", [
    ("origin", "PACKAGE_CURRENT_GENUINE_CARRY_ORIGIN_REQUIRED"),
    ("prior-config", "PACKAGE_CURRENT_PRIOR_CONFIG_BYTES_REQUIRED"),
])
def test_package_owner_current_review_rejects_origin_or_configuration_witness(tmp_path, monkeypatch, change, code):
    prior_configuration = _PACKAGE_OWNER_PRIOR_CONFIGURATION
    if change == "origin":
        monkeypatch.setattr(carry, "__file__", str(tmp_path / "off-package" / "package_source_profile_carry.py"))
    else:
        prior_configuration += b"\n"
    with pytest.raises(ValueError, match="^" + code + "$"):
        carry.capture_package_owner_current_review(ROOT, b"{}", prior_configuration=prior_configuration)


@pytest.mark.parametrize("captured", [None, {}])
def test_package_owner_current_review_requires_explicit_capture(captured):
    with pytest.raises(ValueError, match="^PACKAGE_CURRENT_CAPTURE_FIELDS_OR_BOUND$"):
        carry.package_owner_current_review_document(b"{}", captured)


def _package_owner_current_review_export(before, after, captured):
    """Portable evidence bytes, never a filesystem locator or authority grant."""
    import base64
    import zlib

    raw = canonical_bytes(captured)
    assert len(raw) <= 4 * 1024**2, "PACKAGE_CURRENT_NATIVE_CAPTURE_EXPORT_RAW_BOUND"
    envelope = {
        "schema": "verifier-package-owner-current-review-native-capture-1",
        "encoding": "zlib-base64",
        "raw_bytes": len(raw), "raw_sha256": carry._review_bytes_digest(raw),
        "before_sha256": carry._review_bytes_digest(before),
        "after_sha256": carry._review_bytes_digest(after),
        "review_digest": captured["review_digest"],
        "payload": base64.b64encode(zlib.compress(raw, level=9)).decode("ascii"),
    }
    line = "VSTD_PACKAGE_OWNER_CURRENT_REVIEW_CAPTURE_V1:" + json.dumps(
        envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    assert len(line.encode("ascii")) + 2 <= 512 * 1024, "PACKAGE_CURRENT_NATIVE_CAPTURE_EXPORT_WIRE_BOUND"
    return line


# These are independent consistency refusals over genuine captured data. A
# standalone selection may perform the module capture during setup, so it uses
# the existing finite integration observation bound; product deadlines are not
# changed. No corruption case supplies publication or current-source authority.
@pytest.mark.timeout(180)
@pytest.mark.parametrize("change", ["component9", "residual41", "financial_role", "graph_truth",
                                  "fulfillment", "publication", "stale_before", "obligation_reason"])
def test_package_owner_current_review_captured_data_refuses_corruption(_package_owner_current_review_native_capture, change):
    _, before, _, fixture_capture = _package_owner_current_review_native_capture
    original = canonical_bytes(fixture_capture)
    forged = deepcopy(fixture_capture)
    if change in {"component9", "residual41"}:
        component = {surface[5:] for surface in forged["component_row"]["surfaces"]}
        subset = component if change == "component9" else set(forged["current_files"]) - component
        forged["current_files"] = {path: value for path, value in forged["current_files"].items() if path in subset}
        forged["identities"] = {path: value for path, value in forged["identities"].items() if path in subset}
        _package_owner_current_review_reseal(forged)
        code = "PACKAGE_CURRENT_COMPLETE_BYTES_REQUIRED"
    elif change in {"financial_role", "graph_truth", "fulfillment", "publication"}:
        forged["review"]["limits"][change] = {
            "financial_role": "PROVED", "graph_truth": "PROVED", "fulfillment": "PASS", "publication": "AUTHORIZED"}[change]
        _package_owner_current_review_reseal(forged)
        code = "PACKAGE_CURRENT_REVIEW_REDERIVATION_DIFFERS"
    elif change == "stale_before":
        forged["before_digest"] = "sha256:" + "0" * 64
        code = "PACKAGE_CURRENT_CAPTURE_BINDING_DIFFERS"
    else:
        key = sorted(forged["current_row"]["obligations"])[0]
        forged["current_row"]["obligations"][key]["reason"] += " Fulfilled."
        _package_owner_current_review_reseal(forged)
        code = "PACKAGE_CURRENT_REVIEW_REDERIVATION_DIFFERS"
    with pytest.raises(ValueError, match="^" + code + "$"):
        carry.package_owner_current_review_document(before, forged)
    assert canonical_bytes(fixture_capture) == original


# Registered complete-owner inspection remains read-only. Its source census,
# current capture and closing plan checks use the same finite integration
# observation bound as the existing complete-owner capture regression.
@pytest.mark.timeout(180)
def test_package_owner_current_review_registered_inspection_is_read_only():
    origin = Path(carry.__file__).resolve().with_name("package_manifest_refresh.py")
    assert Path(refresh.__file__).resolve() == origin
    assert refresh.__spec__ is not None and Path(refresh.__spec__.origin).resolve() == origin
    for operation in (refresh.inspect_package_owner_current_review,
                      refresh.review_package_owner_current_source):
        assert operation.__module__ == refresh.__name__
        assert Path(operation.__code__.co_filename).resolve() == origin
    root = origin.parents[3]
    assert root == ROOT
    before = (root / "objects.vstd").read_bytes()
    ledger = (root / "reasons.vstd").read_bytes()
    result = refresh.review_package_owner_current_source(
        root, prior_configuration=_PACKAGE_OWNER_PRIOR_CONFIGURATION, mode="check")
    assert result["status"] == "UNKNOWN"
    assert result["manifest_write_status"] == "NOT_WRITTEN" and result["receipt"] is None
    assert result["before_digest"] == carry._review_bytes_digest(before)
    assert result["pending_profile_operation"] == refresh.PACKAGE_OWNER_CURRENT_REVIEW_OPERATION
    assert result["promoted_association_count"] == 0
    assert result["financial_role"] == "UNKNOWN"
    assert result["source_freshness"] == result["fulfillment"] == "NOT_ESTABLISHED"
    assert result["refresh_is_admission"] is False and result["refresh_is_polish"] is False
    assert (root / "objects.vstd").read_bytes() == before
    assert (root / "reasons.vstd").read_bytes() == ledger


@pytest.mark.parametrize("witness", [None, b"", b"changed", "not bytes", b"x" * 65537], ids=["missing", "empty", "changed", "not-bytes", "oversized"])
def test_package_owner_current_review_registered_witness_refuses_before_io(monkeypatch, witness):
    def forbidden(*args, **kwargs):
        pytest.fail("Invalid portable witness reached root inspection")
    monkeypatch.setattr(refresh, "_require_installed_source_match", forbidden)
    with pytest.raises(refresh.ManifestRefreshError, match="^MANIFEST_REFRESH_PACKAGE_OWNER_WITNESS_INVALID$"):
        refresh.inspect_package_owner_current_review(Path("unused-root"), prior_configuration=witness)


def _package_owner_current_review_transaction_transport(tmp_path, monkeypatch):
    """Real transaction machinery with explicit nonsemantic capture doubles.

    These temporary-root tests cover dispatch, sealed data and durable recovery.
    They do not establish genuine complete-owner capture, role review, current
    Root adoption, or complete-owner afterimage no-op behavior.
    """
    _, _, root, journal = _carry_transaction_fixture(tmp_path, monkeypatch)
    calls = []
    def capture(selected_root, before, *, prior_configuration):
        assert selected_root == root
        assert prior_configuration == _PACKAGE_OWNER_PRIOR_CONFIGURATION
        after, _ = carry.adopt_document(before)
        if (root / "objects.vstd").read_bytes() not in (before, after):
            raise ValueError("TRANSPORT_SELECTED_BYTES_DIFFER")
        body = {"before": carry._review_bytes_digest(before),
                "source": carry._review_bytes_digest((root / "a.py").read_bytes()),
                "ledger": carry._review_bytes_digest((root / "reasons.vstd").read_bytes())}
        calls.append(("capture", body["before"]))
        return {"review_digest": value_digest(body), "before_digest": body["before"]}
    def project(before, captured):
        if captured["before_digest"] != carry._review_bytes_digest(before):
            raise ValueError("TRANSPORT_CAPTURE_PREIMAGE_DIFFERS")
        return carry.adopt_document(before)
    def guard(selected_root, before, after, *, prior_configuration, expected_review_digest):
        captured = capture(selected_root, before, prior_configuration=prior_configuration)
        if captured["review_digest"] != expected_review_digest or project(before, captured)[0] != after:
            raise ValueError("TRANSPORT_FRESH_TRANSITION_DIFFERS")
        calls.append(("guard", carry._review_bytes_digest(before), carry._review_bytes_digest(after)))
    # This isolated transport specimen deliberately has no complete source
    # coverage. Preserve a closed two-document oracle for the coverage seam;
    # do not claim that this replaces the production coverage validator.
    initial = (root / "objects.vstd").read_bytes()
    projected, _ = carry.adopt_document(initial)
    expected_documents = (json.loads(initial), json.loads(projected))
    carry.require_document_transition(initial, projected)
    def coverage(document, *, root):
        if root != (tmp_path / "repository") or document not in expected_documents:
            raise refresh.ManifestRefreshError("MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE", status="FAIL")
        calls.append(("coverage", value_digest(document)))
    def review_parts(raw):
        document = json.loads(raw)
        if document not in expected_documents:
            raise ValueError("TRANSPORT_DOCUMENT_DIFFERS")
        rows = document["namespace"]["objects"]
        graph = next(row for row in rows if row["object_id"] == "vstd-package-graph")
        calls.append(("review-parts", value_digest(document)))
        return document, rows, graph["payload"]["source_semantic_profile"]
    monkeypatch.setattr(refresh, "_require_semantic_profile_coverage", coverage)
    monkeypatch.setattr(carry, "_review_parts", review_parts)
    monkeypatch.setattr(carry, "capture_package_owner_current_review", capture)
    monkeypatch.setattr(carry, "package_owner_current_review_document", project)
    monkeypatch.setattr(carry, "require_package_owner_current_review_transition", guard)
    return root, journal, calls


def test_package_owner_current_review_registered_transport_coverage_double_refuses_substitution(tmp_path, monkeypatch):
    root, _, calls = _package_owner_current_review_transaction_transport(tmp_path, monkeypatch)
    initial = (root / "objects.vstd").read_bytes()
    expected = json.loads(initial)
    refresh._require_semantic_profile_coverage(expected, root=root)
    assert ("coverage", value_digest(expected)) in calls
    changed = deepcopy(expected)
    changed["namespace"]["objects"][0]["reason"] += " substituted"
    with pytest.raises(refresh.ManifestRefreshError, match="^MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE$"):
        refresh._require_semantic_profile_coverage(changed, root=root)
    with pytest.raises(ValueError, match="^TRANSPORT_DOCUMENT_DIFFERS$"):
        carry._review_parts(canonical_bytes(changed) + b"\n")


@pytest.mark.parametrize("mutation", ["unsealed_witness", "resealed_witness", "review_digest", "afterimage", "missing_proof"], ids=["unsealed", "resealed", "review-digest", "afterimage", "missing-proof"])
def test_package_owner_current_review_registered_plan_refuses_forgery(tmp_path, monkeypatch, mutation):
    root, journal, _ = _package_owner_current_review_transaction_transport(tmp_path, monkeypatch)
    before = (root / "objects.vstd").read_bytes()
    plan = refresh.inspect_package_owner_current_review(root, prior_configuration=_PACKAGE_OWNER_PRIOR_CONFIGURATION)
    changed = deepcopy(plan)
    if mutation in {"unsealed_witness", "resealed_witness"}:
        changed["pending_review_proof"]["prior_configuration_utf8"] += "\n"
        changed["pending_review_proof_digest"] = value_digest(changed["pending_review_proof"])
    elif mutation == "review_digest":
        changed["pending_review_digest"] = "sha256:" + "0" * 64
    elif mutation == "afterimage":
        document = json.loads(changed["after"])
        document["namespace"]["objects"][0]["reason"] += " unrelated forged value"
        changed["after"] = canonical_bytes(document) + b"\n"
        changed["after_digest"] = carry._review_bytes_digest(changed["after"])
    else:
        del changed["pending_review_proof"]
    if mutation != "unsealed_witness":
        changed = refresh._seal_plan(changed)
    code = ("MANIFEST_REFRESH_PLAN_MUTATED" if mutation == "unsealed_witness" else
            "MANIFEST_REFRESH_STATICS_PRIMARY_PROOF_INVALID" if mutation in {"resealed_witness", "missing_proof"} else
            "MANIFEST_REFRESH_PACKAGE_OWNER_REVIEW_INVALID")
    with pytest.raises(refresh.ManifestRefreshError, match="^" + code + "$"):
        refresh.publish_manifest_refresh(changed, journal_root=journal)
    assert (root / "objects.vstd").read_bytes() == before
    assert not journal.exists()


def test_package_owner_current_review_registered_transport_publish_and_repeat(tmp_path, monkeypatch):
    root, journal, calls = _package_owner_current_review_transaction_transport(tmp_path, monkeypatch)
    before = (root / "objects.vstd").read_bytes()
    ledger = (root / "reasons.vstd").read_bytes()
    result = refresh.review_package_owner_current_source(root,
        prior_configuration=_PACKAGE_OWNER_PRIOR_CONFIGURATION, mode="auto", journal_root=journal)
    after = (root / "objects.vstd").read_bytes()
    assert result["status"] == "UNKNOWN" and result["manifest_write_status"] == "WRITTEN"
    assert result["promoted_association_count"] == 0 and before != after
    carry.require_document_transition(before, after)
    assert any(call == ("guard", carry._review_bytes_digest(before), carry._review_bytes_digest(after)) for call in calls)
    assert ("coverage", value_digest(json.loads(before))) in calls
    assert ("coverage", value_digest(json.loads(after))) in calls
    assert ("review-parts", value_digest(json.loads(after))) in calls
    prepared = json.loads(next(journal.rglob("prepared.json")).read_bytes())
    assert prepared["pending_review_proof"] == refresh._package_owner_current_review_witness(_PACKAGE_OWNER_PRIOR_CONFIGURATION)
    assert prepared["pending_review_proof_digest"] == value_digest(prepared["pending_review_proof"])
    assert next(journal.rglob("*.vstd")).read_bytes() == before
    repeated = refresh.review_package_owner_current_source(root,
        prior_configuration=_PACKAGE_OWNER_PRIOR_CONFIGURATION, mode="auto", journal_root=journal)
    assert repeated["status"] == "UNKNOWN" and repeated["manifest_write_status"] == "NOT_WRITTEN"
    assert repeated["before_digest"] == repeated["after_digest"] == carry._review_bytes_digest(after)
    assert (root / "objects.vstd").read_bytes() == after
    assert (root / "reasons.vstd").read_bytes() == ledger
    assert not list(journal.rglob("active.lock"))


@pytest.mark.parametrize("changed", ["source", "ledger", "objects"], ids=["source", "ledger", "objects"])
def test_package_owner_current_review_registered_transport_refuses_changed_input(tmp_path, monkeypatch, changed):
    root, journal, _ = _package_owner_current_review_transaction_transport(tmp_path, monkeypatch)
    plan = refresh.inspect_package_owner_current_review(root, prior_configuration=_PACKAGE_OWNER_PRIOR_CONFIGURATION)
    name = {"source": "a.py", "ledger": "reasons.vstd", "objects": "objects.vstd"}[changed]
    path = root / name
    path.write_bytes(path.read_bytes() + b"\n")
    before_publish = (root / "objects.vstd").read_bytes()
    code = "MANIFEST_REFRESH_CONCURRENT_CHANGE" if changed == "objects" else "MANIFEST_REFRESH_PACKAGE_OWNER_REVIEW_INVALID"
    with pytest.raises(refresh.ManifestRefreshError, match="^" + code + "$"):
        refresh.publish_manifest_refresh(plan, journal_root=journal)
    assert (root / "objects.vstd").read_bytes() == before_publish
    assert not journal.exists()


@pytest.mark.parametrize("boundary", ["before_replace", "after_replace"], ids=["before", "after"])
@pytest.mark.parametrize("changed", [None, "source", "ledger", "witness", "mechanism", "backup", "prepared_proof"], ids=["unchanged", "source", "ledger", "witness", "mechanism", "backup", "prepared-proof"])
def test_package_owner_current_review_registered_transport_recovery(tmp_path, monkeypatch, boundary, changed):
    root, journal, calls = _package_owner_current_review_transaction_transport(tmp_path, monkeypatch)
    before = (root / "objects.vstd").read_bytes()
    plan = refresh.inspect_package_owner_current_review(root, prior_configuration=_PACKAGE_OWNER_PRIOR_CONFIGURATION)
    replace = refresh.os.replace
    def interrupted(source, target):
        if boundary == "after_replace":
            replace(source, target)
        raise KeyboardInterrupt("temporary-specimen transaction interruption")
    monkeypatch.setattr(refresh.os, "replace", interrupted)
    with pytest.raises(KeyboardInterrupt):
        refresh.publish_manifest_refresh(plan, journal_root=journal)
    monkeypatch.setattr(refresh.os, "replace", replace)
    observed = (root / "objects.vstd").read_bytes()
    assert (observed == before) == (boundary == "before_replace")
    assert list(journal.rglob("active.lock"))
    witness = _PACKAGE_OWNER_PRIOR_CONFIGURATION
    if changed in {"source", "ledger"}:
        path = root / ("a.py" if changed == "source" else "reasons.vstd")
        path.write_bytes(path.read_bytes() + b"\n")
    elif changed == "witness":
        witness += b"\n"
    elif changed == "mechanism":
        monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "f" * 64)
    elif changed == "backup":
        path = next(journal.rglob("*.vstd"));path.write_bytes(path.read_bytes() + b"\n")
    elif changed == "prepared_proof":
        path = next(journal.rglob("prepared.json"));body = json.loads(path.read_bytes())
        body["pending_review_proof"]["extra"] = "forged"
        body["pending_review_proof_digest"] = value_digest(body["pending_review_proof"])
        raw = refresh._canonical(body);path.write_bytes(raw)
        lock = next(journal.rglob("active.lock"));identity = json.loads(lock.read_bytes())
        identity["pending_review_proof_digest"] = body["pending_review_proof_digest"]
        identity["prepared_receipt_digest"] = carry._review_bytes_digest(raw)
        lock.write_bytes(refresh._canonical(identity))
    # A new in-process seal key tests durable proof independence; this is not
    # a claim that a fresh interpreter or real complete-owner capture ran.
    monkeypatch.setattr(refresh, "_PLAN_SEAL_KEY", b"different temporary transaction seal")
    if changed is not None:
        with pytest.raises(refresh.ManifestRefreshError):
            refresh.review_package_owner_current_source(root,
                prior_configuration=witness, mode="auto", journal_root=journal)
        assert (root / "objects.vstd").read_bytes() == observed
        assert list(journal.rglob("active.lock"))
    else:
        result = refresh.review_package_owner_current_source(root,
            prior_configuration=witness, mode="auto", journal_root=journal)
        assert result["status"] == "UNKNOWN" and result["promoted_association_count"] == 0
        assert result["manifest_write_status"] == ("RECOVERED_PRIOR_WRITE" if boundary == "after_replace" else "WRITTEN")
        after = (root / "objects.vstd").read_bytes()
        carry.require_document_transition(before, after)
        assert ("guard", carry._review_bytes_digest(before), carry._review_bytes_digest(after)) in calls
        assert not list(journal.rglob("active.lock"))



def _package_authored_demand_candidate_capture():
    """Synthetic transport fixture; never source or publication authority."""
    from verifier.runtime import package_source_profile_carry as carry
    before = b'synthetic-before'
    digest = 'sha256:' + 'a' * 64
    answers, requirements = [], []
    row={'object_id':carry.PACKAGE_CURRENT_OWNER,'obligations':{}}
    for kind in sorted(carry._PACKAGE_OWNER_DEMAND_KINDS):
        for n in range(1,4):
            answer_id=f'{kind}-0.{n}-synthetic'
            answer={'reason':'synthetic','evidence':[],'declaration':{'field':'NOT_ESTABLISHED'}}
            row['obligations'][answer_id]=answer
            answers.append({'coordinate':['reasons.vstd',carry.PACKAGE_CURRENT_OWNER,'obligations',answer_id],
                            'answer_digest':carry.value_digest(answer),'reason_id':'synthetic-'+kind,'kind':kind})
            requirements.append({'id':answer_id,'kind':kind,'declaration_fields':['field']})
    answers.sort(key=lambda item:item['coordinate'])
    body={'schema_version':'verifier-package-owner-authored-demands-1','owner_review_digest':digest,
          'reason_ir_digest':digest,'registry_digest':carry.value_digest(requirements),'answers':answers,
          'ledger_sha256':carry.PACKAGE_CURRENT_LEDGER}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before),
              'ledger_identity':{'source_sha256':carry.PACKAGE_CURRENT_LEDGER,'semantic_kind':'byte-exact',
                                 'semantic_sha256':carry.PACKAGE_CURRENT_LEDGER}}
    return before,captured,row,requirements


def _package_authored_demand_stubs(monkeypatch,row,requirements):
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts
    monkeypatch.setattr(carry,'_review_parts',lambda _: ({'namespace':{}},[row],{}))
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements)


def test_package_authored_demand_projection_routes_only_fifteen(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements=_package_authored_demand_candidate_capture()
    _package_authored_demand_stubs(monkeypatch,row,requirements)
    observed={}
    def reducer(source,document,rows,profile,eligible,sources,review_digest):
        observed.update(eligible=eligible,sources=sources)
        return b'synthetic-after',{'promoted_association_count':len(eligible)}
    monkeypatch.setattr(carry,'_project_demand_associations',reducer)
    after,state=carry.package_owner_authored_demands_document(before,captured)
    assert after == b'synthetic-after' and state['promoted_association_count'] == 15
    assert len(observed['eligible']) == 15
    assert all(key[2] == 'obligations' and not key[3].startswith('FINBOT-') for key in observed['eligible'])


@pytest.mark.parametrize('mutation',['finbot','classification','owner','duplicate','unregistered-id','ledger','before'],
                         ids=['finbot','classification','owner','duplicate','unregistered-id','ledger','before'])
def test_package_authored_demand_projection_refuses_forgery(monkeypatch,mutation):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements=_package_authored_demand_candidate_capture()
    _package_authored_demand_stubs(monkeypatch,row,requirements)
    if mutation == 'finbot':captured['body']['answers'][0]['coordinate'][3]='FINBOT-0.1-forged'
    elif mutation == 'classification':captured['body']['answers'][0]['coordinate'][2]='classifications'
    elif mutation == 'owner':captured['body']['answers'][0]['coordinate'][1]='different-owner'
    elif mutation == 'duplicate':captured['body']['answers'][1]=deepcopy(captured['body']['answers'][0])
    elif mutation == 'unregistered-id':
        answer=captured['body']['answers'][0];old=answer['coordinate'][3];new=answer['kind']+'-0.9-forged'
        answer['coordinate'][3]=new;row['obligations'][new]=deepcopy(row['obligations'][old])
    elif mutation == 'ledger':captured['ledger_identity']['semantic_sha256']='sha256:'+'b'*64
    elif mutation == 'before':before=b'different-before'
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(carry,'_project_demand_associations',lambda *_: (_ for _ in ()).throw(AssertionError('unexpected reducer')))
    with pytest.raises((ValueError,TypeError,KeyError),match='PACKAGE_DEMAND_'):
        carry.package_owner_authored_demands_document(before,captured)


def test_package_authored_demand_recovery_recaptures_exact_after(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,_,_=_package_authored_demand_candidate_capture()
    calls=[]
    def capture(root,selected,*,prior_configuration,allowed_after):
        calls.append((root,selected,prior_configuration,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_package_owner_authored_demands',capture)
    monkeypatch.setattr(carry,'package_owner_authored_demands_document',lambda *_:(b'synthetic-after',{}))
    carry.require_package_owner_authored_demand_transition(Path('.'),before,b'synthetic-after',
        prior_configuration=b'witness',expected_review_digest=captured['review_digest'])
    assert calls[0][1:] == (before,b'witness',b'synthetic-after')
    with pytest.raises(ValueError,match='PACKAGE_DEMAND_DOCUMENT_TRANSITION_DIFFERS'):
        carry.require_package_owner_authored_demand_transition(Path('.'),before,b'forged-after',
            prior_configuration=b'witness',expected_review_digest=captured['review_digest'])


def test_package_authored_demand_dispatch_requires_witness_and_fresh_recheck(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh
    from verifier.runtime import package_source_profile_carry as carry
    witness={'schema_version':'synthetic','prior_configuration_utf8':'witness','prior_configuration_sha256':'synthetic'}
    monkeypatch.setattr(refresh,'_package_owner_current_review_witness',lambda value: witness if value == b'witness' else None)
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda *_a,**_k: None)
    seen=[]
    monkeypatch.setattr(carry,'require_package_owner_authored_demand_transition',lambda *a,**k:seen.append((a,k)))
    plan={'pending_profile_operation':refresh.PACKAGE_OWNER_DEMAND_OPERATION,'pending_review_proof':witness,
          'pending_review_proof_digest':refresh.tier_zero_profile.value_digest(witness),
          'pending_review_digest':'sha256:'+'a'*64,'root':'.'}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert len(seen)==1 and seen[0][0][1:]==(b'before',b'after')
    assert seen[0][1]['prior_configuration']==b'witness'
    plan['pending_review_proof_digest']='sha256:'+'b'*64
    with pytest.raises(refresh.ManifestRefreshError,match='MANIFEST_REFRESH_PACKAGE_DEMAND_PROOF_INVALID'):
        refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert len(seen)==1


def test_package_authored_demand_capture_same_for_exact_before_and_after(tmp_path, monkeypatch):
    """Synthetic transport model checks recovery, not native source authority."""
    from types import SimpleNamespace
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry, namespace_contracts, package_manifest_migration
    from verifier.runtime.tier_zero_reasoning import integration
    before,after=b'before-registry',b'after-registry'
    sha=carry.PACKAGE_CURRENT_LEDGER
    row={'object_id':carry.PACKAGE_CURRENT_OWNER,'kind':'OBJECT','surfaces':['file:reasons.vstd'],'obligations':{}}
    requirements,documented,decisions=[],[],[]
    for kind in sorted(carry._PACKAGE_OWNER_DEMAND_KINDS):
        reason='synthetic-'+kind
        documented.append({'object_id':carry.PACKAGE_CURRENT_OWNER,'object_kind':kind,'decision':'APPLIES','reason_id':reason})
        for n in range(1,4):
            answer_id=f'{kind}-0.{n}-synthetic'
            row['obligations'][answer_id]={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                'evidence':[{'path':'reasons.vstd','sha256':sha}],'declaration':{'field':'NOT_ESTABLISHED'}}
            requirements.append({'id':answer_id,'kind':kind,'declaration_fields':['field']})
            decisions.append({'object_id':carry.PACKAGE_CURRENT_OWNER,'coordinate':answer_id,'decision':'REQUIRED'})
    owner={'current_row':deepcopy(row),'current_files':{'reasons.vstd':sha},
           'identities':{'reasons.vstd':{'source_sha256':sha,'semantic_kind':'byte-exact','semantic_sha256':sha}},
           'reason_ir_digest':'sha256:'+'a'*64,'review_digest':'sha256:'+'c'*64}
    pending=[['reasons.vstd',carry.PACKAGE_CURRENT_OWNER,'obligations',r['id']] for r in requirements]
    monkeypatch.setattr(carry,'_review_parts',lambda _: ({'namespace':{}},[deepcopy(row)],{'pending':pending}))
    monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {})
    monkeypatch.setattr(carry,'_recorded',lambda _: set())
    monkeypatch.setattr(carry,'capture_package_owner_current_review',lambda *a,**k:deepcopy(owner))
    monkeypatch.setattr(carry,'package_owner_current_review_document',lambda raw,*_: (raw,{}))
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:deepcopy(requirements))
    monkeypatch.setattr(integration,'select_root_reasons',lambda _:SimpleNamespace(ir_digest=owner['reason_ir_digest'],obligation_decisions=deepcopy(decisions)))
    monkeypatch.setattr(integration,'documented_applicability_answers',lambda *_:deepcopy(documented))
    def regenerate(_root,selected,_observed,_registry):
        selected[carry.PACKAGE_CURRENT_OWNER]['obligations']=deepcopy(row['obligations'])
    monkeypatch.setattr(package_manifest_migration,'_apply_documented_obligation_bindings',regenerate)
    live=[before]
    monkeypatch.setattr(carry,'_read_review_regular',lambda *_a,**_k:live[0])
    first=carry.capture_package_owner_authored_demands(tmp_path,before,prior_configuration=b'witness')
    live[0]=after
    recovered=carry.capture_package_owner_authored_demands(tmp_path,before,prior_configuration=b'witness',allowed_after=after)
    assert first['review_digest'] == recovered['review_digest'] and len(first['body']['answers']) == 15
    live[0]=b'other'
    with pytest.raises(ValueError,match='PACKAGE_DEMAND_LIVE_PREIMAGE_DIFFERS'):
        carry.capture_package_owner_authored_demands(tmp_path,before,prior_configuration=b'witness',allowed_after=after)


def _harness_authored_demand_candidate_capture():
    """Synthetic projection fixture, not a captured source review."""
    from verifier.runtime import package_source_profile_carry as carry
    before=b'synthetic-harness-before';digest='sha256:'+'a'*64
    identity={'source_sha256':digest,'semantic_kind':'python-location-free-ast','semantic_sha256':digest}
    row={'object_id':'vstd-harness','obligations':{},'classification':{'FINBOT':{'status':'APPLIES','reason':'preserve'}}}
    answers=[];requirements=[]
    for kind in sorted(carry._HARNESS_AUTHORED_KINDS):
        reason='synthetic-'+kind
        for n in range(1,4):
            answer_id=f'{kind}-0.{n}-synthetic'
            answer={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                    'evidence':[{'path':carry._HARNESS_AUTHORED_SOURCE,'sha256':digest}],
                    'declaration':{'field':'NOT_ESTABLISHED'}}
            row['obligations'][answer_id]=answer
            answers.append({'coordinate':[carry._HARNESS_AUTHORED_SOURCE,'vstd-harness','obligations',answer_id],
                            'answer_digest':carry.value_digest(answer),'reason_id':reason,'kind':kind})
            requirements.append({'id':answer_id,'kind':kind,'declaration_fields':['field']})
    for n in range(1,4):row['obligations'][f'FINBOT-0.{n}-synthetic']={'reason':'preserve'}
    answers.sort(key=lambda item:item['coordinate'])
    sources=[{'path':carry._HARNESS_AUTHORED_SOURCE,'sha256':digest}]
    sources.extend({'path':f'src/synthetic_{n}.py','sha256':digest} for n in range(17))
    body={'schema_version':'verifier-harness-authored-demands-1','owner_row_digest':carry.value_digest(row),
          'owner_spec_digest':digest,'owner_audit_digest':digest,'owner_metadata_state':'LEGACY',
          'sources':sources,'source_identity':identity,'ledger_sha256':digest,'reason_ir_digest':digest,
          'registry_digest':carry.value_digest(requirements),'source_census_digest':digest,
          'logical_ownership_digest':digest,'provider_sources':{'synthetic.py':digest},'answers':answers}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    return before,captured,row,requirements


def _harness_authored_demand_stubs(monkeypatch,row,requirements):
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts
    monkeypatch.setattr(carry,'_review_parts',lambda _:({'namespace':{}},[row],{}))
    monkeypatch.setattr(carry,'expected_associations',lambda _:{(carry._HARNESS_AUTHORED_SOURCE,'vstd-harness','obligations',r['id']) for r in requirements})
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements)


def test_harness_authored_demand_projection_preserves_financial_context(monkeypatch):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements=_harness_authored_demand_candidate_capture();prior=deepcopy(row)
    _harness_authored_demand_stubs(monkeypatch,row,requirements);seen={}
    def reducer(source,document,rows,profile,eligible,sources,review_digest):
        seen.update(eligible=eligible,sources=sources);return b'synthetic-after',{'promoted_association_count':len(eligible)}
    monkeypatch.setattr(carry,'_project_demand_associations',reducer)
    after,state=carry.harness_authored_demands_document(before,captured)
    assert after==b'synthetic-after' and state['promoted_association_count']==15 and row==prior
    assert all(key[2]=='obligations' and not key[3].startswith('FINBOT-') for key in seen['eligible'])


@pytest.mark.parametrize('mutation',['finbot','classification','owner','duplicate','unregistered-id','source','row','before'],
                         ids=['finbot','classification','owner','duplicate','unregistered-id','source','row','before'])
def test_harness_authored_demand_projection_rejects_resealed_forgery(monkeypatch,mutation):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements=_harness_authored_demand_candidate_capture()
    _harness_authored_demand_stubs(monkeypatch,row,requirements)
    answer=captured['body']['answers'][0]
    if mutation=='finbot':answer['coordinate'][3]='FINBOT-0.1-synthetic'
    elif mutation=='classification':answer['coordinate'][2]='classifications'
    elif mutation=='owner':answer['coordinate'][1]='different-owner'
    elif mutation=='duplicate':captured['body']['answers'][1]=deepcopy(answer)
    elif mutation=='unregistered-id':
        old=answer['coordinate'][3];new=answer['kind']+'-0.9-forged';answer['coordinate'][3]=new
        row['obligations'][new]=deepcopy(row['obligations'][old]);captured['body']['owner_row_digest']=carry.value_digest(row)
    elif mutation=='source':captured['body']['source_identity']['source_sha256']='sha256:'+'b'*64
    elif mutation=='row':row['classification']['FINBOT']['status']='UNRESOLVED'
    elif mutation=='before':before=b'different-before'
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(carry,'_project_demand_associations',lambda *_: (_ for _ in ()).throw(AssertionError('unexpected reducer')))
    with pytest.raises((ValueError,TypeError,KeyError),match='HARNESS_DEMAND_'):
        carry.harness_authored_demands_document(before,captured)


def test_harness_authored_demand_transition_requires_recapture(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,_,_=_harness_authored_demand_candidate_capture();calls=[]
    def capture(root,selected,*,allowed_after):calls.append((selected,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_harness_authored_demands',capture)
    monkeypatch.setattr(carry,'harness_authored_demands_document',lambda *_:(b'synthetic-after',{}))
    carry.require_harness_authored_demand_transition(Path('.'),before,b'synthetic-after',expected_review_digest=captured['review_digest'])
    assert calls==[(before,b'synthetic-after')]
    with pytest.raises(ValueError,match='HARNESS_DEMAND_DOCUMENT_TRANSITION_DIFFERS'):
        carry.require_harness_authored_demand_transition(Path('.'),before,b'forged-after',expected_review_digest=captured['review_digest'])


def test_harness_authored_demand_dispatch_rechecks_root(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh,package_source_profile_carry as carry
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda *_a,**_k:None);seen=[]
    monkeypatch.setattr(carry,'require_harness_authored_demand_transition',lambda *a,**k:seen.append((a,k)))
    plan={'pending_profile_operation':refresh.HARNESS_AUTHORED_DEMAND_OPERATION,
          'pending_review_digest':'sha256:'+'a'*64,'root':'.'}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert len(seen)==1 and seen[0][0][1:]==(b'before',b'after')
    assert seen[0][1]['expected_review_digest']==plan['pending_review_digest']


@pytest.mark.parametrize('mutation',['none','source','ledger','third-registry','foreign-provider'],ids=['stable-before-after','source','ledger','third-registry','foreign-provider'])
def test_harness_authored_demand_capture_rederives_and_guards(tmp_path,monkeypatch,mutation):
    """Synthetic selected-root model; this does not authenticate real sources."""
    from dataclasses import dataclass
    from types import SimpleNamespace
    from copy import deepcopy
    import hashlib
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime.tier_zero_reasoning import integration
    before,after=b'before-registry',b'after-registry';live=[before]
    sha=lambda raw:'sha256:'+hashlib.sha256(raw).hexdigest()
    ledger=b'synthetic-sole-ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    paths=[carry._HARNESS_AUTHORED_SOURCE]+[f'src/synthetic_{n}.py' for n in range(17)]
    for path in paths:
        file=tmp_path/path;file.parent.mkdir(parents=True,exist_ok=True);file.write_bytes(('source:'+path).encode())
    pins=[sha((tmp_path/path).read_bytes()) for path in paths]
    @dataclass(frozen=True)
    class Spec:
        object_id:str
        owned_paths:tuple
    @dataclass(frozen=True)
    class Audit:
        expected_owned_paths:tuple
        source_sha256:tuple
    spec=Spec('vstd-harness',tuple(paths));audit=Audit(tuple(paths),tuple(pins))
    row={'object_id':'vstd-harness','kind':'HARNESS','surfaces':['file:'+p for p in paths],
         'classification':{'FINBOT':{'status':'APPLIES','reason':'preserve'}},'obligations':{}}
    requirements=[];classes=[];decisions=[];digest='sha256:'+'b'*64
    for kind in sorted(carry._HARNESS_AUTHORED_KINDS):
        reason='synthetic-'+kind;classes.append({'object_id':'vstd-harness','object_kind':kind,'decision':'APPLIES','reason_id':reason})
        for n in range(1,4):
            aid=f'{kind}-0.{n}-synthetic';row['obligations'][aid]={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                'evidence':[{'path':carry._HARNESS_AUTHORED_SOURCE,'sha256':pins[0]}],'declaration':{'field':'NOT_ESTABLISHED'}}
            requirements.append({'id':aid,'kind':kind,'declaration_fields':['field']});decisions.append({'object_id':'vstd-harness','coordinate':aid,'decision':'REQUIRED'})
    pending=[[carry._HARNESS_AUTHORED_SOURCE,'vstd-harness','obligations',r['id']] for r in requirements]
    profile={'schema_version':carry.SCHEMA,'pending':pending}
    monkeypatch.setattr(carry,'_review_parts',lambda _:({'namespace':{}},[deepcopy(row)],deepcopy(profile)))
    monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':[f'{carry._HARNESS_AUTHORED_SOURCE}\tpython-location-free-ast\t{digest}\t0']})
    monkeypatch.setattr(carry,'_recorded',lambda _:set())
    monkeypatch.setattr(carry,'_owner_scope_context',lambda *_a,**_k:({'vstd-harness':spec},{'vstd-harness':audit},{'vstd-harness':object()}))
    monkeypatch.setattr(carry,'_owner_scope_metadata',lambda *_a,**_k:'LEGACY')
    def physical(_root,_owners,_rows):
        logical={p:{'vstd-harness'} for p in paths};return logical,{((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{'vstd-harness'} for p in paths}
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',(spec,))
    monkeypatch.setattr(retained,'ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS',())
    def regular(path,**_kwargs):return live[0] if Path(path)==tmp_path/'objects.vstd' else b'provider'
    monkeypatch.setattr(carry,'_read_review_regular',regular)
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    files={p:pin for p,pin in zip(paths,pins)}
    monkeypatch.setattr(migration,'_capture_source_inventory',lambda _: {'inventory':deepcopy(files)})
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda *_:{'status':'BOUND'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda *_:{'source_sha256':pins[0],'semantic_kind':'python-location-free-ast','semantic_sha256':digest})
    def regenerate(_root,selected,_observed,_registry):selected['vstd-harness']['obligations']=deepcopy(row['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',regenerate)
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:deepcopy(requirements))
    selection=SimpleNamespace(authority={'sha256':sha(ledger)},ir_digest=digest,classification_decisions=classes,obligation_decisions=decisions)
    monkeypatch.setattr(integration,'select_root_reasons',lambda _:selection)
    first=carry.capture_harness_authored_demands(tmp_path,before)
    assert len(first['body']['answers'])==15
    live[0]=after
    second=carry.capture_harness_authored_demands(tmp_path,before,allowed_after=after)
    assert first['review_digest']==second['review_digest']
    if mutation=='source':
        (tmp_path/paths[0]).write_bytes(b'mutated')
        with pytest.raises(ValueError,match='HARNESS_DEMAND_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_harness_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='ledger':
        selection.classification_decisions[0]['decision']='UNRESOLVED'
        with pytest.raises(ValueError,match='HARNESS_DEMAND_RECONSTRUCTION_DIFFERS'):
            carry.capture_harness_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='third-registry':
        live[0]=b'third-registry'
        with pytest.raises(ValueError,match='HARNESS_DEMAND_LIVE_PREIMAGE_DIFFERS'):
            carry.capture_harness_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='foreign-provider':
        from verifier.runtime import namespace_manifest
        monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign_provider.py'))
        with pytest.raises(ValueError,match='HARNESS_DEMAND_PROVIDER_ORIGIN_DIFFERS'):
            carry.capture_harness_authored_demands(tmp_path,before,allowed_after=after)


def _parser_metadata_synthetic_fixture():
    """Finite transport data; this is not a genuine source capture."""
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry
    rows=[]
    for owner, item in sorted(carry._PARSER_METADATA_DECLARATIONS.items()):
        rows.append({'object_id':owner,'kind':item['primary_kind'],'specializations':deepcopy(item['specializations']),
            'payload':{'representation_role':item['prior_role']},'operands':{},
            'reason':item['necessity_reason']+' Boundary: '+item['consequence_boundary'],
            'surfaces':['file:'+p for p in item['owned_paths']],
            'classification':{'FINBOT':{'status':'UNRESOLVED','reason':'preserve','evidence':[]}},
            'obligations':{'ACTUATOR-0.1-synthetic':{'reason':'preserve','declaration':{'fulfillment':'NOT_ESTABLISHED'},'evidence':[]}}})
    profile={'pending':'synthetic-unchanged-pending','recorded_profile':'synthetic-unchanged-recorded'}
    rows.append({'object_id':'vstd-package-graph','payload':{'source_semantic_profile':deepcopy(profile)}})
    document={'objects':[],'representation_updates':[],'namespace':{'objects':rows},'unrelated':'preserve'}
    before=carry.canonical_bytes(document)+b'\n'
    normalized=carry._parser_metadata_current_rows(document,rows)
    digest='sha256:'+'a'*64
    body={'schema_version':carry._PARSER_METADATA_SCHEMA,'declarations_digest':carry.value_digest(carry._PARSER_METADATA_DECLARATIONS),
          'sources':deepcopy(carry._PARSER_METADATA_SOURCES),'current_rows_digest':carry.value_digest(normalized),
          'source_profile_digest':carry.value_digest(profile),'ledger_sha256':digest,'reason_ir_digest':digest,
          'source_census_digest':digest,'logical_ownership_digest':digest,'provider_sources':{'runtime/fixture.py':digest}}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    return before,captured,document,profile


def _parser_metadata_synthetic_parts(raw):
    import json
    document=json.loads(raw)
    rows=document['namespace']['objects']
    profile=next(r for r in rows if r['object_id']=='vstd-package-graph')['payload']['source_semantic_profile']
    return document,rows,profile


def test_parser_metadata_projection_preserves_all_answers_and_pending(monkeypatch):
    import json
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,package_manifest
    before,captured,document,profile=_parser_metadata_synthetic_fixture();original=deepcopy(document);bridge=[]
    monkeypatch.setattr(carry,'_review_parts',_parser_metadata_synthetic_parts)
    monkeypatch.setattr(package_manifest,'validate_bridge',lambda value:bridge.append(deepcopy(value)))
    after,state=carry.parser_owner_metadata_document(before,captured);value=json.loads(after)
    assert document==original and state['metadata_rows_changed']==3 and state['promoted_association_count']==0
    assert bridge==[value] and value['unrelated']==original['unrelated']
    for old,new in zip(original['namespace']['objects'],value['namespace']['objects']):
        if old['object_id'] in carry._PARSER_METADATA_DECLARATIONS:
            assert {k:v for k,v in old.items() if k!='payload'}=={k:v for k,v in new.items() if k!='payload'}
            assert new['payload']=={'representation_role':carry._PARSER_METADATA_DECLARATIONS[old['object_id']]['representation_role']}
        else:assert new==old
    again=deepcopy(captured);again['before_digest']=carry._review_bytes_digest(after)
    unchanged,noop=carry.parser_owner_metadata_document(after,again)
    assert unchanged==after and noop['metadata_rows_changed']==0 and noop['promoted_association_count']==0
    assert len(bridge)==1


@pytest.mark.parametrize('mutation',['source','declaration','before','partial','classification','demand','reason','duplicate','missing'])
def test_parser_metadata_projection_rejects_inconsistent_capture(monkeypatch,mutation):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,package_manifest
    before,captured,document,_=_parser_metadata_synthetic_fixture();row=document['namespace']['objects'][0]
    if mutation=='source':next(iter(captured['body']['sources'].values()))['source_sha256']='sha256:'+'b'*64
    elif mutation=='declaration':captured['body']['declarations_digest']='sha256:'+'b'*64
    elif mutation=='before':captured['before_digest']='sha256:'+'b'*64
    elif mutation=='partial':row['payload']['representation_role']=carry._PARSER_METADATA_DECLARATIONS[row['object_id']]['representation_role']
    elif mutation=='classification':row['classification']['FINBOT']['status']='APPLIES'
    elif mutation=='demand':row['obligations'].clear()
    elif mutation=='reason':row['reason']='unreviewed'
    elif mutation=='duplicate':document['namespace']['objects'].append(deepcopy(row))
    elif mutation=='missing':document['namespace']['objects'].remove(row)
    if mutation not in {'source','declaration','before'}:
        before=carry.canonical_bytes(document)+b'\n';captured['before_digest']=carry._review_bytes_digest(before)
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(carry,'_review_parts',_parser_metadata_synthetic_parts)
    monkeypatch.setattr(package_manifest,'validate_bridge',lambda _: (_ for _ in ()).throw(AssertionError('unexpected bridge')))
    with pytest.raises(ValueError,match='PARSER_METADATA_'):
        carry.parser_owner_metadata_document(before,captured)


def test_parser_metadata_transition_fresh_capture_and_exact_bytes(monkeypatch):
    from pathlib import Path
    from verifier.runtime import package_source_profile_carry as carry,package_manifest_refresh as refresh
    before,captured,_,_=_parser_metadata_synthetic_fixture();calls=[]
    def capture(root,selected,*,allowed_after):
        calls.append((selected,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_parser_owner_metadata',capture)
    monkeypatch.setattr(carry,'parser_owner_metadata_document',lambda *_:(b'after',{}))
    carry.require_parser_owner_metadata_transition(Path('.'),before,b'after',expected_review_digest=captured['review_digest'])
    assert calls==[(before,b'after')]
    with pytest.raises(ValueError,match='PARSER_METADATA_TRANSITION_DIFFERS'):
        carry.require_parser_owner_metadata_transition(Path('.'),before,b'forged',expected_review_digest=captured['review_digest'])
    with pytest.raises(ValueError,match='PARSER_METADATA_INPUT_BINDING_DIFFERS'):
        carry.require_parser_owner_metadata_transition(Path('.'),before,b'after',expected_review_digest='sha256:'+'0'*64)
    coverage=[]
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda value,**_:coverage.append(value))
    plan={'root':'.','pending_profile_operation':refresh.PARSER_METADATA_OPERATION,'pending_review_digest':captured['review_digest']}
    refresh._require_plan_non_weakening(plan,{'before':1},{'after':1},before_bytes=before,after_bytes=b'after')
    assert calls[-1]==(before,b'after') and coverage==[{'before':1},{'after':1}]


@pytest.mark.parametrize('mutation',['none','source','census','ledger','logical-owner','physical-owner','foreign-provider','third-registry'])
def test_parser_metadata_capture_is_stable_only_across_exact_before_after(tmp_path,monkeypatch,mutation):
    """Synthetic boundary control; providers/census/compiler are explicit doubles."""
    from copy import deepcopy
    from dataclasses import make_dataclass
    from pathlib import Path
    from types import SimpleNamespace
    from verifier.runtime import package_source_profile_carry as carry,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime import namespace_contracts,tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    before,_,document,profile=_parser_metadata_synthetic_fixture()
    after_doc=deepcopy(document)
    for row in after_doc['namespace']['objects']:
        if row['object_id'] in carry._PARSER_METADATA_DECLARATIONS:
            row['payload']['representation_role']=carry._PARSER_METADATA_DECLARATIONS[row['object_id']]['representation_role']
    after=carry.canonical_bytes(after_doc)+b'\n'
    (tmp_path/'objects.vstd').write_bytes(before)
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    modules=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,
             namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in modules:
        path=tmp_path/'src'/Path(*module.__name__.split('.')).with_suffix('.py')
        path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'# synthetic provider\n')
        monkeypatch.setattr(module,'__file__',str(path))
    bindings=deepcopy(carry._PARSER_METADATA_SOURCES);files={};records=[]
    for path,binding in bindings.items():
        target=tmp_path/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b'# synthetic selected source\n')
        digest=carry._review_bytes_digest(target.read_bytes());binding['source_sha256']=digest;binding['semantic_sha256']=digest
        files[path]=digest;records.append(path+'\tpython-location-free-ast\t'+digest+'\t0')
    monkeypatch.setattr(carry,'_PARSER_METADATA_SOURCES',bindings)
    monkeypatch.setattr(carry,'_review_parts',_parser_metadata_synthetic_parts)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':records})
    Spec=make_dataclass('ParserMetadataSpec',list(next(iter(carry._PARSER_METADATA_DECLARATIONS.values())).keys()-{'prior_role'}))
    specs=[]
    for item in carry._PARSER_METADATA_DECLARATIONS.values():
        specs.append(Spec(**{k:deepcopy(v) for k,v in item.items() if k!='prior_role'}))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',tuple(specs))
    monkeypatch.setattr(retained,'ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS',())
    mode={'value':None};count={'value':0}
    def inventory(_):
        count['value']+=1
        result={**files,'reasons.vstd':carry._review_bytes_digest((tmp_path/'reasons.vstd').read_bytes()),
                'objects.vstd':carry._review_bytes_digest((tmp_path/'objects.vstd').read_bytes())}
        if mode['value']=='census' and count['value']%2==0:result['unrelated.py']='sha256:'+'f'*64
        return {'inventory':result,'unavailable':None}
    monkeypatch.setattr(migration,'_capture_source_inventory',inventory)
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda a,b:{'status':'BOUND' if a==b else 'MOVED'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda _,p:{k:bindings[p][k] for k in ('source_sha256','semantic_kind','semantic_sha256')})
    def owners(_root,_owners,_rows):
        logical={p:{b['owner']} for p,b in bindings.items()}
        physical={((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{b['owner']} for p,b in bindings.items()}
        if mode['value']=='logical-owner':next(iter(logical.values())).add('other')
        if mode['value']=='physical-owner':next(iter(physical.values())).add('other')
        return logical,physical
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',owners)
    def selection(_):
        return SimpleNamespace(authority={'sha256':carry._review_bytes_digest(ledger)},ir_digest='sha256:'+'c'*64)
    monkeypatch.setattr(integration,'select_root_reasons',selection)
    first=carry.capture_parser_owner_metadata(tmp_path,before)
    (tmp_path/'objects.vstd').write_bytes(after)
    second=carry.capture_parser_owner_metadata(tmp_path,before,allowed_after=after)
    third=carry.capture_parser_owner_metadata(tmp_path,after)
    assert first['review_digest']==second['review_digest']==third['review_digest']
    mode['value']=mutation
    if mutation=='none':return
    if mutation=='source':(tmp_path/next(iter(bindings))).write_bytes(b'changed')
    elif mutation=='ledger':(tmp_path/'reasons.vstd').write_bytes(b'changed')
    elif mutation=='foreign-provider':monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign.py'))
    elif mutation=='third-registry':(tmp_path/'objects.vstd').write_bytes(b'third')
    with pytest.raises(ValueError,match='PARSER_METADATA_'):
        carry.capture_parser_owner_metadata(tmp_path,before,allowed_after=after)


def _receipt_reason_candidate_fixture(monkeypatch):
    """Synthetic data only; never an authoritative owner capture."""
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts,package_semantic_ownership as ownership,package_manifest
    spec=next(s for s in ownership.SEMANTIC_OWNERSHIP_SPECS if s.object_id==carry._RECEIPT_REASON_OWNER)
    row={'object_id':carry._RECEIPT_REASON_OWNER,'kind':spec.primary_kind,
         'payload':{'representation_role':spec.representation_role},'reason':carry._RECEIPT_REASON_OLD,
         'specializations':list(spec.specializations),'operands':{k:list(v) for k,v in spec.operands},
         'surfaces':['file:'+carry._RECEIPT_REASON_SOURCE]+['python:'+carry._RECEIPT_REASON_SOURCE+':synthetic_'+str(n) for n in range(22)],
         'classification':{'FINBOT':{'status':'UNRESOLVED'}},'obligations':{}}
    monkeypatch.setattr(carry,'_RECEIPT_REASON_SURFACES_SHA',carry.value_digest(row['surfaces']))
    kinds=('ACTUATOR','ASSET','CONTROLLER','FINBOT','LEDGER','MARKET','MEASUREMENT','POLICY','PROTOCOL','ROBOT','SENSOR')
    requirements=[];proofs=[];pending=[];digest='sha256:'+'a'*64
    for kind in kinds:
        for n in range(1,4):
            aid=f'{kind}-0.{n}-synthetic';reason='reason-'+kind
            answer={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                    'evidence':[{'path':carry._RECEIPT_REASON_SOURCE,'sha256':carry._RECEIPT_REASON_SOURCE_SHA}],
                    'declaration':{'field':'NOT_ESTABLISHED'}}
            row['obligations'][aid]=answer;requirements.append({'id':aid,'kind':kind,'declaration_fields':['field']})
            key=[carry._RECEIPT_REASON_SOURCE,carry._RECEIPT_REASON_OWNER,'obligations',aid];pending.append(key)
            proofs.append({'coordinate':key.copy(),'answer_digest':carry.value_digest(answer),'reason_id':reason,'kind':kind})
    proofs.sort(key=lambda x:x['coordinate']);profile={'pending':pending};document={'objects':[],'representation_updates':[],
        'namespace':{'objects':[row]}}
    before=carry.canonical_bytes(document)+b'\n'
    current=deepcopy(row);current['reason']=carry._RECEIPT_REASON_NEW
    body={'schema_version':'verifier-receipt-owner-reason-review-1','spec_digest':carry._RECEIPT_REASON_SPEC_SHA,
          'current_row_digest':carry.value_digest(current),'source_profile_digest':carry.value_digest(profile),
          'source_identity':{'source_sha256':carry._RECEIPT_REASON_SOURCE_SHA,'semantic_kind':'python-location-free-ast',
                             'semantic_sha256':carry._RECEIPT_REASON_SEMANTIC_SHA},
          'ledger_sha256':digest,'reason_ir_digest':digest,'registry_digest':carry.value_digest(requirements),
          'source_census_digest':digest,'logical_ownership_digest':digest,'provider_sources':{'synthetic.py':digest},
          'answer_proofs':proofs}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    def parts(raw):
        d=json.loads(raw);return d,d['namespace']['objects'],profile
    monkeypatch.setattr(carry,'_review_parts',parts)
    monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {})
    monkeypatch.setattr(carry,'_recorded',lambda _:set())
    monkeypatch.setattr(carry,'expected_associations',lambda _:{tuple(key) for key in pending})
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements)
    monkeypatch.setattr(package_manifest,'validate_bridge',lambda _:())
    return before,captured,row,requirements


def test_receipt_reason_projection_changes_only_reason_and_is_idempotent(monkeypatch):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,_=_receipt_reason_candidate_fixture(monkeypatch);old=deepcopy(row)
    after,state=carry.receipt_owner_reason_document(before,captured)
    changed=json.loads(after)['namespace']['objects'][0]
    old['reason']=carry._RECEIPT_REASON_NEW
    assert changed==old and state['reason_rows_changed']==1 and state['promoted_association_count']==0
    again=deepcopy(captured);again['before_digest']=carry._review_bytes_digest(after)
    repeated,repeated_state=carry.receipt_owner_reason_document(after,again)
    assert repeated==after and repeated_state['reason_rows_changed']==0
    assert repeated_state['review_digest']==state['review_digest']


@pytest.mark.parametrize('mutation',['owner','reason','surfaces','specialization','profile','source','extra-answer','foreign-owner','answer','ledger-proof','before'],
                         ids=['owner','reason','surfaces','specialization','profile','source','extra-answer','foreign-owner','answer','ledger-proof','before'])
def test_receipt_reason_projection_refuses_resealed_forgery(monkeypatch,mutation):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements=_receipt_reason_candidate_fixture(monkeypatch);document=json.loads(before)
    if mutation=='owner':document['namespace']['objects'][0]['object_id']='different-owner'
    elif mutation=='reason':document['namespace']['objects'][0]['reason']='forged reason'
    elif mutation=='surfaces':document['namespace']['objects'][0]['surfaces'][1]+='_forged'
    elif mutation=='specialization':document['namespace']['objects'][0]['specializations'].append('FINBOT')
    elif mutation=='profile':captured['body']['source_profile_digest']='sha256:'+'b'*64
    elif mutation=='source':captured['body']['source_identity']['source_sha256']='sha256:'+'b'*64
    elif mutation=='extra-answer':captured['body']['answer_proofs'][0]['coordinate'][3]='ACTUATOR-0.9-forged'
    elif mutation=='foreign-owner':captured['body']['answer_proofs'][0]['coordinate'][1]='different-owner'
    elif mutation=='answer':captured['body']['answer_proofs'][0]['answer_digest']='sha256:'+'b'*64
    elif mutation=='ledger-proof':captured['body']['answer_proofs'][0]['reason_id']='forged'
    elif mutation=='before':before=b'bad-before'
    if mutation in {'owner','reason','surfaces','specialization'}:
        before=carry.canonical_bytes(document)+b'\n';captured['before_digest']=carry._review_bytes_digest(before)
    captured['review_digest']=carry.value_digest(captured['body'])
    with pytest.raises((ValueError,KeyError,TypeError),match='RECEIPT_REASON_'):
        carry.receipt_owner_reason_document(before,captured)


def test_receipt_reason_dispatch_requires_fresh_transition(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh,package_source_profile_carry as carry
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda *_a,**_k:None);calls=[]
    monkeypatch.setattr(carry,'require_receipt_owner_reason_transition',lambda *a,**k:calls.append((a,k)))
    plan={'pending_profile_operation':refresh.RECEIPT_REASON_OPERATION,'pending_review_digest':'sha256:'+'a'*64,'root':'.'}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert len(calls)==1 and calls[0][0][1:]==(b'before',b'after')
    assert calls[0][1]['expected_review_digest']==plan['pending_review_digest']


@pytest.mark.parametrize('mutation',['none','source','ledger','third-registry','foreign-provider'],
                         ids=['stable-before-after','source','ledger','third-registry','foreign-provider'])
def test_receipt_reason_capture_rederives_and_guards(tmp_path,monkeypatch,mutation):
    """Synthetic selected-root model; never genuine owner/source authority."""
    from types import SimpleNamespace
    from copy import deepcopy
    import hashlib
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime import tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    source=Path(receipt.__file__).read_bytes();before,after=b'before-registry',b'after-registry';live=[before]
    sha=lambda raw:'sha256:'+hashlib.sha256(raw).hexdigest()
    assert sha(source)==carry._RECEIPT_REASON_SOURCE_SHA
    target=tmp_path/carry._RECEIPT_REASON_SOURCE;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(source)
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    spec=next(s for s in ownership.SEMANTIC_OWNERSHIP_SPECS if s.object_id==carry._RECEIPT_REASON_OWNER)
    row={'object_id':carry._RECEIPT_REASON_OWNER,'kind':spec.primary_kind,'payload':{'representation_role':spec.representation_role},
         'reason':carry._RECEIPT_REASON_OLD,'specializations':list(spec.specializations),
         'operands':{k:list(v) for k,v in spec.operands},
         'surfaces':['file:'+carry._RECEIPT_REASON_SOURCE]+['python:'+carry._RECEIPT_REASON_SOURCE+':synthetic_'+str(n) for n in range(22)],
         'classification':{'FINBOT':{'status':'UNRESOLVED'}},'obligations':{}}
    monkeypatch.setattr(carry,'_RECEIPT_REASON_SURFACES_SHA',carry.value_digest(row['surfaces']))
    kinds=('ACTUATOR','ASSET','CONTROLLER','FINBOT','LEDGER','MARKET','MEASUREMENT','POLICY','PROTOCOL','ROBOT','SENSOR')
    requirements=[];classes=[];decisions=[]
    for kind in kinds:
        reason='synthetic-'+kind;classes.append({'object_id':carry._RECEIPT_REASON_OWNER,'object_kind':kind,'decision':'APPLIES','reason_id':reason})
        for n in range(1,4):
            aid=f'{kind}-0.{n}-synthetic';row['obligations'][aid]={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                'evidence':[{'path':carry._RECEIPT_REASON_SOURCE,'sha256':carry._RECEIPT_REASON_SOURCE_SHA}],
                'declaration':{'field':'NOT_ESTABLISHED'}}
            requirements.append({'id':aid,'kind':kind,'declaration_fields':['field']})
            decisions.append({'object_id':carry._RECEIPT_REASON_OWNER,'coordinate':aid,'decision':'REQUIRED'})
    pending=[[carry._RECEIPT_REASON_SOURCE,carry._RECEIPT_REASON_OWNER,'obligations',r['id']] for r in requirements]
    profile={'pending':pending};document={'namespace':{},'objects':[],'representation_updates':[]}
    monkeypatch.setattr(carry,'_review_parts',lambda _: (deepcopy(document),[deepcopy(row)],deepcopy(profile)))
    monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':[f'{carry._RECEIPT_REASON_SOURCE}\tpython-location-free-ast\t{carry._RECEIPT_REASON_SEMANTIC_SHA}\t0']})
    monkeypatch.setattr(carry,'_recorded',lambda _:set())
    def physical(_root,_owners,_rows):
        metadata=target.stat();return {carry._RECEIPT_REASON_SOURCE:{carry._RECEIPT_REASON_OWNER}},{(metadata.st_dev,metadata.st_ino):{carry._RECEIPT_REASON_OWNER}}
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',(spec,))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',())
    def regular(path,**_kwargs):return live[0] if Path(path)==tmp_path/'objects.vstd' else b'provider'
    monkeypatch.setattr(carry,'_read_review_regular',regular)
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    package=tmp_path/'src/verifier'
    providers=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,
               namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in providers:
        expected=package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')
        monkeypatch.setattr(module,'__file__',str(expected))
    files={carry._RECEIPT_REASON_SOURCE:carry._RECEIPT_REASON_SOURCE_SHA}
    monkeypatch.setattr(migration,'_capture_source_inventory',lambda _: {'inventory':deepcopy(files)})
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda *_:{'status':'BOUND'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda *_:{'source_sha256':carry._RECEIPT_REASON_SOURCE_SHA,
        'semantic_kind':'python-location-free-ast','semantic_sha256':carry._RECEIPT_REASON_SEMANTIC_SHA})
    def regenerate(_root,selected,_observed,_registry):selected[carry._RECEIPT_REASON_OWNER]['obligations']=deepcopy(row['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',regenerate)
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:deepcopy(requirements))
    digest='sha256:'+'b'*64
    selection=SimpleNamespace(authority={'sha256':sha(ledger)},ir_digest=digest,classification_decisions=classes,obligation_decisions=decisions)
    monkeypatch.setattr(integration,'select_root_reasons',lambda _:selection)
    first=carry.capture_receipt_owner_reason(tmp_path,before);assert len(first['body']['answer_proofs'])==33
    live[0]=after
    second=carry.capture_receipt_owner_reason(tmp_path,before,allowed_after=after)
    assert first['review_digest']==second['review_digest']
    if mutation=='source':
        target.write_bytes(b'mutated')
        with pytest.raises(ValueError,match='RECEIPT_REASON_SOURCE_DIFFERS'):
            carry.capture_receipt_owner_reason(tmp_path,before,allowed_after=after)
    elif mutation=='ledger':
        selection.classification_decisions[0]['decision']='UNRESOLVED'
        with pytest.raises(ValueError,match='RECEIPT_REASON_DEMAND_RECONSTRUCTION_DIFFERS'):
            carry.capture_receipt_owner_reason(tmp_path,before,allowed_after=after)
    elif mutation=='third-registry':
        live[0]=b'third-registry'
        with pytest.raises(ValueError,match='RECEIPT_REASON_LIVE_PREIMAGE_DIFFERS'):
            carry.capture_receipt_owner_reason(tmp_path,before,allowed_after=after)
    elif mutation=='foreign-provider':
        monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign_provider.py'))
        with pytest.raises(ValueError,match='RECEIPT_REASON_PROVIDER_ORIGIN_DIFFERS'):
            carry.capture_receipt_owner_reason(tmp_path,before,allowed_after=after)


def _inventory_findings_metadata_synthetic_fixture():
    """Finite transport data; this is not a genuine source capture."""
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry
    rows=[]
    for owner, item in sorted(carry._INVENTORY_FINDINGS_METADATA_DECLARATIONS.items()):
        rows.append({'object_id':owner,'kind':item['primary_kind'],'specializations':deepcopy(item['specializations']),
            'payload':{'representation_role':item['prior_role']},'operands':{},
            'reason':item['necessity_reason']+' Boundary: '+item['consequence_boundary'],
            'surfaces':['file:'+p for p in item['owned_paths']],
            'classification':{'FINBOT':{'status':'UNRESOLVED','reason':'preserve','evidence':[]}},
            'obligations':{'ACTUATOR-0.1-synthetic':{'reason':'preserve','declaration':{'fulfillment':'NOT_ESTABLISHED'},'evidence':[]}}})
    profile={'pending':'synthetic-unchanged-pending','recorded_profile':'synthetic-unchanged-recorded'}
    rows.append({'object_id':'vstd-package-graph','payload':{'source_semantic_profile':deepcopy(profile)}})
    document={'objects':[],'representation_updates':[],'namespace':{'objects':rows},'unrelated':'preserve'}
    before=carry.canonical_bytes(document)+b'\n'
    normalized=carry._inventory_findings_metadata_current_rows(document,rows)
    digest='sha256:'+'a'*64
    body={'schema_version':carry._INVENTORY_FINDINGS_METADATA_SCHEMA,'declarations_digest':carry.value_digest(carry._INVENTORY_FINDINGS_METADATA_DECLARATIONS),
          'sources':deepcopy(carry._INVENTORY_FINDINGS_METADATA_SOURCES),'current_rows_digest':carry.value_digest(normalized),
          'source_profile_digest':carry.value_digest(profile),'ledger_sha256':digest,'reason_ir_digest':digest,
          'source_census_digest':digest,'logical_ownership_digest':digest,'provider_sources':{'runtime/fixture.py':digest}}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    return before,captured,document,profile


def _inventory_findings_metadata_synthetic_parts(raw):
    import json
    document=json.loads(raw)
    rows=document['namespace']['objects']
    profile=next(r for r in rows if r['object_id']=='vstd-package-graph')['payload']['source_semantic_profile']
    return document,rows,profile


def test_inventory_findings_metadata_projection_preserves_all_answers_and_pending(monkeypatch):
    import json
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,package_manifest
    before,captured,document,profile=_inventory_findings_metadata_synthetic_fixture();original=deepcopy(document);bridge=[]
    monkeypatch.setattr(carry,'_review_parts',_inventory_findings_metadata_synthetic_parts)
    monkeypatch.setattr(package_manifest,'validate_bridge',lambda value:bridge.append(deepcopy(value)))
    after,state=carry.inventory_findings_metadata_document(before,captured);value=json.loads(after)
    assert document==original and state['metadata_rows_changed']==2 and state['promoted_association_count']==0
    assert bridge==[value] and value['unrelated']==original['unrelated']
    for old,new in zip(original['namespace']['objects'],value['namespace']['objects']):
        if old['object_id'] in carry._INVENTORY_FINDINGS_METADATA_DECLARATIONS:
            assert {k:v for k,v in old.items() if k!='payload'}=={k:v for k,v in new.items() if k!='payload'}
            assert new['payload']=={'representation_role':carry._INVENTORY_FINDINGS_METADATA_DECLARATIONS[old['object_id']]['representation_role']}
        else:assert new==old
    again=deepcopy(captured);again['before_digest']=carry._review_bytes_digest(after)
    unchanged,noop=carry.inventory_findings_metadata_document(after,again)
    assert unchanged==after and noop['metadata_rows_changed']==0 and noop['promoted_association_count']==0
    assert len(bridge)==1


@pytest.mark.parametrize('mutation',['source','declaration','before','partial','classification','demand','reason','duplicate','missing','role-predicate'])
def test_inventory_findings_metadata_projection_rejects_inconsistent_capture(monkeypatch,mutation):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,package_manifest
    before,captured,document,_=_inventory_findings_metadata_synthetic_fixture();row=document['namespace']['objects'][0]
    if mutation=='source':next(iter(captured['body']['sources'].values()))['source_sha256']='sha256:'+'b'*64
    elif mutation=='declaration':captured['body']['declarations_digest']='sha256:'+'b'*64
    elif mutation=='before':captured['before_digest']='sha256:'+'b'*64
    elif mutation=='partial':row['payload']['representation_role']=carry._INVENTORY_FINDINGS_METADATA_DECLARATIONS[row['object_id']]['representation_role']
    elif mutation=='classification':row['classification']['FINBOT']['status']='APPLIES'
    elif mutation=='demand':row['obligations'].clear()
    elif mutation=='reason':row['reason']='unreviewed'
    elif mutation=='duplicate':document['namespace']['objects'].append(deepcopy(row))
    elif mutation=='missing':document['namespace']['objects'].remove(row)
    elif mutation=='role-predicate':
        from verifier.runtime import package_manifest_migration as migration
        monkeypatch.setattr(migration,'_is_exact_reviewed_representation_role_transition',lambda *_:False)
    if mutation not in {'source','declaration','before'}:
        before=carry.canonical_bytes(document)+b'\n';captured['before_digest']=carry._review_bytes_digest(before)
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(carry,'_review_parts',_inventory_findings_metadata_synthetic_parts)
    monkeypatch.setattr(package_manifest,'validate_bridge',lambda _: (_ for _ in ()).throw(AssertionError('unexpected bridge')))
    with pytest.raises(ValueError,match='INVENTORY_FINDINGS_METADATA_'):
        carry.inventory_findings_metadata_document(before,captured)


def test_inventory_findings_metadata_transition_fresh_capture_and_exact_bytes(monkeypatch):
    from pathlib import Path
    from verifier.runtime import package_source_profile_carry as carry,package_manifest_refresh as refresh
    before,captured,_,_=_inventory_findings_metadata_synthetic_fixture();calls=[]
    def capture(root,selected,*,allowed_after):
        calls.append((selected,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_inventory_findings_metadata',capture)
    monkeypatch.setattr(carry,'inventory_findings_metadata_document',lambda *_:(b'after',{}))
    carry.require_inventory_findings_metadata_transition(Path('.'),before,b'after',expected_review_digest=captured['review_digest'])
    assert calls==[(before,b'after')]
    with pytest.raises(ValueError,match='INVENTORY_FINDINGS_METADATA_TRANSITION_DIFFERS'):
        carry.require_inventory_findings_metadata_transition(Path('.'),before,b'forged',expected_review_digest=captured['review_digest'])
    with pytest.raises(ValueError,match='INVENTORY_FINDINGS_METADATA_INPUT_BINDING_DIFFERS'):
        carry.require_inventory_findings_metadata_transition(Path('.'),before,b'after',expected_review_digest='sha256:'+'0'*64)
    coverage=[]
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda value,**_:coverage.append(value))
    plan={'root':'.','pending_profile_operation':refresh.INVENTORY_FINDINGS_METADATA_OPERATION,'pending_review_digest':captured['review_digest']}
    refresh._require_plan_non_weakening(plan,{'before':1},{'after':1},before_bytes=before,after_bytes=b'after')
    assert calls[-1]==(before,b'after') and coverage==[{'before':1},{'after':1}]


@pytest.mark.parametrize('mutation',['none','source','census','ledger','logical-owner','physical-owner','foreign-provider','third-registry'])
def test_inventory_findings_metadata_capture_is_stable_only_across_exact_before_after(tmp_path,monkeypatch,mutation):
    """Synthetic boundary control; providers/census/compiler are explicit doubles."""
    from copy import deepcopy
    from dataclasses import make_dataclass
    from pathlib import Path
    from types import SimpleNamespace
    from verifier.runtime import package_source_profile_carry as carry,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime import namespace_contracts,tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    before,_,document,profile=_inventory_findings_metadata_synthetic_fixture()
    after_doc=deepcopy(document)
    for row in after_doc['namespace']['objects']:
        if row['object_id'] in carry._INVENTORY_FINDINGS_METADATA_DECLARATIONS:
            row['payload']['representation_role']=carry._INVENTORY_FINDINGS_METADATA_DECLARATIONS[row['object_id']]['representation_role']
    after=carry.canonical_bytes(after_doc)+b'\n'
    (tmp_path/'objects.vstd').write_bytes(before)
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    modules=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,
             namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in modules:
        path=tmp_path/'src'/Path(*module.__name__.split('.')).with_suffix('.py')
        path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'# synthetic provider\n')
        monkeypatch.setattr(module,'__file__',str(path))
    bindings=deepcopy(carry._INVENTORY_FINDINGS_METADATA_SOURCES);files={};records=[]
    for path,binding in bindings.items():
        target=tmp_path/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b'# synthetic selected source\n')
        digest=carry._review_bytes_digest(target.read_bytes());binding['source_sha256']=digest;binding['semantic_sha256']=digest
        files[path]=digest;records.append(path+'\tpython-location-free-ast\t'+digest+'\t0')
    monkeypatch.setattr(carry,'_INVENTORY_FINDINGS_METADATA_SOURCES',bindings)
    monkeypatch.setattr(carry,'_review_parts',_inventory_findings_metadata_synthetic_parts)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':records})
    Spec=make_dataclass('InventoryFindingsMetadataSpec',list(next(iter(carry._INVENTORY_FINDINGS_METADATA_DECLARATIONS.values())).keys()-{'prior_role'}))
    specs=[]
    for item in carry._INVENTORY_FINDINGS_METADATA_DECLARATIONS.values():
        specs.append(Spec(**{k:deepcopy(v) for k,v in item.items() if k!='prior_role'}))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',tuple(specs))
    monkeypatch.setattr(retained,'ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS',())
    mode={'value':None};count={'value':0}
    def inventory(_):
        count['value']+=1
        result={**files,'reasons.vstd':carry._review_bytes_digest((tmp_path/'reasons.vstd').read_bytes()),
                'objects.vstd':carry._review_bytes_digest((tmp_path/'objects.vstd').read_bytes())}
        if mode['value']=='census' and count['value']%2==0:result['unrelated.py']='sha256:'+'f'*64
        return {'inventory':result,'unavailable':None}
    monkeypatch.setattr(migration,'_capture_source_inventory',inventory)
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda a,b:{'status':'BOUND' if a==b else 'MOVED'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda _,p:{k:bindings[p][k] for k in ('source_sha256','semantic_kind','semantic_sha256')})
    def owners(_root,_owners,_rows):
        logical={p:{b['owner']} for p,b in bindings.items()}
        physical={((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{b['owner']} for p,b in bindings.items()}
        if mode['value']=='logical-owner':next(iter(logical.values())).add('other')
        if mode['value']=='physical-owner':next(iter(physical.values())).add('other')
        return logical,physical
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',owners)
    def selection(_):
        return SimpleNamespace(authority={'sha256':carry._review_bytes_digest(ledger)},ir_digest='sha256:'+'c'*64)
    monkeypatch.setattr(integration,'select_root_reasons',selection)
    first=carry.capture_inventory_findings_metadata(tmp_path,before)
    (tmp_path/'objects.vstd').write_bytes(after)
    second=carry.capture_inventory_findings_metadata(tmp_path,before,allowed_after=after)
    third=carry.capture_inventory_findings_metadata(tmp_path,after)
    assert first['review_digest']==second['review_digest']==third['review_digest']
    mode['value']=mutation
    if mutation=='none':return
    if mutation=='source':(tmp_path/next(iter(bindings))).write_bytes(b'changed')
    elif mutation=='ledger':(tmp_path/'reasons.vstd').write_bytes(b'changed')
    elif mutation=='foreign-provider':monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign.py'))
    elif mutation=='third-registry':(tmp_path/'objects.vstd').write_bytes(b'third')
    with pytest.raises(ValueError,match='INVENTORY_FINDINGS_METADATA_'):
        carry.capture_inventory_findings_metadata(tmp_path,before,allowed_after=after)


"""Synthetic controls for the separate retained DATA demand operation."""
from pathlib import Path
from copy import deepcopy
import pytest


def _data_authored_candidate_fixture(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts
    owner=carry._DATA_AUTHORED_OWNER;target=carry._DATA_AUTHORED_TARGET;digest='sha256:'+'a'*64
    row={'object_id':owner,'kind':'DATA','payload':{'representation_role':'package-data'},'reason':'synthetic',
         'specializations':[],'operands':{},'surfaces':['file:'+p for p in carry._DATA_AUTHORED_SOURCES],
         'classification':{'DATA':{'status':'APPLIES'},'FINBOT':{'status':'UNRESOLVED'}},'obligations':{}}
    metadata={k:row[k] for k in ('object_id','kind','payload','reason','specializations','operands','surfaces')}
    monkeypatch.setattr(carry,'_DATA_AUTHORED_METADATA_DIGEST',carry.value_digest(metadata))
    monkeypatch.setattr(carry,'_DATA_AUTHORED_PRIMARY_DIGEST',carry.value_digest(row['classification']['DATA']))
    requirements=[];answers=[]
    for kind in sorted(carry._DATA_AUTHORED_KINDS):
        reason='synthetic-'+kind
        for n in range(1,4):
            aid=f'{kind}-0.{n}-synthetic'
            answer={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                    'evidence':[{'path':target,'sha256':carry._DATA_AUTHORED_SOURCES[target][0]}],
                    'declaration':{'field':'NOT_ESTABLISHED'}}
            row['obligations'][aid]=answer;requirements.append({'id':aid,'kind':kind,'declaration_fields':['field']})
            answers.append({'coordinate':[target,owner,'obligations',aid],'answer_digest':carry.value_digest(answer),'reason_id':reason,'kind':kind})
    answers.sort(key=lambda x:x['coordinate']);before=b'synthetic-before'
    source_proofs={path:{'source_sha256':raw,'semantic_kind':'python-location-free-ast','semantic_sha256':sem}
                   for path,(raw,sem) in carry._DATA_AUTHORED_SOURCES.items()}
    body={'schema_version':'verifier-retained-data-authored-demands-1','owner_row_digest':carry.value_digest(row),
          'audit_digest':carry._DATA_AUTHORED_AUDIT_DIGEST,'metadata_digest':carry._DATA_AUTHORED_METADATA_DIGEST,
          'primary_digest':carry._DATA_AUTHORED_PRIMARY_DIGEST,'source_proofs':source_proofs,'ledger_sha256':digest,
          'reason_ir_digest':digest,'registry_digest':carry.value_digest(requirements),'source_census_digest':digest,
          'logical_ownership_digest':digest,'provider_sources':{'synthetic.py':digest},'answers':answers}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    monkeypatch.setattr(carry,'_review_parts',lambda _:({'namespace':{}},[row],{}))
    monkeypatch.setattr(carry,'expected_associations',lambda _:{(target,owner,'obligations',r['id']) for r in requirements})
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements)
    return before,captured,row,requirements


def test_data_authored_projection_retains_role_and_thirty_answers(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,_=_data_authored_candidate_fixture(monkeypatch);prior=deepcopy(row);seen={}
    def reducer(source,document,rows,profile,eligible,sources,review_digest):
        seen.update(eligible=eligible,sources=sources);return b'synthetic-after',{'promoted_association_count':len(eligible)}
    monkeypatch.setattr(carry,'_project_demand_associations',reducer)
    after,state=carry.data_authored_demands_document(before,captured)
    assert after==b'synthetic-after' and state['promoted_association_count']==30 and row==prior
    assert len(seen['eligible'])==30 and all(key[2]=='obligations' for key in seen['eligible'])
    assert sum(key[3].startswith('FINBOT-') for key in seen['eligible'])==3
    assert row['classification']['FINBOT']['status']=='UNRESOLVED'


@pytest.mark.parametrize('mutation',['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'],
                         ids=['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'])
def test_data_authored_projection_refuses_resealed_forgery(monkeypatch,mutation):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements=_data_authored_candidate_fixture(monkeypatch);answer=captured['body']['answers'][0]
    if mutation=='classification':answer['coordinate'][2]='classifications'
    elif mutation=='owner':answer['coordinate'][1]='different-owner'
    elif mutation=='audit':captured['body']['audit_digest']='sha256:'+'b'*64
    elif mutation=='metadata':row['payload']['representation_role']='forged'
    elif mutation=='primary':row['classification']['DATA']['status']='UNRESOLVED'
    elif mutation=='source':captured['body']['source_proofs'][carry._DATA_AUTHORED_TARGET]['semantic_sha256']='sha256:'+'b'*64
    elif mutation=='duplicate':captured['body']['answers'][1]=deepcopy(answer)
    elif mutation=='extra-id':answer['coordinate'][3]=answer['kind']+'-0.9-forged'
    elif mutation=='answer':answer['answer_digest']='sha256:'+'b'*64
    elif mutation=='reason-id':answer['reason_id']='forged'
    elif mutation=='before':before=b'different-before'
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(carry,'_project_demand_associations',lambda *_: (_ for _ in ()).throw(AssertionError('unexpected reducer')))
    with pytest.raises((ValueError,TypeError,KeyError),match='DATA_AUTHORED_'):
        carry.data_authored_demands_document(before,captured)


def test_data_authored_transition_recaptures_exact_after(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,_,_=_data_authored_candidate_fixture(monkeypatch);calls=[]
    def capture(root,selected,*,allowed_after):calls.append((selected,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_data_authored_demands',capture)
    monkeypatch.setattr(carry,'data_authored_demands_document',lambda *_:(b'synthetic-after',{}))
    carry.require_data_authored_demand_transition(Path('.'),before,b'synthetic-after',expected_review_digest=captured['review_digest'])
    assert calls==[(before,b'synthetic-after')]
    with pytest.raises(ValueError,match='DATA_AUTHORED_DOCUMENT_TRANSITION_DIFFERS'):
        carry.require_data_authored_demand_transition(Path('.'),before,b'forged-after',expected_review_digest=captured['review_digest'])


def test_data_authored_dispatch_rechecks_root(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh,package_source_profile_carry as carry
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda *_a,**_k:None);seen=[]
    monkeypatch.setattr(carry,'require_data_authored_demand_transition',lambda *a,**k:seen.append((a,k)))
    plan={'pending_profile_operation':refresh.DATA_AUTHORED_DEMAND_OPERATION,'pending_review_digest':'sha256:'+'a'*64,'root':'.'}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert len(seen)==1 and seen[0][0][1:]==(b'before',b'after')
    assert seen[0][1]['expected_review_digest']==plan['pending_review_digest']


@pytest.mark.parametrize('mutation',['none','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'],
                         ids=['stable-before-after','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'])
def test_data_authored_capture_rederives_and_guards(tmp_path,monkeypatch,mutation):
    """Synthetic selected-root model; no native source authority is claimed."""
    from dataclasses import dataclass,asdict
    from types import SimpleNamespace
    import hashlib
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime import tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    _,_,row,requirements=_data_authored_candidate_fixture(monkeypatch)
    before,after=b'before-registry',b'after-registry';live=[before];sha=lambda raw:'sha256:'+hashlib.sha256(raw).hexdigest()
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    paths=sorted(carry._DATA_AUTHORED_SOURCES)
    sources={}
    for path in paths:
        file=tmp_path/path;file.parent.mkdir(parents=True,exist_ok=True);raw=('source:'+path).encode();file.write_bytes(raw)
        sources[path]=(sha(raw),'sha256:'+'b'*64)
    monkeypatch.setattr(carry,'_DATA_AUTHORED_SOURCES',sources)
    target=carry._DATA_AUTHORED_TARGET
    for answer in row['obligations'].values():answer['evidence']=[{'path':target,'sha256':sources[target][0]}]
    @dataclass(frozen=True)
    class Audit:
        object_id:str
        expected_primary:str
        expected_owned_paths:tuple
        source_sha256:tuple
    audit=Audit(carry._DATA_AUTHORED_OWNER,'DATA',tuple(paths),tuple(sources[p][0] for p in paths))
    monkeypatch.setattr(carry,'_DATA_AUTHORED_AUDIT_DIGEST',carry.value_digest(asdict(audit)))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',())
    monkeypatch.setattr(retained,'ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    pending=[[target,carry._DATA_AUTHORED_OWNER,'obligations',r['id']] for r in requirements]
    profile={'pending':pending};document={'namespace':{}}
    monkeypatch.setattr(carry,'_review_parts',lambda _: (deepcopy(document),[deepcopy(row)],deepcopy(profile)))
    monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':[f'{p}\tpython-location-free-ast\t{sources[p][1]}\t0' for p in paths]})
    monkeypatch.setattr(carry,'_recorded',lambda _:set())
    def physical(_root,_owners,_rows):
        logical={p:{carry._DATA_AUTHORED_OWNER} for p in paths}
        return logical,{((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{carry._DATA_AUTHORED_OWNER} for p in paths}
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    monkeypatch.setattr(carry,'_read_review_regular',lambda path,**_k:live[0] if Path(path)==tmp_path/'objects.vstd' else b'provider')
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    package=tmp_path/'src/verifier'
    modules=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,
             namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in modules:
        expected=package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')
        monkeypatch.setattr(module,'__file__',str(expected))
    files={p:sources[p][0] for p in paths}
    monkeypatch.setattr(migration,'_capture_source_inventory',lambda _: {'inventory':deepcopy(files)})
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda *_:{'status':'BOUND'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda _root,path:{'source_sha256':sources[path][0],
        'semantic_kind':'python-location-free-ast','semantic_sha256':sources[path][1]})
    def regenerate(_root,selected,_observed,_registry):selected[carry._DATA_AUTHORED_OWNER]['obligations']=deepcopy(row['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',regenerate)
    classes=[{'object_id':carry._DATA_AUTHORED_OWNER,'object_kind':kind,'decision':'APPLIES','reason_id':'synthetic-'+kind}
             for kind in sorted(carry._DATA_AUTHORED_KINDS)]
    decisions=[{'object_id':carry._DATA_AUTHORED_OWNER,'coordinate':r['id'],'decision':'REQUIRED'} for r in requirements]
    selection=SimpleNamespace(authority={'sha256':sha(ledger)},ir_digest='sha256:'+'c'*64,
                              classification_decisions=classes,obligation_decisions=decisions)
    monkeypatch.setattr(integration,'select_root_reasons',lambda _:selection)
    first=carry.capture_data_authored_demands(tmp_path,before);assert len(first['body']['answers'])==30
    live[0]=after;second=carry.capture_data_authored_demands(tmp_path,before,allowed_after=after)
    assert first['review_digest']==second['review_digest']
    if mutation=='source':
        (tmp_path/paths[0]).write_bytes(b'mutated')
        with pytest.raises(ValueError,match='DATA_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_data_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='audit':
        monkeypatch.setattr(carry,'_DATA_AUTHORED_AUDIT_DIGEST','sha256:'+'e'*64)
        with pytest.raises(ValueError,match='DATA_AUTHORED_AUDIT_DIFFERS'):
            carry.capture_data_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='ledger':
        selection.classification_decisions[0]['decision']='UNRESOLVED'
        with pytest.raises(ValueError,match='DATA_AUTHORED_RECONSTRUCTION_DIFFERS'):
            carry.capture_data_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='third-registry':
        live[0]=b'third-registry'
        with pytest.raises(ValueError,match='DATA_AUTHORED_LIVE_PREIMAGE_DIFFERS'):
            carry.capture_data_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='foreign-provider':
        monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign_provider.py'))
        with pytest.raises(ValueError,match='DATA_AUTHORED_PROVIDER_ORIGIN_DIFFERS'):
            carry.capture_data_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='hardlink':
        import os
        try:os.link(tmp_path/target,tmp_path/'undeclared_alias.py')
        except OSError:pytest.skip('filesystem hardlink creation unavailable')
        with pytest.raises(ValueError,match='DATA_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_data_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='closing-hardlink':
        import os
        alias=tmp_path/'closing_undeclared_alias.py'
        def bind_then_alias(*_):
            try:os.link(tmp_path/target,alias)
            except OSError:pytest.skip('filesystem hardlink creation unavailable')
            return {'status':'BOUND'}
        monkeypatch.setattr(migration,'_bind_source_inventory',bind_then_alias)
        with pytest.raises(ValueError,match='DATA_AUTHORED_INPUTS_MOVED'):
            carry.capture_data_authored_demands(tmp_path,before,allowed_after=after)

# Fixed core reason review: these dependency fixtures are synthetic, not source authority.
def _core_reason_candidate_fixture(monkeypatch):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts,package_semantic_ownership as ownership,package_manifest
    spec=next(s for s in ownership.SEMANTIC_OWNERSHIP_SPECS if s.object_id==carry._CORE_REASON_OWNER)
    paths=tuple(carry._CORE_REASON_SOURCES)
    surfaces=['file:'+p for p in paths]+['python:'+paths[n%12]+':synthetic_'+str(n) for n in range(233)]
    row={'object_id':carry._CORE_REASON_OWNER,'kind':spec.primary_kind,
         'payload':{'representation_role':spec.representation_role},'reason':carry._CORE_REASON_OLD,
         'specializations':list(spec.specializations),'operands':{k:list(v) for k,v in spec.operands},
         'surfaces':surfaces,'classification':{'FINBOT':{'status':'UNRESOLVED'}},'obligations':{}}
    monkeypatch.setattr(carry,'_CORE_REASON_SURFACES_SHA',carry.value_digest(surfaces))
    requirements=[];proofs=[];pending=[];digest='sha256:'+'a'*64
    for aid in carry._CORE_REASON_REQUIREMENTS:
        kind=aid.split('-',1)[0];reason='reason-'+kind
        answer={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                'evidence':[{'path':carry._CORE_REASON_SOURCE,'sha256':carry._CORE_REASON_SOURCE_SHA}],
                'declaration':{'field':'NOT_ESTABLISHED'}}
        row['obligations'][aid]=answer;requirements.append({'id':aid,'kind':kind,'declaration_fields':['field']})
        key=[carry._CORE_REASON_SOURCE,carry._CORE_REASON_OWNER,'obligations',aid];pending.append(key)
        proofs.append({'coordinate':key.copy(),'answer_digest':carry.value_digest(answer),'reason_id':reason,'kind':kind})
    baseline={'records':[p+'\tpython-location-free-ast\t'+retained+'\t'+('1' if p==carry._CORE_REASON_COMPARATOR else '0')
                         for p,(_,_,retained) in carry._CORE_REASON_SOURCES.items()],
              'binding_sets':[json.dumps([]),json.dumps([{'object_id':carry._CORE_REASON_OWNER,'classifications':['VERIFIER'],'obligations':[]}])]}
    profile={'pending':pending,'baseline':baseline}
    document={'objects':[],'representation_updates':[],'namespace':{'objects':[row]}}
    before=carry.canonical_bytes(document)+b'\n';current=deepcopy(row);current['reason']=carry._CORE_REASON_NEW
    body={'schema_version':'verifier-core-owner-reason-review-1','spec_digest':carry._CORE_REASON_SPEC_SHA,
          'current_row_digest':carry.value_digest(current),'source_profile_digest':carry.value_digest(profile),
          'source_identities':{p:{'source_sha256':raw,'semantic_kind':'python-location-free-ast','semantic_sha256':semantic}
                               for p,(raw,semantic,_) in carry._CORE_REASON_SOURCES.items()},
          'ledger_sha256':digest,'reason_ir_digest':digest,'registry_digest':carry.value_digest(requirements),
          'source_census_digest':digest,'logical_ownership_digest':digest,'provider_sources':{'synthetic.py':digest},
          'answer_proofs':proofs}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    def parts(raw):
        d=json.loads(raw);return d,d['namespace']['objects'],profile
    monkeypatch.setattr(carry,'_review_parts',parts)
    monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda p:p['baseline'])
    monkeypatch.setattr(carry,'expected_associations',lambda _:{tuple(key) for key in pending})
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements)
    monkeypatch.setattr(package_manifest,'validate_bridge',lambda _:())
    return before,captured,row,requirements,profile


def test_core_reason_projection_preserves_profile_comparator_and_answers(monkeypatch):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,_,profile=_core_reason_candidate_fixture(monkeypatch);old=deepcopy(row);profile_before=deepcopy(profile)
    after,state=carry.core_owner_reason_document(before,captured)
    old['reason']=carry._CORE_REASON_NEW
    assert json.loads(after)['namespace']['objects'][0]==old
    assert profile==profile_before and state['promoted_association_count']==0
    again=deepcopy(captured);again['before_digest']=carry._review_bytes_digest(after)
    repeated,repeated_state=carry.core_owner_reason_document(after,again)
    assert repeated==after and repeated_state['reason_rows_changed']==0
    assert repeated_state['review_digest']==state['review_digest']
    assert carry._CORE_REASON_SOURCES[carry._CORE_REASON_COMPARATOR][1]!=carry._CORE_REASON_SOURCES[carry._CORE_REASON_COMPARATOR][2]


@pytest.mark.parametrize('mutation',['owner','reason','surfaces','specialization','profile','source','missing-source','extra-answer',
    'foreign-owner','answer','ledger-proof','before','retained-comparator','comparator-classification','comparator-pending'])
def test_core_reason_projection_refuses_resealed_forgery(monkeypatch,mutation):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements,profile=_core_reason_candidate_fixture(monkeypatch);document=json.loads(before)
    if mutation=='owner':document['namespace']['objects'][0]['object_id']='different-owner'
    elif mutation=='reason':document['namespace']['objects'][0]['reason']='forged reason'
    elif mutation=='surfaces':document['namespace']['objects'][0]['surfaces'][1]+='_forged'
    elif mutation=='specialization':document['namespace']['objects'][0]['specializations'].append('FINBOT')
    elif mutation=='profile':captured['body']['source_profile_digest']='sha256:'+'b'*64
    elif mutation=='source':captured['body']['source_identities'][carry._CORE_REASON_COMPARATOR]['source_sha256']='sha256:'+'b'*64
    elif mutation=='missing-source':captured['body']['source_identities'].pop(carry._CORE_REASON_COMPARATOR)
    elif mutation=='extra-answer':captured['body']['answer_proofs'][0]['coordinate'][3]='ACTUATOR-0.9-forged'
    elif mutation=='foreign-owner':captured['body']['answer_proofs'][0]['coordinate'][1]='different-owner'
    elif mutation=='answer':captured['body']['answer_proofs'][0]['answer_digest']='sha256:'+'b'*64
    elif mutation=='ledger-proof':captured['body']['answer_proofs'][0]['reason_id']='forged'
    elif mutation=='before':before=b'bad-before'
    elif mutation=='retained-comparator':
        profile['baseline']['records']=[record.replace(carry._CORE_REASON_SOURCES[carry._CORE_REASON_COMPARATOR][2],
            carry._CORE_REASON_SOURCES[carry._CORE_REASON_COMPARATOR][1]) if record.startswith(carry._CORE_REASON_COMPARATOR+'\t') else record
            for record in profile['baseline']['records']]
    elif mutation=='comparator-classification':
        profile['baseline']['binding_sets'][1]=json.dumps([{'object_id':carry._CORE_REASON_OWNER,'classifications':['VERIFIER','FINBOT'],'obligations':[]}])
    elif mutation=='comparator-pending':
        profile['pending'].append([carry._CORE_REASON_COMPARATOR,carry._CORE_REASON_OWNER,'classifications','VERIFIER'])
    if mutation in {'owner','reason','surfaces','specialization'}:
        before=carry.canonical_bytes(document)+b'\n';captured['before_digest']=carry._review_bytes_digest(before)
    if mutation in {'retained-comparator','comparator-classification','comparator-pending'}:
        captured['body']['source_profile_digest']=carry.value_digest(profile)
    captured['review_digest']=carry.value_digest(captured['body'])
    with pytest.raises(ValueError,match='CORE_REASON_'):
        carry.core_owner_reason_document(before,captured)


def test_core_reason_transition_requires_fresh_digest_and_exact_after(monkeypatch):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,_,_,_=_core_reason_candidate_fixture(monkeypatch)
    after,_=carry.core_owner_reason_document(before,captured);calls=[]
    def capture(root,raw,*,allowed_after):
        calls.append((root,raw,allowed_after));return deepcopy(captured)
    monkeypatch.setattr(carry,'capture_core_owner_reason',capture)
    carry.require_core_owner_reason_transition('.',before,after,expected_review_digest=captured['review_digest'])
    assert calls==[('.',before,after)]
    with pytest.raises(ValueError,match='CORE_REASON_INPUT_BINDING_DIFFERS'):
        carry.require_core_owner_reason_transition('.',before,after,expected_review_digest='sha256:'+'b'*64)
    with pytest.raises(ValueError,match='CORE_REASON_TRANSITION_DIFFERS'):
        carry.require_core_owner_reason_transition('.',before,b'wrong-after',expected_review_digest=captured['review_digest'])


def test_core_reason_dispatch_requires_fresh_transition(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh,package_source_profile_carry as carry
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda *_a,**_k:None);calls=[]
    monkeypatch.setattr(carry,'require_core_owner_reason_transition',lambda *a,**k:calls.append((a,k)))
    plan={'pending_profile_operation':refresh.CORE_REASON_OPERATION,'pending_review_digest':'sha256:'+'a'*64,'root':'.'}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert len(calls)==1 and calls[0][0][1:]==(b'before',b'after')
    assert calls[0][1]['expected_review_digest']==plan['pending_review_digest']


@pytest.mark.parametrize('mutation',['none','kernel','comparator','ledger','compiler','third-registry','foreign-provider','logical-owner','hardlink','closing-hardlink'])
def test_core_reason_capture_rederives_and_guards(tmp_path,monkeypatch,mutation):
    """Synthetic dependencies with real selected source bytes; no native capture authority."""
    from types import SimpleNamespace
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime import tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    root=Path(carry.__file__).resolve().parents[3]
    source_bytes={p:(root/p).read_bytes() for p in carry._CORE_REASON_SOURCES}
    assert all(carry._review_bytes_digest(raw)==carry._CORE_REASON_SOURCES[p][0] for p,raw in source_bytes.items())
    before,_,row,requirements,profile=_core_reason_candidate_fixture(monkeypatch)
    after=b'after-registry';live=[before]
    for p,raw in source_bytes.items():
        target=tmp_path/p;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    spec=next(s for s in ownership.SEMANTIC_OWNERSHIP_SPECS if s.object_id==carry._CORE_REASON_OWNER)
    classes=[{'object_id':carry._CORE_REASON_OWNER,'object_kind':k,'decision':'APPLIES','reason_id':'reason-'+k}
             for k in sorted({r['kind'] for r in requirements})]
    decisions=[{'object_id':carry._CORE_REASON_OWNER,'coordinate':r['id'],'decision':'REQUIRED'} for r in requirements]
    def physical(_root,_owners,_rows):
        logical={p:{carry._CORE_REASON_OWNER} for p in source_bytes}
        identities={(tmp_path/p).stat().st_ino:p for p in source_bytes}
        observed={((tmp_path/p).stat().st_dev,ino):{carry._CORE_REASON_OWNER} for ino,p in identities.items()}
        return logical,observed
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',(spec,))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',())
    def regular(path,**_kwargs):return live[0] if Path(path)==tmp_path/'objects.vstd' else b'provider'
    monkeypatch.setattr(carry,'_read_review_regular',regular)
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    package=tmp_path/'src/verifier'
    providers=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,
               namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in providers:
        expected=package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')
        monkeypatch.setattr(module,'__file__',str(expected))
    files={p:carry._CORE_REASON_SOURCES[p][0] for p in source_bytes}
    monkeypatch.setattr(migration,'_capture_source_inventory',lambda _: {'inventory':deepcopy(files)})
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda *_:{'status':'BOUND'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda _root,p:{'source_sha256':carry._CORE_REASON_SOURCES[p][0],
        'semantic_kind':'python-location-free-ast','semantic_sha256':carry._CORE_REASON_SOURCES[p][1]})
    def regenerate(_root,selected,_observed,_registry):selected[carry._CORE_REASON_OWNER]['obligations']=deepcopy(row['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',regenerate)
    selection=SimpleNamespace(authority={'sha256':carry._review_bytes_digest(ledger)},ir_digest='sha256:'+'b'*64,
                              classification_decisions=classes,obligation_decisions=decisions)
    monkeypatch.setattr(integration,'select_root_reasons',lambda _:selection)
    first=carry.capture_core_owner_reason(tmp_path,before);assert len(first['body']['answer_proofs'])==36
    live[0]=after
    second=carry.capture_core_owner_reason(tmp_path,before,allowed_after=after)
    assert first['review_digest']==second['review_digest']
    if mutation in {'kernel','comparator'}:
        changed=carry._CORE_REASON_SOURCE if mutation=='kernel' else carry._CORE_REASON_COMPARATOR
        (tmp_path/changed).write_bytes(b'mutated')
        with pytest.raises(ValueError,match='CORE_REASON_SOURCE_DIFFERS'):
            carry.capture_core_owner_reason(tmp_path,before,allowed_after=after)
    elif mutation=='ledger':
        selection.classification_decisions[0]['decision']='UNRESOLVED'
        with pytest.raises(ValueError,match='CORE_REASON_DEMAND_RECONSTRUCTION_DIFFERS'):
            carry.capture_core_owner_reason(tmp_path,before,allowed_after=after)
    elif mutation=='compiler':
        def corrupt(_root,selected,_observed,_registry):
            regenerate(_root,selected,_observed,_registry)
            selected[carry._CORE_REASON_OWNER]['obligations'][requirements[0]['id']]['declaration']['field']='forged'
        monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',corrupt)
        with pytest.raises(ValueError,match='CORE_REASON_DEMAND_RECONSTRUCTION_DIFFERS'):
            carry.capture_core_owner_reason(tmp_path,before,allowed_after=after)
    elif mutation=='third-registry':
        live[0]=b'third-registry'
        with pytest.raises(ValueError,match='CORE_REASON_LIVE_PREIMAGE_DIFFERS'):
            carry.capture_core_owner_reason(tmp_path,before,allowed_after=after)
    elif mutation=='foreign-provider':
        monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign_provider.py'))
        with pytest.raises(ValueError,match='CORE_REASON_PROVIDER_ORIGIN_DIFFERS'):
            carry.capture_core_owner_reason(tmp_path,before,allowed_after=after)
    elif mutation=='logical-owner':
        def alias(*args):
            logical,observed=physical(*args);logical[carry._CORE_REASON_COMPARATOR].add('other-owner');return logical,observed
        monkeypatch.setattr(carry,'_owner_scope_physical_owners',alias)
        with pytest.raises(ValueError,match='CORE_REASON_OWNER_OR_ALIAS_DIFFERS'):
            carry.capture_core_owner_reason(tmp_path,before,allowed_after=after)
    elif mutation in {'hardlink','closing-hardlink'}:
        import os
        def link():
            try:os.link(tmp_path/carry._CORE_REASON_COMPARATOR,tmp_path/'undeclared_alias.py')
            except OSError:pytest.skip('filesystem hardlink creation unavailable')
        if mutation=='hardlink':
            link()
        else:
            calls=[0]
            def inventory(_):
                calls[0]+=1
                if calls[0]==2:link()
                return {'inventory':deepcopy(files)}
            monkeypatch.setattr(migration,'_capture_source_inventory',inventory)
        with pytest.raises(ValueError,match='CORE_REASON_OWNER_OR_ALIAS_DIFFERS|CORE_REASON_INPUTS_MOVED'):
            carry.capture_core_owner_reason(tmp_path,before,allowed_after=after)



"""Synthetic controls for the separate retained TOKEN demand operation."""
from pathlib import Path
from copy import deepcopy
import pytest


def _token_authored_candidate_fixture(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts
    owner=carry._TOKEN_AUTHORED_OWNER;target=carry._TOKEN_AUTHORED_TARGET;digest='sha256:'+'a'*64
    row={'object_id':owner,'kind':'TOKEN','payload':{'representation_role':'package-token'},'reason':'synthetic',
         'specializations':[],'operands':{},'surfaces':['file:'+p for p in carry._TOKEN_AUTHORED_SOURCES],
         'classification':{'TOKEN':{'status':'APPLIES'},'FINBOT':{'status':'UNRESOLVED'}},'obligations':{}}
    metadata={k:row[k] for k in ('object_id','kind','payload','reason','specializations','operands','surfaces')}
    monkeypatch.setattr(carry,'_TOKEN_AUTHORED_METADATA_DIGEST',carry.value_digest(metadata))
    monkeypatch.setattr(carry,'_TOKEN_AUTHORED_PRIMARY_DIGEST',carry.value_digest(row['classification']['TOKEN']))
    requirements=[];answers=[]
    for kind in sorted(carry._TOKEN_AUTHORED_KINDS):
        reason='synthetic-'+kind
        for n in range(1,4):
            aid=f'{kind}-0.{n}-synthetic'
            answer={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                    'evidence':[{'path':target,'sha256':carry._TOKEN_AUTHORED_SOURCES[target][0]}],
                    'declaration':{'field':'NOT_ESTABLISHED'}}
            row['obligations'][aid]=answer;requirements.append({'id':aid,'kind':kind,'declaration_fields':['field']})
            answers.append({'coordinate':[target,owner,'obligations',aid],'answer_digest':carry.value_digest(answer),'reason_id':reason,'kind':kind})
    answers.sort(key=lambda x:x['coordinate']);before=b'synthetic-before'
    source_proofs={path:{'source_sha256':raw,'semantic_kind':'python-location-free-ast','semantic_sha256':sem}
                   for path,(raw,sem) in carry._TOKEN_AUTHORED_SOURCES.items()}
    body={'schema_version':'verifier-retained-token-authored-demands-1','owner_row_digest':carry.value_digest(row),
          'audit_digest':carry._TOKEN_AUTHORED_AUDIT_DIGEST,'metadata_digest':carry._TOKEN_AUTHORED_METADATA_DIGEST,
          'primary_digest':carry._TOKEN_AUTHORED_PRIMARY_DIGEST,'source_proofs':source_proofs,'ledger_sha256':digest,
          'reason_ir_digest':digest,'registry_digest':carry.value_digest(requirements),'source_census_digest':digest,
          'logical_ownership_digest':digest,'provider_sources':{'synthetic.py':digest},'answers':answers}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    monkeypatch.setattr(carry,'_review_parts',lambda _:({'namespace':{}},[row],{}))
    monkeypatch.setattr(carry,'expected_associations',lambda _:{(target,owner,'obligations',r['id']) for r in requirements})
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements)
    return before,captured,row,requirements


def test_token_authored_projection_retains_role_and_twenty_seven_answers(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,_=_token_authored_candidate_fixture(monkeypatch);prior=deepcopy(row);seen={}
    def reducer(source,document,rows,profile,eligible,sources,review_digest):
        seen.update(eligible=eligible,sources=sources);return b'synthetic-after',{'promoted_association_count':len(eligible)}
    monkeypatch.setattr(carry,'_project_demand_associations',reducer)
    after,state=carry.token_authored_demands_document(before,captured)
    assert after==b'synthetic-after' and state['promoted_association_count']==27 and row==prior
    assert len(seen['eligible'])==27 and all(key[2]=='obligations' for key in seen['eligible'])
    assert sum(key[3].startswith('FINBOT-') for key in seen['eligible'])==3
    assert row['classification']['FINBOT']['status']=='UNRESOLVED'


@pytest.mark.parametrize('mutation',['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'],
                         ids=['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'])
def test_token_authored_projection_refuses_resealed_forgery(monkeypatch,mutation):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements=_token_authored_candidate_fixture(monkeypatch);answer=captured['body']['answers'][0]
    if mutation=='classification':answer['coordinate'][2]='classifications'
    elif mutation=='owner':answer['coordinate'][1]='different-owner'
    elif mutation=='audit':captured['body']['audit_digest']='sha256:'+'b'*64
    elif mutation=='metadata':row['payload']['representation_role']='forged'
    elif mutation=='primary':row['classification']['TOKEN']['status']='UNRESOLVED'
    elif mutation=='source':captured['body']['source_proofs'][carry._TOKEN_AUTHORED_TARGET]['semantic_sha256']='sha256:'+'b'*64
    elif mutation=='duplicate':captured['body']['answers'][1]=deepcopy(answer)
    elif mutation=='extra-id':answer['coordinate'][3]=answer['kind']+'-0.9-forged'
    elif mutation=='answer':answer['answer_digest']='sha256:'+'b'*64
    elif mutation=='reason-id':answer['reason_id']='forged'
    elif mutation=='before':before=b'different-before'
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(carry,'_project_demand_associations',lambda *_: (_ for _ in ()).throw(AssertionError('unexpected reducer')))
    with pytest.raises((ValueError,TypeError,KeyError),match='TOKEN_AUTHORED_'):
        carry.token_authored_demands_document(before,captured)


def test_token_authored_transition_recaptures_exact_after(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,_,_=_token_authored_candidate_fixture(monkeypatch);calls=[]
    def capture(root,selected,*,allowed_after):calls.append((selected,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_token_authored_demands',capture)
    monkeypatch.setattr(carry,'token_authored_demands_document',lambda *_:(b'synthetic-after',{}))
    carry.require_token_authored_demand_transition(Path('.'),before,b'synthetic-after',expected_review_digest=captured['review_digest'])
    assert calls==[(before,b'synthetic-after')]
    with pytest.raises(ValueError,match='TOKEN_AUTHORED_DOCUMENT_TRANSITION_DIFFERS'):
        carry.require_token_authored_demand_transition(Path('.'),before,b'forged-after',expected_review_digest=captured['review_digest'])


def test_token_authored_dispatch_rechecks_root(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh,package_source_profile_carry as carry
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda *_a,**_k:None);seen=[]
    monkeypatch.setattr(carry,'require_token_authored_demand_transition',lambda *a,**k:seen.append((a,k)))
    plan={'pending_profile_operation':refresh.TOKEN_AUTHORED_DEMAND_OPERATION,'pending_review_digest':'sha256:'+'a'*64,'root':'.'}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert len(seen)==1 and seen[0][0][1:]==(b'before',b'after')
    assert seen[0][1]['expected_review_digest']==plan['pending_review_digest']


@pytest.mark.parametrize('mutation',['none','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'],
                         ids=['stable-before-after','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'])
def test_token_authored_capture_rederives_and_guards(tmp_path,monkeypatch,mutation):
    """Synthetic selected-root model; no native source authority is claimed."""
    from dataclasses import dataclass,asdict
    from types import SimpleNamespace
    import hashlib
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime import tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    _,_,row,requirements=_token_authored_candidate_fixture(monkeypatch)
    before,after=b'before-registry',b'after-registry';live=[before];sha=lambda raw:'sha256:'+hashlib.sha256(raw).hexdigest()
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    paths=sorted(carry._TOKEN_AUTHORED_SOURCES)
    sources={}
    for path in paths:
        file=tmp_path/path;file.parent.mkdir(parents=True,exist_ok=True);raw=('source:'+path).encode();file.write_bytes(raw)
        sources[path]=(sha(raw),'sha256:'+'b'*64)
    monkeypatch.setattr(carry,'_TOKEN_AUTHORED_SOURCES',sources)
    target=carry._TOKEN_AUTHORED_TARGET
    for answer in row['obligations'].values():answer['evidence']=[{'path':target,'sha256':sources[target][0]}]
    @dataclass(frozen=True)
    class Audit:
        object_id:str
        expected_primary:str
        expected_owned_paths:tuple
        source_sha256:tuple
    audit=Audit(carry._TOKEN_AUTHORED_OWNER,'TOKEN',tuple(paths),tuple(sources[p][0] for p in paths))
    monkeypatch.setattr(carry,'_TOKEN_AUTHORED_AUDIT_DIGEST',carry.value_digest(asdict(audit)))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',())
    monkeypatch.setattr(retained,'ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    pending=[[target,carry._TOKEN_AUTHORED_OWNER,'obligations',r['id']] for r in requirements]
    profile={'pending':pending};document={'namespace':{}}
    monkeypatch.setattr(carry,'_review_parts',lambda _: (deepcopy(document),[deepcopy(row)],deepcopy(profile)))
    monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':[f'{p}\tpython-location-free-ast\t{sources[p][1]}\t0' for p in paths]})
    monkeypatch.setattr(carry,'_recorded',lambda _:set())
    def physical(_root,_owners,_rows):
        logical={p:{carry._TOKEN_AUTHORED_OWNER} for p in paths}
        return logical,{((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{carry._TOKEN_AUTHORED_OWNER} for p in paths}
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    monkeypatch.setattr(carry,'_read_review_regular',lambda path,**_k:live[0] if Path(path)==tmp_path/'objects.vstd' else b'provider')
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    package=tmp_path/'src/verifier'
    modules=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,
             namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in modules:
        expected=package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')
        monkeypatch.setattr(module,'__file__',str(expected))
    files={p:sources[p][0] for p in paths}
    monkeypatch.setattr(migration,'_capture_source_inventory',lambda _: {'inventory':deepcopy(files)})
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda *_:{'status':'BOUND'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda _root,path:{'source_sha256':sources[path][0],
        'semantic_kind':'python-location-free-ast','semantic_sha256':sources[path][1]})
    def regenerate(_root,selected,_observed,_registry):selected[carry._TOKEN_AUTHORED_OWNER]['obligations']=deepcopy(row['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',regenerate)
    classes=[{'object_id':carry._TOKEN_AUTHORED_OWNER,'object_kind':kind,'decision':'APPLIES','reason_id':'synthetic-'+kind}
             for kind in sorted(carry._TOKEN_AUTHORED_KINDS)]
    decisions=[{'object_id':carry._TOKEN_AUTHORED_OWNER,'coordinate':r['id'],'decision':'REQUIRED'} for r in requirements]
    selection=SimpleNamespace(authority={'sha256':sha(ledger)},ir_digest='sha256:'+'c'*64,
                              classification_decisions=classes,obligation_decisions=decisions)
    monkeypatch.setattr(integration,'select_root_reasons',lambda _:selection)
    first=carry.capture_token_authored_demands(tmp_path,before);assert len(first['body']['answers'])==27
    live[0]=after;second=carry.capture_token_authored_demands(tmp_path,before,allowed_after=after)
    assert first['review_digest']==second['review_digest']
    if mutation=='source':
        (tmp_path/paths[0]).write_bytes(b'mutated')
        with pytest.raises(ValueError,match='TOKEN_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_token_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='audit':
        monkeypatch.setattr(carry,'_TOKEN_AUTHORED_AUDIT_DIGEST','sha256:'+'e'*64)
        with pytest.raises(ValueError,match='TOKEN_AUTHORED_AUDIT_DIFFERS'):
            carry.capture_token_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='ledger':
        selection.classification_decisions[0]['decision']='UNRESOLVED'
        with pytest.raises(ValueError,match='TOKEN_AUTHORED_RECONSTRUCTION_DIFFERS'):
            carry.capture_token_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='third-registry':
        live[0]=b'third-registry'
        with pytest.raises(ValueError,match='TOKEN_AUTHORED_LIVE_PREIMAGE_DIFFERS'):
            carry.capture_token_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='foreign-provider':
        monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign_provider.py'))
        with pytest.raises(ValueError,match='TOKEN_AUTHORED_PROVIDER_ORIGIN_DIFFERS'):
            carry.capture_token_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='hardlink':
        import os
        try:os.link(tmp_path/target,tmp_path/'undeclared_alias.py')
        except OSError:pytest.skip('filesystem hardlink creation unavailable')
        with pytest.raises(ValueError,match='TOKEN_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_token_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='closing-hardlink':
        import os
        alias=tmp_path/'closing_undeclared_alias.py'
        def bind_then_alias(*_):
            try:os.link(tmp_path/target,alias)
            except OSError:pytest.skip('filesystem hardlink creation unavailable')
            return {'status':'BOUND'}
        monkeypatch.setattr(migration,'_bind_source_inventory',bind_then_alias)
        with pytest.raises(ValueError,match='TOKEN_AUTHORED_INPUTS_MOVED'):
            carry.capture_token_authored_demands(tmp_path,before,allowed_after=after)


"""Synthetic controls for the separate retained MODEL demand operation."""
from pathlib import Path
from copy import deepcopy
import pytest


def _model_authored_candidate_fixture(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts
    owner=carry._MODEL_AUTHORED_OWNER;target=carry._MODEL_AUTHORED_TARGET;digest='sha256:'+'a'*64
    row={'object_id':owner,'kind':'MODEL','payload':{'representation_role':'package-model'},'reason':'synthetic',
         'specializations':[],'operands':{},'surfaces':['file:'+p for p in carry._MODEL_AUTHORED_SOURCES],
         'classification':{'MODEL':{'status':'APPLIES'},'FINBOT':{'status':'UNRESOLVED'}},'obligations':{}}
    metadata={k:row[k] for k in ('object_id','kind','payload','reason','specializations','operands','surfaces')}
    monkeypatch.setattr(carry,'_MODEL_AUTHORED_METADATA_DIGEST',carry.value_digest(metadata))
    monkeypatch.setattr(carry,'_MODEL_AUTHORED_PRIMARY_DIGEST',carry.value_digest(row['classification']['MODEL']))
    requirements=[];answers=[]
    for kind in sorted(carry._MODEL_AUTHORED_KINDS):
        reason='synthetic-'+kind
        for n in range(1,4):
            aid=f'{kind}-0.{n}-synthetic'
            answer={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                    'evidence':[{'path':target,'sha256':carry._MODEL_AUTHORED_SOURCES[target][0]}],
                    'declaration':{'field':'NOT_ESTABLISHED'}}
            row['obligations'][aid]=answer;requirements.append({'id':aid,'kind':kind,'declaration_fields':['field']})
            answers.append({'coordinate':[target,owner,'obligations',aid],'answer_digest':carry.value_digest(answer),'reason_id':reason,'kind':kind})
    answers.sort(key=lambda x:x['coordinate']);before=b'synthetic-before'
    source_proofs={path:{'source_sha256':raw,'semantic_kind':'python-location-free-ast','semantic_sha256':sem}
                   for path,(raw,sem) in carry._MODEL_AUTHORED_SOURCES.items()}
    body={'schema_version':'verifier-retained-model-authored-demands-1','owner_row_digest':carry.value_digest(row),
          'audit_digest':carry._MODEL_AUTHORED_AUDIT_DIGEST,'metadata_digest':carry._MODEL_AUTHORED_METADATA_DIGEST,
          'primary_digest':carry._MODEL_AUTHORED_PRIMARY_DIGEST,'source_proofs':source_proofs,'ledger_sha256':digest,
          'reason_ir_digest':digest,'registry_digest':carry.value_digest(requirements),'source_census_digest':digest,
          'logical_ownership_digest':digest,'provider_sources':{'synthetic.py':digest},'answers':answers}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    monkeypatch.setattr(carry,'_review_parts',lambda _:({'namespace':{}},[row],{}))
    monkeypatch.setattr(carry,'expected_associations',lambda _:{(target,owner,'obligations',r['id']) for r in requirements})
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements)
    return before,captured,row,requirements


def test_model_authored_projection_retains_role_and_eighteen_answers(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,_=_model_authored_candidate_fixture(monkeypatch);prior=deepcopy(row);seen={}
    def reducer(source,document,rows,profile,eligible,sources,review_digest):
        seen.update(eligible=eligible,sources=sources);return b'synthetic-after',{'promoted_association_count':len(eligible)}
    monkeypatch.setattr(carry,'_project_demand_associations',reducer)
    after,state=carry.model_authored_demands_document(before,captured)
    assert after==b'synthetic-after' and state['promoted_association_count']==18 and row==prior
    assert len(seen['eligible'])==18 and all(key[2]=='obligations' for key in seen['eligible'])
    assert sum(key[3].startswith('FINBOT-') for key in seen['eligible'])==3
    assert row['classification']['FINBOT']['status']=='UNRESOLVED'


@pytest.mark.parametrize('mutation',['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'],
                         ids=['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'])
def test_model_authored_projection_refuses_resealed_forgery(monkeypatch,mutation):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements=_model_authored_candidate_fixture(monkeypatch);answer=captured['body']['answers'][0]
    if mutation=='classification':answer['coordinate'][2]='classifications'
    elif mutation=='owner':answer['coordinate'][1]='different-owner'
    elif mutation=='audit':captured['body']['audit_digest']='sha256:'+'b'*64
    elif mutation=='metadata':row['payload']['representation_role']='forged'
    elif mutation=='primary':row['classification']['MODEL']['status']='UNRESOLVED'
    elif mutation=='source':captured['body']['source_proofs'][carry._MODEL_AUTHORED_TARGET]['semantic_sha256']='sha256:'+'b'*64
    elif mutation=='duplicate':captured['body']['answers'][1]=deepcopy(answer)
    elif mutation=='extra-id':answer['coordinate'][3]=answer['kind']+'-0.9-forged'
    elif mutation=='answer':answer['answer_digest']='sha256:'+'b'*64
    elif mutation=='reason-id':answer['reason_id']='forged'
    elif mutation=='before':before=b'different-before'
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(carry,'_project_demand_associations',lambda *_: (_ for _ in ()).throw(AssertionError('unexpected reducer')))
    with pytest.raises((ValueError,TypeError,KeyError),match='MODEL_AUTHORED_'):
        carry.model_authored_demands_document(before,captured)


def test_model_authored_transition_recaptures_exact_after(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,_,_=_model_authored_candidate_fixture(monkeypatch);calls=[]
    def capture(root,selected,*,allowed_after):calls.append((selected,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_model_authored_demands',capture)
    monkeypatch.setattr(carry,'model_authored_demands_document',lambda *_:(b'synthetic-after',{}))
    carry.require_model_authored_demand_transition(Path('.'),before,b'synthetic-after',expected_review_digest=captured['review_digest'])
    assert calls==[(before,b'synthetic-after')]
    with pytest.raises(ValueError,match='MODEL_AUTHORED_DOCUMENT_TRANSITION_DIFFERS'):
        carry.require_model_authored_demand_transition(Path('.'),before,b'forged-after',expected_review_digest=captured['review_digest'])


def test_model_authored_dispatch_rechecks_root(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh,package_source_profile_carry as carry
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda *_a,**_k:None);seen=[]
    monkeypatch.setattr(carry,'require_model_authored_demand_transition',lambda *a,**k:seen.append((a,k)))
    plan={'pending_profile_operation':refresh.MODEL_AUTHORED_DEMAND_OPERATION,'pending_review_digest':'sha256:'+'a'*64,'root':'.'}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert len(seen)==1 and seen[0][0][1:]==(b'before',b'after')
    assert seen[0][1]['expected_review_digest']==plan['pending_review_digest']


@pytest.mark.parametrize('mutation',['none','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'],
                         ids=['stable-before-after','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'])
def test_model_authored_capture_rederives_and_guards(tmp_path,monkeypatch,mutation):
    """Synthetic selected-root model; no native source authority is claimed."""
    from dataclasses import dataclass,asdict
    from types import SimpleNamespace
    import hashlib
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime import tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    _,_,row,requirements=_model_authored_candidate_fixture(monkeypatch)
    before,after=b'before-registry',b'after-registry';live=[before];sha=lambda raw:'sha256:'+hashlib.sha256(raw).hexdigest()
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    paths=sorted(carry._MODEL_AUTHORED_SOURCES)
    sources={}
    for path in paths:
        file=tmp_path/path;file.parent.mkdir(parents=True,exist_ok=True);raw=('source:'+path).encode();file.write_bytes(raw)
        sources[path]=(sha(raw),'sha256:'+'b'*64)
    monkeypatch.setattr(carry,'_MODEL_AUTHORED_SOURCES',sources)
    target=carry._MODEL_AUTHORED_TARGET
    for answer in row['obligations'].values():answer['evidence']=[{'path':target,'sha256':sources[target][0]}]
    @dataclass(frozen=True)
    class Audit:
        object_id:str
        expected_primary:str
        expected_owned_paths:tuple
        source_sha256:tuple
    audit=Audit(carry._MODEL_AUTHORED_OWNER,'MODEL',tuple(paths),tuple(sources[p][0] for p in paths))
    monkeypatch.setattr(carry,'_MODEL_AUTHORED_AUDIT_DIGEST',carry.value_digest(asdict(audit)))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',())
    monkeypatch.setattr(retained,'ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    pending=[[target,carry._MODEL_AUTHORED_OWNER,'obligations',r['id']] for r in requirements]
    profile={'pending':pending};document={'namespace':{}}
    monkeypatch.setattr(carry,'_review_parts',lambda _: (deepcopy(document),[deepcopy(row)],deepcopy(profile)))
    monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':[f'{p}\tpython-location-free-ast\t{sources[p][1]}\t0' for p in paths]})
    monkeypatch.setattr(carry,'_recorded',lambda _:set())
    def physical(_root,_owners,_rows):
        logical={p:{carry._MODEL_AUTHORED_OWNER} for p in paths}
        return logical,{((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{carry._MODEL_AUTHORED_OWNER} for p in paths}
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    monkeypatch.setattr(carry,'_read_review_regular',lambda path,**_k:live[0] if Path(path)==tmp_path/'objects.vstd' else b'provider')
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    package=tmp_path/'src/verifier'
    modules=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,
             namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in modules:
        expected=package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')
        monkeypatch.setattr(module,'__file__',str(expected))
    files={p:sources[p][0] for p in paths}
    monkeypatch.setattr(migration,'_capture_source_inventory',lambda _: {'inventory':deepcopy(files)})
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda *_:{'status':'BOUND'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda _root,path:{'source_sha256':sources[path][0],
        'semantic_kind':'python-location-free-ast','semantic_sha256':sources[path][1]})
    def regenerate(_root,selected,_observed,_registry):selected[carry._MODEL_AUTHORED_OWNER]['obligations']=deepcopy(row['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',regenerate)
    classes=[{'object_id':carry._MODEL_AUTHORED_OWNER,'object_kind':kind,'decision':'APPLIES','reason_id':'synthetic-'+kind}
             for kind in sorted(carry._MODEL_AUTHORED_KINDS)]
    decisions=[{'object_id':carry._MODEL_AUTHORED_OWNER,'coordinate':r['id'],'decision':'REQUIRED'} for r in requirements]
    selection=SimpleNamespace(authority={'sha256':sha(ledger)},ir_digest='sha256:'+'c'*64,
                              classification_decisions=classes,obligation_decisions=decisions)
    monkeypatch.setattr(integration,'select_root_reasons',lambda _:selection)
    first=carry.capture_model_authored_demands(tmp_path,before);assert len(first['body']['answers'])==18
    live[0]=after;second=carry.capture_model_authored_demands(tmp_path,before,allowed_after=after)
    assert first['review_digest']==second['review_digest']
    if mutation=='source':
        (tmp_path/paths[0]).write_bytes(b'mutated')
        with pytest.raises(ValueError,match='MODEL_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_model_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='audit':
        monkeypatch.setattr(carry,'_MODEL_AUTHORED_AUDIT_DIGEST','sha256:'+'e'*64)
        with pytest.raises(ValueError,match='MODEL_AUTHORED_AUDIT_DIFFERS'):
            carry.capture_model_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='ledger':
        selection.classification_decisions[0]['decision']='UNRESOLVED'
        with pytest.raises(ValueError,match='MODEL_AUTHORED_RECONSTRUCTION_DIFFERS'):
            carry.capture_model_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='third-registry':
        live[0]=b'third-registry'
        with pytest.raises(ValueError,match='MODEL_AUTHORED_LIVE_PREIMAGE_DIFFERS'):
            carry.capture_model_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='foreign-provider':
        monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign_provider.py'))
        with pytest.raises(ValueError,match='MODEL_AUTHORED_PROVIDER_ORIGIN_DIFFERS'):
            carry.capture_model_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='hardlink':
        import os
        try:os.link(tmp_path/target,tmp_path/'undeclared_alias.py')
        except OSError:pytest.skip('filesystem hardlink creation unavailable')
        with pytest.raises(ValueError,match='MODEL_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_model_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='closing-hardlink':
        import os
        calls=[0]
        def closing_inventory(_root):
            calls[0]+=1
            if calls[0]==2:
                try:os.link(tmp_path/target,tmp_path/'undeclared_closing_alias.py')
                except OSError:pytest.skip('filesystem hardlink creation unavailable')
            return {'inventory':deepcopy(files)}
        monkeypatch.setattr(migration,'_capture_source_inventory',closing_inventory)
        with pytest.raises(ValueError,match='MODEL_AUTHORED_INPUTS_MOVED'):
            carry.capture_model_authored_demands(tmp_path,before,allowed_after=after)



def test_model_authored_review_binds_effective_retention_audit(monkeypatch):
    """Bind the real active catalog, including conservative obligation retention."""
    from dataclasses import asdict
    from verifier.runtime import package_source_profile_carry as carry
    from verifier.runtime import package_original_kind_catalog_retained as retained
    active = [row for row in retained.ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS
              if row.object_id == carry._MODEL_AUTHORED_OWNER]
    prior = [row for row in retained._SOURCE_AUDITED_ORIGINAL_KIND_AUDITS
             if row.object_id == carry._MODEL_AUTHORED_OWNER]
    assert len(active) == len(prior) == 1
    effective, source_audited = asdict(active[0]), asdict(prior[0])
    assert asdict(retained._apply_obligation_retention(prior[0])) == effective
    assert carry._MODEL_AUTHORED_AUDIT_DIGEST == carry.value_digest(effective)
    prior_digest = carry.value_digest(source_audited)
    assert prior_digest == "sha256:0a67577b89cfc3b7f27bcd380794d04fb2fc55724d13be8f7c8bb94041519787"
    assert carry._MODEL_AUTHORED_AUDIT_DIGEST != prior_digest
    assert {key: value for key, value in effective.items() if key != "questions"} == {
        key: value for key, value in source_audited.items() if key != "questions"}
    changed = [(left, right) for left, right in zip(source_audited["questions"], effective["questions"])
               if left != right]
    assert len(changed) == 12
    assert all(left["status"] == "UNRESOLVED" and right["status"] == "APPLIES"
               and right["kind"] not in carry._MODEL_AUTHORED_KINDS for left, right in changed)
    before, captured, _, _ = _model_authored_candidate_fixture(monkeypatch)
    captured["body"]["audit_digest"] = prior_digest
    captured["review_digest"] = carry.value_digest(captured["body"])
    monkeypatch.setattr(carry, "_project_demand_associations",
                        lambda *_: (_ for _ in ()).throw(AssertionError("unexpected reducer")))
    with pytest.raises(ValueError, match="MODEL_AUTHORED_CAPTURE_SCOPE_DIFFERS"):
        carry.model_authored_demands_document(before, captured)


"""Synthetic controls for the separate retained manifest-write demand operation."""
from pathlib import Path
from copy import deepcopy
import pytest


def _manifest_write_authored_candidate_fixture(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts
    owner=carry._MANIFEST_WRITE_AUTHORED_OWNER;target=carry._MANIFEST_WRITE_AUTHORED_TARGET;digest='sha256:'+'a'*64
    row={'object_id':owner,'kind':'TRANSACTION','payload':{'representation_role':'package-manifest-write'},'reason':'synthetic',
         'specializations':[],'operands':{},'surfaces':['file:'+p for p in carry._MANIFEST_WRITE_AUTHORED_SOURCES],
         'classification':{'TRANSACTION':{'status':'APPLIES'},'FINBOT':{'status':'UNRESOLVED'}},'obligations':{}}
    metadata={k:row[k] for k in ('object_id','kind','payload','reason','specializations','operands','surfaces')}
    monkeypatch.setattr(carry,'_MANIFEST_WRITE_AUTHORED_METADATA_DIGEST',carry.value_digest(metadata))
    monkeypatch.setattr(carry,'_MANIFEST_WRITE_AUTHORED_PRIMARY_DIGEST',carry.value_digest(row['classification']['TRANSACTION']))
    requirements=[];answers=[]
    for kind in sorted(carry._MANIFEST_WRITE_AUTHORED_KINDS):
        reason='synthetic-'+kind
        for n in range(1,4):
            aid=f'{kind}-0.{n}-synthetic'
            answer={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                    'evidence':[{'path':target,'sha256':carry._MANIFEST_WRITE_AUTHORED_SOURCES[target][0]}],
                    'declaration':{'field':'NOT_ESTABLISHED'}}
            row['obligations'][aid]=answer;requirements.append({'id':aid,'kind':kind,'declaration_fields':['field']})
            answers.append({'coordinate':[target,owner,'obligations',aid],'answer_digest':carry.value_digest(answer),'reason_id':reason,'kind':kind})
    answers.sort(key=lambda x:x['coordinate']);before=b'synthetic-before'
    source_proofs={path:{'source_sha256':raw,'semantic_kind':'python-location-free-ast','semantic_sha256':sem}
                   for path,(raw,sem) in carry._MANIFEST_WRITE_AUTHORED_SOURCES.items()}
    body={'schema_version':'verifier-retained-manifest-write-authored-demands-1','owner_row_digest':carry.value_digest(row),
          'audit_digest':carry._MANIFEST_WRITE_AUTHORED_AUDIT_DIGEST,'metadata_digest':carry._MANIFEST_WRITE_AUTHORED_METADATA_DIGEST,
          'primary_digest':carry._MANIFEST_WRITE_AUTHORED_PRIMARY_DIGEST,'source_proofs':source_proofs,'ledger_sha256':digest,
          'reason_ir_digest':digest,'registry_digest':carry.value_digest(requirements),'source_census_digest':digest,
          'logical_ownership_digest':digest,'provider_sources':{'synthetic.py':digest},'answers':answers}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    monkeypatch.setattr(carry,'_review_parts',lambda _:({'namespace':{}},[row],{}))
    monkeypatch.setattr(carry,'expected_associations',lambda _:{(target,owner,'obligations',r['id']) for r in requirements})
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements)
    return before,captured,row,requirements


def test_manifest_write_authored_projection_retains_role_and_twenty_seven_answers(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,_=_manifest_write_authored_candidate_fixture(monkeypatch);prior=deepcopy(row);seen={}
    def reducer(source,document,rows,profile,eligible,sources,review_digest):
        seen.update(eligible=eligible,sources=sources);return b'synthetic-after',{'promoted_association_count':len(eligible)}
    monkeypatch.setattr(carry,'_project_demand_associations',reducer)
    after,state=carry.manifest_write_authored_demands_document(before,captured)
    assert after==b'synthetic-after' and state['promoted_association_count']==27 and row==prior
    assert len(seen['eligible'])==27 and all(key[2]=='obligations' for key in seen['eligible'])
    assert sum(key[3].startswith('FINBOT-') for key in seen['eligible'])==0
    assert row['classification']['FINBOT']['status']=='UNRESOLVED'


@pytest.mark.parametrize('mutation',['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'],
                         ids=['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'])
def test_manifest_write_authored_projection_refuses_resealed_forgery(monkeypatch,mutation):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements=_manifest_write_authored_candidate_fixture(monkeypatch);answer=captured['body']['answers'][0]
    if mutation=='classification':answer['coordinate'][2]='classifications'
    elif mutation=='owner':answer['coordinate'][1]='different-owner'
    elif mutation=='audit':captured['body']['audit_digest']='sha256:'+'b'*64
    elif mutation=='metadata':row['payload']['representation_role']='forged'
    elif mutation=='primary':row['classification']['TRANSACTION']['status']='UNRESOLVED'
    elif mutation=='source':captured['body']['source_proofs'][carry._MANIFEST_WRITE_AUTHORED_TARGET]['semantic_sha256']='sha256:'+'b'*64
    elif mutation=='duplicate':captured['body']['answers'][1]=deepcopy(answer)
    elif mutation=='extra-id':answer['coordinate'][3]=answer['kind']+'-0.9-forged'
    elif mutation=='answer':answer['answer_digest']='sha256:'+'b'*64
    elif mutation=='reason-id':answer['reason_id']='forged'
    elif mutation=='before':before=b'different-before'
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(carry,'_project_demand_associations',lambda *_: (_ for _ in ()).throw(AssertionError('unexpected reducer')))
    with pytest.raises((ValueError,TypeError,KeyError),match='MANIFEST_WRITE_AUTHORED_'):
        carry.manifest_write_authored_demands_document(before,captured)


def test_manifest_write_authored_transition_recaptures_exact_after(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,_,_=_manifest_write_authored_candidate_fixture(monkeypatch);calls=[]
    def capture(root,selected,*,allowed_after):calls.append((selected,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_manifest_write_authored_demands',capture)
    monkeypatch.setattr(carry,'manifest_write_authored_demands_document',lambda *_:(b'synthetic-after',{}))
    carry.require_manifest_write_authored_demand_transition(Path('.'),before,b'synthetic-after',expected_review_digest=captured['review_digest'])
    assert calls==[(before,b'synthetic-after')]
    with pytest.raises(ValueError,match='MANIFEST_WRITE_AUTHORED_DOCUMENT_TRANSITION_DIFFERS'):
        carry.require_manifest_write_authored_demand_transition(Path('.'),before,b'forged-after',expected_review_digest=captured['review_digest'])


def test_manifest_write_authored_dispatch_rechecks_root(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh,package_source_profile_carry as carry
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda *_a,**_k:None);seen=[]
    monkeypatch.setattr(carry,'require_manifest_write_authored_demand_transition',lambda *a,**k:seen.append((a,k)))
    plan={'pending_profile_operation':refresh.MANIFEST_WRITE_AUTHORED_DEMAND_OPERATION,'pending_review_digest':'sha256:'+'a'*64,'root':'.'}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert len(seen)==1 and seen[0][0][1:]==(b'before',b'after')
    assert seen[0][1]['expected_review_digest']==plan['pending_review_digest']


@pytest.mark.parametrize('mutation',['none','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'],
                         ids=['stable-before-after','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'])
def test_manifest_write_authored_capture_rederives_and_guards(tmp_path,monkeypatch,mutation):
    """Synthetic selected-root model; no native source authority is claimed."""
    from dataclasses import dataclass,asdict
    from types import SimpleNamespace
    import hashlib
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime import tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    _,_,row,requirements=_manifest_write_authored_candidate_fixture(monkeypatch)
    before,after=b'before-registry',b'after-registry';live=[before];sha=lambda raw:'sha256:'+hashlib.sha256(raw).hexdigest()
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    paths=sorted(carry._MANIFEST_WRITE_AUTHORED_SOURCES)
    sources={}
    for path in paths:
        file=tmp_path/path;file.parent.mkdir(parents=True,exist_ok=True);raw=('source:'+path).encode();file.write_bytes(raw)
        sources[path]=(sha(raw),'sha256:'+'b'*64)
    monkeypatch.setattr(carry,'_MANIFEST_WRITE_AUTHORED_SOURCES',sources)
    target=carry._MANIFEST_WRITE_AUTHORED_TARGET
    for answer in row['obligations'].values():answer['evidence']=[{'path':target,'sha256':sources[target][0]}]
    @dataclass(frozen=True)
    class Audit:
        object_id:str
        expected_primary:str
        expected_owned_paths:tuple
        source_sha256:tuple
    audit=Audit(carry._MANIFEST_WRITE_AUTHORED_OWNER,'TRANSACTION',tuple(paths),tuple(sources[p][0] for p in paths))
    monkeypatch.setattr(carry,'_MANIFEST_WRITE_AUTHORED_AUDIT_DIGEST',carry.value_digest(asdict(audit)))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',())
    monkeypatch.setattr(retained,'ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    pending=[[target,carry._MANIFEST_WRITE_AUTHORED_OWNER,'obligations',r['id']] for r in requirements]
    profile={'pending':pending};document={'namespace':{}}
    monkeypatch.setattr(carry,'_review_parts',lambda _: (deepcopy(document),[deepcopy(row)],deepcopy(profile)))
    monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':[f'{p}\tpython-location-free-ast\t{sources[p][1]}\t0' for p in paths]})
    monkeypatch.setattr(carry,'_recorded',lambda _:set())
    def physical(_root,_owners,_rows):
        logical={p:{carry._MANIFEST_WRITE_AUTHORED_OWNER} for p in paths}
        return logical,{((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{carry._MANIFEST_WRITE_AUTHORED_OWNER} for p in paths}
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    monkeypatch.setattr(carry,'_read_review_regular',lambda path,**_k:live[0] if Path(path)==tmp_path/'objects.vstd' else b'provider')
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    package=tmp_path/'src/verifier'
    modules=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,
             namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in modules:
        expected=package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')
        monkeypatch.setattr(module,'__file__',str(expected))
    files={p:sources[p][0] for p in paths}
    monkeypatch.setattr(migration,'_capture_source_inventory',lambda _: {'inventory':deepcopy(files)})
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda *_:{'status':'BOUND'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda _root,path:{'source_sha256':sources[path][0],
        'semantic_kind':'python-location-free-ast','semantic_sha256':sources[path][1]})
    def regenerate(_root,selected,_observed,_registry):selected[carry._MANIFEST_WRITE_AUTHORED_OWNER]['obligations']=deepcopy(row['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',regenerate)
    classes=[{'object_id':carry._MANIFEST_WRITE_AUTHORED_OWNER,'object_kind':kind,'decision':'APPLIES','reason_id':'synthetic-'+kind}
             for kind in sorted(carry._MANIFEST_WRITE_AUTHORED_KINDS)]
    decisions=[{'object_id':carry._MANIFEST_WRITE_AUTHORED_OWNER,'coordinate':r['id'],'decision':'REQUIRED'} for r in requirements]
    selection=SimpleNamespace(authority={'sha256':sha(ledger)},ir_digest='sha256:'+'c'*64,
                              classification_decisions=classes,obligation_decisions=decisions)
    monkeypatch.setattr(integration,'select_root_reasons',lambda _:selection)
    first=carry.capture_manifest_write_authored_demands(tmp_path,before);assert len(first['body']['answers'])==27
    live[0]=after;second=carry.capture_manifest_write_authored_demands(tmp_path,before,allowed_after=after)
    assert first['review_digest']==second['review_digest']
    if mutation=='source':
        (tmp_path/paths[0]).write_bytes(b'mutated')
        with pytest.raises(ValueError,match='MANIFEST_WRITE_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_manifest_write_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='audit':
        monkeypatch.setattr(carry,'_MANIFEST_WRITE_AUTHORED_AUDIT_DIGEST','sha256:'+'e'*64)
        with pytest.raises(ValueError,match='MANIFEST_WRITE_AUTHORED_AUDIT_DIFFERS'):
            carry.capture_manifest_write_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='ledger':
        selection.classification_decisions[0]['decision']='UNRESOLVED'
        with pytest.raises(ValueError,match='MANIFEST_WRITE_AUTHORED_RECONSTRUCTION_DIFFERS'):
            carry.capture_manifest_write_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='third-registry':
        live[0]=b'third-registry'
        with pytest.raises(ValueError,match='MANIFEST_WRITE_AUTHORED_LIVE_PREIMAGE_DIFFERS'):
            carry.capture_manifest_write_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='foreign-provider':
        monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign_provider.py'))
        with pytest.raises(ValueError,match='MANIFEST_WRITE_AUTHORED_PROVIDER_ORIGIN_DIFFERS'):
            carry.capture_manifest_write_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='hardlink':
        import os
        try:os.link(tmp_path/target,tmp_path/'undeclared_alias.py')
        except OSError:pytest.skip('filesystem hardlink creation unavailable')
        with pytest.raises(ValueError,match='MANIFEST_WRITE_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_manifest_write_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='closing-hardlink':
        import os
        alias=tmp_path/'closing_undeclared_alias.py'
        def bind_then_alias(*_):
            try:os.link(tmp_path/target,alias)
            except OSError:pytest.skip('filesystem hardlink creation unavailable')
            return {'status':'BOUND'}
        monkeypatch.setattr(migration,'_bind_source_inventory',bind_then_alias)
        with pytest.raises(ValueError,match='MANIFEST_WRITE_AUTHORED_INPUTS_MOVED'):
            carry.capture_manifest_write_authored_demands(tmp_path,before,allowed_after=after)


def test_manifest_write_authored_binds_exported_active_retained_audit():
    from dataclasses import asdict
    from verifier.runtime import package_source_profile_carry as carry, package_original_kind_catalog_retained as retained
    selected=[a for a in retained.ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS if a.object_id==carry._MANIFEST_WRITE_AUTHORED_OWNER]
    assert len(selected)==1
    assert carry.value_digest(asdict(selected[0]))==carry._MANIFEST_WRITE_AUTHORED_AUDIT_DIGEST


"""Synthetic controls for the separate retained HARDWARE demand operation."""
from pathlib import Path
from copy import deepcopy
import pytest


def _hardware_authored_candidate_fixture(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts
    owner=carry._HARDWARE_AUTHORED_OWNER;target=carry._HARDWARE_AUTHORED_TARGET;digest='sha256:'+'a'*64
    row={'object_id':owner,'kind':'HARDWARE','payload':{'representation_role':'package-hardware'},'reason':'synthetic',
         'specializations':[],'operands':{},'surfaces':['file:'+p for p in carry._HARDWARE_AUTHORED_SOURCES],
         'classification':{'HARDWARE':{'status':'APPLIES'},'FINBOT':{'status':'UNRESOLVED'}},'obligations':{}}
    metadata={k:row[k] for k in ('object_id','kind','payload','reason','specializations','operands','surfaces')}
    monkeypatch.setattr(carry,'_HARDWARE_AUTHORED_METADATA_DIGEST',carry.value_digest(metadata))
    monkeypatch.setattr(carry,'_HARDWARE_AUTHORED_PRIMARY_DIGEST',carry.value_digest(row['classification']['HARDWARE']))
    requirements=[];answers=[]
    for kind in sorted(carry._HARDWARE_AUTHORED_KINDS):
        reason='synthetic-'+kind
        for n in range(1,4):
            aid=f'{kind}-0.{n}-synthetic'
            answer={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                    'evidence':[{'path':target,'sha256':carry._HARDWARE_AUTHORED_SOURCES[target][0]}],
                    'declaration':{'field':'NOT_ESTABLISHED'}}
            row['obligations'][aid]=answer;requirements.append({'id':aid,'kind':kind,'declaration_fields':['field']})
            answers.append({'coordinate':[target,owner,'obligations',aid],'answer_digest':carry.value_digest(answer),'reason_id':reason,'kind':kind})
    answers.sort(key=lambda x:x['coordinate']);before=b'synthetic-before'
    source_proofs={path:{'source_sha256':raw,'semantic_kind':'python-location-free-ast','semantic_sha256':sem}
                   for path,(raw,sem) in carry._HARDWARE_AUTHORED_SOURCES.items()}
    body={'schema_version':'verifier-retained-hardware-authored-demands-1','owner_row_digest':carry.value_digest(row),
          'audit_digest':carry._HARDWARE_AUTHORED_AUDIT_DIGEST,'metadata_digest':carry._HARDWARE_AUTHORED_METADATA_DIGEST,
          'primary_digest':carry._HARDWARE_AUTHORED_PRIMARY_DIGEST,'source_proofs':source_proofs,'ledger_sha256':digest,
          'reason_ir_digest':digest,'registry_digest':carry.value_digest(requirements),'source_census_digest':digest,
          'logical_ownership_digest':digest,'provider_sources':{'synthetic.py':digest},'answers':answers}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    monkeypatch.setattr(carry,'_review_parts',lambda _:({'namespace':{}},[row],{}))
    monkeypatch.setattr(carry,'expected_associations',lambda _:{(target,owner,'obligations',r['id']) for r in requirements})
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements)
    return before,captured,row,requirements


def test_hardware_authored_projection_retains_role_and_twenty_four_answers(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,_=_hardware_authored_candidate_fixture(monkeypatch);prior=deepcopy(row);seen={}
    def reducer(source,document,rows,profile,eligible,sources,review_digest):
        seen.update(eligible=eligible,sources=sources);return b'synthetic-after',{'promoted_association_count':len(eligible)}
    monkeypatch.setattr(carry,'_project_demand_associations',reducer)
    after,state=carry.hardware_authored_demands_document(before,captured)
    assert after==b'synthetic-after' and state['promoted_association_count']==24 and row==prior
    assert len(seen['eligible'])==24 and all(key[2]=='obligations' for key in seen['eligible'])
    assert sum(key[3].startswith('FINBOT-') for key in seen['eligible'])==0
    assert row['classification']['FINBOT']['status']=='UNRESOLVED'


@pytest.mark.parametrize('mutation',['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'],
                         ids=['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'])
def test_hardware_authored_projection_refuses_resealed_forgery(monkeypatch,mutation):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements=_hardware_authored_candidate_fixture(monkeypatch);answer=captured['body']['answers'][0]
    if mutation=='classification':answer['coordinate'][2]='classifications'
    elif mutation=='owner':answer['coordinate'][1]='different-owner'
    elif mutation=='audit':captured['body']['audit_digest']='sha256:'+'b'*64
    elif mutation=='metadata':row['payload']['representation_role']='forged'
    elif mutation=='primary':row['classification']['HARDWARE']['status']='UNRESOLVED'
    elif mutation=='source':captured['body']['source_proofs'][carry._HARDWARE_AUTHORED_TARGET]['semantic_sha256']='sha256:'+'b'*64
    elif mutation=='duplicate':captured['body']['answers'][1]=deepcopy(answer)
    elif mutation=='extra-id':answer['coordinate'][3]=answer['kind']+'-0.9-forged'
    elif mutation=='answer':answer['answer_digest']='sha256:'+'b'*64
    elif mutation=='reason-id':answer['reason_id']='forged'
    elif mutation=='before':before=b'different-before'
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(carry,'_project_demand_associations',lambda *_: (_ for _ in ()).throw(AssertionError('unexpected reducer')))
    with pytest.raises((ValueError,TypeError,KeyError),match='HARDWARE_AUTHORED_'):
        carry.hardware_authored_demands_document(before,captured)


def test_hardware_authored_transition_recaptures_exact_after(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,_,_=_hardware_authored_candidate_fixture(monkeypatch);calls=[]
    def capture(root,selected,*,allowed_after):calls.append((selected,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_hardware_authored_demands',capture)
    monkeypatch.setattr(carry,'hardware_authored_demands_document',lambda *_:(b'synthetic-after',{}))
    carry.require_hardware_authored_demand_transition(Path('.'),before,b'synthetic-after',expected_review_digest=captured['review_digest'])
    assert calls==[(before,b'synthetic-after')]
    with pytest.raises(ValueError,match='HARDWARE_AUTHORED_DOCUMENT_TRANSITION_DIFFERS'):
        carry.require_hardware_authored_demand_transition(Path('.'),before,b'forged-after',expected_review_digest=captured['review_digest'])


def test_hardware_authored_dispatch_rechecks_root(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh,package_source_profile_carry as carry
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda *_a,**_k:None);seen=[]
    monkeypatch.setattr(carry,'require_hardware_authored_demand_transition',lambda *a,**k:seen.append((a,k)))
    plan={'pending_profile_operation':refresh.HARDWARE_AUTHORED_DEMAND_OPERATION,'pending_review_digest':'sha256:'+'a'*64,'root':'.'}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert len(seen)==1 and seen[0][0][1:]==(b'before',b'after')
    assert seen[0][1]['expected_review_digest']==plan['pending_review_digest']


@pytest.mark.parametrize('mutation',['none','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'],
                         ids=['stable-before-after','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'])
def test_hardware_authored_capture_rederives_and_guards(tmp_path,monkeypatch,mutation):
    """Synthetic selected-root model; no native source authority is claimed."""
    from dataclasses import dataclass,asdict
    from types import SimpleNamespace
    import hashlib
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime import tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    _,_,row,requirements=_hardware_authored_candidate_fixture(monkeypatch)
    before,after=b'before-registry',b'after-registry';live=[before];sha=lambda raw:'sha256:'+hashlib.sha256(raw).hexdigest()
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    paths=sorted(carry._HARDWARE_AUTHORED_SOURCES)
    sources={}
    for path in paths:
        file=tmp_path/path;file.parent.mkdir(parents=True,exist_ok=True);raw=('source:'+path).encode();file.write_bytes(raw)
        sources[path]=(sha(raw),'sha256:'+'b'*64)
    monkeypatch.setattr(carry,'_HARDWARE_AUTHORED_SOURCES',sources)
    target=carry._HARDWARE_AUTHORED_TARGET
    for answer in row['obligations'].values():answer['evidence']=[{'path':target,'sha256':sources[target][0]}]
    @dataclass(frozen=True)
    class Audit:
        object_id:str
        expected_primary:str
        expected_owned_paths:tuple
        source_sha256:tuple
    audit=Audit(carry._HARDWARE_AUTHORED_OWNER,'HARDWARE',tuple(paths),tuple(sources[p][0] for p in paths))
    monkeypatch.setattr(carry,'_HARDWARE_AUTHORED_AUDIT_DIGEST',carry.value_digest(asdict(audit)))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',())
    monkeypatch.setattr(retained,'ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    pending=[[target,carry._HARDWARE_AUTHORED_OWNER,'obligations',r['id']] for r in requirements]
    profile={'pending':pending};document={'namespace':{}}
    monkeypatch.setattr(carry,'_review_parts',lambda _: (deepcopy(document),[deepcopy(row)],deepcopy(profile)))
    monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':[f'{p}\tpython-location-free-ast\t{sources[p][1]}\t0' for p in paths]})
    monkeypatch.setattr(carry,'_recorded',lambda _:set())
    def physical(_root,_owners,_rows):
        logical={p:{carry._HARDWARE_AUTHORED_OWNER} for p in paths}
        return logical,{((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{carry._HARDWARE_AUTHORED_OWNER} for p in paths}
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    monkeypatch.setattr(carry,'_read_review_regular',lambda path,**_k:live[0] if Path(path)==tmp_path/'objects.vstd' else b'provider')
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    package=tmp_path/'src/verifier'
    modules=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,
             namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in modules:
        expected=package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')
        monkeypatch.setattr(module,'__file__',str(expected))
    files={p:sources[p][0] for p in paths}
    monkeypatch.setattr(migration,'_capture_source_inventory',lambda _: {'inventory':deepcopy(files)})
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda *_:{'status':'BOUND'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda _root,path:{'source_sha256':sources[path][0],
        'semantic_kind':'python-location-free-ast','semantic_sha256':sources[path][1]})
    def regenerate(_root,selected,_observed,_registry):selected[carry._HARDWARE_AUTHORED_OWNER]['obligations']=deepcopy(row['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',regenerate)
    classes=[{'object_id':carry._HARDWARE_AUTHORED_OWNER,'object_kind':kind,'decision':'APPLIES','reason_id':'synthetic-'+kind}
             for kind in sorted(carry._HARDWARE_AUTHORED_KINDS)]
    decisions=[{'object_id':carry._HARDWARE_AUTHORED_OWNER,'coordinate':r['id'],'decision':'REQUIRED'} for r in requirements]
    selection=SimpleNamespace(authority={'sha256':sha(ledger)},ir_digest='sha256:'+'c'*64,
                              classification_decisions=classes,obligation_decisions=decisions)
    monkeypatch.setattr(integration,'select_root_reasons',lambda _:selection)
    first=carry.capture_hardware_authored_demands(tmp_path,before);assert len(first['body']['answers'])==24
    live[0]=after;second=carry.capture_hardware_authored_demands(tmp_path,before,allowed_after=after)
    assert first['review_digest']==second['review_digest']
    if mutation=='source':
        (tmp_path/paths[0]).write_bytes(b'mutated')
        with pytest.raises(ValueError,match='HARDWARE_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_hardware_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='audit':
        monkeypatch.setattr(carry,'_HARDWARE_AUTHORED_AUDIT_DIGEST','sha256:'+'e'*64)
        with pytest.raises(ValueError,match='HARDWARE_AUTHORED_AUDIT_DIFFERS'):
            carry.capture_hardware_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='ledger':
        selection.classification_decisions[0]['decision']='UNRESOLVED'
        with pytest.raises(ValueError,match='HARDWARE_AUTHORED_RECONSTRUCTION_DIFFERS'):
            carry.capture_hardware_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='third-registry':
        live[0]=b'third-registry'
        with pytest.raises(ValueError,match='HARDWARE_AUTHORED_LIVE_PREIMAGE_DIFFERS'):
            carry.capture_hardware_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='foreign-provider':
        monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign_provider.py'))
        with pytest.raises(ValueError,match='HARDWARE_AUTHORED_PROVIDER_ORIGIN_DIFFERS'):
            carry.capture_hardware_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='hardlink':
        import os
        try:os.link(tmp_path/target,tmp_path/'undeclared_alias.py')
        except OSError:pytest.skip('filesystem hardlink creation unavailable')
        with pytest.raises(ValueError,match='HARDWARE_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_hardware_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='closing-hardlink':
        import os
        alias=tmp_path/'closing_undeclared_alias.py'
        def bind_then_alias(*_):
            try:os.link(tmp_path/target,alias)
            except OSError:pytest.skip('filesystem hardlink creation unavailable')
            return {'status':'BOUND'}
        monkeypatch.setattr(migration,'_bind_source_inventory',bind_then_alias)
        with pytest.raises(ValueError,match='HARDWARE_AUTHORED_INPUTS_MOVED'):
            carry.capture_hardware_authored_demands(tmp_path,before,allowed_after=after)


def test_hardware_authored_binds_exported_active_retained_audit():
    from dataclasses import asdict
    from verifier.runtime import package_source_profile_carry as carry, package_original_kind_catalog_retained as retained
    selected=[a for a in retained.ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS if a.object_id==carry._HARDWARE_AUTHORED_OWNER]
    assert len(selected)==1
    assert carry.value_digest(asdict(selected[0]))==carry._HARDWARE_AUTHORED_AUDIT_DIGEST


"""Synthetic controls for the separate retained simulation demand operation."""
from pathlib import Path
from copy import deepcopy
import pytest


def _simulation_authored_candidate_fixture(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts
    owner=carry._SIMULATION_AUTHORED_OWNER;target=carry._SIMULATION_AUTHORED_TARGET;digest='sha256:'+'a'*64
    row={'object_id':owner,'kind':'SIM','payload':{'representation_role':'package-simulation'},'reason':'synthetic',
         'specializations':[],'operands':{},'surfaces':['file:'+p for p in carry._SIMULATION_AUTHORED_SOURCES],
         'classification':{'SIM':{'status':'APPLIES'},'FINBOT':{'status':'UNRESOLVED'}},'obligations':{}}
    metadata={k:row[k] for k in ('object_id','kind','payload','reason','specializations','operands','surfaces')}
    monkeypatch.setattr(carry,'_SIMULATION_AUTHORED_METADATA_DIGEST',carry.value_digest(metadata))
    monkeypatch.setattr(carry,'_SIMULATION_AUTHORED_PRIMARY_DIGEST',carry.value_digest(row['classification']['SIM']))
    requirements=[];answers=[]
    for kind in sorted(carry._SIMULATION_AUTHORED_KINDS):
        reason='synthetic-'+kind
        for n in range(1,4):
            aid=f'{kind}-0.{n}-synthetic'
            answer={'reason':f'reasons.vstd:{reason}; fulfillment NOT_ESTABLISHED.',
                    'evidence':[{'path':target,'sha256':carry._SIMULATION_AUTHORED_SOURCES[target][0]}],
                    'declaration':{'field':'NOT_ESTABLISHED'}}
            row['obligations'][aid]=answer;requirements.append({'id':aid,'kind':kind,'declaration_fields':['field']})
            answers.append({'coordinate':[target,owner,'obligations',aid],'answer_digest':carry.value_digest(answer),'reason_id':reason,'kind':kind})
    answers.sort(key=lambda x:x['coordinate']);before=b'synthetic-before'
    source_proofs={path:{'source_sha256':raw,'semantic_kind':'python-location-free-ast','semantic_sha256':sem}
                   for path,(raw,sem) in carry._SIMULATION_AUTHORED_SOURCES.items()}
    body={'schema_version':'verifier-retained-simulation-authored-demands-1','owner_row_digest':carry.value_digest(row),
          'audit_digest':carry._SIMULATION_AUTHORED_AUDIT_DIGEST,'metadata_digest':carry._SIMULATION_AUTHORED_METADATA_DIGEST,
          'primary_digest':carry._SIMULATION_AUTHORED_PRIMARY_DIGEST,'source_proofs':source_proofs,'ledger_sha256':digest,
          'reason_ir_digest':digest,'registry_digest':carry.value_digest(requirements),'source_census_digest':digest,
          'logical_ownership_digest':digest,'provider_sources':{'synthetic.py':digest},'answers':answers}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    monkeypatch.setattr(carry,'_review_parts',lambda _:({'namespace':{}},[row],{}))
    monkeypatch.setattr(carry,'expected_associations',lambda _:{(target,owner,'obligations',r['id']) for r in requirements})
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements)
    return before,captured,row,requirements


def test_simulation_authored_projection_retains_role_and_fifteen_answers(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,_=_simulation_authored_candidate_fixture(monkeypatch);prior=deepcopy(row);seen={}
    def reducer(source,document,rows,profile,eligible,sources,review_digest):
        seen.update(eligible=eligible,sources=sources);return b'synthetic-after',{'promoted_association_count':len(eligible)}
    monkeypatch.setattr(carry,'_project_demand_associations',reducer)
    after,state=carry.simulation_authored_demands_document(before,captured)
    assert after==b'synthetic-after' and state['promoted_association_count']==15 and row==prior
    assert len(seen['eligible'])==15 and all(key[2]=='obligations' for key in seen['eligible'])
    assert sum(key[3].startswith('FINBOT-') for key in seen['eligible'])==0
    assert row['classification']['FINBOT']['status']=='UNRESOLVED'


@pytest.mark.parametrize('mutation',['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'],
                         ids=['classification','owner','audit','metadata','primary','source','duplicate','extra-id','answer','reason-id','before'])
def test_simulation_authored_projection_refuses_resealed_forgery(monkeypatch,mutation):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,row,requirements=_simulation_authored_candidate_fixture(monkeypatch);answer=captured['body']['answers'][0]
    if mutation=='classification':answer['coordinate'][2]='classifications'
    elif mutation=='owner':answer['coordinate'][1]='different-owner'
    elif mutation=='audit':captured['body']['audit_digest']='sha256:'+'b'*64
    elif mutation=='metadata':row['payload']['representation_role']='forged'
    elif mutation=='primary':row['classification']['SIM']['status']='UNRESOLVED'
    elif mutation=='source':captured['body']['source_proofs'][carry._SIMULATION_AUTHORED_TARGET]['semantic_sha256']='sha256:'+'b'*64
    elif mutation=='duplicate':captured['body']['answers'][1]=deepcopy(answer)
    elif mutation=='extra-id':answer['coordinate'][3]=answer['kind']+'-0.9-forged'
    elif mutation=='answer':answer['answer_digest']='sha256:'+'b'*64
    elif mutation=='reason-id':answer['reason_id']='forged'
    elif mutation=='before':before=b'different-before'
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(carry,'_project_demand_associations',lambda *_: (_ for _ in ()).throw(AssertionError('unexpected reducer')))
    with pytest.raises((ValueError,TypeError,KeyError),match='SIMULATION_AUTHORED_'):
        carry.simulation_authored_demands_document(before,captured)


def test_simulation_authored_transition_recaptures_exact_after(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,_,_=_simulation_authored_candidate_fixture(monkeypatch);calls=[]
    def capture(root,selected,*,allowed_after):calls.append((selected,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_simulation_authored_demands',capture)
    monkeypatch.setattr(carry,'simulation_authored_demands_document',lambda *_:(b'synthetic-after',{}))
    carry.require_simulation_authored_demand_transition(Path('.'),before,b'synthetic-after',expected_review_digest=captured['review_digest'])
    assert calls==[(before,b'synthetic-after')]
    with pytest.raises(ValueError,match='SIMULATION_AUTHORED_DOCUMENT_TRANSITION_DIFFERS'):
        carry.require_simulation_authored_demand_transition(Path('.'),before,b'forged-after',expected_review_digest=captured['review_digest'])


def test_simulation_authored_dispatch_rechecks_root(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh,package_source_profile_carry as carry
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda *_a,**_k:None);seen=[]
    monkeypatch.setattr(carry,'require_simulation_authored_demand_transition',lambda *a,**k:seen.append((a,k)))
    plan={'pending_profile_operation':refresh.SIMULATION_AUTHORED_DEMAND_OPERATION,'pending_review_digest':'sha256:'+'a'*64,'root':'.'}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert len(seen)==1 and seen[0][0][1:]==(b'before',b'after')
    assert seen[0][1]['expected_review_digest']==plan['pending_review_digest']


@pytest.mark.parametrize('mutation',['none','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'],
                         ids=['stable-before-after','source','audit','ledger','third-registry','foreign-provider','hardlink','closing-hardlink'])
def test_simulation_authored_capture_rederives_and_guards(tmp_path,monkeypatch,mutation):
    """Synthetic selected-root model; no native source authority is claimed."""
    from dataclasses import dataclass,asdict
    from types import SimpleNamespace
    import hashlib
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime import tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    _,_,row,requirements=_simulation_authored_candidate_fixture(monkeypatch)
    before,after=b'before-registry',b'after-registry';live=[before];sha=lambda raw:'sha256:'+hashlib.sha256(raw).hexdigest()
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    paths=sorted(carry._SIMULATION_AUTHORED_SOURCES)
    sources={}
    for path in paths:
        file=tmp_path/path;file.parent.mkdir(parents=True,exist_ok=True);raw=('source:'+path).encode();file.write_bytes(raw)
        sources[path]=(sha(raw),'sha256:'+'b'*64)
    monkeypatch.setattr(carry,'_SIMULATION_AUTHORED_SOURCES',sources)
    target=carry._SIMULATION_AUTHORED_TARGET
    for answer in row['obligations'].values():answer['evidence']=[{'path':target,'sha256':sources[target][0]}]
    @dataclass(frozen=True)
    class Audit:
        object_id:str
        expected_primary:str
        expected_owned_paths:tuple
        source_sha256:tuple
    audit=Audit(carry._SIMULATION_AUTHORED_OWNER,'SIM',tuple(paths),tuple(sources[p][0] for p in paths))
    monkeypatch.setattr(carry,'_SIMULATION_AUTHORED_AUDIT_DIGEST',carry.value_digest(asdict(audit)))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',())
    monkeypatch.setattr(retained,'ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',(audit,))
    pending=[[target,carry._SIMULATION_AUTHORED_OWNER,'obligations',r['id']] for r in requirements]
    profile={'pending':pending};document={'namespace':{}}
    monkeypatch.setattr(carry,'_review_parts',lambda _: (deepcopy(document),[deepcopy(row)],deepcopy(profile)))
    monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':[f'{p}\tpython-location-free-ast\t{sources[p][1]}\t0' for p in paths]})
    monkeypatch.setattr(carry,'_recorded',lambda _:set())
    def physical(_root,_owners,_rows):
        logical={p:{carry._SIMULATION_AUTHORED_OWNER} for p in paths}
        return logical,{((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{carry._SIMULATION_AUTHORED_OWNER} for p in paths}
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    monkeypatch.setattr(carry,'_read_review_regular',lambda path,**_k:live[0] if Path(path)==tmp_path/'objects.vstd' else b'provider')
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    package=tmp_path/'src/verifier'
    modules=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,
             namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in modules:
        expected=package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')
        monkeypatch.setattr(module,'__file__',str(expected))
    files={p:sources[p][0] for p in paths}
    monkeypatch.setattr(migration,'_capture_source_inventory',lambda _: {'inventory':deepcopy(files)})
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda *_:{'status':'BOUND'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda _root,path:{'source_sha256':sources[path][0],
        'semantic_kind':'python-location-free-ast','semantic_sha256':sources[path][1]})
    def regenerate(_root,selected,_observed,_registry):selected[carry._SIMULATION_AUTHORED_OWNER]['obligations']=deepcopy(row['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',regenerate)
    classes=[{'object_id':carry._SIMULATION_AUTHORED_OWNER,'object_kind':kind,'decision':'APPLIES','reason_id':'synthetic-'+kind}
             for kind in sorted(carry._SIMULATION_AUTHORED_KINDS)]
    decisions=[{'object_id':carry._SIMULATION_AUTHORED_OWNER,'coordinate':r['id'],'decision':'REQUIRED'} for r in requirements]
    selection=SimpleNamespace(authority={'sha256':sha(ledger)},ir_digest='sha256:'+'c'*64,
                              classification_decisions=classes,obligation_decisions=decisions)
    monkeypatch.setattr(integration,'select_root_reasons',lambda _:selection)
    first=carry.capture_simulation_authored_demands(tmp_path,before);assert len(first['body']['answers'])==15
    live[0]=after;second=carry.capture_simulation_authored_demands(tmp_path,before,allowed_after=after)
    assert first['review_digest']==second['review_digest']
    if mutation=='source':
        (tmp_path/paths[0]).write_bytes(b'mutated')
        with pytest.raises(ValueError,match='SIMULATION_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_simulation_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='audit':
        monkeypatch.setattr(carry,'_SIMULATION_AUTHORED_AUDIT_DIGEST','sha256:'+'e'*64)
        with pytest.raises(ValueError,match='SIMULATION_AUTHORED_AUDIT_DIFFERS'):
            carry.capture_simulation_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='ledger':
        selection.classification_decisions[0]['decision']='UNRESOLVED'
        with pytest.raises(ValueError,match='SIMULATION_AUTHORED_RECONSTRUCTION_DIFFERS'):
            carry.capture_simulation_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='third-registry':
        live[0]=b'third-registry'
        with pytest.raises(ValueError,match='SIMULATION_AUTHORED_LIVE_PREIMAGE_DIFFERS'):
            carry.capture_simulation_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='foreign-provider':
        monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign_provider.py'))
        with pytest.raises(ValueError,match='SIMULATION_AUTHORED_PROVIDER_ORIGIN_DIFFERS'):
            carry.capture_simulation_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='hardlink':
        import os
        try:os.link(tmp_path/target,tmp_path/'undeclared_alias.py')
        except OSError:pytest.skip('filesystem hardlink creation unavailable')
        with pytest.raises(ValueError,match='SIMULATION_AUTHORED_SOURCE_OR_OWNER_DIFFERS'):
            carry.capture_simulation_authored_demands(tmp_path,before,allowed_after=after)
    elif mutation=='closing-hardlink':
        import os
        alias=tmp_path/'closing_undeclared_alias.py'
        def bind_then_alias(*_):
            try:os.link(tmp_path/target,alias)
            except OSError:pytest.skip('filesystem hardlink creation unavailable')
            return {'status':'BOUND'}
        monkeypatch.setattr(migration,'_bind_source_inventory',bind_then_alias)
        with pytest.raises(ValueError,match='SIMULATION_AUTHORED_INPUTS_MOVED'):
            carry.capture_simulation_authored_demands(tmp_path,before,allowed_after=after)


def test_simulation_authored_binds_exported_active_retained_audit():
    from dataclasses import asdict
    from verifier.runtime import package_source_profile_carry as carry, package_original_kind_catalog_retained as retained
    selected=[a for a in retained.ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS if a.object_id==carry._SIMULATION_AUTHORED_OWNER]
    assert len(selected)==1
    assert carry.value_digest(asdict(selected[0]))==carry._SIMULATION_AUTHORED_AUDIT_DIGEST


def _vgsat_metadata_synthetic_fixture():
    """Finite transport data; this is not a genuine source capture."""
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry
    rows=[]
    for owner, item in sorted(carry._VGSAT_METADATA_DECLARATIONS.items()):
        rows.append({'object_id':owner,'kind':item['primary_kind'],'specializations':deepcopy(item['specializations']),
            'payload':{'representation_role':item['prior_role']},'operands':{},
            'reason':item['necessity_reason']+' Boundary: '+item['consequence_boundary'],
            'surfaces':['file:'+p for p in item['owned_paths']],
            'classification':{'FINBOT':{'status':'UNRESOLVED','reason':'preserve','evidence':[]}},
            'obligations':{'ACTUATOR-0.1-synthetic':{'reason':'preserve','declaration':{'fulfillment':'NOT_ESTABLISHED'},'evidence':[]}}})
    profile={'pending':'synthetic-unchanged-pending','recorded_profile':'synthetic-unchanged-recorded'}
    rows.append({'object_id':'vstd-package-graph','payload':{'source_semantic_profile':deepcopy(profile)}})
    document={'objects':[],'representation_updates':[],'namespace':{'objects':rows},'unrelated':'preserve'}
    before=carry.canonical_bytes(document)+b'\n'
    normalized=carry._vgsat_metadata_current_rows(document,rows)
    digest='sha256:'+'a'*64
    body={'schema_version':carry._VGSAT_METADATA_SCHEMA,'declarations_digest':carry.value_digest(carry._VGSAT_METADATA_DECLARATIONS),
          'sources':deepcopy(carry._VGSAT_METADATA_SOURCES),'current_rows_digest':carry.value_digest(normalized),
          'source_profile_digest':carry.value_digest(profile),'ledger_sha256':digest,'reason_ir_digest':digest,
          'source_census_digest':digest,'logical_ownership_digest':digest,'provider_sources':{'runtime/fixture.py':digest}}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    return before,captured,document,profile


def _vgsat_metadata_synthetic_parts(raw):
    import json
    document=json.loads(raw)
    rows=document['namespace']['objects']
    profile=next(r for r in rows if r['object_id']=='vstd-package-graph')['payload']['source_semantic_profile']
    return document,rows,profile


def test_vgsat_metadata_projection_preserves_all_answers_and_pending(monkeypatch):
    import json
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,package_manifest
    before,captured,document,profile=_vgsat_metadata_synthetic_fixture();original=deepcopy(document);bridge=[]
    monkeypatch.setattr(carry,'_review_parts',_vgsat_metadata_synthetic_parts)
    monkeypatch.setattr(package_manifest,'validate_bridge',lambda value:bridge.append(deepcopy(value)))
    after,state=carry.vgsat_metadata_document(before,captured);value=json.loads(after)
    assert document==original and state['metadata_rows_changed']==2 and state['promoted_association_count']==0
    assert bridge==[value] and value['unrelated']==original['unrelated']
    for old,new in zip(original['namespace']['objects'],value['namespace']['objects']):
        if old['object_id'] in carry._VGSAT_METADATA_DECLARATIONS:
            assert {k:v for k,v in old.items() if k!='payload'}=={k:v for k,v in new.items() if k!='payload'}
            assert new['payload']=={'representation_role':carry._VGSAT_METADATA_DECLARATIONS[old['object_id']]['representation_role']}
        else:assert new==old
    again=deepcopy(captured);again['before_digest']=carry._review_bytes_digest(after)
    unchanged,noop=carry.vgsat_metadata_document(after,again)
    assert unchanged==after and noop['metadata_rows_changed']==0 and noop['promoted_association_count']==0
    assert len(bridge)==1
    inverse=deepcopy(value)
    for old_row,new_row in zip(original['namespace']['objects'],inverse['namespace']['objects']):
        if old_row['object_id'] in carry._VGSAT_METADATA_DECLARATIONS:new_row['payload']=deepcopy(old_row['payload'])
    assert inverse==original and carry.canonical_bytes(inverse)+b'\n'==before


@pytest.mark.parametrize('mutation',['source','declaration','before','partial','classification','demand','reason','duplicate','missing','role-predicate'])
def test_vgsat_metadata_projection_rejects_inconsistent_capture(monkeypatch,mutation):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,package_manifest
    before,captured,document,_=_vgsat_metadata_synthetic_fixture();row=document['namespace']['objects'][0]
    if mutation=='source':next(iter(captured['body']['sources'].values()))['source_sha256']='sha256:'+'b'*64
    elif mutation=='declaration':captured['body']['declarations_digest']='sha256:'+'b'*64
    elif mutation=='before':captured['before_digest']='sha256:'+'b'*64
    elif mutation=='partial':row['payload']['representation_role']=carry._VGSAT_METADATA_DECLARATIONS[row['object_id']]['representation_role']
    elif mutation=='classification':row['classification']['FINBOT']['status']='APPLIES'
    elif mutation=='demand':row['obligations'].clear()
    elif mutation=='reason':row['reason']='unreviewed'
    elif mutation=='duplicate':document['namespace']['objects'].append(deepcopy(row))
    elif mutation=='missing':document['namespace']['objects'].remove(row)
    elif mutation=='role-predicate':
        from verifier.runtime import package_manifest_migration as migration
        monkeypatch.setattr(migration,'_is_exact_reviewed_representation_role_transition',lambda *_:False)
    if mutation not in {'source','declaration','before'}:
        before=carry.canonical_bytes(document)+b'\n';captured['before_digest']=carry._review_bytes_digest(before)
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(carry,'_review_parts',_vgsat_metadata_synthetic_parts)
    monkeypatch.setattr(package_manifest,'validate_bridge',lambda _: (_ for _ in ()).throw(AssertionError('unexpected bridge')))
    with pytest.raises(ValueError,match='VGSAT_METADATA_'):
        carry.vgsat_metadata_document(before,captured)


def test_vgsat_metadata_transition_fresh_capture_and_exact_bytes(monkeypatch):
    from pathlib import Path
    from verifier.runtime import package_source_profile_carry as carry,package_manifest_refresh as refresh
    before,captured,_,_=_vgsat_metadata_synthetic_fixture();calls=[]
    def capture(root,selected,*,allowed_after):
        calls.append((selected,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_vgsat_metadata',capture)
    monkeypatch.setattr(carry,'vgsat_metadata_document',lambda *_:(b'after',{}))
    carry.require_vgsat_metadata_transition(Path('.'),before,b'after',expected_review_digest=captured['review_digest'])
    assert calls==[(before,b'after')]
    with pytest.raises(ValueError,match='VGSAT_METADATA_TRANSITION_DIFFERS'):
        carry.require_vgsat_metadata_transition(Path('.'),before,b'forged',expected_review_digest=captured['review_digest'])
    with pytest.raises(ValueError,match='VGSAT_METADATA_INPUT_BINDING_DIFFERS'):
        carry.require_vgsat_metadata_transition(Path('.'),before,b'after',expected_review_digest='sha256:'+'0'*64)
    coverage=[]
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda value,**_:coverage.append(value))
    plan={'root':'.','pending_profile_operation':refresh.VGSAT_METADATA_OPERATION,'pending_review_digest':captured['review_digest']}
    refresh._require_plan_non_weakening(plan,{'before':1},{'after':1},before_bytes=before,after_bytes=b'after')
    assert calls[-1]==(before,b'after') and coverage==[{'before':1},{'after':1}]


@pytest.mark.parametrize('mutation',['none','source','census','ledger','logical-owner','physical-owner','closing-logical-owner','closing-physical-owner','opening-hardlink','closing-hardlink','foreign-provider','third-registry'])
def test_vgsat_metadata_capture_is_stable_only_across_exact_before_after(tmp_path,monkeypatch,mutation):
    """Synthetic boundary control; providers/census/compiler are explicit doubles."""
    from copy import deepcopy
    from dataclasses import make_dataclass
    from pathlib import Path
    from types import SimpleNamespace
    from verifier.runtime import package_source_profile_carry as carry,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained
    from verifier.runtime import namespace_contracts,tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    before,_,document,profile=_vgsat_metadata_synthetic_fixture()
    after_doc=deepcopy(document)
    for row in after_doc['namespace']['objects']:
        if row['object_id'] in carry._VGSAT_METADATA_DECLARATIONS:
            row['payload']['representation_role']=carry._VGSAT_METADATA_DECLARATIONS[row['object_id']]['representation_role']
    after=carry.canonical_bytes(after_doc)+b'\n'
    (tmp_path/'objects.vstd').write_bytes(before)
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    modules=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,
             namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in modules:
        path=tmp_path/'src'/Path(*module.__name__.split('.')).with_suffix('.py')
        path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'# synthetic provider\n')
        monkeypatch.setattr(module,'__file__',str(path))
    bindings=deepcopy(carry._VGSAT_METADATA_SOURCES);files={};records=[]
    for path,binding in bindings.items():
        target=tmp_path/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b'# synthetic selected source\n')
        digest=carry._review_bytes_digest(target.read_bytes());binding['source_sha256']=digest;binding['semantic_sha256']=digest
        files[path]=digest;records.append(path+'\t'+binding['semantic_kind']+'\t'+digest+'\t0')
    monkeypatch.setattr(carry,'_VGSAT_METADATA_SOURCES',bindings)
    monkeypatch.setattr(carry,'_review_parts',_vgsat_metadata_synthetic_parts)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':records})
    Spec=make_dataclass('VgsatMetadataSpec',list(next(iter(carry._VGSAT_METADATA_DECLARATIONS.values())).keys()-{'prior_role'}))
    specs=[]
    for item in carry._VGSAT_METADATA_DECLARATIONS.values():
        specs.append(Spec(**{k:deepcopy(v) for k,v in item.items() if k!='prior_role'}))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',tuple(specs))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',())
    mode={'value':None};count={'value':0}
    def inventory(_):
        count['value']+=1
        result={**files,'reasons.vstd':carry._review_bytes_digest((tmp_path/'reasons.vstd').read_bytes()),
                'objects.vstd':carry._review_bytes_digest((tmp_path/'objects.vstd').read_bytes())}
        if mode['value']=='census' and count['value']%2==0:result['unrelated.py']='sha256:'+'f'*64
        if mode['value']=='closing-hardlink' and count['value']%2==0:
            (tmp_path/'undeclared-closing-alias').hardlink_to(tmp_path/next(iter(bindings)))
        return {'inventory':result,'unavailable':None}
    monkeypatch.setattr(migration,'_capture_source_inventory',inventory)
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda a,b:{'status':'BOUND' if a==b else 'MOVED'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda _,p:{k:bindings[p][k] for k in ('source_sha256','semantic_kind','semantic_sha256')})
    owner_calls={'value':0}
    def owners(_root,_owners,_rows):
        owner_calls['value']+=1
        logical={p:{b['owner']} for p,b in bindings.items()}
        physical={((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{b['owner']} for p,b in bindings.items()}
        if mode['value']=='logical-owner' or (mode['value']=='closing-logical-owner' and owner_calls['value']%2==0):next(iter(logical.values())).add('other')
        if mode['value']=='physical-owner' or (mode['value']=='closing-physical-owner' and owner_calls['value']%2==0):next(iter(physical.values())).add('other')
        return logical,physical
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',owners)
    def selection(_):
        return SimpleNamespace(authority={'sha256':carry._review_bytes_digest(ledger)},ir_digest='sha256:'+'c'*64)
    monkeypatch.setattr(integration,'select_root_reasons',selection)
    first=carry.capture_vgsat_metadata(tmp_path,before)
    (tmp_path/'objects.vstd').write_bytes(after)
    second=carry.capture_vgsat_metadata(tmp_path,before,allowed_after=after)
    third=carry.capture_vgsat_metadata(tmp_path,after)
    assert first['review_digest']==second['review_digest']==third['review_digest']
    mode['value']=mutation
    if mutation=='none':return
    if mutation=='opening-hardlink':(tmp_path/'undeclared-opening-alias').hardlink_to(tmp_path/next(iter(bindings)))
    elif mutation=='source':(tmp_path/next(iter(bindings))).write_bytes(b'changed')
    elif mutation=='ledger':(tmp_path/'reasons.vstd').write_bytes(b'changed')
    elif mutation=='foreign-provider':monkeypatch.setattr(namespace_manifest,'__file__',str(tmp_path/'foreign.py'))
    elif mutation=='third-registry':(tmp_path/'objects.vstd').write_bytes(b'third')
    with pytest.raises(ValueError,match='VGSAT_METADATA_'):
        carry.capture_vgsat_metadata(tmp_path,before,allowed_after=after)


@pytest.mark.parametrize('container',['objects','representation_updates'])
def test_vgsat_metadata_refuses_unreviewed_representation_transport(monkeypatch,container):
    from verifier.runtime import package_source_profile_carry as carry
    before,captured,document,_=_vgsat_metadata_synthetic_fixture()
    owner=next(iter(carry._VGSAT_METADATA_DECLARATIONS))
    document[container].append({'object_id':owner,'representation_digest':'sha256:'+'d'*64})
    before=carry.canonical_bytes(document)+b'\n'
    captured['before_digest']=carry._review_bytes_digest(before)
    monkeypatch.setattr(carry,'_review_parts',_vgsat_metadata_synthetic_parts)
    with pytest.raises(ValueError,match='VGSAT_METADATA_RETAINED_SCOPE_DIFFERS'):
        carry.vgsat_metadata_document(before,captured)


def test_vgsat_metadata_keeps_real_bridge_refusal_authoritative(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry,package_manifest
    before,captured,document,_=_vgsat_metadata_synthetic_fixture()
    original=carry.canonical_bytes(document)
    monkeypatch.setattr(carry,'_review_parts',_vgsat_metadata_synthetic_parts)
    def refuse(_):raise ValueError('synthetic strict bridge refusal')
    monkeypatch.setattr(package_manifest,'validate_bridge',refuse)
    with pytest.raises(ValueError,match='synthetic strict bridge refusal'):
        carry.vgsat_metadata_document(before,captured)
    assert carry.canonical_bytes(document)==original


def test_vgsat_metadata_registered_review_recovers_before_new_publish(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh,package_source_profile_carry as carry
    before,captured,document,profile=_vgsat_metadata_synthetic_fixture()
    plan={'before':before,'after':b'after','before_digest':'sha256:'+'1'*64,'after_digest':'sha256:'+'2'*64,
          'pending_review_digest':captured['review_digest']}
    calls=[]
    monkeypatch.setattr(refresh,'_inspect_pending_profile_operation',lambda root,**kw:(calls.append(('inspect',kw)) or plan))
    monkeypatch.setattr(refresh,'_recover_interrupted_transaction',lambda value,**kw:(calls.append(('recover',value)) or {'status':'RECOVERED'}))
    monkeypatch.setattr(refresh,'publish_manifest_refresh',lambda *_a,**_k:pytest.fail('recovered transaction must not be published again'))
    monkeypatch.setattr(carry,'_review_parts',lambda _: (document,document['namespace']['objects'],profile))
    monkeypatch.setattr(carry,'inspect_profile',lambda *_:{'pending_association_count':51})
    result=refresh.review_vgsat_metadata('.',mode='auto')
    assert calls==[('inspect',{'operation':refresh.VGSAT_METADATA_OPERATION}),('recover',plan)]
    assert result['write_status']=='RECOVERED' and result['pending_association_count']==51
    assert result['promoted_association_count']==0 and result['classification_review']=='NOT_PERFORMED'
    assert result['status']=='UNKNOWN' and result['fulfillment']=='NOT_ESTABLISHED'
    with pytest.raises(refresh.ManifestRefreshError):refresh.review_vgsat_metadata('.',mode='arbitrary')


def test_vgsat_metadata_binds_current_exported_declarations_and_reviewed_edges():
    """Actual exported production declarations; no captured fixture authorizes them."""
    from dataclasses import asdict
    from verifier.runtime import package_source_profile_carry as carry,package_semantic_ownership as ownership,package_manifest_migration as migration
    selected=[spec for spec in ownership.SEMANTIC_OWNERSHIP_SPECS if spec.object_id in carry._VGSAT_METADATA_DECLARATIONS]
    assert len(selected)==2
    assert {spec.object_id for spec in selected}==set(carry._VGSAT_METADATA_DECLARATIONS)
    assert sorted(len(spec.owned_paths) for spec in selected)==[4,6]
    for spec in selected:
        declaration=carry._VGSAT_METADATA_DECLARATIONS[spec.object_id]
        assert carry.value_digest(asdict(spec))==carry.value_digest({key:value for key,value in declaration.items() if key!='prior_role'})
        prior={'representation_role':declaration['prior_role']};current={'representation_role':declaration['representation_role']}
        assert migration._is_exact_reviewed_representation_role_transition(spec.object_id,prior,current)
        assert not migration._is_exact_reviewed_representation_role_transition(spec.object_id,current,prior)
        assert not migration._is_exact_reviewed_representation_role_transition(spec.object_id,prior,{**current,'unreviewed':True})


from pathlib import Path
from copy import deepcopy
import hashlib,os
import pytest
from verifier.runtime import package_source_profile_carry as carry,namespace_consequences

@pytest.mark.parametrize('mutation',['none','third-registry','owner-not-current','source','closing-hardlink','role-marker','during-owner-swap'],
                         ids=['before-after','third-registry','owner-not-current','source','closing-hardlink','role-marker','during-owner-swap'])
def test_package_finbot_capture_is_scoped(tmp_path,monkeypatch,mutation):
    sha=lambda raw:'sha256:'+hashlib.sha256(raw).hexdigest()
    paths=[f'owned/{i:02}.py' for i in range(50)];files={};identities={}
    for path in paths:
        p=tmp_path/path;p.parent.mkdir(parents=True,exist_ok=True);raw=('file:'+path).encode();p.write_bytes(raw);files[path]=sha(raw);identities[path]={'source_sha256':sha(raw),'semantic_kind':'python-location-free-ast','semantic_sha256':'sha256:'+'a'*64}
    refs=[{'path':p,'sha256':files[p]} for p in paths]
    decision={'status':'APPLIES','reason':namespace_consequences.compiled_role_reason(carry.PACKAGE_CURRENT_OWNER,'FINBOT'),'evidence':refs}
    row={'object_id':carry.PACKAGE_CURRENT_OWNER,'classification':{'FINBOT':decision},'obligations':{k:{} for k in carry.COMPILED}}
    keys={(p,carry.PACKAGE_CURRENT_OWNER,'classifications','FINBOT') for p in paths};profile={'pending':[list(k) for k in sorted(keys)]}
    owner={'current_row':deepcopy(row),'current_files':files,'identities':identities,'review_digest':'sha256:'+'b'*64}
    live=[b'before'];projected=[True]
    monkeypatch.setattr(carry,'_read_review_regular',lambda path,**kw:live[0])
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    monkeypatch.setattr(carry,'capture_package_owner_current_review',lambda *a,**kw:owner)
    monkeypatch.setattr(carry,'package_owner_current_review_document',lambda data,cap:(data if projected[0] else b'changed',{}))
    monkeypatch.setattr(carry,'_review_parts',lambda data:({},[deepcopy(row)],deepcopy(profile)))
    monkeypatch.setattr(carry,'_unpack',lambda value:value)
    monkeypatch.setattr(carry,'baseline_profile',lambda value:{})
    monkeypatch.setattr(carry,'_recorded',lambda value:set())
    monkeypatch.setattr(carry,'expected_associations',lambda rows:keys)
    first=carry.capture_package_finbot_references(tmp_path,b'before',prior_configuration=b'prior')
    live[0]=b'after';second=carry.capture_package_finbot_references(tmp_path,b'before',prior_configuration=b'prior',allowed_after=b'after')
    assert first['review_digest']==second['review_digest'] and len(first['body']['coordinates'])==50
    if mutation=='third-registry':
        live[0]=b'third'
        with pytest.raises(ValueError,match='PACKAGE_FINBOT_LIVE_PREIMAGE_DIFFERS'):
            carry.capture_package_finbot_references(tmp_path,b'before',prior_configuration=b'prior',allowed_after=b'after')
    elif mutation=='owner-not-current':
        projected[0]=False
        with pytest.raises(ValueError,match='PACKAGE_FINBOT_OWNER_NOT_CURRENT'):
            carry.capture_package_finbot_references(tmp_path,b'before',prior_configuration=b'prior',allowed_after=b'after')
    elif mutation=='source':
        (tmp_path/paths[0]).write_bytes(b'changed')
        with pytest.raises(ValueError,match='PACKAGE_FINBOT_SOURCE_OR_LINK_DIFFERS'):
            carry.capture_package_finbot_references(tmp_path,b'before',prior_configuration=b'prior',allowed_after=b'after')
    elif mutation=='role-marker':
        row['classification']['FINBOT']['reason']='forged';owner['current_row']=deepcopy(row)
        with pytest.raises(ValueError,match='PACKAGE_FINBOT_EXACT_NONSTRUCTURAL_MARKER_REQUIRED'):
            carry.capture_package_finbot_references(tmp_path,b'before',prior_configuration=b'prior',allowed_after=b'after')
    elif mutation=='during-owner-swap':
        selected=tmp_path/paths[0]
        def owner_with_swap(*args,**kwargs):
            temporary=tmp_path/'same-bytes-replacement.py';temporary.write_bytes(selected.read_bytes());os.replace(temporary,selected)
            return owner
        monkeypatch.setattr(carry,'capture_package_owner_current_review',owner_with_swap)
        with pytest.raises(ValueError,match='PACKAGE_FINBOT_INPUTS_MOVED'):
            carry.capture_package_finbot_references(tmp_path,b'before',prior_configuration=b'prior',allowed_after=b'after')
    elif mutation=='closing-hardlink':
        real=carry._read_review_source;calls=[0]
        def link_during_opening(root,path):
            calls[0]+=1;raw=real(root,path)
            if calls[0]==50:
                try:os.link(tmp_path/paths[0],tmp_path/'undeclared.py')
                except OSError:pytest.skip('filesystem hardlink creation unavailable')
            return raw
        monkeypatch.setattr(carry,'_read_review_source',link_during_opening)
        with pytest.raises(ValueError,match='PACKAGE_FINBOT_INPUTS_MOVED'):
            carry.capture_package_finbot_references(tmp_path,b'before',prior_configuration=b'prior',allowed_after=b'after')


from copy import deepcopy
import pytest
from verifier.runtime import package_source_profile_carry as carry,namespace_consequences

@pytest.mark.parametrize('mutation',['none','coordinate','answer','obligations','duplicate-source','source-sha'],
                         ids=['fixed-scope','foreign-owner','answer','obligations','duplicate-source','source-sha'])
def test_package_finbot_projection_fixed_scope(monkeypatch,mutation):
    owner=carry.PACKAGE_CURRENT_OWNER;paths=[f'owned/{i:02}.py' for i in range(50)];h='sha256:'+'a'*64
    refs=[{'path':p,'sha256':h} for p in paths]
    decision={'status':'APPLIES','reason':namespace_consequences.compiled_role_reason(owner,'FINBOT'),'evidence':refs}
    row={'object_id':owner,'classification':{'FINBOT':decision},'obligations':{k:{} for k in carry.COMPILED}}
    keys={(p,owner,'classifications','FINBOT') for p in paths};proofs=[{'path':p,'source_sha256':h,'semantic_kind':'python-location-free-ast','semantic_sha256':h} for p in paths];before=b'before'
    body={'schema_version':carry._PACKAGE_FINBOT_REFERENCE_SCHEMA,'owner_review_digest':h,'answer_digest':carry.value_digest(decision),
          'obligations_digest':carry.value_digest(row['obligations']),'coordinates':[list(k) for k in sorted(keys)],'sources':proofs,
          'financial_role':'UNKNOWN','fulfillment':'NOT_ESTABLISHED'}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    if mutation=='coordinate':body['coordinates'][0][1]='other-owner'
    elif mutation=='answer':body['answer_digest']='sha256:'+'b'*64
    elif mutation=='obligations':body['obligations_digest']='sha256:'+'b'*64
    elif mutation=='duplicate-source':body['sources'][1]=deepcopy(body['sources'][0])
    elif mutation=='source-sha':body['sources'][0]['source_sha256']='sha256:'+'b'*64
    captured['review_digest']=carry.value_digest(body)
    monkeypatch.setattr(carry,'_review_parts',lambda _:({},[row],{}));monkeypatch.setattr(carry,'expected_associations',lambda _:keys)
    seen=[]
    def reduce(*args,**kwargs):seen.append((args,kwargs));return b'projected',{}
    monkeypatch.setattr(carry,'_project_profile_associations',reduce)
    if mutation=='none':
        assert carry.package_finbot_reference_document(before,captured)[0]==b'projected'
        assert seen[0][0][4]==keys and seen[0][1]['scope']=='classifications'
    else:
        with pytest.raises((ValueError,KeyError,TypeError)):
            carry.package_finbot_reference_document(before,captured)
        assert not seen


def test_package_finbot_existing_demand_wrapper_remains_obligations_only(monkeypatch):
    seen=[]
    monkeypatch.setattr(carry,'_project_profile_associations',lambda *a,**kw:seen.append(kw['scope']))
    carry._project_demand_associations(b'',{},{},{},set(),[], 'digest')
    assert seen==['obligations']


from pathlib import Path
import json
import pytest
from verifier.runtime import package_source_profile_carry as carry,package_manifest_refresh as refresh


def _reference_transport(tmp_path,monkeypatch):
    root,journal,calls=_package_owner_current_review_transaction_transport(tmp_path,monkeypatch)
    capture=carry.capture_package_owner_current_review
    project=carry.package_owner_current_review_document
    guard=carry.require_package_owner_current_review_transition
    def scoped_capture(root,before,*,prior_configuration,allowed_after=None):
        if allowed_after is not None and (root/'objects.vstd').read_bytes() not in (before,allowed_after):
            raise ValueError('TEST_THIRD_REGISTRY')
        return capture(root,before,prior_configuration=prior_configuration)
    monkeypatch.setattr(carry,'capture_package_finbot_references',scoped_capture)
    monkeypatch.setattr(carry,'package_finbot_reference_document',project)
    monkeypatch.setattr(carry,'require_package_finbot_reference_transition',guard)
    return root,journal,calls


def test_reference_transport_loaded_source_coordinate():
    assert Path(refresh.review_package_owner_finbot_references.__code__.co_filename).resolve()==Path(refresh.__file__).resolve()
    assert Path(carry.capture_package_finbot_references.__code__.co_filename).resolve()==Path(carry.__file__).resolve()


def test_reference_transport_auto_and_witness(tmp_path,monkeypatch):
    root,journal,calls=_reference_transport(tmp_path,monkeypatch);before=(root/'objects.vstd').read_bytes()
    result=refresh.review_package_owner_finbot_references(root,prior_configuration=_PACKAGE_OWNER_PRIOR_CONFIGURATION,mode='auto',journal_root=journal)
    after=(root/'objects.vstd').read_bytes();assert before!=after and result['status']=='UNKNOWN' and result['financial_role']=='UNKNOWN'
    prepared=json.loads(next(journal.rglob('prepared.json')).read_bytes())
    assert prepared['pending_review_proof']==refresh._package_owner_current_review_witness(_PACKAGE_OWNER_PRIOR_CONFIGURATION)
    assert ('guard',carry._review_bytes_digest(before),carry._review_bytes_digest(after)) in calls
    repeat=refresh.review_package_owner_finbot_references(root,prior_configuration=_PACKAGE_OWNER_PRIOR_CONFIGURATION,mode='auto',journal_root=journal)
    assert repeat['before_digest']==repeat['after_digest'] and (root/'objects.vstd').read_bytes()==after


@pytest.mark.parametrize('boundary',['before','after'])
@pytest.mark.parametrize('mutation',['none','third','witness','source','ledger','forged-proof'])
def test_reference_transport_recovery(tmp_path,monkeypatch,boundary,mutation):
    root,journal,calls=_reference_transport(tmp_path,monkeypatch);before=(root/'objects.vstd').read_bytes()
    plan=refresh._inspect_pending_profile_operation(root,operation=refresh.PACKAGE_OWNER_FINBOT_REFERENCE_OPERATION,
                                                    package_owner_prior_configuration=_PACKAGE_OWNER_PRIOR_CONFIGURATION)
    replace=refresh.os.replace
    def interrupted(source,target):
        if boundary=='after':replace(source,target)
        raise KeyboardInterrupt('synthetic interruption')
    monkeypatch.setattr(refresh.os,'replace',interrupted)
    with pytest.raises(KeyboardInterrupt):refresh.publish_manifest_refresh(plan,journal_root=journal)
    monkeypatch.setattr(refresh.os,'replace',replace);observed=(root/'objects.vstd').read_bytes();assert list(journal.rglob('active.lock'))
    witness=_PACKAGE_OWNER_PRIOR_CONFIGURATION
    if mutation=='third':
        doc=json.loads(observed);doc['namespace']['objects'][0]['reason']+=' third';observed=refresh._canonical(doc)+b'\n';(root/'objects.vstd').write_bytes(observed)
    elif mutation=='witness':witness+=b'\n'
    elif mutation in {'source','ledger'}:
        path=root/('a.py' if mutation=='source' else 'reasons.vstd');path.write_bytes(path.read_bytes()+b'\n')
    elif mutation=='forged-proof':
        path=next(journal.rglob('prepared.json'));body=json.loads(path.read_bytes());body['pending_review_proof']['extra']='forged'
        body['pending_review_proof_digest']=carry.value_digest(body['pending_review_proof']);raw=refresh._canonical(body);path.write_bytes(raw)
        lock=next(journal.rglob('active.lock'));identity=json.loads(lock.read_bytes());identity['pending_review_proof_digest']=body['pending_review_proof_digest']
        identity['prepared_receipt_digest']=carry._review_bytes_digest(raw);lock.write_bytes(refresh._canonical(identity))
    monkeypatch.setattr(refresh,'_PLAN_SEAL_KEY',b'different temporary seal')
    if mutation!='none':
        with pytest.raises((refresh.ManifestRefreshError,ValueError)):
            refresh.review_package_owner_finbot_references(root,prior_configuration=witness,mode='auto',journal_root=journal)
        assert (root/'objects.vstd').read_bytes()==observed and list(journal.rglob('active.lock'))
    else:
        result=refresh.review_package_owner_finbot_references(root,prior_configuration=witness,mode='auto',journal_root=journal)
        assert result['status']=='UNKNOWN' and not list(journal.rglob('active.lock'))
        assert ('guard',carry._review_bytes_digest(before),carry._review_bytes_digest((root/'objects.vstd').read_bytes())) in calls


from pathlib import Path
from copy import deepcopy
from dataclasses import dataclass,asdict
from types import SimpleNamespace
import hashlib,os
import pytest
from verifier.runtime import package_source_profile_carry as carry,namespace_consequences

@pytest.mark.parametrize('mutation',['none','missing-recorded','finbot-class','finbot-demand','audit','source','closing-hardlink','third-registry','fallback-compiler','fallback-fields','foreign-provider'],
                         ids=['before-after','missing-recorded','finbot-class','finbot-demand','audit','source','closing-hardlink','third-registry','fallback-compiler','fallback-fields','foreign-provider'])
def test_retained_finbot_single_capture(tmp_path,monkeypatch,mutation):
    from verifier.runtime import package_manifest_migration as migration,package_semantic_ownership as ownership
    from verifier.runtime import package_original_kind_catalog_retained as retained,namespace_contracts
    from verifier.runtime import tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    sha=lambda raw:'sha256:'+hashlib.sha256(raw).hexdigest();owners=carry._RETAINED_FINBOT_REFERENCE_OWNERS
    sizes={'vstd-hardware':7,'vstd-manifest-write':3,'vstd-simulation':18};primary={'vstd-hardware':'HARDWARE','vstd-manifest-write':'TRANSACTION','vstd-simulation':'SIM'}
    prefix={'vstd-hardware':'_HARDWARE_AUTHORED','vstd-manifest-write':'_MANIFEST_WRITE_AUTHORED','vstd-simulation':'_SIMULATION_AUTHORED'}
    maps={};rows=[];audits=[];recorded=set();pending=set();files={};requirements=[{'id':f'ASSET-0.{i}-synthetic','kind':'ASSET','declaration_fields':['field']} for i in range(1,4)]+ [{'id':k,'kind':'FINBOT','declaration_fields':['field']} for k in sorted(carry.COMPILED)]
    classes=[];decisions=[];ledger=b'synthetic ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    @dataclass(frozen=True)
    class Audit:
        object_id:str
        expected_primary:str
        expected_owned_paths:tuple
        source_sha256:tuple
    for owner in owners:
        paths=[f'{owner}/{i:02}.py' for i in range(sizes[owner])];sources={}
        for path in paths:
            file=tmp_path/path;file.parent.mkdir(parents=True,exist_ok=True);raw=('source:'+path).encode();file.write_bytes(raw);sources[path]=(sha(raw),'sha256:'+'b'*64);files[path]=sha(raw)
        maps[owner]=sources;target=paths[0];audit=Audit(owner,primary[owner],tuple(paths),tuple(sources[p][0] for p in paths));audits.append(audit)
        monkeypatch.setattr(carry,prefix[owner]+'_AUDIT_DIGEST',carry.value_digest(asdict(audit)))
        monkeypatch.setattr(carry,prefix[owner]+'_KINDS',frozenset({'ASSET'}));monkeypatch.setattr(carry,prefix[owner]+'_TARGET',target)
        refs=[{'path':p,'sha256':sources[p][0]} for p in paths];decision={'status':'APPLIES','reason':namespace_consequences.compiled_role_reason(owner,'FINBOT'),'evidence':refs}
        obligations={k:{} for k in carry.COMPILED}
        for req in (r for r in requirements if r['kind']=='ASSET'):
            obligations[req['id']]={'reason':'reasons.vstd:synthetic-'+owner+'; fulfillment NOT_ESTABLISHED.','evidence':[{'path':target,'sha256':sources[target][0]}],'declaration':{'field':'NOT_ESTABLISHED'}}
            recorded.add((target,owner,'obligations',req['id']))
            decisions.append({'object_id':owner,'coordinate':req['id'],'decision':'REQUIRED'})
        for req in (r for r in requirements if r['kind']=='FINBOT'):
            obligations[req['id']]={'reason':'synthetic fallback','evidence':[{'path':target,'sha256':sources[target][0]}],'declaration':{'field':'NOT_ESTABLISHED'}}
        row={'object_id':owner,'classification':{'FINBOT':decision},'obligations':obligations};rows.append(row)
        pending.update((p,owner,'classifications','FINBOT') for p in paths)
        classes.append({'object_id':owner,'object_kind':'ASSET','decision':'APPLIES','reason_id':'synthetic-'+owner})
        for aid in carry.AUTHORED:decisions.append({'object_id':owner,'coordinate':aid,'decision':'REQUIRED','reason_id':'synthetic-'+aid,'evidence':['objects.vstd'],'reason':'Required by objects.vstd; no checker PASS is claimed.'})
    monkeypatch.setattr(carry,'_retained_finbot_source_maps',lambda:maps)
    for name,owner in (('_hardware_authored_owner_row','vstd-hardware'),('_manifest_write_authored_owner_row','vstd-manifest-write'),('_simulation_authored_owner_row','vstd-simulation')):
        monkeypatch.setattr(carry,name,lambda doc,rs,owner=owner:next(r for r in rs if r['object_id']==owner))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',());monkeypatch.setattr(retained,'ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS',tuple(audits));monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',tuple(audits))
    doc={'namespace':{}};profile={'pending':[list(k) for k in sorted(pending)]};live=[b'before'];selected_rows={r['object_id']:r for r in rows}
    monkeypatch.setattr(carry,'_review_parts',lambda _: (deepcopy(doc),deepcopy(rows),deepcopy(profile)));monkeypatch.setattr(carry,'_unpack',lambda x:x)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':[f'{p}\tpython-location-free-ast\t{s[1]}\t0' for src in maps.values() for p,s in src.items()]})
    monkeypatch.setattr(carry,'_recorded',lambda _:set(recorded));monkeypatch.setattr(carry,'expected_associations',lambda _:pending|recorded)
    def physical(root,owner_map,_rows):
        return {p:{o} for o,src in maps.items() for p in src},{((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{o} for o,src in maps.items() for p in src}
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical);monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    monkeypatch.setattr(carry,'_read_review_regular',lambda path,**kw:live[0] if Path(path)==tmp_path/'objects.vstd' else b'provider')
    package=tmp_path/'src/verifier';modules=(carry,migration,ownership,retained,namespace_contracts,tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl,namespace_consequences)
    for module in modules:monkeypatch.setattr(module,'__file__',str(package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')))
    census_calls=[];monkeypatch.setattr(migration,'_capture_source_inventory',lambda _:(census_calls.append(1) or {'inventory':deepcopy(files)}))
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda *_:{'status':'BOUND'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda _root,path:{'source_sha256':files[path],'semantic_kind':'python-location-free-ast','semantic_sha256':'sha256:'+'b'*64})
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _:{});monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements)
    def regenerate(_root,selected,_observed,_registry):
        owner=next(iter(selected));selected[owner]['obligations']=deepcopy(selected_rows[owner]['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',regenerate)
    selection=SimpleNamespace(authority={'sha256':sha(ledger)},ir_digest='sha256:'+'c'*64,classification_decisions=classes,obligation_decisions=decisions)
    monkeypatch.setattr(integration,'select_root_reasons',lambda _:selection)
    first=carry.capture_retained_finbot_references(tmp_path,b'before');assert len(first['body']['coordinates'])==28 and len(census_calls)==2
    live[0]=b'after';second=carry.capture_retained_finbot_references(tmp_path,b'before',allowed_after=b'after');assert first['review_digest']==second['review_digest'] and len(census_calls)==4
    if mutation=='missing-recorded':
        recorded.pop()
        with pytest.raises(ValueError,match='RETAINED_FINBOT_OWNER_NOT_CURRENT'):carry.capture_retained_finbot_references(tmp_path,b'before',allowed_after=b'after')
    elif mutation=='finbot-class':
        classes.append({'object_id':owners[0],'object_kind':'FINBOT'})
        with pytest.raises(ValueError,match='RETAINED_FINBOT_AUTHORED_CLASSIFICATION_CHANGED'):carry.capture_retained_finbot_references(tmp_path,b'before',allowed_after=b'after')
    elif mutation=='finbot-demand':
        x=next(d for d in decisions if d['coordinate'].startswith('FINBOT-'));x['decision']='UNRESOLVED'
        with pytest.raises(ValueError,match='RETAINED_FINBOT_AUTHORED_DEMAND_DIFFERS'):carry.capture_retained_finbot_references(tmp_path,b'before',allowed_after=b'after')
    elif mutation=='audit':
        monkeypatch.setattr(carry,'_HARDWARE_AUTHORED_AUDIT_DIGEST','sha256:'+'e'*64)
        with pytest.raises(ValueError,match='RETAINED_FINBOT_AUDIT_DIFFERS'):carry.capture_retained_finbot_references(tmp_path,b'before',allowed_after=b'after')
    elif mutation=='source':
        path=next(iter(maps[owners[0]]));(tmp_path/path).write_bytes(b'changed')
        with pytest.raises(ValueError,match='RETAINED_FINBOT_SOURCE_OR_LINK_DIFFERS'):carry.capture_retained_finbot_references(tmp_path,b'before',allowed_after=b'after')
    elif mutation=='third-registry':
        live[0]=b'third'
        with pytest.raises(ValueError,match='RETAINED_FINBOT_LIVE_PREIMAGE_DIFFERS'):carry.capture_retained_finbot_references(tmp_path,b'before',allowed_after=b'after')
    elif mutation=='fallback-compiler':
        def wrong(root,selected,observed,registry):
            regenerate(root,selected,observed,registry);answer=next(iter(selected.values()))['obligations'][sorted(carry.COMPILED)[0]];answer['reason']='forged'
        monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',wrong)
        with pytest.raises(ValueError,match='RETAINED_FINBOT_FALLBACK_RECONSTRUCTION_DIFFERS'):carry.capture_retained_finbot_references(tmp_path,b'before',allowed_after=b'after')
    elif mutation=='fallback-fields':
        rows[0]['obligations'][sorted(carry.COMPILED)[0]]['declaration']['field']='PASS'
        with pytest.raises(ValueError,match='RETAINED_FINBOT_FALLBACK_RECONSTRUCTION_DIFFERS'):carry.capture_retained_finbot_references(tmp_path,b'before',allowed_after=b'after')
    elif mutation=='foreign-provider':
        monkeypatch.setattr(namespace_consequences,'__file__',str(tmp_path/'foreign.py'))
        with pytest.raises(ValueError,match='RETAINED_FINBOT_PROVIDER_ORIGIN_DIFFERS'):carry.capture_retained_finbot_references(tmp_path,b'before',allowed_after=b'after')
    elif mutation=='closing-hardlink':
        path=next(iter(maps[owners[0]]))
        def bind_then_alias(*_):
            try:os.link(tmp_path/path,tmp_path/'undeclared.py')
            except OSError:pytest.skip('filesystem hardlink creation unavailable')
            return {'status':'BOUND'}
        monkeypatch.setattr(migration,'_bind_source_inventory',bind_then_alias)
        with pytest.raises(ValueError,match='RETAINED_FINBOT_INPUTS_MOVED'):carry.capture_retained_finbot_references(tmp_path,b'before',allowed_after=b'after')


from copy import deepcopy
from dataclasses import asdict
import json
import pytest
from verifier.runtime import package_source_profile_carry as carry,package_manifest_refresh as refresh,namespace_consequences


def test_retained_finbot_active_catalog_audits_match():
    from verifier.runtime import package_original_kind_catalog_retained as retained
    pins={'vstd-hardware':carry._HARDWARE_AUTHORED_AUDIT_DIGEST,'vstd-manifest-write':carry._MANIFEST_WRITE_AUTHORED_AUDIT_DIGEST,
          'vstd-simulation':carry._SIMULATION_AUTHORED_AUDIT_DIGEST}
    selected=[a for a in retained.ACTIVE_RETAINED_ORIGINAL_KIND_AUDITS if a.object_id in pins]
    assert len(selected)==3 and {a.object_id for a in selected}==set(pins)
    assert all(carry.value_digest(asdict(a))==pins[a.object_id] for a in selected)


@pytest.mark.parametrize('mutation',['none','owner','row','source','coordinate','financial','registry'],ids=['fixed-scope','foreign-owner','row','source','coordinate','financial','registry'])
def test_retained_finbot_projection_fixed_scope(monkeypatch,mutation):
    owners=carry._RETAINED_FINBOT_REFERENCE_OWNERS;sizes=(7,3,18);h='sha256:'+'a'*64;maps={};rows=[]
    for owner,n in zip(owners,sizes):
        paths=[f'{owner}/{i:02}.py' for i in range(n)];maps[owner]={p:(h,h) for p in paths}
        decision={'status':'APPLIES','reason':namespace_consequences.compiled_role_reason(owner,'FINBOT'),'evidence':[{'path':p,'sha256':h} for p in paths]}
        rows.append({'object_id':owner,'classification':{'FINBOT':decision},'obligations':{k:{} for k in carry.COMPILED}})
    monkeypatch.setattr(carry,'_retained_finbot_source_maps',lambda:maps);selected,keys,sources=carry._retained_finbot_rows(rows);before=b'before'
    body={'schema_version':carry._RETAINED_FINBOT_REFERENCE_SCHEMA,'owner_review_digests':{k:h for k in owners},
          'row_digests':{k:carry.value_digest(selected[k]) for k in owners},'coordinates':[list(k) for k in sorted(keys)],'sources':sources,
          'ledger_sha256':h,'reason_ir_digest':h,'registry_digest':carry.value_digest([]),'source_census_digest':h,'ownership_digest':h,'provider_sources':{'runtime/test.py':h},
          'financial_role':'UNKNOWN','fulfillment':'NOT_ESTABLISHED'}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    if mutation=='owner':body['owner_review_digests']['vstd-harness']=h
    elif mutation=='row':body['row_digests'][owners[0]]='sha256:'+'b'*64
    elif mutation=='source':body['sources'][0]['source_sha256']='sha256:'+'b'*64
    elif mutation=='coordinate':body['coordinates'][0][1]='vstd-harness'
    elif mutation=='financial':body['financial_role']='PASS'
    elif mutation=='registry':body['registry_digest']='sha256:'+'b'*64
    captured['review_digest']=carry.value_digest(body)
    from verifier.runtime import namespace_contracts
    monkeypatch.setattr(carry,'_review_parts',lambda _:({'namespace':{}},rows,{}));monkeypatch.setattr(carry,'expected_associations',lambda _:keys)
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _:{});monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:[]);seen=[]
    monkeypatch.setattr(carry,'_project_profile_associations',lambda *a,**kw:(seen.append((a,kw)) or (b'projected',{})))
    if mutation=='none':
        assert carry.retained_finbot_reference_document(before,captured)[0]==b'projected'
        assert seen[0][0][4]==keys and seen[0][1]['scope']=='classifications'
    else:
        with pytest.raises((ValueError,KeyError,TypeError)):carry.retained_finbot_reference_document(before,captured)
        assert not seen


def _retained_reference_transport(tmp_path,monkeypatch):
    root,journal,calls=_package_owner_current_review_transaction_transport(tmp_path,monkeypatch)
    project=carry.package_owner_current_review_document
    def scoped_capture(root,before,*,allowed_after=None):
        if allowed_after is not None and (root/'objects.vstd').read_bytes() not in (before,allowed_after):raise ValueError('TEST_THIRD_REGISTRY')
        body={'source':carry._review_bytes_digest((root/'a.py').read_bytes()),'ledger':carry._review_bytes_digest((root/'reasons.vstd').read_bytes())}
        return {'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    def scoped_guard(root,before,after,*,expected_review_digest):
        captured=scoped_capture(root,before,allowed_after=after)
        if captured['review_digest']!=expected_review_digest or project(before,captured)[0]!=after:raise ValueError('TEST_TRANSITION_DIFFERS')
        calls.append(('guard',carry._review_bytes_digest(before),carry._review_bytes_digest(after)))
    monkeypatch.setattr(carry,'capture_retained_finbot_references',scoped_capture)
    monkeypatch.setattr(carry,'retained_finbot_reference_document',project)
    monkeypatch.setattr(carry,'require_retained_finbot_reference_transition',scoped_guard)
    return root,journal,calls


def test_retained_reference_loaded_source_coordinate():
    assert Path(refresh.review_retained_finbot_references.__code__.co_filename).resolve()==Path(refresh.__file__).resolve()
    assert Path(carry.capture_retained_finbot_references.__code__.co_filename).resolve()==Path(carry.__file__).resolve()


@pytest.mark.parametrize('boundary',['before','after'])
@pytest.mark.parametrize('mutation',['none','third','source','ledger'])
def test_retained_reference_transport_recovery(tmp_path,monkeypatch,boundary,mutation):
    root,journal,calls=_retained_reference_transport(tmp_path,monkeypatch);before=(root/'objects.vstd').read_bytes()
    plan=refresh._inspect_pending_profile_operation(root,operation=refresh.RETAINED_FINBOT_REFERENCE_OPERATION)
    replace=refresh.os.replace
    def interrupted(source,target):
        if boundary=='after':replace(source,target)
        raise KeyboardInterrupt('synthetic interruption')
    monkeypatch.setattr(refresh.os,'replace',interrupted)
    with pytest.raises(KeyboardInterrupt):refresh.publish_manifest_refresh(plan,journal_root=journal)
    monkeypatch.setattr(refresh.os,'replace',replace);observed=(root/'objects.vstd').read_bytes();assert list(journal.rglob('active.lock'))
    if mutation=='third':
        doc=json.loads(observed);doc['namespace']['objects'][0]['reason']+=' third';observed=refresh._canonical(doc)+b'\n';(root/'objects.vstd').write_bytes(observed)
    elif mutation in {'source','ledger'}:
        path=root/('a.py' if mutation=='source' else 'reasons.vstd');path.write_bytes(path.read_bytes()+b'\n')
    monkeypatch.setattr(refresh,'_PLAN_SEAL_KEY',b'different temporary seal')
    if mutation!='none':
        with pytest.raises((refresh.ManifestRefreshError,ValueError)):
            refresh.review_retained_finbot_references(root,mode='auto',journal_root=journal)
        assert (root/'objects.vstd').read_bytes()==observed and list(journal.rglob('active.lock'))
    else:
        result=refresh.review_retained_finbot_references(root,mode='auto',journal_root=journal)
        assert result['status']=='UNKNOWN' and not list(journal.rglob('active.lock'))
        assert ('guard',carry._review_bytes_digest(before),carry._review_bytes_digest((root/'objects.vstd').read_bytes())) in calls


def _harness_finbot_marker_fixture(monkeypatch):
    from types import SimpleNamespace
    from verifier.runtime import namespace_consequences, namespace_contracts
    from verifier.runtime import package_manifest_migration as migration
    target = carry._HARNESS_CURRENT_PATH
    other = 'tests/fixture-harness-source.py'
    files = {target: carry._HARNESS_CURRENT_SOURCE, other: 'sha256:' + '1' * 64}
    marker = {'status': 'APPLIES',
        'reason': namespace_consequences.compiled_role_reason('vstd-harness', 'FINBOT'),
        'evidence': [{'path': target, 'sha256': carry._HARNESS_REDERIVATION_PRIOR_SOURCE},
                     {'path': other, 'sha256': files[other]}]}
    requirements = [{'id': key, 'kind': 'FINBOT', 'declaration_fields': ['claim']}
                    for key in sorted(carry.COMPILED)]
    bindings = {item['id']: {'reason': 'bounded reason', 'evidence': [],
                             'declaration': {'claim': 'NOT_ESTABLISHED'}} for item in requirements}
    row = {'object_id': 'vstd-harness', 'classification': {'FINBOT': marker},
           'obligations': deepcopy(bindings)}
    decisions = [{'object_id': 'vstd-harness', 'coordinate': key, 'decision': 'REQUIRED',
                  'evidence': ['objects.vstd'],
                  'reason': 'Required by objects.vstd; no checker PASS is claimed.',
                  'reason_id': 'fixture-reason'} for key in sorted(carry.AUTHORED)]
    selection = SimpleNamespace(classification_decisions=[], obligation_decisions=decisions)
    audit = SimpleNamespace(expected_owned_paths=(target, other))
    compiled = [{'object_id': 'vstd-harness', 'classification': {'FINBOT': {'status': 'UNRESOLVED'}},
                 'obligations': {}}]
    calls = []
    monkeypatch.setattr(namespace_contracts, 'requirements_for', lambda *args: requirements)
    def documented(root, rows, observed, registry):
        assert rows['vstd-harness']['obligations'] == {}
        rows['vstd-harness']['obligations'] = deepcopy(bindings)
    def required(rows, previous, observed, registry, required):
        calls.append((deepcopy(previous), deepcopy(observed), deepcopy(required)))
        assert set(previous['vstd-harness']) == {'classification'}
        assert previous['vstd-harness']['classification'] == {'FINBOT': marker}
        assert required == {}
        rows['vstd-harness']['classification']['FINBOT'] = {'status': 'APPLIES'}
    monkeypatch.setattr(migration, '_apply_documented_obligation_bindings', documented)
    monkeypatch.setattr(migration, '_apply_required_consequence_kinds', required)
    return row, files, audit, selection, compiled, calls


def test_harness_finbot_rederivation_only_supplies_validated_marker(tmp_path, monkeypatch):
    row, files, audit, selection, compiled, calls = _harness_finbot_marker_fixture(monkeypatch)
    prior = deepcopy(row)
    carry._harness_rederive_compiled_finbot(tmp_path, [row], files, audit, {}, selection, compiled)
    assert row == prior
    assert len(calls) == 1
    assert compiled[0]['classification']['FINBOT']['status'] == 'APPLIES'
    assert len(calls[0][1]['surfaces']) == 2


@pytest.mark.parametrize('change', ['reason', 'status', 'missing-path', 'wrong-path-pin',
    'unknown-prior', 'fallback-field', 'fallback-reason', 'extra-fallback',
    'authored-classification', 'missing-demand'], ids=str)
def test_harness_finbot_rederivation_refuses_forged_evidence(tmp_path, monkeypatch, change):
    row, files, audit, selection, compiled, calls = _harness_finbot_marker_fixture(monkeypatch)
    marker = row['classification']['FINBOT']
    first = sorted(carry.COMPILED)[0]
    if change == 'reason': marker['reason'] += ' altered'
    elif change == 'status': marker['status'] = 'UNRESOLVED'
    elif change == 'missing-path': marker['evidence'].pop()
    elif change == 'wrong-path-pin': marker['evidence'][1]['sha256'] = 'sha256:' + '0' * 64
    elif change == 'unknown-prior': marker['evidence'][0]['sha256'] = 'sha256:' + '0' * 64
    elif change == 'fallback-field': row['obligations'][first]['declaration']['claim'] = 'PASS'
    elif change == 'fallback-reason': row['obligations'][first]['reason'] = 'forged'
    elif change == 'extra-fallback': row['obligations']['FINBOT-forged'] = {}
    elif change == 'authored-classification':
        selection.classification_decisions.append({'object_id': 'vstd-harness', 'object_kind': 'FINBOT'})
    elif change == 'missing-demand': selection.obligation_decisions.pop()
    with pytest.raises(ValueError, match='HARNESS_FINBOT_'):
        carry._harness_rederive_compiled_finbot(tmp_path, [row], files, audit, {}, selection, compiled)
    assert calls == []


from verifier.runtime import namespace_consequences
@pytest.fixture
def _harness_finbot_reference_fixture(tmp_path, monkeypatch):
    prior=b'before'; (tmp_path/'objects.vstd').write_bytes(prior)
    (tmp_path / 'tests').mkdir()
    for i in range(18):
        (tmp_path / 'tests' / f'source-{i:02}.py').write_bytes(b'synthetic source')
    (tmp_path / 'extensions' / 'languages').mkdir(parents=True)
    (tmp_path / 'extensions' / 'languages' / 'pyproject.toml').write_bytes(b'synthetic source')
    sources=[{'path':f'tests/source-{i:02}.py','source_sha256':carry._review_bytes_digest(b'synthetic source'),
              'semantic_kind':'python-location-free-ast','semantic_sha256':'sha256:'+'2'*64} for i in range(17)]
    sources.append({'path':'extensions/languages/pyproject.toml',
                    'source_sha256':carry._review_bytes_digest(b'synthetic source'),
                    'semantic_kind':'byte-exact', 'semantic_sha256':carry._review_bytes_digest(b'synthetic source')})
    marker={'status':'APPLIES','reason':namespace_consequences.compiled_role_reason('vstd-harness','FINBOT'),
            'evidence':[{'path':v['path'],'sha256':v['source_sha256']} for v in sources]}
    row={'object_id':'vstd-harness','surfaces':['file:'+x['path'] for x in sources], 'classification':{'FINBOT':marker},'obligations':{'FINBOT-0.1':{'reason':'unchanged'}}}
    doc={'namespace':{'objects':[row]}}; profile={'pending':'synthetic'}
    keys={(x['path'],'vstd-harness','classifications','FINBOT') for x in sources}
    def capture(root,before):
        body={'before_digest':carry._review_bytes_digest(before),'sources':deepcopy(sources),'proof':'synthetic'}
        return {'proof':{'current_review':body},'before_digest':carry._review_bytes_digest(before)}
    monkeypatch.setattr(carry,'capture_harness_source_rederivation',capture)
    monkeypatch.setattr(carry,'harness_source_rederivation_review_document',lambda before,captured:(before,{}))
    monkeypatch.setattr(carry,'validate_harness_source_rederivation_proof',lambda proof:proof)
    monkeypatch.setattr(carry,'_review_parts',lambda before:(deepcopy(doc),deepcopy([row]),profile))
    monkeypatch.setattr(carry,'expected_associations',lambda rows:keys)
    monkeypatch.setattr(carry,'_unpack',lambda pending:[list(key) for key in sorted(keys)])
    monkeypatch.setattr(carry,'baseline_profile',lambda profile:{})
    monkeypatch.setattr(carry,'_recorded',lambda profile:set())
    calls=[]
    def project(before, document, rows, profile, eligible, sources, digest, *, scope):
        calls.append((deepcopy(rows),set(eligible),scope))
        return b'after',{'promoted_association_count':len(eligible)}
    monkeypatch.setattr(carry,'_project_profile_associations',project)
    return prior,sources,row,keys,calls

def test_capture_and_projection_exact_scope(tmp_path,_harness_finbot_reference_fixture):
    before,sources,row,keys,calls=_harness_finbot_reference_fixture
    cap=carry.capture_harness_finbot_references(tmp_path,before)
    after,receipt=carry.harness_finbot_reference_document(before,cap)
    assert after==b'after' and receipt['promoted_association_count']==18
    assert calls[0][1]==keys and calls[0][2]=='classifications'
    assert calls[0][0][0]['obligations']==row['obligations']

def test_live_target_guards_and_stable_before_after_review(tmp_path,_harness_finbot_reference_fixture):
    before,*_=_harness_finbot_reference_fixture
    first=carry.capture_harness_finbot_references(tmp_path,before)
    (tmp_path/'objects.vstd').write_bytes(b'after')
    with pytest.raises(ValueError,match='LIVE_PREIMAGE_DIFFERS'):
        carry.capture_harness_finbot_references(tmp_path,before)
    recovered=carry.capture_harness_finbot_references(tmp_path,before,allowed_after=b'after')
    assert recovered['review_digest']==first['review_digest']
    (tmp_path/'objects.vstd').write_bytes(b'third')
    with pytest.raises(ValueError,match='LIVE_PREIMAGE_DIFFERS'):
        carry.capture_harness_finbot_references(tmp_path,before,allowed_after=b'after')

@pytest.mark.parametrize('bad',['coordinate','source','financial','before','digest'],ids=str)
def test_projection_refuses_forged_capture(tmp_path,_harness_finbot_reference_fixture,bad):
    before,*_=_harness_finbot_reference_fixture;cap=carry.capture_harness_finbot_references(tmp_path,before)
    if bad=='coordinate':cap['body']['coordinates'].pop()
    elif bad=='source':cap['body']['sources'][0]['semantic_sha256']='sha256:'+'0'*64
    elif bad=='financial':cap['body']['financial_role']='PASS'
    elif bad=='before':cap['before_digest']='sha256:'+'0'*64
    elif bad=='digest':cap['review_digest']='sha256:'+'0'*64
    if bad not in ('before','digest'):cap['review_digest']=carry.value_digest(cap['body'])
    with pytest.raises((ValueError,KeyError,TypeError)):
        carry.harness_finbot_reference_document(before,cap)

def test_transition_requires_exact_after(tmp_path,_harness_finbot_reference_fixture):
    before,*_=_harness_finbot_reference_fixture;cap=carry.capture_harness_finbot_references(tmp_path,before)
    carry.require_harness_finbot_reference_transition(tmp_path,before,b'after',expected_review_digest=cap['review_digest'])
    with pytest.raises(ValueError,match='TRANSITION_DIFFERS'):
        carry.require_harness_finbot_reference_transition(tmp_path,before,b'forged',expected_review_digest=cap['review_digest'])


def test_harness_finbot_capture_refuses_closing_hard_link(tmp_path, monkeypatch, _harness_finbot_reference_fixture):
    import os
    before, sources, row, keys, calls = _harness_finbot_reference_fixture
    original = carry.capture_harness_source_rederivation
    def link_during_capture(root, selected):
        result = original(root, selected)
        os.link(root / sources[0]['path'], root / 'undeclared-alias.py')
        return result
    monkeypatch.setattr(carry, 'capture_harness_source_rederivation', link_during_capture)
    with pytest.raises(ValueError, match='HARNESS_FINBOT_REFERENCE_SOURCE_OR_LINK_MOVED'):
        carry.capture_harness_finbot_references(tmp_path, before)


@pytest.mark.parametrize('bad', ['review-type', 'source-type', 'source-extra', 'source-digest',
    'source-kind', 'source-duplicate', 'evidence-type', 'evidence-extra', 'evidence-digest',
    'evidence-duplicate', 'toml-kind', 'toml-digest', 'python-kind', 'cycle'], ids=str)
def test_harness_finbot_reference_rejects_malformed_consistency_data(tmp_path, _harness_finbot_reference_fixture, bad):
    before, sources, row, keys, calls = _harness_finbot_reference_fixture
    cap = carry.capture_harness_finbot_references(tmp_path, before)
    if bad == 'review-type': cap['body']['harness_review'] = []
    elif bad == 'source-type': cap['body']['sources'][0] = []
    elif bad == 'source-extra': cap['body']['sources'][0]['extra'] = 'bad'
    elif bad == 'source-digest': cap['body']['sources'][0]['source_sha256'] = 'bad'
    elif bad == 'source-kind': cap['body']['sources'][0]['semantic_kind'] = 'unreviewed'
    elif bad == 'source-duplicate': cap['body']['sources'][0] = deepcopy(cap['body']['sources'][1])
    elif bad == 'evidence-type': row['classification']['FINBOT']['evidence'][0] = []
    elif bad == 'evidence-extra': row['classification']['FINBOT']['evidence'][0]['extra'] = 'bad'
    elif bad == 'evidence-digest': row['classification']['FINBOT']['evidence'][0]['sha256'] = 'bad'
    elif bad == 'evidence-duplicate': row['classification']['FINBOT']['evidence'][0] = deepcopy(row['classification']['FINBOT']['evidence'][1])
    elif bad == 'toml-kind': cap['body']['sources'][-1]['semantic_kind'] = 'python-location-free-ast'
    elif bad == 'toml-digest': cap['body']['sources'][-1]['semantic_sha256'] = 'sha256:'+'0'*64
    elif bad == 'python-kind': cap['body']['sources'][0]['semantic_kind'] = 'byte-exact'
    elif bad == 'cycle': cap['body']['harness_review']['loop'] = cap
    if bad != 'cycle': cap['review_digest'] = carry.value_digest(cap['body'])
    with pytest.raises(ValueError):
        carry.harness_finbot_reference_document(before, cap)
    assert calls == []


def _transaction_metadata_synthetic_parts(raw):
    import json
    document=json.loads(raw);rows=document['namespace']['objects']
    profile=next(r for r in rows if r['object_id']=='vstd-package-graph')['payload']['source_semantic_profile']
    return document,rows,profile


def _transaction_metadata_synthetic_fixture(monkeypatch):
    """Explicit inert document/requirement model, not a source capture."""
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,namespace_contracts
    requirements=[{'id':aid,'kind':aid.split('-')[0],'declaration_fields':['state']} for aid in carry._TRANSACTION_METADATA_ALL_IDS]
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda _: {})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:deepcopy(requirements))
    monkeypatch.setattr(carry,'_TRANSACTION_METADATA_REQUIREMENTS',carry.value_digest(requirements))
    unresolved={'status':'UNRESOLVED','reason':'UNRESOLVED.','evidence':[]}
    entry={'path':carry._TRANSACTION_METADATA_SOURCE,'sha256':carry._TRANSACTION_METADATA_IDENTITY['source_sha256']}
    row={'object_id':carry._TRANSACTION_METADATA_OWNER,'kind':'TRANSACTION','operands':{},
         'payload':{'representation_role':carry._TRANSACTION_METADATA_SPEC['representation_role']},
         'surfaces':['file:'+carry._TRANSACTION_METADATA_SOURCE],
         'classification':{'TRANSACTION':{'status':'APPLIES','reason':'preserve','evidence':[]},
                           'LEDGER':deepcopy(unresolved),'FINBOT':deepcopy(unresolved)},
         'obligations':{aid:{'reason':'reasons.vstd:synthetic-'+aid.split('-')[0]+'; fulfillment NOT_ESTABLISHED.',
                            'declaration':{'state':'NOT_ESTABLISHED' if aid in carry._TRANSACTION_METADATA_SELECTED_IDS else 'preserve detailed answer'},
                            'evidence':[deepcopy(entry)]} for aid in carry._TRANSACTION_METADATA_ALL_IDS},
         **deepcopy(carry._TRANSACTION_METADATA_PRIOR)}
    normalized=deepcopy(row);normalized.update(deepcopy(carry._TRANSACTION_METADATA_CURRENT))
    monkeypatch.setattr(carry,'_TRANSACTION_METADATA_CONTEXT',carry.value_digest(normalized))
    profile={'pending':'unchanged pending','recorded':'unchanged recorded'}
    document={'objects':[],'representation_updates':[],'namespace':{'objects':[row,
       {'object_id':'vstd-package-graph','payload':{'source_semantic_profile':profile}}]},'other':'preserve'}
    before=carry.canonical_bytes(document)+b'\n';digest='sha256:'+'a'*64
    body={'schema_version':carry._TRANSACTION_METADATA_SCHEMA,'spec_digest':carry.value_digest(carry._TRANSACTION_METADATA_SPEC),
       'source':deepcopy(carry._TRANSACTION_METADATA_IDENTITY),'current_row_digest':carry.value_digest(normalized),
       'source_profile_digest':carry.value_digest(profile),'registry_digest':carry.value_digest(requirements),
       'classification_digest':digest,'selected_demand_digest':carry.value_digest({k:row['obligations'][k] for k in carry._TRANSACTION_METADATA_SELECTED_IDS}),
       'ledger_sha256':digest,'reason_ir_digest':digest,'source_census_digest':digest,'logical_ownership_digest':digest,
       'provider_sources':{'runtime/fixture.py':digest}}
    captured={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    monkeypatch.setattr(carry,'_review_parts',_transaction_metadata_synthetic_parts)
    return before,captured,document,requirements


def test_transaction_metadata_projection_changes_only_paired_metadata(monkeypatch):
    import json
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,package_manifest
    before,captured,document,_=_transaction_metadata_synthetic_fixture(monkeypatch);original=deepcopy(document);bridges=[]
    monkeypatch.setattr(package_manifest,'validate_bridge',lambda doc:bridges.append(deepcopy(doc)))
    after,state=carry.transaction_metadata_document(before,captured);result=json.loads(after)
    assert document==original and bridges==[result]
    assert state=={'metadata_rows_changed':1,'promoted_association_count':0,'stored_ordering_answers_reviewed':False}
    target=result['namespace']['objects'][0]
    for key in carry._TRANSACTION_METADATA_CURRENT:assert target[key]==carry._TRANSACTION_METADATA_CURRENT[key]
    inverse=deepcopy(result);inverse['namespace']['objects'][0].update(deepcopy(carry._TRANSACTION_METADATA_PRIOR))
    assert inverse==original and carry.canonical_bytes(inverse)+b'\n'==before
    retry=deepcopy(captured);retry['before_digest']=carry._review_bytes_digest(after)
    same,state=carry.transaction_metadata_document(after,retry)
    assert same==after and state['metadata_rows_changed']==0 and state['promoted_association_count']==0
    assert len(bridges)==1


@pytest.mark.parametrize('mutation',['source','spec','before','requirements','mixed','reason','classification','demand','profile','duplicate','missing','legacy'])
def test_transaction_metadata_projection_refuses_scope_or_state_forgery(monkeypatch,mutation):
    from copy import deepcopy
    from verifier.runtime import package_source_profile_carry as carry,package_manifest
    before,captured,document,_=_transaction_metadata_synthetic_fixture(monkeypatch);row=document['namespace']['objects'][0]
    if mutation=='source':captured['body']['source']['source_sha256']='sha256:'+'b'*64
    elif mutation=='spec':captured['body']['spec_digest']='sha256:'+'b'*64
    elif mutation=='before':captured['before_digest']='sha256:'+'b'*64
    elif mutation=='requirements':captured['body']['registry_digest']='sha256:'+'b'*64
    elif mutation=='mixed':row['reason']=carry._TRANSACTION_METADATA_CURRENT['reason']
    elif mutation=='reason':row['reason']='unreviewed'
    elif mutation=='classification':row['classification']['LEDGER']['status']='APPLIES'
    elif mutation=='demand':next(iter(row['obligations'].values()))['declaration']['state']='ESTABLISHED'
    elif mutation=='profile':document['namespace']['objects'][1]['payload']['source_semantic_profile']['pending']='changed'
    elif mutation=='duplicate':document['namespace']['objects'].append(deepcopy(row))
    elif mutation=='missing':document['namespace']['objects'].remove(row)
    elif mutation=='legacy':document['representation_updates'].append({'object_id':carry._TRANSACTION_METADATA_OWNER})
    if mutation not in {'source','spec','before','requirements'}:
        before=carry.canonical_bytes(document)+b'\n';captured['before_digest']=carry._review_bytes_digest(before)
    captured['review_digest']=carry.value_digest(captured['body'])
    monkeypatch.setattr(package_manifest,'validate_bridge',lambda _:pytest.fail('must refuse before bridge'))
    with pytest.raises(ValueError,match='TRANSACTION_METADATA_'):carry.transaction_metadata_document(before,captured)


def test_transaction_metadata_bridge_and_fresh_transition_are_mandatory(monkeypatch):
    from pathlib import Path
    from verifier.runtime import package_source_profile_carry as carry,package_manifest,package_manifest_refresh as refresh
    before,captured,document,_=_transaction_metadata_synthetic_fixture(monkeypatch)
    def refuse(_):raise ValueError('strict bridge refusal')
    monkeypatch.setattr(package_manifest,'validate_bridge',refuse)
    with pytest.raises(ValueError,match='strict bridge refusal'):carry.transaction_metadata_document(before,captured)
    calls=[]
    def capture(root,selected,*,allowed_after):calls.append((selected,allowed_after));return captured
    monkeypatch.setattr(carry,'capture_transaction_metadata',capture)
    monkeypatch.setattr(carry,'transaction_metadata_document',lambda *_:(b'after',{}))
    carry.require_transaction_metadata_transition(Path('.'),before,b'after',expected_review_digest=captured['review_digest'])
    assert calls==[(before,b'after')]
    with pytest.raises(ValueError,match='TRANSACTION_METADATA_TRANSITION_DIFFERS'):
        carry.require_transaction_metadata_transition(Path('.'),before,b'forged',expected_review_digest=captured['review_digest'])
    with pytest.raises(ValueError,match='TRANSACTION_METADATA_INPUT_BINDING_DIFFERS'):
        carry.require_transaction_metadata_transition(Path('.'),before,b'after',expected_review_digest='sha256:'+'0'*64)
    coverage=[];monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda v,**_:coverage.append(v))
    plan={'root':'.','pending_profile_operation':refresh.TRANSACTION_METADATA_OPERATION,'pending_review_digest':captured['review_digest']}
    refresh._require_plan_non_weakening(plan,{'before':1},{'after':1},before_bytes=before,after_bytes=b'after')
    assert calls[-1]==(before,b'after') and coverage==[{'before':1},{'after':1}]


@pytest.mark.parametrize('mutation',['none','source','same-byte-replacement','census','ledger','logical-owner','physical-owner','closing-logical-owner','closing-physical-owner','opening-hardlink','closing-hardlink','foreign-provider','third-registry','class-findings','required-scope','ledger-promotion','compiler','sole-demand','registry'])
def test_transaction_metadata_capture_revalidates_exact_boundary(tmp_path,monkeypatch,mutation):
    """Synthetic census/compiler boundary controls, not native capture evidence."""
    from copy import deepcopy
    from dataclasses import make_dataclass
    from pathlib import Path
    from types import SimpleNamespace
    from verifier.runtime import package_source_profile_carry as carry,package_manifest_migration as migration
    from verifier.runtime import package_semantic_ownership as ownership,package_original_kind_catalog_retained as retained,package_original_kind_review
    from verifier.runtime import namespace_contracts,namespace_classification,namespace_discovery,tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence
    from verifier.runtime.tier_zero_reasoning import integration,reasons_dsl
    from verifier.core import namespace as namespace_core,receipt
    before,_,document,requirements=_transaction_metadata_synthetic_fixture(monkeypatch)
    modules=(carry,migration,ownership,retained,package_original_kind_review,namespace_contracts,namespace_classification,namespace_discovery,
             tier_zero_manifest,tier_zero_profile,namespace_manifest,package_manifest,package_instance_evidence,namespace_core,receipt,integration,reasons_dsl)
    for module in modules:
        path=tmp_path/'src'/Path(*module.__name__.split('.')).with_suffix('.py');path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(b'# synthetic provider\n');monkeypatch.setattr(module,'__file__',str(path))
    source=tmp_path/carry._TRANSACTION_METADATA_SOURCE;source.parent.mkdir(parents=True,exist_ok=True);source.write_bytes(b'# synthetic selected source\n')
    identity=deepcopy(carry._TRANSACTION_METADATA_IDENTITY);identity['source_sha256']=carry._review_bytes_digest(source.read_bytes());identity['semantic_sha256']=identity['source_sha256']
    monkeypatch.setattr(carry,'_TRANSACTION_METADATA_IDENTITY',identity)
    entry={'path':carry._TRANSACTION_METADATA_SOURCE,'sha256':identity['source_sha256']}
    row=document['namespace']['objects'][0]
    for answer in row['obligations'].values():answer['evidence']=[deepcopy(entry)]
    normalized=deepcopy(row);normalized.update(deepcopy(carry._TRANSACTION_METADATA_CURRENT))
    monkeypatch.setattr(carry,'_TRANSACTION_METADATA_CONTEXT',carry.value_digest(normalized))
    before=carry.canonical_bytes(document)+b'\n';after_doc=deepcopy(document);after_doc['namespace']['objects'][0]=normalized
    after=carry.canonical_bytes(after_doc)+b'\n';(tmp_path/'objects.vstd').write_bytes(before)
    ledger=b'synthetic sole ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    monkeypatch.setattr(carry,'baseline_profile',lambda _: {'records':[entry['path']+'\t'+identity['semantic_kind']+'\t'+identity['semantic_sha256']+'\t0']})
    Spec=make_dataclass('TransactionMetadataSpec',list(carry._TRANSACTION_METADATA_SPEC))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',(Spec(**deepcopy(carry._TRANSACTION_METADATA_SPEC)),))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',())
    mode={'value':None};counts={'inventory':0,'owners':0}
    def inventory(_):
        counts['inventory']+=1
        files={entry['path']:identity['source_sha256'],'reasons.vstd':carry._review_bytes_digest((tmp_path/'reasons.vstd').read_bytes()),'objects.vstd':carry._review_bytes_digest((tmp_path/'objects.vstd').read_bytes())}
        if counts['inventory']%2==0:
            if mode['value']=='census':files['other.py']='sha256:'+'f'*64
            elif mode['value']=='closing-hardlink':(tmp_path/'undeclared-alias').hardlink_to(source)
            elif mode['value']=='same-byte-replacement':
                source.rename(source.with_suffix('.old'));source.write_bytes(source.with_suffix('.old').read_bytes())
        return {'inventory':files,'unavailable':None}
    monkeypatch.setattr(migration,'_capture_source_inventory',inventory)
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda a,b:{'status':'BOUND' if a==b else 'MOVED'})
    monkeypatch.setattr(migration,'source_semantic_identity',lambda *_:deepcopy(identity))
    def owners(*_):
        counts['owners']+=1;logical={entry['path']:{carry._TRANSACTION_METADATA_OWNER}}
        physical={(source.stat().st_dev,source.stat().st_ino):{carry._TRANSACTION_METADATA_OWNER}}
        if mode['value']=='logical-owner' or (mode['value']=='closing-logical-owner' and counts['owners']%2==0):logical[entry['path']].add('foreign')
        if mode['value']=='physical-owner' or (mode['value']=='closing-physical-owner' and counts['owners']%2==0):next(iter(physical.values())).add('foreign')
        return logical,physical
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',owners)
    def selection(_):
        return SimpleNamespace(authority={'sha256':carry._review_bytes_digest(ledger)},ir_digest='sha256:'+'c'*64,
          classification_decisions=[{'object_id':carry._TRANSACTION_METADATA_OWNER,'object_kind':k,'decision':'APPLIES','reason_id':'synthetic-'+k} for k in carry._TRANSACTION_METADATA_KINDS],
          obligation_decisions=[{'object_id':carry._TRANSACTION_METADATA_OWNER,'coordinate':aid,'decision':'REQUIRED' if mode['value']!='sole-demand' else 'OPTIONAL'} for aid in carry._TRANSACTION_METADATA_SELECTED_IDS])
    monkeypatch.setattr(integration,'select_root_reasons',selection)
    monkeypatch.setattr(integration,'documented_applicability_answers',lambda *_:[])
    monkeypatch.setattr(namespace_discovery,'_discover_python_source',lambda *_:{'gap':None,'surfaces':[]})
    def classification(*_a,**_k):
        return {'findings':['unexpected'] if mode['value']=='class-findings' else [],'objects':[{
          'required_obligation_ids':carry._TRANSACTION_METADATA_ALL_IDS[:-1] if mode['value']=='required-scope' else carry._TRANSACTION_METADATA_ALL_IDS,
          'classification':[{'kind':k,'decision':'APPLIES' if mode['value']=='ledger-promotion' else 'UNRESOLVED','semantic_classification_status':'NOT_ESTABLISHED','reason_status':'DOCUMENTED'} for k in ('LEDGER','FINBOT')]}]}
    monkeypatch.setattr(namespace_classification,'assess_classification',classification)
    def compile_demands(_root,selected,*_):
        selected[carry._TRANSACTION_METADATA_OWNER]['obligations']=deepcopy(row['obligations'])
        if mode['value']=='compiler':selected[carry._TRANSACTION_METADATA_OWNER]['obligations'].pop(carry._TRANSACTION_METADATA_SELECTED_IDS[0])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',compile_demands)
    first=carry.capture_transaction_metadata(tmp_path,before)
    (tmp_path/'objects.vstd').write_bytes(after)
    second=carry.capture_transaction_metadata(tmp_path,before,allowed_after=after)
    third=carry.capture_transaction_metadata(tmp_path,after)
    assert first['review_digest']==second['review_digest']==third['review_digest']
    mode['value']=mutation
    if mutation=='none':return
    if mutation=='source':source.write_bytes(b'changed')
    elif mutation=='opening-hardlink':(tmp_path/'opening-alias').hardlink_to(source)
    elif mutation=='ledger':(tmp_path/'reasons.vstd').write_bytes(b'changed')
    elif mutation=='foreign-provider':monkeypatch.setattr(namespace_classification,'__file__',str(tmp_path/'foreign.py'))
    elif mutation=='third-registry':(tmp_path/'objects.vstd').write_bytes(b'third')
    elif mutation=='registry':monkeypatch.setattr(namespace_contracts,'requirements_for',lambda *_:requirements[:-1])
    with pytest.raises(ValueError,match='TRANSACTION_METADATA_'):carry.capture_transaction_metadata(tmp_path,before,allowed_after=after)


def test_transaction_metadata_registered_recovery_stays_non_admitting(monkeypatch):
    from verifier.runtime import package_source_profile_carry as carry,package_manifest_refresh as refresh
    before,captured,document,_=_transaction_metadata_synthetic_fixture(monkeypatch)
    plan={'before':before,'after':b'after','before_digest':'sha256:'+'1'*64,'after_digest':'sha256:'+'2'*64,'pending_review_digest':captured['review_digest']};calls=[]
    monkeypatch.setattr(refresh,'_inspect_pending_profile_operation',lambda root,**kw:(calls.append(('inspect',kw)) or plan))
    monkeypatch.setattr(refresh,'_recover_interrupted_transaction',lambda value,**kw:(calls.append(('recover',value)) or {'status':'RECOVERED'}))
    monkeypatch.setattr(refresh,'publish_manifest_refresh',lambda *_a,**_k:pytest.fail('do not publish after recovery'))
    monkeypatch.setattr(carry,'_review_parts',lambda _: (document,document['namespace']['objects'],{}))
    monkeypatch.setattr(carry,'inspect_profile',lambda *_:{'pending_association_count':27})
    result=refresh.review_transaction_metadata('.',mode='auto')
    assert calls==[('inspect',{'operation':refresh.TRANSACTION_METADATA_OPERATION}),('recover',plan)]
    assert result['status']=='UNKNOWN' and result['write_status']=='RECOVERED' and result['pending_association_count']==27
    assert result['promoted_association_count']==0 and result['classification_review']=='NOT_PERFORMED'
    assert result['stored_ordering_answers_reviewed'] is False and result['fulfillment']=='NOT_ESTABLISHED'
    with pytest.raises(refresh.ManifestRefreshError):refresh.review_transaction_metadata('.',mode='arbitrary')


def test_transaction_metadata_matches_actual_declaration_and_exact_demand_scope():
    from dataclasses import asdict
    from verifier.runtime import package_source_profile_carry as carry,package_semantic_ownership as ownership
    selected=[s for s in ownership.SEMANTIC_OWNERSHIP_SPECS if s.object_id==carry._TRANSACTION_METADATA_OWNER]
    assert len(selected)==1 and carry.value_digest(asdict(selected[0]))==carry.value_digest(carry._TRANSACTION_METADATA_SPEC)
    assert selected[0].owned_paths==(carry._TRANSACTION_METADATA_SOURCE,)
    assert len(carry._TRANSACTION_METADATA_ALL_IDS)==36 and len(set(carry._TRANSACTION_METADATA_ALL_IDS))==36
    assert len(carry._TRANSACTION_METADATA_SELECTED_IDS)==27 and len(set(carry._TRANSACTION_METADATA_SELECTED_IDS))==27
    assert set(carry._TRANSACTION_METADATA_SELECTED_IDS)<set(carry._TRANSACTION_METADATA_ALL_IDS)
    assert {x.split('-')[0] for x in carry._TRANSACTION_METADATA_SELECTED_IDS}==set(carry._TRANSACTION_METADATA_KINDS)
    assert carry._TRANSACTION_METADATA_CURRENT['specializations']==['LEDGER','POLICY','PROTOCOL']


def _transaction_metadata_transport(tmp_path,monkeypatch):
    """Real temporary journal, explicitly synthetic document/capture authority."""
    root,journal,calls=_package_owner_current_review_transaction_transport(tmp_path,monkeypatch)
    project=carry.package_owner_current_review_document
    def capture(selected_root,before,*,allowed_after=None):
        live=(selected_root/'objects.vstd').read_bytes()
        if live!=before and (allowed_after is None or live!=allowed_after):raise ValueError('TRANSPORT_TRANSACTION_METADATA_THIRD_REGISTRY')
        body={'source':carry._review_bytes_digest((selected_root/'a.py').read_bytes()),
              'ledger':carry._review_bytes_digest((selected_root/'reasons.vstd').read_bytes())}
        return {'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    def guard(selected_root,before,after,*,expected_review_digest):
        captured=capture(selected_root,before,allowed_after=after)
        if captured['review_digest']!=expected_review_digest or project(before,captured)[0]!=after:
            raise ValueError('TRANSPORT_TRANSACTION_METADATA_TRANSITION_DIFFERS')
        calls.append(('guard',carry._review_bytes_digest(before),carry._review_bytes_digest(after)))
    monkeypatch.setattr(carry,'capture_transaction_metadata',capture)
    monkeypatch.setattr(carry,'transaction_metadata_document',project)
    monkeypatch.setattr(carry,'require_transaction_metadata_transition',guard)
    return root,journal,calls


@pytest.mark.parametrize('boundary',['before','after'])
@pytest.mark.parametrize('mutation',['none','third','source','ledger'])
def test_transaction_metadata_temporary_journal_recovery(tmp_path,monkeypatch,boundary,mutation):
    root,journal,calls=_transaction_metadata_transport(tmp_path,monkeypatch);before=(root/'objects.vstd').read_bytes()
    plan=refresh._inspect_pending_profile_operation(root,operation=refresh.TRANSACTION_METADATA_OPERATION)
    replace=refresh.os.replace
    def interrupted(source,target):
        if boundary=='after':replace(source,target)
        raise KeyboardInterrupt('synthetic interruption')
    monkeypatch.setattr(refresh.os,'replace',interrupted)
    with pytest.raises(KeyboardInterrupt):refresh.publish_manifest_refresh(plan,journal_root=journal)
    monkeypatch.setattr(refresh.os,'replace',replace);observed=(root/'objects.vstd').read_bytes()
    assert list(journal.rglob('active.lock'))
    if mutation=='third':
        value=json.loads(observed);value['namespace']['objects'][0]['reason']+=' third'
        observed=refresh._canonical(value)+b'\n';(root/'objects.vstd').write_bytes(observed)
    elif mutation in {'source','ledger'}:
        path=root/('a.py' if mutation=='source' else 'reasons.vstd');path.write_bytes(path.read_bytes()+b'\n')
    monkeypatch.setattr(refresh,'_PLAN_SEAL_KEY',b'different temporary seal')
    if mutation!='none':
        with pytest.raises((refresh.ManifestRefreshError,ValueError)):
            refresh.review_transaction_metadata(root,mode='auto',journal_root=journal)
        assert (root/'objects.vstd').read_bytes()==observed and list(journal.rglob('active.lock'))
    else:
        result=refresh.review_transaction_metadata(root,mode='auto',journal_root=journal)
        assert result['status']=='UNKNOWN' and result['promoted_association_count']==0
        assert not list(journal.rglob('active.lock'))
        assert ('guard',carry._review_bytes_digest(before),carry._review_bytes_digest((root/'objects.vstd').read_bytes())) in calls


@pytest.fixture
def migration_controller_case(monkeypatch):
    from types import SimpleNamespace
    from verifier.runtime import package_semantic_ownership as ownership, package_manifest, namespace_contracts
    owner=carry._MIGRATION_CONTROLLER_ID
    spec=SimpleNamespace(object_id=owner,representation_role='current fixed role')
    row={'object_id':owner,'kind':'CONTROLLER','operands':{},'payload':{'representation_role':'prior fixed role'},
         'surfaces':['file:'+p for p in sorted(carry._MIGRATION_CONTROLLER_PATHS)],
         'classification':{'VERIFIER':{'status':'APPLIES','reason':'unchanged','evidence':[{'path':'x','sha256':'prior'}]}},
         'obligations':{'FINBOT-0.1':{'reason':'preserve','evidence':[],'declaration':{'answer':'NOT_ESTABLISHED'}}}}
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda extensions: {'synthetic':None})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda registry,kinds: [{'id':'synthetic'}])
    profile={'retained':'unchanged'};doc={'objects':[],'representation_updates':[],'namespace':{'objects':[deepcopy(row)]}}
    normalized=deepcopy(row);normalized['payload']={'representation_role':spec.representation_role}
    monkeypatch.setattr(carry,'_MIGRATION_CONTROLLER_ROW_DIGEST',carry.value_digest(normalized))
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',(spec,))
    monkeypatch.setattr(migration,'_is_exact_reviewed_representation_role_transition',
                        lambda owner,prior,current:owner==spec.object_id and prior=={'representation_role':'prior fixed role'} and current=={'representation_role':spec.representation_role})
    monkeypatch.setattr(package_manifest,'validate_bridge',lambda value:None)
    monkeypatch.setattr(carry,'_review_parts',lambda before:(deepcopy(doc),deepcopy([row]),deepcopy(profile)))
    sources=[]
    for path in sorted(carry._MIGRATION_CONTROLLER_PATHS):
        if path==carry._MIGRATION_CONTROLLER_SCRIPT: src={'path':path,**carry._MIGRATION_CONTROLLER_SCRIPT_IDENTITY}
        else:src={'path':path,'source_sha256':'sha256:'+'1'*64,'semantic_kind':'python-location-free-ast','semantic_sha256':'sha256:'+'2'*64}
        sources.append(src)
    body={'schema_version':carry._MIGRATION_CONTROLLER_METADATA_SCHEMA,'spec_digest':carry._MIGRATION_CONTROLLER_SPEC_DIGEST,
          'audit_digest':carry._MIGRATION_CONTROLLER_AUDIT_DIGEST,'current_row_digest':carry.value_digest(normalized),
          'source_profile_digest':carry.value_digest(profile),'sources':sources,
          **{key:'sha256:'+'3'*64 for key in ('registry_digest','ledger_sha256','reason_ir_digest','source_census_digest','ownership_digest')},
          'provider_sources':{'runtime/example.py':'sha256:'+'4'*64}}
    body['registry_digest']=carry.value_digest([{'id':'synthetic'}])
    before=b'before';capture={'body':body,'review_digest':carry.value_digest(body),'before_digest':carry._review_bytes_digest(before)}
    return before,row,doc,profile,capture

def test_migration_controller_payload_only_preserves_stale_evidence(migration_controller_case):
    before,row,doc,profile,capture=migration_controller_case
    after,receipt=carry.migration_controller_metadata_document(before,capture)
    changed=json.loads(after)['namespace']['objects'][0]
    assert changed['payload']=={'representation_role':'current fixed role'}
    changed['payload']=row['payload']
    assert changed==row
    assert receipt=={'metadata_rows_changed':1,'promoted_association_count':0}

@pytest.mark.parametrize('bad', ['source-extra','source-digest','duplicate','wrong-script','review','profile','role','other-row','cycle'],ids=str)
def test_migration_controller_refuses_forged_preimage_or_capture(migration_controller_case, bad):
    before,row,doc,profile,capture=migration_controller_case
    if bad=='source-extra':capture['body']['sources'][0]['extra']='bad'
    elif bad=='source-digest':capture['body']['sources'][0]['source_sha256']='bad'
    elif bad=='duplicate':capture['body']['sources'][0]=deepcopy(capture['body']['sources'][1])
    elif bad=='wrong-script':next(x for x in capture['body']['sources'] if x['path']==carry._MIGRATION_CONTROLLER_SCRIPT)['source_sha256']='sha256:'+'0'*64
    elif bad=='review':capture['body']['audit_digest']='sha256:'+'0'*64
    elif bad=='profile':capture['body']['source_profile_digest']='sha256:'+'0'*64
    elif bad=='role':row['payload']['representation_role']='forged'
    elif bad=='other-row':row['classification']['VERIFIER']['reason']='forged'
    elif bad=='cycle':capture['body']['provider_sources']['cycle']=capture
    if bad!='cycle':capture['review_digest']=carry.value_digest(capture['body'])
    with pytest.raises(ValueError):carry.migration_controller_metadata_document(before,capture)

def test_migration_controller_transition_requires_exact_after(monkeypatch,tmp_path):
    cap={'review_digest':'sha256:'+'1'*64};calls=[]
    def capture(root,before,*,allowed_after=None):calls.append((before,allowed_after));return cap
    monkeypatch.setattr(carry,'capture_migration_controller_metadata',capture)
    monkeypatch.setattr(carry,'migration_controller_metadata_document',lambda before,captured:(b'expected',{}))
    carry.require_migration_controller_metadata_transition(tmp_path,b'before',b'expected',expected_review_digest=cap['review_digest'])
    with pytest.raises(ValueError,match='TRANSITION_DIFFERS'):
        carry.require_migration_controller_metadata_transition(tmp_path,b'before',b'wrong',expected_review_digest=cap['review_digest'])
    assert calls==[(b'before',b'expected'),(b'before',b'wrong')]

def test_migration_controller_metadata_current_is_exact_noop(migration_controller_case):
    before,row,doc,profile,capture=migration_controller_case
    row['payload']={'representation_role':'current fixed role'}
    result,receipt=carry.migration_controller_metadata_document(before,capture)
    assert result==before
    assert receipt=={'metadata_rows_changed':0,'promoted_association_count':0}


@pytest.fixture
def migration_controller_capture_case(tmp_path, monkeypatch):
    from dataclasses import asdict, dataclass
    from verifier.runtime import package_semantic_ownership as ownership, package_manifest, namespace_contracts
    from types import SimpleNamespace
    from verifier.core import namespace as namespace_core, receipt
    from verifier.runtime import (namespace_consequences, namespace_manifest, package_instance_evidence,
        package_manifest_refresh, package_original_kind_catalog_scripts_examples as catalog,
        package_original_kind_catalog_retained as retained, package_original_kind_profiles,
        tier_zero_manifest, tier_zero_profile)
    from verifier.runtime.tier_zero_reasoning import integration, reasons_dsl
    @dataclass(frozen=True)
    class Spec:
        object_id: str
        owned_paths: tuple
        representation_role: str
    @dataclass(frozen=True)
    class Audit:
        object_id: str
    owner=carry._MIGRATION_CONTROLLER_ID
    paths=tuple(sorted(carry._MIGRATION_CONTROLLER_PATHS))
    spec=Spec(owner,paths,'current fixed role');audit=Audit(owner)
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',(spec,))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',())
    monkeypatch.setattr(catalog,'SCRIPT_EXAMPLE_ORIGINAL_KIND_AUDITS',(audit,))
    monkeypatch.setattr(catalog,'validate_source_partition',lambda specs,audits,root:(spec,))
    monkeypatch.setattr(carry,'_MIGRATION_CONTROLLER_SPEC_DIGEST',carry.value_digest(asdict(spec)))
    monkeypatch.setattr(carry,'_MIGRATION_CONTROLLER_AUDIT_DIGEST',carry.value_digest(asdict(audit)))
    monkeypatch.setattr(migration,'_is_exact_reviewed_representation_role_transition',lambda object_id,prior,current:
        object_id==owner and prior=={'representation_role':'prior fixed role'} and current=={'representation_role':'current fixed role'})
    package=tmp_path/'src/verifier';modules=(migration,ownership,catalog,retained,package_original_kind_profiles,
        namespace_consequences,namespace_contracts,namespace_manifest,package_manifest,package_manifest_refresh,
        package_instance_evidence,tier_zero_manifest,tier_zero_profile,integration,reasons_dsl,namespace_core,receipt)
    for module in (carry,*modules):
        target=package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(b'synthetic module source')
        monkeypatch.setattr(module,'__file__',str(target))
    for path in paths:
        target=tmp_path/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b'owned source')
    raw=b'owned source';semantic='sha256:'+'c'*64
    source_id={'source_sha256':carry._review_bytes_digest(raw),'semantic_kind':'python-location-free-ast','semantic_sha256':semantic}
    monkeypatch.setattr(carry,'_MIGRATION_CONTROLLER_SCRIPT_IDENTITY',source_id)
    monkeypatch.setattr(migration,'source_semantic_identity',lambda root,path:{'source_sha256':carry._review_bytes_digest((root/path).read_bytes()),'semantic_kind':'python-location-free-ast','semantic_sha256':semantic})
    before=b'selected registry';(tmp_path/'objects.vstd').write_bytes(before);ledger=b'ledger';(tmp_path/'reasons.vstd').write_bytes(ledger)
    requirements=[{'id':kind+'-0.'+str(i),'kind':kind,'declaration_fields':['claim']} for kind in sorted(carry._MIGRATION_CONTROLLER_KINDS) for i in (1,2,3)]
    class_decisions=[{'object_id':owner,'object_kind':kind,'decision':'APPLIES','reason_id':'fixture-'+kind} for kind in sorted(carry._MIGRATION_CONTROLLER_KINDS)]
    demand_decisions=[{'object_id':owner,'coordinate':r['id'],'decision':'REQUIRED'} for r in requirements]
    selection=SimpleNamespace(authority={'sha256':carry._review_bytes_digest(ledger)},ir_digest='sha256:'+'d'*64,
                              classification_decisions=class_decisions,obligation_decisions=demand_decisions)
    monkeypatch.setattr(integration,'select_root_reasons',lambda root:selection)
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda extensions:{'synthetic':None})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda registry,kinds:requirements)
    obligations={r['id']:{'reason':'reasons.vstd:fixture-'+r['kind']+'; fulfillment NOT_ESTABLISHED.',
                 'evidence':[{'path':carry._MIGRATION_CONTROLLER_SCRIPT,'sha256':source_id['source_sha256']}],
                 'declaration':{'claim':'NOT_ESTABLISHED'}} for r in requirements}
    row={'object_id':owner,'kind':'CONTROLLER','operands':{},'payload':{'representation_role':'prior fixed role'},
         'surfaces':['file:'+p for p in paths],'classification':{},'obligations':obligations}
    normalized=deepcopy(row);normalized['payload']={'representation_role':'current fixed role'}
    monkeypatch.setattr(carry,'_MIGRATION_CONTROLLER_ROW_DIGEST',carry.value_digest(normalized))
    profile={'synthetic':'profile'};document={'objects':[],'representation_updates':[],'namespace':{'objects':[deepcopy(row)]}}
    monkeypatch.setattr(carry,'_review_parts',lambda selected:(deepcopy(document),deepcopy([row]),deepcopy(profile)))
    retained_records=['\t'.join((path,'python-location-free-ast', semantic if path==carry._MIGRATION_CONTROLLER_SCRIPT else 'sha256:'+'0'*64,'0')) for path in paths]
    monkeypatch.setattr(carry,'baseline_profile',lambda profile:{'records':retained_records})
    def physical(root,owners,rows):
        logical={p:{owner} for p in paths}
        observed={((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{owner} for p in paths}
        return logical,observed
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',lambda root,rows,observed,registry:rows[owner].update({'obligations':deepcopy(obligations)}))
    files={p:carry._review_bytes_digest((tmp_path/p).read_bytes()) for p in paths}
    events={'phase':None,'count':0}
    def census(root):
        events['count']+=1
        if events['count']==2 and events['phase']=='provider':
            (package/'runtime/namespace_manifest.py').write_bytes(b'provider drift')
        elif events['count']==2 and events['phase']=='hardlink':
            import os
            os.link(tmp_path/carry._MIGRATION_CONTROLLER_SCRIPT,tmp_path/'undeclared-alias.py')
        elif events['count']==2 and events['phase']=='swap':
            import os
            original=tmp_path/carry._MIGRATION_CONTROLLER_SCRIPT
            replacement=original.with_name('swap.py');replacement.write_bytes(original.read_bytes())
            os.replace(replacement,original)
        return {'unavailable':None,'inventory':deepcopy(files)}
    monkeypatch.setattr(migration,'_capture_source_inventory',census)
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda opening,closing:{'status':'BOUND'})
    return tmp_path,before,events,semantic


def test_migration_controller_capture_accepts_complete_synthetic_scope(migration_controller_capture_case):
    root,before,events,semantic=migration_controller_capture_case
    captured=carry.capture_migration_controller_metadata(root,before)
    assert len(captured['body']['sources'])==3
    assert events['count']==2


@pytest.mark.parametrize('phase', ['provider','hardlink','swap'], ids=str)
def test_migration_controller_capture_refuses_input_movement(migration_controller_capture_case,phase):
    root,before,events,semantic=migration_controller_capture_case;events['phase']=phase
    with pytest.raises(ValueError,match='MIGRATION_CONTROLLER_INPUTS_MOVED'):
        carry.capture_migration_controller_metadata(root,before)


def test_migration_controller_capture_refuses_stale_selected_script_identity(migration_controller_capture_case,monkeypatch):
    root,before,events,semantic=migration_controller_capture_case
    monkeypatch.setattr(carry,'baseline_profile',lambda profile:{'records':['\t'.join((carry._MIGRATION_CONTROLLER_SCRIPT,'python-location-free-ast','sha256:'+'0'*64,'0'))]})
    with pytest.raises(ValueError,match='MIGRATION_CONTROLLER_SCRIPT_RETAINED_IDENTITY_DIFFERS'):
        carry.capture_migration_controller_metadata(root,before)


from copy import deepcopy
import pytest
from verifier.runtime import package_source_profile_carry as carry

@pytest.fixture
def generated_metadata_context_case(monkeypatch):
    owner=carry._GENERATED_METADATA_OWNER
    paths=sorted(carry._GENERATED_METADATA_SOURCES);changed=sorted(carry._GENERATED_METADATA_CHANGED)
    evidence=[{'path':path,'sha256':carry._GENERATED_METADATA_SOURCES[path][0]} for path in changed]
    row={'object_id':owner,'kind':'DATA','operands':{},'surfaces':['file:'+path for path in paths],
         'classification':{},'obligations':{}}
    for i in range(13):
        row['classification']['KIND'+str(i)]={'status':'DOES_NOT_APPLY','reason':'reason '+str(i),'evidence':deepcopy(evidence)}
    for i in range(36):
        row['obligations']['OBLIGATION-'+str(i)]={'reason':'required '+str(i),'declaration':{'answer':'NOT_ESTABLISHED'},'evidence':[deepcopy(evidence[0])]}
    compiled=deepcopy(row)
    for field in ('classification','obligations'):
        for answer in compiled[field].values():
            for ref in answer['evidence']:ref['sha256']=carry._GENERATED_METADATA_SOURCES[ref['path']][1]
    monkeypatch.setattr(carry,'_GENERATED_METADATA_CURRENT_ROW',carry.value_digest(compiled))
    coords={(ref['path'],owner,'classifications' if field=='classification' else 'obligations',aid)
            for field in ('classification','obligations') for aid,answer in row[field].items() for ref in answer['evidence']}
    profile={'schema_version':carry.SCHEMA,'pending':'fixture'}
    baseline={'records':['\t'.join((path,'byte-exact',carry._GENERATED_METADATA_SOURCES[path][0],'0')) for path in paths],
              'binding_sets':[]}
    rows=[row];document={'namespace':{'objects':rows}}
    monkeypatch.setattr(carry,'_review_parts',lambda before:(deepcopy(document),deepcopy(rows),deepcopy(profile)))
    monkeypatch.setattr(carry,'baseline_profile',lambda profile:deepcopy(baseline))
    monkeypatch.setattr(carry,'_unpack',lambda value:[list(key) for key in sorted(coords)])
    monkeypatch.setattr(carry,'_recorded',lambda value:set())
    monkeypatch.setattr(carry,'expected_associations',lambda value:coords)
    return row,compiled,rows,baseline,coords


def test_generated_metadata_context_binds_all_answers_and_references(generated_metadata_context_case):
    row,compiled,rows,baseline,coords=generated_metadata_context_case
    out=carry._generated_metadata_rederivation_context(b'fixture',[compiled])
    assert len(out['answers'])==49 and len(out['coordinates'])==75 and out['state']=='old'
    assert out['coordinates']==coords


@pytest.mark.parametrize('bad',['compiled-reason','compiled-evidence','stored-reason','foreign-owner',
    'mixed-state','stale-identity','missing-placement','duplicate-reference','missing-answer'],ids=str)
def test_generated_metadata_context_refuses_forged_review(monkeypatch,generated_metadata_context_case,bad):
    row,compiled,rows,baseline,coords=generated_metadata_context_case
    if bad=='compiled-reason':compiled['obligations']['OBLIGATION-0']['reason']='forged'
    elif bad=='compiled-evidence':compiled['classification']['KIND0']['evidence'].pop()
    elif bad=='stored-reason':row['obligations']['OBLIGATION-0']['reason']='forged'
    elif bad=='foreign-owner':rows.append({'object_id':'foreign','classification':{},'obligations':{'x':{'evidence':[deepcopy(row['classification']['KIND0']['evidence'][0])]}}})
    elif bad=='mixed-state':
        ref=row['classification']['KIND0']['evidence'][0];ref['sha256']=carry._GENERATED_METADATA_SOURCES[ref['path']][1]
    elif bad=='stale-identity':baseline['records'][0]=baseline['records'][0].replace('byte-exact','wrong-kind')
    elif bad=='missing-placement':coords.pop()
    elif bad=='duplicate-reference':row['classification']['KIND0']['evidence'].append(deepcopy(row['classification']['KIND0']['evidence'][0]))
    elif bad=='missing-answer':del compiled['obligations']['OBLIGATION-0']
    with pytest.raises(ValueError):carry._generated_metadata_rederivation_context(b'fixture',[compiled])


@pytest.fixture
def generated_metadata_capture_case(tmp_path, monkeypatch):
    from dataclasses import asdict, dataclass
    from types import SimpleNamespace
    from verifier.core import namespace as namespace_core, receipt
    from verifier.runtime import (namespace_contracts, namespace_manifest, package_manifest,
        package_manifest_migration as migration, package_manifest_refresh, package_instance_evidence,
        package_semantic_ownership as ownership, package_semantic_review_partitions as partitions,
        package_semantic_review_operations as operations, package_original_kind_review as original_review,
        package_original_kind_profiles, package_original_kind_catalog_repository_assets as catalog,
        package_original_kind_catalog_retained as retained, tier_zero_manifest, tier_zero_profile, self_polish_estate)
    from verifier.runtime.tier_zero_reasoning import integration, reasons_dsl
    @dataclass(frozen=True)
    class Spec:
        object_id: str
        owned_paths: tuple
    @dataclass(frozen=True)
    class Audit:
        object_id: str
        expected_owned_content_digest: str
    @dataclass(frozen=True)
    class Review:
        object_id: str
    owner=carry._GENERATED_METADATA_OWNER;paths=tuple(sorted(carry._GENERATED_METADATA_SOURCES))
    spec=Spec(owner,paths);audit=Audit(owner,'sha256:'+'a'*64);review=Review(owner)
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',(spec,))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',())
    monkeypatch.setattr(catalog,'REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS',(audit,))
    monkeypatch.setattr(catalog,'_EXPECTED_OWNED_CONTENT_DIGESTS',{owner:audit.expected_owned_content_digest})
    monkeypatch.setattr(catalog,'owned_content_digest',lambda selected,root:audit.expected_owned_content_digest)
    monkeypatch.setattr(partitions,'_REVIEWS',{owner:review})
    monkeypatch.setattr(carry,'_GENERATED_METADATA_SPEC',carry.value_digest(asdict(spec)))
    monkeypatch.setattr(carry,'_GENERATED_METADATA_AUDIT',carry.value_digest(asdict(audit)))
    monkeypatch.setattr(carry,'_GENERATED_METADATA_PARTITION_REVIEW',carry.value_digest(asdict(review)))
    monkeypatch.setattr(carry,'_GENERATED_METADATA_CONTENT',audit.expected_owned_content_digest)
    package=tmp_path/'src/verifier'
    modules=(namespace_core,receipt,namespace_contracts,namespace_manifest,package_manifest,migration,
        package_manifest_refresh,package_instance_evidence,ownership,partitions,operations,original_review,
        package_original_kind_profiles,catalog,retained,tier_zero_manifest,tier_zero_profile,self_polish_estate,integration,reasons_dsl)
    for module in (carry,*modules):
        target=package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b'synthetic provider')
        monkeypatch.setattr(module,'__file__',str(target))
    source_map={}
    for path in paths:
        target=tmp_path/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b'owned source')
        source_map[path]=('sha256:'+'0'*64,carry._review_bytes_digest(b'owned source'))
    monkeypatch.setattr(carry,'_GENERATED_METADATA_SOURCES',source_map)
    before=b'selected registry';(tmp_path/'objects.vstd').write_bytes(before)
    ledger=b'sole reasons';(tmp_path/'reasons.vstd').write_bytes(ledger)
    row={'object_id':owner,'classification':{},'obligations':{},'surfaces':['file:'+p for p in paths]}
    doc={'namespace':{'objects':[row]},'repository':{'remote':'fixture','revision':'a'*40,'source_root':'.'}};profile={'synthetic':'profile'}
    monkeypatch.setattr(carry,'_review_parts',lambda selected:(deepcopy(doc),deepcopy([row]),deepcopy(profile)))
    def physical(root,owners,rows):
        return ({p:{owner} for p in paths}, {((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{owner} for p in paths})
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    requirements=[{'id':'OBLIGATION-'+str(i),'kind':'TEST'} for i in range(36)]
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda extensions:{'synthetic':None})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda registry,kinds:requirements)
    selection=SimpleNamespace(authority={'sha256':carry._review_bytes_digest(ledger)},ir_digest='sha256:'+'d'*64,
        classification_decisions=[{'object_id':owner,'object_kind':'TEST','decision':'APPLIES'}],
        obligation_decisions=[{'object_id':owner,'coordinate':r['id'],'decision':'REQUIRED'} for r in requirements])
    monkeypatch.setattr(integration,'select_root_reasons',lambda root:selection)
    compiled=[{'object_id':owner}]
    answers=[{'scope':'classifications','answer_id':'KIND'+str(i),'digest':'sha256:'+'1'*64} for i in range(13)] + [
        {'scope':'obligations','answer_id':r['id'],'digest':'sha256:'+'2'*64} for r in requirements]
    monkeypatch.setattr(carry,'_generated_metadata_current_compiler',lambda root,rows,files,registry:deepcopy(compiled))
    monkeypatch.setattr(carry,'_generated_metadata_rederivation_context',lambda before,compiled:{'answers':deepcopy(answers)})
    files={p:source_map[p][1] for p in paths};events={'phase':None,'count':0}
    monkeypatch.setattr(package_manifest_refresh,'_exact_revision_rebinding',lambda before,after,live:True)
    monkeypatch.setattr(self_polish_estate,'_git_coordinate',lambda root:{'repository':'fixture','revision': ('b' if events['phase']=='git' and events['count']>=2 else 'a')*40})
    def census(root):
        events['count']+=1
        if events['count']==2 and events['phase']=='provider':
            (package/'runtime/namespace_manifest.py').write_bytes(b'provider drift')
        elif events['count']==2 and events['phase']=='hardlink':
            import os
            os.link(tmp_path/paths[0],tmp_path/'undeclared-alias.py')
        elif events['count']==2 and events['phase']=='swap':
            import os
            original=tmp_path/paths[0];replacement=original.with_name('swap.txt')
            replacement.write_bytes(original.read_bytes());os.replace(replacement,original)
        elif events['count']==2 and events['phase']=='ledger':
            (tmp_path/'reasons.vstd').write_bytes(b'changed ledger')
        return {'unavailable':None,'inventory':deepcopy(files)}
    monkeypatch.setattr(migration,'_capture_source_inventory',census)
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda opening,closing:{'status':'BOUND'})
    return tmp_path,before,events


def test_generated_metadata_capture_binds_six_sources(generated_metadata_capture_case):
    root,before,events=generated_metadata_capture_case
    captured=carry.capture_generated_metadata_rederivation(root,before)
    assert len(captured['body']['answer_commitments'])==49 and events['count']==2
    assert captured['body']['generation_freshness']=='UNKNOWN'


@pytest.mark.parametrize('phase',['provider','hardlink','swap','ledger','git'],ids=str)
def test_generated_metadata_capture_refuses_source_or_ledger_movement(generated_metadata_capture_case,phase):
    root,before,events=generated_metadata_capture_case;events['phase']=phase
    with pytest.raises(ValueError,match='GENERATED_METADATA_INPUTS_MOVED'):
        carry.capture_generated_metadata_rederivation(root,before)


@pytest.mark.parametrize('bad',['source-map','freshness','answers','duplicate-answer','provider','git-digest','extra','cycle'],ids=str)
def test_generated_metadata_rederivation_refuses_untrusted_capture(generated_metadata_capture_case,bad):
    root,before,events=generated_metadata_capture_case
    captured=carry.capture_generated_metadata_rederivation(root,before)
    body=captured['body']
    if bad=='source-map':body['source_map'][next(iter(body['source_map']))]='sha256:'+'0'*64
    elif bad=='freshness':body['generation_freshness']='PASS'
    elif bad=='answers':body['answer_commitments'][0]['extra']='bad'
    elif bad=='duplicate-answer':body['answer_commitments'][0]=deepcopy(body['answer_commitments'][1])
    elif bad=='provider':body['provider_sources']['runtime/bad.py']='not-a-digest'
    elif bad=='git-digest':body['repository_coordinate_digest']='not-a-digest'
    elif bad=='extra':body['extra']='not-allowed'
    elif bad=='cycle':body['cycle']=captured
    if bad!='cycle':captured['review_digest']=carry.value_digest(body)
    with pytest.raises(ValueError):carry.generated_metadata_rederivation_document(before,captured)


@pytest.fixture
def asset_verifier_review_capture(monkeypatch):
    answer = {"status": "APPLIES", "reason": "Current reviewed reason.", "evidence": []}
    candidate = {"classification": {"VERIFIER": answer}, "obligations": {}}
    coordinates = {(carry._ASSET_VERIFIER_PATH, carry._ASSET_VERIFIER_OWNER, "classifications", "VERIFIER")}
    before = b"selected registry"
    body = {
        "schema_version": carry._ASSET_VERIFIER_SCHEMA,
        "answer_commitments": [{"scope": "classifications", "answer_id": "VERIFIER", "digest": value_digest(answer)}],
        "current_row_digest": value_digest(candidate),
        "provider_sources": {"runtime/fixture.py": "sha256:" + "a" * 64},
        "historical_equivalence": "UNKNOWN",
        "fulfillment": "NOT_ESTABLISHED",
    }
    body.update({name: "sha256:" + "b" * 64 for name in (
        "source_census_digest", "ledger_digest", "reason_ir_digest", "registry_digest",
        "repository_coordinate_digest", "ownership_digest",
    )})
    captured = {"body": body, "before_digest": carry._review_bytes_digest(before), "review_digest": value_digest(body)}
    context = {"candidate": candidate, "coordinates": coordinates, "prior": True}
    monkeypatch.setattr(carry, "_asset_verifier_context", lambda selected: context)
    monkeypatch.setattr(carry, "_asset_verifier_project", lambda selected: b"exact successor")
    return before, captured, context


def test_asset_verifier_source_review_projects_or_repeats_exactly(asset_verifier_review_capture):
    before, captured, context = asset_verifier_review_capture
    assert carry.asset_verifier_source_document(before, captured) == b"exact successor"
    context["prior"] = False
    assert carry.asset_verifier_source_document(before, captured) is before


@pytest.mark.parametrize("mutation", ["after", "answer", "row", "provider", "fulfillment", "history"])
def test_asset_verifier_source_review_refuses_resealed_scope(asset_verifier_review_capture, mutation):
    before, captured, _ = asset_verifier_review_capture
    body = captured["body"]
    if mutation == "after":
        before += b" different"
    elif mutation == "answer":
        body["answer_commitments"][0]["digest"] = "sha256:" + "c" * 64
    elif mutation == "row":
        body["current_row_digest"] = "sha256:" + "d" * 64
    elif mutation == "provider":
        body["provider_sources"] = {"../fixture.py": "sha256:" + "c" * 64}
    elif mutation == "fulfillment":
        body["fulfillment"] = "PASS"
    else:
        body["historical_equivalence"] = "PASS"
    captured["review_digest"] = value_digest(body)
    with pytest.raises(ValueError, match="^ASSET_VERIFIER_CAPTURE_"):
        carry.asset_verifier_source_document(before, captured)


def test_asset_verifier_transition_recaptures_and_refuses_third_bytes(monkeypatch, tmp_path, asset_verifier_review_capture):
    before, captured, _ = asset_verifier_review_capture
    calls = []
    def capture(root, selected, *, allowed_after):
        calls.append((root, selected, allowed_after))
        return captured
    monkeypatch.setattr(carry, "capture_asset_verifier_source_review", capture)
    digest = captured["review_digest"]
    carry.require_asset_verifier_source_transition(tmp_path, before, b"exact successor", expected_review_digest=digest)
    with pytest.raises(ValueError, match="^ASSET_VERIFIER_TRANSITION_DIFFERS$"):
        carry.require_asset_verifier_source_transition(tmp_path, before, b"third document", expected_review_digest=digest)
    assert calls == [(tmp_path, before, b"exact successor"), (tmp_path, before, b"third document")]


@pytest.fixture
def uv_lock_context_case(monkeypatch):
    owner=carry._UV_LOCK_OWNER
    paths=sorted(carry._UV_LOCK_SOURCES);changed=sorted(carry._UV_LOCK_CHANGED)
    evidence=[{'path':path,'sha256':carry._UV_LOCK_SOURCES[path][0]} for path in changed]
    row={'object_id':owner,'kind':'DATA','operands':{},'surfaces':['file:'+path for path in paths],
         'classification':{},'obligations':{}}
    for i in range(13):
        row['classification']['KIND'+str(i)]={'status':'DOES_NOT_APPLY','reason':'reason '+str(i),'evidence':deepcopy(evidence)}
    for i in range(36):
        row['obligations']['OBLIGATION-'+str(i)]={'reason':'required '+str(i),'declaration':{'answer':'NOT_ESTABLISHED'},'evidence':[deepcopy(evidence[0])]}
    compiled=deepcopy(row)
    for field in ('classification','obligations'):
        for answer in compiled[field].values():
            for ref in answer['evidence']:ref['sha256']=carry._UV_LOCK_SOURCES[ref['path']][1]
    monkeypatch.setattr(carry,'_UV_LOCK_CURRENT_ROW',carry.value_digest(compiled))
    coords={(ref['path'],owner,'classifications' if field=='classification' else 'obligations',aid)
            for field in ('classification','obligations') for aid,answer in row[field].items() for ref in answer['evidence']}
    profile={'schema_version':carry.SCHEMA,'pending':'fixture'}
    baseline={'records':['\t'.join((path,'byte-exact',carry._UV_LOCK_SOURCES[path][0],'0')) for path in paths],
              'binding_sets':[]}
    rows=[row];document={'namespace':{'objects':rows}}
    monkeypatch.setattr(carry,'_review_parts',lambda before:(deepcopy(document),deepcopy(rows),deepcopy(profile)))
    monkeypatch.setattr(carry,'baseline_profile',lambda profile:deepcopy(baseline))
    monkeypatch.setattr(carry,'_unpack',lambda value:[list(key) for key in sorted(coords)])
    monkeypatch.setattr(carry,'_recorded',lambda value:set())
    monkeypatch.setattr(carry,'expected_associations',lambda value:coords)
    return row,compiled,rows,baseline,coords


def test_uv_lock_context_binds_all_answers_and_references(uv_lock_context_case):
    row,compiled,rows,baseline,coords=uv_lock_context_case
    out=carry._uv_lock_rederivation_context(b'fixture',[compiled])
    assert len(out['answers'])==49 and len(out['coordinates'])==49 and out['state']=='old'
    assert out['coordinates']==coords


@pytest.mark.parametrize('bad',['compiled-reason','compiled-evidence','stored-reason','foreign-owner',
    'mixed-state','stale-identity','missing-placement','duplicate-reference','missing-answer'],ids=str)
def test_uv_lock_context_refuses_forged_review(monkeypatch,uv_lock_context_case,bad):
    row,compiled,rows,baseline,coords=uv_lock_context_case
    if bad=='compiled-reason':compiled['obligations']['OBLIGATION-0']['reason']='forged'
    elif bad=='compiled-evidence':compiled['classification']['KIND0']['evidence'].pop()
    elif bad=='stored-reason':row['obligations']['OBLIGATION-0']['reason']='forged'
    elif bad=='foreign-owner':rows.append({'object_id':'foreign','classification':{},'obligations':{'x':{'evidence':[deepcopy(row['classification']['KIND0']['evidence'][0])]}}})
    elif bad=='mixed-state':
        ref=row['classification']['KIND0']['evidence'][0];ref['sha256']=carry._UV_LOCK_SOURCES[ref['path']][1]
    elif bad=='stale-identity':baseline['records'][0]=baseline['records'][0].replace('byte-exact','wrong-kind')
    elif bad=='missing-placement':coords.pop()
    elif bad=='duplicate-reference':row['classification']['KIND0']['evidence'].append(deepcopy(row['classification']['KIND0']['evidence'][0]))
    elif bad=='missing-answer':del compiled['obligations']['OBLIGATION-0']
    with pytest.raises(ValueError):carry._uv_lock_rederivation_context(b'fixture',[compiled])


@pytest.fixture
def uv_lock_capture_case(tmp_path, monkeypatch):
    from dataclasses import asdict, dataclass
    from types import SimpleNamespace
    from verifier.core import namespace as namespace_core, receipt
    from verifier.runtime import (namespace_contracts, namespace_manifest, package_manifest,
        package_manifest_migration as migration, package_manifest_refresh, package_instance_evidence,
        package_semantic_ownership as ownership, package_semantic_review_partitions as partitions,
        package_semantic_review_operations as operations, package_original_kind_review as original_review,
        package_original_kind_profiles, package_original_kind_catalog_repository_assets as catalog,
        package_original_kind_catalog_retained as retained, tier_zero_manifest, tier_zero_profile, self_polish_estate)
    from verifier.runtime.tier_zero_reasoning import integration, reasons_dsl
    @dataclass(frozen=True)
    class Spec:
        object_id: str
        owned_paths: tuple
    @dataclass(frozen=True)
    class Audit:
        object_id: str
        expected_owned_content_digest: str
    @dataclass(frozen=True)
    class Review:
        object_id: str
    owner=carry._UV_LOCK_OWNER;paths=tuple(sorted(carry._UV_LOCK_SOURCES))
    spec=Spec(owner,paths);audit=Audit(owner,'sha256:'+'a'*64);review=Review(owner)
    monkeypatch.setattr(ownership,'SEMANTIC_OWNERSHIP_SPECS',(spec,))
    monkeypatch.setattr(retained,'RETAINED_ORIGINAL_KIND_AUDITS',())
    monkeypatch.setattr(catalog,'REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS',(audit,))
    monkeypatch.setattr(catalog,'_EXPECTED_OWNED_CONTENT_DIGESTS',{owner:audit.expected_owned_content_digest})
    monkeypatch.setattr(catalog,'owned_content_digest',lambda selected,root:audit.expected_owned_content_digest)
    monkeypatch.setattr(partitions,'_REVIEWS',{owner:review})
    monkeypatch.setattr(carry,'_UV_LOCK_SPEC',carry.value_digest(asdict(spec)))
    monkeypatch.setattr(carry,'_UV_LOCK_AUDIT',carry.value_digest(asdict(audit)))
    monkeypatch.setattr(carry,'_UV_LOCK_PARTITION_REVIEW',carry.value_digest(asdict(review)))
    monkeypatch.setattr(carry,'_UV_LOCK_CONTENT',audit.expected_owned_content_digest)
    package=tmp_path/'src/verifier'
    modules=(namespace_core,receipt,namespace_contracts,namespace_manifest,package_manifest,migration,
        package_manifest_refresh,package_instance_evidence,ownership,partitions,operations,original_review,
        package_original_kind_profiles,catalog,retained,tier_zero_manifest,tier_zero_profile,self_polish_estate,integration,reasons_dsl)
    for module in (carry,*modules):
        target=package.joinpath(*module.__name__.split('.')[1:]).with_suffix('.py')
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b'synthetic provider')
        monkeypatch.setattr(module,'__file__',str(target))
    source_map={}
    for path in paths:
        target=tmp_path/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(b'owned source')
        source_map[path]=('sha256:'+'0'*64,carry._review_bytes_digest(b'owned source'))
    monkeypatch.setattr(carry,'_UV_LOCK_SOURCES',source_map)
    before=b'selected registry';(tmp_path/'objects.vstd').write_bytes(before)
    ledger=b'sole reasons';(tmp_path/'reasons.vstd').write_bytes(ledger)
    row={'object_id':owner,'classification':{},'obligations':{},'surfaces':['file:'+p for p in paths]}
    doc={'namespace':{'objects':[row]},'repository':{'remote':'fixture','revision':'a'*40,'source_root':'.'}};profile={'synthetic':'profile'}
    monkeypatch.setattr(carry,'_review_parts',lambda selected:(deepcopy(doc),deepcopy([row]),deepcopy(profile)))
    def physical(root,owners,rows):
        return ({p:{owner} for p in paths}, {((tmp_path/p).stat().st_dev,(tmp_path/p).stat().st_ino):{owner} for p in paths})
    monkeypatch.setattr(carry,'_owner_scope_physical_owners',physical)
    requirements=[{'id':'OBLIGATION-'+str(i),'kind':'TEST'} for i in range(36)]
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda extensions:{'synthetic':None})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda registry,kinds:requirements)
    selection=SimpleNamespace(authority={'sha256':carry._review_bytes_digest(ledger)},ir_digest='sha256:'+'d'*64,
        classification_decisions=[{'object_id':owner,'object_kind':'TEST','decision':'APPLIES'}],
        obligation_decisions=[{'object_id':owner,'coordinate':r['id'],'decision':'REQUIRED'} for r in requirements])
    monkeypatch.setattr(integration,'select_root_reasons',lambda root:selection)
    compiled=[{'object_id':owner}]
    answers=[{'scope':'classifications','answer_id':'KIND'+str(i),'digest':'sha256:'+'1'*64} for i in range(13)] + [
        {'scope':'obligations','answer_id':r['id'],'digest':'sha256:'+'2'*64} for r in requirements]
    monkeypatch.setattr(carry,'_uv_lock_current_compiler',lambda root,rows,files,registry:deepcopy(compiled))
    monkeypatch.setattr(carry,'_uv_lock_rederivation_context',lambda before,compiled:{'answers':deepcopy(answers)})
    files={p:source_map[p][1] for p in paths};events={'phase':None,'count':0}
    monkeypatch.setattr(package_manifest_refresh,'_exact_revision_rebinding',lambda before,after,live:True)
    monkeypatch.setattr(self_polish_estate,'_git_coordinate',lambda root:{'repository':'fixture','revision': ('b' if events['phase']=='git' and events['count']>=2 else 'a')*40})
    def census(root):
        events['count']+=1
        if events['count']==2 and events['phase']=='provider':
            (package/'runtime/namespace_manifest.py').write_bytes(b'provider drift')
        elif events['count']==2 and events['phase']=='hardlink':
            import os
            os.link(tmp_path/paths[0],tmp_path/'undeclared-alias.py')
        elif events['count']==2 and events['phase']=='swap':
            import os
            original=tmp_path/paths[0];replacement=original.with_name('swap.txt')
            replacement.write_bytes(original.read_bytes());os.replace(replacement,original)
        elif events['count']==2 and events['phase']=='ledger':
            (tmp_path/'reasons.vstd').write_bytes(b'changed ledger')
        return {'unavailable':None,'inventory':deepcopy(files)}
    monkeypatch.setattr(migration,'_capture_source_inventory',census)
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda opening,closing:{'status':'BOUND'})
    return tmp_path,before,events


def test_uv_lock_capture_binds_single_source(uv_lock_capture_case):
    root,before,events=uv_lock_capture_case
    captured=carry.capture_uv_lock_rederivation(root,before)
    assert len(captured['body']['answer_commitments'])==49 and events['count']==2
    assert captured['body']['generation_freshness']=='UNKNOWN'


@pytest.mark.parametrize('phase',['provider','hardlink','swap','ledger','git'],ids=str)
def test_uv_lock_capture_refuses_source_or_ledger_movement(uv_lock_capture_case,phase):
    root,before,events=uv_lock_capture_case;events['phase']=phase
    with pytest.raises(ValueError,match='UV_LOCK_INPUTS_MOVED'):
        carry.capture_uv_lock_rederivation(root,before)


@pytest.mark.parametrize('bad',['source-map','freshness','answers','duplicate-answer','provider','git-digest','extra','cycle'],ids=str)
def test_uv_lock_rederivation_refuses_untrusted_capture(uv_lock_capture_case,bad):
    root,before,events=uv_lock_capture_case
    captured=carry.capture_uv_lock_rederivation(root,before)
    body=captured['body']
    if bad=='source-map':body['source_map'][next(iter(body['source_map']))]='sha256:'+'0'*64
    elif bad=='freshness':body['generation_freshness']='PASS'
    elif bad=='answers':body['answer_commitments'][0]['extra']='bad'
    elif bad=='duplicate-answer':body['answer_commitments'][0]=deepcopy(body['answer_commitments'][1])
    elif bad=='provider':body['provider_sources']['runtime/bad.py']='not-a-digest'
    elif bad=='git-digest':body['repository_coordinate_digest']='not-a-digest'
    elif bad=='extra':body['extra']='not-allowed'
    elif bad=='cycle':body['cycle']=captured
    if bad!='cycle':captured['review_digest']=carry.value_digest(body)
    with pytest.raises(ValueError):carry.uv_lock_rederivation_document(before,captured)


@pytest.fixture
def instance_source_proposal_case(monkeypatch):
    before = b"prior registry"
    candidate = {"classification": {"POLICY": {"reason": "current"}}, "obligations": {}}
    coordinate = (carry._INSTANCE_SOURCE_PATH, carry._INSTANCE_SOURCE_OWNER, "classifications", "POLICY")
    context = {"candidate": candidate, "coordinates": {coordinate}, "prior": True}
    body = {
        "schema_version": carry._INSTANCE_SOURCE_SCHEMA,
        "answer_commitments": [{"scope": "classifications", "answer_id": "POLICY", "digest": value_digest(candidate["classification"]["POLICY"])}],
        "current_row_digest": value_digest(candidate),
        "provider_sources": {"runtime/fixture.py": "sha256:" + "a" * 64},
        "historical_equivalence": "UNKNOWN", "fulfillment": "NOT_ESTABLISHED",
    }
    body.update({key: "sha256:" + "b" * 64 for key in (
        "source_census_digest", "ledger_digest", "reason_ir_digest", "registry_digest",
        "repository_coordinate_digest", "ownership_digest", "admission_source_digest", "mechanism_digest",
    )})
    captured = {"body": body, "before_digest": carry._review_bytes_digest(before), "review_digest": value_digest(body)}
    monkeypatch.setattr(carry, "_instance_source_context", lambda selected: context)
    monkeypatch.setattr(carry, "_instance_source_project", lambda selected: b"exact successor")
    return before, captured, context


def test_instance_source_proposal_preserves_noop(instance_source_proposal_case):
    before, captured, context = instance_source_proposal_case
    assert carry.instance_source_review_document(before, captured) == b"exact successor"
    context["prior"] = False
    assert carry.instance_source_review_document(before, captured) is before


@pytest.mark.parametrize("mutation", ["preimage", "answer", "row", "provider", "fulfillment", "history", "scope"])
def test_instance_source_proposal_refuses_resealed_tamper(instance_source_proposal_case, mutation):
    before, captured, _ = instance_source_proposal_case
    body = captured["body"]
    if mutation == "preimage": before += b" different"
    elif mutation == "answer": body["answer_commitments"][0]["digest"] = "sha256:" + "c" * 64
    elif mutation == "row": body["current_row_digest"] = "sha256:" + "c" * 64
    elif mutation == "provider": body["provider_sources"] = {"../escape": "sha256:" + "c" * 64}
    elif mutation == "fulfillment": body["fulfillment"] = "PASS"
    elif mutation == "history": body["historical_equivalence"] = "PASS"
    else: body["extra"] = "unexpected"
    captured["review_digest"] = value_digest(body)
    with pytest.raises(ValueError, match="^INSTANCE_SOURCE_"):
        carry.instance_source_review_document(before, captured)


def test_instance_source_recovery_recaptures_and_refuses_tamper(monkeypatch, tmp_path, instance_source_proposal_case):
    before, captured, _ = instance_source_proposal_case
    calls = []
    def capture(root, prior, *, allowed_after):
        calls.append((root, prior, allowed_after))
        return captured
    monkeypatch.setattr(carry, "capture_instance_source_review", capture)
    carry.require_instance_source_transition(tmp_path, before, b"exact successor", expected_review_digest=captured["review_digest"])
    with pytest.raises(ValueError, match="^INSTANCE_SOURCE_AFTER_IMAGE$"):
        carry.require_instance_source_transition(tmp_path, before, b"tampered", expected_review_digest=captured["review_digest"])
    with pytest.raises(ValueError, match="^INSTANCE_SOURCE_RECAPTURE$"):
        carry.require_instance_source_transition(tmp_path, before, b"exact successor", expected_review_digest="sha256:" + "0" * 64)
    assert [item[2] for item in calls] == [b"exact successor", b"tampered", b"exact successor"]


def test_instance_source_invalid_mode_refuses_before_inspection(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh
    monkeypatch.setattr(refresh, "_inspect_pending_profile_operation", lambda *args, **kwargs: pytest.fail("unexpected inspection"))
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_MODE_INVALID"):
        refresh.review_instance_source(Path("unused"), mode="unsupported")

def test_instance_source_provider_bounds_refuse_before_allocation(tmp_path):
    root = tmp_path.resolve()
    package = root / "src/verifier"
    package.mkdir(parents=True)
    (root / "objects.vstd").write_bytes(b"selected")
    source = package / "fixture_provider.py"
    with source.open("wb") as stream:
        stream.seek(8 * 1024**2)
        stream.write(b"x")
    with pytest.raises(ValueError, match="SOURCE_REVIEW_FILE_BOUND"):
        carry._instance_source_read_providers(root, package, {source})
    with pytest.raises(ValueError, match="INSTANCE_SOURCE_PROVIDER_COUNT"):
        carry._instance_source_read_providers(root, package, {package / f"fixture_{i}.py" for i in range(257)})

def test_instance_source_prior_blob_checks_size_before_content(monkeypatch, tmp_path):
    from verifier.runtime import self_polish_estate
    calls = []
    def oversized(root, command, *args):
        calls.append(command)
        return b"999999999\n"
    monkeypatch.setattr(self_polish_estate, "_run_git", oversized)
    with pytest.raises(ValueError, match="INSTANCE_SOURCE_PRIOR_OBJECT_SIZE"):
        carry._instance_source_read_prior(tmp_path)
    assert calls == ["cat-file"]


def test_instance_source_prior_blob_refuses_changed_bytes(monkeypatch, tmp_path):
    from verifier.runtime import self_polish_estate
    monkeypatch.setattr(carry, "_INSTANCE_SOURCE_PRIOR_SIZE", 3)
    monkeypatch.setattr(carry, "_INSTANCE_SOURCE_PRIOR_RAW", carry._review_bytes_digest(b"old"))
    def wrong_bytes(root, command, *args):
        return b"3\n" if command == "cat-file" else b"new"
    monkeypatch.setattr(self_polish_estate, "_run_git", wrong_bytes)
    with pytest.raises(ValueError, match="INSTANCE_SOURCE_PRIOR_OBJECT_BYTES"):
        carry._instance_source_read_prior(tmp_path)

def test_instance_source_provider_origin_distinguishes_python_from_mjs(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    package = root / "src/verifier"
    runtime = package / "runtime"
    runtime.mkdir(parents=True)
    (root / "objects.vstd").write_bytes(b"registry")
    python_source = runtime / "package_source_profile_pending.py"
    javascript_source = runtime / "package_source_profile_pending.mjs"
    python_source.write_bytes(b"python source")
    javascript_source.write_bytes(b"javascript source")
    monkeypatch.setattr(codec, "__file__", str(python_source))
    selected = carry._instance_source_read_providers(root, package, {python_source, javascript_source})
    assert selected == {python_source: b"python source", javascript_source: b"javascript source"}
    monkeypatch.setattr(codec, "__file__", str(javascript_source))
    with pytest.raises(ValueError, match="INSTANCE_SOURCE_LOADED_PROVIDER_ORIGIN"):
        carry._instance_source_read_providers(root, package, {python_source, javascript_source})


def test_instance_source_provider_origin_checks_package_initializer(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    package = root / "src/verifier"
    initializer = package / "runtime/__init__.py"
    initializer.parent.mkdir(parents=True)
    initializer.write_bytes(b"initializer")
    (root / "objects.vstd").write_bytes(b"registry")
    monkeypatch.setattr(runtime_package, "__file__", str(initializer))
    assert carry._instance_source_read_providers(root, package, {initializer}) == {initializer: b"initializer"}
    monkeypatch.setattr(runtime_package, "__file__", str(package / "different.py"))
    with pytest.raises(ValueError, match="INSTANCE_SOURCE_LOADED_PROVIDER_ORIGIN"):
        carry._instance_source_read_providers(root, package, {initializer})


@pytest.fixture
def materializer_source_capture_case(monkeypatch):
    opening = b"retained registry"
    compiled = {"object_id": carry._MATERIALIZER_OWNER}
    answer = {"scope": "classifications", "answer_id": "POLICY", "digest": value_digest(compiled)}
    body = {
        "schema_version": "materializer-source-review-1",
        "answers": [answer],
        "provider_sources": {"runtime/package_source_profile_carry.py": "sha256:" + "1" * 64},
        "source_map": carry._MATERIALIZER_SOURCE_MAP,
        "historical_equivalence": "UNKNOWN",
        "fulfillment": "NOT_ESTABLISHED",
        "compiled_digest": value_digest(compiled),
    }
    body.update({field: "sha256:" + "2" * 64 for field in (
        "source_census_digest", "ownership_digest", "ledger_digest", "reason_ir_digest",
        "registry_digest", "repository_digest",
    )})
    capture = {
        "body": body, "before_digest": carry._review_bytes_digest(opening),
        "review_digest": value_digest(body), "compiled": compiled,
    }
    monkeypatch.setattr(carry, "_materializer_review_context",
                        lambda before, selected: {"answers": [answer]})
    calls = []

    def project(before, context, sources, changed, *, error_prefix, semantic_identities):
        calls.append((sources, changed, error_prefix, semantic_identities))
        return b"reviewed registry", {"status": "UNKNOWN"}

    monkeypatch.setattr(carry, "_transport_byte_exact_rederivation", project)
    return opening, capture, calls


def test_materializer_proposal_selects_ast_identity_without_promoting(materializer_source_capture_case):
    opening, capture, calls = materializer_source_capture_case
    assert carry.materializer_source_review_document(opening, capture) == (
        b"reviewed registry", {"status": "UNKNOWN"},
    )
    selected = carry._MATERIALIZER_PATH
    assert calls == [(
        {selected: (carry._MATERIALIZER_PRIOR_RAW, carry._MATERIALIZER_SOURCE_MAP[selected])},
        frozenset({selected}), "MATERIALIZER",
        {selected: ("python-location-free-ast", carry._MATERIALIZER_CURRENT_IDENTITY)},
    )]


@pytest.mark.parametrize("field, value", [
    ("historical_equivalence", "PASS"), ("fulfillment", "PASS"),
    ("source_map", {}), ("answers", []), ("provider_sources", {"../escape": "sha256:" + "0" * 64}),
])
def test_materializer_refuses_resealed_capture(materializer_source_capture_case, field, value):
    opening, capture, calls = materializer_source_capture_case
    capture["body"][field] = value
    capture["review_digest"] = value_digest(capture["body"])
    with pytest.raises(ValueError, match="^MATERIALIZER_CAPTURE_"):
        carry.materializer_source_review_document(opening, capture)
    assert not calls


def test_materializer_recovery_rechecks_capture_and_expected_after(monkeypatch, tmp_path,
                                                                 materializer_source_capture_case):
    opening, capture, _ = materializer_source_capture_case
    successor = b"reviewed registry"
    calls = []

    def capture_again(root, before, *, allowed_after):
        calls.append((root, before, allowed_after))
        return capture

    monkeypatch.setattr(carry, "capture_materializer_source_review", capture_again)
    carry.require_materializer_source_transition(
        tmp_path, opening, successor, expected_review_digest=capture["review_digest"],
    )
    with pytest.raises(ValueError, match="^MATERIALIZER_TRANSITION_DIFFERS$"):
        carry.require_materializer_source_transition(
            tmp_path, opening, b"tampered", expected_review_digest=capture["review_digest"],
        )
    with pytest.raises(ValueError, match="^MATERIALIZER_REVIEW_DIFFERS$"):
        carry.require_materializer_source_transition(
            tmp_path, opening, successor, expected_review_digest="sha256:" + "0" * 64,
        )
    assert calls == [(tmp_path, opening, successor), (tmp_path, opening, b"tampered"),
                     (tmp_path, opening, successor)]


@pytest.fixture
def public_dispatch_source_proposal_case(monkeypatch):
    before = b"prior registry"
    candidate = {"classification": {"POLICY": {"reason": "current"}}, "obligations": {}}
    coordinate = (carry._PUBLIC_DISPATCH_PATH, carry._PUBLIC_DISPATCH_OWNER, "classifications", "POLICY")
    context = {"candidate": candidate, "coordinates": {coordinate}, "prior": True}
    body = {
        "schema_version": carry._PUBLIC_DISPATCH_SCHEMA,
        "answer_commitments": [{"scope": "classifications", "answer_id": "POLICY", "digest": value_digest(candidate["classification"]["POLICY"])}],
        "current_row_digest": value_digest(candidate),
        "provider_sources": {"runtime/fixture.py": "sha256:" + "a" * 64},
        "historical_equivalence": "UNKNOWN", "fulfillment": "NOT_ESTABLISHED",
    }
    body.update({key: "sha256:" + "b" * 64 for key in (
        "source_census_digest", "ledger_digest", "reason_ir_digest", "registry_digest",
        "repository_coordinate_digest", "ownership_digest", "mechanism_digest",
    )})
    captured = {"body": body, "before_digest": carry._review_bytes_digest(before), "review_digest": value_digest(body)}
    monkeypatch.setattr(carry, "_public_dispatch_context", lambda selected: context)
    monkeypatch.setattr(carry, "_public_dispatch_project", lambda selected: b"exact successor")
    return before, captured, context


def test_public_dispatch_source_proposal_preserves_noop(public_dispatch_source_proposal_case):
    before, captured, context = public_dispatch_source_proposal_case
    assert carry.public_dispatch_source_review_document(before, captured) == b"exact successor"
    context["prior"] = False
    assert carry.public_dispatch_source_review_document(before, captured) is before


@pytest.mark.parametrize("mutation", ["preimage", "answer", "row", "provider", "fulfillment", "history", "scope"])
def test_public_dispatch_source_refuses_resealed_tamper(public_dispatch_source_proposal_case, mutation):
    before, captured, _ = public_dispatch_source_proposal_case
    body = captured["body"]
    if mutation == "preimage": before += b" different"
    elif mutation == "answer": body["answer_commitments"][0]["digest"] = "sha256:" + "c" * 64
    elif mutation == "row": body["current_row_digest"] = "sha256:" + "c" * 64
    elif mutation == "provider": body["provider_sources"] = {"../escape": "sha256:" + "c" * 64}
    elif mutation == "fulfillment": body["fulfillment"] = "PASS"
    elif mutation == "history": body["historical_equivalence"] = "PASS"
    else: body["extra"] = "unexpected"
    captured["review_digest"] = value_digest(body)
    with pytest.raises(ValueError, match="^PUBLIC_CLI_SOURCE_"):
        carry.public_dispatch_source_review_document(before, captured)


def test_public_dispatch_source_recovery_recaptures(monkeypatch, tmp_path, public_dispatch_source_proposal_case):
    before, captured, _ = public_dispatch_source_proposal_case
    calls = []
    def capture(root, prior, *, allowed_after):
        calls.append((root, prior, allowed_after))
        return captured
    monkeypatch.setattr(carry, "capture_public_dispatch_source_review", capture)
    carry.require_public_dispatch_source_transition(tmp_path, before, b"exact successor", expected_review_digest=captured["review_digest"])
    with pytest.raises(ValueError, match="^PUBLIC_CLI_SOURCE_AFTER_IMAGE$"):
        carry.require_public_dispatch_source_transition(tmp_path, before, b"tampered", expected_review_digest=captured["review_digest"])
    with pytest.raises(ValueError, match="^PUBLIC_CLI_SOURCE_RECAPTURE$"):
        carry.require_public_dispatch_source_transition(tmp_path, before, b"exact successor", expected_review_digest="sha256:" + "0" * 64)
    assert [item[2] for item in calls] == [b"exact successor", b"tampered", b"exact successor"]


def test_public_dispatch_prior_object_size_checked_before_read(monkeypatch, tmp_path):
    from verifier.runtime import self_polish_estate
    calls = []
    def run(root, command, *args):
        calls.append(command)
        return b"999999999\n"
    monkeypatch.setattr(self_polish_estate, "_run_git", run)
    with pytest.raises(ValueError, match="PUBLIC_CLI_SOURCE_PRIOR_OBJECT_SIZE"):
        carry._public_dispatch_read_prior(tmp_path)
    assert calls == ["cat-file"]


def test_public_dispatch_invalid_mode_refuses_before_inspection(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh
    monkeypatch.setattr(refresh, "_inspect_pending_profile_operation", lambda *args, **kwargs: pytest.fail("unexpected inspection"))
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_MODE_INVALID"):
        refresh.review_public_dispatch_source(Path("unused"), mode="unsupported")


@pytest.fixture
def policy_source_context_case(monkeypatch):
    owner=carry._POLICY_SOURCE_OWNER;paths=sorted(carry._POLICY_SOURCE_PRIOR);changed=carry._POLICY_SOURCE_CHANGED
    source_map={path:{'source_sha256':('sha256:'+'f'*64 if path in changed else prior[0]),
        'semantic_kind':'python-location-free-ast','semantic_sha256':('sha256:'+'e'*64 if path in changed else prior[1])}
        for path,prior in carry._POLICY_SOURCE_PRIOR.items()}
    evidence=[{'path':path,'sha256':carry._POLICY_SOURCE_PRIOR[path][0]} for path in paths]
    row={'object_id':owner,'kind':'POLICY','operands':{},'surfaces':['file:'+path for path in paths],
         'classification':{'POLICY':{'status':'APPLIES','reason':'policy','evidence':deepcopy(evidence)}},'obligations':{}}
    for i in range(3):row['obligations']['POLICY-'+str(i)]={'reason':'source','declaration':{'answer':'x'},'evidence':deepcopy(evidence)}
    primary='src/verifier/runtime/package_semantic_ownership.py'
    for i in range(33):row['obligations']['OBLIGATION-'+str(i)]={'reason':'required','declaration':{'answer':'NOT_ESTABLISHED'},'evidence':[{'path':primary,'sha256':carry._POLICY_SOURCE_PRIOR[primary][0]}]}
    compiled=deepcopy(row);normalized=deepcopy(row)
    for f in ('classification','obligations'):
        for answer in compiled[f].values():
            for ref in answer['evidence']:
                if ref['path'] in changed:ref['sha256']=source_map[ref['path']]['source_sha256']
        for answer in normalized[f].values():
            for ref in answer['evidence']:
                if ref['path'] in changed:ref['sha256']='sha256:'+'0'*64
    monkeypatch.setattr(carry,'_POLICY_SOURCE_NORMALIZED_ROW',carry.value_digest(normalized))
    coordinates={(ref['path'],owner,'classifications' if f=='classification' else 'obligations',aid)
        for f in ('classification','obligations') for aid,answer in row[f].items() for ref in answer['evidence'] if ref['path'] in changed}
    assert len(coordinates)==53
    pending={key for key in coordinates if key[3].startswith('OBLIGATION-')};recorded=coordinates-pending
    profile={'schema_version':carry.SCHEMA,'pending':'fixture'}
    baseline={'records':['\t'.join((path,'python-location-free-ast',prior[1],'0')) for path,prior in carry._POLICY_SOURCE_PRIOR.items()],'binding_sets':[]}
    rows=[row];document={'namespace':{'objects':rows}}
    monkeypatch.setattr(carry,'_review_parts',lambda before:(deepcopy(document),deepcopy(rows),deepcopy(profile)))
    monkeypatch.setattr(carry,'baseline_profile',lambda selected:deepcopy(baseline))
    monkeypatch.setattr(carry,'_unpack',lambda value:[list(key) for key in sorted(pending)])
    monkeypatch.setattr(carry,'_recorded',lambda selected:recorded)
    monkeypatch.setattr(carry,'expected_associations',lambda selected:coordinates)
    return row,compiled,rows,baseline,pending,recorded,source_map


def test_policy_source_context_checks_all_37_answers_and_53_refs(policy_source_context_case):
    row,compiled,rows,baseline,pending,recorded,source_map=policy_source_context_case
    out=carry._policy_source_rederivation_context(b'fixture',[compiled],source_map)
    assert len(out['answers'])==37 and len(out['coordinates'])==53 and out['state']=='old'
    assert out['pending']==pending and out['recorded']==recorded


@pytest.mark.parametrize('bad',['compiled-reason','compiled-evidence','stored-reason','foreign-owner',
    'mixed-state','stale-identity','missing-placement','duplicate-reference','missing-answer','unchanged-drift'],ids=str)
def test_policy_source_context_refuses_changed_evidence(policy_source_context_case,bad):
    row,compiled,rows,baseline,pending,recorded,source_map=policy_source_context_case
    if bad=='compiled-reason':compiled['obligations']['OBLIGATION-0']['reason']='forged'
    elif bad=='compiled-evidence':compiled['classification']['POLICY']['evidence'].pop()
    elif bad=='stored-reason':row['obligations']['OBLIGATION-0']['reason']='forged'
    elif bad=='foreign-owner':rows.append({'object_id':'foreign','classification':{},'obligations':{'x':{'evidence':[deepcopy(row['obligations']['OBLIGATION-0']['evidence'][0])]}}})
    elif bad=='mixed-state':
        ref=row['obligations']['OBLIGATION-0']['evidence'][0];ref['sha256']=source_map[ref['path']]['source_sha256']
    elif bad=='stale-identity':
        target=next(iter(carry._POLICY_SOURCE_CHANGED));baseline['records']=[item.replace('python-location-free-ast','bad-kind') if item.startswith(target+'\t') else item for item in baseline['records']]
    elif bad=='missing-placement':pending.pop()
    elif bad=='duplicate-reference':row['classification']['POLICY']['evidence'].append(deepcopy(row['obligations']['OBLIGATION-0']['evidence'][0]))
    elif bad=='missing-answer':del compiled['obligations']['OBLIGATION-0']
    elif bad=='unchanged-drift':
        target=next(path for path in source_map if path not in carry._POLICY_SOURCE_CHANGED);source_map[target]['semantic_sha256']='sha256:'+'0'*64
    with pytest.raises(ValueError):carry._policy_source_rederivation_context(b'fixture',[compiled],source_map)


@pytest.mark.parametrize('bad', ['missing-path','extra-path','semantic-kind','semantic-digest','source-digest','missing-identity'],ids=str)
def test_policy_source_map_requires_complete_ast_identities(policy_source_context_case,bad):
    row,compiled,rows,baseline,pending,recorded,source_map=policy_source_context_case
    target=next(iter(carry._POLICY_SOURCE_CHANGED))
    if bad=='missing-path': del source_map[target]
    elif bad=='extra-path': source_map['unregistered.py']=deepcopy(source_map[target])
    elif bad=='semantic-kind': source_map[target]['semantic_kind']='byte-exact'
    elif bad=='semantic-digest': source_map[target]['semantic_sha256']='not-a-digest'
    elif bad=='source-digest': source_map[target]['source_sha256']='not-a-digest'
    elif bad=='missing-identity': del source_map[target]['semantic_sha256']
    with pytest.raises(ValueError): carry._policy_source_rederivation_context(b'fixture',[compiled],source_map)


def test_policy_document_forwards_only_validated_five_ast_identities(monkeypatch,policy_source_context_case):
    row,compiled,rows,baseline,pending,recorded,source_map=policy_source_context_case
    context=carry._policy_source_rederivation_context(b'fixture',[compiled],source_map)
    digest='sha256:'+'b'*64
    body={'schema_version':carry._POLICY_SOURCE_SCHEMA,'spec_digest':carry._POLICY_SOURCE_SPEC,
          'review_digest':carry._POLICY_SOURCE_REVIEW,'source_map':source_map,
          'answer_commitments':context['answers'],'compiler_rows_digest':carry.value_digest([compiled]),
          'registry_digest':digest,'ledger_sha256':digest,'reason_ir_digest':digest,
          'source_census_digest':digest,'ownership_digest':digest,'review_inputs_digest':digest,
          'repository_coordinate_digest':digest,'provider_sources':{'runtime/provider.py':digest},
          'historical_equivalence':'UNKNOWN','fulfillment':'NOT_ESTABLISHED'}
    captured={'body':body,'before_digest':carry._review_bytes_digest(b'fixture'),
              'review_digest':carry.value_digest(body),'compiler_rows':[compiled]}
    monkeypatch.setattr(carry,'_harness_current_proof_bound',lambda value:None)
    seen={}
    def transport(before,ctx,sources,changed,*,error_prefix,semantic_identities):
        seen.update(before=before,ctx=ctx,sources=sources,changed=changed,error_prefix=error_prefix,identities=semantic_identities)
        return b'after',{'generation_freshness':'UNKNOWN','promoted_association_count':0}
    monkeypatch.setattr(carry,'_transport_byte_exact_rederivation',transport)
    after,receipt=carry.policy_source_rederivation_document(b'fixture',captured)
    assert after==b'after' and receipt=={'source_freshness':'UNKNOWN','promoted_association_count':0}
    assert seen['changed']==carry._POLICY_SOURCE_CHANGED
    assert seen['identities']=={path:('python-location-free-ast',source_map[path]['semantic_sha256']) for path in carry._POLICY_SOURCE_CHANGED}
    assert set(seen['identities'])==set(carry._POLICY_SOURCE_CHANGED)


@pytest.fixture
def gate_source_context_case(monkeypatch):
    owner=carry._GATE_SOURCE_OWNER;paths=sorted(carry._GATE_SOURCE_PRIOR);changed=carry._GATE_SOURCE_CHANGED
    source_map=deepcopy(carry._GATE_SOURCE_CURRENT)
    evidence=[{'path':path,'sha256':carry._GATE_SOURCE_PRIOR[path][0]} for path in paths]
    row={'object_id':owner,'kind':'CONTROLLER','operands':{},'surfaces':['file:'+path for path in paths],
         'classification':{kind:{'status':'APPLIES','reason':'fixture','evidence':deepcopy(evidence)} for kind in ('TRANSACTION','MEASUREMENT','SENSOR','CONTROLLER','PROTOCOL','POLICY','LEDGER','ASSET','MARKET','ROBOT','FINBOT')},'obligations':{}}
    for i in range(18):row['obligations']['POLICY-'+str(i)]={'reason':'source','declaration':{'answer':'x'},'evidence':deepcopy(evidence)}
    primary='src/verifier/runtime/secret_gate.py'
    for i in range(18):row['obligations']['OBLIGATION-'+str(i)]={'reason':'required','declaration':{'answer':'NOT_ESTABLISHED'},'evidence':[{'path':primary,'sha256':carry._GATE_SOURCE_PRIOR[primary][0]}]}
    compiled=deepcopy(row);normalized=deepcopy(row)
    for f in ('classification','obligations'):
        for answer in compiled[f].values():
            for ref in answer['evidence']:
                if ref['path'] in changed:ref['sha256']=source_map[ref['path']]['source_sha256']
        for answer in normalized[f].values():
            for ref in answer['evidence']:
                if ref['path'] in changed:ref['sha256']='sha256:'+'0'*64
    monkeypatch.setattr(carry,'_GATE_SOURCE_NORMALIZED_ROW',carry.value_digest(normalized))
    coordinates={(ref['path'],owner,'classifications' if f=='classification' else 'obligations',aid)
        for f in ('classification','obligations') for aid,answer in row[f].items() for ref in answer['evidence'] if ref['path'] in changed}
    assert len(coordinates)==47
    pending={key for key in coordinates if key[3].startswith('OBLIGATION-')};recorded=coordinates-pending
    profile={'schema_version':carry.SCHEMA,'pending':'fixture'}
    baseline={'records':['\t'.join((path,'python-location-free-ast',prior[1],'0')) for path,prior in carry._GATE_SOURCE_PRIOR.items()],'binding_sets':[]}
    rows=[row];document={'namespace':{'objects':rows}}
    monkeypatch.setattr(carry,'_review_parts',lambda before:(deepcopy(document),deepcopy(rows),deepcopy(profile)))
    monkeypatch.setattr(carry,'baseline_profile',lambda selected:deepcopy(baseline))
    monkeypatch.setattr(carry,'_unpack',lambda value:[list(key) for key in sorted(pending)])
    monkeypatch.setattr(carry,'_recorded',lambda selected:recorded)
    monkeypatch.setattr(carry,'expected_associations',lambda selected:coordinates)
    return row,compiled,rows,baseline,pending,recorded,source_map


def test_gate_source_context_checks_all_47_answers_and_47_refs(gate_source_context_case):
    row,compiled,rows,baseline,pending,recorded,source_map=gate_source_context_case
    out=carry._gate_source_rederivation_context(b'fixture',[compiled],source_map)
    assert len(out['answers'])==47 and len(out['coordinates'])==47 and out['state']=='old'
    assert out['pending']==pending and out['recorded']==recorded


@pytest.mark.parametrize('bad',['compiled-reason','compiled-evidence','stored-reason','foreign-owner',
    'mixed-state','stale-identity','missing-placement','duplicate-reference','missing-answer','unchanged-drift'],ids=str)
def test_gate_source_context_refuses_changed_evidence(gate_source_context_case,bad):
    row,compiled,rows,baseline,pending,recorded,source_map=gate_source_context_case
    if bad=='compiled-reason':compiled['obligations']['OBLIGATION-0']['reason']='forged'
    elif bad=='compiled-evidence':compiled['classification']['POLICY']['evidence'].pop()
    elif bad=='stored-reason':row['obligations']['OBLIGATION-0']['reason']='forged'
    elif bad=='foreign-owner':rows.append({'object_id':'foreign','classification':{},'obligations':{'x':{'evidence':[deepcopy(row['obligations']['OBLIGATION-0']['evidence'][0])]}}})
    elif bad=='mixed-state':
        ref=row['obligations']['OBLIGATION-0']['evidence'][0];ref['sha256']=source_map[ref['path']]['source_sha256']
    elif bad=='stale-identity':
        target=next(iter(carry._GATE_SOURCE_CHANGED));baseline['records']=[item.replace('python-location-free-ast','bad-kind') if item.startswith(target+'\t') else item for item in baseline['records']]
    elif bad=='missing-placement':pending.pop()
    elif bad=='duplicate-reference':row['classification']['POLICY']['evidence'].append(deepcopy(row['obligations']['OBLIGATION-0']['evidence'][0]))
    elif bad=='missing-answer':del compiled['obligations']['OBLIGATION-0']
    elif bad=='unchanged-drift':
        target=next(path for path in source_map if path not in carry._GATE_SOURCE_CHANGED);source_map[target]['semantic_sha256']='sha256:'+'0'*64
    with pytest.raises(ValueError):carry._gate_source_rederivation_context(b'fixture',[compiled],source_map)


@pytest.mark.parametrize('bad', ['missing-path','extra-path','semantic-kind','semantic-digest','source-digest','missing-identity'],ids=str)
def test_gate_source_map_requires_complete_ast_identities(gate_source_context_case,bad):
    row,compiled,rows,baseline,pending,recorded,source_map=gate_source_context_case
    target=next(iter(carry._GATE_SOURCE_CHANGED))
    if bad=='missing-path': del source_map[target]
    elif bad=='extra-path': source_map['unregistered.py']=deepcopy(source_map[target])
    elif bad=='semantic-kind': source_map[target]['semantic_kind']='byte-exact'
    elif bad=='semantic-digest': source_map[target]['semantic_sha256']='not-a-digest'
    elif bad=='source-digest': source_map[target]['source_sha256']='not-a-digest'
    elif bad=='missing-identity': del source_map[target]['semantic_sha256']
    with pytest.raises(ValueError): carry._gate_source_rederivation_context(b'fixture',[compiled],source_map)


def test_gate_document_forwards_only_validated_single_ast_identity(monkeypatch,gate_source_context_case):
    row,compiled,rows,baseline,pending,recorded,source_map=gate_source_context_case
    context=carry._gate_source_rederivation_context(b'fixture',[compiled],source_map)
    digest='sha256:'+'b'*64
    body={'schema_version':carry._GATE_SOURCE_SCHEMA,'spec_digest':carry._GATE_SOURCE_SPEC,
          'review_digest':carry._GATE_SOURCE_REVIEW,'source_map':source_map,
          'answer_commitments':context['answers'],'compiler_rows_digest':carry.value_digest([compiled]),
          'registry_digest':digest,'ledger_sha256':digest,'reason_ir_digest':digest,
          'source_census_digest':digest,'ownership_digest':digest,'review_inputs_digest':digest,
          'repository_coordinate_digest':digest,'provider_sources':{'runtime/provider.py':digest},
          'historical_equivalence':'UNKNOWN','fulfillment':'NOT_ESTABLISHED'}
    captured={'body':body,'before_digest':carry._review_bytes_digest(b'fixture'),
              'review_digest':carry.value_digest(body),'compiler_rows':[compiled]}
    monkeypatch.setattr(carry,'_harness_current_proof_bound',lambda value:None)
    seen={}
    def transport(before,ctx,sources,changed,*,error_prefix,semantic_identities):
        seen.update(before=before,ctx=ctx,sources=sources,changed=changed,error_prefix=error_prefix,identities=semantic_identities)
        return b'after',{'generation_freshness':'UNKNOWN','promoted_association_count':0}
    monkeypatch.setattr(carry,'_transport_byte_exact_rederivation',transport)
    after,receipt=carry.gate_source_rederivation_document(b'fixture',captured)
    assert after==b'after' and receipt=={'source_freshness':'UNKNOWN','promoted_association_count':0}
    assert seen['changed']==carry._GATE_SOURCE_CHANGED
    assert seen['identities']=={path:('python-location-free-ast',source_map[path]['semantic_sha256']) for path in carry._GATE_SOURCE_CHANGED}
    assert set(seen['identities'])==set(carry._GATE_SOURCE_CHANGED)


def test_gate_source_current_retry_preserves_all_placements(gate_source_context_case):
    row,compiled,rows,baseline,pending,recorded,source_map=gate_source_context_case
    for field in ('classification','obligations'):
        for answer in row[field].values():
            for ref in answer['evidence']:
                if ref['path'] in carry._GATE_SOURCE_CHANGED:
                    ref['sha256']=source_map[ref['path']]['source_sha256']
    baseline['records']=['\t'.join((path,'python-location-free-ast',source_map[path]['semantic_sha256'],'0'))
                         for path in carry._GATE_SOURCE_PRIOR]
    out=carry._gate_source_rederivation_context(b'fixture',[compiled],source_map)
    assert out['state']=='current' and out['pending']==pending and out['recorded']==recorded


@pytest.mark.parametrize('field',['source_sha256','semantic_sha256'])
def test_gate_source_refuses_valid_but_unreviewed_changed_identity(gate_source_context_case,field):
    row,compiled,rows,baseline,pending,recorded,source_map=gate_source_context_case
    source_map[next(iter(carry._GATE_SOURCE_CHANGED))][field]='sha256:'+'a'*64
    with pytest.raises(ValueError,match='GATE_SOURCE_CURRENT_PIN_DIFFERS'):
        carry._gate_source_rederivation_context(b'fixture',[compiled],source_map)


@pytest.mark.parametrize('bad',['none','review','after'])
def test_gate_source_transition_always_recaptures_exact_after(monkeypatch,tmp_path,bad):
    calls=[]
    def capture(root,before,*,allowed_after=None):
        calls.append((root,before,allowed_after))
        return {'review_digest':'review'}
    monkeypatch.setattr(carry,'capture_gate_source_rederivation',capture)
    monkeypatch.setattr(carry,'gate_source_rederivation_document',lambda before,proof:(b'after',{}))
    expected='different' if bad=='review' else 'review'
    after=b'forged' if bad=='after' else b'after'
    if bad=='none':
        assert carry.require_gate_source_rederivation_transition(tmp_path,b'before',after,expected_review_digest=expected) is None
    else:
        with pytest.raises(ValueError,match='GATE_SOURCE_REVIEW_DIFFERS' if bad=='review' else 'GATE_SOURCE_TRANSITION_DIFFERS'):
            carry.require_gate_source_rederivation_transition(tmp_path,b'before',after,expected_review_digest=expected)
    assert calls==[(tmp_path,b'before',after)]



from verifier.runtime import namespace_consequences as _finbot_nc


@pytest.fixture
def compiled_finbot_scope_case():
    sources=[]; rows=[]; requirements=[]
    for aid in sorted(carry.COMPILED):
        requirements.append({'id':aid,'kind':'FINBOT','declaration_fields':['agent','authority']})
    for owner,count in carry._COMPILED_FINBOT_OWNER_COUNTS.items():
        refs=[]
        for i in range(count):
            path=('extensions/languages/pyproject.toml' if owner=='vstd-harness' and i==0
                  else 'synthetic/'+owner+'/'+str(i)+'.py'); digest=carry._review_bytes_digest(b'source')
            kind='byte-exact' if path.endswith('.toml') else 'python-location-free-ast'
            sources.append({'path':path,'source_sha256':digest,'semantic_kind':kind,'semantic_sha256':digest if kind=='byte-exact' else 'sha256:'+'b'*64})
            refs.append({'path':path,'sha256':digest})
        row={'object_id':owner,'classification':{'FINBOT':{'status':'APPLIES','reason':_finbot_nc.compiled_role_reason(owner,'FINBOT'),'evidence':refs}},'obligations':{}}
        for req in requirements:
            row['obligations'][req['id']]={'reason':'objects.vstd APPLIES; fulfillment NOT_ESTABLISHED.',
                'evidence':[deepcopy(refs[0])],'declaration':{'agent':'NOT_ESTABLISHED','authority':'NOT_ESTABLISHED'}}
        rows.append(row)
    return rows,requirements,sources


def test_fixed_four_owner_scope(compiled_finbot_scope_case):
    rows,requirements,sources=compiled_finbot_scope_case
    eligible,answers,markers=carry._compiled_finbot_demand_scope(rows,requirements,sources)
    assert len(eligible)==len(answers)==12 and set(markers)==set(carry._COMPILED_FINBOT_OWNERS)
    assert all(key[2]=='obligations' for key in eligible) and 'vstd-package-object' not in markers

@pytest.mark.parametrize('bad',['extra-owner','missing-owner','marker-reason','marker-status','marker-evidence',
    'duplicate-source','bad-source-digest','wrong-semantic-kind','byte-exact-mismatch','missing-answer',
    'answer-reason','answer-fields','claim-fulfilled','wrong-evidence','registry-id'],ids=str)
def test_fixed_scope_refuses_false_evidence(compiled_finbot_scope_case,bad):
    rows,requirements,sources=compiled_finbot_scope_case
    if bad=='extra-owner':rows.append(deepcopy(rows[0]))
    elif bad=='missing-owner':rows.pop()
    elif bad=='marker-reason':rows[0]['classification']['FINBOT']['reason']='forged'
    elif bad=='marker-status':rows[0]['classification']['FINBOT']['status']='DOES_NOT_APPLY'
    elif bad=='marker-evidence':rows[0]['classification']['FINBOT']['evidence'].pop()
    elif bad=='duplicate-source':sources[-1]=deepcopy(sources[0])
    elif bad=='bad-source-digest':sources[0]['source_sha256']='bad'
    elif bad=='wrong-semantic-kind':sources[0]['semantic_kind']='unsupported'
    elif bad=='byte-exact-mismatch':sources[0]['semantic_kind']='byte-exact'
    elif bad=='missing-answer':rows[0]['obligations'].pop(next(iter(carry.COMPILED)))
    elif bad=='answer-reason':next(iter(rows[0]['obligations'].values()))['reason']='reasons.vstd:forged; fulfillment NOT_ESTABLISHED.'
    elif bad=='answer-fields':next(iter(rows[0]['obligations'].values()))['declaration'].pop('agent')
    elif bad=='claim-fulfilled':next(iter(rows[0]['obligations'].values()))['declaration']['authority']='YES'
    elif bad=='wrong-evidence':next(iter(rows[0]['obligations'].values()))['evidence'][0]['path']=sources[-1]['path']
    elif bad=='registry-id':requirements[0]['id']='FINBOT-fake'
    with pytest.raises((ValueError,KeyError)):carry._compiled_finbot_demand_scope(rows,requirements,sources)
@pytest.fixture
def compiled_finbot_capture_case(monkeypatch,compiled_finbot_scope_case,tmp_path):
    from types import SimpleNamespace
    from verifier.runtime import namespace_contracts,package_manifest_migration as migration
    from verifier.runtime.tier_zero_reasoning import integration
    rows,requirements,sources=compiled_finbot_scope_case
    by_id={row['object_id']:row for row in rows}
    retained_paths={ref['path'] for row in rows if row['object_id']!='vstd-harness' for ref in row['classification']['FINBOT']['evidence']}
    harness_paths={ref['path'] for row in rows if row['object_id']=='vstd-harness' for ref in row['classification']['FINBOT']['evidence']}
    assert len(retained_paths)==28 and len(harness_paths)==18
    retained={'review_digest':'sha256:'+'1'*64,'body':{'sources':[x for x in sources if x['path'] in retained_paths]}}
    harness={'review_digest':'sha256:'+'2'*64,'body':{'sources':[x for x in sources if x['path'] in harness_paths]}}
    keys={(ref['path'],row['object_id'],'obligations',aid) for row in rows for aid,answer in row['obligations'].items() for ref in answer['evidence']}
    for item in sources:
        path=tmp_path/item['path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'source')
    ledger=b'ledger'; before=b'fixture'; state={'live':before,'retained_projection':before,'harness_projection':before}
    selection=SimpleNamespace(authority={'sha256':carry._review_bytes_digest(ledger)},classification_decisions=[],
        obligation_decisions=[{'object_id':owner,'coordinate':aid,'decision':'REQUIRED'} for _,owner,_,aid in keys],ir_digest='sha256:'+'3'*64)
    monkeypatch.setattr(carry,'_read_review_regular',lambda *args,**kwargs:state['live'])
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:ledger if path=='reasons.vstd' else b'source')
    monkeypatch.setattr(carry,'capture_retained_finbot_references',lambda *args,**kwargs:deepcopy(retained))
    monkeypatch.setattr(carry,'capture_harness_finbot_references',lambda *args,**kwargs:deepcopy(harness))
    monkeypatch.setattr(carry,'retained_finbot_reference_document',lambda *args:(state['retained_projection'],{}))
    monkeypatch.setattr(carry,'harness_finbot_reference_document',lambda *args:(state['harness_projection'],{}))
    monkeypatch.setattr(carry,'_review_parts',lambda raw:({'namespace':{}},deepcopy(rows),{'pending':'fixture'}))
    monkeypatch.setattr(carry,'baseline_profile',lambda profile:{})
    monkeypatch.setattr(carry,'_recorded',lambda profile:set())
    monkeypatch.setattr(carry,'_unpack',lambda profile:[list(k) for k in sorted(keys)])
    monkeypatch.setattr(carry,'expected_associations',lambda rows:keys)
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda extensions:{})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda registry,kinds:deepcopy(requirements))
    monkeypatch.setattr(integration,'select_root_reasons',lambda root:selection)
    inventory={item['path']:item['source_sha256'] for item in sources}
    monkeypatch.setattr(migration,'_capture_source_inventory',lambda root:{'inventory':inventory,'unavailable':None})
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda a,b:{'status':'BOUND'})
    def compile_answers(root,selected,observed,registry):
        for owner,row in selected.items():row['obligations']=deepcopy(by_id[owner]['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',compile_answers)
    return tmp_path,before,state,selection


def test_capture_requires_both_existing_classification_reviews_to_be_current(compiled_finbot_capture_case):
    root,before,state,selection=compiled_finbot_capture_case
    observed=carry.capture_compiled_finbot_demands(root,before)
    assert len(observed['body']['answers'])==12 and len(observed['body']['sources'])==46
    assert observed['body']['financial_role']=='UNKNOWN'
    for key in ('retained_projection','harness_projection'):
        state[key]=b'changed'
        with pytest.raises(ValueError,match='CLASSIFICATION_NOT_CURRENT'):carry.capture_compiled_finbot_demands(root,before)
        state[key]=before


def test_capture_requires_ledger_required_without_forged_role(compiled_finbot_capture_case):
    root,before,state,selection=compiled_finbot_capture_case
    selection.obligation_decisions[0]['decision']='NOT_REQUIRED'
    with pytest.raises(ValueError,match='LEDGER_DEMAND_DIFFERS'):carry.capture_compiled_finbot_demands(root,before)
    selection.obligation_decisions[0]['decision']='REQUIRED'
    selection.classification_decisions.append({'object_id':'vstd-harness','object_kind':'FINBOT','decision':'APPLIES'})
    with pytest.raises(ValueError,match='LEDGER_DEMAND_DIFFERS'):carry.capture_compiled_finbot_demands(root,before)


def test_capture_accepts_only_exact_before_or_after(compiled_finbot_capture_case):
    root,before,state,selection=compiled_finbot_capture_case
    first=carry.capture_compiled_finbot_demands(root,before)
    state['live']=b'after'
    second=carry.capture_compiled_finbot_demands(root,before,allowed_after=b'after')
    assert second['before_digest']==carry._review_bytes_digest(before)
    assert second['review_digest']==first['review_digest'] and second['body']==first['body']
    state['live']=b'third'
    with pytest.raises(ValueError,match='LIVE_PREIMAGE_DIFFERS'):carry.capture_compiled_finbot_demands(root,before,allowed_after=b'after')


def test_transition_requires_fresh_digest_and_exact_after(monkeypatch):
    digest='sha256:'+'f'*64
    calls=[]
    def capture(root,before,*,allowed_after):
        calls.append((before,allowed_after));return {'review_digest':digest}
    monkeypatch.setattr(carry,'capture_compiled_finbot_demands',capture)
    monkeypatch.setattr(carry,'compiled_finbot_demands_document',lambda before,captured:(b'after',{}))
    carry.require_compiled_finbot_demand_transition(Path('.'),b'before',b'after',expected_review_digest=digest)
    assert calls==[(b'before',b'after')]
    with pytest.raises(ValueError,match='RECAPTURE_DIFFERS'):
        carry.require_compiled_finbot_demand_transition(Path('.'),b'before',b'after',expected_review_digest='sha256:'+'e'*64)
    with pytest.raises(ValueError,match='TRANSITION_DIFFERS'):
        carry.require_compiled_finbot_demand_transition(Path('.'),b'before',b'third',expected_review_digest=digest)


def test_registered_wrapper_reports_actual_partial_reduction(monkeypatch,tmp_path):
    from verifier.runtime import package_manifest_refresh as refresh
    plan={'before':b'before','after':b'after','before_digest':'before','after_digest':'after','pending_review_digest':'review'}
    seen=[]
    monkeypatch.setattr(refresh,'_inspect_pending_profile_operation',lambda root,*,operation:(seen.append(operation) or plan))
    monkeypatch.setattr(carry,'_review_parts',lambda raw:({},[],15 if raw==b'before' else 12))
    monkeypatch.setattr(carry,'inspect_profile',lambda profile,rows:{'pending_association_count':profile})
    result=refresh.review_compiled_finbot_demands(tmp_path)
    assert seen==[carry.COMPILED_FINBOT_DEMAND_OPERATION] and result['promoted_association_count']==3
    assert result['financial_role']=='UNKNOWN' and result['fulfillment']=='NOT_ESTABLISHED'
    plan['after']=b'before'
    assert refresh.review_compiled_finbot_demands(tmp_path)['promoted_association_count']==0


def test_registered_nonweakening_dispatches_fresh_transition(monkeypatch,tmp_path):
    from verifier.runtime import package_manifest_refresh as refresh
    seen=[]
    monkeypatch.setattr(carry,'require_compiled_finbot_demand_transition',lambda root,before,after,*,expected_review_digest:seen.append((root,before,after,expected_review_digest)))
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda document,*,root:None)
    plan={'root':tmp_path,'pending_profile_operation':carry.COMPILED_FINBOT_DEMAND_OPERATION,'pending_review_digest':'digest'}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert seen==[(tmp_path,b'before',b'after','digest')]


def test_outer_capture_refuses_link_added_between_owner_proofs(monkeypatch,compiled_finbot_capture_case):
    import os
    root,before,state,selection=compiled_finbot_capture_case
    original=carry.capture_harness_finbot_references
    target=root/'synthetic'/'vstd-hardware'/'0.py'
    alias=root/'outside-alias.py'
    def add_alias(*args,**kwargs):
        os.link(target,alias)
        return original(*args,**kwargs)
    monkeypatch.setattr(carry,'capture_harness_finbot_references',add_alias)
    with pytest.raises(ValueError,match='SOURCE_OR_LINK_MOVED'):
        carry.capture_compiled_finbot_demands(root,before)


@pytest.fixture
def tier_controller_source_context_case(monkeypatch):
    from types import SimpleNamespace
    owner = carry._TIER_CONTROLLER_SOURCE_OWNER
    path = carry._TIER_CONTROLLER_SOURCE_PATH
    applicable = ('MEASUREMENT', 'SENSOR', 'CONTROLLER', 'ACTUATOR', 'POLICY', 'PROTOCOL')
    fallback = ('ASSET', 'FINBOT', 'LEDGER', 'MARKET', 'ROBOT', 'TRANSACTION')
    evidence = [{'path': path, 'sha256': carry._TIER_CONTROLLER_SOURCE_PRIOR_RAW}]
    row = {'object_id': owner, 'kind': 'VERIFIER', 'operands': {},
           'surfaces': ['file:' + path], 'specializations': list(applicable),
           'classification': {}, 'obligations': {}}
    for kind in ('VERIFIER', *applicable):
        row['classification'][kind] = {'status': 'APPLIES', 'reason': 'source', 'evidence': deepcopy(evidence)}
    row['classification']['VERIFIER']['reason'] = 'old-rationale'
    for kind in fallback:
        row['classification'][kind] = {'status': 'UNRESOLVED', 'reason': 'unreviewed', 'evidence': []}
    for kind in (*applicable, *fallback):
        for number in range(3):
            row['obligations'][kind + '-' + str(number)] = {
                'reason': 'required' if kind in fallback else 'source',
                'declaration': {'answer': 'NOT_ESTABLISHED' if kind in fallback else 'bounded'},
                'evidence': deepcopy(evidence)}
    coordinates = {(path, owner, 'classifications' if field == 'classification' else field, name)
                   for field in ('classification', 'obligations') for name, answer in row[field].items()
                   if answer['evidence']}
    assert len(coordinates) == 43
    pending = {key for key in coordinates if key[2] == 'obligations' and key[3].split('-')[0] in fallback}
    recorded = coordinates - pending
    rows = [row]
    baseline = {'records': ['\t'.join((path, 'python-location-free-ast', carry._TIER_CONTROLLER_SOURCE_PRIOR_SEM, '0'))],
                'binding_sets': []}
    profile = {'pending': 'synthetic-pending'}
    document = {'namespace': {'objects': rows}}
    monkeypatch.setattr(carry, '_TIER_CONTROLLER_SOURCE_PRIOR_ROW', carry.value_digest(row))
    monkeypatch.setattr(carry, '_tier_controller_source_parts', lambda: (
        SimpleNamespace(consequence_boundary='bounded'), {'canonical_digest': 'current-profile'}, {}, None))
    monkeypatch.setattr(carry, '_asset_verifier_compact_reason', lambda *args:
                        'old-rationale' if args[-1] == carry._TIER_CONTROLLER_SOURCE_PRIOR_PROFILE else 'new-rationale')
    monkeypatch.setattr(carry, '_review_parts', lambda before: (deepcopy(document), deepcopy(rows), deepcopy(profile)))
    monkeypatch.setattr(carry, 'baseline_profile', lambda selected: deepcopy(baseline))
    monkeypatch.setattr(carry, '_unpack', lambda selected: [list(key) for key in sorted(pending)])
    monkeypatch.setattr(carry, '_recorded', lambda selected: recorded)
    monkeypatch.setattr(carry, 'expected_associations', lambda selected: coordinates)
    return row, rows, baseline, pending, recorded


def test_tier_controller_source_context_preserves_43_refs_and_18_pending(tier_controller_source_context_case):
    row, rows, baseline, pending, recorded = tier_controller_source_context_case
    context = carry._tier_controller_source_context(b'before')
    assert context['prior'] is True
    assert len(context['coordinates']) == 43 and len(pending) == 18 and len(recorded) == 25
    assert context['pending'] == pending and context['recorded'] == recorded
    assert context['candidate']['classification']['VERIFIER']['reason'] == 'new-rationale'
    for kind in ('FINBOT', 'TRANSACTION'):
        assert context['candidate']['classification'][kind] == row['classification'][kind]


@pytest.mark.parametrize('bad', ['reason', 'mixed-source', 'extra-ref', 'foreign-owner', 'missing-placement',
    'identity', 'kind', 'specialization', 'finance', 'third-source', 'premature-demand-record'], ids=str)
def test_tier_controller_source_context_refuses_unreviewed_change(tier_controller_source_context_case, bad):
    row, rows, baseline, pending, recorded = tier_controller_source_context_case
    if bad == 'reason': row['classification']['VERIFIER']['reason'] = 'invented rationale'
    elif bad == 'mixed-source': row['classification']['SENSOR']['evidence'][0]['sha256'] = carry._TIER_CONTROLLER_SOURCE_CURRENT_RAW
    elif bad == 'extra-ref': row['classification']['SENSOR']['evidence'].append(deepcopy(row['classification']['SENSOR']['evidence'][0]))
    elif bad == 'foreign-owner':
        rows.append({'object_id': 'foreign', 'classification': {'x': {'evidence': deepcopy(row['classification']['SENSOR']['evidence'])}}, 'obligations': {}})
    elif bad == 'missing-placement': pending.pop()
    elif bad == 'identity': baseline['records'][0] = baseline['records'][0].replace('python-location-free-ast', 'byte-exact')
    elif bad == 'kind': row['kind'] = 'CONTROLLER'
    elif bad == 'specialization': row['specializations'].append('FINBOT')
    elif bad == 'finance': row['classification']['FINBOT']['status'] = 'APPLIES'
    elif bad == 'third-source': row['classification']['SENSOR']['evidence'][0]['sha256'] = 'sha256:' + 'a' * 64
    elif bad == 'premature-demand-record': recorded.add(pending.pop())
    with pytest.raises(ValueError, match='TIER_CONTROLLER_SOURCE_'):
        carry._tier_controller_source_context(b'before')


def test_tier_controller_source_current_context_requires_current_rationale(tier_controller_source_context_case):
    row, rows, baseline, pending, recorded = tier_controller_source_context_case
    prior = carry._tier_controller_source_context(b'before')
    row.clear(); row.update(deepcopy(prior['candidate']))
    baseline['records'][0] = baseline['records'][0].replace(carry._TIER_CONTROLLER_SOURCE_PRIOR_SEM, carry._TIER_CONTROLLER_SOURCE_CURRENT_SEM)
    current = carry._tier_controller_source_context(b'after')
    assert current['prior'] is False and current['candidate'] == row
    assert current['pending'] == pending and current['recorded'] == recorded
    row['classification']['VERIFIER']['reason'] = 'old-rationale'
    with pytest.raises(ValueError, match='TIER_CONTROLLER_SOURCE_PRIOR_REASON_OR_ACTUATOR'):
        carry._tier_controller_source_context(b'after')


def test_tier_controller_source_current_retry_preserves_later_legitimate_placement(tier_controller_source_context_case):
    row, rows, baseline, pending, recorded = tier_controller_source_context_case
    prior = carry._tier_controller_source_context(b'before')
    row.clear(); row.update(deepcopy(prior['candidate']))
    baseline['records'][0] = baseline['records'][0].replace(carry._TIER_CONTROLLER_SOURCE_PRIOR_SEM, carry._TIER_CONTROLLER_SOURCE_CURRENT_SEM)
    recorded.update(pending)
    pending.clear()
    current = carry._tier_controller_source_context(b'after-later-review')
    assert current['prior'] is False and current['pending'] == set()
    assert len(current['recorded']) == 43 and current['candidate'] == row


@pytest.fixture
def tier_controller_source_proposal_case(monkeypatch, tier_controller_source_context_case):
    context = carry._tier_controller_source_context(b'before')
    digest = 'sha256:' + 'b' * 64
    body = {name: digest for name in ('source_census_digest', 'ledger_digest', 'reason_ir_digest',
        'registry_digest', 'repository_coordinate_digest', 'ownership_digest', 'review_source_digest', 'mechanism_digest')}
    body.update(schema_version=carry._TIER_CONTROLLER_SOURCE_SCHEMA,
        current_row_digest=carry.value_digest(context['candidate']),
        provider_sources={'runtime/provider.py': digest}, historical_equivalence='UNKNOWN', fulfillment='NOT_ESTABLISHED',
        answer_commitments=[{'scope': scope, 'answer_id': name,
             'digest': carry.value_digest(context['candidate']['classification' if scope == 'classifications' else scope][name])}
             for _, _, scope, name in sorted(context['coordinates'])])
    captured = {'body': body, 'before_digest': carry._review_bytes_digest(b'before'), 'review_digest': carry.value_digest(body)}
    monkeypatch.setattr(carry, '_harness_current_proof_bound', lambda value: None)
    monkeypatch.setattr(carry, '_tier_controller_source_context', lambda before: context)
    monkeypatch.setattr(carry, '_tier_controller_source_project', lambda selected: b'after')
    return context, captured


def test_tier_controller_source_proposal_is_current_noop(tier_controller_source_proposal_case):
    context, captured = tier_controller_source_proposal_case
    assert carry.tier_controller_source_review_document(b'before', captured) == b'after'
    context['prior'] = False
    assert carry.tier_controller_source_review_document(b'before', captured) == b'before'


@pytest.mark.parametrize('bad', ['before', 'answers', 'row', 'historical', 'fulfillment', 'extra', 'provider-path'], ids=str)
def test_tier_controller_source_resealed_capture_refuses_drift(tier_controller_source_proposal_case, bad):
    _, captured = tier_controller_source_proposal_case
    if bad == 'before': captured['before_digest'] = 'sha256:' + 'c' * 64
    elif bad == 'answers': captured['body']['answer_commitments'].pop()
    elif bad == 'row': captured['body']['current_row_digest'] = 'sha256:' + 'c' * 64
    elif bad == 'historical': captured['body']['historical_equivalence'] = 'PASS'
    elif bad == 'fulfillment': captured['body']['fulfillment'] = 'ESTABLISHED'
    elif bad == 'extra': captured['body']['unbound_authority'] = True
    elif bad == 'provider-path': captured['body']['provider_sources'] = {'../elsewhere.py': 'sha256:' + 'b' * 64}
    captured['review_digest'] = carry.value_digest(captured['body'])
    with pytest.raises(ValueError, match='TIER_CONTROLLER_SOURCE_'):
        carry.tier_controller_source_review_document(b'before', captured)


@pytest.mark.parametrize('bad', ['none', 'review', 'after'])
def test_tier_controller_source_transition_freshly_recaptures(monkeypatch, tmp_path, bad):
    calls = []
    def capture(root, before, *, allowed_after=None):
        calls.append((root, before, allowed_after))
        return {'review_digest': 'review'}
    monkeypatch.setattr(carry, 'capture_tier_controller_source_review', capture)
    monkeypatch.setattr(carry, 'tier_controller_source_review_document', lambda before, proof: b'after')
    after = b'forged' if bad == 'after' else b'after'
    expected = 'forged' if bad == 'review' else 'review'
    if bad == 'none':
        assert carry.require_tier_controller_source_transition(tmp_path, b'before', after, expected_review_digest=expected) is None
    else:
        with pytest.raises(ValueError, match='TIER_CONTROLLER_SOURCE_RECAPTURE' if bad == 'review' else 'TIER_CONTROLLER_SOURCE_AFTER_IMAGE'):
            carry.require_tier_controller_source_transition(tmp_path, b'before', after, expected_review_digest=expected)
    assert calls == [(tmp_path, b'before', after)]


from verifier.runtime import namespace_consequences as _package_finbot_nc


@pytest.fixture
def package_finbot_case(monkeypatch):
    digest=carry._review_bytes_digest(b'ledger');monkeypatch.setattr(carry,'PACKAGE_CURRENT_LEDGER',digest)
    sources=[{'path':'reasons.vstd','source_sha256':digest,'semantic_kind':'byte-exact','semantic_sha256':digest}]
    for i in range(49):
        h=carry._review_bytes_digest(b'source');sources.append({'path':'synthetic/'+str(i)+'.py','source_sha256':h,'semantic_kind':'python-location-free-ast','semantic_sha256':'sha256:'+'b'*64})
    refs=[{'path':x['path'],'sha256':x['source_sha256']} for x in sources]
    marker={'status':'APPLIES','reason':_package_finbot_nc.compiled_role_reason(carry.PACKAGE_CURRENT_OWNER,'FINBOT'),'evidence':refs}
    requirements=[{'id':aid,'kind':'FINBOT','declaration_fields':['agent','authority']} for aid in sorted(carry.COMPILED)]
    row={'object_id':carry.PACKAGE_CURRENT_OWNER,'kind':'OBJECT','classification':{'FINBOT':marker},'obligations':{}}
    for req in requirements:row['obligations'][req['id']]={'reason':'objects.vstd APPLIES; fulfillment NOT_ESTABLISHED.','evidence':[refs[0]],'declaration':{'agent':'NOT_ESTABLISHED','authority':'NOT_ESTABLISHED'}}
    return row,requirements,sources


def test_package_finbot_fixed_scope(package_finbot_case):
    row,req,sources=package_finbot_case;eligible,answers,marker=carry._package_compiled_finbot_scope([row],req,sources)
    assert len(eligible)==len(answers)==3 and all(x[:3]==('reasons.vstd',carry.PACKAGE_CURRENT_OWNER,'obligations') for x in eligible)
    assert marker==carry.value_digest(row['classification']['FINBOT'])

@pytest.mark.parametrize('bad',['missing-owner','duplicate-owner','marker-reason','marker-status','marker-evidence','duplicate-source',
    'bad-source-digest','wrong-semantic-kind','byte-exact-mismatch','ledger-digest','missing-answer','answer-reason',
    'answer-fields','claim-fulfilled','wrong-evidence','registry-id'],ids=str)
def test_package_finbot_scope_refuses_bad_evidence(package_finbot_case,bad):
    row,req,sources=package_finbot_case;rows=[row]
    if bad=='missing-owner':rows=[]
    elif bad=='duplicate-owner':rows.append(deepcopy(row))
    elif bad=='marker-reason':row['classification']['FINBOT']['reason']='forged'
    elif bad=='marker-status':row['classification']['FINBOT']['status']='DOES_NOT_APPLY'
    elif bad=='marker-evidence':row['classification']['FINBOT']['evidence'].pop()
    elif bad=='duplicate-source':sources[-1]=deepcopy(sources[0])
    elif bad=='bad-source-digest':sources[1]['source_sha256']='bad'
    elif bad=='wrong-semantic-kind':sources[1]['semantic_kind']='byte-exact'
    elif bad=='byte-exact-mismatch':sources[0]['semantic_sha256']='sha256:'+'c'*64
    elif bad=='ledger-digest':sources[0]['source_sha256']='sha256:'+'c'*64;sources[0]['semantic_sha256']='sha256:'+'c'*64
    elif bad=='missing-answer':row['obligations'].pop(next(iter(carry.COMPILED)))
    elif bad=='answer-reason':next(iter(row['obligations'].values()))['reason']='reasons.vstd:forged; fulfillment NOT_ESTABLISHED.'
    elif bad=='answer-fields':next(iter(row['obligations'].values()))['declaration'].pop('agent')
    elif bad=='claim-fulfilled':next(iter(row['obligations'].values()))['declaration']['authority']='YES'
    elif bad=='wrong-evidence':next(iter(row['obligations'].values()))['evidence']=[row['classification']['FINBOT']['evidence'][1]]
    elif bad=='registry-id':req[0]['id']='FINBOT-fake'
    with pytest.raises((ValueError,KeyError)):carry._package_compiled_finbot_scope(rows,req,sources)


def test_package_finbot_transition_rechecks_witness_and_exact_after(monkeypatch):
    digest='sha256:'+'f'*64;calls=[]
    def capture(root,before,*,prior_configuration,allowed_after):
        calls.append((before,prior_configuration,allowed_after));return {'review_digest':digest}
    monkeypatch.setattr(carry,'capture_package_compiled_finbot_demands',capture)
    monkeypatch.setattr(carry,'package_compiled_finbot_demands_document',lambda before,captured:(b'after',{}))
    carry.require_package_compiled_finbot_demand_transition(Path('.'),b'before',b'after',prior_configuration=b'witness',expected_review_digest=digest)
    assert calls==[(b'before',b'witness',b'after')]
    with pytest.raises(ValueError,match='RECAPTURE_DIFFERS'):
        carry.require_package_compiled_finbot_demand_transition(Path('.'),b'before',b'after',prior_configuration=b'witness',expected_review_digest='sha256:'+'e'*64)
    with pytest.raises(ValueError,match='TRANSITION_DIFFERS'):
        carry.require_package_compiled_finbot_demand_transition(Path('.'),b'before',b'third',prior_configuration=b'witness',expected_review_digest=digest)


def test_package_finbot_witness_is_required_in_inspection(monkeypatch,tmp_path):
    from verifier.runtime import package_manifest_refresh as refresh
    with pytest.raises(refresh.ManifestRefreshError,match='MANIFEST_REFRESH_PACKAGE_OWNER_WITNESS_INVALID'):
        refresh._inspect_pending_profile_operation(tmp_path,operation=carry.PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION,package_owner_prior_configuration=b'forged')


def test_package_finbot_registered_wrapper_counts_partial(monkeypatch,tmp_path):
    from verifier.runtime import package_manifest_refresh as refresh
    plan={'before':b'before','after':b'after','before_digest':'before','after_digest':'after','pending_review_digest':'review'};seen=[]
    def inspect(root,*,operation,package_owner_prior_configuration):seen.append((operation,package_owner_prior_configuration));return plan
    monkeypatch.setattr(refresh,'_inspect_pending_profile_operation',inspect)
    monkeypatch.setattr(carry,'_review_parts',lambda raw:({},[],8 if raw==b'before' else 6))
    monkeypatch.setattr(carry,'inspect_profile',lambda profile,rows:{'pending_association_count':profile})
    result=refresh.review_package_compiled_finbot_demands(tmp_path,prior_configuration=b'witness')
    assert seen==[(carry.PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION,b'witness')] and result['promoted_association_count']==2
    assert result['financial_role']=='UNKNOWN' and result['fulfillment']=='NOT_ESTABLISHED'
    plan['after']=b'before';assert refresh.review_package_compiled_finbot_demands(tmp_path,prior_configuration=b'witness')['promoted_association_count']==0
@pytest.fixture
def package_finbot_capture_case(monkeypatch,package_finbot_case,tmp_path):
    from types import SimpleNamespace
    from verifier.runtime import namespace_contracts,package_manifest_migration as migration
    from verifier.runtime.tier_zero_reasoning import integration
    row,requirements,sources=package_finbot_case
    for item in sources:
        path=tmp_path/item['path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b'ledger' if item['path']=='reasons.vstd' else b'source')
    keys={('reasons.vstd',carry.PACKAGE_CURRENT_OWNER,'obligations',req['id']) for req in requirements}
    baseline={'records':['\t'.join((x['path'],x['semantic_kind'],x['semantic_sha256'],'0')) for x in sources]}
    state={'live':b'before','classification':b'before','witnesses':[]}
    selection=SimpleNamespace(authority={'sha256':carry.PACKAGE_CURRENT_LEDGER},classification_decisions=[],
        obligation_decisions=[{'object_id':owner,'coordinate':aid,'decision':'REQUIRED'} for _,owner,_,aid in keys],ir_digest='sha256:'+'3'*64)
    monkeypatch.setattr(carry,'_read_review_regular',lambda *args,**kwargs:state['live'])
    monkeypatch.setattr(carry,'_read_review_source',lambda root,path:(root/path).read_bytes())
    def package(root,before,*,prior_configuration,allowed_after):
        state['witnesses'].append((prior_configuration,allowed_after))
        return {'review_digest':'sha256:'+'2'*64,'body':{'sources':deepcopy(sources)}}
    monkeypatch.setattr(carry,'capture_package_finbot_references',package)
    monkeypatch.setattr(carry,'package_finbot_reference_document',lambda *args:(state['classification'],{}))
    monkeypatch.setattr(carry,'_review_parts',lambda raw:({'namespace':{}},[deepcopy(row)],{'pending':'fixture'}))
    monkeypatch.setattr(carry,'baseline_profile',lambda profile:deepcopy(baseline))
    monkeypatch.setattr(carry,'_recorded',lambda profile:set())
    monkeypatch.setattr(carry,'_unpack',lambda profile:[list(x) for x in sorted(keys)])
    monkeypatch.setattr(carry,'expected_associations',lambda rows:keys)
    monkeypatch.setattr(namespace_contracts,'namespace_registry',lambda extensions:{})
    monkeypatch.setattr(namespace_contracts,'requirements_for',lambda registry,kinds:deepcopy(requirements))
    monkeypatch.setattr(integration,'select_root_reasons',lambda root:selection)
    inventory={item['path']:item['source_sha256'] for item in sources}
    monkeypatch.setattr(migration,'_capture_source_inventory',lambda root:{'inventory':inventory,'unavailable':None})
    monkeypatch.setattr(migration,'_bind_source_inventory',lambda a,b:{'status':'BOUND'})
    def compile_answers(root,selected,observed,registry):selected[carry.PACKAGE_CURRENT_OWNER]['obligations']=deepcopy(row['obligations'])
    monkeypatch.setattr(migration,'_apply_documented_obligation_bindings',compile_answers)
    return tmp_path,state,selection


def test_package_finbot_capture_requires_owner_noop_and_retains_witness(package_finbot_capture_case):
    root,state,selection=package_finbot_capture_case
    first=carry.capture_package_compiled_finbot_demands(root,b'before',prior_configuration=b'witness')
    assert len(first['body']['answers'])==3 and len(first['body']['sources'])==50 and state['witnesses']==[(b'witness',None)]
    state['live']=b'after'
    second=carry.capture_package_compiled_finbot_demands(root,b'before',prior_configuration=b'witness',allowed_after=b'after')
    assert first['body']==second['body'] and first['review_digest']==second['review_digest']
    state['live']=b'third'
    with pytest.raises(ValueError,match='LIVE_PREIMAGE_DIFFERS'):carry.capture_package_compiled_finbot_demands(root,b'before',prior_configuration=b'witness',allowed_after=b'after')
    state['live']=b'before';state['classification']=b'changed'
    with pytest.raises(ValueError,match='CLASSIFICATION_NOT_CURRENT'):carry.capture_package_compiled_finbot_demands(root,b'before',prior_configuration=b'witness')


def test_package_finbot_capture_rejects_ledger_changes(package_finbot_capture_case):
    root,state,selection=package_finbot_capture_case
    selection.obligation_decisions[0]['decision']='NOT_REQUIRED'
    with pytest.raises(ValueError,match='LEDGER_DEMAND_DIFFERS'):carry.capture_package_compiled_finbot_demands(root,b'before',prior_configuration=b'witness')
    selection.obligation_decisions[0]['decision']='REQUIRED';selection.classification_decisions.append({'object_id':carry.PACKAGE_CURRENT_OWNER,'object_kind':'FINBOT','decision':'APPLIES'})
    with pytest.raises(ValueError,match='LEDGER_DIFFERS'):carry.capture_package_compiled_finbot_demands(root,b'before',prior_configuration=b'witness')


def test_package_finbot_capture_rejects_new_link_between_owner_proofs(monkeypatch,package_finbot_capture_case):
    import os
    root,state,selection=package_finbot_capture_case;original=carry.capture_package_finbot_references
    def add_alias(*args,**kwargs):
        os.link(root/'synthetic'/'0.py',root/'outside-alias.py');return original(*args,**kwargs)
    monkeypatch.setattr(carry,'capture_package_finbot_references',add_alias)
    with pytest.raises(ValueError,match='SOURCE_OR_LINK_MOVED'):carry.capture_package_compiled_finbot_demands(root,b'before',prior_configuration=b'witness')


def test_package_finbot_durable_witness_is_bound_in_operation(monkeypatch):
    from verifier.runtime import package_manifest_refresh as refresh
    from verifier.runtime import tier_zero_profile
    raw=b'prior-configuration';monkeypatch.setattr(carry,'PACKAGE_PRIOR_CONFIG',carry._review_bytes_digest(raw))
    witness=refresh._package_owner_current_review_witness(raw)
    body={'pending_profile_operation':carry.PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION,'pending_review_proof':witness,
          'pending_review_proof_digest':tier_zero_profile.value_digest(witness)}
    refresh._require_statics_primary_operation_proof(body,code='TEST_WITNESS_INVALID')
    body['pending_review_proof_digest']='sha256:'+'0'*64
    with pytest.raises(refresh.ManifestRefreshError,match='TEST_WITNESS_INVALID'):
        refresh._require_statics_primary_operation_proof(body,code='TEST_WITNESS_INVALID')


def test_package_finbot_nonweakening_passes_saved_witness_to_fresh_capture(monkeypatch,tmp_path):
    from verifier.runtime import package_manifest_refresh as refresh
    seen=[];witness={'prior_configuration_utf8':'prior'}
    monkeypatch.setattr(refresh,'_require_statics_primary_operation_proof',lambda *args,**kwargs:None)
    monkeypatch.setattr(carry,'require_package_compiled_finbot_demand_transition',lambda root,before,after,*,prior_configuration,expected_review_digest:seen.append((root,before,after,prior_configuration,expected_review_digest)))
    monkeypatch.setattr(refresh,'_require_semantic_profile_coverage',lambda document,*,root:None)
    plan={'root':tmp_path,'pending_profile_operation':carry.PACKAGE_COMPILED_FINBOT_DEMAND_OPERATION,'pending_review_digest':'digest','pending_review_proof':witness}
    refresh._require_plan_non_weakening(plan,{}, {},before_bytes=b'before',after_bytes=b'after')
    assert seen==[(tmp_path,b'before',b'after',b'prior','digest')]


def test_fixture_member_public_capture_preserves_proof_shape(monkeypatch, tmp_path):
    proof = {"review_digest": "sha256:" + "1" * 64, "before_digest": "sha256:" + "2" * 64}
    calls = []
    def fresh(root, before):
        calls.append((root, before))
        return proof, b"twice-derived afterimage"
    monkeypatch.setattr(carry, "_capture_fixture_member_review_and_document", fresh)
    assert carry.capture_fixture_member_review(tmp_path, b"before") is proof
    assert calls == [(tmp_path, b"before")]


def test_fixture_member_transition_recaptures_each_boundary_without_third_projection(monkeypatch, tmp_path):
    digest = "sha256:" + "1" * 64
    calls = []
    def fresh(root, before):
        calls.append((root, before))
        return {"review_digest": digest}, b"after"
    def unnecessary_projection(*args, **kwargs):
        raise AssertionError("The already repeated afterimage must not be projected a third time")
    monkeypatch.setattr(carry, "_capture_fixture_member_review_and_document", fresh)
    monkeypatch.setattr(carry, "capture_fixture_member_review", lambda root, before: fresh(root, before)[0])
    monkeypatch.setattr(carry, "fixture_member_document", unnecessary_projection)
    for _ in range(2):
        carry.require_fixture_member_transition(tmp_path, b"before", b"after", expected_review_digest=digest)
    assert calls == [(tmp_path, b"before"), (tmp_path, b"before")]


@pytest.mark.parametrize("fault,code", [
    ("review", "FIXTURE_MEMBER_REVIEW_BINDING_DIFFERS"),
    ("after", "FIXTURE_MEMBER_TRANSITION_DIFFERS"),
    ("type", "FIXTURE_MEMBER_TRANSITION_DIFFERS"),
])
def test_fixture_member_paired_transition_retains_exact_refusals(monkeypatch, tmp_path, fault, code):
    digest = "sha256:" + "1" * 64
    calls = []
    def fresh(root, before):
        calls.append((root, before))
        return {"review_digest": digest}, b"after"
    monkeypatch.setattr(carry, "_capture_fixture_member_review_and_document", fresh)
    expected = "sha256:" + "2" * 64 if fault == "review" else digest
    after = b"different" if fault == "after" else (bytearray(b"after") if fault == "type" else b"after")
    with pytest.raises(ValueError, match=code):
        carry.require_fixture_member_transition(tmp_path, b"before", after, expected_review_digest=expected)
    assert calls == [(tmp_path, b"before")]


def test_fixture_member_public_projection_decodes_each_input_independently(monkeypatch):
    decoded = []
    projected = []
    def decode(raw):
        parts = ({"selected": raw}, [], {})
        decoded.append((raw, parts))
        return parts
    def project(raw, document, rows, profile, current, coordinate):
        assert (document, rows, profile) == decoded[-1][1]
        projected.append((raw, document, current, coordinate))
        return raw + b"-projected", {"status": "UNKNOWN"}
    monkeypatch.setattr(carry, "_review_parts", decode)
    monkeypatch.setattr(carry, "_fixture_member_project_from_parts", project)
    for raw in (b"first", b"second", b"first"):
        assert carry._fixture_member_project(raw, {}, "coordinate")[0] == raw + b"-projected"
    assert [row[0] for row in decoded] == [b"first", b"second", b"first"]
    assert len({id(row[1][0]) for row in decoded}) == 3
    assert len(projected) == 3


def test_fixture_member_public_projection_refuses_before_reusing_parts(monkeypatch):
    def reject(raw):
        raise ValueError("SOURCE_REVIEW_DOCUMENT_BOUND")
    def forbidden(*args):
        raise AssertionError("An unvalidated before document reached projection")
    monkeypatch.setattr(carry, "_review_parts", reject)
    monkeypatch.setattr(carry, "_fixture_member_project_from_parts", forbidden)
    with pytest.raises(ValueError, match="SOURCE_REVIEW_DOCUMENT_BOUND"):
        carry._fixture_member_project(b"malformed", {}, "coordinate")


def test_fixture_member_public_document_retains_its_validating_projection_route(monkeypatch):
    calls = []
    expected = (b"after", {"status": "UNKNOWN"})
    def checked(raw, proof, project):
        calls.append((raw, proof, project))
        return expected
    monkeypatch.setattr(carry, "_fixture_member_document_with_projection", checked)
    proof = {"untrusted": True}
    assert carry.fixture_member_document(b"before", proof) is expected
    assert calls == [(b"before", proof, carry._fixture_member_project)]


@pytest.mark.parametrize("change", ("none", "prior_row", "prior_update", "fresh_launch", "source_bytes"))
def test_registered_harness_source_refresh_carries_only_reviewed_row_and_update(tmp_path, monkeypatch, change):
    from verifier.runtime import package_manifest_migration as migration

    path = "worker.py"
    (tmp_path / path).write_bytes(b"after")
    prior = {"object_id": "vstd-harness", "kind": "HARNESS", "reason": "retained",
             "operands": {}, "payload": {"direct_launch_denominator": {"launches": ["before"]}}}
    evidence = {"path": migration.package_semantic_ownership._HARNESS_AST_SOURCE,
                "sha256": "sha256:a961769019bcd571977bfe9bac796fc1b6da07d08d856f59d8e01e0bee31553c"}
    prior["classification"] = {"LEDGER": {"status": "DOES_NOT_APPLY", "evidence": [evidence]}}
    prior["surfaces"] = ["file:worker.py"]
    successor = deepcopy(prior)
    successor["payload"]["direct_launch_denominator"] = {"launches": ["after"]}
    successor["surfaces"].append("python:worker.py:normalized")
    successor["classification"]["LEDGER"]["evidence"][0]["sha256"] = migration.package_semantic_ownership._HARNESS_AST_SOURCE_DIGEST
    monkeypatch.setattr(migration.package_semantic_ownership, "_review_current_harness_surfaces",
                        lambda root, selected: list(successor["surfaces"]))
    update = {"object_id": "vstd-harness", "reason": "retained evidence",
              "current_object_digest": migration.NamespaceObject.create(
                  prior["object_id"], "HARNESS", prior["payload"], {}).digest,
              "evidence": [{"path": path, "sha256": migration.bytes_digest(b"before")}]}
    expected_update = {**update, "current_object_digest": migration.NamespaceObject.create(
        successor["object_id"], "HARNESS", successor["payload"], {}).digest,
        "evidence": [{"path": path, "sha256": migration.bytes_digest(b"after")}]}
    monkeypatch.setattr(migration, "_RETAINED_HARNESS_LAUNCH_VIEWS", {
        "predecessor": (value_digest(prior), value_digest(update)),
        "successor": (value_digest(successor), value_digest(expected_update))})
    called = []
    def refresh(root, result, selected, **options):
        called.append(selected)
        assert root == tmp_path and selected is not result
        result["payload"]["direct_launch_denominator"] = {"launches": [
            "unreviewed" if change == "fresh_launch" else "after"]}
    monkeypatch.setattr(migration, "_refresh_harness_launch_denominator", refresh)
    if change == "prior_row":
        prior["reason"] = "current ownership"
    elif change == "prior_update":
        update["reason"] = "unreviewed evidence"
    elif change == "source_bytes":
        (tmp_path / path).write_bytes(b"different")
    unaffected = {"object_id": "untouched"}
    document = {"namespace": {"objects": [unaffected, prior]}, "representation_updates": [update]}
    original = deepcopy(document)
    if change in {"fresh_launch", "source_bytes"}:
        with pytest.raises(ValueError, match="RETAINED_HARNESS_REFRESH_DIFFERS"):
            migration._prepare_retained_harness_refresh(tmp_path, document)
    else:
        rewritten, selected = migration._prepare_retained_harness_refresh(tmp_path, document)
        if change == "none":
            assert selected and rewritten["namespace"]["objects"] == [unaffected, successor]
            assert rewritten["representation_updates"] == [expected_update]
            again, selected = migration._prepare_retained_harness_refresh(tmp_path, rewritten)
            assert selected and again is rewritten and len(called) == 2
        else:
            assert not selected and rewritten is document and not called
    assert document == original


def test_harness_current_surface_review_requires_exact_source_and_preserves_order(tmp_path):
    from verifier.runtime import package_semantic_ownership as ownership

    path = ownership._HARNESS_AST_SOURCE
    source = tmp_path / path
    source.parent.mkdir(parents=True)
    checked = Path(ownership.__file__).resolve().parents[3] / path
    source.write_bytes(checked.read_bytes())
    prior = list(ownership._HARNESS_REVIEWED_SURFACE_VECTOR)
    current = ownership._review_current_harness_surfaces(tmp_path, prior)
    assert len(prior) == 387 and len(current) == 389
    assert [surface for surface in current if surface in prior] == prior
    assert [surface for surface in current if surface not in prior] == [
        "python:" + path + ":location_free_python_ast_bytes",
        "python:" + path + ":location_free_python_ast_bytes.render",
    ]
    assert ownership._review_current_harness_surfaces(tmp_path, current) == current
    with pytest.raises(ValueError, match="HARNESS_CURRENT_APPLICABILITY_SURFACES_DIFFER"):
        ownership._review_current_harness_surfaces(tmp_path, [*prior, "unchecked"])
    source.write_bytes(source.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="HARNESS_CURRENT_APPLICABILITY_SURFACES_DIFFER"):
        ownership._review_current_harness_surfaces(tmp_path, prior)

@pytest.mark.parametrize("change", ["none", "missing", "reason", "fulfillment", "ledger_evidence", "finbot_marker", "finbot_evidence"])
def test_retained_harness_source_review_defers_only_reproducible_demand(tmp_path, monkeypatch, change):
    from types import SimpleNamespace
    from verifier.runtime import package_manifest_migration as migration
    from verifier.runtime.tier_zero_reasoning import integration

    owner, source = "vstd-harness", "harness.py"
    digest = migration.bytes_digest(b"bounded implementation")
    (tmp_path / source).write_bytes(b"bounded implementation")
    claim = {"object_id": owner, "object_kind": "LEDGER", "decision": "APPLIES", "reason_id": "ledger-demand"}
    selected = SimpleNamespace(classification_decisions=[claim], ir={"reasons": [
        {"id": "ledger-demand", "basis": [{"kind": "declared", "evidence": ["objects.vstd"]}],
         "about": [owner], "note": "Retain the obligations for source review."}]})
    monkeypatch.setattr(integration, "select_root_reasons", lambda root: selected)
    observed = {"surfaces": [{"surface_id": "file:" + source, "path": source}],
                "census": {"files": [{"path": source, "sha256": digest}]}}
    registry = migration.namespace_contracts.namespace_registry()
    marker = {"status": "APPLIES", "reason": migration._consequence_retention_reason(owner, "FINBOT"),
              "evidence": [{"path": source, "sha256": digest}]}
    row = {"object_id": owner, "kind": "HARNESS", "surfaces": ["file:" + source], "specializations": ["FINBOT"],
           "classification": {"FINBOT": marker, "LEDGER": {"status": "DOES_NOT_APPLY"}}, "obligations": {}}
    migration._apply_documented_obligation_bindings(tmp_path, {owner: row}, observed, registry)
    name = "LEDGER-0.1-authoritative-history"
    if change == "missing":
        del row["obligations"][name]
    elif change == "reason":
        row["obligations"][name]["reason"] = "reasons.vstd:another-demand; fulfillment NOT_ESTABLISHED."
    elif change == "fulfillment":
        row["obligations"][name]["declaration"]["history"] = "PASS"
    elif change == "ledger_evidence":
        row["obligations"][name]["evidence"][0]["sha256"] = migration.bytes_digest(b"other")
    elif change == "finbot_marker":
        marker["reason"] = "Independent financial agency."
    elif change == "finbot_evidence":
        marker["evidence"][0]["sha256"] = migration.bytes_digest(b"another")
    if change != "none":
        with pytest.raises(ValueError, match="RETAINED_HARNESS_(DOCUMENTED_BINDING|FINBOT_MARKER|FINBOT_REPLAY)_DIFFERS"):
            migration._retained_harness_namespace_review_input(tmp_path, row, observed, registry)
        return
    original = deepcopy(row)
    for _ in range(2):
        projected = migration._retained_harness_namespace_review_input(tmp_path, row, observed, registry)
        assert projected["obligations"] == {} and projected["specializations"] == []
        assert projected["classification"] == {"LEDGER": {"status": "DOES_NOT_APPLY"}}
        migration._apply_required_consequence_kinds({owner: projected}, {owner: row}, observed, registry, {})
        migration._apply_documented_obligation_bindings(tmp_path, {owner: projected}, observed, registry)
        assert projected == original
        row = projected

def test_recorded_graph_profile_requires_current_source_and_complete_review(tmp_path: Path) -> None:
    from verifier.runtime import package_manifest_refresh as refresh

    path = tmp_path / "observed.py"
    path.write_bytes(b"value = 1\n")
    source = {"path": path.name, "sha256": migration.bytes_digest(path.read_bytes())}
    owner = "vstd-package-graph"
    row = {
        "object_id": owner, "payload": {"padding": "x" * (1024 * 1024 - 3000)},
        "classification": {
            f"ROLE-{number:03}": {"status": "APPLIES", "reason": "Declared by the selected fixture.",
                                 "evidence": [dict(source)]} for number in range(400)
        },
        "obligations": {},
    }
    row["payload"]["source_semantic_profile"] = migration.source_semantic_profile(tmp_path, {owner: row})
    before = {"namespace": {"objects": [row]}}
    prior = row["payload"]["source_semantic_profile"]
    assert prior["schema_version"] == migration.pending_carry.COMPLETE_SCHEMA
    path.write_bytes(b"value = 2\n")
    after = deepcopy(before)
    final = after["namespace"]["objects"][0]
    digest = migration.bytes_digest(path.read_bytes())
    for cell in final["classification"].values():
        cell.update(reason="Reviewed the changed source.", evidence=[{"path": path.name, "sha256": digest}])
    final["payload"]["source_semantic_profile"] = migration.source_semantic_profile(tmp_path, {owner: final})
    deltas = refresh._source_semantic_deltas(tmp_path, migration.pending_carry.baseline_profile(prior))
    assert len(deltas) == 1
    files = {path.name: digest}
    migration._qualify_protected_graph_semantic_profile(tmp_path, before, after, files, deltas)
    with pytest.raises(ValueError, match="PROFILE_SOURCE_REVIEW_DIFFERS"):
        migration._qualify_protected_graph_semantic_profile(tmp_path, before, after, files, [])
    with pytest.raises(ValueError, match="PROFILE_EVIDENCE_DIFFERS"):
        migration._qualify_protected_graph_semantic_profile(tmp_path, before, after, {path.name: source["sha256"]}, deltas)
    final["payload"]["source_semantic_profile"] = prior
    with pytest.raises(ValueError, match="PROFILE_SOURCE_DIFFERS"):
        migration._qualify_protected_graph_semantic_profile(tmp_path, before, after, files, deltas)


_POLICY_ROUTE_LAUNCH_VIEW = (
    "sha256:1f94697f12e1ea5b819cb446cb4c4cab73f3a8dda01e44111e9a3b11c2d499a5",
    "sha256:120a41ec3fdb3cf14e7f658631a79b84160c9843b0b2840f5922192f2e0ffea0",
)


def _historical_scanner_readoption_pair(selected):
    """Recover the scanner-only projection. Never give historical authority to the live row."""
    row, update = deepcopy(selected)
    pair = (value_digest(row), value_digest(update))
    historical = migration._RETAINED_HARNESS_LAUNCH_VIEWS["successor"]
    if pair == historical:
        return row, update
    if pair == migration._MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_VIEW:
        # Recover the two exact source selections before the fixture ledger pilot.
        worker_path = "src/verifier/runtime/manifest_write_worker.py"
        fixture_path = migration._WINDOWS_FIXTURE_SOURCE_PATH
        launches = row["payload"]["direct_launch_denominator"]["launches"]
        worker, = (item for item in launches if item["path"] == worker_path)
        worker.update(
            line=47,
            source_sha256="sha256:f35b0af2432af8ce488b9e21f294269c1e1013765ef2be0f292f152ca48e69ff",
            source_ast_sha256="sha256:58898ef0065ca5f9bdda4b1406acf1bc77f891125379c512cf520496013f1332",
        )
        fixture, = (item for item in launches if item["path"] == fixture_path)
        fixture.update(
            line=389,
            source_sha256="sha256:29ef63e09a9650eef1766e4ba0d61b6db83d44824c3eafdd52596cf66cd12e17",
            source_ast_sha256="sha256:0f57c7f82e17464beea70dab0f8b7bef3e95731a44155628a77675d6d2dacdde",
        )
        ref, = (item for item in update["evidence"] if item["path"] == worker_path)
        ref["sha256"] = worker["source_sha256"]
        update["current_object_digest"] = migration.NamespaceObject.create(
            row["object_id"], row["kind"], row["payload"], row["operands"],
        ).digest
        pair = tuple(map(value_digest, (row, update)))
        assert pair == migration._FIXTURE_LEDGER_LAUNCH_VIEW
    if pair == migration._FIXTURE_LEDGER_LAUNCH_VIEW:
        launch, = (item for item in row["payload"]["direct_launch_denominator"]["launches"]
                   if item["path"] == migration._WINDOWS_FIXTURE_SOURCE_PATH)
        launch.update(
            line=322, source_sha256=migration._WINDOWS_FIXTURE_SOURCE_DIGEST,
            source_ast_sha256="sha256:2218b482bc5ef41122d68684f566968ad090d1641da7c18b8f48b82920d47299",
        )
        update["current_object_digest"] = migration.NamespaceObject.create(
            row["object_id"], row["kind"], row["payload"], row["operands"],
        ).digest
        pair = tuple(map(value_digest, (row, update)))
        assert pair == _POLICY_ROUTE_LAUNCH_VIEW
    if pair == _POLICY_ROUTE_LAUNCH_VIEW:
        policy_path = "src/verifier/runtime/policy_enforcement_execution.py"
        launches = row["payload"]["direct_launch_denominator"]["launches"]
        launch, = (item for item in launches if item["path"] == policy_path)
        launch["source_sha256"] = "sha256:f868d74e9c353b8a2c4b469cc0b79b72d2ab9d2439e97646890954be93a80e92"
        launch["source_ast_sha256"] = "sha256:a7652b7c001045066923e4fbcdc401db04bd481473ef729efe04f1dd5ad1c4ef"
        update["current_object_digest"] = "sha256:158361ce43514e64ff6eeafefa48cbb01f63954fd8ddb565f6abe5e2799755a9"
        pair = (value_digest(row), value_digest(update))
        assert pair == migration._WORKER_LIVENESS_LAUNCH_VIEW
    assert pair in (migration._WINDOWS_FIXTURE_LAUNCH_VIEW, migration._WORKER_LIVENESS_LAUNCH_VIEW)
    launches = row["payload"]["direct_launch_denominator"]["launches"]
    if pair == migration._WORKER_LIVENESS_LAUNCH_VIEW:
        # The worker source changed after the Windows fixture transition.
        worker, = (item for item in launches if item['launch_id'] == 'src/verifier/runtime/worker_protocol_worker.py|scope=<module>.<locals>.observe.<locals>.capture|callee=subprocess.run|ordinal=1')
        worker["source_sha256"] = 'sha256:154719a4101f545ab71cb4ca0424ad2fcf05c3e00664469d72eb8ef1df9efd3d'
        worker["source_ast_sha256"] = 'sha256:8109b1c465a3ec86190a31f5403039b642e78a1e45e55513dbff4479dbf8abc6'
        ref, = (item for item in update["evidence"] if item["path"] == 'src/verifier/runtime/worker_protocol_worker.py')
        ref["sha256"] = 'sha256:154719a4101f545ab71cb4ca0424ad2fcf05c3e00664469d72eb8ef1df9efd3d'
    fixture, = (item for item in launches if item['launch_id'] == 'src/verifier/runtime/fixture_recovery_inputs.py|scope=<module>.<locals>.stage.<locals>.git|callee=subprocess.run|ordinal=1')
    fixture["line"] = 316
    fixture["source_sha256"] = 'sha256:e87876b3cfe3d0c68f64cd5b67a87ea92f23dbb7f750bd0eca3dd51fdb123f4f'
    fixture["source_ast_sha256"] = 'sha256:f635ba59330ad646326e5e74bc572d99ec5eb9632ebc1c2b58f4a2fbc3cffcb9'
    update["current_object_digest"] = 'sha256:ea70322514faf813923669800412b27fa856938ce4bac5daac44c3280d2868a5'
    assert (value_digest(row), value_digest(update)) == historical
    return row, update


def test_historical_scanner_fixture_accepts_exact_worker_successor_and_refuses_substitutions():
    from verifier.runtime import namespace_manifest

    _, raw = namespace_manifest.read_manifest(ROOT / "objects.vstd")
    opening = migration.expand_compact_document(raw)
    rolled, selected = migration._prepare_retained_harness_refresh(ROOT, opening)
    assert selected
    pair = migration._selected_retained_harness(rolled)
    exact_view = tuple(map(value_digest, pair))
    assert exact_view in (
        _POLICY_ROUTE_LAUNCH_VIEW,
        migration._FIXTURE_LEDGER_LAUNCH_VIEW,
        migration._MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_VIEW,
    )
    historical = _historical_scanner_readoption_pair(pair)
    assert tuple(map(value_digest, historical)) == migration._RETAINED_HARNESS_LAUNCH_VIEWS["successor"]
    assert tuple(map(value_digest, pair)) == exact_view
    changed_row, changed_update = deepcopy(pair)
    changed_update["reason"] += " (unreviewed)"
    with pytest.raises(AssertionError):
        _historical_scanner_readoption_pair((changed_row, changed_update))
    changed_row, changed_update = deepcopy(pair)
    launch, = (item for item in changed_row["payload"]["direct_launch_denominator"]["launches"]
               if item["path"] == migration._WINDOWS_FIXTURE_SOURCE_PATH)
    launch["source_sha256"] = "sha256:" + "0" * 64
    with pytest.raises(AssertionError):
        _historical_scanner_readoption_pair((changed_row, changed_update))
    with pytest.raises(AssertionError):
        _harness925_reviewed_source((ROOT / carry._HARNESS_CURRENT_PATH).read_bytes() + b"\n")


def test_retained_harness_readoption_requires_exact_source_scope_and_replay() -> None:
    from verifier.runtime import namespace_manifest
    from verifier.runtime import package_semantic_ownership as ownership

    root = Path(__file__).resolve().parents[1]
    _, raw = namespace_manifest.read_manifest(root / "objects.vstd")
    document = migration.expand_compact_document(raw)
    protected, _ = _historical_scanner_readoption_pair(migration._selected_retained_harness(document))
    source = ownership._HARNESS_AST_SOURCE
    owner = protected["object_id"]
    current_source = {"path": source, "sha256": ownership._HARNESS_AST_SOURCE_DIGEST}
    affected = sorted(kind for kind, cell in protected["classification"].items()
                      if current_source in cell["evidence"])
    rows = {owner: deepcopy(protected)}
    deltas = [{"object_id": owner, "path": source, "reason": "SOURCE_SEMANTICS_CHANGED",
               "classifications": affected, "obligations": []}]
    gaps = migration._reopen_rows(rows, deltas, {owner: protected})
    files = {path: migration.bytes_digest((root / path).read_bytes())
             for path in ownership._reviewed_harness_spec().owned_paths}
    reopened = deepcopy(rows)
    reopen_gaps = deepcopy(gaps)
    migration._readopt_reviewed_harness_sources(root, rows, files, gaps, protected)
    assert gaps[0]["classifications"] == ["FINBOT"]
    assert len(gaps[0]["readopted_classifications"]) == 26
    assert gaps[0]["readopted_classifications"] == sorted(set(affected) - {"FINBOT"})
    assert rows[owner]["classification"]["FINBOT"] == reopened[owner]["classification"]["FINBOT"]
    migration._compact_compiled_classification_reasons(rows)
    for kind in gaps[0]["readopted_classifications"]:
        assert rows[owner]["classification"][kind] == protected["classification"][kind]
    assert rows[owner]["obligations"] == protected["obligations"]

    with pytest.raises(ValueError, match="SOURCE_REVIEW_SCOPE_DIFFERS"):
        migration._readopt_reviewed_harness_sources(root, reopened, {**files, source: "substituted"}, reopen_gaps, protected)
    with pytest.raises(ValueError, match="SOURCE_REVIEW_SCOPE_DIFFERS"):
        migration._readopt_reviewed_harness_sources(
            root, reopened, files, reopen_gaps + [{**reopen_gaps[0], "path": "other.py"}], protected)
    altered = deepcopy(reopened)
    altered[owner]["classification"]["ACTOR"]["reason"] = "Unrelated unresolved cell"
    with pytest.raises(ValueError, match="REOPENED_CELL_DIFFERS"):
        migration._readopt_reviewed_harness_sources(root, altered, files, reopen_gaps, protected)
    substituted = deepcopy(protected)
    substituted["classification"]["LEDGER"]["reason"] = "Substituted source refutation"
    with pytest.raises(ValueError, match="SOURCE_REVIEW_SCOPE_DIFFERS"):
        migration._readopt_reviewed_harness_sources(root, reopened, files, reopen_gaps, substituted)


def test_invocation_ledger_primary_readoption_is_scoped_and_source_bound() -> None:
    from verifier.runtime import package_namespace_review

    root = Path(__file__).resolve().parents[1]
    owner = "vstd-invocation-ledger"
    kind = "LEDGER"
    review = package_namespace_review._REVIEWS[owner]
    refs = package_namespace_review._source_evidence(root, review.owned_paths, object_id=owner)
    files = {ref["path"]: ref["sha256"] for ref in refs}
    old = package_namespace_review._explicit_decision(review, kind, {ref["path"]: ref for ref in refs})
    historical = {
        "src/verifier/runtime/local_ledger_controls.py":
            "sha256:7280209c64065042f0f0490aa93c37c1aa39799073313310e65879f197e3af8b",
        "src/verifier/runtime/local_ledger_execution.py":
            "sha256:22589fde59fab65bc7519385f485985bd41d101f8b17d3bd99555d0b75f04ad0",
        "src/verifier/runtime/polish_invocation_ledger.py":
            "sha256:ad8d62ff47d8d4d92277fe2fba353bbbf82f088848dda07bc2202b5fdffadd3d",
    }
    history_path = "src/verifier/runtime/local_ledger_history.py"
    worker_path = "src/verifier/runtime/local_ledger_worker.py"
    current = deepcopy(old)
    old["evidence"] = [ref for ref in old["evidence"] if ref["path"] != history_path]
    for ref in old["evidence"]:
        if ref["path"] == worker_path:
            ref["sha256"] = "sha256:acc77fa227ba4f4f5c0a50bbb3cde936907f53a3890356aece472b8e87802045"
        else:
            ref["sha256"] = historical.get(ref["path"], ref["sha256"])
    assert migration.value_digest(old) == migration._REVIEWED_PRIMARY_TRANSITIONS[owner][1]
    previous = {owner: {"object_id": owner, "kind": kind,
                        "surfaces": ["file:" + ref["path"] for ref in old["evidence"]],
                        "classification": {kind: old}, "obligations": {}}}
    rows = deepcopy(previous)
    rows[owner]["surfaces"].append("file:" + history_path)
    deltas = [{"path": path, "object_id": owner, "classifications": [kind],
               "obligations": ["LEDGER-0.1-authoritative-history"]} for path in historical]
    gaps = migration._reopen_rows(rows, deltas, previous)
    before = deepcopy((rows, gaps))
    with pytest.raises(ValueError, match="PACKAGE_MIGRATION_PRIMARY_SOURCE_DELTA_DIFFERS:" + owner):
        migration._readopt_reviewed_primaries(root, rows, previous, files, gaps)
    assert (rows, gaps) == before

    # The six-source owner is selected by its current namespace review.
    row = {**rows[owner], "classification": {}, "obligations": {}}
    selected = migration._canonical_review_selection(
        root, row, files, package_namespace_review, kind, "LEDGER_TEST", refresh_reviewed=True)
    assert selected["decision"] == current
    assert len(current["evidence"]) == 6 and current["status"] == "APPLIES"
    for path in (worker_path, history_path):
        changed = {**files, path: "sha256:" + "0" * 64}
        with pytest.raises(ValueError, match="LEDGER_TEST_SOURCE_DIFFERS"):
            migration._canonical_review_selection(
                root, row, changed, package_namespace_review, kind, "LEDGER_TEST", refresh_reviewed=True)


def test_registered_transaction_metadata_and_policy_primaries_replay_as_one_batch() -> None:
    from verifier.runtime import namespace_manifest

    root = Path(__file__).resolve().parents[1]
    document = migration.expand_compact_document(namespace_manifest.read_manifest(root / "objects.vstd")[1])
    rows = {row["object_id"]: row for row in document["namespace"]["objects"]}
    historical = {
        "vstd-finite-record-issuance": {
            "src/verifier/runtime/finite_record_issuance.py":
                "sha256:c39d78c7795848a622c00f2715e9a5cb37d8bfa4edcb1e4dc64d7cc711add9a5"},
        "vstd-transaction-execution-coordinator": {
            "src/verifier/runtime/transaction_execution.py":
                "sha256:abcddfd6a14c05120982137b501a39bc6a32777850d055a4eb7b23940d06c62c"},
        "vstd-generated-distribution-metadata": {
            "src/verifier_standard.egg-info/SOURCES.txt":
                "sha256:d8ee3c62b43328e520376b08eb42053bfb79094038eaf504a676a9120f5c6a5c"},
        "vstd-package-semantic-ownership-policy": {
            "src/verifier/runtime/package_semantic_ownership.py":
                "sha256:a717271b5545738740bf39d9e6c28a52dfaead566b777ee4da143d814716bee5"},
    }
    previous = dict(rows)
    deltas = []
    for owner, sources in historical.items():
        kind = rows[owner]["kind"]
        previous[owner] = deepcopy(rows[owner])
        for ref in previous[owner]["classification"][kind]["evidence"]:
            ref["sha256"] = sources.get(ref["path"], ref["sha256"])
        rows[owner] = deepcopy(previous[owner])
        deltas.extend({"path": path, "object_id": owner, "classifications": [kind], "obligations": []}
                      for path in sources)
    gaps = migration._reopen_rows(rows, deltas, previous)
    files = migration._capture_source_inventory(root)["inventory"]
    originals = {owner: deepcopy(rows[owner]) for owner in historical}
    initial_gaps = deepcopy(gaps)
    tampered = {**files, "src/verifier/runtime/package_semantic_ownership.py": "sha256:" + "0" * 64}
    with pytest.raises(ValueError, match="PACKAGE_MIGRATION_PRIMARY_SOURCE_SCOPE_DIFFERS"):
        migration._readopt_reviewed_primaries(root, rows, previous, tampered, gaps)
    assert initial_gaps == gaps and originals == {owner: rows[owner] for owner in historical}
    migration._readopt_reviewed_primaries(root, rows, previous, files, gaps)
    for owner in historical:
        kind, _, successor, _ = migration._REVIEWED_PRIMARY_TRANSITIONS[owner]
        if owner == "vstd-package-semantic-ownership-policy":
            assert migration.value_digest(previous[owner]["classification"][kind]) == (
                "sha256:29688c302a893bab08b6d5664e062a4fd4c29092b2a44eb08bbcc239fdb5179f")
            successor = "sha256:ef70e6d3e805a63569715dad9864bd83efd20070c388aa583000b10a4684665c"
        cell = rows[owner]["classification"][kind]
        assert cell["status"] == "APPLIES" and migration.value_digest(cell) == successor
        originals[owner]["classification"][kind] = cell
        assert originals[owner] == rows[owner]
    assert all(not gap["classifications"] and gap["readopted_classifications"] == [rows[gap["object_id"]]["kind"]]
               and not gap["obligations"] for gap in gaps)
