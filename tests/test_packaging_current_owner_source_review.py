"""Current24 packaging owner review: portable native regression preparation.

Golden prior22 owner and ledger are independent inputs. New dependencies stay
pending; all classification decisions and conservative demands stay unchanged.
Only fixture census/Git/source-coordinate transport is adapted. This fixture
does not replace full-estate qualification and grants no semantic PASS.
"""
from __future__ import annotations

import base64
from copy import deepcopy
import hashlib
import inspect
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zlib

import pytest

from verifier.runtime import namespace_manifest
from verifier.runtime import package_manifest_migration as migration
from verifier.runtime import package_manifest_refresh as refresh
from verifier.runtime import package_source_profile_carry as carry

OWNER = "vstd-test-packaging-compatibility-regressions"
SOURCE = "tests/test_mandatory_test_dependencies.py"
OLD = "sha256:9f4fde78c2c256d4079d88c172a3127374baf17f70f09b8bd337a29c3830d545"
NEW = "sha256:41ac2e4abcfcb3e00bd2cba371f8ba43626b3c8604f41a56c077b5b4433f2e72"
REGISTRY = "fe535de4c777545b425f03b472b713807917a70378dcb7f27854515972b2f364"
LEDGER = "331b91c04ed942df8333eb264bf1eb6884065ad53c218f10a5d7c88438dffa57"
HISTORICAL_LEDGER_BYTES = 30135390
DEMANDS = {tuple(key) for key in [['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ASSET-0.1-identity-and-quantity'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ASSET-0.2-issuance-and-redemption'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ASSET-0.3-custody-and-encumbrance'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'FINBOT-0.1-agent-and-financial-authority'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'FINBOT-0.2-financial-exposure-and-dependencies'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'FINBOT-0.3-decisions-effects-and-recovery'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'LEDGER-0.1-authoritative-history'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'LEDGER-0.2-accounting-invariants'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'LEDGER-0.3-correction-and-recovery'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'MARKET-0.1-orders-and-access'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'MARKET-0.2-matching-and-allocation'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'MARKET-0.3-settlement-and-disruption'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ROBOT-0.1-agent-to-actuator-binding'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ROBOT-0.2-physical-reach-and-observation'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ROBOT-0.3-consequences-and-intervention']]}



def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/packaging_current_owner_review"
SENTINEL_PATH = "tests/fixtures/packaging-unrelated.txt"
SENTINEL_OWNER = "fixture-unrelated-data"
SENTINEL_BYTES = b"Unrelated fixture dependency; no verification authority.\n"
SENTINEL_KEY = (SENTINEL_PATH, SENTINEL_OWNER, "classifications", "DATA")

# Exact earlier test sources retained for the packaging ownership review.
# The original provenance checks each decompressed source independently.
_HISTORICAL_SOURCE_BYTES = 54118


def _value_digest(value: object) -> str:
    return "sha256:" + _sha(_canonical(value))


@pytest.fixture(scope="session")
def portable_inputs(historical_source_review_ledger):
    """Load the exact historical ownership review and source inputs."""
    assert Path(carry.__file__).resolve() == ROOT / "src/verifier/runtime/package_source_profile_carry.py"
    proof = json.loads((FIXTURE / "provenance.json").read_bytes())
    assert proof["schema_version"] == "verifier-packaging-owner-review-fixture-provenance-1"
    assert proof["source_registry_sha256"] == REGISTRY
    raw = (FIXTURE / "before-owner.json").read_bytes()
    assert _sha(raw) == proof["fixture_sha256"]
    fixture = json.loads(raw)
    assert fixture["schema_version"] == "verifier-packaging-current24-bounded-fixture-1"
    assert fixture["owner"]["object_id"] == OWNER
    assert _value_digest(fixture["owner"]) == proof["prior_normalized_owner_digest"]
    assert len(proof["current_sources"]) == 24 and len(fixture["retained_path_identities"]) == 22
    from importlib.resources import files
    resource = files("verifier").joinpath("profiles", "packaging-current-owner-fixture-inputs-1.json")
    with resource.open("rb") as stream:
        wire = stream.read(17_001)
    assert len(wire) <= 17_000 and _sha(wire) == "12d228db873d9106729e24dd58530215bd4a9c07a75d3930417134eb86c9f929"
    archive = json.loads(wire)["archive_base85"].encode("ascii")
    assert len(archive) == 16_542 and _sha(archive) == "826a9a2e5e8239adff878f6ff3d68cbcf6194ae97c3cc06fdd5076e8841a99b5"
    decoder = zlib.decompressobj()
    source_bytes = decoder.decompress(base64.b85decode(archive), _HISTORICAL_SOURCE_BYTES + 1)
    assert decoder.eof and not decoder.unused_data and len(source_bytes) == _HISTORICAL_SOURCE_BYTES
    source_snapshot = json.loads(source_bytes)
    assert set(source_snapshot) == {'tests/test_mandatory_test_dependencies.py', 'tests/test_native_generator_optional_backend.py', 'tests/test_optional_dependency_collection.py', 'tests/test_pr_source_grounding.py', 'tests/test_vstd3_schema.py'}
    assert set(source_snapshot) <= set(proof["current_sources"])
    sources = {}
    for relative, digest in proof["current_sources"].items():
        assert relative.startswith("tests/") and ".." not in Path(relative).parts
        if relative in source_snapshot:
            sources[relative] = source_snapshot[relative].encode("utf-8")
        else:
            sources[relative] = (ROOT / relative).read_bytes()
        assert _sha(sources[relative]) == digest, relative
    assert "sha256:" + _sha(sources[SOURCE]) == NEW
    reasons = historical_source_review_ledger
    assert _sha(reasons) == proof["sole_repository_reasons_sha256"] == LEDGER
    return fixture, sources, reasons


def _build_selected(root: Path, fixture: dict) -> bytes:
    """Small native selected package, with independently retained owner answers."""
    from verifier.core.namespace import NamespaceObject
    from verifier.runtime import namespace_contracts, package_manifest, tier_zero_manifest
    from verifier.runtime.tier_zero_profile import installed_tier_zero_profile

    owner = deepcopy(fixture["owner"])
    assert owner["object_id"] == OWNER and owner["operands"] == {}
    assert set(fixture["retained_path_identities"]) == {surface[5:] for surface in owner["surfaces"] if surface.startswith("file:")}
    assert len(fixture["retained_path_identities"]) == 22
    profile = installed_tier_zero_profile()
    retained = {
        "schema_version": tier_zero_manifest.MANIFEST_SCHEMA,
        "profile_id": profile["profile_id"], "profile_digest": profile["profile_digest"],
        "repository": {"remote": "https://github.com/TimeLordRaps/verifier.git", "revision": "1" * 40, "source_root": "."},
        "objects": tier_zero_manifest.installed_object_declarations(),
        "obligation_denominator": tier_zero_manifest.installed_obligation_denominator(),
        "surface_rules": [{"category": category,
            "disposition": "EXCLUDED" if category == "unresolved_surface" else "OWNED",
            "owner_object_id": None if category == "unresolved_surface" else "verifier-core-self",
            "reason": "Synthetic source category."}
            for category in refresh.self_polish_estate.REQUIRED_CATEGORIES],
        "obligation_reason_provider": {"selection_status": "SELECTED", "path": "reasons.vstd",
            "sha256": "sha256:" + _sha((root / "reasons.vstd").read_bytes())},
        "node_reconciler": {"selection_status": "SELECTED", "path": "src/verifier/runtime/tier_zero_reconcile.mjs",
            "sha256": "sha256:" + _sha(Path(tier_zero_manifest.__file__).with_name("tier_zero_reconcile.mjs").read_bytes())},
        "claim_boundary": profile["claim_boundary"],
    }
    original = tier_zero_manifest._namespace_objects(retained["objects"])
    rows = [{**item.to_dict(), "specializations": [], "surfaces": [],
        "reason": "Synthetic retained role.", "classification": {}, "obligations": {}}
        for item in original]
    assert len(rows) == 26
    rows.append(owner)
    sentinel = {"object_id": SENTINEL_OWNER, "kind": "DATA", "specializations": [],
        "payload": {"representation_role": "Unrelated fixture dependency"}, "operands": {},
        "surfaces": ["file:" + SENTINEL_PATH], "reason": "Unrelated fixture dependency only.",
        "classification": {"DATA": {"status": "APPLIES", "reason": "Unrelated fixture dependency only.",
            "evidence": [{"path": SENTINEL_PATH, "sha256": "sha256:" + _sha(SENTINEL_BYTES)}]}},
        "obligations": {}}
    rows.append(sentinel)
    graph = next(row for row in rows if row["object_id"] == "vstd-package-graph")
    original_graph = next(item for item in original if item.object_id == "vstd-package-graph")
    graph["operands"]["members"].extend([OWNER, SENTINEL_OWNER])

    # The golden row is the expectation source. No candidate capture, review
    # builder, or successful-proof stub supplies these retained answers.
    path_bindings = {}
    for relative in fixture["retained_path_identities"]:
        classes = sorted(key for key, answer in owner["classification"].items()
            if answer["status"] != "UNRESOLVED" and any(ref["path"] == relative for ref in answer["evidence"]))
        obligations = sorted(key for key, answer in owner["obligations"].items()
            if any(ref["path"] == relative for ref in answer["evidence"])
            and (relative, OWNER, "obligations", key) not in DEMANDS)
        assert len(classes) == 13 and len(obligations) == 21
        path_bindings[relative] = [{"object_id": OWNER, "classifications": classes, "obligations": obligations}]
    path_bindings[SENTINEL_PATH] = []
    identities = {**fixture["retained_path_identities"], SENTINEL_PATH: ["byte-exact", "sha256:" + _sha(SENTINEL_BYTES)]}
    encoded = {_value_digest(bindings): _canonical(bindings).decode() for bindings in path_bindings.values()}
    ordered = sorted(encoded)
    body = {"schema_version": "verifier-source-semantic-review-profile-1",
        "reason": "Bounded retained packaging associations plus unrelated pending sentinel; never fulfillment.",
        "binding_sets": [encoded[key] for key in ordered],
        "records": ["\t".join((relative, *identities[relative], str(ordered.index(_value_digest(bindings)))))
            for relative, bindings in sorted(path_bindings.items())]}
    graph["payload"]["source_semantic_profile"] = {**body, "digest": _value_digest(body)}
    current_graph = NamespaceObject.create(graph["object_id"], graph["kind"], graph["payload"], graph["operands"])
    document = {**retained, "schema_version": package_manifest.PACKAGE_REPRESENTATION_SCHEMA,
        "namespace": {"schema_version": namespace_manifest.SCHEMA,
            "registry_digest": namespace_contracts.registry_document(namespace_contracts.namespace_registry())["digest"],
            "extensions": [], "objects": rows},
        "representation_updates": [{"object_id": graph["object_id"],
            "retained_object_digest": original_graph.digest, "current_object_digest": current_graph.digest,
            "reason": "Synthetic bounded packaging fixture graph.",
            "evidence": deepcopy(owner["classification"]["POLICY"]["evidence"])}]}
    # Selection is a real gate both before and after carry adoption. Its result
    # is not replaced just to make the generated fixture usable.
    assert package_manifest.select(document, repository=retained["repository"]["remote"],
        revision=retained["repository"]["revision"])[1]["status"] == "PASS"
    package_manifest.validate_bridge(document)
    before, _ = carry.adopt_document(_canonical(document) + b"\n")
    assert package_manifest.select(json.loads(before), repository=retained["repository"]["remote"],
        revision=retained["repository"]["revision"])[1]["status"] == "PASS"
    paths, recorded, pending = _profile(before)
    assert set(paths) == set(identities) and len(paths) == 23
    assert len(recorded) == 748 and pending == DEMANDS | {SENTINEL_KEY}
    assert len(before) <= 1024 * 1024
    return before


@pytest.fixture
def subject(tmp_path: Path, portable_inputs):
    fixture, sources, reasons = portable_inputs
    root = tmp_path / "packaging-subject"
    root.mkdir()
    try:
        for relative, raw in sources.items():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        sentinel = root / SENTINEL_PATH
        sentinel.parent.mkdir(parents=True, exist_ok=True)
        sentinel.write_bytes(SENTINEL_BYTES)
        (root / "reasons.vstd").write_bytes(reasons)
        before = _build_selected(root, fixture)
        (root / "objects.vstd").write_bytes(before)
        yield root, before
    finally:
        # Remove only this case's named temporary artifacts, including the full
        # sole ledger. Setup and call failures retain native pytest outcomes.
        anchor = tmp_path.resolve(strict=True)
        assert not tmp_path.is_symlink()
        assert not (getattr(tmp_path.lstat(), 'st_file_attributes', 0) & 0x400)
        for name in ('packaging-subject', 'journal', 'recovery-journal'):
            target = tmp_path/name
            if target.exists():
                metadata = target.lstat()
                assert not target.is_symlink() and not (getattr(metadata, 'st_file_attributes', 0) & 0x400)
                assert target.resolve(strict=True).parent == anchor
                shutil.rmtree(target)


def _fixture_inventory(root: Path) -> dict:
    # Actual fixture bytes, including the reason authority; no constant success.
    files = {path.relative_to(root).as_posix(): "sha256:" + _sha(path.read_bytes())
             for path in root.rglob("*") if path.is_file() and path.name != "objects.vstd"}
    return {"inventory": files, "census_digest": "sha256:" + _sha(_canonical(files)), "unavailable": None}


@pytest.fixture
def native_subject(subject, monkeypatch):
    root, before = subject
    monkeypatch.setattr(migration, "_capture_source_inventory", _fixture_inventory)
    return root, before


def _normalized(raw: bytes) -> dict:
    document = json.loads(raw)
    document["namespace"] = namespace_manifest.normalize_manifest(document["namespace"])
    return document


def _row(document: dict) -> dict:
    return next(row for row in document["namespace"]["objects"] if row["object_id"] == OWNER)


def _graph(document: dict) -> dict:
    return next(row for row in document["namespace"]["objects"] if row["object_id"] == "vstd-package-graph")


def _profile(raw: bytes):
    profile = _graph(_normalized(raw))["payload"]["source_semantic_profile"]
    if profile["schema_version"] == "verifier-source-semantic-pending-profile-2":
        baseline = json.loads(zlib.decompress(base64.b85decode(profile["recorded_profile"])))
        pending = {tuple(key) for key in json.loads(zlib.decompress(base64.b85decode(profile["pending"])))}
    else:
        baseline, pending = profile, set()
    paths, recorded = {}, set()
    for record in baseline["records"]:
        path, kind, digest, index = record.split("\t")
        bindings = json.loads(baseline["binding_sets"][int(index)])
        paths[path] = (kind, digest, bindings)
        for binding in bindings:
            for scope in ("classifications", "obligations"):
                recorded.update((path, binding["object_id"], scope, key) for key in binding[scope])
    return paths, recorded, pending


def _assert_exact_scope(before: bytes, after: bytes) -> None:
    prior, current = _normalized(before), _normalized(after)
    old_row, new_row = _row(prior), _row(current)
    before_paths, before_recorded, before_pending = _profile(before)
    after_paths, after_recorded, after_pending = _profile(after)
    assert len(before_paths) == 23 and len(after_paths) == 25
    assert len(before_recorded) == 748 and after_recorded == before_recorded
    assert before_pending == DEMANDS | {SENTINEL_KEY}
    old_keys, new_keys = carry.expected_associations([old_row]), carry.expected_associations([new_row])
    assert len(old_keys) == 763 and len(new_keys) == 831 and old_keys < new_keys
    added = new_keys - old_keys
    assert len(added) == 68 and after_pending == before_pending | added
    assert {key[0] for key in added} == {"tests/test_ci_backend_prerequisites.py", "tests/test_native_generator_optional_backend.py"}
    assert {key: answer["status"] for key, answer in old_row["classification"].items()} == {key: answer["status"] for key, answer in new_row["classification"].items()}
    assert set(old_row["obligations"]) == set(new_row["obligations"])
    demands = {key[3] for key in DEMANDS}
    for key in demands:
        assert new_row["obligations"][key] == old_row["obligations"][key]
        assert set(new_row["obligations"][key]["declaration"].values()) == {"NOT_ESTABLISHED"}
    authored = set(old_row["obligations"]) - demands
    assert len(authored) == 21
    for key in authored:
        assert old_row["obligations"][key]["declaration"] != new_row["obligations"][key]["declaration"]
        assert all("sha256:51e0e98e3a672795a319587107c6b617c0ca1f0c8f76aaf508474c8d40646d82" in value for value in new_row["obligations"][key]["declaration"].values())
    assert before_paths[SENTINEL_PATH] == after_paths[SENTINEL_PATH]
    for path, data in carry._PACKAGING_REVIEW["sources"].items():
        assert after_paths[path][:2] == (data["current_semantic_kind"], data["current_semantic_sha256"])
    # Restore only the named owner and graph profile/digest; all other values,
    # retained26 objects, reasons and sentinel are exact.
    index = next(i for i, row in enumerate(current["namespace"]["objects"]) if row["object_id"] == OWNER)
    current["namespace"]["objects"][index] = deepcopy(old_row)
    _graph(current)["payload"]["source_semantic_profile"] = deepcopy(_graph(prior)["payload"]["source_semantic_profile"])
    before_update = next(row for row in prior["representation_updates"] if row["object_id"] == "vstd-package-graph")
    after_update = next(row for row in current["representation_updates"] if row["object_id"] == "vstd-package-graph")
    after_update["current_object_digest"] = before_update["current_object_digest"]
    assert current == prior


def _mutate_answer(before: bytes, mutation: str) -> bytes:
    document = _normalized(before)
    row = _row(document)
    answer = row["obligations"]["ACTUATOR-0.1-command-to-effect"]
    if mutation == "partial_path":
        next(ref for ref in answer["evidence"] if ref["path"] == SOURCE)["sha256"] = NEW
    elif mutation == "missing_reference":
        answer["evidence"] = []
    elif mutation == "wrong_owner":
        row["reason"] += " Unreviewed owner role."
    elif mutation == "wrong_reason":
        row["obligations"]["ASSET-0.1-identity-and-quantity"]["reason"] = "reasons.vstd:substituted; fulfillment NOT_ESTABLISHED."
    elif mutation == "fulfilled_declaration":
        demand = row["obligations"]["ASSET-0.1-identity-and-quantity"]["declaration"]
        demand[next(iter(demand))] = "PASS"
    elif mutation == "changed_classification":
        row["classification"]["ASSET"]["status"] = "APPLIES"
    elif mutation == "changed_recorded_declaration":
        row["obligations"]["POLICY-0.1-rules-and-precedence"]["declaration"]["scope"] += " widened"
    else:
        raise AssertionError(mutation)
    document["namespace"] = namespace_manifest.compact_manifest(document["namespace"])
    return _canonical(document) + b"\n"


def test_packaging_review_exact_native_transition_preserves_whole_document(native_subject):
    root, before = native_subject
    captured = carry.capture_packaging_owner_source_review(root, before)
    after, result = carry.packaging_owner_source_document(before, captured)
    assert result["prior_reference_count"] == 763 and result["current_reference_count"] == 831
    assert result["added_pending_association_count"] == 68
    assert result["promoted_association_count"] == 0 and result["historical_equivalence"] == "UNKNOWN"
    assert result["fulfillment"] == "NOT_ESTABLISHED"
    _assert_exact_scope(before, after)
    carry.require_packaging_owner_source_transition(root, before, after, expected_review_digest=captured["review_digest"])
    assert (root / "objects.vstd").read_bytes() == before
    assert _sha((root / "reasons.vstd").read_bytes()) == LEDGER


@pytest.mark.parametrize("mutation", ["partial_path", "missing_reference", "wrong_owner", "wrong_reason",
                                    "fulfilled_declaration", "changed_classification", "changed_recorded_declaration"])
def test_packaging_review_refuses_semantic_or_partial_reference_substitution(native_subject, mutation):
    root, before = native_subject
    changed = _mutate_answer(before, mutation)
    with pytest.raises((ValueError, KeyError)):
        carry.capture_packaging_owner_source_review(root, changed)
    assert (root / "objects.vstd").read_bytes() == before


@pytest.mark.parametrize("relative", [SOURCE, "tests/test_native_generator_optional_backend.py", "tests/test_vstd3_schema.py"])
@pytest.mark.parametrize("mutation", ["changed", "missing"])
def test_packaging_review_requires_changed_and_unchanged_owned_source_bytes(native_subject, relative, mutation):
    root, before = native_subject
    target = root / relative
    if mutation == "missing":
        target.unlink()
    else:
        target.write_bytes(target.read_bytes() + b"\n ")
    with pytest.raises((OSError, ValueError)):
        carry.capture_packaging_owner_source_review(root, before)
    assert (root / "objects.vstd").read_bytes() == before


def _install_fixture_transport(root: Path) -> None:
    revision = json.loads((root / "objects.vstd").read_bytes())["repository"]["revision"]
    refresh._require_installed_source_match = lambda selected: None
    refresh._source_coordinate = lambda selected: (_fixture_inventory(selected)["census_digest"], {})
    refresh.self_polish_estate._git_coordinate = lambda selected: {
        "repository": "https://github.com/TimeLordRaps/verifier.git", "revision": revision}
    # The manifest binds the content coordinate; a child process has no conftest to follow the commit one.
    refresh.tier_zero_manifest.source_content_coordinate = refresh.self_polish_estate._git_coordinate
    migration._capture_source_inventory = _fixture_inventory


@pytest.fixture
def publisher_subject(subject, monkeypatch):
    root, before = subject
    # monkeypatch owns restoration of every fixture-only global substitution.
    monkeypatch.setattr(refresh, "_require_installed_source_match", lambda selected: None)
    monkeypatch.setattr(refresh, "_source_coordinate", lambda selected: (_fixture_inventory(selected)["census_digest"], {}))
    revision = json.loads(before)["repository"]["revision"]
    monkeypatch.setattr(refresh.self_polish_estate, "_git_coordinate", lambda selected: {
        "repository": "https://github.com/TimeLordRaps/verifier.git", "revision": revision})
    monkeypatch.setattr(migration, "_capture_source_inventory", _fixture_inventory)
    return root, before


def test_packaging_review_actual_publish_repeat_keeps_unknown(publisher_subject, tmp_path):
    root, before = publisher_subject
    journal = tmp_path / "journal"
    check = refresh.review_packaging_current_owner_source(root, mode="check", journal_root=journal)
    assert check["manifest_write_status"] == "NOT_WRITTEN"
    assert (root / "objects.vstd").read_bytes() == before
    first = refresh.review_packaging_current_owner_source(root, mode="auto", journal_root=journal)
    after = (root / "objects.vstd").read_bytes()
    _assert_exact_scope(before, after)
    assert first["manifest_write_status"] == "WRITTEN"
    repeat = refresh.review_packaging_current_owner_source(root, mode="auto", journal_root=journal)
    assert repeat["manifest_write_status"] == "NOT_WRITTEN"
    assert check["review_digest"] == first["review_digest"] == repeat["review_digest"]
    assert first["before_digest"] != repeat["before_digest"]
    assert (root / "objects.vstd").read_bytes() == after
    for result in (check, first, repeat):
        assert result["status"] == "UNKNOWN"
        assert result["source_freshness"] == result["fulfillment"] == "NOT_ESTABLISHED"
        assert result["refresh_is_admission"] is result["refresh_is_polish"] is False
    assert len(list(journal.rglob("committed.json"))) == 1
    assert not list(journal.rglob("active.lock"))
    backups = list(journal.rglob("*.vstd"))
    assert len(backups) == 1 and backups[0].read_bytes() == before


@pytest.mark.parametrize("changed", ["source", "ledger", "target"])
def test_packaging_review_publish_recaptures_after_plan(publisher_subject, tmp_path, changed):
    root, before = publisher_subject
    plan = refresh._inspect_pending_profile_operation(root, operation="REVIEW_PACKAGING_CURRENT_OWNER_SOURCE")
    if changed == "source":
        target = root / SOURCE
        target.write_bytes(target.read_bytes() + b"\nUnreviewed.\n")
    elif changed == "ledger":
        target = root / "reasons.vstd"
        target.write_bytes(target.read_bytes() + b"\n# changed reason authority\n")
    else:
        (root / "objects.vstd").write_bytes(_mutate_answer(before, "wrong_reason"))
    held = (root / "objects.vstd").read_bytes()
    with pytest.raises((refresh.ManifestRefreshError, ValueError)):
        refresh.publish_manifest_refresh(plan, journal_root=tmp_path / "journal")
    assert (root / "objects.vstd").read_bytes() == held


@pytest.mark.parametrize("boundary,changed", [("prepared", None), ("after", None), ("after", "source"), ("after", "ledger")])
def test_packaging_review_fresh_process_recovery_preserves_scope(subject, tmp_path, boundary, changed):
    root, before = subject
    journal = tmp_path / "recovery-journal"
    child = "\n".join([
        "from pathlib import Path\nimport hashlib,json,os,sys\nsys.path.insert(0,sys.argv[1])",
        "from verifier.runtime import package_manifest_refresh as refresh\nfrom verifier.runtime import package_manifest_migration as migration",
        inspect.getsource(_sha), inspect.getsource(_canonical), inspect.getsource(_fixture_inventory),
        inspect.getsource(_install_fixture_transport),
        "root,journal=map(Path,sys.argv[2:4]); mode=sys.argv[4]; _install_fixture_transport(root)",
        "if mode == 'interrupt-prepared':\n original=refresh._exclusive_or_equal\n def interrupt(path,raw):\n  original(path,raw)\n  if path.name=='prepared.json':os._exit(23)\n refresh._exclusive_or_equal=interrupt",
        "if mode == 'interrupt-after':\n original=refresh.os.replace\n def interrupt(source,target):\n  original(source,target)\n  if Path(target)==root/'objects.vstd':os._exit(23)\n refresh.os.replace=interrupt",
        "try:\n result=refresh.review_packaging_current_owner_source(root,mode='auto',journal_root=journal)\nexcept (refresh.ManifestRefreshError,ValueError,OSError) as error:\n import traceback;traceback.print_exc();sys.exit(24)",
        "print(json.dumps(result))",
    ])
    source_root = str(Path(carry.__file__).resolve().parents[2])
    argv = [sys.executable, "-I", "-B", "-c", child, source_root, str(root), str(journal)]
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    first = subprocess.run([*argv, "interrupt-" + boundary], capture_output=True, text=True, timeout=120, creationflags=flags)
    assert first.returncode == 23, first.stdout + first.stderr
    assert len(list(journal.rglob("prepared.json"))) == 1
    held = (root / "objects.vstd").read_bytes()
    if changed:
        target = root / (SOURCE if changed == "source" else "reasons.vstd")
        target.write_bytes(target.read_bytes() + b"\n# unreviewed after interruption\n")
    recovered = subprocess.run([*argv, "recover"], capture_output=True, text=True, timeout=120, creationflags=flags)
    if changed:
        assert recovered.returncode == 24, recovered.stdout + recovered.stderr
        assert (root / "objects.vstd").read_bytes() == held
        assert list(journal.rglob("active.lock"))
    else:
        assert recovered.returncode == 0, recovered.stdout + recovered.stderr
        result = json.loads(recovered.stdout)
        assert result["status"] == "UNKNOWN" and result["fulfillment"] == "NOT_ESTABLISHED"
        assert result["manifest_write_status"] in {"WRITTEN", "RECOVERED_PRIOR_WRITE"}
        _assert_exact_scope(before, (root / "objects.vstd").read_bytes())
        assert not list(journal.rglob("active.lock"))
        assert len(list(journal.rglob("committed.json"))) == 1


from verifier.runtime.tier_zero_reasoning import integration as selected_reasons_integration


@pytest.fixture
def exact_fixture_reasons(monkeypatch):
    """Reuse only a parsed fixture ledger after rechecking its exact bytes."""
    parse = selected_reasons_integration.select_root_reasons
    selections = {}
    def select(root):
        key = Path(root).resolve(strict=True)
        raw = (key / "reasons.vstd").read_bytes()
        assert _sha(raw) == LEDGER
        if key not in selections:
            selections[key] = parse(key)
        return selections[key]
    monkeypatch.setattr(selected_reasons_integration, "select_root_reasons", select)


@pytest.fixture
def expanded_subject(native_subject, exact_fixture_reasons):
    root, before = native_subject
    old = carry.capture_packaging_owner_source_review(root, before)
    expanded, _ = carry.packaging_owner_source_document(before, old)
    (root / "objects.vstd").write_bytes(expanded)
    return root, expanded


def test_selected_current_review_moves_only_83_associations(expanded_subject):
    root, expanded = expanded_subject
    proof = carry.capture_packaging_association_review(root, expanded)
    after, report = carry.packaging_association_review_document(expanded, proof)
    _, old_recorded, old_pending = _profile(expanded)
    _, new_recorded, new_pending = _profile(after)
    moved = old_pending - new_pending
    assert len(moved) == 83 and DEMANDS < moved
    assert sum(key[2] == "classifications" for key in moved) == 26
    assert new_pending == {SENTINEL_KEY}
    assert new_recorded == old_recorded | moved
    assert all(key[1] == OWNER for key in moved)
    assert _row(_normalized(expanded)) == _row(_normalized(after))
    assert report["fulfillment"] == "NOT_ESTABLISHED"
    assert report["promoted_association_count"] == 83
    assert (root / "objects.vstd").read_bytes() == expanded
    carry.require_packaging_association_review_transition(
        root, expanded, after, expected_review_digest=proof["review_digest"],
    )
    (root / "objects.vstd").write_bytes(after)
    carry.require_packaging_association_review_transition(
        root, expanded, after, expected_review_digest=proof["review_digest"],
    )
    current = carry.capture_packaging_association_review(root, after)
    assert current["review_digest"] == proof["review_digest"]
    assert carry.packaging_association_review_document(after, current)[0] == after


@pytest.mark.parametrize("case", ["extra", "foreign", "missing", "other-owner-proof"])
def test_resealed_private_proof_refuses_scope_drift(expanded_subject, case):
    root, expanded = expanded_subject
    proof = deepcopy(carry.capture_packaging_association_review(root, expanded))
    keys = proof["body"]["coordinates"]
    if case == "extra":
        keys.append(keys[-1])
    elif case == "foreign":
        keys[0] = list(SENTINEL_KEY)
    elif case == "missing":
        keys.pop()
    else:
        proof["body"]["owner_review"]["current_row"]["reason"] += " Different owner scope."
    proof["review_digest"] = carry.value_digest(proof["body"])
    with pytest.raises(ValueError):
        carry.packaging_association_review_document(expanded, proof)


def test_association_refresh_uses_actual_inspection_and_publication(publisher_subject, tmp_path, exact_fixture_reasons):
    root, prior = publisher_subject
    journal = tmp_path / "review-journal"
    first = refresh.review_packaging_current_owner_source(root, mode="auto", journal_root=journal)
    assert first["manifest_write_status"] == "WRITTEN"
    expanded = (root / "objects.vstd").read_bytes()
    assert expanded != prior
    plan = refresh._inspect_pending_profile_operation(root, operation=carry.PACKAGING_ASSOCIATIONS_OPERATION)
    assert plan["status"] == "REFRESH_REQUIRED" and plan["before"] == expanded
    receipt = refresh.publish_manifest_refresh(plan, journal_root=journal)
    assert receipt["status"] == "REMIGRATED"
    assert (root / "objects.vstd").read_bytes() == plan["after"]
    assert _profile(plan["after"])[2] == {SENTINEL_KEY}
    retry = refresh._inspect_pending_profile_operation(root, operation=carry.PACKAGING_ASSOCIATIONS_OPERATION)
    assert retry["status"] == "CURRENT"


def test_recapture_refuses_changed_other_owned_source(expanded_subject):
    root, expanded = expanded_subject
    proof = carry.capture_packaging_association_review(root, expanded)
    after, _ = carry.packaging_association_review_document(expanded, proof)
    target = root / "tests/test_mandatory_test_dependencies.py"
    target.write_bytes(target.read_bytes() + b"\n")
    with pytest.raises(ValueError):
        carry.require_packaging_association_review_transition(
            root, expanded, after, expected_review_digest=proof["review_digest"],
        )
