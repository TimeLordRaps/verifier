# Terminology: Verifier Standard (VSTD).
"""Polish may record review gaps while refreshing; the default still refuses them."""

from __future__ import annotations

import hashlib
from copy import deepcopy
from pathlib import Path

import pytest

from verifier.runtime import package_manifest_refresh as refresh

_CENSUS = "sha256:" + "a" * 64
_CURRENT = "sha256:" + "e" * 64
_STALE = "sha256:" + "f" * 64
_BEFORE = b'{"selected":"before"}\n'
_AFTER = b'{"selected":"after"}\n'

_DELTA = {
    "path": "src/changed.py",
    "reason": "SOURCE_SEMANTICS_CHANGED",
    "object_id": "vstd-owner",
    "classifications": ["POLICY"],
    "obligations": ["POLICY-0.1-scope"],
}


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _candidate() -> dict:
    return {
        "schema_version": refresh.package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA,
        "repository": {"remote": refresh.VERIFIER_REMOTE, "revision": "1" * 40},
        "namespace": {
            "schema_version": "test-namespace",
            "objects": [{
                "object_id": "vstd-package-graph",
                "payload": {"source_refresh_coordinate": _CURRENT},
            }],
        },
        "representation_updates": [],
    }


def _profile() -> dict:
    body = {
        "schema_version": refresh.package_manifest_migration.SOURCE_SEMANTIC_PROFILE_SCHEMA,
        "reason": "The test profile binds reviewed source semantics.",
        "binding_sets": [],
        "records": [],
    }
    return {**body, "digest": refresh.tier_zero_profile.value_digest(body)}


def _census(digest: str = _CENSUS) -> dict:
    return {
        "inventory": {"src/verifier/example.py": _digest(b"example")},
        "census_digest": digest,
        "unavailable": None,
    }


class _Spy:
    """Records how the refresh was driven so the two policies can be compared."""

    def __init__(self) -> None:
        self.generated: list[tuple[tuple, dict]] = []
        self.weakening: list[tuple[tuple, dict]] = []


def _inspection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    deltas: list[dict],
    transition: list[dict] | None = None,
    gap_report: dict | None = None,
    gaps_to_record: list[dict] | None = None,
) -> tuple[Path, _Spy]:
    root = tmp_path / "repo"
    root.mkdir()
    target = root / "objects.vstd"
    target.write_bytes(_BEFORE)
    from verifier.runtime.namespace_contracts import namespace_registry, registry_document

    inline_namespace = {
        "schema_version": refresh.namespace_manifest.SCHEMA,
        "registry_digest": registry_document(namespace_registry())["digest"],
        "extensions": [],
        "objects": [{
            "object_id": "vstd-package-graph", "kind": "GRAPH", "specializations": [],
            "payload": {"source_refresh_coordinate": _STALE}, "operands": {}, "surfaces": [],
            "reason": "Synthetic graph.", "classification": {}, "obligations": {},
        }],
    }
    document = {
        "schema_version": refresh.package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA,
        "repository": {"remote": refresh.VERIFIER_REMOTE, "revision": "1" * 40, "source_root": "."},
        "namespace": refresh.namespace_manifest.compact_manifest(inline_namespace),
    }
    spy = _Spy()
    migrated = _candidate()
    migrated["repository"]["source_root"] = "."

    def generate(*args, **kwargs):
        spy.generated.append((args, kwargs))
        if kwargs.get("review_gaps") is not None:
            kwargs["review_gaps"].extend(gaps_to_record or [])
        return migrated

    def weakening(*args, **kwargs):
        spy.weakening.append((args, kwargs))

    captures = [_census(), _census()]
    monkeypatch.setattr(
        refresh.namespace_manifest, "read_manifest",
        lambda path: (Path(path).read_bytes(), document),
    )
    monkeypatch.setattr(refresh, "_require_installed_source_match", lambda root: None)
    monkeypatch.setattr(
        refresh, "_selected_source_semantic_profile", lambda value: _profile()
    )
    monkeypatch.setattr(refresh, "_source_semantic_deltas", lambda *args: list(deltas))
    monkeypatch.setattr(
        refresh, "_semantic_profile_transition_deltas",
        lambda *args: list(transition or []),
    )
    monkeypatch.setattr(refresh, "_source_coordinate", lambda root: (_CURRENT, {}))
    monkeypatch.setattr(
        refresh.self_polish_estate, "_git_coordinate",
        lambda root: {"repository": refresh.VERIFIER_REMOTE, "revision": "1" * 40},
    )
    monkeypatch.setattr(
        refresh.package_manifest_migration, "refresh_selected_manifest", generate
    )
    monkeypatch.setattr(refresh, "_require_non_weakening", weakening)
    monkeypatch.setattr(refresh, "_canonical", lambda value: _AFTER)
    monkeypatch.setattr(
        refresh.tier_zero_manifest, "_strict_json_document", lambda raw: None
    )
    monkeypatch.setattr(refresh.package_manifest, "select", lambda *a, **k: None)
    monkeypatch.setattr(
        refresh.package_manifest_migration, "_capture_source_inventory",
        lambda root: dict(captures.pop(0)),
    )
    report = gap_report or {
        "status": "PASS",
        "unresolved_decision_count": 0,
        "incomplete_obligation_count": 0,
        "unowned_evidence_count": 0,
    }
    monkeypatch.setattr(
        refresh.package_manifest_migration, "_review_gap_report",
        lambda document, *, root=None, source_binding=None: {
            **report,
            "source_binding": {
                key: value for key, value in (source_binding or {}).items()
                if key != "inventory"
            },
        },
    )
    return root, spy


def test_default_policy_still_refuses_changed_reviewed_source(tmp_path, monkeypatch):
    root, spy = _inspection(tmp_path, monkeypatch, deltas=[_DELTA])
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh.inspect_manifest_refresh(root)
    assert exc.value.code == "MANIFEST_REFRESH_REVIEW_REQUIRED"
    assert spy.generated == []


def test_unknown_policy_is_refused_before_any_work(tmp_path, monkeypatch):
    root, spy = _inspection(tmp_path, monkeypatch, deltas=[])
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh.inspect_manifest_refresh(root, review_policy="forgive")
    assert exc.value.code == "MANIFEST_REFRESH_REVIEW_POLICY_INVALID"
    assert spy.generated == []


def test_record_policy_regenerates_and_reopens_instead_of_refusing(
    tmp_path, monkeypatch
):
    root, spy = _inspection(
        tmp_path,
        monkeypatch,
        deltas=[_DELTA],
        gaps_to_record=[{"stage": "records", "gap": "STALE_SPECIALIZATION_LABEL"}],
    )

    plan = refresh.inspect_manifest_refresh(root, review_policy="record")

    assert plan["status"] == "REFRESH_REQUIRED"
    assert plan["after"] == _AFTER
    (args, kwargs), = spy.generated
    assert kwargs["record_review_gaps"] is True
    assert kwargs["source_deltas"] == [_DELTA]
    # The reopened answers are exempt from the no-weakening comparison; nothing else is.
    (w_args, w_kwargs), = spy.weakening
    assert w_kwargs["reopened"] == {
        "vstd-owner": (frozenset({"POLICY"}), frozenset({"POLICY-0.1-scope"}))
    }
    assert plan["review_gaps"] == [
        {"stage": "records", "gap": "STALE_SPECIALIZATION_LABEL"}
    ]


_UNKNOWN_REPORT = {
    "status": "UNKNOWN",
    "unresolved_decision_count": 11865,
    "incomplete_obligation_count": 12,
    "unowned_evidence_count": 0,
}


def test_record_policy_plans_a_refresh_that_keeps_unanswered_questions(
    tmp_path, monkeypatch
):
    root, _ = _inspection(
        tmp_path,
        monkeypatch,
        deltas=[],
        transition=[{"reason": "NEW_REVIEWED_SOURCE_REQUIRES_SELECTION"}],
        gap_report=_UNKNOWN_REPORT,
    )
    plan = refresh.inspect_manifest_refresh(root, review_policy="record")
    assert plan["status"] == "REFRESH_REQUIRED"
    assert plan["review_gaps"] == []


def test_default_policy_refuses_the_same_remaining_questions(tmp_path, monkeypatch):
    root, _ = _inspection(tmp_path, monkeypatch, deltas=[], gap_report=_UNKNOWN_REPORT)
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh.inspect_manifest_refresh(root)
    assert exc.value.code == "MANIFEST_REFRESH_REVIEW_GAPS_REMAIN"
    assert exc.value.status == "UNKNOWN"


def test_record_policy_still_fails_on_unowned_evidence(tmp_path, monkeypatch):
    # Evidence that cites a file the object does not own is corruption, not a gap.
    root, _ = _inspection(
        tmp_path,
        monkeypatch,
        deltas=[],
        gap_report={
            "status": "FAIL",
            "unresolved_decision_count": 0,
            "incomplete_obligation_count": 0,
            "unowned_evidence_count": 3,
        },
    )
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh.inspect_manifest_refresh(root, review_policy="record")
    assert exc.value.code == "MANIFEST_REFRESH_REVIEW_GAPS_REMAIN"


def test_ensure_current_manifest_forwards_the_policy_only_when_recording(
    tmp_path, monkeypatch
):
    seen = []

    def inspect(root, **kwargs):
        seen.append(kwargs)
        raise refresh.ManifestRefreshError("STOP_HERE")

    monkeypatch.setattr(refresh, "inspect_manifest_refresh", inspect)
    for policy in ("refuse", "record"):
        with pytest.raises(refresh.ManifestRefreshError):
            refresh.ensure_current_manifest(
                tmp_path, mode="check", review_policy=policy
            )
    assert seen == [{}, {"review_policy": "record"}]


def test_reopened_coordinates_group_deltas_by_object():
    deltas = [
        _DELTA,
        {**_DELTA, "path": "src/other.py", "classifications": ["ASSET"],
         "obligations": ["POLICY-0.2-other"]},
        {**_DELTA, "object_id": "vstd-second", "classifications": [], "obligations": []},
    ]
    assert refresh._reopened_coordinates(deltas) == {
        "vstd-owner": (
            frozenset({"POLICY", "ASSET"}),
            frozenset({"POLICY-0.1-scope", "POLICY-0.2-other"}),
        ),
        "vstd-second": (frozenset(), frozenset()),
    }


def _row(status: str, reason: str, paths: list[str]) -> dict:
    return {
        "status": status,
        "reason": reason,
        "evidence": [{"path": path, "sha256": "sha256:" + "0" * 64} for path in paths],
    }


def _doc(classification: dict, obligations: dict) -> dict:
    return {
        "schema_version": "verifier-objects-manifest-5",
        "repository": {"remote": refresh.VERIFIER_REMOTE, "revision": "1" * 40},
        "namespace": {
            "schema_version": "test-namespace",
            "extensions": [],
            "instance_checks": [],
            "consequence_graph": [],
            "objects": [{
                "object_id": "vstd-owner",
                "kind": "VERIFIER",
                "payload": {},
                "reason": "Owner.",
                "surfaces": ["file:src/changed.py"],
                "specializations": [],
                "operands": {},
                "classification": classification,
                "obligations": obligations,
            }],
            "execution_checks": [],
        },
        "representation_updates": [],
    }


def test_reopened_coordinates_do_not_authorize_populated_answer_loss():
    applies = _row("APPLIES", "Reviewed.", ["src/changed.py"])
    refuted = _row("DOES_NOT_APPLY", "Refuted.", ["src/changed.py"])
    bound = {
        "reason": "Authored.",
        "evidence": applies["evidence"],
        "declaration": {"scope": "Authored."},
    }
    before = _doc({"POLICY": applies, "ASSET": refuted}, {"POLICY-0.1-scope": bound})
    reopened_cell = _row("UNRESOLVED", "Reopened.", [])
    blank = {"reason": "", "evidence": [], "declaration": {"scope": ""}}
    after = _doc(
        {"POLICY": reopened_cell, "ASSET": refuted}, {"POLICY-0.1-scope": blank}
    )

    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(before, after)
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"

    # Reopening is not preserved-preimage authority for populated answers.
    snapshot = deepcopy((before, after))
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before, after,
            reopened={"vstd-owner": (frozenset({"POLICY"}), frozenset({"POLICY-0.1-scope"}))},
        )
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"
    assert (before, after) == snapshot

    # A cell that was not reopened still may not weaken.
    weakened = _doc(
        {"POLICY": reopened_cell, "ASSET": _row("UNRESOLVED", "Gone.", [])},
        {"POLICY-0.1-scope": blank},
    )
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before,
            weakened,
            reopened={
                "vstd-owner": (frozenset({"POLICY"}), frozenset({"POLICY-0.1-scope"}))
            },
        )
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"


def _bound(text: str, paths: list[str]) -> dict:
    return {
        "reason": text,
        "evidence": _row("APPLIES", "", paths)["evidence"],
        "declaration": {"scope": text},
    }


def test_regeneration_cannot_reword_populated_answers_or_owner_reason():
    applies = _row("APPLIES", "Reviewed.", ["src/changed.py"])
    refuted = _row("DOES_NOT_APPLY", "Refuted.", ["src/changed.py"])
    before = _doc(
        {"POLICY": applies, "ASSET": refuted, "MARKET": refuted},
        {"POLICY-0.1-scope": _bound("Authored.", ["src/changed.py"])},
    )
    after = _doc(
        {
            "POLICY": _row("APPLIES", "Regenerated wording.", ["src/other.py"]),
            "ASSET": _row("UNRESOLVED", "Not refuted by ownership.", []),
            "MARKET": _row("APPLIES", "Now supported.", ["src/changed.py"]),
        },
        {"POLICY-0.1-scope": _bound("Regenerated wording.", ["src/other.py"])},
    )
    after["namespace"]["objects"][0]["reason"] = "Regenerated owner reason."

    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(before, after, reopened={})
    assert exc.value.code == "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED"

    regenerated: list[dict] = []
    snapshot = deepcopy((before, after))
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(before, after, reopened={}, regenerated=regenerated)
    assert exc.value.code == "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED"
    assert regenerated == [] and (before, after) == snapshot


def _incomplete_semantic_profile_case(root):
    """A validly encoded profile omits a source cited by a decided answer."""
    migration = refresh.package_manifest_migration
    a, b = root / "a.py", root / "b.py"
    a.write_text("def f():\n    return 1\n", encoding="utf-8")
    b.write_text("def g():\n    return 2\n", encoding="utf-8")
    source_digest = lambda path: _digest(path.read_bytes())
    owner = {
        "object_id": "owner", "kind": "VERIFIER", "specializations": [],
        "payload": {}, "operands": {}, "surfaces": ["file:a.py", "file:b.py"],
        "reason": "Synthetic owner.",
        "classification": {
            "POLICY": {"status": "APPLIES", "reason": "Reviewed.",
                       "evidence": [{"path": "a.py", "sha256": source_digest(a)}]},
            "ASSET": {"status": "DOES_NOT_APPLY", "reason": "Reviewed.",
                      "evidence": [{"path": "b.py", "sha256": source_digest(b)}]},
        },
        "obligations": {"POLICY-0.1-scope": {
            "reason": "Reviewed.", "declaration": {"scope": "Reviewed."},
            "evidence": [{"path": "a.py", "sha256": source_digest(a)}],
        }},
    }
    graph = {"object_id": "vstd-package-graph", "kind": "GRAPH", "specializations": [],
             "payload": {}, "operands": {}, "surfaces": [], "reason": "Synthetic graph.",
             "classification": {}, "obligations": {}}
    rows = {"owner": owner, "vstd-package-graph": graph}
    complete = migration.source_semantic_profile(root, rows)
    incomplete = deepcopy(complete)
    incomplete["records"] = [r for r in incomplete["records"] if not r.startswith("a.py\t")]
    incomplete["digest"] = refresh.tier_zero_profile.value_digest(
        {k: v for k, v in incomplete.items() if k != "digest"}
    )
    graph["payload"]["source_semantic_profile"] = incomplete
    before = {"namespace": {"objects": list(rows.values())}}
    refresh._validated_semantic_profile(incomplete)
    assert not migration._source_semantic_profile_matches_rows(incomplete, before["namespace"]["objects"])
    a.write_text("def f():\n    return 99\n", encoding="utf-8")
    after = deepcopy(before)
    after_owner = after["namespace"]["objects"][0]
    after_owner["classification"]["POLICY"]["evidence"][0]["sha256"] = source_digest(a)
    after_owner["obligations"]["POLICY-0.1-scope"]["evidence"][0]["sha256"] = source_digest(a)
    return before, after, complete, incomplete, {"a.py": source_digest(a), "b.py": source_digest(b)}


def test_complete_semantic_profile_preserves_changed_source_refusal(tmp_path):
    before, after, complete, _, inventory = _incomplete_semantic_profile_case(tmp_path)
    before["namespace"]["objects"][1]["payload"]["source_semantic_profile"] = complete
    after["namespace"]["objects"][1]["payload"]["source_semantic_profile"] = complete
    deltas = refresh._source_semantic_deltas(tmp_path, complete)
    assert any(item["path"] == "a.py" for item in deltas)
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_CLASSIFICATION_CHANGED"):
        refresh._require_non_weakening(before, after, reopened=refresh._reopened_coordinates(deltas),
                                      regenerated=[], source_digests=inventory)
    refresh._require_non_weakening(before, before, reopened={}, regenerated=[], source_digests=inventory)


def test_incomplete_semantic_profile_cannot_rebind_omitted_source(tmp_path):
    before, after, _, incomplete, inventory = _incomplete_semantic_profile_case(tmp_path)
    deltas = refresh._source_semantic_deltas(tmp_path, incomplete)
    assert not any(item["path"] == "a.py" for item in deltas)
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE"):
        refresh._require_non_weakening(before, after, reopened=refresh._reopened_coordinates(deltas),
                                      regenerated=[], source_digests=inventory)


@pytest.mark.parametrize("policy", ["record", "refuse"])
def test_incomplete_semantic_profile_is_rejected_by_plan_comparison(tmp_path, monkeypatch, policy):
    before, after, _, _, inventory = _incomplete_semantic_profile_case(tmp_path)
    monkeypatch.setattr(refresh.package_manifest_migration, "_capture_source_inventory",
                        lambda _: {"inventory": inventory})
    monkeypatch.setattr(refresh, "_documented_withdrawal_authority", lambda _: None)
    monkeypatch.setattr(refresh, "_retention_prune_observation", lambda *_: None)
    monkeypatch.setattr(refresh.package_manifest_migration, "_documented_applies_keys", lambda _: frozenset())
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE"):
        refresh._require_plan_non_weakening({"root": tmp_path, "review_policy": policy}, before, after)


@pytest.mark.parametrize("status", ["CURRENT", "REFRESH_REQUIRED"])
def test_sealed_plan_with_incomplete_semantic_profile_is_refused(tmp_path, monkeypatch, status):
    before, after, _, _, _ = _incomplete_semantic_profile_case(tmp_path)
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "c" * 64)
    candidate = before if status == "CURRENT" else after
    plan = _sealed(tmp_path, before, candidate, status=status, review_policy="record")
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE"):
        refresh._validate_publish_plan(plan)
    assert (tmp_path / "objects.vstd").read_bytes() == refresh._canonical(before)


def test_compact_semantic_profile_coverage_is_checked_after_expansion(tmp_path):
    from verifier.runtime.namespace_contracts import namespace_registry, registry_document

    before, _, complete, _, _ = _incomplete_semantic_profile_case(tmp_path)
    inline = deepcopy(before)
    inline["namespace"].update(
        schema_version=refresh.namespace_manifest.SCHEMA,
        registry_digest=registry_document(namespace_registry())["digest"],
        extensions=[],
    )
    compact = {"schema_version": refresh.package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA,
               "namespace": refresh.namespace_manifest.compact_manifest(inline["namespace"])}
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE"):
        refresh._require_semantic_profile_coverage(compact)
    inline["namespace"]["objects"][1]["payload"]["source_semantic_profile"] = complete
    compact["namespace"] = refresh.namespace_manifest.compact_manifest(inline["namespace"])
    refresh._require_semantic_profile_coverage(compact)


def test_inspection_refuses_incomplete_profile_before_current_fast_path(tmp_path, monkeypatch):
    before, _, _, _, _ = _incomplete_semantic_profile_case(tmp_path)
    before["repository"] = {"remote": refresh.VERIFIER_REMOTE, "revision": "1" * 40, "source_root": "."}
    target = tmp_path / "objects.vstd"
    target.write_bytes(refresh._canonical(before))
    monkeypatch.setattr(refresh.namespace_manifest, "read_manifest", lambda _: (target.read_bytes(), before))
    monkeypatch.setattr(refresh, "_require_installed_source_match", lambda _: None)
    monkeypatch.setattr(refresh, "_source_coordinate", lambda _: (_CENSUS, {}))
    monkeypatch.setattr(refresh.self_polish_estate, "_git_coordinate", lambda _: {
        "repository": refresh.VERIFIER_REMOTE, "revision": "1" * 40,
    })
    monkeypatch.setattr(refresh, "_selected_source_refresh_coordinate", lambda _: _CENSUS)
    monkeypatch.setattr(refresh, "_is_compact_transport", lambda _: True)
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE"):
        refresh.inspect_manifest_refresh(tmp_path, review_policy="record")
    assert target.read_bytes() == refresh._canonical(before)


def test_recovery_refuses_interrupted_incomplete_profile_rebinding(tmp_path, monkeypatch):
    import test_package_manifest_refresh_recovery as recovery

    root = tmp_path / "repository"
    root.mkdir()
    before, after, _, _, inventory = _incomplete_semantic_profile_case(root)
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: recovery._MECHANISM)
    monkeypatch.setattr(refresh, "_source_coordinate", lambda _: (_CENSUS, {}))
    monkeypatch.setattr(refresh.package_manifest_migration, "_capture_source_inventory",
                        lambda _: {"inventory": inventory})
    monkeypatch.setattr(refresh, "_documented_withdrawal_authority", lambda _: None)
    monkeypatch.setattr(refresh, "_retention_prune_observation", lambda *_: None)
    monkeypatch.setattr(refresh.package_manifest_migration, "_documented_applies_keys", lambda _: frozenset())
    plan = _sealed(root, before, after, review_policy="record")
    journal = tmp_path / "journal"
    original_check = refresh._require_semantic_profile_coverage
    original_replace = refresh.os.replace
    # Model a historical publisher that did not perform the new completeness check.
    monkeypatch.setattr(refresh, "_require_semantic_profile_coverage", lambda *_, **__: None)

    def replace_then_interrupt(source, destination):
        original_replace(source, destination)
        raise KeyboardInterrupt

    monkeypatch.setattr(refresh.os, "replace", replace_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        refresh.publish_manifest_refresh(plan, journal_root=journal)
    assert (root / "objects.vstd").read_bytes() == refresh._canonical(after)
    monkeypatch.setattr(refresh, "_require_semantic_profile_coverage", original_check)
    monkeypatch.setattr(refresh.os, "replace", original_replace)
    monkeypatch.setattr(refresh, "inspect_manifest_refresh",
                        lambda _: recovery._plan(root, current=True, source=_CENSUS))
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_SEMANTIC_PROFILE_INCOMPLETE"):
        refresh.ensure_current_manifest(root, mode="auto", journal_root=journal)
    assert (root / "objects.vstd").read_bytes() == refresh._canonical(after)
    assert recovery._phase_receipts(journal, "COMMITTED") == []
    assert (recovery._journal_base(root, journal) / "active.lock").exists()


def _covered_manifest_reference_case(root, spelling):
    """Create a covered profile referring to the target or a distinct source."""
    import os

    target = root / "objects.vstd"
    target.write_bytes(b"historical manifest bytes\n")
    if spelling == "symlink":
        reference = "manifest-symlink.vstd"
        try:
            os.symlink("objects.vstd", root / reference)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"symbolic links are unavailable: {type(exc).__name__}")
        assert os.path.samefile(target, root / reference)
    elif spelling == "hardlink":
        reference = "manifest-link.vstd"
        try:
            os.link(target, root / reference)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"hard links are unavailable: {type(exc).__name__}")
        assert os.path.samefile(target, root / reference)
    elif spelling == "case":
        reference = "OBJECTS.VSTD"
        if not (root / reference).exists() or not os.path.samefile(target, root / reference):
            pytest.skip("the filesystem does not resolve this case alias to the target")
    elif spelling == "other":
        reference = "independent.py"
        (root / reference).write_text("x = 1\n", encoding="utf-8")
    else:
        reference = "objects.vstd"
    source = root / reference
    owner = {"object_id": "owner", "kind": "VERIFIER", "specializations": [],
             "payload": {}, "operands": {}, "surfaces": ["file:" + reference],
             "reason": "Synthetic owner.", "classification": {"POLICY": {
                 "status": "APPLIES", "reason": "Reviewed.",
                 "evidence": [{"path": reference, "sha256": _digest(source.read_bytes())}],
             }}, "obligations": {}}
    graph = {"object_id": "vstd-package-graph", "kind": "GRAPH", "specializations": [],
             "payload": {}, "operands": {}, "surfaces": [], "reason": "Synthetic graph.",
             "classification": {}, "obligations": {}}
    rows = {"owner": owner, "vstd-package-graph": graph}
    graph["payload"]["source_semantic_profile"] = refresh.package_manifest_migration.source_semantic_profile(root, rows)
    before = {"node_reconciler": {"sha256": "sha256:" + "a" * 64},
              "namespace": {"objects": list(rows.values())}}
    assert refresh.package_manifest_migration._source_semantic_profile_matches_rows(
        graph["payload"]["source_semantic_profile"], before["namespace"]["objects"]
    )
    if spelling == "normalized":
        # The producer already rejects this alias. Model a separately serialized
        # and resealed manifest so publication must reject it independently.
        profile = graph["payload"]["source_semantic_profile"]
        profile["records"] = ["./" + record for record in profile["records"]]
        profile["digest"] = refresh.package_manifest_migration.value_digest(
            {name: value for name, value in profile.items() if name != "digest"}
        )
        owner["surfaces"] = ["file:./objects.vstd"]
        owner["classification"]["POLICY"]["evidence"][0]["path"] = "./objects.vstd"
    after = deepcopy(before)
    after["node_reconciler"]["sha256"] = "sha256:" + "b" * 64
    return before, after


@pytest.mark.parametrize("spelling", ["exact", "normalized", "case", "hardlink", "symlink"])
@pytest.mark.parametrize("status", ["CURRENT", "REFRESH_REQUIRED"])
def test_covered_manifest_self_reference_is_refused(tmp_path, monkeypatch, spelling, status):
    before, after = _covered_manifest_reference_case(tmp_path, spelling)
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "c" * 64)
    plan = _sealed(tmp_path, before, before if status == "CURRENT" else after, status=status)
    if spelling == "normalized":
        expected = "MANIFEST_REFRESH_SEMANTIC_PROFILE_INVALID"
    elif spelling == "hardlink":
        expected = "MANIFEST_REFRESH_SELF_REFERENCE_UNSUPPORTED|MANIFEST_REFRESH_TARGET_UNSAFE"
    else:
        expected = "MANIFEST_REFRESH_SELF_REFERENCE_UNSUPPORTED"
    with pytest.raises(refresh.ManifestRefreshError, match=expected):
        refresh._validate_publish_plan(plan)


@pytest.mark.parametrize("status", ["CURRENT", "REFRESH_REQUIRED"])
def test_covered_independent_source_is_not_a_manifest_self_reference(tmp_path, monkeypatch, status):
    before, after = _covered_manifest_reference_case(tmp_path, "other")
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "c" * 64)
    plan = _sealed(tmp_path, before, before if status == "CURRENT" else after, status=status)
    refresh._validate_publish_plan(plan)


@pytest.mark.parametrize("same_device", [True, False])
def test_profile_source_with_missing_inode_is_checked_by_device(tmp_path, monkeypatch, same_device):
    from types import SimpleNamespace

    before, _ = _covered_manifest_reference_case(tmp_path, "other")
    target = tmp_path / "objects.vstd"
    source = tmp_path / "independent.py"
    target_device = target.stat().st_dev
    original_stat = Path.stat

    def stat_with_unknown_source_inode(path, *args, **kwargs):
        if path == source:
            return SimpleNamespace(st_dev=target_device if same_device else target_device + 1, st_ino=0)
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", stat_with_unknown_source_inode)
    if same_device:
        with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_SOURCE_UNAVAILABLE"):
            refresh._require_semantic_profile_coverage(before, root=tmp_path)
    else:
        refresh._require_semantic_profile_coverage(before, root=tmp_path)


def test_missing_profiled_source_is_reported_as_unavailable(tmp_path):
    before, _ = _covered_manifest_reference_case(tmp_path, "other")
    (tmp_path / "independent.py").unlink()
    refresh._require_semantic_profile_coverage(before, root=tmp_path)
    profile = before["namespace"]["objects"][1]["payload"]["source_semantic_profile"]
    deltas = refresh._source_semantic_deltas(tmp_path, profile)
    assert any(item["path"] == "independent.py" and item["reason"] == "SOURCE_UNAVAILABLE"
               for item in deltas)


@pytest.mark.parametrize("was", ("APPLIES", "UNRESOLVED"))
def test_regeneration_never_moves_an_answer_into_does_not_apply(was):
    before = _doc({"ASSET": _row(was, "Before.", [])}, {})
    after = _doc({"ASSET": _row("DOES_NOT_APPLY", "Refuted by regeneration.", [])}, {})
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(before, after, reopened={}, regenerated=[])
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"


def test_regeneration_cannot_drop_an_authored_obligation_by_reopening_its_kind():
    applies = _row("APPLIES", "Reviewed.", ["src/changed.py"])
    bound = {"POLICY-0.1-scope": _bound("Authored.", ["src/changed.py"])}
    before = _doc({"POLICY": applies}, bound)

    kept_open = _doc({"POLICY": _row("UNRESOLVED", "Reopened.", [])}, {})
    snapshot = deepcopy((before, kept_open))
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(before, kept_open, reopened={}, regenerated=[])
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"
    assert (before, kept_open) == snapshot

    silently_dropped = _doc({"POLICY": applies}, {})
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before, silently_dropped, reopened={}, regenerated=[]
        )
    assert exc.value.code == "MANIFEST_REFRESH_OBLIGATION_DROPPED"


def test_unresolved_classification_does_not_authorize_unrelated_authored_obligation_loss():
    decision = _row("UNRESOLVED", "Unresolved.", [])
    before = _doc({"POLICY": decision},
                  {"POLICY-0.1-scope": _bound("Authored.", ["src/changed.py"])})
    after = _doc({"POLICY": decision}, {})
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OBLIGATION_DROPPED"):
        refresh._require_non_weakening(before, after, reopened={}, regenerated=[])


@pytest.mark.parametrize("mutation", ["blank", "delete"])
def test_reopening_cannot_erase_authored_preimage_without_preservation(mutation):
    before = _doc({"POLICY": _row("APPLIES", "Reviewed.", ["src/changed.py"])},
                  {"POLICY-0.1-scope": _bound("Authored.", ["src/changed.py"])})
    after = deepcopy(before)
    row = after["namespace"]["objects"][0]
    if mutation == "blank":
        row["obligations"]["POLICY-0.1-scope"] = {
            "reason": "", "evidence": [], "declaration": {"scope": ""},
        }
    else:
        del row["obligations"]["POLICY-0.1-scope"]
    reopened = {"vstd-owner": (frozenset(), frozenset({"POLICY-0.1-scope"}))}
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OBLIGATION_"):
        refresh._require_non_weakening(before, after, reopened=reopened, regenerated=[])


def test_regeneration_does_not_relax_the_default_or_structural_comparisons():
    applies = _row("APPLIES", "Reviewed.", ["src/changed.py"])
    before = _doc({"POLICY": applies}, {})
    reworded = _doc({"POLICY": _row("APPLIES", "Reworded.", ["src/changed.py"])}, {})
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(before, reworded, reopened={})
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"

    retyped = _doc({"POLICY": applies}, {})
    retyped["namespace"]["objects"][0]["kind"] = "ASSET"
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(before, retyped, reopened={}, regenerated=[])
    assert exc.value.code == "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED"

    emptied = _doc({"POLICY": applies}, {})
    emptied["namespace"]["objects"][0]["surfaces"] = []
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(before, emptied, reopened={}, regenerated=[])
    assert exc.value.code == "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED"


def test_regeneration_accepts_only_closed_reviewed_representation_transitions():
    migration = refresh.package_manifest_migration
    transitions = migration._PRE_APPLICABILITY_REPRESENTATION_ROLES
    expected_ids = {
        "vstd-accelerator-profile-reader",
        "vstd-accelerator-profile-registry",
        "vstd-accessibility-artifact-reader",
        "vstd-added-kind-behavioral-verifier",
        "vstd-javascript-parser-protocol",
        "vstd-object-obligation-inventory",
        "vstd-package-manifest-migration-controller",
        "vstd-polish-findings-projection",
        "vstd-systems-parser-protocol",
        "vstd-vgsat-native-verifier-adapters",
        "vstd-vgsat-public-result-records",
        "vstd-workflow-parser-protocol",
    }
    assert set(transitions) == expected_ids

    specs = {
        spec.object_id: spec
        for spec in migration.package_semantic_ownership.SEMANTIC_OWNERSHIP_SPECS
    }
    for object_id, prior_role in transitions.items():
        current_role = specs[object_id].representation_role
        assert migration._is_exact_reviewed_representation_role_transition(
            object_id,
            {"representation_role": prior_role},
            {"representation_role": current_role},
        )

    object_id = "vstd-accelerator-profile-reader"
    before = _doc({}, {})
    after = _doc({}, {})
    for document in (before, after):
        document["namespace"]["objects"][0]["object_id"] = object_id
    before["namespace"]["objects"][0]["payload"] = {
        "representation_role": transitions[object_id]
    }
    after["namespace"]["objects"][0]["payload"] = {
        "representation_role": specs[object_id].representation_role
    }

    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(before, after, reopened={})
    assert exc.value.code == "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED"

    regenerated: list[dict] = []
    refresh._require_non_weakening(
        before, after, reopened={}, regenerated=regenerated
    )
    assert regenerated == [{
        "stage": "regeneration",
        "gap": "OBJECT_REPRESENTATION_ROLE_REGENERATED",
        "object_id": object_id,
    }]

    after["namespace"]["objects"][0]["payload"] = {
        "representation_role": specs[object_id].representation_role + " substituted"
    }
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(before, after, reopened={}, regenerated=[])
    assert exc.value.code == "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED"


def test_polish_parser_records_review_gaps_by_default_and_can_refuse():
    from verifier.runtime import self_polish_tiers

    parser = self_polish_tiers.build_self_polish_tier_parser()
    for tier in ("0", "1", "2", "3"):
        assert parser.parse_args([tier]).manifest_review_policy == "record"
        refused = parser.parse_args([tier, "--manifest-review-policy", "refuse"])
        assert refused.manifest_review_policy == "refuse"
    with pytest.raises(SystemExit):
        parser.parse_args(["0", "--manifest-review-policy", "forgive"])


def test_polish_hands_the_selected_policy_to_the_refresh(tmp_path, monkeypatch):
    from verifier.runtime import self_polish_tiers

    seen = []

    def ensure(root, **kwargs):
        seen.append(kwargs)
        raise refresh.ManifestRefreshError("STOP_HERE")

    monkeypatch.setattr(refresh, "ensure_current_manifest", ensure)
    for flags, expected in (([], "record"), (["--manifest-review-policy", "refuse"], "refuse")):
        self_polish_tiers.handle_self_polish_tier_argv(
            ["0", "--source-root", str(tmp_path), *flags]
        )
    assert [call["review_policy"] for call in seen] == ["record", "refuse"]


def _graph_row(records: list[str]) -> dict:
    return {
        "object_id": "vstd-package-graph",
        "kind": "GRAPH",
        "payload": {
            "source_refresh_coordinate": "sha256:" + records[0][-1] * 64,
            "source_semantic_profile": _profile_with(records),
        },
    }


def _profile_with(records: list[str]) -> dict:
    from verifier.runtime import package_manifest_migration, tier_zero_profile

    binding_set = tier_zero_profile.canonical_bytes(
        [{"classifications": [], "obligations": [], "object_id": "a"}]
    ).decode("utf-8")
    profile = {
        "schema_version": package_manifest_migration.SOURCE_SEMANTIC_PROFILE_SCHEMA,
        "reason": "Test profile.",
        "binding_sets": [binding_set],
        "records": records,
    }
    profile["digest"] = tier_zero_profile.value_digest(profile)
    return profile


def _record(path: str, digit: str) -> str:
    return "\t".join((path, "byte-exact", "sha256:" + digit * 64, "0"))


def test_retired_surfaces_need_a_changed_or_departed_source_file():
    prior = _graph_semantic_identities_for(
        [_record("src/a.py", "1"), _record("src/b.py", "2"), _record("src/c.py", "3")]
    )
    current = _graph_semantic_identities_for(
        [_record("src/a.py", "9"), _record("src/b.py", "2")]
    )
    surfaces = ["python:src/a.py:f", "python:src/b.py:g", "python:src/c.py:h"]

    # a.py changed meaning and c.py left the profile, so their surfaces may retire.
    assert refresh._retired_surface_paths(
        [surfaces[0], surfaces[2]], [surfaces[1]], prior, current
    ) == ["src/a.py", "src/c.py"]
    # b.py is semantically identical, so losing its surface is a lost route.
    assert (
        refresh._retired_surface_paths([surfaces[1]], [], prior, current) is None
    )
    # A surface in a file that was never profiled cannot be shown to have changed.
    assert (
        refresh._retired_surface_paths(["python:src/z.py:f"], [], prior, current)
        is None
    )
    # Nothing dropped retires nothing.
    assert refresh._retired_surface_paths(surfaces, surfaces, prior, current) == []


def test_unprofiled_surface_retirement_requires_the_exact_reviewed_replacements():
    transition = refresh._REVIEWED_SURFACE_RETIREMENTS["vstd-package-object"]
    prior = list(transition)
    current = list(transition.values())
    assert refresh._reviewed_surface_retirement_paths(
        "vstd-package-object", prior, current
    ) == [
        "tests/test_package_semantic_ownership_aggregate.py",
        "tests/test_package_semantic_ownership_domains_agency_collective.py",
    ]

    missing_replacement = current[:-1]
    assert refresh._reviewed_surface_retirement_paths(
        "vstd-package-object", prior, missing_replacement
    ) is None
    substituted = [*current[:-1], current[-1] + "_substituted"]
    assert refresh._reviewed_surface_retirement_paths(
        "vstd-package-object", prior, substituted
    ) is None
    assert refresh._reviewed_surface_retirement_paths(
        "vstd-other", prior, current
    ) is None


def _graph_semantic_identities_for(records: list[str]) -> dict:
    return refresh._graph_semantic_identities(
        {"vstd-package-graph": _graph_row(records)}
    )


def _launch(launch_id: str, **fields) -> dict:
    return {"launch_id": launch_id, "line": 1, "necessity_reason": "Needed.", **fields}


def _harness(launches: list[dict], **payload) -> dict:
    return {
        **payload,
        "direct_launch_denominator": {
            "schema_version": "denominator-1",
            "profile": "profile-1",
            "launches": launches,
        },
    }


def test_launch_denominator_regeneration_names_added_removed_and_changed():
    prior = _harness([_launch("a"), _launch("b"), _launch("c")])
    current = _harness([_launch("a"), _launch("b", line=9), _launch("d")])

    assert refresh._harness_launches_regenerated(prior, current) == {
        "added": ["d"],
        "removed": ["c"],
        "changed": ["b"],
    }
    assert refresh._harness_launches_regenerated(prior, prior) == {
        "added": [],
        "removed": [],
        "changed": [],
    }


def test_launch_denominator_regeneration_refuses_any_other_payload_change():
    prior = _harness([_launch("a")], other="kept")
    assert refresh._harness_launches_regenerated(
        prior, _harness([_launch("a")], other="altered")
    ) is None
    wrong_profile = _harness([_launch("a")], other="kept")
    wrong_profile["direct_launch_denominator"]["profile"] = "profile-2"
    assert refresh._harness_launches_regenerated(prior, wrong_profile) is None
    duplicated = _harness([_launch("a"), _launch("a")], other="kept")
    assert refresh._harness_launches_regenerated(prior, duplicated) is None


def test_regeneration_records_retired_surfaces_and_launch_changes():
    applies = _row("APPLIES", "Reviewed.", ["src/a.py"])
    before = _doc({"POLICY": applies}, {})
    after = _doc({"POLICY": applies}, {})
    before["namespace"]["objects"][0]["surfaces"] = ["python:src/a.py:f"]
    after["namespace"]["objects"][0]["surfaces"] = []
    for document, digit in ((before, "1"), (after, "2")):
        graph = _graph_row([_record("src/a.py", digit)])
        profile = graph["payload"]["source_semantic_profile"]
        profile["binding_sets"] = [refresh.tier_zero_profile.canonical_bytes([{
            "object_id": "vstd-owner", "classifications": ["POLICY"], "obligations": [],
        }]).decode("utf-8")]
        profile["digest"] = refresh.tier_zero_profile.value_digest(
            {key: value for key, value in profile.items() if key != "digest"}
        )
        document["namespace"]["objects"].append(graph)
    harness_before = _doc({}, {})["namespace"]["objects"][0]
    harness_after = _doc({}, {})["namespace"]["objects"][0]
    for row, launches in ((harness_before, [_launch("a")]), (harness_after, [_launch("b")])):
        row["object_id"] = "vstd-harness"
        row["payload"] = _harness(launches)
        row["surfaces"] = []
    before["namespace"]["objects"].append(harness_before)
    after["namespace"]["objects"].append(harness_after)

    regenerated: list[dict] = []
    refresh._require_non_weakening(before, after, reopened={}, regenerated=regenerated)

    assert regenerated == [
        {
            "stage": "regeneration",
            "gap": "SURFACES_RETIRED",
            "object_id": "vstd-owner",
            "paths": ["src/a.py"],
        },
        {
            "stage": "regeneration",
            "gap": "LAUNCH_DENOMINATOR_REGENERATED",
            "object_id": "vstd-harness",
            "added": ["b"],
            "removed": ["a"],
            "changed": [],
        },
    ]


def _sealed(tmp_path, before_document, after_document, **extra):
    """A genuinely sealed refresh plan over a real target file."""

    import stat

    root = tmp_path.resolve()
    target = root / "objects.vstd"
    before = refresh._canonical(before_document)
    after = refresh._canonical(after_document)
    target.write_bytes(before)
    return refresh._seal_plan({
        "schema_version": refresh.PLAN_SCHEMA,
        "root": root,
        "target": target,
        "before": before,
        "after": after,
        "before_digest": _digest(before),
        "after_digest": _digest(after),
        "source_census_digest": _CENSUS,
        "mechanism_digest": refresh._mechanism_digest(),
        "source_binding": {
            "status": "BOUND",
            "opening_census_digest": _CENSUS,
            "closing_census_digest": _CENSUS,
            "unavailable": None,
        },
        "status": "REFRESH_REQUIRED",
        "target_mode": stat.S_IMODE(target.stat().st_mode),
        **extra,
    })


def _reworded_pair():
    applies = _row("APPLIES", "Reviewed.", ["src/changed.py"])
    reworded = _row("UNRESOLVED", "Reopened by regeneration.", [])
    return _doc({"POLICY": applies}, {}), _doc({"POLICY": reworded}, {})


def _authored_replacement_pair(mutation: str):
    before = _doc(
        {"POLICY": _row("APPLIES", "Reviewed.", ["src/changed.py"])},
        {"POLICY-0.1-scope": _bound("Authored.", ["src/changed.py"])},
    )
    after = deepcopy(before)
    binding = after["namespace"]["objects"][0]["obligations"]["POLICY-0.1-scope"]
    if mutation == "reason":
        binding["reason"] = "Replaced."
    elif mutation == "declaration":
        binding["declaration"]["scope"] = ""
    elif mutation == "evidence_path":
        binding["evidence"][0]["path"] = "src/other.py"
    elif mutation == "sha_only":
        binding["evidence"][0]["sha256"] = "sha256:" + "1" * 64
    return before, after


def _attach_complete_source_profiles(root, before, after):
    """Bind the synthetic answers to a real source before and after its edit."""
    source = root / "src" / "changed.py"
    source.parent.mkdir(parents=True, exist_ok=True)
    for document, text in ((before, "def f():\n    return 1\n"),
                           (after, "def f():\n    return 2\n")):
        source.write_text(text, encoding="utf-8")
        graph = _graph_row([_record("src/changed.py", "1")])
        document["namespace"]["objects"].append(graph)
        rows = {row["object_id"]: row for row in document["namespace"]["objects"]}
        graph["payload"]["source_semantic_profile"] = (
            refresh.package_manifest_migration.source_semantic_profile(root, rows)
        )


@pytest.mark.parametrize("mutation", ["reason", "declaration", "evidence_path"])
def test_record_guard_refuses_unaccounted_authored_obligation_changes(mutation):
    before, after = _authored_replacement_pair(mutation)
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OBLIGATION_CHANGED"):
        refresh._require_non_weakening(before, after, reopened={}, regenerated=[], source_digests=_SOURCE_DIGESTS)


@pytest.mark.parametrize("mutation", ["reason", "declaration", "evidence_path"])
def test_record_publication_refuses_unaccounted_authored_change(
    tmp_path, monkeypatch, mutation,
):
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "c" * 64)
    monkeypatch.setattr(refresh.package_manifest_migration, "_capture_source_inventory",
                        lambda _: {"inventory": _SOURCE_DIGESTS})
    monkeypatch.setattr(refresh, "_source_coordinate", lambda _: (_CENSUS, {}))
    before, after = _authored_replacement_pair(mutation)
    root = tmp_path / "repository"
    root.mkdir()
    plan = _sealed(root, before, after, review_policy="record", review_gaps=[])
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OBLIGATION_CHANGED"):
        refresh.publish_manifest_refresh(plan, journal_root=tmp_path / "journal")
    assert (root / "objects.vstd").read_bytes() == refresh._canonical(before)
    assert not (tmp_path / "journal").exists()


def test_unrelated_reopened_obligation_cannot_authorize_authored_change():
    before, after = _authored_replacement_pair("reason")
    reopened = {"vstd-owner": (frozenset(), frozenset({"POLICY-0.2-other"}))}
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OBLIGATION_CHANGED"):
        refresh._require_non_weakening(before, after, reopened=reopened, regenerated=[], source_digests=_SOURCE_DIGESTS)


def test_record_review_gaps_are_sealed_against_mutation(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "c" * 64)
    monkeypatch.setattr(refresh.package_manifest_migration, "_capture_source_inventory",
                        lambda _: {"inventory": _SOURCE_DIGESTS})
    before, after = _authored_replacement_pair("reason")
    root = tmp_path / "repository"
    root.mkdir()
    plan = _sealed(root, before, after, review_policy="record", review_gaps=[])
    plan["review_gaps"].append({"gap": "forged"})
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_PLAN_MUTATED"):
        refresh._validate_publish_plan(plan)


def test_sealed_forged_review_gap_does_not_authorize_obligation_rewrite(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "c" * 64)
    monkeypatch.setattr(refresh.package_manifest_migration, "_capture_source_inventory",
                        lambda _: {"inventory": _SOURCE_DIGESTS})
    before, after = _authored_replacement_pair("reason")
    root = tmp_path / "repository"
    root.mkdir()
    plan = _sealed(root, before, after, review_policy="record", review_gaps=[{
        "gap": "SOURCE_SEMANTICS_CHANGED", "object_id": "vstd-owner",
        "obligations": ["POLICY-0.1-scope"],
    }])
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OBLIGATION_CHANGED"):
        refresh._validate_publish_plan(plan)


@pytest.mark.parametrize("mutation", ["object_reason", "classification_reason", "classification_path", "reopened_reason", "reopened_status"])
def test_record_publication_preserves_existing_classification_and_owner_reason(
    tmp_path, monkeypatch, mutation,
):
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "c" * 64)
    monkeypatch.setattr(refresh.package_manifest_migration, "_capture_source_inventory",
                        lambda _: {"inventory": _SOURCE_DIGESTS})
    monkeypatch.setattr(refresh, "_source_coordinate", lambda _: (_CENSUS, {}))
    before, after = _authored_replacement_pair("sha_only")
    row = after["namespace"]["objects"][0]
    if mutation == "object_reason":
        row["reason"] = "Replacement owner reason."
    elif mutation in {"classification_reason", "reopened_reason"}:
        row["classification"]["POLICY"]["reason"] = "Replacement reason."
    elif mutation == "classification_path":
        row["classification"]["POLICY"]["evidence"][0]["path"] = "src/other.py"
    else:
        row["classification"]["POLICY"]["status"] = "UNRESOLVED"
    if mutation.startswith("reopened_"):
        monkeypatch.setattr(refresh, "_source_semantic_deltas", lambda *_: [{
            **_DELTA, "obligations": [],
        }])
    root = tmp_path / "repository"
    root.mkdir()
    if mutation.startswith("reopened_"):
        _attach_complete_source_profiles(root, before, after)
    plan = _sealed(root, before, after, review_policy="record", review_gaps=[])
    expected = "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED" if mutation == "object_reason" else "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"
    with pytest.raises(refresh.ManifestRefreshError, match=expected):
        refresh.publish_manifest_refresh(plan, journal_root=tmp_path / "journal")
    assert (root / "objects.vstd").read_bytes() == refresh._canonical(before)
    assert not (tmp_path / "journal").exists()


def test_record_sha_only_binding_is_allowed_without_semantic_reopening(tmp_path, monkeypatch):
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "c" * 64)
    monkeypatch.setattr(refresh.package_manifest_migration, "_capture_source_inventory",
                        lambda _: {"inventory": _SOURCE_DIGESTS})
    before, after = _authored_replacement_pair("sha_only")
    root = tmp_path / "repository"
    root.mkdir()
    refresh._validate_publish_plan(_sealed(root, before, after, review_policy="record"))


@pytest.mark.parametrize("replacement", ["blank", "sha_only", "reason"])
def test_publish_recomputes_exact_reopening_and_does_not_readopt_unreviewed_answer(
    tmp_path, monkeypatch, replacement,
):
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "c" * 64)
    monkeypatch.setattr(refresh.package_manifest_migration, "_capture_source_inventory",
                        lambda _: {"inventory": _SOURCE_DIGESTS})
    monkeypatch.setattr(refresh, "_source_coordinate", lambda _: (_CENSUS, {}))
    monkeypatch.setattr(refresh, "_source_semantic_deltas", lambda *_: [{
        **_DELTA, "classifications": [],
    }])
    before, after = _authored_replacement_pair(replacement)
    if replacement == "blank":
        after["namespace"]["objects"][0]["obligations"]["POLICY-0.1-scope"] = {
            "reason": "", "evidence": [], "declaration": {"scope": ""},
        }
    root = tmp_path / "repository"
    root.mkdir()
    _attach_complete_source_profiles(root, before, after)
    plan = _sealed(root, before, after, review_policy="record", review_gaps=[])
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OBLIGATION_CHANGED"):
        refresh.publish_manifest_refresh(plan, journal_root=tmp_path / "journal")
    assert (root / "objects.vstd").read_bytes() == refresh._canonical(before)


def test_recovery_refuses_previously_published_unaccounted_authored_change(tmp_path, monkeypatch):
    import test_package_manifest_refresh_recovery as recovery

    root = tmp_path / "repo"
    root.mkdir()
    before, after = _authored_replacement_pair("reason")
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: recovery._MECHANISM)
    monkeypatch.setattr(refresh, "_source_coordinate", lambda _: (_CENSUS, {}))
    monkeypatch.setattr(refresh.package_manifest_migration, "_capture_source_inventory",
                        lambda _: {"inventory": _SOURCE_DIGESTS})
    plan = _sealed(root, before, after, review_policy="record")
    journal = tmp_path / "journal"
    original_compare = refresh._require_plan_non_weakening
    original_replace = refresh.os.replace
    # Emulate an interrupted historical publisher that accepted this unsafe plan.
    monkeypatch.setattr(refresh, "_require_plan_non_weakening", lambda _plan, _before, _after, *, before_bytes=None, after_bytes=None: None)

    def replace_then_interrupt(source, destination):
        original_replace(source, destination)
        raise KeyboardInterrupt

    monkeypatch.setattr(refresh.os, "replace", replace_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        refresh.publish_manifest_refresh(plan, journal_root=journal)
    assert (root / "objects.vstd").read_bytes() == refresh._canonical(after)
    monkeypatch.setattr(refresh, "_require_plan_non_weakening", original_compare)
    monkeypatch.setattr(refresh.os, "replace", original_replace)
    monkeypatch.setattr(refresh, "inspect_manifest_refresh",
                        lambda _: recovery._plan(root, current=True, source=_CENSUS))
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OBLIGATION_CHANGED"):
        refresh.ensure_current_manifest(root, mode="auto", journal_root=journal)
    assert (root / "objects.vstd").read_bytes() == refresh._canonical(after)
    assert recovery._phase_receipts(journal, "COMMITTED") == []


def test_interrupted_safe_record_reopening_fails_closed_during_recovery(tmp_path, monkeypatch):
    import test_package_manifest_refresh_recovery as recovery

    root = tmp_path / "repo"
    root.mkdir()
    before, after = _exact_semantic_catalog_role_pair()
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: recovery._MECHANISM)
    monkeypatch.setattr(refresh, "_source_coordinate", lambda _: (_CENSUS, {}))
    monkeypatch.setattr(refresh.package_manifest_migration, "_capture_source_inventory",
                        lambda _: {"inventory": _SOURCE_DIGESTS})
    plan = _sealed(root, before, after, review_policy="record")
    journal = tmp_path / "journal"
    original_replace = refresh.os.replace

    def replace_then_interrupt(source, destination):
        original_replace(source, destination)
        raise KeyboardInterrupt

    monkeypatch.setattr(refresh.os, "replace", replace_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        refresh.publish_manifest_refresh(plan, journal_root=journal)
    assert (root / "objects.vstd").read_bytes() == refresh._canonical(after)
    monkeypatch.setattr(refresh.os, "replace", original_replace)
    monkeypatch.setattr(refresh, "inspect_manifest_refresh",
                        lambda _: recovery._plan(root, current=True, source=_CENSUS))
    # A CURRENT recovery plan does not retain record policy.  It refuses rather
    # than inventing authority from an unsealed journal hint.
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_SPECIALIZATION_DROPPED"):
        refresh.ensure_current_manifest(root, mode="auto", journal_root=journal)
    assert (root / "objects.vstd").read_bytes() == refresh._canonical(after)
    assert recovery._phase_receipts(journal, "COMMITTED") == []
    assert (recovery._journal_base(root, journal) / "active.lock").exists()


def test_public_plan_keeps_review_policy_and_gaps_out_of_the_journal(tmp_path):
    before, after = _reworded_pair()
    plan = _sealed(
        tmp_path, before, after, review_policy="record", review_gaps=[{"gap": "x"}]
    )

    assert "review_policy" not in refresh._public_plan(plan)
    assert "review_gaps" not in refresh._public_plan(plan)


def test_the_review_policy_is_sealed_into_the_plan(tmp_path):
    before, after = _reworded_pair()
    strict = _sealed(tmp_path, before, after)
    recording = _sealed(tmp_path, before, after, review_policy="record")

    assert strict["plan_seal"] != recording["plan_seal"]
    forged = dict(strict)
    forged["review_policy"] = "record"
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._validate_publish_plan(forged)
    assert exc.value.code == "MANIFEST_REFRESH_PLAN_MUTATED"


def test_recording_policy_does_not_authorize_owner_reason_replacement(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "c" * 64)
    before, after = _reworded_pair()
    after["namespace"]["objects"][0]["reason"] = "Regenerated owner reason."

    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._validate_publish_plan(_sealed(tmp_path, before, after))
    assert exc.value.code == "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED"

    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._validate_publish_plan(
            _sealed(tmp_path, before, after, review_policy="record")
        )
    assert exc.value.code == "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED"
    assert (tmp_path / "objects.vstd").read_bytes() == refresh._canonical(before)


_SOURCE_DIGESTS = {"src/changed.py": "sha256:" + "0" * 64}


def _reopened_then_refuted(refutation: dict) -> tuple[dict, dict]:
    """A reopened kind (and its blanked obligation) that regeneration answers again."""

    blank = {"reason": "", "evidence": [], "declaration": {"scope": ""}}
    reopened = _row("UNRESOLVED", "Reopened: the semantics changed.", [])
    return (
        _doc({"POLICY": reopened}, {"POLICY-0.1-scope": blank}),
        _doc({"POLICY": refutation}, {}),
    )


def test_current_bound_evidence_does_not_authorize_reanswering_populated_classification():
    before, after = _reopened_then_refuted(
        _row("DOES_NOT_APPLY", "Refuted at the current bytes.", ["src/changed.py"])
    )

    regenerated: list[dict] = []
    snapshot = deepcopy((before, after))
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before, after, reopened={}, regenerated=regenerated,
            source_digests=_SOURCE_DIGESTS,
        )
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"
    assert regenerated == [] and (before, after) == snapshot


@pytest.mark.parametrize("refutation,digests", [
    # No evidence at all: a bare DOES_NOT_APPLY would be authored by the generator.
    (_row("DOES_NOT_APPLY", "Bare.", []), _SOURCE_DIGESTS),
    # Evidence that is not the current bytes of that source.
    (_row("DOES_NOT_APPLY", "Stale.", ["src/changed.py"]),
     {"src/changed.py": "sha256:" + "1" * 64}),
    # Evidence for a path the current inventory does not contain.
    (_row("DOES_NOT_APPLY", "Absent.", ["src/changed.py"]), {}),
    # Nothing to compare against: the caller supplied no inventory.
    (_row("DOES_NOT_APPLY", "Unchecked.", ["src/changed.py"]), None),
])
def test_regeneration_refuses_a_refutation_not_bound_to_current_source(refutation, digests):
    before, after = _reopened_then_refuted(refutation)
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before, after, reopened={}, regenerated=[], source_digests=digests
        )
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"


def test_regeneration_does_not_turn_an_answered_kind_into_a_refutation():
    applies = _row("APPLIES", "Reviewed.", ["src/changed.py"])
    refuted = _row("DOES_NOT_APPLY", "Refuted.", ["src/changed.py"])
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            _doc({"POLICY": applies}, {}), _doc({"POLICY": refuted}, {}),
            reopened={}, regenerated=[], source_digests=_SOURCE_DIGESTS,
        )
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"


def test_documented_retention_does_not_authorize_source_refutation_reversal():
    applies = _row("APPLIES", "Reviewed.", ["src/changed.py"])
    refuted = _row("DOES_NOT_APPLY", "Source-only refutation.", ["src/changed.py"])
    prior_binding = _bound("objects.vstd APPLIES.", ["src/changed.py"])
    retained_binding = _bound("reasons.vstd retains demand.", ["src/changed.py"])
    before = _doc(
        {"POLICY": applies}, {"POLICY-0.1-scope": prior_binding}
    )
    after = _doc(
        {"POLICY": refuted}, {"POLICY-0.1-scope": retained_binding}
    )

    regenerated: list[dict] = []
    snapshot = deepcopy((before, after))
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before, after, reopened={}, regenerated=regenerated,
            source_digests=_SOURCE_DIGESTS,
            documented_retention_keys=frozenset({("vstd-owner", "POLICY")}),
        )
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"
    assert regenerated == [] and (before, after) == snapshot

    for keys, digests in (
        (frozenset({("vstd-owner", "ASSET")}), _SOURCE_DIGESTS),
        (frozenset({("vstd-owner", "POLICY")}), {
            "src/changed.py": "sha256:" + "1" * 64
        }),
    ):
        with pytest.raises(refresh.ManifestRefreshError) as exc:
            refresh._require_non_weakening(
                before,
                after,
                reopened={},
                regenerated=[],
                source_digests=digests,
                documented_retention_keys=keys,
            )
        assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"


def _documented_withdrawal_pair(
    *, reason_id: str = "tier0-policy-owner",
) -> tuple[dict, dict, dict, dict, dict]:
    refuted = _row(
        "DOES_NOT_APPLY", "Current source refutes POLICY.", ["src/changed.py"]
    )
    registry = refresh.namespace_contracts.namespace_registry()
    obligations = {}
    for requirement in refresh.namespace_contracts.requirements_for(
        registry, ("POLICY",)
    ):
        if requirement["kind"] != "POLICY":
            continue
        obligations[requirement["id"]] = {
            "reason": (
                "reasons.vstd:"
                + reason_id
                + "; fulfillment NOT_ESTABLISHED."
            ),
            "evidence": refuted["evidence"],
            "declaration": {
                field: "NOT_ESTABLISHED"
                for field in requirement["declaration_fields"]
            },
        }
    authority = {
        "path": "reasons.vstd",
        "sha256": "sha256:" + "9" * 64,
        "ir_digest": "sha256:" + "8" * 64,
        "withdrawals": {("vstd-owner", "POLICY"): reason_id},
    }
    digests = {
        **_SOURCE_DIGESTS,
        "reasons.vstd": authority["sha256"],
    }
    observed = {
        "surfaces": [{
            "surface_id": "file:src/changed.py",
            "path": "src/changed.py",
            "source_kinds": [],
        }],
    }
    return (
        _doc({"POLICY": refuted}, obligations),
        _doc({"POLICY": refuted}, {}),
        authority,
        digests,
        observed,
    )


def test_documented_withdrawal_authority_uses_the_full_registered_denominator(
    tmp_path, monkeypatch
):
    from verifier.runtime.tier_zero_reasoning import integration

    (tmp_path / "reasons.vstd").write_text("checked by selector", encoding="utf-8")
    selection = integration.RootReasonSelection(
        authority={
            "path": "reasons.vstd",
            "sha256": "sha256:" + "9" * 64,
        },
        ir={"reasons": []},
        ir_digest="sha256:" + "8" * 64,
        classification_decisions=(
            {
                "reason_id": "added-kind-denial",
                "object_id": "vstd-owner",
                "object_kind": "ACTUATOR",
                "decision": "DOES_NOT_APPLY",
            },
            {
                "reason_id": "unregistered-denial",
                "object_id": "vstd-owner",
                "object_kind": "NOT_A_KIND",
                "decision": "DOES_NOT_APPLY",
            },
        ),
        obligation_decisions=(),
    )
    monkeypatch.setattr(integration, "select_root_reasons", lambda root: selection)

    authority = refresh._documented_withdrawal_authority(tmp_path)

    assert authority is not None
    assert authority["withdrawals"] == {
        ("vstd-owner", "ACTUATOR"): "added-kind-denial"
    }


def test_checked_documented_denial_cannot_erase_nonblank_generated_retention():
    before, after, authority, digests, observed = _documented_withdrawal_pair()
    # Even complete empty REQUIRED authority does not erase a nonblank answer.
    authority["required"] = frozenset()
    snapshot = deepcopy((before, after))
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before, after, reopened={}, regenerated=[],
            source_digests=digests, observed=observed,
            documented_withdrawal_authority=authority,
        )
    assert exc.value.code == "MANIFEST_REFRESH_OBLIGATION_DROPPED"
    assert (before, after) == snapshot


@pytest.mark.parametrize(
    "mutation",
    [
        "reason-id",
        "authored-binding",
        "partial-denominator",
        "independent-specialization",
        "independent-source-kind",
        "stale-refutation",
    ],
)
def test_documented_denial_never_withdraws_a_nonexact_or_independent_obligation(
    mutation,
):
    before, after, authority, digests, observed = _documented_withdrawal_pair()
    if mutation == "reason-id":
        authority["withdrawals"][("vstd-owner", "POLICY")] = "other-reason"
    elif mutation == "authored-binding":
        next(iter(before["namespace"]["objects"][0]["obligations"].values()))[
            "declaration"
        ]["scope"] = "Authored."
    elif mutation == "partial-denominator":
        before["namespace"]["objects"][0]["obligations"].popitem()
    elif mutation == "independent-specialization":
        for document in (before, after):
            document["namespace"]["objects"][0]["specializations"] = ["POLICY"]
    elif mutation == "independent-source-kind":
        observed["surfaces"][0]["source_kinds"] = ["POLICY"]
    elif mutation == "stale-refutation":
        after["namespace"]["objects"][0]["classification"]["POLICY"][
            "evidence"
        ][0]["sha256"] = "sha256:" + "1" * 64

    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before,
            after,
            reopened={},
            regenerated=[],
            source_digests=digests,
            observed=observed,
            documented_withdrawal_authority=authority,
        )
    assert exc.value.code in {
        "MANIFEST_REFRESH_OBLIGATION_DROPPED",
        "MANIFEST_REFRESH_CLASSIFICATION_CHANGED",
    }


def test_documented_denial_authority_must_match_the_bound_reason_bytes():
    before, after, authority, digests, observed = _documented_withdrawal_pair()
    digests["reasons.vstd"] = "sha256:" + "7" * 64

    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before,
            after,
            reopened={},
            regenerated=[],
            source_digests=digests,
            observed=observed,
            documented_withdrawal_authority=authority,
        )
    assert exc.value.code == "MANIFEST_REFRESH_DOCUMENTED_WITHDRAWAL_INVALID"


def test_publication_inventory_does_not_authorize_reanswered_refutation(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(refresh, "_mechanism_digest", lambda: "sha256:" + "c" * 64)
    before, after = _reopened_then_refuted(
        _row("DOES_NOT_APPLY", "Refuted at the current bytes.", ["src/changed.py"])
    )
    plan = _sealed(tmp_path, before, after, review_policy="record")
    seen: list = []

    def inventory(digests):
        def capture(root):
            seen.append(root)
            return {"inventory": dict(digests), "census_digest": _CENSUS, "unavailable": None}
        return capture

    migration = refresh.package_manifest_migration
    monkeypatch.setattr(migration, "_capture_source_inventory", inventory(_SOURCE_DIGESTS))
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._validate_publish_plan(plan)
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"
    assert seen == [tmp_path.resolve()]

    # The source moved after planning: the refutation no longer cites the current bytes.
    monkeypatch.setattr(
        migration, "_capture_source_inventory",
        inventory({"src/changed.py": "sha256:" + "1" * 64}),
    )
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._validate_publish_plan(plan)
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"


_REOPENED_POLICY = {
    "vstd-owner": (frozenset({"POLICY"}), frozenset({"POLICY-0.1-scope"}))
}


def _reviewed_then_regenerated(answer: dict) -> tuple[dict, dict]:
    """A reviewed kind whose cited source changed, answered again in the same pass."""

    bound = {
        "reason": "Authored.",
        "evidence": _row("APPLIES", "", ["src/changed.py"])["evidence"],
        "declaration": {"scope": "Authored."},
    }
    blank = {"reason": "", "evidence": [], "declaration": {"scope": ""}}
    return (
        _doc({"POLICY": _row("APPLIES", "Reviewed.", ["src/changed.py"])},
             {"POLICY-0.1-scope": bound}),
        _doc({"POLICY": answer}, {"POLICY-0.1-scope": blank}),
    )


def test_reopened_kind_cannot_be_reanswered_without_preserved_preimage_authority():
    for answer in (
        _row("UNRESOLVED", "Reopened.", []),
        _row("APPLIES", "Re-reviewed on the new bytes.", ["src/changed.py"]),
        _row("DOES_NOT_APPLY", "Refuted at the new bytes.", ["src/changed.py"]),
    ):
        before, after = _reviewed_then_regenerated(answer)
        snapshot = deepcopy((before, after))
        with pytest.raises(refresh.ManifestRefreshError) as exc:
            refresh._require_non_weakening(
                before, after, reopened=_REOPENED_POLICY, regenerated=[],
                source_digests=_SOURCE_DIGESTS,
            )
        assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"
        assert (before, after) == snapshot


@pytest.mark.parametrize("refutation,digests", [
    (_row("DOES_NOT_APPLY", "Bare.", []), _SOURCE_DIGESTS),
    (_row("DOES_NOT_APPLY", "Stale.", ["src/changed.py"]),
     {"src/changed.py": "sha256:" + "1" * 64}),
    (_row("DOES_NOT_APPLY", "Unchecked.", ["src/changed.py"]), None),
])
def test_a_reopened_kind_is_not_a_free_pass_to_an_unbound_refutation(refutation, digests):
    before, after = _reviewed_then_regenerated(refutation)
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before, after, reopened=_REOPENED_POLICY, regenerated=[],
            source_digests=digests,
        )
    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"


def _exact_semantic_catalog_role_pair(
    object_id: str = "vstd-object-context-closure",
    *,
    extra_role: str = "TRANSACTION",
) -> tuple[dict, dict]:
    spec = next(
        item
        for item in refresh.package_semantic_ownership.SEMANTIC_OWNERSHIP_SPECS
        if item.object_id == object_id
    )
    before = _doc({}, {})
    after = _doc({}, {})
    for document in (before, after):
        row = document["namespace"]["objects"][0]
        row.update(
            {
                "object_id": spec.object_id,
                "kind": spec.primary_kind,
                "payload": {"representation_role": spec.representation_role},
                "reason": (
                    spec.necessity_reason
                    + " Boundary: "
                    + spec.consequence_boundary
                ),
                "surfaces": ["file:" + path for path in spec.owned_paths],
                "specializations": list(spec.specializations),
                "operands": {
                    role: list(targets) for role, targets in spec.operands
                },
            }
        )
    before["namespace"]["objects"][0]["specializations"].append(extra_role)
    return before, after


def test_regeneration_retires_only_an_exact_catalog_unreviewed_extra_role():
    before, after = _exact_semantic_catalog_role_pair()
    regenerated: list[dict] = []

    refresh._require_non_weakening(
        before, after, reopened={}, regenerated=regenerated
    )

    assert regenerated == [
        {
            "stage": "regeneration",
            "gap": "SEMANTIC_OWNERSHIP_SPECIALIZATION_RETIRED",
            "object_id": "vstd-object-context-closure",
            "classification": "TRANSACTION",
        }
    ]


def test_semantic_role_retirement_refuses_a_nearby_catalog_substitution():
    before, after = _exact_semantic_catalog_role_pair()
    after["namespace"]["objects"][0]["reason"] += " Altered."

    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before, after, reopened={}, regenerated=[]
        )

    assert exc.value.code == "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED"


def test_semantic_role_retirement_does_not_allow_a_generic_role_drop():
    before = _doc({}, {})
    after = _doc({}, {})
    before["namespace"]["objects"][0]["specializations"] = ["TRANSACTION"]

    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before, after, reopened={}, regenerated=[]
        )

    assert exc.value.code == "MANIFEST_REFRESH_SPECIALIZATION_DROPPED"


def test_semantic_role_retirement_accepts_only_the_exact_preserved_predecessor():
    object_id = "vstd-polish-findings-projection"
    before, after = _exact_semantic_catalog_role_pair(
        object_id, extra_role="SENSOR"
    )
    predecessor = refresh.package_manifest_migration._PRE_APPLICABILITY_REPRESENTATION_ROLES[
        object_id
    ]
    before["namespace"]["objects"][0]["payload"] = {
        "representation_role": predecessor
    }
    after["namespace"]["objects"][0]["payload"] = {
        "representation_role": predecessor
    }
    regenerated: list[dict] = []

    refresh._require_non_weakening(
        before, after, reopened={}, regenerated=regenerated
    )

    assert regenerated == [
        {
            "stage": "regeneration",
            "gap": "SEMANTIC_OWNERSHIP_SPECIALIZATION_RETIRED",
            "object_id": object_id,
            "classification": "SENSOR",
        }
    ]

    forged = _exact_semantic_catalog_role_pair(
        object_id, extra_role="SENSOR"
    )[1]
    forged["namespace"]["objects"][0]["payload"] = {
        "representation_role": predecessor + " altered"
    }
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(
            before, forged, reopened={}, regenerated=[]
        )
    assert exc.value.code == "MANIFEST_REFRESH_OBJECT_MEANING_CHANGED"


def _required_authority_ledger(root, decisions=()):
    """Write a real one-file reason ledger for isolated authority tests."""
    (root / "objects.vstd").write_bytes(b"{}\n")
    blocks = [
        "reason tier0-policy-owner\n"
        "  about    vstd-owner\n"
        "  claim    denial vstd-owner POLICY\n"
        "  basis    declared src/changed.py\n"
        "  note     The selected source does not establish this local role.\n"
    ]
    for index, (owner, coordinate, decision) in enumerate(decisions):
        blocks.append(
            f"reason individual-required-{index}\n"
            f"  about    {owner}\n"
            f"  claim    obligation {owner} {coordinate} {decision}\n"
            "  basis    declared src/changed.py\n"
            "  note     This separately authored obligation remains required.\n"
        )
    raw = "".join(blocks).encode("utf-8")
    (root / "reasons.vstd").write_bytes(raw)
    return raw


def test_withdrawal_authority_retains_individually_required_all_tiers(tmp_path):
    decisions = tuple(
        ("vstd-owner", f"POLICY-{tier}.1-individual", "REQUIRED")
        for tier in range(4)
    ) + (("other-owner", "SENSOR-2.1-individual", "REQUIRED"),)
    raw = _required_authority_ledger(tmp_path, decisions)
    authority = refresh._documented_withdrawal_authority(tmp_path)
    assert authority["sha256"] == _digest(raw)
    assert authority["withdrawals"] == {("vstd-owner", "POLICY"): "tier0-policy-owner"}
    assert authority["required"] == frozenset((owner, coord) for owner, coord, _ in decisions)


def test_withdrawal_authority_without_individual_obligations_is_empty(tmp_path):
    _required_authority_ledger(tmp_path)
    authority = refresh._documented_withdrawal_authority(tmp_path)
    assert authority["required"] == frozenset()
    assert authority["withdrawals"] == {("vstd-owner", "POLICY"): "tier0-policy-owner"}


@pytest.mark.parametrize("decisions", [
    (("vstd-owner", "POLICY-0.1-individual", "DOES_NOT_APPLY"),),
    (("vstd-owner", "POLICY-0.1-individual", "REQUIRED"),
     ("vstd-owner", "POLICY-0.1-individual", "REQUIRED")),
])
def test_withdrawal_authority_rejects_malformed_or_duplicate_obligation(tmp_path, decisions):
    _required_authority_ledger(tmp_path, decisions)
    with pytest.raises(ValueError):
        refresh._documented_withdrawal_authority(tmp_path)


@pytest.mark.parametrize("with_required", [False, True])
def test_recorded_ledger_authority_does_not_enable_withdrawal(tmp_path, with_required):
    decisions = (("vstd-owner", "POLICY-1.1-individual", "REQUIRED"),) if with_required else ()
    _required_authority_ledger(tmp_path, decisions)
    authority = refresh._documented_withdrawal_authority(tmp_path)
    before, after, _, digests, observed = _documented_withdrawal_pair()
    digests["reasons.vstd"] = authority["sha256"]
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OBLIGATION_DROPPED"):
        refresh._require_non_weakening(before, after, reopened={}, regenerated=[],
                                       source_digests=digests, observed=observed,
                                       documented_withdrawal_authority=authority)


@pytest.mark.parametrize("mutation", ["not_tuple", "invalid_decision", "empty_object", "empty_coordinate", "duplicate"])
def test_withdrawal_authority_rejects_malformed_selector_rows(tmp_path, monkeypatch, mutation):
    from verifier.runtime.tier_zero_reasoning import integration

    _required_authority_ledger(tmp_path, (("vstd-owner", "POLICY-0.1-individual", "REQUIRED"),))
    selected = integration.select_root_reasons(tmp_path)
    row = dict(selected.obligation_decisions[0])
    rows = (row,)
    if mutation == "not_tuple":
        rows = [row]
    elif mutation == "invalid_decision":
        row["decision"] = "UNKNOWN"
    elif mutation == "empty_object":
        row["object_id"] = ""
    elif mutation == "empty_coordinate":
        row["coordinate"] = ""
    else:
        rows = (row, dict(row))
    monkeypatch.setattr(integration, "select_root_reasons", lambda _: selected._replace(obligation_decisions=rows))
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_DOCUMENTED_WITHDRAWAL_INVALID"):
        refresh._documented_withdrawal_authority(tmp_path)


@pytest.mark.parametrize("required", [[], frozenset({("owner",)}), frozenset({("owner", "")})])
def test_withdrawal_guard_rejects_malformed_required_authority(required):
    before, after, authority, digests, observed = _documented_withdrawal_pair()
    authority["required"] = required
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_DOCUMENTED_WITHDRAWAL_INVALID"):
        refresh._require_non_weakening(before, after, reopened={}, regenerated=[],
                                       source_digests=digests, observed=observed,
                                       documented_withdrawal_authority=authority)


def test_individually_required_blank_obligation_cannot_be_removed(tmp_path):
    registry = refresh.namespace_contracts.namespace_registry()
    requirement = next(row for row in refresh.namespace_contracts.requirements_for(registry, ("POLICY",))
                       if row["kind"] == "POLICY")
    coordinate = requirement["id"]
    _required_authority_ledger(tmp_path, (("vstd-owner", coordinate, "REQUIRED"),))
    authority = refresh._documented_withdrawal_authority(tmp_path)
    unresolved = _row("UNRESOLVED", "Open question.", [])
    blank = {"reason": "", "evidence": [],
             "declaration": {key: "" for key in requirement["declaration_fields"]}}
    before = _doc({"POLICY": unresolved}, {coordinate: blank})
    after = _doc({"POLICY": unresolved}, {})
    _, _, _, digests, observed = _documented_withdrawal_pair()
    digests["reasons.vstd"] = authority["sha256"]
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OBLIGATION_DROPPED"):
        refresh._require_non_weakening(before, after, reopened={}, regenerated=[],
                                       source_digests=digests, observed=observed,
                                       documented_withdrawal_authority=authority)


@pytest.mark.parametrize("case", ["no_demand", "unrelated_registered", "higher_other_object",
                                  "higher_same_object", "unrecognized_same_object", "missing", "legacy"])
def test_blank_removal_requires_complete_reason_authority(tmp_path, case):
    registry = refresh.namespace_contracts.namespace_registry()
    requirements = [row for row in refresh.namespace_contracts.requirements_for(registry, ("POLICY",))
                    if row["kind"] == "POLICY"]
    target, sibling = requirements[:2]
    decisions = ()
    if case == "unrelated_registered":
        decisions = (("vstd-owner", sibling["id"], "REQUIRED"),)
    elif case == "higher_other_object":
        decisions = (("different-owner", "POLICY-1.1-individual", "REQUIRED"),)
    elif case == "higher_same_object":
        decisions = (("vstd-owner", "POLICY-1.1-individual", "REQUIRED"),)
    elif case == "unrecognized_same_object":
        decisions = (("vstd-owner", "UNREGISTERED-0.1-individual", "REQUIRED"),)
    _required_authority_ledger(tmp_path, decisions)
    authority = refresh._documented_withdrawal_authority(tmp_path)
    if case == "missing":
        authority = None
    elif case == "legacy":
        authority = {key: value for key, value in authority.items() if key != "required"}
    unresolved = _row("UNRESOLVED", "Open question.", [])
    def blank(requirement):
        return {"reason": "", "evidence": [],
                "declaration": {key: "" for key in requirement["declaration_fields"]}}
    obligations = {target["id"]: blank(target)}
    if case == "unrelated_registered":
        obligations[sibling["id"]] = blank(sibling)
    before = _doc({"POLICY": unresolved}, obligations)
    after = _doc({"POLICY": unresolved}, {key: value for key, value in obligations.items() if key != target["id"]})
    _, _, _, digests, observed = _documented_withdrawal_pair()
    digests["reasons.vstd"] = _digest((tmp_path / "reasons.vstd").read_bytes())
    options = {"reopened": {}, "regenerated": [], "source_digests": digests, "observed": observed,
               "documented_withdrawal_authority": authority}
    if case in {"higher_same_object", "unrecognized_same_object", "missing", "legacy"}:
        with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_OBLIGATION_DROPPED"):
            refresh._require_non_weakening(before, after, **options)
    else:
        refresh._require_non_weakening(before, after, **options)


@pytest.mark.parametrize("before_effect", [True, False], ids=["prepared", "replaced"])
def test_recovery_requires_the_exact_preserved_bytes_even_for_equal_decoded_documents(
    tmp_path, monkeypatch, before_effect
):
    import json
    import test_package_manifest_refresh_recovery as recovery

    root = tmp_path / "repository"
    root.mkdir()
    target = root / "objects.vstd"
    before = refresh._canonical(recovery._document())
    target.write_bytes(before)
    journal = tmp_path / "journal"
    phase = "before_replace" if before_effect else "after_replace"
    crashed = recovery._crash_publisher(root, journal, phase)
    assert crashed.returncode in {91, 92}, (crashed.stdout, crashed.stderr)
    installed = target.read_bytes()
    backup = recovery._journal_base(root, journal) / "backups" / (_digest(before)[7:] + ".vstd")
    assert backup.read_bytes() == before
    # A different serialization names a different source artifact even when every
    # governed row, claim, reason and evidence digest decodes to exactly the same value.
    alternate = before + b"\n"
    assert json.loads(alternate) == json.loads(before) and _digest(alternate) != _digest(before)
    backup.write_bytes(alternate)

    recovery._patch_publication_observers(monkeypatch)
    fresh = recovery._plan(root, current=not before_effect)
    monkeypatch.setattr(refresh, "inspect_manifest_refresh", lambda _: fresh)
    with pytest.raises(refresh.ManifestRefreshError) as error:
        refresh.ensure_current_manifest(root, mode="auto", journal_root=journal)

    assert error.value.code == "MANIFEST_REFRESH_RECOVERY_BACKUP_CONFLICT"
    assert target.read_bytes() == installed
    assert (recovery._journal_base(root, journal) / "active.lock").is_file()
    assert recovery._phase_receipts(journal, "COMMITTED") == []


@pytest.fixture
def recorded_review_images(tmp_path, monkeypatch):
    """A small enrolled compiler output for exercising publication authority boundaries."""
    before, after = _reworded_pair()
    for document in (before, after):
        document["repository"]["source_root"] = "."
        ns = refresh.namespace_manifest
        document["namespace"]["schema_version"] = ns.SCHEMA
        document["namespace"]["registry_digest"] = ns.registry_document(ns.namespace_registry())["digest"]
        document["namespace"].pop("consequence_graph")
    initial = refresh._canonical(before)
    final = refresh._canonical(after)
    target = tmp_path / "objects.vstd"
    target.write_bytes(initial)
    migration = refresh.package_manifest_migration
    census = {"unavailable": None, "inventory": _SOURCE_DIGESTS, "census_digest": _CENSUS}
    monkeypatch.setattr(refresh, "_RECORDED_REVIEW_PREDECESSORS", frozenset({_digest(initial)}))
    monkeypatch.setattr(refresh, "_require_installed_source_match", lambda root: None)
    monkeypatch.setattr(refresh, "_source_coordinate", lambda root: (_CENSUS, {}))
    monkeypatch.setattr(migration, "_capture_source_inventory", lambda root: census)
    monkeypatch.setattr(refresh.self_polish_estate, "_git_coordinate", lambda root: {
        "repository": refresh.VERIFIER_REMOTE, "revision": "1" * 40,
    })
    monkeypatch.setattr(refresh, "_source_semantic_deltas", lambda *args: [])
    monkeypatch.setattr(migration, "refresh_selected_manifest", lambda *args, **kwargs: deepcopy(after))
    monkeypatch.setattr(refresh, "_compact_transport", lambda doc: doc)
    monkeypatch.setattr(refresh, "_require_complete_candidate", lambda *args: None)
    monkeypatch.setattr(refresh, "_reviewed_recorded_classifications", lambda *args: {("vstd-owner", "POLICY")})
    monkeypatch.setattr(refresh, "_reviewed_recorded_obligations", lambda *args: set())
    return before, after, initial, final, target


def test_recorded_review_requires_complete_replayed_successor_and_selected_prior_bytes(recorded_review_images):
    before, after, initial, final, target = recorded_review_images
    substituted = deepcopy(after)
    substituted["namespace"]["objects"][0]["reason"] += " Altered."
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_RECORDED_REPLAY_DIFFERS"):
        refresh._recorded_preimage_cells(target.parent, initial, refresh._canonical(substituted), inventory=_SOURCE_DIGESTS)
    assert refresh._recorded_preimage_cells(target.parent, initial + b"\n", final, inventory=_SOURCE_DIGESTS) is None
    assert target.read_bytes() == initial


@pytest.mark.parametrize("substitution", ["prior", "successor", "coordinate", "raw_tuple"])
def test_recorded_review_receipt_is_bound_to_both_complete_documents_and_coordinates(
    recorded_review_images, substitution
):
    before, after, initial, final, target = recorded_review_images
    receipt = refresh._recorded_preimage_cells(target.parent, initial, final, inventory=_SOURCE_DIGESTS)
    assert refresh._verified_recorded_cells(before, after, receipt) == ({("vstd-owner", "POLICY")}, set())
    if substitution == "prior":
        before["namespace"]["objects"][0]["reason"] += " Old change."
    elif substitution == "successor":
        after["namespace"]["objects"][0]["reason"] += " Unreviewed."
    elif substitution == "coordinate":
        receipt = (((("vstd-owner", "ASSET"),), ()), receipt[1])
    else:
        receipt = receipt[0]
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_RECORDED_AUTHORITY_INVALID"):
        refresh._require_non_weakening(before, after, _recorded_cells=receipt)


@pytest.mark.parametrize("swap", ["endpoint", "same_bytes_new_file"])
def test_recorded_review_refuses_target_replacement_during_source_replay(recorded_review_images, monkeypatch, swap):
    import os

    _, _, initial, final, target = recorded_review_images
    migration = refresh.package_manifest_migration
    original = migration.refresh_selected_manifest

    def replay(*args, **kwargs):
        result = original(*args, **kwargs)
        replacement = target.with_suffix(".replacement")
        replacement.write_bytes(final if swap == "endpoint" else initial)
        os.replace(replacement, target)
        return result

    monkeypatch.setattr(migration, "refresh_selected_manifest", replay)
    with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_CONCURRENT_CHANGE"):
        refresh._recorded_preimage_cells(target.parent, initial, final, inventory=_SOURCE_DIGESTS)


def test_recorded_obligation_review_distinguishes_source_replacement_demand_and_reopening(tmp_path, monkeypatch):
    from verifier.runtime import package_semantic_review_operations as operations

    migration = refresh.package_manifest_migration
    owner = "vstd-core-mechanism-executor"
    name = "POLICY-0.1-rules-and-precedence"
    review = operations.review_document()[owner]
    role = review["classification"]["POLICY"]
    inventory = {path: _digest(path.encode()) for path in review["owned_paths"]}
    cell = {
        "reason": role["reason"] + migration._PACKAGE_REVIEW_OBLIGATION_SUFFIXES[operations],
        "declaration": review["declarations"][name],
        "evidence": [{"path": path, "sha256": inventory[path]} for path in role["evidence_paths"]],
    }
    row = {
        "object_id": owner, "kind": review["primary_kind"],
        "surfaces": ["file:" + path for path in review["owned_paths"]],
        "obligations": {name: cell},
    }
    prior = deepcopy(row)
    prior["obligations"][name]["reason"] = "Retained authored preimage."
    demand = {**deepcopy(cell), "reason": "Demand-only test binding."}

    def build_demand(root, rows, observed, registry):
        assert all(candidate["obligations"] == {} for candidate in rows.values())
        for candidate in rows.values():
            candidate["obligations"][name] = deepcopy(demand)

    monkeypatch.setattr(migration, "_apply_documented_obligation_bindings", build_demand)

    def selected(candidate, *, reopened=False):
        return refresh._reviewed_recorded_obligations(
            tmp_path, {owner: prior}, {owner: candidate}, inventory,
            {owner: ((), (name,))} if reopened else {},
        )

    coordinate = {(owner, name)}
    assert selected(row) == coordinate
    altered = deepcopy(row)
    altered["obligations"][name]["reason"] += " Unreviewed authority."
    assert selected(altered, reopened=True) == set()
    altered = deepcopy(row)
    altered["surfaces"].pop()
    assert selected(altered) == set()
    altered = deepcopy(row)
    altered["obligations"][name]["evidence"][0]["sha256"] = _STALE
    assert selected(altered) == set()
    # A demand-only or blank answer needs a genuine reopening on this exact
    # obligation. Reopening a neighboring classification cannot supply authority.
    for substitute in (demand, {"reason": "", "evidence": [],
                                "declaration": dict.fromkeys(cell["declaration"], "")}):
        altered = {**row, "obligations": {name: substitute}}
        assert selected(altered) == set()
        assert selected(altered, reopened=True) == coordinate


def test_recorded_gate_declaration_requires_its_source_role_and_exact_blank_predecessor(tmp_path, monkeypatch):
    migration = refresh.package_manifest_migration
    family = migration.package_semantic_review_verifier
    owner, kind = "vstd-native-gate-suite", "SENSOR"
    review = family.review_document()[owner]
    role = review["classification"][kind]
    name = next(key for key in review["declarations"] if key.startswith(kind + "-"))
    fields = review["declarations"][name]
    inventory = {path: _digest(path.encode()) for path in review["owned_paths"]}
    refs = [{"path": path, "sha256": inventory[path]} for path in role["evidence_paths"]]
    decision = {"status": "APPLIES", "reason": role["reason"], "evidence": refs}
    row = {"object_id": owner, "kind": review["primary_kind"],
           "surfaces": ["file:" + p for p in review["owned_paths"]],
           "classification": {kind: decision},
           "obligations": {name: {"declaration": fields, "evidence": refs,
               "reason": role["reason"] + migration._PACKAGE_REVIEW_OBLIGATION_SUFFIXES[family]}}}
    prior = deepcopy(row)
    prior["obligations"][name] = {"declaration": dict.fromkeys(fields, ""), "reason": "", "evidence": []}
    monkeypatch.setattr(migration, "_apply_documented_obligation_bindings", lambda *args: None)

    def checked(previous, current):
        return refresh._reviewed_recorded_obligations(
            tmp_path, {owner: previous}, {owner: current}, inventory, {})

    assert checked(prior, row) == {(owner, name)}
    wrong_role = deepcopy(row)
    wrong_role["classification"][kind]["reason"] += " Additional authority."
    assert checked(prior, wrong_role) == set()
    incomplete = deepcopy(prior)
    incomplete["obligations"][name]["declaration"].pop(next(iter(fields)))
    assert checked(incomplete, row) == set()

    # A blank binding is not evidence of a reviewed refutation. An absent
    # or malformed decision must neither raise nor authorize the replacement.
    generated = deepcopy(row)
    generated["obligations"][name] = {
        "declaration": dict.fromkeys(fields, "NOT_ESTABLISHED"),
        "reason": "objects.vstd APPLIES; fulfillment NOT_ESTABLISHED.",
        "evidence": [],
    }
    blank_binding = {"declaration": dict.fromkeys(fields, ""), "reason": "", "evidence": refs}
    candidate = {**row, "obligations": {name: blank_binding}}
    for malformed in (None, {}, {kind: None}, {kind: []}, {kind: decision}):
        candidate["classification"] = malformed
        assert checked(generated, candidate) == set()
    candidate.pop("classification")
    assert checked(generated, candidate) == set()


_HISTORICAL_FIXTURE_LEDGER_SOURCE = "sha256:29ef63e09a9650eef1766e4ba0d61b6db83d44824c3eafdd52596cf66cd12e17"

_MANIFEST_BUDGET_PRIOR_LAUNCHES = {
    'src/verifier/runtime/manifest_write_worker.py': (47, 'sha256:f35b0af2432af8ce488b9e21f294269c1e1013765ef2be0f292f152ca48e69ff',
        'sha256:58898ef0065ca5f9bdda4b1406acf1bc77f891125379c512cf520496013f1332'),
    'src/verifier/runtime/fixture_recovery_inputs.py': (389, 'sha256:29ef63e09a9650eef1766e4ba0d61b6db83d44824c3eafdd52596cf66cd12e17',
        'sha256:0f57c7f82e17464beea70dab0f8b7bef3e95731a44155628a77675d6d2dacdde'),
}


def _journal_harness_preimage(installed):
    """Recover the immutable predecessor fixture in both pre- and post-publication trees."""
    migration = refresh.package_manifest_migration
    document = migration.expand_compact_document(installed)
    row, update = migration._selected_retained_harness(document)
    identity = lambda: (migration.value_digest(row), migration.value_digest(update))
    views = migration._RETAINED_HARNESS_LAUNCH_VIEWS
    if identity() == views["fixture_recovery"]:
        return installed
    if identity() == migration._MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_VIEW:
        for launch in row["payload"]["direct_launch_denominator"]["launches"]:
            if launch["path"] in _MANIFEST_BUDGET_PRIOR_LAUNCHES:
                line, source, source_ast = _MANIFEST_BUDGET_PRIOR_LAUNCHES[launch["path"]]
                launch.update(line=line, source_sha256=source, source_ast_sha256=source_ast)
        for ref in update["evidence"]:
            if ref["path"] in _MANIFEST_BUDGET_PRIOR_LAUNCHES:
                ref["sha256"] = _MANIFEST_BUDGET_PRIOR_LAUNCHES[ref["path"]][1]
        update["current_object_digest"] = migration.NamespaceObject.create(
            row["object_id"], row["kind"], row["payload"], row["operands"],
        ).digest
        assert identity() == migration._FIXTURE_LEDGER_LAUNCH_VIEW
    if identity() == migration._FIXTURE_LEDGER_LAUNCH_VIEW:
        launch, = (item for item in row["payload"]["direct_launch_denominator"]["launches"]
                   if item["path"] == migration._WINDOWS_FIXTURE_SOURCE_PATH)
        launch.update(
            line=322, source_sha256=migration._WINDOWS_FIXTURE_SOURCE_DIGEST,
            source_ast_sha256="sha256:2218b482bc5ef41122d68684f566968ad090d1641da7c18b8f48b82920d47299",
        )
        update["current_object_digest"] = migration.NamespaceObject.create(
            row["object_id"], row["kind"], row["payload"], row["operands"],
        ).digest
        assert identity() == _POLICY_ROUTE_LAUNCH_VIEW
    if identity() == _POLICY_ROUTE_LAUNCH_VIEW:
        path = "src/verifier/runtime/policy_enforcement_execution.py"
        launch, = (item for item in row["payload"]["direct_launch_denominator"]["launches"]
                   if item["path"] == path)
        launch.update(source_sha256="sha256:f868d74e9c353b8a2c4b469cc0b79b72d2ab9d2439e97646890954be93a80e92",
                      source_ast_sha256="sha256:a7652b7c001045066923e4fbcdc401db04bd481473ef729efe04f1dd5ad1c4ef")
        update["current_object_digest"] = migration.NamespaceObject.create(
            row["object_id"], row["kind"], row["payload"], row["operands"],
        ).digest
        assert identity() == migration._WORKER_LIVENESS_LAUNCH_VIEW
    if identity() == migration._WORKER_LIVENESS_LAUNCH_VIEW:
        path = migration._WORKER_LIVENESS_SOURCE_PATH
        launch, = (entry for entry in row["payload"]["direct_launch_denominator"]["launches"]
                   if entry["path"] == path)
        prior_source = "sha256:154719a4101f545ab71cb4ca0424ad2fcf05c3e00664469d72eb8ef1df9efd3d"
        launch.update(source_sha256=prior_source,
                      source_ast_sha256="sha256:8109b1c465a3ec86190a31f5403039b642e78a1e45e55513dbff4479dbf8abc6")
        ref, = (item for item in update["evidence"] if item["path"] == path)
        ref["sha256"] = prior_source
        update["current_object_digest"] = migration.NamespaceObject.create(
            row["object_id"], row["kind"], row["payload"], row["operands"],
        ).digest
        assert identity() == migration._WINDOWS_FIXTURE_LAUNCH_VIEW
    if identity() == migration._WINDOWS_FIXTURE_LAUNCH_VIEW:
        launch, = (entry for entry in row["payload"]["direct_launch_denominator"]["launches"]
                   if entry["path"] == migration._WINDOWS_FIXTURE_SOURCE_PATH)
        launch.update(line=316, source_sha256="sha256:e87876b3cfe3d0c68f64cd5b67a87ea92f23dbb7f750bd0eca3dd51fdb123f4f",
                      source_ast_sha256="sha256:f635ba59330ad646326e5e74bc572d99ec5eb9632ebc1c2b58f4a2fbc3cffcb9")
        update["current_object_digest"] = "sha256:ea70322514faf813923669800412b27fa856938ce4bac5daac44c3280d2868a5"
    assert identity() == views["successor"]
    # Recover the exact 46-launch fixture_recovery preimage of the enrolled peer-recovery transition.
    # Both complete row/update digests below authenticate the reverse projection.
    scanner = migration.package_semantic_ownership._HARNESS_AST_SOURCE
    launches = row["payload"]["direct_launch_denominator"]["launches"]

    fixture_launches = {
        "src/verifier/runtime/gate.py": (525,"7ee7367c94d8d059a61ad67761f381a2fb72808ad7d91272d682bf5f1b6efc8e","3be3e8016cf64e077f766150f2a9103164269793d33435eb74f248eadf6cf9eb"),
        "src/verifier/runtime/package_execution.py": (
            75, "e095801203297a0d20aecd9aaa74e1a5274c1f4bb55432215d1ade6b13998ffa",
            "3fd46113b334c6b6a34914cfb1fafab4995ff54f129a0442d8c9bd6691f42507"),
        "src/verifier/runtime/worker_protocol_worker.py": (
            99, "c2348b7800b9d29dbd1989376d5c11c7624a00088e462aec5c7b9695d365e6e7",
            "7eae993c709e54d5a699d2a01bb6d9f1d7006b8b7ac38c9f300ecf96c3ad9836"),
    }
    for launch in launches:
        if launch["path"] in fixture_launches:
            line, syntax, raw = fixture_launches[launch["path"]]
            launch.update(line=line, source_sha256="sha256:" + raw, source_ast_sha256="sha256:" + syntax)
    for cell in row["classification"].values():
        for ref in cell["evidence"]:
            if ref["path"] == scanner:
                ref["sha256"] = "sha256:aceb9e884475406bcff3ea4b1f0781019db1e4da1b36735207e128b2948f3f26"
    for ref in update["evidence"]:
        if ref["path"] in fixture_launches:
            ref["sha256"] = "sha256:" + fixture_launches[ref["path"]][2]
    update["current_object_digest"] = "sha256:0d7ab5c671ae8a7cf2d42a3d3bfb6e546f83d540bef3b5d83ab5a4f6cc2ee936"
    assert identity() == views["fixture_recovery"]
    return document


def _restore_windows_fixture_launcher(source):
    """Invert the approved ledger helper edit for the exact historical launch test."""
    for addition in (b"from io import BytesIO\n", b"from itertools import islice\n", b"import re\n"):
        assert source.count(addition) == 1
        source = source.replace(addition, b"", 1)
    start = source.index(b"_REASON_LIMIT = 32 * 1024 * 1024\n")
    end = source.index(b"def historical_source_review_ledger(", start)
    source = source[:start] + source[end:]
    fixture = source.index(b"def historical_source_review_ledger(")
    block = source.index(b"    historical_edits = {\n", fixture)
    source = source[:block] + (
        b"    import hashlib\n    from itertools import islice\n    from pathlib import Path\n\n"
    ) + source[block:]
    start = source.index(b"        raw = stream.read(_REASON_LIMIT + 1)\n", fixture)
    end = source.index(b"    for position, (amended_digest, original) in historical_edits.items():\n", start)
    source = source[:start] + b"        lines = list(islice(stream, 585_170))\n" + source[end:]
    changes = (
        (b"_sha(lines[position]) == amended_digest", b"hashlib.sha256(lines[position]).hexdigest() == amended_digest"),
        (b"_sha(result) == LEDGER",
         b'hashlib.sha256(result).hexdigest() == "331b91c04ed942df8333eb264bf1eb6884065ad53c218f10a5d7c88438dffa57"'),
    )
    for current, previous in changes:
        assert source.count(current) == 1
        source = source.replace(current, previous, 1)
    return source


def _restore_manifest_budget_launch_sources(root, migration):
    """Reverse only the exact two-source successor before historical discovery."""
    for path, successor, _, _ in migration._MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_SOURCES:
        target = root / path
        raw = target.read_bytes()
        if _digest(raw) != successor:
            continue
        if path == migration._WINDOWS_FIXTURE_SOURCE_PATH:
            start = raw.index(b'    "2c5c3aeaa9a0ff08f2707cb3d43056829775cc34335ca93324d51137cdd2a139": (')
            end = raw.index(b"\n    ),\n", start) + len(b"\n    ),\n")
            restored = raw[:start] + raw[end:]
        else:
            restored = raw.replace(
                b"def observe(directory: Path, permission_request=None)",
                b"def observe(directory: Path)", 1,
            ).replace(b"observations = observe(directory, request)",
                      b"observations = observe(directory)", 1)
            start = restored.index(b"    def repository")
            end = restored.index(b"    def template", start)
            restored = (
                restored[:start]
                + b''.join((
                    b'    def repository(name: str) -> Path:\n',
                    b'        root = directory / name\n',
                    b'        root.mkdir()\n',
                    b'        subprocess.run(["git", "init", "-q", str(root)], capture_output=True, check=True, timeout=10)\n',
                    b'        (root / "subject.py").write_bytes(subject.encode("utf-8"))\n',
                    b'        return root\n',
                    b'\n',
                ))
                + restored[end:]
            )
            start = restored.index(b"    extra = None\n")
            end = restored.index(b"def main", start)
            restored = (
                restored[:start]
                + b''.join((
                    b'    return {"template": created, "format": formatted, "invalid": invalid,\n',
                    b'            "publication": publications, "partial": interrupted, "concurrent": concurrent}\n',
                    b'\n',
                    b'\n',
                ))
                + restored[end:]
            )
        assert _digest(restored) == _MANIFEST_BUDGET_PRIOR_LAUNCHES[path][1]
        target.write_bytes(restored)


def test_retained_harness_replays_exact_27_classes_from_the_journal_preimage(monkeypatch, tmp_path):
    migration = refresh.package_manifest_migration
    root = Path(__file__).resolve().parents[1]
    import json

    installed = json.loads((root / "objects.vstd").read_bytes())
    raw = _journal_harness_preimage(installed)
    # Run the historical launch scanner on its exact source image. The Windows
    # policy added one selected-source lookup inside this launcher's stage().
    import shutil
    paths = {p.relative_to(root).as_posix() for p in (root / "src/verifier").rglob("*.py")}
    historical, prior_update = migration._selected_retained_harness(migration.expand_compact_document(raw))
    paths.update(ref["path"] for ref in prior_update["evidence"])
    paths.update(ref["path"] for cell in historical["classification"].values() for ref in cell["evidence"])
    for path in paths:
        destination = tmp_path / path
        destination.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(root / path, destination)
    _restore_manifest_budget_launch_sources(tmp_path, migration)
    launcher = tmp_path / migration._WINDOWS_FIXTURE_SOURCE_PATH
    source = launcher.read_bytes()
    if _digest(source) == _HISTORICAL_FIXTURE_LEDGER_SOURCE:
        source = _restore_windows_fixture_launcher(source)
        assert _digest(source) == migration._WINDOWS_FIXTURE_SOURCE_DIGEST
    if _digest(source) == migration._WINDOWS_FIXTURE_SOURCE_DIGEST:
        start = source.index(b"    from verifier.runtime import package_semantic_review_partitions", source.index(b'root = directory / "subject"'))
        end = source.index(b"    surfaces = ", start)
        source = source[:start] + b"    paths = adapter.owned_records()\n" + source[end:]
        launcher.write_bytes(source)
    assert _digest(source) == "sha256:e87876b3cfe3d0c68f64cd5b67a87ea92f23dbb7f750bd0eca3dd51fdb123f4f"
    worker = tmp_path / migration._WORKER_LIVENESS_SOURCE_PATH
    source = worker.read_bytes()
    if _digest(source) == migration._WORKER_LIVENESS_SOURCE_DIGEST:
        addition = (
            b"    from verifier.runtime.worker_protocol_execution import observe_owned_runner\n"
            b"    try:\n"
            b"        owned_runner = observe_owned_runner()\n"
            b"    except (OSError, ValueError):\n"
            b"        owned_runner = None\n"
        )
        assert source.count(addition) == 1
        source = source.replace(addition, b"").replace(
            b' "owned_runner": owned_runner,\n            "real": real,', b' "real": real,',
        )
        worker.write_bytes(source)
    assert _digest(source) == "sha256:154719a4101f545ab71cb4ca0424ad2fcf05c3e00664469d72eb8ef1df9efd3d"
    engine = tmp_path / "src/verifier/runtime/policy_enforcement_execution.py"
    source = engine.read_bytes()
    if _digest(source) == "sha256:ce906add8402a131b8b60d76d6eca88566de11d5e569380fa023ab6a95c3b7dc":
        for current, historical in (
            (b"6e89f2f7e5fc7a819078bbe3eec4b030702b45d2d2fc81ac7c18d1f4c41d7b7d", b"27be0f828eccfdeb135c33981a4c7f8cab32570fa439b18edb9e21ab0f68efad"),
            (b"e5b943011b6b94fccb75333382448ded086a9b1d75a5194752753f8773da754c", b"6957339caed822638d61b473d40caeb1527fbe0ae08debed04662a9cfbf237e2"),
            (b"131b6008129fc24e5b7535857e987b8545e5b570541546d23a1f07f5470fd9f8", b"36b79403d20070837edf39d08327c29c61baee8c39bf8b1204d4d81992920d13"),
        ):
            assert source.count(current) == 1
            source = source.replace(current, historical)
        engine.write_bytes(source)
    assert _digest(source) == "sha256:f868d74e9c353b8a2c4b469cc0b79b72d2ab9d2439e97646890954be93a80e92"
    root = tmp_path
    opening = migration.expand_compact_document(raw)
    old, prior_update = migration._selected_retained_harness(opening)
    assert tuple(map(migration.value_digest, (old, prior_update))) == migration._RETAINED_HARNESS_LAUNCH_VIEWS["fixture_recovery"]
    # Replay the second registered hop from the authenticated peer-recovery image.
    # The current catalog explicitly refuses a direct first-to-third hop.
    with pytest.raises(ValueError, match="PACKAGE_HARNESS_SCOPE_TRANSITION_DIFFERS"):
        migration._prepare_retained_harness_refresh(root, opening)
    peer = deepcopy(opening)
    peer_row, peer_update = migration._selected_retained_harness(peer)
    sources = {
        "src/verifier/runtime/package_execution.py": (
            "sha256:56ef7848cd50c21459a02d04478167771eb249f712293f739a910cfbe64ffb12",
            "sha256:5705ccacabaec1bc35bf69fb96e3b1241f77afcb42fd1b33c48da90cfc981fc1"),
        "src/verifier/runtime/worker_protocol_worker.py": (
            "sha256:154719a4101f545ab71cb4ca0424ad2fcf05c3e00664469d72eb8ef1df9efd3d",
            "sha256:8109b1c465a3ec86190a31f5403039b642e78a1e45e55513dbff4479dbf8abc6"),
    }
    for launch in peer_row["payload"]["direct_launch_denominator"]["launches"]:
        if launch["path"] in sources:
            launch["source_sha256"], launch["source_ast_sha256"] = sources[launch["path"]]
    for cell in peer_row["classification"].values():
        for ref in cell["evidence"]:
            if ref["path"] == migration.package_semantic_ownership._HARNESS_AST_SOURCE:
                ref["sha256"] = "sha256:f00808ea7bdf7dbb8943069ee01f209f0648e90a3341d4afc1ee4dd5a431dd8e"
    for ref in peer_update["evidence"]:
        if ref["path"] in sources:
            ref["sha256"] = sources[ref["path"]][0]
    peer_update["current_object_digest"] = "sha256:a6a024a5f953a7132751ea1cb0dfd7179e1d9aab7eacf1da7e04b4418cc879c0"
    assert tuple(map(migration.value_digest, (peer_row, peer_update))) == migration._RETAINED_HARNESS_LAUNCH_VIEWS["peer_recovery"]
    candidate, selected = migration._prepare_retained_harness_refresh(root, peer)
    assert selected
    current, update = migration._selected_retained_harness(candidate)
    assert tuple(map(migration.value_digest, (current, update))) == migration._RETAINED_HARNESS_LAUNCH_VIEWS["successor"]
    paths = {ref["path"] for cell in current["classification"].values() for ref in cell["evidence"]}
    paths.update(ref["path"] for ref in update["evidence"])
    inventory = {path: _digest((root / path).read_bytes()) for path in paths}
    affected = {("vstd-harness", kind) for kind in (
        "ACTOR AGENT ARCH BENCH BOT COLLECTIVE DATA ENV EVENT FINBOT GRAPH HARDWARE HARNESS HUMAN HYPER "
        "IDENTITY LEDGER MODEL OWNER RECEIPT ROLE SIM SPACE TIME TOKEN TRAIN VERIFIER"
    ).split()}
    assert old["obligations"] == current["obligations"]
    assert refresh._recorded_harness_classifications(root, peer, candidate, inventory) == affected
    # Snapshot the successfully replayed successor; tampering below must not alter the oracle.
    def replay(_, document):
        assert migration._selected_retained_harness(document) == (old, prior_update)
        return candidate, True
    monkeypatch.setattr(migration, "_prepare_retained_harness_refresh", replay)
    assert refresh._recorded_harness_classifications(root, raw, candidate, inventory) == affected
    def replace_selection(new_row=current, new_update=update):
        return {**candidate, "namespace": {**candidate["namespace"], "objects": [
            new_row if row is current else row for row in candidate["namespace"]["objects"]
        ]}, "representation_updates": [new_update if item is update else item for item in candidate["representation_updates"]]}
    forged = deepcopy(current)
    next(iter(forged["obligations"].values()))["reason"] += " Substituted."
    wrong_update = {**update, "current_object_digest": _STALE}
    for altered in (replace_selection(new_row=forged), replace_selection(new_update=wrong_update)):
        with pytest.raises(refresh.ManifestRefreshError, match="MANIFEST_REFRESH_RECORDED_HARNESS_DIFFERS"):
            refresh._recorded_harness_classifications(root, raw, altered, inventory)
    producer = "src/verifier/runtime/package_execution.py"
    with pytest.raises(ValueError, match="PACKAGE_MIGRATION_RETAINED_HARNESS_SOURCE_DIFFERS"):
        refresh._recorded_harness_classifications(root, raw, candidate, {**inventory, producer: _STALE})


_POLICY_ROUTE_LAUNCH_VIEW = (
    "sha256:1f94697f12e1ea5b819cb446cb4c4cab73f3a8dda01e44111e9a3b11c2d499a5",
    "sha256:120a41ec3fdb3cf14e7f658631a79b84160c9843b0b2840f5922192f2e0ffea0",
)


@pytest.fixture(scope="module")
def selected_retained_harness_context():
    import json

    migration = refresh.package_manifest_migration
    root = Path(__file__).resolve().parents[1]
    manifest = root / "objects.vstd"
    if not manifest.is_file():
        pytest.skip("The retained package registry is absent from this test root.")
    opening_bytes = manifest.read_bytes()
    document = migration.expand_compact_document(json.loads(opening_bytes))
    opening = migration._selected_retained_harness(document)
    if opening is None:
        pytest.skip("The registry has no retained Harness representation.")
    view = tuple(map(migration.value_digest, opening))
    if view in migration._RETAINED_HARNESS_LAUNCH_VIEWS.values():
        pytest.skip("This registry predates the reviewed Windows launch view.")
    assert view in (migration._WINDOWS_FIXTURE_LAUNCH_VIEW, migration._WORKER_LIVENESS_LAUNCH_VIEW,
                    _POLICY_ROUTE_LAUNCH_VIEW, migration._FIXTURE_LEDGER_LAUNCH_VIEW,
                    migration._MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_VIEW)
    source = root / migration._WORKER_LIVENESS_SOURCE_PATH
    worker_pin = _digest(source.read_bytes())
    opening_row, _ = opening
    launches = opening_row["payload"]["direct_launch_denominator"]["launches"]
    launch, = (row for row in launches if row["path"] == migration._WORKER_LIVENESS_SOURCE_PATH)
    expected = view
    policy_source = root / "src/verifier/runtime/policy_enforcement_execution.py"
    fixture_launcher = root / migration._WINDOWS_FIXTURE_SOURCE_PATH
    paired_view = migration._MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_VIEW
    if view == paired_view or (view == migration._FIXTURE_LEDGER_LAUNCH_VIEW and all(
        _digest((root / path).read_bytes()) == pin
        for path, pin, _, _ in migration._MANIFEST_BUDGET_FIXTURE_LEDGER_LAUNCH_SOURCES
    )):
        expected = paired_view
    elif view in (_POLICY_ROUTE_LAUNCH_VIEW, migration._FIXTURE_LEDGER_LAUNCH_VIEW) and (
        _digest(fixture_launcher.read_bytes()) == _HISTORICAL_FIXTURE_LEDGER_SOURCE
    ):
        expected = migration._FIXTURE_LEDGER_LAUNCH_VIEW
    elif view in (migration._WORKER_LIVENESS_LAUNCH_VIEW, _POLICY_ROUTE_LAUNCH_VIEW) and (
        _digest(policy_source.read_bytes()) == "sha256:ce906add8402a131b8b60d76d6eca88566de11d5e569380fa023ab6a95c3b7dc"
    ):
        expected = _POLICY_ROUTE_LAUNCH_VIEW
    elif worker_pin == migration._WORKER_LIVENESS_SOURCE_DIGEST:
        expected = migration._WORKER_LIVENESS_LAUNCH_VIEW
    else:
        assert view == migration._WINDOWS_FIXTURE_LAUNCH_VIEW
        assert worker_pin == launch["source_sha256"]
    replayed, selected = migration._prepare_retained_harness_refresh(root, document)
    assert selected
    current, current_update = migration._selected_retained_harness(replayed)
    assert tuple(map(migration.value_digest, (current, current_update))) == expected
    assert current["classification"] == opening_row["classification"]
    assert current["obligations"] == opening_row["obligations"]
    assert migration._prepare_retained_harness_refresh(root, replayed) == (replayed, True)
    yield root, replayed
    assert manifest.read_bytes() == opening_bytes


@pytest.mark.parametrize("substitution", [None, "launch", "representation_update"])
def test_retained_harness_catalog_requires_exact_reviewed_context(selected_retained_harness_context, substitution):
    migration = refresh.package_manifest_migration
    ownership = migration.package_semantic_ownership
    root, replayed = selected_retained_harness_context
    spec = ownership._reviewed_harness_spec()
    if substitution is None:
        assert ownership._validate_harness_source_context(spec, replayed, current_applicability_root=root) is None
        return

    replayed = deepcopy(replayed)
    row, update = migration._selected_retained_harness(replayed)
    if substitution == "launch":
        launches = row["payload"]["direct_launch_denominator"]["launches"]
        launches[0]["line"] += 1
        row["payload"]["direct_launch_denominator"] = (
            migration.package_harness_applicability.denominator_document(launches)
        )
    else:
        update["reason"] += " An unreviewed change."
    with pytest.raises(ValueError, match="^HARNESS_OWNER_SELECTED45_CHANGED$"):
        ownership._validate_harness_source_context(spec, replayed, current_applicability_root=root)
