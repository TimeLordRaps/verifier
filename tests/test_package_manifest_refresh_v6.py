"""Exact semantic gates for version-5/version-6 refresh transport changes."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import os
from pathlib import Path

import pytest

from verifier.runtime import namespace_manifest
from verifier.runtime import package_manifest
from verifier.runtime import package_manifest_refresh as refresh
from verifier.runtime.namespace_contracts import namespace_registry, registry_document
from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest


def _reference(path: str, digit: str) -> dict[str, str]:
    return {"path": path, "sha256": "sha256:" + digit * 64}


def _inline_namespace() -> dict:
    registry = namespace_registry()
    evidence = [
        _reference("src/subject.py", "a"),
        _reference("tests/test_subject.py", "b"),
    ]
    return {
        "schema_version": namespace_manifest.SCHEMA,
        "registry_digest": registry_document(registry)["digest"],
        "extensions": [],
        "objects": [{
            "object_id": "subject",
            "kind": "OBJECT",
            "specializations": [],
            "payload": {},
            "operands": {},
            "surfaces": ["subject.route"],
            "reason": "The subject is the bounded object under review.",
            "classification": {
                "OBJECT": {
                    "status": "APPLIES",
                    "reason": "The declared subject is an object.",
                    "evidence": deepcopy(evidence),
                }
            },
            "obligations": {
                "OBJECT-0.1-subject-boundary": {
                    "reason": "The object boundary must remain inspectable.",
                    "declaration": {"contract": "subject.route"},
                    "evidence": deepcopy(evidence),
                }
            },
        }],
    }


def _package(namespace: dict, *, compact: bool) -> dict:
    return {
        "schema_version": (
            package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA
            if compact
            else package_manifest.PACKAGE_REPRESENTATION_SCHEMA
        ),
        "repository": {
            "remote": refresh.VERIFIER_REMOTE,
            "revision": "1" * 40,
        },
        "namespace": namespace,
        "representation_updates": [],
    }


def _pair() -> tuple[dict, dict]:
    inline = _inline_namespace()
    return (
        _package(inline, compact=False),
        _package(namespace_manifest.compact_manifest(inline), compact=True),
    )


def test_revision_rebinding_requires_live_coordinate_and_preserves_other_contract_fields() -> None:
    before, _ = _pair()
    before["repository"]["source_root"] = "."
    after = deepcopy(before)
    after["repository"]["revision"] = "2" * 40
    live = {"repository": refresh.VERIFIER_REMOTE, "revision": "2" * 40}
    with pytest.raises(refresh.ManifestRefreshError, match="RETAINED_CONTRACT_CHANGED"):
        refresh._require_non_weakening(before, after)
    refresh._require_non_weakening(before, after, live_repository=live)
    wrong = deepcopy(after)
    wrong["repository"]["source_root"] = "elsewhere"
    with pytest.raises(refresh.ManifestRefreshError, match="RETAINED_CONTRACT_CHANGED"):
        refresh._require_non_weakening(before, wrong, live_repository=live)
    with pytest.raises(refresh.ManifestRefreshError, match="RETAINED_CONTRACT_CHANGED"):
        refresh._require_non_weakening(before, after, live_repository={**live, "revision": "3" * 40})


def test_publication_rechecks_revision_binding(
        tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    before, _ = _pair()
    before["repository"]["source_root"] = "."
    after = deepcopy(before)
    after["repository"]["revision"] = "2" * 40
    live = {"repository": refresh.VERIFIER_REMOTE, "revision": "2" * 40}
    monkeypatch.setattr(refresh.self_polish_estate, "_git_coordinate", lambda root: dict(live))
    refresh._require_plan_non_weakening({"root": tmp_path}, before, after)
    live["revision"] = "3" * 40
    with pytest.raises(refresh.ManifestRefreshError, match="RETAINED_CONTRACT_CHANGED"):
        refresh._require_plan_non_weakening({"root": tmp_path}, before, after)


def _assert_code(document_before: dict, document_after: dict, code: str) -> None:
    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(document_before, document_after)
    assert exc.value.code == code
    assert exc.value.status == "FAIL"


def test_v5_v6_transition_is_bidirectional_only_for_exact_semantics() -> None:
    version_5, version_6 = _pair()
    before_5 = deepcopy(version_5)
    before_6 = deepcopy(version_6)

    refresh._require_non_weakening(version_5, version_6)
    refresh._require_non_weakening(version_6, version_5)

    assert version_5 == before_5
    assert version_6 == before_6
    assert namespace_manifest.normalize_manifest(version_6["namespace"]) == (
        version_5["namespace"]
    )


def test_transport_comparison_does_not_replace_exact_byte_digest_provenance() -> None:
    version_5, version_6 = _pair()
    before = canonical_bytes(version_5) + b"\n"
    after = canonical_bytes(version_6) + b"\n"
    before_digest = "sha256:" + hashlib.sha256(before).hexdigest()
    after_digest = "sha256:" + hashlib.sha256(after).hexdigest()

    refresh._require_non_weakening(version_5, version_6)

    assert before != after
    assert before_digest != after_digest
    assert refresh._digest(before) == before_digest
    assert refresh._digest(after) == after_digest


@pytest.mark.parametrize("direction", ("upgrade", "downgrade"))
def test_transition_rejects_semantic_substitution_or_evidence_weakening(
    direction: str,
) -> None:
    version_5, version_6 = _pair()
    changed_inline = _inline_namespace()
    decision = changed_inline["objects"][0]["classification"]["OBJECT"]
    decision["evidence"] = decision["evidence"][:1]
    changed_6 = _package(
        namespace_manifest.compact_manifest(changed_inline), compact=True,
    )

    if direction == "upgrade":
        before, after = version_5, changed_6
    else:
        before, after = version_6, _package(changed_inline, compact=False)
    _assert_code(
        before,
        after,
        "MANIFEST_REFRESH_NAMESPACE_TRANSPORT_SEMANTICS_CHANGED",
    )


def test_transition_rejects_missing_and_unused_evidence_sets_at_exact_gate() -> None:
    version_5, version_6 = _pair()
    missing = deepcopy(version_6)
    missing["namespace"]["objects"][0]["evidence_sets"].clear()
    _assert_code(
        version_5,
        missing,
        "NAMESPACE_COMPACT_EVIDENCE_SET_REFERENCE_MISSING",
    )

    unused = deepcopy(version_6)
    evidence = [_reference("unused.py", "c")]
    unused["namespace"]["objects"][0]["evidence_sets"][
        value_digest(evidence)
    ] = evidence
    _assert_code(
        version_5,
        unused,
        "NAMESPACE_COMPACT_EVIDENCE_SET_UNUSED",
    )


def test_outer_and_nested_transport_versions_must_agree() -> None:
    version_5, version_6 = _pair()
    compact_under_v5 = deepcopy(version_5)
    compact_under_v5["namespace"] = deepcopy(version_6["namespace"])
    _assert_code(version_6, compact_under_v5, "NAMESPACE_MANIFEST_VERSION")


def test_unrelated_outer_schema_change_remains_refused() -> None:
    version_5, _ = _pair()
    unrelated = deepcopy(version_5)
    unrelated["schema_version"] = package_manifest.REPRESENTATION_SCHEMA
    _assert_code(version_5, unrelated, "MANIFEST_REFRESH_SCHEMA_CHANGED")


def _grown_pair() -> tuple[dict, dict]:
    """A v5 root and a v6 candidate that also gained an object and a reopened cell."""

    version_5, _ = _pair()
    grown = _inline_namespace()
    extra = deepcopy(grown["objects"][0])
    extra["object_id"] = "added-subject"
    extra["surfaces"] = ["added.route"]
    grown["objects"].append(extra)
    return version_5, _package(namespace_manifest.compact_manifest(grown), compact=True)


def test_strict_policy_still_refuses_new_content_across_a_transport_switch() -> None:
    version_5, grown_6 = _grown_pair()
    _assert_code(
        version_5,
        grown_6,
        "MANIFEST_REFRESH_NAMESPACE_TRANSPORT_SEMANTICS_CHANGED",
    )


def test_recording_policy_allows_growth_across_a_transport_switch() -> None:
    version_5, grown_6 = _grown_pair()
    before = deepcopy(version_5)
    after = deepcopy(grown_6)

    refresh._require_non_weakening(version_5, grown_6, reopened={})

    assert version_5 == before
    assert grown_6 == after


def test_recording_policy_still_compares_every_unreopened_cell() -> None:
    version_5, _ = _pair()
    weakened = _inline_namespace()
    decision = weakened["objects"][0]["classification"]["OBJECT"]
    decision["evidence"] = decision["evidence"][:1]
    weakened_6 = _package(namespace_manifest.compact_manifest(weakened), compact=True)

    with pytest.raises(refresh.ManifestRefreshError) as exc:
        refresh._require_non_weakening(version_5, weakened_6, reopened={})

    assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"


def test_recording_policy_cannot_withdraw_a_populated_cell_across_a_switch() -> None:
    version_5, _ = _pair()
    reopened = _inline_namespace()
    decision = reopened["objects"][0]["classification"]["OBJECT"]
    decision["status"] = "UNRESOLVED"
    decision["evidence"] = []
    reopened_6 = _package(namespace_manifest.compact_manifest(reopened), compact=True)

    for reopened_cells in (
        {},
        {"subject": (frozenset({"OBJECT"}), frozenset())},
    ):
        with pytest.raises(refresh.ManifestRefreshError) as exc:
            refresh._require_non_weakening(version_5, reopened_6, reopened=reopened_cells)
        assert exc.value.code == "MANIFEST_REFRESH_CLASSIFICATION_CHANGED"


def test_review_gap_report_reads_a_compact_document_like_its_inline_form() -> None:
    from verifier.runtime import package_manifest_migration

    version_5, version_6 = _pair()
    decision = version_6["namespace"]["objects"][0]["classification"]["OBJECT"]
    assert "evidence" not in decision

    inline = package_manifest_migration._review_gap_report(version_5)
    compact = package_manifest_migration._review_gap_report(version_6)

    assert inline["unowned_evidence_count"] > 0
    assert compact == inline


def test_expanded_document_turns_a_compact_root_back_into_its_inline_form() -> None:
    from verifier.runtime import package_manifest_migration

    version_5, version_6 = _pair()
    before = deepcopy(version_6)

    expanded = package_manifest_migration.expand_compact_document(version_6)

    assert expanded == version_5
    assert version_6 == before, "expansion must not mutate the stored document"
    assert package_manifest_migration.expand_compact_document(version_5) is version_5


def test_refresh_hands_the_migration_an_expanded_root(monkeypatch) -> None:
    """The reviewed-answer gates read evidence arrays, which a compact root only points at."""
    from verifier.runtime import package_manifest_migration as migration

    version_5, version_6 = _pair()
    seen: list[dict] = []
    monkeypatch.setattr(migration, "selected_refresh_options",
                        lambda document: {"select_source_semantic_profile": False})
    monkeypatch.setattr(migration, "migrate",
                        lambda root, document, **options: seen.append(document) or document)

    migration.refresh_selected_manifest(None, version_6, record_review_gaps=True,
                                        review_gaps=[], source_deltas=[])

    assert seen == [version_5]


def test_transaction_lock_preserves_physical_canonical_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Observe physical bytes through the descriptor that owns the advisory lock."""
    identity = {"purpose": "Exact physical journal lock bytes"}
    lock = tmp_path / "active.lock"
    canonical = refresh._canonical(identity)
    original_open = refresh.os.open
    captured: list[int] = []

    def forwarding_open(
        path: str | os.PathLike[str], flags: int, mode: int = 0o777, *, dir_fd: int | None = None,
    ) -> int:
        descriptor = original_open(path, flags, mode, dir_fd=dir_fd)
        if Path(path) == lock:
            captured.append(descriptor)
        return descriptor

    monkeypatch.setattr(refresh.os, "open", forwarding_open)
    with refresh._transaction_lock(tmp_path, identity):
        # Product open flags and writing have already occurred before observation.
        assert len(captured) == 1
        descriptor = captured[0]
        position = os.lseek(descriptor, 0, os.SEEK_CUR)
        previous_mode: int | None = None
        if os.name == "nt":
            import msvcrt
            previous_mode = msvcrt.setmode(descriptor, os.O_BINARY)
        try:
            os.lseek(descriptor, 0, os.SEEK_SET)
            physical = os.read(descriptor, len(canonical) + 2)
        finally:
            try:
                os.lseek(descriptor, position, os.SEEK_SET)
            finally:
                if previous_mode is not None:
                    msvcrt.setmode(descriptor, previous_mode)
        assert physical == canonical

    assert not lock.exists()


def _byte_mode_recovery_identity(root: Path) -> dict[str, object]:
    """Provide one valid lock so byte corruption is the selected refusal cause."""
    before = refresh._digest(b"before")
    after = refresh._digest(b"after")
    source = refresh._digest(b"source")
    mechanism = refresh._digest(b"mechanism")
    return {
        "schema_version": refresh.LOCK_SCHEMA,
        "owner_pid": os.getpid(),
        "root_digest": refresh._digest(str(root).encode("utf-8")),
        "transaction_id": refresh._transaction_identity(root, before, after, source, mechanism),
        "before_digest": before,
        "after_digest": after,
        "source_census_digest": source,
        "mechanism_digest": mechanism,
        "prepared_receipt_digest": refresh._digest(b"prepared"),
    }


@pytest.mark.parametrize("encoding", (
    "trailing_substitute_byte",
    "terminal_carriage_return_line_feed",
))
def test_recovery_refuses_untranslated_noncanonical_lock_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, encoding: str,
) -> None:
    """Neither a hidden substitute byte nor legacy line endings authorize recovery."""
    root = tmp_path / "repository"
    root.mkdir()
    root = root.resolve()
    target = root / "objects.vstd"
    target_before = b'{"retained":"preimage"}\n'
    target.write_bytes(target_before)
    journal = tmp_path / "journal"
    root_key = refresh._digest(str(root).encode("utf-8")).removeprefix("sha256:")
    base = journal / "manifest-refresh" / root_key
    base.mkdir(parents=True)
    lock = base / "active.lock"
    identity = _byte_mode_recovery_identity(root)
    canonical = refresh._canonical(identity)
    # Check the fixture against the real validator before changing only its bytes.
    refresh._validate_recovery_lock(canonical, identity, root=root)
    raw = (canonical + b'\x1a{"hidden":"garbage"}' if encoding == "trailing_substitute_byte"
           else canonical[:-1] + b"\r\n")
    lock.write_bytes(raw)

    # Plan validation is outside this descriptor-byte test. A later PREPARED
    # read would demonstrate that the noncanonical lock passed the exact gate.
    monkeypatch.setattr(refresh, "_validate_publish_plan", lambda plan: (root, target, None))

    def prepared_must_not_be_read(path: Path, code: str) -> tuple[bytes, dict[str, object]]:
        pytest.fail("Noncanonical lock reached PREPARED record validation.")

    monkeypatch.setattr(refresh, "_strict_canonical_journal", prepared_must_not_be_read)
    plan = refresh._seal_plan({
        "schema_version": refresh.PLAN_SCHEMA, "root": str(root), "target": str(target),
    })
    with pytest.raises(refresh.ManifestRefreshError) as failure:
        refresh._recover_interrupted_transaction(plan, journal_root=journal)

    assert failure.value.code == "MANIFEST_REFRESH_RECOVERY_LOCK_INVALID"
    assert failure.value.status == "UNKNOWN"
    assert lock.read_bytes() == raw
    assert target.read_bytes() == target_before
    assert list(base.iterdir()) == [lock]


def test_portable_source_identity_preserves_reviewed_python_syntax(tmp_path):
    from verifier.runtime import package_manifest_migration as migration

    path = tmp_path / "subject.py"
    raw = b"class E:\n    async def f(self, x):\n        return [x]\n"
    expected = "sha256:ba2d1852a24f508bb828fdd9eb5b4505024521e052d58077d1e75d3ef73384cf"
    path.write_bytes(raw)
    identity = migration.source_semantic_identity(tmp_path, path.name)
    assert identity["semantic_kind"] == "python-location-free-ast"
    assert identity["semantic_sha256"] == expected
    path.write_bytes(b"# moved\n" + raw)
    moved = migration.source_semantic_identity(tmp_path, path.name)
    assert moved["semantic_sha256"] == expected and moved["source_sha256"] != identity["source_sha256"]
    path.write_bytes(raw.replace(b"return [x]", b"return []"))
    assert migration.source_semantic_identity(tmp_path, path.name)["semantic_sha256"] != expected


def test_portable_source_identity_preserves_generic_declarations(tmp_path):
    import sys
    from verifier.runtime import package_manifest_migration as migration

    path = tmp_path / "subject.py"
    path.write_bytes(b"type A[T] = list[T]\n")
    if sys.version_info < (3, 12):
        with pytest.raises(ValueError, match="PACKAGE_SOURCE_SEMANTIC_PYTHON_INVALID"):
            migration.source_semantic_identity(tmp_path, path.name)
        return
    generic = migration.source_semantic_identity(tmp_path, path.name)["semantic_sha256"]
    assert generic == "sha256:aa08d883d99b46cd1a9daa6e89e0a639a082e38b16486fdf7987b76b1743e56b"
    path.write_bytes(b"type A = list[T]\n")
    assert migration.source_semantic_identity(tmp_path, path.name)["semantic_sha256"] != generic
