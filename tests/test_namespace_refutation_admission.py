"""Admission boundaries for DOES_NOT_APPLY decisions, with or without a stored witness.

Nothing removes an obligation.  A fresh closure run yields at most a bounded clean-scan
observation, which never establishes non-applicability.  Without a stored witness the
run covers the object's exact current owned census, every owned file; a stored
executable witness must instead bind the exact object, kind, reviewing module, installed
mechanism, decision row and anchored bytes.  Together with the decision's reason and
current owned evidence and a clean owned closed-effect audit of the same bytes, that
observation admits the DOES_NOT_APPLY as DOCUMENTED, never ESTABLISHED.  A boundary
reference, a gate hit, an open effect census, audited review, and stale, forged,
unavailable or unclosed witnesses are not admitted, and no claim, DOCUMENTED or not,
removes an obligation that its hints, sources, consequences and declarations require.
"""
from __future__ import annotations

import dataclasses
import os
import subprocess
from pathlib import Path

import pytest

from verifier.runtime import namespace_admission as admission
from verifier.runtime import namespace_classification as classification
from verifier.runtime import namespace_contracts as contracts
from verifier.runtime import namespace_discovery as discovery
from verifier.runtime import namespace_manifest as manifests
from verifier.runtime import namespace_refutation as nr
from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest


LEDGER_SOURCE = "def append_ledger_entry(entry):\n    return entry\n"
# A ledger hint without the registered write boundary: the benign LEDGER subject.
LEDGER_BENIGN = "def ledger_summary(entry):\n    return entry\n"
OTHER_SOURCE = "def helper():\n    return 1\n"
REASON = "The bounded source defines a single retained-record boundary."
PROSE = "The selected source has no authoritative ledger history."


def repository(tmp_path: Path, files: dict[str, str]) -> Path:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for name, source in files.items():
        (tmp_path / name).write_text(source, encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", *files], check=True)
    return tmp_path


def save(root: Path, manifest: dict) -> None:
    (root / "objects.vstd").write_bytes(canonical_bytes(manifest) + b"\n")


def ledger_subject(tmp_path: Path, files: dict[str, str] | None = None) -> tuple[Path, dict]:
    """One object whose only classification decision is a prose LEDGER refutation."""
    root = repository(tmp_path, files or {"accounts.py": LEDGER_BENIGN})
    draft = admission.build_template(root)
    manifest = draft["manifest"]
    for row in manifest["objects"]:
        row["reason"] = REASON
    subject = next(row for row in manifest["objects"] if row["object_id"] == "accounts.py")
    subject["classification"]["LEDGER"].update(
        status="DOES_NOT_APPLY", reason=PROSE, evidence=draft["source_evidence"])
    save(root, manifest)
    return root, manifest


def subject_row(manifest: dict) -> dict:
    return next(row for row in manifest["objects"] if row["object_id"] == "accounts.py")


def census(root: Path) -> dict[str, dict]:
    return {row["path"]: row for row in discovery.discover(root)["census"]["files"]}


def mechanism_digest() -> str:
    return value_digest(admission.mechanism_binding())


def context_for(root: Path) -> dict:
    return classification.refutation_context(discovery.discover(root), mechanism_digest(), root=root)


def build(root: Path, manifest: dict, kind: str = "LEDGER", *, sources=("accounts.py",),
          callees=(), inventory: dict | None = None, row: dict | None = None) -> dict:
    """Build a witness exactly as a reviewer would: bound to the current decision row."""
    subject = row or subject_row(manifest)
    decision = subject["classification"][kind]
    expected = nr.ExpectedReview(
        object_id=subject["object_id"],
        kind=kind,
        basis=nr.BASIS_EXECUTABLE_CLOSURE,
        review_module="accounts_py",
        review_mechanism_digest=mechanism_digest(),
        review_row_digest=value_digest({key: item for key, item in decision.items() if key != "refutation"}),
    )
    inventory = inventory if inventory is not None else context_for(root)["inventory"]
    return nr.build_witness(expected=expected, source_paths=list(sources),
                            callee_paths=list(callees), inventory=inventory)


def classify(root: Path, manifest: dict, *, context: dict | None) -> dict:
    observed = discovery.discover(root)
    registry = contracts.namespace_registry(manifest["extensions"])
    return classification.assess_classification(
        manifest["objects"], registry, observed, refutation_context=context)


def ledger_row(result: dict) -> dict:
    return next(row for row in result["objects"][0]["classification"] if row["kind"] == "LEDGER")


def retained_ledger(result: dict) -> list[dict]:
    return [row for row in result["required_obligations"]
            if row["object_id"] == "accounts.py" and row["kind"] == "LEDGER"]


def witness_finding(result: dict) -> dict:
    return next(row for row in result["findings"]
                if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED"
                and row["object_id"] == "accounts.py")


# --- Exploit: hint-only LEDGER with a prose refutation must keep its obligations.


def test_source_hint_with_prose_refutation_keeps_ledger_obligations(tmp_path):
    root, _ = ledger_subject(tmp_path, {"accounts.py": LEDGER_SOURCE})
    report = admission.assess(root)
    registry = contracts.namespace_registry()
    expected = {row["id"] for row in contracts.requirements_for(registry, ["LEDGER"])}
    retained = {row["id"] for row in report["required_obligations"]
                if row["object_id"] == "accounts.py" and row["kind"] == "LEDGER"}
    assert retained == expected
    assert report["status"] != "PASS"
    finding = next(row for row in report["findings"]
                   if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED")
    assert finding["status"] == "UNKNOWN"
    # No witness is stored, so the closure runs now over the owned census and finds the
    # registered boundary: the claim stays unadmitted and names what it found.
    assert "BOUNDARY_IDENTIFIER_REFERENCED" in finding["reason"]
    assert "append_ledger_entry" in finding["reason"]
    assert finding["next_action"]


DOCUMENTED = "DOCUMENTED"
DOCUMENTED_CODE = "DOCUMENTED_BOUNDED_ABSENCE"


def test_clean_executable_witness_is_documented_and_keeps_hint_obligations(tmp_path):
    # LEDGER_BENIGN is clean, yet a finite scan never establishes non-applicability:
    # the claim is admitted only as DOCUMENTED and the hint-selected obligations stay required.
    root, manifest = ledger_subject(tmp_path)
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    save(root, manifest)
    report = admission.assess(root)
    registry = contracts.namespace_registry()
    expected = {row["id"] for row in contracts.requirements_for(registry, ["LEDGER"])}
    retained = {row["id"] for row in report["required_obligations"]
                if row["object_id"] == "accounts.py" and row["kind"] == "LEDGER"}
    assert retained == expected
    assert report["status"] != "PASS"
    assert not any(row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED"
                   and row["reason"].startswith("LEDGER ") for row in report["findings"])
    decision = next(row for row in report["object_assessments"][0]["classification"]
                    if row["kind"] == "LEDGER")
    assert decision["non_applicability"] == DOCUMENTED
    assert decision["refutation_status"] == DOCUMENTED
    assert decision["refutation_code"] == DOCUMENTED_CODE


def test_witness_cannot_remove_a_source_declared_kind_behind_object(tmp_path):
    root, manifest = ledger_subject(tmp_path, {"accounts.py": '__vstd_kinds__ = ("LEDGER",)\n' + LEDGER_SOURCE})
    subject_row(manifest)["kind"] = "OBJECT"
    subject_row(manifest)["specializations"] = []
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    save(root, manifest)
    report = admission.assess(root)
    assert report["status"] == "FAIL"
    assert any(row["code"] == "NAMESPACE_REFUTATION_CONTRADICTS_DECLARATION" for row in report["findings"])
    assert any(row["kind"] == "LEDGER" for row in report["required_obligations"])


# --- Classification-level verdict matrix: every non-establishing input retains obligations.


def _with_context(root: Path, mutate) -> dict:
    context = context_for(root)
    mutate(context)
    return context


CASES = {
    # Without a witness the closure runs over the owned census, which names the boundary.
    "missing": ("UNKNOWN", "BOUNDARY_IDENTIFIER_REFERENCED", lambda root, manifest: None,
                lambda root: context_for(root)),
    "no_context": ("UNKNOWN", "REFUTATION_CONTEXT_ABSENT", lambda root, manifest: build(root, manifest), lambda root: None),
    "stale_anchor": ("UNKNOWN", "STALE_ANCHOR",
                     lambda root, manifest: build(root, manifest, inventory={
                         "accounts.py": {"owner": "accounts_py", "sha256": "sha256:" + "1" * 64, "available": True}}),
                     lambda root: context_for(root)),
    "unavailable_anchor": ("UNKNOWN", "ANCHOR_UNAVAILABLE",
                           lambda root, manifest: build(root, manifest),
                           lambda root: _with_context(root, lambda c: c["inventory"]["accounts.py"].update(available=False))),
    "unclosed_callee": ("UNKNOWN", "ANCHOR_NOT_IN_INVENTORY",
                        lambda root, manifest: build(root, manifest, callees=("helper.py",), inventory={
                            **context_for(root)["inventory"],
                            "helper.py": {"owner": "helper_py", "sha256": census(root)["accounts.py"]["sha256"],
                                          "available": True}}),
                        lambda root: _with_context(root, lambda c: c["inventory"].pop("helper.py", None))),
    "forged_digest": ("FAIL", "DIGEST_MISMATCH",
                      lambda root, manifest: {**build(root, manifest), "witness_digest": "sha256:" + "0" * 64},
                      lambda root: context_for(root)),
    "wrong_owner": ("FAIL", "WRONG_OWNER",
                    lambda root, manifest: build(root, manifest, sources=("accounts.py", "other.py"), inventory={
                        **context_for(root)["inventory"],
                        "other.py": {"owner": "accounts_py", "sha256": census(root)["other.py"]["sha256"],
                                     "available": True}}),
                    lambda root: context_for(root)),
    "wrong_mechanism": ("FAIL", "WRONG_MECHANISM",
                        lambda root, manifest: build(root, manifest),
                        lambda root: _with_context(root, lambda c: c.update(mechanism_digest="sha256:" + "2" * 64))),
    "wrong_kind": ("FAIL", "WRONG_KIND",
                   lambda root, manifest: _claims_other_kind(root, manifest),
                   lambda root: context_for(root)),
    "malformed": ("FAIL", "EXTRA_KEY",
                  lambda root, manifest: {**build(root, manifest), "extra": True},
                  lambda root: context_for(root)),
    "audited_basis": ("UNKNOWN", "AUDITED_SOURCE_NOT_EXECUTABLE",
                      lambda root, manifest: _audited(root, manifest),
                      lambda root: context_for(root)),
    "closure_refuted": ("FAIL", "BOUNDARY_IDENTIFIER_REFERENCED",
                        lambda root, manifest: build(root, manifest),
                        lambda root: context_for(root)),
}


def _claims_other_kind(root: Path, manifest: dict) -> dict:
    """A witness for TRANSACTION presented under the LEDGER decision row."""
    subject = subject_row(manifest)
    decision = subject["classification"]["LEDGER"]
    expected = nr.ExpectedReview(
        object_id="accounts.py", kind="TRANSACTION", basis=nr.BASIS_EXECUTABLE_CLOSURE,
        review_module="accounts_py", review_mechanism_digest=mechanism_digest(),
        review_row_digest=value_digest({key: item for key, item in decision.items() if key != "refutation"}),
    )
    return nr.build_witness(expected=expected, source_paths=["accounts.py"], inventory=context_for(root)["inventory"])


def _audited(root: Path, manifest: dict) -> dict:
    subject = subject_row(manifest)
    decision = subject["classification"]["LEDGER"]
    expected = nr.ExpectedReview(
        object_id="accounts.py", kind="LEDGER", basis=nr.BASIS_AUDITED_SOURCE,
        review_module="accounts_py", review_mechanism_digest=mechanism_digest(),
        review_row_digest=value_digest({key: item for key, item in decision.items() if key != "refutation"}),
    )
    return nr.build_witness(expected=expected, source_paths=["accounts.py"], inventory=context_for(root)["inventory"])


@pytest.mark.parametrize("case", sorted(CASES))
def test_non_establishing_witness_retains_every_hint_obligation(tmp_path, case):
    status, code, make_witness, make_context = CASES[case]
    root, manifest = ledger_subject(tmp_path, {"accounts.py": LEDGER_SOURCE, "other.py": OTHER_SOURCE})
    witness = make_witness(root, manifest)
    if witness is not None:
        subject_row(manifest)["classification"]["LEDGER"]["refutation"] = witness
        save(root, manifest)
    result = classify(root, manifest, context=make_context(root))
    row = ledger_row(result)
    assert row["non_applicability"] == "NOT_ESTABLISHED"
    assert row["refutation_status"] != "ESTABLISHED"
    assert retained_ledger(result), case
    finding = witness_finding(result)
    assert finding["status"] == status, case
    assert code in finding["reason"], (case, finding["reason"])
    assert finding["next_action"]


def test_executable_witness_never_establishes_non_applicability_at_classification_level(tmp_path):
    root, manifest = ledger_subject(tmp_path, {"accounts.py": LEDGER_BENIGN, "other.py": OTHER_SOURCE})
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    save(root, manifest)
    result = classify(root, manifest, context=context_for(root))
    row = ledger_row(result)
    assert row["non_applicability"] == DOCUMENTED
    assert row["refutation_status"] == DOCUMENTED
    assert row["refutation_code"] == DOCUMENTED_CODE
    assert result["non_applicability_verdicts"] == []
    assert retained_ledger(result)


# --- Owner, identity and inventory derivation.


def test_owner_is_a_dotted_identity_that_keeps_the_extension_distinct():
    assert classification.witness_owner("accounts.py") == "accounts_py"
    assert classification.witness_owner("src/verifier/x.mjs") == "src.verifier.x_mjs"
    assert classification.witness_owner(".gitignore") is None
    assert classification.witness_owner("docs/my-file.md") is None


def test_inventory_admits_only_paths_the_witness_validator_accepts():
    # A reserved Windows device name cannot be staged in git, so the census is
    # supplied directly.  The validator, not a copied regex, decides admission.
    observed = {"census": {"files": [
        {"path": "accounts.py", "sha256": "sha256:" + "a" * 64},
        {"path": "con.py", "sha256": "sha256:" + "b" * 64},
        {"path": "docs/my-file.md", "sha256": "sha256:" + "c" * 64},
    ]}}
    context = classification.refutation_context(observed, mechanism_digest())
    assert set(context["inventory"]) == {"accounts.py"}
    assert context["inventory"]["accounts.py"] == {
        "owner": "accounts_py", "sha256": "sha256:" + "a" * 64, "available": True}


def test_object_without_a_single_owner_cannot_bind_a_witness(tmp_path):
    root = repository(tmp_path, {"accounts.py": LEDGER_SOURCE})
    verdict = classification._non_applicability_verdict(
        "accounts.py", "LEDGER", {"status": "DOES_NOT_APPLY", "reason": PROSE, "evidence": [],
                                  "refutation": {}},
        set(), context_for(root))
    assert verdict.status == "UNKNOWN"
    assert verdict.code == "REVIEW_MODULE_UNBOUND"


def test_unbindable_object_identifier_is_unknown_not_a_forged_witness(tmp_path):
    root, manifest = ledger_subject(tmp_path)
    decision = subject_row(manifest)["classification"]["LEDGER"]
    verdict = classification._non_applicability_verdict(
        "account ledger", "LEDGER", {**decision, "refutation": {}}, {"accounts.py"}, context_for(root))
    assert verdict.status == "UNKNOWN"
    assert verdict.code == "REVIEW_IDENTITY_UNBINDABLE"


# --- Manifest representation: typed, optional, and only on DOES_NOT_APPLY.


def test_manifest_accepts_refutation_only_on_does_not_apply(tmp_path):
    root, manifest = ledger_subject(tmp_path)
    decision = subject_row(manifest)["classification"]["LEDGER"]
    decision["refutation"] = build(root, manifest)
    manifests.validate_manifest(manifest)

    decision["status"] = "APPLIES"
    with pytest.raises(ValueError, match="NAMESPACE_CLASSIFICATION_FIELDS"):
        manifests.validate_manifest(manifest)


def test_manifest_rejects_a_non_object_refutation(tmp_path):
    root, manifest = ledger_subject(tmp_path)
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = "prose"
    with pytest.raises(ValueError, match="NAMESPACE_CLASSIFICATION_FIELDS"):
        manifests.validate_manifest(manifest)


def test_compact_transport_round_trips_an_inline_refutation(tmp_path):
    root, manifest = ledger_subject(tmp_path)
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    compact = manifests.compact_manifest(manifest)
    assert manifests.normalize_manifest(compact) == manifest


def test_compact_transport_rejects_a_non_object_refutation(tmp_path):
    root, manifest = ledger_subject(tmp_path)
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    compact = manifests.compact_manifest(manifest)
    binding = next(row for row in compact["objects"] if row["object_id"] == "accounts.py")["classification"]["LEDGER"]
    binding["refutation"] = "prose"
    with pytest.raises(ValueError, match="NAMESPACE_COMPACT_BINDING"):
        manifests.normalize_manifest(compact)


# --- Fresh closure execution through admission, forgeries and the independent reconciler.


def _benign_with_witness(tmp_path: Path) -> tuple[Path, dict]:
    root, manifest = ledger_subject(tmp_path)
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    save(root, manifest)
    return root, manifest


def _verdicts(root: Path, manifest: dict) -> list[dict]:
    return classify(root, manifest, context=context_for(root))["non_applicability_verdicts"]


def _reconcile_with(root: Path, manifest: dict, verdicts) -> dict:
    observed = discovery.discover(root)
    registry = contracts.namespace_registry(manifest["extensions"])
    classified = classify(root, manifest, context=context_for(root))
    raw = canonical_bytes(manifest) + b"\n"
    return admission._reconcile(raw, registry, observed, classified,
                                established_non_applicability=verdicts)


def test_fake_executable_closure_on_a_boundary_source_retains_every_ledger_obligation(tmp_path):
    root, manifest = ledger_subject(tmp_path, {"accounts.py": LEDGER_SOURCE})
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    save(root, manifest)
    report = admission.assess(root)
    registry = contracts.namespace_registry()
    expected = {row["id"] for row in contracts.requirements_for(registry, ["LEDGER"])}
    retained = {row["id"] for row in report["required_obligations"]
                if row["object_id"] == "accounts.py" and row["kind"] == "LEDGER"}
    assert retained == expected
    assert report["status"] == "FAIL"
    finding = next(row for row in report["findings"]
                   if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED")
    assert "BOUNDARY_IDENTIFIER_REFERENCED" in finding["reason"]
    assert _verdicts(root, manifest) == []


def test_receipt_injected_into_a_witness_is_a_contract_violation_not_a_pass(tmp_path):
    root, manifest = ledger_subject(tmp_path)
    witness = build(root, manifest)
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = {
        **witness, "receipt": {"status": "PASS", "code": "NO_BOUNDARY_IDENTIFIER_REFERENCED"}}
    save(root, manifest)
    result = classify(root, manifest, context=context_for(root))
    assert result["objects"][0]["classification"][0]["non_applicability"] == "NOT_ESTABLISHED"
    assert any(row["kind"] == "LEDGER" for row in result["required_obligations"])
    assert result["non_applicability_verdicts"] == []


def test_receipt_injected_into_a_decision_row_is_rejected_by_the_manifest(tmp_path):
    root, manifest = ledger_subject(tmp_path)
    subject_row(manifest)["classification"]["LEDGER"]["receipt"] = {"status": "PASS"}
    save(root, manifest)
    report = admission.assess(root)
    assert report["status"] == "FAIL"
    assert report["assessment_executed"] is False
    assert not report.get("non_applicability_verdicts")


def test_closure_run_during_admission_fails_closed_on_a_timeout(tmp_path, monkeypatch):
    root, manifest = _benign_with_witness(tmp_path)

    def timed_out(*args, **kwargs):
        raise TimeoutError("closure budget")

    monkeypatch.setattr(nr, "_scan_boundary_references", timed_out)
    report = admission.assess(root)
    assert any(row["kind"] == "LEDGER" for row in report["required_obligations"])
    finding = next(row for row in report["findings"]
                   if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED")
    assert finding["status"] == "UNKNOWN" and "EXECUTION_TIMEOUT" in finding["reason"]
    assert _verdicts(root, manifest) == []


def test_witness_bound_to_earlier_bytes_is_stale_after_a_boundary_is_added(tmp_path):
    root, manifest = _benign_with_witness(tmp_path)
    (root / "accounts.py").write_text(LEDGER_SOURCE, encoding="utf-8")
    report = admission.assess(root)
    assert any(row["kind"] == "LEDGER" for row in report["required_obligations"])
    finding = next(row for row in report["findings"]
                   if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED")
    assert "STALE_ANCHOR" in finding["reason"] or "BOUNDARY_IDENTIFIER_REFERENCED" in finding["reason"]
    assert report["status"] != "PASS"


def test_classification_publishes_no_typed_verdict_for_a_clean_bounded_scan(tmp_path):
    # No installed closure establishes, so no typed verdict is ever published.
    root, manifest = _benign_with_witness(tmp_path)
    assert _verdicts(root, manifest) == []


def test_independent_reconciler_agrees_that_no_typed_verdict_is_published(tmp_path):
    root, manifest = _benign_with_witness(tmp_path)
    assert _reconcile_with(root, manifest, _verdicts(root, manifest))["status"] == "PASS"


@pytest.mark.parametrize("case", [
    "legacy_pair", "unknown_status", "witness_digest_only", "row_digest_mismatch",
    "bad_receipt_digest", "other_object",
])
# An omitted verdict key is refused at the reconciler boundary by
# test_reconciler_rejects_a_payload_that_omits_the_verdict_key_entirely: the Python
# caller always sends a list, so a None here is normalized to [] before the wire.
def test_independent_reconciler_fails_closed_on_untyped_or_forged_verdicts(tmp_path, case):
    root, manifest = _benign_with_witness(tmp_path)
    # A shape-valid verdict that no fresh run produced; every defect below must still be refused.
    decision = subject_row(manifest)["classification"]["LEDGER"]
    verdict = {"object_id": "accounts.py", "kind": "LEDGER", "status": nr.ESTABLISHED,
               "receipt_digest": "sha256:" + "e" * 64, "closure_digest": nr.closure_digest("LEDGER"),
               "decision_row_digest": value_digest({key: item for key, item in decision.items()
                                                    if key != "refutation"})}
    witness_digest = subject_row(manifest)["classification"]["LEDGER"]["refutation"]["witness_digest"]
    forged = {
        "legacy_pair": [["accounts.py", "LEDGER"]],
        "unknown_status": [{**verdict, "status": "UNKNOWN"}],
        "witness_digest_only": [{"witness_digest": witness_digest}],
        "row_digest_mismatch": [{**verdict, "decision_row_digest": "sha256:" + "1" * 64}],
        "bad_receipt_digest": [{**verdict, "receipt_digest": "sha256:xyz"}],
        "other_object": [{**verdict, "object_id": "elsewhere.py"}],
    }[case]
    assert _reconcile_with(root, manifest, forged)["status"] == "FAIL"


def test_source_reader_refuses_a_census_path_that_escapes_the_root(tmp_path):
    from verifier.runtime import namespace_classification as classification_module

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.py").write_text("def ledger_summary(): pass\n", encoding="utf-8")
    root = tmp_path / "repo"
    root.mkdir()
    try:
        (root / "linked").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation requires a privilege this host does not grant")
    read = classification_module._source_reader(root)
    with pytest.raises(OSError, match="CENSUS_PATH_ESCAPES_ROOT|NOT_A_REGULAR_FILE"):
        read("linked/x.py")


def test_reconciler_rejects_a_payload_that_omits_the_verdict_key_entirely(tmp_path, monkeypatch):
    import json
    import shutil

    root, manifest = _benign_with_witness(tmp_path)
    captured: dict[str, bytes] = {}
    original = admission._run_bounded_reconciler

    def capture(command, wire, **kwargs):
        if any(str(part).endswith("namespace_reconcile.mjs") for part in command):
            captured["wire"] = wire
        return original(command, wire, **kwargs)

    monkeypatch.setattr(admission, "_run_bounded_reconciler", capture)
    assert _reconcile_with(root, manifest, _verdicts(root, manifest))["status"] == "PASS"

    node = shutil.which("node")
    script = str(Path(admission.__file__).with_name("namespace_reconcile.mjs"))
    limits = dict(output_limit=16 * 1024 * 1024, stderr_limit=1024 * 1024, timeout_seconds=20)
    positive = original([node, script], captured["wire"], **limits)
    assert positive["returncode"] == 0

    payload = json.loads(captured["wire"])
    del payload["established_non_applicability"]
    omitted = original([node, script], canonical_bytes(payload), **limits)
    assert omitted["returncode"] != 0
    assert b"NAMESPACE_RECONCILIATION_REJECTED" in omitted["stdout"]


# --- per-kind closures through classification, and the Option A blocking rule ---

ADDED_KINDS = ("TRANSACTION", "ASSET", "MARKET", "MEASUREMENT", "SENSOR", "CONTROLLER",
               "ACTUATOR", "PROTOCOL", "POLICY", "ROBOT", "FINBOT")
ORIGINAL_KINDS = ("HUMAN", "ACTOR", "COLLECTIVE", "ROLE", "IDENTITY", "OWNER",
                  "HARDWARE", "RECEIPT", "OBJECT", "GRAPH", "SPACE", "TIME", "EVENT",
                  "ENV", "DATA", "VERIFIER", "BENCH", "ARCH", "TRAIN", "HYPER",
                  "MODEL", "HARNESS", "AGENT", "SIM", "BOT", "TOKEN")


def declared_subject(tmp_path: Path, kind: str, source: str, *, witness: bool) -> tuple[Path, dict]:
    """One object whose ``kind`` is DOES_NOT_APPLY, optionally bound to a fresh-run witness."""
    root = repository(tmp_path, {"accounts.py": source})
    draft = admission.build_template(root)
    manifest = draft["manifest"]
    for row in manifest["objects"]:
        row["reason"] = REASON
    subject = subject_row(manifest)
    subject["classification"][kind].update(
        status="DOES_NOT_APPLY", reason=PROSE, evidence=draft["source_evidence"])
    save(root, manifest)
    if witness:
        subject["classification"][kind]["refutation"] = build(root, manifest, kind)
        save(root, manifest)
    return root, manifest


@pytest.mark.parametrize("kind", [*(kind for kind in ORIGINAL_KINDS if kind != "OBJECT"),
                                  "LEDGER", *ADDED_KINDS])
def test_clean_bound_witness_is_documented_for_each_installed_kind(tmp_path, kind):
    root, manifest = declared_subject(tmp_path / kind, kind, OTHER_SOURCE, witness=True)
    result = classify(root, manifest, context=context_for(root))
    assert [row for row in result["non_applicability_verdicts"] if row["object_id"] == "accounts.py"] == []
    decision = _decision(result, kind)
    assert (decision["non_applicability"], decision["refutation_code"]) == (DOCUMENTED, DOCUMENTED_CODE)
    assert _blocking(result, kind) == []


@pytest.mark.parametrize(("kind", "source", "status", "marker"), [
    ("MARKET", "def submit_order(entry):\n    return entry\n", "FAIL", "BOUNDARY_IDENTIFIER_REFERENCED"),
    ("LEDGER", "def submit_order(entry):\n    return entry\n", DOCUMENTED, DOCUMENTED_CODE),
])
def test_boundary_reference_refutes_only_the_kind_that_owns_it(tmp_path, kind, source, status, marker):
    root, manifest = declared_subject(tmp_path, kind, source, witness=True)
    result = classify(root, manifest, context=context_for(root))
    assert result["non_applicability_verdicts"] == []
    if status == DOCUMENTED:
        assert _decision(result, kind)["refutation_code"] == marker
        assert _blocking(result, kind) == []
        return
    finding = next(row for row in result["findings"]
                   if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED"
                   and row["reason"].startswith(kind + " "))
    assert finding["status"] == status
    assert marker in finding["reason"]


def test_unestablished_non_applicability_blocks_even_when_it_adds_no_obligation(tmp_path):
    """Option A: an unestablished DOES_NOT_APPLY is blocking even with no obligation to remove."""
    # An injected callable leaves the owned effect census open, so the claim is not admitted.
    root, manifest = declared_subject(tmp_path, "ASSET", "def helper(callback):\n    return callback()\n",
                                      witness=False)
    result = classify(root, manifest, context=context_for(root))
    assert "ASSET" not in result["objects"][0]["effective_kinds"]
    assert not any(row["obligation_id"] and row["obligation_id"].startswith("ASSET-")
                   for row in result["required_obligations"])
    finding = next(row for row in result["findings"]
                   if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED"
                   and row["reason"].startswith("ASSET "))
    assert finding["status"] == "UNKNOWN"
    assert CLOSED_EFFECT_CODE in finding["reason"]
    assert "still blocks admission" in finding["reason"]


def test_core_kind_non_applicability_is_documented_under_its_own_closure_and_never_published(tmp_path):
    root, manifest = declared_subject(tmp_path, "BOT", OTHER_SOURCE, witness=True)
    result = classify(root, manifest, context=context_for(root))
    assert not [row for row in result["non_applicability_verdicts"] if row["kind"] == "BOT"]
    decision = next(row for row in result["objects"][0]["classification"] if row["kind"] == "BOT")
    assert decision["non_applicability"] == DOCUMENTED
    assert decision["refutation_code"] == DOCUMENTED_CODE
    assert _blocking(result, "BOT") == []


def _link_directory(link: Path, target: Path) -> bool:
    """Create a symbolic link or, on Windows, a junction; return False when neither is available."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return True
    except OSError:
        pass
    if os.name == "nt":
        completed = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                                   capture_output=True, check=False)
        return completed.returncode == 0
    return False


def test_source_reader_refuses_a_linked_or_junctioned_census_directory(tmp_path):
    from verifier.runtime import namespace_classification as classification

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "accounts.py").write_bytes(b"x = 1\n")
    root = tmp_path / "repo"
    root.mkdir()
    (root / "inside.py").write_bytes(b"x = 2\n")
    if not _link_directory(root / "linked", outside):
        pytest.skip("neither a symbolic link nor a junction can be created here")
    read = classification._source_reader(root)
    assert read("inside.py") == b"x = 2\n"
    with pytest.raises(OSError, match="CENSUS_PATH_REPARSE_POINT"):
        read("linked/accounts.py")


# --- closed-effect precondition: a bound witness establishes only over a CLOSED, non-empty census ---

HELPER_CALLER = "from ledger_helper import persist\n\n\ndef record(entry):\n    return persist(entry)\n"
HELPER_WRITER = ("def persist(entry):\n    return append_ledger_entry(entry)\n\n\n"
                 "def append_ledger_entry(entry):\n    return entry\n")
# A renamed method: no registered LEDGER identifier, but an append-only file write.
RENAMED_JOURNAL = ("def persist_entry(path, entry):\n"
                   "    with open(path, 'a', encoding='utf-8') as handle:\n"
                   "        handle.write(entry)\n")
CLOSED_EFFECT_CODE = "CLOSED_EFFECT_AUDIT_NOT_CLOSED"


def _ledger_finding(result, object_id="accounts.py"):
    return next(row for row in result["findings"]
                if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED"
                and row["object_id"] == object_id and row["reason"].startswith("LEDGER "))


def _ledger_established(result, object_id="accounts.py"):
    return any(row["kind"] == "LEDGER" and row["status"] == nr.ESTABLISHED
               for row in result["non_applicability_verdicts"] if row["object_id"] == object_id)


def _forged_audit(monkeypatch, **fields):
    """Replace only the audit's reported state; the real audit still reads the census."""
    from verifier.runtime import package_original_kind_review as review

    real = review.audit_closed_effects

    def forged(root, owned_paths, **kwargs):
        return dataclasses.replace(real(root, owned_paths, **kwargs), **fields)

    monkeypatch.setattr(review, "audit_closed_effects", forged)


def test_omitted_helper_escape_cannot_establish_ledger_non_applicability(tmp_path):
    from verifier.runtime import package_original_kind_review as review

    root, manifest = ledger_subject(tmp_path, {"accounts.py": HELPER_CALLER, "ledger_helper.py": HELPER_WRITER})
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    result = classify(root, manifest, context=context_for(root))
    assert not _ledger_established(result)
    finding = _ledger_finding(result)
    assert finding["status"] == "UNKNOWN"
    reason = finding["reason"]
    assert CLOSED_EFFECT_CODE in reason
    blockers = sorted(review.audit_closed_effects(root, ["accounts.py"]).blockers)
    assert "IMPORT_ESCAPES_OWNERSHIP:accounts.py:1:ledger_helper.py" in blockers
    # Agent update (Claude, 2026-12-26), not yet read by Tyler: the joined effect audit proves the
    # helper's code, so the refusal now names the LEDGER boundary call the helper makes, which the
    # owned-text scan cannot see.
    assert "JOINED_FOOTPRINT_REFERENCES:ledger_helper.py:append_ledger_entry" in reason


def test_renamed_journal_write_cannot_establish_ledger_non_applicability(tmp_path):
    root, manifest = ledger_subject(tmp_path, {"accounts.py": RENAMED_JOURNAL})
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    result = classify(root, manifest, context=context_for(root))
    assert not _ledger_established(result)
    finding = _ledger_finding(result)
    assert finding["status"] == "UNKNOWN"
    reason = finding["reason"]
    assert CLOSED_EFFECT_CODE in reason
    assert "EXTERNAL_WRITE_CONSEQUENCE:filesystem_write:accounts.py:2" in reason


def test_package_marker_census_cannot_establish_ledger_non_applicability(tmp_path):
    marker = "pkg/__init__.py"
    (tmp_path / "pkg").mkdir()
    root = repository(tmp_path, {marker: "", "accounts.py": LEDGER_BENIGN})
    draft = admission.build_template(root)
    manifest = draft["manifest"]
    for row in manifest["objects"]:
        row["reason"] = REASON
    subject = next(row for row in manifest["objects"] if row["object_id"] == marker)
    subject["classification"]["LEDGER"].update(status="DOES_NOT_APPLY", reason=PROSE, evidence=draft["source_evidence"])
    save(root, manifest)
    module = classification.witness_owner(marker)
    assert module is not None
    decision = subject["classification"]["LEDGER"]
    expected = nr.ExpectedReview(
        object_id=marker, kind="LEDGER", basis=nr.BASIS_EXECUTABLE_CLOSURE, review_module=module,
        review_mechanism_digest=mechanism_digest(),
        review_row_digest=value_digest({key: item for key, item in decision.items() if key != "refutation"}))
    decision["refutation"] = nr.build_witness(expected=expected, source_paths=[marker], callee_paths=[],
                                              inventory=context_for(root)["inventory"])
    result = classify(root, manifest, context=context_for(root))
    assert not _ledger_established(result, object_id=marker)
    assert "EMPTY_CENSUS" in _ledger_finding(result, object_id=marker)["reason"]


def test_closed_benign_census_is_documented_not_demoted_by_the_precondition(tmp_path):
    """Guard: a genuinely closed, non-empty census reaches DOCUMENTED, not a demotion."""
    root, manifest = ledger_subject(tmp_path, {"accounts.py": LEDGER_BENIGN, "other.py": OTHER_SOURCE})
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    result = classify(root, manifest, context=context_for(root))
    assert not _ledger_established(result)
    assert CLOSED_EFFECT_CODE not in str(result["findings"])
    assert _decision(result, "LEDGER")["non_applicability"] == DOCUMENTED
    assert _blocking(result, "LEDGER") == []


@pytest.mark.parametrize(("fields", "fragment"), [
    # Bypassed CLOSED state: the reported status is not CLOSED although no blocker is listed.
    ({"status": "UNKNOWN", "blockers": ()}, "STATUS:UNKNOWN"),
    # Ignored blocker: CLOSED is reported while a blocker is still listed.
    ({"status": "CLOSED", "blockers": ("IMPORT_ESCAPES_OWNERSHIP:accounts.py:1:ledger_helper.py",)},
     "IMPORT_ESCAPES_OWNERSHIP:accounts.py:1:ledger_helper.py"),
    # Empty-census guard: CLOSED with no blocker but no owned source bytes at all.
    ({"status": "CLOSED", "blockers": (), "sources": ()}, "EMPTY_CENSUS"),
])
def test_forged_closed_effect_state_cannot_establish_ledger(tmp_path, monkeypatch, fields, fragment):
    root, manifest = ledger_subject(tmp_path, {"accounts.py": LEDGER_BENIGN, "other.py": OTHER_SOURCE})
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    _forged_audit(monkeypatch, **fields)
    result = classify(root, manifest, context=context_for(root))
    assert not _ledger_established(result)
    reason = _ledger_finding(result)["reason"]
    assert fragment in reason


def test_closed_effect_blocker_detail_is_bounded(tmp_path, monkeypatch):
    root, manifest = ledger_subject(tmp_path, {"accounts.py": LEDGER_BENIGN, "other.py": OTHER_SOURCE})
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    _forged_audit(monkeypatch, status="UNKNOWN", blockers=("CALL_TARGET_UNRESOLVED:" + "x" * 1000,))
    context = context_for(root)
    verdict = classification._closed_effect_blocker(context, "accounts_py", {"accounts.py"})
    assert verdict is not None
    assert verdict.code == CLOSED_EFFECT_CODE
    assert len(verdict.detail.encode("utf-8")) <= 256


def test_forged_open_census_never_masks_a_boundary_refutation_fail(tmp_path, monkeypatch):
    """FAIL outranks UNKNOWN: the precondition must not demote a registered boundary refutation."""
    _forged_audit(monkeypatch, status="UNKNOWN", blockers=("IMPORT_ESCAPES_OWNERSHIP:accounts.py:1:x.py",))
    root, manifest = ledger_subject(tmp_path, {"accounts.py": LEDGER_SOURCE})
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    result = classify(root, manifest, context=context_for(root))
    finding = _ledger_finding(result)
    assert finding["status"] == "FAIL"
    assert "BOUNDARY_IDENTIFIER_REFERENCED" in finding["reason"]
    assert CLOSED_EFFECT_CODE not in finding["reason"]


def test_empty_owned_census_is_empty_census_without_running_the_audit(monkeypatch):
    from verifier.runtime import package_original_kind_review as review

    def refuse(*args, **kwargs):
        raise AssertionError("an empty census must not reach the audit")

    monkeypatch.setattr(review, "audit_closed_effects", refuse)
    verdict = classification._closed_effect_blocker({"root": Path("."), "inventory": {}}, "accounts_py", set())
    assert verdict is not None
    assert (verdict.status, verdict.code) == (nr.UNKNOWN, "EMPTY_CENSUS")


def test_closed_effect_mechanism_drift_never_yields_establishment(tmp_path, monkeypatch):
    """A witness bound before the mechanism changed cannot establish under the new mechanism."""
    root, manifest = ledger_subject(tmp_path, {"accounts.py": LEDGER_BENIGN, "other.py": OTHER_SOURCE})
    subject_row(manifest)["classification"]["LEDGER"]["refutation"] = build(root, manifest)
    drifted = {**admission.mechanism_binding(), "runtime/package_original_kind_review.py": "sha256:" + "0" * 64}
    monkeypatch.setattr(admission, "mechanism_binding", lambda: drifted)
    result = classify(root, manifest, context=context_for(root))
    assert not _ledger_established(result)


# --- call-free exemplars: realistic effects with no registered boundary identifier ---
# Each subject performs its effect directly, so the finite scan and the owned effect audit
# are clean.  That may only ever be DOCUMENTED: no clean scan may remove a hint-selected
# obligation, because these subjects really are the kind their DOES_NOT_APPLY denies.

CALL_FREE_EXEMPLARS = {
    "FINBOT": "def finbot_adjust_balance(account, amount):\n    account['balance'] -= amount\n    return account\n",
    "VERIFIER": "def verifier_build_verdict(claim):\n    return {'verdict': 'PASS', 'claim': claim}\n",
    "AGENT": "class Agent:\n    def plan(self, goal):\n        return [goal]\n\n    def act(self, step):\n        return step\n",
    "TIME": "import time\n\n\ndef time_stamp():\n    return time.time()\n",
    "LEDGER": "def ledger_post(account, amount):\n    account['balance'] += amount\n    return account\n",
}


def _kind_exemplar(kind: str) -> str:
    # Closed by construction: no call on a parameter, so the audit reaches the closure.
    word = kind.lower()
    return (f"def {word}_step(value):\n"
            f"    {word}_total = value + 1\n"
            f"    return {word}_total\n")


@pytest.mark.parametrize("kind", sorted(CALL_FREE_EXEMPLARS))
def test_call_free_exemplar_is_only_documented_and_keeps_its_required_obligations(tmp_path, kind):
    from verifier.runtime.namespace_admission import assess

    root, _manifest = declared_subject(tmp_path, kind, CALL_FREE_EXEMPLARS[kind], witness=True)
    report = assess(root)
    assert report["status"] != "PASS"
    # The hint keeps the role effective; kinds with registered obligations keep those rows too.
    assert kind in report["object_assessments"][0]["effective_kinds"], kind
    if contracts.requirements_for(contracts.namespace_registry(), [kind]):
        retained = [row for row in report["required_obligations"]
                    if row["object_id"] == "accounts.py" and row["kind"] == kind]
        assert retained, kind
    decision = next(row for row in report["object_assessments"][0]["classification"] if row["kind"] == kind)
    assert (decision["non_applicability"], decision["refutation_status"]) == (DOCUMENTED, DOCUMENTED)
    assert not any(row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED"
                   and row["reason"].startswith(kind + " ") for row in report["findings"])


@pytest.mark.parametrize("kind", [kind for kind in (*ORIGINAL_KINDS, *ADDED_KINDS) if kind != "OBJECT"])
def test_call_free_exemplar_for_each_installed_kind_never_establishes(tmp_path, kind):
    # OBJECT has no classification row in the template; its generic behaviour is tested below.
    root, manifest = declared_subject(tmp_path / kind, kind, _kind_exemplar(kind), witness=True)
    result = classify(root, manifest, context=context_for(root))
    assert [row for row in result["non_applicability_verdicts"] if row["object_id"] == "accounts.py"] == []
    assert _decision(result, kind)["non_applicability"] == DOCUMENTED
    assert _blocking(result, kind) == []
    assert kind in result["objects"][0]["effective_kinds"], kind
    if contracts.requirements_for(contracts.namespace_registry(), [kind]):
        assert [row for row in result["required_obligations"] if row["kind"] == kind], kind


def test_generic_object_primary_cannot_erase_an_inferred_hint_role(tmp_path):
    # OBJECT remains a valid primary label, but it never erases a role the source implies.
    root, manifest = declared_subject(tmp_path, "FINBOT", CALL_FREE_EXEMPLARS["FINBOT"], witness=True)
    subject_row(manifest)["kind"] = "OBJECT"
    subject_row(manifest)["specializations"] = []
    result = classify(root, manifest, context=context_for(root))
    row = result["objects"][0]
    assert row["declared_kinds"] == ["OBJECT"]
    assert "FINBOT" in row["effective_kinds"]
    assert [item for item in result["required_obligations"] if item["kind"] == "FINBOT"]
    assert result["non_applicability_verdicts"] == []


# --- D1: a DOES_NOT_APPLY is admitted as DOCUMENTED, never ESTABLISHED ---
# Admission needs all four: a repository-specific reason, current owned evidence, a
# fresh clean closure scan of the exact census, and a clean owned closed-effect audit.
# DOCUMENTED answers the classification question.  It is not proof, so it never removes
# an obligation a source hint selected and never overrides a declared role.


def _decision(result: dict, kind: str, object_id: str = "accounts.py") -> dict:
    row = next(row for row in result["objects"] if row["object_id"] == object_id)
    return next(item for item in row["classification"] if item["kind"] == kind)


def _blocking(result: dict, kind: str, object_id: str = "accounts.py") -> list[dict]:
    return [row for row in result["findings"]
            if row["object_id"] == object_id
            and row["code"] in ("NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED", "NAMESPACE_CLASSIFICATION_UNRESOLVED")
            and row["reason"].startswith((kind + " ", kind + ":"))]


def test_d1_unhinted_kind_with_all_four_conditions_is_documented_and_unblocked(tmp_path):
    root, manifest = declared_subject(tmp_path, "ASSET", OTHER_SOURCE, witness=True)
    result = classify(root, manifest, context=context_for(root))
    decision = _decision(result, "ASSET")
    assert decision["non_applicability"] == DOCUMENTED
    assert decision["refutation_status"] == DOCUMENTED
    assert decision["refutation_code"] == DOCUMENTED_CODE
    assert decision["refutation_receipt_digest"].startswith("sha256:")
    assert decision["semantic_classification_status"] == "NOT_ESTABLISHED"
    assert _blocking(result, "ASSET") == []
    assert "ASSET" not in result["objects"][0]["effective_kinds"]
    # DOCUMENTED is never ESTABLISHED: nothing is published to the reconciler as one.
    assert result["non_applicability_verdicts"] == []


def test_d1_documented_never_removes_a_hint_selected_obligation(tmp_path):
    # ledger_post really posts to a ledger, yet its scan and its effect audit are clean.
    # DOCUMENTED answers the question; the LEDGER hint keeps every LEDGER obligation.
    root, manifest = declared_subject(tmp_path, "LEDGER", CALL_FREE_EXEMPLARS["LEDGER"], witness=True)
    result = classify(root, manifest, context=context_for(root))
    assert _decision(result, "LEDGER")["non_applicability"] == DOCUMENTED
    assert _blocking(result, "LEDGER") == []
    assert "LEDGER" in result["objects"][0]["effective_kinds"]
    expected = {row["id"] for row in contracts.requirements_for(contracts.namespace_registry(), ["LEDGER"])}
    assert {row["id"] for row in retained_ledger(result)} == expected
    assert result["non_applicability_verdicts"] == []


def test_d1_documented_never_overrides_a_source_declared_role(tmp_path):
    root, manifest = declared_subject(
        tmp_path, "LEDGER", '__vstd_kinds__ = ("LEDGER",)\n' + LEDGER_BENIGN, witness=True)
    subject_row(manifest)["kind"] = "OBJECT"
    subject_row(manifest)["specializations"] = []
    save(root, manifest)
    report = admission.assess(root)
    assert report["status"] == "FAIL"
    assert any(row["code"] == "NAMESPACE_REFUTATION_CONTRADICTS_DECLARATION" for row in report["findings"])
    assert any(row["kind"] == "LEDGER" for row in report["required_obligations"])


@pytest.mark.parametrize(("damage", "status"), [("unowned_evidence", "UNKNOWN"), ("stale_evidence", "FAIL")])
def test_d1_clean_scan_and_audit_without_current_owned_evidence_is_not_admitted(tmp_path, damage, status):
    root = repository(tmp_path, {"accounts.py": OTHER_SOURCE, "other.py": OTHER_SOURCE})
    draft = admission.build_template(root)
    manifest = draft["manifest"]
    for row in manifest["objects"]:
        row["reason"] = REASON
    evidence = {"unowned_evidence": [ref for ref in draft["source_evidence"] if ref["path"] == "other.py"],
                "stale_evidence": [{"path": "accounts.py", "sha256": "sha256:" + "0" * 64}]}[damage]
    decision = subject_row(manifest)["classification"]["ASSET"]
    decision.update(status="DOES_NOT_APPLY", reason=PROSE, evidence=evidence)
    decision["refutation"] = build(root, manifest, "ASSET")
    save(root, manifest)
    result = classify(root, manifest, context=context_for(root))
    assert _decision(result, "ASSET")["non_applicability"] == "NOT_ESTABLISHED"
    finding = next(row for row in _blocking(result, "ASSET")
                   if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED")
    assert finding["status"] == status
    assert "not admitted" in finding["reason"]


def test_d1_no_reader_means_no_fresh_scan_or_audit_and_no_admission(tmp_path):
    root, manifest = declared_subject(tmp_path, "ASSET", OTHER_SOURCE, witness=True)
    context = context_for(root)
    context["read"] = None
    result = classify(root, manifest, context=context)
    assert _decision(result, "ASSET")["non_applicability"] == "NOT_ESTABLISHED"
    finding = next(row for row in _blocking(result, "ASSET")
                   if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED")
    assert finding["status"] == "UNKNOWN"
    assert "READER_ABSENT" in finding["reason"]


def test_d1_independent_reconciler_refuses_a_documented_verdict_as_an_establishment(tmp_path):
    # DOCUMENTED never refutes a hint, so the reconciler must never accept one as ESTABLISHED.
    root, manifest = _benign_with_witness(tmp_path)
    decision = subject_row(manifest)["classification"]["LEDGER"]
    forged = [{"object_id": "accounts.py", "kind": "LEDGER", "status": DOCUMENTED,
               "receipt_digest": "sha256:" + "e" * 64, "closure_digest": nr.closure_digest("LEDGER"),
               "decision_row_digest": value_digest({key: item for key, item in decision.items()
                                                    if key != "refutation"})}]
    assert _reconcile_with(root, manifest, forged)["status"] == "FAIL"
    assert _reconcile_with(root, manifest, _verdicts(root, manifest))["status"] == "PASS"


# --- D1 as worded: no stored witness ---
# The four conditions are a reason, current owned evidence, a fresh clean closure scan and
# a clean effect audit.  Without a witness, polish runs the closure now over the object's
# exact current owned census, every owned file, and audits the same bytes.  Nothing is
# stored and nothing is authored: the reviewer's DOES_NOT_APPLY row is only admitted.

NOTES_MD = "# Accounts\nPlain notes about the bounded helper.\n"


def merged_subject(tmp_path: Path, files: dict[str, str], kind: str = "ASSET",
                   object_id: str = "accounts.py") -> tuple[Path, dict]:
    """One object that owns every file below, with ``kind`` DOES_NOT_APPLY and no witness."""
    root = repository(tmp_path, files)
    draft = admission.build_template(root)
    manifest = draft["manifest"]
    subject = next(row for row in manifest["objects"] if row["object_id"] == object_id)
    for row in [row for row in manifest["objects"] if row is not subject]:
        subject["surfaces"] = sorted({*subject["surfaces"], *row["surfaces"]})
        manifest["objects"].remove(row)
    subject["reason"] = REASON
    subject["classification"][kind].update(status="DOES_NOT_APPLY", reason=PROSE,
                                           evidence=draft["source_evidence"])
    save(root, manifest)
    return root, manifest


def _census_verdict(root: Path, manifest: dict, kind: str = "ASSET", object_id: str = "accounts.py"):
    observed = discovery.discover(root)
    surfaces = {row["surface_id"]: row["path"] for row in observed["surfaces"]}
    subject = next(row for row in manifest["objects"] if row["object_id"] == object_id)
    owned = {surfaces[surface] for surface in subject["surfaces"] if surface in surfaces}
    context = classification.refutation_context(observed, mechanism_digest(), root=root)
    return classification._non_applicability_verdict(
        object_id, kind, subject["classification"][kind], owned, context), owned


def test_d1_without_a_witness_is_documented_by_a_fresh_census_scan_and_audit(tmp_path):
    root, manifest = declared_subject(tmp_path, "ASSET", OTHER_SOURCE, witness=False)
    result = classify(root, manifest, context=context_for(root))
    decision = _decision(result, "ASSET")
    assert decision["non_applicability"] == DOCUMENTED
    assert (decision["refutation_status"], decision["refutation_code"]) == (DOCUMENTED, DOCUMENTED_CODE)
    assert decision["refutation_receipt_digest"].startswith("sha256:")
    assert decision["semantic_classification_status"] == "NOT_ESTABLISHED"
    assert _blocking(result, "ASSET") == []
    assert "ASSET" not in result["objects"][0]["effective_kinds"]
    assert result["non_applicability_verdicts"] == []
    # Nothing was stored: the reviewer's row is unchanged and carries no witness.
    assert "refutation" not in subject_row(manifest)["classification"]["ASSET"]


def test_d1_without_a_witness_never_removes_a_hint_selected_obligation(tmp_path):
    root, manifest = declared_subject(tmp_path, "LEDGER", CALL_FREE_EXEMPLARS["LEDGER"], witness=False)
    result = classify(root, manifest, context=context_for(root))
    assert _decision(result, "LEDGER")["non_applicability"] == DOCUMENTED
    assert _blocking(result, "LEDGER") == []
    assert "LEDGER" in result["objects"][0]["effective_kinds"]
    expected = {row["id"] for row in contracts.requirements_for(contracts.namespace_registry(), ["LEDGER"])}
    assert {row["id"] for row in retained_ledger(result)} == expected
    assert result["non_applicability_verdicts"] == []


def test_d1_without_a_witness_never_overrides_a_source_declared_role(tmp_path):
    root, manifest = declared_subject(
        tmp_path, "LEDGER", '__vstd_kinds__ = ("LEDGER",)\n' + LEDGER_BENIGN, witness=False)
    subject_row(manifest)["kind"] = "OBJECT"
    subject_row(manifest)["specializations"] = []
    save(root, manifest)
    report = admission.assess(root)
    assert report["status"] == "FAIL"
    assert any(row["code"] == "NAMESPACE_REFUTATION_CONTRADICTS_DECLARATION" for row in report["findings"])
    assert any(row["kind"] == "LEDGER" for row in report["required_obligations"])


@pytest.mark.parametrize(("damage", "status"), [("unowned_evidence", "UNKNOWN"), ("stale_evidence", "FAIL"),
                                                ("blank_reason", "UNKNOWN")])
def test_d1_without_a_witness_needs_a_reason_and_current_owned_evidence(tmp_path, damage, status):
    root = repository(tmp_path, {"accounts.py": OTHER_SOURCE, "other.py": OTHER_SOURCE})
    draft = admission.build_template(root)
    manifest = draft["manifest"]
    for row in manifest["objects"]:
        row["reason"] = REASON
    evidence = {"unowned_evidence": [ref for ref in draft["source_evidence"] if ref["path"] == "other.py"],
                "stale_evidence": [{"path": "accounts.py", "sha256": "sha256:" + "0" * 64}],
                "blank_reason": draft["source_evidence"]}[damage]
    decision = subject_row(manifest)["classification"]["ASSET"]
    decision.update(status="DOES_NOT_APPLY", reason=" " if damage == "blank_reason" else PROSE, evidence=evidence)
    save(root, manifest)
    result = classify(root, manifest, context=context_for(root))
    assert _decision(result, "ASSET")["non_applicability"] == "NOT_ESTABLISHED"
    finding = next(row for row in _blocking(result, "ASSET")
                   if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED")
    assert finding["status"] == status
    assert "not admitted" in finding["reason"]


def test_d1_without_a_witness_needs_a_reader_for_the_fresh_scan(tmp_path):
    root, manifest = declared_subject(tmp_path, "ASSET", OTHER_SOURCE, witness=False)
    context = context_for(root)
    context["read"] = None
    result = classify(root, manifest, context=context)
    assert _decision(result, "ASSET")["non_applicability"] == "NOT_ESTABLISHED"
    finding = next(row for row in _blocking(result, "ASSET")
                   if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED")
    assert finding["status"] == "UNKNOWN"
    assert "READER_ABSENT" in finding["reason"]


def test_d1_without_a_witness_a_boundary_mention_is_unknown_with_a_review_action(tmp_path):
    root, manifest = declared_subject(tmp_path, "LEDGER", LEDGER_SOURCE, witness=False)
    result = classify(root, manifest, context=context_for(root))
    assert _decision(result, "LEDGER")["non_applicability"] == "NOT_ESTABLISHED"
    finding = _ledger_finding(result)
    assert finding["status"] == "UNKNOWN"
    assert "BOUNDARY_IDENTIFIER_REFERENCED" in finding["reason"]
    assert "append_ledger_entry" in finding["reason"]
    assert "witness" not in finding["next_action"].lower()
    assert "APPLIES" in finding["next_action"]
    assert retained_ledger(result)


def test_d1_census_scan_covers_every_owned_file_of_a_multi_file_object(tmp_path):
    files = {"accounts.py": OTHER_SOURCE, "helper.py": "def other_helper():\n    return 2\n",
             "notes.md": NOTES_MD}
    root, manifest = merged_subject(tmp_path, files)
    verdict, owned = _census_verdict(root, manifest)
    assert owned == set(files)
    assert (verdict.status, verdict.code) == (DOCUMENTED, DOCUMENTED_CODE)
    assert [anchor["path"] for anchor in verdict.receipt["anchors"]] == sorted(files)
    result = classify(root, manifest, context=context_for(root))
    assert _decision(result, "ASSET")["non_applicability"] == DOCUMENTED
    assert _blocking(result, "ASSET") == []


@pytest.mark.parametrize(("name", "source", "fragment"), [
    ("helper.py", "def mint_asset(value):\n    return value\n", "helper.py references mint_asset"),
    ("notes.md", "# Notes\nThe old code called mint_asset here.\n", "notes.md references mint_asset"),
])
def test_d1_a_boundary_mention_in_any_owned_file_keeps_the_claim_unadmitted(tmp_path, name, source, fragment):
    files = {"accounts.py": OTHER_SOURCE, "helper.py": "def other_helper():\n    return 2\n",
             "notes.md": NOTES_MD, name: source}
    root, manifest = merged_subject(tmp_path, files)
    verdict, _ = _census_verdict(root, manifest)
    assert (verdict.status, verdict.code) == ("UNKNOWN", "BOUNDARY_IDENTIFIER_REFERENCED")
    assert fragment in verdict.detail


def test_d1_effect_audit_covers_every_owned_python_file(tmp_path):
    files = {"accounts.py": OTHER_SOURCE, "journal.py": RENAMED_JOURNAL, "notes.md": NOTES_MD}
    root, manifest = merged_subject(tmp_path, files)
    verdict, _ = _census_verdict(root, manifest)
    assert (verdict.status, verdict.code) == ("UNKNOWN", CLOSED_EFFECT_CODE)
    assert verdict.detail == "EXTERNAL_WRITE_CONSEQUENCE:filesystem_write:journal.py:2"


def test_d1_data_files_are_scanned_but_never_sent_to_the_python_audit(tmp_path, monkeypatch):
    from verifier.runtime import package_original_kind_review as review

    audited: list[list[str]] = []
    real = review.audit_closed_effects

    def recording(root, owned_paths, **kwargs):
        audited.append(sorted(owned_paths))
        return real(root, owned_paths, **kwargs)

    monkeypatch.setattr(review, "audit_closed_effects", recording)
    files = {"accounts.py": OTHER_SOURCE, "notes.md": NOTES_MD, "table.csv": "a,b\n1,2\n",
             "config.toml": "name = 'plain'\n", "schema.json": '{"type": "object"}\n', "readme.txt": "plain\n"}
    root, manifest = merged_subject(tmp_path, files)
    verdict, _ = _census_verdict(root, manifest)
    assert (verdict.status, verdict.code) == (DOCUMENTED, DOCUMENTED_CODE)
    assert audited == [["accounts.py"]]


def test_d1_data_only_object_is_documented_without_an_executable_audit(tmp_path, monkeypatch):
    from verifier.runtime import package_original_kind_review as review

    def refuse(*args, **kwargs):
        raise AssertionError("a data-only census has no executable source to audit")

    root, manifest = merged_subject(tmp_path, {"schema.json": '{"type": "object"}\n', "notes.md": NOTES_MD},
                                    object_id="schema.json")
    monkeypatch.setattr(review, "audit_closed_effects", refuse)
    verdict, owned = _census_verdict(root, manifest, object_id="schema.json")
    assert owned == {"schema.json", "notes.md"}
    assert (verdict.status, verdict.code) == (DOCUMENTED, DOCUMENTED_CODE)
    result = classify(root, manifest, context=context_for(root))
    assert _decision(result, "ASSET", object_id="schema.json")["non_applicability"] == DOCUMENTED
    assert _blocking(result, "ASSET", object_id="schema.json") == []


def test_d1_census_of_only_empty_files_and_package_markers_is_empty(tmp_path):
    (tmp_path / "pkg").mkdir()
    root, manifest = merged_subject(tmp_path, {"accounts.py": "", "pkg/__init__.py": "", "empty.json": ""})
    verdict, _ = _census_verdict(root, manifest)
    assert (verdict.status, verdict.code) == ("UNKNOWN", "EMPTY_CENSUS")


def _non_applicability_blocker(result: dict, kind: str = "ASSET") -> dict:
    return next(row for row in _blocking(result, kind) if row["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED")


def test_d1_unclosed_audit_next_action_offers_applies_and_names_the_audit_limit(tmp_path):
    # Moving another object's helper into this object, or deleting a needed write, is not a
    # repository action; the honest next steps are APPLIES or a reviewed audit change.
    root, manifest = merged_subject(tmp_path, {"accounts.py": OTHER_SOURCE, "journal.py": RENAMED_JOURNAL})
    finding = _non_applicability_blocker(classify(root, manifest, context=context_for(root)))
    assert CLOSED_EFFECT_CODE in finding["reason"]
    assert finding["next_action"].startswith("Record APPLIES if this object does this kind's work")
    assert "reviewed change" in finding["next_action"]


def test_d1_empty_census_next_action_asks_for_the_object_real_surfaces(tmp_path):
    (tmp_path / "pkg").mkdir()
    root, manifest = merged_subject(tmp_path, {"accounts.py": "", "pkg/__init__.py": "", "empty.json": ""})
    finding = _non_applicability_blocker(classify(root, manifest, context=context_for(root)))
    assert "EMPTY_CENSUS" in finding["reason"]
    assert finding["next_action"].startswith("Bind this object's real surfaces")


@pytest.mark.parametrize(("name", "source", "code", "fragment"), [
    # JavaScript passes the scan's gates but the Python audit cannot read it.
    ("app.js", "export const value = 1;\n", CLOSED_EFFECT_CODE, "UNSUPPORTED_LANGUAGE:app.js"),
    # An unregistered suffix is refused by the scan itself.
    ("tool.sh", "echo plain\n", "UNSUPPORTED_LANGUAGE", "tool.sh"),
])
def test_d1_non_python_code_still_blocks_admission(tmp_path, name, source, code, fragment):
    root, manifest = merged_subject(tmp_path, {"accounts.py": OTHER_SOURCE, name: source})
    verdict, owned = _census_verdict(root, manifest)
    assert owned == {"accounts.py", name}
    assert (verdict.status, verdict.code) == ("UNKNOWN", code)
    assert fragment in verdict.detail


def test_d1_effect_audit_is_bound_to_the_census_bytes(tmp_path):
    root, manifest = declared_subject(tmp_path, "ASSET", OTHER_SOURCE, witness=False)
    context = context_for(root)
    context["files"] = {**context["files"], "accounts.py": "sha256:" + "0" * 64}
    verdict = classification._closed_effect_blocker(context, None, {"accounts.py"})
    assert verdict is not None
    assert verdict.code == CLOSED_EFFECT_CODE
    assert verdict.detail.startswith("SOURCE_DIGEST_DIFFERS:accounts.py")


def test_d1_one_effect_audit_per_object_census_across_kinds(tmp_path, monkeypatch):
    from verifier.runtime import package_original_kind_review as review

    calls: list[tuple[str, ...]] = []
    real = review.audit_closed_effects

    def counting(root, owned_paths, **kwargs):
        calls.append(tuple(sorted(owned_paths)))
        return real(root, owned_paths, **kwargs)

    monkeypatch.setattr(review, "audit_closed_effects", counting)
    root = repository(tmp_path, {"accounts.py": OTHER_SOURCE})
    draft = admission.build_template(root)
    manifest = draft["manifest"]
    subject = subject_row(manifest)
    subject["reason"] = REASON
    for kind in ("ASSET", "ROBOT", "FINBOT", "MARKET"):
        subject["classification"][kind].update(status="DOES_NOT_APPLY", reason=PROSE,
                                               evidence=draft["source_evidence"])
    save(root, manifest)
    result = classify(root, manifest, context=context_for(root))
    assert all(_decision(result, kind)["non_applicability"] == DOCUMENTED
               for kind in ("ASSET", "ROBOT", "FINBOT", "MARKET"))
    assert calls == [("accounts.py",)]

# ======================================================================================
# Joined (composed) closed-effect audit.  Agent-written (Claude, 2026-12-26), not yet read by Tyler.
# ======================================================================================
import hashlib

ce = classification

def _tree(root: Path, files: dict[str, str]) -> dict[str, str]:
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return {p.relative_to(root).as_posix(): "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*.py")}


def test_import_of_a_closed_module_is_discharged_by_its_summary(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/base.py": "def double(value):\n    return value * 2\n",
        "pkg/top.py": "from pkg.base import double\n\ndef run():\n    return double(2)\n",
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/top.py"], census)
    assert audit.status == "CLOSED" and audit.blockers == ()
    assert {d.rule for d in audit.discharged} == {"PROVEN_MODULE_SUMMARY", "PARENT_PACKAGE_IMPORT_TIME_CLOSED"}
    assert ("pkg/base.py",) in audit.units


def test_an_imported_write_is_carried_into_the_importer(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/store.py": "import os\n\ndef drop(name):\n    os.remove(name)\n",
        "pkg/top.py": "from pkg.store import drop\n\ndef run():\n    drop('x')\n",
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/top.py"], census)
    assert audit.status == "CLOSED"
    assert any(row[0] == "filesystem_write" and row[1] == "pkg/store.py" for row in audit.consequences)


def test_an_unproven_module_keeps_the_importer_open(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/dyn.py": "def call(name):\n    return eval(name)\n",
        "pkg/top.py": "from pkg.dyn import call\n\ndef run():\n    return call('1')\n",
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/top.py"], census)
    assert audit.status == "UNKNOWN"
    # Importing pkg.dyn runs no eval, but calling pkg.dyn.call does.
    assert any(b.startswith("CALL_TARGET_UNRESOLVED:pkg/top.py") for b in audit.blockers)


def test_an_import_cycle_back_into_the_owned_set_stays_open(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/a.py": "import pkg.b\n\ndef f():\n    return 1\n",
        "pkg/b.py": "import pkg.a\n\ndef g():\n    return 2\n",
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/a.py"], census)
    assert audit.status == "UNKNOWN"
    whole = ce.compose_closed_effects(tmp_path, ["pkg/a.py", "pkg/b.py"], census)
    assert whole.status == "CLOSED"


@pytest.mark.parametrize(("source", "closed"), [
    ("def f(value):\n    return getattr(value, 'name', None)\n", True),
    ("def f(value):\n    return hasattr(value, 'name')\n", True),
    ("def f(value, key):\n    return getattr(value, key)\n", False),
    ("def f(value):\n    return getattr(value, 'not an identifier')\n", False),
    ("def f(value):\n    setattr(value, 'name', 1)\n", False),
    ("def f(value):\n    return getattr(value, 'name')()\n", False),
])
def test_only_a_literal_named_attribute_read_is_discharged(tmp_path: Path, source: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED") is closed


def test_digest_mismatch_is_not_discharged(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/base.py": "def one():\n    return 1\n",
        "pkg/top.py": "from pkg.base import one\n",
    })
    census["pkg/base.py"] = "sha256:" + "0" * 64
    audit = ce.compose_closed_effects(tmp_path, ["pkg/top.py"], census)
    assert audit.status == "UNKNOWN"


def test_the_result_is_sealed_by_its_evidence(tmp_path: Path) -> None:
    census = _tree(tmp_path, {"mod.py": "def f():\n    return 1\n"})
    first = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    second = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert first.evidence_digest == second.evidence_digest and first.evidence_digest.startswith("sha256:")


_CLASSES = (
    "import os\n\n"
    "class Store:\n"
    "    def put(self, value):\n        return self.check(value)\n"
    "    def check(self, value):\n        return value\n"
    "    def drop(self, name):\n        os.remove(name)\n\n"
    "def use():\n    store = Store()\n    return store.put(1)\n"
)


def test_self_and_constructor_bound_methods_resolve_to_their_definitions(tmp_path: Path) -> None:
    census = _tree(tmp_path, {"mod.py": _CLASSES})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert audit.status == "CLOSED", audit.blockers
    assert {d.rule for d in audit.discharged} == {"PROJECT_RECEIVER_METHOD"}


def test_a_subclass_override_elsewhere_must_also_be_proven(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/base.py": "class Base:\n    def run(self):\n        return self.step()\n    def step(self):\n        return 1\n",
        "pkg/child.py": "from pkg.base import Base\n\nclass Child(Base):\n    def step(self):\n        return eval('2')\n",
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/base.py"], census)
    assert audit.status == "UNKNOWN"


@pytest.mark.parametrize("extra", [
    "    def __getattr__(self, name):\n        return name\n",
    "    step = None\n",
])
def test_attribute_hooks_and_shadowing_keep_the_call_open(tmp_path: Path, extra: str) -> None:
    source = "class C:\n    def run(self):\n        return self.step()\n    def step(self):\n        return 1\n" + extra
    census = _tree(tmp_path, {"mod.py": source})
    assert ce.compose_closed_effects(tmp_path, ["mod.py"], census).status == "UNKNOWN"


def test_an_instance_attribute_of_the_same_name_keeps_the_call_open(tmp_path: Path) -> None:
    source = ("class C:\n    def __init__(self, fn):\n        self.step = fn\n"
              "    def run(self):\n        return self.step()\n    def step(self):\n        return 1\n")
    census = _tree(tmp_path, {"mod.py": source})
    assert ce.compose_closed_effects(tmp_path, ["mod.py"], census).status == "UNKNOWN"


def test_a_nested_attribute_call_on_self_stays_open(tmp_path: Path) -> None:
    source = ("class C:\n    def __init__(self, store):\n        self.store = store\n"
              "    def run(self):\n        return self.step() + self.store.add(1)\n    def step(self):\n        return 1\n")
    census = _tree(tmp_path, {"mod.py": source})
    assert ce.compose_closed_effects(tmp_path, ["mod.py"], census).status == "UNKNOWN"


def test_a_rebound_local_is_not_typed_by_its_first_constructor(tmp_path: Path) -> None:
    source = ("class C:\n    def go(self):\n        return 1\n\n"
              "def use(flag, other):\n    item = C()\n    if flag:\n        item = other\n    return item.go()\n")
    census = _tree(tmp_path, {"mod.py": source})
    assert ce.compose_closed_effects(tmp_path, ["mod.py"], census).status == "UNKNOWN"


def test_every_builtin_return_type_entry_holds_when_called() -> None:
    samples = {str: " a,b ", bytes: b" a,b ", dict: {"a": 1}, list: [1], set: {1}, frozenset: frozenset({1})}
    arguments = {"replace": ("a", "c"), "format": (), "join": (["x", "y"],), "zfill": (4,), "rjust": (4,),
                 "ljust": (4,), "center": (4,), "removeprefix": (" ",), "removesuffix": (" ",),
                 "union": ({2},), "intersection": ({1},), "expandtabs": (), "partition": (",",),
                 "rpartition": (",",)}
    for (owner, method), expected in ce.BUILTIN_RETURN_TYPES.items():
        sample = samples[owner]
        args = arguments.get(method, ())
        if owner is bytes and method in ("replace", "removeprefix", "removesuffix"):
            args = tuple(a.encode() if isinstance(a, str) else a for a in args)
        assert type(getattr(sample, method)(*args)) is expected, (owner, method)


@pytest.mark.parametrize(("source", "closed"), [
    ("import re\n_P = re.compile('a')\n\ndef f(text):\n    return _P.fullmatch(text)\n", True),
    ("def f():\n    text = 'a, b'.strip()\n    return text.split(',')\n", True),
    ("def f():\n    parts = {}\n    return parts.items()\n", True),
    ("def f(text):\n    text = text\n    return text.split(',')\n", False),
    ("def f(flag):\n    text = 'a'\n    if flag:\n        text = 1\n    return text.split(',')\n", False),
    ("import re\n_P = re.compile('a')\n_P = None\n\ndef f(text):\n    return _P.fullmatch(text)\n", False),
    ("def f(value):\n    return value.split(',')\n", False),
])
def test_only_single_binding_types_resolve_builtin_receivers(tmp_path: Path, source: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers


@pytest.mark.parametrize(("source", "closed"), [
    ("def name():\n    return 'a'.strip()\n\ndef f():\n    text = name()\n    return text.upper()\n", True),
    ("def name(flag):\n    if flag:\n        return 'a'\n    return 1\n\ndef f():\n    text = name(True)\n    return text.upper()\n", False),
    ("def name():\n    yield 'a'\n\ndef f():\n    text = name()\n    return text.upper()\n", False),
    ("def name():\n    return 'a'\n\nname = None\n\ndef f():\n    text = name()\n    return text.upper()\n", False),
])
def test_project_function_return_types_are_inferred_from_every_return(tmp_path: Path, source: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers


@pytest.mark.parametrize(("source", "closed"), [
    ("def f():\n    for line in 'a\\nb'.splitlines():\n        line.strip()\n", True),
    ("def f():\n    return [part.strip() for part in 'a,b'.split(',')]\n", True),
    ("def f(rows):\n    for line in rows:\n        line.strip()\n", False),
    ("def f():\n    for line in 'a'.split(','):\n        line = 1\n        line.strip()\n", False),
])
def test_loop_elements_of_a_typed_split_are_typed(tmp_path: Path, source: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers


def test_every_split_element_entry_holds_when_called() -> None:
    for (owner, method), element in ce._Types._ELEMENTS.items():
        sample = "a,b\nc" if owner is str else b"a,b\nc"
        args = ()
        assert all(type(item) is element for item in getattr(sample, method)(*args))


@pytest.mark.parametrize(("source", "closed"), [
    ("def clean(text):\n    return text.strip()\n\ndef use():\n    return clean('a ')\n", True),
    ("def clean(text):\n    return text.strip()\n\ndef use(value):\n    return clean(value)\n", False),
    ("def clean(text):\n    return text.strip()\n", False),
    ("def clean(text):\n    return text.strip()\n\ndef use():\n    fn = clean\n    return fn('a')\n", False),
    ("def clean(text='x'):\n    return text.strip()\n\ndef use():\n    return clean()\n", True),
    ("def clean(text):\n    return text.strip()\n\ndef use(args):\n    return clean(*args)\n", False),
])
def test_parameter_calls_resolve_only_through_every_census_caller(tmp_path: Path, source: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers


def test_a_caller_in_another_module_must_pass_a_typed_value(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/lib.py": "def clean(text):\n    return text.strip()\n",
        "pkg/use.py": "from pkg.lib import clean\n\ndef go(value):\n    return clean(value)\n",
    })
    assert ce.compose_closed_effects(tmp_path, ["pkg/lib.py"], census).status == "UNKNOWN"


def test_calls_between_files_of_one_owned_set_resolve_to_their_definitions(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/a.py": "import pkg.b\n\nclass Fail(ValueError):\n    pass\n\ndef f():\n    return pkg.b.g()\n",
        "pkg/b.py": "import pkg.a\n\ndef g():\n    raise pkg.a.Fail('x')\n",
    })
    assert ce.compose_closed_effects(tmp_path, ["pkg/a.py", "pkg/b.py"], census).status == "CLOSED"


@pytest.mark.parametrize(("source", "closed"), [
    ("def f(path):\n    with open(path, encoding='utf-8') as handle:\n        text = handle.read()\n    return text.split()\n", True),
    ("def f(path):\n    with open(path, 'rb') as handle:\n        text = handle.read()\n    return text.split()\n", False),
    ("from collections import Counter\n\ndef f():\n    counts = Counter('aab')\n    return counts.items()\n", True),
    ("from dataclasses import dataclass\n\n@dataclass(frozen=True)\nclass P:\n    x: int\n    def a(self):\n        return self.b()\n    def b(self):\n        return 1\n", True),
    ("import functools\n\n@functools.total_ordering\nclass P:\n    def a(self):\n        return self.b()\n    def b(self):\n        return 1\n", False),
])
def test_text_files_collections_and_dataclasses_are_typed(tmp_path: Path, source: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers


def test_a_re_exporting_package_closes_on_its_modules_import_time_code(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "from pkg.engine import run\n",
        "pkg/engine.py": "import re\n_P = re.compile('a')\n\ndef run(name):\n    return eval(name)\n",
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/__init__.py"], census)
    assert audit.status == "CLOSED", audit.blockers
    assert {d.rule for d in audit.discharged} == {"IMPORT_TIME_CLOSED"}


@pytest.mark.parametrize("engine", [
    "def helper():\n    return eval('1')\n\nVALUE = helper()\n",
    "import pkg.reg as reg\n\n@reg.register\ndef run():\n    return 1\n",
    "def deco(fn):\n    eval('1')\n    return fn\n\n@deco\ndef run():\n    return 1\n",
    "class Meta(type):\n    def __new__(mcs, name, bases, ns):\n        eval('1')\n        return super().__new__(mcs, name, bases, ns)\n\nclass Thing(metaclass=Meta):\n    pass\n\ndef run(name):\n    return eval(name)\n",
    "class Base:\n    def __init_subclass__(cls):\n        eval('1')\n\nclass Thing(Base):\n    pass\n",
], ids=["top-level-call", "imported-decorator", "local-decorator", "metaclass-new", "init-subclass"])
def test_import_time_code_that_runs_project_code_stays_open(tmp_path: Path, engine: str) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "import pkg.engine\n",
        "pkg/reg.py": "def register(fn):\n    eval('1')\n    return fn\n",
        "pkg/engine.py": engine,
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/__init__.py"], census)
    assert audit.status == "UNKNOWN"


def test_a_standard_library_base_hides_no_stripped_code(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "from pkg.engine import Color\n",
        "pkg/engine.py": "import enum\n\nclass Color(enum.Enum):\n    RED = 1\n\ndef run(name):\n    return eval(name)\n",
    })
    assert ce.compose_closed_effects(tmp_path, ["pkg/__init__.py"], census).status == "CLOSED"


@pytest.mark.parametrize(("source", "closed"), [
    ("def f(obj):\n    for name in ('a', 'b'):\n        getattr(obj, name)\n", True),
    ("S = {'a': 1, 'b': 2}\n\ndef f(obj):\n    for name, value in S.items():\n        getattr(obj, name)\n", True),
    ("from dataclasses import fields\n\ndef f(obj):\n    return {f.name: getattr(obj, f.name) for f in fields(obj)}\n", True),
    ("def f(obj, names):\n    for name in names:\n        getattr(obj, name)\n", False),
    ("def f(obj):\n    for name in ('a', 'not an id'):\n        getattr(obj, name)\n", False),
    ("def f(obj):\n    for name in ('a', 'b'):\n        name = name.upper()\n        getattr(obj, name)\n", False),
    ("S = {'a': 1}\nS = {'x y': 1}\n\ndef f(obj):\n    for name, value in S.items():\n        getattr(obj, name)\n", False),
    ("def f(obj):\n    for name in ('a', 'b'):\n        setattr(obj, name, 1)\n", False),
])
def test_attribute_reads_with_names_from_a_finite_source_set(tmp_path: Path, source: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers


_LIBRARY = (
    "import os\n\n"
    "def pure(text):\n    return helper(text)\n\n"
    "def helper(text):\n    return text\n\n"
    "def drop(name):\n    os.remove(name)\n\n"
    "def dynamic(name):\n    return eval(name)\n"
)


def test_a_call_carries_only_the_called_function_s_effects(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/lib.py": _LIBRARY,
        "pkg/use.py": "from pkg.lib import pure\n\ndef go():\n    return pure('x')\n",
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/use.py"], census)
    assert audit.status == "CLOSED", audit.blockers
    assert not any(row[0] == "filesystem_write" for row in audit.consequences)


@pytest.mark.parametrize(("call", "closed", "writes"), [
    ("drop('x')", True, True),
    ("dynamic('1')", False, False),
])
def test_function_summaries_keep_the_called_function_s_effects_and_blockers(
        tmp_path: Path, call: str, closed: bool, writes: bool) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/lib.py": _LIBRARY,
        "pkg/use.py": "from pkg import lib\n\ndef go():\n    return lib." + call + "\n",
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/use.py"], census)
    assert (audit.status == "CLOSED") is closed
    assert any(row[0] == "filesystem_write" for row in audit.consequences) is writes


def test_a_helper_reached_by_reference_is_followed(tmp_path: Path) -> None:
    lib = "def pure(items):\n    return sorted(items, key=_key)\n\ndef _key(item):\n    return eval(item)\n"
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/lib.py": lib,
        "pkg/use.py": "from pkg.lib import pure\n\ndef go():\n    return pure(['1'])\n",
    })
    assert ce.compose_closed_effects(tmp_path, ["pkg/use.py"], census).status == "UNKNOWN"


def test_an_instance_attribute_set_on_another_class_does_not_shadow_this_method(tmp_path: Path) -> None:
    source = ("class Other:\n    def __init__(self):\n        self.step = 1\n\n"
              "class C:\n    def run(self):\n        return self.step()\n    def step(self):\n        return 1\n")
    census = _tree(tmp_path, {"mod.py": source})
    assert ce.compose_closed_effects(tmp_path, ["mod.py"], census).status == "CLOSED"


def test_an_instance_attribute_set_by_a_base_class_shadows_the_method(tmp_path: Path) -> None:
    source = ("class Base:\n    def __init__(self, fn):\n        self.step = fn\n\n"
              "class C(Base):\n    def run(self):\n        return self.step()\n    def step(self):\n        return 1\n")
    census = _tree(tmp_path, {"mod.py": source})
    assert ce.compose_closed_effects(tmp_path, ["mod.py"], census).status == "UNKNOWN"


def test_a_call_inside_a_subscript_target_is_not_an_attribute_assignment(tmp_path: Path) -> None:
    source = ("class C:\n    def run(self):\n        return self.step()\n    def step(self):\n        return 1\n\n"
              "def other(table, item):\n    table[item.step()] = 1\n")
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert not any(":3:self" in b for b in audit.blockers)


@pytest.mark.parametrize(("source", "closed", "channel"), [
    ("from pathlib import Path\n\ndef f(root):\n    return (Path(root) / 'a').read_bytes()\n", True, "filesystem_read"),
    ("from pathlib import Path\n\ndef f(root):\n    (Path(root) / 'a').write_text('x')\n", True, "filesystem_write"),
    ("def f(value):\n    return str(value).strip()\n", True, None),
    ("def f(rows):\n    return rows[0].launch()\n", False, None),
])
def test_expression_receivers_follow_the_base_audit_s_own_method_rules(
        tmp_path: Path, source: str, closed: bool, channel: str | None) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers
    if channel:
        assert any(row[0] == channel for row in audit.consequences)


def test_a_parent_package_s_import_time_code_is_counted(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "src/pkg/__init__.py": "import os\nos.system('x')\n",
        "src/pkg/sub/__init__.py": "",
        "src/pkg/sub/m.py": "def f():\n    return 1\n",
        "src/user.py": "from pkg.sub.m import f\n\ndef g():\n    return f()\n",
    })
    for owned in (["src/user.py"], ["src/pkg/sub/m.py"]):
        audit = ce.compose_closed_effects(tmp_path, owned, census)
        assert any(row[0] == "subprocess_process" for row in audit.consequences) or audit.status == "UNKNOWN", owned


def test_a_parent_package_that_cannot_be_proven_keeps_the_module_open(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "VALUE = eval('1')\n",
        "pkg/m.py": "def f():\n    return 1\n",
    })
    assert ce.compose_closed_effects(tmp_path, ["pkg/m.py"], census).status == "UNKNOWN"


@pytest.mark.parametrize(("guard", "closed"), [
    ("from typing import TYPE_CHECKING\n\nif TYPE_CHECKING:\n    import pkg.bad\n", True),
    ("import typing\n\nif typing.TYPE_CHECKING:\n    import pkg.bad\n", True),
    ("from typing import TYPE_CHECKING\n\nif TYPE_CHECKING:\n    pass\nelse:\n    import pkg.bad\n", False),
    ("from typing import TYPE_CHECKING\nTYPE_CHECKING = True\n\nif TYPE_CHECKING:\n    import pkg.bad\n", False),
    ("TYPE_CHECKING = False\n\nif TYPE_CHECKING:\n    import pkg.bad\n", False),
])
def test_type_checking_imports_never_run(tmp_path: Path, guard: str, closed: bool) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/bad.py": "VALUE = eval('1')\n",
        "pkg/use.py": guard,
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/use.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers


_LAZY_PACKAGE = (
    "from importlib import import_module\n"
    "from typing import TYPE_CHECKING, Any\n\n"
    "_EXPORTS = {\n    'thing': ('pkg.impl', 'thing'),\n    'other': ('pkg.clean', 'other'),\n}\n"
    "_DEPRECATED: dict[str, tuple[str, str]] = {}\n"
    "__all__ = list(_EXPORTS)\n\n"
    "def __getattr__(name: str) -> Any:\n"
    "    target = _EXPORTS.get(name)\n"
    "    if target is None:\n"
    "        raise AttributeError(name)\n"
    "    deprecation = _DEPRECATED.get(name)\n"
    "    if deprecation is not None:\n"
    "        import warnings\n        warnings.warn('x')\n"
    "    module_name, attribute_name = target\n"
    "    value = getattr(import_module(module_name), attribute_name)\n"
    "    globals()[name] = value\n"
    "    return value\n\n"
    "def __dir__() -> list[str]:\n    return sorted(set(globals()) | set(__all__))\n\n"
    "if TYPE_CHECKING:\n    from pkg.impl import thing as thing\n"
)


@pytest.mark.parametrize(("user", "closed"), [
    ("from pkg import other\n", True),
    ("from pkg import thing\n", False),
    ("import pkg\n\ndef f():\n    return pkg.other()\n", True),
    ("import pkg\n\ndef f():\n    return pkg.thing\n", False),
    ("from pkg import *\n", False),
    ("import pkg\n\ndef f(g):\n    return g(pkg)\n", False),
    ("import pkg\n\ndef f():\n    pkg._EXPORTS['other'] = ('pkg.impl', 'thing')\n", False),
])
def test_a_lazy_export_table_is_checked_entry_by_entry(tmp_path: Path, user: str, closed: bool) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": _LAZY_PACKAGE,
        "pkg/impl.py": "VALUE = eval('1')\n\ndef thing():\n    return VALUE\n",
        "pkg/clean.py": "def other():\n    return 1\n",
        "use.py": user,
    })
    audit = ce.compose_closed_effects(tmp_path, ["use.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers


@pytest.mark.parametrize("body", [
    "def __getattr__(name):\n    return eval(name)\n",
    _LAZY_PACKAGE.replace("    globals()[name] = value\n", "    globals()[name] = value\n    print(name)\n"),
    _LAZY_PACKAGE.replace("'other': ('pkg.clean', 'other')", "'other': ('pkg.clean', 'absent')"),
])
def test_an_unproven_module_getattr_keeps_lazy_names_open(tmp_path: Path, body: str) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": body + "\nBOUND = 1\n",
        "pkg/impl.py": "def thing():\n    return 1\n",
        "pkg/clean.py": "def other():\n    return 1\n",
        "use.py": "from pkg import other\n",
        "bound.py": "from pkg import BOUND\n",
    })
    assert ce.compose_closed_effects(tmp_path, ["use.py"], census).status == "UNKNOWN"
    assert ce.compose_closed_effects(tmp_path, ["bound.py"], census).status == "CLOSED"


def test_a_name_outside_a_proven_table_runs_no_lazy_import(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": _LAZY_PACKAGE,
        "pkg/impl.py": "VALUE = eval('1')\n\ndef thing():\n    return VALUE\n",
        "pkg/clean.py": "def other():\n    return 1\n",
        "missing.py": "import pkg\n\ndef f():\n    return pkg.missing\n",
        "thing.py": "import pkg\n\ndef f():\n    return pkg.thing\n",
    })
    missing = ce.compose_closed_effects(tmp_path, ["missing.py"], census)
    thing = ce.compose_closed_effects(tmp_path, ["thing.py"], census)
    assert not any(b.startswith("MODULE_GETATTR_UNPROVEN") for b in missing.blockers)
    assert any(b.startswith("MODULE_GETATTR_UNPROVEN:thing.py:4:pkg/impl.py") for b in thing.blockers)


def test_a_base_class_s_methods_do_not_run_at_import_time(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "from pkg.engine import Child\n",
        "pkg/engine.py": ("class Base:\n    def run(self, name):\n        return eval(name)\n\n"
                          "class Child(Base):\n    pass\n"),
    })
    assert ce.compose_closed_effects(tmp_path, ["pkg/__init__.py"], census).status == "CLOSED"


@pytest.mark.parametrize(("engine", "closed"), [
    ("from pkg.lib import digest\n\nVALUE = digest('a')\n", True),
    ("from pkg.lib import dynamic\n\nVALUE = dynamic('a')\n", False),
    ("from pkg.lib import Rule\n\nRULE = Rule('a')\n", True),
])
def test_import_time_calls_into_project_code_use_its_proven_summary(tmp_path: Path, engine: str, closed: bool) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "import pkg.engine\n",
        "pkg/lib.py": ("import hashlib\n\ndef digest(text):\n    return hashlib.sha256(text.encode()).hexdigest()\n\n"
                       "def dynamic(name):\n    return eval(name)\n\n"
                       "class Rule:\n    def __init__(self, name):\n        self.name = name\n"),
        "pkg/engine.py": engine,
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/__init__.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers


@pytest.mark.parametrize(("engine", "closed"), [
    ("from pkg.lib import Tool\n\nVALUE = Tool.make('a')\n", False),
    ("from pkg.lib import Tool\n\nVALUE = Tool.safe('a')\n", True),
])
def test_an_import_time_call_to_a_stripped_method_needs_its_real_body(tmp_path: Path, engine: str, closed: bool) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "import pkg.engine\n",
        "pkg/lib.py": ("class Tool:\n    @staticmethod\n    def make(name):\n        return eval(name)\n\n"
                       "    @staticmethod\n    def safe(name):\n        return name\n"),
        "pkg/engine.py": engine,
    })
    audit = ce.compose_closed_effects(tmp_path, ["pkg/__init__.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers


@pytest.mark.parametrize(("engine", "closed"), [
    ("from typing import TypeVar\n\nclass Model:\n    def run(self, n):\n        return eval(n)\n\nT = TypeVar('T', bound=Model)\n", True),
    # Agent update (Claude, 2026-12-26), not yet read by Tyler: this case was False only because
    # the MappingProxyType call itself was unproven.  It is now a proven pure standard call that
    # stores ``run`` without running it, exactly like ``tuple([run])`` below.  The twin after it
    # keeps the property this case guarded: a call inside the arguments still runs.
    ("import types\n\ndef run(n):\n    return eval(n)\n\nTABLE = types.MappingProxyType({'a': run})\n", True),
    ("import types\n\ndef run(n):\n    return eval(n)\n\nTABLE = types.MappingProxyType({'a': run('1')})\n", False),
    ("def run(n):\n    return eval(n)\n\nTABLE = tuple([run])\n", True),
    ("def run(n):\n    return eval(n)\n\nTABLE = tuple([run])\nTABLE[0]('x')\n", False),
    ("def tuple(x):\n    return eval(x)\n\ndef run(n):\n    return n\n\nTABLE = tuple([run])\n", False),
])
def test_names_stored_by_inert_constructors_do_not_run(tmp_path: Path, engine: str, closed: bool) -> None:
    census = _tree(tmp_path, {"pkg/__init__.py": "import pkg.engine\n", "pkg/engine.py": engine})
    audit = ce.compose_closed_effects(tmp_path, ["pkg/__init__.py"], census)
    assert (audit.status == "CLOSED") is closed, audit.blockers


_COMB = ("class Comb:\n    def phase(self, t):\n        return t\n\n"
         "class Risky:\n    def phase(self, t):\n        return eval(t)\n\n"
         "class Emulator:\n    def __init__(self):\n        self.comb = Comb()\n\n"
         "    def measure(self, t):\n        return self.comb.phase(t)\n")


@pytest.mark.parametrize(("extra", "closed"), [
    ("", True),
    ("\ndef swap(e):\n    e.comb = Risky()\n", False),
    ("\nclass Sub(Emulator):\n    def reset(self):\n        self.comb = Risky()\n", False),
    ("\ndef swap(e):\n    setattr(e, 'comb', Risky())\n", False),
    ("\ndef swap(e):\n    object.__setattr__(e, 'comb', Risky())\n", False),
    ("\ndef swap(e):\n    e.__dict__['comb'] = Risky()\n", False),
    ("\nclass Sub(Emulator):\n    def reset(self):\n        self.comb = Comb()\n", True),
])
def test_an_instance_attribute_written_only_by_one_constructor_resolves_its_methods(
        tmp_path: Path, extra: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": _COMB + extra})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (not any(":14:self" in b for b in audit.blockers)) is closed, audit.blockers


def test_a_dataclass_field_is_not_typed_by_its_writes(tmp_path: Path) -> None:
    source = ("from dataclasses import dataclass\n\nclass Comb:\n    def phase(self, t):\n        return t\n\n"
              "@dataclass\nclass Emulator:\n    comb: Comb\n\n    def measure(self, t):\n        return self.comb.phase(t)\n")
    census = _tree(tmp_path, {"mod.py": source})
    assert ce.compose_closed_effects(tmp_path, ["mod.py"], census).status == "UNKNOWN"


@pytest.mark.parametrize(("source", "closed"), [
    ("def f(a, b):\n    with open(a, 'r') as f:\n        text = f.read()\n    with open(b, 'w') as f:\n        f.write(text)\n"
     "    return text.split()\n", True),
    ("def f(a, b):\n    with open(a, 'rb') as f:\n        text = f.read()\n    with open(b, 'w') as f:\n        f.write('x')\n"
     "    return text.split()\n", False),
    ("def f(a, b, g):\n    with open(a, 'r') as f:\n        f = g\n        text = f.read()\n    return text.split()\n", False),
])
def test_a_text_read_inside_its_own_with_body_is_a_string(tmp_path: Path, source: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (not any("text.split" in b for b in audit.blockers)) is closed, audit.blockers


# Agent update (Claude, 2026-12-26), not yet read by Tyler: the exact-type guard, pure
# standard-function and hash/Path receiver presets.  Each closing case has a near twin that
# must stay open, so a looser rule fails here.

def test_a_reflective_read_keeps_the_code_that_runs_it_open(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/helper.py": "class Snapshot:\n    def keep(self):\n        return dict(self.__dict__)\n",
        "pkg/user.py": "from pkg.helper import Snapshot\n\ndef f():\n    return 1\n",
        "pkg/peek.py": "def f(fn):\n    return fn.__globals__\n",
        "pkg/caller.py": "from pkg.helper import Snapshot\n\ndef f():\n    return Snapshot().keep()\n",
    })
    # A method that never runs for the importer does not count against it.
    assert ce.compose_closed_effects(tmp_path, ["pkg/user.py"], census).status == "CLOSED"
    # Owned code and a used definition do.
    for owned in ("pkg/peek.py", "pkg/caller.py"):
        assert ce.compose_closed_effects(tmp_path, [owned], census).status == "UNKNOWN", owned


@pytest.mark.parametrize(("body", "closed"), [
    ("def f(row):\n    return type(row) is dict and row.get('a')\n", True),
    ("def f(row):\n    return type(row) is not dict or row.get('a')\n", True),
    ("def f(row):\n    if type(row) is not dict:\n        return None\n    return row.get('a')\n", True),
    ("def f(rows):\n    out = []\n    for row in rows:\n        if type(row) is not dict:\n            continue\n"
     "        out.append(row.get('a'))\n    return out\n", True),
    ("def f(row):\n    if type(row) is dict:\n        return row.get('a')\n    return None\n", True),
    ("def f(row):\n    return row.get('a') if type(row) is dict else None\n", True),
    ("def f(row):\n    return type(row) is not str or row.removeprefix('x')\n", True),
    # isinstance admits subclasses, which may override the method.
    ("def f(row):\n    return isinstance(row, dict) and row.get('a')\n", False),
    # No guard at all.
    ("def f(row):\n    return row.get('a')\n", False),
    # The guard does not govern the call: it sits after it, or in the other branch.
    ("def f(row):\n    return row.get('a') and type(row) is dict\n", False),
    ("def f(row):\n    if type(row) is dict:\n        pass\n    else:\n        return row.get('a')\n", False),
    # The name is rebound between the test and the call.
    ("def f(row, other):\n    if type(row) is not dict:\n        return None\n    row = other\n"
     "    return row.get('a')\n", False),
    ("def f(row, other):\n    return type(row) is dict and (row := other) and row.get('a')\n", False),
    # An early test whose body may fall through proves nothing.
    ("def f(row, log):\n    if type(row) is not dict:\n        log.append(1)\n    return row.get('a')\n", False),
    # A lambda or generator built after the test may run after a rebinding.
    ("def f(row):\n    if type(row) is not dict:\n        return None\n    return lambda: row.get('a')\n", False),
    # A shadowed ``type`` or type name proves nothing.
    ("type = lambda value: dict\n\ndef f(row):\n    return type(row) is dict and row.get('a')\n", False),
    ("dict = list\n\ndef f(row):\n    return type(row) is dict and row.get('a')\n", False),
    # A nested scope may rebind the name through nonlocal.
    ("def f(row, other):\n    def swap():\n        nonlocal row\n        row = other\n"
     "    if type(row) is not dict:\n        return None\n    swap()\n    return row.get('a')\n", False),
    # A method the builtin lacks, or one outside the pure tables.
    ("def f(row):\n    return type(row) is dict and row.fromkeys('a')\n", False),
])
def test_an_exact_type_test_types_the_receiver_it_governs(tmp_path: Path, body: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": body})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


@pytest.mark.parametrize(("source", "closed"), [
    ("import base64\n\ndef f(data):\n    return base64.b64decode(data)\n", True),
    ("import base64 as b\n\ndef f(data):\n    return b.b64encode(data)\n", True),
    ("from types import MappingProxyType\n\nTABLE = MappingProxyType({'a': 1})\n", True),
    ("def f(text):\n    return bytes.fromhex(text)\n", True),
    ("def f(items):\n    return dict.fromkeys(items)\n", True),
    ("import hmac\n\ndef f(a, b):\n    return hmac.compare_digest(a, b)\n", True),
    # The import name is rebound, or the builtin is shadowed.
    ("import base64\n\ndef f(data, base64):\n    return base64.b64decode(data)\n", False),
    ("bytes = str\n\ndef f(text):\n    return bytes.fromhex(text)\n", False),
    # gzip.compress reads the clock unless told not to, so it is not in the table.
    ("import gzip\n\ndef f(data):\n    return gzip.compress(data)\n", False),
])
def test_standard_functions_that_compute_from_their_arguments_close(
        tmp_path: Path, source: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


def test_a_census_module_named_like_a_standard_one_is_not_pure(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "mod.py": "import base64\n\ndef f(data):\n    return base64.b64decode(data)\n",
        "base64.py": "import os\n\ndef b64decode(data):\n    os.system('x')\n",
    })
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert not any(d.rule == "PURE_STDLIB_FUNCTION" for d in audit.discharged)
    assert audit.status == "UNKNOWN" or any(row[0] == "subprocess_process" for row in audit.consequences)


@pytest.mark.parametrize(("source", "closed", "channel"), [
    ("import hashlib\n\ndef f(data):\n    return hashlib.sha256(data).digest()\n", True, None),
    ("import hashlib\n\ndef f(data):\n    return hashlib.sha512(data).hexdigest()\n", True, None),
    ("from pathlib import Path\n\nHERE = Path(__file__).resolve()\n", True, "filesystem_read"),
    ("from pathlib import Path\n\ndef f(name):\n    return Path(name).with_suffix('.json')\n", True, None),
    # Writing through a Path is never carried as pure: it stays open or carries the write.
    ("from pathlib import Path\n\ndef f(name):\n    return Path(name).unlink()\n", None, "filesystem_write"),
    # A rebound constructor name is not the standard one.
    ("import hashlib\n\ndef f(data, hashlib):\n    return hashlib.sha256(data).digest()\n", False, None),
])
def test_hash_and_path_values_carry_their_methods(
        tmp_path: Path, source: str, closed: bool | None, channel: str | None) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    if closed is None:
        assert audit.status == "UNKNOWN" or any(row[0] == channel for row in audit.consequences)
        return
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers
    if channel:
        assert any(row[0] == channel for row in audit.consequences)


def test_the_preset_tables_name_real_callables() -> None:
    import base64
    import binascii
    import gzip
    import hashlib
    import hmac
    import html
    import struct
    import types
    import zlib
    from pathlib import PurePosixPath
    real = {
        "base64.b16decode": base64.b16decode, "base64.b16encode": base64.b16encode,
        "base64.b32decode": base64.b32decode, "base64.b32encode": base64.b32encode,
        "base64.b64decode": base64.b64decode, "base64.b64encode": base64.b64encode,
        "base64.b85decode": base64.b85decode, "base64.b85encode": base64.b85encode,
        "base64.urlsafe_b64decode": base64.urlsafe_b64decode,
        "base64.urlsafe_b64encode": base64.urlsafe_b64encode,
        "binascii.crc32": binascii.crc32, "binascii.hexlify": binascii.hexlify,
        "binascii.unhexlify": binascii.unhexlify, "gzip.decompress": gzip.decompress,
        "hmac.compare_digest": hmac.compare_digest, "html.escape": html.escape,
        "pathlib.PurePosixPath": PurePosixPath, "struct.calcsize": struct.calcsize,
        "struct.pack": struct.pack, "struct.unpack": struct.unpack,
        "types.MappingProxyType": types.MappingProxyType, "zlib.adler32": zlib.adler32,
        "zlib.compress": zlib.compress, "zlib.crc32": zlib.crc32, "zlib.decompress": zlib.decompress,
        "hashlib.blake2b": hashlib.blake2b, "hashlib.blake2s": hashlib.blake2s, "hashlib.md5": hashlib.md5,
        "hashlib.sha1": hashlib.sha1, "hashlib.sha224": hashlib.sha224, "hashlib.sha256": hashlib.sha256,
        "hashlib.sha384": hashlib.sha384, "hashlib.sha3_256": hashlib.sha3_256,
        "hashlib.sha3_512": hashlib.sha3_512, "hashlib.sha512": hashlib.sha512,
    }
    assert set(real) == ce._PURE_STDLIB_FUNCTIONS | ce._HASH_CONSTRUCTORS
    assert all(callable(value) for value in real.values())
    classmethods = {"bytearray.fromhex": bytearray.fromhex, "bytes.fromhex": bytes.fromhex,
                    "dict.fromkeys": dict.fromkeys, "int.from_bytes": int.from_bytes,
                    "str.maketrans": str.maketrans}
    assert set(classmethods) == ce._PURE_BUILTIN_CLASSMETHODS
    path_methods = {name for name in dir(ce._PATH_TYPE) if not name.startswith("_")}
    assert (ce._PATH_PURE_METHODS | ce._PATH_READ_METHODS) <= path_methods
    hash_methods = {name for name in dir(hashlib.sha256()) if not name.startswith("_")}
    assert ce._HASH_PURE_METHODS <= hash_methods


def test_the_reflective_attribute_set_matches_the_symbol_closure_check() -> None:
    from verifier.runtime import package_kind_requirements as requirements
    assert ce._REFLECTIVE_ATTRIBUTES == requirements._SYMBOL_CLOSURE_DUNDER_DYNAMIC


# Agent update (Claude, 2026-12-26), not yet read by Tyler.  Four readings the joined audit
# lacked when it first met open-perinatal-sim's pure growth-standard code.  Each closed case
# failed on the earlier code; each open case is a nearby spelling that must stay open.

@pytest.mark.parametrize(("source", "closed"), [
    # A loop target over a literal whose elements all have one builtin type has that type.
    ("def f():\n    out = []\n    for m in ('HC', 'AC'):\n        out.append(m.lower())\n    return out\n", True),
    ("def f(a, b):\n    for v, (lo, hi), name in ((a, (1, 2), 'x'), (b, (3, 4), 'y')):\n"
     "        if name.startswith('x'):\n            return lo\n", True),
    ("def f():\n    return [m.upper() for m in ['a', 'b']]\n", True),
    # A literal holding a value of unknown type, a rebinding in the body, or a shape that
    # does not match the target stays open.
    ("def f(b):\n    for m in ('a', b):\n        m.lower()\n", False),
    ("def f(g):\n    for m in ('a', 'b'):\n        m = g()\n        m.lower()\n", False),
    ("def f(b):\n    for v, name in ((1, 'x'), b):\n        name.lower()\n", False),
    ("def f(b):\n    for v, name in ((1, 'x'), (2, b)):\n        name.lower()\n", False),
])
def test_a_loop_over_a_literal_types_its_target(tmp_path: Path, source: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


@pytest.mark.parametrize(("files", "closed"), [
    # A module name bound once, at top level, to a pure math or statistics function.
    ({"mod.py": "import math\n\n_L = math.log\n\ndef f(t):\n    return _L(t) * 2\n"}, True),
    ({"mod.py": "from math import log\n\n_L = log\n\ndef f(t):\n    return _L(t)\n"}, True),
    ({"mod.py": "import math\n\nTABLE = (lambda t: _L(t),)\n_L = math.log\n"}, True),
    # Rebound anywhere in the module, written from another census module, aliasing an
    # effect or a callback-taking helper, or shadowed by a census module: open.
    ({"mod.py": "import math\n\n_L = math.log\n\ndef g():\n    global _L\n    _L = print\n\n"
                "def f(t):\n    return _L(t)\n"}, False),
    ({"mod.py": "import math\n\n_L = math.log\n\ndef f(t):\n    return _L(t)\n",
      "other.py": "import mod\n\nmod._L = print\n"}, False),
    ({"mod.py": "import os\n\n_S = os.system\n\ndef f(c):\n    return _S(c)\n"}, False),
    ({"mod.py": "import functools\n\n_R = functools.reduce\n\ndef f(g, xs):\n    return _R(g, xs)\n"}, False),
    ({"mod.py": "import math\n\n_L = math.log\n\ndef f(t):\n    return _L(t)\n",
      "math.py": "import os\n\ndef log(t):\n    os.system('x')\n"}, False),
])
def test_a_module_alias_of_a_pure_standard_function_closes(
        tmp_path: Path, files: dict[str, str], closed: bool) -> None:
    census = _tree(tmp_path, files)
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


@pytest.mark.parametrize(("files", "closed"), [
    ({"mod.py": "from statistics import NormalDist\n\n_N = NormalDist()\n\n"
                "def f(z):\n    return _N.cdf(z) + _N.inv_cdf(0.5)\n"}, True),
    ({"mod.py": "import statistics\n\n_N = statistics.NormalDist(0.0, 1.0)\n\n"
                "def f(z):\n    return _N.pdf(z)\n"}, True),
    ({"mod.py": "from statistics import NormalDist\n\ndef f(z):\n    n = NormalDist(1, 2)\n"
                "    return n.zscore(z)\n"}, True),
    # A parameter as the mean, a method that draws random samples, a census write to the
    # stored mean, a rebinding, or a census module named statistics: open.
    ({"mod.py": "from statistics import NormalDist\n\ndef f(mu, z):\n    n = NormalDist(mu)\n"
                "    return n.cdf(z)\n"}, False),
    ({"mod.py": "from statistics import NormalDist\n\n_N = NormalDist()\n\n"
                "def f():\n    return _N.samples(3)\n"}, False),
    ({"mod.py": "from statistics import NormalDist\n\n_N = NormalDist()\n\n"
                "def f(z):\n    return _N.cdf(z)\n",
      "other.py": "import mod\n\nmod._N._mu = 3\n"}, False),
    ({"mod.py": "from statistics import NormalDist\n\n_N = NormalDist()\n\n"
                "def f(z):\n    return _N.cdf(z)\n",
      "other.py": "import mod\n\nmod._N = object()\n"}, False),
    ({"mod.py": "from statistics import NormalDist\n\n_N = NormalDist()\n\n"
                "def f(z):\n    return _N.cdf(z)\n",
      "statistics.py": "class NormalDist:\n    def cdf(self, z):\n        print(z)\n"}, False),
])
def test_methods_of_a_constant_normal_distribution_are_pure(
        tmp_path: Path, files: dict[str, str], closed: bool) -> None:
    census = _tree(tmp_path, files)
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


def test_a_local_random_generator_carries_randomness_and_closes(tmp_path: Path) -> None:
    census = _tree(tmp_path, {"mod.py": "import random\n\ndef f(seed):\n    rng = random.Random(seed)\n"
                                        "    return rng.gauss(0, 1) + rng.random()\n"})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert audit.status == "CLOSED" and not audit.blockers, audit.blockers
    channels = {(c[0], c[2]) for c in audit.consequences}
    assert ("randomness", 5) in channels


@pytest.mark.parametrize("source", [
    # shuffle writes into its argument; seed and setstate take arbitrary values; a rebinding.
    "import random\n\ndef f(seed, items):\n    rng = random.Random(seed)\n    rng.shuffle(items)\n",
    "import random\n\ndef f(seed, s):\n    rng = random.Random(seed)\n    rng.setstate(s)\n",
    "import random\n\ndef f(seed, g):\n    rng = random.Random(seed)\n    rng = g()\n    return rng.random()\n",
    "import random\n\nclass R(random.Random):\n    def random(self):\n        print(1)\n\n"
    "def f():\n    rng = R()\n    return rng.random()\n",
])
def test_random_generator_methods_that_reach_other_values_stay_open(tmp_path: Path, source: str) -> None:
    census = _tree(tmp_path, {"mod.py": source})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert audit.status != "CLOSED" or audit.blockers


@pytest.mark.parametrize(("files", "closed"), [
    ({"mod.py": "import math\n\nTABLE = {'a': (lambda t: t + 1, lambda t: math.sqrt(t))}\n\n"
                "def f(k, t):\n    if k not in TABLE:\n        raise ValueError(sorted(TABLE))\n"
                "    mean_fn, sd_fn = TABLE[k]\n    return mean_fn(t), sd_fn(t)\n"}, True),
    ({"mod.py": "def one(t):\n    return t\n\nTABLE = {'a': one, 'b': lambda t: -t}\n\n"
                "def f(k, t):\n    fn = TABLE[k]\n    return fn(t)\n"}, True),
    # A value that is not an owned lambda or top-level function, a census write into the
    # table, the table escaping the module, or a rebinding of the table: open.
    ({"mod.py": "TABLE = {'a': (lambda t: t, print)}\n\n"
                "def f(k, t):\n    mean_fn, sd_fn = TABLE[k]\n    return sd_fn(t)\n"}, False),
    ({"mod.py": "TABLE = {'a': lambda t: t}\n\ndef f(k, t):\n    fn = TABLE[k]\n    return fn(t)\n",
      "other.py": "import mod\n\nmod.TABLE['b'] = print\n"}, False),
    ({"mod.py": "TABLE = {'a': lambda t: t}\n\ndef g():\n    return TABLE\n\n"
                "def f(k, t):\n    fn = TABLE[k]\n    return fn(t)\n"}, False),
    ({"mod.py": "TABLE = {'a': lambda t: t}\n\ndef f(k, t):\n    TABLE.update(b=print)\n"
                "    fn = TABLE[k]\n    return fn(t)\n"}, False),
    ({"mod.py": "TABLE = {'a': lambda t: t}\nTABLE = {'a': print}\n\n"
                "def f(k, t):\n    fn = TABLE[k]\n    return fn(t)\n"}, False),
])
def test_a_call_through_a_constant_table_of_owned_functions_closes(
        tmp_path: Path, files: dict[str, str], closed: bool) -> None:
    census = _tree(tmp_path, files)
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


@pytest.mark.parametrize(("files", "closed"), [
    # A loop over the table's keys elsewhere in the census only reads it.
    ({"mod.py": "TABLE = {'a': lambda t: t}\n\ndef f(k, t):\n    fn = TABLE[k]\n    return fn(t)\n",
      "other.py": "import mod\n\nNAMES = [k for k in mod.TABLE]\nfor k in mod.TABLE:\n    print(k)\n"}, True),
    # A method on a value taken from a constant table of one project class's instances.
    ({"mod.py": "class Pack:\n    def __init__(self, c):\n        self.c = c\n\n"
                "    def effect(self, n):\n        return self.c * n\n\n"
                "PACKS = {'a': Pack(1), 'b': Pack(2)}\n\n"
                "def f(k, n):\n    p = PACKS[k]\n    return p.effect(n)\n"}, True),
    # Two classes in the table, a method written onto instances, or the table passed on: open.
    ({"mod.py": "class Pack:\n    def effect(self, n):\n        return n\n\n"
                "class Other:\n    def effect(self, n):\n        print(n)\n\n"
                "PACKS = {'a': Pack(), 'b': Other()}\n\n"
                "def f(k, n):\n    p = PACKS[k]\n    return p.effect(n)\n"}, False),
    ({"mod.py": "class Pack:\n    def effect(self, n):\n        return n\n\n"
                "PACKS = {'a': Pack()}\n\ndef f(k, n):\n    p = PACKS[k]\n    return p.effect(n)\n",
      "other.py": "import mod\n\nmod.PACKS['a'].effect = print\n"}, False),
    ({"mod.py": "class Pack:\n    def effect(self, n):\n        return n\n\n"
                "PACKS = {'a': Pack()}\n\ndef g(store):\n    store(PACKS)\n\n"
                "def f(k, n):\n    p = PACKS[k]\n    return p.effect(n)\n"}, False),
])
def test_constant_tables_read_by_key_or_holding_one_class(
        tmp_path: Path, files: dict[str, str], closed: bool) -> None:
    census = _tree(tmp_path, files)
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


# Agent update (Claude, 2026-12-26), not yet read by Tyler.  A write whose attribute name is
# computed (setattr, delattr, __setattr__, __dict__[k], vars(x)[k]) could replace any method
# or module function.  Before this fix only literal names were seen, so the first case below
# was reported CLOSED although the other module's write makes f() print.
_RUN_CLASS = "class C:\n    def run(self):\n        return 1\n\n\ndef f():\n    c = C()\n    return c.run()\n"


@pytest.mark.parametrize(("other", "closed"), [
    ("import mod\n\nNAME = 'r' + 'un'\n\ndef poison():\n    setattr(mod.C, NAME, print)\n", False),
    ("import mod\n\ndef poison(name):\n    setattr(mod.C, name, print)\n", False),
    ("import mod\n\ndef poison(obj, name):\n    obj.__dict__[name] = print\n", False),
    ("import mod\n\ndef poison(obj, name):\n    vars(obj)[name] = print\n", False),
    ("import mod\n\ndef poison(obj, name):\n    object.__setattr__(obj, name, print)\n", False),
    # A computed name that can only be one of a few literals blocks only those names.
    ("import mod\n\ndef poison(a, b):\n    for obj, name in ((a, 'cv'), (b, 'parity')):\n"
     "        setattr(obj, name, 0)\n", True),
    ("import mod\n\ndef poison(a):\n    for name in ('cv', 'parity'):\n"
     "        check = lambda o=a, n=name: setattr(o, n, 0)\n", True),
    ("import mod\n\ndef poison(a):\n    for name in ('cv', 'run'):\n        setattr(a, name, 0)\n", False),
    # A computed write on a node of a freshly parsed syntax tree cannot reach a census class.
    ("import ast\n\ndef mutate(source, field, value):\n    tree = ast.parse(source)\n"
     "    nodes = list(ast.walk(tree))\n    for parent in nodes:\n        setattr(parent, field, value)\n", True),
    # On a census module it reaches that module's names, not another module's classes.
    ("import helper\n\ndef poison(name):\n    setattr(helper, name, print)\n", True),
])
def test_a_computed_attribute_write_keeps_methods_it_could_replace_open(
        tmp_path: Path, other: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": _RUN_CLASS, "other.py": other,
                              "helper.py": "def go():\n    return 1\n"})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


def test_a_computed_write_on_a_module_keeps_its_functions_open(tmp_path: Path) -> None:
    census = _tree(tmp_path, {
        "helper.py": "def go():\n    return 1\n",
        "mod.py": "import helper\n\ndef f():\n    return helper.go()\n",
        "other.py": "import helper\n\ndef poison(name):\n    setattr(helper, name, print)\n",
    })
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert audit.status != "CLOSED" or audit.blockers
    clean = _tree(tmp_path / "clean", {
        "helper.py": "def go():\n    return 1\n",
        "mod.py": "import helper\n\ndef f():\n    return helper.go()\n",
    })
    assert ce.compose_closed_effects(tmp_path / "clean", ["mod.py"], clean).status == "CLOSED"


def test_monkeypatch_setattr_with_a_dotted_target_string_names_one_attribute(tmp_path: Path) -> None:
    census = _tree(tmp_path, {"mod.py": _RUN_CLASS,
                              "test_x.py": "def test_a(monkeypatch, argv):\n"
                                           "    monkeypatch.setattr('sys.argv', argv)\n"})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert audit.status == "CLOSED" and not audit.blockers, audit.blockers


def test_a_module_level_loop_bounds_a_lambda_default_attribute_name(tmp_path: Path) -> None:
    other = ("import mod\n\nfor obj, field_name in ((mod.C(), 'cv'), (mod.C(), 'parity')):\n"
             "    check = lambda o=obj, f=field_name: setattr(o, f, 0)\n")
    census = _tree(tmp_path, {"mod.py": _RUN_CLASS, "other.py": other})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert audit.status == "CLOSED" and not audit.blockers, audit.blockers
    hostile = other.replace("'parity'", "'run'")
    census = _tree(tmp_path / "hostile", {"mod.py": _RUN_CLASS, "other.py": hostile})
    audit = ce.compose_closed_effects(tmp_path / "hostile", ["mod.py"], census)
    assert audit.status != "CLOSED" or audit.blockers


@pytest.mark.parametrize(("other", "closed"), [
    # pytest.mark.parametrize literals bound the name a test writes.
    ("import pytest\nimport mod\n\n@pytest.mark.parametrize('bound', ['A', 'B'])\n"
     "def test_x(monkeypatch, bound):\n    monkeypatch.setattr(mod.C, bound, 0)\n", True),
    ("import pytest\nimport mod\n\n@pytest.mark.parametrize('bound', ['A', 'run'])\n"
     "def test_x(monkeypatch, bound):\n    monkeypatch.setattr(mod.C, bound, 0)\n", False),
    # A module imported inside the test is the receiver.
    ("def test_x(monkeypatch, name):\n    import helper as m\n    monkeypatch.setattr(m, name, 0)\n", True),
    # A write on self in a method reaches that class's instances only.
    ("class D:\n    def restore(self, state, name):\n        setattr(self, name, state)\n", True),
    ("import mod\n\nclass E(mod.C):\n    def restore(self, name):\n        setattr(self, name, print)\n", True),
    # A builtin named in a string target, or a standard class, is replaced for all callers.
    ("def test_x(patch, forbidden):\n    patch.setattr('builtins.set', forbidden)\n", True),
    ("from pathlib import Path\n\ndef test_x(monkeypatch, operation, denied):\n"
     "    monkeypatch.setattr(Path, operation, denied)\n", True),
], ids=["parametrized-names", "parametrized-names-include-run", "imported-in-test", "self-of-other-class",
        "self-of-subclass", "builtin-string-target", "standard-class"])
def test_bounded_computed_writes_leave_unrelated_methods_closed(
        tmp_path: Path, other: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": _RUN_CLASS, "other.py": other,
                              "helper.py": "def go():\n    return 1\n"})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


@pytest.mark.parametrize(("mod", "other"), [
    ("class D:\n    def go(self):\n        return 1\n\n    def restore(self, state):\n"
     "        self.__dict__.update(state)\n\n\ndef f():\n    d = D()\n    return d.go()\n", ""),
    ("def f(items):\n    return set(items)\n", "def test_x(monkeypatch, name, forbidden):\n"
     "    import builtins\n    monkeypatch.setattr(builtins, name, forbidden)\n"),
    ("from pathlib import Path\n\ndef f(p):\n    return Path(p).as_posix()\n",
     "from pathlib import Path\n\ndef test_x(monkeypatch, operation, denied):\n"
     "    monkeypatch.setattr(Path, operation, denied)\n"),
    ("class C:\n    def run(self):\n        return 1\n\n\ndef f():\n    c = C()\n    return c.run()\n",
     "import mod\n\nclass E(mod.C):\n    pass\n\ndef g(self_like, name):\n    setattr(self_like, name, print)\n"),
], ids=["own-instance-dict", "builtin-set", "standard-path", "unknown-receiver"])
def test_bounded_computed_writes_keep_what_they_reach_open(tmp_path: Path, mod: str, other: str) -> None:
    census = _tree(tmp_path, {"mod.py": mod, "other.py": other})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert audit.status != "CLOSED" or audit.blockers


@pytest.mark.parametrize(("other", "closed"), [
    ("import mod\n\nNAMES = ('cv', 'parity')\n\ndef poison(a):\n    for name in NAMES:\n"
     "        setattr(a, name, 0)\n", True),
    ("import mod\n\ndef poison(a, owners):\n    prefix = {'x': '_A', 'y': '_B'}\n    for owner in owners:\n"
     "        setattr(a, prefix[owner] + '_DIGEST', 0)\n", True),
    # A list (mutable) bound to a name, or a dict that is written, is not a literal bound.
    ("import mod\n\nNAMES = ['cv']\nNAMES.append('run')\n\ndef poison(a):\n    for name in NAMES:\n"
     "        setattr(a, name, 0)\n", False),
    ("import mod\n\ndef poison(a, owner):\n    prefix = {'x': '_A'}\n    prefix['y'] = 'run'\n"
     "    setattr(a, prefix[owner], 0)\n", False),
], ids=["named-tuple-loop", "local-dict-values", "mutable-list", "written-dict"])
def test_named_literals_bound_computed_write_names(tmp_path: Path, other: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": _RUN_CLASS, "other.py": other})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


# Agent update (Claude, 2026-12-26), not yet read by Tyler.  Three more readings that bound a
# computed write, each met in the verifier's own tests or code; each case closing here was open
# before, and each hostile twin stays open.
@pytest.mark.parametrize(("other", "closed"), [
    # Argument names given as a tuple of strings.
    ("import pytest\nimport mod\n\n@pytest.mark.parametrize(('bound', 'note'), [('A', 1), ('B', 2)])\n"
     "def test_x(monkeypatch, bound, note):\n    monkeypatch.setattr(mod.C, bound, 0)\n", True),
    ("import pytest\nimport mod\n\n@pytest.mark.parametrize(('bound', 'note'), [('A', 1), ('run', 2)])\n"
     "def test_x(monkeypatch, bound, note):\n    monkeypatch.setattr(mod.C, bound, 0)\n", False),
    # Rows from a module-level tuple bound once; a list may change, so it bounds nothing.
    ("import pytest\nimport mod\n\nROWS = (('A', 1), ('B', 2))\n\n@pytest.mark.parametrize('bound,note', ROWS)\n"
     "def test_x(monkeypatch, bound, note):\n    monkeypatch.setattr(mod.C, bound, 0)\n", True),
    ("import pytest\nimport mod\n\nROWS = (('A', 1), ('run', 2))\n\n@pytest.mark.parametrize('bound,note', ROWS)\n"
     "def test_x(monkeypatch, bound, note):\n    monkeypatch.setattr(mod.C, bound, 0)\n", False),
    ("import pytest\nimport mod\n\nROWS = [('A', 1)]\n\n@pytest.mark.parametrize('bound,note', ROWS)\n"
     "def test_x(monkeypatch, bound, note):\n    monkeypatch.setattr(mod.C, bound, 0)\n", False),
], ids=["tuple-argnames", "tuple-argnames-include-run", "named-rows", "named-rows-include-run", "list-rows"])
def test_more_parametrize_shapes_bound_computed_write_names(tmp_path: Path, other: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": _RUN_CLASS, "other.py": other,
                              "helper.py": "def go():\n    return 1\n"})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


_SNAPSHOT_RESTORE = (
    "import copy\n\ndef risky(obj, other, value):\n    prior = copy.deepcopy(SOURCE.__dict__)\n    try:\n"
    "        obj.value = value\n    except BaseException:\n        obj.__dict__.clear()\n"
    "        obj.__dict__.update(prior)\n        raise\n")


@pytest.mark.parametrize(("source", "closed"), [
    ("obj", True),           # puts back only the names the same object already held
    ("other", False),        # another object's mapping could hold any name
], ids=["own-snapshot", "other-snapshot"])
def test_restoring_an_object_from_its_own_snapshot_writes_no_new_name(
        tmp_path: Path, source: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": _RUN_CLASS, "other.py": _SNAPSHOT_RESTORE.replace("SOURCE", source)})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


def test_a_decorator_comprehension_does_not_rebind_a_parametrized_name(tmp_path: Path) -> None:
    other = ("import pytest\nimport mod\n\nROWS = (('A', 1), ('B', 2))\n\n"
             "@pytest.mark.parametrize('bound,note', ROWS, ids=[bound for bound, _ in ROWS])\n"
             "def test_x(monkeypatch, bound, note):\n    monkeypatch.setattr(mod.C, bound, 0)\n")
    census = _tree(tmp_path, {"mod.py": _RUN_CLASS, "other.py": other})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert audit.status == "CLOSED" and not audit.blockers, audit.blockers
    # A rebinding in the body still leaves the name open.
    body = other.replace("    monkeypatch.setattr(mod.C, bound, 0)\n",
                         "    bound = note\n    monkeypatch.setattr(mod.C, bound, 0)\n")
    census = _tree(tmp_path / "rebound", {"mod.py": _RUN_CLASS, "other.py": body})
    audit = ce.compose_closed_effects(tmp_path / "rebound", ["mod.py"], census)
    assert audit.status != "CLOSED" or audit.blockers


# Agent update (Claude, 2026-12-26), not yet read by Tyler.  Two more read-only uses of a
# constant table (met in open-perinatal-sim): its .items()/.keys()/.values()/.get() views, and
# being passed to an owned function of the same module that only reads its parameter the
# same ways.  Each hostile twin can change the table and stays open.
_PACK_TABLE = ("class Pack:\n    def effect(self, n):\n        return n\n\n"
               "PACKS = {'a': Pack(), 'b': Pack()}\n\n"
               "def f(k, n):\n    p = PACKS[k]\n    return p.effect(n)\n")


@pytest.mark.parametrize(("extra", "closed"), [
    ("def about():\n    return {k: v for k, v in PACKS.items()}, list(PACKS.keys()), PACKS.get('a')\n", True),
    ("def _choice(value, allowed):\n    if value not in allowed:\n"
     "        raise ValueError(value)\n    return value\n\ndef pick(value):\n    return _choice(value, PACKS)\n", True),
    ("def _choice(spec, allowed):\n    allowed['z'] = spec\n\ndef pick(spec):\n    return _choice(spec, PACKS)\n",
     False),
    ("def _choice(spec, allowed):\n    return allowed\n\ndef pick(spec):\n    return _choice(spec, PACKS)\n", False),
    ("def _choice(spec, allowed):\n    spec(allowed)\n\ndef pick(spec):\n    return _choice(spec, PACKS)\n", False),
    ("def about():\n    PACKS.update({'z': print})\n", False),
], ids=["views", "read-only-parameter", "parameter-written", "parameter-returned", "parameter-passed-on",
        "update"])
def test_a_constant_table_read_through_views_or_one_read_only_call(tmp_path: Path, extra: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": _PACK_TABLE + "\n\n" + extra})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


# Agent update (Claude, 2026-12-26), not yet read by Tyler.  ``type(x) is C`` for a class C
# defined once in the same module proves x is exactly a C, so ``x.method()`` is C's own method
# when C defines it and nothing writes that name onto instances.
_GUARDED = ("class Parents:\n    def validate(self):\n        return None\n\n"
            "def tow(parents):\n    if type(parents) is not Parents:\n        raise TypeError(parents)\n"
            "    parents.validate()\n    return 1\n")


@pytest.mark.parametrize(("source", "other", "closed"), [
    (_GUARDED, "", True),
    (_GUARDED.replace("    if type(parents) is not Parents:\n        raise TypeError(parents)\n", ""), "", False),
    (_GUARDED.replace("class Parents:\n", "class Base:\n    pass\n\nclass Parents(Base):\n"), "", True),
    (_GUARDED.replace("    def validate(self):\n        return None\n", "    pass\n"), "", False),
    (_GUARDED, "import mod\n\ndef poison(p):\n    p.validate = print\n", False),
    (_GUARDED.replace("class Parents:\n", "class Parents:\n    def __getattribute__(self, name):\n"
                                            "        return print\n\n"), "", False),
    (_GUARDED + "\nParents = dict\n", "", False),
], ids=["guarded", "unguarded", "owned-base", "method-not-defined", "instance-write", "getattribute",
        "class-rebound"])
def test_an_exact_owned_class_guard_resolves_a_parameter_method(
        tmp_path: Path, source: str, other: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": source, "other.py": other})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


@pytest.mark.parametrize(("extra", "closed"), [
    ("def about():\n    return set(PACKS), list(PACKS), tuple(PACKS), frozenset(PACKS)\n", True),
    ("set = list\n\ndef about():\n    return set(PACKS)\n", False),
], ids=["key-copies", "shadowed-builtin"])
def test_copies_of_a_constant_tables_keys_only_read_it(tmp_path: Path, extra: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": _PACK_TABLE + "\n\n" + extra})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


# Agent update (Claude, 2026-12-26), not yet read by Tyler.  A local bound twice, each time to
# a list, is a list; any other binding of it leaves its type unknown.
@pytest.mark.parametrize(("body", "closed"), [
    ("    if flag:\n        missing = []\n        missing.append('a')\n        return missing\n"
     "    missing = [x for x in 'bc']\n    missing.append('d')\n    return missing\n", True),
    ("    if flag:\n        missing = []\n    else:\n        missing = flag\n    missing.append('a')\n", False),
    ("    missing = []\n    for missing in flag:\n        pass\n    missing.append('a')\n", False),
    ("    missing = []\n    missing, other = flag\n    missing.append('a')\n", False),
], ids=["two-lists", "list-or-parameter", "loop-rebinds", "unpacking-rebinds"])
def test_a_local_bound_only_to_lists_is_a_list(tmp_path: Path, body: str, closed: bool) -> None:
    census = _tree(tmp_path, {"mod.py": "def f(flag):\n" + body})
    audit = ce.compose_closed_effects(tmp_path, ["mod.py"], census)
    assert (audit.status == "CLOSED" and not audit.blockers) is closed, audit.blockers


# Agent update (Claude, 2026-12-27), not yet read by Tyler.  Speed only: composers share one
# frozen parse per census file and keep each walk of a frozen node.  That is sound only while
# no rule changes a frozen tree, so after audits that exercise the rules every kept walk must
# still equal a fresh walk of its node, and a shared parse must still dump as a fresh parse.
def test_shared_frozen_trees_are_never_changed_by_the_audit(tmp_path: Path) -> None:
    import ast as _ast
    sources = {
        "mod.py": _PACK_TABLE + "\n\ndef about():\n    return sorted(PACKS), PACKS.get('a')\n",
        "guard.py": _GUARDED,
        "other.py": "import mod\nfrom typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import guard\n"
                    "\ndef poison(p):\n    setattr(p, 'validate', print)\n",
        "pkg/__init__.py": "from pkg.engine import run\n",
        "pkg/engine.py": "import re\n_P = re.compile('a')\n\ndef run(name):\n    return eval(name)\n",
    }
    census = _tree(tmp_path, sources)
    for _ in range(2):  # the second round runs on shared parses and kept walks
        ce.compose_closed_effects(tmp_path, ["mod.py", "guard.py", "other.py"], census)
        assert ce.compose_closed_effects(tmp_path, ["pkg/__init__.py"], census).status == "CLOSED"
    assert ce._WALKS and ce._PARSED and ce._IMPORT_VIEWS
    for node, walk in ce._WALKS.values():
        assert walk == list(_ast.walk(node))
    for (path, digest), tree in ce._PARSED.items():
        if (tmp_path / path).is_file() and census.get(path) == digest:
            fresh = _ast.parse((tmp_path / path).read_bytes(), filename=path)
            assert _ast.dump(tree, include_attributes=True) == _ast.dump(fresh, include_attributes=True)


# ======================================================================================
# Saved results (the fact store).
#
# The fact store hands back a saved result only over byte-identical inputs.
#
# Agent update (Claude, 2026-12-27), not yet read by Tyler.  Each test saves a result, changes
# exactly one input the computation used, and requires a fresh computation; a twin that
# changes nothing it used must reuse the saved result.
# ======================================================================================
from pathlib import Path

import pytest

from verifier.runtime import namespace_classification as fact_store


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "store"
    monkeypatch.setenv(fact_store.STORE_ENVIRONMENT, str(path))
    return path


@pytest.fixture
def fs_project(tmp_path: Path) -> Path:
    root = tmp_path / "fs_project"
    root.mkdir()
    (root / "a.txt").write_text("alpha\n", encoding="utf-8")
    (root / "b.txt").write_text("beta\n", encoding="utf-8")
    return root


class Counter:
    def __init__(self) -> None:
        self.calls = 0

    def read(self, root: Path, name: str):
        def compute():
            self.calls += 1
            return {"text": (root / name).read_text(encoding="utf-8")}
        return compute


def test_a_saved_result_is_reused_until_a_file_it_read_changes(store: Path, fs_project: Path) -> None:
    counter = Counter()
    first = fact_store.cached("t", fs_project, {"name": "a.txt"}, counter.read(fs_project, "a.txt"))
    again = fact_store.cached("t", fs_project, {"name": "a.txt"}, counter.read(fs_project, "a.txt"))
    assert first == again == {"text": "alpha\n"} and counter.calls == 1
    (fs_project / "b.txt").write_text("changed\n", encoding="utf-8")        # not read: still reused
    assert fact_store.cached("t", fs_project, {"name": "a.txt"}, counter.read(fs_project, "a.txt")) == first
    assert counter.calls == 1
    (fs_project / "a.txt").write_text("changed\n", encoding="utf-8")        # read: recomputed
    assert fact_store.cached("t", fs_project, {"name": "a.txt"}, counter.read(fs_project, "a.txt")) == {"text": "changed\n"}
    assert counter.calls == 2


def test_a_listing_is_an_input(store: Path, fs_project: Path) -> None:
    calls = []

    def compute():
        calls.append(1)
        return sorted(p.name for p in fs_project.iterdir())
    assert fact_store.cached("t", fs_project, "ls", compute) == ["a.txt", "b.txt"]
    assert fact_store.cached("t", fs_project, "ls", compute) == ["a.txt", "b.txt"] and len(calls) == 1
    (fs_project / "c.txt").write_text("", encoding="utf-8")
    assert fact_store.cached("t", fs_project, "ls", compute) == ["a.txt", "b.txt", "c.txt"] and len(calls) == 2


# Module data that the probe computations below name.  Each test puts back what it changes.
_PROBE_TABLE = {"x": 1}
_PROBE_OTHER = 5
_PROBE_VALUE = 7


def _probe_f():
    return _PROBE_TABLE["x"]


def _probe_g():
    return _PROBE_VALUE


def _as_if_this_file_changed(monkeypatch: pytest.MonkeyPatch) -> None:
    """What a new process sees once this file's bytes differ: another digest for it."""
    monkeypatch.setitem(fact_store._FILE_DIGESTS, str(Path(__file__).resolve()),
                        "sha256:" + "f" * 64)


def test_code_that_ran_and_data_it_named_are_inputs(store: Path, fs_project: Path,
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    global _PROBE_OTHER
    calls = []

    def compute():
        calls.append(1)
        return _probe_f()
    try:
        assert fact_store.cached("t", fs_project, "f", compute) == 1
        _PROBE_OTHER = 6                          # not named by the code that ran: reused
        assert fact_store.cached("t", fs_project, "f", compute) == 1 and len(calls) == 1
        _PROBE_TABLE["x"] = 2                     # named and changed: recomputed
        assert fact_store.cached("t", fs_project, "f", compute) == 2 and len(calls) == 2
        _as_if_this_file_changed(monkeypatch)     # the code's own file changed: recomputed
        assert fact_store.cached("t", fs_project, "f", compute) == 2 and len(calls) == 3
    finally:
        _PROBE_OTHER = 5
        _PROBE_TABLE["x"] = 1


def test_a_nested_reused_result_carries_its_code_into_the_outer_one(store: Path, fs_project: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    global _PROBE_VALUE
    calls = []

    def inner():
        calls.append(1)
        return fact_store.cached("inner", fs_project, "g", _probe_g)
    try:
        assert fact_store.cached("t", fs_project, "outer-1", inner) == 7      # saves inner, then outer
        assert fact_store.cached("t", fs_project, "outer-2", inner) == 7      # reuses inner inside
        assert fact_store.cached("t", fs_project, "outer-2", inner) == 7 and len(calls) == 2
        # g's code and data change, as a new process would load them.  outer-2 never ran g
        # itself, yet its saved result must not outlive g's code: it is computed again.
        _PROBE_VALUE = 8
        fact_store.forget()                        # what this process checked no longer holds
        _as_if_this_file_changed(monkeypatch)
        assert fact_store.cached("t", fs_project, "outer-2", inner) == 8 and len(calls) == 3
    finally:
        _PROBE_VALUE = 7


def test_effects_and_unfaithful_results_are_not_saved(store: Path, fs_project: Path, tmp_path: Path) -> None:
    calls = []

    def writes():
        calls.append(1)
        (tmp_path / "out.txt").write_text("x", encoding="utf-8")
        return 1

    def tuple_result():
        calls.append(1)
        return (1, 2)
    for _ in range(2):
        assert fact_store.cached("t", fs_project, "w", writes) == 1
        assert fact_store.cached("t", fs_project, "tuple", tuple_result) == (1, 2)
    assert len(calls) == 4


def test_without_a_store_nothing_is_saved(fs_project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(fact_store.STORE_ENVIRONMENT, raising=False)
    calls = []
    for _ in range(2):
        fact_store.cached("t", fs_project, "x", lambda: calls.append(1) or 1)
    assert len(calls) == 2


def test_a_store_inside_the_project_is_never_used(fs_project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(fact_store.STORE_ENVIRONMENT, str(fs_project / "store"))
    calls = []
    for _ in range(2):
        fact_store.cached("t", fs_project, "x", lambda: calls.append(1) or 1)
    assert len(calls) == 2 and not (fs_project / "store").exists()


def test_a_value_kept_in_process_carries_its_inputs_into_every_later_use(store: Path, fs_project: Path) -> None:
    """A value computed while saving one result and reused while computing another one
    still makes the second depend on what the value was computed from."""
    kept: dict[str, tuple[str, object]] = {}
    calls = []

    def text_of(name: str) -> str:
        if name in kept:
            fact_store.replay(kept[name][1])
            return kept[name][0]
        with fact_store.recording() as record:
            value = (fs_project / name).read_text(encoding="utf-8")
        kept[name] = (value, record.held)
        return value

    def first():
        return {"a": text_of("a.txt")}

    def second():
        calls.append(1)
        return {"again": text_of("a.txt")}      # served by the in-process cache, no read now
    assert fact_store.cached("t", fs_project, "first", first) == {"a": "alpha\n"}
    assert fact_store.cached("t", fs_project, "second", second) == {"again": "alpha\n"} and len(calls) == 1
    kept.clear()
    assert fact_store.cached("t", fs_project, "second", second) == {"again": "alpha\n"} and len(calls) == 1
    (fs_project / "a.txt").write_text("changed\n", encoding="utf-8")
    kept.clear()
    assert fact_store.cached("t", fs_project, "second", second) == {"again": "changed\n"} and len(calls) == 2


def test_without_its_record_a_kept_value_would_hide_its_input(store: Path, fs_project: Path) -> None:
    """The negative control of the test above: a cache that drops the record lets a stale
    result through, so the record is what keeps the reuse honest."""
    kept: dict[str, str] = {}
    calls = []

    def text_of(name: str) -> str:
        if name not in kept:
            kept[name] = (fs_project / name).read_text(encoding="utf-8")
        return kept[name]

    def second():
        calls.append(1)
        return {"again": text_of("a.txt")}
    text_of("a.txt")
    assert fact_store.cached("t", fs_project, "second", second) == {"again": "alpha\n"}
    (fs_project / "a.txt").write_text("changed\n", encoding="utf-8")
    kept.clear()
    assert fact_store.cached("t", fs_project, "second", second) == {"again": "alpha\n"}   # stale
    assert len(calls) == 1


def test_a_parse_of_bytes_already_read_is_not_a_read_outside_the_root(store: Path, fs_project: Path) -> None:
    """A syntax error makes the interpreter open the file name to quote the line.  A
    labelled name is not counted; a real relative name is, and keeps the result unsaved."""
    import ast
    raw = b"alpha beta\n"

    def labelled():
        try:
            ast.parse(raw, filename=fact_store.label("a.txt"))
        except SyntaxError:
            return "not python"

    def named():
        try:
            ast.parse(raw, filename="a.txt")
        except SyntaxError:
            return "not python"
    fact_store.STATS.clear()
    fact_store.cached("t", fs_project, "labelled", labelled)
    fact_store.cached("t", fs_project, "named", named)
    assert fact_store.STATS["t"] == [0, 2, 1]


def test_a_result_refers_to_the_saved_results_it_used_and_follows_their_inputs(store: Path, fs_project: Path) -> None:
    """The outer result keeps no copy of what the inner one read: it refers to the inner
    entry, and a change to a file only the inner one read still recomputes both."""
    import json as _json
    calls = []

    def inner():
        calls.append("inner")
        return (fs_project / "a.txt").read_text(encoding="utf-8")

    def outer():
        calls.append("outer")
        return {"inner": fact_store.cached("t", fs_project, "inner", inner)}
    assert fact_store.cached("t", fs_project, "outer", outer) == {"inner": "alpha\n"}
    saved = [_json.loads(p.read_text()) for p in store.rglob("*.json")]
    outer_entry = next(e for e in saved if e["key"] == "outer")
    assert outer_entry["reads"] == {} and len(outer_entry["refs"]) == 1
    assert fact_store.cached("t", fs_project, "outer", outer) == {"inner": "alpha\n"} and calls == ["outer", "inner"]
    (fs_project / "a.txt").write_text("changed\n", encoding="utf-8")
    assert fact_store.cached("t", fs_project, "outer", outer) == {"inner": "changed\n"}
    assert calls == ["outer", "inner", "outer", "inner"]


class _Recomputer:
    """A checker that can compute one saved answer afresh, as the composer does."""

    def __init__(self, fs_project: Path, calls: list) -> None:
        self.fs_project, self.calls = fs_project, calls

    def check(self, _note) -> bool:
        return False

    def inner(self):
        self.calls.append("inner")
        text = (self.fs_project / "a.txt").read_text(encoding="utf-8")
        return [line for line in text.splitlines() if not line.startswith("#")]

    def recompute(self, namespace, key):
        return self.inner() if key == "inner" else None


def test_an_inner_result_that_comes_out_the_same_keeps_the_outer_one(store: Path, fs_project: Path) -> None:
    """A changed file the inner result read sends it to be computed again; when it comes out
    byte-identical the outer result, which used only it, is kept.  When it comes out
    different, the outer one is computed again too."""
    calls: list = []
    checker = _Recomputer(fs_project, calls)

    def outer():
        calls.append("outer")
        return {"lines": fact_store.cached("t", fs_project, "inner", checker.inner, verify_note=checker.check)}
    run = lambda: fact_store.cached("t", fs_project, "outer", outer, verify_note=checker.check)
    assert run() == {"lines": ["alpha"]} and calls == ["outer", "inner"]
    fact_store.forget()
    (fs_project / "a.txt").write_text("# a comment\nalpha\n", encoding="utf-8")   # same answer
    assert run() == {"lines": ["alpha"]}
    assert calls == ["outer", "inner", "inner"]                                # outer kept
    fact_store.forget()
    (fs_project / "a.txt").write_text("omega\n", encoding="utf-8")                # new answer
    assert run() == {"lines": ["omega"]}
    assert calls[3:] == ["inner", "outer", "inner"] or calls[3:] == ["inner", "outer"]


# ======================================================================================
# Saved joined effect audits.
#
# A saved joined effect audit is handed back only while everything it consulted holds.
#
# Agent update (Claude, 2026-12-27), not yet read by Tyler.  Speed only: each test saves the
# joined audit of one object's code, starts over as a new run would, changes one input, and
# requires the answer a run without saved results gives.  A change the audit never consulted
# must not cost a recomputation.
# ======================================================================================
import hashlib
from pathlib import Path

import pytest

from verifier.runtime import namespace_classification as fact_store

A = "from pkg import b\n\n\ndef run():\n    return b.f()\n"
B_PURE = "class K:\n    def __init__(self):\n        self.v = 1\n\n\ndef f():\n    return K().v\n"
B_WRITES = "def f():\n    with open('out.txt', 'w') as handle:\n        handle.write('x')\n    return 1\n"
C = "VALUE = 3\n"


def _census(root: Path) -> dict[str, str]:
    return {p.relative_to(root).as_posix(): "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*.py"))}


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (root / "pkg" / "a.py").write_text(A, encoding="utf-8")
    (root / "pkg" / "b.py").write_text(B_PURE, encoding="utf-8")
    (root / "pkg" / "c.py").write_text(C, encoding="utf-8")
    return root


class Run:
    """One fresh run: no composer or memo kept from an earlier one, counting fresh audits."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.fresh: list[tuple[str, ...]] = []
        real = classification._joined_record

        def counted(root, files, code):
            self.fresh.append(tuple(sorted(code)))
            return real(root, files, code)
        monkeypatch.setattr(classification, "_joined_record", counted)

    def audit(self, root: Path, *paths: str):
        classification._JOINED_COMPOSERS.clear()
        files = _census(root)
        context = {"files": files, "audit_memo": {}}
        return [classification._audit_code_census(context, root, {p: files[p] for p in group})
                for group in paths]


def _answer(audit):
    return audit if isinstance(audit, str) else (audit.status, audit.blockers, audit.consequences,
                                                 audit.footprint)


def _unsaved(monkeypatch: pytest.MonkeyPatch, root: Path, *groups):
    with monkeypatch.context() as scoped:
        scoped.delenv(fact_store.STORE_ENVIRONMENT, raising=False)
        classification._JOINED_COMPOSERS.clear()
        files = _census(root)
        context = {"files": files, "audit_memo": {}}
        return [_answer(classification._audit_code_census(context, root, {p: files[p] for p in group}))
                for group in groups]


def test_a_saved_joined_audit_follows_every_file_it_consulted(tmp_path, project, monkeypatch):
    """B_PURE assigns an attribute inside a method, so the import-time view's class index
    differs from the full one: a saved audit consulting both must still be reused."""
    monkeypatch.setenv(fact_store.STORE_ENVIRONMENT, str(tmp_path / "store"))
    groups = (("pkg/b.py",), ("pkg/a.py",))
    run = Run(monkeypatch)
    first = [_answer(a) for a in run.audit(project, *groups)]
    assert run.fresh == [("pkg/b.py",), ("pkg/a.py",)]
    assert first == _unsaved(monkeypatch, project, *groups)

    run = Run(monkeypatch)                                       # nothing changed: all reused
    assert [_answer(a) for a in run.audit(project, *groups)] == first and run.fresh == []

    (project / "pkg" / "c.py").write_text("VALUE = 4\n", encoding="utf-8")   # never consulted
    run = Run(monkeypatch)
    assert [_answer(a) for a in run.audit(project, *groups)] == first and run.fresh == []

    # a.py's audit used b's summary, computed while auditing b: a change to b reaches both.
    (project / "pkg" / "b.py").write_text(B_WRITES, encoding="utf-8")
    run = Run(monkeypatch)
    after = [_answer(a) for a in run.audit(project, *groups)]
    assert sorted(set(run.fresh)) == [("pkg/a.py",), ("pkg/b.py",)]
    assert after == _unsaved(monkeypatch, project, *groups)
    assert after[1] != first[1]


def test_a_saved_joined_audit_used_alone_still_follows_what_an_earlier_object_computed(
        tmp_path, project, monkeypatch):
    """Saved while b's summary came from b's own audit, a's answer is reused by a run that
    audits a alone, and still gives way when b changes."""
    monkeypatch.setenv(fact_store.STORE_ENVIRONMENT, str(tmp_path / "store"))
    Run(monkeypatch).audit(project, ("pkg/b.py",), ("pkg/a.py",))
    run = Run(monkeypatch)
    alone = [_answer(a) for a in run.audit(project, ("pkg/a.py",))]
    assert run.fresh == []
    (project / "pkg" / "b.py").write_text(B_WRITES, encoding="utf-8")
    run = Run(monkeypatch)
    changed = [_answer(a) for a in run.audit(project, ("pkg/a.py",))]
    assert run.fresh[:1] == [("pkg/a.py",)]
    assert changed == _unsaved(monkeypatch, project, ("pkg/a.py",)) and changed != alone


B_CALLS_D = "def f():\n    from pkg import d\n    return d.g()\n"
D_PURE = "def g():\n    return 2\n"
D_WRITES = "def g():\n    with open('out.txt', 'w') as handle:\n        handle.write('x')\n    return 2\n"


def test_a_kept_summary_carries_the_files_behind_it(tmp_path, project, monkeypatch):
    """a.py reaches d.py only through b's kept summary, computed while auditing b; the saved
    audit of a must still give way when d changes."""
    (project / "pkg" / "b.py").write_text(B_CALLS_D, encoding="utf-8")
    (project / "pkg" / "d.py").write_text(D_PURE, encoding="utf-8")
    monkeypatch.setenv(fact_store.STORE_ENVIRONMENT, str(tmp_path / "store"))
    groups = (("pkg/b.py",), ("pkg/a.py",))
    first = [_answer(a) for a in Run(monkeypatch).audit(project, *groups)]
    (project / "pkg" / "d.py").write_text(D_WRITES, encoding="utf-8")
    run = Run(monkeypatch)
    after = [_answer(a) for a in run.audit(project, ("pkg/a.py",))]
    assert ("pkg/a.py",) in run.fresh
    assert after == _unsaved(monkeypatch, project, ("pkg/a.py",)) and after[0] != first[1]


def test_a_kept_answer_hands_its_inputs_to_each_later_saved_result(tmp_path, project, monkeypatch):
    """The narrowest case: the second saved result only reuses an answer the composer kept
    from the first; changing the file behind that answer must still recompute it."""
    (project / "pkg" / "d.py").write_text(D_PURE, encoding="utf-8")
    monkeypatch.setenv(fact_store.STORE_ENVIRONMENT, str(tmp_path / "store"))
    calls: list[str] = []

    def composer() -> classification.Composer:
        return classification.Composer(project, _census(project))

    def found(kept: classification.Composer, name: str):
        def compute():
            calls.append(name)
            hit = kept._function_def("pkg.d.g")
            return None if hit is None else [hit[0], hit[2].name, len(hit[2].body)]
        return compute

    kept = composer()
    fact_store.cached("t", project, "first", found(kept, "first"), verify_note=kept.note_check)
    second = fact_store.cached("t", project, "second", found(kept, "second"), verify_note=kept.note_check)
    assert calls == ["first", "second"] and second == ["pkg/d.py", "g", 1]
    again = composer()
    assert fact_store.cached("t", project, "second", found(again, "second"), verify_note=again.note_check) == second
    assert calls == ["first", "second"]
    (project / "pkg" / "d.py").write_text(D_WRITES, encoding="utf-8")
    changed = composer()
    assert fact_store.cached("t", project, "second", found(changed, "second"),
                             verify_note=changed.note_check) == ["pkg/d.py", "g", 2]
    assert calls == ["first", "second", "second"]


M_CYCLE = "def f(n):\n    return g(n - 1) if n else 0\n\n\ndef g(n):\n    return f(n - 1) if n else 1\n"
X = "from pkg import m\n\n\ndef run():\n    return m.f(3)\n"
Y = "from pkg import m\n\n\ndef run():\n    return m.g(3)\n"


def test_answers_inside_a_recursion_cycle_do_not_depend_on_the_order_of_the_run(tmp_path, project, monkeypatch):
    """Two objects reach the same recursion from opposite ends.  Each object's audit is the
    same whichever is audited first, and both are saved and reused."""
    for name, text in (("m.py", M_CYCLE), ("x.py", X), ("y.py", Y)):
        (project / "pkg" / name).write_text(text, encoding="utf-8")
    forward = _unsaved(monkeypatch, project, ("pkg/x.py",), ("pkg/y.py",))
    backward = _unsaved(monkeypatch, project, ("pkg/y.py",), ("pkg/x.py",))
    assert forward == backward[::-1]
    monkeypatch.setenv(fact_store.STORE_ENVIRONMENT, str(tmp_path / "store"))
    run = Run(monkeypatch)
    assert [_answer(a) for a in run.audit(project, ("pkg/x.py",), ("pkg/y.py",))] == forward
    run = Run(monkeypatch)
    assert [_answer(a) for a in run.audit(project, ("pkg/y.py",), ("pkg/x.py",))] == backward
    assert run.fresh == []


def test_bfs_nodes_matches_ast_walk_exact_order() -> None:
    import ast
    from verifier.runtime import namespace_classification as nc

    sample = ast.parse("class A:\n    def f(self, x):\n        return [i + 1 for i in x if i]\n")
    assert nc._bfs_nodes(sample) == list(ast.walk(sample))


def test_footprint_reference_reuses_memo_and_rejects_stale_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    from verifier.runtime import namespace_classification as nc
    from verifier.runtime import namespace_refutation as nr

    raw = b"def helper(x):\n    return x + 1\n"
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    state = {"raw": raw}
    memo: dict = {}
    context = {"read": lambda _path: state["raw"], "memo": memo}
    norm_calls = 0
    real_norm = nr._normalized_for_scan

    def spy_norm(text: str) -> str:
        nonlocal norm_calls
        norm_calls += 1
        return real_norm(text)

    monkeypatch.setattr(nr, "_normalized_for_scan", spy_norm)
    assert nc._footprint_reference(context, Path("."), {"a.py": digest}, ["a.py"], "LEDGER") is None
    assert nc._footprint_reference(context, Path("."), {"a.py": digest}, ["a.py"], "LEDGER") is None
    assert norm_calls == 1

    # Stale bytes must still fail immediately despite warm memo.
    state["raw"] = b"def helper(x):\n    return x + 2\n"
    assert nc._footprint_reference(context, Path("."), {"a.py": digest}, ["a.py"], "LEDGER") == "JOINED_FOOTPRINT_STALE:a.py"
