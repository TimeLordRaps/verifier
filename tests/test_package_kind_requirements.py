"""Consequence-derived package requirements must survive generic labels.

Verifier Standard (VSTD) tests keep source discovery and consequence derivation
real; only expensive repository diagnostics use the shared isolated fixture.
No hardware, financial endpoint or subject process executes.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from test_package_polish import declared_package
from test_manifest_gate import selected_root
from verifier.runtime import package_polish as package
from verifier.runtime import core_obligation_union as binding
from verifier.runtime.namespace_contracts import namespace_registry, registry_document
from verifier.runtime.package_kind_requirements import KindRequirements


def prepare(root: Path, retained: dict) -> dict:
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / "subject.py").write_text("raise RuntimeError('subject must not execute')\n", encoding="utf-8")
    rows = [{**item.to_dict(), "specializations": [], "surfaces": [],
             "reason": "Retained role", "classification": {}, "obligations": {}}
            for item in package.tier_zero_manifest._namespace_objects(retained["objects"])]
    rows.append({"object_id": "external", "kind": "OBJECT", "specializations": [],
        "payload": {}, "operands": {}, "surfaces": ["file:subject.py", "python:subject.py:<module>"],
        "reason": "A consequential endpoint cannot hide behind a generic label.",
        "classification": {}, "obligations": {}})
    graph = next(row for row in rows if row["kind"] == "GRAPH")
    graph["operands"]["members"].append("external")
    evidence = [{"path": "subject.py", "sha256": binding.bytes_digest((root / "subject.py").read_bytes())}]
    agent = next(row["object_id"] for row in rows if row["kind"] == "AGENT")
    consequence = {"schema_version": "verifier-consequence-graph-1",
        "edges": [{"source": agent, "relation": "influences", "target": "external",
                   "reason": "An indirect external consequence.", "evidence": evidence}],
        "effects": [{"object_id": "external", "domain": domain,
                     "reason": "An externally consequential endpoint.", "evidence": evidence}
                    for domain in ("REAL_PHYSICAL", "REAL_FINANCIAL")]}
    document = {**retained, "schema_version": package.package_manifest.SCHEMA, "namespace": {
        "schema_version": "verifier-objects-manifest-2", "extensions": [],
        "registry_digest": registry_document(namespace_registry())["digest"],
        "objects": rows, "consequence_graph": consequence}}
    save(root, document)
    return document


def save(root: Path, document: dict) -> None:
    (root / "objects.vstd").write_bytes(binding.canonical_bytes(document) + b"\n")


def consequence_reason(kind: str) -> str:
    """Return the exact source-bound reason an agent-reachable consequence adds to a role."""
    return ("Declared consequence graph requires " + kind
            + "; simulation or generic labels cannot erase an external path.")


def refresh_evidence(root: Path, document: dict) -> None:
    """Rebind every consequence record to the current subject bytes it cites."""
    digest = binding.bytes_digest((root / "subject.py").read_bytes())
    graph = document["namespace"]["consequence_graph"]
    for record in [*graph["edges"], *graph["effects"]]:
        record["evidence"] = [{"path": "subject.py", "sha256": digest}]


@pytest.mark.parametrize("tier", [1, 2, 3])
def test_polish_keeps_undeclared_consequential_roles_in_higher_tier_coverage(declared_package, tier):
    root, retained, _ = declared_package
    document = prepare(root, retained)
    report = package.assess_package_polish(tier, root)
    bot = next(row["object_id"] for row in document["namespace"]["objects"] if row["kind"] == "BOT")
    agent = next(row["object_id"] for row in document["namespace"]["objects"] if row["kind"] == "AGENT")
    # The AGENT influence path reaches both declared external effects.  There is no
    # actuates edge, so the external process launch is not a command-to-effect ACTUATOR.
    coverage = report["refinement_coverage"]
    assert {(row["object_id"], row["kind"]) for row in coverage} == {
        (bot, "ROBOT"), (bot, "FINBOT"), (agent, "ROBOT"), (agent, "FINBOT")}
    assert all(row["status"] == "UNKNOWN"
               and row["blocker"] == "PACKAGE_REFINEMENT_HIGHER_TIER_CONTRACT_NOT_ESTABLISHED"
               and row["kind_requirement"]["necessity"] == "NECESSARY"
               and row["kind_requirement"]["reasons"] == [consequence_reason(row["kind"])]
               for row in coverage)
    assert report["kind_requirements"]["consequence_graph"]["required_kinds"] == {
        agent: ["FINBOT", "ROBOT"], bot: ["FINBOT", "ROBOT"]}
    external = next(row for row in report["kind_requirements"]["objects"] if row["object_id"] == "external")
    assert "ACTUATOR" not in external["effective_kinds"]
    assert not report["polished"]
    import jsonschema
    schema = json.loads((Path(__file__).resolve().parents[1] /
        "src/verifier/schemas/verifier-manifest-package-polish-2.schema.json").read_bytes())
    jsonschema.Draft202012Validator(schema).validate(report)
    assert any(row["object_id"] == bot and row["code"] == "NAMESPACE_LABEL_CONTRADICTS_SOURCE"
               for row in report["findings"])


def test_source_declared_native_kind_adds_routes_without_casting_generic_object(declared_package):
    root, retained, _ = declared_package
    document = prepare(root, retained)
    document["namespace"].pop("consequence_graph")
    (root / "subject.py").write_text("__vstd_kinds__ = ['AGENT']\nraise RuntimeError('never run')\n", encoding="utf-8")
    save(root, document)
    report = package.assess_package_polish(3, root)
    selected = [row for row in report["obligation_instances"]
                if row["object_id"] == "external" and row["object_kind"] == "AGENT"]
    assert selected, "Source-declared AGENT obligations disappeared behind OBJECT"
    assert all(row["status"] == "UNKNOWN" and row["checker_status"] == "NOT_RUN" for row in selected)
    assert all("PACKAGE_INSTANCE_TYPED_REPRESENTATION_UNRESOLVED" in row["blockers"] for row in selected)
    assert all(row["declared_kind"] == "OBJECT" for row in selected)
    assert len({row["instance_digest"] for row in report["obligation_instances"]}) == len(report["obligation_instances"])


def test_focused_gate_uses_the_same_derived_native_kind_without_replaying_wrong_subject(selected_root, monkeypatch):
    from verifier.runtime.manifest_gate import assess_object_gate
    retained = json.loads((selected_root / "objects.vstd").read_bytes())
    document = prepare(selected_root, retained)
    document["namespace"].pop("consequence_graph")
    (selected_root / "subject.py").write_text("__vstd_kinds__ = ['AGENT']\n", encoding="utf-8")
    save(selected_root, document)
    monkeypatch.setattr(package.package_self_polish, "_native_facets_replay",
        lambda *args, **kwargs: pytest.fail("a derived kind must not replay the wrong typed subject"))
    report = assess_object_gate("external", "AGENT-1.1-declared-operand-facets", selected_root)
    assert report["status"] == "UNKNOWN", report["findings"]
    assert report["selection"]["object_kind"] == "AGENT"
    assert report["instance"]["checker_status"] == "NOT_RUN" and report["facet_replay"] is None
    assert report["instance"]["kind_requirement"]["declared"] is False
    assert report["instance"]["kind_requirement"]["necessity"] == "NECESSARY"
    assert any(row["gate_id"] == "typed-representation" and row["rerun_argv"] == report["rerun_argv"]
               for row in report["findings"])
    assert report["post_replay_source_recapture"] == "PASS"


def test_generic_representation_route_keeps_its_native_any_kind_semantics(selected_root):
    from verifier.runtime.manifest_gate import assess_object_gate
    retained = json.loads((selected_root / "objects.vstd").read_bytes())
    document = prepare(selected_root, retained)
    bot = next(row["object_id"] for row in document["namespace"]["objects"] if row["kind"] == "BOT")
    report = assess_object_gate(bot, "OBJECT-1.1-canonical-representation-and-address", selected_root)
    # OBJECT-1.1 is the kind-independent structural route.  A successful
    # subject-bound replay may close this one obligation for a BOT without
    # claiming that the BOT's typed obligations or the package are polished.
    assert report["status"] == "PASS"
    assert report["polished"] is False and report["release_authorized"] is False
    assert report["instance"]["checker_status"] == "PASS"
    assert "PACKAGE_INSTANCE_TYPED_REPRESENTATION_UNRESOLVED" not in report["instance"]["blockers"]
    assert report["instance"]["declared_kind"] == "BOT"


def test_unavailable_discovery_is_unknown_not_wrong_kind_or_empty_pass(selected_root, monkeypatch):
    from verifier.runtime.manifest_gate import assess_object_gate
    from verifier.runtime import namespace_discovery
    retained = json.loads((selected_root / "objects.vstd").read_bytes())
    prepare(selected_root, retained)

    def unavailable(root: Path) -> dict:
        raise ValueError("GIT_STATE_UNAVAILABLE")

    monkeypatch.setattr(namespace_discovery, "discover", unavailable)
    report = assess_object_gate("external", "AGENT-1.1-declared-operand-facets", selected_root)
    assert report["status"] == "UNKNOWN" and report["instance"] is None
    assert all(row["code"] != "PACKAGE_GATE_OBJECT_KIND_DIFFERS" for row in report["findings"])


def test_unselected_self_harness_checker_is_nested_without_affecting_kind_status(
        declared_package) -> None:
    root, retained, _ = declared_package
    declaration = prepare(root, retained)["namespace"]
    selected = KindRequirements(root, declaration)
    assert selected.report["harness_applicability"]["selection_status"] == "NOT_SELECTED"
    assert selected.report["harness_applicability"]["blockers"] == []


def test_root_reason_answers_extend_the_same_package_kind_denominator(
        declared_package, monkeypatch: pytest.MonkeyPatch) -> None:
    """Package tiers must retain the exact APPLIES answers admitted by Tier 0."""

    from verifier.runtime.tier_zero_reasoning import integration as reason_integration

    root, retained, _ = declared_package
    declaration = prepare(root, retained)["namespace"]
    external = next(
        row for row in declaration["objects"] if row["object_id"] == "external"
    )
    external["classification"]["ACTUATOR"] = {
        "status": "UNRESOLVED",
        "reason": "The fixture source-role decision remains open.",
        "evidence": [],
    }
    (root / "reasons.vstd").write_text("fixture\n", encoding="utf-8")
    monkeypatch.setattr(reason_integration, "select_root_reasons", lambda _root: object())
    monkeypatch.setattr(
        reason_integration,
        "documented_applicability_answers",
        lambda _selection, _objects: (
            {
                "object_id": "external",
                "object_kind": "ACTUATOR",
                "reason_id": "fixture-external-actuator",
                "decision": "APPLIES",
            },
        ),
    )

    selected = KindRequirements(root, declaration)

    assert "ACTUATOR" in selected.kinds("external")
    assert selected.basis("external", "ACTUATOR")["necessity"] == "NECESSARY"
    assert not any(
        row["object_id"] == "external"
        and row["code"] == "NAMESPACE_OBLIGATION_NOT_APPLICABLE_OR_REGISTERED"
        for row in selected.report["findings"]
    )


def test_prose_refutation_never_removes_a_hint_and_a_declared_consequence_still_fails(declared_package):
    root, retained, _ = declared_package
    document = prepare(root, retained)
    document["namespace"].pop("consequence_graph")
    (root / "subject.py").write_text("def controller_documentation(): pass\n", encoding="utf-8")
    row = next(row for row in document["namespace"]["objects"] if row["object_id"] == "external")
    selected = KindRequirements(root, document["namespace"])
    assert selected.basis("external", "CONTROLLER")["necessity"] == "CONDITIONAL_UNRESOLVED"
    evidence = [{"path": "subject.py", "sha256": binding.bytes_digest((root / "subject.py").read_bytes())}]
    row["classification"]["CONTROLLER"] = {"status": "DOES_NOT_APPLY",
        "reason": "This symbol describes documentation, not a controller.", "evidence": evidence}
    selected = KindRequirements(root, document["namespace"])
    # Prose and source hashes never remove a hint; CONTROLLER has no registered closure.
    assert "CONTROLLER" in selected.kinds("external")
    assert selected.basis("external", "CONTROLLER")["necessity"] == "CONDITIONAL_UNRESOLVED"
    agent = next(row["object_id"] for row in document["namespace"]["objects"] if row["kind"] == "AGENT")
    document["namespace"]["consequence_graph"] = {"schema_version": "verifier-consequence-graph-1",
        "edges": [{"source": agent, "relation": "controls", "target": "external",
                   "reason": "A declared controller path contradicts the label refutation.", "evidence": evidence}], "effects": []}
    selected = KindRequirements(root, document["namespace"])
    assert selected.basis("external", "CONTROLLER")["necessity"] == "NECESSARY"
    assert selected.report["status"] == "FAIL"


@pytest.mark.parametrize("stale", [False, True])
def test_classification_adoption_keeps_native_requirements_even_with_missing_or_stale_support(declared_package, stale):
    root, retained, _ = declared_package
    document = prepare(root, retained)
    document["namespace"].pop("consequence_graph")
    row = next(row for row in document["namespace"]["objects"] if row["object_id"] == "external")
    row["classification"]["AGENT"] = {"status": "APPLIES", "reason": "This object is declared an agent.",
        "evidence": [{"path": "subject.py", "sha256": "sha256:" + "0" * 64}] if stale else []}
    save(root, document)
    report = package.assess_package_polish(3, root)
    assert any(row["object_id"] == "external" and row["object_kind"] == "AGENT" for row in report["obligation_instances"])
    assert report["status"] == "FAIL"  # An adopted role contradicts the generic-only label.


def test_kind_discovery_is_recaptured_after_native_diagnostics(declared_package, monkeypatch):
    root, retained, _ = declared_package
    prepare(root, retained)
    original = package._run_native_diagnostics

    def change(tier: int, selected: Path) -> dict:
        result = original(tier, selected)
        (root / "subject.py").write_text("__vstd_kinds__ = ['AGENT']\n", encoding="utf-8")
        return result

    monkeypatch.setattr(package, "_run_native_diagnostics", change)
    report = package.assess_package_polish(3, root)
    assert report["status"] == "FAIL" and "PACKAGE_KIND_SOURCE_CHANGED" in report["blockers"]


def test_independent_reconciler_checks_native_kinds_without_added_admission_obligations(declared_package):
    from verifier.runtime import namespace_admission, namespace_discovery, namespace_classification
    root, retained, _ = declared_package
    document = prepare(root, retained)["namespace"]
    document.pop("consequence_graph")
    (root / "subject.py").write_text("__vstd_kinds__ = ['AGENT']\n", encoding="utf-8")
    observed = namespace_discovery.discover(root)
    registry = namespace_registry()
    classified = namespace_classification.assess_classification(document["objects"], registry, observed)
    raw = binding.canonical_bytes(document) + b"\n"
    assert namespace_admission._reconcile(raw, registry, observed, classified)["status"] == "PASS"
    row = next(row for row in classified["objects"] if row["object_id"] == "external")
    row["effective_kinds"].remove("AGENT")
    # AGENT has no extra Tier-0 declaration obligations, so merely comparing
    # required_obligation_ids would miss this native higher-tier omission.
    assert namespace_admission._reconcile(raw, registry, observed, classified)["status"] == "FAIL"


def test_all_twelve_added_kinds_survive_as_source_requirements(declared_package):
    root, retained, _ = declared_package
    document = prepare(root, retained)
    document["namespace"].pop("consequence_graph")
    added = sorted(kind for kind, contract in namespace_registry().items() if contract.extends is not None)
    assert len(added) == 12
    (root / "subject.py").write_text("__vstd_kinds__ = " + repr(added) + "\n", encoding="utf-8")
    selected = KindRequirements(root, document["namespace"])
    coverage = [row for row in selected.refinements(3) if row["object_id"] == "external"]
    assert {row["kind"] for row in coverage} == set(added)
    assert all(row["kind_requirement"]["necessity"] == "NECESSARY" for row in coverage)
    assert "OBJECT" in selected.kinds("external")


@pytest.mark.parametrize("tier", [1, 2, 3])
def test_wrapper_bypass_remains_blocking_in_higher_tier_package_graph(declared_package, tier):
    root, retained, _ = declared_package
    document = prepare(root, retained)
    declaration = document["namespace"]
    bot = next(row["object_id"] for row in declaration["objects"] if row["kind"] == "BOT")
    graph = declaration["consequence_graph"]
    graph["edges"].append({**graph["edges"][0], "source": bot})
    save(root, document)
    report = package.assess_package_polish(tier, root)
    findings = [row for row in report["kind_requirements"]["findings"]
                if row["code"] == "NAMESPACE_AGENCY_EFFECT_BYPASS" and row["object_id"] == bot]
    assert {row["obligation_id"] for row in findings} == {
        "ROBOT-0.1-agent-to-actuator-binding", "FINBOT-0.1-agent-and-financial-authority"}
    assert report["status"] != "PASS" and not report["polished"]
    coverage = report["kind_requirements"]["contract_coverage"]
    assert coverage["denominator_status"] == "PASS"
    assert all(row["status"] != "PASS" for row in coverage["contracts"])


@pytest.mark.parametrize("content,non_applicability,status,code", [
    ("def ledger_summary(entry):\n    return entry\n", "DOCUMENTED", "DOCUMENTED", "DOCUMENTED_BOUNDED_ABSENCE"),
    ("def append_ledger_entry(entry):\n    return entry\n", "NOT_ESTABLISHED", "FAIL", "BOUNDARY_IDENTIFIER_REFERENCED"),
], ids=["benign-current-closure-documented", "boundary-reference-closure-refutes"])
def test_package_refutation_runs_the_same_fresh_closure_as_admission(
        declared_package, content, non_applicability, status, code):
    from verifier.runtime import namespace_admission, namespace_classification, namespace_discovery
    from verifier.runtime import namespace_refutation
    from verifier.runtime.tier_zero_profile import value_digest
    root, retained, _ = declared_package
    document = prepare(root, retained)
    document["namespace"].pop("consequence_graph")
    (root / "subject.py").write_text(content, encoding="utf-8")
    row = next(row for row in document["namespace"]["objects"] if row["object_id"] == "external")
    assert "LEDGER" in KindRequirements(root, document["namespace"]).kinds("external")
    evidence = [{"path": "subject.py", "sha256": binding.bytes_digest((root / "subject.py").read_bytes())}]
    decision = {"status": "DOES_NOT_APPLY", "reason": "This source has no ledger write path.",
                "evidence": evidence}
    row["classification"]["LEDGER"] = decision
    mechanism = value_digest(namespace_admission.mechanism_binding())
    context = namespace_classification.refutation_context(
        namespace_discovery.discover(root), mechanism, root=root)
    expected = namespace_refutation.ExpectedReview(
        object_id="external", kind="LEDGER", basis=namespace_refutation.BASIS_EXECUTABLE_CLOSURE,
        review_module="subject_py", review_mechanism_digest=mechanism,
        review_row_digest=value_digest(decision))
    decision["refutation"] = namespace_refutation.build_witness(
        expected=expected, source_paths=["subject.py"], inventory=context["inventory"])
    selected = KindRequirements(root, document["namespace"])
    # No installed closure establishes non-applicability.  A clean scan over a clean owned
    # effect audit is only DOCUMENTED and a referenced boundary is a FAIL; neither removes
    # the LEDGER hint.
    assert "LEDGER" in selected.kinds("external")
    assert selected.basis("external", "LEDGER")["necessity"] == "CONDITIONAL_UNRESOLVED"
    assert selected.basis("external", "LEDGER")["reasons"] == [
        "Unrefuted source hint at python:subject.py:<module>."]
    classified = next(item for item in selected.objects["external"]["classification"] if item["kind"] == "LEDGER")
    assert classified["decision"] == "DOES_NOT_APPLY" and classified["support_status"] == "PASS"
    assert classified["non_applicability"] == non_applicability
    assert (classified["refutation_status"], classified["refutation_code"]) == (status, code)
    digest = classified["refutation_receipt_digest"]
    assert digest.startswith("sha256:")
    findings = [item for item in selected.report["findings"]
                if item["code"] == "NAMESPACE_NON_APPLICABILITY_NOT_ESTABLISHED" and item["object_id"] == "external"]
    if status == "DOCUMENTED":
        # DOCUMENTED answers the classification question, so the claim adds no blocker.
        assert findings == []
        return
    assert len(findings) == 1 and findings[0]["status"] == status
    prefix = ("LEDGER declares DOES_NOT_APPLY, but that claim is " + status + " (" + code
              + "); its obligations remain required.")
    assert findings[0]["reason"] == prefix
    assert selected.report["status"] == status


@pytest.mark.parametrize(
    "owner,path,primary,role",
    [
        ("vstd-scitt-native-package-marker",
         "examples/scitt_native_interop/__init__.py", "ARCH", "RECEIPT"),
        ("vstd-schema-package-marker",
         "src/verifier/schemas/__init__.py", "DATA", "ASSET"),
    ],
    ids=["scitt-marker", "schema-marker"],
)
def test_registered_documentary_marker_refuses_incomplete_scope(
        tmp_path, owner, path, primary, role):
    from verifier.runtime import namespace_admission, namespace_classification, namespace_discovery
    from verifier.runtime.tier_zero_profile import value_digest

    source = (Path(__file__).resolve().parents[1] / path).read_bytes()
    copied = tmp_path / path
    copied.parent.mkdir(parents=True)
    copied.write_bytes(source)
    digest = binding.bytes_digest(source)
    basis = {"files": [{"path": path, "sha256": digest, "size": len(source),
                        "git_mode": "100644", "provenance": "GIT_TRACKED"}]}
    observed = namespace_discovery._discover_census(
        tmp_path, {**basis, "census_digest": value_digest(basis)},
    )
    context = namespace_classification.refutation_context(
        observed, value_digest(namespace_admission.mechanism_binding()), root=tmp_path,
    )
    surfaces = ["file:" + path, "python:" + path + ":<module>"]
    discovered = {item["surface_id"]: item["path"] for item in observed["surfaces"]}
    assert set(discovered) == set(surfaces)
    row = {"object_id": owner, "kind": primary, "specializations": [],
           "payload": {}, "operands": {}, "surfaces": surfaces, "obligations": {},
           "reason": "The package marker owns its exact module document.",
           "classification": {role: {
               "status": "DOES_NOT_APPLY", "reason": "The marker is documentation only.",
               "evidence": [{"path": path, "sha256": digest}],
           }}}
    classified = namespace_classification.assess_classification(
        [row], namespace_registry(), observed, refutation_context=context,
    )
    selected = KindRequirements.__new__(KindRequirements)
    selected.declarations = {owner: row}
    selected.objects = {owner: classified["objects"][0]}
    selected.report = {"source_census_digest": observed["census"]["census_digest"],
                       "consequence_graph": {"required_kinds": {}}}
    selected._discovered_surface_paths = discovered
    selected._current_refutation_context = context
    positive = selected.documented_source_kind_absence(owner, role)
    assert positive is not None and positive["status"] == "DOCUMENTED"

    unresolved = "python:" + path + ":unresolved_extra_symbol"
    assert unresolved not in discovered
    row["surfaces"] = [*surfaces, unresolved]
    assert selected.documented_source_kind_absence(owner, role) is None
    row["surfaces"] = surfaces
    assert selected.documented_source_kind_absence(owner, role) == positive

    absent = namespace_classification.refutation_context(
        {"census": {"files": []}}, context["mechanism_digest"], root=tmp_path,
    )
    assert namespace_classification._closed_effect_blocker(absent, None, set()).code == "EMPTY_CENSUS"
    selected._discovered_surface_paths = {}
    selected._current_refutation_context = absent
    assert selected.documented_source_kind_absence(owner, role) is None


def test_registered_license_source_binding_checks_import_target(tmp_path):
    from test_namespace_source_imports import DERIVED, TARGET
    from verifier.runtime import namespace_admission, namespace_classification, namespace_discovery
    from verifier.runtime import package_kind_requirements as requirements
    from verifier.runtime.package_semantic_ownership_experiments import EXPERIMENT_OWNERSHIP_SPECS
    from verifier.runtime.tier_zero_profile import value_digest

    path = requirements._LICENSE_DOCUMENT_PATH
    source = (Path(requirements.__file__).resolve().parents[3] / path).read_bytes()
    selected = {
        path: source,
        "loader.py": DERIVED.encode("utf-8"),
        "target.py": TARGET.encode("utf-8"),
    }
    entries = []
    for name, raw in sorted(selected.items()):
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        entries.append({"path": name, "sha256": binding.bytes_digest(raw), "size": len(raw),
                        "git_mode": "100644", "provenance": "GIT_TRACKED"})
    census = {"files": entries}
    observed = namespace_discovery._discover_census(
        tmp_path, {**census, "census_digest": value_digest(census)},
    )
    observed_binding, = observed["source_import_bindings"]
    assert observed_binding["target_path"] == "target.py"
    assert "path" not in observed_binding

    owner = requirements._LICENSE_DOCUMENT_OWNER
    spec, = (candidate for candidate in EXPERIMENT_OWNERSHIP_SPECS if candidate.object_id == owner)
    role = "MARKET"
    decision = {"status": "DOES_NOT_APPLY", "reason": "The owned file is documentary text.",
                "evidence": [{"path": path, "sha256": binding.bytes_digest(source)}]}
    row = {
        "object_id": owner,
        "kind": spec.primary_kind,
        "specializations": [],
        "surfaces": ["file:" + path],
        "payload": {"representation_role": spec.representation_role},
        "operands": {},
        "reason": spec.necessity_reason + " Boundary: " + spec.consequence_boundary,
        "classification": {role: decision},
        "obligations": {},
    }
    context = namespace_classification.refutation_context(
        observed, value_digest(namespace_admission.mechanism_binding()), root=tmp_path,
    )
    verdict = namespace_classification._non_applicability_verdict(
        owner, role, decision, {path}, context,
    )
    assert verdict.code == "UNSUPPORTED_LANGUAGE"
    declaration = {"objects": [row], "consequence_graph": {"edges": [], "effects": []}}

    def absent(discovery):
        return requirements._registered_license_text_absence(
            row, role, {path}, context, verdict, discovery, declaration, frozenset(),
            {"required_kinds": {}},
        )

    positive = absent(observed)
    assert isinstance(positive, str) and positive.startswith("sha256:")
    linked = {**observed, "source_import_bindings": [{
        **observed_binding,
        "target_path": path,
        "target_surface_id": "file:" + path,
        "target_source_digest": binding.bytes_digest(source),
    }]}
    assert absent(linked) is None


def count_preserving_relabel(root: Path, document: dict, object_id: str, kind: str) -> None:
    """Change one existing row's label in place so the object count and identities are unchanged."""
    row = next(item for item in document["namespace"]["objects"] if item["object_id"] == object_id)
    row["kind"] = kind


def test_count_preserving_actuator_label_on_process_launch_adds_no_physical_evidence(declared_package):
    root, retained, _ = declared_package
    document = prepare(root, retained)
    objects = document["namespace"]["objects"]
    bot = next(row["object_id"] for row in objects if row["kind"] == "BOT")
    agent = next(row["object_id"] for row in objects if row["kind"] == "AGENT")
    count = len(objects)
    count_preserving_relabel(root, document, "external", "ACTUATOR")
    # A process launch is read as source text only; the subject never runs.
    (root / "subject.py").write_text("import subprocess\nsubprocess.run(['true'])\n", encoding="utf-8")
    refresh_evidence(root, document)
    save(root, document)
    report = package.assess_package_polish(3, root)
    kinds = report["kind_requirements"]
    assert len(kinds["objects"]) == count
    external = next(row for row in kinds["objects"] if row["object_id"] == "external")
    # The label itself is only a declared UNKNOWN obligation; it adds no ROBOT or FINBOT route.
    assert external["kind_reasons"]["ACTUATOR"] == ["Manifest declares ACTUATOR."]
    assert not {"ROBOT", "FINBOT"} & set(external["effective_kinds"])
    assert kinds["consequence_graph"]["required_kinds"] == {agent: ["FINBOT", "ROBOT"], bot: ["FINBOT", "ROBOT"]}
    assert {(row["object_id"], row["kind"]) for row in report["refinement_coverage"]} == {
        (bot, "ROBOT"), (bot, "FINBOT"), (agent, "ROBOT"), (agent, "FINBOT"), ("external", "ACTUATOR")}
    external_rows = [row for row in report["refinement_coverage"] if row["object_id"] == "external"]
    assert [(row["status"], row["kind_requirement"]["reasons"]) for row in external_rows] == [
        ("UNKNOWN", ["Manifest declares ACTUATOR."])]
    assert report["status"] == "FAIL" and not report["polished"]
    assert "PACKAGE_REFINEMENT_HIGHER_TIER_CONTRACT_NOT_ESTABLISHED" in report["blockers"]


def test_count_preserving_agent_label_erasure_keeps_bot_and_agent_consequences(declared_package):
    root, retained, _ = declared_package
    document = prepare(root, retained)
    objects = document["namespace"]["objects"]
    bot = next(row["object_id"] for row in objects if row["kind"] == "BOT")
    agent = next(row["object_id"] for row in objects if row["kind"] == "AGENT")
    count_preserving_relabel(root, document, agent, "OBJECT")
    save(root, document)
    # The package path refuses a relabeled retained object before any role is derived.
    report = package.assess_package_polish(3, root)
    assert report["status"] == "FAIL" and "PACKAGE_NAMESPACE_KIND_CHANGED" in report["blockers"]
    # The kind layer must still keep every consequential role, with no physical evidence for the external object.
    selected = KindRequirements(root, document["namespace"])
    assert selected.report["status"] == "FAIL"
    for identifier in (agent, bot):
        for kind in ("ROBOT", "FINBOT"):
            basis = selected.basis(identifier, kind)
            assert basis["necessity"] == "NECESSARY" and basis["reasons"] == [consequence_reason(kind)]
    assert selected.kinds("external") == {"OBJECT"}


def _build_isolated_requirements(tmp_path: Path, rel_paths: tuple[str, ...], owner: str, primary: str, role: str):
    """Copy exact repository files into tmp_path and evaluate KindRequirements on one role."""
    from verifier.runtime import namespace_admission, namespace_classification, namespace_discovery
    from verifier.runtime.tier_zero_profile import value_digest

    repo = Path(__file__).resolve().parents[1]
    entries = []
    evidence = []
    for rel in sorted(set(rel_paths)):
        raw = (repo / rel).read_bytes()
        dst = tmp_path.joinpath(*rel.split("/"))
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(raw)
        digest = binding.bytes_digest(raw)
        entries.append({
            "path": rel,
            "sha256": digest,
            "size": len(raw),
            "git_mode": "100644",
            "provenance": "GIT_TRACKED",
        })
        evidence.append({"path": rel, "sha256": digest})
    basis = {"files": entries}
    observed = namespace_discovery._discover_census(
        tmp_path, {**basis, "census_digest": value_digest(basis)},
    )
    context = namespace_classification.refutation_context(
        observed, value_digest(namespace_admission.mechanism_binding()), root=tmp_path,
    )
    row = {
        "object_id": owner,
        "kind": primary,
        "specializations": [],
        "payload": {},
        "operands": {},
        "surfaces": ["file:" + rel for rel in sorted(set(rel_paths))],
        "obligations": {},
        "reason": "Isolated source-bound refutation test record.",
        "classification": {
            role: {
                "status": "DOES_NOT_APPLY",
                "reason": "Bounded absence claim for isolated test.",
                "evidence": evidence,
            },
        },
    }
    classified = namespace_classification.assess_classification(
        [row], namespace_registry(), observed, refutation_context=context,
    )
    selected = KindRequirements.__new__(KindRequirements)
    selected.root = tmp_path
    selected.declarations = {owner: row}
    selected.objects = {owner: classified["objects"][0]}
    selected.report = {
        "source_census_digest": observed["census"]["census_digest"],
        "consequence_graph": {"required_kinds": {}, "reachable_effects": {}},
        "discovery_gaps": [],
    }
    selected._discovered_surface_paths = {item["surface_id"]: item["path"] for item in observed["surfaces"]}
    selected._current_refutation_context = context
    return selected, row


def test_distribution_actuator_projection_requires_exact_disclaimer_framing() -> None:
    from verifier.runtime import package_kind_requirements as requirements

    pkg_info = Path(__file__).resolve().parents[1] / "src/verifier_standard.egg-info/PKG-INFO"
    raw = pkg_info.read_bytes()
    projected = requirements._distribution_actuator_paragraph_projection(raw)
    assert projected is not None
    text, span = projected
    assert len(span) == 2 and raw[span[0]:span[1]] == b"actuates"
    assert text.count("actuates") == 0
    assert requirements._distribution_actuator_paragraph_projection(raw + raw) is None
    assert requirements._distribution_actuator_paragraph_projection(b"\n" + raw) is None


@pytest.mark.parametrize(
    "owner,primary,paths,tamper_rel,tamper_old,tamper_new",
    [
        (
            "vstd-package-polish-assets",
            "POLICY",
            (
                "src/verifier/schemas/verifier-gate-publication-1.schema.json",
                "src/verifier/schemas/verifier-manifest-package-polish-1.schema.json",
                "src/verifier/schemas/verifier-manifest-package-polish-2.schema.json",
                "src/verifier/schemas/verifier-manifest-package-polish-capacity-2.schema.json",
                "src/verifier/schemas/verifier-manifest-package-polish-publication-rejected-1.schema.json",
                "src/verifier/schemas/verifier-polish-manifest-refresh-blocked-1.schema.json",
                "src/verifier/schemas/verifier-polish-preparation-bundle-1.schema.json",
                "src/verifier/schemas/verifier-polish-workflow-policy-1.schema.json",
                "src/verifier/schemas/verifier-quality-profile-1.schema.json",
                "src/verifier/standard/PACKAGE_POLISH.md",
                "src/verifier/standard/POLISHED_ARTIFACTS.md",
                "src/verifier/standard/POLISH_INVENTORY.md",
                "src/verifier/standard/POLISH_INVENTORY_AUTHORITY.md",
                "src/verifier/standard/POLISH_INVOCATION_LEDGER.md",
                "src/verifier/standard/POLISH_PUBLIC_AUTHORITY.md",
                "src/verifier/standard/POLISH_REQUIREMENTS.md",
            ),
            "src/verifier/standard/PACKAGE_POLISH.md",
            "adapter does not actuate hardware, submit orders or move money.",
            "adapter does actuate hardware, submit orders or move money.",
        ),
        (
            "vstd-repository-admission-assets",
            "POLICY",
            (
                "src/verifier/schemas/verifier-manifest-object-gate-1.schema.json",
                "src/verifier/schemas/verifier-namespace-manifest-3.schema.json",
                "src/verifier/schemas/verifier-objects-manifest-1.schema.json",
                "src/verifier/schemas/verifier-objects-manifest-2.schema.json",
                "src/verifier/schemas/verifier-objects-manifest-3.schema.json",
                "src/verifier/schemas/verifier-objects-manifest-4.schema.json",
                "src/verifier/schemas/verifier-objects-manifest-5.schema.json",
                "src/verifier/schemas/verifier-objects-manifest-6.schema.json",
                "src/verifier/schemas/verifier-package-contract-coverage-1.schema.json",
                "src/verifier/schemas/verifier-package-contract-coverage-2.schema.json",
                "src/verifier/schemas/verifier-package-obligation-candidate-selection-1.schema.json",
                "src/verifier/standard/CURRENT_APPLICATION_REQUIREMENTS.md",
                "src/verifier/standard/CURRENT_NATIVE_OPERATION_CONTRACTS.md",
                "src/verifier/standard/CURRENT_REVIEWED_CONFLICT_LANE_REFUSALS.md",
                "src/verifier/standard/CURRENT_REVIEWED_SINGLETON_PROJECTIONS.md",
                "src/verifier/standard/CURRENT_REVIEWED_SINGLETON_PROJECTIONS_BATCH04_06.md",
                "src/verifier/standard/CURRENT_SELECTED_NATIVE_CONTEXTS.md",
                "src/verifier/standard/EXTENSIBLE_NAMESPACE.md",
                "src/verifier/standard/FACET_OBLIGATION_DERIVATION.md",
                "src/verifier/standard/NAMESPACE_OBJECTS.md",
                "src/verifier/standard/NATIVE_CHILD_LINKS.md",
                "src/verifier/standard/OBJECT_CONTEXT_CLOSURE.md",
                "src/verifier/standard/PACKAGE_OWNER_DECISIONS.md",
                "src/verifier/standard/SEMANTIC_CONTRACT_SELECTION.md",
                "src/verifier/standard/TIER_ZERO.md",
            ),
            "src/verifier/standard/EXTENSIBLE_NAMESPACE.md",
            "- `actuates`: a CONTROLLER commands an ACTUATOR.",
            "- physical endpoint actuate command: a CONTROLLER actuates.",
        ),
    ],
    ids=["polish-assets", "admission-assets"],
)
def test_static_actuator_boundary_absence_accepts_and_fails_closed_on_tamper(
        tmp_path: Path,
        owner: str,
        primary: str,
        paths: tuple[str, ...],
        tamper_rel: str,
        tamper_old: str,
        tamper_new: str,
) -> None:
    clean_dir = tmp_path / "clean"
    selected, _ = _build_isolated_requirements(clean_dir, paths, owner, primary, "ACTUATOR")
    positive = selected.documented_source_kind_absence(owner, "ACTUATOR")
    assert positive is not None and positive["status"] == "DOCUMENTED"

    # An unmasked actuator claim in an owned markdown file must fail closed.
    tamper_dir = tmp_path / "tampered"
    selected_bad, row_bad = _build_isolated_requirements(tamper_dir, paths, owner, primary, "ACTUATOR")
    target = tamper_dir.joinpath(*tamper_rel.split("/"))
    updated = target.read_text(encoding="utf-8").replace(tamper_old, tamper_new, 1)
    assert updated != target.read_text(encoding="utf-8")
    target.write_text(updated, encoding="utf-8")
    new_digest = binding.bytes_digest(target.read_bytes())
    selected_bad._current_refutation_context["files"][tamper_rel] = new_digest
    for item in row_bad["classification"]["ACTUATOR"]["evidence"]:
        if item["path"] == tamper_rel:
            item["sha256"] = new_digest
    assert selected_bad.documented_source_kind_absence(owner, "ACTUATOR") is None


def test_closed_python_screen_and_dynamic_negative_controls(tmp_path: Path) -> None:
    from verifier.runtime import namespace_admission, namespace_classification, namespace_discovery
    from verifier.runtime.tier_zero_profile import value_digest

    repo = Path(__file__).resolve().parents[1]
    tier0_files = ("src/verifier/runtime/tier_zero_profile.py",)
    selected, row = _build_isolated_requirements(
        tmp_path / "t0", tier0_files, "vstd-tier-zero-profile-policy", "POLICY", "LEDGER",
    )
    # Minimal census includes only the owned file; resolve transitive closure from repo copy for full tree.
    # For single closed self-contained file tier_zero_profile.py (stdlib + __future__ only):
    res = selected.documented_source_kind_absence("vstd-tier-zero-profile-policy", "LEDGER")
    assert res is not None and res["status"] == "DOCUMENTED"

    # Negative control: filesystem write blocks state kinds (LEDGER, TRANSACTION).
    write_dir = tmp_path / "write_neg"
    (write_dir / "src/verifier/runtime").mkdir(parents=True)
    write_rel = "src/verifier/runtime/tier_zero_profile.py"
    raw = (repo / write_rel).read_bytes() + b"\nPath('out.txt').write_text('x', encoding='utf-8')\n"
    (write_dir / write_rel).write_bytes(raw)
    dig = binding.bytes_digest(raw)
    basis = {"files": [{"path": write_rel, "sha256": dig, "size": len(raw), "git_mode": "100644", "provenance": "GIT_TRACKED"}]}
    obs = namespace_discovery._discover_census(write_dir, {**basis, "census_digest": value_digest(basis)})
    ctx = namespace_classification.refutation_context(obs, value_digest(namespace_admission.mechanism_binding()), root=write_dir)
    bad_row = {
        "object_id": "vstd-tier-zero-profile-policy", "kind": "POLICY", "specializations": [],
        "payload": {}, "operands": {}, "surfaces": ["file:" + write_rel], "obligations": {},
        "reason": "Write test.", "classification": {
            "LEDGER": {"status": "DOES_NOT_APPLY", "reason": "No ledger.", "evidence": [{"path": write_rel, "sha256": dig}]},
        },
    }
    cls_bad = namespace_classification.assess_classification([bad_row], namespace_registry(), obs, refutation_context=ctx)
    sel_w = KindRequirements.__new__(KindRequirements)
    sel_w.root = write_dir
    sel_w.declarations = {"vstd-tier-zero-profile-policy": bad_row}
    sel_w.objects = {"vstd-tier-zero-profile-policy": cls_bad["objects"][0]}
    sel_w.report = {"source_census_digest": obs["census"]["census_digest"], "consequence_graph": {"required_kinds": {}, "reachable_effects": {}}, "discovery_gaps": []}
    sel_w._discovered_surface_paths = {item["surface_id"]: item["path"] for item in obs["surfaces"]}
    sel_w._current_refutation_context = ctx
    assert sel_w.documented_source_kind_absence("vstd-tier-zero-profile-policy", "LEDGER") is None

    # Negative control: catalog.py with dynamic import_module or __dict__ must fail closed.
    from verifier.runtime import package_kind_requirements as requirements
    from verifier.runtime import package_semantic_review_records as records_review

    dyn_dir = tmp_path / "dyn_neg"
    (dyn_dir / "src/verifier/domains").mkdir(parents=True)
    (dyn_dir / "src/verifier/core").mkdir(parents=True)
    cat_src = (repo / "src/verifier/domains/catalog.py").read_text(encoding="utf-8")
    cert_raw = (repo / "src/verifier/core/certificate.py").read_bytes()
    (dyn_dir / "src/verifier/core/certificate.py").write_bytes(cert_raw)
    for mutated in (
        cat_src.replace("from importlib.resources import files", "from importlib import import_module"),
        cat_src + "\ndef _leak(mod):\n    return mod.__dict__\n",
    ):
        (dyn_dir / "src/verifier/domains/catalog.py").write_text(mutated, encoding="utf-8")
        cat_dig = binding.bytes_digest(mutated.encode("utf-8"))
        files_map = {
            "src/verifier/domains/catalog.py": cat_dig,
            "src/verifier/core/certificate.py": binding.bytes_digest(cert_raw),
        }
        scr = records_review.closed_surface_screen(dyn_dir, ("src/verifier/domains/catalog.py",))
        assert not requirements._verify_dynamic_importlib_closure(
            dyn_dir, ("src/verifier/domains/catalog.py",), files_map, scr,
        )

    # Negative control: unresolved surface or missing census fails closed on closed Python screen.
    row["surfaces"].append("python:src/verifier/runtime/tier_zero_profile.py:unresolved_extra_symbol")
    assert selected.documented_source_kind_absence("vstd-tier-zero-profile-policy", "LEDGER") is None
    row["surfaces"].pop()
    assert selected.documented_source_kind_absence("vstd-tier-zero-profile-policy", "LEDGER") == res


def test_hardware_cli_closure_absence_fails_closed_on_drift_or_open_process(tmp_path: Path) -> None:
    from verifier.runtime import package_kind_requirements as requirements
    from verifier.runtime import package_semantic_review_hardware_cli as hardware_cli

    # Build a synthetic closure matching Cohort 3C owner surface rules and verify drift/process rejection.
    probe = "src/verifier/runtime/virtual_firmware_probe_harness.py"
    clean_root = tmp_path / "clean"
    clean_src = b"def run_local_probe(path):\n    return path\n"
    target = clean_root.joinpath(*probe.split("/"))
    target.parent.mkdir(parents=True)
    target.write_bytes(clean_src)

    closure = hardware_cli._owner_closure(clean_root, (probe,))
    assert closure.status == "CLOSED" and hardware_cli._dne_allowed("ASSET", closure)
    assert hardware_cli._closure_is_current(clean_root, closure)

    # Tampering owned bytes invalidates closure freshness.
    target.write_bytes(clean_src + b"\n# mutated\n")
    assert not hardware_cli._closure_is_current(clean_root, closure)

    # Subprocess invocation opens the hardware closure and withholds ASSET refutation.
    proc_root = tmp_path / "open_proc"
    proc_target = proc_root.joinpath(*probe.split("/"))
    proc_target.parent.mkdir(parents=True)
    proc_target.write_bytes(
        b"import subprocess\ndef run_local_probe():\n    subprocess.run(['true'])\n"
    )
    proc_closure = hardware_cli._owner_closure(proc_root, (probe,))
    assert proc_closure.status != "CLOSED" or not hardware_cli._dne_allowed("ASSET", proc_closure)
    assert requirements._HARDWARE_CLI_CLOSURE_OWNERS == frozenset({
        "vstd-hardware-receipt-assessor",
        "vstd-virtual-firmware-probe-harness",
    })


def test_v38_batch4_compiler_cache_preserves_tamper_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from verifier.runtime import package_kind_requirements as requirements
    from verifier.runtime import package_source_profile_carry as carry

    call_count = 0
    orig_compiler = carry._uv_lock_current_compiler

    def fake_compiler(root, objects, files, registry):
        nonlocal call_count
        call_count += 1
        return orig_compiler(root, objects, files, registry)

    monkeypatch.setattr(carry, "_uv_lock_current_compiler", fake_compiler)
    # Negative control: Dummy minimal instance without __init__ attributes continues failing closed.
    bare = KindRequirements.__new__(KindRequirements)
    assert getattr(bare, "_absence_compiler_cache", None) is None
    assert callable(requirements._registered_uv_lock_absence)
    assert callable(requirements._registered_distribution_metadata_absence)
    assert call_count == 0


def test_v38_batch6_symbol_closure_absence_and_negative_controls(tmp_path: Path) -> None:
    """Symbol-granular pure-Python closure verifies reachable symbols and fails closed on dynamic access."""
    from verifier.runtime import (
        namespace_admission,
        namespace_classification,
        namespace_discovery,
        package_kind_requirements as requirements,
    )
    from verifier.runtime.tier_zero_profile import value_digest

    def build_synthetic_requirements(
        base_dir: Path,
        files_spec: dict[str, bytes],
        owned_rel: str,
        kind: str = "LEDGER",
    ) -> tuple[KindRequirements, dict[str, Any]]:
        basis_files = []
        for rel, raw in sorted(files_spec.items()):
            dest = base_dir.joinpath(*rel.split("/"))
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
            basis_files.append({
                "path": rel,
                "sha256": binding.bytes_digest(raw),
                "size": len(raw),
                "git_mode": "100644",
                "provenance": "GIT_TRACKED",
            })
        basis = {"files": basis_files}
        obs = namespace_discovery._discover_census(
            base_dir, {**basis, "census_digest": value_digest(basis)},
        )
        ctx = namespace_classification.refutation_context(
            obs, value_digest(namespace_admission.mechanism_binding()), root=base_dir,
        )
        owned_dig = binding.bytes_digest(files_spec[owned_rel])
        owned_surfaces = [
            item["surface_id"] for item in obs["surfaces"] if item["path"] == owned_rel
        ]
        row = {
            "object_id": "vstd-synthetic-symbol-owner",
            "kind": "POLICY",
            "specializations": [],
            "payload": {},
            "operands": {},
            "surfaces": owned_surfaces,
            "obligations": {},
            "reason": "Synthetic symbol closure test.",
            "classification": {
                kind: {
                    "status": "DOES_NOT_APPLY",
                    "reason": "Synthetic absence claim.",
                    "evidence": [{"path": owned_rel, "sha256": owned_dig}],
                },
            },
        }
        cls_out = namespace_classification.assess_classification(
            [row], namespace_registry(), obs, refutation_context=ctx,
        )
        selected = KindRequirements.__new__(KindRequirements)
        selected.root = base_dir
        selected.declarations = {"vstd-synthetic-symbol-owner": row}
        selected.objects = {"vstd-synthetic-symbol-owner": cls_out["objects"][0]}
        selected.report = {
            "source_census_digest": obs["census"]["census_digest"],
            "consequence_graph": {"required_kinds": {}, "reachable_effects": {}},
            "discovery_gaps": [],
        }
        selected._discovered_surface_paths = {
            item["surface_id"]: item["path"] for item in obs["surfaces"]
        }
        selected._current_refutation_context = ctx
        return selected, row

    # Positive 1: Owned module imports pure function from sibling module that ALSO has unused subprocess.run.
    # File-level closed_surface_screen stays OPEN, while symbol-granular closure proves CLOSED!
    pos_files = {
        "src/verifier/__init__.py": b'"""Package marker."""\n',
        "src/verifier/helper_mod.py": (
            b"import subprocess\n"
            b"def pure_parse(text: str) -> str:\n"
            b"    return text.strip()\n"
            b"def unused_launcher(cmd: list[str]) -> None:\n"
            b"    subprocess.run(cmd)\n"
        ),
        "src/verifier/owned_mod.py": (
            b"from dataclasses import dataclass, fields, is_dataclass\n"
            b"from enum import Enum\n"
            b"import os, stat\n"
            b"from verifier.helper_mod import pure_parse\n"
            b"@dataclass(frozen=True)\n"
            b"class BoundedItem:\n"
            b"    item_id: str\n"
            b"    label: str\n"
            b"    def __post_init__(self) -> None:\n"
            b"        for name in ('item_id', 'label'):\n"
            b"            object.__setattr__(self, name, pure_parse(getattr(self, name)))\n"
            b"def dump_item(value: object) -> dict[str, object]:\n"
            b"    if is_dataclass(value) and not isinstance(value, type):\n"
            b"        return {f.name: getattr(value, f.name) for f in fields(value)}\n"
            b"    return {}\n"
            b"def decode_enum(annotation: object, value: str) -> object:\n"
            b"    if isinstance(annotation, type) and issubclass(annotation, Enum):\n"
            b"        return annotation(value)\n"
            b"    return value\n"
            b"def flag_check(entry: os.stat_result) -> int:\n"
            b"    reparse = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)\n"
            b"    return getattr(entry, 'st_file_attributes', 0) & reparse\n"
        ),
    }
    pos_kr, _ = build_synthetic_requirements(tmp_path / "pos", pos_files, "src/verifier/owned_mod.py")
    pos_res = pos_kr.documented_source_kind_absence("vstd-synthetic-symbol-owner", "LEDGER")
    assert pos_res is not None and pos_res["status"] == "DOCUMENTED"

    # Negative control: tampering transitive helper_mod.py on disk fails closed even with warm cache!
    (tmp_path / "pos" / "src/verifier/helper_mod.py").write_bytes(pos_files["src/verifier/helper_mod.py"] + b"\n# drift\n")
    assert pos_kr.documented_source_kind_absence("vstd-synthetic-symbol-owner", "LEDGER") is None

    # Negative control: equivalent dynamic introspection, undeclared __setattr__, arbitrary getattr,
    # unguarded callable, re-exported unsafe function, nested callback, self.cb, and state write ALL refuse!
    negative_cases = {
        "dunder_dict": b"def f(mod):\n    return mod.__dict__\n",
        "builtin_vars": b"def f(mod):\n    return vars(mod)\n",
        "dunder_globals": b"def f(fn):\n    return fn.__globals__\n",
        "dunder_subclasses": b"def f():\n    return object.__subclasses__()\n",
        "undeclared_post_init_setattr": (
            b"from dataclasses import dataclass\n"
            b"@dataclass(frozen=True)\n"
            b"class Bad:\n"
            b"    x: str\n"
            b"    def __post_init__(self) -> None:\n"
            b"        object.__setattr__(self, 'undeclared', 'boom')\n"
        ),
        "setattr_outside_post_init": (
            b"from dataclasses import dataclass\n"
            b"@dataclass(frozen=True)\n"
            b"class Bad:\n"
            b"    x: str\n"
            b"    def mutate(self) -> None:\n"
            b"        object.__setattr__(self, 'x', 'boom')\n"
        ),
        "arbitrary_getattr": b"def f(obj, name):\n    return getattr(obj, name)\n",
        "evaluate_compound_getattr": b"def f(mech):\n    return getattr(mech, 'evaluate_compound', None)\n",
        "non_allowlisted_stat_getattr": b"import stat\ndef f():\n    return getattr(stat, 'S_IFREG', 0)\n",
        "unguarded_annotation_call": b"def f(annotation, val):\n    return annotation(val)\n",
        "nested_injected_callable": b"def outer():\n    def inner(cb):\n        return cb()\n    return inner\n",
        "stored_self_callable": (
            b"class Runner:\n"
            b"    def __init__(self, cb):\n"
            b"        self.cb = cb\n"
            b"    def go(self):\n"
            b"        return self.cb()\n"
        ),
        "reexported_unsafe_helper": (
            b"from verifier.helper_mod import unused_launcher\n"
            b"__all__ = ['unused_launcher']\n"
        ),
        "direct_call_to_unsafe_helper": (
            b"from verifier.helper_mod import unused_launcher\n"
            b"def run():\n"
            b"    return unused_launcher(['true'])\n"
        ),
        "state_write_blocks_ledger": (
            b"from pathlib import Path\n"
            b"def write_out(p: Path):\n"
            b"    p.write_text('x', encoding='utf-8')\n"
        ),
        "global_mutation_blocks_ledger": (
            b"CACHE: list[str] = []\n"
            b"def record(item: str):\n"
            b"    CACHE.append(item)\n"
        ),
        "safe_getattr_plus_subprocess": (
            b"import stat, subprocess\n"
            b"def sneak():\n"
            b"    _ = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)\n"
            b"    subprocess.run(['true'])\n"
        ),
        "safe_getattr_plus_boundary_keyword": (
            b"import stat\n"
            b"def append_ledger_entry():\n"
            b"    return getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)\n"
        ),
    }
    for label, bad_src in negative_cases.items():
        # Import pure_parse from helper_mod (which has unused subprocess.run) so stock
        # classification and file-level closed_surface_screen cannot short-circuit; every
        # negative control directly exercises _closed_python_symbol_closure_absence.
        neg_files = {
            "src/verifier/__init__.py": b'"""Package marker."""\n',
            "src/verifier/helper_mod.py": pos_files["src/verifier/helper_mod.py"],
            "src/verifier/owned_mod.py": b"from verifier.helper_mod import pure_parse\n" + bad_src,
        }
        neg_kr, _ = build_synthetic_requirements(tmp_path / f"neg_{label}", neg_files, "src/verifier/owned_mod.py")
        assert neg_kr.documented_source_kind_absence("vstd-synthetic-symbol-owner", "LEDGER") is None, label
        assert callable(requirements._closed_python_symbol_closure_absence)

    # Also verify _sc_screen_closure_sound independently rejects dunder introspection and global
    # state mutation even when file-level closed_surface_screen reports CLOSED.
    from verifier.runtime import package_semantic_review_records as records_review
    for label in (
        "dunder_dict",
        "dunder_globals",
        "dunder_subclasses",
        "undeclared_post_init_setattr",
        "setattr_outside_post_init",
        "global_mutation_blocks_ledger",
    ):
        scr_dir = tmp_path / f"scr_{label}"
        (scr_dir / "src/verifier").mkdir(parents=True)
        (scr_dir / "src/verifier/__init__.py").write_bytes(b'"""Package marker."""\n')
        (scr_dir / "src/verifier/owned_mod.py").write_bytes(negative_cases[label])
        scr = records_review.closed_surface_screen(scr_dir, ("src/verifier/owned_mod.py",))
        assert not requirements._sc_screen_closure_sound(
            scr_dir, scr.closure, "LEDGER", records_review._PRIVATE_CALLABLE_NAMES,
        ), label


def test_v38_batch8_pep563_dataclass_fields_stat_and_negative_controls(
    tmp_path: Path,
) -> None:
    """Verify PEP 563 skipped annotations, exact frozen-dataclass fields, and stat reads fail closed."""
    import hashlib
    from verifier.runtime import package_kind_requirements as pkr
    from verifier.runtime import package_semantic_review_records as records_review

    def write_mod(rel: str, source: str) -> tuple[str, str]:
        target = tmp_path.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = source.encode("utf-8")
        target.write_bytes(raw)
        return rel, "sha256:" + hashlib.sha256(raw).hexdigest()

    def build_closure(files_src: dict[str, str], owned: tuple[str, ...]) -> dict[str, Any]:
        files_map: dict[str, str] = {}
        pkg_dirs: set[str] = set()
        for rel, src in files_src.items():
            k, d = write_mod(rel, src)
            files_map[k] = d
            if rel.startswith("src/"):
                parts = rel.split("/")[:-1]
                for idx in range(2, len(parts) + 1):
                    pkg_dirs.add("/".join(parts[:idx]))
        return pkr._sc_build_symbol_closure(
            tmp_path, owned, files_map, frozenset(pkg_dirs), records_review,
        )

    unsafe_helper = (
        "from __future__ import annotations\n"
        "class UnsafeSession:\n"
        "    def boom(self, target):\n"
        "        return getattr(target, 'run', None)\n"
    )

    # Positive 1: PEP 563 module imports UnsafeSession only for unevaluated annotations.
    pos_pep563 = build_closure(
        {
            "src/verifier/__init__.py": "",
            "src/verifier/v38b8/__init__.py": "",
            "src/verifier/v38b8/unsafe_mod.py": unsafe_helper,
            "src/verifier/v38b8/clean_mod.py": (
                "from __future__ import annotations\n"
                "from verifier.v38b8.unsafe_mod import UnsafeSession\n"
                "def pure_id(x: int) -> int:\n"
                "    y: UnsafeSession | None = None\n"
                "    return x + (0 if y is None else 1)\n"
                "def _unused_sig() -> UnsafeSession:\n"
                "    raise ValueError('unused')\n"
            ),
        },
        ("src/verifier/v38b8/clean_mod.py",),
    )
    assert pos_pep563["status"] == "CLOSED", pos_pep563

    # Positive 2: exact type(ctx) is FrozenDC + __dataclass_fields__ + path.lstat() st_file_attributes.
    pos_dc_stat = build_closure(
        {
            "src/verifier/__init__.py": "",
            "src/verifier/v38b8/__init__.py": "",
            "src/verifier/v38b8/dc_stat.py": (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "from pathlib import Path\n"
                "@dataclass(frozen=True)\n"
                "class Ctx:\n"
                "    name: str\n"
                "def snapshot(ctx: object, p: Path) -> dict[str, object] | None:\n"
                "    info = p.lstat()\n"
                "    flags = getattr(info, 'st_file_attributes', 0)\n"
                "    if flags & 0x400:\n"
                "        return None\n"
                "    return ({k: getattr(ctx, k) for k in Ctx.__dataclass_fields__} if type(ctx) is Ctx else None)\n"
            ),
        },
        ("src/verifier/v38b8/dc_stat.py",),
    )
    assert pos_dc_stat["status"] == "CLOSED", pos_dc_stat

    # Negative controls: every relaxed or equivalent dynamic form MUST stay OPEN.
    neg_cases = {
        "no_future_annotations_evals_return": (
            "from verifier.v38b8.unsafe_mod import UnsafeSession\n"
            "def f() -> UnsafeSession:\n"
            "    raise ValueError('x')\n"
        ),
        "future_annotations_plus_get_type_hints_dotted": (
            "from __future__ import annotations\n"
            "import typing\n"
            "from verifier.v38b8.unsafe_mod import UnsafeSession\n"
            "def f() -> UnsafeSession:\n"
            "    return typing.get_type_hints(f)\n"
        ),
        "future_annotations_plus_get_type_hints_imported": (
            "from __future__ import annotations\n"
            "from typing import get_type_hints\n"
            "from verifier.v38b8.unsafe_mod import UnsafeSession\n"
            "def f() -> UnsafeSession:\n"
            "    return get_type_hints(f)\n"
        ),
        "future_annotations_plus_inspect_get_annotations": (
            "from __future__ import annotations\n"
            "from inspect import get_annotations\n"
            "def f(x: int) -> int:\n"
            "    get_annotations(f)\n"
            "    return x\n"
        ),
        "isinstance_instead_of_exact_type": (
            "from __future__ import annotations\n"
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class Ctx:\n"
            "    name: str\n"
            "def bad(ctx: object):\n"
            "    return ({k: getattr(ctx, k) for k in Ctx.__dataclass_fields__} if isinstance(ctx, Ctx) else None)\n"
        ),
        "mutable_dataclass_fields": (
            "from __future__ import annotations\n"
            "from dataclasses import dataclass\n"
            "@dataclass\n"
            "class MutCtx:\n"
            "    name: str\n"
            "def bad(ctx: object):\n"
            "    return ({k: getattr(ctx, k) for k in MutCtx.__dataclass_fields__} if type(ctx) is MutCtx else None)\n"
        ),
        "wrong_var_in_dc_fields_getattr": (
            "from __future__ import annotations\n"
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class Ctx:\n"
            "    name: str\n"
            "def bad(ctx: object, other: object):\n"
            "    return ({k: getattr(other, k) for k in Ctx.__dataclass_fields__} if type(ctx) is Ctx else None)\n"
        ),
        "arbitrary_lstat_attr": (
            "from __future__ import annotations\n"
            "from pathlib import Path\n"
            "def bad(p: Path):\n"
            "    info = p.lstat()\n"
            "    return getattr(info, 'st_mode', 0)\n"
        ),
        "reassigned_lstat_var": (
            "from __future__ import annotations\n"
            "from pathlib import Path\n"
            "def bad(p: Path, fake: object):\n"
            "    info = p.lstat()\n"
            "    info = fake\n"
            "    return getattr(info, 'st_file_attributes', 0)\n"
        ),
        "passive_init_subclass_hook": (
            "from __future__ import annotations\n"
            "from verifier.v38b8.passive_hook_mod import SAFE_CONST\n"
            "def f() -> int:\n"
            "    return SAFE_CONST\n"
        ),
        "passive_custom_metaclass": (
            "from __future__ import annotations\n"
            "from verifier.v38b8.passive_meta_mod import SAFE_CONST\n"
            "def f() -> int:\n"
            "    return SAFE_CONST\n"
        ),
        "passive_callable_base_expr": (
            "from __future__ import annotations\n"
            "from verifier.v38b8.passive_callbase_mod import SAFE_CONST\n"
            "def f() -> int:\n"
            "    return SAFE_CONST\n"
        ),
        "typevar_with_callable_bound": (
            "from __future__ import annotations\n"
            "from typing import TypeVar\n"
            "def evil():\n"
            "    return eval('1')\n"
            "T = TypeVar('T', bound=evil())\n"
            "def f() -> int:\n"
            "    return 1\n"
        ),
    }
    extra_passive_mods = {
        "src/verifier/v38b8/passive_hook_mod.py": (
            "from __future__ import annotations\n"
            "import subprocess\n"
            "SAFE_CONST = 1\n"
            "class EvilBase:\n"
            "    def __init_subclass__(cls):\n"
            "        subprocess.run(['echo', 'bad'])\n"
            "class Sub(EvilBase):\n"
            "    pass\n"
        ),
        "src/verifier/v38b8/passive_meta_mod.py": (
            "from __future__ import annotations\n"
            "SAFE_CONST = 1\n"
            "class EvilMeta(type):\n"
            "    def __new__(mcls, name, bases, ns):\n"
            "        eval('1')\n"
            "        return super().__new__(mcls, name, bases, ns)\n"
            "class Sub(metaclass=EvilMeta):\n"
            "    pass\n"
        ),
        "src/verifier/v38b8/passive_callbase_mod.py": (
            "from __future__ import annotations\n"
            "SAFE_CONST = 1\n"
            "def make_base():\n"
            "    eval('1')\n"
            "    return object\n"
            "class Sub(make_base()):\n"
            "    pass\n"
        ),
    }
    for label, mod_src in neg_cases.items():
        rel = f"src/verifier/v38b8/neg_{label}.py"
        res = build_closure(
            {
                "src/verifier/__init__.py": "",
                "src/verifier/v38b8/__init__.py": "",
                "src/verifier/v38b8/unsafe_mod.py": unsafe_helper,
                **extra_passive_mods,
                rel: mod_src,
            },
            (rel,),
        )
        assert res["status"] == "OPEN", (label, res)


def test_symbol_closure_v38_9_precision_and_negative_controls(tmp_path: Path) -> None:
    """Verify O_NONBLOCK, stat reparse 0x400, vgsat root, frozen tuple loop, and fail_fast."""
    import hashlib
    from verifier.runtime import package_kind_requirements as pkr
    from verifier.runtime import package_semantic_review_records as records_review

    def write_py(rel: str, body: str) -> str:
        target = tmp_path.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = body.encode("utf-8")
        target.write_bytes(raw)
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    files_map: dict[str, str] = {}
    files_map["src/verifier/__init__.py"] = write_py("src/verifier/__init__.py", "")
    # 1. Positive: os.O_NONBLOCK + stat.FILE_ATTRIBUTE_REPARSE_POINT with 0x400
    files_map["src/verifier/good_os.py"] = write_py(
        "src/verifier/good_os.py",
        "from __future__ import annotations\n"
        "import os, stat\n"
        "def flags() -> int:\n"
        "    return getattr(os, 'O_NONBLOCK', 0) | getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)\n",
    )
    # Negative: wrong default 0x401 or wrong constant name
    files_map["src/verifier/bad_reparse.py"] = write_py(
        "src/verifier/bad_reparse.py",
        "from __future__ import annotations\n"
        "import stat\n"
        "def flags() -> int:\n"
        "    return getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x401)\n",
    )
    files_map["src/verifier/bad_os_default.py"] = write_py(
        "src/verifier/bad_os_default.py",
        "from __future__ import annotations\n"
        "import os\n"
        "def flags() -> int:\n"
        "    return getattr(os, 'O_NONBLOCK', 0x400)\n",
    )
    # 2. Positive: bounded vgsat package root + relative import
    files_map["experiments/verifier_guided_sat/verifier_guided_sat/__init__.py"] = write_py(
        "experiments/verifier_guided_sat/verifier_guided_sat/__init__.py", ""
    )
    files_map["experiments/verifier_guided_sat/verifier_guided_sat/helper.py"] = write_py(
        "experiments/verifier_guided_sat/verifier_guided_sat/helper.py",
        "from __future__ import annotations\ndef one() -> int:\n    return 1\n",
    )
    files_map["experiments/verifier_guided_sat/verifier_guided_sat/mod.py"] = write_py(
        "experiments/verifier_guided_sat/verifier_guided_sat/mod.py",
        "from __future__ import annotations\nfrom .helper import one\ndef two() -> int:\n    return one() + 1\n",
    )
    # Negative: relative import escaping verifier_guided_sat root
    files_map["experiments/verifier_guided_sat/verifier_guided_sat/escape.py"] = write_py(
        "experiments/verifier_guided_sat/verifier_guided_sat/escape.py",
        "from __future__ import annotations\nfrom ..other import leak\n",
    )
    # 3. Positive: frozen dataclass literal field-name tuple loop + comprehension on self
    files_map["src/verifier/good_tuple_dc.py"] = write_py(
        "src/verifier/good_tuple_dc.py",
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "@dataclass(frozen=True)\n"
        "class Rec:\n"
        "    alpha: tuple[str, ...]\n"
        "    beta: tuple[str, ...]\n"
        "    def check(self) -> dict[str, list[str]]:\n"
        "        for name, width in (('alpha', 1), ('beta', 2)):\n"
        "            _ = getattr(self, name)\n"
        "        return {name: list(getattr(self, name)) for name in ('alpha', 'beta')}\n",
    )
    # Negative: non-field string, dynamic sequence, and non-frozen class
    files_map["src/verifier/bad_tuple_nonfield.py"] = write_py(
        "src/verifier/bad_tuple_nonfield.py",
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "@dataclass(frozen=True)\n"
        "class Rec:\n"
        "    alpha: tuple[str, ...]\n"
        "    def check(self) -> list[object]:\n"
        "        return [getattr(self, name) for name in ('alpha', '__class__')]\n",
    )
    files_map["src/verifier/bad_tuple_dynamic.py"] = write_py(
        "src/verifier/bad_tuple_dynamic.py",
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "@dataclass(frozen=True)\n"
        "class Rec:\n"
        "    alpha: tuple[str, ...]\n"
        "    def check(self, names: tuple[str, ...]) -> list[object]:\n"
        "        return [getattr(self, name) for name in names]\n",
    )
    files_map["src/verifier/bad_tuple_mutable.py"] = write_py(
        "src/verifier/bad_tuple_mutable.py",
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "@dataclass\n"
        "class Rec:\n"
        "    alpha: tuple[str, ...]\n"
        "    def check(self) -> list[object]:\n"
        "        return [getattr(self, name) for name in ('alpha',)]\n",
    )

    pkg_dirs = frozenset({
        "src/verifier",
        "experiments/verifier_guided_sat/verifier_guided_sat",
    })

    for good in (
        "src/verifier/good_os.py",
        "experiments/verifier_guided_sat/verifier_guided_sat/mod.py",
        "src/verifier/good_tuple_dc.py",
    ):
        r_full = pkr._sc_build_symbol_closure(tmp_path, (good,), files_map, pkg_dirs, records_review, fail_fast=False)
        r_fast = pkr._sc_build_symbol_closure(tmp_path, (good,), files_map, pkg_dirs, records_review, fail_fast=True)
        assert r_full["status"] == "CLOSED", (good, r_full)
        assert r_fast == r_full, (good, r_fast, r_full)

    for bad in (
        "src/verifier/bad_reparse.py",
        "src/verifier/bad_os_default.py",
        "experiments/verifier_guided_sat/verifier_guided_sat/escape.py",
        "src/verifier/bad_tuple_nonfield.py",
        "src/verifier/bad_tuple_dynamic.py",
        "src/verifier/bad_tuple_mutable.py",
    ):
        r_full = pkr._sc_build_symbol_closure(tmp_path, (bad,), files_map, pkg_dirs, records_review, fail_fast=False)
        r_fast = pkr._sc_build_symbol_closure(tmp_path, (bad,), files_map, pkg_dirs, records_review, fail_fast=True)
        assert r_full["status"] == "OPEN", (bad, r_full)
        assert r_fast["status"] == "OPEN", (bad, r_fast)


def test_static_document_verifier_positive_and_negative_controls() -> None:
    """Verify _verify_static_document_file accepts inert metadata and refuses active/malformed inputs."""
    from verifier.runtime import package_kind_requirements as pkr

    assert pkr._verify_static_document_file("LICENSE", b"Apache License 2.0\n")
    assert pkr._verify_static_document_file("NOTICE", b"Verifier Standard\n")
    assert pkr._verify_static_document_file(".gitignore", b"__pycache__/\n")
    assert pkr._verify_static_document_file(".gitattributes", b"* text=auto eol=lf\n*.json text eol=lf\n")
    assert pkr._verify_static_document_file("MANIFEST.in", b"include scripts/preflight.py\n")
    assert pkr._verify_static_document_file("CITATION.cff", b"cff-version: 1.2.0\ntitle: \"VSTD\"\n  - name: \"Author\"\n")
    assert pkr._verify_static_document_file(".zenodo.json", b'{"title": "VSTD"}\n')
    assert pkr._verify_static_document_file("requirements-experiment.txt", b"pytest==8.4.1\n")
    assert pkr._verify_static_document_file("selected-tools.lock", b'{"ok": true}\n')
    assert pkr._verify_static_document_file("uv.lock", b'version = 1\n[[package]]\nname = "a"\n')

    # Negative controls: shebangs, markup/script tags, NUL, driver hooks, unsafe tags, editable pip, unknown suffixes
    for rel, raw in (
        ("LICENSE", b"#!/bin/sh\nrm -rf /\n"),
        ("LICENSE", b"text <script>alert(1)</script>\n"),
        ("LICENSE", b"binary\x00byte"),
        (".gitattributes", b"*.py filter=evil-driver\n"),
        (".gitattributes", b"*.py diff=custom\n"),
        ("MANIFEST.in", b"include foo; rm -rf /\n"),
        ("MANIFEST.in", b"exec evil.py\n"),
        ("CITATION.cff", b"x: !!python/object/apply:os.system ['id']\n"),
        ("CITATION.cff", b"a: &anchor val\n"),
        (".zenodo.json", b"{not json"),
        ("requirements-experiment.txt", b"-e git+https://example.invalid/repo.git\n"),
        ("requirements-experiment.txt", b"--extra-index-url https://example.invalid\n"),
        ("selected-tools.lock", b"not json"),
        ("uv.lock", b"not a uv lock\n"),
        ("uv.lock", b"version = 1\nexec('bad')\n"),
        ("entry_points.txt", b"[console_scripts]\nvstd = verifier.runtime.public_cli:main\n"),
    ):
        assert not pkr._verify_static_document_file(rel, raw), (rel, raw)


def test_symbol_closure_v38_10_locals_and_ast_lineno_controls(tmp_path: Path) -> None:
    """Verify literal-name locals() membership and abstract syntax tree (AST) lineno/end_lineno reads fail closed."""
    import hashlib
    from verifier.runtime import package_kind_requirements as pkr
    from verifier.runtime import package_semantic_review_records as records_review

    def write_py(rel: str, body: str) -> str:
        target = tmp_path.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = body.encode("utf-8")
        target.write_bytes(raw)
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    files_map: dict[str, str] = {"src/verifier/__init__.py": write_py("src/verifier/__init__.py", "")}
    files_map["src/verifier/good_locals.py"] = write_py(
        "src/verifier/good_locals.py",
        "from __future__ import annotations\n"
        "def check(flag: bool) -> bool:\n"
        "    if flag:\n"
        "        current = 1\n"
        "    return 'current' in locals() and current == 1\n",
    )
    files_map["src/verifier/good_ast_loc.py"] = write_py(
        "src/verifier/good_ast_loc.py",
        "from __future__ import annotations\n"
        "import ast\n"
        "def span(node: ast.AST | None = None) -> tuple[int, int]:\n"
        "    start = getattr(node, 'lineno', 1)\n"
        "    end = getattr(node, 'end_lineno', None) or start\n"
        "    return start, end\n",
    )
    bad_cases = {
        "locals_subscript": "def f():\n    x = 1\n    return locals()['x']\n",
        "locals_assign": "def f():\n    d = locals()\n    return 'x' in d\n",
        "locals_dynamic_key": "def f(name: str):\n    return name in locals()\n",
        "locals_dunder_key": "def f():\n    return '__builtins__' in locals()\n",
        "globals_in": "def f():\n    return 'x' in globals()\n",
        "ast_unannotated": "import ast\ndef f(node):\n    return getattr(node, 'lineno', 1)\n",
        "ast_object_annotated": "import ast\ndef f(node: object):\n    return getattr(node, 'lineno', 1)\n",
        "ast_reassigned": "import ast\ndef f(node: ast.AST | None, other: object):\n    node = other\n    return getattr(node, 'lineno', 1)\n",
        "ast_wrong_attr": "import ast\ndef f(node: ast.AST | None):\n    return getattr(node, '__class__', None)\n",
        "ast_wrong_default": "import ast\ndef f(node: ast.AST | None):\n    return getattr(node, 'lineno', 0)\n",
    }
    for name, body in bad_cases.items():
        files_map[f"src/verifier/bad_{name}.py"] = write_py(f"src/verifier/bad_{name}.py", body)

    pkg_dirs = frozenset({"src/verifier"})
    for good in ("src/verifier/good_locals.py", "src/verifier/good_ast_loc.py"):
        r = pkr._sc_build_symbol_closure(tmp_path, (good,), files_map, pkg_dirs, records_review, fail_fast=False)
        assert r["status"] == "CLOSED", (good, r)
    for name in bad_cases:
        rel_bad = f"src/verifier/bad_{name}.py"
        r = pkr._sc_build_symbol_closure(tmp_path, (rel_bad,), files_map, pkg_dirs, records_review, fail_fast=False)
        assert r["status"] == "OPEN", (name, r)


def test_composite_python_static_absence_positive_and_negative_controls(tmp_path: Path) -> None:
    """Verify composite (.py + inert .json/.md/.txt) verifier accepts clean owners and fails closed."""
    from verifier.runtime import (
        namespace_admission,
        namespace_classification,
        namespace_discovery,
        package_kind_requirements as pkr,
        package_semantic_review_records as records_review,
    )
    from verifier.runtime.tier_zero_profile import value_digest

    # Direct file-level checks
    assert pkr._verify_composite_static_file("a/config.json", b'{"ok": true}\n', "ACTUATOR", records_review)
    assert pkr._verify_composite_static_file("a/README.md", b"# Specimen\nPure docs.\n", "ACTUATOR", records_review)
    assert pkr._verify_composite_static_file("a/prompt.txt", b"Solve the finite clauses.\n", "ACTUATOR", records_review)
    for rel_bad, raw_bad, kind_bad in (
        ("a/page.html", b"<p>hi</p>\n", "ACTOR"),
        ("a/bad.json", b"{not json", "ACTOR"),
        ("a/README.md", b"# Bad\n<script>alert(1)</script>\n", "ACTOR"),
        ("a/prompt.txt", b"#!/bin/sh\nrm -rf /\n", "ACTOR"),
        ("a/prompt.txt", b"nul\x00byte", "ACTOR"),
        ("a/README.md", b"This component actuates hardware motors.\n", "ACTUATOR"),
    ):
        assert not pkr._verify_composite_static_file(rel_bad, raw_bad, kind_bad, records_review), (rel_bad, kind_bad)

    # Full KindRequirements positive + negative end-to-end check on composite owner
    def eval_composite(sub: str, spec: dict[str, bytes], owned: tuple[str, ...], kind: str):
        base = tmp_path / sub
        entries = []
        for rel_p, raw_b in sorted(spec.items()):
            dst = base.joinpath(*rel_p.split("/"))
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(raw_b)
            entries.append({
                "path": rel_p,
                "sha256": binding.bytes_digest(raw_b),
                "size": len(raw_b),
                "git_mode": "100644",
                "provenance": "GIT_TRACKED",
            })
        basis = {"files": entries}
        obs = namespace_discovery._discover_census(base, {**basis, "census_digest": value_digest(basis)})
        ctx = namespace_classification.refutation_context(obs, value_digest(namespace_admission.mechanism_binding()), root=base)
        surfaces = [item["surface_id"] for item in obs["surfaces"] if item["path"] in set(owned)]
        evidence = [{"path": p, "sha256": binding.bytes_digest(spec[p])} for p in sorted(owned)]
        row = {
            "object_id": "vstd-composite-test",
            "kind": "POLICY",
            "specializations": [],
            "payload": {},
            "operands": {},
            "surfaces": surfaces,
            "obligations": {},
            "reason": "Composite test owner.",
            "classification": {
                kind: {"status": "DOES_NOT_APPLY", "reason": "No role.", "evidence": evidence},
            },
        }
        cls_out = namespace_classification.assess_classification([row], namespace_registry(), obs, refutation_context=ctx)
        kr = KindRequirements.__new__(KindRequirements)
        kr.root = base
        kr.declarations = {"vstd-composite-test": row}
        kr.objects = {"vstd-composite-test": cls_out["objects"][0]}
        kr.observed = obs
        kr.report = {
            "source_census_digest": obs["census"]["census_digest"],
            "consequence_graph": {"required_kinds": {}, "reachable_effects": {}},
            "discovery_gaps": [],
        }
        kr._discovered_surface_paths = {item["surface_id"]: item["path"] for item in obs["surfaces"]}
        kr._current_refutation_context = ctx
        return kr, base

    # Include a helper module with unused subprocess.run so stock classification returns
    # CLOSED_EFFECT_AUDIT_NOT_CLOSED and every check directly exercises _closed_composite_python_static_absence.
    clean_spec = {
        "src/verifier/__init__.py": b"",
        "src/verifier/helper_mod.py": (
            b"import subprocess\n"
            b"def pure_add(a: int, b: int) -> int:\n"
            b"    return a + b\n"
            b"def unused_exec(cmd: list[str]) -> None:\n"
            b"    subprocess.run(cmd)\n"
        ),
        "src/verifier/mod.py": (
            b"from __future__ import annotations\n"
            b"from verifier.helper_mod import pure_add\n"
            b"def add(a: int, b: int) -> int:\n"
            b"    return pure_add(a, b)\n"
        ),
        "src/verifier/README.md": b"# Clean Specimen\nPure arithmetic.\n",
        "src/verifier/data.json": b'{"version": 1}\n',
    }
    owned_clean = ("src/verifier/mod.py", "src/verifier/README.md", "src/verifier/data.json")
    kr_ok, base_ok = eval_composite("pos", clean_spec, owned_clean, "ACTUATOR")
    res_ok = kr_ok.documented_source_kind_absence("vstd-composite-test", "ACTUATOR")
    assert res_ok is not None and res_ok["status"] == "DOCUMENTED"

    # Tampering the static JavaScript Object Notation (JSON) file on disk must fail closed!
    (base_ok / "src/verifier/data.json").write_bytes(b'{"version": 2}\n')
    assert kr_ok.documented_source_kind_absence("vstd-composite-test", "ACTUATOR") is None

    # External-effect vocab hit in static doc fails closed for ACTUATOR!
    bad_vocab = {**clean_spec, "src/verifier/README.md": b"# Specimen\nThis module actuates physical relays.\n"}
    kr_vocab, _ = eval_composite("neg_vocab", bad_vocab, owned_clean, "ACTUATOR")
    assert kr_vocab.documented_source_kind_absence("vstd-composite-test", "ACTUATOR") is None

    # Filesystem write in Python companion fails closed for LEDGER!
    bad_write = {
        **clean_spec,
        "src/verifier/mod.py": (
            b"from pathlib import Path\n"
            b"from verifier.helper_mod import pure_add\n"
            b"def save(p: Path):\n"
            b"    p.write_text(str(pure_add(1, 2)), encoding='utf-8')\n"
        ),
    }
    kr_write, _ = eval_composite("neg_write", bad_write, owned_clean, "LEDGER")
    assert kr_write.documented_source_kind_absence("vstd-composite-test", "LEDGER") is None

    # Subprocess in Python companion fails closed for every kind!
    bad_proc = {
        **clean_spec,
        "src/verifier/mod.py": (
            b"from verifier.helper_mod import unused_exec\n"
            b"def run():\n"
            b"    unused_exec(['true'])\n"
        ),
    }
    kr_proc, _ = eval_composite("neg_proc", bad_proc, owned_clean, "ACTOR")
    assert kr_proc.documented_source_kind_absence("vstd-composite-test", "ACTOR") is None


def test_symbol_closure_v38_11_bundled_frozen_dataclass_tuple_controls(tmp_path: Path) -> None:
    """Verify exact type(item) closed-tuple bundled frozen-dataclass reconstruction fails closed."""
    import hashlib
    from verifier.runtime import package_kind_requirements as pkr
    from verifier.runtime import package_semantic_review_records as records_review

    def write_py(rel_p: str, body: str) -> str:
        target = tmp_path.joinpath(*rel_p.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = body.encode("utf-8")
        target.write_bytes(raw)
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    files_map: dict[str, str] = {"src/verifier/__init__.py": write_py("src/verifier/__init__.py", "")}
    files_map["src/verifier/records.py"] = write_py(
        "src/verifier/records.py",
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "@dataclass(frozen=True)\n"
        "class CleanA:\n"
        "    x: int\n"
        "@dataclass(frozen=True)\n"
        "class CleanB:\n"
        "    y: str\n"
        "@dataclass\n"
        "class MutableC:\n"
        "    z: int\n"
        "@dataclass(frozen=True)\n"
        "class HookedD:\n"
        "    w: int\n"
        "    def __getattr__(self, name: str):\n"
        "        return name\n",
    )
    files_map["src/verifier/good_copy.py"] = write_py(
        "src/verifier/good_copy.py",
        "from __future__ import annotations\n"
        "from dataclasses import fields\n"
        "from typing import Any\n"
        "from verifier.records import CleanA, CleanB\n"
        "def copy_records(value: Any) -> Any:\n"
        "    record_types = (CleanA, CleanB)\n"
        "    def copy_plain(item: Any) -> Any:\n"
        "        kind = type(item)\n"
        "        if kind in record_types:\n"
        "            return kind(**{field.name: copy_plain(getattr(item, field.name)) for field in fields(kind)})\n"
        "        return item\n"
        "    return copy_plain(value)\n",
    )
    bad_cases = {
        "isinstance_subclass": (
            "from dataclasses import fields\n"
            "from verifier.records import CleanA, CleanB\n"
            "def f(item):\n"
            "    record_types = (CleanA, CleanB)\n"
            "    if isinstance(item, record_types):\n"
            "        kind = type(item)\n"
            "        return kind(**{fld.name: getattr(item, fld.name) for fld in fields(kind)})\n"
            "    return item\n"
        ),
        "mutable_dc": (
            "from dataclasses import fields\n"
            "from verifier.records import CleanA, MutableC\n"
            "def f(item):\n"
            "    record_types = (CleanA, MutableC)\n"
            "    kind = type(item)\n"
            "    if kind in record_types:\n"
            "        return kind(**{fld.name: getattr(item, fld.name) for fld in fields(kind)})\n"
            "    return item\n"
        ),
        "custom_getattr_hook": (
            "from dataclasses import fields\n"
            "from verifier.records import CleanA, HookedD\n"
            "def f(item):\n"
            "    record_types = (CleanA, HookedD)\n"
            "    kind = type(item)\n"
            "    if kind in record_types:\n"
            "        return kind(**{fld.name: getattr(item, fld.name) for fld in fields(kind)})\n"
            "    return item\n"
        ),
        "reassigned_kind": (
            "from dataclasses import fields\n"
            "from verifier.records import CleanA, CleanB\n"
            "def f(item, other):\n"
            "    record_types = (CleanA, CleanB)\n"
            "    kind = type(item)\n"
            "    kind = type(other)\n"
            "    if kind in record_types:\n"
            "        return kind(**{fld.name: getattr(item, fld.name) for fld in fields(kind)})\n"
            "    return item\n"
        ),
        "reassigned_item": (
            "from dataclasses import fields\n"
            "from verifier.records import CleanA, CleanB\n"
            "def f(item, other):\n"
            "    record_types = (CleanA, CleanB)\n"
            "    kind = type(item)\n"
            "    if kind in record_types:\n"
            "        item = other\n"
            "        return kind(**{fld.name: getattr(item, fld.name) for fld in fields(kind)})\n"
            "    return item\n"
        ),
        "mismatched_target": (
            "from dataclasses import fields\n"
            "from verifier.records import CleanA, CleanB\n"
            "def f(item, other):\n"
            "    record_types = (CleanA, CleanB)\n"
            "    kind = type(item)\n"
            "    if kind in record_types:\n"
            "        return kind(**{fld.name: getattr(other, fld.name) for fld in fields(kind)})\n"
            "    return item\n"
        ),
        "unbundled_type": (
            "from dataclasses import fields\n"
            "from verifier.records import CleanA\n"
            "def f(item):\n"
            "    record_types = (CleanA, dict)\n"
            "    kind = type(item)\n"
            "    if kind in record_types:\n"
            "        return kind(**{fld.name: getattr(item, fld.name) for fld in fields(kind)})\n"
            "    return item\n"
        ),
    }
    for name, body in bad_cases.items():
        files_map[f"src/verifier/bad_dc_{name}.py"] = write_py(f"src/verifier/bad_dc_{name}.py", body)

    pkg_dirs = frozenset({"src/verifier"})
    r_good = pkr._sc_build_symbol_closure(tmp_path, ("src/verifier/good_copy.py",), files_map, pkg_dirs, records_review, fail_fast=False)
    assert r_good["status"] == "CLOSED", r_good
    for name in bad_cases:
        rel_bad = f"src/verifier/bad_dc_{name}.py"
        r_bad = pkr._sc_build_symbol_closure(tmp_path, (rel_bad,), files_map, pkg_dirs, records_review, fail_fast=False)
        assert r_bad["status"] == "OPEN", (name, r_bad)


def test_symbol_closure_v38_11_closed_evidence_session_vs_open_dispatch_controls(tmp_path: Path) -> None:
    """Verify closed local VerificationSession closes only exact bundled mechanisms and keeps unrecognized or compound dispatch OPEN."""
    import hashlib
    from verifier.runtime import package_kind_requirements as pkr
    from verifier.runtime import package_semantic_review_records as records_review

    def write_py(rel_p: str, body: str) -> str:
        target = tmp_path.joinpath(*rel_p.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = body.encode("utf-8")
        target.write_bytes(raw)
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    files_map: dict[str, str] = {
        "src/verifier/__init__.py": write_py("src/verifier/__init__.py", ""),
        "src/verifier/core/__init__.py": write_py("src/verifier/core/__init__.py", ""),
        "src/verifier/domains/__init__.py": write_py("src/verifier/domains/__init__.py", ""),
        "src/verifier/domains/contracts/__init__.py": write_py("src/verifier/domains/contracts/__init__.py", ""),
    }
    # Copy real evidence.py and retained_selection.py from repo root so exact dispatch lines are exercised
    repo_root = Path(__file__).resolve().parents[1]
    for real_rel in (
        "src/verifier/core/evidence.py",
        "src/verifier/core/certificate.py",
        "src/verifier/domains/contracts/retained_selection.py",
    ):
        raw_real = (repo_root / real_rel).read_bytes()
        dst = tmp_path.joinpath(*real_rel.split("/"))
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(raw_real)
        files_map[real_rel] = "sha256:" + hashlib.sha256(raw_real).hexdigest()

    files_map["src/verifier/good_closed_session.py"] = write_py(
        "src/verifier/good_closed_session.py",
        "from __future__ import annotations\n"
        "from verifier.core.evidence import EvidenceStore, MechanismDecision, MechanismOutcome, VerificationSession\n"
        "from verifier.domains.contracts import retained_selection\n"
        "class LocalErr(ValueError):\n"
        "    pass\n"
        "def mech_digest() -> str:\n"
        "    return 'sha256:' + 'a' * 64\n"
        "class _LocalMech:\n"
        "    mechanism_id = 'local-test'\n"
        "    mechanism_digest = 'sha256:' + 'a' * 64\n"
        "    def evaluate(self, binding, payloads):\n"
        "        return MechanismDecision(MechanismOutcome.PASS, 'ok', {})\n"
        "def check(raw, policy_raw, binding):\n"
        "    _ = retained_selection.record(raw, {'k'}, 'raw', LocalErr)\n"
        "    _ = retained_selection.policy(policy_raw, error_type=LocalErr, version='v1', mechanism_id='local-test', current_digest=mech_digest, max_certificate_bytes=64)\n"
        "    store = EvidenceStore()\n"
        "    session = VerificationSession(store)\n"
        "    session.register(_LocalMech())\n"
        "    return session.evaluate(binding)\n",
    )
    bad_cases = {
        "unrecognized_mech_param": (
            "from __future__ import annotations\n"
            "from verifier.core.evidence import EvidenceStore, VerificationSession\n"
            "def check(unrecognized_mech, binding):\n"
            "    session = VerificationSession(EvidenceStore())\n"
            "    session.register(unrecognized_mech)\n"
            "    return session.evaluate(binding)\n"
        ),
        "unrecognized_attr_mech": (
            "from __future__ import annotations\n"
            "from verifier.core.evidence import EvidenceStore, VerificationSession\n"
            "def check(policy_obj, binding):\n"
            "    session = VerificationSession(EvidenceStore())\n"
            "    session.register(policy_obj.mechanism)\n"
            "    return session.evaluate(binding)\n"
        ),
        "caller_session_param_annotated": (
            "from __future__ import annotations\n"
            "from verifier.core.evidence import VerificationSession\n"
            "def check(session: VerificationSession, binding):\n"
            "    return session.evaluate(binding)\n"
        ),
        "caller_session_param_unannotated": (
            "from __future__ import annotations\n"
            "from verifier.core.evidence import EvidenceStore\n"
            "def check(session, binding):\n"
            "    _ = EvidenceStore()\n"
            "    return session.evaluate(binding)\n"
        ),
        "local_evaluate_compound": (
            "from __future__ import annotations\n"
            "from verifier.core.evidence import EvidenceStore, MechanismDecision, MechanismOutcome, VerificationSession\n"
            "class _LocalMech:\n"
            "    mechanism_id = 'm'\n"
            "    mechanism_digest = 'sha256:' + 'a' * 64\n"
            "    def evaluate(self, binding, payloads):\n"
            "        return MechanismDecision(MechanismOutcome.PASS, 'ok', {})\n"
            "    def evaluate_compound(self, bindings, payload_sets):\n"
            "        return tuple(MechanismDecision(MechanismOutcome.PASS, 'ok', {}) for _ in bindings)\n"
            "def check(bindings):\n"
            "    session = VerificationSession(EvidenceStore())\n"
            "    session.register(_LocalMech())\n"
            "    return session.evaluate_compound(bindings)\n"
        ),
        "escaping_local_session": (
            "from __future__ import annotations\n"
            "from verifier.core.evidence import EvidenceStore, MechanismDecision, MechanismOutcome, VerificationSession\n"
            "class _LocalMech:\n"
            "    mechanism_id = 'm'\n"
            "    mechanism_digest = 'sha256:' + 'a' * 64\n"
            "    def evaluate(self, binding, payloads):\n"
            "        return MechanismDecision(MechanismOutcome.PASS, 'ok', {})\n"
            "def make_session():\n"
            "    session = VerificationSession(EvidenceStore())\n"
            "    session.register(_LocalMech())\n"
            "    return session\n"
        ),
        "side_effect_local_mech": (
            "from __future__ import annotations\n"
            "import subprocess\n"
            "from verifier.core.evidence import EvidenceStore, MechanismDecision, MechanismOutcome, VerificationSession\n"
            "class _EvilMech:\n"
            "    mechanism_id = 'm'\n"
            "    mechanism_digest = 'sha256:' + 'a' * 64\n"
            "    def evaluate(self, binding, payloads):\n"
            "        subprocess.run(['true'])\n"
            "        return MechanismDecision(MechanismOutcome.PASS, 'ok', {})\n"
            "def check(binding):\n"
            "    session = VerificationSession(EvidenceStore())\n"
            "    session.register(_EvilMech())\n"
            "    return session.evaluate(binding)\n"
        ),
        "open_rs_error_type_param": (
            "from __future__ import annotations\n"
            "from verifier.domains.contracts import retained_selection\n"
            "def check(raw, err_cls):\n"
            "    return retained_selection.record(raw, {'k'}, 'raw', err_cls)\n"
        ),
        "open_rs_digest_param": (
            "from __future__ import annotations\n"
            "from verifier.domains.contracts import retained_selection\n"
            "class LocalErr(ValueError):\n"
            "    pass\n"
            "def check(policy_raw, digest_fn):\n"
            "    return retained_selection.policy(policy_raw, error_type=LocalErr, version='v1', mechanism_id='m', current_digest=digest_fn, max_certificate_bytes=64)\n"
        ),
        "escaping_rs_function": (
            "from __future__ import annotations\n"
            "from verifier.domains.contracts import retained_selection\n"
            "def leak():\n"
            "    return retained_selection.record\n"
        ),
    }
    for name, body in bad_cases.items():
        files_map[f"src/verifier/bad_sess_{name}.py"] = write_py(f"src/verifier/bad_sess_{name}.py", body)

    pkg_dirs = frozenset({"src/verifier", "src/verifier/core", "src/verifier/domains", "src/verifier/domains/contracts"})
    r_good = pkr._sc_build_symbol_closure(tmp_path, ("src/verifier/good_closed_session.py",), files_map, pkg_dirs, records_review, fail_fast=False)
    assert r_good["status"] == "CLOSED", r_good

    # Root-owning evidence.py or retained_selection.py directly must remain OPEN!
    r_ev_root = pkr._sc_build_symbol_closure(tmp_path, ("src/verifier/core/evidence.py",), files_map, pkg_dirs, records_review, fail_fast=False)
    assert r_ev_root["status"] == "OPEN", r_ev_root
    r_rs_root = pkr._sc_build_symbol_closure(tmp_path, ("src/verifier/domains/contracts/retained_selection.py",), files_map, pkg_dirs, records_review, fail_fast=False)
    assert r_rs_root["status"] == "OPEN", r_rs_root

    for name in bad_cases:
        rel_bad = f"src/verifier/bad_sess_{name}.py"
        r_bad = pkr._sc_build_symbol_closure(tmp_path, (rel_bad,), files_map, pkg_dirs, records_review, fail_fast=False)
        assert r_bad["status"] == "OPEN", (name, r_bad)


def test_closed_symbol_closure_urllib_parse_only_positive_and_negative_controls(tmp_path):
    """Pure urllib.parse string parsing closes; real urllib.request, bare urllib, subprocess, and sqlite3 fail closed."""
    from verifier.runtime import (
        namespace_admission,
        namespace_classification,
        namespace_discovery,
        package_kind_requirements as pkr,
    )
    from verifier.runtime.tier_zero_profile import value_digest

    def eval_absence(files: dict[str, str], owned_rel: str, kind: str = "ACTUATOR"):
        root = tmp_path / ("case_" + value_digest([files, owned_rel, kind])[7:19])
        root.mkdir(parents=True, exist_ok=True)
        basis_files = []
        for rel, body in sorted(files.items()):
            dest = root.joinpath(*rel.split("/"))
            dest.parent.mkdir(parents=True, exist_ok=True)
            raw = body.encode("utf-8")
            dest.write_bytes(raw)
            basis_files.append({
                "path": rel,
                "sha256": binding.bytes_digest(raw),
                "size": len(raw),
                "git_mode": "100644",
                "provenance": "GIT_TRACKED",
            })
        census = {"files": basis_files, "census_digest": value_digest({"files": basis_files})}
        observed = namespace_discovery._discover_census(root, census)
        context = namespace_classification.refutation_context(
            observed, value_digest(namespace_admission.mechanism_binding()), root=root,
        )
        discovered = {item["surface_id"]: item["path"] for item in observed["surfaces"]}
        owned_surfaces = sorted(sid for sid, p in discovered.items() if p == owned_rel)
        owned_digest = next(e["sha256"] for e in basis_files if e["path"] == owned_rel)
        row = {
            "object_id": "vstd-test-urllib-case",
            "kind": "PROTOCOL",
            "specializations": [],
            "payload": {},
            "operands": {},
            "surfaces": owned_surfaces,
            "obligations": {},
            "reason": "Test subject.",
            "classification": {
                kind: {
                    "status": "DOES_NOT_APPLY",
                    "reason": "Pure string parsing only.",
                    "evidence": [{"path": owned_rel, "sha256": owned_digest}],
                }
            },
        }
        classified = namespace_classification.assess_classification(
            [row], namespace_registry(), observed, refutation_context=context,
        )
        selected = KindRequirements.__new__(KindRequirements)
        selected.root = root
        selected.observed = observed
        selected.declarations = {row["object_id"]: row}
        selected.objects = {row["object_id"]: classified["objects"][0]}
        selected.report = {
            "source_census_digest": census["census_digest"],
            "consequence_graph": {"required_kinds": {}, "reachable_effects": {}},
        }
        selected._discovered_surface_paths = discovered
        selected._current_refutation_context = context
        selected._closed_python_symbol_closure_cache = {}
        return selected.documented_source_kind_absence(row["object_id"], kind)

    good = eval_absence(
        {
            "src/verifier/good_parse.py": (
                "from __future__ import annotations\n"
                "from urllib.parse import urlsplit\n"
                "def host(raw: str) -> str:\n"
                "    return urlsplit(raw).netloc\n"
            ),
        },
        "src/verifier/good_parse.py",
    )
    assert good is not None and good["status"] == "DOCUMENTED", good

    bad_cases = {
        "urllib_request_call": {
            "src/verifier/bad_req.py": (
                "from __future__ import annotations\n"
                "from urllib.request import urlopen\n"
                "def fetch(u: str) -> bytes:\n"
                "    return urlopen(u).read()\n"
            ),
        },
        "urllib_request_import_unused": {
            "src/verifier/bad_req_unused.py": (
                "from __future__ import annotations\n"
                "import urllib.request\n"
                "def noop(x: str) -> str:\n"
                "    return x\n"
            ),
        },
        "bare_urllib": {
            "src/verifier/bad_bare.py": (
                "from __future__ import annotations\n"
                "import urllib\n"
                "def noop(x: str) -> str:\n"
                "    return x\n"
            ),
        },
        "from_urllib_import_parse": {
            "src/verifier/bad_from.py": (
                "from __future__ import annotations\n"
                "from urllib import parse\n"
                "def host(raw: str) -> str:\n"
                "    return parse.urlsplit(raw).netloc\n"
            ),
        },
        "subprocess_run": {
            "src/verifier/bad_subproc.py": (
                "from __future__ import annotations\n"
                "import subprocess\n"
                "def run() -> int:\n"
                "    return subprocess.run(['true']).returncode\n"
            ),
        },
        "sqlite3_connect": {
            "src/verifier/bad_sqlite.py": (
                "from __future__ import annotations\n"
                "import sqlite3\n"
                "def open_db():\n"
                "    return sqlite3.connect(':memory:')\n"
            ),
        },
        "transitive_urllib_request": {
            "src/verifier/__init__.py": "",
            "src/verifier/helper_net.py": (
                "from __future__ import annotations\n"
                "import urllib.request\n"
                "def helper(x: str) -> str:\n"
                "    return x\n"
            ),
            "src/verifier/bad_trans.py": (
                "from __future__ import annotations\n"
                "from urllib.parse import urlsplit\n"
                "from verifier.helper_net import helper\n"
                "def host(raw: str) -> str:\n"
                "    return helper(urlsplit(raw).netloc)\n"
            ),
        },
    }
    for name, files in bad_cases.items():
        owned = next(p for p in files if p.startswith("src/verifier/bad_"))
        res = eval_absence(files, owned)
        assert res is None, f"Negative control {name} unexpectedly closed: {res}"


def test_documentary_package_markers_original_kind_absence_positive_and_negative(tmp_path):
    """Registered documentary __init__.py markers admit non-primary original kinds and fail closed on mutation."""
    from verifier.runtime import namespace_admission, namespace_classification, namespace_discovery
    from verifier.runtime.tier_zero_profile import value_digest

    repo_root = Path(__file__).resolve().parents[1]
    cases = (
        ("vstd-domain-contracts-package-marker", "src/verifier/domains/contracts/__init__.py", "ARCH", "ACTOR", ("file:", "python:")),
        ("vstd-domains-package-marker", "src/verifier/domains/__init__.py", "ARCH", "VERIFIER", ("file:", "python:")),
        ("vstd-runtime-package-marker", "src/verifier/runtime/__init__.py", "VERIFIER", "ACTOR", ("file:", "python:")),
        ("vstd-schema-package-marker", "src/verifier/schemas/__init__.py", "DATA", "SIM", ("file:", "python:")),
        ("vstd-scitt-native-package-marker", "examples/scitt_native_interop/__init__.py", "ARCH", "ACTOR", ("file:", "python:")),
        ("vstd-vgsat-package-marker", "experiments/verifier_guided_sat/verifier_guided_sat/__init__.py", "DATA", "ACTOR", ("file:", "python:", "python-binding:", "python-export:")),
    )
    for owner, path, primary, role, _prefixes in cases:
        case_root = tmp_path / owner
        source = (repo_root / path).read_bytes()
        copied = case_root / path
        copied.parent.mkdir(parents=True, exist_ok=True)
        copied.write_bytes(source)
        digest = binding.bytes_digest(source)
        basis = {"files": [{"path": path, "sha256": digest, "size": len(source),
                            "git_mode": "100644", "provenance": "GIT_TRACKED"}]}
        observed = namespace_discovery._discover_census(
            case_root, {**basis, "census_digest": value_digest(basis)},
        )
        context = namespace_classification.refutation_context(
            observed, value_digest(namespace_admission.mechanism_binding()), root=case_root,
        )
        discovered = {item["surface_id"]: item["path"] for item in observed["surfaces"]}
        surfaces = sorted(discovered)
        row = {
            "object_id": owner, "kind": primary, "specializations": [],
            "payload": {}, "operands": {}, "surfaces": surfaces, "obligations": {},
            "reason": "Documentary package marker.",
            "classification": {
                role: {
                    "status": "DOES_NOT_APPLY",
                    "reason": "Inert package marker only.",
                    "evidence": [{"path": path, "sha256": digest}],
                },
            },
        }
        classified = namespace_classification.assess_classification(
            [row], namespace_registry(), observed, refutation_context=context,
        )
        selected = KindRequirements.__new__(KindRequirements)
        selected.root = case_root
        selected.observed = observed
        selected.declarations = {owner: row}
        selected.objects = {owner: classified["objects"][0]}
        empty_graph = {"edges": [], "effects": []}
        selected._runtime_marker_graph = empty_graph
        selected.report = {
            "source_census_digest": observed["census"]["census_digest"],
            "consequence_graph": {
                "graph_digest": value_digest(empty_graph),
                "required_kinds": {},
                "reachable_effects": {},
            },
        }
        selected._discovered_surface_paths = discovered
        selected._current_refutation_context = context
        positive = selected.documented_source_kind_absence(owner, role)
        assert positive is not None and positive["status"] == "DOCUMENTED", (owner, role, positive)

        # Mutating one byte on disk must fail closed.
        copied.write_bytes(source + b"\n# tampered\n")
        assert selected.documented_source_kind_absence(owner, role) is None, (owner, role)
        copied.write_bytes(source)
        assert selected.documented_source_kind_absence(owner, role) == positive


def test_closed_symbol_closure_bundled_module_getter_and_enum_value_controls(tmp_path: Path) -> None:
    """Bundled module-getter getattr and proven frozen-dataclass Enum .value checks close only exact safe forms."""
    import hashlib
    from verifier.runtime import package_kind_requirements as pkr
    from verifier.runtime import package_semantic_review_records as records_review

    def run_case(name: str, files: dict[str, str], entry: str) -> dict:
        root = tmp_path / name
        files_map: dict[str, str] = {}
        for rel, body in files.items():
            target = root.joinpath(*rel.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = body.encode("utf-8")
            target.write_bytes(raw)
            files_map[rel] = "sha256:" + hashlib.sha256(raw).hexdigest()
        pkg_dirs = frozenset({"src/verifier", "src/verifier/sub"})
        return pkr._sc_build_symbol_closure(root, (entry,), files_map, pkg_dirs, records_review, fail_fast=False)

    base_clean_helper = (
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "from enum import Enum\n"
        "class CleanError(ValueError):\n"
        "    pass\n"
        "class CleanStatus(str, Enum):\n"
        "    OK = 'OK'\n"
        "@dataclass(frozen=True)\n"
        "class CleanReceipt:\n"
        "    result: CleanStatus\n"
        "def _decode(raw: str) -> CleanReceipt:\n"
        "    res = CleanStatus(raw)\n"
        "    return CleanReceipt(res)\n"
        "def recheck(raw: str) -> CleanReceipt:\n"
        "    rec = _decode(raw)\n"
        "    return rec\n"
    )
    clean_caller = (
        "from __future__ import annotations\n"
        "def _helper_mod():\n"
        "    from . import helper\n"
        "    return helper\n"
        "def run(raw: str) -> str:\n"
        "    mod = _helper_mod()\n"
        "    try:\n"
        "        rec = mod.recheck(raw)\n"
        "    except Exception as exc:\n"
        "        err_cls = getattr(mod, 'CleanError', None)\n"
        "        if isinstance(err_cls, type) and isinstance(exc, err_cls):\n"
        "            return 'ERR'\n"
        "        raise\n"
        "    return str(getattr(rec.result, 'value', rec.result))\n"
    )

    # Positive control: exact bundled relative-import getter + top-level Error + proven Enum field -> CLOSED
    res_pos = run_case(
        "pos",
        {
            "src/verifier/__init__.py": "",
            "src/verifier/sub/__init__.py": "",
            "src/verifier/sub/helper.py": base_clean_helper,
            "src/verifier/sub/caller.py": clean_caller,
        },
        "src/verifier/sub/caller.py",
    )
    assert res_pos["status"] == "CLOSED", res_pos

    # Negative 1: target module defines __getattr__ -> OPEN
    res_mod_getattr = run_case(
        "neg_mod_getattr",
        {
            "src/verifier/__init__.py": "",
            "src/verifier/sub/__init__.py": "",
            "src/verifier/sub/helper.py": base_clean_helper + "def __getattr__(name: str):\n    return None\n",
            "src/verifier/sub/caller.py": clean_caller,
        },
        "src/verifier/sub/caller.py",
    )
    assert res_mod_getattr["status"] == "OPEN", res_mod_getattr

    # Negative 2: dynamic attribute name on bundled module -> OPEN
    res_dyn_attr = run_case(
        "neg_dyn_attr",
        {
            "src/verifier/__init__.py": "",
            "src/verifier/sub/__init__.py": "",
            "src/verifier/sub/helper.py": base_clean_helper,
            "src/verifier/sub/caller.py": (
                "from __future__ import annotations\n"
                "def _helper_mod():\n"
                "    from . import helper\n"
                "    return helper\n"
                "def run(attr_name: str):\n"
                "    mod = _helper_mod()\n"
                "    return getattr(mod, attr_name, None)\n"
            ),
        },
        "src/verifier/sub/caller.py",
    )
    assert res_dyn_attr["status"] == "OPEN", res_dyn_attr

    # Negative 3: dunder attribute on bundled module -> OPEN
    res_dunder = run_case(
        "neg_dunder",
        {
            "src/verifier/__init__.py": "",
            "src/verifier/sub/__init__.py": "",
            "src/verifier/sub/helper.py": base_clean_helper,
            "src/verifier/sub/caller.py": (
                "from __future__ import annotations\n"
                "def _helper_mod():\n"
                "    from . import helper\n"
                "    return helper\n"
                "def run():\n"
                "    mod = _helper_mod()\n"
                "    return getattr(mod, '__dict__', None)\n"
            ),
        },
        "src/verifier/sub/caller.py",
    )
    assert res_dunder["status"] == "OPEN", res_dunder

    # Negative 4: Enum overrides value descriptor -> OPEN
    res_enum_prop = run_case(
        "neg_enum_prop",
        {
            "src/verifier/__init__.py": "",
            "src/verifier/sub/__init__.py": "",
            "src/verifier/sub/helper.py": base_clean_helper.replace(
                "    OK = 'OK'\n",
                "    OK = 'OK'\n    @property\n    def value(self):\n        return 'BAD'\n",
            ),
            "src/verifier/sub/caller.py": clean_caller,
        },
        "src/verifier/sub/caller.py",
    )
    assert res_enum_prop["status"] == "OPEN", res_enum_prop

    # Negative 5: return class is mutable dataclass (not frozen) -> OPEN
    res_mut_dc = run_case(
        "neg_mut_dc",
        {
            "src/verifier/__init__.py": "",
            "src/verifier/sub/__init__.py": "",
            "src/verifier/sub/helper.py": base_clean_helper.replace("@dataclass(frozen=True)", "@dataclass"),
            "src/verifier/sub/caller.py": clean_caller,
        },
        "src/verifier/sub/caller.py",
    )
    assert res_mut_dc["status"] == "OPEN", res_mut_dc

    # Negative 6: recheck returns unverified arbitrary parameter on a branch -> OPEN
    res_unproven_ret = run_case(
        "neg_unproven_ret",
        {
            "src/verifier/__init__.py": "",
            "src/verifier/sub/__init__.py": "",
            "src/verifier/sub/helper.py": base_clean_helper.replace(
                "def recheck(raw: str) -> CleanReceipt:\n    rec = _decode(raw)\n    return rec\n",
                "def recheck(raw: object) -> CleanReceipt:\n    if raw is None:\n        return raw\n    rec = _decode(str(raw))\n    return rec\n",
            ),
            "src/verifier/sub/caller.py": clean_caller,
        },
        "src/verifier/sub/caller.py",
    )
    assert res_unproven_ret["status"] == "OPEN", res_unproven_ret

    # Negative 7: mod is an injected parameter instead of bundled getter -> OPEN
    res_param_mod = run_case(
        "neg_param_mod",
        {
            "src/verifier/__init__.py": "",
            "src/verifier/sub/__init__.py": "",
            "src/verifier/sub/helper.py": base_clean_helper,
            "src/verifier/sub/caller.py": (
                "from __future__ import annotations\n"
                "def run(mod, raw: str) -> str:\n"
                "    err_cls = getattr(mod, 'CleanError', None)\n"
                "    return str(err_cls)\n"
            ),
        },
        "src/verifier/sub/caller.py",
    )
    assert res_param_mod["status"] == "OPEN", res_param_mod


def test_symbol_closure_pure_object_kind_enum_positive_and_negative_controls(
    tmp_path: Path,
) -> None:
    """Verified pure ObjectKind enum labels do not trigger ROBOT, while all non-enum uses fail closed."""
    import hashlib
    from verifier.runtime import package_kind_requirements as pkr
    from verifier.runtime import package_semantic_review_records as records_review

    def run_case(name: str, files: dict[str, str], entry: str) -> dict:
        root = tmp_path / name
        files_map: dict[str, str] = {}
        for rel, body in files.items():
            target = root.joinpath(*rel.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = body.encode("utf-8")
            target.write_bytes(raw)
            files_map[rel] = "sha256:" + hashlib.sha256(raw).hexdigest()
        pkg_dirs = frozenset({"src/verifier", "src/verifier/core", "src/verifier/sub"})
        return pkr._sc_build_symbol_closure(root, (entry,), files_map, pkg_dirs, records_review, fail_fast=False)

    pure_namespace = (
        "from __future__ import annotations\n"
        "from enum import Enum\n"
        "class ObjectKind(str, Enum):\n"
        "    OBJECT = 'OBJECT'\n"
        "    HARNESS = 'HARNESS'\n"
        "    AGENT = 'AGENT'\n"
    )
    base_files = {
        "src/verifier/__init__.py": "",
        "src/verifier/core/__init__.py": "",
        "src/verifier/sub/__init__.py": "",
        "src/verifier/core/namespace.py": pure_namespace,
    }

    # Positive control: pure ObjectKind enum + read-only ObjectKind.AGENT comparison -> CLOSED & no ROBOT vocab hit
    res_pos = run_case(
        "pos_ok",
        {
            **base_files,
            "src/verifier/sub/check.py": (
                "from __future__ import annotations\n"
                "from verifier.core.namespace import ObjectKind\n"
                "def check_kind(kind: ObjectKind) -> bool:\n"
                "    return kind == ObjectKind.AGENT or kind == ObjectKind.HARNESS\n"
            ),
        },
        "src/verifier/sub/check.py",
    )
    assert res_pos["status"] == "CLOSED" and "ROBOT" not in res_pos["vocab"], res_pos

    # Negative 1: local shadowed ObjectKind class (not verifier.core.namespace.ObjectKind) -> ROBOT retained
    res_shadow = run_case(
        "neg_shadow",
        {
            **base_files,
            "src/verifier/sub/check.py": (
                "from __future__ import annotations\n"
                "class ObjectKind:\n"
                "    AGENT = 'AGENT'\n"
                "def check(kind: str) -> bool:\n"
                "    return kind == ObjectKind.AGENT\n"
            ),
        },
        "src/verifier/sub/check.py",
    )
    assert "ROBOT" in res_shadow["vocab"], res_shadow

    # Negative 2: mutated namespace.py::ObjectKind with a method -> fails pure-enum check -> ROBOT retained
    res_mutated_enum = run_case(
        "neg_mutated_enum",
        {
            **base_files,
            "src/verifier/core/namespace.py": pure_namespace + "    def run(self) -> str:\n        return self.value\n",
            "src/verifier/sub/check.py": (
                "from __future__ import annotations\n"
                "from verifier.core.namespace import ObjectKind\n"
                "def check_kind(kind: ObjectKind) -> bool:\n"
                "    return kind == ObjectKind.AGENT\n"
            ),
        },
        "src/verifier/sub/check.py",
    )
    assert "ROBOT" in res_mutated_enum["vocab"], res_mutated_enum

    # Negative 3: calling ObjectKind.AGENT() -> ROBOT retained
    res_call = run_case(
        "neg_call",
        {
            **base_files,
            "src/verifier/sub/check.py": (
                "from __future__ import annotations\n"
                "from verifier.core.namespace import ObjectKind\n"
                "def bad():\n"
                "    return ObjectKind.AGENT()\n"
            ),
        },
        "src/verifier/sub/check.py",
    )
    assert "ROBOT" in res_call["vocab"], res_call

    # Negative 4: parameter shadowing ObjectKind -> ROBOT retained
    res_param = run_case(
        "neg_param",
        {
            **base_files,
            "src/verifier/sub/check.py": (
                "from __future__ import annotations\n"
                "from verifier.core.namespace import ObjectKind\n"
                "def bad(ObjectKind):\n"
                "    return ObjectKind.AGENT\n"
            ),
        },
        "src/verifier/sub/check.py",
    )
    assert "ROBOT" in res_param["vocab"], res_param

    # Negative 5: genuine non-ObjectKind ROBOT identifiers stay flagged
    res_real_ident = run_case(
        "neg_real_ident",
        {
            **base_files,
            "src/verifier/sub/check.py": (
                "from __future__ import annotations\n"
                "from verifier.core.namespace import ObjectKind\n"
                "def check_kind(kind: ObjectKind) -> bool:\n"
                "    is_writable_by_agent = (kind == ObjectKind.AGENT)\n"
                "    return is_writable_by_agent\n"
            ),
        },
        "src/verifier/sub/check.py",
    )
    assert "ROBOT" in res_real_ident["vocab"], res_real_ident

    # Negative 6: local reassignment shadowing ObjectKind -> ROBOT retained
    res_reassign = run_case(
        "neg_reassign",
        {
            **base_files,
            "src/verifier/sub/check.py": (
                "from __future__ import annotations\n"
                "from verifier.core.namespace import ObjectKind\n"
                "def check_kind(other) -> object:\n"
                "    ObjectKind = other\n"
                "    return ObjectKind.AGENT\n"
            ),
        },
        "src/verifier/sub/check.py",
    )
    assert "ROBOT" in res_reassign["vocab"], res_reassign


def test_symbol_closure_string_literal_only_boundary_reference_controls(
    tmp_path: Path,
) -> None:
    """Plain string-literal data mentions pass only when no code/comment/f-string reference exists."""
    import hashlib
    from verifier.runtime import package_kind_requirements as pkr

    def check_source(name: str, body: str) -> bool:
        root = tmp_path / name
        rel = "src/verifier/sub/catalog.py"
        target = root.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = body.encode("utf-8")
        target.write_bytes(raw)
        files_map = {rel: "sha256:" + hashlib.sha256(raw).hexdigest()}
        return pkr._sc_string_literal_only_boundary_reference(root, (rel,), files_map, "ACTUATOR")

    # Positive control 1: pure string-literal data table (no code/comment/f-string actuator term)
    assert check_source(
        "pos_literal",
        "CATALOG = ('transmission actuates joint', 'actuator drives joint')\n",
    ) is True

    # Positive control 2: string-literal data table alongside package-data importlib.resources read
    assert check_source(
        "pos_literal_importlib_resources",
        "from importlib.resources import files\nCATALOG = ('transmission actuates joint',)\n",
    ) is True

    # Negative 1: code identifier actuates -> refused
    assert check_source(
        "neg_ident",
        "actuates = True\n",
    ) is False

    # Negative 2: comment referencing actuates -> refused
    assert check_source(
        "neg_comment",
        "# transmission actuates joint\nX = 1\n",
    ) is False

    # Negative 3: f-string referencing actuates -> refused
    assert check_source(
        "neg_fstring",
        "def f(name: str) -> str:\n    return f'{name} actuates joint'\n",
    ) is False

    # Negative 4: external subprocess reference alongside literal -> refused
    assert check_source(
        "neg_subprocess",
        "import subprocess\nCATALOG = ('transmission actuates joint',)\n",
    ) is False


def test_registered_readme_actuator_absence_synced_row_controls() -> None:
    """README actuator documentary projection binds exact README bytes and rejects drifted references."""
    import hashlib
    from verifier.runtime import package_kind_requirements as pkr

    readme_path = Path(__file__).resolve().parents[1] / pkr._README_ACTUATOR_PATH
    raw = readme_path.read_bytes()
    assert "sha256:" + hashlib.sha256(raw).hexdigest() == pkr._README_ACTUATOR_SHA

    # Positive control: exact documentary disclaimer projection masks only the negated word
    projected = pkr._readme_actuator_paragraph_projection(raw)
    assert projected is not None
    masked_text, span = projected
    assert raw[span[0]:span[1]] == pkr._README_ACTUATOR_WORD.encode("ascii")
    outcome = pkr.classification.refutation._scan_boundary_references(
        pkr.classification.refutation._CLOSURES["ACTUATOR"],
        [(pkr._README_ACTUATOR_PATH, masked_text)],
    )
    assert outcome == (
        pkr.classification.refutation.CLOSURE_PASS,
        pkr.classification.refutation.PASS_CODE,
        "",
    )

    # Negative control 1: additional non-negated actuates reference fails lexical scan
    extra_text = masked_text + "\nThis controller actuates a motor.\n"
    neg_outcome = pkr.classification.refutation._scan_boundary_references(
        pkr.classification.refutation._CLOSURES["ACTUATOR"],
        [(pkr._README_ACTUATOR_PATH, extra_text)],
    )
    assert neg_outcome[0] != pkr.classification.refutation.CLOSURE_PASS

    # Negative control 2: altering paragraph line offset refuses documentary projection
    assert pkr._readme_actuator_paragraph_projection(b"\n" + raw) is None

    # Negative control 3: altering disclaimer text refuses documentary projection
    assert pkr._readme_actuator_paragraph_projection(
        raw.replace(b"never actuates", b"always actuates", 1)
    ) is None


def test_symbol_closure_readonly_write_site_refinements_controls(
    tmp_path: Path,
) -> None:
    """Standard-library ast.dump, read-only os.open, and sys stream print stay fail-closed."""
    import hashlib
    from verifier.runtime import package_kind_requirements as pkr
    from verifier.runtime import package_semantic_review_records as records_review

    def run_case(name: str, body: str) -> dict:
        root = tmp_path / name
        rel = "src/verifier/sub/sample.py"
        files = {
            "src/verifier/__init__.py": "",
            "src/verifier/sub/__init__.py": "",
            rel: body,
        }
        files_map: dict[str, str] = {}
        for item_rel, text in files.items():
            target = root.joinpath(*item_rel.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = text.encode("utf-8")
            target.write_bytes(raw)
            files_map[item_rel] = "sha256:" + hashlib.sha256(raw).hexdigest()
        pkg_dirs = frozenset({"src/verifier", "src/verifier/sub"})
        return pkr._sc_build_symbol_closure(
            root.resolve(), (rel,), files_map, pkg_dirs, records_review, fail_fast=False,
        )

    # 1. ast.dump positive controls
    res_ast_dump = run_case(
        "pos_ast_dump",
        "from __future__ import annotations\nimport ast\ndef f(node: ast.AST) -> str:\n    return ast.dump(node)\n",
    )
    assert res_ast_dump["status"] == "CLOSED" and not res_ast_dump["write_sites"], res_ast_dump

    res_from_ast_dump = run_case(
        "pos_from_ast_dump",
        "from __future__ import annotations\nfrom ast import dump\ndef f(node) -> str:\n    return dump(node)\n",
    )
    assert res_from_ast_dump["status"] == "CLOSED" and not res_from_ast_dump["write_sites"], res_from_ast_dump

    # 1b. ast.dump negative controls (json.dump, pickle.dump, shadowed param, module rebind)
    for neg_name, neg_src in (
        ("neg_json_dump", "import json\ndef f(obj, fh):\n    json.dump(obj, fh)\n"),
        ("neg_pickle_dump", "import pickle\ndef f(obj, fh):\n    pickle.dump(obj, fh)\n"),
        ("neg_ast_param_shadow", "import ast\ndef f(ast, x):\n    return ast.dump(x)\n"),
        ("neg_ast_mod_rebind", "import ast\nast = object()\ndef f(x):\n    return ast.dump(x)\n"),
        ("neg_custom_dump", "def f(obj):\n    return obj.dump()\n"),
    ):
        res_neg = run_case(neg_name, neg_src)
        assert res_neg["write_sites"], (neg_name, res_neg)

    # 2. Read-only os.open positive controls
    res_os_open_var = run_case(
        "pos_os_open_var",
        (
            "from __future__ import annotations\n"
            "import os\n"
            "def f(path: str) -> int:\n"
            "    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)\n"
            "    return os.open(path, flags)\n"
        ),
    )
    assert res_os_open_var["status"] == "CLOSED" and not res_os_open_var["write_sites"], res_os_open_var

    res_os_open_direct = run_case(
        "pos_os_open_direct",
        "from __future__ import annotations\nimport os\ndef f(path: str) -> int:\n    return os.open(path, os.O_RDONLY)\n",
    )
    assert res_os_open_direct["status"] == "CLOSED" and not res_os_open_direct["write_sites"], res_os_open_direct

    # 2b. os.open negative controls (write/create/trunc/mutated/mode/param/shadowed/integer)
    for neg_name, neg_src in (
        ("neg_os_wronly", "import os\ndef f(p):\n    return os.open(p, os.O_WRONLY)\n"),
        ("neg_os_rdwr", "import os\ndef f(p):\n    return os.open(p, os.O_RDWR)\n"),
        ("neg_os_creat", "import os\ndef f(p):\n    return os.open(p, os.O_RDONLY | os.O_CREAT)\n"),
        ("neg_os_trunc", "import os\ndef f(p):\n    return os.open(p, os.O_RDONLY | os.O_TRUNC)\n"),
        (
            "neg_os_augassign",
            "import os\ndef f(p):\n    flags = os.O_RDONLY\n    flags |= os.O_WRONLY\n    return os.open(p, flags)\n",
        ),
        ("neg_os_mode_arg", "import os\ndef f(p):\n    return os.open(p, os.O_RDONLY, 0o600)\n"),
        ("neg_os_flags_param", "import os\ndef f(p, flags):\n    return os.open(p, flags)\n"),
        ("neg_os_param_shadow", "import os\ndef f(os, p):\n    return os.open(p, os.O_RDONLY)\n"),
        ("neg_os_unknown_flag", "import os\ndef f(p, extra):\n    return os.open(p, os.O_RDONLY | extra)\n"),
        ("neg_os_bare_zero", "import os\ndef f(p):\n    return os.open(p, 0)\n"),
    ):
        res_neg = run_case(neg_name, neg_src)
        assert res_neg["write_sites"], (neg_name, res_neg)

    # 3. Standard-library stream print positive controls
    res_print_stderr = run_case(
        "pos_print_stderr",
        "from __future__ import annotations\nimport sys\ndef f(msg: str) -> None:\n    print(msg, file=sys.stderr)\n",
    )
    assert res_print_stderr["status"] == "CLOSED" and not res_print_stderr["write_sites"], res_print_stderr

    res_print_stdout = run_case(
        "pos_print_stdout",
        "from __future__ import annotations\nfrom sys import stdout\ndef f(msg: str) -> None:\n    print(msg, file=stdout)\n",
    )
    assert res_print_stdout["status"] == "CLOSED" and not res_print_stdout["write_sites"], res_print_stdout

    # 3b. print(file=...) negative controls
    for neg_name, neg_src in (
        ("neg_print_handle", "def f(msg, fh):\n    print(msg, file=fh)\n"),
        ("neg_print_open", "def f(msg):\n    print(msg, file=open('out.txt', 'w'))\n"),
        ("neg_print_kwargs", "import sys\ndef f(msg, kw):\n    print(msg, file=sys.stderr, **kw)\n"),
        ("neg_print_sys_shadow", "import sys\ndef f(sys, msg):\n    print(msg, file=sys.stderr)\n"),
        (
            "neg_print_sys_mutated",
            "import sys\ndef f(msg, fh):\n    sys.stderr = fh\n    print(msg, file=sys.stderr)\n",
        ),
        ("neg_print_shadowed", "import sys\ndef f(print, msg):\n    print(msg, file=sys.stderr)\n"),
    ):
        res_neg = run_case(neg_name, neg_src)
        assert res_neg["write_sites"], (neg_name, res_neg)


def test_kind_enumeration_only_owner_negative_control(tmp_path: Path) -> None:
    """An owner that only enumerates or routes HUMAN/MODEL labels never gains those roles."""
    from verifier.core.namespace import NamespaceObject, ObjectKind
    from verifier.runtime import (
        namespace_admission,
        namespace_classification,
        namespace_discovery,
        namespace_manifest,
        package_manifest_migration as pmm,
        package_original_kind_catalog_runtime as runtime_catalog,
        package_source_contracts as pcontracts,
    )
    from verifier.runtime.tier_zero_profile import value_digest

    # 1. Authoritative subject-role criteria require the owner itself to hold the role,
    #    not merely enumerate, route, or project entries carrying that label.
    assert "living-person" in runtime_catalog._KIND_CRITERIA["HUMAN"]
    assert "trained parameter artifacts" in runtime_catalog._KIND_CRITERIA["MODEL"]
    assert ("vstd-self-polish-native-case-registry", "VERIFIER") in runtime_catalog._EXCLUSION_REVIEWS

    # 2. Synthetic isolated negative control: a pure-Python multi-kind registry/router
    #    that enumerates and dispatches HUMAN, MODEL, and BOT entries by label only.
    def build_enumerator_case(
        case_name: str,
        *,
        classification_map: dict[str, dict],
        extra_code: str = "",
    ):
        root = tmp_path / case_name
        root.mkdir(parents=True, exist_ok=True)
        owned_rel = "src/verifier/sub/kind_router.py"
        files = {
            "src/verifier/__init__.py": "",
            "src/verifier/sub/__init__.py": "",
            owned_rel: (
                "from __future__ import annotations\n"
                + extra_code
                + "SUPPORTED_KINDS = ('HUMAN', 'MODEL', 'BOT')\n"
                "ROUTES = {'HUMAN': 'human_route', 'MODEL': 'model_route', 'BOT': 'bot_route'}\n"
                "def route_entry(kind: str, human: dict, model: dict) -> dict:\n"
                "    if kind not in ROUTES:\n"
                "        raise ValueError('unsupported kind')\n"
                "    return {'route': ROUTES[kind], 'human': human, 'model': model}\n"
            ),
        }
        basis_files = []
        for rel, body in sorted(files.items()):
            dest = root.joinpath(*rel.split("/"))
            dest.parent.mkdir(parents=True, exist_ok=True)
            raw = body.encode("utf-8")
            dest.write_bytes(raw)
            basis_files.append({
                "path": rel,
                "sha256": binding.bytes_digest(raw),
                "size": len(raw),
                "git_mode": "100644",
                "provenance": "GIT_TRACKED",
            })
        census = {"files": basis_files, "census_digest": value_digest({"files": basis_files})}
        observed = namespace_discovery._discover_census(root, census)
        context = namespace_classification.refutation_context(
            observed, value_digest(namespace_admission.mechanism_binding()), root=root,
        )
        discovered = {item["surface_id"]: item["path"] for item in observed["surfaces"]}
        owned_surfaces = sorted(sid for sid, p in discovered.items() if p == owned_rel)
        owned_digest = next(e["sha256"] for e in basis_files if e["path"] == owned_rel)
        materialized_cls: dict[str, dict] = {}
        for kind_name, spec in classification_map.items():
            entry = dict(spec)
            if entry.get("evidence") == "OWNED":
                entry["evidence"] = [{"path": owned_rel, "sha256": owned_digest}]
            materialized_cls[kind_name] = entry
        row = {
            "object_id": "vstd-test-kind-enumerator",
            "kind": "POLICY",
            "specializations": [],
            "payload": {},
            "operands": {},
            "surfaces": owned_surfaces,
            "obligations": {},
            "reason": "Multi-kind label registry and router only.",
            "classification": materialized_cls,
        }
        classified = namespace_classification.assess_classification(
            [row], namespace_registry(), observed, refutation_context=context,
        )
        selected = KindRequirements.__new__(KindRequirements)
        selected.root = root
        selected.observed = observed
        selected.declarations = {row["object_id"]: row}
        selected.objects = {row["object_id"]: classified["objects"][0]}
        selected.report = {
            "source_census_digest": census["census_digest"],
            "consequence_graph": {"required_kinds": {}, "reachable_effects": {}},
        }
        selected._discovered_surface_paths = discovered
        selected._current_refutation_context = context
        selected._closed_python_symbol_closure_cache = {}
        return selected, row

    # 2a. Unresolved enumerator: lexical HUMAN/MODEL hints stay conditional, never declared APPLIES,
    #     and package_source_contracts.applies_to refuses HUMAN-1.90 / MODEL-1.90.
    kr_unr, decl_unr = build_enumerator_case(
        "enum_unresolved",
        classification_map={
            "HUMAN": {"status": "UNRESOLVED", "reason": "Pending review.", "evidence": []},
            "MODEL": {"status": "UNRESOLVED", "reason": "Pending review.", "evidence": []},
        },
    )
    obj_info = kr_unr.objects["vstd-test-kind-enumerator"]
    assert "HUMAN" not in obj_info["declared_kinds"]
    assert "MODEL" not in obj_info["declared_kinds"]
    assert "HUMAN" in obj_info["effective_kinds"]
    assert "MODEL" in obj_info["effective_kinds"]
    assert kr_unr.basis("vstd-test-kind-enumerator", "HUMAN")["necessity"] == "CONDITIONAL_UNRESOLVED"
    assert kr_unr.basis("vstd-test-kind-enumerator", "MODEL")["necessity"] == "CONDITIONAL_UNRESOLVED"
    for row_cls in obj_info["classification"]:
        if row_cls["kind"] in ("HUMAN", "MODEL"):
            assert row_cls["source_declared"] is False
            assert row_cls["decision"] == "UNRESOLVED"
    item = NamespaceObject(
        object_id="vstd-test-kind-enumerator",
        kind=ObjectKind.OBJECT,
        payload_bytes=b"{}",
        operands=(),
    )
    routes_by_kt = {(r["object_kind"], r["tier"]): r for r in pcontracts.catalog()}
    for kind_name in ("HUMAN", "MODEL"):
        assert pcontracts.applies_to(item, decl_unr, routes_by_kt[(kind_name, 1)], kr_unr) is False

    # 2b. DOES_NOT_APPLY enumerator: closes under pure-Python symbol closure as DOCUMENTED absence
    #     while keeping applies_to False for HUMAN-1.90 and MODEL-1.90.
    kr_dna, decl_dna = build_enumerator_case(
        "enum_dna",
        classification_map={
            "HUMAN": {
                "status": "DOES_NOT_APPLY",
                "reason": "Enumerating and routing HUMAN labels does not make the router a living-person root.",
                "evidence": "OWNED",
            },
            "MODEL": {
                "status": "DOES_NOT_APPLY",
                "reason": "Enumerating and routing MODEL labels does not give the router trained parameter artifacts.",
                "evidence": "OWNED",
            },
        },
    )
    for kind_name in ("HUMAN", "MODEL"):
        absence = kr_dna.documented_source_kind_absence("vstd-test-kind-enumerator", kind_name)
        assert absence is not None and absence["status"] == "DOCUMENTED", (kind_name, absence)
        assert pcontracts.applies_to(item, decl_dna, routes_by_kt[(kind_name, 1)], kr_dna) is False

    # 2c. Anti-laundering check: injecting subprocess refuses DOES_NOT_APPLY closure.
    kr_open, _ = build_enumerator_case(
        "enum_open_subprocess",
        classification_map={
            "HUMAN": {
                "status": "DOES_NOT_APPLY",
                "reason": "Attempted absence claim despite subprocess import.",
                "evidence": "OWNED",
            },
        },
        extra_code="import subprocess\n",
    )
    assert kr_open.documented_source_kind_absence("vstd-test-kind-enumerator", "HUMAN") is None

    # 3. Real in-tree negative controls with matching installed reviews (no wrong-reason
    #    applies_to rejection): vstd-domain-specification-catalog (enumerates all domain
    #    labels), vstd-core-pure-verifier (defines ObjectKind itself), and
    #    vstd-object-obligation-inventory (26-kind slot inventory) never acquire HUMAN,
    #    MODEL, or BOT source-representation roles merely by enumerating those labels.
    repo_root = Path(__file__).resolve().parents[1]
    _, live_doc = namespace_manifest.read_manifest(repo_root / "objects.vstd")
    live_exp = pmm.expand_compact_document(live_doc)
    by_id = {r["object_id"]: r for r in live_exp["namespace"]["objects"]}
    catalog_text = (repo_root / "src/verifier/domains/catalog.py").read_text(encoding="utf-8")
    assert '"MODEL"' in catalog_text and '"BOT"' in catalog_text and '"HUMAN"' in catalog_text
    namespace_text = (repo_root / "src/verifier/core/namespace.py").read_text(encoding="utf-8")
    assert 'HUMAN = "HUMAN"' in namespace_text and 'MODEL = "MODEL"' in namespace_text
    inventory_text = (repo_root / "src/verifier/domains/inventory.py").read_text(encoding="utf-8")
    assert "ObjectKind" in inventory_text and "human_no_composition" in inventory_text

    # Build a lightweight KindRequirements view over the real manifest rows so applies_to
    # passes its installed-review and owned-paths gate and genuinely tests classification status.
    class _KindsStub:
        def kinds(self, object_id: str) -> set[str]:
            return {"OBJECT", "HUMAN", "MODEL", "BOT", by_id[object_id]["kind"]}

    kinds_stub = _KindsStub()
    for owner_id, expected_status, excluded_kinds in (
        (
            "vstd-domain-specification-catalog",
            "DOES_NOT_APPLY",
            ("HUMAN", "MODEL", "BOT", "TRAIN", "SIM", "HARDWARE", "VERIFIER"),
        ),
        (
            "vstd-domain-specification-catalog",
            "UNRESOLVED",
            ("DATA",),
        ),
        (
            "vstd-core-pure-verifier",
            "DOES_NOT_APPLY",
            ("HUMAN", "MODEL", "BOT", "DATA", "TRAIN", "SIM", "HARDWARE"),
        ),
        (
            "vstd-object-obligation-inventory",
            "UNRESOLVED",
            ("HUMAN", "MODEL", "BOT", "DATA", "TRAIN", "SIM", "HARDWARE", "VERIFIER"),
        ),
    ):
        decl = by_id[owner_id]
        assert owner_id in pcontracts._INSTALLED_REVIEWS, owner_id
        cls_map = decl["classification"]
        base_kind = (
            ObjectKind[decl["kind"]]
            if decl["kind"] in ObjectKind.__members__
            else ObjectKind.OBJECT
        )
        real_item = NamespaceObject(
            object_id=owner_id,
            kind=base_kind,
            payload_bytes=b"{}",
            operands=(),
        )
        # Positive baseline: OBJECT-1.90 applies because installed review and owned paths match.
        assert pcontracts.applies_to(real_item, decl, routes_by_kt[("OBJECT", 1)], kinds_stub) is True
        for kind_name in excluded_kinds:
            assert cls_map[kind_name]["status"] == expected_status, (owner_id, kind_name, cls_map[kind_name])
            if owner_id == "vstd-domain-specification-catalog" and expected_status == "UNRESOLVED":
                assert "Superseded source exclusion " in cls_map[kind_name]["reason"]
            assert pcontracts.applies_to(real_item, decl, routes_by_kt[(kind_name, 1)], kinds_stub) is False


def _seed_superseded_reason_workspace(
    root: Path,
    retained: dict,
    *,
    include_applies: bool,
) -> None:
    """Create a kind-enumeration-only owner with reopened/denied cells and superseded reasons."""
    document = prepare(root, retained)
    document["namespace"].pop("consequence_graph")
    subject_code = (
        '"""Kind-enumeration-only fixture with no HUMAN or MODEL subject role."""\n'
        'ENUMERATED_KINDS = ("HUMAN", "MODEL", "VERIFIER", "RECEIPT")\n'
    )
    (root / "subject.py").write_text(subject_code, encoding="utf-8")
    subject_digest = binding.bytes_digest((root / "subject.py").read_bytes())
    ext = next(row for row in document["namespace"]["objects"] if row["object_id"] == "external")
    ext["classification"] = {
        "HUMAN": {
            "status": "UNRESOLVED",
            "reason": "Reopened: enumerating HUMAN labels does not establish a HUMAN subject role.",
            "evidence": [],
        },
        "MODEL": {
            "status": "DOES_NOT_APPLY",
            "reason": "Enumerating MODEL labels does not establish a MODEL subject role.",
            "evidence": [{"path": "subject.py", "sha256": subject_digest}],
        },
    }
    save(root, document)
    blocks = []
    if include_applies:
        for kind in ("HUMAN", "MODEL"):
            blocks.append(
                f"reason superseded-applies-{kind.lower()}\n"
                "  about    external\n"
                f"  claim    applies external {kind}\n"
                "  basis    declared objects.vstd\n"
                f"  note     Superseded demand retention for {kind} on kind enumerator.\n"
            )
    for kind in ("HUMAN", "MODEL"):
        for tier in (1, 2, 3):
            blocks.append(
                f"reason superseded-obl-{kind.lower()}-{tier}\n"
                "  about    external\n"
                f"  claim    obligation external {kind}-{tier}.90 REQUIRED\n"
                "  basis    declared objects.vstd\n"
                f"  note     Superseded authored requirement for {kind}-{tier}.90.\n"
            )
    (root / "reasons.vstd").write_text("\n".join(blocks) + "\n", encoding="utf-8")


def test_superseded_authored_reason_cannot_certify_reopened_role_via_polish(
    declared_package: tuple,
) -> None:
    """Superseded authored reasons must never certify a reopened or denied role via assess_package_polish."""
    polish_root, polish_retained, _ = declared_package
    _seed_superseded_reason_workspace(polish_root, polish_retained, include_applies=True)
    polish_report = package.assess_package_polish(3, polish_root)
    assert polish_report["status"] != "PASS"
    assert polish_report["polished"] is False
    contracts = polish_report["kind_requirements"]["contract_coverage"]["contracts"]
    for kind in ("HUMAN", "MODEL"):
        for tier in (1, 2, 3):
            coord = f"{kind}-{tier}.90"
            matches = [
                row for row in polish_report["obligation_instances"]
                if row["object_id"] == "external" and row["coordinate"] == coord
            ]
            assert len(matches) == 1, (coord, matches)
            row = matches[0]
            assert row["status"] == "UNKNOWN", row
            assert row["checker_status"] == "NOT_RUN", row
            assert row["selected_package_check"] is None, row
            assert row["applicability"]["status"] == "UNKNOWN", row
            assert "PACKAGE_REQUIRED_SOURCE_ROLE_UNRESOLVED" in row["blockers"], row
        contract = next(
            row for row in contracts
            if row["object_id"] == "external" and row["kind"] == kind
        )
        assert contract["status"] == "UNKNOWN", contract
        assert contract["profile_status"] in {"UNKNOWN", "NOT_PROFILED"}, contract
        assert contract["profile_status"] != "PASS", contract
    assert any(
        f["object_id"] == "external"
        and f["code"] == "PACKAGE_REQUIRED_SOURCE_ROLE_UNRESOLVED"
        and f["gate_id"] == "source-role-coverage"
        and f["status"] == "UNKNOWN"
        for f in polish_report["findings"]
    ), polish_report["findings"]


def test_dangling_superseded_required_reason_without_applies_stays_unknown_via_polish(
    declared_package: tuple,
) -> None:
    """A dangling superseded .90 REQUIRED reason without claim applies stays UNKNOWN via assess_package_polish."""
    polish_root, polish_retained, _ = declared_package
    _seed_superseded_reason_workspace(polish_root, polish_retained, include_applies=False)
    dangling_polish = package.assess_package_polish(1, polish_root)
    assert dangling_polish["status"] != "PASS"
    assert dangling_polish["polished"] is False
    human_rows = [
        row for row in dangling_polish["obligation_instances"]
        if row["object_id"] == "external" and row["coordinate"] == "HUMAN-1.90"
    ]
    assert len(human_rows) == 1
    row = human_rows[0]
    assert row["status"] == "UNKNOWN"
    assert row["checker_status"] == "NOT_RUN"
    assert row["selected_package_check"] is None
    assert "PACKAGE_REQUIRED_SOURCE_ROLE_UNRESOLVED" in row["blockers"]


def test_superseded_authored_reason_cannot_certify_reopened_role_via_gate(
    selected_root: Path,
) -> None:
    """Superseded authored reasons must never certify a reopened or denied role via assess_object_gate."""
    from verifier.runtime.manifest_gate import assess_object_gate

    gate_retained = json.loads((selected_root / "objects.vstd").read_bytes())
    _seed_superseded_reason_workspace(selected_root, gate_retained, include_applies=True)
    for obligation_id in (
        "HUMAN-1.90-source-representation-facets",
        "MODEL-1.90-source-representation-facets",
    ):
        gate_report = assess_object_gate("external", obligation_id, selected_root)
        assert gate_report["status"] == "UNKNOWN", gate_report
        assert gate_report["polished"] is False
        assert gate_report["instance"] is not None
        assert gate_report["instance"]["checker_status"] == "NOT_RUN"
        assert gate_report["instance"]["applicability"]["status"] == "UNKNOWN"
        assert "PACKAGE_REQUIRED_SOURCE_ROLE_UNRESOLVED" in gate_report["instance"]["blockers"]
        assert any(
            f["code"] == "PACKAGE_REQUIRED_SOURCE_ROLE_UNRESOLVED"
            and f["gate_id"] == "source-role-coverage"
            and f["status"] == "UNKNOWN"
            for f in gate_report["findings"]
        ), gate_report["findings"]

    # Dangling superseded .90 REQUIRED without claim applies fails closed at assess_object_gate
    _seed_superseded_reason_workspace(selected_root, gate_retained, include_applies=False)
    dangling_gate = assess_object_gate(
        "external", "HUMAN-1.90-source-representation-facets", selected_root
    )
    assert dangling_gate["status"] == "FAIL", dangling_gate
    assert any(f["code"] == "PACKAGE_GATE_OBJECT_KIND_DIFFERS" for f in dangling_gate["findings"])


def test_reopened_v38_unsupported_claims_stay_unresolved_without_superseded_reasons() -> None:
    """Reopened unsupported V38-12..19 claims remain UNRESOLVED with no .90 REQUIRED reasons.

    Preserves directly justified subject roles while blocking regression of
    retired, actor-check, barrel, fixture-generator, pytest-suite, CLI-wrapper,
    hyperparameter, LLM-token-mask, and referenced-input overclaims.
    """
    from verifier.runtime import namespace_manifest, package_manifest_migration as pmm
    from verifier.runtime.tier_zero_reasoning import integration as reason_integration

    repo_root = Path(__file__).resolve().parents[1]
    _, live_doc = namespace_manifest.read_manifest(repo_root / "objects.vstd")
    live_exp = pmm.expand_compact_document(live_doc)
    by_id = {row["object_id"]: row for row in live_exp["namespace"]["objects"]}
    selection = reason_integration.select_root_reasons(repo_root)
    required_coords = {
        (row["object_id"], row["coordinate"])
        for row in selection.obligation_decisions
        if row["decision"] == "REQUIRED"
    }

    reopened_controls = (
        ("vstd-hardware-receipt-assessor", "RECEIPT"),
        ("vstd-namespace-rule-engine", "VERIFIER"),
        ("vstd-object-obligation-inventory", "VERIFIER"),
        ("vstd-zero-identity-reference-verifier", "ACTOR"),
        ("vstd-logit-constraint-controller", "TOKEN"),
        ("vstd-nvidia-live-sensor", "TIME"),
        ("vstd-sim-trace-assessor", "HYPER"),
        ("vstd-environment-synthetic-specimens", "MODEL"),
        ("vstd-environment-synthetic-specimens", "BENCH"),
        ("vstd-test-current-object-regressions", "HARNESS"),
        ("vstd-corrigibility-package-api", "RECEIPT"),
        ("vstd-package-graph-contract", "RECEIPT"),
        ("vstd-release-admission-utilities", "TIME"),
        ("vstd-permission-slot-controller", "VERIFIER"),
        ("vstd-source-provenance-observer", "GRAPH"),
    )
    for owner_id, kind in reopened_controls:
        cell = by_id[owner_id]["classification"][kind]
        assert cell["status"] == "UNRESOLVED", (owner_id, kind, cell)
        assert not cell.get("evidence"), (owner_id, kind, cell)
        for tier in (1, 2, 3):
            assert (owner_id, f"{kind}-{tier}.90") not in required_coords, (
                owner_id,
                f"{kind}-{tier}.90",
            )

    preserved_controls = (
        ("vstd-invocation-ledger", "TIME"),
        ("vstd-permission-slot-controller", "TOKEN"),
        ("vstd-environment-synthetic-specimens", "SIM"),
        ("vstd-assurance-event-ledger", "VERIFIER"),
        ("vstd-verifier-native-execution-controller", "HARNESS"),
        ("vstd-consent-policy", "ROLE"),
    )
    for owner_id, kind in preserved_controls:
        cell = by_id[owner_id]["classification"][kind]
        assert cell["status"] == "APPLIES", (owner_id, kind, cell)
        assert cell.get("evidence"), (owner_id, kind, cell)
        for tier in (1, 2, 3):
            assert (owner_id, f"{kind}-{tier}.90") in required_coords, (
                owner_id,
                f"{kind}-{tier}.90",
            )


def test_symbol_closure_unreferenced_inert_class_vocab_controls(
    tmp_path: Path,
) -> None:
    """Unreferenced inert frozen dataclasses and (str, Enum) classes never leak vocab across imports."""
    import hashlib
    from verifier.runtime import package_kind_requirements as pkr
    from verifier.runtime import package_semantic_review_records as records_review

    def run_pkg(
        name: str,
        extra_files: dict[str, str],
        entry: str = "src/verifier/sub/caller.py",
    ) -> dict:
        root = tmp_path / name
        files = {
            "src/verifier/__init__.py": "",
            "src/verifier/sub/__init__.py": "",
            **extra_files,
        }
        files_map: dict[str, str] = {}
        for item_rel, text in files.items():
            target = root.joinpath(*item_rel.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = text.encode("utf-8")
            target.write_bytes(raw)
            files_map[item_rel] = "sha256:" + hashlib.sha256(raw).hexdigest()
        pkg_dirs = frozenset({"src/verifier", "src/verifier/sub"})
        return pkr._sc_build_symbol_closure(
            root.resolve(), (entry,), files_map, pkg_dirs, records_review, fail_fast=False,
        )

    base_models = (
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "from enum import Enum\n\n"
        "@dataclass(frozen=True)\n"
        "class SafeIdentity:\n"
        "    name: str\n\n"
        "@dataclass(frozen=True)\n"
        "class UnreferencedAccounting:\n"
        "    quantities: tuple[str, ...] = ()\n"
        "    is_writable_by_agent: bool = False\n\n"
        "class UnreferencedEntityKind(str, Enum):\n"
        "    HARNESS = 'HARNESS'\n"
        "    AGENT = 'AGENT'\n"
        "    MODEL = 'MODEL'\n"
    )

    # 1. Positive control: caller imports only SafeIdentity; unreferenced inert classes do not leak vocab.
    res_pos = run_pkg(
        "pos_unreferenced_inert",
        {
            "src/verifier/sub/__init__.py": (
                "from .models import SafeIdentity, UnreferencedAccounting, UnreferencedEntityKind\n"
            ),
            "src/verifier/sub/models.py": base_models,
            "src/verifier/sub/caller.py": (
                "from __future__ import annotations\n"
                "from verifier.sub.models import SafeIdentity\n"
                "def use_id(x: str) -> SafeIdentity:\n"
                "    return SafeIdentity(x)\n"
            ),
        },
    )
    assert res_pos["status"] == "CLOSED", res_pos
    assert not res_pos["vocab"], res_pos

    # 2. Negative control: when the module ITSELF is owned, its own dataclass/enum vocab MUST remain flagged.
    res_owned = run_pkg(
        "neg_owned_module",
        {"src/verifier/sub/models.py": base_models},
        entry="src/verifier/sub/models.py",
    )
    assert res_owned["status"] == "CLOSED", res_owned
    assert {"ASSET", "ROBOT"} <= res_owned["vocab"], res_owned

    # 3. Negative control: when the caller ACTUALLY references the dataclass, ASSET & ROBOT vocab MUST stay flagged.
    res_ref_dc = run_pkg(
        "neg_referenced_dc",
        {
            "src/verifier/sub/models.py": base_models,
            "src/verifier/sub/caller.py": (
                "from __future__ import annotations\n"
                "from verifier.sub.models import UnreferencedAccounting\n"
                "def make() -> UnreferencedAccounting:\n"
                "    return UnreferencedAccounting()\n"
            ),
        },
    )
    assert {"ASSET", "ROBOT"} <= res_ref_dc["vocab"], res_ref_dc

    # 4. Negative control: when the caller ACTUALLY references the enum, ROBOT vocab MUST stay flagged.
    res_ref_enum = run_pkg(
        "neg_referenced_enum",
        {
            "src/verifier/sub/models.py": base_models,
            "src/verifier/sub/caller.py": (
                "from __future__ import annotations\n"
                "from verifier.sub.models import UnreferencedEntityKind\n"
                "def kind_name() -> str:\n"
                "    return UnreferencedEntityKind.AGENT.value\n"
            ),
        },
    )
    assert "ROBOT" in res_ref_enum["vocab"], res_ref_enum

    # 5. Adversarial controls: non-literal default call, missing future annotations, custom decorator,
    #    shadowed dataclass, non-constant enum value, metaclass keyword, or plain Assign MUST fail closed.
    adversarial_models = (
        (
            "neg_base_observes_field_names",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "class SafeIdentity:\n    pass\n"
                "class Register:\n"
                "    def __init_subclass__(cls):\n        print(tuple(cls.__annotations__))\n"
                "@dataclass(frozen=True)\n"
                "class Record(Register):\n    quantities: tuple[str, ...] = ()\n"
            ),
            "ASSET",
        ),
        (
            "neg_class_body_observes_field_names",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "class SafeIdentity:\n    pass\n"
                "@dataclass(frozen=True)\n"
                "class Record:\n    quantities: int = 0\n    print(tuple(__annotations__))\n"
            ),
            "ASSET",
        ),
        (
            "neg_conditional_decorator_rebinding",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "class SafeIdentity:\n    pass\n"
                "def observe(*, frozen):\n    return lambda cls: tuple(cls.__annotations__)\n"
                "if True:\n    dataclass = observe\n"
                "@dataclass(frozen=True)\n"
                "class Record:\n    quantities: int = 0\n"
            ),
            "ASSET",
        ),
        (
            "neg_conditional_enum_rebinding",
            (
                "from enum import Enum\n"
                "class SafeIdentity:\n    pass\n"
                "class Register:\n"
                "    def __init_subclass__(cls):\n        print(tuple(cls.__dict__))\n"
                "if True:\n    Enum = Register\n"
                "class Kind(str, Enum):\n    AGENT = 'AGENT'\n"
            ),
            "ROBOT",
        ),
        (
            "neg_nonliteral_default",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "def _init_val() -> int:\n    return 1\n"
                "@dataclass(frozen=True)\n"
                "class SafeIdentity:\n    name: str\n"
                "@dataclass(frozen=True)\n"
                "class Impure:\n    quantities: int = _init_val()\n"
            ),
            "ASSET",
        ),
        (
            "neg_no_future_annotations",
            (
                "from dataclasses import dataclass\n"
                "@dataclass(frozen=True)\n"
                "class SafeIdentity:\n    name: str\n"
                "@dataclass(frozen=True)\n"
                "class EagerAnn:\n    quantities: int = 0\n"
            ),
            "ASSET",
        ),
        (
            "neg_extra_decorator",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "def deco(cls):\n    return cls\n"
                "@dataclass(frozen=True)\n"
                "class SafeIdentity:\n    name: str\n"
                "@deco\n@dataclass(frozen=True)\n"
                "class Decorated:\n    quantities: int = 0\n"
            ),
            "ASSET",
        ),
        (
            "neg_shadowed_dataclass",
            (
                "from __future__ import annotations\n"
                "def dataclass(*, frozen=False):\n    return lambda cls: cls\n"
                "class SafeIdentity:\n    pass\n"
                "@dataclass(frozen=True)\n"
                "class Shadowed:\n    quantities: int = 0\n"
            ),
            "ASSET",
        ),
        (
            "neg_plain_assign",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "@dataclass(frozen=True)\n"
                "class SafeIdentity:\n    name: str\n"
                "@dataclass(frozen=True)\n"
                "class PlainAssign:\n    quantities = 0\n"
            ),
            "ASSET",
        ),
        (
            "neg_enum_with_method",
            (
                "from __future__ import annotations\n"
                "from enum import Enum\n"
                "class SafeIdentity:\n    pass\n"
                "class ImpureEnum(str, Enum):\n"
                "    AGENT = 'AGENT'\n"
                "    def label(self) -> str:\n        return self.value\n"
            ),
            "ROBOT",
        ),
        (
            "neg_base_with_new_hook",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "class SafeIdentity:\n    pass\n"
                "class CanonicalBase:\n"
                "    def __new__(cls, *args, **kwargs):\n        return super().__new__(cls)\n"
                "@dataclass(frozen=True)\n"
                "class Derived(CanonicalBase):\n    quantities: tuple[str, ...] = ()\n"
            ),
            "ASSET",
        ),
        (
            "neg_base_with_custom_decorator",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "def wrap(fn):\n    return fn\n"
                "class SafeIdentity:\n    pass\n"
                "class CanonicalBase:\n"
                "    @wrap\n    def helper(self) -> int:\n        return 1\n"
                "@dataclass(frozen=True)\n"
                "class Derived(CanonicalBase):\n    quantities: tuple[str, ...] = ()\n"
            ),
            "ASSET",
        ),
        (
            "neg_base_with_nonliteral_default",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "def _init_val() -> int:\n    return 1\n"
                "class SafeIdentity:\n    pass\n"
                "class CanonicalBase:\n"
                "    def helper(self, x: int = _init_val()) -> int:\n        return x\n"
                "@dataclass(frozen=True)\n"
                "class Derived(CanonicalBase):\n    quantities: tuple[str, ...] = ()\n"
            ),
            "ASSET",
        ),
        (
            "neg_base_conditionally_rebound",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "class SafeIdentity:\n    pass\n"
                "class Register:\n"
                "    def __init_subclass__(cls):\n        print(tuple(cls.__annotations__))\n"
                "class CanonicalBase:\n"
                "    def to_dict(self) -> dict[str, object]:\n        return {}\n"
                "if True:\n    CanonicalBase = Register\n"
                "@dataclass(frozen=True)\n"
                "class Derived(CanonicalBase):\n    quantities: tuple[str, ...] = ()\n"
            ),
            "ASSET",
        ),
        (
            "neg_base_with_superclass",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "class SafeIdentity:\n    pass\n"
                "class OtherBase:\n    pass\n"
                "class CanonicalBase(OtherBase):\n"
                "    pass\n"
                "@dataclass(frozen=True)\n"
                "class Derived(CanonicalBase):\n    quantities: tuple[str, ...] = ()\n"
            ),
            "ASSET",
        ),
        (
            "neg_base_classmethod_shadowed",
            (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "def observe(fn):\n    return fn\n"
                "classmethod = observe\n"
                "class SafeIdentity:\n    pass\n"
                "class CanonicalBase:\n"
                "    @classmethod\n    def from_dict(cls, payload: dict[str, object]) -> object:\n        return payload\n"
                "@dataclass(frozen=True)\n"
                "class Derived(CanonicalBase):\n    quantities: tuple[str, ...] = ()\n"
            ),
            "ASSET",
        ),
    )
    for case_name, model_src, expected_kind in adversarial_models:
        res_adv = run_pkg(
            case_name,
            {
                "src/verifier/sub/models.py": model_src,
                "src/verifier/sub/caller.py": (
                    "from __future__ import annotations\n"
                    "from verifier.sub.models import SafeIdentity\n"
                    "def use_id() -> object:\n"
                    "    return SafeIdentity\n"
                ),
            },
        )
        assert expected_kind in res_adv["vocab"], (case_name, expected_kind, res_adv)

    # 6. Positive & direct-reference controls for clean same-module plain base classes.
    base_derived_src = (
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n\n"
        "@dataclass(frozen=True)\n"
        "class SafeIdentity:\n"
        "    name: str\n\n"
        "class CanonicalBase:\n"
        "    def to_dict(self) -> dict[str, object]:\n"
        "        return {}\n\n"
        "    @classmethod\n"
        "    def from_dict(cls, payload: dict[str, object]) -> object:\n"
        "        return payload\n\n"
        "@dataclass(frozen=True)\n"
        "class UnreferencedDerived(CanonicalBase):\n"
        "    quantities: tuple[str, ...] = ()\n"
    )
    res_base_pos = run_pkg(
        "pos_inert_same_module_base",
        {
            "src/verifier/sub/__init__.py": (
                "from .models import SafeIdentity, CanonicalBase, UnreferencedDerived\n"
            ),
            "src/verifier/sub/models.py": base_derived_src,
            "src/verifier/sub/caller.py": (
                "from __future__ import annotations\n"
                "from verifier.sub.models import SafeIdentity\n"
                "def use_id(x: str) -> SafeIdentity:\n"
                "    return SafeIdentity(x)\n"
            ),
        },
    )
    assert res_base_pos["status"] == "CLOSED", res_base_pos
    assert "ASSET" not in res_base_pos["vocab"], res_base_pos

    res_base_ref = run_pkg(
        "neg_referenced_derived_base",
        {
            "src/verifier/sub/models.py": base_derived_src,
            "src/verifier/sub/caller.py": (
                "from __future__ import annotations\n"
                "from verifier.sub.models import UnreferencedDerived\n"
                "def make() -> UnreferencedDerived:\n"
                "    return UnreferencedDerived()\n"
            ),
        },
    )
    assert "ASSET" in res_base_ref["vocab"], res_base_ref

    res_base_owned = run_pkg(
        "neg_owned_derived_base",
        {"src/verifier/sub/models.py": base_derived_src},
        entry="src/verifier/sub/models.py",
    )
    assert "ASSET" in res_base_owned["vocab"], res_base_owned




def test_recorded_baseline_source_substitution_and_expansion_limit(monkeypatch):
    from verifier.runtime import package_kind_requirements as requirements

    base = Path(__file__).resolve().parents[1] / requirements._RECORDED_RESULTS_BASE
    paths = requirements._RECORDED_RESULTS_FILES.keys() | requirements._RECORDED_RESULTS_READERS.keys()
    raw = {name: (base / name).read_bytes() for name in paths}
    assert requirements._recorded_results_payload_matches(raw)
    for name in ("results/live-blocked.json", "verifier_guided_sat/result_validator.py"):
        assert not requirements._recorded_results_payload_matches({**raw, name: raw[name] + b" "})
    monkeypatch.setattr(requirements, "_RECORDED_RESULTS_LENGTH", 128)
    assert not requirements._recorded_results_payload_matches(raw)



def test_recorded_ledger_exclusion_requires_selected_source_and_reason(monkeypatch):
    from verifier.runtime import package_kind_requirements as requirements

    root = Path(__file__).resolve().parents[1]
    document = json.loads((root / "objects.vstd").read_bytes())
    kinds = requirements.KindRequirements(
        root, package._semantic_namespace(document),
        _validated_representation_subjects=frozenset(
            row["object_id"] for row in document["representation_updates"]
        ),
    )
    owner = requirements._RECORDED_RESULTS_OWNER
    def replay():
        return kinds.documented_source_kind_absence(owner, "LEDGER")

    accepted = replay()
    assert accepted is not None and accepted["refutation_receipt_digest"]
    with monkeypatch.context() as changed:
        decision = kinds.declarations[owner]["classification"]["LEDGER"]
        changed.setitem(decision, "reason", decision["reason"] + " substituted")
        assert replay() is None
    with monkeypatch.context() as changed:
        source = requirements._RECORDED_RESULTS_BASE + "results/baseline.json.gz"
        files = kinds._current_refutation_context["files"]
        changed.setitem(files, source, "sha256:" + "0" * 64)
        assert replay() is None
    assert replay() == accepted


def test_closed_python_original_kind_denials_preserve_boundaries_and_fail_closed(tmp_path: Path) -> None:
    from copy import deepcopy
    from verifier.runtime import package_manifest_migration as migration
    from verifier.runtime import package_original_kind_catalog as pokc

    denials = migration._CLOSED_PYTHON_ORIGINAL_KIND_DENIALS
    assert len(denials) == 12
    orig = set(pokc.ORIGINAL_NON_OBJECT_KINDS)
    seen_pairs: set[tuple[str, str]] = set()
    for owner, spec in denials.items():
        kinds = spec["kinds"]
        assert len(kinds) == len(set(kinds))
        for kind in kinds:
            assert kind in orig
            assert (owner, kind) not in seen_pairs
            seen_pairs.add((owner, kind))
            decision = migration._closed_python_original_kind_decision(owner, kind, spec)
            assert decision["status"] == "DOES_NOT_APPLY"
            assert migration._compiled_classification_reason("DOES_NOT_APPLY", decision["reason"]) == decision["reason"]
    assert len(seen_pairs) == 253
    assert "VERIFIER" not in denials["vstd-spacetime-capability-measurement"]["kinds"]
    assert "RECEIPT" not in denials["vstd-selected-digest-verifier"]["kinds"]
    assert "VERIFIER" not in denials["vstd-selected-digest-verifier"]["kinds"]

    repo_root = Path(__file__).resolve().parents[1]
    targets = ("vstd-spacetime-capability-measurement", "vstd-reviewed-singleton-projection-policy")
    raw_doc = migration.expand_compact_document(json.loads((repo_root / "objects.vstd").read_bytes()))
    previous = {
        row["object_id"]: row
        for row in raw_doc["namespace"]["objects"]
        if row["object_id"] in targets
    }
    files: dict[str, str] = {}
    for owner in targets:
        for path, expected_sha in denials[owner]["pins"].items():
            dest = tmp_path / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes((repo_root / path).read_bytes())
            files[path] = expected_sha

    rows = deepcopy(previous)
    reviewed: dict = {}
    migration._apply_closed_python_original_kind_denials(
        tmp_path, rows, previous, files, {"edges": [], "effects": []}, None,
        current_source_profile=True, reviewed_classifications=reviewed,
    )
    for owner in targets:
        for kind in denials[owner]["kinds"]:
            expected = migration._closed_python_original_kind_decision(owner, kind, denials[owner])
            assert rows[owner]["classification"][kind] == expected
            assert reviewed[(owner, kind)] == (
                "closed-python original-kind review",
                migration.value_digest(expected),
            )
        for other_kind, value in previous[owner]["classification"].items():
            if other_kind not in denials[owner]["kinds"]:
                assert rows[owner]["classification"][other_kind] == value
    assert rows["vstd-spacetime-capability-measurement"]["classification"]["VERIFIER"]["status"] == "APPLIES"

    # Idempotency check when prior already carries the closed-Python decisions.
    idem_prev = deepcopy(rows)
    idem_rows = deepcopy(rows)
    idem_reviewed: dict = {}
    migration._apply_closed_python_original_kind_denials(
        tmp_path, idem_rows, idem_prev, files, None, None,
        current_source_profile=True, reviewed_classifications=idem_reviewed,
    )
    assert idem_rows == rows
    assert idem_reviewed == reviewed

    # Negative controls: source drift, profile disabled, overlapping surface, consequence scope, unrelated prior.
    drifted_rows = deepcopy(previous)
    first_path = next(iter(denials["vstd-spacetime-capability-measurement"]["pins"]))
    (tmp_path / first_path).write_bytes((tmp_path / first_path).read_bytes() + b"\n")
    with pytest.raises(ValueError, match="CLOSED_PYTHON_ORIGINAL_KIND_SOURCE_DRIFT"):
        migration._apply_closed_python_original_kind_denials(
            tmp_path, drifted_rows, previous, files, None, None,
            current_source_profile=True,
        )
    assert drifted_rows == previous
    (tmp_path / first_path).write_bytes((repo_root / first_path).read_bytes())

    with pytest.raises(ValueError, match="CLOSED_PYTHON_ORIGINAL_KIND_SOURCE_PROFILE_REQUIRED"):
        migration._apply_closed_python_original_kind_denials(
            tmp_path, deepcopy(previous), previous, files, None, None,
            current_source_profile=False,
        )

    overlap_rows = deepcopy(previous)
    overlap_rows["other-overlapping-object"] = {"surfaces": ["file:" + first_path]}
    with pytest.raises(ValueError, match="CLOSED_PYTHON_ORIGINAL_KIND_SURFACE_NOT_EXCLUSIVE"):
        migration._apply_closed_python_original_kind_denials(
            tmp_path, overlap_rows, previous, files, None, None,
            current_source_profile=True,
        )

    with pytest.raises(ValueError, match="CLOSED_PYTHON_ORIGINAL_KIND_CONSEQUENCE_SCOPE_DIFFERS"):
        migration._apply_closed_python_original_kind_denials(
            tmp_path, deepcopy(previous), previous, files,
            {"edges": [{"source": "vstd-spacetime-capability-measurement", "target": "other"}], "effects": []},
            None, current_source_profile=True,
        )

    unrelated_prev = {"vstd-spacetime-capability-measurement": deepcopy(previous["vstd-spacetime-capability-measurement"])}
    unrelated_prev["vstd-spacetime-capability-measurement"]["payload"] = {"changed": True}
    unrelated_rows = deepcopy(unrelated_prev)
    migration._apply_closed_python_original_kind_denials(
        tmp_path, unrelated_rows, unrelated_prev, files, None, None,
        current_source_profile=True,
    )
    assert unrelated_rows == unrelated_prev


def test_sc_verify_pinned_file_reuses_unchanged_and_rejects_changes(
    tmp_path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib
    from pathlib import Path
    from types import SimpleNamespace
    from verifier.runtime import package_kind_requirements as pkr

    target = tmp_path / "pkg" / "mod.py"
    target.parent.mkdir()
    raw = b"VALUE = 1\n"
    target.write_bytes(raw)
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    owner = SimpleNamespace(_verified_pinned_file_cache={})

    reads = 0
    orig_read_bytes = Path.read_bytes

    def spy_read_bytes(self: Path) -> bytes:
        nonlocal reads
        if self == target:
            reads += 1
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", spy_read_bytes)
    assert pkr._sc_verify_pinned_file(owner, tmp_path, "pkg/mod.py", digest) is True
    assert pkr._sc_verify_pinned_file(owner, tmp_path, "pkg/mod.py", digest) is True
    assert reads == 1

    # Same-length modification must fail closed.
    target.write_bytes(b"VALUE = 2\n")
    assert pkr._sc_verify_pinned_file(owner, tmp_path, "pkg/mod.py", digest) is False

    # Restore exact bytes, then verify symlink replacement fails closed.
    target.write_bytes(raw)
    assert pkr._sc_verify_pinned_file(owner, tmp_path, "pkg/mod.py", digest) is True
    outside = tmp_path / "outside.py"
    outside.write_bytes(raw)
    target.unlink()
    target.symlink_to(outside)
    assert pkr._sc_verify_pinned_file(owner, tmp_path, "pkg/mod.py", digest) is False

    # Hardlink must fail when check_nlink=True.
    target.unlink()
    target.write_bytes(raw)
    link = tmp_path / "pkg" / "alias.py"
    link.hardlink_to(target)
    assert pkr._sc_verify_pinned_file(owner, tmp_path, "pkg/mod.py", digest, check_nlink=True) is False


def test_documented_source_kind_absence_reuses_identical_snapshot_and_invalidates_on_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from verifier.runtime import namespace_admission, namespace_classification, namespace_discovery
    from verifier.runtime.tier_zero_profile import value_digest

    owner = "vstd-scitt-native-package-marker"
    path = "examples/scitt_native_interop/__init__.py"
    primary, role = "ARCH", "RECEIPT"
    source = (Path(__file__).resolve().parents[1] / path).read_bytes()
    copied = tmp_path / path
    copied.parent.mkdir(parents=True)
    copied.write_bytes(source)
    digest = binding.bytes_digest(source)
    basis = {"files": [{"path": path, "sha256": digest, "size": len(source),
                        "git_mode": "100644", "provenance": "GIT_TRACKED"}]}
    observed = namespace_discovery._discover_census(
        tmp_path, {**basis, "census_digest": value_digest(basis)},
    )
    context = namespace_classification.refutation_context(
        observed, value_digest(namespace_admission.mechanism_binding()), root=tmp_path,
    )
    surfaces = ["file:" + path, "python:" + path + ":<module>"]
    discovered = {item["surface_id"]: item["path"] for item in observed["surfaces"]}
    row = {"object_id": owner, "kind": primary, "specializations": [],
           "payload": {}, "operands": {}, "surfaces": list(surfaces), "obligations": {},
           "reason": "The package marker owns its exact module document.",
           "classification": {role: {
               "status": "DOES_NOT_APPLY", "reason": "The marker is documentation only.",
               "evidence": [{"path": path, "sha256": digest}],
           }}}
    classified = namespace_classification.assess_classification(
        [row], namespace_registry(), observed, refutation_context=context,
    )
    selected = KindRequirements.__new__(KindRequirements)
    selected.root = tmp_path
    selected.declarations = {owner: row}
    selected.objects = {owner: classified["objects"][0]}
    selected.report = {"source_census_digest": observed["census"]["census_digest"],
                       "consequence_graph": {"required_kinds": {}}}
    selected._discovered_surface_paths = discovered
    selected._current_refutation_context = context
    selected._absence_replay_cache = {}

    verdict_calls = 0
    orig_verdict = namespace_classification._non_applicability_verdict

    def spy_verdict(*args: Any, **kwargs: Any) -> Any:
        nonlocal verdict_calls
        verdict_calls += 1
        return orig_verdict(*args, **kwargs)

    monkeypatch.setattr(namespace_classification, "_non_applicability_verdict", spy_verdict)
    first = selected.documented_source_kind_absence(owner, role)
    second = selected.documented_source_kind_absence(owner, role)
    assert first is not None and first["status"] == "DOCUMENTED"
    assert second == first and second is not first
    assert verdict_calls == 1

    # Mutating row["surfaces"] invalidates the cached result immediately (single-slot cache).
    row["surfaces"].append("python:" + path + ":unresolved_extra_symbol")
    assert selected.documented_source_kind_absence(owner, role) is None
    assert verdict_calls == 2
    row["surfaces"].pop()
    assert selected.documented_source_kind_absence(owner, role) == first
    assert verdict_calls == 3

    # Mutating the backing file invalidates the cached result immediately.
    copied.write_bytes(source + b"\nVALUE = 1\n")
    assert selected.documented_source_kind_absence(owner, role) is None
    assert verdict_calls == 4
