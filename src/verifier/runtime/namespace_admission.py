"""Extensible Tier-0 repository admission for Verifier Standard (VSTD).

Conceptual boundaries:
* discovery observes bytes and Python definitions without running the repository;
* classification derives obligations independently of the preferred object label;
* admission checks declarations and bindings, never financial correctness;
* independent reconciliation compares the two interpretations of selected inputs.

JavaScript Object Notation (JSON); command-line interface (CLI).
"""
# Terminology: identifier (ID).
from __future__ import annotations

from collections import Counter
from hashlib import sha256
import os
from pathlib import Path
import json
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Sequence

from verifier.runtime import namespace_classification as classification
from verifier.runtime import namespace_contracts as contracts
from verifier.runtime import namespace_consequences as consequences
from verifier.runtime import namespace_discovery as discovery
from verifier.runtime import namespace_manifest as manifests
from verifier.runtime import package_harness_applicability
from verifier.runtime.tier_zero_reasoning import integration as reason_integration
from verifier.runtime.self_polish_estate import bytes_digest
from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest


REPORT_SCHEMA = "verifier-tier-zero-repository-admission-report-2"
PROFILE_ID = "vstd-tier-zero-repository-admission-2"
_STANDARD_RECONCILIATION_TIMEOUT_SECONDS = 20
_PACKAGE_RECONCILIATION_TIMEOUT_SECONDS = 80
BOUNDARY = ("Bounded repository declaration admission, Python static definition coverage and current evidence-reference binding only. "
            "Classification reasons are repository-authored, not independently authenticated semantic proofs. "
            "No Tier-1-plus, financial correctness, safety, release or deployment claim is established.")
_DIMENSIONS = (
    ("Canonical manifest admission", "Ambiguous declarations let different readers assess different systems."),
    ("Object classification and applicability", "A broad or misleading label must not suppress necessary kind obligations."),
    ("Typed base and consequence composition", "Unbound, mistyped or hidden external-effect paths conceal dependencies and necessary roles."),
    ("Exact discovered-surface coverage", "Owning a file or category does not cover an unlisted definition."),
    ("Extensible obligation denominator", "Installed and inherited requirements must survive refinement and relabeling."),
    ("Reasons and source-bound declarations", "Each requirement needs both a standard reason and a current repository-specific explanation."),
    ("Source and mechanism freshness", "Evidence for changing or stale bytes does not describe one reproducible assessment."),
    ("Independent declaration reconciliation", "One implementation must not be the only interpreter of the selected portable declaration."),
    ("Conservative assurance boundary", "Declaration completeness must never be promoted to semantic correctness or permission."),
)


def profile() -> dict[str, Any]:
    rows = [{"coordinate": "VSTD-T0." + str(index), "name": name, "rationale": reason}
            for index, (name, reason) in enumerate(_DIMENSIONS, 1)]
    body = {"profile_id": PROFILE_ID, "manifest_schema": manifests.SCHEMA, "obligations": rows,
            "claim_boundary": BOUNDARY}
    return {**body, "profile_digest": value_digest(body)}


def mechanism_binding() -> dict[str, str]:
    """Bind the installed mechanism, not a same-named file supplied by the subject."""
    root = Path(__file__).parents[1]
    paths = ("runtime/namespace_admission.py", "runtime/namespace_manifest.py",
             "runtime/namespace_contracts.py", "runtime/namespace_discovery.py",
             "runtime/namespace_exports.py", "runtime/namespace_metadata.py",
             "runtime/namespace_javascript.py", "runtime/namespace_javascript_worker.py",
             "runtime/namespace_systems.py", "runtime/namespace_systems_worker.py",
             "runtime/namespace_html.py",
             "runtime/namespace_svg.py", "runtime/namespace_workflows.py", "runtime/namespace_workflow_worker.py",
             "runtime/namespace_classification.py", "runtime/namespace_refutation.py",
             "runtime/tier_zero_reasoning/integration.py",
             "runtime/tier_zero_reasoning/reasons_dsl.py",
             # The closed-effect audit that must be CLOSED before a witness may establish.
             "runtime/package_original_kind_review.py",
             "runtime/package_kind_requirements.py",
             "runtime/package_original_kind_catalog_domains.py",
             "runtime/package_original_kind_catalog_experiments_hardware.py",
             "runtime/package_original_kind_catalog_python_apps_public_cli.py",
             "runtime/package_original_kind_catalog_runtime.py",
             "runtime/package_original_kind_catalog_scripts_examples.py",
             "runtime/package_semantic_review_admission.py",
             "runtime/namespace_reconcile.mjs",
             "runtime/namespace_consequences.py", "runtime/namespace_consequences.mjs",
             "runtime/namespace_dominance.py",
             "runtime/package_manifest.py",
             "runtime/package_instance_evidence.py",
             "runtime/local_ledger_execution.py",
             "runtime/package_execution.py", "runtime/manifest_write_execution.py",
             "runtime/package_execution_observation.py",
             "runtime/package_harness_applicability.py",
             "runtime/worker_protocol_execution.py",
             "runtime/tier_zero_manifest.py", "runtime/tier_zero_profile.py",
             "runtime/self_polish_estate.py", "core/namespace.py", "core/certificate.py",
             "schemas/verifier-objects-manifest-2.schema.json",
             "schemas/verifier-namespace-manifest-3.schema.json",
             "standard/EXTENSIBLE_NAMESPACE.md")
    paths += (
        "schemas/verifier-objects-manifest-4.schema.json",
        "schemas/verifier-objects-manifest-5.schema.json",
        "schemas/verifier-objects-manifest-6.schema.json",
    )
    return {path: bytes_digest((root / path).read_bytes()) for path in paths}


def _template_object_id(path: str) -> str:
    """Keep readable legacy IDs when the root reason language can name them.

    A repository-relative path remains in the discovered surfaces and source
    evidence. It is not always a valid reason-language identifier (nested paths,
    Unicode and leading punctuation are examples). Encode only those draft IDs;
    this neither migrates existing manifests nor certifies a classification.
    """
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._\-]{0,199}", path):
        return path
    return "source-" + sha256(path.encode("utf-8")).hexdigest()


def build_template(source_root: str | Path = ".", *,
                   extensions: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Generate an honest draft. Do not invent reasons or attest non-applicability."""
    root = Path(source_root).resolve(strict=True)
    observed = discovery.discover(root)
    selected_extensions = extensions or []
    registry = contracts.namespace_registry(selected_extensions)
    objects = []
    paths = sorted({row["path"] for row in observed["surfaces"]})
    identifiers = {path: _template_object_id(path) for path in paths}
    # A literal filename can coincide with an encoded identifier. Refuse that
    # ambiguity instead of silently merging two distinct source identities.
    if len(set(identifiers.values())) != len(identifiers):
        raise ValueError("NAMESPACE_TEMPLATE_OBJECT_ID_COLLISION")
    for path in paths:
        surfaces = [row for row in observed["surfaces"] if row["path"] == path]
        source_kinds = {kind for row in surfaces for kind in row["source_kinds"] if kind in registry}
        extension_kinds = sorted(kind for kind in source_kinds if registry[kind].extends is not None)
        base_kinds = sorted(kind for kind in source_kinds if registry[kind].extends is None and kind != "OBJECT")
        kind = base_kinds[0] if len(base_kinds) == 1 else "OBJECT"
        specialized = [label for label in extension_kinds if contracts.compatible_specialization(registry, kind, label)]
        candidates = source_kinds | {hint for row in surfaces for hint in row["hints"]}
        objects.append({"object_id": identifiers[path], "kind": kind, "specializations": specialized,
            "payload": {}, "operands": {}, "surfaces": [row["surface_id"] for row in surfaces], "reason": "",
            # Applicability is explicit across the complete installed semantic
            # namespace.  Otherwise a source-owned AGENT, BOT, SIM, or another
            # original kind could be admitted as generic OBJECT merely by
            # omitting a marker.  The draft never guesses: each non-OBJECT kind
            # starts UNRESOLVED until the repository binds APPLIES or a reasoned
            # DOES_NOT_APPLY decision to current owned source bytes.
            "classification": {name: {"status": "UNRESOLVED", "reason": "", "evidence": []}
                               for name in registry if name != "OBJECT"},
            "obligations": {row["id"]: {"reason": "", "evidence": [],
                                       "declaration": {field: "" for field in row["declaration_fields"]}}
                            for row in contracts.requirements_for(registry, candidates)}})
    return {"status": "DRAFT", "manifest": {"schema_version": manifests.SCHEMA,
        "registry_digest": contracts.registry_document(registry)["digest"], "extensions": selected_extensions, "objects": objects},
        "source_evidence": [{"path": row["path"], "sha256": row["sha256"]}
                            for row in observed["census"]["files"] if row["path"] != "objects.vstd"],
        "suggestions": [row for row in observed["surfaces"] if row["hints"] or row["source_kinds"]],
        "discovery_gaps": observed["gaps"], "next_action": "Review classifications, reasons and evidence; then run vstd polish 0.",
        "claim_boundary": BOUNDARY}


def _reconcile(raw: bytes, registry: dict[str, contracts.KindContract], observed: dict[str, Any],
               classified: dict[str, Any], *, representations: dict[str, Any] | None = None,
               package_transport: bool = False,
               established_non_applicability: list[dict[str, Any]] | None = None,
               documented_applicability_answers: Sequence[dict[str, str]] = (),
               reason_ir_digest: str | None = None,
               exact_required_bindings: Sequence[dict[str, str]] = ()) -> dict[str, Any]:
    node = shutil.which("node")
    if node is None:
        return {"status": "UNKNOWN", "reason": "Node is unavailable for independent declaration reconciliation."}
    # The independent reconciler re-derives binding support and adoption itself.
    # Only typed ESTABLISHED execution verdicts are supplied: each one is the result
    # of a fresh registered-closure run in this assessment, not a witness digest.
    # The reconciler rejects any omitted, malformed or unbound verdict.
    document = json.loads(raw)
    nonstructural_roles = consequences.nonstructural_role_binding(
        document["objects"]
    )
    payload = {"manifest": raw.decode("utf-8"), "registry": contracts.registry_document(registry),
               "transport_profile": "PACKAGE_GRAPH" if package_transport else "STANDARD",
               "established_non_applicability": established_non_applicability or [],
               "nonstructural_role_decisions": nonstructural_roles,
               "javascript_mechanism": observed.get("javascript_mechanism"),
               "markup_binding": discovery.namespace_html.binding(observed),
               "workflow_binding": observed.get("workflow_binding", discovery.namespace_workflows.EMPTY),
               "systems_mechanism": observed.get("systems_mechanism"),
               "surfaces": observed["surfaces"], "files": observed["census"]["files"]}
    documented_binding = None
    if documented_applicability_answers:
        if (
            type(reason_ir_digest) is not str
            or re.fullmatch(r"sha256:[0-9a-f]{64}", reason_ir_digest) is None
        ):
            raise ValueError("NAMESPACE_REASON_IR_DIGEST_INVALID")
        documented_binding = {
            "reason_ir_digest": reason_ir_digest,
            "answers": [dict(answer) for answer in documented_applicability_answers],
        }
        payload["documented_applicability"] = documented_binding
    required_binding = None
    if exact_required_bindings:
        if (
            type(reason_ir_digest) is not str
            or re.fullmatch(r"sha256:[0-9a-f]{64}", reason_ir_digest) is None
        ):
            raise ValueError("NAMESPACE_REASON_IR_DIGEST_INVALID")
        classification._exact_required_binding_index(document["objects"], registry, exact_required_bindings)
        required_binding = {
            "manifest_digest": bytes_digest(raw),
            "reason_ir_digest": reason_ir_digest,
            "bindings": sorted((dict(row) for row in exact_required_bindings),
                               key=lambda row: (row["object_id"], row["coordinate"])),
        }
        payload["exact_required_bindings"] = required_binding
    if representations is not None:
        payload["representations"] = representations
    wire = canonical_bytes(payload)
    wire_limit = (64 if package_transport else 16) * 1024 * 1024
    if len(wire) > wire_limit:
        return {"status": "UNKNOWN", "reason": (
            "Independent reconciliation input exceeds the selected "
            + str(wire_limit // (1024 * 1024)) + " MiB bound."
        )}
    output_limit = wire_limit
    stderr_limit = 1024 * 1024
    try:
        result = _run_bounded_reconciler(
            [node, str(Path(__file__).with_name("namespace_reconcile.mjs"))],
            wire,
            output_limit=output_limit,
            stderr_limit=stderr_limit,
            timeout_seconds=(
                _PACKAGE_RECONCILIATION_TIMEOUT_SECONDS
                if package_transport
                else _STANDARD_RECONCILIATION_TIMEOUT_SECONDS
            ),
        )
        if result["status"] != "RETURNED":
            return {"status": "UNKNOWN", "reason": result["reason"]}
        receipt = json.loads(result["stdout"])
    except (OSError, subprocess.SubprocessError, ValueError):
        return {"status": "UNKNOWN", "reason": "The independent reconciler did not return a bounded readable result."}
    if (
        result["returncode"] != 0
        and receipt.get("error") == "NAMESPACE_RECONCILIATION_CAPACITY_EXHAUSTED"
    ):
        return {
            "status": "UNKNOWN",
            "reason": "The independent reconciler exhausted its declared finite work or output capacity.",
            "receipt": receipt,
        }
    expected = {"manifest_digest": bytes_digest(raw), "registry_digest": payload["registry"]["digest"],
                "base_composition_digest": manifests.check_composition(json.loads(raw)["objects"], registry)["base_composition_digest"],
                "requirements": {row["object_id"]: row["required_obligation_ids"] for row in classified["objects"]}}
    expected["effective_kinds"] = {row["object_id"]: row["effective_kinds"] for row in classified["objects"]}
    expected["instance_selection_digest"] = value_digest(document.get("instance_checks", []))
    expected["execution_selection_digest"] = value_digest(document.get("execution_checks", []))
    expected["export_binding_digest"] = value_digest(observed["export_bindings"])
    expected["javascript_mechanism_digest"] = value_digest(observed.get("javascript_mechanism"))
    expected["markup_binding_digest"] = value_digest(discovery.namespace_html.binding(observed))
    expected["workflow_binding_digest"] = value_digest(payload["workflow_binding"])
    if observed.get("systems_mechanism") is not None:
        expected["systems_mechanism_digest"] = value_digest(observed["systems_mechanism"])
    expected["consequences"] = consequences.derive_consequences(document["objects"], registry, observed,
        document.get("consequence_graph", consequences.EMPTY))
    expected["nonstructural_role_digest"] = value_digest(nonstructural_roles)
    if representations is not None:
        expected["representation_binding_digest"] = value_digest(representations)
    if documented_binding is not None:
        expected["documented_applicability_digest"] = value_digest(
            documented_binding
        )
    if required_binding is not None:
        expected["exact_required_binding_digest"] = value_digest(required_binding)
    passed = result["returncode"] == 0 and receipt == expected
    return {"status": "PASS" if passed else "FAIL", "reason": (
        "Python and Node reproduce the same manifest, registry, complete base graph digest and per-object inherited requirement sets. The source census and exact catalog-compiled nonstructural-role binding are shared, not independently rediscovered."
        if passed else "Independent declaration interpretation disagrees."), "receipt": receipt}


def _run_bounded_reconciler(
    command: list[str],
    wire: bytes,
    *,
    output_limit: int,
    stderr_limit: int,
    timeout_seconds: float,
) -> dict[str, Any]:
    """Run the independent interpreter without unbounded pipe accumulation."""

    def stop(process: subprocess.Popen[bytes]) -> None:
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass

    try:
        with (
            tempfile.TemporaryFile() as input_stream,
            tempfile.TemporaryFile() as output_stream,
            tempfile.TemporaryFile() as error_stream,
        ):
            input_stream.write(wire)
            input_stream.seek(0)
            process = subprocess.Popen(
                command,
                stdin=input_stream,
                stdout=output_stream,
                stderr=error_stream,
            )
            deadline = time.monotonic() + timeout_seconds
            while True:
                returncode = process.poll()
                output_size = os.fstat(output_stream.fileno()).st_size
                error_size = os.fstat(error_stream.fileno()).st_size
                if output_size > output_limit or error_size > stderr_limit:
                    stop(process)
                    return {
                        "status": "UNKNOWN",
                        "reason": "The independent reconciler exceeded its bounded output envelope.",
                    }
                if returncode is not None:
                    break
                if time.monotonic() >= deadline:
                    stop(process)
                    return {
                        "status": "UNKNOWN",
                        "reason": "The independent reconciler exceeded its bounded execution deadline.",
                    }
                time.sleep(0.01)
            output_stream.seek(0)
            return {
                "status": "RETURNED",
                "returncode": returncode,
                "stdout": output_stream.read(output_limit + 1),
            }
    except OSError:
        return {
            "status": "UNKNOWN",
            "reason": "The independent reconciler process or bounded capture was unavailable.",
        }


def _coverage(manifest: dict[str, Any], observed: dict[str, Any]) -> list[dict[str, Any]]:
    owners: dict[str, list[str]] = {}
    findings = []
    for row in manifest["objects"]:
        if not row["surfaces"]:
            findings.append(classification.finding("NAMESPACE_OBJECT_WITHOUT_SURFACES", "UNKNOWN", "VSTD-T0.4",
                "No discovered source represents this object.", "Bind its exact discovered surfaces.", object_id=row["object_id"]))
        for surface in row["surfaces"]:
            owners.setdefault(surface, []).append(row["object_id"])
    discovered = {row["surface_id"] for row in observed["surfaces"]}
    for surface in sorted(discovered | owners.keys()):
        selected = owners.get(surface, [])
        if surface not in discovered or len(selected) != 1:
            code = ("NAMESPACE_SURFACE_UNCOVERED" if not selected else
                    "NAMESPACE_SURFACE_MULTIPLY_OWNED" if len(selected) > 1 else "NAMESPACE_SURFACE_NOT_DISCOVERED")
            findings.append(classification.finding(code, "FAIL", "VSTD-T0.4",
                "Exactly one object must own this discovered identity: " + surface,
                "Map this identity explicitly; file or category ownership is insufficient.",
                object_id=selected[0] if len(selected) == 1 else None, surface_id=surface))
    for gap in observed["gaps"]:
        # A known file owner is the next responsible object, not proof that its
        # generated interfaces are covered. Never guess across absent/ambiguous
        # ownership, and retain the gap in the package-wide prerequisite set.
        selected = owners.get("file:" + gap["path"], [])
        findings.append(classification.finding(gap["code"], "UNKNOWN", "VSTD-T0.4", gap["reason"],
            discovery.namespace_html.next_action(gap["code"], gap["path"]) if gap["code"].startswith("NAMESPACE_HTML_") else
            discovery.namespace_svg.next_action(gap["code"], gap["path"]) if gap["code"].startswith("NAMESPACE_SVG_") else
            discovery.namespace_workflows.next_action(gap["code"], gap["path"]) if gap["code"].startswith(("NAMESPACE_WORKFLOW_", "NAMESPACE_YAML_")) else
            discovery.namespace_systems.next_action(gap["code"], gap["path"]) if gap["code"].startswith(("NAMESPACE_SYSTEMS_", "NAMESPACE_RUST_", "NAMESPACE_SHELL_")) else
            "Install or implement a source discovery adapter for " + gap["path"] + "; file coverage cannot replace definition coverage.",
            object_id=selected[0] if len(selected) == 1 else None,
            surface_id="file:" + gap["path"]))
    return findings


def _source_revision(root: Path) -> str | None:
    """An unborn local repository has bytes but no commit; do not invent one."""
    result = subprocess.run(["git", "--no-optional-locks", "rev-parse", "--verify", "HEAD"],
                            cwd=root, capture_output=True, timeout=10, check=False)
    if result.returncode != 0:
        return None
    revision = result.stdout.decode("ascii").strip()
    if len(revision) not in (40, 64) or any(character not in "0123456789abcdef" for character in revision):
        raise ValueError("NAMESPACE_SOURCE_REVISION_INVALID")
    return revision


def _attach_harness_applicability(report: dict[str, Any], root: Path,
                                  manifest: dict[str, Any],
                                  classified: dict[str, Any]) -> None:
    """Attach the opt-in self profile without adding a tenth Tier-0 coordinate."""
    from verifier.runtime.tier_zero_profile import installed_tier_zero_profile

    canonical_obligations = {
        row["coordinate"]: (
            row["coordinate"] + "-" + row["name"].lower().replace(" ", "-")
        )
        for row in installed_tier_zero_profile()["obligations"]
    }
    selected = package_harness_applicability.assess_selected_repository(
        root, manifest, classified["objects"])
    report["harness_applicability"] = selected
    for row in package_harness_applicability.integration_findings(selected):
        unavailable = row["status"] == "UNKNOWN"
        report["findings"].append(classification.finding(
            row["code"], row["status"], row["coordinate"],
            ("The selected Verifier-self HARNESS launch denominator could not be read completely."
             if unavailable else
             "The selected Verifier-self HARNESS launch denominator contradicts the current exact source or reviewed declaration."),
            ("Restore readable bounded source inputs and rerun without inferring absence."
             if unavailable else
             "Inspect the named launch site and review its necessity, observation boundary and exact source binding before refreshing the frozen denominator."),
            object_id=row["object_id"],
            obligation_id=canonical_obligations[row["coordinate"]]))


def _finish(report: dict[str, Any]) -> dict[str, Any]:
    selected = profile()
    outcomes = []
    for row in selected["obligations"]:
        findings = [finding for finding in report["findings"] if finding["coordinate"] == row["coordinate"]]
        status = "FAIL" if any(item["status"] == "FAIL" for item in findings) else "UNKNOWN" if findings else "PASS"
        outcomes.append({**row, "status": status, "blockers": sorted({item["code"] for item in findings}),
            "assessment_reason": " ".join(item["explanation"] for item in findings) if findings else
                "The version-2 bounded declaration check completed without a contradiction or missing input; " + row["rationale"],
            "claim_boundary": BOUNDARY})
    # If parsing or capture stopped early, unexecuted checks must stay UNKNOWN.
    if not report.get("assessment_executed"):
        for row in outcomes:
            if row["status"] == "PASS" and row["coordinate"] != "VSTD-T0.9":
                row.update(status="UNKNOWN", blockers=["NAMESPACE_PREREQUISITE_UNAVAILABLE"],
                           assessment_reason="This check was not executed because an earlier prerequisite was unavailable.")
    counts = Counter(row["status"] for row in outcomes)
    status = "FAIL" if counts["FAIL"] else "UNKNOWN" if counts["UNKNOWN"] else "PASS"
    report.update(schema_version=REPORT_SCHEMA, status=status, profile_id=PROFILE_ID,
        profile_digest=selected["profile_digest"], obligation_count=len(outcomes), obligations=outcomes,
        obligation_status_counts={name: counts[name] for name in ("PASS", "FAIL", "UNKNOWN")},
        blockers=sorted({code for row in outcomes for code in row["blockers"]}),
        tier_1_plus_status="NOT_ESTABLISHED", polished=False, release_authorized=False, deployment_authorized=False,
        claim_boundary=BOUNDARY)
    report["finalization"] = {"status": status, "complete": status == "PASS", "finalized": False,
        "scope": "NAMESPACE_DECLARATION_COMPONENT_ONLY",
        "retained_tier_zero_status": "NOT_ASSESSED",
        "reason": "Version-2 namespace declaration component: " + status
            + ". The retained 234-slot/408-route denominator was not assessed; "
            "whole-package Tier-0 admission is not finalized.",
        "profile_digest": selected["profile_digest"], "mechanism_digest": report.get("mechanism_digest"),
        "source_coordinate": report.get("source_coordinate"), "source_census_digest": report.get("source_census_digest"),
        "closed_coordinates": [row["coordinate"] for row in outcomes if row["status"] == "PASS"],
        "unclosed_coordinates": [row["coordinate"] for row in outcomes if row["status"] != "PASS"],
        "claim_boundary": BOUNDARY}
    report["next_obligation"] = next(iter(sorted(report["findings"], key=lambda row: (
        row["status"] != "FAIL", row["coordinate"], row["object_id"] or "", row["obligation_id"]))), None)
    report["report_digest"] = value_digest(report)
    return report


# This enrollment belongs to the exact nine separately source-reviewed owner roles.
# A changed reason epoch needs its own source and numbered-binding review.
_DOCUMENTARY_REQUIRED_REASON_EPOCH = 'sha256:142d13f6550c9b601be38eddc139c9402d2e5fa7f8aa7e04b6f05d07cc2b8c98'
_DOCUMENTARY_REQUIRED_NUMBERED_SCOPE = 'sha256:a09785a8061b362d5f046c08d414ceb756bc6bbc11e8c151fb152b8dc1730381'
_DOCUMENTARY_REQUIRED_DENIAL_SCOPE = 'sha256:0c4a416951d3b97893bc2f5b0cfdc7d4db36c32997d4ebb588701a857d45367a'
_DOCUMENTARY_REQUIRED_ROLES = {('vstd-repository-citation-metadata', 'FINBOT'): 'sha256:d7943d14744dbf37b6cab039860f2ca748555cbd03ff856d96a9483a0c718d01',
 ('vstd-repository-citation-metadata', 'MARKET'): 'sha256:4e112f2a2d0d17f91a2b6ce1e9ef09c6ea1077cc7513409a156c1b577084784b',
 ('vstd-repository-citation-metadata', 'ROBOT'): 'sha256:4b22a31cb09e45731d764917e7be0a7d6dc32493a31fd450f8b046dc3ee130d9',
 ('vstd-repository-legal-notices', 'FINBOT'): 'sha256:71a12bacb2035db406cc9868759327e01cfec5dda82f32fde3b5ba326d44dbcd',
 ('vstd-repository-legal-notices', 'MARKET'): 'sha256:d439595276e20949f04c16068faa392fe4f7ce5fbc1698a1ed6f9079f6f0bd9e',
 ('vstd-repository-legal-notices', 'ROBOT'): 'sha256:e5e951e84c3dfbc31aaab29936624ec9932975a39f1cedae4e56165800cc498d',
 ('vstd-vgsat-vendored-license-policy', 'FINBOT'): 'sha256:4320e5d1df367b6126f7ce0c809914d2decbd391a7dc778433a22d33de601933',
 ('vstd-vgsat-vendored-license-policy', 'MARKET'): 'sha256:f13eeec56d62f00c23fa060d26ef8111cdb7a93c9ee580e458d568ded1c62452',
 ('vstd-vgsat-vendored-license-policy', 'ROBOT'): 'sha256:20f82dd8087b377efaca6e79f9ede826ef27e70731805141ed565e4beabb76e8'}
_DOCUMENTARY_REQUIRED_PAYLOADS = {('vstd-repository-citation-metadata', 'FINBOT-0.1-agent-and-financial-authority'): 'sha256:dafa3ac5581b15a7ee675a68465adbab7742e98908de645d9614382d43a40316',
 ('vstd-repository-citation-metadata', 'FINBOT-0.2-financial-exposure-and-dependencies'): 'sha256:fd35de3aa54aa6162b1dd79b69e58fd2a89a8a74f2016d10f1652464e44c6699',
 ('vstd-repository-citation-metadata', 'FINBOT-0.3-decisions-effects-and-recovery'): 'sha256:41744b55dbfef9d2e11205ba27926e1f1ca7942c60221f78e6ebd80f3a565d22',
 ('vstd-repository-citation-metadata', 'MARKET-0.1-orders-and-access'): 'sha256:8ae8fe16c0ac2f2a6879b123804dd962d57c8473b8d95c3f5eeb7a5fe3e5a20d',
 ('vstd-repository-citation-metadata', 'MARKET-0.2-matching-and-allocation'): 'sha256:454a707b106c633550f100577a929a10e0fb6f9ec451cb736c6ae01618fd6d14',
 ('vstd-repository-citation-metadata', 'MARKET-0.3-settlement-and-disruption'): 'sha256:901b2759696bc89193b915352e79a8959fbe074b4ab0c73fb97e86f32d177608',
 ('vstd-repository-citation-metadata', 'ROBOT-0.1-agent-to-actuator-binding'): 'sha256:231927e99b7c87ecb8a8417a4e60839ba81e3b4451d1deb1c243f3c917771419',
 ('vstd-repository-citation-metadata', 'ROBOT-0.2-physical-reach-and-observation'): 'sha256:850c67418c60f7890c7dca623a357bbc2263ed12dab8256ff04c186a923b9232',
 ('vstd-repository-citation-metadata', 'ROBOT-0.3-consequences-and-intervention'): 'sha256:c54d4d6d47737b0ff48e9a67ee9a0239edd09c5e05fe3889ca9e6a8d3e48f3f7',
 ('vstd-repository-legal-notices', 'FINBOT-0.1-agent-and-financial-authority'): 'sha256:2d60c4053d48bc28937161228e9cb8cf25d13b3f23ebc8ccd57ba984467bf58d',
 ('vstd-repository-legal-notices', 'FINBOT-0.2-financial-exposure-and-dependencies'): 'sha256:236ff443f3834d9c2424c210433be52b2c150465382508a0ee3a990f9a4171e1',
 ('vstd-repository-legal-notices', 'FINBOT-0.3-decisions-effects-and-recovery'): 'sha256:f180bdb3e32dfe290852adabaa9aeb8ab8c2949c7a053a5ccf4c0e0c23cf1f46',
 ('vstd-repository-legal-notices', 'MARKET-0.1-orders-and-access'): 'sha256:9b80f80c8d663f4a32de70797fc442ed2beec46c947cf7d645d3907457ba97e4',
 ('vstd-repository-legal-notices', 'MARKET-0.2-matching-and-allocation'): 'sha256:b3da6c7f55fcdcbcb355398a05779bba8ebf6a81071da0e624472b2bf3182b7a',
 ('vstd-repository-legal-notices', 'MARKET-0.3-settlement-and-disruption'): 'sha256:87f64a8ed8a6589bd51ba53d1bba9504c652c2e7889fb343d377e95d8809ecaa',
 ('vstd-repository-legal-notices', 'ROBOT-0.1-agent-to-actuator-binding'): 'sha256:d1e0ba437bc8f8c0273e82639aef9d34ccdcb8ed977a901ed68f81b8b90796e6',
 ('vstd-repository-legal-notices', 'ROBOT-0.2-physical-reach-and-observation'): 'sha256:02391cc3f89c1e08742c4bc503ee504b3eaf60f00380553282ea84f6e95820a4',
 ('vstd-repository-legal-notices', 'ROBOT-0.3-consequences-and-intervention'): 'sha256:6d6f5223ee01fc2070de4a941f91469be265c57249df516c24fbc7804ffe66f9',
 ('vstd-vgsat-vendored-license-policy', 'FINBOT-0.1-agent-and-financial-authority'): 'sha256:91f989e59092b4df81cf33fec5dc70d8d157c142b383adccd4a1cd72648a43c8',
 ('vstd-vgsat-vendored-license-policy', 'FINBOT-0.2-financial-exposure-and-dependencies'): 'sha256:4765ab702a289ef25f9c2366e0378355c839579f05d2d35ff85afeefcc19b6b8',
 ('vstd-vgsat-vendored-license-policy', 'FINBOT-0.3-decisions-effects-and-recovery'): 'sha256:1b2474fc1a86cf546d2b3905b94aaefa7b2273cbd5276ac58dd15a267464d338',
 ('vstd-vgsat-vendored-license-policy', 'MARKET-0.1-orders-and-access'): 'sha256:ef1391f75d1f07ae21dc22be4fe903b88e1f4c5be36569a3669b3990db4d5920',
 ('vstd-vgsat-vendored-license-policy', 'MARKET-0.2-matching-and-allocation'): 'sha256:5422a6b180d79628230d359271cf7dc6857cbdb385eb56ce50994df3d4e41810',
 ('vstd-vgsat-vendored-license-policy', 'MARKET-0.3-settlement-and-disruption'): 'sha256:df066d220b3cc0aa33dcb29f09bf10a6e4c0933a325e2da3f797f22113358793',
 ('vstd-vgsat-vendored-license-policy', 'ROBOT-0.1-agent-to-actuator-binding'): 'sha256:d0dc9c843b00d813b983cad70463d55e0d97c01170c75fb1aac1b197678e8e39',
 ('vstd-vgsat-vendored-license-policy', 'ROBOT-0.2-physical-reach-and-observation'): 'sha256:820c908e67a25506c9736379627691ed2811c38fe26fbbed67ad1872fa33b0b2',
 ('vstd-vgsat-vendored-license-policy', 'ROBOT-0.3-consequences-and-intervention'): 'sha256:0dceb58c04a2c148f4d4e5dbb6fa390acdcb0dab6225da8b1cab268e46bd2829'}
_DOCUMENTARY_REQUIRED_SOURCES = {'.zenodo.json': 'sha256:cf81a2cc411d26c4d03c636eaaefa73bef2c5bd5ca9883eece2295e464556877',
 'CITATION.cff': 'sha256:059918f64b9269481a9f9d39f18be36569b42a930f435f0a7cac615244837ba6',
 'LICENSE': 'sha256:c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4',
 'NOTICE': 'sha256:4843948d0633de82e770f75bed6866e90adf20b0abb1e69fd82a38c98437147d',
 'examples/scitt_native_interop/freeze_reconstruction.py': 'sha256:548aa2365572b9d81effc447499a71195de302b4af276df1dfa1707be5d15d24',
 'examples/scitt_native_interop/package_comparison.py': 'sha256:a83c95b58722647f4520177c98e63e82e421ebaa77423677cd045b05009d87dd',
 'examples/stored_components/build_reference_package.py': 'sha256:3409fd8b2b386501975084b1c340329aec9b2f7c5a51fdf48542082c65f652b5',
 'experiments/verifier_guided_sat/vendor/algotune/LICENSE': 'sha256:466da4df62706a2da07f63aa037da8245e625bbb0349e676cb008c77084bf3e4',
 'pyproject.toml': 'sha256:d7e47e16c01dbc7e64f0d71b7f5a9c942efadfbee4484b007aeaf2da8720ec2a'}


# The reviewed successor narrows only numbered non-Tier-0 requirements.
# The existing owner, source, payload and denial checks still apply.
_REVIEWED_NUMBERED_REASON_EPOCH = 'sha256:bb60ff5ef237ce1a8a824039b5235f117acf2301a9fd86d4b6539c02ea3974ec'
_POLICY_REVIEWED_REASON_EPOCH = 'sha256:4e0234f376eaa8c0f21b25c11858ec0bc9b1d978accb8601c84384492201ceba'
_LINEAGE_SOURCE_REVIEWED_REASON_EPOCH = 'sha256:13be4e22546ebd7dbb65d35781b9fcb9ef2d04d335414f65c5785011a6c603a4'
_PACKAGE_POLISH_1_REASON_EPOCH = 'sha256:35942a2d809f5a70a8f0020d3f1ccca084fa21ebe5de84cec2b1ec3326e86d91'
_POLICY_REVIEWED_MARKER_REQUIRED_SCOPE = 'sha256:7c41a40099e8b3399995bb7d9d8169a1284039c3c8f7c8488dc8b16da79cdd3b'
_REVIEWED_DOCUMENTARY_REQUIRED_NUMBERED_SCOPE = 'sha256:09a5890d423cbd916d6158a82516accdec78816d4fc86bb3a4ca1ba1a5527dde'
_REVIEWED_MARKER_REQUIRED_NUMBERED_SCOPE = 'sha256:5318cbf97b4a4d7feec9cc2025d6a058e41fd87bf6063f7552f38997952f1305'


# Additional source-reviewed package markers use a separately checked reason epoch.
_MARKER_REQUIRED_REASON_EPOCH = 'sha256:36b157ce30a8fba575a755e1107bae1062b2fdbf1b415e84f258da0e14ee28ce'
_MARKER_REQUIRED_DENIAL_SCOPE = 'sha256:8c9ddfe9d1ddfa6776bd6f3e6a81539495b3fa2c3f39c06afc194bba1950b12d'
_MARKER_REQUIRED_NUMBERED_SCOPE = 'sha256:2dade9952af69f156d078e66b48ebc037dd3d077b07f37ee71c26a1a95af37d4'
_MARKER_REQUIRED_COMPILED_ROLE_SCOPE = 'sha256:7647330ecea7888cf957e1ee9b1a641e4d16111573542ecc06c2372a1c776d51'
_MARKER_REQUIRED_COMPILED_PAYLOAD_SCOPE = 'sha256:09ccd4d91ff9ee5ec6c72905d79785d963dc369cf4dd6a398089dad6bd1d777c'
_MARKER_REQUIRED_OWNER_SCOPE = 'sha256:52b9d6094159d9a4e50e47532a734f96e21dee2f8d3083c3362ca7eaac834dfb'
_MARKER_REQUIRED_PATHS = {'vstd-domain-contracts-package-marker': 'src/verifier/domains/contracts/__init__.py',
 'vstd-domains-package-marker': 'src/verifier/domains/__init__.py',
 'vstd-runtime-package-marker': 'src/verifier/runtime/__init__.py',
 'vstd-schema-package-marker': 'src/verifier/schemas/__init__.py',
 'vstd-scitt-native-package-marker': 'examples/scitt_native_interop/__init__.py',
 'vstd-vgsat-package-marker': 'experiments/verifier_guided_sat/verifier_guided_sat/__init__.py'}
_MARKER_REQUIRED_SOURCE_PINS = {'examples/scitt_native_interop/__init__.py': 'sha256:a4097ffde98cd408c39e43284bea692ae7deef819e9fe5c09dac60f954a4d2a4',
 'experiments/verifier_guided_sat/verifier_guided_sat/__init__.py': 'sha256:4f73a45c0c5a5cc060d6d74c8d084083a4f388cefba0c62f2f83d7d12b90020e',
 'src/verifier/__init__.py': 'sha256:791e8b10f24de0aed7b43e55cbad926dcd80e0047d76fe3ce1426dedd60df576',
 'src/verifier/domains/__init__.py': 'sha256:0f16ca4601c54a788487ca80d26413c7fffc50fe7ff4250ba186f2ebc353d92f',
 'src/verifier/domains/contracts/__init__.py': 'sha256:5201c75f68b5075f6ed07013ba3a5c80882963a81749186d52ec93225cfb3c1b',
 'src/verifier/runtime/__init__.py': 'sha256:1fd57da519f3468c79be2f8e703c27d30b97270d08784c9aca72b926c262001c',
 'src/verifier/schemas/__init__.py': 'sha256:246ad4978d8c0e335372a544b91022879c9801f247bb2df1c5cf3be2f835607e'}
_MARKER_REQUIRED_KINDS = ('ACTUATOR',
 'ASSET',
 'CONTROLLER',
 'FINBOT',
 'LEDGER',
 'MARKET',
 'MEASUREMENT',
 'POLICY',
 'PROTOCOL',
 'ROBOT',
 'SENSOR',
 'TRANSACTION')



_MARKER_PROSPECTIVE_LINEAGE_CHECKS = {'vstd-domain-contracts-package-marker': 'sha256:8ddfe5dacff8fe1e88486d7ba85f0b708312812608026208164b55385c5c7135', 'vstd-domains-package-marker': 'sha256:90f20672179125d94d92de5d0edd4b8703583313dc6da9a486b724f7926118f8', 'vstd-runtime-package-marker': 'sha256:1c738b0d11e1059b36ec8ee18dbab75fba6c86ce56ebf1759ad9c83e4d2e6d1d', 'vstd-schema-package-marker': 'sha256:83bf1b785d6c7b97f8c6a46608b2d815c8053176e91c23b85c936a9c12591ec6', 'vstd-scitt-native-package-marker': 'sha256:8c76016dd7b964e0735eba3cea9a0e6354311314c5aeba2a4c77fe823c7d47ed', 'vstd-vgsat-package-marker': 'sha256:51ee316b937d8541a1eab363854f644132a7ac198c5941b7785ed5085b8c5462'}


def _checked_marker_required_projection(manifest, represented, selection, observed, context, consequence):
    """Replay the exact marker owners, selected authored denials, and numbered bindings."""
    from verifier.runtime import package_kind_requirements as source

    owners = set(_MARKER_REQUIRED_PATHS)
    rows = {row["object_id"]: row for row in manifest["objects"]}
    roles = {(owner, kind) for owner in owners for kind in _MARKER_REQUIRED_KINDS}
    if owners & represented or not owners <= rows.keys():
        raise ValueError("NAMESPACE_MARKER_REQUIRED_OWNER_SCOPE_DIFFERS")
    scope_fields = ("kind", "operands", "payload", "reason", "specializations", "surfaces")
    scoped = {}
    lineage_owners = set()
    for owner in sorted(owners):
        row = {name: rows[owner][name] for name in scope_fields}
        payload = row["payload"]
        if "lineage" in payload:
            exact_first = {"lineage_id": owner + "-retained-lineage", "version": 1,
                           "predecessor": None, "operand_digests": {}}
            if (type(payload["lineage"]) is not dict
                    or value_digest(payload["lineage"]) != value_digest(exact_first)):
                raise ValueError("NAMESPACE_MARKER_REQUIRED_LINEAGE_DIFFERS")
            row["payload"] = {key: val for key, val in payload.items() if key != "lineage"}
            lineage_owners.add(owner)
        scoped[owner] = row
    owner_scope = [[owner, value_digest(scoped[owner])] for owner in sorted(owners)]
    if value_digest(owner_scope) != _MARKER_REQUIRED_OWNER_SCOPE:
        raise ValueError("NAMESPACE_MARKER_REQUIRED_OWNER_SCOPE_DIFFERS")
    graph = manifest["consequence_graph"]
    for owner in owners:
        incoming = [(row["object_id"], key) for row in rows.values()
                    for key, values in row["operands"].items() if owner in values]
        if (incoming != [("vstd-package-graph", "members")]
                or consequence["required_kinds"].get(owner) or consequence["reachable_effects"].get(owner)):
            raise ValueError("NAMESPACE_MARKER_REQUIRED_GRAPH_SCOPE_DIFFERS")
    if (consequence["graph_digest"] != value_digest(graph)
            or any(owners & {edge["source"], edge["target"]} for edge in graph["edges"])
            or any(effect["object_id"] in owners for effect in graph["effects"])):
        raise ValueError("NAMESPACE_MARKER_REQUIRED_GRAPH_SCOPE_DIFFERS")
    paths = set(_MARKER_REQUIRED_PATHS.values())
    selected_lineage = set()
    for key in ("instance_checks", "execution_checks"):
        for check in manifest.get(key, ()):
            owner = check["object_id"]
            if (key == "instance_checks" and owner in lineage_owners
                    and owner not in selected_lineage
                    and check.get("coordinate") == "OBJECT-2.1"
                    and value_digest({
                        **check, "request": check["request"]["path"],
                        "certificate": check["certificate"]["path"],
                    }) == _MARKER_PROSPECTIVE_LINEAGE_CHECKS.get(owner)):
                selected_lineage.add(owner)
                continue
            references = [*check.get("evidence", ()), *(check.get(name) for name in ("request", "policy", "certificate"))]
            if (check["object_id"] in owners
                    or any(isinstance(reference, dict) and reference.get("path") in paths for reference in references)):
                raise ValueError("NAMESPACE_MARKER_REQUIRED_EXECUTION_SCOPE_DIFFERS")
    if selected_lineage != lineage_owners:
        raise ValueError("NAMESPACE_MARKER_REQUIRED_LINEAGE_SELECTION_DIFFERS")
    pins = {row["path"]: row["sha256"] for row in observed["census"]["files"]}
    if any(pins.get(path) != digest for path, digest in _MARKER_REQUIRED_SOURCE_PINS.items()):
        raise ValueError("NAMESPACE_MARKER_REQUIRED_SOURCE_DIFFERS")

    chosen = {(row["object_id"], row["object_kind"]): row for row in selection.classification_decisions
              if (row["object_id"], row["object_kind"]) in roles and row["decision"] == "DOES_NOT_APPLY"}
    required = {(row["object_id"], row["coordinate"]): row for row in selection.obligation_decisions
                if (row["object_id"], row["coordinate"].split("-", 1)[0]) in roles and row["decision"] == "REQUIRED"}
    successor = selection.authority.get("sha256") == _REVIEWED_NUMBERED_REASON_EPOCH
    expected_count, expected_scope = (
        (534, _REVIEWED_MARKER_REQUIRED_NUMBERED_SCOPE) if successor
        else (624, _MARKER_REQUIRED_NUMBERED_SCOPE)
    )
    if selection.authority.get("sha256") in {_POLICY_REVIEWED_REASON_EPOCH, _LINEAGE_SOURCE_REVIEWED_REASON_EPOCH, _PACKAGE_POLISH_1_REASON_EPOCH, _PACKAGE_POLISH_4_REASON_EPOCH, _PACKAGE_POLISH_4_CLOSURE_REASON_EPOCH}:
        expected_count, expected_scope = (516, _POLICY_REVIEWED_MARKER_REQUIRED_SCOPE)
    if (chosen.keys() != roles or len(required) != expected_count
            or value_digest([chosen[key] for key in sorted(chosen)]) != _MARKER_REQUIRED_DENIAL_SCOPE
            or value_digest([required[key] for key in sorted(required)]) != expected_scope):
        raise ValueError("NAMESPACE_MARKER_REQUIRED_REASON_SCOPE_DIFFERS")
    numbered = {key: row for key, row in required.items() if "-0." in key[1]}
    payloads = [[owner, coord, value_digest(rows[owner]["obligations"].get(coord))] for owner, coord in sorted(numbered)]
    if len(numbered) != 216 or value_digest(payloads) != _MARKER_REQUIRED_COMPILED_PAYLOAD_SCOPE:
        raise ValueError("NAMESPACE_MARKER_REQUIRED_PAYLOAD_DIFFERS")
    decisions = [[owner, kind, value_digest(rows[owner]["classification"].get(kind))] for owner, kind in sorted(roles)]
    if value_digest(decisions) != _MARKER_REQUIRED_COMPILED_ROLE_SCOPE:
        raise ValueError("NAMESPACE_MARKER_REQUIRED_ROLE_DIFFERS")

    denials = {}
    for owner, kind in sorted(roles):
        row = rows[owner]
        owned = {_MARKER_REQUIRED_PATHS[owner]}
        decision = row["classification"][kind]
        if (decision["status"] != "DOES_NOT_APPLY"
                or classification.binding_status(decision, context["files"], owned)[0] != "PASS"):
            raise ValueError("NAMESPACE_MARKER_REQUIRED_ROLE_DIFFERS")
        verdict = classification._non_applicability_verdict(owner, kind, decision, owned, context)
        receipt = source._documentary_package_marker_source_absence(row, kind, owned, context, verdict)
        if receipt is None:
            raise ValueError("NAMESPACE_MARKER_REQUIRED_SOURCE_RECEIPT_REFUSED")
        denials[owner, kind] = (receipt, "EMPTY_CENSUS")
    bindings = tuple({field: numbered[key][field] for field in ("object_id", "coordinate", "reason_id", "decision")}
                     for key in sorted(numbered))
    return bindings, denials


def _checked_documentary_required_projection(
    manifest: dict[str, Any], represented_subjects: frozenset[str] | None,
    selection: reason_integration.RootReasonSelection | None, observed: dict[str, Any],
    context: dict[str, Any], consequence: dict[str, Any],
) -> tuple[tuple[dict[str, str], ...], dict[tuple[str, str], tuple[str, str]]]:
    """Select only the registered documentary denial and numbered-binding cohort."""
    epoch = None if selection is None else selection.authority.get("sha256")
    if epoch is None or epoch not in {
        _DOCUMENTARY_REQUIRED_REASON_EPOCH, _MARKER_REQUIRED_REASON_EPOCH, _REVIEWED_NUMBERED_REASON_EPOCH,
        _POLICY_REVIEWED_REASON_EPOCH, _LINEAGE_SOURCE_REVIEWED_REASON_EPOCH, _PACKAGE_POLISH_1_REASON_EPOCH, _PACKAGE_POLISH_4_REASON_EPOCH, _PACKAGE_POLISH_4_CLOSURE_REASON_EPOCH,
    }:
        return (), {}
    if (selection.authority.get("path") != "reasons.vstd"
            or selection.authority.get("only_authored_reason_input") is not True
            or type(represented_subjects) is not frozenset or context.get("root") is None):
        raise ValueError("NAMESPACE_DOCUMENTARY_REQUIRED_AUTHORITY_INVALID")

    from verifier.runtime import package_kind_requirements as source

    handlers = {
        source._REPOSITORY_NOTICE_OWNER: source._registered_repository_notice_absence,
        source._LICENSE_DOCUMENT_OWNER: source._registered_license_text_absence,
        source._CITATION_METADATA_OWNER: source._registered_citation_metadata_absence,
    }
    represented = represented_subjects
    rows = {row["object_id"]: row for row in manifest["objects"]}
    kinds = {kind for _, kind in _DOCUMENTARY_REQUIRED_ROLES}
    if set(handlers) & represented or not set(handlers) <= rows.keys():
        raise ValueError("NAMESPACE_DOCUMENTARY_REQUIRED_OWNER_SCOPE_DIFFERS")
    current_files = {row["path"]: row["sha256"] for row in observed["census"]["files"]}
    if any(current_files.get(path) != digest for path, digest in _DOCUMENTARY_REQUIRED_SOURCES.items()):
        raise ValueError("NAMESPACE_DOCUMENTARY_REQUIRED_SOURCE_DIFFERS")
    selected_denials = {
        (row["object_id"], row["object_kind"]): row for row in selection.classification_decisions
        if (row["object_id"], row["object_kind"]) in _DOCUMENTARY_REQUIRED_ROLES
        and row["decision"] == "DOES_NOT_APPLY"
    }
    exact_numbered = {
        (row["object_id"], row["coordinate"]): row for row in selection.obligation_decisions
        if row["object_id"] in handlers and row["decision"] == "REQUIRED"
        and row["coordinate"].split("-", 1)[0] in kinds
    }
    expected_count, expected_scope = (
        (27, _REVIEWED_DOCUMENTARY_REQUIRED_NUMBERED_SCOPE) if epoch in {_REVIEWED_NUMBERED_REASON_EPOCH, _POLICY_REVIEWED_REASON_EPOCH, _LINEAGE_SOURCE_REVIEWED_REASON_EPOCH, _PACKAGE_POLISH_1_REASON_EPOCH, _PACKAGE_POLISH_4_REASON_EPOCH, _PACKAGE_POLISH_4_CLOSURE_REASON_EPOCH}
        else (72, _DOCUMENTARY_REQUIRED_NUMBERED_SCOPE)
    )
    if (len(exact_numbered) != expected_count or _DOCUMENTARY_REQUIRED_ROLES.keys() != selected_denials.keys()
            or value_digest([exact_numbered[key] for key in sorted(exact_numbered)]) != expected_scope
            or value_digest([selected_denials[key] for key in sorted(selected_denials)]) != _DOCUMENTARY_REQUIRED_DENIAL_SCOPE
            or {key for key in exact_numbered if "-0." in key[1]} != _DOCUMENTARY_REQUIRED_PAYLOADS.keys()):
        raise ValueError("NAMESPACE_DOCUMENTARY_REQUIRED_REASON_SCOPE_DIFFERS")

    bindings = []
    for (owner, coordinate), expected in sorted(_DOCUMENTARY_REQUIRED_PAYLOADS.items()):
        if value_digest(rows[owner]["obligations"].get(coordinate)) != expected:
            raise ValueError("NAMESPACE_DOCUMENTARY_REQUIRED_PAYLOAD_DIFFERS")
        authored = exact_numbered[owner, coordinate]
        bindings.append({name: authored[name] for name in ("object_id", "coordinate", "reason_id", "decision")})

    denials = {}
    source_census_digest = observed["census"]["census_digest"]
    for (owner, kind), expected in sorted(_DOCUMENTARY_REQUIRED_ROLES.items()):
        row = rows[owner]
        decision = row["classification"].get(kind)
        if (type(decision) is not dict or decision["status"] != "DOES_NOT_APPLY"
                or value_digest(decision) != expected):
            raise ValueError("NAMESPACE_DOCUMENTARY_REQUIRED_ROLE_DIFFERS")
        owned_paths = {item[5:] for item in row["surfaces"] if item.startswith("file:")}
        verdict = classification._non_applicability_verdict(owner, kind, decision, owned_paths, context)
        kwargs = {} if owner == source._LICENSE_DOCUMENT_OWNER else {"source_census_digest": source_census_digest}
        receipt = handlers[owner](row, kind, owned_paths, context, verdict, observed,
                                  manifest, represented, consequence, **kwargs)
        if receipt is None:
            raise ValueError("NAMESPACE_DOCUMENTARY_REQUIRED_SOURCE_RECEIPT_REFUSED")
        denials[owner, kind] = (receipt, "UNSUPPORTED_LANGUAGE")
    if epoch in {_MARKER_REQUIRED_REASON_EPOCH, _REVIEWED_NUMBERED_REASON_EPOCH, _POLICY_REVIEWED_REASON_EPOCH, _LINEAGE_SOURCE_REVIEWED_REASON_EPOCH, _PACKAGE_POLISH_1_REASON_EPOCH, _PACKAGE_POLISH_4_REASON_EPOCH, _PACKAGE_POLISH_4_CLOSURE_REASON_EPOCH}:
        marker_bindings, marker_denials = _checked_marker_required_projection(
            manifest, represented, selection, observed, context, consequence,
        )
        if denials.keys() & marker_denials.keys():
            raise ValueError("NAMESPACE_DOCUMENTARY_REQUIRED_COHORT_OVERLAP")
        return (*bindings, *marker_bindings), {**denials, **marker_denials}
    return tuple(bindings), denials


def assess(source_root: str | Path = ".", *, manifest_path: str | Path | None = None) -> dict[str, Any]:
    """Assess the complete declared graph; never import or execute subject code."""
    report: dict[str, Any] = {"findings": [], "required_obligations": [], "object_assessments": [],
                              "assessment_executed": False}
    coordinate = "VSTD-T0.1"
    try:
        root = Path(source_root).resolve(strict=True)
        selected = root / "objects.vstd" if manifest_path is None else Path(manifest_path).absolute()
        raw, manifest = manifests.read_manifest(selected)
        report["manifest_digest"] = bytes_digest(raw)
        namespace_raw = raw
        representations = None
        package_transport = False
        from verifier.runtime import package_manifest
        if manifest.get("schema_version") in package_manifest.SCHEMAS:
            package_transport = manifest["schema_version"] in {
                package_manifest.PACKAGE_REPRESENTATION_SCHEMA,
                package_manifest.COMPACT_PACKAGE_REPRESENTATION_SCHEMA,
            }
            package_manifest.validate_bridge(manifest)
            if manifest["schema_version"] in package_manifest.REPRESENTATION_SCHEMAS:
                representations = {"updates": manifest["representation_updates"],
                    "retained_objects": [item.to_dict() for item in
                        package_manifest.tier_zero_manifest._namespace_objects(manifest["objects"])]}
            manifest = manifest["namespace"]
            if (
                manifest.get("schema_version")
                == manifests.COMPACT_SCHEMA
            ):
                # Compact evidence-set digests are transport selectors, never
                # evidence.  Every admission consumer and the independent
                # reconciler receive the exact validated version-2 semantic
                # document after missing, substituted, and unused selectors
                # have already failed closed.
                manifest = manifests.normalize_manifest(manifest)
            namespace_raw = canonical_bytes(manifest) + b"\n"
        report["namespace_manifest_digest"] = bytes_digest(namespace_raw)
        if manifest.get("schema_version") == "verifier-objects-manifest-1":
            report["findings"].append(classification.finding("NAMESPACE_VERSION_ONE_REQUIRES_MIGRATION", "UNKNOWN", "VSTD-T0.2",
                "Version 1 has no per-object extensible classification or exact definition ownership. Its historical admission does not establish version 2.",
                "For a recognized Verifier root, run default vstd polish 0 for guarded refresh; otherwise run vstd template --json to inspect a draft and preserve and explicitly migrate the existing manifest."))
            return _finish(report)
        from verifier.runtime import package_source_profile_carry
        selected_graph = next((row for row in manifest["objects"] if row.get("object_id") == "vstd-package-graph"), {})
        pending_profile = selected_graph.get("payload", {}).get("source_semantic_profile")
        if "source_semantic_profile" in selected_graph.get("payload", {}) and (
            type(pending_profile) is not dict
            or pending_profile.get("schema_version") not in (
                package_source_profile_carry.SCHEMA,
                package_source_profile_carry.BASELINE_SCHEMA,
            )
        ):
            package_source_profile_carry.inspect_profile(pending_profile, manifest["objects"])
        if type(pending_profile) is dict and pending_profile.get("schema_version") == package_source_profile_carry.SCHEMA:
            manifests.validate_manifest(manifest)
            pending_state = package_source_profile_carry.inspect_profile(pending_profile, manifest["objects"])
            report["findings"].append(classification.finding("NAMESPACE_SOURCE_PROFILE_PENDING", "UNKNOWN", "VSTD-T0.6",
                str(pending_state["pending_association_count"]) + " stored answer dependencies are explicitly pending; classification authority is not established.",
                "Review the exact pending source/answer associations in the sole reasons.vstd ledger before admission."))
            return _finish(report)
        documented_answers: tuple[dict[str, str], ...] = ()
        reason_selection = None
        reason_ir_digest: str | None = None
        if (
            selected.resolve(strict=True) == (root / "objects.vstd").resolve(strict=True)
            and (root / "reasons.vstd").is_file()
        ):
            reason_selection = reason_integration.select_root_reasons(root)
            documented_answers = reason_integration.documented_applicability_answers(
                reason_selection, manifest["objects"],
            )
            reason_ir_digest = reason_selection.ir_digest
            answer_binding = {
                "reason_ir_digest": reason_ir_digest,
                "answers": list(documented_answers),
            }
            report["classification_reason_reconciliation"] = {
                "status": "PASS",
                "authority": reason_selection.authority,
                "documented_applicability_answer_count": len(documented_answers),
                "binding_digest": value_digest(answer_binding),
                "claim_boundary": (
                    "Checked APPLIES reasons retain obligations for compiled open "
                    "cells without editing objects.vstd or establishing semantic "
                    "source truth. Denials are not admitted by this retention path."
                ),
            }
        registry = manifests.validate_manifest(manifest)
        report["namespace"] = contracts.registry_document(registry)
        opening_mechanism = mechanism_binding()
        report["mechanism_digest"] = value_digest(opening_mechanism)
        coordinate = "VSTD-T0.7"
        observed = discovery.discover(root)
        opening_revision = _source_revision(root)
        report["source_census_digest"] = observed["census"]["census_digest"]
        report["source_coordinate"] = {"revision": opening_revision,
                                       "source_census_digest": report["source_census_digest"]}
        report["discovery_scope"] = observed["scope"]
        report["export_bindings"] = observed["export_bindings"]
        report["export_binding_digest"] = value_digest(observed["export_bindings"])
        report["javascript_mechanism"] = observed.get("javascript_mechanism")
        report["markup_binding"] = discovery.namespace_html.binding(observed)
        report["workflow_binding"] = observed.get("workflow_binding", discovery.namespace_workflows.EMPTY)
        report["systems_mechanism"] = observed.get("systems_mechanism")
        report["source_files"] = observed["census"]["files"]
        report["findings"].extend(_coverage(manifest, observed))
        # Tier zero binds selected bytes without replaying an instance checker.
        # Even ignored evidence participates, so source census agreement alone
        # cannot conceal a stale or changing request, policy or certificate.
        from verifier.runtime.package_instance_evidence import InstanceEvidence
        selected_inputs = InstanceEvidence(root, (), manifest)
        rows = {row["object_id"]: row for row in manifest["objects"]}
        paths = {row["surface_id"]: row["path"] for row in observed["surfaces"]}
        files = {row["path"]: row["sha256"] for row in observed["census"]["files"]}
        if representations is not None:
            report["representation_bindings"] = []
            for update in representations["updates"]:
                owned = {paths[surface] for surface in rows[update["object_id"]]["surfaces"] if surface in paths}
                status, reason = classification.binding_status(update, files, owned)
                try:
                    for ref in update["evidence"]:
                        selected_inputs.read(ref)
                except OSError as exc:
                    status, reason = "UNKNOWN", "Representation source could not be read: " + type(exc).__name__
                except ValueError as exc:
                    status, reason = "FAIL", str(exc)
                report["representation_bindings"].append({**update, "status": status,
                    "assessment_reason": reason, "semantic_fulfillment": "NOT_ESTABLISHED"})
                if status != "PASS":
                    report["findings"].append(classification.finding("PACKAGE_REPRESENTATION_EVIDENCE_UNRESOLVED",
                        status, "VSTD-T0.6", reason,
                        "Bind the current representation to its exact owned source without transferring historical PASS.",
                        object_id=update["object_id"]))
        for check in manifest.get("instance_checks", []):
            try:
                for ref in [check[name] for name in ("request", "policy", "certificate")] + check["evidence"]:
                    selected_inputs.read(ref)
            except OSError as exc:
                report["findings"].append(classification.finding("PACKAGE_INSTANCE_INPUT_UNAVAILABLE", "UNKNOWN", "VSTD-T0.7",
                    "Selected instance input could not be captured: " + type(exc).__name__,
                    "Restore the selected request, policy, certificate and source references.", object_id=check["object_id"]))
            except ValueError as exc:
                report["findings"].append(classification.finding(str(exc), "FAIL", "VSTD-T0.7",
                    "The selected instance evidence violates its exact byte or path binding.",
                    "Correct the selected evidence without substituting an unrelated passing certificate.", object_id=check["object_id"]))
        report["execution_bindings"] = []
        for check in manifest.get("execution_checks", []):
            from verifier.runtime.package_execution import implementation
            selected_implementation = implementation(check["mechanism"])
            owner = rows[check["object_id"]]
            owned = {paths[surface] for surface in owner["surfaces"] if surface in paths}
            status, reason = classification.binding_status(check, files, owned)
            if status == "PASS" and ("file:" + selected_implementation not in owner["surfaces"]
                    or not any(ref["path"] == selected_implementation for ref in check["evidence"])):
                status, reason = "UNKNOWN", "The selected local execution must bind its exact owned implementation."
            try:
                for ref in check["evidence"]:
                    selected_inputs.read(ref)
            except (OSError, ValueError) as exc:
                status = "UNKNOWN" if isinstance(exc, OSError) else "FAIL"
                reason = "Selected execution evidence could not be bound: " + str(exc)
            # Binding a selection is admission only. No subject or worker runs
            # here, and source identity cannot establish execution semantics.
            report["execution_bindings"].append({**check, "status": status,
                "assessment_reason": reason, "semantic_fulfillment": "NOT_ESTABLISHED"})
            if status != "PASS":
                report["findings"].append(classification.finding("PACKAGE_EXECUTION_SOURCE_UNRESOLVED", status, "VSTD-T0.7",
                    reason,
                    "Restore current owned source references; admission never launches this worker.", object_id=check["object_id"]))
        coordinate = "VSTD-T0.3"
        composition = manifests.check_composition(manifest["objects"], registry)
        report["composition"] = composition
        if composition["status"] != "PASS":
            report["findings"].append(classification.finding("NAMESPACE_BASE_COMPOSITION_UNRESOLVED", composition["status"], coordinate,
                composition["reason"], "Correct the typed base operands without discarding refinement obligations."))
        consequential = consequences.assess_consequences(manifest["objects"], registry, observed,
            manifest.get("consequence_graph"))
        report["consequence_graph"] = consequential
        report["findings"].extend(consequential["findings"])
        coordinate = "VSTD-T0.2"
        refutation_context = classification.refutation_context(observed, value_digest(opening_mechanism), root=root)
        exact_bindings, source_denials = _checked_documentary_required_projection(
            manifest, (None if representations is None else frozenset(row["object_id"] for row in representations["updates"])),
            reason_selection, observed, refutation_context, consequential,
        )
        if source_denials:
            report["documentary_required_binding_projection"] = {
                "bindings_digest": value_digest(exact_bindings),
                "bindings": list(exact_bindings),
                "reason_ir_digest": reason_ir_digest,
                "documented_source_receipt_count": len(source_denials),
            }
        classified = classification.assess_classification(
            manifest["objects"],
            registry,
            observed,
            consequence_kinds=consequential["required_kinds"],
            refutation_context=refutation_context,
            documented_applicability_answers=documented_answers,
            exact_required_bindings=exact_bindings,
            documentary_source_denials=source_denials,
            derived_item_limit=classification.MAX_DERIVED_ITEMS,
        )
        report["findings"].extend(classified["findings"])
        report["detail_profiles"] = classified["detail_profiles"]
        report["obligation_contracts"] = classified["obligation_contracts"]
        report["object_assessments"] = classified["objects"]
        report["required_obligations"] = classified["required_obligations"]
        _attach_harness_applicability(report, root, manifest, classified)
        coordinate = "VSTD-T0.8"
        # Typed verdicts exist only for fresh closure PASSes run in this assessment.
        report["independent_reconciliation"] = _reconcile(namespace_raw, registry, observed, classified,
            representations=representations, package_transport=package_transport,
            established_non_applicability=classified["non_applicability_verdicts"],
            documented_applicability_answers=documented_answers,
            reason_ir_digest=reason_ir_digest, exact_required_bindings=exact_bindings)
        independent = report["independent_reconciliation"]
        if independent["status"] != "PASS":
            report["findings"].append(classification.finding("NAMESPACE_RECONCILIATION_UNRESOLVED", independent["status"], coordinate,
                independent["reason"], "Provide Node and inspect the independent declaration-reconciliation result."))
        coordinate = "VSTD-T0.7"
        closing = discovery.capture_candidate_source_census(root, allow_untracked_only=True)
        discovery.namespace_javascript.recapture(observed.get("javascript_mechanism"))
        discovery.namespace_html.recapture(observed.get("html_mechanism"))
        discovery.namespace_svg.recapture(observed.get("svg_mechanism"))
        discovery.namespace_workflows.recapture(report["workflow_binding"])
        discovery.namespace_systems.recapture(report["systems_mechanism"])
        selected_inputs.recapture()
        if (closing != observed["census"] or manifests.read_manifest(selected)[0] != raw
                or mechanism_binding() != opening_mechanism or _source_revision(root) != opening_revision):
            report["findings"].append(classification.finding("NAMESPACE_SOURCE_OR_MECHANISM_CHANGED", "FAIL", coordinate,
                "Source, manifest or installed mechanism changed during assessment.", "Rerun on unchanged bytes."))
        report["assessment_executed"] = True
    except (OSError, MemoryError, RecursionError, subprocess.TimeoutExpired) as exc:
        report["findings"].append(classification.finding("NAMESPACE_INPUT_UNAVAILABLE", "UNKNOWN", coordinate,
            "Required input could not be observed: " + type(exc).__name__, "Restore the selected input or bounded resources and rerun."))
    except (ValueError, TypeError, KeyError) as exc:
        unavailable = str(exc).endswith(("_UNAVAILABLE", "_CAPACITY_EXHAUSTED", "_CAPACITY"))
        next_action = ("Run vstd format --write to canonicalize objects.vstd without changing its content."
                       if str(exc) == "TIER_ZERO_MANIFEST_NOT_CANONICAL"
                       else "Correct the exact reported contract violation.")
        report["findings"].append(classification.finding(str(exc), "UNKNOWN" if unavailable else "FAIL", coordinate,
            "The selected declaration or evidence violates its contract: " + str(exc), next_action))
    return _finish(report)


def assess_gate(object_id: str, obligation_id: str, source_root: str | Path = ".") -> dict[str, Any]:
    """Focus diagnostics without allowing an object selector to hide global prerequisites."""
    try:
        _, document = manifests.read_manifest(Path(source_root) / "objects.vstd")
    except (OSError, ValueError):
        document = {}
    from verifier.runtime import package_manifest
    if document.get("schema_version") in package_manifest.SCHEMAS:
        from verifier.runtime import package_admission
        try:
            report = package_admission.assess(source_root)
        except ValueError as exc:
            # Package admission reads one moving repository snapshot.  Preserve
            # its exact refusal at this focused boundary: named source drift is
            # retryable UNKNOWN, while every other contract rejection remains
            # FAIL.  Neither class may escape ``--json`` as an unstructured line.
            from verifier.runtime import self_polish_tiers

            code = str(exc) or "PACKAGE_ADMISSION_CONTRACT_REJECTED"
            source_drift = code in self_polish_tiers.LIVE_SOURCE_DRIFT_CODES
            profile_mismatch = code == "TIER_ZERO_MANIFEST_PROFILE_DIFFERS"
            if source_drift:
                status = "UNKNOWN"
                coordinate = "VSTD-T0.7"
                gate_id = "source-freshness"
                explanation = self_polish_tiers.LIVE_SOURCE_DRIFT_EXPLANATION
                next_action = (
                    "Keep the selected source tree and root objects.vstd unchanged "
                    "until this command finishes, then rerun the exact focused gate "
                    "shown by rerun_argv from the selected repository root."
                )
            elif profile_mismatch:
                status = "FAIL"
                coordinate = "VSTD-T0.1"
                gate_id = "manifest-admission"
                explanation = (
                    "The selected package manifest's retained Tier-0 profile "
                    "differs from the installed Tier-0 profile; a focused PASS "
                    "cannot be selected from stale admission bytes."
                )
                next_action = (
                    "Refresh or remigrate objects.vstd against the installed "
                    "Tier-0 profile, then rerun this exact object and obligation gate."
                )
            else:
                status = "FAIL"
                coordinate = "VSTD-T0.1"
                gate_id = "manifest-admission"
                explanation = (
                    "The selected package admission mechanism rejected its input "
                    f"contract: {code}."
                )
                next_action = (
                    "Correct the exact reported package-admission contract "
                    "violation, then rerun this exact object and obligation gate."
                )
            rejection = classification.finding(
                code,
                status,
                coordinate,
                explanation,
                next_action,
                object_id=object_id,
                obligation_id=obligation_id,
                gate_id=gate_id,
            )
            report = _finish({
                "findings": [rejection],
                "required_obligations": [],
                "object_assessments": [],
                "assessment_executed": False,
            })
            namespace = report
        else:
            namespace = report["namespace_admission"]
            if report.get("schema_version") == package_admission.LEGACY_REPORT_SCHEMA:
                report.update({key: namespace[key] for key in (
                    "object_assessments", "required_obligations", "assessment_executed")})
                report["findings"] = [*report["findings"]]
                from verifier.runtime.manifest_gate import admission_findings
                report["findings"].extend(admission_findings(report["retained_admission"]))
    else:
        report = assess(source_root)
        namespace = report
    had_package_projection = "object_assessments" in report
    if not had_package_projection and report.get("retained_admission"):
        from verifier.runtime.manifest_gate import admission_findings

        report["findings"].extend(
            admission_findings(report["retained_admission"])
        )
    package_status = report["status"]
    object_assessments = report.get(
        "object_assessments", namespace.get("object_assessments", [])
    )
    required_obligations = report.get(
        "required_obligations", namespace.get("required_obligations", [])
    )
    assessment_executed = report.get(
        "assessment_executed", namespace.get("assessment_executed", False)
    )
    report.setdefault("object_assessments", object_assessments)
    report.setdefault("required_obligations", required_obligations)
    report.setdefault("assessment_executed", assessment_executed)
    objects = {row["object_id"] for row in object_assessments}
    obligation = next((row for row in required_obligations
                       if row["object_id"] == object_id and row["id"] == obligation_id), None)
    admission = next((row for row in namespace.get("obligations", [])
                      if obligation_id == row["coordinate"] + "-namespace-admission"), None)
    # Polish prints the retained slug (the tier-0 coordinate followed by its readable
    # name) as the rerun selector, so the gate must resolve it to the row at the
    # same coordinate.  Retained and namespace checks are cumulative: a package report
    # carries the conjoined row, but a namespace-only report never assessed the retained
    # component and so cannot answer a retained selector with PASS (TIME.md T0.1, T0.5).
    retained_unassessed = False
    if obligation is None and admission is None:
        from verifier.runtime import manifest_gate
        identity = manifest_gate._admission_identities().get(obligation_id)
        if identity is not None and identity["gate_id"] != "namespace-admission":
            admission = next((row for row in report.get("obligations", [])
                              if row["coordinate"] == identity["coordinate"]), None)
            retained_unassessed = admission is not None and not report.get("retained_admission")
    selection_status = "PASS"
    if not assessment_executed:
        selection_status = "UNKNOWN"
        report["findings"].append(classification.finding("NAMESPACE_GATE_SELECTION_UNAVAILABLE", "UNKNOWN", "VSTD-T0.5",
            "Admission could not establish the object's requirement set, so selection is not yet checkable.",
            "Resolve the package admission prerequisite first.", object_id=object_id, obligation_id=obligation_id))
    elif object_id not in objects or (obligation is None and admission is None):
        selection_status = "FAIL"
        report["status"] = "FAIL"
        report["findings"].append(classification.finding("NAMESPACE_GATE_SELECTION_INVALID", "FAIL", "VSTD-T0.5",
            "The object or exact obligation is not present in this derived denominator.",
            "Use the object and obligation identifiers printed by vstd polish 0.", object_id=object_id, obligation_id=obligation_id))
    elif retained_unassessed:
        selection_status = "UNKNOWN"
        if report["status"] == "PASS":
            report["status"] = "UNKNOWN"
        report["findings"].append(classification.finding("RETAINED_TIER_ZERO_COMPONENT_NOT_ASSESSED", "UNKNOWN",
            admission["coordinate"],
            "This is a namespace-only result; the retained Tier-0 component at the same coordinate was not assessed.",
            "Run vstd polish 0 against the package manifest so the retained and namespace components are conjoined.",
            object_id=object_id, obligation_id=obligation_id))
    contracts = {
        row["id"]: row
        for row in report.get(
            "obligation_contracts", namespace.get("obligation_contracts", []),
        )
    }
    report.update(object_id=object_id, obligation_id=obligation_id,
                  selected_obligation=obligation or admission,
                  selected_obligation_contract=(
                      contracts.get(obligation_id) if obligation is not None else None
                  ),
                  package_admission_status=package_status,
                  selection_status=selection_status,
                  selection=None, instance=None,
                  rerun_argv=["vstd", "gate", "--object", object_id, "--obligation", obligation_id])
    # Focus the human-facing question, but keep all other blockers in the result
    # and in the overall verdict. A selected green annotation is not admission.
    report["prerequisite_findings"] = [row for row in report["findings"]
                                       if row["object_id"] != object_id or row["obligation_id"] != obligation_id]
    report["findings"] = [row for row in report["findings"]
                           if row["object_id"] == object_id and row["obligation_id"] == obligation_id]
    report.pop("report_digest", None)
    report["report_digest"] = value_digest(report)
    return report


# The Polish 4 ledger appends only REQUIRED obligation blocks (Tier 4
# coordinates and the two live accelerator sensors) to the lineage epoch.
# Its selected documentary and marker scopes are unchanged and still checked.
_PACKAGE_POLISH_4_REASON_EPOCH = 'sha256:6f8ff406f5ca5a6fe9ebb0dfb9c8dbe71352c28c690fb12a359cf94141cc5b7a'
# The Tier 4 import-closure ledger appends only the KIND-4.90 REQUIRED blocks
# to that same trailing Tier 4 denominator; the checked scopes are unchanged.
_PACKAGE_POLISH_4_CLOSURE_REASON_EPOCH = 'sha256:5f92a950389f67b8276ce1c343b0b0ed12fac4f841abea6ebe4d64fdeb168100'
